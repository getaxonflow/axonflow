// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ADR-075 H2: sixteen clients sending their headers a byte at a time do not
// hold the server: real requests are served meanwhile, and each slow client
// is cut off once the header bound passes.
func TestSlowHeaderSendersAreCutOffWhileRealTrafficIsServed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const bound = time.Second
	srv := newAgentServer("", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }), bound)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	addr := ln.Addr().String()

	var wg sync.WaitGroup
	cutOff := make([]time.Duration, 16)
	for i := range cutOff {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			start := time.Now()
			_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ")
			for time.Since(start) < 6*bound {
				if _, err := c.Write([]byte("a")); err != nil {
					break
				}
				_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				if _, err := bufio.NewReader(c).ReadByte(); err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						continue // still open
					}
					break // closed (or answered) by the server
				}
				break
			}
			cutOff[i] = time.Since(start)
		}(i)
	}
	// Real traffic while the slow senders are connected.
	client := &http.Client{Timeout: bound}
	for n := 0; n < 10; n++ {
		time.Sleep(100 * time.Millisecond)
		resp, err := client.Get("http://" + addr + "/")
		if err != nil {
			t.Fatalf("a real request was not served while slow senders were connected: %v", err)
		}
		_ = resp.Body.Close()
	}
	wg.Wait()
	for i, d := range cutOff {
		if d >= 6*bound {
			t.Errorf("slow sender %d was never cut off (%s)", i, d)
		}
	}
}

// listenerViolations reads the package's non-test sources (name -> text):
// every listener that bypasses newAgentServer, and how many times
// newAgentServer is called with agentReadHeaderTimeout.
func listenerViolations(srcs map[string]string) (bad []string, uses int) {
	for f, src := range srcs {
		for _, line := range strings.Split(src, "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "//") {
				continue
			}
			if strings.Contains(l, "http.ListenAndServe(") || (strings.Contains(l, "http.Server{") && f != "agent_server.go") {
				bad = append(bad, f+": "+l)
			}
			if strings.Contains(l, "newAgentServer(") && strings.Contains(l, "agentReadHeaderTimeout") {
				uses++
			}
		}
	}
	return bad, uses
}

// The agent listens through newAgentServer with the 10 s bound, and nothing
// in the package listens around it.
func TestTheAgentListensWithTheHeaderBound(t *testing.T) {
	if agentReadHeaderTimeout != 10*time.Second {
		t.Fatalf("agentReadHeaderTimeout is %s; ADR-075 H2 says 10 s", agentReadHeaderTimeout)
	}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 50 {
		t.Fatalf("listing the package (%d files, %v): this guard would read nothing", len(files), err)
	}
	srcs := map[string]string{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		srcs[f] = string(b)
	}
	bad, uses := listenerViolations(srcs)
	for _, b := range bad {
		t.Errorf("listens without the header bound: %s", b)
	}
	if uses != 1 {
		t.Fatalf("newAgentServer(..., agentReadHeaderTimeout) is called %d times; want the one listener", uses)
	}
	// Positive control: the same sources with run.go's listener reverted to
	// http.ListenAndServe are caught on both counts.
	planted := map[string]string{}
	for f, src := range srcs {
		planted[f] = src
	}
	planted["run.go"] = strings.Replace(srcs["run.go"], `newAgentServer(":"+port, handler, agentReadHeaderTimeout).ListenAndServe()`, `http.ListenAndServe(":"+port, handler)`, 1)
	if planted["run.go"] == srcs["run.go"] {
		t.Fatal("the positive control found no listener to revert in run.go")
	}
	if bad, uses := listenerViolations(planted); len(bad) == 0 || uses != 0 {
		t.Fatalf("the guard missed a planted bare listener: %v, %d uses", bad, uses)
	}
}
