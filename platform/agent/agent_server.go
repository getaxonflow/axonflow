// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"net/http"
	"time"
)

// agentReadHeaderTimeout bounds how long a client may take to send its
// request headers (ADR-075 section 2, H2). Without it a client that sends a
// header a byte at a time holds a connection, and its goroutine, for as long
// as it likes, on every route. It covers the headers only: a route that reads
// a body sets its own read deadline (the voice intake does, through
// http.ResponseController).
const agentReadHeaderTimeout = 10 * time.Second

// newAgentServer is the agent's HTTP server.
func newAgentServer(addr string, handler http.Handler, readHeaderTimeout time.Duration) *http.Server {
	return &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: readHeaderTimeout}
}
