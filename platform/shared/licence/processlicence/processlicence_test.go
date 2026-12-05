// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package processlicence

import (
	"strings"
	"testing"
)

func mustPanic(t *testing.T, want string, f func()) {
	t.Helper()
	defer func() {
		r := recover()
		if r == nil {
			t.Fatalf("no panic; want one containing %q", want)
		}
		if s, _ := r.(string); !strings.Contains(s, want) {
			t.Fatalf("panic %v; want one containing %q", r, want)
		}
	}()
	f()
}

var ok = Licence{Tier: "Enterprise", MaxNodes: 4, OrgID: "mp-a", Source: "aws-marketplace", Fingerprint: "awsmp:x"}

func TestUnsetIsTheKeyPath(t *testing.T) {
	resetForTest()
	if l, got := Get(); got || l != (Licence{}) {
		t.Fatalf("unset Get() = %+v, %v; want zero, false", l, got)
	}
}

func TestSetOnceThenGet(t *testing.T) {
	resetForTest()
	set(ok)
	if l, got := Get(); !got || l != ok {
		t.Fatalf("Get() = %+v, %v", l, got)
	}
	mustPanic(t, "called twice", func() { set(ok) })
}

func TestSetRefusesAnyOtherCaller(t *testing.T) {
	resetForTest()
	mustPanic(t, "only axonflow/platform/shared/licence/awsmp may set", func() { Set(ok) })
	if _, got := Get(); got {
		t.Fatal("a refused Set changed the state")
	}
}

func TestSetRefusesAnIncompleteLicence(t *testing.T) {
	resetForTest()
	mustPanic(t, "needs a tier", func() { set(Licence{Tier: "Enterprise", Source: "aws-marketplace"}) })
}

// SetForTest outside a test binary panics (R3 #4992 B1). Inside one it is
// allowed, which this test itself demonstrates; the outside case is proved by
// the package doc's runtime check and cannot run from a test binary, so the
// guard (no dot/blank imports, no named SetForTest in production files) is
// the second line.
func TestSetForTestWorksInsideATestBinary(t *testing.T) {
	SetForTest(t, ok)
	if l, got := Get(); !got || l != ok {
		t.Fatalf("Get() = %+v, %v", l, got)
	}
}
