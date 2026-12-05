// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package processlicence holds the licence a process resolved at boot from a
// source other than AXONFLOW_LICENSE_KEY - today only the AWS Marketplace
// entitlement (ADR-076 §1, PR E1c-1). The licence package's tier readers
// (ReadCurrentTier and the functions built on it) consult it before the
// environment variable, so every existing reader answers for a Marketplace
// deployment without being rewritten one by one.
//
// THREE PROPERTIES, each enforced here and each pinned by a test:
//
//  1. Set at most once per process: a second Set panics. A licence that could
//     be swapped at runtime would be a second licence authority.
//  2. Set only from the Marketplace boot path: Set checks its caller's package
//     and panics for any other, and an AST guard (guard_test.go) fails the
//     build's tests if any other package even names it.
//  3. Unset is the key path, unchanged: Get reports (Licence{}, false) and every
//     reader falls through to exactly the code it ran before this package
//     existed.
package processlicence

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// AllowedSetterPackage is the one package whose code may call Set: the AWS
// Marketplace boot path.
const AllowedSetterPackage = "axonflow/platform/shared/licence/awsmp"

// Licence is what a reader needs from a resolved non-key licence.
type Licence struct {
	// Tier is the licence tier name as the licence package spells it
	// (license.TierEnterprise for every Marketplace entitlement, ADR-076 §2).
	Tier string
	// MaxNodes is the per-licence agent-node ceiling admission enforces
	// (4/10/50 for the Marketplace tiers).
	MaxNodes int
	// OrgID is the deployment's organization.
	OrgID string
	// Source names where it came from ("aws-marketplace").
	Source string
	// Fingerprint identifies the licence for admission's lease bookkeeping in
	// place of the key fingerprint.
	Fingerprint string
}

var (
	mu       sync.RWMutex
	current  Licence
	resolved bool
)

// Get returns the resolved licence, or (Licence{}, false) when this process
// resolved none (the key path).
func Get() (Licence, bool) {
	mu.RLock()
	defer mu.RUnlock()
	return current, resolved
}

// Set records the process licence. It panics if called a second time, if
// called from any package other than AllowedSetterPackage, or with a licence
// that has no tier or organization.
func Set(l Licence) {
	pc, _, _, ok := runtime.Caller(1)
	fn := runtime.FuncForPC(pc)
	if !ok || fn == nil || !strings.HasPrefix(fn.Name(), AllowedSetterPackage+".") {
		caller := "<unknown>"
		if fn != nil {
			caller = fn.Name()
		}
		panic(fmt.Sprintf("processlicence.Set called from %s; only %s may set the process licence", caller, AllowedSetterPackage))
	}
	set(l)
}

func set(l Licence) {
	if l.Tier == "" || l.OrgID == "" || l.Source == "" {
		panic("processlicence.Set: a licence needs a tier, an organization and a source")
	}
	mu.Lock()
	defer mu.Unlock()
	if resolved {
		panic("processlicence.Set called twice: a process has exactly one licence authority")
	}
	current, resolved = l, true
}

// resetForTest clears the state. Tests in this package only.
func resetForTest() {
	mu.Lock()
	defer mu.Unlock()
	current, resolved = Licence{}, false
}

// TB is the part of testing.TB SetForTest needs.
type TB interface {
	Helper()
	Cleanup(func())
}

// SetForTest sets the process licence for one test and clears it afterwards,
// so the licence package's readers and admission can be tested on the
// Marketplace path. Production code must never call it: the AST guard fails
// on any non-test file that names it.
func SetForTest(tb TB, l Licence) {
	if !testing.Testing() {
		panic("processlicence.SetForTest called outside a test binary")
	}
	tb.Helper()
	resetForTest()
	set(l)
	tb.Cleanup(resetForTest)
}
