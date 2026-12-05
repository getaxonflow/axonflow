// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package awsmp

import (
	"sync"
	"time"
)

// State is the licence state a running process reports (/health
// licence_state) and the lapse gate keys on (ADR-076 §7).
type State string

const (
	// StateActive: the last checkout returned a tier entitlement.
	StateActive State = "active"
	// StateUnreachable: License Manager has not answered since the last good
	// checkout, for less than UnreachableTolerance. Full function.
	StateUnreachable State = "unreachable"
	// StateLapseWarning: the entitlement is gone (or AWS has been unreachable
	// past the tolerance). Full function, loud notice, for LapseWarningWindow.
	StateLapseWarning State = "lapse-warning"
	// StateLapsed: governed work is refused with 402 licence_lapsed. Agents
	// stay up; nothing is stopped.
	StateLapsed State = "lapsed"
)

// The windows of ADR-076 §7. Together they bound the free tail an operator can
// buy by blocking egress before a cancellation: 72h + 14d.
const (
	UnreachableTolerance = 72 * time.Hour
	LapseWarningWindow   = 14 * 24 * time.Hour

	// ContentionTolerance is how long a running process treats an ambiguous
	// tier refusal (NoEntitlementsAllowed on the MaxCount-1 tier unit, #5058)
	// as "a peer holds the unit" before treating it as "the entitlement is
	// gone". AWS returns a unit nobody checked in after 60 minutes, so a
	// refusal that outlasts 65 minutes is not contention. The lapse that then
	// starts is back-dated to the first refusal, so the 14-day window is not
	// extended; only the warning appears up to 65 minutes later.
	ContentionTolerance = 65 * time.Minute
)

// Observation is the outcome of one checkout.
type Observation struct {
	At time.Time
	// Ceiling is the agent-node ceiling of a successful checkout; 0 otherwise.
	Ceiling int
	// Err is nil on success. Its Class decides the transition; a
	// ClassConfiguration error while running is treated as unreachable (it is
	// logged, not acted on), per ADR-076 §8.
	Err error
	// Contended marks Err as the ambiguous tier refusal (IsContention) of a
	// tier verify-and-release checkout. It is held, not acted on, for up to
	// ContentionTolerance. A Usage recheck is never contended.
	Contended bool
}

// Snapshot is the state at one instant.
type Snapshot struct {
	State          State
	Ceiling        int
	LastGoodAt     time.Time
	LapseStartedAt time.Time // zero unless lapse-warning or lapsed
	LapsedAt       time.Time // zero unless lapsed
	// ContendedSince is the first ambiguous tier refusal since the last good
	// observation; zero otherwise. It does not change State: a contended
	// process keeps full function (#5058).
	ContendedSince time.Time
}

// GovernedWorkAllowed is the lapse gate's question.
func (s Snapshot) GovernedWorkAllowed() bool { return s.State != StateLapsed }

// WarningDaysLeft is the whole days until lapsed, for the notices; 0 outside
// lapse-warning.
func (s Snapshot) WarningDaysLeft(now time.Time) int {
	if s.State != StateLapseWarning {
		return 0
	}
	left := s.LapseStartedAt.Add(LapseWarningWindow).Sub(now)
	if left <= 0 {
		return 0
	}
	return int((left + 24*time.Hour - 1) / (24 * time.Hour))
}

// Tracker holds one process's licence state. It starts from a successful boot
// checkout (a process that could not get one never starts; see ADR-076 §7) and
// is advanced by every later checkout and by the passage of time.
type Tracker struct {
	mu sync.Mutex
	s  Snapshot
	// unreachableSince is the first failed observation after the last good
	// one, zero when the last observation was good.
	unreachableSince time.Time
}

// NewTracker starts a tracker from the boot checkout's ceiling.
func NewTracker(bootAt time.Time, ceiling int) *Tracker {
	return &Tracker{s: Snapshot{State: StateActive, Ceiling: ceiling, LastGoodAt: bootAt}}
}

// Observe applies one checkout outcome and returns the resulting snapshot.
func (t *Tracker) Observe(o Observation) Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	if o.Err == nil && o.Ceiling > 0 {
		// Renewal, upgrade or recovery: every lapse clears.
		t.s = Snapshot{State: StateActive, Ceiling: o.Ceiling, LastGoodAt: o.At}
		t.unreachableSince = time.Time{}
		return t.s
	}
	class := ClassUnreachable
	if e, ok := o.Err.(*Error); ok && e.Class == ClassNotEntitled {
		class = ClassNotEntitled
	}
	if o.Contended && class == ClassNotEntitled {
		// A peer may hold the single tier unit. Hold the last good answer
		// until the refusal has lasted past AWS's own 60-minute return of an
		// unreturned unit; then it is a real loss, dated from its start.
		if t.s.ContendedSince.IsZero() {
			t.s.ContendedSince = o.At
		}
		if o.At.Sub(t.s.ContendedSince) >= ContentionTolerance {
			t.startLapse(t.s.ContendedSince)
		}
	} else if class == ClassNotEntitled {
		t.startLapse(o.At)
	} else if t.unreachableSince.IsZero() {
		t.unreachableSince = o.At
	}
	return t.advance(o.At)
}

// At advances the state to now without a new observation (the clock moves
// even when no checkout runs) and returns the snapshot.
func (t *Tracker) At(now time.Time) Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.advance(now)
}

func (t *Tracker) startLapse(at time.Time) {
	if t.s.LapseStartedAt.IsZero() {
		t.s.LapseStartedAt = at
	}
}

// advance applies the time-based transitions. Caller holds mu.
func (t *Tracker) advance(now time.Time) Snapshot {
	if t.s.LapseStartedAt.IsZero() && !t.unreachableSince.IsZero() {
		// Unreachable counts from the last GOOD checkout, not from the first
		// failure: a process that last saw AWS 71h ago has 1h left.
		if now.Sub(t.s.LastGoodAt) >= UnreachableTolerance {
			t.startLapse(t.s.LastGoodAt.Add(UnreachableTolerance))
		} else {
			t.s.State = StateUnreachable
		}
	}
	if !t.s.LapseStartedAt.IsZero() {
		end := t.s.LapseStartedAt.Add(LapseWarningWindow)
		if !now.Before(end) {
			t.s.State = StateLapsed
			if t.s.LapsedAt.IsZero() {
				t.s.LapsedAt = end
			}
		} else {
			t.s.State = StateLapseWarning
		}
	}
	return t.s
}
