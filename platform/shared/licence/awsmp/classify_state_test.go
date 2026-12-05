// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package awsmp

import (
	"errors"
	"testing"
	"time"
)

func TestClassifyAWSError(t *testing.T) {
	cases := map[string]Class{
		"NoEntitlementsAllowedException":                                        ClassNotEntitled,
		"com.amazonaws.licensemanager.v20180801#NoEntitlementsAllowedException": ClassNotEntitled,
		"ResourceNotFoundException":                                             ClassNotEntitled,
		"EntitlementNotAllowedException":                                        ClassNotEntitled,
		"AccessDeniedException":                                                 ClassNotEntitled,
		// A throttle is never a refusal.
		"RateLimitExceededException": ClassUnreachable,
		"ThrottlingException":        ClassUnreachable,
		"ServerInternalException":    ClassUnreachable,
		"ExpiredTokenException":      ClassUnreachable,
		"AuthorizationException":     ClassConfiguration,
		"RedirectException":          ClassConfiguration,
		"ValidationException":        ClassConfiguration,
		"InvalidClientTokenId":       ClassConfiguration,
		"SignatureDoesNotMatch":      ClassConfiguration,
		// Never seen before: says nothing about the contract.
		"SomeFutureException": ClassUnreachable,
		"":                    ClassUnreachable,
	}
	for name, want := range cases {
		if got := classifyAWSError(name, 400); got != want {
			t.Errorf("classifyAWSError(%q) = %s; want %s", name, got, want)
		}
	}
}

func TestNodeCeiling(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want int
	}{
		{[]string{EntitlementStarter}, 4},
		{[]string{EntitlementProfessional}, 10},
		{[]string{EntitlementEnterprise}, 50},
		{[]string{EntitlementStarter, EntitlementEnterprise}, 50},
		{[]string{"unknown_tier", EntitlementProfessional}, 10},
	} {
		if got, err := NodeCeiling(c.in); err != nil || got != c.want {
			t.Errorf("NodeCeiling(%v) = %d, %v; want %d", c.in, got, err, c.want)
		}
	}
	for _, none := range [][]string{nil, {}, {"unknown_tier"}} {
		_, err := NodeCeiling(none)
		var e *Error
		if !errors.As(err, &e) || e.Class != ClassNotEntitled {
			t.Errorf("NodeCeiling(%v) = %v; want not-entitled", none, err)
		}
	}
}

// The contract product's Product ID is the one trusted SKU: the first real
// licence (2026-12-03) carries ProductSKU prod-fvn53c6q4tlie, so the
// ProductCode form of ADR-076 rev 5 is gone (rev 6, #5058); the seller's
// free-text Description.Sku never was trusted.
func TestTheContractProductSKUIsCompiledIn(t *testing.T) {
	if len(trustedProductSKUs) != 1 || trustedProductSKUs[0] != "prod-fvn53c6q4tlie" {
		t.Fatalf("trustedProductSKUs = %v; want [prod-fvn53c6q4tlie]", trustedProductSKUs)
	}
	for _, s := range []string{"AXONFLOW-INVPC-CONTRACT", "cs1l2sug39garzq279m64wprd"} {
		for _, got := range trustedProductSKUs {
			if got == s {
				t.Fatalf("%s is trusted", s)
			}
		}
	}
	if sku, err := productSKU(); err != nil || sku != "prod-fvn53c6q4tlie" {
		t.Fatalf("productSKU() = %q, %v", sku, err)
	}
}

func TestNoTrustedSKURefuses(t *testing.T) {
	old := trustedProductSKUs
	trustedProductSKUs = nil
	t.Cleanup(func() { trustedProductSKUs = old })
	_, err := productSKU()
	var e *Error
	if !errors.As(err, &e) || e.Reason != "no_trusted_sku" {
		t.Fatalf("productSKU() = %v; want no_trusted_sku", err)
	}
}

var t0 = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

func notEntitled() error {
	return &Error{Class: ClassNotEntitled, Reason: "aws_error", AWSType: "NoEntitlementsAllowedException"}
}
func unreachable() error { return &Error{Class: ClassUnreachable, Reason: "transport"} }

func TestLapseStateMachine(t *testing.T) {
	h := time.Hour
	d := 24 * h

	t.Run("not entitled -> 14 days warning -> lapsed; agents never stopped", func(t *testing.T) {
		tr := NewTracker(t0, 4)
		s := tr.Observe(Observation{At: t0.Add(h), Err: notEntitled()})
		if s.State != StateLapseWarning || !s.GovernedWorkAllowed() {
			t.Fatalf("first not-entitled: %+v; want lapse-warning with work allowed", s)
		}
		if got := s.WarningDaysLeft(t0.Add(h)); got != 14 {
			t.Fatalf("days left = %d; want 14", got)
		}
		s = tr.At(t0.Add(h + 14*d - time.Second))
		if s.State != StateLapseWarning {
			t.Fatalf("just before 14 days: %s; want lapse-warning", s.State)
		}
		s = tr.At(t0.Add(h + 14*d))
		if s.State != StateLapsed || s.GovernedWorkAllowed() {
			t.Fatalf("at 14 days: %+v; want lapsed with work refused", s)
		}
		if s.Ceiling != 4 {
			t.Fatalf("lapsed changed the ceiling to %d: lapse must never shrink the fleet", s.Ceiling)
		}
	})

	t.Run("a repeated not-entitled does not restart the warning clock", func(t *testing.T) {
		tr := NewTracker(t0, 4)
		tr.Observe(Observation{At: t0, Err: notEntitled()})
		s := tr.Observe(Observation{At: t0.Add(13 * d), Err: notEntitled()})
		if !s.LapseStartedAt.Equal(t0) {
			t.Fatalf("lapse start moved to %v", s.LapseStartedAt)
		}
	})

	t.Run("renewal clears lapsed", func(t *testing.T) {
		tr := NewTracker(t0, 4)
		tr.Observe(Observation{At: t0, Err: notEntitled()})
		tr.At(t0.Add(15 * d))
		s := tr.Observe(Observation{At: t0.Add(16 * d), Ceiling: 10})
		if s.State != StateActive || s.Ceiling != 10 || !s.LapseStartedAt.IsZero() {
			t.Fatalf("after renewal+upgrade: %+v; want active, ceiling 10, lapse cleared", s)
		}
	})

	t.Run("unreachable: full function for 72h from the last good checkout, then warning", func(t *testing.T) {
		tr := NewTracker(t0, 50)
		s := tr.Observe(Observation{At: t0.Add(1 * h), Err: unreachable()})
		if s.State != StateUnreachable || !s.GovernedWorkAllowed() {
			t.Fatalf("%+v; want unreachable, work allowed", s)
		}
		s = tr.At(t0.Add(72*h - time.Second))
		if s.State != StateUnreachable {
			t.Fatalf("before 72h: %s", s.State)
		}
		s = tr.At(t0.Add(72 * h))
		if s.State != StateLapseWarning || !s.LapseStartedAt.Equal(t0.Add(72*h)) {
			t.Fatalf("at 72h: %+v; want lapse-warning starting at last-good+72h", s)
		}
		s = tr.At(t0.Add(72*h + 14*d))
		if s.State != StateLapsed {
			t.Fatalf("at 72h+14d: %s; want lapsed (the bounded ~17-day tail)", s.State)
		}
	})

	t.Run("a throttle never refuses", func(t *testing.T) {
		tr := NewTracker(t0, 4)
		for i := 0; i < 50; i++ {
			s := tr.Observe(Observation{At: t0.Add(time.Duration(i) * time.Minute),
				Err: &Error{Class: ClassUnreachable, AWSType: "RateLimitExceededException"}})
			if !s.GovernedWorkAllowed() || s.State == StateLapseWarning {
				t.Fatalf("throttle %d produced %s", i, s.State)
			}
		}
	})

	t.Run("a configuration error while running is treated as unreachable", func(t *testing.T) {
		tr := NewTracker(t0, 4)
		s := tr.Observe(Observation{At: t0.Add(h), Err: &Error{Class: ClassConfiguration, AWSType: "AuthorizationException"}})
		if s.State != StateUnreachable {
			t.Fatalf("%s; want unreachable", s.State)
		}
	})
}
