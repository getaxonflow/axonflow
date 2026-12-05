// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package keyedref

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func key(t *testing.T, id, secret string) Key {
	t.Helper()
	k, err := Parse(id+":"+base64.StdEncoding.EncodeToString([]byte(secret)), 32)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

const s32 = "0123456789abcdef0123456789abcdef"

func TestParse(t *testing.T) {
	std := base64.StdEncoding.EncodeToString([]byte(s32))
	url := base64.RawURLEncoding.EncodeToString([]byte(s32 + "??>>"))
	for _, ok := range []string{"k1:" + std, "  k1:" + std + "\n", "abcdefgh:" + url, "0-a:" + std} {
		if _, err := Parse(ok, 32); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	shape := []string{std, ":" + std, "K1:" + std, "-a:" + std, "abcdefghi:" + std, "k_1:" + std}
	for _, bad := range shape {
		if _, err := Parse(bad, 32); !errors.Is(err, ErrShape) {
			t.Errorf("%q: %v, want ErrShape", bad, err)
		}
	}
	short := base64.StdEncoding.EncodeToString([]byte(s32[:31]))
	for _, bad := range []string{"k1:" + short, "k1:not base64!", "k1:"} {
		if _, err := Parse(bad, 32); !errors.Is(err, ErrSecret) {
			t.Errorf("%q: %v, want ErrSecret", bad, err)
		}
	}
}

func TestRefFramesPartsAndCarriesTheKeyID(t *testing.T) {
	k := key(t, "k1", s32)
	a := k.Ref("audio", 32, []byte("ab"), []byte("c"))
	if b := k.Ref("audio", 32, []byte("a"), []byte("bc")); a == b {
		t.Error("part boundaries do not change the reference")
	}
	if !strings.HasPrefix(a, "audio:k1:") || len(a) != len("audio:k1:")+64 {
		t.Errorf("reference shape %q", a)
	}
	if k2 := key(t, "k2", s32+"x"); k2.Ref("audio", 32, []byte("ab"), []byte("c")) == a {
		t.Error("another key gives the same reference")
	}
	for _, n := range []int{0, 33} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("truncation %d accepted", n)
				}
			}()
			k.Ref("x", n)
		}()
	}
}

func TestKeyIDOf(t *testing.T) {
	cases := map[string]string{"audio:k1:ff": "k1", "audio:k1:": "k1"}
	for ref, want := range cases {
		if got, ok := KeyIDOf(ref, "audio"); !ok || got != want {
			t.Errorf("%q: %q %v", ref, got, ok)
		}
	}
	for _, ref := range []string{"rkey:k1:ff", "audio::ff", "audio:k1", "audio", ""} {
		if _, ok := KeyIDOf(ref, "audio"); ok {
			t.Errorf("%q accepted", ref)
		}
	}
}

// Rotation is by id: a stored reference is recomputed under the key it names,
// and a key no longer configured makes it unverifiable, not a mismatch.
func TestRingVerifiesByID(t *testing.T) {
	old, cur := key(t, "k0", s32+"old"), key(t, "k1", s32+"new")
	stored := old.Ref("audio", 32, []byte("d"))
	ring, err := NewRing(cur, old)
	if err != nil {
		t.Fatal(err)
	}
	if m, v := ring.Verify(stored, "audio", 32, []byte("d")); !m || !v {
		t.Errorf("a retired key's reference: matches=%v verifiable=%v", m, v)
	}
	if m, v := ring.Verify(stored, "audio", 32, []byte("e")); m || !v {
		t.Errorf("another value under a retired key: matches=%v verifiable=%v", m, v)
	}
	if m, v := ring.Verify(stored, "rkey", 32, []byte("d")); m || v {
		t.Errorf("another tag: matches=%v verifiable=%v", m, v)
	}
	dropped, _ := NewRing(cur)
	if m, v := dropped.Verify(stored, "audio", 32, []byte("d")); m || v {
		t.Errorf("a key no longer configured: matches=%v verifiable=%v", m, v)
	}
	// A forged id cannot borrow another key: the id selects the key, the MAC
	// must still match under it.
	forged := "audio:k1:" + strings.SplitN(stored, ":", 3)[2]
	if m, v := ring.Verify(forged, "audio", 32, []byte("d")); m || !v {
		t.Errorf("a retired key's MAC under the current id: matches=%v verifiable=%v", m, v)
	}
	if _, err := NewRing(cur, key(t, "k1", s32+"other")); err == nil {
		t.Error("two keys under one id accepted")
	}
	if ks := ring.Keys(); len(ks) != 2 || ks[0].ID() != "k1" {
		t.Errorf("Keys() = %v, want current first", ks)
	}
}

func TestSecretEquals(t *testing.T) {
	k := key(t, "k1", s32)
	if !k.SecretEquals([]byte(s32)) || k.SecretEquals([]byte(s32[:31])) || k.SecretEquals([]byte(s32+"x")) {
		t.Error("SecretEquals")
	}
}
