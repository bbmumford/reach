// Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.

package reach

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	lad "github.com/bbmumford/ledger"
)

func TestComputeDeltaRoundTrip(t *testing.T) {
	prev := []lad.ReachAddress{
		{Host: "1.2.3.4", Port: 41641, Proto: "noise", Scope: "public"},
		{Host: "10.0.0.5", Port: 41641, Proto: "noise", Scope: "private"},
	}
	next := []lad.ReachAddress{
		// 1.2.3.4 removed
		{Host: "10.0.0.5", Port: 41641, Proto: "noise", Scope: "private"},
		// 5.6.7.8 added
		{Host: "5.6.7.8", Port: 41641, Proto: "noise", Scope: "public"},
	}
	ops := computeDelta(prev, next)
	if len(ops) != 2 {
		t.Fatalf("expected 2 ops (1 add + 1 remove), got %d: %+v", len(ops), ops)
	}
	drec := DeltaRecord{BaseDigest: Digest(prev), Ops: ops}
	rebuilt, err := ApplyDelta(prev, drec)
	if err != nil {
		t.Fatal(err)
	}
	if Digest(rebuilt) != Digest(next) {
		t.Fatalf("roundtrip digest mismatch: got %s want %s", Digest(rebuilt), Digest(next))
	}
}

// An address that moves to another scope is a remove of the old entry and an
// add of the new one: a published address is its whole key.
func TestComputeDeltaScopeChangeIsRemoveAndAdd(t *testing.T) {
	prev := []lad.ReachAddress{{Host: "1.2.3.4", Port: 41641, Proto: "noise", Scope: "public"}}
	next := []lad.ReachAddress{{Host: "1.2.3.4", Port: 41641, Proto: "noise", Scope: "private"}}
	ops := computeDelta(prev, next)
	if len(ops) != 2 || ops[0].Op == ops[1].Op {
		t.Fatalf("ops = %+v, want one add and one remove", ops)
	}
	if ops := computeDelta(prev, prev); ops != nil {
		t.Fatalf("an unchanged list yields ops %+v, want none", ops)
	}
}

func TestApplyDeltaBaseMismatch(t *testing.T) {
	prev := []lad.ReachAddress{{Host: "1.2.3.4", Port: 41641, Proto: "noise", Scope: "public"}}
	next := []lad.ReachAddress{{Host: "5.6.7.8", Port: 41641, Proto: "noise", Scope: "public"}}
	drec := DeltaRecord{BaseDigest: "wrong-digest", Ops: computeDelta(prev, next)}
	if _, err := ApplyDelta(prev, drec); !errors.Is(err, ErrDeltaBaseMismatch) {
		t.Fatalf("expected ErrDeltaBaseMismatch, got %v", err)
	}
}

// An add whose key is not its address's own, an add with no address, and an
// op of an unknown kind each refuse the whole delta.
func TestApplyDeltaRefusesAMismatchedOp(t *testing.T) {
	base := []lad.ReachAddress{{Host: "1.2.3.4", Port: 41641, Proto: "noise", Scope: "public"}}
	other := lad.ReachAddress{Host: "6.6.6.6", Port: 41641, Proto: "noise", Scope: "public"}
	for name, op := range map[string]DeltaEntry{
		"rekeyed add": {Op: DeltaAdd, AddrKey: addrKey(base[0]), Addr: &other},
		"empty add":   {Op: DeltaAdd, AddrKey: addrKey(other)},
		"unknown op":  {Op: "update", AddrKey: addrKey(other), Addr: &other},
	} {
		if _, err := ApplyDelta(base, DeltaRecord{BaseDigest: Digest(base), Ops: []DeltaEntry{op}}); !errors.Is(err, ErrDeltaOp) {
			t.Errorf("%s: ApplyDelta = %v, want ErrDeltaOp", name, err)
		}
	}
}

func TestDeltaSignVerifyRoundTrip(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	a := lad.ReachAddress{Host: "1.2.3.4", Port: 41641, Proto: "noise", Scope: "public"}
	drec := DeltaRecord{
		NodeID:        meshNodeID(pub),
		Partition:     "t1",
		SchemaVersion: SchemaVersion | lad.ReachDeltaSchemaFlag,
		HLC:           HLC{Wall: 123, Logical: 4},
		Epoch:         7,
		BaseDigest:    "abc",
		Ops:           []DeltaEntry{{Op: DeltaAdd, AddrKey: addrKey(a), Addr: &a}},
		UpdatedAt:     time.Now(),
	}
	signDelta(&drec, priv)
	if err := VerifyDelta(drec); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// Tamper with an op — must fail.
	drec.Ops[0].AddrKey = "tampered"
	if err := VerifyDelta(drec); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid after tamper, got %v", err)
	}
}

func TestIsDeltaFlag(t *testing.T) {
	if IsDelta(SchemaVersion) {
		t.Fatal("vanilla SchemaVersion should NOT be delta")
	}
	if !IsDelta(SchemaVersion | lad.ReachDeltaSchemaFlag) {
		t.Fatal("flag-tagged SchemaVersion should be delta")
	}
}
