// Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.

package reach

import (
	"testing"

	lad "github.com/bbmumford/ledger"
)

func TestDigestStableUnderReorder(t *testing.T) {
	a := []lad.ReachAddress{
		{Proto: "noise", Host: "1.2.3.4", Port: 41641, Scope: "public"},
		{Proto: "ws", Host: "node.example", Port: 443, Scope: "public"},
	}
	b := []lad.ReachAddress{a[1], a[0]}
	if Digest(a) != Digest(b) {
		t.Fatalf("Digest not stable under reorder")
	}
}

func TestDigestChangesOnFieldChange(t *testing.T) {
	base := lad.ReachAddress{Proto: "noise", Host: "1.2.3.4", Port: 41641, Scope: "public"}
	for name, m := range map[string]lad.ReachAddress{
		"host":  {Proto: "noise", Host: "1.2.3.5", Port: 41641, Scope: "public"},
		"port":  {Proto: "noise", Host: "1.2.3.4", Port: 41642, Scope: "public"},
		"proto": {Proto: "tls", Host: "1.2.3.4", Port: 41641, Scope: "public"},
		"scope": {Proto: "noise", Host: "1.2.3.4", Port: 41641, Scope: "private"},
	} {
		if Digest([]lad.ReachAddress{base}) == Digest([]lad.ReachAddress{m}) {
			t.Errorf("Digest did not change when the %s changed", name)
		}
	}
}

// The published list carries no volatile discovery fields, so two discovered
// sets that differ only in RTT, verification or first-seen time publish the
// same list and the same digest.
func TestPublishedDigestIgnoresVolatileFields(t *testing.T) {
	now := nowForTest()
	a := Address{Proto: "noise", Host: "1.2.3.4", Port: 41641, Scope: ScopePublic, Source: SrcDNS,
		RTTMicros: 100, LastVerified: now, FirstSeen: now}
	b := Address{Proto: "noise", Host: "1.2.3.4", Port: 41641, Scope: ScopePublic, Source: SrcDNS,
		RTTMicros: 9999, LastVerified: now.Add(-10), FirstSeen: now.Add(-100)}
	p := &Publisher{}
	fa, _, _ := p.publishable([]Address{a})
	fb, _, _ := p.publishable([]Address{b})
	if Digest(fa) != Digest(fb) {
		t.Fatalf("the published digest should ignore volatile fields (RTT / LastVerified / FirstSeen)")
	}
}
