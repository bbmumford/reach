// Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.

package reach

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"testing"
)

// A restarted publisher restores the digest of the list it last published,
// read from the persisted record itself, so its next delta names the base
// readers hold.
func TestRestartRestoresThePublishedDigest(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	path := filepath.Join(t.TempDir(), "reach.json")
	cfg := func(mem *memLedger) Config {
		return Config{NodeID: meshNodeID(pub), Signer: priv, Ledger: mem, PersistPath: path,
			Discoverers: []Discoverer{&staticDiscoverer{name: "dns", source: SrcDNS, addrs: []Address{
				{Host: "1.2.3.4", Port: 41641, Proto: "noise", Scope: ScopePublic, Source: SrcDNS, Confidence: 70},
			}}}}
	}
	mem := &memLedger{}
	first, err := NewPublisher(cfg(mem))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.publishOnce(context.Background(), PublishReasonBootstrap); err != nil {
		t.Fatal(err)
	}
	var rec ReachRecord
	if err := json.Unmarshal(mem.all()[0].Body, &rec); err != nil {
		t.Fatal(err)
	}
	second, err := NewPublisher(cfg(&memLedger{}))
	if err != nil {
		t.Fatal(err)
	}
	if err := second.loadLastGood(); err != nil {
		t.Fatal(err)
	}
	if got, want := second.LastDigest(), Digest(rec.Addresses); got != want || want == "" {
		t.Fatalf("restored digest = %q, want the published list's %q", got, want)
	}
}
