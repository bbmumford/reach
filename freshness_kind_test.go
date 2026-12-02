/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package reach

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"
)

// requestsBySubject counts the FreshnessRequest broadcasts on bus per subject
// NodeID, so a test can wait for one subject's request and then read whether
// another subject drew any.
type requestsBySubject struct {
	mu  sync.Mutex
	got map[string]int
}

func watchRequests(bus *inMemoryBus) *requestsBySubject {
	r := &requestsBySubject{got: map[string]int{}}
	bus.SubscribeFreshness(func(payload []byte) {
		var msg freshnessPayload
		if err := json.Unmarshal(payload, &msg); err != nil || msg.Kind != FreshnessRequest {
			return
		}
		r.mu.Lock()
		r.got[msg.NodeID]++
		r.mu.Unlock()
	})
	return r
}

func (r *requestsBySubject) count(subject string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.got[subject]
}

func (r *requestsBySubject) waitFor(t *testing.T, subject string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for r.count(subject) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("no FreshnessRequest for %s within 2s", subject)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func publishFreshness(t *testing.T, bus *inMemoryBus, msg freshnessPayload) {
	t.Helper()
	raw, err := json.Marshal(&msg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := bus.PublishDigest(raw); err != nil {
		t.Fatalf("publish: %v", err)
	}
}

func startFreshnessClient(t *testing.T, bus *inMemoryBus) {
	t.Helper()
	fc := NewFreshnessClient(bus, newMapLookup(), nil, "receiver", nil)
	fc.SetCooldown(100 * time.Millisecond)
	if err := fc.Start(context.Background()); err != nil {
		t.Fatalf("fc.Start: %v", err)
	}
	t.Cleanup(fc.Stop)
}

// A freshness message names its kind; one that names none is not an announce.
// The announce from peer2 that follows on the same synchronous bus is the
// barrier: once its request is out, peer1's message has been handled too.
func TestFreshnessClient_AMessageWithNoKindIsNotAnAnnounce(t *testing.T) {
	bus := newInMemoryBus()
	reqs := watchRequests(bus)
	startFreshnessClient(t, bus)

	publishFreshness(t, bus, freshnessPayload{NodeID: "peer1", Digest: "digest-a", From: "peer1", Epoch: 1})
	publishFreshness(t, bus, freshnessPayload{Kind: FreshnessAnnounce, NodeID: "peer2", Digest: "digest-b", From: "peer2", Epoch: 1})

	reqs.waitFor(t, "peer2")
	if n := reqs.count("peer1"); n != 0 {
		t.Fatalf("a message with no kind drew %d request(s) for peer1, want 0", n)
	}
}

// A message with no kind does not move the publisher's epoch either: the
// publisher's later announce at a lower epoch than that message stated is
// still taken as an announce.
func TestFreshnessClient_AMessageWithNoKindLeavesTheEpochAlone(t *testing.T) {
	bus := newInMemoryBus()
	reqs := watchRequests(bus)
	startFreshnessClient(t, bus)

	publishFreshness(t, bus, freshnessPayload{NodeID: "peer3", Digest: "digest-a", From: "peer3", Epoch: 5})
	publishFreshness(t, bus, freshnessPayload{Kind: FreshnessAnnounce, NodeID: "peer3", Digest: "digest-b", From: "peer3", Epoch: 3})
	reqs.waitFor(t, "peer3")
}
