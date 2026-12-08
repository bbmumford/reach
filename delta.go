// Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.

package reach

import (
	"encoding/json"
	"errors"
	"sort"
	"time"

	lad "github.com/bbmumford/ledger"
)

// DeltaOp is the change kind carried in a Delta record. A published address
// is its whole key (proto, host, port, scope), so it is added or removed,
// never changed in place.
type DeltaOp string

const (
	DeltaAdd    DeltaOp = "add"
	DeltaRemove DeltaOp = "remove"
)

// DeltaEntry describes one change to a published address list.
type DeltaEntry struct {
	Op      DeltaOp           `json:"op"`
	AddrKey string            `json:"k"`           // addrKey of the target
	Addr    *lad.ReachAddress `json:"a,omitempty"` // the address for add; nil for remove
}

// DeltaRecord is a compact incremental ReachRecord that applies to a specific
// prior snapshot's address list (identified by BaseDigest). Readers that hold BaseDigest
// apply the Ops in order; readers that don't must request a full snapshot.
//
// Wire format: a Delta is emitted as a normal ledger.Record with Topic=
// TopicReach, but the JSON body unmarshals to DeltaRecord instead of
// ReachRecord. The SchemaVersion field is the discriminator — SchemaVersion
// has ledger's ReachDeltaSchemaFlag (bit 15) set to flag "this is a delta",
// the flag the ledger cache reads to keep a delta from replacing a snapshot.
type DeltaRecord struct {
	NodeID        string       `json:"nodeId"`
	Partition     string       `json:"partition,omitempty"`
	SchemaVersion uint16       `json:"v"`
	HLC           HLC          `json:"hlc"`
	Epoch         uint64       `json:"epoch"`
	BaseDigest    string       `json:"base"` // Digest of the address list this delta applies to
	Ops           []DeltaEntry `json:"ops"`
	UpdatedAt     time.Time    `json:"ts"`
	ExpiresAt     time.Time    `json:"exp"`
	PubKey        []byte       `json:"pk,omitempty"`
	Signature     []byte       `json:"sig,omitempty"`
}

// IsDelta reports whether a raw SchemaVersion value denotes a DeltaRecord.
func IsDelta(v uint16) bool { return v&lad.ReachDeltaSchemaFlag != 0 }

// computeDelta returns the ops that transform prev into next, or nil if the
// lists hold the same addresses. Addresses match by addrKey.
func computeDelta(prev, next []lad.ReachAddress) []DeltaEntry {
	prevKeys := make(map[string]struct{}, len(prev))
	for _, a := range prev {
		prevKeys[addrKey(a)] = struct{}{}
	}
	nextMap := make(map[string]lad.ReachAddress, len(next))
	for _, a := range next {
		nextMap[addrKey(a)] = a
	}
	var ops []DeltaEntry
	for k, n := range nextMap {
		if _, existed := prevKeys[k]; !existed {
			nn := n
			ops = append(ops, DeltaEntry{Op: DeltaAdd, AddrKey: k, Addr: &nn})
		}
	}
	for k := range prevKeys {
		if _, ok := nextMap[k]; !ok {
			ops = append(ops, DeltaEntry{Op: DeltaRemove, AddrKey: k})
		}
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].AddrKey < ops[j].AddrKey })
	return ops
}

// ApplyDelta applies a DeltaRecord on top of a base address list, returning
// the new list sorted by addrKey. The base must have the digest matching
// delta.BaseDigest; otherwise ErrDeltaBaseMismatch is returned and the caller
// should fetch a fresh snapshot. An add whose key is not its address's own, or
// an op of an unknown kind, refuses the whole delta (ErrDeltaOp).
func ApplyDelta(base []lad.ReachAddress, delta DeltaRecord) ([]lad.ReachAddress, error) {
	if Digest(base) != delta.BaseDigest {
		return nil, ErrDeltaBaseMismatch
	}
	keyed := make(map[string]lad.ReachAddress, len(base))
	for _, a := range base {
		keyed[addrKey(a)] = a
	}
	for _, op := range delta.Ops {
		switch op.Op {
		case DeltaAdd:
			if op.Addr == nil || addrKey(*op.Addr) != op.AddrKey {
				return nil, ErrDeltaOp
			}
			keyed[op.AddrKey] = *op.Addr
		case DeltaRemove:
			delete(keyed, op.AddrKey)
		default:
			return nil, ErrDeltaOp
		}
	}
	out := make([]lad.ReachAddress, 0, len(keyed))
	for _, a := range keyed {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return addrKey(out[i]) < addrKey(out[j]) })
	return out, nil
}

// ErrDeltaOp is ApplyDelta's refusal of a delta carrying an add whose key is
// not its address's own, or an op of an unknown kind.
var ErrDeltaOp = errors.New("reach: delta op does not match its address")

// ErrDeltaBaseMismatch signals the reader's base doesn't match delta.BaseDigest.
// Callers should then request a full snapshot via the consumer's RPC path.
var ErrDeltaBaseMismatch = deltaErr("reach: delta base digest mismatch — snapshot required")

type deltaErr string

func (e deltaErr) Error() string { return string(e) }

// MarshalDelta produces the JSON body the publisher writes to ledger.Record.Body.
// Writes SchemaVersion with ledger's ReachDeltaSchemaFlag set so readers can
// discriminate.
func MarshalDelta(rec *DeltaRecord) ([]byte, error) {
	if rec.SchemaVersion == 0 {
		rec.SchemaVersion = SchemaVersion | lad.ReachDeltaSchemaFlag
	}
	return json.Marshal(rec)
}

// UnmarshalDelta decodes a body that ShouldBeDelta (per SchemaVersion).
func UnmarshalDelta(body []byte) (*DeltaRecord, error) {
	var d DeltaRecord
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, err
	}
	return &d, nil
}
