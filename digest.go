// Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.

package reach

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"

	lad "github.com/bbmumford/ledger"
)

// Digest produces a stable SHA-256 fingerprint over a published address
// list: the sorted addrKey of each entry, each followed by a zero byte. It
// changes iff the set of (proto, host, port, scope) changes, whatever the
// order the discoverers found them in.
//
// It is the one address fingerprint: the signature's address leg, a delta's
// BaseDigest, the publisher's publish-on-change guard and the
// freshness-gossip identifier. Two publishers that publish the same
// addresses produce the same digest.
func Digest(addrs []lad.ReachAddress) string {
	keys := make([]string, len(addrs))
	for i, a := range addrs {
		keys[i] = addrKey(a)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// addrKey is a published address's identity: proto|host|port|scope, every
// field it has.
func addrKey(a lad.ReachAddress) string {
	return a.Proto + "|" + a.Host + "|" + strconv.Itoa(a.Port) + "|" + a.Scope
}

// DigestShort returns the first 16 hex chars of Digest — enough for a
// freshness-gossip collision space while keeping the payload tiny.
func DigestShort(addrs []lad.ReachAddress) string {
	full := Digest(addrs)
	if len(full) > 16 {
		return full[:16]
	}
	return full
}
