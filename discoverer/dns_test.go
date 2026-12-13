// Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.

package discoverer

import (
	"context"
	"testing"

	aether "github.com/ORBTR/aether"
)

// Every address the DNS discoverer publishes names its transport by the name
// aether.Protocol writes, and the hostname at 443 carries the WebSocket path and
// the TLS bootstrap, the latter read back as ProtoTLS, so loom's directory and
// dialer read the records without a translation table.
func TestDNSNamesEveryAddressByItsAetherProtocol(t *testing.T) {
	addrs, err := NewDNS("localhost", 41641).Discover(context.Background())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	seen := map[aether.Protocol]bool{}
	for _, a := range addrs {
		p := aether.ParseProtocol(a.Proto)
		if p == aether.ProtoUnknown || p.String() != a.Proto {
			t.Errorf("address %s:%d names %q, not a name aether.Protocol writes", a.Host, a.Port, a.Proto)
		}
		seen[p] = true
	}
	if !seen[aether.ProtoTLS] || !seen[aether.ProtoWebSocket] {
		t.Errorf("hostname entries = %v, want the TLS bootstrap and the WebSocket path", seen)
	}
}
