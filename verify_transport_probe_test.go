// Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.

package reach

import "testing"

// probeTarget reads the address's transport by its aether name: a Noise
// address is dialled over udp and a TCP one over tcp, and a spelling no
// protocol writes ("udp" among them) is not a target.
func TestProbeTargetReadsTheAetherNames(t *testing.T) {
	for _, c := range []struct {
		proto, network string
		ok             bool
	}{
		{"noise", "udp", true},
		{"tcp", "tcp", true},
		{"udp", "", false},
		{"ws", "", false},
		{"tls", "", false},
	} {
		network, addr, ok := probeTarget(Address{Proto: c.proto, Host: "203.0.113.5", Port: 80})
		if ok != c.ok || network != c.network || (ok && addr != "203.0.113.5:80") {
			t.Errorf("probeTarget(%q) = %q, %q, %v; want %q, %v", c.proto, network, addr, ok, c.network, c.ok)
		}
	}
}
