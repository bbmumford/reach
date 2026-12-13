// Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.

package discoverer

import (
	"context"
	"net"
	"testing"
	"time"

	aether "github.com/ORBTR/aether"
	"github.com/pion/stun/v3"
)

// stunResponder answers every binding request on a loopback UDP socket with a
// success carrying mapped as its XOR-MAPPED-ADDRESS, and returns the socket's
// "host:port".
func stunResponder(t *testing.T, mapped *net.UDPAddr) string {
	t.Helper()
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
			if req.Decode() != nil {
				continue
			}
			resp := stun.MustBuild(stun.NewTransactionIDSetter(req.TransactionID), stun.BindingSuccess,
				&stun.XORMappedAddress{IP: mapped.IP, Port: mapped.Port})
			_, _ = srv.WriteToUDP(resp.Raw, from)
		}
	}()
	return srv.LocalAddr().String()
}

// discoverWith runs Discover against one responder per mapped address and
// returns the published address's confidence and the classification.
func discoverWith(t *testing.T, mapped ...*net.UDPAddr) (int, aether.NATBehaviour) {
	t.Helper()
	var servers []string
	for _, m := range mapped {
		servers = append(servers, stunResponder(t, m))
	}
	s := NewSTUN(STUNConfig{ServerAddrs: servers, Timeout: 2 * time.Second})
	addrs, err := s.Discover(context.Background())
	if err != nil || len(addrs) != 1 {
		t.Fatalf("Discover: %v, %d addresses; want one", err, len(addrs))
	}
	return int(addrs[0].Confidence), s.LastNATBehaviour()
}

// TestSTUNDiscoverClassifiesTheMapping: two servers' answers classify the
// RFC 5780 mapping (aether.MappingFromBindings) and filtering stays unknown; a
// destination-dependent mapping publishes the reflexive address at low
// confidence, an endpoint-independent one at 50.
func TestSTUNDiscoverClassifiesTheMapping(t *testing.T) {
	a := &net.UDPAddr{IP: net.ParseIP("198.51.100.7"), Port: 4444}
	cases := []struct {
		name    string
		second  *net.UDPAddr
		mapping aether.MappingBehaviour
		conf    int
	}{
		{"same address", &net.UDPAddr{IP: a.IP, Port: 4444}, aether.MappingEndpointIndependent, 50},
		{"same IP, another port", &net.UDPAddr{IP: a.IP, Port: 5555}, aether.MappingAddressDependent, 15},
		{"another IP", &net.UDPAddr{IP: net.ParseIP("198.51.100.8"), Port: 4444}, aether.MappingAddressPortDependent, 15},
	}
	for _, c := range cases {
		conf, b := discoverWith(t, a, c.second)
		if b != (aether.NATBehaviour{Mapping: c.mapping}) {
			t.Errorf("%s: LastNATBehaviour = %s; want mapping %s and unknown filtering", c.name, b, c.mapping)
		}
		if conf != c.conf {
			t.Errorf("%s: confidence %d; want %d", c.name, conf, c.conf)
		}
	}
}

// TestSTUNDiscoverOneAnswerLeavesTheMappingUnknown: one server's answer cannot
// classify the mapping.
func TestSTUNDiscoverOneAnswerLeavesTheMappingUnknown(t *testing.T) {
	_, b := discoverWith(t, &net.UDPAddr{IP: net.ParseIP("198.51.100.7"), Port: 4444})
	if b != (aether.NATBehaviour{}) {
		t.Fatalf("LastNATBehaviour = %s; want both axes unknown", b)
	}
}
