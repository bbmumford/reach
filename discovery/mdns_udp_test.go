// Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.

//go:build !js

package discovery

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

const testService = "_reachtest._tcp.local."

// loopbackTransport is a transport whose adverts listen on a loopback port rather
// than the mDNS group, so the tests run where multicast is not routed.
func loopbackTransport(t *testing.T, instance string) *UDPMDNSTransport {
	t.Helper()
	tr := NewUDPMDNSTransport(instance)
	tr.listen = func() (*net.UDPConn, error) {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	}
	tr.window = 300 * time.Millisecond
	t.Cleanup(tr.Stop)
	return tr
}

// browserOf is a transport that sends its queries to responder's socket.
func browserOf(t *testing.T, responder *UDPMDNSTransport) *UDPMDNSTransport {
	t.Helper()
	q := NewUDPMDNSTransport("querier")
	responder.mu.Lock()
	q.group = responder.conn.LocalAddr().(*net.UDPAddr)
	responder.mu.Unlock()
	q.window = 300 * time.Millisecond
	return q
}

// An advert answers a query for its own service type with its port and TXT strings,
// and nothing else: not another service's query, not a response.
func TestAnAdvertAnswersOnlyAQueryForItsService(t *testing.T) {
	tr := loopbackTransport(t, "node-a")
	if err := tr.Advertise(testService, 7000, []string{"node_id=a", "sig=00", "addr=10.0.0.1:7000"}); err != nil {
		t.Fatal(err)
	}
	reply := tr.answer(buildMDNSQuery(testService))
	if reply == nil {
		t.Fatal("no answer to a query for the advertised service")
	}
	res, ok := parseMDNSAnswer(reply, testService)
	if !ok || res.Port != 7000 || res.TXTRecords["node_id"] != "a" || res.TXTRecords["sig"] != "00" || res.TXTRecords["addr"] != "10.0.0.1:7000" {
		t.Fatalf("answer read back as %+v (ok %v)", res, ok)
	}
	if got := tr.answer(buildMDNSQuery("_other._tcp.local.")); got != nil {
		t.Fatal("answered a query for another service")
	}
	if got := tr.answer(reply); got != nil {
		t.Fatal("answered a response as if it were a query")
	}
	if _, ok := parseMDNSAnswer(reply, "_other._tcp.local."); ok {
		t.Fatal("an answer for one service read as an answer for another")
	}
}

// Browse returns the answer from the address it came from; a stopped advert no
// longer answers.
func TestBrowseReturnsTheAnswerFromItsSender(t *testing.T) {
	responder := loopbackTransport(t, "node-b")
	if err := responder.Advertise(testService, 7100, []string{"node_id=b"}); err != nil {
		t.Fatal(err)
	}
	q := browserOf(t, responder)
	got, err := q.Browse(context.Background(), testService)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Host != "127.0.0.1" || got[0].Port != 7100 || got[0].TXTRecords["node_id"] != "b" {
		t.Fatalf("Browse = %+v, want one answer from 127.0.0.1 with port 7100 and node_id b", got)
	}
	if other, err := q.Browse(context.Background(), "_other._tcp.local."); err != nil || len(other) != 0 {
		t.Fatalf("Browse of another service = %+v, %v; want none", other, err)
	}
	responder.Stop()
	if after, _ := q.Browse(context.Background(), testService); len(after) != 0 {
		t.Fatalf("Browse after Stop = %+v, want none", after)
	}
}

// A TXT string that one DNS character-string cannot hold is refused before any
// socket opens.
func TestAnOversizedTXTStringIsRefused(t *testing.T) {
	tr := loopbackTransport(t, "node-c")
	err := tr.Advertise(testService, 7200, []string{"addr=" + strings.Repeat("x", 251)})
	if !errors.Is(err, ErrMDNSTXTTooLong) {
		t.Fatalf("Advertise of a 256-byte TXT string = %v, want ErrMDNSTXTTooLong", err)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.conn != nil {
		t.Fatal("a refused advert opened the socket")
	}
}

// A signed announcement travels over the UDP transport under the discoverer's own
// service type and is verified at the other end.
func TestASignedAnnouncementCrossesTheUDPTransport(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const svc = "_reachmesh._tcp.local."
	responder := loopbackTransport(t, "node-d")
	announcer := NewMDNSDiscoverer("node-d", []string{"10.0.0.4:7300"}, 7300, priv, nil,
		WithMDNSTransport(responder), WithMDNSServiceType(svc))
	if err := announcer.Announce("node-d", 7300); err != nil {
		t.Fatal(err)
	}
	lookup := func(id string) ed25519.PublicKey {
		if id == "node-d" {
			return pub
		}
		return nil
	}
	browser := NewMDNSDiscoverer("node-e", nil, 7400, nil, lookup,
		WithMDNSTransport(browserOf(t, responder)), WithMDNSServiceType(svc))
	browser.queryPeers(context.Background())
	peers, _ := browser.Discover(context.Background())
	found := false
	for _, p := range peers {
		if p.NodeID == "node-d" && p.Host == "10.0.0.4" && p.Port == 7300 {
			found = true
		}
	}
	if !found {
		t.Fatalf("discovered %+v; want node-d's signed address 10.0.0.4:7300", peers)
	}

	plain := NewMDNSDiscoverer("node-f", nil, 7500, nil, lookup, WithMDNSTransport(browserOf(t, responder)))
	plain.queryPeers(context.Background())
	if others, _ := plain.Discover(context.Background()); len(others) != 0 {
		t.Fatalf("a discoverer of the default service type found %+v", others)
	}
}
