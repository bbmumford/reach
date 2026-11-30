// Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.

//go:build !js

package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	// mdnsTTL is the TTL, in seconds, of the records an advert answers with.
	mdnsTTL = 120
	// mdnsMaxPacket bounds one received packet.
	mdnsMaxPacket = 4096
	// mdnsBrowseWindow is how long Browse collects answers when its context has no
	// earlier deadline.
	mdnsBrowseWindow = 2 * time.Second

	dnsTypeTXT = 16
	dnsTypeSRV = 33
	dnsClassIN = 1
)

// ErrMDNSTXTTooLong is Advertise's refusal of a TXT string longer than the 255
// bytes one DNS character-string holds.
var ErrMDNSTXTTooLong = errors.New("mdns: TXT string longer than 255 bytes")

// UDPMDNSTransport is an MDNSTransport over the IPv4 mDNS multicast group
// (224.0.0.251:5353), the socket MDNSDiscoverer's signed announcements travel on.
//
// Advertise joins the group and answers each query for its service type, unicast
// to the querier, with an SRV record (the advertised port, a target named after the
// instance) and a TXT record holding the given key=value strings, both owned by the
// service type's name. Browse sends one SRV query for a service type from an
// ephemeral port and returns the answers that reach it before its context ends or
// its window passes. A result's Host is the address the answer came from, so
// MDNSDiscoverer's unsigned dial hint is what the network showed rather than a name
// the announcer chose.
type UDPMDNSTransport struct {
	instance string
	// group is where Browse sends its query; listen opens Advertise's socket on it.
	group  *net.UDPAddr
	listen func() (*net.UDPConn, error)
	window time.Duration

	mu      sync.Mutex
	service string
	advert  []byte // the answer to a query for service; nil before Advertise and after Stop
	conn    *net.UDPConn
	served  chan struct{} // closed when the answering goroutine on conn has returned
}

// NewUDPMDNSTransport returns a transport whose adverts name instance (a node ID)
// as their SRV target.
func NewUDPMDNSTransport(instance string) *UDPMDNSTransport {
	group := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	return &UDPMDNSTransport{
		instance: instance,
		group:    group,
		listen: func() (*net.UDPConn, error) {
			conn, err := net.ListenMulticastUDP("udp4", nil, group)
			if err == nil {
				return conn, nil
			}
			// A host whose interfaces refuse the group join still answers the
			// queries that reach port 5353.
			plain, err2 := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: group.Port})
			if err2 != nil {
				return nil, fmt.Errorf("mdns: listen on the group: %w (port 5353: %w)", err, err2)
			}
			return plain, nil
		},
		window: mdnsBrowseWindow,
	}
}

// Advertise answers every later query for serviceType with port and txtRecords,
// replacing what an earlier Advertise answered with. The first call opens the
// socket; each string of txtRecords must fit one DNS character-string.
func (t *UDPMDNSTransport) Advertise(serviceType string, port int, txtRecords []string) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("mdns: port %d out of range", port)
	}
	for _, r := range txtRecords {
		if len(r) > 255 {
			return fmt.Errorf("%w: %d bytes", ErrMDNSTXTTooLong, len(r))
		}
	}
	answer := buildMDNSAnswer(serviceType, t.instance, uint16(port), txtRecords)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn == nil {
		conn, err := t.listen()
		if err != nil {
			return err
		}
		t.conn, t.served = conn, make(chan struct{})
		go t.serve(conn, t.served)
	}
	t.service, t.advert = serviceType, answer
	return nil
}

// serve answers queries on conn until Stop closes it.
func (t *UDPMDNSTransport) serve(conn *net.UDPConn, served chan struct{}) {
	defer close(served)
	buf := make([]byte, mdnsMaxPacket)
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if reply := t.answer(buf[:n]); reply != nil {
			_, _ = conn.WriteToUDP(reply, from)
		}
	}
}

// answer is the reply to pkt: the advert when pkt is a query for the advertised
// service type, nil otherwise.
func (t *UDPMDNSTransport) answer(pkt []byte) []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.advert == nil || !isMDNSQueryFor(pkt, t.service) {
		return nil
	}
	return t.advert
}

// Browse queries for serviceType and returns each distinct answer.
func (t *UDPMDNSTransport) Browse(ctx context.Context, serviceType string) ([]MDNSBrowseResult, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("mdns: browse socket: %w", err)
	}
	// The answers are read in full before Browse returns, so the socket's close
	// changes nothing the call returns.
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(t.window)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	if _, err := conn.WriteToUDP(buildMDNSQuery(serviceType), t.group); err != nil {
		return nil, fmt.Errorf("mdns: send query: %w", err)
	}
	var out []MDNSBrowseResult
	seen := make(map[string]bool)
	buf := make([]byte, mdnsMaxPacket)
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			return out, err
		}
		res, ok := parseMDNSAnswer(buf[:n], serviceType)
		if !ok {
			continue
		}
		res.Host = from.IP.String()
		key := fmt.Sprintf("%s|%d|%v", res.Host, res.Port, res.TXTRecords)
		if !seen[key] {
			seen[key] = true
			out = append(out, res)
		}
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	return out, nil
}

// Stop withdraws the advert, closes the socket and waits for its answering
// goroutine to return.
func (t *UDPMDNSTransport) Stop() {
	t.mu.Lock()
	conn, served := t.conn, t.served
	t.conn, t.served, t.advert = nil, nil, nil
	t.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
		<-served
	}
}

// buildMDNSQuery is a query for the SRV record of serviceType.
func buildMDNSQuery(serviceType string) []byte {
	pkt := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(pkt[4:6], 1) // QDCOUNT
	pkt = append(pkt, encodeDNSName(serviceType)...)
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(pkt, dnsTypeSRV), dnsClassIN)
}

// buildMDNSAnswer is an authoritative response holding serviceType's SRV record
// (port, target <instance>.local.) and TXT record (txt, each string at most 255
// bytes, as Advertise checks).
func buildMDNSAnswer(serviceType, instance string, port uint16, txt []string) []byte {
	pkt := make([]byte, 12, 256)
	binary.BigEndian.PutUint16(pkt[2:4], 0x8400) // QR=1, AA=1
	binary.BigEndian.PutUint16(pkt[6:8], 2)      // ANCOUNT: SRV and TXT
	name := encodeDNSName(serviceType)

	srv := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, 0), 0) // priority, weight
	srv = binary.BigEndian.AppendUint16(srv, port)
	srv = append(srv, encodeDNSName(instance+".local.")...)
	pkt = appendRecord(pkt, name, dnsTypeSRV, srv)

	var rdata []byte
	for _, s := range txt {
		rdata = append(append(rdata, byte(len(s))), s...)
	}
	return appendRecord(pkt, name, dnsTypeTXT, rdata)
}

func appendRecord(pkt, name []byte, rtype uint16, rdata []byte) []byte {
	pkt = append(pkt, name...)
	pkt = binary.BigEndian.AppendUint16(pkt, rtype)
	pkt = binary.BigEndian.AppendUint16(pkt, dnsClassIN)
	pkt = binary.BigEndian.AppendUint32(pkt, mdnsTTL)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(rdata)))
	return append(pkt, rdata...)
}

// isMDNSQueryFor reports whether pkt is a query whose first question names
// serviceType.
func isMDNSQueryFor(pkt []byte, serviceType string) bool {
	if len(pkt) < 12 || binary.BigEndian.Uint16(pkt[2:4])&0x8000 != 0 || binary.BigEndian.Uint16(pkt[4:6]) == 0 {
		return false
	}
	name, _, ok := decodeDNSName(pkt, 12)
	return ok && strings.EqualFold(name, canonicalDNSName(serviceType))
}

// parseMDNSAnswer reads the SRV port and TXT key=value strings that a response
// holds for serviceType's name; ok is false when pkt is not a response or holds no
// SRV record for that name. Host is left for the caller, which knows the sender.
func parseMDNSAnswer(pkt []byte, serviceType string) (MDNSBrowseResult, bool) {
	if len(pkt) < 12 || binary.BigEndian.Uint16(pkt[2:4])&0x8000 == 0 {
		return MDNSBrowseResult{}, false
	}
	want := canonicalDNSName(serviceType)
	off := 12
	for i := 0; i < int(binary.BigEndian.Uint16(pkt[4:6])); i++ {
		_, next, ok := decodeDNSName(pkt, off)
		if !ok || next+4 > len(pkt) {
			return MDNSBrowseResult{}, false
		}
		off = next + 4
	}
	res := MDNSBrowseResult{TXTRecords: make(map[string]string)}
	found := false
	for i := 0; i < int(binary.BigEndian.Uint16(pkt[6:8])); i++ {
		name, next, ok := decodeDNSName(pkt, off)
		if !ok || next+10 > len(pkt) {
			break
		}
		rtype := binary.BigEndian.Uint16(pkt[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		start := next + 10
		if start+rdlen > len(pkt) {
			break
		}
		rdata := pkt[start : start+rdlen]
		off = start + rdlen
		if !strings.EqualFold(name, want) {
			continue
		}
		switch rtype {
		case dnsTypeSRV:
			if len(rdata) >= 6 {
				res.Port = int(binary.BigEndian.Uint16(rdata[4:6]))
				found = true
			}
		case dnsTypeTXT:
			for j := 0; j < len(rdata); {
				l := int(rdata[j])
				j++
				if j+l > len(rdata) {
					break
				}
				if k, v, ok := strings.Cut(string(rdata[j:j+l]), "="); ok {
					res.TXTRecords[k] = v
				}
				j += l
			}
		}
	}
	return res, found
}

// canonicalDNSName is name with one trailing dot, as decodeDNSName returns names.
func canonicalDNSName(name string) string {
	return strings.TrimSuffix(name, ".") + "."
}

// encodeDNSName is name's wire form. A label longer than 63 bytes is cut to 63:
// only an SRV target (a node ID) can be that long, and Browse reports an answer's
// sender, not its target.
func encodeDNSName(name string) []byte {
	var out []byte
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) > 63 {
			label = label[:63]
		}
		out = append(append(out, byte(len(label))), label...)
	}
	return append(out, 0)
}

// decodeDNSName reads the name at off, following compression pointers (at most
// 10, so a pointer loop ends), and returns it with a trailing dot and the offset
// just past it in pkt; ok is false for a name that runs off the packet.
func decodeDNSName(pkt []byte, off int) (name string, next int, ok bool) {
	var labels []string
	next = -1
	for jumps := 0; ; {
		if off >= len(pkt) {
			return "", 0, false
		}
		l := int(pkt[off])
		switch {
		case l == 0:
			if next < 0 {
				next = off + 1
			}
			return strings.Join(labels, ".") + ".", next, true
		case l&0xC0 == 0xC0:
			if off+1 >= len(pkt) || jumps == 10 {
				return "", 0, false
			}
			if next < 0 {
				next = off + 2
			}
			off = int(binary.BigEndian.Uint16(pkt[off:off+2]) & 0x3FFF)
			jumps++
		default:
			if off+1+l > len(pkt) {
				return "", 0, false
			}
			labels = append(labels, string(pkt[off+1:off+1+l]))
			off += 1 + l
		}
	}
}
