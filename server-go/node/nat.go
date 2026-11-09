// NAT discovery: the client side of server/oneqnat.py's STUN classification (RFC 5389 Binding +
// RFC 5780 CHANGE-REQUEST), against a oneqrelay's STUN service (server-go/stun.go or the real
// oneqnat.StunServer — the wire format is identical either way). This is the STUN *client* only —
// a standalone measurement (wired to -natcheck in main.go, mirroring the project's existing
// natcheck tool in client/core and oneqnode.py's nat_check CLI), not yet integrated into the mesh's
// connection setup (no candidate gathering, no hole punching, no PUT .../nodes sending a measured
// `nat` field automatically) — see README.md's gap list for that next step.
package main

import (
	cryptorand "crypto/rand"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

const stunCookie uint32 = 0x2112A442

const (
	stunBindingRequest = 0x0001
	stunBindingSuccess = 0x0101
)

const (
	attrXorMapped = 0x0020
	attrChangeReq = 0x0003
)

const (
	changeIP   = 0x04
	changePort = 0x02
)

func isStun(data []byte) bool {
	return len(data) >= 20 && data[0] < 0x04 &&
		binary.BigEndian.Uint32(data[4:8]) == stunCookie &&
		int(binary.BigEndian.Uint16(data[2:4])) == len(data)-20
}

type stunAttr struct {
	t uint16
	v []byte
}

func stunBuild(mtype uint16, txid []byte, attrs []stunAttr) []byte {
	var body []byte
	for _, a := range attrs {
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint16(hdr[0:2], a.t)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(a.v)))
		body = append(body, hdr...)
		body = append(body, a.v...)
		if pad := (4 - len(a.v)%4) % 4; pad > 0 {
			body = append(body, make([]byte, pad)...)
		}
	}
	head := make([]byte, 8)
	binary.BigEndian.PutUint16(head[0:2], mtype)
	binary.BigEndian.PutUint16(head[2:4], uint16(len(body)))
	binary.BigEndian.PutUint32(head[4:8], stunCookie)
	out := append(head, txid...)
	return append(out, body...)
}

func stunParse(data []byte) (mtype uint16, txid []byte, attrs map[uint16][]byte, ok bool) {
	if !isStun(data) {
		return 0, nil, nil, false
	}
	mtype = binary.BigEndian.Uint16(data[0:2])
	txid = data[8:20]
	attrs = map[uint16][]byte{}
	i := 20
	for i+4 <= len(data) {
		t := binary.BigEndian.Uint16(data[i : i+2])
		ln := int(binary.BigEndian.Uint16(data[i+2 : i+4]))
		if i+4+ln > len(data) {
			return 0, nil, nil, false
		}
		if _, exists := attrs[t]; !exists {
			attrs[t] = data[i+4 : i+4+ln]
		}
		i += 4 + ln + (4-ln%4)%4
	}
	return mtype, txid, attrs, true
}

func xorAddress(ip net.IP, port int) []byte {
	v4 := ip.To4()
	out := make([]byte, 8)
	out[1] = 1
	binary.BigEndian.PutUint16(out[2:4], uint16(port)^uint16(stunCookie>>16))
	var cookieBytes [4]byte
	binary.BigEndian.PutUint32(cookieBytes[:], stunCookie)
	for i := 0; i < 4; i++ {
		out[4+i] = v4[i] ^ cookieBytes[i]
	}
	return out
}

func unxorAddress(v []byte) (net.IP, int, bool) {
	if len(v) != 8 || v[1] != 1 {
		return nil, 0, false
	}
	port := int(binary.BigEndian.Uint16(v[2:4])) ^ int(stunCookie>>16)
	var cookieBytes [4]byte
	binary.BigEndian.PutUint32(cookieBytes[:], stunCookie)
	ip := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		ip[i] = v[4+i] ^ cookieBytes[i]
	}
	return ip, port, true
}

func bindingRequest(change uint32) ([]byte, []byte) {
	txid := make([]byte, 12)
	if _, err := cryptorand.Read(txid); err != nil {
		panic(err) // crypto/rand failing is not something this prototype tries to recover from
	}
	var attrs []stunAttr
	if change != 0 {
		v := make([]byte, 4)
		binary.BigEndian.PutUint32(v, change)
		attrs = []stunAttr{{attrChangeReq, v}}
	}
	return stunBuild(stunBindingRequest, txid, attrs), txid
}

// mappedOf: the mapped address of a parsed Binding success response, or ok=false.
func mappedOf(mtype uint16, attrs map[uint16][]byte) (net.IP, int, bool) {
	if mtype != stunBindingSuccess {
		return nil, 0, false
	}
	v, present := attrs[attrXorMapped]
	if !present {
		return nil, 0, false
	}
	return unxorAddress(v)
}

// natAddr is the (ip, port) pair oneqnat.py passes around as a plain tuple.
type natAddr struct {
	IP   string
	Port int
}

func (a natAddr) String() string { return fmt.Sprintf("%s:%d", a.IP, a.Port) }

// --- NatProber: client side on the node's own UDP socket (oneqnat.NatProber). ---

type pendingTx struct {
	ch       chan natAddr
	serverIP string
}

type NatProber struct {
	send    func(data []byte, addr *net.UDPAddr) error
	timeout time.Duration
	tries   int

	mu      sync.Mutex
	pending map[string]*pendingTx // hex txid -> pending transaction
}

func NewNatProber(send func(data []byte, addr *net.UDPAddr) error) *NatProber {
	return &NatProber{send: send, timeout: 800 * time.Millisecond, tries: 3, pending: map[string]*pendingTx{}}
}

// Feed must be called for every datagram isStun recognizes; returns whether it consumed it.
func (p *NatProber) Feed(data []byte, from *net.UDPAddr) bool {
	mtype, txid, attrs, ok := stunParse(data)
	if !ok || mtype != stunBindingSuccess {
		return false
	}
	p.mu.Lock()
	ent, found := p.pending[string(txid)]
	p.mu.Unlock()
	if !found || from.IP.String() != ent.serverIP {
		return false
	}
	ip, port, ok := mappedOf(mtype, attrs)
	if !ok {
		return true
	}
	select {
	case ent.ch <- natAddr{ip.String(), port}:
	default:
	}
	return true
}

// Transact sends a Binding request to dst (retrying up to p.tries times, p.timeout apart) and
// returns the mapped address of the answer, from whatever source it actually came from, or nil
// after every retry times out — mirrors oneqnat.NatProber.transact.
func (p *NatProber) Transact(dst *net.UDPAddr, change uint32) *natAddr {
	req, txid := bindingRequest(change)
	ent := &pendingTx{ch: make(chan natAddr, 1), serverIP: dst.IP.String()}
	p.mu.Lock()
	p.pending[string(txid)] = ent
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.pending, string(txid))
		p.mu.Unlock()
	}()
	for i := 0; i < p.tries; i++ {
		if err := p.send(req, dst); err != nil {
			return nil
		}
		select {
		case a := <-ent.ch:
			return &a
		case <-time.After(p.timeout):
		}
	}
	return nil
}

// transact adapts Transact's (addr, change) shape used by ClassifyNAT to Transact's *net.UDPAddr one.
func (p *NatProber) transact(dst natAddr, change uint32) *natAddr {
	return p.Transact(&net.UDPAddr{IP: net.ParseIP(dst.IP), Port: dst.Port}, change)
}

// --- classification: mirrors oneqnat.classify/NatInfo. ---

type NatInfo struct {
	Type      string // one of: open, cone, port-restricted, symmetric, blocked, unknown
	Mapped    *natAddr
	Mapping   string // independent | dependent | unknown
	Filtering string // open | restricted | unknown
	Delta     *int   // a symmetric NAT's port-allocation step, if predictable
	CGNAT     bool
}

// PublicEndpoint mirrors oneqnat.NatInfo.public_endpoint: the address other nodes can try, or ""
// for a symmetric NAT (the port changes with the destination, so a learned mapping is useless) or
// anything else not known to be reusable.
func (i NatInfo) PublicEndpoint() string {
	if i.Mapped == nil {
		return ""
	}
	switch i.Type {
	case "open", "cone", "port-restricted":
		return i.Mapped.String()
	default:
		return ""
	}
}

// ClassifyNAT mirrors oneqnat.classify: three STUN transactions (to main, to alt, to main with
// CHANGE-REQUEST) tell apart open/cone/port-restricted/symmetric, same decision tree as the real
// Python node, verified in nat_test.go against the real oneqnat.classify.
func ClassifyNAT(prober *NatProber, main, alt natAddr, local *natAddr, third *natAddr) NatInfo {
	m1 := prober.transact(main, 0)
	if m1 == nil {
		return NatInfo{Type: "blocked"}
	}
	info := NatInfo{Mapped: m1, Mapping: "unknown", Filtering: "unknown"}
	m2 := prober.transact(alt, 0)
	if m2 != nil {
		if *m2 == *m1 {
			info.Mapping = "independent"
		} else {
			info.Mapping = "dependent"
		}
	}
	if info.Mapping != "dependent" {
		if prober.transact(main, changePort) != nil {
			info.Filtering = "open"
		} else {
			info.Filtering = "restricted"
		}
	} else if third != nil && m2 != nil && m1.IP == m2.IP {
		m3 := prober.transact(*third, 0)
		if m3 != nil && m3.IP == m1.IP {
			if d := PredictDelta([]int{m1.Port, m2.Port, m3.Port}); d != nil {
				info.Delta = d
				info.Mapped = m3
			}
		}
	}
	switch {
	case local != nil && *local == *m1:
		info.Type = "open"
	case info.Mapping == "dependent":
		info.Type = "symmetric"
	case info.Mapping == "unknown":
		info.Type = "unknown"
	case info.Filtering == "open":
		info.Type = "cone"
	default:
		info.Type = "port-restricted"
	}
	return info
}

const maxDelta = 64

// PredictDelta mirrors oneqnat.predict_delta.
func PredictDelta(ports []int) *int {
	if len(ports) < 3 {
		return nil
	}
	steps := make([]int, len(ports)-1)
	for i := range steps {
		steps[i] = ports[i+1] - ports[i]
	}
	allEqual := true
	for _, s := range steps {
		if s != steps[0] {
			allEqual = false
			break
		}
	}
	if allEqual {
		abs := steps[0]
		if abs < 0 {
			abs = -abs
		}
		if steps[0] != 0 && abs <= maxDelta {
			d := steps[0]
			return &d
		}
	}
	allSmallPositive := true
	for _, s := range steps {
		if s <= 0 || s > maxDelta {
			allSmallPositive = false
			break
		}
	}
	if allSmallPositive {
		d := steps[len(steps)-1]
		return &d
	}
	return nil
}

// PredictedPorts mirrors oneqnat.predicted_ports.
func PredictedPorts(basePort, delta int, count int) []int {
	var out []int
	for k := 1; k <= count; k++ {
		p := basePort + delta*k
		if p >= 1024 && p <= 65535 {
			out = append(out, p)
		}
	}
	return out
}

// cgnatNet mirrors oneqnat.CGNAT_NET: RFC 6598 shared address space.
var cgnatNet = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// DoubleNAT mirrors oneqnat.double_nat.
func DoubleNAT(mappedIP, routerIP string) bool {
	m := net.ParseIP(mappedIP)
	r := net.ParseIP(routerIP)
	if m != nil && cgnatNet.Contains(m) {
		return true
	}
	return r != nil && !r.IsUnspecified() && !r.Equal(m)
}

// CanPunch mirrors oneqnat.can_punch.
func CanPunch(a, b string, aPred, bPred, aCGNAT, bCGNAT bool) bool {
	hard := func(t string) bool { return t == "symmetric" }
	tough := func(t string) bool { return t == "symmetric" || t == "port-restricted" }
	ok := !((hard(a) && tough(b)) || (hard(b) && tough(a)))
	if !ok {
		switch {
		case a == "symmetric" && b == "symmetric":
			ok = aPred && bPred
		case a == "symmetric":
			ok = aPred
		default:
			ok = bPred
		}
	}
	if ok && (aCGNAT || bCGNAT) {
		switch {
		case aCGNAT && !bCGNAT:
			ok = b == "open"
		case bCGNAT && !aCGNAT:
			ok = a == "open"
		default:
			ok = false
		}
	}
	return ok
}

// classifyOwnNAT drives ClassifyNAT over conn, which the caller keeps owning afterward (for the
// mesh's direct data path, mesh.go) — a short-lived reader goroutine handles the classification
// exchange and is fully stopped (confirmed via readerDone) before this returns, so there's no
// race with whatever the caller reads from conn next.
func classifyOwnNAT(conn *net.UDPConn, relayHost string, stun *relayStunInfo) (NatInfo, error) {
	ips, err := net.LookupIP(relayHost)
	if err != nil || len(ips) == 0 {
		return NatInfo{}, fmt.Errorf("resolve %s: %w", relayHost, err)
	}
	ip := ips[0].String()

	probe, err := net.Dial("udp4", net.JoinHostPort(ip, "9"))
	if err != nil {
		return NatInfo{}, fmt.Errorf("determine local address: %w", err)
	}
	localIP := probe.LocalAddr().(*net.UDPAddr).IP.String()
	localPort := conn.LocalAddr().(*net.UDPAddr).Port
	probe.Close()

	prober := NewNatProber(func(data []byte, addr *net.UDPAddr) error {
		_, err := conn.WriteToUDP(data, addr)
		return err
	})
	stopReading := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		buf := make([]byte, 512)
		for {
			select {
			case <-stopReading:
				return
			default:
			}
			conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				continue // timeout (expected) or a transient error; loop back and check stopReading
			}
			if isStun(buf[:n]) {
				prober.Feed(buf[:n], from)
			}
		}
	}()

	main := natAddr{ip, stun.Port}
	alt := natAddr{ip, stun.AltPort}
	local := natAddr{localIP, localPort}
	third := natAddr{ip, stun.ChangePort}
	info := ClassifyNAT(prober, main, alt, &local, &third)

	close(stopReading)
	<-readerDone
	conn.SetReadDeadline(time.Time{}) // clear before handing the socket to the next (long-running) reader
	return info, nil
}

// runNatCheck mirrors oneqnode.py's nat_check CLI / the Rust client's natcheck example: measure
// the NAT in front of this machine against a relay's STUN service, print the result, and exit —
// no identity, no community, nothing joined.
func runNatCheck(hostport string, altPort, changePortFlag int) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		log.Fatalf("-natcheck must be host:port: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		log.Fatalf("-natcheck: bad port: %v", err)
	}
	if altPort == 0 {
		altPort = port + 1
	}
	if changePortFlag == 0 {
		changePortFlag = port + 2
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		log.Fatalf("resolve %s: %v", host, err)
	}
	ip := ips[0].String()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		log.Fatalf("UDP listen: %v", err)
	}
	defer conn.Close()
	boundPort := conn.LocalAddr().(*net.UDPAddr).Port

	// learn the local IP that would be used to reach the server, the same trick oneqnode.py's
	// nat_check uses: UDP "connect" never sends a packet, it just picks the outbound route/address.
	probe, err := net.Dial("udp4", net.JoinHostPort(ip, "9"))
	if err != nil {
		log.Fatalf("determine local address: %v", err)
	}
	localIP := probe.LocalAddr().(*net.UDPAddr).IP.String()
	probe.Close()

	prober := NewNatProber(func(data []byte, addr *net.UDPAddr) error {
		_, err := conn.WriteToUDP(data, addr)
		return err
	})
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if isStun(buf[:n]) {
				prober.Feed(buf[:n], from)
			}
		}
	}()

	main := natAddr{ip, port}
	alt := natAddr{ip, altPort}
	local := natAddr{localIP, boundPort}
	third := natAddr{ip, changePortFlag}
	info := ClassifyNAT(prober, main, alt, &local, &third)

	fmt.Printf("NAT type:      %s\n", info.Type)
	fmt.Printf("local address: %s\n", local)
	if info.Mapped != nil {
		fmt.Printf("public UDP:    %s\n", info.Mapped)
	} else {
		fmt.Println("public UDP:    -")
	}
	fmt.Printf("mapping:       %s (the same public port for every destination = independent)\n", info.Mapping)
	fmt.Printf("filtering:     %s (open = unsolicited packets from a known IP get through)\n", info.Filtering)
	if info.Delta != nil {
		fmt.Printf("port step:     %d (symmetric NAT's mappings are this far apart; the next one is predictable)\n", *info.Delta)
	}
}
