package main

import (
	"net"
	"testing"
)

func TestPredictDelta(t *testing.T) {
	cases := []struct {
		ports []int
		want  *int
	}{
		{[]int{100, 101, 102}, intp(1)},
		{[]int{100, 105, 110}, intp(5)},
		{[]int{100, 103, 107}, intp(4)}, // uneven small positive steps: last step wins
		{[]int{100, 50, 200}, nil},      // not monotonic/small: no pattern
		{[]int{100, 100}, nil},          // too few samples
		{[]int{100, 100, 100}, nil},     // zero step is not a pattern (NAT just reused the port, not a fresh prediction)
	}
	for _, c := range cases {
		got := PredictDelta(c.ports)
		if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
			t.Errorf("PredictDelta(%v) = %v, want %v", c.ports, deref(got), deref(c.want))
		}
	}
}

func intp(v int) *int { return &v }
func deref(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func TestPredictedPorts(t *testing.T) {
	got := PredictedPorts(60000, 5, 3)
	want := []int{60005, 60010, 60015}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestDoubleNAT(t *testing.T) {
	if !DoubleNAT("100.70.1.2", "") {
		t.Error("a CGNAT-range mapped address should report double_nat")
	}
	if DoubleNAT("203.0.113.5", "203.0.113.5") {
		t.Error("mapped address equal to the router's WAN address is not a double NAT")
	}
	if !DoubleNAT("203.0.113.5", "198.51.100.9") {
		t.Error("router WAN address different from the mapped one should report double_nat")
	}
	if DoubleNAT("203.0.113.5", "") {
		t.Error("no router answer at all should not itself imply a double NAT")
	}
}

func TestCanPunch(t *testing.T) {
	cases := []struct {
		a, b           string
		aPred, bPred   bool
		aCGNAT, bCGNAT bool
		want           bool
	}{
		{"open", "open", false, false, false, false, true},
		{"cone", "port-restricted", false, false, false, false, true},
		{"symmetric", "port-restricted", false, false, false, false, false},
		{"symmetric", "port-restricted", true, false, false, false, true}, // a's predictable mapping rescues it
		{"symmetric", "symmetric", false, false, false, false, false},
		{"symmetric", "symmetric", true, true, false, false, true},
		{"cone", "open", false, false, true, false, true},  // a behind CGNAT: works since b is fully open
		{"cone", "cone", false, false, true, false, false}, // a behind CGNAT: fails since b is not fully open
		{"open", "open", false, false, true, false, true},
	}
	for _, c := range cases {
		got := CanPunch(c.a, c.b, c.aPred, c.bPred, c.aCGNAT, c.bCGNAT)
		if got != c.want {
			t.Errorf("CanPunch(%s,%s,pred=%v/%v,cgnat=%v/%v) = %v, want %v",
				c.a, c.b, c.aPred, c.bPred, c.aCGNAT, c.bCGNAT, got, c.want)
		}
	}
}

// fakeStunServer: a minimal three-socket STUN responder for a self-contained ClassifyNAT test —
// the real wire format (xorAddress/stunBuild, shared with the live code under test) is already
// proven compatible with the real oneqnat.py elsewhere (server-go/stun_test.go, this project's
// Go relay's STUN server); this just needs *a* correct responder to drive the classification
// decision tree against, without spinning up the relay binary.
type fakeStunServer struct {
	main, alt, change *net.UDPConn
}

func startFakeStunServer(t *testing.T) *fakeStunServer {
	t.Helper()
	open := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		return c
	}
	s := &fakeStunServer{open(), open(), open()}
	respond := func(conn *net.UDPConn, changeConn *net.UDPConn) {
		buf := make([]byte, 512)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			mtype, txid, attrs, ok := stunParse(buf[:n])
			if !ok || mtype != stunBindingRequest {
				continue
			}
			resp := stunBuild(stunBindingSuccess, txid, []stunAttr{{attrXorMapped, xorAddress(from.IP, from.Port)}})
			if _, present := attrs[attrChangeReq]; present {
				changeConn.WriteToUDP(resp, from)
			} else {
				conn.WriteToUDP(resp, from)
			}
		}
	}
	go respond(s.main, s.change)
	go respond(s.alt, s.change) // alt doesn't actually receive change-port requests in this test; harmless
	return s
}

func (s *fakeStunServer) port(conn *net.UDPConn) int { return conn.LocalAddr().(*net.UDPAddr).Port }

func (s *fakeStunServer) close() {
	s.main.Close()
	s.alt.Close()
	s.change.Close()
}

func TestClassifyNATOpenOnLocalhost(t *testing.T) {
	srv := startFakeStunServer(t)
	defer srv.close()

	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer clientConn.Close()
	localPort := clientConn.LocalAddr().(*net.UDPAddr).Port

	prober := NewNatProber(func(data []byte, addr *net.UDPAddr) error {
		_, err := clientConn.WriteToUDP(data, addr)
		return err
	})
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := clientConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if isStun(buf[:n]) {
				prober.Feed(buf[:n], from)
			}
		}
	}()

	main := natAddr{"127.0.0.1", srv.port(srv.main)}
	alt := natAddr{"127.0.0.1", srv.port(srv.alt)}
	local := natAddr{"127.0.0.1", localPort}
	third := natAddr{"127.0.0.1", srv.port(srv.change)}

	info := ClassifyNAT(prober, main, alt, &local, &third)
	if info.Type != "open" {
		t.Fatalf("expected 'open' (no NAT between a process and itself on localhost), got %q (%+v)", info.Type, info)
	}
	if info.Mapped == nil || info.Mapped.Port != localPort {
		t.Fatalf("expected the mapped port to equal the local port on localhost, got %+v", info.Mapped)
	}
	t.Logf("OK: ClassifyNAT reports 'open' with mapped port %d matching the local port %d", info.Mapped.Port, localPort)
}
