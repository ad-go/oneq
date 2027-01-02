package main

import (
	"net"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestTOTPStepIsSingleUse(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(filepath.Join(dir, "db"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, c := range []struct {
		user string
		step int64
		want bool
	}{{"a", 100, true}, {"a", 100, false}, {"a", 99, false}, {"b", 100, true}, {"a", 101, true}} {
		got, err := s.useTOTPStep("c", c.user, c.step)
		if err != nil || got != c.want {
			t.Fatalf("%s step %d: got %v %v, want %v", c.user, c.step, got, err, c.want)
		}
	}
}

func TestClientIPBehindLocalProxy(t *testing.T) {
	for _, c := range []struct{ remote, forwarded, want string }{
		{"127.0.0.1:5000", "198.51.100.1, 203.0.113.7", "203.0.113.7"},
		{"127.0.0.1:5000", "", "127.0.0.1"},
		{"203.0.113.9:5000", "198.51.100.1", "203.0.113.9"},
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = c.remote
		if c.forwarded != "" {
			req.Header.Set("X-Forwarded-For", c.forwarded)
		}
		if got := clientIP(req); got != c.want {
			t.Errorf("%s %q: got %s, want %s", c.remote, c.forwarded, got, c.want)
		}
	}
}

func TestNatTestTargetIsTheCaller(t *testing.T) {
	for _, c := range []struct {
		endpoint, caller string
		ok               bool
	}{
		{"203.0.113.7:4000", "203.0.113.7", true},
		{"[2001:db8::1]:4000", "2001:db8::1", true},
		{"203.0.113.8:4000", "203.0.113.7", false},
		{"127.0.0.1:4000", "127.0.0.1", false},
		{"203.0.113.7:0", "203.0.113.7", false},
		{"example.org:4000", "203.0.113.7", false},
	} {
		if _, ok := natTestTarget(c.endpoint, c.caller); ok != c.ok {
			t.Errorf("%s from %s: %v", c.endpoint, c.caller, ok)
		}
	}
}

func TestUsedStepAndNatDetailsReplicate(t *testing.T) {
	a := newReplRelay(t, "a", nil)
	b := newReplRelay(t, "b", nil)
	sync := link(t, b, a)
	_, err := a.s.useTOTPStep("c", "u", 100)
	must(t, err)
	must(t, a.s.setNodeNat("c", "aa", natReport{Type: "symmetric", Mapped: "203.0.113.7:4000", Delta: 2, CGNAT: true, Via: "nonsense"}))
	sync()
	if fresh, err := b.s.useTOTPStep("c", "u", 100); err != nil || fresh {
		t.Fatalf("a code used on one relay was accepted on another: %v %v", fresh, err)
	}
	n, err := b.s.nodeNats("c")
	must(t, err)
	if got := n["aa"]; got.Mapped != "203.0.113.7:4000" || got.Delta != 2 || !got.CGNAT || got.Via != "" {
		t.Fatalf("NAT details: %+v", got)
	}
}

// stunProbe against a responder that answers like a node does: the same transaction id, type 0x0101.
func TestStunProbe(t *testing.T) {
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	defer sock.Close()
	go func() {
		buf := make([]byte, 100)
		n, from, err := sock.ReadFromUDP(buf)
		if err != nil || n < 20 {
			return
		}
		buf[0] = 0x01
		sock.WriteToUDP(buf[:20], from)
	}()
	if !stunProbe(sock.LocalAddr().(*net.UDPAddr).AddrPort()) {
		t.Fatal("the answer was not seen")
	}
}
