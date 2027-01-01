// STUN (RFC 5389 Binding + RFC 5780 CHANGE-REQUEST "change port"), wire-compatible with
// server/oneqnat.py's StunServer — same magic cookie, same XOR-MAPPED-ADDRESS encoding, same
// three-socket (main/alt/change) + change-port reply behavior, so an oneq node's existing NAT
// classification logic (three transactions: to port, to alt_port, to port with CHANGE-REQUEST)
// works unchanged against this server. See stun_test.go for a cross-language wire check.
// Scope: the server side only (answering Binding Requests) — not the relay's own probe() (an
// oneqrelay acting as STUN client toward a node) or client-side classification (that lives in the
// oneq node, unaffected by which language the relay is written in).
package main

import (
	"encoding/binary"
	"net"
)

const stunCookie uint32 = 0x2112A442

const (
	stunBindingRequest = 0x0001
	stunBindingSuccess = 0x0101
)

const (
	attrXorMapped    = 0x0020
	attrChangeReq    = 0x0003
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

// stunParse -> (type, txid, attrs map) or ok=false for anything not a well-formed STUN message.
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

// xorAddress mirrors oneqnat.xor_address: family 1 (IPv4) encoding, port/address XORed with the
// magic cookie (IPv6 is in the original too, via the 128-bit cookie+txid mask; omitted here since
// the oneq mesh's STUN use is IPv4 UDP — the format extends the same way if ever needed).
func xorAddress(ip net.IP, port int) []byte {
	v4 := ip.To4()
	out := make([]byte, 8)
	out[1] = 1 // family IPv4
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

func stunBindingResponse(txid []byte, ip net.IP, port int) []byte {
	return stunBuild(stunBindingSuccess, txid, []stunAttr{{attrXorMapped, xorAddress(ip, port)}})
}

// stunServer: three UDP sockets (main, alt, change), same behavior as oneqnat.StunServer.on_datagram.
type stunServer struct {
	main, alt, change *net.UDPConn
	rate              *httpRateLimiter // reused as a generic per-source-IP bucket limiter
}

func startStunServer(host string, port, altPort, changePort int) (*stunServer, error) {
	open := func(p int) (*net.UDPConn, error) {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(host), Port: p})
	}
	main, err := open(port)
	if err != nil {
		return nil, err
	}
	alt, err := open(altPort)
	if err != nil {
		main.Close()
		return nil, err
	}
	change, err := open(changePort)
	if err != nil {
		main.Close()
		alt.Close()
		return nil, err
	}
	s := &stunServer{main: main, alt: alt, change: change, rate: newHTTPRateLimiter()}
	go s.serve(main, main)
	go s.serve(alt, alt)
	go s.serve(change, change)
	return s, nil
}

func (s *stunServer) close() {
	s.main.Close()
	s.alt.Close()
	s.change.Close()
}

func (s *stunServer) serve(sock *net.UDPConn, which *net.UDPConn) {
	buf := make([]byte, 1500)
	for {
		n, addr, err := sock.ReadFromUDP(buf)
		if err != nil {
			return
		}
		s.onDatagram(which, buf[:n], addr)
	}
}

func (s *stunServer) onDatagram(which *net.UDPConn, data []byte, addr *net.UDPAddr) {
	mtype, txid, attrs, ok := stunParse(data)
	if !ok || mtype != stunBindingRequest {
		return
	}
	if !s.rate.allow(addr.IP.String()) {
		return
	}
	var change uint32
	if cr, ok := attrs[attrChangeReq]; ok && len(cr) == 4 {
		change = binary.BigEndian.Uint32(cr)
	}
	if change&changeIP != 0 {
		return // one address only: the client times out and knows it
	}
	replyFrom := which
	if change&changePort != 0 {
		replyFrom = s.change
	}
	replyFrom.WriteToUDP(stunBindingResponse(txid, addr.IP, addr.Port), addr)
}
