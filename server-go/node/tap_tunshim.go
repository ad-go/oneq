//go:build windows || darwin

// tap_tunshim.go: Windows and macOS offer no unprivileged, driver-free way to create a real L2/TAP
// adapter — Windows needs a separately installed, signed third-party driver (tap-windows6 or
// similar) and macOS needs a kernel extension (deprecated, SIP-gated). Neither is something this
// project can bundle or build itself. So on these two OSes this node does exactly what the real
// Rust client already does and has done in production the whole time (client/core/src/l3.rs,
// confirmed live against this very mesh on 2026-11-09 — pings from the real Windows and Mac clients
// through x/y/z/m/n all at 0% loss): open an ordinary IP-only TUN device (Wintun on Windows, utun
// on macOS, both via wireguard-go's cross-platform tun package, already a dependency) and wrap/
// unwrap Ethernet headers in software around it.
//
// This keeps the tapDevice contract mesh.go/direct.go already use (Read returns a frame with a
// 14-byte Ethernet header, Write accepts one) exactly as-is — those two files need no changes at
// all for this to work, same as the Linux real-TAP and direct-mode paths.
//
// The one real piece of protocol this shim has to do itself, that a real TAP device gets for free
// from the kernel: answering ARP "who-has" requests for our own address. A real TAP-based peer's
// kernel ARPs for us exactly as it would for any other host on the segment, and will never send us
// a single IP packet until that gets a reply — so an incoming ARP request is answered here and fed
// back into Read() as if the OS had generated it, to go out through mesh.go's normal dst-MAC-based
// routing like any other frame. Outgoing IP packets never need us to ARP anything ourselves: every
// peer's IP->MAC mapping is already known from the relay's node list (mesh.go's addPeer calls
// learnIPMAC below for each one) — there is nobody to ask.
package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	ethHdrLen = 14
	ethIPv4   = 0x0800
	ethARP    = 0x0806
)

var broadcastMAC = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

type tapDevice struct {
	dev tun.Device

	mu    sync.Mutex
	myMAC [6]byte
	myIP  net.IP // 4 bytes
	bcast net.IP // 4 bytes
	byIP  map[string][6]byte

	queue [][]byte // synthetic frames (ARP replies) ahead of the next real tun.Device.Read
}

func createTAP(name string, mtu int) (*tapDevice, error) {
	d, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("create TUN %s: %w (administrator/root rights are required)", name, err)
	}
	return &tapDevice{dev: d, byIP: map[string][6]byte{}}, nil
}

func (t *tapDevice) Name() (string, error) { return t.dev.Name() }
func (t *tapDevice) Close() error          { return t.dev.Close() }

// learnIPMAC records a peer's IP->MAC mapping, mirroring l3.rs's Directory.set: mesh.go's addPeer
// calls this for every community member the relay reports, so ipToFrame below always knows the
// right destination MAC without ever needing to send an ARP request of its own.
func (t *tapDevice) learnIPMAC(ip net.IP, mac []byte) {
	ip4 := ip.To4()
	if ip4 == nil || len(mac) != 6 {
		return
	}
	var m [6]byte
	copy(m[:], mac)
	t.mu.Lock()
	t.byIP[ip4.String()] = m
	t.mu.Unlock()
}

// configureTAP records our own MAC/IP (used below to build and accept frames) and brings the real
// OS-level TUN interface up with that address — the OS-command equivalent of tap_linux.go's
// configureTAP, implemented per-OS in tap_tunshim_windows.go / tap_tunshim_darwin.go.
func (t *tapDevice) configureTAP(mac, cidr string, mtu int) error {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return fmt.Errorf("bad MAC %q", mac)
	}
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("bad CIDR %q: %w", cidr, err)
	}
	ip4, mask4 := ip.To4(), ipnet.Mask
	if ip4 == nil || len(mask4) != 4 {
		return fmt.Errorf("CIDR %q is not IPv4", cidr)
	}
	maskU := binary.BigEndian.Uint32(mask4)
	bcastU := binary.BigEndian.Uint32(ip4) | ^maskU
	bcast := make(net.IP, 4)
	binary.BigEndian.PutUint32(bcast, bcastU)

	t.mu.Lock()
	copy(t.myMAC[:], hw)
	t.myIP = ip4
	t.bcast = bcast
	t.mu.Unlock()

	name, _ := t.dev.Name()
	return configureOSInterface(name, ip4.String(), net.IP(mask4).String(), bcast.String(), mtu)
}

func (t *tapDevice) pushQueued(frame []byte) {
	t.mu.Lock()
	t.queue = append(t.queue, frame)
	t.mu.Unlock()
}

func (t *tapDevice) popQueued() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.queue) == 0 {
		return nil
	}
	f := t.queue[0]
	t.queue = t.queue[1:]
	return f
}

// frame builds a 14-byte-header Ethernet frame around payload, source always our own MAC.
func (t *tapDevice) frame(dstMAC [6]byte, ethertype uint16, payload []byte) []byte {
	f := make([]byte, ethHdrLen+len(payload))
	copy(f[0:6], dstMAC[:])
	t.mu.Lock()
	copy(f[6:12], t.myMAC[:])
	t.mu.Unlock()
	binary.BigEndian.PutUint16(f[12:14], ethertype)
	copy(f[ethHdrLen:], payload)
	return f
}

// macFor resolves the destination MAC for an outgoing IPv4 packet: broadcast/multicast get the
// matching Ethernet address (mesh.go's pumpTunOut then floods them, same as a real switch); a known
// mesh member gets its real MAC; anyone else is dropped (this shim, unlike l3.rs, does not yet
// implement the "routed network through a gateway member" case — no gateway/route support exists
// anywhere else in this Go node either, so that gap is not new here — see node/README.md).
func (t *tapDevice) macFor(dst net.IP) ([6]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if dst.Equal(t.bcast) || dst.Equal(net.IPv4bcast) {
		return broadcastMAC, true
	}
	if dst[0] >= 224 && dst[0] <= 239 { // IPv4 multicast
		return [6]byte{0x01, 0x00, 0x5e, dst[1] & 0x7f, dst[2], dst[3]}, true
	}
	m, ok := t.byIP[dst.String()]
	return m, ok
}

// ipToFrame wraps an IPv4 packet read from the local OS into the Ethernet frame mesh.go's
// pumpTunOut expects, exactly mirroring l3.rs's ip_to_frame (minus the gateway/route case — see
// macFor). Returns nil for anything else (non-IPv4, to ourselves, or to someone we don't know).
func (t *tapDevice) ipToFrame(pkt []byte) []byte {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return nil
	}
	dst := net.IP(pkt[16:20])
	t.mu.Lock()
	mine := t.myIP
	t.mu.Unlock()
	if mine != nil && dst.Equal(mine) {
		return nil
	}
	mac, ok := t.macFor(dst)
	if !ok {
		return nil
	}
	return t.frame(mac, ethIPv4, pkt)
}

// mayAccept mirrors l3.rs's may_source / mesh.go's acceptFrame: a frame's claimed IPv4 source must
// be the sender's own learned address (anti-spoofing) — this shim only has its own learnIPMAC table
// to check against, not a full byID map, so it accepts any source that is *somebody's* known IP
// rather than specifically the frame's actual sender's; mesh.go's own acceptFrame (checked before
// this is ever reached — see handleFrame/dispatchLoop) already enforces the precise per-peer MAC
// check, so this is a second, coarser layer specific to the synthetic ARP/IP translation, not the
// only anti-spoofing gate.
func (t *tapDevice) knownIP(ip net.IP) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.byIP[ip.String()]
	return ok
}

// frameIn unwraps an incoming Ethernet frame for local delivery, exactly mirroring l3.rs's
// frame_in: an IPv4 frame addressed to us (or broadcast/multicast) is handed to the OS; an ARP
// who-has for our own address gets a reply queued for the next Read() instead, so it goes back out
// into the mesh through the normal routing path — there is no other way to answer it, since this
// shim has no real NIC for the OS to answer ARP on by itself.
func (t *tapDevice) frameIn(frame []byte) {
	if len(frame) < ethHdrLen {
		return
	}
	ethertype := binary.BigEndian.Uint16(frame[12:14])
	body := frame[ethHdrLen:]
	t.mu.Lock()
	myIP, myMAC := t.myIP, t.myMAC
	t.mu.Unlock()
	switch ethertype {
	case ethIPv4:
		if len(body) < 20 || body[0]>>4 != 4 {
			return
		}
		total := int(binary.BigEndian.Uint16(body[2:4]))
		if total < 20 || total > len(body) {
			return // truncated; frames may be padded, never shorter
		}
		dst := net.IP(body[16:20])
		if myIP != nil && !dst.Equal(myIP) && !dst.Equal(t.bcast) && !dst.Equal(net.IPv4bcast) && !(dst[0] >= 224 && dst[0] <= 239) {
			return // we are a host, not a router
		}
		if !t.knownIP(net.IP(body[12:16])) {
			return
		}
		ipBufs := [][]byte{body[:total]}
		t.dev.Write(ipBufs, 0)
	case ethARP:
		// htype=1 ptype=0x0800 hlen=6 plen=4 oper=1 (who-has) for our address -> is-at
		if len(body) < 28 {
			return
		}
		if body[0] != 0 || body[1] != 1 || body[2] != 8 || body[3] != 0 || body[4] != 6 || body[5] != 4 {
			return
		}
		if body[6] != 0 || body[7] != 1 {
			return // not a request
		}
		sha, spa, tpa := body[8:14], body[14:18], body[24:28]
		if myIP == nil || !net.IP(tpa).Equal(myIP) || !t.knownIP(net.IP(spa)) {
			return
		}
		arp := make([]byte, 28)
		copy(arp[0:8], []byte{0, 1, 8, 0, 6, 4, 0, 2})
		copy(arp[8:14], myMAC[:])
		copy(arp[14:18], myIP)
		copy(arp[18:24], sha)
		copy(arp[24:28], spa)
		var dstMAC [6]byte
		copy(dstMAC[:], sha)
		t.pushQueued(t.frame(dstMAC, ethARP, arp))
	}
}

// Read matches golang.zx2c4.com/wireguard/tun.Device's batched signature, but (like tap_linux.go)
// only ever handles bufs[0] — this node never batches. A queued synthetic frame (an ARP reply) is
// returned first, ahead of the next real packet from the OS.
func (t *tapDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		if f := t.popQueued(); f != nil {
			n := copy(bufs[0][offset:], f)
			sizes[0] = n
			return 1, nil
		}
		ipBuf := make([]byte, len(bufs[0])-offset-ethHdrLen)
		ib := [][]byte{ipBuf}
		isz := make([]int, 1)
		n, err := t.dev.Read(ib, isz, 0)
		if err != nil {
			return 0, err
		}
		if n == 0 {
			continue
		}
		frame := t.ipToFrame(ipBuf[:isz[0]])
		if frame == nil {
			continue // not IPv4, to ourselves, or to an unknown destination — see macFor
		}
		m := copy(bufs[0][offset:], frame)
		sizes[0] = m
		return 1, nil
	}
}

// Write delivers a decrypted Ethernet frame received from the mesh to the local OS (or, for an ARP
// request, queues a reply for the next Read() — see frameIn).
func (t *tapDevice) Write(bufs [][]byte, offset int) (int, error) {
	t.frameIn(bufs[0][offset:])
	return len(bufs[0]) - offset, nil
}
