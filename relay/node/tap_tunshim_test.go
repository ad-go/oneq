//go:build windows || darwin

package main

import (
	"bytes"
	"net"
	"os"
	"testing"

	"golang.zx2c4.com/wireguard/tun"
)

// fakeTUN is a minimal tun.Device so frameIn's IPv4-accept path (which calls t.dev.Write) can be
// unit-tested without opening a real Wintun/utun adapter.
type fakeTUN struct {
	written [][]byte
}

func (f *fakeTUN) File() *os.File                                           { return nil }
func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) { return 0, nil }
func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	buf := make([]byte, len(bufs[0])-offset)
	copy(buf, bufs[0][offset:])
	f.written = append(f.written, buf)
	return len(bufs[0]) - offset, nil
}
func (f *fakeTUN) MTU() (int, error)        { return 1220, nil }
func (f *fakeTUN) Name() (string, error)    { return "fake0", nil }
func (f *fakeTUN) Events() <-chan tun.Event { return nil }
func (f *fakeTUN) Close() error             { return nil }
func (f *fakeTUN) BatchSize() int           { return 1 }

func ipPacket(src, dst [4]byte, payload int) []byte {
	total := 20 + payload
	p := make([]byte, total)
	p[0] = 0x45
	p[2], p[3] = byte(total>>8), byte(total)
	p[8] = 64 // TTL
	p[9] = 1  // ICMP, doesn't matter
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	return p
}

func TestIPToFrameKnownPeer(t *testing.T) {
	td := &tapDevice{dev: &fakeTUN{}, byIP: map[string][6]byte{}}
	td.myIP = net.IPv4(10, 10, 0, 5).To4()
	copy(td.myMAC[:], []byte{0x02, 0, 0, 0, 0, 5})
	td.bcast = net.IPv4(10, 10, 0, 255).To4()
	peerMAC := [6]byte{0x02, 0, 0, 0, 0, 9}
	td.byIP["10.10.0.9"] = peerMAC

	pkt := ipPacket([4]byte{10, 10, 0, 5}, [4]byte{10, 10, 0, 9}, 10)
	frame := td.ipToFrame(pkt)
	if frame == nil {
		t.Fatal("expected a frame, got nil")
	}
	if !bytes.Equal(frame[0:6], peerMAC[:]) {
		t.Errorf("dst MAC = %x, want %x", frame[0:6], peerMAC)
	}
	if !bytes.Equal(frame[6:12], td.myMAC[:]) {
		t.Errorf("src MAC = %x, want %x", frame[6:12], td.myMAC)
	}
	if frame[12] != 0x08 || frame[13] != 0x00 {
		t.Errorf("ethertype = %x, want 0800", frame[12:14])
	}
	if !bytes.Equal(frame[14:], pkt) {
		t.Error("payload mismatch")
	}
}

func TestIPToFrameUnknownDestDropped(t *testing.T) {
	td := &tapDevice{dev: &fakeTUN{}, byIP: map[string][6]byte{}}
	td.myIP = net.IPv4(10, 10, 0, 5).To4()
	td.bcast = net.IPv4(10, 10, 0, 255).To4()
	pkt := ipPacket([4]byte{10, 10, 0, 5}, [4]byte{10, 10, 0, 250}, 10)
	if frame := td.ipToFrame(pkt); frame != nil {
		t.Errorf("expected nil (unresolved unicast dropped, matching l3.rs), got a frame")
	}
}

func TestIPToFrameBroadcastFloods(t *testing.T) {
	td := &tapDevice{dev: &fakeTUN{}, byIP: map[string][6]byte{}}
	td.myIP = net.IPv4(10, 10, 0, 5).To4()
	td.bcast = net.IPv4(10, 10, 0, 255).To4()
	pkt := ipPacket([4]byte{10, 10, 0, 5}, [4]byte{10, 10, 0, 255}, 10)
	frame := td.ipToFrame(pkt)
	if frame == nil {
		t.Fatal("expected a frame for broadcast, got nil")
	}
	if !bytes.Equal(frame[0:6], broadcastMAC[:]) {
		t.Errorf("dst MAC = %x, want ff:ff:ff:ff:ff:ff", frame[0:6])
	}
}

func TestFrameInAnswersARPLocally(t *testing.T) {
	td := &tapDevice{dev: &fakeTUN{}, byIP: map[string][6]byte{}}
	td.myIP = net.IPv4(10, 10, 0, 5).To4()
	copy(td.myMAC[:], []byte{0x02, 0, 0, 0, 0, 5})
	requesterMAC := [6]byte{0x02, 0, 0, 0, 0, 9}
	td.byIP["10.10.0.9"] = requesterMAC

	// who-has 10.10.0.5 from 10.10.0.9 (requesterMAC)
	arp := make([]byte, 28)
	copy(arp[0:8], []byte{0, 1, 8, 0, 6, 4, 0, 1})
	copy(arp[8:14], requesterMAC[:])
	copy(arp[14:18], []byte{10, 10, 0, 9})
	copy(arp[24:28], []byte{10, 10, 0, 5})
	frame := td.frame(broadcastMAC, ethARP, arp)
	copy(frame[6:12], requesterMAC[:]) // real src = the requester, not us

	td.frameIn(frame)

	reply := td.popQueued()
	if reply == nil {
		t.Fatal("expected a queued ARP reply, got none")
	}
	if !bytes.Equal(reply[0:6], requesterMAC[:]) {
		t.Errorf("reply dst MAC = %x, want requester %x", reply[0:6], requesterMAC)
	}
	if !bytes.Equal(reply[6:12], td.myMAC[:]) {
		t.Errorf("reply src MAC = %x, want our own %x", reply[6:12], td.myMAC)
	}
	body := reply[ethHdrLen:]
	if body[6] != 0 || body[7] != 2 {
		t.Errorf("ARP oper = %v, want 2 (is-at reply)", body[6:8])
	}
	if !bytes.Equal(body[8:14], td.myMAC[:]) {
		t.Errorf("ARP sender MAC = %x, want our own %x", body[8:14], td.myMAC)
	}
}

func TestFrameInRejectsARPFromUnknownSource(t *testing.T) {
	td := &tapDevice{dev: &fakeTUN{}, byIP: map[string][6]byte{}}
	td.myIP = net.IPv4(10, 10, 0, 5).To4()
	copy(td.myMAC[:], []byte{0x02, 0, 0, 0, 0, 5})
	// nothing learned in byIP: this mirrors a spoofed/unknown sender

	arp := make([]byte, 28)
	copy(arp[0:8], []byte{0, 1, 8, 0, 6, 4, 0, 1})
	copy(arp[8:14], []byte{0x02, 0, 0, 0, 0, 99})
	copy(arp[14:18], []byte{10, 10, 0, 99})
	copy(arp[24:28], []byte{10, 10, 0, 5})
	frame := td.frame(broadcastMAC, ethARP, arp)

	td.frameIn(frame)

	if reply := td.popQueued(); reply != nil {
		t.Error("expected no ARP reply for an unknown/spoofed source, got one")
	}
}

func TestFrameInDeliversIPv4ToOS(t *testing.T) {
	ft := &fakeTUN{}
	td := &tapDevice{dev: ft, byIP: map[string][6]byte{}}
	td.myIP = net.IPv4(10, 10, 0, 5).To4()
	copy(td.myMAC[:], []byte{0x02, 0, 0, 0, 0, 5})
	td.byIP["10.10.0.9"] = [6]byte{0x02, 0, 0, 0, 0, 9}

	pkt := ipPacket([4]byte{10, 10, 0, 9}, [4]byte{10, 10, 0, 5}, 10)
	frame := td.frame(td.myMAC, ethIPv4, pkt)
	td.frameIn(frame)

	if len(ft.written) != 1 {
		t.Fatalf("expected 1 packet delivered to the OS, got %d", len(ft.written))
	}
	if !bytes.Equal(ft.written[0], pkt) {
		t.Error("delivered packet mismatch")
	}
}

func TestFrameInRejectsSpoofedIPv4Source(t *testing.T) {
	ft := &fakeTUN{}
	td := &tapDevice{dev: ft, byIP: map[string][6]byte{}}
	td.myIP = net.IPv4(10, 10, 0, 5).To4()
	copy(td.myMAC[:], []byte{0x02, 0, 0, 0, 0, 5})
	// source 10.10.0.9 is NOT in byIP: nobody vouches for it

	pkt := ipPacket([4]byte{10, 10, 0, 9}, [4]byte{10, 10, 0, 5}, 10)
	frame := td.frame(td.myMAC, ethIPv4, pkt)
	td.frameIn(frame)

	if len(ft.written) != 0 {
		t.Error("expected the spoofed-source packet to be rejected, but it was delivered")
	}
}
