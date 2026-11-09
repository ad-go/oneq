//go:build linux

// Linux TAP device: mirrors oneqnode.py's Tap/configure_tap exactly (same ioctl, same `ip` command
// sequence) — see mesh.go's file header for why this node needs L2/TAP, not L3/TUN. Unlike a TUN
// device opened with IFF_VNET_HDR (main.go's old tunHeaderOffset dance, now gone), IFF_NO_PI means
// the kernel never prepends anything to a frame: Read/Write here are plain, no offset math needed.
package main

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

const cloneDevicePath = "/dev/net/tun"

type tapDevice struct {
	file *os.File
	name string
}

// createTAP opens a new TAP interface (or attaches to a persistent one of the same name), mirroring
// oneqnode.py's Tap.__init__: IFF_TAP|IFF_NO_PI, non-blocking. mtu is unused here (configureTAP sets
// it via "ip link set mtu" below, once the interface exists) — only the Windows/macOS TUN shim
// (tap_tunshim.go) needs it at creation time.
func createTAP(name string, mtu int) (*tapDevice, error) {
	fd, err := unix.Open(cloneDevicePath, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", cloneDevicePath, err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %w (needs root)", name, err)
	}
	return &tapDevice{file: os.NewFile(uintptr(fd), cloneDevicePath), name: ifr.Name()}, nil
}

func (t *tapDevice) Name() (string, error) { return t.name, nil }

// Read/Write match golang.zx2c4.com/wireguard/tun.Device's batched signature (so mesh.go/direct.go
// didn't need to change their call sites) but only ever handle bufs[0] — this node never batches.
func (t *tapDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.file.Read(bufs[0][offset:])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

func (t *tapDevice) Write(bufs [][]byte, offset int) (int, error) {
	n, err := t.file.Write(bufs[0][offset:])
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (t *tapDevice) Close() error { return t.file.Close() }

// learnIPMAC is a no-op here: a real TAP device needs no IP->MAC directory of its own (the kernel's
// own ARP handles that over the real Ethernet segment) — only the Windows/macOS TUN shim
// (tap_tunshim.go) needs one, since it has no real L2 layer to ask.
func (t *tapDevice) learnIPMAC(ip net.IP, mac []byte) {}

// configureTAP mirrors oneqnode.py's configure_tap exactly: flush, down, set MAC, set MTU, add the
// address, up — in that order (the MAC can't be changed while the interface is up).
func (t *tapDevice) configureTAP(mac, cidr string, mtu int) error {
	name := t.name
	if err := run("ip", "addr", "flush", "dev", name); err != nil {
		return err
	}
	if err := run("ip", "link", "set", "dev", name, "down"); err != nil {
		return err
	}
	if err := run("ip", "link", "set", "dev", name, "address", mac); err != nil {
		return err
	}
	if err := run("ip", "link", "set", "dev", name, "mtu", fmt.Sprint(mtu)); err != nil {
		return err
	}
	if err := run("ip", "addr", "add", cidr, "dev", name); err != nil {
		return err
	}
	return run("ip", "link", "set", "dev", name, "up")
}
