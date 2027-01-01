//go:build !linux && !windows && !darwin

// Genuinely unimplemented here (freebsd, openbsd, ...): no TAP (as on Linux) and no TUN-shim backend
// wired up (tap_tunshim.go only covers windows/darwin, matching what wireguard-go's tun package and
// this project's real client actually target). Failing clearly beats silently running the old
// L3/TUN code, which registers and handshakes fine but can never actually exchange DATA with a real
// (TAP-based) peer — see node/README.md's L2-vs-L3 section.
package main

import (
	"fmt"
	"net"
	"runtime"
)

type tapDevice struct{}

func createTAP(name string, mtu int) (*tapDevice, error) {
	return nil, fmt.Errorf("TAP/TUN-shim is not implemented on %s — relay/direct mode need it (see node/README.md)", runtime.GOOS)
}

func (t *tapDevice) Name() (string, error) { return "", fmt.Errorf("not implemented") }
func (t *tapDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	return 0, fmt.Errorf("not implemented")
}
func (t *tapDevice) Write(bufs [][]byte, offset int) (int, error) {
	return 0, fmt.Errorf("not implemented")
}
func (t *tapDevice) Close() error                     { return nil }
func (t *tapDevice) learnIPMAC(ip net.IP, mac []byte) {}

func (t *tapDevice) configureTAP(mac, cidr string, mtu int) error {
	return fmt.Errorf("TAP/TUN-shim is not implemented on %s", runtime.GOOS)
}
