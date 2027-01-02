//go:build !linux && !windows && !darwin

// Unimplemented here (freebsd, openbsd, ...): no TAP as on Linux, and no TUN-shim backend
// (tap_tunshim.go covers windows/darwin). A TUN-only (L3) node would register and handshake but
// could never exchange DATA with TAP-based peers, so this fails clearly instead.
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
