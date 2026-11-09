//go:build !linux

// TAP on macOS needs a kernel extension (none of the usual ones ship with the OS) and on Windows a
// signed driver (tap-windows6 or similar) installed separately — neither exists in this project
// yet, so relay mode's L2 requirement (mesh.go's file header) can't be met here. Failing clearly
// beats silently running the old L3/TUN code, which registers and handshakes fine but can never
// actually exchange DATA with a real (TAP-based) peer — see node/README.md's L2-vs-L3 section.
package main

import (
	"fmt"
	"runtime"
)

type tapDevice struct{}

func createTAP(name string) (*tapDevice, error) {
	return nil, fmt.Errorf("TAP is not yet implemented on %s — relay/direct mode need it (see node/README.md)", runtime.GOOS)
}

func (t *tapDevice) Name() (string, error) { return "", fmt.Errorf("not implemented") }
func (t *tapDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	return 0, fmt.Errorf("not implemented")
}
func (t *tapDevice) Write(bufs [][]byte, offset int) (int, error) { return 0, fmt.Errorf("not implemented") }
func (t *tapDevice) Close() error                                 { return nil }

func configureTAP(name, mac, cidr string, mtu int) error {
	return fmt.Errorf("TAP is not yet implemented on %s", runtime.GOOS)
}
