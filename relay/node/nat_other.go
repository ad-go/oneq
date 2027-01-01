//go:build !linux

package main

import "fmt"

// applyNAT is only implemented on Linux (see nat_linux.go) — the project's own gateway hosts (m,
// n, o, dock3, dev) all run Linux; -manage-nat defaults off everywhere, so this only matters if an
// operator sets it on a non-Linux host by mistake.
func applyNAT(desired bool, ifname, tunCIDR string) error {
	return fmt.Errorf("-manage-nat is not supported on this OS")
}
