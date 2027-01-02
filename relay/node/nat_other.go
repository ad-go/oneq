//go:build !linux

package main

import "fmt"

// applyNAT is only implemented on Linux (see nat_linux.go); -manage-nat defaults off, so this only
// matters if an operator sets it on a non-Linux host.
func applyNAT(desired bool, ifname, tunCIDR string) error {
	return fmt.Errorf("-manage-nat is not supported on this OS")
}
