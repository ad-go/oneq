//go:build darwin

package main

import "fmt"

// configureOSInterface assigns the address to the utun interface, point-to-point style — the same
// convention the real Rust client's utun already uses on this network (confirmed live on the Mac,
// 2026-11-09: "inet 10.10.0.91 --> 10.10.0.255" for "inet <ip> --> <bcast>") — then brings it up at
// the right MTU. The macOS equivalent of tap_linux.go's "ip addr add"/"ip link set mtu".
func configureOSInterface(ifname, ip, mask, bcast string, mtu int) error {
	if err := run("ifconfig", ifname, "inet", ip, bcast, "netmask", mask); err != nil {
		return err
	}
	return run("ifconfig", ifname, "mtu", fmt.Sprint(mtu), "up")
}
