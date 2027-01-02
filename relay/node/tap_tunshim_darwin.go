//go:build darwin

package main

import "fmt"

// configureOSInterface assigns the address to the utun interface, point-to-point style
// ("inet <ip> --> <bcast>", as the Rust client does), then brings it up at the right MTU. The macOS
// equivalent of tap_linux.go's "ip addr add"/"ip link set mtu".
func configureOSInterface(ifname, ip, mask, bcast string, mtu int) error {
	if err := run("ifconfig", ifname, "inet", ip, bcast, "netmask", mask); err != nil {
		return err
	}
	return run("ifconfig", ifname, "mtu", fmt.Sprint(mtu), "up")
}
