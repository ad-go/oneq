//go:build windows

package main

import "fmt"

// configureOSInterface assigns the address to the Wintun interface and sets its MTU, the Windows
// equivalent of tap_linux.go's "ip addr add"/"ip link set mtu". netsh takes the interface by its
// (GUID-derived) adapter name, exactly as the real Rust client's routes_os.rs already does for its
// own Wintun adapter on this same machine.
func configureOSInterface(ifname, ip, mask, bcast string, mtu int) error {
	if err := run("netsh", "interface", "ip", "set", "address",
		fmt.Sprintf("name=%s", ifname), "static", ip, mask); err != nil {
		return err
	}
	return run("netsh", "interface", "ipv4", "set", "subinterface",
		ifname, fmt.Sprintf("mtu=%d", mtu), "store=persistent")
}
