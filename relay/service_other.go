//go:build !windows

// Non-Windows stand-ins for service_windows.go — this relay has no service-manager integration
// outside Windows (systemd deployments, as on z, just run the binary directly under a unit file).
package main

import "fmt"

func runAsServiceOrForeground(run func()) { run() }

func installWindowsServiceAndExit() error {
	return fmt.Errorf("-install-windows-service is Windows-only")
}
