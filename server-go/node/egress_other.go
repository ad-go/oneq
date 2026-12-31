//go:build !linux

package main

import "errors"

const egressSupported = false

func probePublicIP(string, int) (string, error) {
	return "", errors.New("egress selection is Linux only")
}
