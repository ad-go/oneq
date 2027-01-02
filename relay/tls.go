// Post-quantum-only TLS: TLS 1.3 only, a single key-exchange group (hybrid X25519 + ML-KEM-768),
// no fallback to any other group.
//
// Scope: enables HTTPS for the relay's own listener when -tls-cert/-tls-key are both given (plain
// HTTP otherwise); node/tls.go applies the same settings on the node side. The federation and
// replication clients use Go's default TLS settings.
package main

import "crypto/tls"

// pqTLSConfig: TLS 1.3 only, X25519MLKEM768 only. Cipher suite selection for TLS 1.3 isn't
// configurable through Go's public API (tls.Config.CipherSuites only affects TLS <= 1.2); Go's
// TLS 1.3 suites are all AEAD.
func pqTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}
