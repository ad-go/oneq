// Post-quantum-only TLS, mirroring server/pqtls.py exactly: TLS 1.3 only, a single key-exchange
// group (hybrid X25519 + ML-KEM-768, RFC-standardized code point, so Go's crypto/tls and OpenSSL
// 3.5+ — what Python's pq_openssl.cnf configures — interoperate at the wire level even though the
// two processes never share code), no fallback to any other group. Python achieves this via an
// OPENSSL_CONF loaded only by its own processes (ssl.SSLContext has no direct "set groups" API);
// Go's tls.Config.CurvePreferences does the same thing natively, no config file needed.
//
// Scope: enables HTTPS for the relay's own listener when -tls-cert/-tls-key are both given
// (plain HTTP otherwise, unchanged); gives node/relayclient.go and node/main.go's WebSocket dial
// the matching client-side tls.Config whenever the relay URL is https/wss. Does not cover admin
// page browser TLS (the browser negotiates its own groups; nothing here controls that) or Go's
// own federation-link client (fed.go) — federation keeps using plain ws:// for now; see
// README.md's gap list.
package main

import "crypto/tls"

// pqTLSConfig mirrors pqtls.py's client_context/server_context + pq_openssl.cnf's restriction:
// TLS 1.3 only, X25519MLKEM768 only. Cipher suite selection for TLS 1.3 isn't configurable through
// Go's public API (tls.Config.CipherSuites only affects TLS <= 1.2) — Go's TLS 1.3 stack already
// restricts itself to AEAD suites (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305), a harmless
// divergence from pq_openssl.cnf's AES-128 exclusion, not a security regression.
func pqTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}
