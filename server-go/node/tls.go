// Post-quantum-only TLS, client side — mirrors server-go/tls.go (duplicated, not imported: these
// are two separate main packages) and server/pqtls.py's client_context: TLS 1.3 only, a single
// key-exchange group (hybrid X25519 + ML-KEM-768). Used for both the HTTP calls (relayclient.go)
// and the WebSocket data-plane connection (main.go's runRelayMode) whenever the relay URL is
// https/wss — plain http/ws is unaffected. See server-go/tls.go's header for the interop note and
// the cipher-suite caveat (same here).
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

func pqTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}

// relayTLSConfig builds the PQ-only TLS config used for both the relay's HTTP API and its
// WebSocket data plane. caFile, if given, pins trust to that one CA (the project's own private CA
// for a real deployment, or a throwaway test CA) instead of the system root store — matching how
// the project's other TLS clients are pointed at `oneq-ca/ca.crt`.
func relayTLSConfig(caFile string) (*tls.Config, error) {
	cfg := pqTLSConfig()
	if caFile == "" {
		return cfg, nil
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no certificates found", caFile)
	}
	cfg.RootCAs = pool
	return cfg, nil
}
