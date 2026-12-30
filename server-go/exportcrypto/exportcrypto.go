// Package exportcrypto encrypts a node's client-install settings for the admin page's "download"
// button: AES-256-GCM with a key derived from an operator-chosen passphrase via scrypt (same KDF
// and cost as the account password hash in ../auth.go, so a weak passphrase is already as hard to
// brute-force as a weak account password would be). The envelope is self-contained (salt, scrypt
// cost, nonce and ciphertext all travel together) so decrypt-export/main.go needs only the
// passphrase, not anything else from the relay.
package exportcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/scrypt"
)

const (
	scryptN    = 1 << 15
	scryptR    = 8
	scryptP    = 1
	saltLen    = 16
	Format     = "oneq-settings-enc"
	FormatVer  = 1
	MinPassLen = 8
)

// Envelope is the on-disk/on-wire shape: everything decrypt needs, nothing it doesn't.
type Envelope struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	N       int    `json:"scrypt_n"`
	R       int    `json:"scrypt_r"`
	P       int    `json:"scrypt_p"`
	Blob    string `json:"blob"` // base64(salt(16) || nonce(12) || ciphertext+tag)
}

func deriveKey(passphrase string, salt []byte, n, r, p int) ([]byte, error) {
	return scrypt.Key([]byte(passphrase), salt, n, r, p, 32)
}

// Encrypt returns the marshaled Envelope JSON for plaintext, encrypted under passphrase.
func Encrypt(passphrase string, plaintext []byte) ([]byte, error) {
	if len(passphrase) < MinPassLen {
		return nil, fmt.Errorf("export passphrase must have at least %d characters", MinPassLen)
	}
	salt := make([]byte, saltLen)
	if _, err := cryptorand.Read(salt); err != nil {
		return nil, err
	}
	key, err := deriveKey(passphrase, salt, scryptN, scryptR, scryptP)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := cryptorand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	blob := append(append([]byte{}, salt...), append(nonce, ct...)...)
	env := Envelope{Format: Format, Version: FormatVer, N: scryptN, R: scryptR, P: scryptP, Blob: base64.StdEncoding.EncodeToString(blob)}
	return json.Marshal(env)
}

// Decrypt reverses Encrypt: envelopeJSON is the Envelope's marshaled JSON, passphrase must match
// what Encrypt was called with.
func Decrypt(passphrase string, envelopeJSON []byte) ([]byte, error) {
	var env Envelope
	if err := json.Unmarshal(envelopeJSON, &env); err != nil {
		return nil, fmt.Errorf("not a valid export file: %w", err)
	}
	if env.Format != Format {
		return nil, fmt.Errorf("not an oneq export file (format=%q)", env.Format)
	}
	blob, err := base64.StdEncoding.DecodeString(env.Blob)
	if err != nil {
		return nil, err
	}
	if len(blob) < saltLen {
		return nil, errors.New("truncated export file")
	}
	salt := blob[:saltLen]
	key, err := deriveKey(passphrase, salt, env.N, env.R, env.P)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	rest := blob[saltLen:]
	if len(rest) < gcm.NonceSize() {
		return nil, errors.New("truncated export file")
	}
	nonce, ct := rest[:gcm.NonceSize()], rest[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, errors.New("wrong passphrase, or the file was altered")
	}
	return pt, nil
}
