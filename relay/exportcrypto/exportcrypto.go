// Package exportcrypto encrypts a node's client-install settings for the admin page's "download"
// button: AES-256-GCM with a key derived from an operator-chosen passphrase via Argon2id (Argon2id, 64 MiB and 3 passes). The envelope is self-contained (salt, derivation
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

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/scrypt"
)

const (
	saltLen    = 16
	Format     = "oneq-settings-enc"
	FormatVer  = 2
	argonKiB   = 64 * 1024
	argonT     = 3
	MinPassLen = 8
)

// Envelope is the on-disk/on-wire shape: everything decrypt needs, nothing it doesn't. Version 2
// (Argon2id) is written; version 1 (scrypt) is still read.
type Envelope struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	N       int    `json:"scrypt_n,omitempty"`
	R       int    `json:"scrypt_r,omitempty"`
	P       int    `json:"scrypt_p,omitempty"`
	ArgonM  uint32 `json:"argon2_m_kib,omitempty"`
	ArgonT  uint32 `json:"argon2_t,omitempty"`
	Blob    string `json:"blob"` // base64(salt(16) || nonce(12) || ciphertext+tag)
}

// deriveKey bounds the parameters, which come from the file.
func deriveKey(passphrase string, salt []byte, env Envelope) ([]byte, error) {
	switch {
	case env.Version == 1 && env.N >= 1<<14 && env.N <= 1<<18 && env.R == 8 && env.P == 1:
		return scrypt.Key([]byte(passphrase), salt, env.N, env.R, env.P, 32)
	case env.Version == 2 && env.ArgonM >= 19*1024 && env.ArgonM <= 256*1024 && env.ArgonT >= 1 && env.ArgonT <= 8:
		return argon2.IDKey([]byte(passphrase), salt, env.ArgonT, env.ArgonM, 1, 32), nil
	}
	return nil, errors.New("unsupported version or key derivation parameters")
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
	env := Envelope{Format: Format, Version: FormatVer, ArgonM: argonKiB, ArgonT: argonT}
	key, err := deriveKey(passphrase, salt, env)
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
	env.Blob = base64.StdEncoding.EncodeToString(blob)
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
	key, err := deriveKey(passphrase, salt, env)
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
