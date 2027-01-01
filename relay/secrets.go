// File-based secret loading for the relay's CLI flags (-secret-file, -admin-password-file,
// -admin-totp-file), matching oneqrelay.py's load_secret/load_admin_password and
// oneqtotp.TotpStore's file format exactly, so the project's existing deployed secret files (a
// real example: z's /etc/oneq/relay.secret, /etc/oneq/admin.pw, admin.totp) work unchanged — the
// -secret-hex/-admin-password/-admin-totp-secret flags take a value directly on the command line,
// which CLAUDE.md's own rule says never to do with a real secret (visible in the process list and
// often logged by the service manager); these are the production-safe alternative.
package main

import (
	"errors"
	"encoding/base32"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
)

// checkSecretFileMode mirrors the `os.stat(path).st_mode & 0o077` check in oneqrelay.py's
// load_secret/load_admin_password: refuse a file any other user or group can read. Windows has no
// equivalent POSIX mode bits (os.FileMode's permission bits are synthesized, not meaningful the
// same way), so this is a no-op there, same as Python's own `os.name == "posix"` guard.
func checkSecretFileMode(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s: must be mode 600 (chmod 600 %s)", path, path)
	}
	return nil
}

// loadSecretFile mirrors oneqrelay.py's load_secret: base64, at least 24 bytes decoded.
func loadSecretFile(path string) ([]byte, error) {
	if err := checkSecretFileMode(path); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	secret, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(secret) < 24 {
		return nil, fmt.Errorf("%s: federation secret too short (need at least 24 bytes decoded)", path)
	}
	return secret, nil
}

// loadAdminPasswordFile mirrors oneqrelay.py's load_admin_password: one line, at least 12 chars.
func loadAdminPasswordFile(path string) (string, error) {
	if err := checkSecretFileMode(path); err != nil {
		return "", err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	pw := strings.TrimSpace(string(raw))
	if len(pw) < 12 {
		return "", fmt.Errorf("%s: the admin page password must have at least 12 characters", path)
	}
	return pw, nil
}

// loadAdminTOTPFile reads oneqtotp.TotpStore's JSON format and returns just the base32 secret —
// recovery codes and the persisted last-used-step replay protection aren't ported (totp.go's
// header already documents that gap; this only extends it to read the secret from this file
// format instead of requiring it on the command line).
// ensureAdminTOTPFile makes a new secret when the file does not exist yet; the login page then offers it as a
// QR code.
func ensureAdminTOTPFile(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	key := make([]byte, 20)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	return json.NewEncoder(f).Encode(map[string]string{"secret": base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key)})
}

func loadAdminTOTPFile(path string) (string, error) {
	if err := checkSecretFileMode(path); err != nil {
		return "", err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var d struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	if d.Secret == "" {
		return "", fmt.Errorf("%s: no \"secret\" field", path)
	}
	return d.Secret, nil
}
