// RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30s) for the /admin login: base32 secret without padding,
// otpauth:// URI.
package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	totpPeriod = 30
	totpDigits = 6
	totpWindow = 1
)

func hotp(secretB32 string, counter int64) string {
	key := totpKey(secretB32)
	mac := hmac.New(sha1.New, key)
	var ctr [8]byte
	binary.BigEndian.PutUint64(ctr[:], uint64(counter))
	mac.Write(ctr[:])
	sum := mac.Sum(nil)
	o := sum[len(sum)-1] & 0x0F
	n := (binary.BigEndian.Uint32(sum[o:o+4]) & 0x7FFFFFFF) % pow10(totpDigits)
	return fmt.Sprintf("%0*d", totpDigits, n)
}

func pow10(n int) uint32 {
	p := uint32(1)
	for i := 0; i < n; i++ {
		p *= 10
	}
	return p
}

func totpKey(secretB32 string) []byte {
	s := strings.ToUpper(strings.ReplaceAll(secretB32, " ", ""))
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	key, err := enc.DecodeString(s)
	if err != nil {
		// accept secrets some apps exported with padding
		key, _ = base32.StdEncoding.DecodeString(s + strings.Repeat("=", (8-len(s)%8)%8))
	}
	return key
}

// totpMatch scans [step-window, step+window], comparing every candidate (no early exit, so timing
// does not leak which one matched), and rejects steps <= last (replay).
func totpMatch(secretB32, code string, now time.Time, last int64) int64 {
	digits := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, code)
	if len(digits) != totpDigits {
		return -1
	}
	step := now.Unix() / totpPeriod
	found := int64(-1)
	for c := step - totpWindow; c <= step+totpWindow; c++ {
		if subtle.ConstantTimeCompare([]byte(hotp(secretB32, c)), []byte(digits)) == 1 && c > last {
			found = c
		}
	}
	return found
}

// percentEncode percent-encodes everything except unreserved characters (A-Za-z0-9_.-~) and '/'.
// url.PathEscape would leave ':' and others unescaped in the otpauth:// label.
func percentEncode(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '_', c == '.', c == '-', c == '~', c == '/':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func totpOtpauthURI(secretB32, account, issuer string) string {
	return fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
		percentEncode(issuer+":"+account), secretB32, url.QueryEscape(issuer), totpDigits, totpPeriod)
}
