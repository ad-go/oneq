package main

import (
	"fmt"
	"testing"
	"time"
)

func TestPrintTotpVectors(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP" // a conventional RFC 4648 test secret, also valid base32
	ts := int64(1794000000)
	now := time.Unix(ts, 0)
	code := hotp(secret, ts/30)
	fmt.Println("SECRET=" + secret)
	fmt.Println("TS=" + fmt.Sprint(ts))
	fmt.Println("CODE=" + code)
	fmt.Println("URI=" + totpOtpauthURI(secret, "alice", "oneq"))

	if m := totpMatch(secret, code, now, -1); m < 0 {
		t.Fatalf("self-check failed: generated code did not match")
	}
	if m := totpMatch(secret, code, now, ts/30); m >= 0 {
		t.Fatalf("replay protection failed: a step <= last was accepted")
	}
}
