package main

import (
	"encoding/hex"
	"fmt"
	"testing"
	"time"
)

// Prints a token + password hash for a known secret, to be verified against the REAL
// meshdb.py (not a reimplementation) in a separate step. Not a real test — just emits vectors.
func TestPrintCrossLangVectors(t *testing.T) {
	secret, _ := hex.DecodeString("00112233445566778899aabbccddeeff00112233445566778899aabbccddee")
	now := time.Unix(1794000000, 0)
	tok := makeToken(secret, "oneq", "alice", "admin", 0, now)
	fmt.Println("SECRET_HEX=" + hex.EncodeToString(secret))
	fmt.Println("TOKEN=" + tok)

	hash, err := hashPassword("correct horse battery staple", 1<<15)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("HASH=" + hash)
}
