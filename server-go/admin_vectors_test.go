package main

import (
	"encoding/hex"
	"fmt"
	"testing"
	"time"
)

func TestPrintAdminTokenVector(t *testing.T) {
	secret, _ := hex.DecodeString("aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"[:64])
	now := time.Unix(1794000000, 0)
	tok := makeAdminToken(secret, now)
	fmt.Println("SECRET_HEX=" + hex.EncodeToString(secret))
	fmt.Println("TOKEN=" + tok)
	if !checkAdminToken(secret, tok, now.Add(10*time.Second)) {
		t.Fatal("self-check failed")
	}
}
