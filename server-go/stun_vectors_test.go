package main

import (
	"encoding/hex"
	"fmt"
	"net"
	"testing"
)

// Prints a raw STUN Binding Success response built by stunBindingResponse, for byte-for-byte
// verification against the real server/oneqnat.py (parse() + mapped_of()), not a reimplementation.
func TestPrintStunVector(t *testing.T) {
	txid, _ := hex.DecodeString("0102030405060708090a0b0c")
	resp := stunBindingResponse(txid, net.ParseIP("203.0.113.42"), 54321)
	fmt.Println("RESP_HEX=" + hex.EncodeToString(resp))
	fmt.Println("EXPECT_IP=203.0.113.42")
	fmt.Println("EXPECT_PORT=54321")
}

// Parses a response built by the REAL server/oneqnat.py's binding_response (captured separately),
// proving the other direction of wire compatibility.
func TestParsePythonBuiltStunResponse(t *testing.T) {
	data, err := hex.DecodeString("0101000c2112a4420102030405060708090a0b0c002000080001112be721c045")
	if err != nil {
		t.Fatal(err)
	}
	mt, _, attrs, ok := stunParse(data)
	if !ok || mt != stunBindingSuccess {
		t.Fatalf("parse failed: ok=%v mtype=%#x", ok, mt)
	}
	ip, port, ok := unxorAddress(attrs[attrXorMapped])
	if !ok {
		t.Fatal("no XOR-MAPPED-ADDRESS")
	}
	if ip.String() != "198.51.100.7" || port != 12345 {
		t.Fatalf("got %s:%d, want 198.51.100.7:12345", ip, port)
	}
	t.Logf("OK: Go parsed a Python-built STUN response correctly: %s:%d", ip, port)
}
