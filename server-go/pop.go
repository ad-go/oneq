// Proof of possession of a node key (server side only — challenge issuance and proof verification;
// see server/oneqpop.py's module docstring for the protocol and threat model). The relay never
// holds the node's private key, so this only needs ML-KEM768 encapsulation (against the node's
// public key) and X25519 key agreement, both one-sided from the server's ephemeral key — no
// decapsulation, which is why this doesn't need to share code with server-go/node's crypto.go (a
// separate main package anyway, and the node side — answer()/Prover — isn't ported here at all:
// ported entirely for test vectors in pop_test.go, not for a Go node to call against a Python relay
// or vice versa — that round trip is proven there against the real Python module).
package main

import (
	"crypto/ecdh"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"

	"crypto/mlkem"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	popXLen      = 32
	popKemPubLen = 1184
	popKemCtLen  = 1088
	popTagLen    = 16
	popPubLen    = popXLen + popKemPubLen

	popLifetime = 60 * time.Second
	popSkew     = 5 * time.Second
)

var popLabel = []byte("oneq-pop-v1")

// popServerKey mirrors oneqpop.server_key: the key a relay derives its challenges from, from the
// secret every relay of a federation shares (the same `secret` used for tokens/federation/admin).
func popServerKey(secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("oneq proof of possession server key"))
	return mac.Sum(nil)
}

func popKDF(ck, ikm []byte) []byte {
	r := hkdf.New(sha256.New, ikm, ck, []byte("tunsec-pq kdf"))
	out := make([]byte, 32)
	if _, err := r.Read(out); err != nil {
		panic(err) // HKDF-SHA256 for 32 bytes cannot fail
	}
	return out
}

func popBeU64(v int64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(v))
	return b
}

func popR(skey, nid, nonce []byte, exp int64) []byte {
	mac := hmac.New(sha256.New, skey)
	mac.Write([]byte("R"))
	mac.Write(nid)
	mac.Write(nonce)
	mac.Write(popBeU64(exp))
	return mac.Sum(nil)
}

func popKey(kKem, dh, nid, nonce []byte) []byte {
	labelHash := sha256.Sum256(popLabel)
	ikm := append(append(append([]byte{}, kKem...), dh...), nid...)
	ikm = append(ikm, nonce...)
	return popKDF(labelHash[:], ikm)
}

func popProof(r, nid, nonce []byte, exp int64) []byte {
	mac := hmac.New(sha256.New, r)
	mac.Write([]byte("proof"))
	mac.Write(nid)
	mac.Write(nonce)
	mac.Write(popBeU64(exp))
	return mac.Sum(nil)
}

type popChallenge struct {
	E     string `json:"e"`
	CT    string `json:"ct"`
	Nonce string `json:"nonce"`
	Exp   int64  `json:"exp"`
	Enc   string `json:"enc"`
}

// MakeChallenge mirrors oneqpop.make_challenge: a challenge only the holder of the private key
// behind `pub` can answer (that answering happens on the node, not ported here — see the header).
func MakeChallenge(skey, pub []byte, now time.Time) (*popChallenge, error) {
	if len(pub) != popPubLen {
		return nil, errors.New("bad public key")
	}
	xs, kems := pub[:popXLen], pub[popXLen:]
	nid := sha256.Sum256(pub)
	nonce := make([]byte, 16)
	if _, err := cryptorand.Read(nonce); err != nil {
		return nil, err
	}
	exp := now.Add(popLifetime).Unix()

	ek, err := ecdh.X25519().GenerateKey(cryptorand.Reader)
	if err != nil {
		return nil, err
	}
	kemPub, err := mlkem.NewEncapsulationKey768(kems)
	if err != nil {
		return nil, err
	}
	kKem, ct := kemPub.Encapsulate()
	xPub, err := ecdh.X25519().NewPublicKey(xs)
	if err != nil {
		return nil, err
	}
	dh, err := ek.ECDH(xPub)
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.New(popKey(kKem, dh, nid[:16], nonce))
	if err != nil {
		return nil, err
	}
	aad := append(append(append([]byte{}, nid[:16]...), nonce...), popBeU64(exp)...)
	enc := aead.Seal(nil, make([]byte, 12), popR(skey, nid[:16], nonce, exp), aad)

	return &popChallenge{
		E:     base64.StdEncoding.EncodeToString(ek.PublicKey().Bytes()),
		CT:    base64.StdEncoding.EncodeToString(ct),
		Nonce: base64.StdEncoding.EncodeToString(nonce),
		Exp:   exp,
		Enc:   base64.StdEncoding.EncodeToString(enc),
	}, nil
}

type popProofMsg struct {
	Nonce string `json:"nonce"`
	Exp   int64  `json:"exp"`
	Proof string `json:"proof"`
}

// VerifyPoP mirrors oneqpop.verify: is `pop` a valid, unexpired proof for node nidHex?
func VerifyPoP(skey []byte, nidHex string, pop *popProofMsg, now time.Time) bool {
	if pop == nil || len(nidHex) != 32 {
		return false
	}
	nid, err := hex.DecodeString(nidHex)
	if err != nil || len(nid) != 16 {
		return false
	}
	nonce, err1 := base64.StdEncoding.DecodeString(pop.Nonce)
	proof, err2 := base64.StdEncoding.DecodeString(pop.Proof)
	if err1 != nil || err2 != nil || len(nonce) != 16 || len(proof) != 32 {
		return false
	}
	t := now.Unix()
	if int64(pop.Exp) < t-int64(popSkew.Seconds()) || int64(pop.Exp) > t+int64(popLifetime.Seconds())+int64(popSkew.Seconds()) {
		return false
	}
	want := popProof(popR(skey, nid, nonce, pop.Exp), nid, nonce, pop.Exp)
	return hmac.Equal(proof, want)
}
