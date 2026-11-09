// Proof of possession, client side: answering a relay's challenge from PUT .../nodes/{nid}/challenge
// so registration succeeds against a relay with -require-pop (every real deployment: oneqrelay.py's
// own default is already true in practice, and server-go's z/x/y all run with it on). Mirrors
// oneqpop.py's Prover.fresh()/answer from the holder's side — the relay-side math (pop.go) already
// exists in this repo but only as the relay's half plus Python-only interop test vectors; this is the
// first time a Go *node* actually answers a challenge instead of just verifying one.
package main

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

var popLabel = []byte("oneq-pop-v1")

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

// popChallenge is the body of a relay's POST .../nodes/{nid}/challenge response (server-go's
// pop.go's popChallenge, and oneqpop.py's make_challenge, same field names on the wire).
type popChallenge struct {
	E     string `json:"e"`
	CT    string `json:"ct"`
	Nonce string `json:"nonce"`
	Exp   int64  `json:"exp"`
	Enc   string `json:"enc"`
}

// popProofMsg is the "pop" field a PUT .../nodes/{nid} body carries once answered.
type popProofMsg struct {
	Nonce string `json:"nonce"`
	Exp   int64  `json:"exp"`
	Proof string `json:"proof"`
}

// answerChallenge mirrors oneqpop.py's Prover.answer: only the holder of the private key behind
// `me.Pub` can decrypt a challenge addressed to it, so answering one proves possession without the
// relay ever seeing (or needing) the private key itself.
func answerChallenge(me *Identity, nid []byte, ch *popChallenge) (*popProofMsg, error) {
	ePub, err := base64.StdEncoding.DecodeString(ch.E)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(ch.CT)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(ch.Nonce)
	if err != nil {
		return nil, err
	}
	enc, err := base64.StdEncoding.DecodeString(ch.Enc)
	if err != nil {
		return nil, err
	}

	eKey, err := ecdh.X25519().NewPublicKey(ePub)
	if err != nil {
		return nil, err
	}
	dh, err := me.xPriv.ECDH(eKey)
	if err != nil {
		return nil, err
	}
	kKem, err := me.dk.Decapsulate(ct)
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.New(popKey(kKem, dh, nid, nonce))
	if err != nil {
		return nil, err
	}
	aad := append(append(append([]byte{}, nid...), nonce...), popBeU64(ch.Exp)...)
	r, err := aead.Open(nil, make([]byte, 12), enc, aad)
	if err != nil {
		return nil, errors.New("pop: challenge did not decrypt (wrong key, or not addressed to us)")
	}

	proof := popProof(r, nid, nonce, ch.Exp)
	return &popProofMsg{Nonce: ch.Nonce, Exp: ch.Exp, Proof: base64.StdEncoding.EncodeToString(proof)}, nil
}
