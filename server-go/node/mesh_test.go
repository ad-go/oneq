package main

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

// TestInitiatorDecisionUsesRawPub guards against a real bug found 2026-11-09 installing on real
// infrastructure: addPeer used to decide initiator/responder by comparing NodeID() (the SHA-256
// hash of the public key), while oneqnode.py (self.me.pub < pub, line ~1155) and the Rust client
// (engine.rs's me_pub < m.pub_key) both compare the raw public key. A hash's byte order has no
// relation to its input's, so the two rules could and did disagree — with a real peer, both sides
// each concluding "I'm the responder" and nobody ever sending the first INIT. This constructs a
// pub deliberately chosen so the two rules disagree, and checks addPeer follows the raw-pub rule.
func TestInitiatorDecisionUsesRawPub(t *testing.T) {
	me, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	myNodeID := me.NodeID()

	// Find a pub (same length as a real one) that is lexicographically LESS than me.Pub (so the
	// correct, raw-pub rule makes *me* the responder) but whose NodeID (sha256 hash) is GREATER
	// than mine (so the old, buggy hash-based rule would have made me the initiator instead).
	var peerPub []byte
	base := make([]byte, pubLen)
	copy(base, me.Pub)
	base[0] = 0 // forces peerPub < me.Pub lexicographically regardless of me.Pub[0], unless it's already 0
	if me.Pub[0] == 0 {
		t.Skip("me.Pub[0] happened to be 0, can't force an ordering this cheaply; rerun")
	}
	for b := 0; b < 256; b++ {
		base[len(base)-1] = byte(b)
		h := sha256.Sum256(base)
		candidateID := h[:16]
		if bytes.Compare(candidateID, myNodeID) > 0 {
			peerPub = append([]byte{}, base...)
			break
		}
	}
	if peerPub == nil {
		t.Fatal("couldn't find a disagreeing pub in 256 tries (statistically shouldn't happen)")
	}

	peerPubHash := sha256.Sum256(peerPub)
	peerNodeID := peerPubHash[:16]

	correctByRawPub := bytes.Compare(me.Pub, peerPub) < 0 // false: peerPub < me.Pub
	wrongByNodeID := bytes.Compare(myNodeID, peerNodeID) < 0 // true, by construction
	if correctByRawPub == wrongByNodeID {
		t.Fatal("test construction failed to produce a disagreeing case")
	}
	if correctByRawPub != false {
		t.Fatal("test construction bug: expected the raw-pub rule to say responder (false)")
	}

	mn := &meshNode{me: me, byID: map[string]*peerConn{}, byIP: map[string]*peerConn{}, byDirectAddr: map[string]*peerConn{}}
	p := mn.addPeer(peerNodeID, peerPub, nil, "")
	// If this were still comparing NodeID (the bug), p.initiator would be true here, and addPeer
	// would have already called sendInit on a nil mux and panicked before we got this far.
	if p.initiator {
		t.Fatal("addPeer decided initiator=true using the old NodeID-based rule; expected false (raw-pub rule)")
	}
}
