package main

import (
	"bytes"
	"crypto/sha256"
	"net"
	"testing"
	"time"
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

	correctByRawPub := bytes.Compare(me.Pub, peerPub) < 0    // false: peerPub < me.Pub
	wrongByNodeID := bytes.Compare(myNodeID, peerNodeID) < 0 // true, by construction
	if correctByRawPub == wrongByNodeID {
		t.Fatal("test construction failed to produce a disagreeing case")
	}
	if correctByRawPub != false {
		t.Fatal("test construction bug: expected the raw-pub rule to say responder (false)")
	}

	mn := newTestMeshNode(me, nil)
	p := mn.addPeer(peerNodeID, peerPub, nil, nil, "")
	// If this were still comparing NodeID (the bug), p.initiator would be true here, and addPeer
	// would have already called sendInit on a nil mux and panicked before we got this far.
	if p.initiator {
		t.Fatal("addPeer decided initiator=true using the old NodeID-based rule; expected false (raw-pub rule)")
	}
}

func newTestMeshNode(me *Identity, myMAC []byte) *meshNode {
	return &meshNode{
		me: me, myMAC: myMAC,
		byID: map[string]*peerConn{}, byIP: map[string]*peerConn{}, byMAC: map[string]*peerConn{},
		byDirectAddr: map[string]*peerConn{},
	}
}

func mustMAC(s string) []byte {
	mac, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return mac
}

// TestAcceptFrameRejectsSpoofedMAC guards the anti-spoofing checks ported from oneqnode.py's
// _deliver (mesh.go's acceptFrame): a member may only send frames claiming its own MAC, never
// another known member's and never ours — otherwise one member could impersonate another on the
// virtual Ethernet segment just by setting the source MAC of a frame it forwards.
func TestAcceptFrameRejectsSpoofedMAC(t *testing.T) {
	me, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	myMAC := mustMAC("02:00:00:00:00:01")
	mn := newTestMeshNode(me, myMAC)

	victimMAC := mustMAC("02:00:00:00:00:02")
	victim := mn.addPeer([]byte("victim_node_id16"), make([]byte, pubLen), victimMAC, nil, "")

	attackerMAC := mustMAC("02:00:00:00:00:03")
	attacker := mn.addPeer([]byte("attack_node_id16"), make([]byte, pubLen), attackerMAC, nil, "")

	frame := func(srcMAC []byte) []byte {
		f := make([]byte, 14)
		copy(f[0:6], mustMAC("02:00:00:00:00:ff")) // dst doesn't matter for this check
		copy(f[6:12], srcMAC)
		return f
	}

	if mn.acceptFrame(attacker, frame(victimMAC)) {
		t.Fatal("accepted a frame from attacker claiming victim's MAC as source — spoofing not caught")
	}
	if mn.acceptFrame(attacker, frame(myMAC)) {
		t.Fatal("accepted a frame claiming this node's own MAC as source — spoofing not caught")
	}
	if !mn.acceptFrame(attacker, frame(attackerMAC)) {
		t.Fatal("rejected a frame from attacker claiming its own MAC — should be accepted")
	}
	if !mn.acceptFrame(victim, frame(victimMAC)) {
		t.Fatal("rejected a frame from victim claiming its own MAC — should be accepted")
	}

	unknownMAC := mustMAC("02:00:00:00:00:09") // a host bridged behind attacker, not a mesh member
	if !mn.acceptFrame(attacker, frame(unknownMAC)) {
		t.Fatal("rejected a frame with an unlearned source MAC — should be accepted (no owner recorded)")
	}
}

// TestTickDoesNotRetryWhileInitPending guards against a real livelock found 2026-11-09 installing
// on real infrastructure: tick() used to retry an INIT purely on hsRetry spacing, with no regard for
// whether the previous one was ever answered. Under any round trip slower than hsRetry (5s) — seen
// for real, a relay busy with several peers' renewals at once — every retry discards the one
// in-flight reply that would have succeeded, forever: a session that can never actually renew. This
// checks tick() does NOT send another INIT while one from less than initPendingTimeout ago is still
// outstanding (pendingInit != nil) — if it did, sendInit would call mn.mux.SendTo on a nil mux here
// and panic, same technique as TestInitiatorDecisionUsesRawPub.
func TestTickDoesNotRetryWhileInitPending(t *testing.T) {
	me, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mn := newTestMeshNode(me, nil)
	p := &peerConn{
		id: []byte("some_peer_node_id"[:16]), idHex: "x", pub: make([]byte, pubLen), initiator: true,
		pendingInit: &InitState{},                             // an INIT sent a while ago, no RESP yet
		lastInit:    time.Now().Add(-(hsRetry + time.Second)), // past hsRetry, well under initPendingTimeout
	}
	mn.tick(p, time.Now()) // must not call sendInit (nil mux would panic) while pendingInit is set
	if p.pendingInit == nil {
		t.Fatal("tick cleared pendingInit on its own — should only sendInit/RespConsume do that")
	}
}
