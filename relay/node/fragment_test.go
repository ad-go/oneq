package main

import (
	"bytes"
	"testing"
)

func TestFragmentReassembleRoundTrip(t *testing.T) {
	msg := make([]byte, initLen) // the actual size of a real INIT message
	for i := range msg {
		msg[i] = byte(i)
	}
	frags, err := Fragment(msg)
	if err != nil {
		t.Fatalf("Fragment: %v", err)
	}
	if len(frags) < 2 {
		t.Fatalf("expected an INIT-sized message to need more than one fragment, got %d", len(frags))
	}
	for _, f := range frags {
		if len(f) > maxDgram {
			t.Fatalf("fragment of %d bytes exceeds maxDgram (%d)", len(f), maxDgram)
		}
	}

	r := NewReassembler()
	var got []byte
	for _, f := range frags {
		if out := r.Feed("peer", f); out != nil {
			got = out
		}
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("reassembled message does not match: got %d bytes, want %d", len(got), len(msg))
	}

	t.Run("out of order", func(t *testing.T) {
		r := NewReassembler()
		var got []byte
		for i := len(frags) - 1; i >= 0; i-- {
			if out := r.Feed("peer", frags[i]); out != nil {
				got = out
			}
		}
		if !bytes.Equal(got, msg) {
			t.Fatal("reassembly failed when fragments arrived out of order")
		}
	})

	t.Run("duplicate fragment ignored", func(t *testing.T) {
		r := NewReassembler()
		r.Feed("peer", frags[0])
		if out := r.Feed("peer", frags[0]); out != nil {
			t.Fatal("feeding a duplicate fragment should not complete the message")
		}
	})
}
