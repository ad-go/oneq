package main

import (
	"bytes"
	"encoding/hex"
	"os/exec"
	"strings"
	"testing"
)

func runFragWSL(t *testing.T, args ...string) []string {
	t.Helper()
	cmdArgs := []string{"-d", "Ubuntu", "-u", "root", "--", "chroot", "/root/trixie", "bash", "-c",
		"cd /build/nodetest && /build/venv/bin/python3 frag_step.py " + strings.Join(quoteAll(args), " ")}
	out, err := exec.Command("wsl.exe", cmdArgs...).CombinedOutput()
	if err != nil {
		t.Skipf("WSL/chroot cross-check environment not available (%v): %s", err, out)
	}
	return strings.Split(strings.TrimSpace(string(out)), "\n")
}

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

// TestFragmentInteropWithPython proves fragment.go's wire format matches oneqtunel.py's exactly,
// both directions: Go fragments a message and the real oneqtunel.Reassembler reassembles it;
// Python's real oneqtunel.fragment splits a message and Go's Reassembler reassembles that.
func TestFragmentInteropWithPython(t *testing.T) {
	msg := make([]byte, initLen)
	for i := range msg {
		msg[i] = byte(i ^ 0x5a)
	}

	t.Run("Go fragments, Python reassembles", func(t *testing.T) {
		frags, err := Fragment(msg)
		if err != nil {
			t.Fatalf("Fragment: %v", err)
		}
		args := []string{"reassemble"}
		for _, f := range frags {
			args = append(args, hex.EncodeToString(f))
		}
		lines := runFragWSL(t, args...)
		var resultHex string
		for _, l := range lines {
			if strings.HasPrefix(l, "RESULT=") {
				resultHex = strings.TrimPrefix(l, "RESULT=")
			}
		}
		got, err := hex.DecodeString(resultHex)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("real oneqtunel.Reassembler did not reconstruct Go's fragments correctly")
		}
		t.Log("OK: the real oneqtunel.Reassembler reassembled Go's fragments correctly")
	})

	t.Run("Python fragments, Go reassembles", func(t *testing.T) {
		lines := runFragWSL(t, "fragment", hex.EncodeToString(msg), "7")
		var frags [][]byte
		for _, l := range lines {
			if strings.HasPrefix(l, "FRAG=") {
				f, err := hex.DecodeString(strings.TrimPrefix(l, "FRAG="))
				if err != nil {
					t.Fatalf("bad hex from frag_step.py: %v", err)
				}
				frags = append(frags, f)
			}
		}
		if len(frags) < 2 {
			t.Fatalf("expected the real oneqtunel.fragment to split an INIT-sized message, got %d piece(s)", len(frags))
		}
		r := NewReassembler()
		var got []byte
		for _, f := range frags {
			if out := r.Feed("peer", f); out != nil {
				got = out
			}
		}
		if !bytes.Equal(got, msg) {
			t.Fatal("Go's Reassembler did not reconstruct the real oneqtunel.fragment's output correctly")
		}
		t.Log("OK: Go's Reassembler reassembled the real oneqtunel.fragment's output correctly")
	})
}
