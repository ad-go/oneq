// Fragmentation of handshake messages (INIT/RESP) for direct UDP mode, mirroring oneqtunel.py's
// fragment()/Reassembler exactly (wire format: FRAG_HDR ">BIBB" = type(0x15) + msg_id(u32 BE) +
// idx(u8) + total(u8), then up to FRAG_PAYLOAD bytes of the chunk). INIT (2349B) and RESP (2233B)
// are both bigger than MAX_DGRAM (1200B), so the real Python node ALWAYS fragments them on the
// wire — a direct-mode Go node that sent them as one raw UDP datagram (as this file did before
// 2026-11-09) could not actually interoperate with a real Python node over UDP, only internally
// between two Go instances (the crypto itself was still byte-compatible, see crypto_test.go — this
// was a framing gap, not a crypto one). DATA packets are never fragmented, in Python or here.
package main

import (
	"encoding/binary"
	"errors"
	"math/rand"
	"sync"
	"time"
)

const (
	tFrag       = 0x15
	maxDgram    = 1200
	fragHdrLen  = 1 + 4 + 1 + 1
	fragPayload = maxDgram - fragHdrLen
	maxFrags    = 4
)

var errTooLargeToFragment = errors.New("message too large to fragment")

// Fragment splits a handshake message into datagrams of at most maxDgram bytes, mirroring
// oneqtunel.fragment. Returns a single all-in-one-chunk datagram for anything that already fits
// (mirrors the "or [b'']" fallback in Python, which still wraps even an empty message in one FRAG
// datagram — never happens for INIT/RESP in practice, kept for fidelity).
func Fragment(msg []byte) ([][]byte, error) {
	msgID := rand.Uint32()
	var chunks [][]byte
	for i := 0; i < len(msg); i += fragPayload {
		end := i + fragPayload
		if end > len(msg) {
			end = len(msg)
		}
		chunks = append(chunks, msg[i:end])
	}
	if len(chunks) == 0 {
		chunks = [][]byte{{}}
	}
	if len(chunks) > maxFrags {
		return nil, errTooLargeToFragment
	}
	out := make([][]byte, len(chunks))
	for i, c := range chunks {
		hdr := make([]byte, fragHdrLen)
		hdr[0] = tFrag
		binary.BigEndian.PutUint32(hdr[1:5], msgID)
		hdr[5] = byte(i)
		hdr[6] = byte(len(chunks))
		out[i] = append(hdr, c...)
	}
	return out, nil
}

type reassemblyKey struct {
	src   string
	msgID uint32
}

type reassemblyEntry struct {
	expires time.Time
	total   int
	parts   map[int][]byte
	nbytes  int
}

// Reassembler mirrors oneqtunel.Reassembler: bounded reassembly (TTL, entry count, per-source
// entry count, total bytes) against a peer that could otherwise exhaust memory with bogus
// fragments — this is attacker-reachable (handshake fragments arrive before any session exists).
type Reassembler struct {
	ttl        time.Duration
	maxEntries int
	maxPerSrc  int
	maxBytes   int

	mu      sync.Mutex
	entries map[reassemblyKey]*reassemblyEntry
	bytes   int
}

func NewReassembler() *Reassembler {
	return &Reassembler{
		ttl: 5 * time.Second, maxEntries: 16, maxPerSrc: 4, maxBytes: 64 * 1024,
		entries: map[reassemblyKey]*reassemblyEntry{},
	}
}

func (r *Reassembler) gc(now time.Time) {
	for k, e := range r.entries {
		if !e.expires.After(now) {
			r.drop(k)
		}
	}
}

func (r *Reassembler) drop(k reassemblyKey) {
	if e, ok := r.entries[k]; ok {
		r.bytes -= e.nbytes
		delete(r.entries, k)
	}
}

// Feed consumes one FRAG datagram from src and returns the reassembled message once every
// fragment of it has arrived, or nil while incomplete (or on a malformed/bogus datagram).
func (r *Reassembler) Feed(src string, dgram []byte) []byte {
	if len(dgram) > maxDgram || len(dgram) < fragHdrLen || dgram[0] != tFrag {
		return nil
	}
	msgID := binary.BigEndian.Uint32(dgram[1:5])
	idx, total := int(dgram[5]), int(dgram[6])
	body := dgram[fragHdrLen:]
	if total < 1 || total > maxFrags || idx >= total {
		return nil
	}
	if idx < total-1 && len(body) != fragPayload { // only the last fragment may be short
		return nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	r.gc(now)
	key := reassemblyKey{src, msgID}
	e, ok := r.entries[key]
	if !ok {
		if len(r.entries) >= r.maxEntries {
			return nil
		}
		fromSrc := 0
		for k := range r.entries {
			if k.src == src {
				fromSrc++
			}
		}
		if fromSrc >= r.maxPerSrc {
			return nil
		}
		e = &reassemblyEntry{expires: now.Add(r.ttl), total: total, parts: map[int][]byte{}}
		r.entries[key] = e
	} else if e.total != total {
		r.drop(key)
		return nil
	}
	if _, dup := e.parts[idx]; dup {
		return nil
	}
	if r.bytes+len(body) > r.maxBytes {
		return nil
	}
	e.parts[idx] = append([]byte{}, body...)
	e.nbytes += len(body)
	r.bytes += len(body)
	if len(e.parts) != e.total {
		return nil
	}
	msg := make([]byte, 0, e.nbytes)
	for i := 0; i < e.total; i++ {
		msg = append(msg, e.parts[i]...)
	}
	r.drop(key)
	return msg
}
