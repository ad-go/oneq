// tunmesh-pq/v2 wire protocol (see server/meshproto.py's docstring for the exact format): the
// hybrid X25519 + ML-KEM-768 handshake (INIT/RESP) and ChaCha20-Poly1305 transport encryption
// (DATA), ported line-for-line from meshproto.py + the primitives it reuses from oneqtunel.py
// (H, kdf, aead_encrypt/decrypt, ReplayWindow). See crypto_test.go for interop proof against the
// real Python code: a Go-built INIT is consumed correctly by meshproto.init_consume, and a
// Python-built RESP is consumed correctly by respConsume here.
package main

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	xLen      = 32
	kemPubLen = 1184
	kemCtLen  = 1088
	tsLen     = 8
	tagLen    = 16
	pubLen    = xLen + kemPubLen // 1216

	mInit = 0x21
	mResp = 0x22
	mData = 0x23
	mRly  = 0x24

	initLen = 1 + 4 + 16 + xLen + kemPubLen + kemCtLen + tsLen + tagLen // 2349
	respLen = 1 + 4 + 4 + xLen + 2*kemCtLen + tagLen                   // 2233
	dataHdr = 13

	rejectAfter = 180 * time.Second
	maxCounter  = 1 << 60
)

var label = []byte("tunmesh-pq/v2 hybrid X25519+ML-KEM-768 ChaCha20Poly1305 SHA256 L2")

var ErrHandshake = errors.New("handshake failed")

// --- Identity: hybrid static key, matching server/oneqtunel.py's Identity / X25519+ML-KEM-768. ---

type Identity struct {
	xPriv *ecdh.PrivateKey
	dk    *mlkem.DecapsulationKey768
	Pub   []byte // x25519 pub (32) || ML-KEM-768 encapsulation key (1184) = 1216 bytes
}

func GenerateIdentity() (*Identity, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return assembleIdentity(xPriv, dk), nil
}

func assembleIdentity(xPriv *ecdh.PrivateKey, dk *mlkem.DecapsulationKey768) *Identity {
	pub := append(append([]byte{}, xPriv.PublicKey().Bytes()...), dk.EncapsulationKey().Bytes()...)
	return &Identity{xPriv: xPriv, dk: dk, Pub: pub}
}

// IdentityFromBytes mirrors oneqtunel.Identity.from_bytes/to_bytes: 32-byte raw X25519 private key +
// 64-byte ML-KEM-768 seed (FIPS 203's standardized KeyGen_internal(seed) is deterministic, and
// crypto/mlkem.NewDecapsulationKey768 takes the same compact seed Python's `cryptography` library
// stores — unlike the Rust client, which needs the fully expanded 2400-byte key and so cannot load a
// Python-generated identity at all; see crypto_test.go for the proof this round-trips byte-for-byte).
func IdentityFromBytes(b []byte) (*Identity, error) {
	if len(b) != xLen+64 {
		return nil, errors.New("bad private key length")
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(b[:xLen])
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.NewDecapsulationKey768(b[xLen:])
	if err != nil {
		return nil, err
	}
	return assembleIdentity(xPriv, dk), nil
}

// ToBytes is the inverse of IdentityFromBytes.
func (id *Identity) ToBytes() []byte {
	return append(append([]byte{}, id.xPriv.Bytes()...), id.dk.Bytes()...)
}

func (id *Identity) NodeID() []byte { return NodeID(id.Pub) }

func NodeID(pub []byte) []byte {
	h := sha256.Sum256(pub)
	return h[:16]
}

func splitPub(pub []byte) (x, kem []byte) { return pub[:xLen], pub[xLen:] }

// --- primitives: H, kdf, aead_encrypt/decrypt — same formulas as oneqtunel.py. ---

func H(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// kdf mirrors oneqtunel.kdf: HKDF-SHA256(salt=ck, info="tunsec-pq kdf"), n bytes of output.
func kdf(ck, ikm []byte, n int) []byte {
	r := hkdf.New(sha256.New, ikm, ck, []byte("tunsec-pq kdf"))
	out := make([]byte, n)
	if _, err := io.ReadFull(r, out); err != nil {
		panic(err) // HKDF only fails if n is absurdly large; never happens here
	}
	return out
}

var zeroNonce12 = make([]byte, 12)

func aeadEncrypt(key, plaintext, aad []byte) []byte {
	c, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	return c.Seal(nil, zeroNonce12, plaintext, aad)
}

func aeadDecrypt(key, ct, aad []byte) ([]byte, error) {
	c, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return c.Open(nil, zeroNonce12, ct, aad)
}

// --- handshake: INIT (initiator -> responder), RESP (responder -> initiator). ---

type InitState struct {
	ck, h []byte
	e     *ecdh.PrivateKey
	dk    *mlkem.DecapsulationKey768
	idx   uint32
}

// InitCreate mirrors meshproto.init_create.
func InitCreate(me *Identity, peerPub []byte, myIdx uint32, nowUs int64) ([]byte, *InitState, error) {
	xr, kemr := splitPub(peerPub)
	header := make([]byte, 21)
	header[0] = mInit
	binary.BigEndian.PutUint32(header[1:5], myIdx)
	copy(header[5:21], me.NodeID())

	ck := H(label)
	h := H(ck, me.Pub, peerPub, header)

	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	E := e.PublicKey().Bytes()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	ek := dk.EncapsulationKey().Bytes()

	peerKEM, err := mlkem.NewEncapsulationKey768(kemr)
	if err != nil {
		return nil, nil, err
	}
	kSR, ctSR := peerKEM.Encapsulate()

	h = H(h, E, ek, ctSR)

	xrKey, err := ecdh.X25519().NewPublicKey(xr)
	if err != nil {
		return nil, nil, err
	}
	dh1, err := e.ECDH(xrKey)
	if err != nil {
		return nil, nil, err
	}
	dh2, err := me.xPriv.ECDH(xrKey)
	if err != nil {
		return nil, nil, err
	}

	okm := kdf(ck, concat(kSR, dh1, dh2, h), 64)
	ck2, k1 := okm[:32], okm[32:]

	ts := make([]byte, tsLen)
	if nowUs == 0 {
		nowUs = time.Now().UnixMicro()
	}
	binary.BigEndian.PutUint64(ts, uint64(nowUs))
	enc := aeadEncrypt(k1, ts, h)
	h = H(h, enc)

	msg := concat(header, E, ek, ctSR, enc)
	if len(msg) != initLen {
		panic("bad INIT length")
	}
	return msg, &InitState{ck: ck2, h: h, e: e, dk: dk, idx: myIdx}, nil
}

// InitConsume mirrors meshproto.init_consume. Returns (tsUs, ck, h, E, ek, senderIdx).
func InitConsume(me *Identity, peerPub, msg []byte) (int64, []byte, []byte, []byte, []byte, uint32, error) {
	if len(msg) != initLen || msg[0] != mInit {
		return 0, nil, nil, nil, nil, 0, ErrHandshake
	}
	header := msg[:21]
	senderIdx := binary.BigEndian.Uint32(msg[1:5])
	if !bytesEqual(msg[5:21], NodeID(peerPub)) {
		return 0, nil, nil, nil, nil, 0, ErrHandshake
	}
	o := 21
	E := msg[o : o+xLen]
	o += xLen
	ek := msg[o : o+kemPubLen]
	o += kemPubLen
	ctSR := msg[o : o+kemCtLen]
	o += kemCtLen
	enc := msg[o:]

	xi, _ := splitPub(peerPub)
	ck := H(label)
	h := H(ck, peerPub, me.Pub, header)
	h = H(h, E, ek, ctSR)

	kSR, err := me.dk.Decapsulate(ctSR)
	if err != nil {
		return 0, nil, nil, nil, nil, 0, ErrHandshake
	}
	EKey, err := ecdh.X25519().NewPublicKey(E)
	if err != nil {
		return 0, nil, nil, nil, nil, 0, ErrHandshake
	}
	xiKey, err := ecdh.X25519().NewPublicKey(xi)
	if err != nil {
		return 0, nil, nil, nil, nil, 0, ErrHandshake
	}
	dh1, err := me.xPriv.ECDH(EKey)
	if err != nil {
		return 0, nil, nil, nil, nil, 0, ErrHandshake
	}
	dh2, err := me.xPriv.ECDH(xiKey)
	if err != nil {
		return 0, nil, nil, nil, nil, 0, ErrHandshake
	}
	okm := kdf(ck, concat(kSR, dh1, dh2, h), 64)
	ck2, k1 := okm[:32], okm[32:]
	ts, err := aeadDecrypt(k1, enc, h)
	if err != nil {
		return 0, nil, nil, nil, nil, 0, ErrHandshake
	}
	h = H(h, enc)
	return int64(binary.BigEndian.Uint64(ts)), ck2, h, E, ek, senderIdx, nil
}

// RespCreate mirrors meshproto.resp_create. Returns (msg, sendKey, recvKey).
func RespCreate(me *Identity, peerPub, ck, h, Ei, ekE []byte, myIdx, peerIdx uint32) ([]byte, []byte, []byte, error) {
	xi, kemi := splitPub(peerPub)
	header := make([]byte, 9)
	header[0] = mResp
	binary.BigEndian.PutUint32(header[1:5], myIdx)
	binary.BigEndian.PutUint32(header[5:9], peerIdx)

	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	E := e.PublicKey().Bytes()

	ekEKey, err := mlkem.NewEncapsulationKey768(ekE)
	if err != nil {
		return nil, nil, nil, err
	}
	kE, ctE := ekEKey.Encapsulate()
	kemiKey, err := mlkem.NewEncapsulationKey768(kemi)
	if err != nil {
		return nil, nil, nil, err
	}
	kSi, ctSi := kemiKey.Encapsulate()

	h2 := H(h, header, E, ctE, ctSi)

	EiKey, err := ecdh.X25519().NewPublicKey(Ei)
	if err != nil {
		return nil, nil, nil, err
	}
	xiKey, err := ecdh.X25519().NewPublicKey(xi)
	if err != nil {
		return nil, nil, nil, err
	}
	dhEE, err := e.ECDH(EiKey)
	if err != nil {
		return nil, nil, nil, err
	}
	dhSE, err := e.ECDH(xiKey)
	if err != nil {
		return nil, nil, nil, err
	}

	okm := kdf(ck, concat(kE, kSi, dhEE, dhSE, h2), 64)
	ck2, k2 := okm[:32], okm[32:]
	enc := aeadEncrypt(k2, nil, h2)
	h2 = H(h2, enc)

	msg := concat(header, E, ctE, ctSi, enc)
	if len(msg) != respLen {
		panic("bad RESP length")
	}
	t := kdf(ck2, nil, 64)
	return msg, t[32:], t[:32], nil // (send_key, recv_key) = (t[32:], t[:32]), matching resp_create
}

// RespPeek mirrors meshproto.resp_peek: (senderIdx, receiverIdx) from an unauthenticated RESP.
func RespPeek(msg []byte) (uint32, uint32, bool) {
	if len(msg) != respLen || msg[0] != mResp {
		return 0, 0, false
	}
	return binary.BigEndian.Uint32(msg[1:5]), binary.BigEndian.Uint32(msg[5:9]), true
}

// RespConsume mirrors meshproto.resp_consume. Returns (sendKey, recvKey, peerIdx).
func RespConsume(me *Identity, st *InitState, msg []byte) ([]byte, []byte, uint32, error) {
	if len(msg) != respLen || msg[0] != mResp {
		return nil, nil, 0, ErrHandshake
	}
	peerIdx := binary.BigEndian.Uint32(msg[1:5])
	myIdx := binary.BigEndian.Uint32(msg[5:9])
	if myIdx != st.idx {
		return nil, nil, 0, ErrHandshake
	}
	header := msg[:9]
	o := 9
	E := msg[o : o+xLen]
	o += xLen
	ctE := msg[o : o+kemCtLen]
	o += kemCtLen
	ctSi := msg[o : o+kemCtLen]
	o += kemCtLen
	enc := msg[o:]

	h := H(st.h, header, E, ctE, ctSi)
	kE, err := st.dk.Decapsulate(ctE)
	if err != nil {
		return nil, nil, 0, ErrHandshake
	}
	kSi, err := me.dk.Decapsulate(ctSi)
	if err != nil {
		return nil, nil, 0, ErrHandshake
	}
	ErKey, err := ecdh.X25519().NewPublicKey(E)
	if err != nil {
		return nil, nil, 0, ErrHandshake
	}
	dhEE, err := st.e.ECDH(ErKey)
	if err != nil {
		return nil, nil, 0, ErrHandshake
	}
	dhSE, err := me.xPriv.ECDH(ErKey)
	if err != nil {
		return nil, nil, 0, ErrHandshake
	}
	okm := kdf(st.ck, concat(kE, kSi, dhEE, dhSE, h), 64)
	ck, k2 := okm[:32], okm[32:]
	if _, err := aeadDecrypt(k2, enc, h); err != nil {
		return nil, nil, 0, ErrHandshake
	}
	t := kdf(ck, nil, 64)
	return t[:32], t[32:], peerIdx, nil
}

// --- transport: MSession, matching meshproto.MSession exactly (DATA/RLY framing, replay window). ---

// replayWindowBits matches oneqtunel.ReplayWindow's default size=1024 (Python's arbitrary-precision
// int holds the mask natively; Go needs an explicit word array for the same 1024-bit window).
const replayWindowBits = 1024
const replayWindowWords = replayWindowBits / 64

type ReplayWindow struct {
	top  int64
	bits [replayWindowWords]uint64
}

func NewReplayWindow() *ReplayWindow { return &ReplayWindow{top: -1} }

func (w *ReplayWindow) getBit(d int64) bool {
	return (w.bits[d/64]>>uint(d%64))&1 == 1
}

func (w *ReplayWindow) setBit(d int64) {
	w.bits[d/64] |= 1 << uint(d%64)
}

// shiftLeft shifts the whole bit array left by n bits (n in [1, replayWindowBits)), discarding
// bits shifted past the top — same effect as Python's `(self.bits << n) & self.mask`.
func (w *ReplayWindow) shiftLeft(n int64) {
	wordShift := int(n / 64)
	bitShift := uint(n % 64)
	var out [replayWindowWords]uint64
	for i := replayWindowWords - 1; i >= 0; i-- {
		srcIdx := i - wordShift
		if srcIdx < 0 {
			continue
		}
		v := w.bits[srcIdx] << bitShift
		if bitShift > 0 && srcIdx-1 >= 0 {
			v |= w.bits[srcIdx-1] >> (64 - bitShift)
		}
		out[i] = v
	}
	w.bits = out
}

func (w *ReplayWindow) Check(c int64) bool {
	if c > w.top {
		return true
	}
	d := w.top - c
	if d < 0 || d >= replayWindowBits {
		return false
	}
	return !w.getBit(d)
}

func (w *ReplayWindow) Update(c int64) {
	if c > w.top {
		if w.top < 0 {
			w.bits = [replayWindowWords]uint64{}
			w.setBit(0)
		} else {
			shift := c - w.top
			if shift >= replayWindowBits {
				w.bits = [replayWindowWords]uint64{}
			} else {
				w.shiftLeft(shift)
			}
			w.setBit(0)
		}
		w.top = c
	} else {
		w.setBit(w.top - c)
	}
}

type MSession struct {
	sendKey, recvKey    []byte
	Initiator           bool
	LocalIdx, RemoteIdx uint32
	created             time.Time
	ctr                 uint64
	window              *ReplayWindow
}

func NewMSession(sendKey, recvKey []byte, initiator bool, localIdx, remoteIdx uint32) *MSession {
	return &MSession{sendKey: sendKey, recvKey: recvKey, Initiator: initiator,
		LocalIdx: localIdx, RemoteIdx: remoteIdx, created: time.Now(), window: NewReplayWindow()}
}

func (s *MSession) Age() time.Duration { return time.Since(s.created) }
func (s *MSession) Usable() bool       { return s.Age() < rejectAfter && s.ctr < maxCounter }

func (s *MSession) Encrypt(payload []byte, typ byte) ([]byte, error) {
	if !s.Usable() {
		return nil, errors.New("session expired")
	}
	hdr := make([]byte, dataHdr)
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:5], s.RemoteIdx)
	binary.BigEndian.PutUint64(hdr[5:13], s.ctr)
	s.ctr++
	nonce := append(make([]byte, 4), hdr[5:]...)
	c, err := chacha20poly1305.New(s.sendKey)
	if err != nil {
		return nil, err
	}
	return append(hdr, c.Seal(nil, nonce, payload, hdr)...), nil
}

func (s *MSession) Decrypt(pkt []byte) []byte {
	if len(pkt) < dataHdr+tagLen || (pkt[0] != mData && pkt[0] != mRly) || s.Age() >= rejectAfter {
		return nil
	}
	ctr := int64(binary.BigEndian.Uint64(pkt[5:13]))
	if !s.window.Check(ctr) {
		return nil
	}
	nonce := append(make([]byte, 4), pkt[5:13]...)
	c, err := chacha20poly1305.New(s.recvKey)
	if err != nil {
		return nil
	}
	// dst is non-nil on purpose: an empty packet (keepalive) must not come back as nil, which means "refused"
	pt, err := c.Open([]byte{}, nonce, pkt[13:], pkt[:13])
	if err != nil {
		return nil
	}
	s.window.Update(ctr)
	return pt
}

func DataReceiverIndex(pkt []byte) (uint32, bool) {
	if len(pkt) < dataHdr+tagLen || (pkt[0] != mData && pkt[0] != mRly) {
		return 0, false
	}
	return binary.BigEndian.Uint32(pkt[1:5]), true
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
