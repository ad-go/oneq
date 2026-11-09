// oneqnode-go: a minimal tunmesh-pq/v2 node (see crypto.go) with a real TUN interface, proving the
// full data path — not just the handshake math verified in crypto_test.go, but actual IP packets
// (a real `ping`) flowing TUN -> encrypt -> transport -> decrypt -> TUN between instances.
// Two modes: direct UDP P2P between exactly two instances (peer address and public key given on the
// command line / a file — handshake()/pumpTunToWire()/pumpWireToTun() below), or via a relay's
// /v1/relay WebSocket (2026-11-09: relayclient.go logs in and registers this node's key; mesh.go
// discovers every other community member and keeps a session per peer, routing TUN packets by the
// relay-allocated IPv4 destination — a real many-node mesh, not just a pair). Still missing either
// way: NAT traversal/STUN client, fragmentation, re-handshake, roaming. See README.md.
package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"golang.zx2c4.com/wireguard/tun"
)

func loadOrCreateIdentity(path string) (*Identity, error) {
	if b, err := os.ReadFile(path); err == nil {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return IdentityFromBytes(raw)
	}
	id, err := GenerateIdentity()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(id.ToBytes())+"\n"), 0600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path+".pub", []byte(base64.StdEncoding.EncodeToString(id.Pub)+"\n"), 0644); err != nil {
		return nil, err
	}
	return id, nil
}

func readPeerPub(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
}

func main() {
	ifname := flag.String("ifname", "oneq0", "TUN interface name")
	tunCIDR := flag.String("tun-ip", "", "address to assign the TUN interface, e.g. 10.10.0.1/24 (direct mode: required; relay mode: defaults to the relay-allocated address /24)")
	keyFile := flag.String("key-file", "node.key", "this node's identity (generated on first run; peer pub written to <key-file>.pub)")
	initiate := flag.Bool("initiate", false, "send the first INIT instead of waiting for one (direct mode only; exactly one side must set this)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	genKeyOnly := flag.Bool("genkey-only", false, "write -key-file (and its .pub) and exit, without needing -tun-ip/peer/relay flags")

	// direct P2P mode (exactly two instances)
	listen := flag.String("listen", "0.0.0.0:51820", "UDP listen address (direct mode)")
	peerAddr := flag.String("peer", "", "peer's UDP address, e.g. 127.0.0.1:51821 (direct mode)")
	peerPubFile := flag.String("peer-pub-file", "", "path to the peer's public key, its <key-file>.pub (direct mode)")

	// via-relay mode (any number of peers)
	relayURL := flag.String("relay-url", "", "a server-go relay's base URL, e.g. http://127.0.0.1:8088 (enables relay mode instead of direct)")
	community := flag.String("community", "oneq", "community name (relay mode)")
	user := flag.String("user", "", "relay account username (relay mode)")
	passwordFile := flag.String("password-file", "", "file containing the relay account password (relay mode; never pass a password on the command line)")
	peerNodeID := flag.String("peer-node-id", "", "32 hex chars: connect to only this community member instead of all of them (relay mode)")
	name := flag.String("name", "", "name to register this node under (relay mode; default: hostname)")

	flag.Parse()
	if *showVersion {
		fmt.Println("oneqnode-go " + Version)
		return
	}

	me, err := loadOrCreateIdentity(*keyFile)
	if err != nil {
		log.Fatalf("identity: %v", err)
	}
	log.Printf("node_id %x", me.NodeID())
	if *genKeyOnly {
		return
	}

	switch {
	case *relayURL != "":
		runRelayMode(me, *relayURL, *community, *user, *passwordFile, *peerNodeID, *name, *ifname, *tunCIDR)
	case *peerAddr != "" && *peerPubFile != "":
		runDirectMode(me, *peerAddr, *peerPubFile, *listen, *ifname, *tunCIDR, *initiate)
	default:
		log.Fatal("usage: either (-peer and -peer-pub-file) for direct mode, or (-relay-url, -user, -password-file) for relay mode")
	}
}

func hexID(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = hexdigits[c>>4]
		out[i*2+1] = hexdigits[c&0xf]
	}
	return string(out)
}

// --- direct UDP P2P mode: exactly two instances, peer given on the command line. ---

func runDirectMode(me *Identity, peerAddr, peerPubFile, listen, ifname, tunCIDR string, initiate bool) {
	peerPub, err := readPeerPub(peerPubFile)
	if err != nil {
		log.Fatalf("peer pub: %v", err)
	}
	if len(peerPub) != pubLen {
		log.Fatalf("peer pub: expected %d bytes, got %d", pubLen, len(peerPub))
	}
	log.Printf("peer node_id %x", NodeID(peerPub))
	if tunCIDR == "" {
		log.Fatal("-tun-ip is required in direct mode")
	}
	udpAddr, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		log.Fatalf("UDP listen %s: %v", listen, err)
	}
	remote, err := net.ResolveUDPAddr("udp", peerAddr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("UDP %s <-> peer %s", conn.LocalAddr(), remote)
	tr := &udpTransport{conn: conn, remote: remote}

	dev := createAndConfigureTUN(ifname, tunCIDR)
	sess := handshake(me, peerPub, tr, initiate)
	log.Printf("session established (local idx %d, remote idx %d)", sess.LocalIdx, sess.RemoteIdx)

	go pumpTunToWire(dev, tr, sess)
	pumpWireToTun(dev, tr, sess)
}

// handshake blocks until a session is established with the single configured peer (direct mode).
func handshake(me *Identity, peerPub []byte, tr transport, initiate bool) *MSession {
	myIdx := uint32(1)
	if initiate {
		msg, st, err := InitCreate(me, peerPub, myIdx, 0)
		if err != nil {
			log.Fatalf("InitCreate: %v", err)
		}
		for {
			if err := tr.Send(msg); err != nil {
				log.Fatalf("send INIT: %v", err)
			}
			data, err := recvWithTimeout(tr, 2*time.Second)
			if err != nil {
				log.Printf("waiting for RESP: %v, retrying", err)
				continue
			}
			sendKey, recvKey, peerIdx, err := RespConsume(me, st, data)
			if err != nil {
				log.Printf("bad RESP (%v), retrying", err)
				continue
			}
			return NewMSession(sendKey, recvKey, true, myIdx, peerIdx)
		}
	}
	for {
		data, err := tr.Recv()
		if err != nil {
			log.Fatalf("read: %v", err)
		}
		_, ck, h, E, ek, senderIdx, err := InitConsume(me, peerPub, data)
		if err != nil {
			continue // not a (valid) INIT yet; keep waiting
		}
		msg, sendKey, recvKey, err := RespCreate(me, peerPub, ck, h, E, ek, myIdx, senderIdx)
		if err != nil {
			log.Fatalf("RespCreate: %v", err)
		}
		if err := tr.Send(msg); err != nil {
			log.Fatalf("send RESP: %v", err)
		}
		return NewMSession(sendKey, recvKey, false, myIdx, senderIdx)
	}
}

// recvWithTimeout is used only by the initiator's retry loop; UDP has a native read deadline, but
// the simplest approach that works the same way for any transport is a goroutine+channel race
// against a timer.
func recvWithTimeout(tr transport, d time.Duration) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		data, err := tr.Recv()
		ch <- result{data, err}
	}()
	select {
	case r := <-ch:
		return r.data, r.err
	case <-time.After(d):
		return nil, fmt.Errorf("timeout")
	}
}

func pumpTunToWire(dev tun.Device, tr transport, sess *MSession) {
	bufs := [][]byte{make([]byte, 2048)}
	sizes := make([]int, 1)
	for {
		n, err := dev.Read(bufs, sizes, 0)
		if err != nil {
			log.Fatalf("TUN read: %v", err)
		}
		if n == 0 {
			continue
		}
		pkt, err := sess.Encrypt(bufs[0][:sizes[0]], mData)
		if err != nil {
			log.Printf("encrypt: %v (session likely expired)", err)
			continue
		}
		if err := tr.Send(pkt); err != nil {
			log.Printf("send: %v", err)
		}
	}
}

func pumpWireToTun(dev tun.Device, tr transport, sess *MSession) {
	bufs := [][]byte{nil}
	for {
		data, err := tr.Recv()
		if err != nil {
			log.Fatalf("recv: %v", err)
		}
		pt := sess.Decrypt(data)
		if pt == nil {
			continue
		}
		bufs[0] = pt
		if _, err := dev.Write(bufs, 0); err != nil {
			log.Printf("TUN write: %v", err)
		}
	}
}

// --- via-relay mode: discovers and meshes with every other community member (mesh.go). ---

func runRelayMode(me *Identity, relayURL, community, user, passwordFile, peerNodeID, name, ifname, tunCIDR string) {
	if user == "" || passwordFile == "" {
		log.Fatal("relay mode needs -user and -password-file")
	}
	pwBytes, err := os.ReadFile(passwordFile)
	if err != nil {
		log.Fatalf("password file: %v", err)
	}
	rc, err := dialRelayClient(relayURL, community, user, strings.TrimSpace(string(pwBytes)))
	if err != nil {
		log.Fatalf("relay login: %v", err)
	}
	label := name
	if label == "" {
		label, _ = os.Hostname()
	}
	myIDHex := hexID(me.NodeID())
	allocatedIP, err := rc.RegisterNode(community, myIDHex, me.Pub, label)
	if err != nil {
		log.Fatalf("relay register: %v", err)
	}
	log.Printf("registered with relay, allocated %s", allocatedIP)

	header := http.Header{"Authorization": {"Bearer " + rc.token}}
	ws, _, err := websocket.DefaultDialer.Dial(rc.wsURL(community, myIDHex), header)
	if err != nil {
		log.Fatalf("relay connect: %v", err)
	}
	log.Printf("connected to relay %s", relayURL)
	mux := newRelayMux(ws)

	if tunCIDR == "" {
		tunCIDR = allocatedIP + "/24" // TODO: use the community's real prefix, not a hardcoded /24 — see README.md
	}
	dev := createAndConfigureTUN(ifname, tunCIDR)

	mn := newMeshNode(me, mux, dev)

	// the peer(s) may not have registered yet (everyone typically starts around the same time):
	// retry discovery instead of failing immediately, whether we want one specific peer
	// (-peer-node-id) or every community member (the default).
	var peers []relayNode
	for tries := 0; ; tries++ {
		if list, err := rc.ListNodes(community); err == nil {
			peers = filterPeers(list, myIDHex, peerNodeID)
			if len(peers) > 0 {
				break
			}
		}
		if tries >= 14 {
			break
		}
		time.Sleep(time.Second)
	}
	if len(peers) == 0 {
		log.Fatal("no other community members found after retrying")
	}
	for _, n := range peers {
		pub, err := base64.StdEncoding.DecodeString(n.Pub)
		if err != nil || len(pub) != pubLen {
			log.Printf("peer %s: bad public key, skipping", n.ID)
			continue
		}
		mn.addPeer(mustHexDecode(n.ID), pub, net.ParseIP(n.IP))
		log.Printf("meshing with %s (%s)", n.ID[:8], n.IP)
	}

	go mn.pumpTunOut()
	mn.dispatchLoop() // blocks forever
}

// filterPeers drops self and, when peerNodeID is set, every member except that one.
func filterPeers(list []relayNode, selfIDHex, peerNodeID string) []relayNode {
	out := make([]relayNode, 0, len(list))
	for _, n := range list {
		if strings.EqualFold(n.ID, selfIDHex) {
			continue
		}
		if peerNodeID != "" && !strings.EqualFold(n.ID, peerNodeID) {
			continue
		}
		out = append(out, n)
	}
	return out
}

func mustHexDecode(s string) []byte {
	b, err := parseNodeIDHex(s)
	if err != nil {
		log.Fatalf("relay sent a bad node id %q: %v", s, err)
	}
	return b
}

// --- shared TUN setup. ---

func createAndConfigureTUN(ifname, cidr string) tun.Device {
	dev, err := tun.CreateTUN(ifname, 1220)
	if err != nil {
		log.Fatalf("create TUN %s: %v (needs root/administrator)", ifname, err)
	}
	realName, _ := dev.Name()
	log.Printf("TUN interface %s created", realName)
	if err := configureInterface(realName, cidr); err != nil {
		log.Fatalf("configure %s: %v", realName, err)
	}
	return dev
}

// configureInterface assigns the address and brings the interface up. Linux only for now (the
// project's existing OS-specific route/interface code — client/core/src/routes_os.rs — is the
// model for adding macOS/Windows here; out of scope for this prototype, see README.md).
func configureInterface(ifname, cidr string) error {
	if err := run("ip", "addr", "add", cidr, "dev", ifname); err != nil {
		return err
	}
	return run("ip", "link", "set", ifname, "up")
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, out)
	}
	return nil
}
