// oneqnode-go: a minimal tunmesh-pq/v2 node (see crypto.go) with a real TUN interface, proving the
// full data path — not just the handshake math verified in crypto_test.go, but actual IP packets
// (a real `ping`) flowing TUN -> encrypt -> transport -> decrypt -> TUN between instances.
// Two modes: direct UDP P2P between exactly two instances (peer address and public key given on the
// command line / a file — direct.go), or via a relay's /v1/relay WebSocket (2026-11-09:
// relayclient.go logs in and registers this node's key; mesh.go discovers every other community
// member and keeps a session per peer, routing TUN packets by the relay-allocated IPv4 destination
// — a real many-node mesh, not just a pair). Both modes proactively renew a session before it
// expires and send keepalives (direct.go/mesh.go, mirroring oneqtunel.py's Peer._tick) — added the
// same day after noticing nothing did that at all, which would have made every session in this
// file's earlier tests stop working 3 minutes in. Still missing either way: NAT traversal/STUN
// client, fragmentation, roaming (the peer's address changing), direct/relay fallback. See README.md.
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
	"runtime"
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

	natcheck := flag.String("natcheck", "", "host:port of a relay's STUN service (its -stun-port): measure this machine's NAT and exit, without joining anything")
	natcheckAltPort := flag.Int("natcheck-alt-port", 0, "the relay's alt STUN port (default: the -natcheck port + 1)")
	natcheckChangePort := flag.Int("natcheck-change-port", 0, "the relay's change STUN port (default: the -natcheck port + 2)")

	flag.Parse()
	if *showVersion {
		fmt.Println("oneqnode-go " + Version)
		return
	}
	if *natcheck != "" {
		runNatCheck(*natcheck, *natcheckAltPort, *natcheckChangePort)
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
	tr := newUDPTransport(conn, remote)

	dev := createAndConfigureTUN(ifname, tunCIDR)
	dp := newDirectPeer(me, peerPub, tr, dev, initiate)
	go dp.maintainLoop()
	go dp.pumpTunOut()
	dp.dispatchLoop() // blocks forever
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
	// retry discovery for a bit instead of settling immediately for "nobody's here yet", whether we
	// want one specific peer (-peer-node-id) or every community member (the default). If nobody
	// ever shows up in that window, proceed anyway with zero peers rather than giving up — being
	// first online is normal (e.g. the first node of a fresh community), and discoverNewPeers below
	// keeps looking for the rest of this process's life.
	var peers []relayNode
	for tries := 0; ; tries++ {
		if list, err := rc.ListNodes(community); err == nil {
			peers = filterPeers(list, myIDHex, peerNodeID)
			if len(peers) > 0 {
				break
			}
		}
		if tries >= 14 {
			log.Printf("no other community members found yet after retrying; continuing, periodic discovery will keep looking")
			break
		}
		time.Sleep(time.Second)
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
	go mn.maintainLoop()
	go discoverNewPeers(rc, mn, community, myIDHex, peerNodeID)
	mn.dispatchLoop() // blocks forever
}

// discoverNewPeers re-polls the relay's node list periodically and meshes with anyone new (the
// initial list above is otherwise fetched once, so a member joining the community later would
// never be reached without a restart). Never removes a peer that drops out of the list — a node
// deleted from the registry mid-session just goes quiet; see README.md's gap list.
func discoverNewPeers(rc *relayClient, mn *meshNode, community, myIDHex, peerNodeID string) {
	for {
		time.Sleep(30 * time.Second)
		list, err := rc.ListNodes(community)
		if err != nil {
			log.Printf("peer discovery: %v", err)
			continue
		}
		for _, n := range filterPeers(list, myIDHex, peerNodeID) {
			mn.mu.RLock()
			_, known := mn.byID[strings.ToLower(n.ID)]
			mn.mu.RUnlock()
			if known {
				continue
			}
			pub, err := base64.StdEncoding.DecodeString(n.Pub)
			if err != nil || len(pub) != pubLen {
				log.Printf("peer %s: bad public key, skipping", n.ID)
				continue
			}
			mn.addPeer(mustHexDecode(n.ID), pub, net.ParseIP(n.IP))
			log.Printf("meshing with newly discovered %s (%s)", n.ID[:8], n.IP)
		}
	}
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

// configureInterface assigns the address and brings the interface up. Linux is exercised by every
// live test in this project's session notes; the macOS and Windows branches below (added
// 2026-11-09) are best-effort ports of the common `ifconfig utunN`/`netsh interface ip` patterns —
// UNTESTED, no macOS/Windows host was exercised for this change (see README.md's gap list) — not
// skipped outright, since getting the commands wrong in a way that's easy to fix beats not having
// tried. client/core/src/routes_os.rs remains the project's actual cross-platform reference.
func configureInterface(ifname, cidr string) error {
	switch runtime.GOOS {
	case "linux":
		if err := run("ip", "addr", "add", cidr, "dev", ifname); err != nil {
			return err
		}
		return run("ip", "link", "set", ifname, "up")
	case "darwin":
		ip, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			return err
		}
		mask := net.IP(ipnet.Mask).String()
		// utun devices are point-to-point; using the same address for local and "peer" (common for
		// WireGuard-style utun setups) and a real netmask keeps the subnet visible to routing.
		return run("ifconfig", ifname, "inet", ip.String(), ip.String(), "netmask", mask, "up")
	case "windows":
		ip, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			return err
		}
		mask := net.IP(ipnet.Mask).String()
		return run("netsh", "interface", "ip", "set", "address", "name=\""+ifname+"\"", "static", ip.String(), mask)
	default:
		return fmt.Errorf("configureInterface: unsupported OS %s", runtime.GOOS)
	}
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, out)
	}
	return nil
}
