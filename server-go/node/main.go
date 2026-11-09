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
	"net/url"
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
	relayURL := flag.String("relay-url", "", "one or more relay base URLs, space- or comma-separated, e.g. \"https://x.1q.ro https://y.1q.ro\" (enables relay mode instead of direct); fails over between them for login and every API call, mirroring oneqnode.py's Control")
	community := flag.String("community", "oneq", "community name (relay mode)")
	user := flag.String("user", "", "relay account username (relay mode)")
	passwordFile := flag.String("password-file", "", "file containing the relay account password (relay mode; never pass a password on the command line)")
	peerNodeID := flag.String("peer-node-id", "", "32 hex chars: connect to only this community member instead of all of them (relay mode)")
	name := flag.String("name", "", "name to register this node under (relay mode; default: hostname)")
	relayCAFile := flag.String("relay-cafile", "", "PEM file of the CA that signed the relay's TLS certificate (relay mode, https:// URLs only); omit to trust the system roots")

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
		runRelayMode(me, splitRelayURLs(*relayURL), *community, *user, *passwordFile, *peerNodeID, *name, *ifname, *tunCIDR, *relayCAFile)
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

func runRelayMode(me *Identity, relayURLs []string, community, user, passwordFile, peerNodeID, name, ifname, tunCIDR, relayCAFile string) {
	if user == "" || passwordFile == "" {
		log.Fatal("relay mode needs -user and -password-file")
	}
	pwBytes, err := os.ReadFile(passwordFile)
	if err != nil {
		log.Fatalf("password file: %v", err)
	}
	tlsCfg, err := relayTLSConfig(relayCAFile)
	if err != nil {
		log.Fatalf("-relay-cafile: %v", err)
	}
	rc, err := dialRelayClient(relayURLs, community, user, strings.TrimSpace(string(pwBytes)), tlsCfg)
	if err != nil {
		log.Fatalf("relay login: %v", err)
	}
	label := name
	if label == "" {
		label, _ = os.Hostname()
	}
	myIDHex := hexID(me.NodeID())
	reg, err := rc.RegisterNode(community, myIDHex, me.Pub, label, freshPoP(rc, me, community, myIDHex))
	if err != nil {
		log.Fatalf("relay register: %v", err)
	}
	log.Printf("registered with relay %s, allocated %s", rc.base(), reg.IP)

	header := http.Header{"Authorization": {"Bearer " + rc.token}}
	wsDialer := websocket.DefaultDialer
	if strings.HasPrefix(rc.base(), "https://") {
		d := *websocket.DefaultDialer
		d.TLSClientConfig = tlsCfg
		wsDialer = &d
	}
	ws, _, err := wsDialer.Dial(rc.wsURL(community, myIDHex), header)
	if err != nil {
		log.Fatalf("relay connect: %v", err)
	}
	log.Printf("connected to relay %s", rc.base())
	mux := newRelayMux(ws)

	if tunCIDR == "" {
		tunCIDR = reg.IP + "/24" // TODO: use the community's real prefix, not a hardcoded /24 — see README.md
	}
	dev := createAndConfigureTUN(ifname, tunCIDR)

	// opportunistic direct data path (mesh.go): only set up if the relay runs a STUN service to
	// classify our own NAT against. Failure here is not fatal — relay mode works fine without it,
	// just always through the relay.
	var directConn *net.UDPConn
	if reg.Stun != nil {
		if c, err := net.ListenUDP("udp4", &net.UDPAddr{}); err != nil {
			log.Printf("direct path: UDP socket: %v (continuing relay-only)", err)
		} else {
			directConn = c
			relayHost, hostErr := relayHostname(rc.base())
			if hostErr != nil {
				log.Printf("direct path: %v (continuing relay-only)", hostErr)
			} else if info, err := classifyOwnNAT(directConn, relayHost, reg.Stun); err != nil {
				log.Printf("direct path: NAT classification: %v (continuing relay-only)", err)
			} else {
				log.Printf("NAT classification: type=%s mapped=%v", info.Type, info.Mapped)
				var endpoints []string
				if ep := info.PublicEndpoint(); ep != "" {
					endpoints = []string{ep}
				}
				if err := rc.UpdateEndpoints(community, myIDHex, me.Pub, info.Type, endpoints, freshPoP(rc, me, community, myIDHex)); err != nil {
					log.Printf("direct path: reporting endpoints: %v", err)
				}
			}
		}
	}

	mn := newMeshNode(me, mux, dev, directConn)
	if directConn != nil {
		go mn.directRecvLoop()
	}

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
		mn.addPeer(mustHexDecode(n.ID), pub, net.ParseIP(n.IP), firstEndpoint(n.Endpoints))
		log.Printf("meshing with %s (%s)", n.ID[:8], n.IP)
	}

	go mn.pumpTunOut()
	go mn.maintainLoop()
	go discoverNewPeers(rc, mn, community, myIDHex, peerNodeID)
	go keepPresence(rc, me, community, myIDHex, label)
	mn.dispatchLoop() // blocks forever
}

// keepPresence mirrors oneqnode.py's _registry_loop: the relay only considers a node "online"
// (meshdb.set_presence, PRESENCE_TTL_MS = 90s) for as long as it keeps re-registering — a one-time
// registration at startup goes stale after 90s and real peers then never initiate a handshake with
// it, even though its own WebSocket connection is still perfectly healthy. register_every there is
// 20s; this re-registers every 20s too, comfortably inside the 90s TTL. Found live: a Go node that
// only ever registered once was invisible ("online": false) to real Python peers within two
// minutes, despite being fully connected and meshing fine against another Go node (whose relay
// doesn't enforce the same TTL, which is why none of this day's earlier Go-to-Go tests caught it).
func keepPresence(rc *relayClient, me *Identity, community, myIDHex, label string) {
	for {
		time.Sleep(20 * time.Second)
		if _, err := rc.RegisterNode(community, myIDHex, me.Pub, label, freshPoP(rc, me, community, myIDHex)); err != nil {
			log.Printf("presence refresh: %v", err)
		}
	}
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
			idHex := strings.ToLower(n.ID)
			mn.mu.RLock()
			_, known := mn.byID[idHex]
			mn.mu.RUnlock()
			if known {
				// not new, but its NAT classification may have finished after we first saw it
				// (ours definitely has, since we're here — see runRelayMode's ordering), so update
				// its direct-path candidate if it has one and we didn't have one for it yet.
				mn.updatePeerEndpoint(idHex, firstEndpoint(n.Endpoints))
				continue
			}
			pub, err := base64.StdEncoding.DecodeString(n.Pub)
			if err != nil || len(pub) != pubLen {
				log.Printf("peer %s: bad public key, skipping", n.ID)
				continue
			}
			mn.addPeer(mustHexDecode(n.ID), pub, net.ParseIP(n.IP), firstEndpoint(n.Endpoints))
			log.Printf("meshing with newly discovered %s (%s)", n.ID[:8], n.IP)
		}
	}
}

// freshPoP gets and answers a proof-of-possession challenge for this node's own key, or logs why
// and returns nil (a relay that never required one accepts that; one that does will 403 instead).
func freshPoP(rc *relayClient, me *Identity, community, myIDHex string) *popProofMsg {
	ch, err := rc.GetChallenge(community, myIDHex, me.Pub)
	if err != nil {
		log.Printf("proof of possession: could not get a challenge: %v (continuing without one)", err)
		return nil
	}
	pop, err := answerChallenge(me, me.NodeID(), ch)
	if err != nil {
		log.Printf("proof of possession: could not answer the challenge: %v (continuing without one)", err)
		return nil
	}
	return pop
}

func firstEndpoint(eps []string) string {
	if len(eps) == 0 {
		return ""
	}
	return eps[0]
}

// splitRelayURLs mirrors oneqconf.to_list's convention for -relay-url (node.conf's "relays = ..."
// line): space- or comma-separated, matching oneqnode.py's Control, which fails over between them.
func splitRelayURLs(s string) []string {
	s = strings.ReplaceAll(s, ",", " ")
	return strings.Fields(s)
}

// relayHostname extracts the bare host (no scheme, no port) from a relay base URL, for NAT
// classification (nat.go's classifyOwnNAT resolves and dials it directly, same as the real node's
// nat_check CLI resolving the relay's own host).
func relayHostname(relayURL string) (string, error) {
	u, err := url.Parse(relayURL)
	if err != nil {
		return "", err
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("relay URL %q has no host", relayURL)
	}
	return u.Hostname(), nil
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

// tunHeaderOffset reserves space at the front of every TUN write for the kernel's virtio_net_hdr
// (10 bytes on Linux when IFF_VNET_HDR is negotiated — golang.zx2c4.com/wireguard/tun's CreateTUN
// always requests it, and this kernel grants it). Device.Write fails with "invalid offset" if the
// offset given is smaller than that size, which is exactly the real bug found and fixed 2026-11-09:
// every TUN write in this package passed offset=0 until now, so no decrypted packet had ever
// actually been delivered to a TUN device — every earlier same-day "0% packet loss" ping result
// was a false positive (same-host kernel short-circuit: the destination address was locally
// configured on another interface of the same machine, so the kernel answered without the tunnel
// code running at all — caught by testing across genuinely separate network namespaces instead).
// 16, not the exact 10, because the real constant isn't exported by the tun package; anything >= 10
// satisfies the check, and Read needs no equivalent change (see writeToTUN's comment for why).
const tunHeaderOffset = 16

// writeToTUN delivers a decrypted packet to the TUN device, with the header space Write requires
// (see tunHeaderOffset) — every DATA-packet delivery path (direct.go, mesh.go) goes through this
// instead of calling dev.Write directly, so the fix lives in exactly one place.
func writeToTUN(dev tun.Device, pt []byte) error {
	buf := make([]byte, tunHeaderOffset+len(pt))
	copy(buf[tunHeaderOffset:], pt)
	_, err := dev.Write([][]byte{buf}, tunHeaderOffset)
	return err
}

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
