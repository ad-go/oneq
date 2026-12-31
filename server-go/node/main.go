// oneqnode-go: a minimal tunmesh-pq/v2 node (see crypto.go) with a real TAP interface, proving the
// full data path — not just the handshake math verified in crypto_test.go, but actual Ethernet
// frames (a real `ping`) flowing TAP -> encrypt -> transport -> decrypt -> TAP between instances.
// Two modes: direct UDP P2P between exactly two instances (peer address and public key given on the
// command line / a file — direct.go), or via a relay's /v1/relay WebSocket: relayclient.go logs in
// and registers this node's key, and mesh.go discovers every other community member and keeps a
// session per peer, routing frames by destination MAC — a real many-node mesh, not just a pair.
// Both modes proactively renew a session before it expires and send keepalives (direct.go/mesh.go,
// mirroring oneqtunel.py's Peer._tick): without this, a session stops working a few minutes in.
// Still missing either way: NAT traversal/STUN client, roaming (the peer's address changing),
// direct/relay fallback. See README.md.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/gorilla/websocket"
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

	// pre-login announce (announce.go): purely self-reported, operator-supplied — this node does not
	// probe its own routing table or internet reachability, it only repeats what it's told.
	deviceName := flag.String("device-name", "", "device name sent to relays before login, so a new node shows up identifiable in /admin while pending approval (relay mode; default: hostname)")
	serial := flag.String("serial", "", "device serial number sent to relays before login, alongside -device-name (relay mode; optional, not auto-detected)")
	exitCapable := flag.Bool("exit-capable", false, "tell relays this node could serve as an exit node, before login (relay mode; the operator still has to turn it on in /admin — see server-go/README.md)")
	var routableNets stringSliceFlag
	flag.Var(&routableNets, "routable-net", "a network this node could route (CIDR), told to relays before login; repeat for more than one (relay mode)")

	manageNAT := flag.Bool("manage-nat", false, "apply real Linux iptables NAT/forwarding for this node's own exit-node/routed-network duties as the admin page's control push or the registry says they should be (relay mode, Linux only; see node/nat_linux.go). Off by default: a host already running its own gateway setup (e.g. the project's manual oneq-gateway script) should not have a second, independent ruleset appear just from upgrading the binary — this has to be turned on deliberately per host.")

	egress := flag.Bool("egress", false, "exit nodes with several uplinks: let members pick one, over HTTP on this node's mesh address (relay mode, Linux only; see egress.go)")
	flag.IntVar(&egressPort, "egress-port", 8470, "TCP port of -egress on the mesh address")
	flag.StringVar(&egressProbeURL, "egress-probe-url", "https://api.ipify.org", "service that answers with the caller's public address, used to list each uplink's addresses; empty: do not probe")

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
		urls := splitRelayURLs(*relayURL)
		overridePath := *keyFile + ".relay-override.json"
		if ov, err := loadRelayOverride(overridePath); err != nil {
			log.Printf("relay override file %s: %v (ignoring, using -relay-url)", overridePath, err)
		} else if ov != nil {
			log.Printf("using relay list from %s instead of -relay-url (set by a past control-channel push): %v", overridePath, ov)
			urls = ov
		}
		if *egress {
			if !egressSupported {
				log.Fatal("-egress is only supported on Linux")
			}
			egressState = *keyFile + ".egress.json"
		}
		runRelayMode(me, urls, *community, *user, *passwordFile, *peerNodeID, *name, *ifname, *tunCIDR, *relayCAFile,
			*deviceName, *serial, *exitCapable, routableNets, *manageNAT, overridePath)
	case *peerAddr != "" && *peerPubFile != "":
		runDirectMode(me, *peerAddr, *peerPubFile, *listen, *ifname, *tunCIDR, *initiate)
	default:
		log.Fatal("usage: either (-peer and -peer-pub-file) for direct mode, or (-relay-url, -user, -password-file) for relay mode")
	}
}

// stringSliceFlag implements flag.Value so -routable-net can repeat (flag.String only keeps the
// last occurrence).
type stringSliceFlag []string

func (s *stringSliceFlag) String() string     { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error { *s = append(*s, v); return nil }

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

	// no relay here to allocate a MAC from — derived locally instead, since direct mode is exactly
	// two nodes with nobody else to collide with (see deriveLocalMAC).
	dev := createAndConfigureTAP(ifname, deriveLocalMAC(me.NodeID()), tunCIDR, 1220)
	dp := newDirectPeer(me, peerPub, tr, dev, initiate)
	go dp.maintainLoop()
	go dp.pumpTunOut()
	dp.dispatchLoop() // blocks forever
}

// --- via-relay mode: discovers and meshes with every other community member (mesh.go). ---

// set by -egress*; egressState is empty when the feature is off
var (
	egressState, egressProbeURL string
	egressPort                  int
)

func runRelayMode(me *Identity, relayURLs []string, community, user, passwordFile, peerNodeID, name, ifname, tunCIDR, relayCAFile string,
	deviceName, serial string, exitCapable bool, routableNets []string, manageNAT bool, relayOverridePath string) {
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
	label := name
	if label == "" {
		label, _ = os.Hostname()
	}
	announceLabel := deviceName
	if announceLabel == "" {
		announceLabel = label
	}
	announceToRelays(relayURLs, tlsCfg, community, me, announceLabel, serial, exitCapable, routableNets)

	rc, err := dialRelayClient(relayURLs, community, user, strings.TrimSpace(string(pwBytes)), tlsCfg)
	if err != nil {
		log.Fatalf("relay login: %v", err)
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
	go runControlChannel(rc, me, community, myIDHex, user, strings.TrimSpace(string(pwBytes)), tlsCfg, manageNAT, relayOverridePath, ifname, tunCIDR)
	mtu := reg.MTU
	if mtu == 0 {
		mtu = 1220 // a relay too old to report "mtu" in its registration response; meshdb's own default
	}
	myMAC, err := net.ParseMAC(reg.MAC)
	if err != nil {
		log.Fatalf("relay allocated a bad MAC %q: %v", reg.MAC, err)
	}
	dev := createAndConfigureTAP(ifname, reg.MAC, tunCIDR, mtu)
	if egressState != "" {
		if err := startEgress(context.Background(), tunCIDR, egressPort, egressState, egressProbeURL); err != nil {
			log.Printf("egress: %v (continuing without egress selection)", err)
		}
	}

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

	mn := newMeshNode(me, myMAC, mux, dev, directConn)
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
		mn.addPeer(mustHexDecode(n.ID), pub, parseMACOrNil(n.Mac), net.ParseIP(n.IP), firstEndpoint(n.Endpoints))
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
			mn.addPeer(mustHexDecode(n.ID), pub, parseMACOrNil(n.Mac), net.ParseIP(n.IP), firstEndpoint(n.Endpoints))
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

// parseMACOrNil tolerates a relay that didn't report a MAC at all (older server, or a malformed
// value) — the peer just never receives unicast traffic (addPeer only adds it to byMAC when the
// MAC parses), not a crash.
func parseMACOrNil(s string) []byte {
	mac, err := net.ParseMAC(s)
	if err != nil {
		return nil
	}
	return mac
}

// deriveLocalMAC is direct mode's fallback when there's no relay to allocate a MAC: locally
// administered (the 0x02 bit, same convention nodes.go's deriveMAC uses), unicast, derived from
// this node's own identity so it's stable across restarts without needing to ask anyone for one —
// safe only because direct mode is exactly two peers with nobody else around to collide with.
func deriveLocalMAC(nodeID []byte) string {
	h := sha256.Sum256(append([]byte("oneq-go direct-mode mac"), nodeID...))
	b := h[:6]
	b[0] = (b[0] &^ 1) | 0x02
	return net.HardwareAddr(b).String()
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

// --- shared TAP setup: the real mesh is L2, over TAP, switching Ethernet frames, not routing IP
// packets — see mesh.go's file header and node/README.md for why a TUN-based node can complete the
// handshake with a real peer but can never actually exchange DATA with one. ---

// writeToTAP delivers a decrypted Ethernet frame to the TAP device. IFF_NO_PI means the kernel
// never prepends anything (unlike IFF_VNET_HDR on a TUN device), so this is a plain write — every
// DATA-packet delivery path (direct.go, mesh.go) goes through this one place anyway, so a
// from-scratch low-level fix (should TAP ever need one) would too.
func writeToTAP(dev *tapDevice, frame []byte) error {
	_, err := dev.Write([][]byte{frame}, 0)
	return err
}

// createAndConfigureTAP creates the TAP interface and assigns it the relay-allocated MAC and
// address, mirroring oneqnode.py's Tap + configure_tap exactly (see tap_linux.go/tap_other.go).
func createAndConfigureTAP(ifname, mac, cidr string, mtu int) *tapDevice {
	dev, err := createTAP(ifname, mtu)
	if err != nil {
		log.Fatalf("create TAP %s: %v (needs root/administrator)", ifname, err)
	}
	realName, _ := dev.Name()
	log.Printf("TAP interface %s created", realName)
	if err := dev.configureTAP(mac, cidr, mtu); err != nil {
		log.Fatalf("configure %s: %v", realName, err)
	}
	return dev
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, out)
	}
	return nil
}
