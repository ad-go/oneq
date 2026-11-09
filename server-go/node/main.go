// oneqnode-go: a minimal tunmesh-pq/v2 node (see crypto.go) with a real TUN interface, proving the
// full data path — not just the handshake math verified in crypto_test.go, but actual IP packets
// (a real `ping`) flowing TUN -> encrypt -> UDP -> decrypt -> TUN between two instances. Direct
// point-to-point only (peer address and public key given on the command line / a file): no relay
// registration, no NAT traversal, no STUN client, no re-handshake, no roaming. See README.md.
package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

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
	tunCIDR := flag.String("tun-ip", "", "address to assign the TUN interface, e.g. 10.10.0.1/24 (required)")
	listen := flag.String("listen", "0.0.0.0:51820", "UDP listen address")
	peerAddr := flag.String("peer", "", "peer's UDP address, e.g. 127.0.0.1:51821 (required)")
	keyFile := flag.String("key-file", "node.key", "this node's identity (generated on first run; peer pub written to <key-file>.pub)")
	peerPubFile := flag.String("peer-pub-file", "", "path to the peer's public key (its <key-file>.pub) (required)")
	initiate := flag.Bool("initiate", false, "send the first INIT instead of waiting for one (exactly one side must set this)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	genKeyOnly := flag.Bool("genkey-only", false, "write -key-file (and its .pub) and exit, without needing -tun-ip/-peer/-peer-pub-file")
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
	if *tunCIDR == "" || *peerAddr == "" || *peerPubFile == "" {
		log.Fatal("usage: -tun-ip, -peer and -peer-pub-file are required")
	}

	peerPub, err := readPeerPub(*peerPubFile)
	if err != nil {
		log.Fatalf("peer pub: %v", err)
	}
	if len(peerPub) != pubLen {
		log.Fatalf("peer pub: expected %d bytes, got %d", pubLen, len(peerPub))
	}
	log.Printf("peer node_id %x", NodeID(peerPub))

	dev, err := tun.CreateTUN(*ifname, 1220)
	if err != nil {
		log.Fatalf("create TUN %s: %v (needs root/administrator)", *ifname, err)
	}
	realName, _ := dev.Name()
	log.Printf("TUN interface %s created", realName)
	if err := configureInterface(realName, *tunCIDR); err != nil {
		log.Fatalf("configure %s: %v", realName, err)
	}

	udpAddr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		log.Fatalf("UDP listen %s: %v", *listen, err)
	}
	remote, err := net.ResolveUDPAddr("udp", *peerAddr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("UDP %s <-> peer %s", conn.LocalAddr(), remote)

	sess := handshake(me, peerPub, conn, remote, *initiate)
	log.Printf("session established (local idx %d, remote idx %d)", sess.LocalIdx, sess.RemoteIdx)

	go pumpTunToUDP(dev, conn, remote, sess)
	pumpUDPToTun(dev, conn, sess)
}

// handshake blocks until a session is established: the initiator sends INIT and retries until a
// matching RESP arrives; the responder waits for an INIT and answers it. Direct P2P only (no relay,
// no third-party STUN/NAT help) — fine for two reachable UDP endpoints, which is the whole point of
// this prototype (see the file header).
func handshake(me *Identity, peerPub []byte, conn *net.UDPConn, remote *net.UDPAddr, initiate bool) *MSession {
	myIdx := uint32(1)
	buf := make([]byte, initLen+64) // INIT_LEN (2349) is the largest handshake message; a 2048 buffer truncates it
	if initiate {
		msg, st, err := InitCreate(me, peerPub, myIdx, 0)
		if err != nil {
			log.Fatalf("InitCreate: %v", err)
		}
		for {
			if _, err := conn.WriteToUDP(msg, remote); err != nil {
				log.Fatalf("send INIT: %v", err)
			}
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				log.Printf("waiting for RESP: %v, retrying", err)
				continue
			}
			if from.String() != remote.String() {
				continue
			}
			sendKey, recvKey, peerIdx, err := RespConsume(me, st, buf[:n])
			if err != nil {
				log.Printf("bad RESP (%v), retrying", err)
				continue
			}
			conn.SetReadDeadline(time.Time{})
			return NewMSession(sendKey, recvKey, true, myIdx, peerIdx)
		}
	}
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			log.Fatalf("read: %v", err)
		}
		if from.String() != remote.String() {
			continue
		}
		_, ck, h, E, ek, senderIdx, err := InitConsume(me, peerPub, buf[:n])
		if err != nil {
			continue // not a (valid) INIT yet; keep waiting
		}
		msg, sendKey, recvKey, err := RespCreate(me, peerPub, ck, h, E, ek, myIdx, senderIdx)
		if err != nil {
			log.Fatalf("RespCreate: %v", err)
		}
		if _, err := conn.WriteToUDP(msg, remote); err != nil {
			log.Fatalf("send RESP: %v", err)
		}
		return NewMSession(sendKey, recvKey, false, myIdx, senderIdx)
	}
}

func pumpTunToUDP(dev tun.Device, conn *net.UDPConn, remote *net.UDPAddr, sess *MSession) {
	defer func() {
		if r := recover(); r != nil {
			log.Fatalf("pumpTunToUDP panic: %v", r)
		}
	}()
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
		if _, err := conn.WriteToUDP(pkt, remote); err != nil {
			log.Printf("UDP send: %v", err)
		}
	}
}

func pumpUDPToTun(dev tun.Device, conn *net.UDPConn, sess *MSession) {
	buf := make([]byte, 2048)
	bufs := [][]byte{nil}
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			log.Fatalf("UDP read: %v", err)
		}
		pt := sess.Decrypt(buf[:n])
		if pt == nil {
			continue
		}
		bufs[0] = pt
		if _, err := dev.Write(bufs, 0); err != nil {
			log.Printf("TUN write: %v", err)
		}
	}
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
