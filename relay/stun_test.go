package main

import (
	"encoding/binary"
	"math/rand"
	"net"
	"testing"
	"time"
)

func stunRequest(t *testing.T, conn *net.UDPConn, dst *net.UDPAddr, change uint32) (mtype uint16, txid []byte, attrs map[uint16][]byte, from *net.UDPAddr) {
	t.Helper()
	txid = make([]byte, 12)
	rand.Read(txid)
	var attrsOut []stunAttr
	if change != 0 {
		cr := make([]byte, 4)
		binary.BigEndian.PutUint32(cr, change)
		attrsOut = []stunAttr{{attrChangeReq, cr}}
	}
	req := stunBuild(stunBindingRequest, txid, attrsOut)
	if _, err := conn.WriteToUDP(req, dst); err != nil {
		t.Fatalf("send: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, fromAddr, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	mt, rtxid, a, ok := stunParse(buf[:n])
	if !ok {
		t.Fatalf("not a STUN message")
	}
	return mt, rtxid, a, fromAddr
}

func TestStunBindingAndChangePort(t *testing.T) {
	srv, err := startStunServer("127.0.0.1", 0, 0, 0) // :0 lets the OS pick free ports for all three sockets
	if err != nil {
		t.Fatal(err)
	}
	defer srv.close()
	mainAddr := srv.main.LocalAddr().(*net.UDPAddr)
	changeAddr := srv.change.LocalAddr().(*net.UDPAddr)

	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	clientPort := client.LocalAddr().(*net.UDPAddr).Port

	t.Run("plain binding", func(t *testing.T) {
		mt, _, attrs, from := stunRequest(t, client, mainAddr, 0)
		if mt != stunBindingSuccess {
			t.Fatalf("got type %#x, want BINDING_SUCCESS", mt)
		}
		if from.Port != mainAddr.Port {
			t.Fatalf("reply came from port %d, want the main socket %d", from.Port, mainAddr.Port)
		}
		ip, port, ok := unxorAddress(attrs[attrXorMapped])
		if !ok {
			t.Fatal("no XOR-MAPPED-ADDRESS")
		}
		if ip.String() != "127.0.0.1" || port != clientPort {
			t.Fatalf("mapped address = %s:%d, want 127.0.0.1:%d", ip, port, clientPort)
		}
		t.Logf("OK: server reported our address as %s:%d", ip, port)
	})

	t.Run("change-port: reply comes from the change socket, not main", func(t *testing.T) {
		_, _, attrs, from := stunRequest(t, client, mainAddr, changePort)
		if from.Port != changeAddr.Port {
			t.Fatalf("reply came from port %d, want the change socket %d (RFC 5780 change-port)", from.Port, changeAddr.Port)
		}
		ip, port, ok := unxorAddress(attrs[attrXorMapped])
		if !ok || ip.String() != "127.0.0.1" || port != clientPort {
			t.Fatalf("bad mapped address in change-port response")
		}
		t.Logf("OK: change-port request answered from the change socket (%s), mapped address still %s:%d", from, ip, port)
	})
}
