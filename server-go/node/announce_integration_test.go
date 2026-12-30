package main

import (
	"net/http"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestAnnounceAgainstRealRelay is the one test in this repo that actually runs a real Go node's
// announce step against a real Go relay binary end to end over HTTP — not a mock, and not the
// same-package pop.go math exercised against itself: a genuinely separate process and port,
// exactly like node -> relay in production, just on localhost and plain HTTP. Confirms what a
// unit test calling answerChallenge directly cannot: that announce.go's URLs, JSON field names and
// status-code handling actually match nodes.go's handleAnnounce/handleChallenge on the wire.
func TestAnnounceAgainstRealRelay(t *testing.T) {
	dir := t.TempDir()
	relayBin := filepath.Join(dir, "oneqrelay-go-test.exe")
	build := exec.Command("go", "build", "-o", relayBin, ".")
	build.Dir = ".." // server-go root, where the relay's main package lives
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build relay: %v: %s", err, out)
	}

	const addr = "127.0.0.1:18089"
	relay := exec.Command(relayBin,
		"-addr", addr,
		"-db", filepath.Join(dir, "test.db"),
		"-master-key-file", filepath.Join(dir, "master.key"),
		"-community", "oneq/10.10.0.0/24",
	)
	if err := relay.Start(); err != nil {
		t.Fatalf("start relay: %v", err)
	}
	t.Cleanup(func() { relay.Process.Kill(); relay.Wait() })

	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := http.Get("http://" + addr + "/v1/health")
		if err == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("relay never came up on %s: %v", addr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	me, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	httpc := announceHTTPClient("http://"+addr, nil)
	if err := announceOnce(httpc, "http://"+addr, "oneq", me, "integration-test-device", "SN-INTEGRATION", true, []string{"192.168.77.0/24"}); err != nil {
		t.Fatalf("announceOnce: %v", err)
	}

	// re-announcing the same identity must also succeed (refresh path, not just create).
	if err := announceOnce(httpc, "http://"+addr, "oneq", me, "integration-test-device-renamed", "SN-INTEGRATION", false, nil); err != nil {
		t.Fatalf("second announceOnce (refresh): %v", err)
	}
}
