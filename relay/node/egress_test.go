package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

const dock3Routes = `[{"dst":"default","gateway":"86.120.110.177","dev":"eth1","table":"200"},
{"dst":"default","gateway":"192.168.16.1","dev":"eth0","protocol":"kernel","flags":["onlink"]}]`

func fakeEgress(t *testing.T, state string) (*egressServer, *[]string) {
	t.Helper()
	cmds := &[]string{}
	rules := map[string]int{}
	s := newEgressServer(netip.MustParsePrefix("10.10.0.0/24"), state, "http://probe")
	s.run = func(a ...string) ([]byte, error) {
		line := strings.Join(a, " ")
		*cmds = append(*cmds, line)
		if a[0] == "-j" {
			return []byte(dock3Routes), nil
		}
		pref := a[len(a)-1]
		if a[2] == "add" {
			rules[pref]++
		} else if rules[pref] == 0 {
			return nil, errors.New("no such rule")
		} else {
			rules[pref]--
		}
		return nil, nil
	}
	s.probe = func(_ string, mark int) (string, error) {
		if mark == 0 {
			return "82.208.190.177", nil
		}
		return "86.120.110.189", nil
	}
	s.refresh()
	return s, cmds
}

func call(s *egressServer, method, remote, host, body string, header bool) (int, string) {
	r := httptest.NewRequest(method, "http://"+host+"/v1/egress", strings.NewReader(body))
	r.RemoteAddr = remote
	if header {
		r.Header.Set("X-Oneq", "1")
	}
	w := httptest.NewRecorder()
	s.handler("10.10.0.189:8470").ServeHTTP(w, r)
	return w.Code, strings.TrimSpace(w.Body.String())
}

func TestParseUplinks(t *testing.T) {
	u, err := parseUplinks([]byte(dock3Routes), "")
	if err != nil || len(u) != 1 || u[0] != (uplink{"eth1", "eth1", "200"}) {
		t.Fatal(u, err)
	}
	single, _ := parseUplinks([]byte(`[{"dst":"default","gateway":"1.2.3.4","dev":"eth0"}]`), "")
	if len(single) != 0 {
		t.Fatal(single)
	}
}

func TestEgressSelection(t *testing.T) {
	state := filepath.Join(t.TempDir(), "egress.json")
	s, cmds := fakeEgress(t, state)
	const host, me = "10.10.0.189:8470", "10.10.0.105:5000"
	code, body := call(s, http.MethodGet, me, host, "", false)
	want := `{"egress":[{"id":"auto","ips":["82.208.190.177"]},{"id":"eth1","ips":["86.120.110.189"]}],"selected":"auto"}`
	if code != 200 || body != want {
		t.Fatal(code, body)
	}
	*cmds = nil
	if code, body = call(s, http.MethodPost, me, host, `{"id":"eth1"}`, true); code != 200 || !strings.Contains(body, `"selected":"eth1"`) {
		t.Fatal(code, body)
	}
	all := strings.Join(*cmds, "\n")
	for _, w := range []string{
		"-4 rule add from 10.10.0.105/32 lookup main suppress_prefixlength 0 priority 7380",
		"-4 rule add from 10.10.0.105/32 lookup 200 priority 7381",
	} {
		if !strings.Contains(all, w) {
			t.Fatal("missing", w, all)
		}
	}
	// another member is not affected, and the choice survives a restart
	if _, b := call(s, http.MethodGet, "10.10.0.91:1", host, "", false); !strings.Contains(b, `"selected":"auto"`) {
		t.Fatal(b)
	}
	s2, _ := fakeEgress(t, state)
	if s2.selected["10.10.0.105"] != "eth1" {
		t.Fatal(s2.selected)
	}
	*cmds = nil
	call(s, http.MethodPost, me, host, `{"id":"auto"}`, true)
	if strings.Contains(strings.Join(*cmds, "\n"), "rule add") || len(s.selected) != 0 {
		t.Fatal(*cmds)
	}
}

func TestEgressRefusals(t *testing.T) {
	s, _ := fakeEgress(t, filepath.Join(t.TempDir(), "e.json"))
	const host, me = "10.10.0.189:8470", "10.10.0.105:5000"
	for _, c := range []struct {
		method, remote, host, body string
		header                     bool
		code                       int
	}{
		{http.MethodGet, "192.168.16.5:1", host, "", false, 403},
		{http.MethodGet, me, "evil.example:8470", "", false, 403},
		{http.MethodPost, me, host, `{"id":"eth1"}`, false, 403},
		{http.MethodPost, me, host, `{"id":"eth9; reboot"}`, true, 400},
		{http.MethodPost, me, host, `nonsense`, true, 400},
		{http.MethodDelete, me, host, "", true, 405},
	} {
		if code, _ := call(s, c.method, c.remote, c.host, c.body, c.header); code != c.code {
			t.Fatal(c, code)
		}
	}
}
