package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

var replSecret = []byte("0123456789abcdef0123456789abcdef")

type replRelay struct {
	s   *Store
	r   *Replicator
	url string
}

func newReplRelay(t *testing.T, origin string, before func(*Store)) *replRelay {
	t.Helper()
	dir := t.TempDir()
	s, err := OpenStore(filepath.Join(dir, "r.db"), filepath.Join(dir, "m.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	must(t, s.EnsureCommunity("c", "10.10.0.0/24", 1220, 253))
	if before != nil {
		before(s)
	}
	r, err := NewReplicator(s, origin)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+replPath, r.Handler(replSecret))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &replRelay{s, r, srv.URL}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, from, to *replRelay) func() {
	cur := &replCursor{}
	return func() {
		t.Helper()
		for i := 0; ; i++ {
			more, err := from.r.SyncOnce(context.Background(), to.url, replSecret, cur)
			must(t, err)
			if !more {
				return
			}
			if i > 50 {
				t.Fatal("sync never finishes")
			}
		}
	}
}

func node(name, ip string) *NodeRecord {
	return &NodeRecord{Pub: "pub-" + name, Name: name, IP: ip, MAC: "02:" + name, Owner: "u"}
}

func TestReplication(t *testing.T) {
	a := newReplRelay(t, "a", func(s *Store) { must(t, s.AddUser("c", "u", "h1", "admin", 5)) })
	b := newReplRelay(t, "b", nil)
	c := newReplRelay(t, "c", nil)
	// a chain: only b dials, a and c never talk to each other
	ba, bc := link(t, b, a), link(t, b, c)
	all := func() { ba(); bc(); ba(); bc() }
	all()
	if u, _ := c.s.GetUser("c", "u"); u == nil || u.Hash != "h1" {
		t.Fatalf("seeded user did not reach c: %+v", u)
	}

	must(t, c.s.UpsertNode("c", "aa", node("one", "10.10.0.7")))
	must(t, c.s.SetRoute("c", "192.168.1.0/24", "aa", "admin", 100))
	all()
	if n, _ := a.s.GetNode("c", "aa"); n == nil || n.IP != "10.10.0.7" {
		t.Fatalf("node did not reach a: %+v", n)
	}
	if r, _ := a.s.ListRoutes("c"); len(r) != 1 {
		t.Fatalf("route did not reach a: %v", r)
	}

	must(t, a.s.SetPassword("c", "u", "h2"))
	must(t, a.s.SetDisabled("c", "u", true))
	all()
	if u, _ := c.s.GetUser("c", "u"); u.Hash != "h2" || !u.Disabled || u.TokGen != 2 {
		t.Fatalf("revocation did not reach c: %+v", u)
	}

	must(t, b.s.DeleteNode("c", "aa"))
	all()
	for _, x := range []*replRelay{a, b, c} {
		if n, _ := x.s.GetNode("c", "aa"); n != nil {
			t.Fatalf("deleted node came back on %s", x.r.origin)
		}
		if n, _ := x.s.CountAllRoutes("c"); n != 0 {
			t.Fatalf("route of the deleted node left on %s", x.r.origin)
		}
	}
}

func TestReplicationRewriteIsNotAChange(t *testing.T) {
	a := newReplRelay(t, "a", nil)
	must(t, a.s.UpsertNode("c", "aa", node("one", "10.10.0.7")))
	_, next, _, err := a.r.Changes(0)
	must(t, err)
	must(t, a.s.UpsertNode("c", "aa", node("one", "10.10.0.7")))
	if recs, _, _, _ := a.r.Changes(next); len(recs) != 0 {
		t.Fatalf("an identical re-registration was replicated: %v", recs)
	}
}

func TestReplicationDuplicateIP(t *testing.T) {
	a, b := newReplRelay(t, "a", nil), newReplRelay(t, "b", nil)
	must(t, a.s.UpsertNode("c", "aa", node("one", "10.10.0.7")))
	must(t, b.s.UpsertNode("c", "bb", node("two", "10.10.0.7")))
	ab := link(t, a, b)
	ab()
	ab()
	for _, x := range []*replRelay{a, b} {
		one, _ := x.s.GetNode("c", "aa")
		two, _ := x.s.GetNode("c", "bb")
		if one == nil || two == nil || one.IP != "10.10.0.7" || two.IP == one.IP {
			t.Fatalf("%s: %+v %+v", x.r.origin, one, two)
		}
	}
	x, _ := a.s.GetNode("c", "bb")
	y, _ := b.s.GetNode("c", "bb")
	if x.IP != y.IP {
		t.Fatalf("relays disagree: %s %s", x.IP, y.IP)
	}
}

func TestReplicationWrongSecret(t *testing.T) {
	a, b := newReplRelay(t, "a", nil), newReplRelay(t, "b", nil)
	_, err := a.r.SyncOnce(context.Background(), b.url, []byte("another-secret-another-secret-00"), &replCursor{})
	if err == nil {
		t.Fatal("accepted a wrong secret")
	}
}

// A registration writes the same node row several times before the next stamp. An UPSERT overrides
// the conflict clause of a trigger's statement, so the trigger must not rely on OR REPLACE.
func TestReplicationRepeatedWritesBeforeStamp(t *testing.T) {
	a := newReplRelay(t, "a", nil)
	for i := 0; i < 3; i++ {
		must(t, a.s.UpsertNode("c", "aa", node("one", "10.10.0.7")))
		must(t, a.s.SetRoute("c", "192.168.1.0/24", "aa", "admin", 100+i))
		must(t, a.s.GrantRelay("c", "aa", "admin", 100+i, 0))
		must(t, a.s.AddUser("c", "u", "h", "admin", 5))
	}
}
