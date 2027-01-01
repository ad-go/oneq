//go:build linux

package main

import "testing"

func TestNatRuleBuildPutsTableImmediatelyBeforeVerb(t *testing.T) {
	r := natRule{table: "nat", chain: "POSTROUTING", args: []string{"-s", "10.10.0.0/24", "-j", "MASQUERADE"}}
	got := r.build("-A")
	want := []string{"-t", "nat", "-A", "POSTROUTING", "-s", "10.10.0.0/24", "-j", "MASQUERADE"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestNatRuleBuildNoTable(t *testing.T) {
	r := natRule{chain: "FORWARD", args: []string{"-i", "oneq0", "-j", "ACCEPT"}}
	got := r.build("-C")
	want := []string{"-C", "FORWARD", "-i", "oneq0", "-j", "ACCEPT"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestApplyNATBadCIDR(t *testing.T) {
	if err := applyNAT(true, "oneq0", "not-a-cidr"); err == nil {
		t.Fatal("expected an error for a malformed tun CIDR")
	}
}
