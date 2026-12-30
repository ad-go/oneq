//go:build linux

// nat_linux.go: real NAT/forwarding enactment for this node's own exit-node/gateway duties, gated
// behind -manage-nat (see control.go). Deliberately minimal and generic rather than per-destination:
// one MASQUERADE rule for the whole mesh subnet (no -o, so the kernel's own routing table picks the
// real egress interface — correct for both "exit to the internet" and "route to a specific LAN",
// since the only difference between them is which interface that routing decision lands on) plus
// two FORWARD rules for the mesh TUN interface. This mirrors the project's existing manual
// oneq-gateway script (deployed by hand on m and dev — see the project's own handoff notes) closely
// enough that the two can coexist: both add ACCEPT/MASQUERADE rules, which are additive, not
// mutually exclusive, so a host already running that script gains a second, redundant-but-harmless
// set of rules if an operator also turns -manage-nat on there — not something this code does on its
// own, since the flag defaults off.
//
// Every managed rule carries the comment "oneq-managed" so applyNAT can find (and only ever touch)
// its own rules — idempotent: checked with -C before -A, and never touches a rule it didn't add.
package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
)

const natComment = "oneq-managed"

// applyNAT enables or disables this node's own NAT/forwarding rules for tunCIDR's network (the
// mesh subnet, derived from this node's own TUN address) via ifname (the TUN interface). Safe to
// call repeatedly with the same desired value (checks before changing anything).
func applyNAT(desired bool, ifname, tunCIDR string) error {
	_, meshNet, err := net.ParseCIDR(tunCIDR)
	if err != nil {
		return fmt.Errorf("bad tun CIDR %q: %w", tunCIDR, err)
	}
	mesh := meshNet.String()

	if desired {
		if err := setIPForward(true); err != nil {
			return fmt.Errorf("ip_forward: %w", err)
		}
	}

	rules := []natRule{
		{table: "nat", chain: "POSTROUTING", args: []string{"-s", mesh, "-m", "comment", "--comment", natComment, "-j", "MASQUERADE"}},
		{chain: "FORWARD", args: []string{"-i", ifname, "-m", "comment", "--comment", natComment, "-j", "ACCEPT"}},
		{chain: "FORWARD", args: []string{"-o", ifname, "-m", "state", "--state", "ESTABLISHED,RELATED", "-m", "comment", "--comment", natComment, "-j", "ACCEPT"}},
	}
	for _, r := range rules {
		if err := ensureRule(desired, r); err != nil {
			return err
		}
	}

	if !desired {
		// leave ip_forward on if something else on the host (the manual oneq-gateway script, or
		// another service) may also depend on it — only this process's own rules are ours to drop.
		return nil
	}
	return nil
}

// natRule is one managed rule: table ("" means the default filter table), chain, and the rest of
// the match/target arguments (everything after the chain name).
type natRule struct {
	table string
	chain string
	args  []string
}

// build assembles the full argument list for one iptables invocation, with -t (if any) always
// immediately before the verb/chain — the one ordering every iptables (including the iptables-nft
// compatibility wrapper) is guaranteed to accept, rather than relying on getopt permutation.
func (r natRule) build(verb string) []string {
	out := make([]string, 0, len(r.args)+6)
	if r.table != "" {
		out = append(out, "-t", r.table)
	}
	out = append(out, verb, r.chain)
	out = append(out, r.args...)
	return out
}

// ensureRule runs `iptables -C <rule>` to check, then `-A`/`-D` only if the current state doesn't
// already match want — never both, so a repeated call with the same `want` is a no-op.
func ensureRule(want bool, rule natRule) error {
	exists := exec.Command("iptables", rule.build("-C")...).Run() == nil
	if exists == want {
		return nil
	}
	verb := "-D"
	if want {
		verb = "-A"
	}
	args := rule.build(verb)
	out, err := exec.Command("iptables", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables %v: %w: %s", args, err, out)
	}
	return nil
}

func setIPForward(on bool) error {
	val := "0\n"
	if on {
		val = "1\n"
	}
	cur, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err == nil && string(cur) == val {
		return nil
	}
	return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte(val), 0644)
}
