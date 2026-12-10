package podnet

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var testSubnet = netip.MustParsePrefix("198.51.100.0/24")

// The guard is node-wide: nothing in it names a pod, so DEL has nothing to
// remove and a later ADD restores it for every pod.
func TestGuardRulesetIsNodeWide(t *testing.T) {
	rs := guardRuleset(testSubnet)
	host, _ := HostVethName(sbx)
	if strings.Contains(rs, host) || strings.Contains(rs, sbx[:12]) {
		t.Fatalf("guard ruleset names a sandbox:\n%s", rs)
	}
	if !strings.Contains(rs, `iifname "`+HostVethPrefix+`*"`) {
		t.Fatalf("guard ruleset does not match the host veth prefix %q:\n%s", HostVethPrefix, rs)
	}
	// Declare, delete, recreate: in that order, in one transaction.
	decl := strings.Index(rs, "table inet "+GuardTable+"\n")
	del := strings.Index(rs, "delete table inet "+GuardTable+"\n")
	def := strings.Index(rs, "table inet "+GuardTable+" {")
	if decl != 0 || del <= decl || def <= del {
		t.Fatalf("guard ruleset is not declare/delete/define (at %d, %d, %d):\n%s", decl, del, def, rs)
	}
	for _, want := range []string{
		"hook prerouting priority -450", // before reassembly (-400)
		"ip saddr 198.51.100.0/24",
		"hook forward",
		`oifname "` + HostVethPrefix + `*" counter drop`,
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("guard ruleset lacks %q", want)
		}
	}
	// A host-bits-set subnet is written as its network.
	if !strings.Contains(guardRuleset(netip.MustParsePrefix("198.51.100.7/24")), "ip saddr 198.51.100.0/24") {
		t.Error("subnet not masked")
	}
	if err := EnsureGuard(netip.MustParsePrefix("2001:db8::/64")); err == nil {
		t.Error("EnsureGuard accepted an IPv6 subnet")
	}
}

// EnsureGuard hands the whole ruleset to one `nft -f -`, and an nft failure
// is an error (the ADD fails instead of wiring an unguarded pod).
func TestEnsureGuardRunsNft(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "nft")
	script := "#!/bin/sh\necho \"$@\" > " + filepath.Join(dir, "args") + "\ncat > " + filepath.Join(dir, "stdin") + "\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ensureGuardWith(fake, testSubnet); err != nil {
		t.Fatalf("ensureGuardWith: %v", err)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	stdin, _ := os.ReadFile(filepath.Join(dir, "stdin"))
	if strings.TrimSpace(string(args)) != "-f -" {
		t.Errorf("nft args = %q, want \"-f -\"", args)
	}
	if string(stdin) != guardRuleset(testSubnet) {
		t.Errorf("nft stdin differs from the ruleset:\n%s", stdin)
	}

	failing := filepath.Join(dir, "nft-fail")
	if err := os.WriteFile(failing, []byte("#!/bin/sh\necho 'Error: no such file' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ensureGuardWith(failing, testSubnet); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Fatalf("failing nft: err = %v, want nft's message", err)
	}
}

// The ruleset is accepted by the real nft, and applying it again (every ADD
// does) replaces the table instead of stacking rules. Runs in a fresh user +
// network namespace, so it needs no privilege, only nft and unshare.
func TestGuardRulesetInRealNft(t *testing.T) {
	nft, err := findNft()
	if err != nil {
		t.Skip("nft not installed")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare not installed")
	}
	if err := exec.Command("unshare", "-rn", "true").Run(); err != nil {
		t.Skipf("cannot create a user+net namespace: %v", err)
	}
	f := filepath.Join(t.TempDir(), "guard.nft")
	if err := os.WriteFile(f, []byte(guardRuleset(testSubnet)), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("unshare", "-rn", "sh", "-c",
		`"$0" -f "$1" && "$0" -f "$1" && "$0" list table inet "$2"`, nft, f, GuardTable).CombinedOutput()
	if err != nil {
		t.Fatalf("nft: %v\n%s", err, out)
	}
	got := string(out)
	for _, part := range []string{
		"hook prerouting priority -450",
		`iifname "ksc*" ip saddr 198.51.100.0/24 ip frag-off & 0x3fff == 0`,
		`iifname "ksc*" counter packets 0 bytes 0 drop`,
		`oifname "ksc*" counter packets 0 bytes 0 drop`,
	} {
		if !strings.Contains(got, part) {
			t.Errorf("listed table lacks %q:\n%s", part, got)
		}
	}
	// prerouting: accept + drop; forward: iifname drop + oifname drop.
	if n := strings.Count(got, `"ksc*"`); n != 4 {
		t.Errorf("listed table has %d ksc* rules after two applies, want 4:\n%s", n, got)
	}
}
