package podnet

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseNodeSubnet(t *testing.T) {
	for _, s := range []string{"10.200.1.0/24", "10.200.0.0/16", "172.16.4.0/30", "192.168.10.0/24", "100.64.8.0/22"} {
		if _, err := ParseNodeSubnet(s); err != nil {
			t.Errorf("ParseNodeSubnet(%q) = %v", s, err)
		}
	}
	for s, want := range map[string]string{
		"":                "IPv4 CIDR",
		"10.200.1.0":      "IPv4 CIDR",
		"fd00::/64":       "only IPv4",
		"10.200.1.5/24":   "host bits",
		"10.0.0.0/8":      "/16 to /30",
		"10.200.1.0/31":   "/16 to /30",
		"203.0.113.0/24":  "private range",
		"169.254.1.0/24":  "private range",
		"172.0.0.0/16":    "private range",
		"192.168.0.0/16x": "IPv4 CIDR",
	} {
		_, err := ParseNodeSubnet(s)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseNodeSubnet(%q) = %v, want an error with %q", s, err, want)
		}
	}
}

func TestSaveNodeSubnet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "pod_subnet")
	if err := SaveNodeSubnet(path, "10.200.3.0/24"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "10.200.3.0/24\n" {
		t.Fatalf("file = %q, %v", b, err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o644 {
		t.Errorf("mode = %v, want 0644", st.Mode().Perm())
	}
	if err := SaveNodeSubnet(path, "10.200.4.0/24"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "10.200.4.0/24\n" {
		t.Fatalf("after replace: %q", b)
	}
	// A subnet the plugin would refuse is never written: the old one stays.
	if err := SaveNodeSubnet(path, "203.0.113.0/24"); err == nil {
		t.Fatal("public subnet saved")
	}
	if b, _ := os.ReadFile(path); string(b) != "10.200.4.0/24\n" {
		t.Fatalf("after a refused save: %q", b)
	}
	if err := SaveNodeSubnet(path, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("empty subnet left the file: %v", err)
	}
	if err := SaveNodeSubnet(path, ""); err != nil {
		t.Fatalf("removing twice: %v", err)
	}
	ents, _ := os.ReadDir(filepath.Dir(path))
	if len(ents) != 0 {
		t.Fatalf("leftovers: %v", ents)
	}
}

func TestResolveSubnet(t *testing.T) {
	fallback := netip.MustParsePrefix("10.200.0.0/24")
	podRange := netip.MustParsePrefix("10.200.0.0/16")
	dir := t.TempDir()
	path := filepath.Join(dir, "pod_subnet")

	// A config without the node-subnet fields keeps its own subnet, whatever
	// the file says.
	if err := os.WriteFile(path, []byte("10.200.7.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		rng  netip.Prefix
		file string
	}{{netip.Prefix{}, path}, {podRange, ""}} {
		if got, err := ResolveSubnet(fallback, c.rng, c.file); err != nil || got != fallback {
			t.Errorf("ResolveSubnet(range %v, file %q) = %v, %v; want the fallback", c.rng, c.file, got, err)
		}
	}
	if got, err := ResolveSubnet(fallback, podRange, path); err != nil || got != netip.MustParsePrefix("10.200.7.0/24") {
		t.Fatalf("ResolveSubnet = %v, %v; want the file's subnet", got, err)
	}
	// No file yet (no pod_subnet declared for the node): the config's subnet.
	if got, err := ResolveSubnet(fallback, podRange, filepath.Join(dir, "missing")); err != nil || got != fallback {
		t.Fatalf("missing file: %v, %v", got, err)
	}

	for name, c := range map[string]struct {
		content string
		want    string
	}{
		"outside the range": {"10.201.0.0/24\n", "outside the pod range"},
		"larger than range": {"10.200.0.0/16\n", ""}, // equal to the range is inside
		"public":            {"203.0.113.0/24\n", "not a valid node subnet"},
		"garbage":           {"secret-looking-content", "not a valid node subnet"},
		"too long":          {strings.Repeat("1", 100), "longer than a CIDR"},
	} {
		if err := os.WriteFile(path, []byte(c.content), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := ResolveSubnet(fallback, podRange, path)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: ResolveSubnet = %v, %v; want an error with %q", name, got, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "secret-looking") {
			t.Errorf("%s: the file's content is echoed: %v", name, err)
		}
	}

	// The agent cannot point the plugin at another file.
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("10.200.9.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveSubnet(fallback, podRange, link); err == nil {
		t.Error("followed a symlink")
	}
	if _, err := ResolveSubnet(fallback, podRange, dir); err == nil {
		t.Error("read a directory")
	}
}
