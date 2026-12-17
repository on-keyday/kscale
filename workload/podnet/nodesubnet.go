package podnet

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
)

// The node's pod subnet (the pod_subnet resource) travels from the control
// plane to the agent (WorkloadService.SetPodSubnet) and from the agent to the
// CNI plugin through one file: the agent writes it (SaveNodeSubnet), the plugin
// reads it on every ADD (ResolveSubnet). The agent is not root and the plugin
// is, so the plugin takes the file as a choice inside bounds its root-owned
// config sets, not as config: it uses the subnet only when it lies inside the
// config's podRange, and keeps the config's own subnet while there is no file.
// The same scheme as flannel's subnet.env, read by its CNI plugin.

// Node subnet sizes: no larger than a /16 (the IPAM keeps one file per lease and
// scans for a free one), no smaller than the /30 the IPAM needs.
const (
	MinNodeSubnetBits = 16
	MaxNodeSubnetBits = 30
)

// PrivateRanges are where a node's pod subnet may lie: the ranges the egress
// datapath treats as internal (the soft workload.EgressExcepts), so a broad
// egress allow ("tcp:0.0.0.0/0") never reaches another node's pods, and a pod
// IP never shadows an address on the internet.
var PrivateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// ParseNodeSubnet parses one node's pod subnet: an IPv4 CIDR without host bits,
// /16 to /30, inside one of PrivateRanges.
func ParseNodeSubnet(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("pod subnet %q: want an IPv4 CIDR", s)
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("pod subnet %v: only IPv4 is supported", p)
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("pod subnet %v: host bits set (did you mean %v?)", p, p.Masked())
	}
	if p.Bits() < MinNodeSubnetBits || p.Bits() > MaxNodeSubnetBits {
		return netip.Prefix{}, fmt.Errorf("pod subnet %v: want a /%d to /%d", p, MinNodeSubnetBits, MaxNodeSubnetBits)
	}
	for _, r := range PrivateRanges {
		if Within(p, r) {
			return p, nil
		}
	}
	return netip.Prefix{}, fmt.Errorf("pod subnet %v: not inside a private range %v", p, PrivateRanges)
}

// Within reports whether p lies wholly inside r.
func Within(p, r netip.Prefix) bool {
	return r.Bits() <= p.Bits() && r.Contains(p.Addr())
}

// SaveNodeSubnet writes subnet to path for the CNI plugin, replacing what was
// there in one rename, so an ADD reads the old subnet or the new one, never a
// part. An empty subnet removes the file (the plugin falls back to its config's
// subnet). A non-empty one must pass ParseNodeSubnet.
func SaveNodeSubnet(path, subnet string) error {
	if subnet == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	p, err := ParseNodeSubnet(subnet)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, werr := f.WriteString(p.String() + "\n")
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(f.Name())
		return err
	}
	// CreateTemp makes it 0600; the plugin runs as root and reads it anyway, but
	// an operator looking at the node should not need root to see it.
	if err := os.Chmod(f.Name(), 0o644); err != nil {
		os.Remove(f.Name())
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		os.Remove(f.Name())
		return err
	}
	return nil
}

// nodeSubnetFileMax bounds what ResolveSubnet reads: a CIDR and a newline.
const nodeSubnetFileMax = 64

// ResolveSubnet picks the subnet the CNI plugin allocates from. With file or
// podRange unset (the config predates node subnets), or with no file at path
// yet, it is fallback, the config's own subnet. Otherwise it is the file's
// subnet, which must pass ParseNodeSubnet and lie inside podRange: anything
// else is an error, not a fallback, since once the control plane has given the
// node a subnet, the config's may be another node's.
//
// The file is written by the agent, which is not root: its last component is
// opened without following a symlink (a directory above it is the agent's and
// may still point elsewhere), only a regular file of at most a CIDR's length
// is read, its content is not echoed into errors, and what it says is used
// only inside podRange.
func ResolveSubnet(fallback, podRange netip.Prefix, path string) (netip.Prefix, error) {
	if path == "" || !podRange.IsValid() {
		return fallback, nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return fallback, nil
	}
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("node subnet file %s: %w", path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("node subnet file %s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return netip.Prefix{}, fmt.Errorf("node subnet file %s: not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, nodeSubnetFileMax+1))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("node subnet file %s: %w", path, err)
	}
	if len(b) > nodeSubnetFileMax {
		return netip.Prefix{}, fmt.Errorf("node subnet file %s: longer than a CIDR", path)
	}
	p, err := ParseNodeSubnet(string(bytes.TrimSpace(b)))
	if err != nil {
		// Not %w: ParseNodeSubnet quotes its input, and an ADD's error goes back
		// to the agent through CRI.
		return netip.Prefix{}, fmt.Errorf("node subnet file %s: not a valid node subnet (an IPv4 CIDR, /%d to /%d, inside %v)", path, MinNodeSubnetBits, MaxNodeSubnetBits, PrivateRanges)
	}
	if !Within(p, podRange) {
		return netip.Prefix{}, fmt.Errorf("node subnet file %s: %v is outside the pod range %v", path, p, podRange)
	}
	return p, nil
}
