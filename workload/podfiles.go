package workload

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/on-keyday/kscale/workload/podnet"
)

// Name resolution and identity of a pod-network container. Left to itself the
// runtime gives every sandbox the node's: /etc/resolv.conf and /etc/hosts are
// copied, and the hostname is the node's. For a container on the host network
// that is right; a pod gets its own:
//
//   - /etc/resolv.conf from Spec.DNS (dnsConfig);
//   - the hostname from its name (podHostname);
//   - /etc/hosts from the agent (writeHostsFile). CRI has no field for it, but the
//     runtime leaves out its copy when the container mounts something there.
//
// All three are fixed when the sandbox is created. Only DNS is in the spec hash:
// a container from before keeps what it has until its next recreate.

// maxDNSServers is how many servers a resolver reads from resolv.conf (MAXNS in
// resolv.conf(5)); it ignores the rest without a word.
const maxDNSServers = 3

const etcHosts = "/etc/hosts"

// WithHostsRoot sets the directory the pods' /etc/hosts files are written under:
// the engine's own (it removes other files there), at the same path for the
// runtime. Without it a pod has the runtime's copy of the node's.
func WithHostsRoot(dir string) Option { return func(e *Engine) { e.hostsRoot = dir } }

// ParseDNS parses Spec.DNS: IPv4 addresses (all a pod can reach), in the order
// they are asked. A server in a hard EgressExcepts range could never answer,
// except at the pods' gateway address, where another pod may serve port 53 to this
// one (Spec.PeerPorts).
func ParseDNS(servers []string) ([]netip.Addr, error) {
	if len(servers) > maxDNSServers {
		return nil, fmt.Errorf("dns: %d servers, at most %d", len(servers), maxDNSServers)
	}
	var out []netip.Addr
	for _, s := range servers {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			return nil, fmt.Errorf("dns %q: want the IPv4 address of a server", s)
		}
		if slices.Contains(out, a) {
			return nil, fmt.Errorf("dns %q: declared twice", s)
		}
		for _, ex := range EgressExcepts {
			if ex.Hard && ex.Prefix.Contains(a) && a != podnet.GatewayIP {
				return nil, fmt.Errorf("dns %q: %v is never reachable from a pod", s, ex.Prefix)
			}
		}
		out = append(out, a)
	}
	return out, nil
}

// CheckDNSReachable reports a server in s.DNS that s.Egress does not let the pod
// ask over UDP: every lookup would time out. A server at the pods' gateway address
// is opened by the other container's declaration, and not checked here. Nor is one
// that is the node itself, which the datapath never lets a pod reach: the
// declaration does not say what the node's addresses are.
//
// The control plane asks this at apply. It is not part of Validate: a rollback
// combines the last healthy declaration's DNS with the current Egress
// (rollbackSpec), and must not fail for it.
func (s Spec) CheckDNSReachable() error {
	servers, err := ParseDNS(s.DNS)
	if err != nil {
		return err
	}
	rules, err := ParseEgress(s.Egress)
	if err != nil {
		return err
	}
	for _, a := range servers {
		if a != podnet.GatewayIP && !slices.ContainsFunc(rules, func(r EgressRule) bool {
			return (r.Proto == "udp" || r.Proto == EgressDNS) && r.opensPort(53) && r.reaches(a)
		}) {
			return fmt.Errorf("dns %s: egress does not let the container ask it; add \"%s:%s\" to egress", a, EgressDNS, a)
		}
	}
	return nil
}

func (r EgressRule) opensPort(p uint16) bool { return r.Port == 0 || r.Port == p }

// reaches reports whether r's address range (a name has none) covers a, and is at
// least as specific as a soft except that a is in. The datapath also refuses what
// only the node knows (its own addresses and its pods').
func (r EgressRule) reaches(a netip.Addr) bool {
	if !r.Prefix.Contains(a) {
		return false
	}
	for _, ex := range EgressExcepts {
		if ex.Prefix.Contains(a) && (ex.Hard || r.Prefix.Bits() < ex.Prefix.Bits()) {
			return false
		}
	}
	return true
}

// dnsConfig is what the sandbox's resolv.conf is made from. nil has the runtime copy
// the node's file; one without servers makes an empty file.
//
// Without DNS declared, a pod gets the node's file only if its egress opens port
// 53 to something: it may have resolved names that way since before the field
// existed. Any other pod could not ask the node's servers, only read who they are.
func (s Spec) dnsConfig() *criapi.DNSConfig {
	if s.Network != NetworkPod {
		return nil
	}
	if len(s.DNS) == 0 {
		rules, _ := ParseEgress(s.Egress) // validated by ensure
		if slices.ContainsFunc(rules, func(r EgressRule) bool { return r.opensPort(53) }) {
			return nil
		}
	}
	return &criapi.DNSConfig{Servers: s.DNS}
}

// hostname is the sandbox's hostname, "" for the node's (host network).
func (s Spec) hostname() string {
	if s.Network != NetworkPod {
		return ""
	}
	return podHostname(s.Name)
}

// podHostname makes a hostname, one RFC 1123 label, of a container's name, which is
// free-form. A name that is not one already gets a digest at the end, so
// that two names never share a hostname because of what was replaced or cut.
func podHostname(name string) string {
	const maxLabel, digest = 63, 8
	label := strings.Trim(strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r - 'A' + 'a'
		}
		return '-'
	}, name), "-")
	if label == name && label != "" && len(label) <= maxLabel {
		return label
	}
	sum := sha256.Sum256([]byte(name))
	label = strings.TrimRight(label[:min(len(label), maxLabel-1-digest)], "-")
	if label == "" {
		label = "container"
	}
	return label + "-" + hex.EncodeToString(sum[:digest/2])
}

// hostsFile is a pod's /etc/hosts. The pod's own name is the pod IP, as the kubelet
// has it: a server that listens on its hostname must not end up on the loopback,
// where neither the VIP nor a peer gets to it.
func hostsFile(hostname string, podIP netip.Addr) string {
	return "127.0.0.1\tlocalhost\n" +
		"::1\tlocalhost ip6-localhost ip6-loopback\n" +
		podIP.String() + "\t" + hostname + "\n"
}

// noPodIP stands for the pod IP while there is none: a loopback address, so that the
// pod's name resolves all the same.
var noPodIP = netip.AddrFrom4([4]byte{127, 0, 1, 1})

// writeHostsFile writes spec's /etc/hosts and returns its mount, none for a
// container that keeps the runtime's or declares a file of its own there. It is
// called before the old container is torn down, so that a failure takes nothing down,
// and again once the sandbox has its IP. A new file replaces the one of the running
// container: that one keeps the file it has mounted.
//
// The mount is writable, as the runtime's is and the kubelet's: images add their
// own lines at start. Hence the directory is 0700: root in the container could
// leave a setuid file there for a user of the node to run.
func (e *Engine) writeHostsFile(spec Spec, podIP netip.Addr) ([]*criapi.Mount, error) {
	if e.hostsRoot == "" || spec.Network != NetworkPod || spec.mountsAt(etcHosts) {
		return nil, nil
	}
	if err := os.MkdirAll(e.hostsRoot, 0o700); err != nil {
		return nil, fmt.Errorf("hosts file: %w", err)
	}
	if err := ownDir(e.hostsRoot); err != nil {
		return nil, fmt.Errorf("hosts file: %w", err)
	}
	if err := os.Chmod(e.hostsRoot, 0o700); err != nil {
		return nil, fmt.Errorf("hosts file: %w", err)
	}
	f, err := os.CreateTemp(e.hostsRoot, ".new-*") // no logDirName starts with "."
	if err != nil {
		return nil, fmt.Errorf("hosts file: %w", err)
	}
	path := filepath.Join(e.hostsRoot, logDirName(spec.Name))
	_, err = f.WriteString(hostsFile(spec.hostname(), podIP))
	err = errors.Join(err, f.Chmod(0o644), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return nil, fmt.Errorf("hosts file: %w", err)
	}
	return []*criapi.Mount{{HostPath: path, ContainerPath: etcHosts, Readonly: spec.ReadonlyRootfs, SelinuxRelabel: true}}, nil
}

// mountsAt reports whether s declares a volume or a secret file at path.
func (s Spec) mountsAt(path string) bool {
	vols, _ := ParseVolumes(s.Volumes)          // validated by ensure
	files, _ := ParseSecretFiles(s.SecretFiles) // likewise
	return slices.ContainsFunc(vols, func(v Volume) bool { return v.ContainerPath == path }) ||
		slices.ContainsFunc(files, func(f SecretFile) bool { return f.Path == path })
}

// nameOwnPodIP puts the new sandbox's IP in spec's hosts file. Without it the
// container still runs, and its name is noPodIP.
func (e *Engine) nameOwnPodIP(ctx context.Context, spec Spec, sandboxID string) {
	if e.hostsRoot == "" || spec.Network != NetworkPod || spec.mountsAt(etcHosts) {
		return
	}
	ip, _, err := e.podIP(ctx, sandboxID)
	if err == nil {
		_, err = e.writeHostsFile(spec, ip)
	}
	if err != nil {
		e.logger.Warn("workload: the container's hostname is a loopback address in its /etc/hosts", "name", spec.Name, "error", err)
	}
}

// sweepHostsFiles removes the hosts files of every container not in keep.
func (e *Engine) sweepHostsFiles(keep map[string]bool) {
	if e.hostsRoot == "" {
		return
	}
	entries, err := os.ReadDir(e.hostsRoot)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			e.logger.Warn("workload: sweep hosts files", "error", err)
		}
		return
	}
	files := make(map[string]bool, len(keep))
	for name := range keep {
		files[logDirName(name)] = true
	}
	for _, ent := range entries {
		if files[ent.Name()] || !ent.Type().IsRegular() {
			continue
		}
		if err := os.Remove(filepath.Join(e.hostsRoot, ent.Name())); err != nil {
			e.logger.Warn("workload: remove hosts file", "file", ent.Name(), "error", err)
		}
	}
}
