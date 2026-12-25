// Command kscale-cni is the kscale CNI plugin: containerd's CRI plugin execs it
// (as root, once per sandbox) to wire a pod netns — a veth pair, a node-local
// pod IP (IPv4, and an IPv6 one derived from it for the IPv6 VIP), and a gateway route/neighbor so every pod packet leaves through the
// host-side veth. Which VIP ports reach the pod, and what the pod may send, is
// the workload eBPF datapath's job (in workloadagent), and the two agree on
// names through workload/podnet's rules instead of talking to each other.
//
// Every ADD also attaches the pod guard to the host veth before it is up: the
// fence program at the tail of the veth's tcx ingress, pinned under
// podnet.GuardPinDir, so the pod stays fenced from the node and the LAN while
// workloadagent is down, restarting or not yet attached (workloadagent's netdp
// program runs ahead of it while attached). An ADD also puts the guard back on
// any other pod veth that lost it, and gives a guard of another build this
// build's program. DEL removes the pod's guard; CHECK requires it. The node needs
// a bpffs at /sys/fs/bpf and a kernel with tcx (6.6+).
//
// An ADD also frees the IP leases of sandboxes that have no host veth any more
// (their DEL never came), so missed DELs do not exhaust the subnet. It does not
// wait for CNI 1.1's GC: containerd's CRI plugin (through go-cni) does not send
// one.
//
// "kscale-cni ensure-guards", run as root by hand or by a timer and not by the
// container runtime, does that healing without an ADD (docs/pod-guard.md).
//
// Implements CNI spec 1.0.0 (ADD / DEL / CHECK / VERSION) by hand, without
// libcni. Its only inputs are the network config on stdin (from the root-owned
// conf_dir) and the CNI_* environment containerd sets.
//
// It is also the "loopback" plugin when installed (copied or linked) under that
// name: containerd's CRI plugin runs a loopback network for every pod sandbox in
// addition to the configured one, and that just brings lo up. Shipping it here
// keeps the node free of the reference plugins.
// See notes/ai/2026_09_25_workload_pod_netns_ebpf_design.md.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/on-keyday/kscale/workload/podnet"
)

// netConf is this plugin's entry in the conflist (libcni injects name and
// cniVersion into it).
type netConf struct {
	CNIVersion string `json:"cniVersion"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Subnet     string `json:"subnet"`  // pod IPs, e.g. 10.200.0.0/24
	DataDir    string `json:"dataDir"` // IPAM state; default /var/lib/kscale-cni
	MTU        int    `json:"mtu"`     // default 1500
	// The node's own pod subnet, given by the control plane (pod_subnet) and
	// written by workloadagent: an ADD allocates from the subnet in SubnetFile
	// when it lies inside PodRange (e.g. the cluster's 10.200.0.0/16), and from
	// Subnet while there is no such file. Both or neither.
	// See podnet.ResolveSubnet.
	PodRange   string `json:"podRange"`
	SubnetFile string `json:"subnetFile"`
}

var supportedVersions = []string{"1.0.0"}

// cniError is the spec's error result, printed on stdout with a non-zero exit.
type cniError struct {
	CNIVersion string `json:"cniVersion"`
	Code       int    `json:"code"`
	Msg        string `json:"msg"`
	Details    string `json:"details,omitempty"`
}

// Well-known error codes (CNI spec "Error").
const (
	errIncompatibleVersion = 1
	errUnsupportedField    = 2
	errUnknownContainer    = 3
	errInvalidEnv          = 4
	errIO                  = 5
	errDecode              = 6
	errInvalidConfig       = 7
	errTryLater            = 11
	errGeneric             = 100 // plugin-specific codes start at 100
)

type failure struct {
	code int
	err  error
}

func (f *failure) Error() string { return f.err.Error() }

func fail(code int, format string, args ...any) error {
	return &failure{code: code, err: fmt.Errorf(format, args...)}
}

func main() {
	// netlink handles and namespace fds must stay on one OS thread.
	runtime.LockOSThread()
	version := "1.0.0"
	runFn := run
	if filepath.Base(os.Args[0]) == "loopback" {
		runFn = runLoopback
	} else if len(os.Args) > 1 { // a container runtime passes no arguments
		os.Exit(runCommand(os.Args[1:], os.Stderr, podnet.EnsureGuards))
	}
	if err := runFn(os.Stdin, os.Stdout, &version); err != nil {
		code := errGeneric
		if f, ok := err.(*failure); ok {
			code = f.code
		}
		_ = json.NewEncoder(os.Stdout).Encode(cniError{CNIVersion: version, Code: code, Msg: err.Error()})
		os.Exit(1)
	}
}

// defaultDataDir is the config's dataDir when it has none.
const defaultDataDir = "/var/lib/kscale-cni"

// runCommand runs what the plugin does outside the CNI protocol and returns the
// exit code: 0 also when guards were repaired, 1 when one could not be, 2 for
// arguments it does not know.
func runCommand(args []string, log io.Writer, ensureGuards func() ([]string, error)) int {
	if args[0] != "ensure-guards" {
		fmt.Fprintf(log, "kscale-cni: unknown command %q\nusage: kscale-cni ensure-guards [-data-dir DIR]\n", args[0])
		return 2
	}
	fs := flag.NewFlagSet("kscale-cni ensure-guards", flag.ContinueOnError)
	fs.SetOutput(log)
	dataDir := fs.String("data-dir", defaultDataDir, "the dataDir of the node's CNI config, which has the lock that keeps this apart from a running ADD or DEL")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(log, "kscale-cni ensure-guards: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	unlock, err := lockNode(*dataDir)
	if err != nil {
		fmt.Fprintf(log, "kscale-cni: %v\n", err)
		return 1
	}
	defer unlock()
	if err := healGuards(log, ensureGuards); err != nil {
		return 1
	}
	return 0
}

// healGuards runs ensureGuards and reports on log what it repaired and what it
// could not. The caller holds the node lock.
func healGuards(log io.Writer, ensureGuards func() ([]string, error)) error {
	repaired, err := ensureGuards()
	for _, what := range repaired {
		fmt.Fprintf(log, "kscale-cni: repaired: %s\n", what)
	}
	if err != nil {
		fmt.Fprintf(log, "kscale-cni: pod guards not healed: %v\n", err)
	}
	return err
}

func run(stdin io.Reader, stdout io.Writer, version *string) error {
	cmd := os.Getenv("CNI_COMMAND")
	if cmd == "VERSION" {
		return json.NewEncoder(stdout).Encode(map[string]any{
			"cniVersion": supportedVersions[len(supportedVersions)-1], "supportedVersions": supportedVersions,
		})
	}

	raw, err := io.ReadAll(stdin)
	if err != nil {
		return fail(errIO, "read config: %v", err)
	}
	var conf netConf
	if err := json.Unmarshal(raw, &conf); err != nil {
		return fail(errDecode, "decode config: %v", err)
	}
	if conf.CNIVersion != "" {
		*version = conf.CNIVersion
	}
	if !supported(conf.CNIVersion) {
		return fail(errIncompatibleVersion, "cniVersion %q not supported (have %v)", conf.CNIVersion, supportedVersions)
	}
	subnet, err := netip.ParsePrefix(conf.Subnet)
	if err != nil {
		return fail(errInvalidConfig, "subnet %q: %v", conf.Subnet, err)
	}
	if conf.DataDir == "" {
		conf.DataDir = defaultDataDir
	}
	if conf.MTU == 0 {
		conf.MTU = 1500
	}
	if conf.Name == "" || filepath.Base(conf.Name) != conf.Name {
		return fail(errInvalidConfig, "network name %q must be a plain name", conf.Name)
	}
	ipam, err := podnet.NewIPAM(filepath.Join(conf.DataDir, conf.Name), subnet)
	if err != nil {
		return fail(errInvalidConfig, "%v", err)
	}
	podRange, err := parsePodRange(conf)
	if err != nil {
		return fail(errInvalidConfig, "%v", err)
	}

	id := os.Getenv("CNI_CONTAINERID")
	if id == "" {
		return fail(errInvalidEnv, "CNI_CONTAINERID is empty")
	}
	ifName := os.Getenv("CNI_IFNAME")
	netnsPath := os.Getenv("CNI_NETNS")

	// One CNI command at a time on the node: an ADD heals the other pods'
	// guards (EnsureGuards) and reclaims leases whose veth is gone, neither of
	// which may race another ADD between its Allocate and its veth, or a DEL
	// removing one.
	unlock, err := lockNode(conf.DataDir)
	if err != nil {
		return fail(errIO, "%v", err)
	}
	defer unlock()

	switch cmd {
	case "ADD":
		if ifName == "" || netnsPath == "" {
			return fail(errInvalidEnv, "ADD needs CNI_IFNAME and CNI_NETNS")
		}
		// Setup fences this pod's veth before it is up; no guard, no pod: a
		// guard that cannot be attached fails the ADD. Heal the others first:
		// a pod whose guard was removed gets it back with any pod's ADD.
		// Healing another pod is not this pod's ADD: a failure there is
		// reported (containerd logs the plugin's stderr) and the ADD goes on.
		_ = healGuards(os.Stderr, podnet.EnsureGuards)
		// Likewise, take back the IPs of sandboxes whose DEL never came, before
		// this pod allocates: on an exhausted subnet they are what lets it in.
		if wired, err := podnet.WiredSandboxes(); err != nil {
			fmt.Fprintf(os.Stderr, "kscale-cni: ipam: not reclaiming leases: %v\n", err)
		} else {
			reclaimLeases(os.Stderr, ipam, wired)
		}
		// Only an ADD allocates, so only an ADD reads the node subnet: DEL and
		// CHECK find a lease by its owner, whatever subnet it came from, and must
		// not fail on a bad file.
		addIPAM, err := nodeIPAM(conf, subnet, podRange)
		if err != nil {
			return err
		}
		return add(stdout, conf, addIPAM, id, ifName, netnsPath)
	case "DEL":
		// Idempotent, and must succeed even when the netns is already gone.
		if err := podnet.Teardown(id); err != nil {
			return fail(errGeneric, "teardown: %v", err)
		}
		if err := ipam.Release(id); err != nil {
			return fail(errIO, "release ip: %v", err)
		}
		return nil
	case "CHECK":
		if _, ok, err := ipam.Lookup(id); err != nil {
			return fail(errIO, "lookup ip: %v", err)
		} else if !ok {
			return fail(errUnknownContainer, "no IP allocated for %s", id)
		}
		if err := podnet.Check(id); err != nil {
			return fail(errGeneric, "%v", err)
		}
		return nil
	default:
		return fail(errInvalidEnv, "unknown CNI_COMMAND %q", cmd)
	}
}

// parsePodRange checks the node-subnet fields: both or neither, and podRange an
// IPv4 CIDR without host bits. The zero Prefix means the config has none.
func parsePodRange(conf netConf) (netip.Prefix, error) {
	if conf.PodRange == "" && conf.SubnetFile == "" {
		return netip.Prefix{}, nil
	}
	if conf.PodRange == "" || conf.SubnetFile == "" {
		return netip.Prefix{}, fmt.Errorf("podRange and subnetFile go together (have podRange %q, subnetFile %q)", conf.PodRange, conf.SubnetFile)
	}
	if !filepath.IsAbs(conf.SubnetFile) {
		return netip.Prefix{}, fmt.Errorf("subnetFile %q: want an absolute path", conf.SubnetFile)
	}
	r, err := netip.ParsePrefix(conf.PodRange)
	if err != nil || !r.Addr().Is4() || r != r.Masked() {
		return netip.Prefix{}, fmt.Errorf("podRange %q: want an IPv4 CIDR without host bits", conf.PodRange)
	}
	return r, nil
}

// nodeIPAM is the IPAM an ADD allocates from: over the same leases as the
// config's, on the node's own subnet when there is one (podnet.ResolveSubnet).
// A retried ADD still gets the IP it already holds, even from an older subnet.
func nodeIPAM(conf netConf, subnet, podRange netip.Prefix) (*podnet.IPAM, error) {
	s, err := podnet.ResolveSubnet(subnet, podRange, conf.SubnetFile)
	if err != nil {
		return nil, fail(errInvalidConfig, "%v", err)
	}
	ipam, err := podnet.NewIPAM(filepath.Join(conf.DataDir, conf.Name), s)
	if err != nil {
		return nil, fail(errInvalidConfig, "%v", err)
	}
	return ipam, nil
}

func add(stdout io.Writer, conf netConf, ipam *podnet.IPAM, id, ifName, netnsPath string) error {
	ip, err := ipam.Allocate(id)
	if err != nil {
		return fail(errTryLater, "allocate ip: %v", err)
	}
	w, err := podnet.Setup(id, netnsPath, ifName, ip, conf.MTU)
	if err != nil {
		_ = ipam.Release(id)
		return fail(errGeneric, "wire pod: %v", err)
	}
	podIdx := 1
	ips := []map[string]any{
		{"address": netip.PrefixFrom(w.PodIP, 32).String(), "gateway": w.GatewayAddr.String(), "interface": podIdx},
	}
	routes := []map[string]any{{"dst": "0.0.0.0/0", "gw": w.GatewayAddr.String()}}
	if w.PodIP6.IsValid() {
		gw := podnet.GatewayIP6.String()
		ips = append(ips, map[string]any{"address": netip.PrefixFrom(w.PodIP6, 128).String(), "gateway": gw, "interface": podIdx})
		routes = append(routes, map[string]any{"dst": "::/0", "gw": gw})
	} else {
		fmt.Fprintf(os.Stderr, "kscale-cni: %s: no IPv6 address, an IPv6 VIP will not reach it: %v\n", id, w.IPv6Err)
	}
	if w.MTUProbingErr != nil {
		fmt.Fprintf(os.Stderr, "kscale-cni: %s: a TCP connection stalls if its path MTU errors are lost: %v\n", id, w.MTUProbingErr)
	}
	return json.NewEncoder(stdout).Encode(map[string]any{
		"cniVersion": conf.CNIVersion,
		"interfaces": []map[string]any{
			{"name": w.HostVeth, "mac": w.HostMAC.String()},
			{"name": w.PodIfName, "mac": w.PodMAC.String(), "sandbox": w.NetnsPath},
		},
		"ips":    ips,
		"routes": routes,
		"dns":    map[string]any{},
	})
}

// reclaimLeases frees the leases whose owner is not wired (IPAM.Reclaim) and
// reports what it freed, or failed to, on log. The caller holds the node lock.
// Another pod's lease is not this pod's ADD: a failure is reported, not
// returned.
func reclaimLeases(log io.Writer, ipam *podnet.IPAM, wired func(sandboxID string) bool) {
	freed, err := ipam.Reclaim(wired)
	if len(freed) > 0 {
		fmt.Fprintf(log, "kscale-cni: ipam: reclaimed %v (no host veth: their DEL never came)\n", freed)
	}
	if err != nil {
		fmt.Fprintf(log, "kscale-cni: ipam: reclaiming leases: %v\n", err)
	}
}

// loopbackVersions: containerd's built-in loopback network config says 0.3.1.
var loopbackVersions = []string{"0.3.0", "0.3.1", "0.4.0", "1.0.0"}

func runLoopback(stdin io.Reader, stdout io.Writer, version *string) error {
	cmd := os.Getenv("CNI_COMMAND")
	if cmd == "VERSION" {
		return json.NewEncoder(stdout).Encode(map[string]any{
			"cniVersion": loopbackVersions[len(loopbackVersions)-1], "supportedVersions": loopbackVersions,
		})
	}
	var conf netConf
	if err := json.NewDecoder(stdin).Decode(&conf); err != nil {
		return fail(errDecode, "decode config: %v", err)
	}
	if conf.CNIVersion != "" {
		*version = conf.CNIVersion
	}
	if !slices.Contains(loopbackVersions, conf.CNIVersion) {
		return fail(errIncompatibleVersion, "cniVersion %q not supported (have %v)", conf.CNIVersion, loopbackVersions)
	}
	netnsPath := os.Getenv("CNI_NETNS")
	switch cmd {
	case "ADD":
		if netnsPath == "" {
			return fail(errInvalidEnv, "ADD needs CNI_NETNS")
		}
		if err := podnet.LoopbackUp(netnsPath); err != nil {
			return fail(errGeneric, "lo up: %v", err)
		}
		ipv4 := map[string]any{"address": "127.0.0.1/8", "interface": 0}
		if strings.HasPrefix(conf.CNIVersion, "0.") {
			ipv4["version"] = "4" // pre-1.0 results carry the IP family
		}
		return json.NewEncoder(stdout).Encode(map[string]any{
			"cniVersion": conf.CNIVersion,
			"interfaces": []map[string]any{{"name": "lo", "sandbox": netnsPath}},
			"ips":        []map[string]any{ipv4},
			"dns":        map[string]any{},
		})
	case "DEL", "CHECK":
		return nil // lo goes away with the netns
	default:
		return fail(errInvalidEnv, "unknown CNI_COMMAND %q", cmd)
	}
}

// lockNode takes the node-wide CNI lock (an flock on a file in dataDir) and
// returns its release.
func lockNode(dataDir string) (func(), error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("lock: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(dataDir, "cni.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, fmt.Errorf("lock: %w", err)
	}
	return func() { f.Close() }, nil // closing drops the flock
}

func supported(v string) bool {
	for _, s := range supportedVersions {
		if s == v {
			return true
		}
	}
	return false
}
