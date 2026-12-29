// Package workload reconciles a desired set of containers onto a node's
// container runtime (containerd) over CRI. It is the southbound half of the
// container-workload feature: the control plane pushes the desired set via
// WorkloadService.ApplyContainers, and this Engine converges the runtime to
// match — idempotently, and on a timer so crashes and restart policy are
// honoured. See notes/ai/2026_07_07_container_workload_cri_design.md.
package workload

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// Label keys stamped on every managed sandbox + container so converge can find
// and reconcile only what it owns, and detect drift. Unprefixed names (valid CRI
// label keys). The container/sandbox NAME is carried in CRI metadata.name, not a
// label, since resource keys may not be valid label values.
const (
	labelManaged  = "kscale-managed"
	labelSpecHash = "kscale-spec-hash"
	labelNetwork  = "kscale-network"
	sandboxNS     = "kscale"
)

// Network modes (Spec.Network). "" is host, so specs written before the field
// existed keep their behaviour.
const (
	NetworkHost = "host"
	NetworkPod  = "pod"
)

// Runtime is the subset of the CRI client the Engine uses. *cri.CRI satisfies it;
// tests supply a fake.
type Runtime interface {
	PullImage(context.Context, *criapi.PullImageRequest) (*criapi.PullImageResponse, error)
	RunPodSandbox(context.Context, *criapi.RunPodSandboxRequest) (*criapi.RunPodSandboxResponse, error)
	StopPodSandbox(context.Context, *criapi.StopPodSandboxRequest) (*criapi.StopPodSandboxResponse, error)
	RemovePodSandbox(context.Context, *criapi.RemovePodSandboxRequest) (*criapi.RemovePodSandboxResponse, error)
	ListPodSandbox(context.Context, *criapi.ListPodSandboxRequest) (*criapi.ListPodSandboxResponse, error)
	CreateContainer(context.Context, *criapi.CreateContainerRequest) (*criapi.CreateContainerResponse, error)
	StartContainer(context.Context, *criapi.StartContainerRequest) (*criapi.StartContainerResponse, error)
	StopContainer(context.Context, *criapi.StopContainerRequest) (*criapi.StopContainerResponse, error)
	RemoveContainer(context.Context, *criapi.RemoveContainerRequest) (*criapi.RemoveContainerResponse, error)
	ListContainers(context.Context, *criapi.ListContainersRequest) (*criapi.ListContainersResponse, error)
	PodSandboxStatus(context.Context, *criapi.PodSandboxStatusRequest) (*criapi.PodSandboxStatusResponse, error)
	ImageStatus(context.Context, *criapi.ImageStatusRequest) (*criapi.ImageStatusResponse, error)
	ContainerStatus(context.Context, *criapi.ContainerStatusRequest) (*criapi.ContainerStatusResponse, error)
	UpdateContainerResources(context.Context, *criapi.UpdateContainerResourcesRequest) (*criapi.UpdateContainerResourcesResponse, error)
	ReopenContainerLog(context.Context, *criapi.ReopenContainerLogRequest) (*criapi.ReopenContainerLogResponse, error)
	Status(context.Context, *criapi.StatusRequest) (*criapi.StatusResponse, error)
}

// Spec is one desired container (the WorkloadService wire spec, decoupled from
// protobuf so the engine and its tests don't depend on the pb types). The JSON
// names are the format of the restore record (record.go): renaming one, or
// changing what a field means, takes a new recordVersion.
type Spec struct {
	Name    string   `json:"name"`
	Image   string   `json:"image,omitempty"`
	Command []string `json:"command,omitempty"`
	Args    []string `json:"args,omitempty"`
	Env     []string `json:"env,omitempty"`     // "KEY=VALUE"
	Mounts  []string `json:"mounts,omitempty"`  // raw "hostPath:containerPath" — always rejected (see volume.go)
	Restart string   `json:"restart,omitempty"` // "always" | "never"
	Network string   `json:"network,omitempty"` // "" / "host" (node netns) | "pod" (own netns via the kscale CNI)
	Ports   []string `json:"ports,omitempty"`   // "tcp:8080" / "udp:4433"; only for Network "pod"
	Volumes []string `json:"volumes,omitempty"` // "name:/containerPath[:ro]" — agent-managed dirs (volume.go)
	Devices []string `json:"devices,omitempty"` // CDI names "vendor/class=name", e.g. "nvidia.com/gpu=all" (device.go)
	// Capabilities are Linux capabilities to add, from an allowlist (security.go).
	Capabilities []string `json:"capabilities,omitempty"`
	// EnvFiles are "KEY=volume/path": KEY gets the file's content, read on the node
	// when the container is created, so the secret is never in the declaration.
	EnvFiles []string `json:"env_files,omitempty"`
	// StopTimeout is the SIGTERM grace in seconds (0 = DefaultStopTimeout).
	StopTimeout uint32 `json:"stop_timeout,omitempty"`
	// LocalPorts are "tcp:<host port>:<container port>[:uid=<uid>]...": the container port is
	// published on the node's 127.0.0.1:<host port> only, relayed by the agent
	// (workload/localport), for the named users of the node only if there are
	// any (docs/local-ports.md). Only for Network "pod". Not part of the spec hash.
	LocalPorts []string `json:"local_ports,omitempty"`
	// Egress are "proto:<CIDR or DNS name>[:port]", an IPv6 CIDR in brackets, and, for the names,
	// "dns:<IPv4 address>": what the container may start on
	// its own, SNATed to the node's address by the datapath (egress.go). Only
	// for Network "pod"; without it the pod starts nothing. Not part of the
	// spec hash: the datapath follows a change without recreating the container.
	Egress []string `json:"egress,omitempty"`
	// PeerPorts are "proto:port:<container name>": that container (pod
	// network, same node) may reach this one's port by dialling the pods'
	// gateway address on it (peer.go). Only for Network "pod"; without it no
	// other pod reaches this one. Not part of the spec hash: the datapath
	// follows a change without recreating the container.
	PeerPorts []string `json:"peer_ports,omitempty"`
	// PeerGroupPorts are the declaration's peer_ports that name a group
	// ("proto:port:group:<name>"), PeerGroupMembers who is in these groups
	// ("<group>:<container name>"), as the control plane sent them (peer.go). Not
	// part of the spec hash, as PeerPorts.
	PeerGroupPorts   []string `json:"peer_group_ports,omitempty"`
	PeerGroupMembers []string `json:"peer_group_members,omitempty"`
	// CPULimitMillicores and MemoryLimitBytes are the container's ceiling (0 =
	// none; limits.go). Not part of the spec hash: a change is applied in place.
	CPULimitMillicores uint32 `json:"cpu_limit_millicores,omitempty"`
	MemoryLimitBytes   uint64 `json:"memory_limit_bytes,omitempty"`
	// SecretEnv are "KEY=<workload_secret name>": KEY gets that secret's value
	// from Secrets (secret.go). The declaration holds only the name.
	SecretEnv []string `json:"secret_env,omitempty"`
	// SecretFiles are "/container/path=<workload_secret name>": that file holds the
	// secret's value, in memory on the node and read-only (secretfile.go).
	SecretFiles []string `json:"secret_files,omitempty"`
	// Secrets are the workload_secrets SecretEnv, SecretFiles and ImagePullSecret
	// reference, by name, as the control plane sent them (only the ones this node's
	// containers reference). A referenced name missing here fails the create, or, for
	// ImagePullSecret, the pull.
	Secrets map[string]Secret `json:"secrets,omitempty"`
	// UpdateDeadline is how many seconds an update has to become healthy before
	// the node goes back to the last declaration that was (0 = never;
	// rollout.go). Revision is the control plane's revision of the declaration,
	// sent with it to name the attempt. Neither is part of the spec hash.
	UpdateDeadline uint32 `json:"update_deadline,omitempty"`
	Revision       uint64 `json:"revision,omitempty"`
	// Seccomp is the system call filter: "" / "runtime-default" (the runtime's
	// profile) or "unconfined" (security.go).
	Seccomp string `json:"seccomp,omitempty"`
	// Unfiltered is never declared: the engine sets it on the last healthy
	// declaration (rollout.go) if that sets no Seccomp and was healthy in a
	// container without the filter, so that going back to it runs what was
	// healthy. Not part of the spec hash: the declaration is the same one.
	Unfiltered bool `json:"unfiltered,omitempty"`
	// UserNamespace is "" / "host" (root in the container is the node's root) or
	// "pod" (a user namespace of its own, where it is not; userns.go).
	UserNamespace string `json:"user_namespace,omitempty"`
	// RunAs is the user the container's process runs as, "uid" or "uid:gid" ("" =
	// the image's, which is root if it names none). NoNewPrivs is "true", "false"
	// or "" (on with a RunAs other than root): the process and its children gain no
	// privileges by executing a file (runas.go).
	RunAs      string `json:"run_as,omitempty"`
	NoNewPrivs string `json:"no_new_privs,omitempty"`
	// ReadonlyRootfs mounts the container's root filesystem read-only: it writes
	// only to its volumes, the image's (VOLUME) and what the runtime mounts (/dev/shm).
	ReadonlyRootfs bool `json:"readonly_rootfs,omitempty"`
	// IdentityDir is a directory in the container that holds a client certificate of
	// its own for the control plane, with its key ("" = none; identity.go).
	IdentityDir string `json:"identity_dir,omitempty"`
	// DNS are the IPv4 addresses of the DNS servers in the container's
	// /etc/resolv.conf (podfiles.go). Only for Network "pod". Egress still has to
	// let the container ask them.
	DNS []string `json:"dns,omitempty"`
	// ImagePullSecret names the workload_secret with the login for Image's registry
	// ("" = pull without; pullauth.go). Not part of the spec hash: it decides how
	// the image gets here, not what runs.
	ImagePullSecret string `json:"image_pull_secret,omitempty"`
	// EgressMaxAge is how old, in seconds, the control plane's last confirmation of the
	// declarations may be for Egress to be in force (0 = any age; egress.go). Not part
	// of the spec hash: the datapath follows a change without recreating the container.
	EgressMaxAge uint32 `json:"egress_max_age,omitempty"`
	// PidsLimit is how many processes and threads the container may have at once (0 =
	// none declared; limits.go). Not part of the spec hash: a change is applied in place.
	PidsLimit uint32 `json:"pids_limit,omitempty"`
	// RuntimeHandler is the CRI runtime handler of the container's sandbox ("" = the
	// node's default; runtimehandler.go).
	RuntimeHandler string `json:"runtime_handler,omitempty"`
	// ApparmorProfile names an AppArmor profile loaded on the node, for the container
	// in place of the runtime's default ("" = that default; apparmor.go).
	ApparmorProfile string `json:"apparmor_profile,omitempty"`
	// DiskLimitBytes is how much disk the container's writable layer and the volumes it
	// can write to may use (0 = no limit declared; disk.go). Not part of the spec hash:
	// the runtime is not told.
	DiskLimitBytes uint64 `json:"disk_limit_bytes,omitempty"`
	// DiskLimitAction is what happens to a container that uses more: "" / "report"
	// (nothing) or "stop" (diskhold.go). Not part of the spec hash either.
	DiskLimitAction string `json:"disk_limit_action,omitempty"`
}

// Port is one parsed Spec.Ports entry.
type Port struct {
	Proto string // "tcp" | "udp"
	Port  uint16
}

// ParsePorts parses "proto:port" entries. Only tcp and udp are accepted: those
// are what the eBPF datapath steers, and accepting anything else would declare
// a port that silently never receives traffic. tcp:P and udp:P are distinct
// ports. l4lb routes VIP UDP as QUIC: across several l4lb destinations a udp
// port stays on one node only if the workload issues QUIC-LB connection IDs or
// an l4_route pins (VIP, udp, port) to that node.
func ParsePorts(ports []string) ([]Port, error) {
	out := make([]Port, 0, len(ports))
	for _, s := range ports {
		proto, num, ok := strings.Cut(s, ":")
		if !ok {
			return nil, fmt.Errorf("port %q: want proto:port", s)
		}
		if proto != "tcp" && proto != "udp" {
			return nil, fmt.Errorf("port %q: only tcp and udp are supported", s)
		}
		n, err := strconv.ParseUint(num, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("port %q: bad port number", s)
		}
		out = append(out, Port{Proto: proto, Port: uint16(n)})
	}
	return out, nil
}

// LocalPort is one parsed Spec.LocalPorts entry.
type LocalPort struct {
	HostPort      uint16 // on the node's 127.0.0.1
	ContainerPort uint16 // inside the pod
	// Callers are the uids whose connections are relayed, as the node numbers
	// them; nil: those of every process on the node.
	Callers []uint32
}

// maxLocalPortCallers bounds the uids of one entry.
const maxLocalPortCallers = 64

// ParseLocalPorts parses "tcp:<host port>:<container port>[:uid=<uid>]..." entries.
// The callers are part of the entry, not a field of their own: an agent, a control
// plane or a client that does not know them then refuses the entry or passes it on
// whole, and none of them opens the port to everybody. Only tcp:
// the agent relays TCP streams, and the host side is always 127.0.0.1, so a
// declaration can never publish beyond the node itself.
func ParseLocalPorts(ports []string) ([]LocalPort, error) {
	out := make([]LocalPort, 0, len(ports))
	for _, s := range ports {
		parts := strings.Split(s, ":")
		if len(parts) < 3 {
			return nil, fmt.Errorf("local port %q: want tcp:<host port>:<container port>[:uid=<uid>]...", s)
		}
		if parts[0] != "tcp" {
			return nil, fmt.Errorf("local port %q: only tcp is supported", s)
		}
		var nums [2]uint16
		for i, num := range parts[1:3] {
			n, err := strconv.ParseUint(num, 10, 16)
			if err != nil || n == 0 {
				return nil, fmt.Errorf("local port %q: bad port number", s)
			}
			nums[i] = uint16(n)
		}
		callers, err := parseLocalPortCallers(parts[3:])
		if err != nil {
			return nil, fmt.Errorf("local port %q: %w", s, err)
		}
		out = append(out, LocalPort{HostPort: nums[0], ContainerPort: nums[1], Callers: callers})
	}
	return out, nil
}

// parseLocalPortCallers parses the "uid=<uid>" parts of a local port; nil for none.
func parseLocalPortCallers(parts []string) ([]uint32, error) {
	var uids []uint32
	for _, p := range parts {
		num, ok := strings.CutPrefix(p, "uid=")
		if !ok {
			return nil, fmt.Errorf("%q: want uid=<uid>", p)
		}
		n, err := strconv.ParseUint(num, 10, 32)
		if err != nil || n == math.MaxUint32 { // (uid_t)-1 is no uid
			return nil, fmt.Errorf("%q: want a uid as a number", p)
		}
		if slices.Contains(uids, uint32(n)) {
			return nil, fmt.Errorf("uid %d is there twice", n)
		}
		uids = append(uids, uint32(n))
	}
	if len(uids) > maxLocalPortCallers {
		return nil, fmt.Errorf("%d uids, at most %d", len(uids), maxLocalPortCallers)
	}
	return uids, nil
}

// validateLocalPorts checks Spec.LocalPorts against the rest of a pod spec: no
// host port twice, and no container port also steered from the VIP (Ports) —
// the reply SNAT keys on (pod IP, proto, source port), so a reply to the local
// relay would be rewritten to the VIP and sent out of the NIC.
func validateLocalPorts(local []string, vip []Port) error {
	lps, err := ParseLocalPorts(local)
	if err != nil {
		return err
	}
	hosts := map[uint16]bool{}
	for _, lp := range lps {
		if hosts[lp.HostPort] {
			return fmt.Errorf("local port: host port %d declared twice", lp.HostPort)
		}
		hosts[lp.HostPort] = true
		for _, p := range vip {
			if p.Proto == "tcp" && p.Port == lp.ContainerPort {
				return fmt.Errorf("local port: container port tcp:%d is also a VIP port (ports)", lp.ContainerPort)
			}
		}
	}
	return nil
}

// Validate rejects specs the engine cannot (or must not) honour. The engine runs
// it before touching the runtime; the control plane runs it at apply time so a
// bad spec is refused up front instead of failing silently on the node.
func (s Spec) Validate() error {
	if len(s.Mounts) > 0 {
		return errHostMounts
	}
	vols, err := ParseVolumes(s.Volumes)
	if err != nil {
		return err
	}
	if err := ValidateDevices(s.Devices); err != nil {
		return err
	}
	if err := ValidateCapabilities(s.Capabilities); err != nil {
		return err
	}
	if err := ValidateSeccomp(s.Seccomp); err != nil {
		return err
	}
	if err := validateRuntimeHandler(s.RuntimeHandler); err != nil {
		return err
	}
	if err := validateApparmorProfile(s.ApparmorProfile); err != nil {
		return err
	}
	if err := validateUserNamespace(s); err != nil {
		return err
	}
	if err := validateRunAs(s); err != nil {
		return err
	}
	if _, err := ParseEnvFiles(s.EnvFiles); err != nil {
		return err
	}
	if _, err := ParseSecretEnv(s.SecretEnv); err != nil {
		return err
	}
	if err := validateSecretFiles(s.SecretFiles, vols); err != nil {
		return err
	}
	if err := validateIdentity(s, vols); err != nil {
		return err
	}
	if err := validateImagePullSecret(s.ImagePullSecret); err != nil {
		return err
	}
	if err := ValidateLimits(s.CPULimitMillicores, s.MemoryLimitBytes, s.PidsLimit); err != nil {
		return err
	}
	if err := validateDiskLimit(s.DiskLimitBytes, s.DiskLimitAction); err != nil {
		return err
	}
	if err := validateUpdateDeadline(s); err != nil {
		return err
	}
	if err := validateEgressMaxAge(s); err != nil {
		return err
	}
	switch s.Network {
	case "", NetworkHost:
		if len(s.Ports) > 0 {
			return fmt.Errorf("ports need network %q (host network is not steered)", NetworkPod)
		}
		if len(s.LocalPorts) > 0 {
			return fmt.Errorf("local_ports need network %q (host network already shares the node's loopback)", NetworkPod)
		}
		if len(s.Egress) > 0 {
			return fmt.Errorf("egress needs network %q (host network is not filtered)", NetworkPod)
		}
		if len(s.PeerPorts)+len(s.PeerGroupPorts) > 0 {
			return fmt.Errorf("peer_ports need network %q (host network is not filtered)", NetworkPod)
		}
		if len(s.DNS) > 0 {
			return fmt.Errorf("dns needs network %q (host network uses the node's resolv.conf)", NetworkPod)
		}
	case NetworkPod:
		vip, err := ParsePorts(s.Ports)
		if err != nil {
			return err
		}
		if err := validateLocalPorts(s.LocalPorts, vip); err != nil {
			return err
		}
		if _, err := ParseEgress(s.Egress); err != nil {
			return err
		}
		if _, err := PeerPortsWithGroups(s.Name, s.PeerPorts, s.PeerGroupPorts, s.PeerGroupMembers); err != nil {
			return err
		}
		if _, err := ParseDNS(s.DNS); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown network %q (want host or pod)", s.Network)
	}
	return nil
}

// Endpoint is a running pod-network container as the datapath needs it: where
// it lives (sandbox ID -> the CNI's veth/MAC naming) and which ports it owns.
type Endpoint struct {
	Name      string
	SandboxID string
	PodIP     netip.Addr
	// PodIP6 is the pod's IPv6 address, where the IPv6 VIP reaches it (invalid:
	// it has none).
	PodIP6 netip.Addr
	Ports  []Port
	// LocalPorts are published on the node's 127.0.0.1 by the agent's relay.
	LocalPorts []LocalPort
	// Egress is what the pod may start on its own (SNATed to the node).
	Egress []EgressRule
	// EgressMaxAge: Egress is in force only while the control plane has confirmed
	// the declarations within this time (0: always).
	EgressMaxAge time.Duration
	// PeerPorts are the ports other pods of the node may reach, and from whom.
	PeerPorts []PeerPort
}

// RemoteEndpoint is a pod-network container on another node, as this node's
// datapath needs it for peer ports across nodes: a container whose peer_ports
// name a container here, or that a declaration here names. Node is the IPv4
// address that node's datapath sends its IPIP from and receives it on (its
// bound interface's primary IPv4, the egress SNAT source: any other address of
// that node is not recognised); PodIP is the container's pod IP there, and
// PeerPorts its own declaration. NodeKey is that node's key, which the datapath
// needs when connections between nodes must be encrypted (zero: not known).
type RemoteEndpoint struct {
	Name      string
	Node      netip.Addr
	NodeKey   NodeKey
	PodIP     netip.Addr
	PeerPorts []PeerPort
}

// NodeKey is a node's public key for encrypted connections between nodes
// (WireGuard, Curve25519). The zero value is no key.
type NodeKey [32]byte

// Status is the observed state of one managed container. A desired container
// whose image is still pulling gets one too: with no container yet (ContainerID
// and State empty), or on the container it will replace (Pull.Image != Image).
type Status struct {
	Name        string
	ContainerID string
	Image       string
	// ImageDigest ("<repository>@sha256:...") and ImageID are what the container was
	// made from (imageOf); "" = the runtime does not say, or no container yet.
	ImageDigest  string
	ImageID      string
	State        string // CRI state (stateString); "" = no container yet
	PodSandboxID string
	Pull         PullInfo // zero = no pull pending
	// Limits are what the runtime reports in force, but for a declared pids limit,
	// which is what the kernel has. LimitsError says why they could not be read or
	// the last in-place update failed ("" = neither).
	Limits      Limits
	LimitsError string
	// Restarts is how many times the agent recreated this container after it
	// exited (restart=always, same spec). LastExit is its own exit when it is
	// EXITED, else the exit of the container it replaced (zero = none).
	// RestartAt is when an exited container leaves its crash-loop backoff
	// (zero = not waiting).
	Restarts  int
	LastExit  Exit
	RestartAt time.Time
	// Update is where an update with a deadline stands (rollout.go). A desired
	// container that has one gets a Status even with no container.
	Update Update
	// Layer is the size of the container's writable layer, and Volumes that of each
	// volume its declaration mounts, as last measured (disk.go).
	Layer   DiskReading
	Volumes []VolumeUse
	// Problems are the parts of the declaration that are not in force, and why
	// (problem.go). A desired container that has one gets a Status even with no
	// container.
	Problems []Problem
}

// Engine converges a desired container set onto a Runtime. Safe for concurrent
// use; Apply and Converge serialize on a single mutex so a timer-driven converge
// never races an Apply. Image pulls run in the background (pull.go) and are not
// under that mutex.
type Engine struct {
	rt     Runtime
	logger *slog.Logger
	// sysRoot is /sys but in tests (apparmor.go), set at construction.
	sysRoot string

	mu      sync.Mutex
	desired map[string]Spec
	// known is set by the first Apply, or by Restore: from then on desired is
	// the control plane's set (with restored, the last one this node recorded).
	// Until then desired is empty only because nothing has arrived (a restarted
	// agent before its CP connects), and converge must not read that as "remove
	// every managed container" (guarded by mu).
	known bool
	// restored: desired came from the restore record and no Apply has replaced
	// it yet (record.go; guarded by mu). recordPath is that record's file ("" =
	// none is kept), set at construction.
	restored   bool
	recordPath string
	// recordGen counts the desired sets (SyncToken); recordSynced: the owner's
	// datapath has been synced with the current one (MarkSynced);
	// restoredSynced: the record a restored set came from said so;
	// recordStamp is the record's saved_at. All guarded by mu.
	recordGen      uint64
	recordSynced   bool
	restoredSynced bool
	recordStamp    time.Time
	// waitLogged: Converge has said once that it waits for the first Apply.
	waitLogged bool
	// applied is the order of the last push ApplyAt applied (guarded by mu). In
	// memory only: a restarted agent has no handler left from before.
	applied PushOrder
	// limitErrs is the last failure to read or apply a container's limits, by
	// name (guarded by mu; cleared on success).
	limitErrs map[string]string
	// procRoot and cgroupRoot are where the kernel's /proc and cgroup v2 tree are
	// (pidsInForce). Set at construction.
	procRoot, cgroupRoot string
	// pending is the lineage of a restart torn down but not yet recreated, by
	// name (restart.go; guarded by mu).
	pending map[string]pendingLineage
	// rollouts is each desired container's last healthy declaration and the
	// update in progress, by name; rolloutsDirty: the record at rolloutPath ("" =
	// none is kept) is behind it (rollout.go; guarded by mu).
	rollouts      map[string]*rollout
	rolloutsDirty bool
	rolloutPath   string

	puller     Puller
	pullSem    chan struct{}
	pullCtx    context.Context
	pullCancel context.CancelFunc
	pullWG     sync.WaitGroup
	// wake is Wake's channel: a pull landed or a crash-loop backoff expired.
	wake chan struct{}
	// wakeTimer fires wake at wakeAtT, the earliest end of a crash-loop backoff
	// (restart.go; guarded by mu).
	wakeTimer  *time.Timer
	wakeAtT    time.Time
	pmu        sync.Mutex // guards pulls; never held across a CRI call
	pulls      map[pullKey]*pullState
	now        func() time.Time
	volumeRoot string
	// volumeUses is what is known of each volume's past, by name, kept in the file
	// volumeRecord ("" = none); volumeUsesDirty: the file is behind it
	// (volumeadmin.go; guarded by mu).
	volumeUses      map[string]volumeUse
	volumeUsesDirty bool
	volumeRecord    string
	// removals are the deleted volumes' directories whose files are being removed
	// ("") or could not all be (why), by path. Guarded by removalMu, which is taken
	// after mu, never before it.
	removalMu sync.Mutex
	removals  map[string]string
	// volumePermits are the permits of PermitVolumeDeletion that were not used yet, also
	// guarded by removalMu.
	volumePermits map[string]volumePermit
	secretRoot    string // "" = no secret files (secretfile.go) and no identities (identity.go)
	// identityMu guards identityKeys, the private keys of NewIdentityKey that wait for
	// their certificate, by container name, and the files under identityDir. Taken
	// after mu, never before it.
	identityMu   sync.Mutex
	identityKeys map[string]ed25519.PrivateKey
	hostsRoot    string // "" = pods get the node's /etc/hosts (podfiles.go)
	// cgroupParent is the pod sandbox's CRI CgroupParent ("" = the runtime's
	// default). With a systemd cgroup driver it must be a slice ("kscale.slice"):
	// containerd then asks for "<slice>:cri-containerd:<id>". Left empty, containerd
	// passes a bare cgroupfs path, which runc's systemd driver rejects.
	cgroupParent string
	// logRoot is where container logs are kept ("" = none are; logs.go), with
	// the size a file is rotated at and the files kept per container. Set at
	// construction and read without mu (TailLog).
	logRoot     string
	logMaxSize  int64
	logMaxFiles int
	// logMu serializes the changes to the log files (rotation, removal) with
	// TailLog. Taken after mu, never before it.
	logMu sync.Mutex
	// sweepWarned are the directories under logRoot whose removal failed and
	// was logged (guarded by mu).
	sweepWarned map[string]bool

	// netReady is the pod network readiness check (WithNetworkGate; nil = a
	// pod-network container starts right after it is created).
	netReady func(sandboxID string, podIP netip.Addr) error
	// startFailed is the container whose StartContainer failed in StartReady (it
	// is recreated as a start that never happened), by name (guarded by mu).
	startFailed map[string]string
	// problems is what is not as declared, by name and Problem.Area (problem.go;
	// guarded by mu).
	problems map[string]map[string]*problem

	diskState // disk.go
}

// WithNetworkGate holds every pod-network container between CreateContainer
// and StartContainer until ready(sandbox ID, pod IP) returns nil: converge
// leaves it CREATED, and StartReady, which the owner calls after it has pushed
// the endpoints into its datapath, starts it once ready says so. Host-network
// containers are not held.
func WithNetworkGate(ready func(sandboxID string, podIP netip.Addr) error) Option {
	return func(e *Engine) { e.netReady = ready }
}

// WithCgroupParent sets the cgroup parent of every pod sandbox (and so of its
// container). It must match the runtime's cgroup driver: a ".slice" name for
// SystemdCgroup = true, a cgroupfs path otherwise.
func WithCgroupParent(parent string) Option { return func(e *Engine) { e.cgroupParent = parent } }

// NewEngine builds an Engine over rt. Pulls go through rt unless WithPuller says
// otherwise; Close stops them.
func NewEngine(rt Runtime, logger *slog.Logger, opts ...Option) *Engine {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	e := &Engine{
		rt: rt, logger: logger, desired: map[string]Spec{}, limitErrs: map[string]string{}, pending: map[string]pendingLineage{},
		rollouts: map[string]*rollout{},
		puller:   rt, pullSem: make(chan struct{}, 2), wake: make(chan struct{}, 1),
		pulls: map[pullKey]*pullState{}, now: time.Now, volumeRoot: DefaultVolumeRoot,
		identityKeys: map[string]ed25519.PrivateKey{}, volumeUses: map[string]volumeUse{}, removals: map[string]string{}, volumePermits: map[string]volumePermit{},
		startFailed: map[string]string{}, problems: map[string]map[string]*problem{}, sweepWarned: map[string]bool{},
		diskState: diskState{diskHolds: map[string]*diskHold{}, diskDeclared: map[string]diskDeclared{}, diskStops: map[string]*diskStop{}, diskRoom: map[string]uint64{}, diskWaits: map[string]bool{}, stopper: rt},
		procRoot:  defaultProcRoot, cgroupRoot: defaultCgroupRoot, sysRoot: defaultSysRoot,
	}
	e.pullCtx, e.pullCancel = context.WithCancel(context.Background())
	for _, o := range opts {
		o(e)
	}
	return e
}

// Apply replaces the desired set with specs and converges once. specs is the
// whole set: an empty one removes every managed container. It does not wait for
// image pulls: a container whose image is still downloading starts on a later
// converge (see Wake).
func (e *Engine) Apply(ctx context.Context, specs []Spec) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.replaceLocked(ctx, specs)
}

// ApplyAt is Apply for a push from the control plane, order being its place
// among the pushes (PushOrder). A push sent before one already applied replaces
// nothing and gets an error wrapping ErrStalePush: its handler waited for the
// lock (held by a converge, which talks to the runtime) while the newer push
// went through, and must not put the older set back. The check and the replace
// are one critical section.
func (e *Engine) ApplyAt(ctx context.Context, order PushOrder, specs []Spec) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.applyAtLocked(ctx, order, specs)
}

func (e *Engine) applyAtLocked(ctx context.Context, order PushOrder, specs []Spec) error {
	if order.Before(e.applied) {
		return fmt.Errorf("%w: generation %d on connection %d, but generation %d on connection %d is already applied",
			ErrStalePush, order.Gen, order.Conn, e.applied.Gen, e.applied.Conn)
	}
	e.applied = order
	return e.replaceLocked(ctx, specs)
}

// replaceLocked makes specs the desired set, records it for a restart without
// the control plane (record.go), and converges once. Recorded before the
// converge and whatever it returns: the set is the control plane's either way.
func (e *Engine) replaceLocked(ctx context.Context, specs []Spec) error {
	next := make(map[string]Spec, len(specs))
	for _, s := range specs {
		next[s.Name] = s
	}
	if e.restored {
		e.logger.Info("workload: the control plane's desired set replaces the restored one", "containers", len(next))
	}
	// The same set again (the control plane pushes on every connect) is still
	// the one the datapath was synced with; any other is not, until MarkSynced.
	e.recordSynced = e.known && !e.restored && e.recordSynced && reflect.DeepEqual(e.desired, next)
	e.recordGen++
	e.desired = next
	e.known = true
	e.restored = false
	e.saveRecordLocked(true)
	err := e.convergeLocked(ctx)
	// Only here, not on every converge: an identity is delivered before the set that
	// first declares its container.
	e.sweepIdentities(ctx)
	return err
}

// Known reports whether there is a desired set: the control plane's (the first
// Apply) or, until that arrives, the restored one (Restore). Before it,
// Endpoints reports none only because nothing has arrived.
func (e *Engine) Known() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.known
}

// Converge reconciles the runtime to the current desired set. Called on a timer
// so exited containers with restart=always come back and crashed sandboxes are
// rebuilt without a fresh Apply. Before the first Apply it does nothing: the
// managed containers a previous agent process left keep running (none is
// removed, none restarted) until the control plane sends the set, or the owner
// gives up waiting for it and restores the recorded one (Restore).
func (e *Engine) Converge(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.known {
		if !e.waitLogged {
			e.logger.Info("workload: no desired set from the control plane yet; managed containers are left as they are")
			e.waitLogged = true
		}
		return nil
	}
	return e.convergeLocked(ctx)
}

// managed returns the current managed sandboxes and containers, keyed by the
// name stored in their CRI metadata.
func (e *Engine) managed(ctx context.Context) (pods map[string]*criapi.PodSandbox, ctrs map[string]*criapi.Container, err error) {
	podList, err := e.rt.ListPodSandbox(ctx, &criapi.ListPodSandboxRequest{
		Filter: &criapi.PodSandboxFilter{LabelSelector: map[string]string{labelManaged: "true"}},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("list sandboxes: %w", err)
	}
	ctrList, err := e.rt.ListContainers(ctx, &criapi.ListContainersRequest{
		Filter: &criapi.ContainerFilter{LabelSelector: map[string]string{labelManaged: "true"}},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("list containers: %w", err)
	}
	pods = map[string]*criapi.PodSandbox{}
	for _, p := range podList.Items {
		if p.Metadata != nil {
			pods[p.Metadata.Name] = p
		}
	}
	ctrs = map[string]*criapi.Container{}
	for _, c := range ctrList.Containers {
		if c.Metadata != nil {
			ctrs[c.Metadata.Name] = c
		}
	}
	return pods, ctrs, nil
}

func (e *Engine) convergeLocked(ctx context.Context) error {
	seen := e.now()
	pods, ctrs, err := e.managed(ctx)
	if err != nil {
		return err
	}

	e.sweepSecretFiles(ctrs)

	var errs []error

	// 1. Remove anything managed but no longer desired. left are the names of
	// which something could not be removed: it may still write its log.
	left := map[string]bool{}
	for name, c := range ctrs {
		if _, ok := e.desired[name]; !ok {
			if err := e.teardownContainer(ctx, c.Id, DefaultStopTimeout); err != nil {
				errs = append(errs, fmt.Errorf("remove container %q: %w", name, err))
				left[name] = true
				e.noteProblem(name, AreaContainer, ReasonRemoveFailed, err.Error(), "")
			} else {
				e.removeSecretFiles(name, c.Labels[labelSpecHash])
			}
		}
	}
	for name, p := range pods {
		if _, ok := e.desired[name]; !ok {
			if err := e.teardownSandbox(ctx, p.Id); err != nil {
				errs = append(errs, fmt.Errorf("remove sandbox %q: %w", name, err))
				left[name] = true
			}
		}
	}

	// 2. Ensure each desired container exists, matches, and (per restart) runs.
	for name, spec := range e.desired {
		run, stepErr := e.rolloutStep(ctx, seen, spec, pods[name], ctrs[name])
		if stepErr != nil {
			errs = append(errs, fmt.Errorf("update %q: %w", name, stepErr))
		}
		held, err := e.holdForDisk(ctx, run, ctrs[name])
		if !held {
			err = e.ensure(ctx, run, pods[name], ctrs[name])
		}
		e.noteEnsure(run, err)
		if err != nil {
			errs = append(errs, fmt.Errorf("ensure %q: %w", name, err))
		}
		if r := e.rollouts[name]; r != nil {
			r.lastErr = ""
			if err != nil {
				r.lastErr = err.Error()
			}
		}
	}
	e.pruneRollouts()
	e.saveVolumeUses()
	e.finishDiskHolds(ctrs)
	e.prunePulls()
	// The logs of what is no longer desired go; those of the rest are rotated.
	for name := range e.desired {
		left[name] = true
	}
	e.pruneProblems(left)
	e.sweepLogs(left)
	e.sweepHostsFiles(left)
	if err := e.rotateLogs(ctx); err != nil {
		e.logger.Warn("workload: container log rotation", "error", err)
	}
	for name := range e.limitErrs {
		if _, ok := e.desired[name]; !ok {
			delete(e.limitErrs, name)
		}
	}
	for name := range e.pending {
		if _, ok := e.desired[name]; !ok {
			delete(e.pending, name)
		}
	}
	for name := range e.startFailed {
		if _, ok := e.desired[name]; !ok {
			delete(e.startFailed, name)
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("converge: %w", errors.Join(errs...))
	}
	return nil
}

// ensure reconciles one desired container given its current sandbox/container (or
// nil). A container that matches the desired spec hash is left alone when running
// (or when exited under restart=never); everything else is recreated — once its
// image is present. Until then the current container (if any) is left untouched
// and a background pull is requested, so an image change never means downtime
// for the length of the download.
func (e *Engine) ensure(ctx context.Context, spec Spec, pod *criapi.PodSandbox, ctr *criapi.Container) error {
	if err := spec.Validate(); err != nil {
		return failedStep(ReasonSpecInvalid, err)
	}
	hash := specHash(spec)
	// lin is what the new container inherits: nothing on a first create or a
	// spec change, the crash-loop lineage on a restart (restart.go).
	var lin lineage
	if ctr != nil && ctr.Labels[labelSpecHash] == hash {
		switch ctr.State {
		case criapi.ContainerState_CONTAINER_RUNNING:
			e.clearProblem(spec.Name, AreaContainer)
			return e.syncLimits(ctx, spec, ctr.Id)
		case criapi.ContainerState_CONTAINER_EXITED:
			if spec.Restart != "always" {
				// Intentionally stopped, and nothing will read its limits again: a
				// failure to read them just before the exit goes with the container.
				delete(e.limitErrs, spec.Name)
				return nil // intentionally stopped; leave it
			}
			next, at, wait, err := e.restartOf(ctx, ctr)
			if err != nil {
				return failedStep(ReasonStatusFailed, err)
			}
			if wait {
				e.wakeAt(at)
				return nil // crash-loop backoff: recreated once it expires
			}
			lin = next
		default:
			if e.waitsForNetwork(spec, hash, pod, ctr) {
				return nil // StartReady starts it once its pod network is ready
			}
			// CREATED: never started (a start that failed without the runtime
			// marking it exited, or a held pod-network container whose sandbox
			// is gone); retried as the same attempt.
			lin = lineageOf(ctr.Annotations)
		}
	} else if p, ok := e.pending[spec.Name]; ok && ctr == nil && p.hash == hash {
		lin = p.lin // the last recreate tore the exited container down, then failed
	}

	if ok, err := e.imageReady(ctx, spec); err != nil || !ok {
		// !ok: pulling in the background; a later converge recreates. Until
		// then the old container keeps running, so it gets the spec's limits:
		// a limit lowered together with an image change must not wait on the
		// pull (which may keep failing, or lack its secret).
		if ctr != nil && ctr.State == criapi.ContainerState_CONTAINER_RUNNING {
			err = errors.Join(err, e.syncLimits(ctx, spec, ctr.Id))
		}
		return err
	}
	// Before teardown: a volume that cannot be had, a missing env_files file or workload_secret must not take
	// down the running container. That container still gets the spec's limits,
	// as while a replacement image pulls (a missing secret changes the hash, so
	// the in-place path above is not taken).
	keepRunning := func(reason string, err error) error {
		err = failedStep(reason, err)
		if ctr != nil && ctr.State == criapi.ContainerState_CONTAINER_RUNNING {
			err = errors.Join(err, e.syncLimits(ctx, spec, ctr.Id))
		}
		return err
	}
	vols, _ := ParseVolumes(spec.Volumes) // validated above
	user, _ := ParseRunAs(spec.RunAs)     // validated above
	mounts, err := e.ensureVolumes(vols, user)
	if err != nil {
		return keepRunning(ReasonVolumeFailed, err)
	}
	envRefs, _ := ParseEnvFiles(spec.EnvFiles) // validated above
	fileEnv, err := e.readEnvFiles(envRefs)
	if err != nil {
		return keepRunning(ReasonEnvFileFailed, err)
	}
	secretEnv, err := resolveSecretEnv(spec)
	if err != nil {
		return keepRunning(ReasonSecretMissing, err)
	}
	injected := append(fileEnv, secretEnv...)
	if err := e.checkRuntimeHandler(ctx, spec); err != nil {
		return keepRunning(ReasonRuntimeHandlerFailed, err)
	}
	if err := e.checkApparmorProfile(spec); err != nil {
		return keepRunning(ReasonApparmorProfileFailed, err)
	}
	handler, err := e.checkUserns(ctx, spec)
	if err != nil {
		return keepRunning(ReasonUserNamespaceFailed, err)
	}
	userns, err := e.allocUserns(ctx, spec)
	if err != nil {
		return keepRunning(ReasonUserNamespaceFailed, err)
	}
	if err := e.ensureLogDir(spec.Name); err != nil {
		return keepRunning(ReasonLogDirFailed, err)
	}
	identityMount, err := e.identityMount(spec)
	if err != nil {
		return keepRunning(ReasonIdentityMissing, err)
	}
	secretMounts, err := e.writeSecretFiles(spec, hash)
	if err != nil {
		return keepRunning(ReasonSecretFileFailed, err)
	}
	// Last of what can fail: a container that was created but not started yet
	// (StartReady) still gets whatever is at the path of its hosts file.
	hostsMount, err := e.writeHostsFile(spec, noPodIP)
	if err != nil {
		e.removeSecretFiles(spec.Name, hash)
		return keepRunning(ReasonHostsFileFailed, err)
	}
	mounts = slices.Concat(mounts, hostsMount, secretMounts, identityMount)
	idMapped(mounts, userns)

	// Recreate: tear down the stale container and sandbox for this name.
	e.rolloutReplacing(spec)
	if lin != (lineage{}) {
		e.pending[spec.Name] = pendingLineage{hash: hash, lin: lin}
	} else {
		delete(e.pending, spec.Name)
	}
	if ctr != nil {
		if err := e.teardownContainer(ctx, ctr.Id, stopTimeout(spec)); err != nil {
			return failedStep(ReasonRemoveFailed, fmt.Errorf("remove the old container: %w", err))
		}
		if old := ctr.Labels[labelSpecHash]; old != hash {
			e.removeSecretFiles(spec.Name, old)
		}
	}
	if pod != nil {
		if err := e.teardownSandbox(ctx, pod.Id); err != nil {
			return failedStep(ReasonRemoveFailed, fmt.Errorf("remove the old sandbox: %w", err))
		}
	}

	e.replaceUnreadableLog(ctx, spec.Name)

	sandboxConfig := e.sandboxConfig(spec, userns)
	if spec.Network == NetworkPod && sandboxConfig.DnsConfig == nil {
		e.logger.Info("workload: container gets a copy of the node's resolv.conf: its egress opens port 53 and it declares no dns", "name", spec.Name)
	}
	run, err := e.rt.RunPodSandbox(ctx, &criapi.RunPodSandboxRequest{Config: sandboxConfig, RuntimeHandler: handler})
	if err != nil {
		e.removeSecretFiles(spec.Name, hash)
		return failedStep(ReasonSandboxFailed, fmt.Errorf("run sandbox: %w", err))
	}
	e.nameOwnPodIP(ctx, spec, run.PodSandboxId)

	created, err := e.rt.CreateContainer(ctx, &criapi.CreateContainerRequest{
		PodSandboxId:  run.PodSandboxId,
		Config:        e.containerConfig(spec, hash, mounts, injected, lin, userns),
		SandboxConfig: sandboxConfig,
	})
	if err != nil {
		// Roll back the orphaned sandbox so a retry starts clean. If that fails
		// too, the container may exist after all: its files are left to the sweep.
		if e.teardownSandbox(ctx, run.PodSandboxId) == nil {
			e.removeSecretFiles(spec.Name, hash)
		}
		return failedStep(ReasonCreateFailed, fmt.Errorf("create container: %w", hideValues(err, e.secretValues(spec))))
	}
	e.noteVolumesGiven(spec)
	delete(e.pending, spec.Name)   // the new container carries lin now
	delete(e.limitErrs, spec.Name) // created with the spec's limits
	delete(e.startFailed, spec.Name)
	e.clearProblem(spec.Name, AreaPodNetwork)

	if e.gated(spec) {
		e.noteProblem(spec.Name, AreaPodNetwork, ReasonNotInDatapath, "waiting for the pod network datapath", "")
		e.logger.Info("workload: container created; starts once its pod network is ready", "name", spec.Name, "container_id", created.ContainerId)
		return nil
	}
	if _, err := e.rt.StartContainer(ctx, &criapi.StartContainerRequest{ContainerId: created.ContainerId}); err != nil {
		return failedStep(ReasonStartFailed, fmt.Errorf("start container: %w", hideValues(err, e.secretValues(spec))))
	}
	e.noteStarted(spec, created.ContainerId, lin)
	return nil
}

// noteStarted notes that container id of spec has just been started.
func (e *Engine) noteStarted(spec Spec, id string, lin lineage) {
	e.clearProblem(spec.Name, AreaContainer)
	e.rolloutStarted(spec, id)
	if lin.restarts > 0 {
		e.logger.Info("workload: container restarted", "name", spec.Name, "container_id", id,
			"restarts", lin.restarts, "exit_code", lin.last.Code, "reason", lin.last.Reason)
	} else {
		e.logger.Info("workload: container converged", "name", spec.Name, "image", spec.Image, "container_id", id)
	}
}

// gated reports whether spec's container is held until its pod network is
// ready (WithNetworkGate).
func (e *Engine) gated(spec Spec) bool {
	return e.netReady != nil && spec.Network == NetworkPod
}

// waitsForNetwork reports whether ctr is a held pod-network container of spec
// (hash is its spec hash): created, never asked to start, and in its own
// sandbox, which is still ready. Converge leaves such a container alone;
// StartReady starts it. Any other CREATED container is recreated.
func (e *Engine) waitsForNetwork(spec Spec, hash string, pod *criapi.PodSandbox, ctr *criapi.Container) bool {
	return e.gated(spec) && ctr.State == criapi.ContainerState_CONTAINER_CREATED &&
		ctr.Labels[labelSpecHash] == hash && e.startFailed[spec.Name] != ctr.Id &&
		pod != nil && pod.Id == ctr.PodSandboxId && pod.State == criapi.PodSandboxState_SANDBOX_READY
}

// StartReady starts each held pod-network container (WithNetworkGate) whose
// pod network the readiness check passes, and records why the others wait
// (AreaPodNetwork). It checks the running ones too, and records those that the
// datapath has no place for: they run, but without their network. The owner calls it after pushing the endpoints into
// its datapath; it does nothing before the first Apply or Restore (as Converge). A start
// that fails marks the container, and the next converge recreates it.
func (e *Engine) StartReady(ctx context.Context) error {
	if e.netReady == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.known {
		return nil
	}
	pods, ctrs, err := e.managed(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for name, c := range ctrs {
		spec, ok := e.desired[name]
		if !ok {
			continue
		}
		spec = e.effective(spec)
		held := e.waitsForNetwork(spec, specHash(spec), pods[name], c)
		// By its sandbox, not only its spec: a container kept until its
		// replacement can be created may have the other network mode.
		p := pods[name]
		if held && (e.diskHolds[name].holds(c) || e.diskWaits[name]) {
			e.clearProblem(name, AreaPodNetwork)
			continue
		}
		runs := e.gated(spec) && c.State == criapi.ContainerState_CONTAINER_RUNNING &&
			p != nil && p.Id == c.PodSandboxId && p.Labels[labelNetwork] == NetworkPod
		if !held && !runs {
			e.clearProblem(name, AreaPodNetwork)
			continue
		}
		ip, _, err := e.podIP(ctx, c.PodSandboxId)
		if err == nil {
			err = e.netReady(c.PodSandboxId, ip)
		}
		if err != nil {
			if p := e.problems[name][AreaPodNetwork]; p == nil || p.Message != oneLine(err.Error()) {
				e.logger.Info("workload: container without its pod network", "name", name, "container_id", c.Id, "started", runs, "reason", err)
			}
			e.noteProblem(name, AreaPodNetwork, ReasonNotInDatapath, err.Error(), "")
			continue
		}
		e.clearProblem(name, AreaPodNetwork)
		if runs {
			continue
		}
		if _, err := e.rt.StartContainer(ctx, &criapi.StartContainerRequest{ContainerId: c.Id}); err != nil {
			e.startFailed[name] = c.Id
			err = hideValues(err, e.secretValues(spec))
			e.noteProblem(name, AreaContainer, ReasonStartFailed, "start container: "+err.Error(), specHash(spec))
			errs = append(errs, fmt.Errorf("start %q: %w", name, err))
			continue
		}
		e.noteStarted(spec, c.Id, lineageOf(c.Annotations))
	}
	return errors.Join(errs...)
}

// userns is the sandbox's user namespace, nil for the node's (allocUserns).
func (e *Engine) sandboxConfig(spec Spec, userns *criapi.UserNamespace) *criapi.PodSandboxConfig {
	// Host network: no CNI, the container shares the node netns. Pod network: the
	// runtime creates a netns and the kscale CNI plugin wires it.
	mode, network := criapi.NamespaceMode_NODE, NetworkHost
	if spec.Network == NetworkPod {
		mode, network = criapi.NamespaceMode_POD, NetworkPod
	}
	// The runtime writes the container's stdout / stderr to LogDirectory joined
	// with the container's LogPath, and discards them when either is empty.
	logDir := ""
	if e.logRoot != "" {
		logDir = e.logDir(spec.Name)
	}
	labels := map[string]string{labelManaged: "true", labelNetwork: network}
	if userns != nil {
		labels[labelUserns] = usernsLabel(userns.Uids[0].HostId)
	}
	return &criapi.PodSandboxConfig{
		Metadata:     &criapi.PodSandboxMetadata{Name: spec.Name, Uid: spec.Name, Namespace: sandboxNS},
		Labels:       labels,
		LogDirectory: logDir,
		Hostname:     spec.hostname(),
		DnsConfig:    spec.dnsConfig(),
		Linux: &criapi.LinuxPodSandboxConfig{
			CgroupParent: e.cgroupParent,
			SecurityContext: &criapi.LinuxSandboxSecurityContext{
				NamespaceOptions: &criapi.NamespaceOption{Network: mode, UsernsOptions: userns},
			},
		},
	}
}

// injected are the env entries resolved on the node (env_files, then secret_env),
// appended after the declared env. lin is the crash-loop lineage it inherits, userns
// its sandbox's user namespace (nil = the node's).
func (e *Engine) containerConfig(spec Spec, hash string, mounts []*criapi.Mount, injected []*criapi.KeyValue, lin lineage, userns *criapi.UserNamespace) *criapi.ContainerConfig {
	envs := parseEnv(spec.Env)
	if len(injected) > 0 {
		envs = append(envs, injected...)
	}
	logPath := ""
	if e.logRoot != "" {
		logPath = logFile
	}
	return &criapi.ContainerConfig{
		LogPath:     logPath,
		Metadata:    &criapi.ContainerMetadata{Name: spec.Name},
		Image:       &criapi.ImageSpec{Image: spec.Image},
		Command:     spec.Command,
		Args:        spec.Args,
		Envs:        envs,
		Mounts:      mounts,
		CDIDevices:  cdiDevices(spec.Devices),
		Linux:       linuxConfig(spec, userns),
		Labels:      map[string]string{labelManaged: "true", labelSpecHash: hash, labelSeccomp: spec.seccompMode()},
		Annotations: lin.annotations(),
	}
}

// stopTimeout is the SIGTERM grace for spec's container, in seconds.
func stopTimeout(spec Spec) int64 {
	if spec.StopTimeout == 0 {
		return DefaultStopTimeout
	}
	return int64(spec.StopTimeout)
}

func (e *Engine) teardownContainer(ctx context.Context, id string, timeout int64) error {
	if _, err := e.rt.StopContainer(ctx, &criapi.StopContainerRequest{ContainerId: id, Timeout: timeout}); err != nil {
		return fmt.Errorf("stop: %w", err)
	}
	if _, err := e.rt.RemoveContainer(ctx, &criapi.RemoveContainerRequest{ContainerId: id}); err != nil {
		return fmt.Errorf("remove: %w", err)
	}
	return nil
}

func (e *Engine) teardownSandbox(ctx context.Context, id string) error {
	if _, err := e.rt.StopPodSandbox(ctx, &criapi.StopPodSandboxRequest{PodSandboxId: id}); err != nil {
		return fmt.Errorf("stop: %w", err)
	}
	if _, err := e.rt.RemovePodSandbox(ctx, &criapi.RemovePodSandboxRequest{PodSandboxId: id}); err != nil {
		return fmt.Errorf("remove: %w", err)
	}
	return nil
}

// List reports the observed state of every managed container, plus an entry for
// each desired container that has none yet but whose image is pulling or whose
// update is pending or failed, or that has a problem. Pull
// carries a pending pull either way (see Status).
func (e *Engine) List(ctx context.Context) ([]Status, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ctrs, err := e.managed(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Status, 0, len(ctrs))
	for name, c := range ctrs {
		image := ""
		if c.Image != nil {
			image = c.Image.Image
		}
		st := Status{
			Name:         name,
			ContainerID:  c.Id,
			Image:        image,
			State:        stateString(c.State),
			PodSandboxID: c.PodSandboxId,
		}
		spec, desired := e.desired[name]
		if desired {
			st.Update = e.updateOf(spec, c)
			if e.rollouts[name].waitsOn(spec) {
				st.Pull = e.pullInfo(spec)
			}
			spec = e.effective(spec)
		}
		if desired && spec.Image != image {
			st.Pull = e.pullInfo(spec)
		}
		lin := lineageOf(c.Annotations)
		st.Restarts, st.LastExit = lin.restarts, lin.last
		cs, err := e.containerStatus(ctx, c.Id)
		st.ImageDigest, st.ImageID = imageOf(c, cs)
		if err != nil {
			st.LimitsError = err.Error()
		} else {
			st.Limits = limitsOf(cs)
			if desired && c.State == criapi.ContainerState_CONTAINER_RUNNING {
				if st.Limits, err = e.limitsInForce(ctx, c.Id, st.Limits, spec.Limits()); err != nil {
					st.LimitsError = err.Error()
				}
			}
			if c.State == criapi.ContainerState_CONTAINER_EXITED {
				st.LastExit = exitOf(cs)
				if desired && spec.Restart == "always" && c.Labels[labelSpecHash] == specHash(spec) {
					// The clock is read after this container's status call, not
					// once for the whole listing: an exit that lands while the
					// listing is running is then measured against a now that
					// already contains it, instead of looking like a stamp from
					// the future (nextRestart).
					now := e.now()
					if _, at := nextRestart(lin, cs, now); now.Before(at) {
						st.RestartAt = at
					}
				}
			}
		}
		if msg := e.limitErrs[name]; msg != "" {
			st.LimitsError = msg
		}
		st.Problems = e.problemsOf(name, c.State == criapi.ContainerState_CONTAINER_CREATED, c.State == criapi.ContainerState_CONTAINER_RUNNING)
		st.Layer = e.layerUse(c.Id)
		if desired {
			st.Volumes = e.volumesUse(spec, c.Labels[labelSpecHash] == specHash(spec))
			if p := e.diskHoldProblem(spec, c); p != nil {
				st.RestartAt = time.Time{} // not by the time alone
				st.Problems = append(st.Problems, *p)
			} else if p := diskProblem(spec.DiskLimitBytes, c.State == criapi.ContainerState_CONTAINER_RUNNING, st.Layer, st.Volumes, e.now()); p != nil {
				st.Problems = append(st.Problems, *p)
			}
		}
		out = append(out, st)
	}
	for name, spec := range e.desired {
		if _, ok := ctrs[name]; ok {
			continue
		}
		up := e.updateOf(spec, nil)
		if !e.rollouts[name].waitsOn(spec) {
			spec = e.effective(spec)
		}
		problems := e.problemsOf(name, false, false)
		// A full disk can be why there is no container: its volumes are there still.
		vols := e.volumesUse(spec, false)
		if p := e.diskHoldProblem(spec, nil); p != nil {
			problems = append(problems, *p)
		} else if p := diskProblem(spec.DiskLimitBytes, false, DiskReading{}, vols, e.now()); p != nil {
			problems = append(problems, *p)
		}
		if pi := e.pullInfo(spec); pi.State != "" || up.State != "" || len(problems) > 0 {
			out = append(out, Status{Name: name, Image: spec.Image, Pull: pi, Update: up, Volumes: vols, Problems: problems})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// imageOf is the image a container was made from: its digest in the registry and
// its ID in the runtime ("" = not known). containerd has the ID in the listed
// container's image_ref and the digest in the status's, unless the node no longer
// has the image: then the ID is there too. An image that has been pulled under
// several digests has any of them there, so a declared digest comes first. cs is nil
// if it could not be read.
func imageOf(c *criapi.Container, cs *criapi.ContainerStatus) (digest, id string) {
	if c.Image != nil && strings.Contains(c.Image.Image, "@") {
		digest = c.Image.Image
	}
	refs := []string{c.ImageId, c.ImageRef}
	if cs != nil {
		refs = append(refs, cs.ImageId, cs.ImageRef)
	}
	for _, ref := range refs {
		if strings.Contains(ref, "@") {
			digest = cmp.Or(digest, ref)
		} else {
			id = cmp.Or(id, ref)
		}
	}
	return digest, id
}

// Endpoints reports every ready pod-network sandbox with its IP (from the CNI
// result, via PodSandboxStatus) and the ports its desired spec declares. A
// sandbox whose status read fails or that has no IP yet is skipped (the next
// converge retries); its error is returned alongside the rest.
func (e *Engine) Endpoints(ctx context.Context) ([]Endpoint, error) {
	eps, _, err := e.EndpointsOf(ctx)
	return eps, err
}

// EndpointsOf is Endpoints with the desired set, by name, that they were made from. The
// set is not to be written to.
func (e *Engine) EndpointsOf(ctx context.Context) ([]Endpoint, map[string]Spec, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	eps, err := e.endpointsLocked(ctx)
	return eps, e.desired, err
}

func (e *Engine) endpointsLocked(ctx context.Context) ([]Endpoint, error) {
	pods, _, err := e.managed(ctx)
	if err != nil {
		return nil, err
	}
	var out []Endpoint
	var errs []error
	noIP := map[string]bool{} // the skipped ones with local_ports
	for name, p := range pods {
		if p.Labels[labelNetwork] != NetworkPod || p.State != criapi.PodSandboxState_SANDBOX_READY {
			continue
		}
		spec, ok := e.desired[name]
		if !ok {
			continue
		}
		desired := spec
		spec = e.effective(spec)
		ports, err := ParsePorts(spec.Ports)
		if err != nil {
			continue // Validate() already failed this spec at ensure time
		}
		ports, _ = e.yieldPorts(desired, ports)
		local, err := ParseLocalPorts(spec.LocalPorts)
		if err != nil {
			continue // likewise
		}
		egress, err := ParseEgress(spec.Egress)
		if err != nil {
			continue // likewise
		}
		peers, err := PeerPortsWithGroups(name, spec.PeerPorts, spec.PeerGroupPorts, spec.PeerGroupMembers)
		if err != nil {
			continue // likewise
		}
		ip, ip6, err := e.podIP(ctx, p.Id)
		if err != nil {
			errs = append(errs, fmt.Errorf("sandbox %q: %w", name, err))
			if len(local) > 0 {
				noIP[name] = true
				e.noteProblem(name, AreaLocalPorts, ReasonNoPodIP, "local_ports not published: "+err.Error(), "")
			}
			continue
		}
		out = append(out, Endpoint{Name: name, SandboxID: p.Id, PodIP: ip, PodIP6: ip6, Ports: ports, LocalPorts: local, Egress: egress,
			EgressMaxAge: time.Duration(spec.EgressMaxAge) * time.Second, PeerPorts: peers})
	}
	for name := range e.problems {
		if p := e.problems[name][AreaLocalPorts]; p != nil && p.Reason == ReasonNoPodIP && !noIP[name] {
			e.clearProblem(name, AreaLocalPorts)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, errors.Join(errs...)
}

// podIP is the IPv4 address the CNI result gave the sandbox (PodSandboxStatus),
// and the IPv6 address if it gave one too.
func (e *Engine) podIP(ctx context.Context, sandboxID string) (ip, ip6 netip.Addr, err error) {
	st, err := e.rt.PodSandboxStatus(ctx, &criapi.PodSandboxStatusRequest{PodSandboxId: sandboxID})
	if err != nil {
		return ip, ip6, fmt.Errorf("sandbox status: %w", err)
	}
	if st.Status != nil && st.Status.Network != nil {
		// Either may come first: containerd's ip_pref decides.
		ips := []string{st.Status.Network.Ip}
		for _, a := range st.Status.Network.AdditionalIps {
			ips = append(ips, a.Ip)
		}
		for _, s := range ips {
			v, err := netip.ParseAddr(s)
			switch {
			case err != nil:
			case v.Is4() && !ip.IsValid():
				ip = v
			case v.Is6() && !ip6.IsValid():
				ip6 = v
			}
		}
	}
	if !ip.Is4() {
		return netip.Addr{}, netip.Addr{}, errors.New("no IPv4 pod IP yet")
	}
	return ip, ip6, nil
}

func stateString(s criapi.ContainerState) string {
	switch s {
	case criapi.ContainerState_CONTAINER_CREATED:
		return "CREATED"
	case criapi.ContainerState_CONTAINER_RUNNING:
		return "RUNNING"
	case criapi.ContainerState_CONTAINER_EXITED:
		return "EXITED"
	default:
		return "UNKNOWN"
	}
}

// specHash is a stable digest of the fields that affect the running container.
// Stored in a label so converge can detect drift without a status read. Env and
// mounts keep their given order (order is semantically meaningful for env).
func specHash(s Spec) string {
	h := sha256.New()
	write := func(parts ...string) {
		for _, p := range parts {
			h.Write([]byte(p))
			h.Write([]byte{0})
		}
		h.Write([]byte{1})
	}
	write(s.Image)
	write(s.Command...)
	write(s.Args...)
	write(s.Env...)
	write(s.Mounts...)
	write(s.Restart)
	// Only when set, so specs from before these fields existed keep their hash
	// (and their running containers) across an agent upgrade.
	if s.Network != "" || len(s.Ports) > 0 {
		write(s.Network)
		write(s.Ports...)
	}
	if len(s.Volumes) > 0 {
		write(s.Volumes...)
	}
	if len(s.Devices) > 0 {
		// Tagged so ["x"] in Devices never hashes like ["x"] in Volumes on a spec
		// that has no volumes.
		write("devices")
		write(s.Devices...)
	}
	if len(s.Capabilities) > 0 {
		write("capabilities")
		write(s.Capabilities...)
	}
	if len(s.EnvFiles) > 0 {
		// The reference, not the content: a rotated secret does not recreate the
		// container by itself.
		write("env_files")
		write(s.EnvFiles...)
	}
	if len(s.SecretEnv) > 0 {
		// Each reference with its secret's tag ("" if missing), not the value: a
		// changed value recreates the container, while the label never holds a
		// digest of the value alone (a short one would fall to a brute force); the
		// tag is keyed by the control plane.
		write("secret_env")
		for _, ref := range s.SecretEnv {
			tag := ""
			if r, err := ParseSecretEnv([]string{ref}); err == nil {
				tag = s.Secrets[r[0].Name].Tag
			}
			write(ref, tag)
		}
	}
	if len(s.SecretFiles) > 0 {
		// As secret_env: the runtime's container keeps the file it was given.
		write("secret_files")
		for _, ref := range s.SecretFiles {
			tag := ""
			if r, err := ParseSecretFiles([]string{ref}); err == nil {
				tag = s.Secrets[r[0].Name].Tag
			}
			write(ref, tag)
		}
	}
	if s.Seccomp != "" {
		// "" and "runtime-default" run alike but hash apart. "" keeps the hash from
		// when it meant unconfined, so an agent upgrade recreates nothing and the
		// filter comes with the next recreate; declaring "runtime-default" is how
		// one container gets it now.
		write("seccomp", s.Seccomp)
	}
	if s.UserNamespace != "" && s.UserNamespace != UserNamespaceHost { // the two run alike
		write("user_namespace", s.UserNamespace)
	}
	if r, err := ParseRunAs(s.RunAs); err == nil && r != nil {
		write("run_as", r.String()) // "1000" and "1000:1000" run alike
	}
	if on := s.noNewPrivs(); on != s.nonRoot() { // not what it is by default
		write("no_new_privs", strconv.FormatBool(on))
	}
	if s.ReadonlyRootfs {
		write("readonly_rootfs")
	}
	if s.IdentityDir != "" {
		// Where it is, not the certificate: a new one is put in the same directory.
		write("identity_dir", s.IdentityDir)
	}
	if len(s.DNS) > 0 {
		write("dns")
		write(s.DNS...)
	}
	if s.RuntimeHandler != "" {
		// "" and the name of the node's default run alike but hash apart: which one
		// is the default is the node's configuration.
		write("runtime_handler", s.RuntimeHandler)
	}
	if s.ApparmorProfile != "" {
		// The name, not the rules: the kernel applies a profile loaded again under the
		// same name to what already runs.
		write("apparmor_profile", s.ApparmorProfile)
	}
	// A field left out here must be taken from the current declaration by
	// takeUnhashed (rollout.go).
	// StopTimeout is deliberately absent: it changes how the container is stopped,
	// not how it runs. LocalPorts too: the relay lives outside the container (and
	// Egress and PeerPorts: the datapath outside it enforces them). The
	// CPU, memory and pids limits too: they are changed in place (limits.go), and
	// leaving them out keeps every container's hash from before they existed.
	// ImagePullSecret and its tag say how the image gets to the node: a rotated
	// registry password restarts nothing.
	// DiskLimitBytes and DiskLimitAction decide whether it runs, not how.
	// UpdateDeadline and Revision say how the update is judged, not what runs.
	// Unfiltered is absent as well: it is not the declaration's.
	// The log file (logs.go) is the agent's setting, not the spec's.
	// 32 hex chars (128 bit) — collision-safe and within CRI's 63-char label limit.
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func parseEnv(env []string) []*criapi.KeyValue {
	if len(env) == 0 {
		return nil
	}
	out := make([]*criapi.KeyValue, 0, len(env))
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		out = append(out, &criapi.KeyValue{Key: k, Value: v})
	}
	return out
}
