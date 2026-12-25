package l4lbdrv

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"path/filepath"
	"syscall"

	"github.com/cilium/ebpf"
	"go.uber.org/multierr"
)

// FixedConfig is what a driver is built from. BinPath and CryptoBin (lb.o and
// init_crypto.o) are a pair: both empty means the pair embedded in this binary
// (embedded.go).
type FixedConfig struct {
	BinPath        string
	XdpCapHookPath string
	CryptoBin      string
	EBPFPinDir     string // bpffs directory for the pins: the crypto context map, the maps that outlive an object, the XDP link
}

func (f *FixedConfig) ToAbsolutePaths() error {
	var err error
	absWithCheck := func(path *string) {
		if err != nil || *path == "" {
			return
		}
		*path, err = filepath.Abs(*path)
		if err != nil {
			err = fmt.Errorf("Failed to get absolute path for %s: %w", *path, err)
		}
	}
	absWithCheck(&f.BinPath)
	absWithCheck(&f.XdpCapHookPath)
	absWithCheck(&f.CryptoBin)
	absWithCheck(&f.EBPFPinDir)
	return err
}

// LbConfigFlagIcmpEchoReply mirrors LB_CONFIG_FLAG_ICMP_ECHO_REPLY in lb.c: when
// set in LbConfig.Flags, the XDP program answers VIP-destined ICMPv4 echo
// requests (else it drops them). The bit value is hand-kept in lockstep with the
// C #define (the generated bindings assert struct layout, not flag values).
const LbConfigFlagIcmpEchoReply uint32 = 1 << 2

// LbConfigFlagIcmpEchoReplyV6 mirrors LB_CONFIG_FLAG_ICMP_ECHO_REPLY_V6 in lb.c: the
// same for ICMPv6 echo requests to the IPv6 VIP.
const LbConfigFlagIcmpEchoReplyV6 uint32 = 1 << 5

// configFlags derives the LbConfig.Flags bitfield from the dynamic config, so
// the mapping is unit-testable without a BPF host (Sync writes to a kernel map).
func configFlags(cfg *DynamicConfig) uint32 {
	var flags uint32
	if cfg.IcmpEcho {
		flags |= LbConfigFlagIcmpEchoReply
	}
	if cfg.IcmpEchoV6 {
		flags |= LbConfigFlagIcmpEchoReplyV6
	}
	return flags | portFilterFlags(cfg)
}

type DynamicConfig struct {
	InterfaceName string
	VIP           netip.Addr
	VIPv6         netip.Addr // IPv6 VIP, if applicable
	Dests         DestinationEntries
	SharedKey     []byte  // Shared key for QUIC connection ID generation
	MTU           uint16  // Maximum Transmission Unit
	RoutingRandom [4]byte // Random bytes for load balancing
	// VIPDeleted: a VIP is known to have been deleted, so having none is what was asked
	// for, and New starts without one (see build).
	VIPDeleted bool
	IcmpEcho   bool        // answer ICMPv4 echo requests to VIP in XDP
	IcmpEchoV6 bool        // answer ICMPv6 echo requests to VIPv6 in XDP
	PortRoutes []PortRoute // (proto, port) sent to one node or a pool, on every VIP (portroute.go)
	// SourcePolicies are which sources may send to a (proto, port), on every VIP,
	// whether or not it is routed (sourcepolicy.go).
	SourcePolicies []SourcePolicy
	SourceBlocks   []SourceBlock // source prefixes whose VIP-destined packets are dropped (sourceblock.go)
	PortFilter     *PortFilter   // per VIP, the only (proto, port)s forwarded besides routed ones; nil = not filtered (portfilter.go)
	BFD            *BFDSession   // the BFD session with the router; nil = not known yet, a pinned one goes on (bfd.go)
	PathProbeTag   PathProbeTag  // marks this node's path probes; read when the driver is built (pathprobe.go)
}

type L4LB struct {
	cfg       *DynamicConfig
	fixConfig *FixedConfig
	// objects is the pair the driver was built from, kept in memory: a later
	// SyncSecret runs the init_crypto.o that goes with the running lb.o, whatever
	// is at its path by then.
	objects *ObjectPair

	bindings     *Bindings
	linkAttacher *LinkAttacher
	// blocks is what source_block_map holds: each programmed prefix and its
	// slot in source_block_dropped_map (sourceblock.go).
	blocks sourceBlockSlots
	// policies is what source_policy_map holds (sourcepolicy.go).
	policies sourcePolicyIDs
}

func (l4lb *L4LB) SyncSecret(newSecret []byte, logger *slog.Logger) error {
	l4lb.cfg.SharedKey = newSecret
	err := InitCrypto(logger, l4lb.objects.Crypto, filepath.Join(l4lb.fixConfig.EBPFPinDir, "__crypto_ctx_map"), l4lb.fixConfig.EBPFPinDir, l4lb.cfg.SharedKey)
	if err != nil {
		return fmt.Errorf("Failed to sync crypto: %w", err)
	}
	return nil
}

// New loads the balancer object, programs its maps from cfg and only then attaches
// it to cfg.InterfaceName (if set), so the program never runs on empty maps. If an
// earlier process left its program there (AttachToLink), that one forwards until then.
// On error nothing it loaded or attached is left behind, except pins in the pin dir
// (the crypto map, the xdpcap hook), and the link the earlier process left stays.
func New(logger *slog.Logger, fixCfg *FixedConfig, cfg *DynamicConfig) (*L4LB, error) {
	return build(logger, fixCfg, cfg, nil)
}

// Replace builds a driver from fixCfg that takes over prev's XDP attachment
// without a gap: it loads the new objects and programs the new maps while prev
// keeps running, then swaps the program in the BPF link in one update.
//
// On error prev keeps running (its monitor resumes) and its maps are
// untouched. On success the new driver owns the link; the caller must then
// Release prev — not Close it, which would detach — to free its maps and program.
//
// The new balancer object is loaded (ELF, layout, verifier) before the crypto
// init runs, so a rejected lb.o never touches the pinned __crypto_ctx_map. That
// map (per pin dir) is shared with prev: once lb.o has loaded, the crypto init
// object rewrites it with the same key, and that stays even if a later step
// (map sync, the swap) fails. A crypto object whose context layout differs from
// the running one is not supported by this path: stop and start the dataplane.
func Replace(logger *slog.Logger, fixCfg *FixedConfig, cfg *DynamicConfig, prev *L4LB) (*L4LB, error) {
	if prev == nil {
		return nil, errors.New("l4lb: replace: no previous driver")
	}
	return build(logger, fixCfg, cfg, prev)
}

func build(logger *slog.Logger, fixCfg *FixedConfig, cfg *DynamicConfig, prev *L4LB) (*L4LB, error) {
	if err := PrepSystemForXDP(logger); err != nil {
		return nil, fmt.Errorf("Failed to prep system for XDP: %w", err)
	}
	// The program that an earlier process left goes on serving its VIP if this one merely
	// was told of none. If a VIP was deleted, that program must go: it may serve just that.
	if prev == nil && !cfg.VIPDeleted && !cfg.VIP.IsValid() && !cfg.VIPv6.IsValid() {
		return nil, errors.New("no VIP")
	}
	fix := *fixCfg // the caller's stays as it named the objects
	fixCfg = &fix
	err := fixCfg.ToAbsolutePaths()
	if err != nil {
		return nil, fmt.Errorf("Failed to get absolute paths: %w", err)
	}
	if fixCfg.EBPFPinDir == "" {
		return nil, errors.New("no eBPF pin dir (l4lb_object's pin_dir or --ebpf-pin-dir)")
	}
	if len(cfg.SharedKey) != sharedKeyLen {
		return nil, fmt.Errorf("Failed to init crypto: shared key must be %d bytes, got %d bytes", sharedKeyLen, len(cfg.SharedKey))
	}
	// Both objects are checked before either is loaded, so a pair this binary
	// cannot run touches neither the kernel nor the pinned crypto map.
	objects, err := fixCfg.Objects()
	if err != nil {
		return nil, err
	}
	if err := objects.Check(); err != nil {
		return nil, &ObjectError{Err: err}
	}
	initCrypto := func() error {
		err := InitCrypto(logger, objects.Crypto, filepath.Join(fixCfg.EBPFPinDir, "__crypto_ctx_map"), fixCfg.EBPFPinDir, cfg.SharedKey)
		if err != nil {
			return fmt.Errorf("Failed to init crypto: %w", err)
		}
		return nil
	}
	// At start the crypto init creates and pins the context map before lb.o
	// loads against it. On a replace the map is live under prev: load lb.o first.
	if prev == nil {
		if err := initCrypto(); err != nil {
			return nil, err
		}
	}
	bindings, err := BindBalancer(logger, objects.LB, fixCfg.XdpCapHookPath, fixCfg.EBPFPinDir)
	if err != nil {
		return nil, fmt.Errorf("Failed to bind balancer: %w", err)
	}
	fail := func(err error) (*L4LB, error) {
		return nil, multierr.Combine(err, bindings.Close())
	}
	if prev != nil {
		if err := initCrypto(); err != nil {
			return fail(err)
		}
	}

	lb := &L4LB{
		cfg:       cfg,
		fixConfig: fixCfg,
		objects:   objects,
		bindings:  bindings,
	}
	// Maps before attach: the program sees the VIP, dests and port routes from
	// its first packet.
	if err := lb.Sync(); err != nil {
		return fail(fmt.Errorf("Initial map sync failed: %w", err))
	}
	// Source blocks are synced on their own (not in Sync), so an error in them
	// does not fail a VIP or destination update whose maps were written.
	if err := lb.syncSourceBlocks(); err != nil {
		return fail(fmt.Errorf("Initial source block sync failed: %w", err))
	}
	// Before the attach too, or the router's session could run out meanwhile. Not worth
	// refusing the balancer for: BFDStatus and the caller report it.
	if err := lb.syncBFD(); err != nil {
		logger.Warn("l4lb: bfd", slog.String("object", objects.LB.Name), slog.Any("error", err))
	}
	// Only counters depend on it.
	if err := lb.syncPathProbeTag(); err != nil {
		logger.Warn("l4lb: path probes", slog.String("object", objects.LB.Name), slog.Any("error", err))
	}
	if !lb.PortFilterSupported() && cfg.PortFilter.enforces(cfg) {
		logger.Warn("l4lb: a port filter is set but the balancer object predates it: every port is forwarded",
			slog.String("object", objects.LB.Name), slog.String("port_filter", cfg.PortFilter.String()))
	}
	// Not refused: the selection may be a rollback that every other port needs.
	if bindings.sourcePolicyMissing && len(cfg.SourcePolicies) > 0 {
		logger.Warn("l4lb: source policies are set but the balancer object predates them: their ports are closed to every source",
			slog.String("object", objects.LB.Name), slog.Any("source_policies", cfg.SourcePolicies))
	}

	if prev != nil && prev.linkAttacher != nil {
		// The interface cannot change while running (BindInterface), so the link
		// prev is attached to is the one cfg names.
		a, err := prev.linkAttacher.Replace(bindings.LBMain, fixCfg.EBPFPinDir)
		if err != nil {
			return fail(err)
		}
		lb.linkAttacher = a
		return lb, nil
	}
	if cfg.InterfaceName == "" {
		logger.Info("No interface name provided, skipping link attachment.")
		return lb, nil
	}
	logger.Info("Attaching to link", slog.String("interface", cfg.InterfaceName))
	a, err := AttachToLink(logger, cfg.InterfaceName, bindings.LBMain, fixCfg.EBPFPinDir)
	if err != nil {
		return fail(err)
	}
	lb.linkAttacher = a
	return lb, nil
}

var hostOrder = binary.LittleEndian

func IPToUint32(ip netip.Addr) (uint32, error) {
	if !ip.Is4() {
		return 0, errors.New("Given IP is not an IPv4 address.")
	}

	ip4 := ip.As4()
	return hostOrder.Uint32(ip4[:]), nil
}

func (lb *L4LB) UpdateVIP(newVIP netip.Addr, icmpEcho bool) error {
	if newVIP.Is4() {
		lb.cfg.VIP, lb.cfg.IcmpEcho = newVIP, icmpEcho
	} else if newVIP.Is6() {
		lb.cfg.VIPv6, lb.cfg.IcmpEchoV6 = newVIP, icmpEcho
	} else {
		return fmt.Errorf("invalid VIP address: %s", newVIP)
	}

	if err := lb.Sync(); err != nil {
		slog.Error("Failed to sync load balancer configuration", slog.Any("error", err))
		return err
	}
	return nil
}

// RemoveVIP leaves the VIP's family without a VIP, if vip is the one it has. On error
// vip stays configured, so that a later call or Sync does not take it for done.
func (lb *L4LB) RemoveVIP(vip netip.Addr) error {
	cur, echo := &lb.cfg.VIPv6, &lb.cfg.IcmpEchoV6
	if vip.Is4() {
		cur, echo = &lb.cfg.VIP, &lb.cfg.IcmpEcho
	}
	if !vip.IsValid() || *cur != vip {
		return nil
	}
	hadEcho := *echo
	*cur, *echo = netip.Addr{}, false
	if err := lb.Sync(); err != nil {
		*cur, *echo = vip, hadEcho
		return fmt.Errorf("remove VIP %s: %w", vip, err)
	}
	return nil
}

func (lb *L4LB) UpdateDestinations(newDestIPs DestinationEntries) error {
	if len(newDestIPs) == 0 {
		slog.Warn("No destinations provided, skipping update.")
		return nil
	}

	lb.cfg.Dests = newDestIPs

	if err := lb.Sync(); err != nil {
		slog.Error("Failed to sync load balancer configuration", slog.Any("error", err))
		return err
	}
	return nil
}

// Sync programs the config, the destinations and the port table (routes and
// the port filter's ALLOW entries) from the dynamic config. The port table is
// changed make-before-break around the config write: new and updated entries
// first, then the config (VIP, port filter bits), then the stale entries go. So
// turning the filter on never runs with its ALLOW entries missing, turning it
// off never runs with them already deleted, and a VIP change keeps the old
// VIP's routes until the config has moved. Only if the table cannot hold old and
// new entries at once (a VIP change near its size) are the stale ones removed
// first.
//
// The source policies go around all of that: a new or changed one holds before the
// port table is written, and one that is gone ends after the port's route is deleted.
// On an lb.o that cannot enforce them, a port that has one is closed.
func (lb *L4LB) Sync() error {
	var vip4 uint32 // 0: none
	if lb.cfg.VIP.IsValid() {
		var err error
		if vip4, err = IPToUint32(lb.cfg.VIP); err != nil {
			return fmt.Errorf("vip: %w", err)
		}
	}
	var vip6 [16]byte // zero: none
	if lb.cfg.VIPv6.IsValid() {
		vip6 = lb.cfg.VIPv6.As16()
	}

	policies, err := lb.putSourcePolicies()
	if err != nil {
		return fmt.Errorf("Failed to sync source policies: %w", err)
	}
	routed := lb.cfg
	if lb.bindings.sourcePolicyMissing {
		routed = closePolicedPorts(lb.cfg)
	}
	want := desiredPortRoutes(routed)
	if err := lb.putPortRoutes(want); err != nil {
		if derr := lb.deleteStalePortRoutes(want); derr != nil {
			return fmt.Errorf("Failed to sync port routes: %w", errors.Join(err, derr))
		}
		if err := lb.putPortRoutes(want); err != nil {
			return fmt.Errorf("Failed to sync port routes: %w", err)
		}
	}

	err = lb.bindings.ConfigMap.Update(uint32(0), &LbConfig{
		VipAddress:      vip4,
		Vipv6Address:    vip6,
		NumDests:        uint32(len(lb.cfg.Dests) - 1),
		Mtu:             lb.cfg.MTU,
		Flags:           configFlags(lb.cfg),
		ServerIdHashKey: hostOrder.Uint32(lb.cfg.RoutingRandom[:]),
	}, 0)
	if err != nil {
		return fmt.Errorf("Failed to update ConfigMap: %w", err)
	}

	keys := make([]uint32, len(lb.cfg.Dests))
	for i := range keys {
		keys[i] = uint32(i)
	}

	_, err = lb.bindings.DestinationArray.BatchUpdate(keys, lb.cfg.Dests, &ebpf.BatchOptions{})
	if err != nil {
		return fmt.Errorf("Failed to update DestinationArray: %w", err)
	}

	// Port routes are keyed by VIP, so a VIP change re-keys them here too.
	if err := lb.deleteStalePortRoutes(want); err != nil {
		return fmt.Errorf("Failed to sync port routes: %w", err)
	}
	if err := lb.deleteStaleSourcePolicies(policies); err != nil {
		return fmt.Errorf("Failed to sync source policies: %w", err)
	}
	return nil
}

// AttachProblem says what is wrong with the program's attachment to the interface, ""
// if nothing is: it came off and could not be put back, or another program runs there.
func (lb *L4LB) AttachProblem() string {
	if lb.linkAttacher == nil {
		return ""
	}
	return lb.linkAttacher.Problem()
}

// Detached reports whether the program is off the interface it was attached to and could
// not be put back (LinkAttacher.Detached).
func (lb *L4LB) Detached() bool {
	return lb.linkAttacher != nil && lb.linkAttacher.Detached()
}

// Close detaches the program from the link and frees the maps and program. The
// monitor stops before the program is closed.
func (lb *L4LB) Close() error {
	var err error
	if lb.linkAttacher != nil {
		err = lb.linkAttacher.Close()
	}
	return multierr.Combine(err, lb.bindings.Close())
}

// Release frees the maps and program without detaching: the driver that replaced
// this one (Replace) owns the link. Without one, it leaves what the process's exit
// leaves: the pinned link, and with it the program and the maps it uses.
func (lb *L4LB) Release() error {
	if lb.linkAttacher != nil {
		lb.linkAttacher.Release()
	}
	return lb.bindings.Close()
}

func (lb *L4LB) GetCounters() (*StatCounters, error) {
	return lb.bindings.ReadStatCountersAggregate()
}

// FragNeededCounts returns how many path MTU errors to the VIPs (ICMPv4
// Fragmentation Needed, ICMPv6 Packet Too Big) were sent on to a destination and how many were dropped, since this driver's maps
// were created (summed over CPUs). Zero with an lb.o that predates the counts.
func (lb *L4LB) FragNeededCounts() (forwarded, dropped uint64, err error) {
	if forwarded, err = sumPerCPUSlot(lb.bindings.FragNeeded, FRAG_NEEDED_FORWARDED); err != nil {
		return 0, 0, fmt.Errorf("frag needed count: %w", err)
	}
	if dropped, err = sumPerCPUSlot(lb.bindings.FragNeeded, FRAG_NEEDED_DROPPED); err != nil {
		return 0, 0, fmt.Errorf("frag needed count: %w", err)
	}
	return forwarded, dropped, nil
}

// sumPerCPUSlot sums one uint64 slot of a per-CPU array over the CPUs.
func sumPerCPUSlot(m *ebpf.Map, slot uint32) (uint64, error) {
	var per []uint64
	if err := m.Lookup(slot, &per); err != nil {
		return 0, fmt.Errorf("slot %d: %w", slot, err)
	}
	var sum uint64
	for _, n := range per {
		sum += n
	}
	return sum, nil
}

func (lb *L4LB) GetSrcIPCounters() (*SrcIPCounts, error) {
	m, totalSize, err := lb.bindings.ReadSrcIPCounters()
	if err != nil {
		return nil, err
	}
	return &SrcIPCounts{
		Map: m,
		Sum: totalSize,
	}, nil
}

// GetSrcIPSynCounters returns the per-source count of pure SYN packets. It
// returns ErrNoSynCounters when the loaded object predates the SYN map.
func (lb *L4LB) GetSrcIPSynCounters() (*SrcIPCounts, error) {
	m, total, err := lb.bindings.ReadSrcIPSynCounters()
	if err != nil {
		return nil, err
	}
	return &SrcIPCounts{Map: m, Sum: total}, nil
}

func (lb *L4LB) GetPacketSizeCounters(thresholds []uint32) (*PacketSizeDist, error) {
	histogram := make(map[float64]uint64)
	for _, t := range thresholds {
		histogram[float64(t)] = 0
	}
	m, totalCount, totalSize, err := lb.bindings.ReadPacketSizeCounters(histogram)
	if err != nil {
		return nil, err
	}
	return &PacketSizeDist{
		Map:       m,
		Count:     totalCount,
		Sum:       totalSize,
		Histogram: histogram,
	}, nil
}

func (lb *L4LB) GetISNLsbDistribution(thresholds []uint8) (*ISNLeastSignificantByteMap, error) {
	histogram := make(map[float64]uint64)
	for _, t := range thresholds {
		histogram[float64(t)] = 0
	}
	m, totalCount, totalSize, err := lb.bindings.ReadISNLsbDistribution(histogram)
	if err != nil {
		return nil, err
	}
	return &ISNLeastSignificantByteMap{
		Map:       m,
		Count:     totalCount,
		Sum:       totalSize,
		Histogram: histogram,
	}, nil
}

// `PrepSystemForXDP` configures RLIMIT_MEMLOCK to ensure enough room to
// allocate eBPF programs and maps on older Linux systems.
func PrepSystemForXDP(logger *slog.Logger) error {
	const RLIMIT_MEMLOCK = 8
	var rlim syscall.Rlimit
	if err := syscall.Getrlimit(RLIMIT_MEMLOCK, &rlim); err != nil {
		return fmt.Errorf("Failed to Getrlimit(RLIMIT_MEMLOCK): %v", err)
	}
	logger.Info("Getrlimit(RLIMIT_MEMLOCK)", "Cur", rlim.Cur, "Max", rlim.Max)

	rlim.Cur = math.MaxUint64
	rlim.Max = math.MaxUint64
	if err := syscall.Setrlimit(RLIMIT_MEMLOCK, &rlim); err != nil {
		return fmt.Errorf("Failed to Setrlimit(RLIMIT_MEMLOCK): %v", err)
	}
	logger.Info("Setrlimit(RLIMIT_MEMLOCK)", "Cur", rlim.Cur, "Max", rlim.Max)

	return nil
}
