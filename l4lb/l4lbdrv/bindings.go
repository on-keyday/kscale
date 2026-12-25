package l4lbdrv

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"github.com/cilium/ebpf"
	"go.uber.org/multierr"

	"github.com/on-keyday/kscale/internal/ebpfobj"
)

const (
	XDP_ABORTED = uint32(0)
	XDP_DROP    = 1
	XDP_PASS    = 2
	XDP_TX      = 3
)

func XdpRetValToString(retval uint32) string {
	switch retval {
	case XDP_ABORTED:
		return "XDP_ABORTED"
	case XDP_DROP:
		return "XDP_DROP"
	case XDP_PASS:
		return "XDP_PASS"
	case XDP_TX:
		return "XDP_TX"
	default:
		return fmt.Sprintf("Unknown(%d)", retval)
	}
}

// Bindings holds the loaded XDP program and its maps. coreBindings are the
// objects every lb.o has; SrcIPSynCounters exists only in objects built with
// per-source SYN counting and is nil when an older object is loaded.
type Bindings struct {
	coreBindings
	SrcIPSynCounters *ebpf.Map `ebpf:"src_ip_syn_counters_map"`
	// portFilterMissing: the object has no port_filter_drop_map, so it predates
	// the port filter and ignores it (PortFilterSupported).
	portFilterMissing bool
	// sourcePolicyMissing: the object has no source_policy_map, so it predates the
	// source policies; a port with one is closed (sourcepolicy.go).
	sourcePolicyMissing bool
	// quicLongUnreadable: QUICLongCounters is a stand-in (the object predates
	// quic_long_counters_map) or has another key layout; it is not read.
	quicLongUnreadable bool
	// bfdMissing: BFDConfig and BFDState are stand-ins or have another layout; the
	// object answers no BFD session this binary declares (ErrNoBFD).
	bfdMissing bool
}

const portFilterDropMapName = "port_filter_drop_map"

// standInPortFilterDropMap adds an unused port_filter_drop_map to a spec whose
// object predates the port filter, so the bindings load the same way for both;
// it reports whether it had to.
func standInPortFilterDropMap(spec *ebpf.CollectionSpec) bool {
	if _, ok := spec.Maps[portFilterDropMapName]; ok {
		return false
	}
	spec.Maps[portFilterDropMapName] = &ebpf.MapSpec{
		Name:       "pf_drop_standin", // kernel object names are at most 15 bytes
		Type:       ebpf.PerCPUArray,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: 2,
	}
	return true
}

const fragNeededMapName = "frag_needed_map"

// standInFragNeededMap adds an unused frag_needed_map to a spec whose object
// predates it (such an object drops every ICMP error to the VIP); it reports
// whether it had to.
func standInFragNeededMap(spec *ebpf.CollectionSpec) bool {
	if _, ok := spec.Maps[fragNeededMapName]; ok {
		return false
	}
	spec.Maps[fragNeededMapName] = &ebpf.MapSpec{
		Name:       "frag_nd_standin", // kernel object names are at most 15 bytes
		Type:       ebpf.PerCPUArray,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: 2,
	}
	return true
}

// poolFlowMapName is lb.c's pool_flow_map, the established TCP flows of the port
// routes. Only the program uses it, so it has no field in Bindings.
const poolFlowMapName = "pool_flow_map"

// pinMap has the object's map called name loaded from its pin in pinDir, or created and
// pinned there, so that neither a restart of the agent nor a new object starts it empty.
// Its content is not worth refusing the object for: a pinned map of another key, value or
// map size is replaced by an empty one, and when the pin cannot be opened the object gets
// a map of its own and the pin stays. lost says, for the log, what an empty one means. An
// object without the map is left as it is.
func pinMap(logger *slog.Logger, spec *ebpf.CollectionSpec, pinDir, name, lost string) error {
	ms, ok := spec.Maps[name]
	if !ok {
		return nil
	}
	ms.Pinning = ebpf.PinByName
	path := filepath.Join(pinDir, name)
	m, err := ebpf.LoadPinnedMap(path, nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		ms.Pinning = ebpf.PinNone
		logger.Warn("cannot open a pinned map; this object keeps its own, which ends with it",
			slog.String("path", path), slog.Any("error", err))
		return nil
	}
	err = ms.Compatible(m)
	m.Close()
	if err == nil {
		return nil
	}
	logger.Warn("a pinned map is not usable by this object; starting an empty one: "+lost,
		slog.String("path", path), slog.Any("error", err))
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove the unusable map %s: %w", path, err)
	}
	return nil
}

const srcIPSynCountersMapName = "src_ip_syn_counters_map"

// assignTarget returns what LoadAndAssign should fill: all of b when the
// object has the SYN counter map, otherwise only the core objects (asking
// for a map the object lacks fails the whole load).
func (b *Bindings) assignTarget(spec *ebpf.CollectionSpec) any {
	if _, ok := spec.Maps[srcIPSynCountersMapName]; ok {
		return b
	}
	return &b.coreBindings
}

type coreBindings struct {
	LBMain                *ebpf.Program `ebpf:"lb_main"`
	TestDecrypt           *ebpf.Program `ebpf:"test_decrypt"`
	StatCountersMap       *ebpf.Map     `ebpf:"stat_counters_map"`
	XdpcapHook            *ebpf.Map     `ebpf:"xdpcap_hook"`
	DestinationArray      *ebpf.Map     `ebpf:"destinations_map"`
	ConfigMap             *ebpf.Map     `ebpf:"lb_config_map"`
	CryptoCtxMap          *ebpf.Map     `ebpf:"__crypto_ctx_map"`
	SrcIPCounters         *ebpf.Map     `ebpf:"src_ip_counters_map"`
	PacketSizeMap         *ebpf.Map     `ebpf:"packet_size_map"`
	ISNLsbDistributionMap *ebpf.Map     `ebpf:"isn_lsb_distribution_map"`
	PortRouteMap          *ebpf.Map     `ebpf:"port_route_map"`
	SourceBlockMap        *ebpf.Map     `ebpf:"source_block_map"`
	SourceBlockDropped    *ebpf.Map     `ebpf:"source_block_dropped_map"`
	// PortFilterDrop is lb.c's port_filter_drop_map. An object that predates the
	// port filter has none: BindBalancer then creates an unused stand-in (its
	// counts stay zero) and sets portFilterMissing.
	PortFilterDrop *ebpf.Map `ebpf:"port_filter_drop_map"`
	// QUICLongCounters is lb.c's quic_long_counters_map; an object that
	// predates it gets an unused stand-in (quicLongUnreadable), like
	// PortFilterDrop. A stand-in rather than a second optional field beside
	// SrcIPSynCounters: assignTarget chooses between two structs, which does
	// not extend to objects that have one optional map and not the other.
	QUICLongCounters *ebpf.Map `ebpf:"quic_long_counters_map"`
	// FragNeeded is lb.c's frag_needed_map; an object that predates it gets an
	// unused stand-in, like PortFilterDrop.
	FragNeeded *ebpf.Map `ebpf:"frag_needed_map"`
	// SourcePolicy, SourcePolicyPorts and SourcePolicyDrop are lb.c's source_policy_map,
	// source_policy_ports_map and source_policy_drop_map (sourcepolicy.go); an object
	// that predates them gets unused stand-ins, like PortFilterDrop.
	SourcePolicy      *ebpf.Map `ebpf:"source_policy_map"`
	SourcePolicyPorts *ebpf.Map `ebpf:"source_policy_ports_map"`
	SourcePolicyDrop  *ebpf.Map `ebpf:"source_policy_drop_map"`
	// BFDConfig and BFDState are lb.c's bfd_config_map and bfd_state_map (bfd.go); an
	// object that predates them gets unused stand-ins, like PortFilterDrop.
	BFDConfig *ebpf.Map `ebpf:"bfd_config_map"`
	BFDState  *ebpf.Map `ebpf:"bfd_state_map"`
	// PathProbeTag and PathProbeReply are lb.c's path_probe_tag_map and
	// path_probe_reply_map (pathprobe.go); an object that predates them gets unused
	// stand-ins, like PortFilterDrop.
	PathProbeTag   *ebpf.Map `ebpf:"path_probe_tag_map"`
	PathProbeReply *ebpf.Map `ebpf:"path_probe_reply_map"`
}

// Close releases the programs and maps. A program that a pinned link still runs
// stays loaded in the kernel until it is detached or replaced there.
func (b *Bindings) Close() error {
	return multierr.Combine(
		b.LBMain.Close(),
		b.TestDecrypt.Close(),
		b.StatCountersMap.Close(),
		b.XdpcapHook.Close(),
		b.DestinationArray.Close(),
		b.ConfigMap.Close(),
		b.CryptoCtxMap.Close(),
		b.SrcIPCounters.Close(),
		b.PacketSizeMap.Close(),
		b.ISNLsbDistributionMap.Close(),
		b.PortRouteMap.Close(),
		b.SourceBlockMap.Close(),
		b.SourceBlockDropped.Close(),
		b.PortFilterDrop.Close(),
		b.QUICLongCounters.Close(),
		b.FragNeeded.Close(),
		b.SourcePolicy.Close(),
		b.SourcePolicyPorts.Close(),
		b.SourcePolicyDrop.Close(),
		b.BFDConfig.Close(),
		b.BFDState.Close(),
		b.PathProbeTag.Close(),
		b.PathProbeReply.Close(),
		b.SrcIPSynCounters.Close(),
	)
}

// BindBalancer loads obj (lb.o) into the kernel against the crypto context map
// and the maps pinned in cryptoPinDirPath that outlive an object (the pool flow table, the
// BFD session).
func BindBalancer(logger *slog.Logger, obj Object, xdpcapHookPath, cryptoPinDirPath string) (*Bindings, error) {
	spec, err := obj.balancerSpec()
	if err != nil {
		return nil, err
	}

	spec.Maps["__crypto_ctx_map"].Pinning = ebpf.PinByName
	for name, lost := range map[string]string{
		poolFlowMapName:  "flows a pool change had left on their member may move",
		bfdConfigMapName: "the router may see the BFD session go down",
		bfdStateMapName:  "the router may see the BFD session go down",
	} {
		if err := pinMap(logger, spec, cryptoPinDirPath, name, lost); err != nil {
			return nil, err
		}
	}

	var bindings Bindings
	if standInPortFilterDropMap(spec) {
		bindings.portFilterMissing = true
		logger.Warn("balancer object has no port filter; a port filter pushed to this node is not enforced (every port is forwarded)",
			slog.String("map", portFilterDropMapName))
	}
	if _, has := spec.Maps[quicLongCountersMapName]; standInQUICLongCountersMap(spec) {
		bindings.quicLongUnreadable = true
		logger.Warn("balancer object has no readable QUIC long header counter map; QUIC long header counts are unavailable",
			slog.String("map", quicLongCountersMapName), slog.Bool("in_object", has))
	}
	if standInFragNeededMap(spec) {
		logger.Warn("balancer object does not pass ICMP Fragmentation Needed on to the destinations; path MTU discovery of the connections behind the VIP depends on TCP MTU probing there",
			slog.String("map", fragNeededMapName))
	}
	if standInSourcePolicyMaps(spec) {
		bindings.sourcePolicyMissing = true
		logger.Warn("balancer object has no source policies; a port that has one is closed to every source",
			slog.String("map", sourcePolicyMapName))
	}
	if standInBFDMaps(spec) {
		bindings.bfdMissing = true
		logger.Warn("balancer object does not answer BFD; a router finds out by the BGP hold time that this node is gone",
			slog.String("map", bfdConfigMapName))
	}
	if standInPathProbeMaps(spec) {
		logger.Warn("balancer object does not tell the answers to the path probes from other packets; the per-source packet counts show them as ICMP from the VIP",
			slog.String("map", pathProbeTagMapName))
	}
	assignTo := bindings.assignTarget(spec)
	if assignTo != any(&bindings) {
		logger.Warn("balancer object has no per-source SYN counter map; SYN counts are unavailable",
			slog.String("map", srcIPSynCountersMapName))
	}
	if err := spec.LoadAndAssign(assignTo, &ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{
			LogLevel:     0,
			LogSizeStart: 1 * 1024 * 1024,
		},
		Maps: ebpf.MapOptions{
			PinPath: cryptoPinDirPath,
		},
	}); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			for _, line := range ve.Log {
				slog.Error("Full verifier log", slog.String("line", line))
			}
			slog.Error("Full verifier", slog.String("error", ve.Error()))
		}
		return nil, fmt.Errorf("Failed to bind spec: %w", ebpfobj.LoadError(err))
	}

	if xdpcapHookPath != "" {
		if _, err := os.Stat(xdpcapHookPath); !os.IsNotExist(err) {
			logger.Warn("XdpcapHook path already exists",
				slog.String("path", xdpcapHookPath))
		} else {
			/*
				if err := os.RemoveAll(xdpcapHookPath); err != nil {
					return nil, fmt.Errorf("Failed to rm previous XdpcapHook at %s: %w", xdpcapHookPath, err)
				}
			*/
			if err := bindings.XdpcapHook.Pin(xdpcapHookPath); err != nil {
				return nil, multierr.Combine(fmt.Errorf("Failed to pin XdpcapHook: %w", err), bindings.Close())
			}
		}
		logger.Info("XdpcapHook pinned", slog.String("path", xdpcapHookPath))
	}

	return &bindings, nil
}

func (b *Bindings) ResetStatCounters() error {
	ncpus := ebpf.MustPossibleCPU()

	zeros := make([][]byte, ncpus)
	for i := range zeros {
		zeros[i] = make([]byte, unsafe.Sizeof(StatCounters{}))
	}

	if err := b.StatCountersMap.Put(int32(0), zeros); err != nil {
		return fmt.Errorf("StatCountersMap.Put: %w", err)
	}
	return nil
}

func (b *Bindings) ReadStatCountersAggregate() (*StatCounters, error) {
	sum := &StatCounters{}

	// b.StatsCountersMap is a per-CPU map. Compute sum over all CPUs.
	var cs [][]byte
	if err := b.StatCountersMap.Lookup(int32(0), &cs); err != nil {
		return nil, fmt.Errorf("StatCountersMap.Lookup: %w", err)
	}
	for _, c := range cs {
		p := (*StatCounters)(unsafe.Pointer(&c[0]))

		sum.Add(p)
	}
	return sum, nil
}

var isBigEndianHost bool

func init() {
	isBigEndianHost = binary.BigEndian.Uint16([]byte{0, 1}) == binary.NativeEndian.Uint16([]byte{0, 1})
}

func (b *Bindings) ReadSrcIPCounters() (map[netip.Addr]map[ProtocolNumber]map[uint16]uint64, uint64, error) {
	return readSrcIPCountMap(b.SrcIPCounters)
}

// ReadSrcIPSynCounters reads the per-source count of pure SYN packets (SYN set,
// ACK clear). It returns ErrNoSynCounters when the loaded object predates it.
func (b *Bindings) ReadSrcIPSynCounters() (map[netip.Addr]map[ProtocolNumber]map[uint16]uint64, uint64, error) {
	if b.SrcIPSynCounters == nil {
		return nil, 0, ErrNoSynCounters
	}
	return readSrcIPCountMap(b.SrcIPSynCounters)
}

var ErrNoSynCounters = errors.New("balancer object has no per-source SYN counter map")

func ntoh16(n uint16) uint16 {
	if isBigEndianHost {
		return n
	}
	return (n<<8)&0xff00 | (n>>8)&0x00ff
}

// ipKeyAddr converts the address part of an ip_key_t. IPv6 keys carry only
// the /64 prefix.
func ipKeyAddr(key *IpKeyT) (netip.Addr, error) {
	switch key.Family {
	case IP_KEY_FAMILY_IPV4:
		var a [4]byte
		for i := range a {
			a[i] = byte(key.AddrPrefix[i])
		}
		return netip.AddrFrom4(a), nil
	case IP_KEY_FAMILY_IPV6:
		var a [16]byte
		for i := 0; i < 8; i++ {
			a[i] = byte(key.AddrPrefix[i])
		}
		return netip.AddrFrom16(a), nil
	default:
		return netip.Addr{}, fmt.Errorf("unknown IP family in source IP counter key: %d", key.Family)
	}
}

func readSrcIPCountMap(m *ebpf.Map) (map[netip.Addr]map[ProtocolNumber]map[uint16]uint64, uint64, error) {
	result := make(map[netip.Addr]map[ProtocolNumber]map[uint16]uint64)
	var (
		key   IpKeyT
		value []uint64
	)
	iterator := m.Iterate()
	totalSize := uint64(0)
	for iterator.Next(&key, &value) {
		ip, err := ipKeyAddr(&key)
		if err != nil {
			return nil, 0, err
		}
		sum := uint64(0)
		for _, v := range value {
			sum += v
		}
		proto := ProtocolNumber(key.Protocol)
		if _, ok := result[ip]; !ok {
			result[ip] = make(map[ProtocolNumber]map[uint16]uint64)
		}
		if _, ok := result[ip][proto]; !ok {
			result[ip][proto] = make(map[uint16]uint64)
		}
		result[ip][proto][ntoh16(key.DestPort)] = sum
		totalSize += sum
	}
	return result, totalSize, nil
}

func (b *Bindings) ReadPacketSizeCounters(histogram map[float64]uint64) (map[uint32]uint64, uint64, uint64, error) {
	result := make(map[uint32]uint64)
	var (
		key   uint32
		value []uint64
	)
	totalCount := uint64(0)
	totalSize := uint64(0)
	notInBucketSum := uint64(0)
	notInBucketMax := uint32(0)
	iterator := b.PacketSizeMap.Iterate()
	for iterator.Next(&key, &value) {
		sum := uint64(0)
		for _, v := range value {
			sum += v
		}
		if sum == 0 {
			continue
		}
		result[key] = sum
		totalCount += sum
		totalSize += uint64(key) * sum
		// append to histogram
		if histogram != nil {
			inBucket := false
			for bucket := range histogram {
				if float64(key) <= bucket {
					histogram[bucket] += sum
					inBucket = true
				}
			}
			if !inBucket {
				notInBucketSum += sum
				if key > notInBucketMax {
					notInBucketMax = key
				}
			}
		}
	}
	if histogram != nil && notInBucketSum > 0 {
		histogram[float64(notInBucketMax)+1] += totalCount
	}
	return result, totalCount, totalSize, nil
}

func (b *Bindings) ReadISNLsbDistribution(histogram map[float64]uint64) (map[uint8]uint64, uint64, uint64, error) {
	result := make(map[uint8]uint64)
	var (
		key   uint32
		value []uint64
	)
	totalCount := uint64(0)
	totalSize := uint64(0)
	notInBucketSum := uint64(0)
	notInBucketMax := uint32(0)
	iterator := b.ISNLsbDistributionMap.Iterate()
	for iterator.Next(&key, &value) {
		sum := uint64(0)
		for _, v := range value {
			sum += v
		}
		if sum == 0 {
			continue
		}
		result[uint8(key)] = sum
		totalCount += sum
		totalSize += uint64(key) * sum
		if histogram != nil {
			inBucket := false
			for bucket := range histogram {
				if float64(key) <= bucket {
					histogram[bucket] += sum
					inBucket = true
				}
			}
			if !inBucket {
				notInBucketSum += sum
				if uint32(key) > notInBucketMax {
					notInBucketMax = uint32(key)
				}
			}
		}
	}
	if histogram != nil && notInBucketSum > 0 {
		histogram[float64(notInBucketMax)+1] += totalCount
	}
	return result, totalCount, totalSize, nil
}

// NowNanoseconds returns a time that can be compared to bpf_ktime_get_ns()
// adopted from https://github.com/iovisor/gobpf/ (Apache 2.0 License)
func NowNanoseconds() uint64 {
	var ts syscall.Timespec
	syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 1 /* CLOCK_MONOTONIC */, uintptr(unsafe.Pointer(&ts)), 0)
	sec, nsec := ts.Unix()
	return 1000*1000*1000*uint64(sec) + uint64(nsec)
}

type DestinationEntry struct {
	IPAddr       netip.Addr
	HardwareAddr net.HardwareAddr
	ServerID     uint32
}

func (e DestinationEntry) String() string {
	return fmt.Sprintf("{IPAddr: %v, HardwareAddr: %v, ServerID: %d}", e.IPAddr, e.HardwareAddr, e.ServerID)
}

type DestinationEntries []DestinationEntry

const DestinationEntrySize = 14

func (es DestinationEntries) MarshalBinary() ([]byte, error) {
	buf := make([]byte, len(es)*DestinationEntrySize)
	bs := buf

	for _, e := range es {
		if e.IPAddr.Is6() {
			return nil, fmt.Errorf("destination must be ipv4 address, but was %s", e.IPAddr)
		} else {
			ip4 := e.IPAddr.As4()
			copy(bs[0:4], ip4[:])
			bs = bs[4:]
		}
		copy(bs[0:6], e.HardwareAddr)
		bs = bs[6:]
		// ServerID is a uint32, so we need to convert it to native byte order
		binary.NativeEndian.PutUint32(bs[0:4], e.ServerID)
		bs = bs[4:]
	}

	return buf, nil
}
