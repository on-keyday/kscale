// Command workloadagent is the container-workload dataplane agent (dp_type
// "workload"). Like the other dp agents it enrolls with the control plane and
// SERVES over the connection — the substrate's common DataplaneService plus a
// WorkloadService the control plane calls to push the desired container set. The
// agent reconciles that set onto the node's container runtime (containerd) over
// CRI. See notes/ai/2026_07_07_container_workload_cri_design.md.
//
// The container lifecycle lives in the workload.Engine behind WorkloadService and
// a periodic converge that honours restart policy and heals crashes without a
// fresh Apply. The agent also runs the pod-network eBPF datapath (workload/netdp):
// the VIP / interface / remote (l4lb fronts) hooks feed it, and every converge
// re-syncs it with the running pod endpoints. Its eBPF object comes from the
// control plane — the dp_object slot "netdp" (role "main"), or, during the
// migration, the deprecated workload_netdp_object -> SetNetdpObject with the file
// delivered by node_file — and can be replaced at runtime; until one is loaded the
// datapath only records state. The secret / MTU / destination hooks stay no-ops.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/cri"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/internal/sigctx"
	"github.com/on-keyday/kscale/logbuf"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/stat"
	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/egresslog"
	"github.com/on-keyday/kscale/workload/netdp"
	"github.com/on-keyday/kscale/workload/podnet"
	"github.com/prometheus/client_golang/prometheus"
)

var domain = "kscale.local"

func main() {
	logger := logbuf.NewStderrLogger(os.Stderr, slog.LevelInfo)
	fs := flag.NewFlagSet("workloadagent", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:9443", "control-plane UDP address")
	dataDir := fs.String("data", "/tmp/kscale-ca", "dir holding the workload bootstrap token / saved cert, and the pods' /etc/hosts files (pod_hosts/), so the runtime must see it at the same path")
	requireCAPin := client.RequireCAPinFlag(fs)
	keyStore := client.KeyStoreFlag(fs)
	node := fs.String("node", "node1", "this workload node's name")
	criSocket := fs.String("cri-socket", "/run/containerd/containerd.sock", "CRI (containerd) unix socket")
	convergeEvery := fs.Duration("converge-interval", 30*time.Second, "periodic reconcile interval (restart policy + crash healing)")
	volumeRoot := fs.String("volume-root", "", "directory container volumes are created under (default: volumes/ beside --data). Never mount it into a container")
	secretRoot := fs.String("secret-root", workload.DefaultSecretRoot, "directory the containers' secret_files are written under, 0700 and the agent's own; created if missing and the agent may (under /run only root may: RuntimeDirectory= in its unit). On a tmpfs (else a container with secret_files is not created), at the same path for the runtime, and this agent's alone: it deletes the files there that belong to no container of its runtime. After a change of this flag what is under the old directory stays until a reboot. Never mount it into a container")
	logRoot := fs.String("log-root", "", "directory the containers' stdout / stderr are kept under, one directory per container (default: logs/ beside --data; \"none\" keeps no logs). A directory of the agent's own (owned by its user, writable by no one else), on a filesystem the runtime sees at the same path: the agent deletes the log files of every directory there that belongs to no declared container. Never mount it into a container. A running container keeps the file it was created with: after a change of this flag its log is neither rotated nor read until it is recreated")
	logMaxSize := fs.Int64("log-max-size", workload.DefaultLogMaxSize, "rotate a container's log file once it reaches this many bytes (0 or less: not for its size; a file the agent cannot read is rotated at any size; checked on every converge, so a file can exceed it by what the container writes in one --converge-interval)")
	logMaxFiles := fs.Int("log-max-files", workload.DefaultLogMaxFiles, "log files kept per container, the one being written included (minimum 2); the disk a container's logs can take is about this times --log-max-size")
	cgroupParent := fs.String("cgroup-parent", "", "cgroup parent of every container's pod sandbox (CRI CgroupParent). Must match the runtime's cgroup driver: a systemd slice such as kscale.slice when the runtime uses SystemdCgroup, a cgroupfs path otherwise. Empty = the runtime's default (a bare cgroupfs path, which runc's systemd driver rejects)")
	pullTimeout := fs.Duration("pull-timeout", 30*time.Minute, "upper bound on one image pull (pulls run in the background on their own CRI connection; a stalled download is also cut by containerd's own progress timeout)")
	fileDir := fs.String("file-dir", "", "node-local file store (default <data>/dp_files)")
	domainFlag := fs.String("ca-domain", domain, "CA domain — must match the control plane's --ca-domain")
	podSubnetFile := fs.String("pod-subnet-file", "", "where this node's pod subnet (pod_subnet, from the control plane) is written for the CNI plugin, which reads it when its config sets the same path as subnetFile (default <data>/pod_subnet)")
	netdpPinDir := fs.String("netdp-pin-dir", "", "pin the eBPF datapath's links, programs and maps here, so the pods' network keeps running across an agent restart and the restarted agent takes it over (empty: not pinned; the pods are fenced from the agent's exit until its object loads again). A directory on a bpffs, owned by the agent's user and writable by no one else (created 0700 if missing); one that is not is fatal. Removing it fences the pods (do so when turning pinning off)")
	netdpObj := fs.String("netdp-obj", "", "load this eBPF datapath object at boot (dev/test). Normally the object comes from the control plane (dp_object slot netdp), which replaces this one once it arrives, or once the last one it sent is restored (--restore-after). Loading needs CAP_BPF + CAP_NET_ADMIN")
	restoreAfter := fs.Duration("restore-after", time.Minute, "if the control plane has sent no container set this long after startup, run the last set it sent, kept in <data>/"+recordFile+" (which holds the workload_secret values those containers use), and load the pod network's datapath as the control plane last declared it (its dp_object, interface, VIP and l4lb sources, kept in <data>/applied.workload.json) if no connection to the control plane has stayed up by then. The pods' egress is what those containers declare. Peer ports across nodes stay closed until the control plane connects. 0 disables and deletes both files, and with them <data>/"+rolloutFile+" (the last healthy declaration of each container, secret values included): an update_deadline then has nothing to roll back to after an agent restart")
	restoreMaxAge := fs.Duration("restore-max-age", 7*24*time.Hour, "do not restore a container set or datapath the control plane last confirmed longer ago than this (0 = no limit)")
	usageInterval := fs.Duration("usage-interval", 15*time.Second, "how often the containers' CPU and memory use, throttling, OOM kills and OOM score are measured for /metrics (docs/container-usage.md); 0 = never")
	diskInterval := fs.Duration("disk-interval", time.Minute, "how often the containers' writable layers and the volumes are measured, for container get, container volumes, /metrics and disk_limit_bytes (docs/container-disk.md). Longer after a pass that took long: a pass walks every file of every volume, up to 30s for each volume; 0 = never")
	gcPolicy := workload.DefaultImageGCPolicy
	fs.DurationVar(&gcPolicy.Interval, "image-gc-interval", gcPolicy.Interval, "how often to look whether the filesystem of the container images is nearly full, and then remove images that nothing uses or declares (docs/container-image-gc.md); 0 = never")
	fs.IntVar(&gcPolicy.HighPercent, "image-gc-high-percent", gcPolicy.HighPercent, "remove unused images once this much of that filesystem is in use")
	fs.IntVar(&gcPolicy.LowPercent, "image-gc-low-percent", gcPolicy.LowPercent, "and go on until no more than this much is")
	fs.DurationVar(&gcPolicy.MinUnused, "image-gc-min-unused", gcPolicy.MinUnused, "do not remove an image that was in use, or came to the node, less than this long ago (as seen every --image-gc-interval, and counted anew when the agent starts)")
	egressLogDir := fs.String("egress-log-dir", "", "directory for the record of whose the pods' egress sessions were (docs/egress-owner.md), the agent's own (default <data>/egress_log; \"none\" records nothing)")
	egressLog := egresslog.Options{}
	fs.Int64Var(&egressLog.MaxBytes, "egress-log-max-bytes", 256<<20, "size of that record; beyond it the oldest sessions of the container with the most go. About 150 bytes each")
	fs.DurationVar(&egressLog.Keep, "egress-log-keep", 30*24*time.Hour, "how long that record keeps a session, to about a thirtieth")
	_ = fs.Parse(os.Args[1:])
	domain = *domainFlag

	ctx, stop := sigctx.Context()
	defer stop()

	// Lazy CRI client — containerd may come up alongside/after the agent; the first
	// RPC that finds it down errors and the next converge retries. Pulls get their
	// own connection: a pull is one RPC that can run for many minutes, and a
	// connection's receive timeout applies to (and on expiry aborts) every call on it.
	criClient := cri.NewClient(*criSocket, logger)
	pullClient := cri.NewClient(*criSocket, logger)
	pullClient.SetReceiveTimeout(*pullTimeout)
	if *volumeRoot == "" {
		*volumeRoot = filepath.Join(filepath.Dir(filepath.Clean(*dataDir)), "volumes")
	}
	if *podSubnetFile == "" {
		*podSubnetFile = filepath.Join(*dataDir, "pod_subnet")
	}
	// The runtime resolves the path too, from its own working directory.
	if abs, err := filepath.Abs(*secretRoot); err != nil || *secretRoot == "" {
		logger.Error("workloadagent: --secret-root", "path", *secretRoot, "error", err)
		os.Exit(1)
	} else {
		*secretRoot = abs
	}
	switch *logRoot {
	case "":
		*logRoot = filepath.Join(filepath.Dir(filepath.Clean(*dataDir)), "logs")
	case "none":
		*logRoot = ""
	}
	if *logRoot != "" {
		// The runtime resolves the path too, from its own working directory.
		abs, err := filepath.Abs(*logRoot)
		if err != nil {
			logger.Error("workloadagent: log root", "error", err)
			os.Exit(1)
		}
		*logRoot = abs
	}
	// The datapath records state from boot; its object arrives from the CP (or
	// --netdp-obj). A boot object that cannot load is fatal: silently running
	// without it would leave every pod-network port unreachable.
	var dpOpts []netdp.Option
	if l := openEgressLog(*egressLogDir, *dataDir, egressLog, logger); l != nil {
		dpOpts = append(dpOpts, netdp.WithEgressLog(l))
	}
	var dp *netdp.Datapath
	if *netdpPinDir != "" {
		var err error
		if dp, err = netdp.NewPinned(logger, *netdpPinDir, dpOpts...); err != nil {
			// Fatal, not a fall back to an unpinned datapath: what an
			// earlier run pinned there would keep running beside it,
			// undriven (its ingress ahead of ours on the NIC). Turning
			// pinning off takes removing the directory as well.
			logger.Error("workloadagent: netdp: pin dir", "error", err)
			os.Exit(1)
		}
	}
	if dp == nil {
		dp = netdp.New(logger, dpOpts...)
	}
	defer dp.Close() // a pinned datapath keeps running
	recordPath := filepath.Join(*dataDir, recordFile)
	rolloutPath := filepath.Join(*dataDir, rolloutFile)
	// The runtime resolves the path too, from its own working directory.
	hostsRoot, err := filepath.Abs(filepath.Join(*dataDir, hostsDir))
	if err != nil {
		logger.Error("workloadagent: data dir", "error", err)
		os.Exit(1)
	}
	engineOpts := []workload.Option{workload.WithHostsRoot(hostsRoot), workload.WithPuller(pullClient), workload.WithVolumeRoot(*volumeRoot), workload.WithVolumeRecord(filepath.Join(*dataDir, volumesFile)), workload.WithDiskHoldRecord(filepath.Join(*dataDir, diskHoldsFile)), workload.WithSecretRoot(*secretRoot), workload.WithCgroupParent(*cgroupParent),
		workload.WithLogs(*logRoot, *logMaxSize, *logMaxFiles)}
	if *restoreAfter > 0 {
		engineOpts = append(engineOpts, workload.WithRecord(recordPath), workload.WithRolloutRecord(rolloutPath))
	} else {
		workload.RemoveRecord(recordPath, logger)
		workload.RemoveRecord(rolloutPath, logger)
	}
	engine := newEngine(criClient, dp, logger, engineOpts...)
	defer engine.Close()
	objects := &netdpObjects{
		dp:      dp,
		fileDir: dataplane.ResolveFileDir(dataplane.Config{DataDir: *dataDir, FileDir: *fileDir}),
		logger:  logger,
	}
	if *netdpObj != "" {
		if err := objects.boot(*netdpObj); err != nil {
			logger.Error("workloadagent: netdp", "error", err)
			os.Exit(1)
		}
	}
	local := newLocalSync(logger)
	defer local.close()
	epSync := &endpointSync{engine: engine, dp: dp, local: local, logger: logger}
	remote := &remoteSync{dp: dp, logger: logger}

	// Periodic converge: honour restart=always + heal crashed sandboxes using the
	// last-applied desired set, independent of control-plane pushes. Until the first
	// ApplyContainers arrives the engine leaves the runtime alone, so a restart while
	// the CP is out of reach keeps the node's containers running. Their pod-network
	// ports are not steered (nor local_ports published) until then, or until the
	// recorded set is restored (restoreWhenDue): the endpoints come from the desired
	// specs. A finished image pull
	// triggers one at once so its container starts without waiting a tick.
	safe.Go(logger, "workload-converge", func() {
		t := time.NewTicker(*convergeEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-engine.Wake():
			}
			if err := engine.Converge(ctx); err != nil {
				logger.Warn("workload: periodic converge", "error", err)
			}
			epSync.run(ctx)
		}
	})

	safe.Go(logger, "workload-volume-removals", func() { engine.ResumeRemovals(ctx) })

	// Apart from the converge, which may wait for the runtime.
	guards := &guardWatch{check: dp.Unguarded, every: *convergeEvery, logger: logger, now: time.Now}
	safe.Go(logger, "workload-guard-watch", func() { guards.run(ctx) })

	if *restoreAfter > 0 {
		safe.Go(logger, "workload-restore", func() {
			t := time.NewTimer(*restoreAfter)
			defer t.Stop()
			restoreWhenDue(ctx, engine, t.C, *restoreMaxAge, epSync.run, logger)
		})
	}

	// On a connection of its own, with a receive timeout to match: a runtime that is
	// slow to answer must not cut the calls of a converge.
	var usage *workload.UsageCollector
	if *usageInterval > 0 {
		usageClient := cri.NewClient(*criSocket, logger)
		usageClient.SetReceiveTimeout(10 * time.Second)
		usage = workload.NewUsageCollector(usageClient, *usageInterval, logger)
		safe.Go(logger, "workload-usage", func() { usage.Run(ctx) })
	}

	// Likewise.
	var disk *workload.DiskMeter
	if *diskInterval > 0 {
		diskClient := cri.NewClient(*criSocket, logger)
		diskClient.SetReceiveTimeout(10 * time.Second)
		disk = workload.NewDiskMeter(engine, diskClient, *diskInterval, logger)
		safe.Go(logger, "workload-disk", func() { disk.Run(ctx) })
	}

	// Likewise.
	infoClient := cri.NewClient(*criSocket, logger)
	infoClient.SetReceiveTimeout(10 * time.Second)
	runtimeInfo := workload.NewRuntimeInfo(infoClient, logger)
	safe.Go(logger, "workload-runtime-info", func() { runtimeInfo.Run(ctx) })

	// Likewise. A removal holds up the converge, so it does not get the default timeout.
	var imageGC *workload.ImageGC
	if gcPolicy.Interval != 0 {
		if err := gcPolicy.Validate(); err != nil {
			logger.Error("workloadagent: --image-gc flags", "error", err)
			os.Exit(1)
		}
		gcClient := cri.NewClient(*criSocket, logger)
		gcClient.SetReceiveTimeout(time.Minute)
		imageGC = workload.NewImageGC(engine, gcClient, gcPolicy, logger)
		safe.Go(logger, "workload-image-gc", func() { imageGC.Run(ctx) })
	}

	lc := stat.NewAppLifecycle()
	lc.SetRunning() // operational from boot — the converge loop runs immediately (no start gate)
	hooks := &workloadHooks{logger: logger, promMetrics: &stat.PromMetrics{}, lc: lc, dp: dp, objects: objects, usage: usage, disk: disk, imageGC: imageGC, guards: guards, runtimeInfo: runtimeInfo, leftovers: engine.Leftovers, diskUse: engine.LargestDiskUsers, local: local}
	// conns numbers the connections to the control plane: RegisterExtra runs once
	// per connection, after the previous one has ended (workload.PushOrder.Conn).
	var conns atomic.Uint64
	if err := dataplane.Run(ctx, dataplane.Config{
		Addr:         *addr,
		DataDir:      *dataDir,
		RequireCAPin: *requireCAPin,
		Keys:         *keyStore,
		Node:         *node,
		App:          "workload",
		Domain:       domain,
		FileDir:      *fileDir,
		Hooks:        hooks,
		RegisterExtra: func(mgr *rpc.RPCManager) {
			pb.RegisterWorkloadServiceServer(mgr, &workloadService{engine: engine, sync: epSync, remote: remote, objects: objects, podSubnetFile: *podSubnetFile, conn: conns.Add(1), drops: dp.Drops, egressSessions: dp.EgressSessions, logger: logger})
		},
		Restore: dataplane.RestoreConfig{After: *restoreAfter, MaxAge: *restoreMaxAge,
			// The restored containers may be waiting for the datapath.
			Restored: func() { epSync.run(ctx) }},
		OnConnect: func(connCtx context.Context) {
			if *restoreAfter <= 0 {
				return
			}
			conn := conns.Load() // RegisterExtra numbered this connection just before
			safe.Go(logger, "workload-record-confirm", func() {
				confirmWhileConnected(connCtx, engine, conn, dataplane.RefreshInterval(*restoreMaxAge))
			})
		},
	}, logger); err != nil && ctx.Err() == nil {
		logger.Error("workloadagent exited", "error", err)
		os.Exit(1)
	}
}

// openEgressLog opens the record of the egress sessions in dir ("": under dataDir,
// "none": nil). The pods run without it, so a failure is only logged.
func openEgressLog(dir, dataDir string, opt egresslog.Options, logger *slog.Logger) *egresslog.Log {
	switch dir {
	case "none":
		return nil
	case "":
		dir = filepath.Join(dataDir, "egress_log")
	}
	l, warn, err := egresslog.Open(dir, opt, time.Now())
	if err != nil {
		logger.Error("workloadagent: egress sessions are not recorded", "dir", dir, "error", err)
		return nil
	}
	if warn != nil {
		logger.Error("workloadagent: the record of the egress sessions begins anew", "dir", dir, "error", warn)
	}
	return l
}

// recordFile is the restore record's name in the data dir (workload/record.go).
// Not dataplane.CheckpointPath's name: that file is the substrate's record of
// the Hooks pushes.
const recordFile = "applied.workload.containers.json"

// volumesFile is the volume record's name in the data dir (workload/volumeadmin.go).
const volumesFile = "volumes.workload.json"

// diskHoldsFile is the name in the data dir of the record of the containers stopped for
// their disk use (workload/diskhold.go).
const diskHoldsFile = "disk_holds.workload.json"

// hostsDir is where the pods' /etc/hosts files are in the data dir (workload/podfiles.go).
const hostsDir = "pod_hosts"

// rolloutFile is the rollout record's name in the data dir (workload/rollout.go).
const rolloutFile = "rollout.workload.containers.json"

// recordEngine is the part of workload.Engine the restore record's upkeep uses.
type recordEngine interface {
	Restore(ctx context.Context, maxAge time.Duration) (bool, error)
	ConfirmRecord(conn uint64)
}

// restoreWhenDue waits for due (--restore-after since startup) and then has the
// engine run the recorded container set, which it does only if the control
// plane has sent none by then (workload.Engine.Restore; it logs what it does).
// synced runs after a restore, as after an Apply: the restored pods' endpoints
// go into the datapath, and the pod-network containers it is ready for start.
// A set the control plane sends later replaces the restored one.
func restoreWhenDue(ctx context.Context, engine recordEngine, due <-chan time.Time, maxAge time.Duration, synced func(context.Context), logger *slog.Logger) {
	select {
	case <-ctx.Done():
		return
	case <-due:
	}
	// The engine logs why a record is not used. After a restore the error is
	// the first converge's, which the periodic converge retries.
	restored, err := engine.Restore(ctx, maxAge)
	if !restored {
		return
	}
	if err != nil {
		logger.Warn("workload: converge of the restored set", "error", err)
	}
	synced(ctx)
}

// confirmWhileConnected re-stamps the restore record every interval until
// connCtx (connection conn to the control plane) ends, so the set of a
// connection that stays up does not age past --restore-max-age.
func confirmWhileConnected(connCtx context.Context, engine recordEngine, conn uint64, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-connCtx.Done():
			return
		case <-t.C:
			engine.ConfirmRecord(conn)
		}
	}
}

// workloadService adapts the workload.Engine to the WorkloadService RPC surface.
// One is registered per connection to the control plane.
type workloadService struct {
	pb.UnimplementedWorkloadServiceServer
	engine  *workload.Engine
	sync    *endpointSync
	remote  *remoteSync
	objects *netdpObjects
	// podSubnetFile is where SetPodSubnet writes the node's pod subnet for
	// the CNI plugin.
	podSubnetFile string
	// conn numbers the connection this service answers on (1, 2, ... in the
	// order the agent opened them): the Conn of its pushes' workload.PushOrder.
	conn uint64
	// drops is netdp.Datapath.Drops.
	drops func() ([]netdp.Drop, uint64, error)
	// egressSessions is netdp.Datapath.EgressSessions.
	egressSessions func(context.Context, egresslog.Query) (egresslog.Result, error)

	logger *slog.Logger
}

// SetPodSubnet writes the node's pod subnet (the pod_subnet resource) where the
// CNI plugin reads it on each ADD, or removes the file for "": the plugin then
// allocates from its config's subnet. Pods keep the IPs they have.
func (s *workloadService) SetPodSubnet(ctx context.Context, req *pb.WorkloadServiceSetPodSubnetRequest) (*wkt.Empty, error) {
	if err := podnet.SaveNodeSubnet(s.podSubnetFile, req.Subnet); err != nil {
		return nil, fmt.Errorf("pod subnet: %w", err)
	}
	s.logger.Info("workloadagent: pod subnet set", "subnet", req.Subnet, "file", s.podSubnetFile)
	return &wkt.Empty{}, nil
}

func (s *workloadService) SetNetdpObject(ctx context.Context, req *pb.WorkloadServiceSetNetdpObjectRequest) (*wkt.Empty, error) {
	if err := s.objects.set(req.Object); err != nil {
		return nil, err
	}
	return &wkt.Empty{}, nil
}

// netdpLoader is the part of netdp.Datapath the object sources drive.
type netdpLoader interface {
	LoadObject(path string) error
	Unload() error
}

// netdpObjects decides which object the datapath runs. Precedence, highest
// first: the dp_object slot "netdp", the deprecated workload_netdp_object, the
// --netdp-obj boot object. Each source replaces whatever runs when it arrives,
// except that while the dp_object slot is loaded workload_netdp_object is ignored
// (with a WARN): both declared for one node is the migration's middle step, and
// dp_object is the one that stays.
//
// workload_netdp_object names a file in the node's file store and loads it — at
// once if the file is there, else when node_file delivers it (the two reconciles
// are independent, so the selection can win the race). A file arriving under the
// currently loaded name reloads it, so the datapath can also be replaced by
// re-sending the same name with new content.
type netdpObjects struct {
	dp      netdpLoader
	fileDir string
	logger  *slog.Logger

	mu         sync.Mutex
	want       string // workload_netdp_object's selected name
	current    string // loaded workload_netdp_object name ("" when another source runs)
	slotLoaded bool   // the dp_object slot runs its set
}

// boot loads the --netdp-obj object, before the agent connects: the lowest
// precedence, replaced by whichever control-plane source arrives.
func (o *netdpObjects) boot(path string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.dp.LoadObject(path)
}

func (o *netdpObjects) set(name string) error {
	if name == "" {
		return nil // nothing selected: keep whatever runs
	}
	// A bare file-store name only: the path is joined under fileDir and must not
	// climb out of it.
	if !filepath.IsLocal(name) || filepath.Base(name) != name {
		return fmt.Errorf("netdp object %q: want a file name in the node file store", name)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.want = name
	if o.slotLoaded {
		o.logger.Warn("netdp: workload_netdp_object ignored: dp_object declares slot netdp for this node (workload_netdp_object is deprecated; delete it)", "object", name)
		return nil
	}
	if name == o.current {
		return nil
	}
	path := filepath.Join(o.fileDir, name)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		o.logger.Info("netdp: object selected; waiting for the file", "object", name)
		return nil
	}
	return o.loadLocked(name)
}

func (o *netdpObjects) fileReceived(name string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if name != o.want || o.slotLoaded {
		return
	}
	if err := o.loadLocked(name); err != nil {
		o.logger.Error("netdp: load on file arrival", "object", name, "error", err)
		// The datapath does not run the file's content, and an unchanged file is not
		// sent again: the next push of the selection (on every connect) must try it.
		o.current = ""
	}
}

func (o *netdpObjects) loadLocked(name string) error {
	if err := o.dp.LoadObject(filepath.Join(o.fileDir, name)); err != nil {
		return err
	}
	o.current = name
	return nil
}

// Adopted reports whether the datapath runs what a pinned earlier run left
// (dataplane.AdoptedSlot).
func (s netdpSlot) Adopted() bool {
	a, ok := s.o.dp.(interface{ Adopted() bool })
	return ok && a.Adopted()
}

// netdpSlotRole is the one role a dp_object set for slot "netdp" has.
const netdpSlotRole = "main"

// netdpSlot is the dp_object slot "netdp" (dataplane.ObjectSlot).
type netdpSlot struct{ o *netdpObjects }

// Load runs the set's "main" object. On failure the datapath keeps what it ran
// (LoadObject swaps only once the new object is ready).
func (s netdpSlot) Load(files map[string]string) error {
	path, ok := files[netdpSlotRole]
	if !ok || len(files) != 1 {
		roles := make([]string, 0, len(files))
		for r := range files {
			roles = append(roles, r)
		}
		sort.Strings(roles)
		return fmt.Errorf("slot netdp takes exactly one file, role %q; got roles %q", netdpSlotRole, roles)
	}
	o := s.o
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.dp.LoadObject(path); err != nil {
		return err
	}
	o.slotLoaded, o.current = true, ""
	if o.want != "" {
		o.logger.Warn("netdp: dp_object slot netdp replaces workload_netdp_object (deprecated; delete it)", "ignored", o.want)
	}
	return nil
}

// Unload runs when no dp_object declares slot netdp for this node any more. It
// fences the pods instead of detaching: netdp also holds the pods' egress
// default-deny, and a detached datapath would let pods reach the node and the
// LAN (see netdp.Datapath.Unload). A workload_netdp_object still declared for
// the node loads again on its next push (the CP re-sends it on change and on
// connect), not from the name remembered here: that name may have been deleted
// while dp_object was in force, and the agent is not told of deletions. So the
// node stays fenced until that push — also when, on a reconnect, the push came
// just before the SyncObjects that unloads the slot (then until the next change
// or reconnect). Fenced is the safe side; migration deletes the
// workload_netdp_object, not the dp_object.
func (s netdpSlot) Unload() error {
	o := s.o
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.dp.Unload(); err != nil {
		return err
	}
	o.slotLoaded, o.current, o.want = false, "", ""
	return nil
}

// newEngine is the workload engine over rt, holding every pod-network container
// until dp reports its pod network ready: endpointSync.run pushes the pod into
// dp, then starts it (Engine.StartReady). Started before, the container would
// run behind the CNI plugin's guard alone (its first connections dropped, the
// VIP not steered to it), and with no object loaded, without a network at all.
func newEngine(rt workload.Runtime, dp podReadiness, logger *slog.Logger, opts ...workload.Option) *workload.Engine {
	return workload.NewEngine(rt, logger, append(opts, workload.WithNetworkGate(dp.PodReady))...)
}

// podReadiness is the readiness check of netdp.Datapath.
type podReadiness interface {
	PodReady(sandboxID string, podIP netip.Addr) error
}

// endpointDatapath is the part of netdp.Datapath endpointSync drives.
type endpointDatapath interface {
	SetLocalAddrs([]netip.Addr) error
	SetEndpoints([]workload.Endpoint) error
	DropAdoptedRemote()
	SweepSNAT() (netdp.SweepStats, error)
	Confirm(at uint64) error
	LocalReady(sandboxID string) error
	Ports() ([]string, error)
}

// endpointSync pushes the engine's running pod endpoints into the datapath,
// then starts the pod-network containers whose datapath is in place. It runs
// after every Apply and periodic converge, so a pod that just got its IP (or
// went away) is reflected within one converge interval.
type endpointSync struct {
	engine *workload.Engine
	dp     endpointDatapath
	local  *localSync
	logger *slog.Logger

	mu   sync.Mutex // run is called from the converge loop and the RPC handler
	last string

	// eps is the endpoint set of the last SetEndpoints (hasEps: there was
	// one), for ListPodEndpoints. Its own lock: a reader must not wait for a
	// running sync.
	epsMu  sync.Mutex
	eps    []workload.Endpoint
	hasEps bool

	confirms confirmations
}

// synced is the pods the datapath was last synced with; ok is false before the
// first sync.
func (s *endpointSync) synced() (eps []workload.Endpoint, ok bool) {
	s.epsMu.Lock()
	defer s.epsMu.Unlock()
	return s.eps, s.hasEps
}

func (s *endpointSync) run(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.engine.Known() {
		// No desired set yet (a restarted agent before its control plane
		// answers, or the recorded set is restored): the engine reports no
		// endpoint, and syncing that would
		// empty the pod maps of a datapath taken over from the previous
		// agent (netdp.NewPinned). What runs is left as it is, as the engine
		// leaves the containers; only the sessions that are over are freed
		// (the tables are not LRU, and the agent may wait long).
		if _, err := s.dp.SweepSNAT(); err != nil {
			s.logger.Warn("netdp: egress session sweep", "error", err)
		}
		return
	}
	token := s.engine.SyncToken()
	eps, set, err := s.engine.EndpointsOf(ctx)
	if err != nil {
		s.logger.Warn("netdp: endpoints", "error", err)
	}
	if skipEndpointSync(eps, err) {
		return // keep the last state; the next converge retries (and starts)
	}
	if addrs, err := nodeIPv4Addrs(); err != nil {
		s.logger.Warn("netdp: node addresses", "error", err)
	} else if err := s.dp.SetLocalAddrs(addrs); err != nil {
		s.logger.Warn("netdp: node addresses", "error", err)
	}
	// A datapath taken over from the previous agent keeps what it holds
	// between nodes (the remote endpoints come only from the control plane)
	// while the set synced is a restored one that it had been synced with.
	// Any other set may have withdrawn a peer the datapath still lets in,
	// which the datapath cannot tell: then nothing is kept. Read after the
	// endpoints: a set that replaced the restored one in between drops it.
	if !s.engine.RestoredSynced() {
		s.dp.DropAdoptedRemote()
	}
	s.confirms.syncing(set)
	if err := s.dp.SetEndpoints(eps); err != nil {
		s.logger.Warn("netdp: sync", "error", err)
	} else {
		// Nothing an earlier set allowed is left in the datapath.
		s.engine.MarkSynced(token)
	}
	// Whatever SetEndpoints reported: the datapath refuses the confirmation if it
	// could not take the declarations. Before StartReady: a container whose egress
	// depends on it starts with it.
	s.confirms.synced(set)
	s.applyConfirmation()
	// Reported to the control plane from here on, also after an error: that
	// is about single endpoints, and the pod IPs stand either way.
	s.epsMu.Lock()
	s.eps, s.hasEps = eps, true
	s.epsMu.Unlock()
	// Free the egress sessions that are over (the tables are not LRU) and
	// apply the per-pod session quota.
	if st, err := s.dp.SweepSNAT(); err != nil {
		s.logger.Warn("netdp: egress session sweep", "error", err)
	} else if st.OverQuota > 0 {
		s.logger.Warn("netdp: pods over their egress session quota open no new session", "pods", st.OverQuota, "sessions", st.Live)
	} else if st.LearnFull > 0 {
		s.logger.Warn("netdp: pods hold as many addresses learned from DNS as they may; new ones are not reachable by name", "pods", st.LearnFull, "learned", st.Learned)
	}
	// After the datapath sync, so the egress fence is attached before any host
	// route or relay exists (LocalReady checks it per pod).
	if s.local != nil {
		s.engine.ReportLocalPorts(s.local.run(eps, s.dp.LocalReady))
	}
	if ports, err := s.dp.Ports(); err == nil {
		if cur := fmt.Sprint(ports); cur != s.last {
			s.logger.Info("netdp: steered ports", "ports", ports)
			s.last = cur
		}
	}
	// Last: a created pod-network container starts only once the sync above
	// put its pod into the datapath (the engine asks netdp.PodReady).
	if err := s.engine.StartReady(ctx); err != nil {
		s.logger.Warn("workload: start pod-network containers", "error", err)
	}
}

func (s *workloadService) ApplyContainers(ctx context.Context, req *pb.WorkloadServiceApplyContainersRequest) (*wkt.Empty, error) {
	at, clockErr := netdp.BootTime() // the set was current no later than now
	secrets := make(map[string]workload.Secret, len(req.Secrets))
	for _, sec := range req.Secrets {
		secrets[sec.Name] = workload.Secret{Value: sec.Value, Tag: sec.Tag}
	}
	specs := make([]workload.Spec, 0, len(req.Containers))
	for _, c := range req.Containers {
		// Each spec carries only the secrets it references (a missing one stays
		// missing: the engine refuses that container's create).
		var own map[string]workload.Secret
		for _, name := range workload.SecretNames(c.SecretEnv, c.SecretFiles, c.ImagePullSecret) {
			if sec, ok := secrets[name]; ok {
				if own == nil {
					own = map[string]workload.Secret{}
				}
				own[name] = sec
			}
		}
		specs = append(specs, specFromProto(c, own))
	}
	order := workload.PushOrder{Conn: s.conn, Gen: req.Generation}
	s.sync.confirms.arrived(order, specs)
	if clockErr != nil {
		s.logger.Warn("workload: push not taken as a confirmation", "error", clockErr)
	} else {
		s.sync.confirms.heard(order, at)
	}
	// The generation counts the changes for all nodes, so most pushes bring a node the
	// set it has. The datapath is confirmed for those here, not after ApplyAt: that waits
	// for a converge, which may wait for the runtime.
	s.sync.applyConfirmation()
	err := s.engine.ApplyAt(ctx, order, specs)
	if errors.Is(err, workload.ErrStalePush) {
		// A newer push went through while this one waited: nothing changed. The
		// caller is usually gone (its connection dropped); the error reaches the
		// control plane's status otherwise.
		s.logger.Warn("workload: older ApplyContainers not applied", "error", err)
		return nil, err
	}
	s.sync.run(ctx) // also after a partial failure: the converged part is live
	if err != nil {
		return nil, err
	}
	return &wkt.Empty{}, nil
}

// specFromProto is the engine's spec for a pushed container. Every field of
// the wire spec must reach the engine: Features reports all of them as known
// (TestSpecFromProtoCarriesEveryField).
func specFromProto(c *pb.WorkloadServiceContainerSpec, secrets map[string]workload.Secret) workload.Spec {
	return workload.Spec{
		Name:         c.Name,
		Image:        c.Image,
		Command:      c.Command,
		Args:         c.Args,
		Env:          c.Env,
		Mounts:       c.Mounts,
		Restart:      c.Restart,
		Network:      c.Network,
		Ports:        c.Ports,
		Volumes:      c.Volumes,
		Devices:      c.Devices,
		Capabilities: c.Capabilities,
		EnvFiles:     c.EnvFiles,
		StopTimeout:  c.StopTimeout,
		LocalPorts:   c.LocalPorts,
		Egress:       c.Egress,
		PeerPorts:    c.PeerPorts,

		CPULimitMillicores: c.CpuLimitMillicores,
		MemoryLimitBytes:   c.MemoryLimitBytes,
		SecretEnv:          c.SecretEnv,
		SecretFiles:        c.SecretFiles,
		Secrets:            secrets,
		UpdateDeadline:     c.UpdateDeadline,
		Revision:           c.Revision,
		Seccomp:            c.Seccomp,
		UserNamespace:      c.UserNamespace,
		RunAs:              c.RunAs,
		NoNewPrivs:         c.NoNewPrivs,
		ReadonlyRootfs:     c.ReadonlyRootfs,
		IdentityDir:        c.IdentityDir,
		DNS:                c.Dns,
		ImagePullSecret:    c.ImagePullSecret,
		EgressMaxAge:       c.EgressMaxAge,
		PeerGroupPorts:     c.PeerGroupPorts,
		PeerGroupMembers:   c.PeerGroupMembers,
		PidsLimit:          c.PidsLimit,
		RuntimeHandler:     c.RuntimeHandler,
		ApparmorProfile:    c.ApparmorProfile,
		DiskLimitBytes:     c.DiskLimitBytes,
		DiskLimitAction:    c.DiskLimitAction,
	}
}

// containerSpecFields is every WorkloadServiceContainerSpec field number this
// build's generated code decodes, read from the generated type itself.
var containerSpecFields = sync.OnceValues(func() ([]uint32, error) {
	fields, err := pb.KnownFields[pb.WorkloadServiceContainerSpec]()
	if err != nil {
		return nil, err
	}
	out := make([]uint32, 0, len(fields))
	for _, f := range fields {
		out = append(out, uint32(f.Number))
	}
	return out, nil
})

// Features reports what this agent understands, so the control plane does not
// send it a container whose spec it would decode only in part.
func (s *workloadService) Features(ctx context.Context, _ *wkt.Empty) (*pb.WorkloadServiceFeaturesResponse, error) {
	fields, err := containerSpecFields()
	if err != nil {
		return nil, err
	}
	return &pb.WorkloadServiceFeaturesResponse{ContainerSpecFields: fields}, nil
}

// NewIdentityKey makes the key of a container's identity; the private half stays here.
func (s *workloadService) NewIdentityKey(ctx context.Context, req *pb.WorkloadServiceNewIdentityKeyRequest) (*pb.WorkloadServiceNewIdentityKeyResponse, error) {
	if req.Spec == nil {
		return nil, errors.New("no container spec")
	}
	secrets := make(map[string]workload.Secret, len(req.Secrets))
	for _, sec := range req.Secrets {
		secrets[sec.Name] = workload.Secret{Tag: sec.Tag}
	}
	pub, ended, err := s.engine.NewIdentityKey(ctx, specFromProto(req.Spec, secrets))
	if err != nil {
		return nil, err
	}
	return &pb.WorkloadServiceNewIdentityKeyResponse{PublicKey: pub, Ended: ended}, nil
}

// InstallIdentity puts the certificate the control plane made for that key where the
// container reads it.
func (s *workloadService) InstallIdentity(ctx context.Context, req *pb.WorkloadServiceInstallIdentityRequest) (*wkt.Empty, error) {
	if err := s.engine.InstallIdentity(req.Container, req.Certificate, req.CaCertificate); err != nil {
		return nil, err
	}
	s.logger.Info("workloadagent: container identity installed", "name", req.Container)
	return &wkt.Empty{}, nil
}

func (s *workloadService) ListContainers(ctx context.Context, _ *wkt.Empty) (*pb.WorkloadServiceListContainersResponse, error) {
	statuses, err := s.engine.List(ctx)
	if err != nil {
		return nil, err
	}
	resp := &pb.WorkloadServiceListContainersResponse{}
	for _, st := range statuses {
		cs := &pb.WorkloadServiceContainerStatus{
			Name:         st.Name,
			ContainerId:  st.ContainerID,
			Image:        st.Image,
			ImageDigest:  st.ImageDigest,
			ImageId:      st.ImageID,
			State:        st.State,
			PodSandboxId: st.PodSandboxID,
			PullState:    st.Pull.State,
			PullImage:    st.Pull.Image,
			PullError:    st.Pull.Error,

			CpuQuota:         st.Limits.CPUQuota,
			CpuPeriod:        st.Limits.CPUPeriod,
			MemoryLimitBytes: st.Limits.Memory,
			PidsLimit:        st.Limits.Pids,
			LimitsError:      st.LimitsError,

			RestartCount: uint32(st.Restarts),

			WritableLayerBytes:            st.Layer.Bytes,
			WritableLayerMeasuredAtUnixMs: unixMs(st.Layer.At),
			WritableLayerError:            st.Layer.Error,
		}
		for _, v := range st.Volumes {
			cs.VolumeUse = append(cs.VolumeUse, &pb.WorkloadServiceVolumeUse{
				Name: v.Name, ReadOnly: v.ReadOnly, UsedBytes: v.Bytes, MeasuredAtUnixMs: unixMs(v.At), Error: v.Error,
			})
		}
		if !st.Pull.RetryAt.IsZero() {
			cs.PullRetryAtUnixMs = st.Pull.RetryAt.UnixMilli()
		}
		if !st.LastExit.FinishedAt.IsZero() {
			cs.LastExitCode = st.LastExit.Code
			cs.LastExitReason = st.LastExit.Reason
			cs.LastFinishedAtUnixMs = st.LastExit.FinishedAt.UnixMilli()
		}
		if !st.RestartAt.IsZero() {
			cs.RestartAtUnixMs = st.RestartAt.UnixMilli()
		}
		cs.UpdateState, cs.UpdateReason = st.Update.State, st.Update.Reason
		if !st.Update.Deadline.IsZero() {
			cs.UpdateDeadlineUnixMs = st.Update.Deadline.UnixMilli()
		}
		for _, p := range st.Problems {
			cs.Problems = append(cs.Problems, &pb.WorkloadServiceContainerProblem{
				Area: p.Area, Reason: p.Reason, Message: p.Message,
				SinceUnixMs: p.Since.UnixMilli(), Failures: uint32(p.Failures),
			})
		}
		resp.Containers = append(resp.Containers, cs)
	}
	return resp, nil
}

// ReadContainerLog returns the end of one container's log file. It names the
// container in the agent's log, not the content.
func (s *workloadService) ReadContainerLog(ctx context.Context, req *pb.WorkloadServiceReadContainerLogRequest) (*pb.WorkloadServiceReadContainerLogResponse, error) {
	data, more, err := s.engine.TailLog(req.Name, int(min(req.MaxBytes, workload.MaxLogTail)))
	if err != nil {
		return nil, fmt.Errorf("container %q: %w", req.Name, err)
	}
	s.logger.Info("workloadagent: container log read", "name", req.Name, "bytes", len(data))
	return &pb.WorkloadServiceReadContainerLogResponse{Data: data, More: more}, nil
}

// ListDrops reports what the pod-network datapath dropped lately.
func (s *workloadService) ListDrops(context.Context, *wkt.Empty) (*pb.WorkloadServiceListDropsResponse, error) {
	drops, unrecorded, err := s.drops()
	if err != nil {
		return nil, err
	}
	resp := &pb.WorkloadServiceListDropsResponse{Unrecorded: unrecorded}
	addr := func(a netip.Addr) string {
		if !a.IsValid() {
			return ""
		}
		return a.String()
	}
	for _, d := range drops {
		resp.Drops = append(resp.Drops, &pb.WorkloadServiceDrop{
			Container: d.Endpoint, Reason: d.Reason,
			Src: addr(d.Src), Dst: addr(d.Dst), Proto: uint32(d.Proto),
			SrcPort: uint32(d.SrcPort), DstPort: uint32(d.DstPort), TcpFlags: uint32(d.TCPFlags),
			Packets: d.Packets, FirstUnixMs: d.First.UnixMilli(), LastUnixMs: d.Last.UnixMilli(),
		})
	}
	return resp, nil
}

// FindEgressSessions says which containers sent from an address and port of the node.
func (s *workloadService) FindEgressSessions(ctx context.Context, req *pb.WorkloadServiceFindEgressSessionsRequest) (*pb.WorkloadServiceFindEgressSessionsResponse, error) {
	if req.Port == 0 || req.Port > 65535 || req.RemotePort > 65535 {
		return nil, fmt.Errorf("port %d, remote port %d: not a port", req.Port, req.RemotePort)
	}
	addr, err := netip.ParseAddr(req.Addr)
	if err != nil {
		return nil, err
	}
	q := egresslog.Query{Addr: netip.AddrPortFrom(addr, uint16(req.Port)), From: time.UnixMilli(req.FromUnixMs), To: time.UnixMilli(req.ToUnixMs)}
	if req.RemoteAddr != "" {
		remote, err := netip.ParseAddr(req.RemoteAddr)
		if err != nil {
			return nil, err
		}
		q.Remote = netip.AddrPortFrom(remote, uint16(req.RemotePort))
	}
	r, err := s.egressSessions(ctx, q)
	if err != nil {
		return nil, err
	}
	resp := &pb.WorkloadServiceFindEgressSessionsResponse{KnownAddr: r.KnownAddr, Unknown: r.Unknown}
	for _, e := range r.Sessions {
		p := &pb.WorkloadServiceEgressSession{
			Container: e.Owner.Container, SandboxId: e.Owner.Sandbox, PodIp: e.Owner.PodIP.String(), PodPort: uint32(e.PodPort),
			Proto: uint32(e.Proto), RemoteAddr: e.Remote.Addr().String(), RemotePort: uint32(e.Remote.Port()),
			LastUnixMs: e.Last.UnixMilli(), Open: e.Open, Moved: e.Moved,
		}
		if !e.First.IsZero() {
			p.FirstUnixMs = e.First.UnixMilli()
		}
		resp.Sessions = append(resp.Sessions, p)
	}
	return resp, nil
}

// unixMs is t on the wire, where 0 is no time.
func unixMs(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// ListVolumes reports the volumes on this node.
func (s *workloadService) ListVolumes(ctx context.Context, _ *wkt.Empty) (*pb.WorkloadServiceListVolumesResponse, error) {
	vols, err := s.engine.Volumes(ctx)
	if err != nil {
		return nil, err
	}
	resp := &pb.WorkloadServiceListVolumesResponse{}
	for _, v := range vols {
		resp.Volumes = append(resp.Volumes, &pb.WorkloadServiceVolume{
			Name: v.Name, UsedBy: v.UsedBy, LastContainer: v.LastContainer, LastGivenUnixMs: unixMs(v.LastGiven), CreatedUnixMs: unixMs(v.Created),
			Problem: v.Problem, Leftover: v.Leftover, Deleting: v.Deleting, DeleteError: v.DeleteError,
			UsedBytes: v.Use.Bytes, MeasuredAtUnixMs: unixMs(v.Use.At), UseError: v.Use.Error,
		})
	}
	return resp, nil
}

// PermitVolumeDeletion gives out what DeleteVolume of the volume needs.
func (s *workloadService) PermitVolumeDeletion(_ context.Context, req *pb.WorkloadServicePermitVolumeDeletionRequest) (*pb.WorkloadServicePermitVolumeDeletionResponse, error) {
	return &pb.WorkloadServicePermitVolumeDeletionResponse{Permit: s.engine.PermitVolumeDeletion(req.Name)}, nil
}

// DeleteVolume deletes a volume that nothing uses.
func (s *workloadService) DeleteVolume(ctx context.Context, req *pb.WorkloadServiceDeleteVolumeRequest) (*pb.WorkloadServiceDeleteVolumeResponse, error) {
	finished, left, err := s.engine.DeleteVolume(ctx, req.Name, req.Permit)
	if err != nil {
		return nil, err
	}
	return &pb.WorkloadServiceDeleteVolumeResponse{Unfinished: !finished, Left: left}, nil
}

// workloadHooks satisfies dataplane.Hooks (and dataplane.FileReceiver,
// dataplane.ObjectSlots, dataplane.Restorable). VIP /
// interface / remote feed the pod-network datapath's state (applied once an
// object is loaded); the rest are no-ops (no l4lb/popcache dataplane here).
type workloadHooks struct {
	logger  *slog.Logger
	dp      *netdp.Datapath
	objects *netdpObjects
	// promMetrics is the node's prometheus surface. The workload agent has no
	// app-specific counters, but a NON-NIL PromMetrics is what makes the substrate
	// register the /metrics (StreamMagicHTTP) handler; returning nil leaves the CP's
	// ScrapeMetrics dialing a stream that closes immediately (read metrics response:
	// unexpected EOF). It still carries the shared host/process/go telemetry the
	// substrate collects. (Same fix as the router controller, kscale 5b94c82.)
	promMetrics *stat.PromMetrics
	// lc carries the app-lifecycle status the CP reports as a node's app_status.
	// Unlike l4lb/popcache, the workload agent has no start gate (no --auto-start,
	// no StartDataplane), so its Start hook is never called — it's operational from
	// boot (the converge loop runs immediately). We therefore set it Running at
	// construction; without this Stats() reports nothing and the CP shows "Unknown".
	lc *stat.AppLifecycle
	// usage measures the containers (nil = --usage-interval 0).
	usage *workload.UsageCollector
	// disk measures the writable layers and the volumes (nil = --disk-interval 0).
	disk *workload.DiskMeter
	// imageGC removes unused images (nil = --image-gc-interval 0).
	imageGC *workload.ImageGC
	// guards looks for pods without the CNI plugin's guard.
	guards *guardWatch
	// local is the relay of the local_ports.
	local *localSync
	// runtimeInfo knows the versions and the readiness of the container runtime.
	runtimeInfo *workload.RuntimeInfo
	// leftovers is what is left of deleted volumes (nil = nothing).
	leftovers func() *pbstat.DeletedVolumesStat
	// diskUse is what uses the most disk (nil = not known).
	diskUse func() *pbstat.DiskUseStat
}

func (h *workloadHooks) DpType() string                            { return "workload" }
func (h *workloadHooks) Start(ctx context.Context) error           { h.lc.SetRunning(); return nil }
func (h *workloadHooks) Stop() error                               { h.lc.SetStopped(); return nil }
func (h *workloadHooks) SyncSecret(dataplane.SecretConfig) error   { return nil }
func (h *workloadHooks) UpdateMtu(uint16) error                    { return nil }
func (h *workloadHooks) SetServerID(uint32)                        {}
func (h *workloadHooks) UpdateDestinations([]stat.DestEntry) error { return nil }

// RestoresAppliedConfig opts in to dataplane.Restorable: after a node reboot
// without the control plane, the substrate replays the interface, the VIP and
// the l4lb fronts and loads the slot's object, which is all the datapath needs
// besides the pods; those come from the restored container set (restoreWhenDue),
// their egress allows included. Not restored: a workload_netdp_object
// (deprecated), and the remote endpoints of peer ports across nodes: the pods of
// a rebooted node have new addresses, and the other nodes' may have too.
func (h *workloadHooks) RestoresAppliedConfig() {}

// RestoreOmits: this agent has no use for the QUIC-LB secret and no start gate.
func (h *workloadHooks) RestoreOmits() dataplane.RestoreOmits {
	return dataplane.RestoreOmits{Secret: true, Run: true}
}

var _ dataplane.Restorable = (*workloadHooks)(nil)

func (h *workloadHooks) UpdateVip(vip netip.Addr, _ bool) error {
	if !vip.IsValid() {
		return nil
	}
	return h.dp.SetVIP(vip)
}

func (h *workloadHooks) RemoveVip(vip netip.Addr) error { return h.dp.RemoveVIP(vip) }

func (h *workloadHooks) BindInterface(iface string) error {
	return h.dp.BindInterface(iface)
}

// OnFileReceived lets a selected datapath object load once node_file delivers it.
func (h *workloadHooks) OnFileReceived(name string) { h.objects.fileReceived(name) }

// ObjectSlots offers the datapath to dp_object as slot "netdp".
func (h *workloadHooks) ObjectSlots() map[string]dataplane.ObjectSlot {
	return map[string]dataplane.ObjectSlot{"netdp": netdpSlot{h.objects}}
}

// UpdateRemote receives the l4lb fronts (peering l4lb -> workload): the only
// sources whose IPIP the datapath will decap.
func (h *workloadHooks) UpdateRemote(remotes []stat.DestEntry) error {
	srcs := make([]netip.Addr, 0, len(remotes))
	for _, r := range remotes {
		srcs = append(srcs, r.IPAddr)
	}
	return h.dp.SetLBSources(srcs)
}
func (h *workloadHooks) PromMetrics() *stat.PromMetrics { return h.promMetrics }

// MetricsCollectors implements dataplane.MetricsCollector.
func (h *workloadHooks) MetricsCollectors() []prometheus.Collector {
	var out []prometheus.Collector
	if h.usage != nil {
		out = append(out, h.usage)
	}
	if h.disk != nil {
		out = append(out, h.disk)
	}
	if h.imageGC != nil {
		out = append(out, h.imageGC)
	}
	if h.guards != nil {
		out = append(out, h.guards)
	}
	if h.dp != nil {
		out = append(out, egressUse{use: h.dp.SNATUse})
	}
	if h.local != nil {
		out = append(out, h.local)
	}
	return out
}

var _ dataplane.MetricsCollector = (*workloadHooks)(nil)

// Stats reports the app lifecycle plus, when the datapath is loaded, its counters,
// folding them into the prometheus surface. Deliberately NOT delta-reported: the
// substrate calls Stats from two goroutines (the 2s host-metrics ticker and the
// StreamStats loop), so a "last reported" snapshot would let one caller swallow a
// change the other never sends — and would race. Seven counters per call is cheap.
func (h *workloadHooks) Stats() []*pbstat.Stats {
	// The lifecycle entry also carries the datapath's attached NIC, so the
	// interface resource's applied_on shows this node (in the SAME entry as the
	// app status: readers that take the first CdnAppRealtime must still see it).
	life := h.lc.Stat()
	nic := h.dp.BoundInterface() // set once a netdp object is attached
	if nic != "" {
		life.CdnAppRealtime.BoundIfaces = &pbstat.StringList{Items: []string{nic}}
	}
	entries := []*pbstat.Stats{life}
	if h.runtimeInfo != nil {
		if st := h.runtimeInfo.Stat(); st != nil {
			entries = append(entries, &pbstat.Stats{ContainerRuntime: st})
		}
	}
	if h.leftovers != nil {
		if st := h.leftovers(); st != nil {
			entries = append(entries, &pbstat.Stats{DeletedVolumes: st})
		}
	}
	if h.diskUse != nil {
		if st := h.diskUse(); st != nil {
			entries = append(entries, &pbstat.Stats{DiskUse: st})
		}
	}
	loaded, _ := h.dp.Loaded()
	h.promMetrics.WorkloadNetdpEnabled = loaded
	if !loaded {
		return entries
	}
	m, err := h.dp.Metrics()
	if err != nil {
		h.logger.Warn("netdp: metrics", "error", err)
		return entries
	}
	ws := stat.WorkloadStat{NetdpStats: m}
	h.promMetrics.UpdateWorkloadStat(&ws)
	return append(entries, &pbstat.Stats{Workload: ws.ToProto()})
}
