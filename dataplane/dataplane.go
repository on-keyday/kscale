// Package dataplane is the thin kscale-native substrate shared by every
// dataplane agent (cmd/dpagent for l4lb, cmd/popcacheagent for popcache). It is
// NOT a revival of ksdk's heavy agent.Agent/AgentContext framework — it is a
// small layer over kscale's existing primitives (client/peer/rpc/proxy/stat)
// that commonizes what the two agents previously duplicated or were missing:
//
//   - one DataplaneServiceServer implementation (file plane + lifecycle + stats)
//     serving EVERY dataplane, so popcache gets the file methods for free;
//   - a single accept-loop + magic registry (RPCS -> RPC dispatch, HTTP ->
//     /metrics-over-transport when the dp exposes prometheus metrics);
//   - the resilience both agents lacked: a reconnect loop and a cert auto-renewal
//     goroutine.
//
// Per-dataplane behavior is delegated through the Hooks interface; the reference
// for WHAT this provides is ksdk's agent/client/{client.go,control.go}.
package dataplane

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/on-keyday/kscale/agentserve"
	"github.com/on-keyday/kscale/bgp/speaker"
	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/internal/buildinfo"
	"github.com/on-keyday/kscale/internal/epclean"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/logbuf"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/remoteexec"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/stat"
	"github.com/on-keyday/kscale/trsf/proxy"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/transport"
	"github.com/on-keyday/objtrsf/trsf"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/spaolacci/murmur3"
)

// Hooks is the per-dataplane behavior the common substrate delegates to. l4lb's
// and popcache's controllers each implement it; the substrate owns everything
// else (enrollment, connect, serve, file plane, stats framing, reconnect, cert
// renewal).
type Hooks interface {
	DpType() string                                  // "l4lb" / "popcache"
	Start(ctx context.Context) error                 // StartDataplane
	Stop() error                                     // StopDataplane
	UpdateVip(vip netip.Addr, icmpEcho bool) error   // l4lb: XDP VIP (+ICMP echo-reply mode); popcache: assign VIP to lo for IPIP decap; dns/router: real (icmpEcho ignored off-l4lb)
	RemoveVip(vip netip.Addr) error                  // the VIP was deleted or is on standby: stop serving it; one it does not have is no error
	SyncSecret(cfg SecretConfig) error               // install one QUIC-LB config (see SecretConfig)
	BindInterface(iface string) error                // l4lb: stage the XDP interface; popcache: record serving iface
	UpdateMtu(mtu uint16) error                      // l4lb: re-sync MTU; popcache: no-op
	SetServerID(id uint32)                           // CP-assigned ServerID (QUIC-LB routing + reported as LbId)
	UpdateDestinations(dests []stat.DestEntry) error // l4lb: program the eBPF dest table; others: no-op
	UpdateRemote(remotes []stat.DestEntry) error     // popcache: IPIP decap tunnels to l4lb fronts; others: no-op
	Stats() []*pbstat.Stats                          // per-dp extra Stats entries for StreamStats (may be nil)
	PromMetrics() *stat.PromMetrics                  // for /metrics-over-transport (nil -> no /metrics)
}

// SecretConfig is one QUIC-LB config the control plane sends (SyncSecret): the key
// and the config ID (the CID's config rotation codepoint, 0..MaxSecretConfigID) it
// goes with. AcceptOnly marks a config a load balancer keeps to route CIDs issued
// under it while a server must not issue new CIDs with it; the control plane sends
// those first and the active config (AcceptOnly false) last.
type SecretConfig struct {
	ConfigID   uint8
	Key        []byte
	AcceptOnly bool
}

// MaxSecretConfigID is the highest config ID; 7 (0b111) marks a CID issued without a
// config (draft-ietf-quic-load-balancers §3.1) and is never assigned.
const MaxSecretConfigID = 6

// ResolveFileDir is the node-local file store Run serves the file plane from:
// cfg.FileDir, or <DataDir>/dp_files when unset. Agents that resolve names sent
// by the control plane (node_file save_as) use it to find the same directory.
func ResolveFileDir(cfg Config) string {
	if cfg.FileDir != "" {
		return cfg.FileDir
	}
	return filepath.Join(cfg.DataDir, "dp_files")
}

// ObjectDir is where an agent keeps the dp_object files its slots run:
// <DataDir>/dp_objects-<App>. A sibling per app, not a subdirectory of a shared
// dp_objects: an older agent sharing DataDir collects everything in
// <DataDir>/dp_objects, subdirectories included.
func ObjectDir(cfg Config) string {
	return filepath.Join(cfg.DataDir, "dp_objects-"+cfg.App)
}

// FileReceiver is an optional Hooks capability: OnFileReceived is called after a
// SendFile (node_file / dp-file send) has written name into the file store, so a
// dp can act on a file that arrives after it was told to use it, and once per process
// for a node_file that was in the store already (HasFile). It is not a retry signal:
// the control plane does not send unchanged content again, so whatever failed on a
// file must be tried again by something else.
type FileReceiver interface {
	OnFileReceived(name string)
}

// MetricsCollector is an optional Hooks capability: collectors served in /metrics
// beside PromMetrics (which must not be nil), for metrics whose label values are
// not known in advance. The substrate adds the instance label. They are registered
// anew for every connection to the control plane.
type MetricsCollector interface {
	MetricsCollectors() []prometheus.Collector
}

// Config parameterizes Run. Addr is the control-plane UDP address; DataDir holds
// the bootstrap token + saved cert; Node/App/Domain form the node's CommonName;
// FileDir is the node-local file store for the file plane; Hooks supplies the
// per-dp behavior; RegisterExtra (optional) registers additional RPC services on
// the per-connection manager (popcache uses it for PopcacheControlService +
// WasmService; l4lb passes nil).
type Config struct {
	Addr          string
	DataDir       string
	Node          string
	App           string
	Domain        string
	PingInterval  time.Duration
	FileDir       string
	Hooks         Hooks
	RegisterExtra func(mgr *rpc.RPCManager)
	// OnConnect (optional) is called once per connection to the control plane,
	// after RegisterExtra, with a context that ends when that connection is
	// over (its peer's context ends, or serving it returns). It must not block.
	OnConnect func(conn context.Context)
	// Restore applies to Hooks that implement Restorable (see there).
	Restore RestoreConfig
	// Services (optional) adds what the RegisterExtra services set to the
	// checkpoint of a Restorable agent.
	Services *ServiceRecord
	// RequireCAPin refuses to enroll unless <DataDir>/bootstrap.<App>.ca-pin names
	// the control plane's root CA (--require-ca-pin).
	RequireCAPin bool
	// Keys is where the private key of the agent's certificate is (--key-store); nil: in
	// the file, <DataDir>/client.<App>.boot. When it fails the agent does not connect, and
	// tries again; what does not need the control plane, a restore too, goes on.
	Keys ca.KeyStore
}

// Run is the substrate entry point. It enrolls (or reuses a saved cert), connects
// to the control plane, serves the common DataplaneService (plus any RegisterExtra
// services) over the peer, and reconnects on disconnect (reconnectBackoff). A background goroutine
// renews the certificate every 30 minutes. Returns when ctx is cancelled.
func Run(ctx context.Context, cfg Config, logger *slog.Logger) error {
	if cfg.Hooks == nil {
		return fmt.Errorf("dataplane: Hooks must be set")
	}
	if cfg.PingInterval == 0 {
		cfg.PingInterval = 15 * time.Second
	}

	ap, err := netip.ParseAddrPort(cfg.Addr)
	if err != nil {
		return fmt.Errorf("dataplane: bad addr %q: %w", cfg.Addr, err)
	}
	ep, err := transport.UDPEndpoint(logger, netip.AddrPort{}, objproto.EndpointModeClient)
	if err != nil {
		return fmt.Errorf("dataplane: endpoint: %w", err)
	}
	// Evict stale endpoint state periodically (ksdk's cleaner; dropped in the re-home).
	safe.Go(logger, "endpoint-cleaner", func() { epclean.Run(ctx, ep, logger) })
	// CN reverse-parses to FullName system.dp.<App>.<Node>, matching the authority
	// the control plane seeds + the per-app bootstrap token.
	cn := cfg.Node + "." + cfg.App + ".dp.system." + cfg.Domain

	fileDir := ResolveFileDir(cfg)
	if err := os.MkdirAll(fileDir, 0o755); err != nil {
		return fmt.Errorf("dataplane: file dir: %w", err)
	}
	removeStaleTemps(fileDir, time.Now().Add(-staleTempAge), logger)
	// dp_object sets live outside the file store (the dp-file plane can't touch them)
	// and outlive a connection: what a slot runs survives reconnects. One directory
	// per app: agents of different apps may share DataDir (it is keyed by app, as
	// the boot cert is), and each manager removes every file in its directory that
	// its own slots do not run.
	objects := newAgentObjects(ObjectDir(cfg), cfg.Hooks, logger)

	// The ServerID derives from the CN alone, so it is known before any connection:
	// a restored dataplane reports the same LbId the control plane will assign.
	cfg.Hooks.SetServerID(serverIDFromCN(cn))
	cp := startCheckpoint(ctx, cfg, fileDir, objects, logger)
	notices := newFileNotices()
	startLocalStatus(ctx, cfg, logger)

	savePath := filepath.Join(cfg.DataDir, "client."+cfg.App+".boot")

	bh := &bootHolder{}
	// Cert auto-renewal: refresh the cert used on the next reconnect. Non-fatal.
	safe.Go(logger, "cert-renew", func() { renewCert(ctx, ep, ap, cn, cfg.App, savePath, bh, logger) })

	var backoff reconnectBackoff
	// prevCalls: the calls Run has not seen end, of the connections lost before this one.
	// One channel per connection, closed by that connection's goroutine once all of its
	// calls have; waitCalls waits for the channels still open, and Run carries the rest
	// over to the next reconnect, so a call of an older connection ends before the push
	// of any later one (oldCallsWait).
	var prevCalls []<-chan struct{}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		// Fresh random connection id PER attempt — a fixed id (was 1) collides with the
		// prior attempt's connection that the endpoint hasn't torn down yet ("connection
		// already exists for udp:…-1"), which otherwise wedges the reconnect loop forever.
		cid, err := objproto.NewRandomConnectionID("udp", ap)
		if err != nil {
			logger.Error("dataplane: new connection id", "error", err)
			if !sleepOrDone(ctx, backoff.next(err)) {
				return ctx.Err()
			}
			continue
		}

		boot, err := client.EnrollFromDataDir(ctx, ep, cid, cfg.DataDir, cfg.App, cn, cfg.RequireCAPin, cfg.Keys)
		if err != nil {
			wait := backoff.next(err)
			logger.Error("dataplane: enroll", "error", err, "refusal", ca.RejectClassOf(err).String(), "retry_in", wait.String())
			if !sleepOrDone(ctx, wait) {
				return ctx.Err()
			}
			continue
		}
		bh.set(boot)

		p, _, err := client.Connect(ctx, ep, cid, cfg.App, boot, cfg.PingInterval, logger)
		if err != nil {
			wait := backoff.next(err)
			logger.Error("dataplane: connect", "error", err, "refusal", ca.RejectClassOf(err).String(), "retry_in", wait.String())
			if !sleepOrDone(ctx, wait) {
				return ctx.Err()
			}
			continue
		}
		gen := 0
		if cp != nil {
			gen = cp.markConnected()
			safe.Go(logger, "checkpoint-connection", func() {
				cp.watchConnection(p.Context(), gen, cfg.Restore.After, RefreshInterval(cfg.Restore.MaxAge))
			})
		}

		logger.Info("dataplane: connected; serving DataplaneService",
			"addr", cfg.Addr, "common_name", cn, "dp_type", cfg.Hooks.DpType())
		calls := &sync.WaitGroup{} // of this connection
		err = serve(ctx, p, cfg, cn, fileDir, notices, objects, cp, calls, logger)
		if cp != nil {
			// serve may return before the peer's context ends; the connection is
			// over either way, and a pending restore must not wait on it.
			cp.markDisconnected(gen)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		p.Close() // serve may return before: its calls are to see that the connection is over
		ended := make(chan struct{})
		go func() {
			calls.Wait()
			close(ended)
		}()
		prevCalls = append(prevCalls, ended)
		wait := backoff.next(err)
		logger.Error("dataplane: connection lost; reconnecting", "error", err, "retry_in", wait.String())
		if !sleepOrDone(ctx, wait) {
			return ctx.Err()
		}
		if prevCalls = waitCalls(ctx, prevCalls, oldCallsWait); len(prevCalls) > 0 && ctx.Err() == nil {
			logger.Warn("dataplane: a call of a lost connection still runs; connecting all the same: it may end after a newer one",
				"waited", (wait + oldCallsWait).String())
		}
	}
}

// oldCallsWait is how long Run waits, after the reconnect delay, for the calls still
// running from the connections lost so far before it connects again. A push that the
// control plane sends on the new connection is newer than those; if one of them ended
// last, the node would keep the older state and the control plane would believe that it
// has the newer one. A call that outlives one such wait is waited for again on every
// later reconnect, so the limit is for one that hangs: each reconnect waits at most
// oldCallsWait for what is left, so that the node can still be reached. Most calls do
// not look at their context: they wait for a lock (checkpoint.record) or for the kernel.
const oldCallsWait = 10 * time.Second

// waitCalls waits, at most limit in all, for every channel in prev to close — each closes
// once the calls of one lost connection have all ended. It takes them in order on one
// timer: a channel that closes moves on to the next. It returns the channels that have not
// closed; their calls are still running, and Run waits for them again on the next
// reconnect. It returns nil when all of them have closed.
func waitCalls(ctx context.Context, prev []<-chan struct{}, limit time.Duration) []<-chan struct{} {
	if len(prev) == 0 {
		return nil
	}
	t := time.NewTimer(limit)
	defer t.Stop()
	for i, ch := range prev {
		select {
		case <-ch: // its calls have all ended
		case <-t.C:
			return openCalls(prev, i)
		case <-ctx.Done():
			return openCalls(prev, i)
		}
	}
	return nil
}

// openCalls are the channels of prev from index from on that have not closed yet. Each
// closes once and only waitCalls reads it, so the non-blocking read loses nothing. It
// returns nil when all of them have closed.
func openCalls(prev []<-chan struct{}, from int) []<-chan struct{} {
	open := make([]<-chan struct{}, 0, len(prev)-from)
	for _, ch := range prev[from:] {
		select {
		case <-ch:
		default:
			open = append(open, ch)
		}
	}
	if len(open) == 0 {
		return nil
	}
	return open
}

// serverIDFromCN derives a stable ServerID from the node's CommonName using the
// SAME hash ksdk used for ServerIDs (spaolacci/murmur3.Sum32) — do not swap the
// hash function. (ksdk hashed the dp connection ID CP-side and pushed it via a
// SetServerId control message; kscale derives it node-side from the stable CN so
// the value survives reconnects and needs no extra RPC. The 0 -> 1 guard keeps it
// non-zero, which stat/dest.go treats as "unassigned".)
func serverIDFromCN(cn string) uint32 {
	// Sum32 does the same, but its pointer arithmetic stops a -race build (checkptr).
	h := murmur3.New32()
	_, _ = h.Write([]byte(cn))
	id := h.Sum32()
	if id == 0 {
		id = 1
	}
	return id
}

// serve registers the common DataplaneService (+ RegisterExtra) on a fresh RPC
// manager, wires the magic registry (RPCS -> RPC dispatch, HTTP -> metrics when
// the dp exposes prometheus), and runs the accept-loop until it errors. The RPCs it still
// works on then are counted in calls.
func serve(ctx context.Context, p *peer.Peer, cfg Config, cn, fileDir string, notices *fileNotices, objects *ObjectManager, cp *checkpoint, calls *sync.WaitGroup, logger *slog.Logger) error {
	// Serve on the peer's per-connection context: when the connection dies
	// (transport error, peer close, or liveness timeout) it is cancelled, so the
	// AcceptBidirectionalStream loop below returns and Run()'s reconnect loop
	// fires. The parent ctx still cancels this as a child, so process shutdown is
	// unaffected. Without this, a silently-dead CP connection wedged serve()
	// forever (the endpoint GC reaped the connection but never unblocked accept).
	// runCtx keeps the agent-lifetime ctx for what must outlive this connection:
	// the dataplane Start (see dpService.StartDataplane).
	runCtx := ctx
	ctx = p.Context()
	mgr := rpc.NewRPCManager()
	// Assign this node a stable ServerID derived from its CommonName (QUIC-LB
	// routing index). ksdk hashed the connection ID CP-side and pushed it; deriving
	// it from the stable CN here is self-consistent (the node's connid generator and
	// its reported LbId agree) and needs no extra RPC round-trip.
	cfg.Hooks.SetServerID(serverIDFromCN(cn))
	pb.RegisterDataplaneServiceServer(mgr, &dpService{hooks: cfg.Hooks, fileDir: fileDir, notices: notices, objects: objects, cp: cp, cn: cn, peer: p, runCtx: runCtx, logger: logger})
	if cfg.RegisterExtra != nil {
		cfg.RegisterExtra(mgr)
	}
	if cfg.OnConnect != nil {
		// serve may return before the peer's context ends.
		connCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		cfg.OnConnect(connCtx)
	}

	// Magic registry: every accepted stream is routed by its leading magic.
	handlers := map[string]func(stream trsf.BidirectionalStream){
		rpc.StreamMagicRPCS: func(stream trsf.BidirectionalStream) {
			mgr.HandleService(ctx, logger, stream)
		},
		// Remote shell: the control plane relays an authorized EXEC stream here
		// (it is the dp's only peer + already ran the remote_shell ABAC check).
		consts.StreamMagicEXEC: func(stream trsf.BidirectionalStream) {
			if err := remoteexec.ServeDp(ctx, stream, logger); err != nil {
				logger.Warn("exec stream", "error", err)
			}
		},
	}
	// /metrics-over-transport: only when the dp exposes prometheus metrics.
	if m := cfg.Hooks.PromMetrics(); m != nil {
		// Stamp the node identity as the `instance` label (the controllers don't
		// know their own CommonName; the substrate does). UpdateCdnAppSpecStat is
		// not driven for these dps, so this is not overwritten.
		m.CommonName = cn
		lis := serveMetricsOverTransport(ctx, m, cn, p, cfg.Hooks, logger)
		handlers[consts.StreamMagicHTTP] = func(stream trsf.BidirectionalStream) {
			if err := lis.Send(stream); err != nil {
				stream.CloseBoth()
			}
		}
	}

	for {
		stream, err := p.Streams().AcceptBidirectionalStream(ctx)
		if err != nil {
			return err
		}
		calls.Add(1)
		go func(stream trsf.BidirectionalStream) {
			defer safe.Recover(logger, "rpc-stream")
			ended := sync.OnceFunc(calls.Done)
			defer ended()
			magic, err := rpc.DecodeMagic(ctx, stream)
			if err != nil {
				return
			}
			if magic != rpc.StreamMagicRPCS {
				ended() // a shell or a scrape: it changes no pushed state
			}
			if h, ok := handlers[magic]; ok {
				h(stream)
				return
			}
			stream.CloseBoth()
		}(stream)
	}
}

// bootHolder guards the latest BootstrapInfo shared between the reconnect loop
// (which sets it after enroll) and the renewal goroutine (which reads it to renew
// and sets the renewed result).
type bootHolder struct {
	mu   sync.Mutex
	boot *ca.BootstrapInfo
}

func (b *bootHolder) set(boot *ca.BootstrapInfo) {
	b.mu.Lock()
	b.boot = boot
	b.mu.Unlock()
}

func (b *bootHolder) get() *ca.BootstrapInfo {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.boot
}

// renewCert mirrors ksdk's certUpdater: every 30 minutes it runs the update-cert
// protocol with the saved boot and re-saves the result to savePath, so the next
// reconnect picks up the renewed cert. Each renewal uses its own random
// connection id, off the main connection on the shared endpoint. It keeps trying
// after the cert has expired: the control plane may accept that within its
// expired-renew window. The reconnect loop does not wait for it: enroll
// (client.Enroll) renews an expired cached cert before each connect. Errors are
// logged and non-fatal.
func renewCert(ctx context.Context, ep objproto.Endpoint, ap netip.AddrPort, cn, app, savePath string, bh *bootHolder, logger *slog.Logger) {
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		boot := bh.get()
		if boot == nil {
			continue
		}
		// RenewAndSave takes a fresh random id per renewal (a fixed id wedges on the prior
		// renewal's lingering connection) and serializes with the reconnect loop's renewal
		// of an expired cert (client.Enroll), which works on the same savePath.
		newInfo, renewed, err := client.RenewAndSave(ctx, ep, objproto.ConnectionID{Transport: "udp", Addr: ap}, cn, app, savePath, boot)
		if err != nil {
			logger.Error("dataplane: cert renewal failed (non-fatal)", "error", err)
			continue
		}
		bh.set(newInfo)
		if renewed {
			logger.Info("dataplane: certificate renewed", "common_name", cn)
		}
	}
}

func sleepOrDone(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// promCollector adapts *stat.PromMetrics (which only has Collect) into a full
// prometheus.Collector by adding an empty Describe — registering it as an
// "unchecked" collector (the shape ksdk's stat reporter used). The mutex serializes
// Collect against the host-metrics updater (updateHostMetrics) that mutates the same
// PromMetrics' host/network/temperature slices.
type promCollector struct {
	m  *stat.PromMetrics
	mu *sync.Mutex
}

func (promCollector) Describe(chan<- *prometheus.Desc) {}
func (c promCollector) Collect(ch chan<- prometheus.Metric) {
	if c.m == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m.Collect(ch)
}

// goCollector is the standard Go collector (go_goroutines ...) with
// go_sched_latencies_seconds: how long goroutines waited to run.
func goCollector() prometheus.Collector {
	return collectors.NewGoCollector(collectors.WithGoCollectorRuntimeMetrics(
		collectors.GoRuntimeMetricsRule{Matcher: regexp.MustCompile(`^/sched/latencies:seconds$`)}))
}

// serveMetricsOverTransport serves GET /metrics over a transport-proxy listener,
// so the control plane scrapes prometheus through the encrypted peer connection —
// not a local TCP port. Returns the listener the accept-loop feeds StreamMagicHTTP
// streams into. It also (a) registers the standard process / Go-runtime collectors —
// stamped with this node's CommonName as the `instance` label, since metricsgw merges
// every node's exposition and unlabelled process_*/go_* would collide into duplicate
// samples — and (b) starts updateHostMetrics, which refreshes the host/network/
// temperature/RTT/app-status gauges the per-agent loops don't touch.
func serveMetricsOverTransport(ctx context.Context, m *stat.PromMetrics, cn string, p *peer.Peer, hooks Hooks, logger *slog.Logger) proxy.TransferProxyListener {
	var mu sync.Mutex
	reg := prometheus.NewRegistry()
	reg.MustRegister(promCollector{m: m, mu: &mu})
	// process_open_fds / process_*_bytes / go_goroutines ... — the dashboards' process
	// and Golang panels. WrapRegistererWith stamps instance=<CommonName> so these stay
	// distinct per node through metricsgw's merge.
	nodeReg := prometheus.WrapRegistererWith(prometheus.Labels{"instance": cn}, reg)
	nodeReg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	nodeReg.MustRegister(goCollector())
	if h, ok := hooks.(MetricsCollector); ok {
		for _, c := range h.MetricsCollectors() {
			if err := nodeReg.Register(c); err != nil {
				logger.Error("dataplane: metrics collector", "error", err)
			}
		}
	}
	safe.Go(logger, "dp-host-metrics", func() {
		updateHostMetrics(m, &mu, p, hooks, logger)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				updateHostMetrics(m, &mu, p, hooks, logger)
			}
		}
	})
	mux := http.NewServeMux()
	// ContinueOnError: a metric that fails to collect (a duplicate label set, say)
	// is logged and left out. The default wrote the error message into the body,
	// which made the scraper reject every metric of the node.
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{
		ErrorHandling: promhttp.ContinueOnError,
		ErrorLog:      slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}))
	lis := proxy.NewTransferProxyListener(ctx)
	safe.Go(logger, "dp-metrics", func() {
		if err := (&http.Server{Handler: mux}).Serve(lis); err != nil && err != http.ErrServerClosed {
			logger.Error("dataplane: metrics server", "error", err)
		}
	})
	return lis
}

// updateHostMetrics samples this node's host telemetry (CPU/mem/disk/swap/uptime/load,
// per-NIC counters, temperatures), its measured RTT to the control plane, and its app
// lifecycle status, and folds them into the shared PromMetrics under mu (serialized with
// Collect). Per-subsystem errors are logged and skipped so one failing sensor never
// blanks the rest. The app-specific counters (popcache/l4lb/dns) are fed by each agent's
// own loop and left untouched here.
func updateHostMetrics(m *stat.PromMetrics, mu *sync.Mutex, p *peer.Peer, hooks Hooks, logger *slog.Logger) {
	spec, specErr := stat.GetHostSpecStat()
	realtime, rtErr := stat.GetHostRealtimeStat()
	phys, physErr := stat.GetHostPhysicalStat()
	netRT, netErr := stat.GetNetworkRealtimeStat()
	netSpec, nsErr := stat.GetNetworkStat()

	// App status from the agent's lifecycle Stat (Hooks.Stats carries it for agents that
	// report one; absent => stays at the zero value = Unknown).
	var appStatus float64
	for _, st := range hooks.Stats() {
		if st != nil && st.CdnAppRealtime != nil && st.CdnAppRealtime.Appstat != nil {
			appStatus = float64(*st.CdnAppRealtime.Appstat)
			break
		}
	}
	var rttMicros float64
	if p != nil {
		if rtt := p.RTT(); rtt > 0 {
			rttMicros = float64(rtt.Microseconds())
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if rtErr != nil {
		logger.Warn("dataplane: host realtime stat", "error", rtErr)
	} else {
		m.UpdateHostRealtimeStat(realtime)
	}
	if specErr != nil {
		logger.Warn("dataplane: host spec stat", "error", specErr)
	} else {
		m.UpdateHostSpecStat(spec)
	}
	if physErr != nil {
		logger.Warn("dataplane: host physical stat", "error", physErr)
	} else {
		m.UpdateHostPhysicalStat(phys)
	}
	if netErr != nil {
		logger.Warn("dataplane: network realtime stat", "error", netErr)
	} else {
		m.UpdateNetworkRealtimeStat(netRT)
	}
	if nsErr != nil {
		logger.Warn("dataplane: network spec stat", "error", nsErr)
	} else {
		m.UpdateNetworkSpecStat(netSpec)
	}
	m.AppStatus = appStatus
	m.RTT = rttMicros
}

// dpService is the single DataplaneServiceServer implementation shared by every
// dataplane: the node-local file plane (ListFiles/HasFile/SendFile/RemoveFile/RemoveDir),
// lifecycle (Start/StopDataplane), the l4lb-style setters (UpdateVip/SyncSecret/
// BindInterface/UpdateMtu) — all delegated to Hooks — and the southbound
// StreamStats reporting path. SetLogStreaming is left Unimplemented (TODO).
type dpService struct {
	pb.UnimplementedDataplaneServiceServer
	hooks   Hooks
	fileDir string
	notices *fileNotices
	objects *ObjectManager
	// cp checkpoints what the Hooks accepted (nil unless the Hooks are Restorable
	// and restore is enabled).
	cp   *checkpoint
	cn   string
	peer *peer.Peer
	// runCtx is the agent-lifetime ctx (Run's), not the connection's.
	runCtx context.Context
	logger *slog.Logger
	now    func() time.Time // the node's wall clock; nil: time.Now
}

var _ pb.DataplaneServiceServer = (*dpService)(nil)

// apply runs a Hooks call and, when the agent checkpoints, records its value.
func (s *dpService) apply(f field, call func() error, update func(*AppliedConfig)) error {
	if s.cp == nil {
		return call()
	}
	return s.cp.record(f, call, update)
}

// applyObjects runs a call that may change what the dp_object slots run and, when
// the agent checkpoints, records the outcome.
func (s *dpService) applyObjects(call func() error) error {
	if s.cp == nil {
		return call()
	}
	return s.cp.recordObjects(s.objects, call)
}

// storePath resolves a name the control plane sent against the file store ("" stays "").
func storePath(fileDir, name string) string {
	if name == "" {
		return ""
	}
	return filepath.Join(fileDir, name)
}

// StreamStats streams a StatBatch every 2s until the control plane closes it. The
// base Stats carries node identity + this binary's build + the host's capacity (CPU
// count, memory, size of /) + host realtime + how long this process' goroutines wait to
// run (and the latest RTT if a Pong has been observed); the Hooks supply any per-dp extra Stats
// entries.
func (s *dpService) StreamStats(ctx context.Context, _ *wkt.Empty, stream *pb.DataplaneServiceStreamStatsServerStream) error {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	build := buildStat(buildinfo.Read())
	var sched stat.SchedLatency
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			base := s.identityStats(build)
			// What this node has of CPU, memory and disk: the control plane compares the
			// limits of its containers and what is left (alert) with it, and by the architecture tells whether
			// two nodes must have the same image (service/container/images.go).
			spec, err := stat.GetHostCapacity()
			if err != nil {
				s.logger.Warn("StreamStats: GetHostCapacity", "error", err)
			}
			base.HostSpec = spec
			base.Process = sched.Sample(time.Now())
			// Realtime host metrics (CPU / mem / disk / load + uptime). On error fall back to
			// uptime-only so the batch still flows.
			if hr, err := stat.GetMachineStat(); err != nil {
				s.logger.Warn("StreamStats: GetMachineStat", "error", err)
				base.HostRealtime = &pbstat.HostRealtimeStat{ServerUptime: int64(stat.ServerUptime())}
			} else {
				base.HostRealtime = hr
			}
			// Report this node's network identity (interface names, MAC/IP) so the
			// control plane can build l4lb destination entries from popcache nodes.
			if netSpec, err := stat.GetNetworkStat(); err != nil {
				s.logger.Warn("StreamStats: GetNetworkStat", "error", err)
			} else {
				base.NetworkSpec = netSpec.ToProto()
			}
			if s.peer != nil {
				if rtt := s.peer.RTT(); rtt > 0 {
					// conn_id is left for the control plane to stamp (it owns the
					// canonical CP-side transport ConnectionID); the dp only knows
					// its own measured RTT here.
					base.Connection = &pbstat.ConnectionStat{Rtt: int64(rtt)}
				}
			}
			stats := append([]*pbstat.Stats{base}, s.hooks.Stats()...)
			if st := s.objectStat(); st != nil {
				stats = append(stats, st)
			}
			if err := stream.Send(&pbstat.StatBatch{Stats: stats}); err != nil {
				return err
			}
		}
	}
}

// GetClock answers with this node's wall clock (package nodeclock is the caller). The
// kernel's view is read first, so that nothing comes between the clock and the answer.
func (s *dpService) GetClock(context.Context, *wkt.Empty) (*pb.DataplaneServiceGetClockResponse, error) {
	kernel, err := stat.ReadKernelClock()
	if err != nil {
		s.logger.Debug("GetClock: kernel clock", "error", err)
	}
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	return &pb.DataplaneServiceGetClockResponse{UnixNano: now().UnixNano(), Kernel: kernel}, nil
}

// identityStats is the start of every batch's base Stats entry: who is reporting
// (CommonName, DpType) and which build it runs.
func (s *dpService) identityStats(build *pbstat.BuildStat) *pbstat.Stats {
	return &pbstat.Stats{CommonName: s.cn, DpType: s.hooks.DpType(), Build: build}
}

// buildStat is the wire form of the agent's build. Sent on every batch rather
// than once per connection: the CP's stat cache keeps only the latest batch, and
// the value cannot change while the process runs (a new binary needs a restart),
// so repeating it costs a few dozen bytes and never goes stale. An empty revision
// (no VCS stamp) is sent as is; the CP shows it as unknown.
func buildStat(b buildinfo.Info) *pbstat.BuildStat {
	return &pbstat.BuildStat{Revision: b.Revision, VcsTime: b.Time, Modified: b.Modified, GoVersion: b.GoVersion}
}

// StreamLogs subscribes to this node's structured log buffer and streams each
// record to the control plane until the CP closes the stream (the stream lifecycle
// is the on/off toggle — there is no separate enable flag). Records are captured as
// slog.Records, so their structure is preserved on the wire.
func (s *dpService) StreamLogs(ctx context.Context, _ *wkt.Empty, stream *pb.DataplaneServiceStreamLogsServerStream) error {
	ch, cancel := logbuf.Default.Subscribe()
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case rec, ok := <-ch:
			if !ok {
				return nil
			}
			attrs := make([]*pb.LogAttr, 0, len(rec.Attrs))
			for _, a := range rec.Attrs {
				attrs = append(attrs, &pb.LogAttr{Key: a.Key, Value: a.Value})
			}
			if err := stream.Send(&pb.LogRecord{
				TimeUnixNano: rec.Time.UnixNano(),
				Level:        rec.Level.String(),
				Message:      rec.Message,
				Attrs:        attrs,
			}); err != nil {
				return err
			}
		}
	}
}

// TailLogs returns the newest matching records from this node's retained log ring,
// filtered here so only matches cross the wire (StreamLogs's bounded companion,
// backing the northbound logs tail action). One shared implementation for every
// agent kind — see agentserve.TailLogbuf.
func (s *dpService) TailLogs(ctx context.Context, req *pb.DataplaneServiceTailLogsRequest) (*pb.DataplaneServiceTailLogsResponse, error) {
	return agentserve.TailLogbuf(req)
}

// SetLogLevel switches this node's live log verbosity. The control plane calls it when
// an admin sets the log_level resource targeting this node; logbuf.LevelVar gates both
// the stderr output and the streamable buffer, so it takes effect immediately.
func (s *dpService) SetLogLevel(ctx context.Context, req *pb.DataplaneServiceSetLogLevelRequest) (*wkt.Empty, error) {
	lvl, err := logbuf.ParseLevel(req.Level)
	if err != nil {
		return nil, err
	}
	logbuf.SetLevel(lvl)
	return &wkt.Empty{}, nil
}

// GetLogLevel reports this node's current live log level.
func (s *dpService) GetLogLevel(ctx context.Context, _ *wkt.Empty) (*pb.DataplaneServiceGetLogLevelResponse, error) {
	return &pb.DataplaneServiceGetLogLevelResponse{Level: logbuf.GetLevel().String()}, nil
}

// balancerObjectSetter is the optional l4lb capability behind SetBalancerObject — the l4lb
// controller implements it; other dp kinds (popcache/dns/router) do not.
type balancerObjectSetter interface {
	SetBalancerObject(binPath, cryptoBin, pinDir string) error
}

// SetBalancerObject configures which eBPF objects an l4lb node loads (the l4lb_object
// resource). The object/crypto names are resolved against this node's file store (where
// node_file / dp-file SendFile lands them); pin_dir is used as-is. Errors on non-l4lb nodes.
func (s *dpService) SetBalancerObject(ctx context.Context, req *pb.DataplaneServiceSetBalancerObjectRequest) (*wkt.Empty, error) {
	setter, ok := s.hooks.(balancerObjectSetter)
	if !ok {
		return nil, fmt.Errorf("this node does not support balancer objects")
	}
	err := s.apply(fieldObject, func() error {
		return setter.SetBalancerObject(storePath(s.fileDir, req.Object), storePath(s.fileDir, req.CryptoObject), req.PinDir)
	}, func(c *AppliedConfig) {
		c.BalancerObject = &AppliedObject{Object: req.Object, CryptoObject: req.CryptoObject, PinDir: req.PinDir}
	})
	if err != nil {
		return nil, err
	}
	return &wkt.Empty{}, nil
}

// PortRoute is one (proto, port) the l4lb sends to Dest (SetPortRoutes); several
// with the same (proto, port) are a pool.
type PortRoute struct {
	Proto string // "tcp" | "udp"
	Port  uint16
	Dest  stat.DestEntry
	Node  string // the machine Dest is on; "": not told
}

// SourcePolicy says which sources may send to one (proto, port) of the VIPs: none in
// Deny, and only those in Allow unless it is empty.
type SourcePolicy struct {
	Proto string         `json:"proto"` // "tcp" | "udp"
	Port  uint16         `json:"port"`
	Allow []netip.Prefix `json:"allow,omitempty"`
	Deny  []netip.Prefix `json:"deny,omitempty"`
}

// ErrSourcePolicyWithheld: SetPortRoutes took the set, but the routes of the ports with
// a source policy are not programmed, for the balancer cannot enforce it: it drops what
// is sent to those ports.
var ErrSourcePolicyWithheld = errors.New("the routes with a source policy are withheld")

// PortTableFullError: SetPortRoutes or SetPortFilter did not take the pushed set, for it
// does not fit the port table together with the other set as it is now. The l4lb has taken
// what adds no port to the table, and that is in Routes and Policies, or in Filter: the
// ports that the pushed set takes away are gone, which makes room for the other set. The
// two are pushed on their own, and a change of many ports in both would otherwise not fit
// in either order. Err also has what the driver says of the part, if it could not program
// it. To the control plane it is an error like any other: it pushes the set again.
type PortTableFullError struct {
	Err      error
	Routes   []PortRoute
	Policies []SourcePolicy
	Filter   []PortFilterVIP
}

func (e *PortTableFullError) Error() string {
	return e.Err.Error() + "; only what adds no port was taken, the rest waits for the next push"
}

func (e *PortTableFullError) Unwrap() error { return e.Err }

// portRouteSetter is the optional l4lb capability behind SetPortRoutes and
// SetFilteredPortRoutes.
type portRouteSetter interface {
	SetPortRoutes(routes []PortRoute, policies []SourcePolicy) error
}

// SetPortRoutes replaces this l4lb node's port routes with the pushed full set, which
// has no source policy.
func (s *dpService) SetPortRoutes(ctx context.Context, req *pb.DataplaneServiceSetPortRoutesRequest) (*wkt.Empty, error) {
	// Without a policy nothing can be withheld.
	if _, err := s.setPortRoutes(req.Routes, nil, nil); err != nil {
		return nil, err
	}
	return &wkt.Empty{}, nil
}

// SetFilteredPortRoutes is SetPortRoutes with the source policies of the ports, and with
// the ports that keep destinations of the set before (checkpoint.keepRoutesLocked). Routes
// that the balancer withholds (ErrSourcePolicyWithheld) are named in the response, not an
// error: the set is stored, and pushing it again changes nothing.
func (s *dpService) SetFilteredPortRoutes(ctx context.Context, req *pb.DataplaneServiceSetFilteredPortRoutesRequest) (*pb.DataplaneServiceSetFilteredPortRoutesResponse, error) {
	policies := make([]SourcePolicy, 0, len(req.Policies))
	for _, p := range req.Policies {
		if p.Port == 0 || p.Port > 65535 {
			return nil, fmt.Errorf("dataplane: source policy %s:%d: bad port", p.Proto, p.Port)
		}
		sp := SourcePolicy{Proto: p.Proto, Port: uint16(p.Port)}
		for _, l := range []struct {
			in  []string
			out *[]netip.Prefix
		}{{p.Allow, &sp.Allow}, {p.Deny, &sp.Deny}} {
			for _, x := range l.in {
				prefix, err := netip.ParsePrefix(x)
				if err != nil {
					return nil, fmt.Errorf("dataplane: source policy %s:%d: %w", p.Proto, p.Port, err)
				}
				*l.out = append(*l.out, prefix)
			}
		}
		policies = append(policies, sp)
	}
	withheld, err := s.setPortRoutes(req.Routes, policies, req.Incomplete)
	if err != nil {
		return nil, err
	}
	resp := &pb.DataplaneServiceSetFilteredPortRoutesResponse{}
	if withheld != nil {
		resp.Withheld, resp.Closed = withheld.Error(), true
	}
	return resp, nil
}

// setPortRoutes applies and records the set. withheld (an ErrSourcePolicyWithheld) says
// that the routes with a policy are not programmed. Of a set that does not fit
// (PortTableFullError) it records what was taken, and returns the error.
func (s *dpService) setPortRoutes(pushed []*pb.PortRoute, policies []SourcePolicy, incomplete []*pb.IncompletePort) (withheld, err error) {
	setter, ok := s.hooks.(portRouteSetter)
	if !ok {
		return nil, fmt.Errorf("this node does not support port routes")
	}
	routes := make([]PortRoute, 0, len(pushed))
	for _, r := range pushed {
		if r.Dest == nil {
			return nil, fmt.Errorf("dataplane: port route %s:%d has no destination", r.Proto, r.Port)
		}
		if r.Port == 0 || r.Port > 65535 {
			return nil, fmt.Errorf("dataplane: port route %s:%d: bad port", r.Proto, r.Port)
		}
		ip, err := netip.ParseAddr(r.Dest.IpAddr)
		if err != nil {
			return nil, fmt.Errorf("dataplane: port route %s:%d: invalid dest ip %q: %w", r.Proto, r.Port, r.Dest.IpAddr, err)
		}
		routes = append(routes, PortRoute{
			Proto: r.Proto,
			Port:  uint16(r.Port),
			Dest:  stat.DestEntry{IPAddr: ip, HardwareAddr: net.HardwareAddr(r.Dest.HardwareAddr)},
			Node:  r.Node,
		})
	}
	var full *PortTableFullError
	// Withheld routes are a set in force like any other: the checkpoint must have it, or
	// a restart would restore the set before it, with the port open.
	err = s.apply(fieldPortRoutes, func() error {
		if s.cp != nil { // its lock is held here
			routes = s.cp.keepRoutesLocked(routes, incomplete)
		}
		err := setter.SetPortRoutes(routes, policies)
		switch {
		case errors.As(err, &full): // first: it can wrap ErrSourcePolicyWithheld
			routes, policies, err = full.Routes, full.Policies, nil
		case errors.Is(err, ErrSourcePolicyWithheld):
			withheld, err = err, nil
		}
		return err
	}, func(c *AppliedConfig) {
		c.setPortRoutes(routes, policies)
	})
	if err == nil && full != nil {
		err = full
	}
	return withheld, err
}

// SourceBlock is one source prefix whose VIP-destined packets the l4lb drops
// until Expires (SetSourceBlocks).
type SourceBlock struct {
	Prefix  netip.Prefix
	Expires time.Time
}

// sourceBlockSetter is the optional l4lb capability behind SetSourceBlocks.
type sourceBlockSetter interface {
	SetSourceBlocks(blocks []SourceBlock) error
}

// SetSourceBlocks replaces this l4lb node's source blocks with the pushed full
// set.
func (s *dpService) SetSourceBlocks(ctx context.Context, req *pb.DataplaneServiceSetSourceBlocksRequest) (*wkt.Empty, error) {
	setter, ok := s.hooks.(sourceBlockSetter)
	if !ok {
		return nil, fmt.Errorf("this node does not support source blocks")
	}
	blocks := make([]SourceBlock, 0, len(req.Blocks))
	for _, b := range req.Blocks {
		p, err := netip.ParsePrefix(b.Prefix)
		if err != nil {
			return nil, fmt.Errorf("dataplane: source block %q: %w", b.Prefix, err)
		}
		if b.ExpiresUnix <= 0 {
			return nil, fmt.Errorf("dataplane: source block %s: no expiry", p)
		}
		blocks = append(blocks, SourceBlock{Prefix: p, Expires: time.Unix(b.ExpiresUnix, 0).UTC()})
	}
	err := s.apply(fieldSourceBlocks, func() error { return setter.SetSourceBlocks(blocks) }, func(c *AppliedConfig) {
		out := make([]AppliedSourceBlock, len(blocks))
		for i, b := range blocks {
			out[i] = AppliedSourceBlock{Prefix: b.Prefix, Expires: b.Expires}
		}
		c.SourceBlocks = &out
	})
	if err != nil {
		return nil, err
	}
	return &wkt.Empty{}, nil
}

// PortFilterVIP is the port filter of one VIP (SetPortFilter): VIP-destined
// TCP/UDP is forwarded only on Ports and on routed (proto, port)s.
type PortFilterVIP struct {
	VIP   netip.Addr       `json:"vip"`
	Ports []PortFilterPort `json:"ports"`
}

// PortFilterPort is one (proto, port) a filtered VIP accepts.
type PortFilterPort struct {
	Proto string `json:"proto"` // "tcp" | "udp"
	Port  uint16 `json:"port"`
}

// portFilterSetter is the optional l4lb capability behind SetPortFilter.
type portFilterSetter interface {
	SetPortFilter(vips []PortFilterVIP) error
}

// SetPortFilter replaces this l4lb node's port filter with the pushed full set.
func (s *dpService) SetPortFilter(ctx context.Context, req *pb.DataplaneServiceSetPortFilterRequest) (*wkt.Empty, error) {
	setter, ok := s.hooks.(portFilterSetter)
	if !ok {
		return nil, fmt.Errorf("this node does not support a port filter")
	}
	vips := make([]PortFilterVIP, 0, len(req.Vips))
	for _, v := range req.Vips {
		vip, err := netip.ParseAddr(v.Vip)
		if err != nil {
			return nil, fmt.Errorf("dataplane: port filter: invalid VIP %q: %w", v.Vip, err)
		}
		ports := make([]PortFilterPort, 0, len(v.Ports))
		for _, p := range v.Ports {
			if p.Port == 0 || p.Port > 65535 {
				return nil, fmt.Errorf("dataplane: port filter %s: %s:%d: bad port", vip, p.Proto, p.Port)
			}
			ports = append(ports, PortFilterPort{Proto: p.Proto, Port: uint16(p.Port)})
		}
		vips = append(vips, PortFilterVIP{VIP: vip, Ports: ports})
	}
	var full *PortTableFullError
	err := s.apply(fieldPortFilter, func() error {
		err := setter.SetPortFilter(vips)
		if errors.As(err, &full) { // recorded: what was taken
			vips, err = full.Filter, nil
		}
		return err
	}, func(c *AppliedConfig) {
		out := append([]PortFilterVIP{}, vips...)
		c.PortFilter = &out
	})
	if err != nil {
		return nil, err
	}
	if full != nil {
		return nil, full
	}
	return &wkt.Empty{}, nil
}

// BgpSpeakerConfig is the BGP session an l4lb node announces its VIP routes
// over (the bgp_speaker resource as the control plane resolved it for this node).
type BgpSpeakerConfig struct {
	Peer     netip.AddrPort `json:"peer"`
	LocalAS  uint16         `json:"local_as"`
	PeerAS   uint16         `json:"peer_as"`
	HoldTime uint16         `json:"hold_time"` // 0: the speaker's default
	MED      uint32         `json:"med"`
	Drain    bool           `json:"drain"`
	// BFDInterval is the BFD interval in milliseconds (0: no BFD) and BFDDetectMult
	// the detect multiplier (0: speaker.DefaultBFDDetectMult).
	BFDInterval   uint32 `json:"bfd_interval,omitempty"`
	BFDDetectMult uint8  `json:"bfd_detect_mult,omitempty"`
	// GTSMHops and TCPMD5Key are the session's speaker.Protection.
	GTSMHops  uint8       `json:"gtsm_hops,omitempty"`
	TCPMD5Key speaker.Key `json:"tcp_md5_key,omitempty"`
}

// BgpSpeakerSetting is one SetBgpSpeaker push: the session (nil: run no
// speaker) and the desired VIP set.
type BgpSpeakerSetting struct {
	Speaker *BgpSpeakerConfig `json:"speaker,omitempty"`
	VIPs    []netip.Addr      `json:"vips,omitempty"`
}

// bgpSpeakerSetter is the optional l4lb capability behind SetBgpSpeaker.
type bgpSpeakerSetter interface {
	SetBgpSpeaker(s BgpSpeakerSetting) error
}

// ParseBgpSpeaker checks and converts a SetBgpSpeaker request.
func ParseBgpSpeaker(req *pb.DataplaneServiceSetBgpSpeakerRequest) (BgpSpeakerSetting, error) {
	var out BgpSpeakerSetting
	for _, v := range req.Vips {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return out, fmt.Errorf("dataplane: bgp speaker vip %q: %w", v, err)
		}
		out.VIPs = append(out.VIPs, a)
	}
	sp := req.Speaker
	if sp == nil {
		return out, nil
	}
	peerAddr, err := speaker.ParsePeer(sp.Peer)
	if err != nil {
		return out, fmt.Errorf("dataplane: %w", err)
	}
	if err := speaker.CheckSession(sp.LocalAs, sp.PeerAs, sp.HoldTime); err != nil {
		return out, fmt.Errorf("dataplane: %w", err)
	}
	if err := speaker.CheckBFD(sp.BfdInterval, sp.BfdDetectMult); err != nil {
		return out, fmt.Errorf("dataplane: %w", err)
	}
	prot, err := speaker.ParseProtection(sp.GtsmHops, sp.TcpAuth, speaker.Key(sp.TcpAuthKey))
	if err != nil {
		return out, fmt.Errorf("dataplane: %w", err)
	}
	out.Speaker = &BgpSpeakerConfig{Peer: peerAddr, LocalAS: uint16(sp.LocalAs), PeerAS: uint16(sp.PeerAs),
		HoldTime: uint16(sp.HoldTime), MED: sp.Med, Drain: sp.Drain,
		BFDInterval: sp.BfdInterval, BFDDetectMult: uint8(sp.BfdDetectMult),
		GTSMHops: prot.GTSMHops, TCPMD5Key: prot.MD5Key}
	return out, nil
}

// SetBgpSpeaker sets this l4lb node's BGP session (or removes it) and the
// desired VIP set its announcements are decided from.
func (s *dpService) SetBgpSpeaker(ctx context.Context, req *pb.DataplaneServiceSetBgpSpeakerRequest) (*wkt.Empty, error) {
	setter, ok := s.hooks.(bgpSpeakerSetter)
	if !ok {
		return nil, fmt.Errorf("this node does not support a bgp speaker")
	}
	set, err := ParseBgpSpeaker(req)
	if err != nil {
		return nil, err
	}
	err = s.apply(fieldBgpSpeaker, func() error { return setter.SetBgpSpeaker(set) }, func(c *AppliedConfig) {
		if set.Speaker == nil {
			c.BgpSpeaker = nil
			return
		}
		cp := set
		c.BgpSpeaker = &cp
	})
	if err != nil {
		return nil, err
	}
	return &wkt.Empty{}, nil
}

// SyncObjects converges this node's dp_object slots to the pushed full set, loading
// the slots whose DesiredObject carries a trial on trial.
func (s *dpService) SyncObjects(ctx context.Context, req *pb.DataplaneServiceSyncObjectsRequest) (*wkt.Empty, error) {
	if err := s.applyObjects(func() error { return s.objects.SyncTrials(req.Objects, pushedTrials(req.Objects)) }); err != nil {
		return nil, err
	}
	return &wkt.Empty{}, nil
}

// SyncObjectsByDigest is SyncObjects for a set that may leave out content; if the node
// lacks some of that, it loads and unloads nothing and says which.
func (s *dpService) SyncObjectsByDigest(ctx context.Context, req *pb.DataplaneServiceSyncObjectsByDigestRequest) (*pb.DataplaneServiceSyncObjectsByDigestResponse, error) {
	resp := &pb.DataplaneServiceSyncObjectsByDigestResponse{}
	if err := s.applyObjects(func() (err error) {
		resp.Missing, err = s.objects.SyncHeld(req.Objects, pushedTrials(req.Objects))
		return err
	}); err != nil {
		return nil, err
	}
	return resp, nil
}

// pushedTrials returns the trials the objects of a push carry, by slot.
func pushedTrials(objects []*pb.DesiredObject) map[string]ObjectTrial {
	var trials map[string]ObjectTrial
	for _, d := range objects {
		if d.Trial == nil {
			continue
		}
		if trials == nil {
			trials = map[string]ObjectTrial{}
		}
		trials[d.Slot] = ObjectTrial{ID: d.Trial.Id, Within: d.Trial.Within}
	}
	return trials
}

// ConfirmObject confirms the slot's pending trial, so the slot keeps its set.
func (s *dpService) ConfirmObject(ctx context.Context, req *pb.DataplaneServiceConfirmObjectRequest) (*wkt.Empty, error) {
	if err := s.applyObjects(func() error { return s.objects.Confirm(req.Slot, req.TrialId) }); err != nil {
		return nil, err
	}
	return &wkt.Empty{}, nil
}

// ObjectTrials reports the slots' unresolved, reverted and confirmed trials.
func (s *dpService) ObjectTrials(ctx context.Context, _ *wkt.Empty) (*pb.DataplaneServiceObjectTrialsResponse, error) {
	return &pb.DataplaneServiceObjectTrialsResponse{Trials: objectTrialReport(s.objects)}, nil
}

// objectTrialReport is ObjectManager.Trials plus a "confirmed" entry per slot that
// runs a confirmed trial's set, sorted by slot.
func objectTrialReport(m *ObjectManager) []*pb.ObjectTrialStatus {
	var out []*pb.ObjectTrialStatus
	trials, confirmed := m.allTrials()
	for _, t := range trials {
		st := &pb.ObjectTrialStatus{Slot: t.Slot, Id: t.ID, State: t.State, Deadline: t.Deadline}
		if t.Err != nil {
			st.Error = t.Err.Error()
		}
		out = append(out, st)
	}
	for slot, id := range confirmed {
		out = append(out, &pb.ObjectTrialStatus{Slot: slot, Id: id, State: "confirmed"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

// objectStat is the Stats entry reporting what each dp_object slot runs and its
// trials (its own entry: CdnAppRealtime readers take one entry per dp, so it must
// not ride there). nil while nothing is loaded and no trial is reported.
func (s *dpService) objectStat() *pbstat.Stats {
	items := s.objects.LoadedItems()
	var trials []string
	for _, t := range objectTrialReport(s.objects) {
		trials = append(trials, objectTrialItem(t))
	}
	if len(items) == 0 && len(trials) == 0 {
		return nil
	}
	st := &pbstat.DpObjectStat{}
	if len(items) > 0 {
		st.LoadedObjects = &pbstat.StringList{Items: items}
	}
	if len(trials) > 0 {
		st.ObjectTrials = &pbstat.StringList{Items: trials}
	}
	return &pbstat.Stats{DpObject: st}
}

// objectTrialItem renders one trial for the object_trials stat:
// "<slot> <id> <state>[ deadline=<RFC 3339>][ error=<quoted text>]".
func objectTrialItem(t *pb.ObjectTrialStatus) string {
	item := t.Slot + " " + t.Id + " " + t.State
	if !t.Deadline.IsZero() {
		item += " deadline=" + t.Deadline.UTC().Format(time.RFC3339)
	}
	if t.Error != "" {
		item += " error=" + strconv.Quote(t.Error)
	}
	return item
}

// GetTransferState returns a representative stub; real trsf state is a TODO.
// TODO(kscale): read the live trsf internal state from the transport.
func (s *dpService) GetTransferState(ctx context.Context, _ *wkt.Empty) (*pb.DataplaneServiceGetTransferStateResponse, error) {
	if s.peer == nil || s.peer.Streams() == nil {
		return nil, fmt.Errorf("dataplane: no transport streams available")
	}
	is := s.peer.Streams().GetInternalState()
	var sent []*pb.SentPacket
	for _, p := range is.SentPackets {
		sent = append(sent, &pb.SentPacket{
			PacketType: p.Kind,
			StreamId:   p.StreamID,
			SentAt:     p.SentTime,
			Size:       uint64(p.PacketSize),
			IsMtuProbe: p.IsMTUProbe,
		})
	}
	return &pb.DataplaneServiceGetTransferStateResponse{State: &pb.TransferInternalState{
		ActiveSendStreams:    uint64(is.ActiveSendStreams),
		ActiveReceiveStreams: uint64(is.ActiveReceiveStreams),
		CurrentMtu:           uint64(is.CurrentMTU),
		SendQueueLength:      uint64(is.SendQueueLength),
		ReceiveQueueLength:   uint64(is.ReceiveQueueLength),
		SendActionCount:      uint64(is.SendActionCount),
		UpdateWindowCount:    uint64(is.UpdateWindowCount),
		CancelStreamCount:    uint64(is.CancelStreamCount),
		BytesInFlight:        uint64(is.BytesInFlight),
		CongestionWindow:     uint64(is.CongestionWindow),
		SmoothedRtt:          is.SmoothedRTT,
		RttVariance:          is.RTTVariance,
		SentPackets:          sent,
	}}, nil
}

func (s *dpService) ListFiles(ctx context.Context, req *pb.DataplaneServiceListFilesRequest) (*pb.DataplaneServiceListFilesResponse, error) {
	dir := filepath.Join(s.fileDir, filepath.Clean("/"+req.Dir))
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return &pb.DataplaneServiceListFilesResponse{}, nil
		}
		return nil, err
	}
	resp := &pb.DataplaneServiceListFilesResponse{}
	for _, e := range entries {
		info, ierr := e.Info()
		fi := &pb.FileInfo{Name: e.Name()}
		if ierr == nil {
			fi.Size = info.Size()
			fi.ModifiedAt = info.ModTime()
			fi.Mode = info.Mode()
		}
		resp.Files = append(resp.Files, fi)
	}
	return resp, nil
}

// writeFileAtomic replaces path with data via a temp file + rename in the same
// directory, so a concurrent reader sees either the old or the new content, never a
// truncated one: the CP may send a file while other reconcilers read the one it
// replaces (l4lb hashing / loading its eBPF objects).
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	// On disk before the rename, or a power loss could leave the name with no content.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (s *dpService) RemoveFile(ctx context.Context, req *pb.DataplaneServiceRemoveFileRequest) (*wkt.Empty, error) {
	if err := os.Remove(filepath.Join(s.fileDir, filepath.Base(req.File))); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return &wkt.Empty{}, nil
}

func (s *dpService) RemoveDir(ctx context.Context, req *pb.DataplaneServiceRemoveDirRequest) (*wkt.Empty, error) {
	dir := filepath.Join(s.fileDir, filepath.Clean("/"+req.Dir))
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	return &wkt.Empty{}, nil
}

// StartDataplane starts the dataplane under the AGENT's lifetime, not this RPC's
// connection: dps hand the ctx to their servers (popcache / dns listeners), so the
// connection ctx made a CP restart close every listener while the lifecycle still
// said Running — nothing ever restarted them. The dataplane now runs until
// StopDataplane or the agent exits, exactly as with --auto-start.
func (s *dpService) StartDataplane(ctx context.Context, _ *wkt.Empty) (*wkt.Empty, error) {
	start := func() error {
		if s.cp != nil {
			s.cp.fillLocked(s.hooks) // apply holds its lock
		}
		return s.hooks.Start(s.runCtx)
	}
	if restoreOmits(s.hooks).Run {
		return &wkt.Empty{}, s.hooks.Start(s.runCtx)
	}
	return &wkt.Empty{}, s.apply(fieldRun, start, func(c *AppliedConfig) { c.Run = runRunning })
}

func (s *dpService) StopDataplane(ctx context.Context, _ *wkt.Empty) (*wkt.Empty, error) {
	if restoreOmits(s.hooks).Run {
		return &wkt.Empty{}, s.hooks.Stop()
	}
	return &wkt.Empty{}, s.apply(fieldRun, s.hooks.Stop, func(c *AppliedConfig) { c.Run = runStopped })
}

func (s *dpService) UpdateVip(ctx context.Context, req *pb.DataplaneServiceUpdateVipRequest) (*wkt.Empty, error) {
	vip, err := netip.ParseAddr(req.Vip)
	if err != nil {
		return nil, fmt.Errorf("dataplane: invalid vip %q: %w", req.Vip, err)
	}
	return &wkt.Empty{}, s.apply(fieldVips, func() error { return s.hooks.UpdateVip(vip, req.IcmpEcho) }, func(c *AppliedConfig) { c.setVip(vip, req.IcmpEcho) })
}

// UpdateIpv6Vip is UpdateVip under a name that agents which mishandle an IPv6 VIP do not
// have. UpdateVip takes one too: an older control plane sends it there.
func (s *dpService) UpdateIpv6Vip(ctx context.Context, req *pb.DataplaneServiceUpdateIpv6VipRequest) (*wkt.Empty, error) {
	return s.UpdateVip(ctx, &pb.DataplaneServiceUpdateVipRequest{Vip: req.Vip, IcmpEcho: req.IcmpEcho})
}

// RemoveVips takes deleted VIPs off the node and out of its checkpoint. One that fails
// does not keep the others.
func (s *dpService) RemoveVips(ctx context.Context, req *pb.DataplaneServiceRemoveVipsRequest) (*wkt.Empty, error) {
	vips := make([]netip.Addr, len(req.Vips))
	for i, v := range req.Vips {
		vip, err := netip.ParseAddr(v)
		if err != nil {
			return nil, fmt.Errorf("dataplane: invalid vip %q: %w", v, err)
		}
		vips[i] = vip
	}
	var errs []error
	for _, vip := range vips {
		if err := s.apply(fieldVips, func() error { return s.hooks.RemoveVip(vip) }, func(c *AppliedConfig) { c.removeVip(vip) }); err != nil {
			errs = append(errs, fmt.Errorf("remove vip %s: %w", vip, err))
		}
	}
	return &wkt.Empty{}, errors.Join(errs...)
}

func (s *dpService) UpdateDestinations(ctx context.Context, req *pb.DataplaneServiceUpdateDestinationsRequest) (*wkt.Empty, error) {
	dests := make([]stat.DestEntry, 0, len(req.Dests))
	for _, d := range req.Dests {
		ip, err := netip.ParseAddr(d.IpAddr)
		if err != nil {
			return nil, fmt.Errorf("dataplane: invalid dest ip %q: %w", d.IpAddr, err)
		}
		dests = append(dests, stat.DestEntry{
			ServerID:     d.ServerId,
			HardwareAddr: net.HardwareAddr(d.HardwareAddr),
			IPAddr:       ip,
		})
	}
	return &wkt.Empty{}, s.apply(fieldDests, func() error { return s.hooks.UpdateDestinations(dests) }, func(c *AppliedConfig) { c.Dests = toApplied(dests) })
}

func (s *dpService) UpdateRemote(ctx context.Context, req *pb.DataplaneServiceUpdateRemoteRequest) (*wkt.Empty, error) {
	remotes := make([]stat.DestEntry, 0, len(req.Remotes))
	for _, d := range req.Remotes {
		ip, err := netip.ParseAddr(d.IpAddr)
		if err != nil {
			return nil, fmt.Errorf("dataplane: invalid remote ip %q: %w", d.IpAddr, err)
		}
		remotes = append(remotes, stat.DestEntry{
			ServerID:     d.ServerId,
			HardwareAddr: net.HardwareAddr(d.HardwareAddr),
			IPAddr:       ip,
		})
	}
	return &wkt.Empty{}, s.apply(fieldRemotes, func() error { return s.hooks.UpdateRemote(remotes) }, func(c *AppliedConfig) { c.Remotes = toApplied(remotes) })
}

func (s *dpService) SyncSecret(ctx context.Context, req *pb.DataplaneServiceSyncSecretRequest) (*wkt.Empty, error) {
	if req.ConfigId > MaxSecretConfigID {
		return nil, fmt.Errorf("dataplane: QUIC-LB config_id %d out of range 0..%d", req.ConfigId, MaxSecretConfigID)
	}
	cfg := SecretConfig{ConfigID: uint8(req.ConfigId), Key: append([]byte(nil), req.SharedSecret...), AcceptOnly: req.AcceptOnly}
	omits := restoreOmits(s.hooks)
	if omits.Secret || (omits.InactiveSecrets && cfg.AcceptOnly) {
		return &wkt.Empty{}, s.hooks.SyncSecret(cfg)
	}
	return &wkt.Empty{}, s.apply(fieldSecret, func() error { return s.hooks.SyncSecret(cfg) }, func(c *AppliedConfig) {
		if omits.InactiveSecrets {
			c.Secrets = nil
		}
		c.setSecret(cfg)
		if !cfg.AcceptOnly && len(req.ConfigIds) > 0 {
			c.keepSecrets(cfg.ConfigID, req.ConfigIds)
		}
	})
}

func (s *dpService) BindInterface(ctx context.Context, req *pb.DataplaneServiceBindInterfaceRequest) (*wkt.Empty, error) {
	iface := req.Interface
	return &wkt.Empty{}, s.apply(fieldInterface, func() error { return s.hooks.BindInterface(iface) }, func(c *AppliedConfig) { c.Interface = &iface })
}

func (s *dpService) UpdateMtu(ctx context.Context, req *pb.DataplaneServiceUpdateMtuRequest) (*wkt.Empty, error) {
	var mtu int
	if _, err := fmt.Sscanf(req.Mtu, "%d", &mtu); err != nil {
		return nil, fmt.Errorf("dataplane: invalid mtu %q: %w", req.Mtu, err)
	}
	m := uint16(mtu)
	return &wkt.Empty{}, s.apply(fieldMTU, func() error { return s.hooks.UpdateMtu(m) }, func(c *AppliedConfig) { c.MTU = &m })
}
