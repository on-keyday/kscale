package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/on-keyday/kscale/httprps"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/popcache/cache"
	lbconnid "github.com/on-keyday/kscale/popcache/connid"
	"github.com/on-keyday/kscale/popcache/edge"
	"github.com/on-keyday/kscale/popcache/popmetrics"
	"github.com/on-keyday/kscale/popcache/reqlog"
	"github.com/on-keyday/kscale/popcache/types"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/stat"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/http3/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/tetratelabs/wazero"
	"golang.org/x/net/http2"
	"golang.org/x/net/ipv4"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"
)

type Config struct {
	NodeID             string
	SecureListenAddr   string
	InsecureListenAddr string
	HTTP3ListenAddr    string
	ServerID           uint32
	ServerCertFile     string
	ServerKeyFile      string
	OriginURL          string
	FileDir            *os.Root
	// CacheLimits bounds the HTTP cache's memory. The zero value means the
	// defaults (cache.DefaultMaxBytes, cache.DefaultMaxObjectBytes).
	CacheLimits cache.Limits
}

// PacketConnListener optionally overrides how the HTTP/3 UDP listener is
// created (see Server.SetCustomStreamListener). If unset, the Server falls back
// to ListenObservedPacketConn — both paths are preserved.
type PacketConnListener func(network, address string, logger *slog.Logger) (net.PacketConn, error)

// Server is the framework-free popcache HTTP/HTTPS/HTTP3 cache server. It was
// re-homed from ksdk's agent-framework `serverAgent`: all the live config that
// used to arrive via the agent framework's command dispatch + config map is now
// applied through the exported Set*/Reload*/Sync* methods, and metrics that used
// to be pushed through a framework StatReporter are now stored locally for the
// owning agent to pull (Metrics) and serve (PromMetrics).
type Server struct {
	Config
	logger *slog.Logger

	originURL             atomic.Pointer[url.URL]
	wasmComputeDefaultMs  atomic.Uint32
	wasmComputeMaxMs      atomic.Uint32
	ec                    edge.EdgeComputer
	cache                 *cache.Cache
	sharedSecret          *lbconnid.QUICLBConnIDGenerator
	runningInstanceCancel context.CancelFunc
	// instanceDone is closed once the listeners of the running instance, or of the
	// last one, are closed; listening is what they were opened with.
	instanceDone chan struct{}
	listening    listenSettings
	tcpServers   []*http.Server // of the running instance: HTTP and HTTPS
	http3Server  *http3.Server  // likewise, the one that serves until Leave; nil without TLS
	// leaving: see Leave.
	leaving atomic.Bool

	connStat   popmetrics.PoPMetricsWithLock
	launchOnce sync.Once

	// cacheSynced is the cache's totals as of the last syncCacheMetrics.
	cacheSyncMu sync.Mutex
	cacheSynced cache.Stats
	stateSynced edge.StateStats // likewise, of the wasm modules' state

	// storedCert is popcache_config's certificate: the one for every server name
	// no site is declared for, and for none (sites.go has the others).
	storedCert         atomic.Pointer[tls.Certificate]
	sites              siteCerts
	serverCertFilePath atomic.Value // string
	serverKeyFilePath  atomic.Value // string
	qlogEnabled        atomic.Bool

	// metrics sink — replaces the framework StatReporter. The latest stat
	// snapshots are stored here for the owning agent to pull via Metrics() and
	// stream over its StreamStats RPC; prometheus state is kept in promMetrics
	// (guarded by promMu) for the agent to serve at /metrics.
	promMu                 sync.Mutex
	promMetrics            *stat.PromMetrics
	latestPopcacheStat     atomic.Pointer[pbstat.PopcacheStat]
	latestPopcacheSpecStat atomic.Pointer[pbstat.PopcacheSpecStat]

	// customPacketListener optionally overrides the HTTP/3 UDP listener path.
	customPacketListener PacketConnListener

	// requestLog, if set before Start, records every request (popcache/reqlog);
	// geo resolves its source address.
	requestLog     reqlog.Sink
	requestLogNode string
	connTracker    *reqlog.ConnTracker
	geo            *geoLocator
	// debugPrefix, if set before Start, is the secret path under which the
	// debug endpoints answer (<prefix>/statusz ...); empty = they don't exist.
	debugPrefix string

	// Answers a module sends piece by piece (stream.go). runCtx is the context of
	// the running listeners: it ends their open streams.
	streamLimits streamLimits
	openStreams  clientCounter
	runCtx       atomic.Pointer[context.Context]

	http2WriteByteTimeout time.Duration

	// What a client may hold (conns.go, body.go); zero = the defaults.
	connTimeouts connTimeouts
	connLimits   connLimits
	bodyLimits   bodyLimits
	openConns    clientCounter

	// Expired cache entries (revalidate.go).
	impatientOrigin http.RoundTripper
	revalidating    revalidations

	// The HTTP/3 listener's keys and its limit on unvalidated clients (quickeys.go).
	nodeKey         *NodeKey
	quicRetryLimits quicRetryLimits // zero = the default
}

// SetDebugPrefix puts the debug endpoints (/statusz, /latencyz, /streamz, /ipz —
// probes of how the edge behaves from the internet) under a secret path prefix
// such as "/3f9c...", so that only who knows it reaches them; every other path
// is an ordinary request. Call before Start; "" = no debug endpoints.
func (s *Server) SetDebugPrefix(prefix string) {
	s.debugPrefix = strings.TrimRight(prefix, "/")
}

// SetRequestLog makes the server record every request it receives to sink,
// labelled with node (notes/ai/2026_12_03_request_log.md). Call before Start;
// nil = off.
func (s *Server) SetRequestLog(sink reqlog.Sink, node string) {
	s.requestLog, s.requestLogNode = sink, node
	if sink != nil {
		s.connTracker = reqlog.NewConnTracker(node, sink, s.logger.With("component", "reqlog"))
	}
}

// trackConns wires the request log's connection records into an HTTP server: every
// connection, also one that never gets to a request (a failed TLS handshake, nothing
// sent, not HTTP), becomes a record. No-op without a request log.
func (s *Server) trackConns(srv *http.Server) {
	if s.connTracker == nil {
		return
	}
	srv.ConnContext = s.connTracker.ConnContext
	logState := srv.ConnState
	srv.ConnState = func(c net.Conn, st http.ConnState) {
		if logState != nil {
			logState(c, st)
		}
		s.connTracker.ConnState(c, st)
	}
	srv.ErrorLog = s.connTracker.ErrorLog()
}

// captureFirstBytes wraps a TCP socket listener so the request log keeps each
// connection's first bytes (below TLS). No-op without a request log.
func (s *Server) captureFirstBytes(l net.Listener) net.Listener {
	if s.connTracker == nil {
		return l
	}
	return s.connTracker.Listener(l)
}

// reqlogGeo adapts the server's geo locator for reqlog.
func (s *Server) reqlogGeo(ip string) *reqlog.Geo {
	if s.geo == nil {
		return nil
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	g, err := s.geo.Lookup(a)
	if err != nil || g == nil {
		return nil
	}
	return &reqlog.Geo{ASN: g.ASN, Org: g.ASNOrg, Country: g.Country, City: g.City}
}

type wasmService struct {
	ec *Server
}

var _ pb.WasmServiceServer = (*wasmService)(nil)

func (s *wasmService) Register(ctx context.Context, args *pb.WasmServiceRegisterRequest) (*wkt.Empty, error) {
	wasmData, err := s.ec.FileDir.ReadFile(args.BinaryPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read wasm binary: %w", err)
	}
	err = s.ec.ec.Register(ctx, edge.ModuleSpec{
		ID:            args.Id,
		Method:        args.Method,
		Path:          args.Path,
		MatchType:     args.MatchType,
		FilePath:      args.BinaryPath,
		AllowedHosts:  args.AllowedHosts,
		ComputeBudget: time.Duration(args.ComputeBudgetMs) * time.Millisecond,
		Answers:       args.Answers,

		CanBlockSources: args.CanBlockSources,
	}, wasmData)
	if err != nil {
		return nil, fmt.Errorf("failed to register wasm binary: %w", err)
	}
	return &wkt.Empty{}, nil
}

func (s *wasmService) Unregister(ctx context.Context, args *pb.WasmServiceUnregisterRequest) (*wkt.Empty, error) {
	err := s.ec.ec.Unregister(args.Id)
	if err != nil {
		return nil, fmt.Errorf("failed to unregister wasm binary: %w", err)
	}
	return &wkt.Empty{}, nil
}

func (s *wasmService) ListAttached(ctx context.Context, _ *wkt.Empty) (*pb.WasmServiceListAttachedResponse, error) {
	infos := s.ec.ec.ListRegistered()
	var resp pb.WasmServiceListAttachedResponse
	for _, info := range infos {
		resp.Info = append(resp.Info, &pb.WasmInfo{
			Id:              info.ID,
			BinaryPath:      info.FilePath,
			BinarySize:      uint64(info.FileSize),
			Method:          info.Method,
			Path:            info.Path,
			MatchType:       info.MatchType,
			AllowedHosts:    info.AllowedHosts,
			ComputeBudgetMs: uint32(info.ComputeBudget / time.Millisecond),
			Answers:         info.Answers,
			CanBlockSources: info.CanBlockSources,
		})
	}
	return &resp, nil
}

// WasmService returns the WasmServiceServer implementation backed by this
// Server's edge computer, for the owning agent to register on its RPC manager.
func (s *Server) WasmService() pb.WasmServiceServer { return &wasmService{ec: s} }

// SourceVerdicts returns the addresses the wasm modules asked to block.
func (s *Server) SourceVerdicts() []edge.SourceVerdict { return s.ec.SourceVerdicts() }

// updateProm applies f to the Server's prometheus metrics under the lock.
func (s *Server) updateProm(f func(*stat.PromMetrics)) {
	s.promMu.Lock()
	defer s.promMu.Unlock()
	f(s.promMetrics)
}

// PromMetrics returns the Server's live prometheus metrics, for the owning agent
// to serve at /metrics. (Preserves the prometheus path that the old framework
// StatReporter.UpdatePromStat fed.)
func (s *Server) PromMetrics() *stat.PromMetrics { return s.promMetrics }

// Metrics returns the latest popcache stat snapshots, for the owning agent to
// stream over its StreamStats RPC. Either may be nil before the first tick.
func (s *Server) Metrics() (*pbstat.PopcacheStat, *pbstat.PopcacheSpecStat) {
	return s.latestPopcacheStat.Load(), s.latestPopcacheSpecStat.Load()
}

// cacheSweepTicks is how many metric ticks (seconds) pass between two sweeps of
// expired cache entries.
const cacheSweepTicks = 60

// syncCacheMetrics copies the cache's counters into the popcache metrics. The
// cache counts by itself (it does not know the metrics); the two totals are
// advanced by what they grew since the last call.
func (s *Server) syncCacheMetrics() {
	st := s.cache.Stats()
	s.cacheSyncMu.Lock()
	defer s.cacheSyncMu.Unlock()
	s.connStat.SetCacheEntries(uint64(st.Entries))
	s.connStat.SetCacheBytes(uint64(st.Bytes))
	if st.Evictions > s.cacheSynced.Evictions {
		s.connStat.AddCacheEvictionsTotal(st.Evictions - s.cacheSynced.Evictions)
		s.cacheSynced.Evictions = st.Evictions
	}
	if st.TooLarge > s.cacheSynced.TooLarge {
		s.connStat.AddCacheTooLargeTotal(st.TooLarge - s.cacheSynced.TooLarge)
		s.cacheSynced.TooLarge = st.TooLarge
	}
}

// syncStateMetrics drops what expired of the wasm modules' state and copies its
// use into the popcache metrics, like syncCacheMetrics.
func (s *Server) syncStateMetrics() {
	s.cacheSyncMu.Lock()
	defer s.cacheSyncMu.Unlock()
	st := s.ec.SweepState()
	s.connStat.SetWasmStateEntries(uint64(st.Entries))
	s.connStat.SetWasmStateBytes(uint64(st.Bytes))
	s.connStat.AddWasmStateEvictionsTotal(st.Evictions - s.stateSynced.Evictions)
	s.connStat.AddWasmStateTooLargeTotal(st.TooLarge - s.stateSynced.TooLarge)
	s.stateSynced = st
}

// FileReceived is called after name was written to the file store (Config.FileDir).
func (s *Server) FileReceived(name string) { s.geo.fileReceived(name) }

func (s *Server) syncGeolocMetrics() {
	s.connStat.SetGeolocAsnBuildTimestamp(s.geo.asn.buildEpoch())
	s.connStat.SetGeolocCityBuildTimestamp(s.geo.city.buildEpoch())
}

func (s *Server) sendMetrics(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	s.updateProm(func(m *stat.PromMetrics) {
		m.PopcacheEnabled = true
	})
	prev := stat.PopcacheStat{}
	prevSpec := stat.PopcacheSpecStat{}
	tick := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick++
			if tick%cacheSweepTicks == 0 {
				s.cache.Sweep()
			}
			s.syncCacheMetrics()
			s.syncStateMetrics()
			s.syncGeolocMetrics()
			s.connStat.SetConnsOpen(uint64(s.openConns.count()))
			metricsCopy := s.connStat.GetMetrics()
			originURL := s.originURL.Load()
			ps := stat.PopcacheStat{
				PopcacheStats: metricsCopy,
			}
			p := stat.PopcacheSpecStat{
				OriginServerAddress: originURL.String(),
			}
			if !ps.Equal(&prev) {
				s.latestPopcacheStat.Store(ps.ToProto())
				s.updateProm(func(m *stat.PromMetrics) {
					m.UpdatePopcacheStat(&ps)
				})
			}
			if !p.Equal(&prevSpec) {
				s.latestPopcacheSpecStat.Store(p.ToProto())
			}
			prev = ps
			prevSpec = p
		}
	}
}

func parseOriginURL(originStr string) (*url.URL, error) {
	originURL, err := url.Parse(originStr)
	if err != nil {
		return nil, err
	}
	if originURL.Scheme != "http" && originURL.Scheme != "https" {
		return nil, fmt.Errorf("unsupported origin URL scheme %q", originURL.Scheme)
	}
	if originURL.Host == "" {
		return nil, fmt.Errorf("origin URL must have a host")
	}
	return originURL, nil
}

// NewServer builds a popcache Server. The cache/wazero/edge construction is
// identical to the old NewServerAgent; only the framework Agent return type is
// dropped in favour of the concrete *Server.
func NewServer(config Config, logger *slog.Logger) (*Server, error) {
	if config.CacheLimits == (cache.Limits{}) {
		config.CacheLimits = cache.Limits{MaxBytes: cache.DefaultMaxBytes, MaxObjectBytes: cache.DefaultMaxObjectBytes}
	}
	c := cache.NewCacheWithLimits(config.CacheLimits)
	conf := wazero.NewRuntimeConfig().WithCloseOnContextDone(true)
	rt := wazero.NewRuntimeWithConfig(context.Background(), conf)
	// The geoip databases in the node-local file store, for geoloc_lookup and the
	// request log. FileReceived loads those that arrive later.
	geo := newGeoLocator(config.FileDir, logger.With("component", "geoloc"))
	ec, err := edge.NewEdgeComputing(rt, 100*time.Millisecond, logger.With("component", "edge_computer"), geo)
	if err != nil {
		return nil, fmt.Errorf("failed to create edge computing instance: %w", err)
	}
	originURL, err := parseOriginURL(config.OriginURL)
	if err != nil {
		return nil, fmt.Errorf("invalid origin URL %q: %w", config.OriginURL, err)
	}
	s := &Server{
		Config:       config,
		cache:        c,
		ec:           ec,
		sharedSecret: lbconnid.NewQUICLBConnIDGenerator(config.ServerID, 17),
		logger:       logger,
		promMetrics:  &stat.PromMetrics{},
		geo:          geo,

		http2WriteByteTimeout: defaultHTTP2WriteByteTimeout,
		impatientOrigin:       newImpatientOrigin(),
	}
	s.originURL.Store(originURL)
	// Seed the cert/key path atomics so Set*/Reload*/startServer never observe an
	// unset value. (The old code seeded these inside initPortStateFromListenAddrs,
	// which ran on the framework init command before any setter; doing it here
	// avoids a later launchOnce clobbering a path set via SetCertPath/SetKeyPath.)
	s.serverCertFilePath.Store(config.ServerCertFile)
	s.serverKeyFilePath.Store(config.ServerKeyFile)
	// Expose the non-sensitive serving config (origin + listener ports) to wasm
	// modules via the get_popcache_config host callback.
	s.ec.SetPopcacheConfigProvider(s)
	return s, nil
}

// PopcacheConfig implements edge.PopcacheConfigProvider: the live serving config
// exposed to wasm modules. Origin is read from the atomic (it can change via
// ApplyConfig); listener ports are parsed from the fixed listen addresses. No
// cert/key paths are exposed.
func (s *Server) PopcacheConfig() *edge.PopcacheConfigInfo {
	info := &edge.PopcacheConfigInfo{
		HTTPPort:           portOf(s.Config.InsecureListenAddr),
		HTTPSPort:          portOf(s.Config.SecureListenAddr),
		HTTP3Port:          portOf(s.Config.HTTP3ListenAddr),
		WasmComputeDefault: time.Duration(s.wasmComputeDefaultMs.Load()) * time.Millisecond,
		WasmComputeMax:     time.Duration(s.wasmComputeMaxMs.Load()) * time.Millisecond,
	}
	if u := s.originURL.Load(); u != nil {
		info.Origin = u.String()
	}
	return info
}

// SetWasmComputeBudgets sets the node-wide default/ceiling for per-module wasm
// compute budgets (0 = built-in default), driven declaratively by the
// popcache_config reconcile via ApplyConfig.
func (s *Server) SetWasmComputeBudgets(defaultMs, maxMs uint32) {
	s.wasmComputeDefaultMs.Store(defaultMs)
	s.wasmComputeMaxMs.Store(maxMs)
}

// portOf extracts the numeric port from a listen address like ":443" or
// "0.0.0.0:8080"; returns 0 when the address has no parseable port.
func portOf(listenAddr string) uint16 {
	_, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return 0
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(p)
}

// SetCustomStreamListener overrides how the HTTP/3 UDP listener is created. If
// never set (nil), the normal ListenObservedPacketConn path is used.
func (s *Server) SetCustomStreamListener(l PacketConnListener) { s.customPacketListener = l }

func (s *Server) mainHandler(w http.ResponseWriter, r *http.Request) {
	originURL := s.originURL.Load()
	doAbort := func() {
		s.logger.Info("Request is aborted by edge function, disconnect", "method", r.Method, "path", r.URL.Path)
		hijacked, ok := w.(http.Hijacker)
		if !ok {
			s.logger.Error("Response writer does not support hijacking, cannot abort connection")
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		conn, _, err := hijacked.Hijack()
		if err != nil {
			s.logger.Error("Failed to hijack connection", "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		s.logger.Info("Hijacking connection", "remote_addr", conn.RemoteAddr())
		conn.Close() // Close the connection to abort

	}
	hookCtx, hookDone := hookContext(r)
	defer hookDone()
	reqID, err := s.ec.StartRequest(hookCtx, r)
	var handleRequest func(*http.Request)
	var handleResponse func(*http.Response)
	routing := edge.Routing_Cont
	// answers: the module answers every request itself (ModuleSpec.Answers);
	// edgeFailed: its hooks failed. Such a request never reaches the origin.
	answers, edgeFailed := false, false
	hasModule := !errors.Is(err, edge.ErrNoEdgeFunction) // also one that could not start
	bodyLate := false                                    // the response phase ended because the request body was late
	var body *clientBody                                 // nil = none, or no module
	// A body that does not come in time: the module, if one runs, did not see it,
	// and the origin would get a part of it.
	bodyTimedOut := func() {
		reqlog.SetHandler(r.Context(), "body-timeout")
		if answers {
			panic(http.ErrAbortHandler) // the host gives no answer of its own
		}
		clear(w.Header())      // what the module made of a deny so far
		if r.ProtoMajor == 1 { // a header HTTP/2 and HTTP/3 forbid
			w.Header().Set("Connection", "close")
		}
		w.WriteHeader(http.StatusRequestTimeout)
	}
	if errors.Is(err, edge.ErrAnswersModuleFailed) {
		s.logger.Error("Edge module that answers every request could not start; dropping the connection", "error", err)
		reqlog.SetHandler(r.Context(), "wasm-abort")
		doAbort()
		return
	}
	if err != nil {
		if !errors.Is(err, edge.ErrNoEdgeFunction) {
			s.logger.Error("Failed to start request", "error", err)
		}
		s.logger.Info("No edge function registered", "method", r.Method, "path", r.URL.Path)
		handleRequest = func(req *http.Request) {}
		handleResponse = func(resp *http.Response) {}
	} else {
		s.logger.Info("Edge function started", "method", r.Method, "path", r.URL.Path, "req_id", reqID)
		answers = s.ec.Answers(reqID)
		if r.Body != nil && r.Body != http.NoBody {
			body = &clientBody{ReadCloser: r.Body, guard: guardFrom(r), pull: s.bodyLimits.pull}
			if body.pull <= 0 {
				body.pull = defaultBodyLimits.pull
			}
			r.Body = body
		}
		defer func() {
			// Also when the request is cancelled (the client left), so the module learns
			// of the end; not when a hook was running or called after that: it kills the
			// instance.
			if err := s.ec.FinishRequest(context.WithoutCancel(r.Context()), reqID); err != nil {
				s.logger.Error("Failed to finish request", "error", err)
			}
		}()
		handleRequest = func(req *http.Request) {
			req.Header.Set("Host", req.Host) // reset for edge function
			err := s.ec.ProcessRequest(hookCtx, reqID, s.ServerID, req)
			if err != nil {
				s.logger.Error("Failed to process request", "error", err)
				edgeFailed = true
			}
			cloned := req.Clone(r.Context())
			changeRoute := edge.Routing_Cont
			err = s.ec.ModifyRequest(hookCtx, reqID, func(d []edge.DiffData) error {
				for i := range d {
					if r := d[i].Routing(); r != nil {
						changeRoute = *r
						continue
					}
					err := edge.DefaultModifyRequest(&d[i], cloned)
					if err != nil {
						return err
					}
				}
				return nil
			}, true)
			if err != nil {
				edgeFailed = true
				return
			}
			*req = *cloned
			routing = changeRoute
		}
		handleResponse = func(resp *http.Response) {
			// An answer the module writes itself keeps its header names as written.
			apply := edge.DefaultModifyResponse
			if routing == edge.Routing_Respond {
				apply = edge.ModifyResponseExactKeys
			}
			// first, apply the changes from on_request
			err := s.ec.ModifyResponse(hookCtx, reqID, func(d []edge.DiffData) error {
				for i := range d {
					if r := d[i].Routing(); r != nil {
						routing = *r
						continue
					}
					err := apply(&d[i], resp)
					if err != nil {
						return err
					}
				}
				return nil
			}, true)
			if err != nil {
				s.logger.Error("Failed to modify response", "error", err)
				edgeFailed = true
				return
			}
			err = s.ec.ProcessResponse(hookCtx, reqID, resp)
			if err != nil {
				s.logger.Error("Failed to process response", "error", err)
				edgeFailed = true
				if guardFrom(r).timedOut() {
					bodyLate = true
					return // half an answer; the caller sends a 408 instead
				}
			}
			// then, apply the changes from on_response
			err = s.ec.ModifyResponse(hookCtx, reqID, func(d []edge.DiffData) error {
				for i := range d {
					if r := d[i].Routing(); r != nil {
						routing = *r
						continue
					}
					err := apply(&d[i], resp)
					if err != nil {
						return err
					}
				}
				return nil
			}, true)
			if err != nil {
				s.logger.Error("Failed to modify response", "error", err)
				return
			}
		}
	}
	if !guardFrom(r).timedOut() { // the request log reads the start of it
		handleRequest(r)
	}
	if guardFrom(r).timedOut() {
		bodyTimedOut()
		return
	}
	if answers && (edgeFailed || (routing != edge.Routing_Respond && routing != edge.Routing_Deny && routing != edge.Routing_Abort)) {
		s.logger.Error("Edge module that answers every request gave no answer; dropping the connection",
			"method", r.Method, "path", r.URL.Path, "failed", edgeFailed, "routing", routing)
		reqlog.SetHandler(r.Context(), "wasm-abort")
		doAbort()
		return
	}
	if routing == edge.Routing_Abort {
		reqlog.SetHandler(r.Context(), "wasm-abort")
		doAbort()
		return
	}
	if routing == edge.Routing_Respond {
		// The wasm answers by itself: no origin, no cache. Its response phase
		// shapes an empty 200 into the whole response (status, header, body); the
		// host adds nothing of its own.
		reqlog.SetHandler(r.Context(), "wasm")
		resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody, Request: r}
		handleResponse(resp)
		if bodyLate {
			bodyTimedOut()
			return
		}
		if routing == edge.Routing_Abort || (answers && edgeFailed) {
			reqlog.SetHandler(r.Context(), "wasm-abort")
			doAbort()
			return
		}
		if routing == edge.Routing_Stream && !edgeFailed {
			dropLength(resp.Header)
			if streamable(r.Method, resp.StatusCode) {
				s.serveStream(w, r, body, reqID, resp, answers)
				return
			}
			resp.Body = nil // no Content-Length made from the first part of a stream
		}
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		if resp.Body != nil {
			if _, err := io.Copy(w, resp.Body); err != nil {
				s.logger.Error("Failed to write response body", "error", err)
			}
		}
		return
	}
	if routing == edge.Routing_Deny {
		reqlog.SetHandler(r.Context(), "wasm-deny")
		respHdr := w.Header()
		respHdr.Set("Content-Type", "text/plain; charset=utf-8")
		resp := &http.Response{
			StatusCode: http.StatusForbidden,
			Header:     respHdr,
			Body:       io.NopCloser(bytes.NewBufferString("Access denied by edge function")),
		}
		handleResponse(resp)
		if bodyLate {
			bodyTimedOut()
			return
		}
		w.Header().Set("X-KScale-PoPCache-Hit", "false")
		w.WriteHeader(resp.StatusCode)
		if _, err := io.Copy(w, resp.Body); err != nil {
			s.logger.Error("Failed to write response body", "error", err)
		}
		return
	}
	isCacheable := r.Method == http.MethodGet || r.Method == http.MethodHead
	var cacheKey string
	var stored *cache.Candidate // not fresh
	// Whether the origin may be asked about stored, or for a new one, without this
	// request's module: not if it has one, whose response phase shapes the body (a
	// 304 has none), decides what is stored and ends with the request; not if one
	// shaped stored; and not for a HEAD, as a GET of the URL can have a module of its
	// own.
	plain := false
	serveCached := func(w http.ResponseWriter, k *cache.Candidate, state string) {
		resp := k.Response(r)
		reqlog.SetHandler(r.Context(), "cache")
		s.logger.Info("Cache hit", "key", cacheKey, "state", state)
		s.connStat.IncrementCacheHitsTotal()
		if routing == edge.Routing_SkipResponseExecIfCached {
			handleResponse(resp)
			if bodyLate {
				bodyTimedOut()
				return
			}
		}
		// The stored header fields describe the stored body (Content-Type,
		// Content-Encoding), carry the rest of the response (Location) and its
		// age; without them the body alone is not the response.
		if !hasModule && !k.Shaped() { // or the body need not be the one its ETag names
			answerCondition(r, resp)
		}
		copyEndToEndHeader(w.Header(), resp.Header)
		w.Header().Set("X-KScale-PoPCache-Hit", "true")
		w.Header().Set(cacheStateHeader, state)
		w.WriteHeader(resp.StatusCode)
		if _, err := io.Copy(w, resp.Body); err != nil {
			s.logger.Error("Failed to write cached response body", "error", err)
		}
	}
	if isCacheable && !(routing == edge.Routing_NoCache ||
		routing == edge.Routing_SkipCache) {
		cacheKey, stored = s.cache.Lookup(r)
		if stored != nil && stored.Fresh() {
			serveCached(w, stored, "fresh")
			return
		}
		plain = stored != nil && !hasModule && !stored.Shaped() && r.Method == http.MethodGet
		if plain && stored.ServeWhileRevalidate() {
			s.revalidateInBackground(r, originURL, cacheKey, stored)
			s.connStat.IncrementCacheStaleWhileRevalidateTotal()
			serveCached(w, stored, "stale-while-revalidate")
			return
		}
	}
	reqlog.SetHandler(r.Context(), "origin")
	s.logger.Info("Fetching from origin", "url", originURL.String()+r.URL.RequestURI())
	// Handle GET and HEAD requests
	conditional := false // the origin was asked whether stored is still current
	// Settled now: the window must not close on a request that was cut short for it.
	onError := stored != nil && stored.ServeOnError()
	reverseProxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			if !plain || r.In.Header.Get("Range") != "" {
				// (A 304 would make the whole body of the part asked for.)
				s.rewriteToOrigin(r, originURL, nil)
				return
			}
			conditional = s.rewriteToOrigin(r, originURL, stored)
		},
		ModifyResponse: func(resp *http.Response) error {
			if originFailed(resp.StatusCode) && onError {
				return fmt.Errorf("origin answered %d", resp.StatusCode) // to ErrorHandler
			}
			handleResponse(resp)
			if bodyLate {
				return os.ErrDeadlineExceeded // to ErrorHandler
			}
			if routing == edge.Routing_Abort {
				reqlog.SetHandler(r.Context(), "wasm-abort")
				doAbort()
				return nil
			}
			// cacheKey is empty when the lookup was skipped (SkipCache at the
			// request phase, or a method that is never looked up). Nothing is
			// stored then: before, such a response went under a key made from
			// the origin's URL, which no lookup used, so it was never served.
			if conditional && resp.StatusCode == http.StatusNotModified {
				resp.Body.Close()
				setCookie := resp.Header.Values("Set-Cookie")
				*resp = *stored.Revalidated(r, resp.Header).Response(r)
				for _, v := range setCookie { // for this client only
					resp.Header.Add("Set-Cookie", v)
				}
				answerCondition(r, resp)
				reqlog.SetHandler(r.Context(), "cache")
				s.connStat.IncrementCacheHitsTotal()
				s.connStat.IncrementCacheRevalidatedTotal()
				resp.Header.Set("X-KScale-PoPCache-Hit", "true")
				resp.Header.Set(cacheStateHeader, "revalidated")
				return nil
			}
			// Store does not read the body; it captures it while the proxy
			// copies it to the client.
			if routing != edge.Routing_NoCache && cacheKey != "" &&
				!s.cache.Store(cacheKey, r, resp, cache.StoreOptions{Force: routing == edge.Routing_ForceCache, Shaped: hasModule}) &&
				stored != nil && r.Method == http.MethodGet {
				stored.Superseded(resp.StatusCode, resp.Header)
			}
			s.connStat.IncrementCacheMissesTotal()
			resp.Header.Set("X-KScale-PoPCache-Hit", "false")
			resp.Header.Del(cacheStateHeader) // the origin's, if that is a popcache
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			if guardFrom(r).timedOut() {
				bodyTimedOut()
				return
			}
			s.logger.Error("Failed to proxy to origin", "error", err)
			if onError && r.Context().Err() == nil {
				if plain && timedOut(err) {
					s.revalidateInBackground(r, originURL, cacheKey, stored)
				}
				s.connStat.IncrementCacheStaleIfErrorTotal()
				serveCached(w, stored, "stale-if-error")
				return
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	if onError && plain { // else a slow origin would never renew the entry
		reverseProxy.Transport = s.impatientOrigin
	}
	reverseProxy.ServeHTTP(w, r)
}

// hopByHopHeader lists the fields that belong to one connection, not to the
// response (RFC 9110 section 7.6.1, and the ones httputil.ReverseProxy drops).
var hopByHopHeader = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// copyEndToEndHeader copies src's fields into dst, except the hop-by-hop ones
// and the ones src's Connection field names (RFC 9111 section 3.1).
func copyEndToEndHeader(dst, src http.Header) {
	skip := make(map[string]bool, len(hopByHopHeader))
	for _, name := range hopByHopHeader {
		skip[name] = true
	}
	for _, v := range src.Values("Connection") {
		for name := range strings.SplitSeq(v, ",") {
			skip[http.CanonicalHeaderKey(strings.TrimSpace(name))] = true
		}
	}
	for name, values := range src {
		if !skip[http.CanonicalHeaderKey(name)] {
			dst[name] = append([]string(nil), values...)
		}
	}
}

func (s *Server) setHandlers() http.Handler {
	logger := s.logger
	mux := http.NewServeMux()
	rps := httprps.NewMiddleware(s.withRequestLog(mux), func(r *http.Request) {
		s.connStat.IncrementRequestsTotal()
		// currently collect version only
		switch r.ProtoMajor {
		case 1:
			switch r.ProtoMinor {
			case 1:
				if r.TLS != nil {
					s.connStat.IncrementPerProtocolTotalHttp11()
					logger.Info("HTTP/1.1 over TLS connection", "remote_address", r.RemoteAddr)
				} else {
					s.connStat.IncrementPerProtocolTotalHttp11Plain()
					logger.Info("HTTP/1.1 plain connection", "remote_address", r.RemoteAddr)
				}
			case 0:
				if r.TLS != nil {
					s.connStat.IncrementPerProtocolTotalHttp10()
					logger.Info("HTTP/1.0 over TLS connection", "remote_address", r.RemoteAddr)
				} else {
					s.connStat.IncrementPerProtocolTotalHttp10Plain()
					logger.Info("HTTP/1.0 plain connection", "remote_address", r.RemoteAddr)
				}
			default:
				logger.Info("Unknown HTTP/1.x connection", "version", r.Proto, "remote_address", r.RemoteAddr)
			}
		case 2:
			s.connStat.IncrementPerProtocolTotalHttp2()
			logger.Info("HTTP/2 connection", "remote_address", r.RemoteAddr)
		case 3:
			s.connStat.IncrementPerProtocolTotalHttp3()
			logger.Info("HTTP/3 connection", "remote_address", r.RemoteAddr)
		default:
			if r.TLS != nil {
				s.connStat.IncrementPerProtocolTotalOther()
				logger.Info("Unknown HTTP over TLS connection", "version", r.Proto, "remote_address", r.RemoteAddr)
			} else {
				s.connStat.IncrementPerProtocolTotalOtherPlain()
				logger.Info("Unknown HTTP version connection", "version", r.Proto, "remote_address", r.RemoteAddr)
			}
		}
		switch r.Method {
		case http.MethodGet:
			s.connStat.IncrementPerMethodTotalGet()
		case http.MethodHead:
			s.connStat.IncrementPerMethodTotalHead()
		case http.MethodPost:
			s.connStat.IncrementPerMethodTotalPost()
		case http.MethodPut:
			s.connStat.IncrementPerMethodTotalPut()
		case http.MethodPatch:
			s.connStat.IncrementPerMethodTotalPatch()
		case http.MethodDelete:
			s.connStat.IncrementPerMethodTotalDelete()
		case http.MethodOptions:
			s.connStat.IncrementPerMethodTotalOptions()
		case http.MethodTrace:
			s.connStat.IncrementPerMethodTotalTrace()
		case http.MethodConnect:
			s.connStat.IncrementPerMethodTotalConnect()
		default:
			s.connStat.IncrementPerMethodTotalOther()
		}
	}, func(r *http.Request) {
		s.connStat.IncrementRequestsEndTotal()
	})
	// Debug endpoints exist only under the secret prefix (SetDebugPrefix). Their
	// requests are the operator's own probes: recorded with handler "debug" so
	// the attack catalog leaves them out.
	debug := func(path string, h http.HandlerFunc) {
		if s.debugPrefix != "" {
			mux.HandleFunc(s.debugPrefix+path, func(w http.ResponseWriter, r *http.Request) {
				reqlog.SetHandler(r.Context(), "debug")
				h(w, r)
			})
		}
	}
	debug("/statusz", func(w http.ResponseWriter, r *http.Request) {
		st := types.PoPStatus{
			Id:     s.NodeID,
			Uptime: stat.ServerUptime().Seconds(),
			Load:   rps.GetRPS(),
		}
		bs, err := json.MarshalIndent(st, "", "  ")
		if err != nil {
			logger.Error("Failed to marshal PoP status", "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)

		_, _ = w.Write(bs)
	})
	debug("/latencyz", func(w http.ResponseWriter, r *http.Request) {
		// return 204
		w.WriteHeader(http.StatusNoContent)
	})
	debug("/streamz", func(w http.ResponseWriter, r *http.Request) {
		// 1分間ストリーミングでデータを送り続ける
		w.WriteHeader(http.StatusOK)
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		counter := 0
		flusher, ok := w.(http.Flusher)
		if !ok {
			logger.Error("Response writer does not support flushing")
		}
		flusher.Flush()
		for counter < 60 {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				_, _ = w.Write([]byte("data chunk " + strconv.Itoa(counter) + "\n"))
				if ok {
					flusher.Flush()
				}
				counter++
			}
		}
		w.Write([]byte("end of stream\n"))
	})
	debug("/ipz", func(w http.ResponseWriter, r *http.Request) {
		// return client IP address
		ip := r.RemoteAddr
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(ip + "\n"))
	})

	mux.HandleFunc("/", s.mainHandler)

	return s.closeWhenLeaving(s.guardBodies(rps))
}

// closeWhenLeaving ends a client's TCP connection with the answer it gets after Leave.
// HTTP/2 makes a GOAWAY of the field. It does not see SetKeepAlivesEnabled, which is
// for net/http's own HTTP/2 only.
func (s *Server) closeWhenLeaving(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor < 3 && s.leaving.Load() {
			w.Header().Set("Connection", "close")
		}
		h.ServeHTTP(w, r)
	})
}

// withRequestLog wraps h so every request is recorded, when a request log is set.
// popcache's own debug endpoints (under the secret prefix) are recorded too, with
// handler "debug".
func (s *Server) withRequestLog(h http.Handler) http.Handler {
	if s.requestLog == nil {
		return h
	}
	return reqlog.Middleware(h, reqlog.Options{Node: s.requestLogNode, Sink: s.requestLog, Geo: s.reqlogGeo})
}

func (s *Server) getConnStateLogger() func(conn net.Conn, state http.ConnState) {
	return func(conn net.Conn, state http.ConnState) {
		s.countTimeout(conn, state)
		switch state {
		case http.StateNew:
			s.connStat.IncrementConnectTotal()
			s.logger.Info("New connection", "remote_address", conn.RemoteAddr(), "local_address", conn.LocalAddr())
		case http.StateHijacked:
			s.connStat.IncrementHijackedTotal()
			s.logger.Info("Connection hijacked", "remote_address", conn.RemoteAddr(), "local_address", conn.LocalAddr())
		case http.StateClosed:
			s.connStat.IncrementCloseTotal()
			s.logger.Info("Connection closed", "remote_address", conn.RemoteAddr(), "local_address", conn.LocalAddr())
		}
	}
}

// shutdownTimeout is how long open requests may take after the server was told to stop.
const shutdownTimeout = 5 * time.Second

// stopTimeout is how long StopAndWait waits in all. After shutdownTimeout the TCP servers
// wait for nothing more; the HTTP/3 ones cut their connections, and then http3.Server.Close
// waits for the handlers, however long they take to heed it.
const stopTimeout = shutdownTimeout + 2*time.Second

func (s *Server) setupShutdown(ctx context.Context, shutdown interface{ Shutdown(context.Context) error }, gr *errgroup.Group) {
	gr.Go(func() error {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := shutdown.Shutdown(shutdownCtx); err != nil {
			s.logger.Error("Failed to shutdown server", "error", err)
			return err
		}
		return nil
	})
}

// setTimeout sets connTimeouts. net/http takes the TLS handshake's from
// ReadHeaderTimeout, and HTTP/2 its idle one from IdleTimeout.
//
// TODO: make this configurable
func (s *Server) setTimeout(srv *http.Server) {
	t := s.timeouts()
	srv.ReadHeaderTimeout = t.header
	srv.ReadTimeout = 0
	srv.WriteTimeout = 0
	srv.IdleTimeout = t.idle
}

func (s *Server) setupHTTPServer(ctx context.Context, mux http.Handler, gr *errgroup.Group, cancel context.CancelFunc) error {
	httpServ := &http.Server{
		Addr:      s.InsecureListenAddr,
		Handler:   mux,
		ConnState: s.getConnStateLogger(),
	}
	s.setTimeout(httpServ)
	s.trackConns(httpServ)
	s.tcpServers = append(s.tcpServers, httpServ)
	addr := httpServ.Addr
	if addr == "" {
		addr = ":http" // as ListenAndServe
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		s.logger.Error("Failed to listen on TCP", "address", addr, "error", err)
		return err
	}
	gr.Go(func() error {
		defer cancel()
		if err := httpServ.Serve(s.captureFirstBytes(s.limitConns(lis, false))); err != nil {
			if errors.Is(err, http.ErrServerClosed) {
				s.logger.Info("HTTP server closed")
				return nil
			}
			s.logger.Error("HTTP server error", "error", err)
			return err
		}
		return nil
	})
	s.setupShutdown(ctx, httpServ, gr)
	return nil
}

type ObservedPacketConn struct {
	quic.OOBCapablePacketConn
	bt     *ipv4.PacketConn
	logger *slog.Logger
	// observe, when set, sees each received datagram before quic-go does (the
	// request log reads client Initials from it: reqlog.ConnTracker.QUICDatagram).
	observe func(remote net.Addr, b []byte)
}

func (c *ObservedPacketConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	//c.logger.Info("WritePacket", "to", addr.String(), "len", len(b), "oob_len", len(oob), "oob_bytes", oob)
	// 非対称ルーティング実現のために送信元ifindexを指定しているOOBを書き換える。
	// srcについてはそのままのほうが都合が良いので残す
	// see also https://github.com/quic-go/quic-go/blame/7659dd8e0fa06b41290ad29af323d93d673c6b36/sys_conn_oob.go#L280
	// if info.addr.Is4() {
	// 	ip := info.addr.As4()
	// 	// struct in_pktinfo {
	// 	// 	unsigned int   ipi_ifindex;  /* Interface index */
	// 	// 	struct in_addr ipi_spec_dst; /* Local address */
	// 	// 	struct in_addr ipi_addr;     /* Header Destination address */
	// 	// };
	// 	cm := ipv4.ControlMessage{
	// 		Src:     ip[:],
	// 		IfIndex: int(info.ifIndex),
	// 	}
	// 	return cm.Marshal()
	// } else if info.addr.Is6() {
	// 	ip := info.addr.As16()
	// 	// struct in6_pktinfo {
	// 	// 	struct in6_addr ipi6_addr;    /* src/dst IPv6 address */
	// 	// 	unsigned int    ipi6_ifindex; /* send/recv interface index */
	// 	// };
	// 	cm := ipv6.ControlMessage{
	// 		Src:     ip[:],
	// 		IfIndex: int(info.ifIndex),
	// 	}
	// 	return cm.Marshal()
	// }
	// 先頭に以下が16バイトある
	// struct cmsghdr {
	// 	size_t cmsg_len;    /* Data byte count, including header
	// 							(type is socklen_t in POSIX) */
	// 	int    cmsg_level;  /* Originating protocol */
	// 	int    cmsg_type;   /* Protocol-specific type */
	// /* followed by
	// 	unsigned char cmsg_data[]; */
	// };
	const cmsghdrLen = unix.SizeofCmsghdr
	if addr.IP.To4() != nil {
		c.logger.Debug("IPv4 packet detected, zeroing ifindex in OOB", "addr", addr.String())
		// 先頭4バイトを0にすることでifindexを0にする
		if len(oob) >= cmsghdrLen+4 {
			for i := 0; i < 4; i++ {
				oob[cmsghdrLen+i] = 0
			}
		}
	} else if addr.IP.To16() != nil {
		c.logger.Debug("IPv6 packet detected, zeroing ifindex in OOB", "addr", addr.String())
		// +16バイト目から4バイトを0にすることでifindexを0にする
		if len(oob) >= cmsghdrLen+16+4 {
			for i := 0; i < 4; i++ {
				oob[cmsghdrLen+16+i] = 0
			}
		}
	}
	return c.OOBCapablePacketConn.WriteMsgUDP(b, oob, addr)
}

func (c *ObservedPacketConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	n, err := c.bt.ReadBatch(ms, flags)
	for i := 0; i < n; i++ {
		c.logger.Debug("ReadPacket", "from", ms[i].Addr.String(), "len", ms[i].N)
		if c.observe != nil && len(ms[i].Buffers) > 0 && ms[i].N <= len(ms[i].Buffers[0]) {
			c.observe(ms[i].Addr, ms[i].Buffers[0][:ms[i].N])
		}
	}
	return n, err
}

func ListenObservedPacketConn(network, address string, logger *slog.Logger) (*ObservedPacketConn, error) {
	pkt, err := net.ListenPacket(network, address)
	if err != nil {
		return nil, err
	}
	oobcap, ok := pkt.(quic.OOBCapablePacketConn)
	if !ok {
		return nil, fmt.Errorf("PacketConn %T does not implement OOBCapablePacketConn", pkt)
	}
	return &ObservedPacketConn{OOBCapablePacketConn: oobcap, bt: ipv4.NewPacketConn(pkt), logger: logger}, nil
}

func (s *Server) setupHTTP3Server(ctx context.Context, mux http.Handler, gr *errgroup.Group, tlsConf *tls.Config, cancel context.CancelFunc) error {
	resetKey, err := s.statelessResetKey()
	if err != nil {
		return fmt.Errorf("stateless reset key: %w", err)
	}
	tokenKey, tokenKeyFrom, err := s.addressTokenKey()
	if err != nil {
		return fmt.Errorf("address token key: %w", err)
	}
	newServer := func() *http3.Server {
		srv := &http3.Server{
			Addr:    s.HTTP3ListenAddr,
			Handler: mux,
			Logger:  s.logger,
		}
		if s.connTracker != nil {
			srv.ConnContext = s.connTracker.QUICConnContext
		}
		return srv
	}
	// afterLeave takes the new connections once Leave has shut srv down, which stays with
	// those it has: a http3.Server cannot send its GOAWAY and go on accepting.
	srv, afterLeave := newServer(), newServer()
	s.http3Server = srv
	var pkt net.PacketConn
	if s.customPacketListener != nil {
		pkt, err = s.customPacketListener("udp", s.HTTP3ListenAddr, s.logger)
	} else {
		pkt, err = ListenObservedPacketConn("udp", s.HTTP3ListenAddr, s.logger)
	}
	if err != nil {
		s.logger.Error("Failed to listen on UDP for HTTP/3", "address", s.HTTP3ListenAddr, "error", err)
		return err
	}
	if opc, ok := pkt.(*ObservedPacketConn); ok && s.connTracker != nil {
		opc.observe = s.connTracker.QUICDatagram
	}
	tr := &quic.Transport{
		Conn:                  pkt,
		ConnectionIDLength:    17,
		ConnectionIDGenerator: s.sharedSecret,
		StatelessResetKey:     resetKey,
		TokenGeneratorKey:     tokenKey,
		VerifySourceAddress:   s.verifySourceAddress(),
	}
	// The least limit quic-go has for its datagrams, so it has to be what every path for QUIC
	// carries (RFC 9000 14). The default, 1280, makes IPv6 packets of 1328 bytes: over a link
	// with the least IPv6 MTU, 1280, the handshake timed out. quic-go probes for more itself
	// (RFC 8899), without ICMP errors (docs/path-mtu.md).
	conf := &quic.Config{InitialPacketSize: 1200}
	if s.qlogEnabled.Load() {
		os.Setenv("QLOGDIR", "./logs/qlogs")    // set qlog dir TODO: make configurable
		err = os.MkdirAll("./logs/qlogs", 0755) // ensure dir exists
		if err != nil {
			s.logger.Error("Failed to create logs directory for qlog", "error", err)
			return err
		}
		conf.Tracer = func(ctx context.Context, isClient bool, connID quic.ConnectionID) qlogwriter.Trace {
			return qlog.DefaultConnectionTracer(ctx, isClient, connID)
		}
	}
	if s.connTracker != nil {
		qlogTracer := conf.Tracer
		conf.Tracer = func(ctx context.Context, isClient bool, connID quic.ConnectionID) qlogwriter.Trace {
			var q qlogwriter.Trace
			if qlogTracer != nil {
				q = qlogTracer(ctx, isClient, connID)
			}
			return reqlog.TeeTrace(s.connTracker.QUICTracer(ctx, isClient, connID), q)
		}
	}

	qlis, err := tr.Listen(http3.ConfigureTLSConfig(tlsConf), conf)
	if err != nil {
		s.logger.Error("Failed to start QUIC listener", "error", err)
		return err
	}

	s.logger.Info("Starting HTTP/3 server", "address", s.HTTP3ListenAddr, "stateless_reset", resetKey != nil, "token_key", tokenKeyFrom)

	gr.Go(func() error {
		defer cancel()
		defer pkt.Close()
		defer tr.Close()
		defer qlis.Close()
		if err := serveInTurn(ctx, qlis, srv, afterLeave); err != nil {
			if errors.Is(err, http.ErrServerClosed) {
				if s.leaving.Load() {
					// Closing the transport below cuts the connections: first their answers.
					s.shutdownHTTP3(srv, afterLeave)
				}
				s.logger.Info("HTTP/3 server closed")
				return nil
			}
			s.logger.Error("Failed to serve QUIC listener", "error", err)
			return err
		}
		return nil
	})

	s.setupShutdown(ctx, srv, gr)
	s.setupShutdown(ctx, afterLeave, gr)
	return nil
}

// serveInTurn serves l with srv until that is shut down, then with next, until ctx ends.
func serveInTurn(ctx context.Context, l http3.QUICListener, srv, next *http3.Server) error {
	turns := &turnListener{QUICListener: l}
	err := srv.ServeListener(turns)
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
		turns.again, turns.last = turns.last, nil
		err = next.ServeListener(turns)
	}
	return err
}

// turnListener keeps the connection that a http3.Server took and did not serve:
// ServeListener drops the one that Accept returns while Shutdown is called, and its client
// would wait for an answer until the transport closes. One that it does serve is followed
// by another Accept, so after ServeListener has returned, last is the dropped one, if any.
// Not safe for concurrent use: one ServeListener at a time.
type turnListener struct {
	http3.QUICListener
	last  *quic.Conn // what the latest Accept returned
	again *quic.Conn // what the next Accept is to return
}

func (l *turnListener) Accept(ctx context.Context) (c *quic.Conn, err error) {
	if c, l.again = l.again, nil; c == nil {
		c, err = l.QUICListener.Accept(ctx)
	}
	l.last = c
	return c, err
}

// shutdownHTTP3 tells the clients of srvs to go (GOAWAY), and closes after shutdownTimeout
// the connections that are still there.
func (s *Server) shutdownHTTP3(srvs ...*http3.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	for _, srv := range srvs {
		if err := srv.Shutdown(ctx); err != nil {
			s.logger.Info("HTTP/3 connections closed before they were done", "error", err)
		}
	}
}

// defaultHTTP2WriteByteTimeout closes an HTTP/2 connection that has data to send but
// takes not one byte for this long.
const defaultHTTP2WriteByteTimeout = time.Minute

// tcpTLSConfig is the TLS config of the TCP (HTTPS) listener: the shared one plus
// ALPN h2 and http/1.1. Serving a hand-made tls.NewListener, net/http never adds
// h2 itself (http2.ConfigureServer no longer touches NextProtos either), so
// without it every HTTPS client fell back to HTTP/1.1. A clone: the shared config
// is also HTTP/3's.
func tcpTLSConfig(base *tls.Config) *tls.Config {
	c := base.Clone()
	c.NextProtos = []string{"h2", "http/1.1"}
	return c
}

func (s *Server) setupHTTPSServer(ctx context.Context, mux http.Handler, gr *errgroup.Group, tlsConf *tls.Config, cancel context.CancelFunc) error {
	tlsServ := &http.Server{
		Addr:      s.SecureListenAddr,
		TLSConfig: tlsConf,
		ConnState: s.getConnStateLogger(),
		Handler:   mux,
	}
	s.setTimeout(tlsServ) // before http2.ConfigureServer, which reads it
	s.trackConns(tlsServ)
	s.tcpServers = append(s.tcpServers, tlsServ)

	lis, err := net.Listen("tcp", s.SecureListenAddr)
	if err != nil {
		s.logger.Error("Failed to listen on TCP", "address", s.SecureListenAddr, "error", err)
		return err
	}

	tcpConf := tcpTLSConfig(tlsConf)
	tlsServ.TLSConfig = tcpConf
	if s.connTracker != nil {
		s.connTracker.SetupTLS(tcpConf) // connection records carry the decrypted client bytes
	}
	lis = tls.NewListener(s.captureFirstBytes(s.limitConns(lis, true)), tcpConf)

	// Without WriteByteTimeout a client that stops reading its TCP connection
	// holds the handlers of all its streams for ever: a stream's write deadline
	// only queues a reset behind the frame that is stuck.
	err = http2.ConfigureServer(tlsServ, &http2.Server{WriteByteTimeout: s.http2WriteByteTimeout})
	if err != nil {
		s.logger.Error("Failed to configure HTTP/2 server", "error", err)
		return err
	}

	s.logger.Info("Starting HTTPS server", "address", s.SecureListenAddr)

	gr.Go(func() error {
		defer cancel()
		if err := tlsServ.Serve(lis); err != nil {
			if errors.Is(err, http.ErrServerClosed) {
				s.logger.Info("HTTPS server closed")
				return nil
			}
			s.logger.Error("Failed to start HTTPS server", "error", err)
			return err
		}
		return nil
	})

	s.setupShutdown(ctx, tlsServ, gr)

	return nil
}

func (s *Server) loadKeyPair(certPath, keyPath string) (*tls.Certificate, error) {
	certData, err := s.FileDir.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate file: %w", err)
	}
	keyData := certData // one file may hold both (edge_certificate); read once, it is one version
	if keyPath != certPath {
		if keyData, err = s.FileDir.ReadFile(keyPath); err != nil {
			return nil, fmt.Errorf("failed to read key file: %w", err)
		}
	}
	cert, err := tls.X509KeyPair(certData, keyData)
	if err != nil {
		return nil, fmt.Errorf("failed to load x509 key pair: %w", err)
	}
	return &cert, nil
}

// startServer launches the HTTP / HTTPS / HTTP3 listeners bound to a cancellable
// child of ctx, and records the cancel func as the running instance.
func (s *Server) startServer(ctx context.Context) (err error) {
	cancelCtx, cancel := context.WithCancel(ctx)
	defer func() {
		if err != nil {
			cancel()
		}
	}()
	s.logger.Info("Starting HTTP server", "address", s.InsecureListenAddr)
	s.runCtx.Store(&cancelCtx)
	s.tcpServers, s.http3Server = nil, nil

	mux := s.setHandlers()

	gr := &errgroup.Group{}
	gr.SetLimit(-1)

	done := make(chan struct{})
	settings := s.listenSettings()
	launchWait := func() {
		defer close(done)
		defer cancel()
		if err := gr.Wait(); err != nil {
			s.logger.Error("Server error", "error", err)
		}
	}

	if err := s.setupHTTPServer(cancelCtx, mux, gr, cancel); err != nil {
		return err
	}
	certPath := s.serverCertFilePath.Load().(string)
	keyPath := s.serverKeyFilePath.Load().(string)

	if certPath == "" || keyPath == "" {
		go launchWait()
		s.runningInstanceCancel, s.instanceDone, s.listening = cancel, done, settings
		return nil
	}

	cert, err := s.loadKeyPair(certPath, keyPath)
	if err != nil {
		s.logger.Error("Failed to load TLS certificate and key", "error", err)
		return err
	}
	s.storedCert.Store(cert)

	tlsConf := &tls.Config{
		VerifyConnection: func(cs tls.ConnectionState) error {
			return nil
		},
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			s.logger.Info("Providing TLS certificate for client",
				"server_name", chi.ServerName, "remote_address", chi.Conn.RemoteAddr(),
				"signature_schemes", chi.SignatureSchemes,
				"cipher_suites", chi.CipherSuites,
				"supported_protos", chi.SupportedProtos,
				"supported_versions", chi.SupportedVersions,
				"supported_curves", chi.SupportedCurves,
				"supported_points", chi.SupportedPoints,
				"extensions", chi.Extensions,
			)
			return s.certificateFor(chi.ServerName)
		},
	}

	if s.connTracker != nil {
		// Keep every ClientHello (TCP, and QUIC, which hands over the addresses) on its
		// connection's record; returns nil, so tlsConf itself is used.
		tlsConf.GetConfigForClient = s.connTracker.ClientHello
	}
	if err := s.setupHTTP3Server(cancelCtx, mux, gr, tlsConf, cancel); err != nil {
		return err
	}
	if err := s.setupHTTPSServer(cancelCtx, mux, gr, tlsConf, cancel); err != nil {
		return err
	}

	go launchWait()
	s.runningInstanceCancel, s.instanceDone, s.listening = cancel, done, settings
	return nil
}

func (s *Server) initPortStateFromListenAddrs() {
	if s.InsecureListenAddr != "" {
		_, portStr, err := net.SplitHostPort(s.InsecureListenAddr)
		if err == nil {
			port, err := strconv.ParseInt(portStr, 10, 16)
			if err == nil {
				s.connStat.SetHttpPort(uint16(port))
			}
		}
	}
	if s.SecureListenAddr != "" {
		_, portStr, err := net.SplitHostPort(s.SecureListenAddr)
		if err == nil {
			port, err := strconv.ParseInt(portStr, 10, 16)
			if err == nil {
				s.connStat.SetHttpsPort(uint16(port))
			}
		}
	}
	if s.HTTP3ListenAddr != "" {
		_, portStr, err := net.SplitHostPort(s.HTTP3ListenAddr)
		if err == nil {
			port, err := strconv.ParseInt(portStr, 10, 16)
			if err == nil {
				s.connStat.SetHttp3Port(uint16(port))
			}
		}
	}
}

func (s *Server) tryReloadTLSCert(fileName string) {
	s.reloadSites(fileName)
	keyPath := s.serverKeyFilePath.Load().(string)
	certPath := s.serverCertFilePath.Load().(string)
	if fileName == keyPath || fileName == certPath || fileName == "" /*manual reload*/ {
		cert, err := s.loadKeyPair(certPath, keyPath)
		if err != nil {
			s.logger.Error("Failed to load TLS certificate and key after file update", "error", err)
			return
		}
		s.storedCert.Store(cert)
		s.logger.Info("TLS certificate and key reloaded after file update", "file", fileName)
	}
}

// Start initialises port state once, launches the metrics collection goroutine
// once (bound to ctx), and starts the HTTP / HTTPS / HTTP3 listeners. It replaces
// the old framework "init" + "start-dataplane" command dispatch.
func (s *Server) Start(ctx context.Context) error {
	if s.runningInstanceCancel != nil {
		return fmt.Errorf("popcache server: server already running")
	}
	s.launchOnce.Do(func() {
		s.initPortStateFromListenAddrs()
		safe.Go(s.logger, "popcache-metrics", func() { s.sendMetrics(ctx) })
	})
	return s.startServer(ctx)
}

// Stop tears down the running listeners (idempotent). Replaces the old
// "stop-dataplane" command.
func (s *Server) Stop() {
	if s.runningInstanceCancel == nil {
		return
	}
	s.runningInstanceCancel()
	s.runningInstanceCancel = nil
}

// Leave prepares for the end of the process while the server goes on answering, new
// connections too. The clients of open connections are told to open another, which goes
// where the l4lb then sends it: HTTP/1.1 ones are closed when idle or with their next
// answer, HTTP/2 ones get a GOAWAY with their next answer (idle ones are left alone:
// net/http has no way to tell them), HTTP/3 ones get it now and are closed after
// shutdownTimeout. HTTP/3 cannot wait: once the l4lb sends the client's packets to
// another node, nothing answers them until this one closes the connection.
// Like Start and Stop, not safe for concurrent use with them.
func (s *Server) Leave() {
	s.leaving.Store(true)
	for _, srv := range s.tcpServers {
		srv.SetKeepAlivesEnabled(false)
	}
	if s.http3Server != nil {
		go s.shutdownHTTP3(s.http3Server)
	}
}

// StopAndWait is Stop, and returns when the listeners are closed and the requests are
// answered or cut, with the clients told; also those of a server that Stop was called on
// before. It gives up after stopTimeout.
func (s *Server) StopAndWait() {
	s.Stop()
	if s.instanceDone == nil {
		return // never started
	}
	select {
	case <-s.instanceDone:
	case <-time.After(stopTimeout):
		s.logger.Error("popcache server: requests that were cut have not ended; not waiting for them", "waited", stopTimeout)
	}
}

// listenSettings are the settings that only a start applies.
type listenSettings struct {
	http, https, http3 string
	tls                bool // without a default certificate only HTTP is served
	qlog               bool
}

func (s *Server) listenSettings() listenSettings {
	return listenSettings{
		http: s.InsecureListenAddr, https: s.SecureListenAddr, http3: s.HTTP3ListenAddr,
		tls: s.hasDefaultCertPath(), qlog: s.qlogEnabled.Load(),
	}
}

// ListenersOutdated reports whether the server runs with listeners opened under
// other settings than the current ones.
func (s *Server) ListenersOutdated() bool {
	return s.runningInstanceCancel != nil && s.listening != s.listenSettings()
}

// CheckDefaultCert reports why a start would fail on the default certificate; nil
// also when none is configured.
func (s *Server) CheckDefaultCert() error {
	if !s.hasDefaultCertPath() {
		return nil
	}
	_, err := s.loadKeyPair(s.serverCertFilePath.Load().(string), s.serverKeyFilePath.Load().(string))
	return err
}

// Restart closes the listeners, waits until they are closed (a graceful shutdown:
// at most a few seconds), and opens them with the current settings. After an error
// the server is stopped.
func (s *Server) Restart(ctx context.Context) error {
	s.StopAndWait() // or the new listeners could find their ports taken
	return s.Start(ctx)
}

// SetCertPath sets the TLS certificate file path (applied on next reload/start).
func (s *Server) SetCertPath(path string) {
	s.serverCertFilePath.Store(path)
	s.logger.Info("Set TLS cert path", "path", path)
}

// SetKeyPath sets the TLS key file path (applied on next reload/start).
func (s *Server) SetKeyPath(path string) {
	s.serverKeyFilePath.Store(path)
	s.logger.Info("Set TLS key path", "path", path)
}

// SetHttpPort updates the plaintext HTTP listen address and metrics port.
func (s *Server) SetHttpPort(port uint16) {
	s.InsecureListenAddr = fmt.Sprintf(":%d", port)
	s.connStat.SetHttpPort(port)
	s.logger.Info("Set HTTP port", "port", port)
}

// SetHttpsPort updates the HTTPS listen address and metrics port.
func (s *Server) SetHttpsPort(port uint16) {
	s.SecureListenAddr = fmt.Sprintf(":%d", port)
	s.connStat.SetHttpsPort(port)
	s.logger.Info("Set HTTPS port", "port", port)
}

// SetHttp3Port updates the HTTP/3 listen address and metrics port.
func (s *Server) SetHttp3Port(port uint16) {
	s.HTTP3ListenAddr = fmt.Sprintf(":%d", port)
	s.connStat.SetHttp3Port(port)
	s.logger.Info("Set HTTP3 port", "port", port)
}

// SetOrigin parses and atomically stores a new origin URL.
func (s *Server) SetOrigin(origin string) error {
	originURL, err := parseOriginURL(origin)
	if err != nil {
		return fmt.Errorf("popcache server: invalid origin URL %q: %w", origin, err)
	}
	s.originURL.Store(originURL)
	s.logger.Info("Set origin URL", "origin_url", origin)
	return nil
}

// SetQlogEnabled toggles HTTP/3 qlog tracing (takes effect on next start).
func (s *Server) SetQlogEnabled(enabled bool) {
	s.qlogEnabled.Store(enabled)
	s.logger.Info("Set qlog enabled", "enabled", enabled)
}

// ReloadTlsCert re-reads the configured cert/key and every site's from disk and
// swaps the live certificates. Each is on its own: one that fails to load keeps
// its previous certificate, the others are replaced, and the error names it.
func (s *Server) ReloadTlsCert() error {
	siteErr := s.reloadSites("")
	if !s.hasDefaultCertPath() {
		return siteErr // there is no default to reload
	}
	return errors.Join(s.reloadDefaultCert(), siteErr)
}

func (s *Server) reloadDefaultCert() error {
	certPath := s.serverCertFilePath.Load().(string)
	keyPath := s.serverKeyFilePath.Load().(string)
	cert, err := s.loadKeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("popcache server: failed to reload TLS cert: %w", err)
	}
	s.storedCert.Store(cert)
	s.logger.Info("TLS certificate and key reloaded")
	return nil
}

// OnFileDownloaded should be invoked by the owning agent when a watched file
// (e.g. a rotated cert or key) is updated; it reloads the TLS certificate if the
// updated file matches the configured cert/key path. Preserves the framework's
// RegisterOnFileDownloaded auto-reload hook.
func (s *Server) OnFileDownloaded(fileName string) {
	s.tryReloadTLSCert(fileName)
}

// SetQUICLBConfig makes (configID, key) the QUIC-LB config the HTTP/3 listener's
// connection-ID generator issues new CIDs with. The same config again is a no-op.
func (s *Server) SetQUICLBConfig(configID uint8, key []byte) error {
	changed, err := s.sharedSecret.SetConfig(configID, key)
	if err != nil {
		return fmt.Errorf("popcache server: QUIC-LB config: %w", err)
	}
	if changed {
		s.logger.Info("QUIC-LB config active", "config_id", configID)
	}
	return nil
}

// SetServerID updates the server ID baked into generated connection IDs.
func (s *Server) SetServerID(id uint32) {
	s.sharedSecret.SetServerID(id)
	s.logger.Info("Set server ID", "server_id", id)
}
