// Command metricsgw is the kscale metrics gateway: an authenticated transport
// client that re-exposes the whole fleet's prometheus metrics on one plain HTTP
// /metrics for an external prometheus. On each scrape it discovers the dataplane
// nodes (DataplaneNodeService.List) and pulls each node's /metrics — plus the
// control plane's own — over the ENCRYPTED transport via StatsService.ScrapeMetrics,
// then merges the expositions (deduping HELP/TYPE). The single plaintext surface is
// this gateway, meant to sit next to prometheus (loopback); the control plane and
// dataplane nodes expose no plain metrics port.
//
// ksdk did this with cmd/httpproxy's reverse-connection tunnel (a docker-NAT hack);
// kscale needs only the clean reverse-proxy-over-transport core, which the existing
// StatsService.ScrapeMetrics already is — the gateway just fans it out + merges.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/agentserve"
	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/edgecat"
	"github.com/on-keyday/kscale/internal/demo"
	"github.com/on-keyday/kscale/internal/httpserver"
	"github.com/on-keyday/kscale/logbuf"
	"github.com/on-keyday/kscale/peer"
	"github.com/on-keyday/kscale/popcache/reqlog"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/objtrsf/objproto"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// selfMetricsTarget mirrors service/stats.SelfMetricsTarget: the ScrapeMetrics
// common_name that returns the CP's own metrics rather than a node's.
const selfMetricsTarget = "controlplane"

func main() {
	logger := logbuf.NewStderrLogger(os.Stderr, slog.LevelInfo)
	fs := flag.NewFlagSet("metricsgw", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:9443", "control plane address: udp:host:port-id / ws:host:port-id / wss:... / bare host:port (=udp). ws/wss lets it reach an SSH-tunnelled CP from outside the lab")
	dataDir := fs.String("data", "/tmp/kscale-ca", "dir holding bootstrap token / saved cert")
	role := fs.String("role", "admin", "identity role (must be allowed stats scrape-metrics + node list)")
	listen := fs.String("listen", ":9091", "plain HTTP /metrics listen address (for prometheus)")
	domainFlag := fs.String("ca-domain", demo.Domain, "CA domain — must match the control plane's --ca-domain")
	commonNameFlag := fs.String("common-name", "", "cert CommonName to enroll as (default <role>.manager.ca.admin.<ca-domain>)")
	requireCAPin := client.RequireCAPinFlag(fs)
	packetDB := fs.String("packet-log-db-file", "", "file holding the request log database DSN (insert-only role); when set, each l4lb node's per-source packet counters are written there as per-interval deltas. Empty = off")
	packetEvery := fs.Duration("packet-log-every", time.Minute, "packet log interval")
	asnURL := fs.String("asn-url", DefaultASNURL, "gzipped iptoasn TSV loaded into the request log database's ASN table (with --packet-log-db-file); empty = no ASN table")
	asnEvery := fs.Duration("asn-every", 24*time.Hour, "ASN table refresh interval")
	nucleiURL := fs.String("nuclei-url", DefaultNucleiURL, "nuclei-templates tarball loaded into the attack catalog's reference table (with --packet-log-db-file); empty = none")
	recogURL := fs.String("recog-url", DefaultRecogURL, "Recog tarball loaded into the attack catalog's reference table (with --packet-log-db-file); empty = none")
	refsEvery := fs.Duration("refs-every", 24*time.Hour, "attack catalog reference refresh interval")
	renewInterval := fs.Duration("renew-interval", client.DefaultCertRenewInterval, "how often to renew the enrolled cert (update-cert; the bootstrap token is single-use, so without renewal the cert eventually expires and can't be re-enrolled)")
	_ = fs.Parse(os.Args[1:])
	demo.Domain = *domainFlag

	// client.Endpoint parses the transport out of the address (udp / ws / wss, or a
	// bare host:port = udp) — the same ws-aware path the cli/katui use, so the gateway
	// can run next to prometheus OUTSIDE the lab and reach a non-routable-UDP CP over an
	// SSH-forwarded ws port (e.g. --addr ws:127.0.0.1:9444-*), not just intra-lab UDP.
	cid, ep, err := client.Endpoint(logger, *addr)
	if err != nil {
		logger.Error("bad addr", "error", err)
		os.Exit(1)
	}
	// connCtx is the lifetime of the persistent CP connection — process-scoped, NOT tied to
	// any single /metrics request. peer.WrapAcceptedConn binds the connection's read/ping
	// goroutines to the context it's given, so using a per-request context here would tear
	// the connection down the instant each scrape's HTTP request completes (the next scrape
	// then finds a dead cached connection → 503, reconnects → 200, dies again — a 200/503
	// flap that riddles the dashboards with gaps). Long-lived daemons (cmd/nodewatch) pass a
	// process-scoped context for exactly this reason.
	gw := &gateway{ep: ep, cid: cid, dataDir: *dataDir, role: *role, commonName: *commonNameFlag, requireCAPin: *requireCAPin, logger: logger, holder: client.NewBootHolder(nil), renewInterval: *renewInterval, connCtx: context.Background()}

	// Establish the CP connection BEFORE listening, retrying until it succeeds. metricsgw
	// otherwise connects lazily inside handleMetrics, but the very first connect does the
	// single-use bootstrap enroll plus a cold fleet fan-out, which takes longer than
	// prometheus's scrape_timeout (< scrape_interval, pinned small so the ported dashboards'
	// rate() windows work). Each scrape then cancelled that first connect before it finished —
	// consuming the one-shot token without ever saving the cert — so metricsgw wedged in an
	// "invalid bootstrap token" retry loop and never came up. Doing (and confirming) the first
	// connect here means the token is spent exactly once, off the scrape path, and prometheus
	// only ever reaches a ready gateway: the first scrape hits a warm persistent connection
	// (~1s fan-out) and every later reconnect reuses the saved cert (no token, fast).
	for attempt := 1; ; attempt++ {
		if _, _, err := gw.clients(); err != nil {
			logger.Warn("metricsgw: waiting for control plane connection", "attempt", attempt, "error", err)
			time.Sleep(3 * time.Second)
			continue
		}
		logger.Info("metrics gateway connected to control plane", "cp", *addr, "attempts", attempt)
		break
	}

	// Packet log: never fatal — without it metricsgw still serves /metrics.
	if *packetDB != "" {
		if raw, err := os.ReadFile(*packetDB); err != nil {
			logger.Error("metricsgw: packet log off, DSN file unreadable", "error", err)
		} else if ins, err := reqlog.NewPgInserter(context.Background(), strings.TrimSpace(string(raw))); err != nil {
			logger.Error("metricsgw: packet log off, bad DSN", "error", err)
		} else {
			go gw.packetLoop(context.Background(), ins, *packetEvery)
			logger.Info("metricsgw: packet log on", "every", *packetEvery)
			if *asnURL != "" {
				go gw.asnLoop(context.Background(), ins, *asnURL, *asnEvery)
			}
			// The attack catalog's references (notes/ai/2026_12_03_edge_catalog.md),
			// same database and role.
			if *nucleiURL != "" || *recogURL != "" {
				if store, err := edgecat.NewStore(context.Background(), strings.TrimSpace(string(raw))); err != nil {
					logger.Error("metricsgw: catalog references off, bad DSN", "error", err)
				} else {
					go gw.refsLoop(context.Background(), store, *nucleiURL, *recogURL, *refsEvery)
				}
			}
		}
	}

	logger.Info("metrics gateway serving", "listen", *listen, "cp", *addr)
	if err := gw.httpServer(*listen).ListenAndServe(); err != nil {
		logger.Error("listen", "error", err)
		os.Exit(1)
	}
}

type gateway struct {
	ep         objproto.Endpoint
	cid        objproto.ConnectionID
	dataDir    string
	role       string
	commonName string
	// requireCAPin refuses to enroll without a CA pin (--require-ca-pin).
	requireCAPin bool
	logger       *slog.Logger
	connCtx      context.Context // process-lifetime context for the persistent CP connection

	mu            sync.Mutex
	p             *peer.Peer
	stats         pb.StatsServiceClient
	nodes         pb.DataplaneNodeServiceClient
	openPorts     pb.OpenPortServiceClient
	lastOpenPorts openPorts // packet log only: the last open_port set read
	// quicLongInsertFailed: the last QUIC long header insert failed (packet
	// log goroutine only); its warning is not repeated while it stays so.
	quicLongInsertFailed bool
	holder               *client.BootHolder // latest cert, shared with the renewal loop
	renewOnce            sync.Once          // starts RenewCertLoop after the first enroll
	certCN               string             // the enrolled cert's CN and save path, set by the first enroll
	certPath             string
	renewInterval        time.Duration
}

// clients returns live typed clients, (re)connecting to the control plane if the
// current connection is absent.
func (g *gateway) clients() (pb.StatsServiceClient, pb.DataplaneNodeServiceClient, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stats == nil {
		// Fresh random connection id per (re)connect — g.cid (from client.Endpoint) is only
		// a transport/addr template. Reusing one fixed id wedges reconnects: the CP still
		// holds the prior connection for that id until keepalive expires, so the new one
		// fails with "connection already exists for handshake". (The dataplane substrate
		// uses a fresh id per reconnect for the same reason; the renewal loop already does.)
		cid, err := objproto.NewRandomConnectionID(g.cid.Transport, g.cid.Addr)
		if err != nil {
			return nil, nil, fmt.Errorf("connection id: %w", err)
		}
		boot := g.holder.Get()
		if boot == nil {
			// First connect: enroll, then start cert auto-renewal once. Later reconnects
			// reuse holder.Get(), which the renewal loop keeps fresh — without it the
			// enrolled cert would expire (~the mint's expires_period) and, since the
			// bootstrap token is single-use, metricsgw could never re-enroll.
			b, cn, savePath, err := enroll(g.connCtx, g.ep, cid, g.dataDir, g.role, g.commonName, g.requireCAPin)
			if err != nil {
				return nil, nil, fmt.Errorf("enroll: %w", err)
			}
			boot = b
			g.holder.Set(boot)
			g.certCN, g.certPath = cn, savePath
			g.renewOnce.Do(func() {
				go client.RenewCertLoop(context.Background(), g.ep, g.cid, cn, g.role, savePath, g.renewInterval, g.holder, g.logger)
			})
		} else if g.certPath != "" {
			// A reconnect: a cert that expired while the control plane was away is
			// renewed with itself first (accepted within the CP's expired-renew window).
			// Failing that, the connect below is refused and the next call tries again.
			renewed, err := g.holder.RenewIfExpired(g.connCtx, g.ep, cid, g.certCN, g.role, g.certPath)
			if err != nil {
				g.logger.Warn("metricsgw: renewing the expired certificate failed", "error", err)
			}
			boot = renewed
		}
		p, src, err := client.Connect(g.connCtx, g.ep, cid, g.role, boot, demo.PingInterval, g.logger)
		if err != nil {
			return nil, nil, fmt.Errorf("connect: %w", err)
		}
		// Answer the control plane's log RPCs (StreamLogs / TailLogs / log levels)
		// over this peer while it lives, like every other client agent. Without
		// this, metricsgw was a registered agent that never dispatched incoming
		// RPCs, so every CP-side logs fan-out (tail, set-level "all") dangled into
		// it until the per-source timeout — observed as `logs tail` always burning
		// the full 5s with "sources unavailable: metricsgw.manager". Serve pins
		// itself to the peer's connection context, so it ends with the connection.
		go agentserve.Serve(g.connCtx, p, g.logger)
		g.p = p
		g.stats = pb.NewStatsServiceClient(src)
		g.nodes = pb.NewDataplaneNodeServiceClient(src)
		g.openPorts = pb.NewOpenPortServiceClient(src)
	}
	return g.stats, g.nodes, nil
}

// reset drops the connection so the next scrape reconnects (after an RPC error).
func (g *gateway) reset() {
	g.mu.Lock()
	if g.p != nil {
		g.p.Close()
	}
	g.p, g.stats, g.nodes, g.openPorts = nil, nil, nil, nil
	g.mu.Unlock()
}

func (g *gateway) httpServer(addr string) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", g.handleMetrics)
	return httpserver.New(addr, mux)
}

func (g *gateway) handleMetrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// The persistent connection is established under g.connCtx (process lifetime). The
	// request ctx below is used only for the per-scrape RPC deadlines (nodes.List /
	// ScrapeMetrics), so a slow/cancelled scrape bounds those calls without killing the
	// shared connection.
	stats, nodes, err := g.clients()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	nl, err := nodes.List(ctx, &pbaccess.ResourceDataplaneNodeActionListArgsDTO{})
	if err != nil {
		g.reset()
		http.Error(w, "node list: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	var parts []scrapedPart
	// CP's own metrics (drift etc.) first, then every dataplane node.
	targets := []string{selfMetricsTarget}
	for _, n := range nl.Items {
		targets = append(targets, n.CommonName)
	}
	for _, cn := range targets {
		resp, err := stats.ScrapeMetrics(ctx, &pbaccess.ResourceStatsActionScrapeMetricsArgsDTO{CommonName: cn})
		if err != nil {
			g.logger.Warn("metricsgw: scrape failed", "target", cn, "error", err)
			continue
		}
		if resp.Metrics != "" {
			parts = append(parts, scrapedPart{target: cn, text: resp.Metrics})
		}
	}
	out, dropped := mergeValidExposition(parts)
	for _, cn := range dropped {
		g.logger.Warn("metricsgw: target's metrics do not parse; left out of this scrape", "target", cn)
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	io.WriteString(w, out)
}

// scrapedPart is one target's exposition text.
type scrapedPart struct {
	target string
	text   string
}

// parseExposition parses Prometheus text exposition.
func parseExposition(text string) (map[string]*dto.MetricFamily, error) {
	p := expfmt.NewTextParser(model.UTF8Validation)
	return p.TextToMetricFamilies(strings.NewReader(text))
}

// mergeValidExposition merges the targets whose text parses and returns the
// targets it left out. A node whose metrics handler failed writes its error
// message into the body; merged in, that one line made Prometheus reject the whole
// scrape — every node's metrics — for as long as the node kept failing.
func mergeValidExposition(parts []scrapedPart) (string, []string) {
	var ok []string
	var dropped []string
	for _, p := range parts {
		if _, err := parseExposition(p.text); err != nil {
			dropped = append(dropped, p.target)
			continue
		}
		ok = append(ok, p.text)
	}
	return mergeExposition(ok), dropped
}

// mergeExposition concatenates per-target exposition text, keeping each metric's
// "# HELP"/"# TYPE" line only once (duplicates across targets are a parse error in
// prometheus). Sample lines carry distinct instance/node labels so they don't
// collide.
func mergeExposition(parts []string) string {
	var b strings.Builder
	seenHelp, seenType := map[string]bool{}, map[string]bool{}
	for _, p := range parts {
		for _, line := range strings.Split(p, "\n") {
			switch {
			case strings.HasPrefix(line, "# HELP "):
				if name := metricName(line, "# HELP "); seenHelp[name] {
					continue
				} else {
					seenHelp[name] = true
				}
			case strings.HasPrefix(line, "# TYPE "):
				if name := metricName(line, "# TYPE "); seenType[name] {
					continue
				} else {
					seenType[name] = true
				}
			case line == "":
				continue
			}
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func metricName(line, prefix string) string {
	rest := strings.TrimPrefix(line, prefix)
	if i := strings.IndexByte(rest, ' '); i >= 0 {
		return rest[:i]
	}
	return rest
}

// enroll mirrors cmd/cli: resolve the identity's CN and delegate to
// client.EnrollFromDataDir (token and CA pin read only when no cert is cached). Also returns the resolved CN and
// the cert save path so the caller can drive cert auto-renewal (client.RenewCertLoop).
func enroll(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, dataDir, role, commonName string, requireCAPin bool) (boot *ca.BootstrapInfo, cn, savePath string, err error) {
	savePath = client.ClientCertPath(dataDir, role)
	cn = commonName
	if cn == "" {
		cn = demo.ClientCN(role)
	}
	boot, err = client.EnrollFromDataDir(ctx, ep, cid, dataDir, role, cn, requireCAPin)
	return boot, cn, savePath, err
}

// openPortClient returns the open_port client of the current connection, if any.
func (g *gateway) openPortClient() pb.OpenPortServiceClient {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.openPorts
}
