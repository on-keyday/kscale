// Command nodewatch is a kscale-integrated LLM monitoring agent: it enrolls with the
// control plane as an ordinary (ABAC-gated) client, exposes kscale's read-only
// resource ops as tools, and runs a local-LLM tool-calling loop (Ollama or an
// OpenAI-compatible server) to observe node state and notify on anomalies.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/agentserve"
	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/edgecat"
	"github.com/on-keyday/kscale/internal/demo"
	"github.com/on-keyday/kscale/internal/sigctx"
	"github.com/on-keyday/kscale/logbuf"
	"github.com/on-keyday/kscale/nodewatch"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/transport"
)

func main() {
	logger := logbuf.NewStderrLogger(os.Stderr, slog.LevelInfo)
	ctx, stop := sigctx.Context()
	defer stop()
	if err := run(ctx, logger, os.Args[1:]); err != nil {
		logger.Error("nodewatch failed", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("nodewatch", flag.ExitOnError)
	llmAPI := fs.String("llm-api", nodewatch.APIOllama, "LLM wire API: ollama (native /api/chat) | openai (/v1/chat/completions: llama-server, vLLM, Ollama /v1)")
	var llmHost string
	fs.StringVar(&llmHost, "llm-host", "http://localhost:11434", "LLM server base URL")
	fs.StringVar(&llmHost, "ollama-host", "http://localhost:11434", "deprecated alias of --llm-host")
	apiKeyFile := fs.String("llm-api-key-file", "", "file holding the LLM server's API key, sent as a bearer token (--llm-api openai; Strata requires one). A file, not a flag value, so the key stays out of the process list and the unit file")
	model := fs.String("model", "qwen2.5", "model name (tool-calling capable)")
	maxSteps := fs.Int("max-steps", 12, "max tool-calling steps per monitoring pass (a refused notify earns up to 2 more for its rewrite)")
	think := fs.Bool("think", false, "enable reasoning on thinking-capable models (qwen3, gemma4, …); Ollama rejects it on others. --llm-api ollama only (openai: a server setting)")
	reqTimeout := fs.Duration("request-timeout", 5*time.Minute, "per-chat-call IDLE timeout — max gap with no stream progress, not total duration (a healthy CPU generation streams for minutes; only a real stall trips it)")
	numCtx := fs.Int("num-ctx", 8192, "Ollama context window (num_ctx); raise on GPU hosts so long histories / big tool results fit. --llm-api ollama only (openai: the server's window, e.g. llama-server -c)")
	maxToolResult := fs.Int("max-tool-result", nodewatch.DefaultMaxToolResult, "max bytes of one tool result fed to the model; raise together with --num-ctx")
	addr := fs.String("addr", "127.0.0.1:9443", "control plane UDP address")
	dataDir := fs.String("data", "/tmp/kscale-ca", "dir holding bootstrap tokens / saved certs")
	role := fs.String("role", "monitor", "identity role (monitor = read-only via ABAC; the agent's *_monitor.json policies)")
	requireCAPin := client.RequireCAPinFlag(fs)
	keyStore := client.KeyStoreFlag(fs)
	interval := fs.Duration("interval", 0, "periodic run interval (0 = run once and exit)")
	toolsCSV := fs.String("tools", "", "comma-separated tool allowlist (empty = curated DefaultMonitorTools)")
	domainFlag := fs.String("ca-domain", demo.Domain, "CA domain — must match the control plane's --ca-domain")
	commonNameFlag := fs.String("common-name", "", "cert CommonName to enroll as (default <role>.manager.ca.admin.<ca-domain>)")
	noticeMax := fs.Int("notice-max-bytes", nodewatch.MaxNoticeBytes, "cap on a notice body; keep it under what the --notify-cmd channel accepts. The model's message gets 3/4 of it (notify refuses longer and the model rewrites)")
	memoryOn := fs.Bool("memory", true, "use the shared agent memory (CP agent_memory): its notes go into the prompt of every pass and chat turn, the model may recall any note and, in a pass, remember/forget agent/ notes, and what changed is sent as a notice")
	consolidateEvery := fs.Duration("consolidate-every", 24*time.Hour, "run the memory consolidation (show the model every note, part by part, to tidy the agent/ ones against the live state) this often, at most 15m at a time; it sends one notice, also when nothing changed. 0 = never. --memory only")
	edgeDSN := fs.String("edge-catalog-dsn-file", "", "file holding the request log database DSN of the reqlog_catalog role; when set, the edge pass keeps the attack catalog (notes/ai/2026_12_03_edge_catalog.md). Empty = no edge pass")
	edgeEvery := fs.Duration("edge-every", time.Hour, "edge pass interval (after a monitoring pass, never alongside one); 0 = never")
	digestEvery := fs.Duration("digest-every", 0, "send the model's own warnings (no rule alert) as a digest this often; 0 = never — they reach the operator as memory notices instead")
	reqlogDSN := fs.String("reqlog-dsn-file", "", "file holding the request log database DSN (read-only role); when set, the model gets the edge_* request log tools. Empty = none")
	metricsURL := fs.String("metrics-url", "", "metricsgw's /metrics (what Prometheus scrapes); when set, a rule checks it parses and holds every Running node, and another watches the nodes' send rates (--egress-*). Empty = neither")
	egress := nodewatch.NewEgressRule()
	fs.Float64Var(&egress.Ratio, "egress-ratio", egress.Ratio, "alert when a node NIC sends more than this many times its own baseline in 2 of the last 4 passes; 0 = never. Needs --metrics-url. Baselines and open alerts are kept in <data>/egress.json. With --interval 0 it takes runs to be about 10m apart")
	fs.Float64Var(&egress.MinBps, "egress-min-bps", egress.MinBps, "--egress-ratio: bits per second at or below this never alert once the NIC has a baseline")
	fs.Float64Var(&egress.MinPps, "egress-min-pps", egress.MinPps, "--egress-ratio: packets per second at or below this never alert once the NIC has a baseline")
	fs.Float64Var(&egress.NormalMaxBps, "egress-normal-max-bps", egress.NormalMaxBps, "--egress-ratio: the highest bits per second ever learned as a NIC's baseline, and what alerts while it has none. To accept a legitimate new level that alerts: raise this above it, and delete <data>/egress.json while nodewatch is stopped")
	fs.Float64Var(&egress.NormalMaxPps, "egress-normal-max-pps", egress.NormalMaxPps, "--egress-ratio: likewise in packets per second")
	goReleasesURL := fs.String("go-releases-url", nodewatch.GoReleasesURL, "the list of current Go releases, read every 6 hours (every hour while that fails): a rule finds agents built with a Go that is no longer supported or lacks the latest minor release (security fixes). Empty = no request, and the Go version is not judged")
	notifyCmd := fs.String("notify-cmd", "", "executable that delivers a notice to a human (NODEWATCH_LEVEL/NODEWATCH_TITLE in its env, body on stdin, exit 0 = delivered); empty = log notices only")
	heartbeatEvery := fs.Duration("heartbeat-every", 0, "send a heartbeat through --notify-cmd (NODEWATCH_LEVEL=heartbeat) after the first pass that ends this long after the last one, for a receiver that raises the alarm when they stop coming (docs/nodewatch-heartbeat.md); the command must know that level. A pass that hangs stops them. With --interval 0, one per run. 0 = never")
	_ = fs.Parse(args)
	demo.Domain = *domainFlag
	if *heartbeatEvery > 0 && *notifyCmd == "" {
		return errors.New("--heartbeat-every needs --notify-cmd: a heartbeat shows that notices get through it")
	}

	apiKey, err := nodewatch.ReadAPIKeyFile(*apiKeyFile)
	if err != nil {
		return err
	}
	cfg := nodewatch.Config{
		API: *llmAPI, LLMHost: llmHost, LLMAPIKey: apiKey, Model: *model, MaxSteps: *maxSteps, Think: *think,
		RequestTimeout: *reqTimeout, NumCtx: *numCtx, MaxToolResult: *maxToolResult,
		CPAddr: *addr, DataDir: *dataDir, Role: *role, Interval: *interval,
	}
	if *toolsCSV != "" {
		cfg.AllowedTools = strings.Split(*toolsCSV, ",")
	} else {
		// Curated default keeps the toolset small (better local-model tool selection).
		cfg.AllowedTools = nodewatch.DefaultMonitorTools
	}
	cfg.WithDefaults()

	// Connect to the control plane as an ordinary client (same enroll path as the CLI).
	ap, err := netip.ParseAddrPort(cfg.CPAddr)
	if err != nil {
		return err
	}
	ep, err := transport.UDPEndpoint(logger, netip.AddrPort{}, objproto.EndpointModeClient)
	if err != nil {
		return err
	}
	// Random connection id (not a fixed id=1): a fixed id wedges on restart — the CP keeps
	// the prior connection for that id until keepalive expires, so the next start fails with
	// "connection already exists for handshake".
	cid, err := objproto.NewRandomConnectionID("udp", ap)
	if err != nil {
		return err
	}
	// Enroll ONCE — the bootstrap token is single-use. Reconnects reuse the saved
	// cert, kept fresh by the renewal loop through holder.
	boot, cn, savePath, err := enroll(ctx, ep, cid, cfg.DataDir, cfg.Role, *commonNameFlag, *requireCAPin, *keyStore)
	if err != nil {
		return err
	}
	holder := client.NewBootHolder(boot)

	// Cert auto-renewal: nodewatch is a standalone client (not on the dataplane
	// substrate), so renew its cert before it expires — otherwise the saved cert goes
	// stale and, the bootstrap token being single-use, even a restart can't re-enroll.
	go client.RenewCertLoop(ctx, ep, cid, cn, cfg.Role, savePath, client.DefaultCertRenewInterval, holder, logger)

	// Tools: every read-only resource op (ABAC gates what the role may actually call)
	// plus the notify sink. The kscale read tools are (re)pointed at the live
	// connection by maintainConnection below; notify is connection-free. The model's
	// notify call only feeds the alerter: rules decide whether a human is alerted.
	alerter := nodewatch.NewAlerter()
	alerter.MaxBytes = *noticeMax
	alerter.DigestEvery = *digestEvery
	registry := nodewatch.NewRegistry()
	registry.Add(nodewatch.LimitedNotifyTool(logger, alerter.LLMBudget(), func(severity, message string) {
		alerter.RecordLLM(time.Now(), severity, message)
	}))
	// The deterministic rules read their own fixed tool set (RuleTools), independent
	// of the model's allowlist.
	ruleRegistry := nodewatch.NewRegistry()

	agent, err := nodewatch.NewLLMAgent(cfg, registry, logger)
	if err != nil {
		return err
	}

	// Shared agent memory (notes/ai/2026_12_02_agent_memory.md): its notes open every
	// pass's prompt and the model may remember/forget agent/ notes. The consolidation
	// run gets its own agent (own prompt, read tools + memory tools, no notify).
	memStore := &nodewatch.KscaleMemoryStore{}
	var mem *nodewatch.Memory
	var consolidator *nodewatch.Agent
	consolidateRegistry := nodewatch.NewRegistry()
	if *memoryOn {
		mem = nodewatch.NewMemory(memStore, "nodewatch")
		mem.RecallBytes = cfg.MaxToolResult
		mem.PartBytes = min(mem.PartBytes, cfg.MaxToolResult) // scales with the context window
		registry.AddAll(mem.Tools())
		agent.Preamble = mem.PromptBlock
		consolidateRegistry.AddAll(mem.Tools())
		consolidator, err = nodewatch.NewLLMAgent(cfg, consolidateRegistry, logger)
		if err != nil {
			return err
		}
	}

	// Interactive chat gets its own agent over the same read tools but without the
	// notify sink — a chat answer goes to the admin on the stream, not the alert path.
	// The ChatServer (and its in-memory sessions) survives reconnects; only the tool
	// registry is re-pointed. External probe tools are registered client-side: the
	// model proposes them, the katui frontend runs them from outside the lab (real
	// external vantage) and resumes with the result.
	chatRegistry := nodewatch.NewRegistry()
	for _, t := range nodewatch.ProbeTools() {
		chatRegistry.AddClientSide(t)
	}

	// Request log (notes/ai/2026_12_03_request_log.md): fixed read-only queries over
	// what arrives at the edge, for the monitoring pass, chat and consolidation alike.
	var reqlogTools []nodewatch.Tool
	if *reqlogDSN != "" {
		if raw, err := os.ReadFile(*reqlogDSN); err != nil {
			logger.Error("nodewatch: request log tools off, DSN file unreadable", "error", err)
		} else if tools, closeFn, err := nodewatch.ReqlogTools(ctx, strings.TrimSpace(string(raw))); err != nil {
			logger.Error("nodewatch: request log tools off, bad DSN", "error", err)
		} else {
			defer closeFn()
			reqlogTools = tools
			registry.AddAll(tools)
			chatRegistry.AddAll(tools)
			consolidateRegistry.AddAll(tools)
			logger.Info("nodewatch: request log tools on", "tools", len(tools))
		}
	}
	// The edge pass (notes/ai/2026_12_03_edge_catalog.md): its own agent over the
	// catalog tools and the request log reads; its own role, which writes only the
	// catalog. Sink and Redact are set once the monitor exists.
	var edge *nodewatch.EdgePass
	if *edgeDSN != "" {
		if raw, err := os.ReadFile(*edgeDSN); err != nil {
			logger.Error("nodewatch: edge pass off, DSN file unreadable", "error", err)
		} else if store, err := edgecat.NewStore(ctx, strings.TrimSpace(string(raw))); err != nil {
			logger.Error("nodewatch: edge pass off, bad DSN", "error", err)
		} else {
			defer store.Close()
			edgeRegistry := nodewatch.NewRegistry()
			edgeRegistry.AddAll(nodewatch.EdgeCatalogTools(store, cfg.Model))
			edgeRegistry.AddAll(reqlogTools)
			edgeAgent, err := nodewatch.NewLLMAgent(cfg, edgeRegistry, logger)
			if err != nil {
				return err
			}
			chatRegistry.AddAll(nodewatch.EdgeCatalogReadTools(store))
			edge = &nodewatch.EdgePass{Store: store, Agent: edgeAgent, Logger: logger}
			logger.Info("nodewatch: edge pass on", "every", *edgeEvery)
		}
	}
	chatAgent, err := nodewatch.NewLLMAgent(cfg, chatRegistry, logger)
	if err != nil {
		return err
	}
	chatServer := nodewatch.NewChatServer(chatAgent)
	if mem != nil {
		chatServer.UseMemory(mem)
	}

	// Connection session loop (the resilience the dataplane substrate has and this
	// agent lacked): connect, expose the tools + served RPC surface over the peer,
	// and when the connection dies (control-plane restart), dial again — otherwise
	// nodewatch is orphaned until someone restarts the service (see
	// notes/bugs/bug_2026_07_07_agent_registry_cn_race.md, 関連する未修正の問題).
	firstUp := make(chan struct{})
	var once sync.Once
	go maintainConnection(ctx, ep, cid, cfg, holder, cn, savePath, logger,
		[]*nodewatch.Registry{registry, chatRegistry, consolidateRegistry}, ruleRegistry, memStore, chatServer,
		func() { once.Do(func() { close(firstUp) }) })

	// Don't start observing before the first connection: the read tools aren't
	// registered yet, and a toolless pass would just make the model hallucinate.
	select {
	case <-firstUp:
	case <-ctx.Done():
		return ctx.Err()
	}

	var sink nodewatch.NoticeSink = nodewatch.LogSink{Logger: logger}
	var heartbeat *nodewatch.Heartbeat // nil = none
	if *notifyCmd != "" {
		sink = nodewatch.CommandSink{Path: *notifyCmd}
		if *heartbeatEvery > 0 {
			heartbeat = &nodewatch.Heartbeat{Every: *heartbeatEvery, Sink: sink, Logger: logger, MaxBytes: *noticeMax}
		}
		// Once per start: proves the channel works end to end. Restarts are rare, so
		// this is not noise.
		hello := nodewatch.Notice{Level: "info", Title: "nodewatch started",
			Text: "model " + cfg.Model + " (" + cfg.API + "), every " + cfg.Interval.String()}
		if err := sink.Send(ctx, hello); err != nil {
			logger.Error("nodewatch: startup notice not delivered", "error", err)
			heartbeat.DeliveryFailed(err)
		}
	}
	monitor := &nodewatch.Monitor{Agent: agent, Rules: ruleRegistry.Caller(), Alerter: alerter, Sink: sink, Logger: logger,
		Memory: mem, Consolidator: consolidator, Heartbeat: heartbeat}
	if heartbeat != nil {
		heartbeat.Redact = monitor.Redact
	}
	monitor.Builds = &nodewatch.BuildRule{}
	if *goReleasesURL != "" {
		monitor.Builds.GoReleases = nodewatch.HTTPGoReleases(*goReleasesURL)
	}
	if edge != nil {
		edge.Sink, edge.Redact, edge.Heartbeat = sink, monitor.Redact, heartbeat
	}
	if mem == nil {
		*consolidateEvery = 0
	}
	if *metricsURL != "" {
		monitor.MetricsScrape = nodewatch.HTTPScrape(*metricsURL)
		if egress.Ratio > 0 {
			egress.StatePath = filepath.Join(cfg.DataDir, "egress.json")
			if cfg.Interval > 0 {
				egress.Interval = cfg.Interval
			}
			monitor.Egress = egress
		}
	}

	if cfg.Interval <= 0 {
		logger.Info("nodewatch: single monitoring pass", "model", cfg.Model, "api", cfg.API, "llm", cfg.LLMHost)
		err := monitor.RunPass(ctx)
		heartbeat.Beat(ctx)
		return err
	}
	logger.Info("nodewatch: periodic monitoring", "interval", cfg.Interval, "model", cfg.Model, "api", cfg.API, "llm", cfg.LLMHost)
	if edge == nil {
		*edgeEvery = 0
	}
	return runPeriodic(ctx, monitor, cfg.Interval, *consolidateEvery, edge, *edgeEvery, logger)
}

// maintainConnection owns the control-plane connection for the process lifetime:
// dial (fresh random connection id per attempt — a reused id wedges on the CP until
// keepalive expiry), re-point every kscale read tool at the new connection, serve
// the agent's RPC surface (logs + monitor chat) over the peer until it drops, then
// dial again. Connect failures retry every 5s (the CP may be mid-restart).
func maintainConnection(ctx context.Context, ep objproto.Endpoint, template objproto.ConnectionID,
	cfg nodewatch.Config, holder *client.BootHolder, cn, savePath string, logger *slog.Logger,
	toolRegistries []*nodewatch.Registry, ruleRegistry *nodewatch.Registry, memStore *nodewatch.KscaleMemoryStore,
	chatServer *nodewatch.ChatServer, onUp func()) {
	for {
		cid, err := objproto.NewRandomConnectionID(template.Transport, template.Addr)
		if err != nil {
			logger.Error("nodewatch: connection id", "error", err)
			if !sleepCtx(ctx, 5*time.Second) {
				return
			}
			continue
		}
		// A cert that expired while the control plane was away is renewed with itself
		// first (accepted within the CP's expired-renew window); failing that, the
		// connect below is refused and logged, and the next attempt tries again.
		boot, err := holder.RenewIfExpired(ctx, ep, cid, cn, cfg.Role, savePath)
		if err != nil {
			logger.Warn("nodewatch: renewing the expired certificate failed", "error", err)
		}
		p, src, err := client.Connect(ctx, ep, cid, cfg.Role, boot, demo.PingInterval, logger)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			logger.Error("nodewatch: control plane connect failed; retrying in 5s", "error", err)
			if !sleepCtx(ctx, 5*time.Second) {
				return
			}
			continue
		}
		for _, reg := range toolRegistries {
			reg.AddAll(nodewatch.ReadTools(src, cfg.AllowedTools))
		}
		ruleRegistry.AddAll(nodewatch.ReadTools(src, nodewatch.RuleTools))
		memStore.SetSource(src)
		logger.Info("nodewatch: connected to control plane", "cp", cfg.CPAddr)
		onUp()
		// Serve our own logs (relayed via `logs stream monitor`) and the monitor chat
		// service back over the peer; returns when the peer drops or ctx is cancelled.
		agentserve.Serve(ctx, p, logger, func(reg rpc.Registry) {
			pb.RegisterMonitorChatServiceServer(reg, chatServer)
		})
		p.Close()
		if ctx.Err() != nil {
			return
		}
		logger.Error("nodewatch: control plane connection lost; reconnecting in 5s")
		if !sleepCtx(ctx, 5*time.Second) {
			return
		}
	}
}

// sleepCtx sleeps d, returning false if ctx ended first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// runPeriodic runs an immediate pass then one every interval until ctx is cancelled.
// Every consolidateEvery (0 = never), counted from start, the memory consolidation
// runs right after a pass, never alongside one. The edge pass likewise runs after a
// pass every edgeEvery (0 = never), the first right after the first pass: the
// passes share one model, so they never overlap. The heartbeat comes last, when all of
// them have returned: one that hangs keeps it from being sent.
func runPeriodic(ctx context.Context, monitor *nodewatch.Monitor, interval, consolidateEvery time.Duration,
	edge *nodewatch.EdgePass, edgeEvery time.Duration, logger *slog.Logger) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastConsolidation := time.Now()
	var lastEdge time.Time
	for {
		if err := monitor.RunPass(ctx); err != nil {
			logger.Error("nodewatch pass failed", "error", err)
		}
		if edgeEvery > 0 && time.Since(lastEdge) >= edgeEvery {
			lastEdge = time.Now()
			if err := edge.Run(ctx); err != nil {
				logger.Error("nodewatch edge pass failed", "error", err)
			}
		}
		if consolidateEvery > 0 && time.Since(lastConsolidation) >= consolidateEvery {
			lastConsolidation = time.Now()
			logger.Info("nodewatch: memory consolidation")
			if err := monitor.Consolidate(ctx); err != nil {
				logger.Error("nodewatch memory consolidation failed", "error", err)
			}
		}
		monitor.Heartbeat.Beat(ctx)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// enroll loads the role's bootstrap token (first run) or reuses a saved cert, mirroring
// cmd/cli so nodewatch authenticates as a normal kscale client. Also returns the resolved
// CN + cert save path so the caller can drive cert auto-renewal (client.RenewCertLoop).
func enroll(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, dataDir, role, commonName string, requireCAPin bool, keys ca.KeyStore) (boot *ca.BootstrapInfo, cn, savePath string, err error) {
	savePath = client.ClientCertPath(dataDir, role)
	cn = commonName
	if cn == "" {
		cn = demo.ClientCN(role)
	}
	boot, err = client.EnrollFromDataDir(ctx, ep, cid, dataDir, role, cn, requireCAPin, keys)
	return boot, cn, savePath, err
}
