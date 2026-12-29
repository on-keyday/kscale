// Command popcacheagent is the popcache dataplane agent. Like the l4lb dpagent it
// enrolls with the control plane (as application "popcache") and SERVES its
// southbound RPCs over the connection.
//
// All of the shared machinery (enroll, connect, the common DataplaneService —
// including the file plane + StreamStats — the accept-loop + magic registry,
// /metrics-over-transport, reconnect, cert auto-renewal) lives in the dataplane
// substrate. This main only does popcache-specific flag parsing, builds the
// popcache controller (which implements dataplane.Hooks), and calls
// dataplane.Run, registering the popcache-specific RPC services
// (PopcacheControlService + WasmService) via the RegisterExtra hook.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/internal/sigctx"
	"github.com/on-keyday/kscale/logbuf"
	"github.com/on-keyday/kscale/popcache/cache"
	"github.com/on-keyday/kscale/popcache/control"
	"github.com/on-keyday/kscale/popcache/reqlog"
	"github.com/on-keyday/kscale/popcache/server"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/rpc"
)

// domain is the CA domain; default "kscale.local", overridden by --ca-domain at startup.
// It MUST match the control plane's --ca-domain (it forms this node's cert CommonName).
var domain = "kscale.local"

func main() {
	logger := logbuf.NewStderrLogger(os.Stderr, slog.LevelInfo)
	fs := flag.NewFlagSet("popcacheagent", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:9443", "control-plane UDP address")
	dataDir := fs.String("data", "/tmp/kscale-ca", "dir holding the popcache bootstrap token / saved cert")
	requireCAPin := client.RequireCAPinFlag(fs)
	keyStore := client.KeyStoreFlag(fs)
	node := fs.String("node", "node1", "this popcache node's name")
	httpPort := fs.Uint("http-port", 0, "local HTTP cache listen port (0 = wait for control-plane config)")
	origin := fs.String("origin", "", "origin URL to proxy/cache (e.g. http://127.0.0.1:8080)")
	autoStart := fs.Bool("auto-start", false, "start the HTTP cache server on connect; default off — wait for an explicit StartDataplane (node start)")
	fileDir := fs.String("file-dir", "", "node-local file store (default <data>/dp_files)")
	domainFlag := fs.String("ca-domain", domain, "CA domain — must match the control plane's --ca-domain")
	reqLogDir := fs.String("request-log-dir", "", "record every received request as JSON lines here (default <data>/reqlog; \"off\" = don't record)")
	reqLogMax := fs.Int64("request-log-max-bytes", 100<<20, "disk cap of the request log (two rotated files together)")
	debugPrefixFile := fs.String("debug-prefix-file", "", "file holding a secret path prefix (e.g. /3f9c...) under which the debug endpoints /statusz /latencyz /streamz /ipz answer; empty = no debug endpoints. A file, so the secret stays out of the process list and the unit")
	reqLogDB := fs.String("request-log-db-file", "", "file holding the Postgres DSN (insert-only role) the request log is shipped to; empty = keep it on local disk only. A file, so the password stays out of the process list and the unit")
	cacheMaxBytes := fs.Int64("cache-max-bytes", cache.DefaultMaxBytes, "limit of what the HTTP cache stores (key, header, body and a per-entry overhead of every response): entries are evicted to stay within it. Responses still being received are bounded by the same amount again; 0 = store nothing")
	cacheMaxObjectBytes := fs.Int64("cache-max-object-bytes", cache.DefaultMaxObjectBytes, "largest single response the HTTP cache stores; a larger one is streamed to the client and not stored. Capped at --cache-max-bytes")
	restoreAfter := fs.Duration("restore-after", time.Minute, "if the control plane has not connected this long after startup, serve again with the config, sites and wasm modules it last applied (kept in <data>/applied.popcache.json, which holds the QUIC-LB shared secret); 0 disables and deletes that file")
	restoreMaxAge := fs.Duration("restore-max-age", 7*24*time.Hour, "do not restore a config last confirmed by a connected control plane longer ago than this (0 = no limit)")
	leaveWait := fs.Duration("leave-wait", 10*time.Second, "after SIGTERM or SIGINT, serve on for this long before closing the listeners, so that the l4lbs stop sending new connections here first (the control plane tells them within about 5s, if another popcache serves); 0 = close at once. A second signal ends the process at once")
	_ = fs.Parse(os.Args[1:])
	if *cacheMaxBytes < 0 || *cacheMaxObjectBytes <= 0 {
		logger.Error("--cache-max-bytes must be >= 0 and --cache-max-object-bytes > 0", "cache-max-bytes", *cacheMaxBytes, "cache-max-object-bytes", *cacheMaxObjectBytes)
		os.Exit(1)
	}
	domain = *domainFlag
	signalled, stop := sigctx.Context()
	defer stop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Node-local file root, shared between the substrate's file plane (DpFile.send)
	// and the popcache server (WasmService.Register reads the same dir).
	fdir := *fileDir
	if fdir == "" {
		fdir = filepath.Join(*dataDir, "dp_files")
	}
	if err := os.MkdirAll(fdir, 0o755); err != nil {
		logger.Error("file dir", "error", err)
		os.Exit(1)
	}
	ctrl, err := control.New(logger, fdir, cache.Limits{MaxBytes: *cacheMaxBytes, MaxObjectBytes: *cacheMaxObjectBytes})
	if err != nil {
		logger.Error("controller", "error", err)
		os.Exit(1)
	}
	// ctx outlives the signal by Leave: the control plane has to hear of it.
	go func() {
		<-signalled.Done()
		stop() // a second signal kills
		ctrl.Leave(*leaveWait)
		cancel()
	}()
	// What lets clients of the previous process learn at once that their QUIC
	// connections are gone (stateless reset).
	nodeKey, err := server.LoadNodeKey(filepath.Join(*dataDir, "quic.popcache.key"))
	if err != nil {
		logger.Error("QUIC node key", "error", err)
	}
	ctrl.Server().SetNodeKey(nodeKey)
	// Debug endpoints only under a secret prefix (from a file): they probe how the
	// edge behaves from the internet, and must not be found by the internet.
	if *debugPrefixFile != "" {
		raw, err := os.ReadFile(*debugPrefixFile)
		prefix := strings.TrimSpace(string(raw))
		if err != nil || !strings.HasPrefix(prefix, "/") || len(prefix) < 17 {
			logger.Error("debug endpoints off: the prefix file must hold a path of at least 16 characters after /", "file", *debugPrefixFile, "error", err)
		} else {
			ctrl.Server().SetDebugPrefix(prefix)
			logger.Info("debug endpoints on, under a secret prefix")
		}
	}
	// Request log (notes/ai/2026_12_03_request_log.md): every request this node
	// receives, as JSON lines on local disk.
	if *reqLogDir != "off" {
		dir := *reqLogDir
		if dir == "" {
			dir = filepath.Join(*dataDir, "reqlog")
		}
		sink, err := reqlog.NewFileSink(dir, *reqLogMax)
		if err != nil {
			logger.Error("request log", "error", err)
			os.Exit(1)
		}
		defer sink.Close()
		ctrl.Server().SetRequestLog(sink, *node)
		logger.Info("request log enabled", "dir", dir, "max_bytes", *reqLogMax)
		// Shipping problems never stop the edge: the records stay on local disk and
		// ship once the DSN is fixed (a restart picks it up from where it stopped).
		if *reqLogDB != "" {
			if raw, err := os.ReadFile(*reqLogDB); err != nil {
				logger.Error("request log: not shipping, DSN file unreadable", "error", err)
			} else if ins, err := reqlog.NewPgInserter(ctx, strings.TrimSpace(string(raw))); err != nil {
				logger.Error("request log: not shipping, bad DSN", "error", err)
			} else {
				defer ins.Close()
				sh := &reqlog.Shipper{Dir: dir, Ins: ins, Logger: logger.With("component", "reqlog")}
				go sh.Run(ctx)
				logger.Info("request log shipping to postgres")
			}
		}
	}
	if *httpPort != 0 {
		ctrl.SetHttpPort(uint16(*httpPort))
	}
	if *origin != "" {
		if err := ctrl.SetOrigin(*origin); err != nil {
			logger.Error("origin", "error", err)
			os.Exit(1)
		}
	}

	if *autoStart {
		if *restoreAfter > 0 {
			// The node serves without the control plane already, with its flags.
			logger.Info("--auto-start: restoring the last applied config is disabled")
			*restoreAfter = 0
		}
		// The flags stand in for a config until the control plane sends one, with other
		// ports and a certificate perhaps, and then sees a node that runs already.
		ctrl.MarkRestored()
		if err := ctrl.Start(ctx); err != nil {
			logger.Error("auto-start", "error", err)
			os.Exit(1)
		}
		logger.Info("popcache HTTP cache server started", "http_port", *httpPort, "origin", *origin)
	}

	svc := newPopcacheServices(ctrl)
	if err := dataplane.Run(ctx, dataplane.Config{
		Addr:         *addr,
		DataDir:      *dataDir,
		RequireCAPin: *requireCAPin,
		Keys:         *keyStore,
		Node:         *node,
		App:          "popcache",
		Domain:       domain,
		FileDir:      fdir,
		Hooks:        ctrl,
		Restore:      dataplane.RestoreConfig{After: *restoreAfter, MaxAge: *restoreMaxAge},
		Services:     svc.record,
		// popcache-specific RPC services ride the same per-connection manager.
		RegisterExtra: func(mgr *rpc.RPCManager) {
			pb.RegisterPopcacheControlServiceServer(mgr, svc.control)
			pb.RegisterWasmServiceServer(mgr, svc.wasm)
		},
	}, logger); err != nil && ctx.Err() == nil {
		logger.Error("popcacheagent exited", "error", err)
		os.Exit(1)
	}
}
