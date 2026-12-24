// Command dnsagent is the dns dataplane agent. Like the l4lb dpagent and the
// popcacheagent it enrolls with the control plane (as application "dns") and
// SERVES its southbound RPCs over the connection.
//
// All of the shared machinery (enroll, connect, the common DataplaneService — file
// plane + StreamStats — the accept-loop + magic registry, /metrics-over-transport,
// reconnect, cert auto-renewal) lives in the dataplane substrate. This main only
// does dns-specific flag parsing, builds the dns controller (which implements
// dataplane.Hooks), and calls dataplane.Run, registering the dns-specific
// DnsControlService via the RegisterExtra hook.
//
// Two server backends mirror ksdk: the built-in authoritative DNS server
// (--backend builtin) and the Cloudflare API backend (--backend cloudflare,
// the ksdk default). The Cloudflare path reconciles records via the API and needs
// an API token + zone ID configured (northbound, via DnsControlService).
// It owns only the A records named exactly the domain that carry the comment
// "Created via kscale", and leaves them in place when it is stopped: to withdraw
// the name, delete the VIP while the agent runs. See docs/dns-cloudflare.md.
package main

import (
	"flag"
	"log/slog"
	"os"
	"time"

	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/dns/control"
	"github.com/on-keyday/kscale/dns/server"
	"github.com/on-keyday/kscale/internal/sigctx"
	"github.com/on-keyday/kscale/logbuf"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/rpc"
)

// domain is the CA domain; default "kscale.local", overridden by --ca-domain at startup.
// It MUST match the control plane's --ca-domain (it forms this node's cert CommonName).
var domain = "kscale.local"

func main() {
	logger := logbuf.NewStderrLogger(os.Stderr, slog.LevelInfo)
	fs := flag.NewFlagSet("dnsagent", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:9443", "control-plane UDP address")
	dataDir := fs.String("data", "/tmp/kscale-ca", "dir holding the dns bootstrap token / saved cert")
	requireCAPin := client.RequireCAPinFlag(fs)
	keyStore := client.KeyStoreFlag(fs)
	node := fs.String("node", "node1", "this dns node's name")
	backend := fs.String("backend", "cloudflare", "dns backend: builtin (authoritative miekg server) | cloudflare (API)")
	dnsDomain := fs.String("domain", "", "authoritative/managed domain (0 = wait for control-plane config)")
	dnsPort := fs.Uint("dns-port", 0, "built-in server listen port (0 = wait for control-plane config / default 53)")
	autoStart := fs.Bool("auto-start", false, "start the dns server on connect; default off — wait for an explicit StartDataplane (node start)")
	fileDir := fs.String("file-dir", "", "node-local file store (default <data>/dp_files)")
	domainFlag := fs.String("ca-domain", domain, "CA domain — must match the control plane's --ca-domain")
	restoreAfter := fs.Duration("restore-after", time.Minute, "builtin backend: if the control plane has not connected this long after startup, answer again for the zone and VIP it last applied (kept in <data>/applied.dns.json); 0 disables and deletes that file")
	restoreMaxAge := fs.Duration("restore-max-age", 7*24*time.Hour, "do not restore a zone last confirmed by a connected control plane longer ago than this (0 = no limit)")
	_ = fs.Parse(os.Args[1:])
	domain = *domainFlag
	ctx, stop := sigctx.Context()
	defer stop()

	var srv server.Server
	switch *backend {
	case "builtin":
		srv = server.NewServer(logger)
	case "cloudflare", "":
		srv = server.NewCloudflareDNS(logger)
		// Cloudflare answers whether or not this agent runs, and starting writes
		// the VIP to the zone: a restored one could undo a newer change. So
		// nothing is recorded, the API token included.
		*restoreAfter = 0
	default:
		logger.Error("unknown dns backend", "backend", *backend)
		os.Exit(1)
	}
	ctrl := control.New(logger, srv)

	if *dnsDomain != "" {
		if err := ctrl.SetDomain(*dnsDomain); err != nil {
			logger.Error("domain", "error", err)
			os.Exit(1)
		}
	}
	if *dnsPort != 0 {
		if err := ctrl.SetPort(uint16(*dnsPort)); err != nil {
			logger.Error("dns-port", "error", err)
			os.Exit(1)
		}
	}
	if *autoStart {
		if *restoreAfter > 0 {
			// The node answers without the control plane already, with its flags.
			logger.Info("--auto-start: restoring the last applied config is disabled")
			*restoreAfter = 0
		}
		if err := ctrl.Start(ctx); err != nil {
			logger.Error("auto-start", "error", err)
			if !srv.IsRunning() { // else it retries
				os.Exit(1)
			}
		}
		logger.Info("dns server started", "backend", *backend, "domain", *dnsDomain)
	}

	svc := newDnsControl(ctrl)
	if err := dataplane.Run(ctx, dataplane.Config{
		Addr:         *addr,
		DataDir:      *dataDir,
		RequireCAPin: *requireCAPin,
		Keys:         *keyStore,
		Node:         *node,
		App:          "dns",
		Domain:       domain,
		FileDir:      *fileDir,
		Hooks:        ctrl,
		Restore:      dataplane.RestoreConfig{After: *restoreAfter, MaxAge: *restoreMaxAge},
		Services:     svc.record,
		// dns-specific RPC service rides the same per-connection manager.
		RegisterExtra: func(mgr *rpc.RPCManager) {
			pb.RegisterDnsControlServiceServer(mgr, svc)
		},
		OnConnect: ctrl.ControlPlaneConnected,
	}, logger); err != nil && ctx.Err() == nil {
		logger.Error("dnsagent exited", "error", err)
		os.Exit(1)
	}
}
