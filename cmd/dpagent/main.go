// Command dpagent is the l4lb dataplane agent. It enrolls with the control plane
// as application "l4lb", then — instead of being an RPC client like the admin CLI
// — SERVES DataplaneService over the same connection, so the control plane (the
// acceptor) opens RPC streams to it and reconciles/controls it.
//
// All of the shared machinery (enroll, connect, the common DataplaneService, the
// accept-loop + magic registry, StreamStats, reconnect, cert auto-renewal) lives
// in the dataplane substrate; this main only does l4lb-specific flag parsing,
// builds the l4lb controller (which implements dataplane.Hooks), and calls
// dataplane.Run. The controller keeps ksdk's stateful stage-or-apply lifecycle:
// VIP / secret / interface / MTU are staged before StartDataplane, then applied
// live to the eBPF driver. The driver is a logging stub (--driver stub) or the
// real l4lbdrv.L4LB (--driver l4lb, needs an XDP host). With --restore-after the
// node keeps serving across a reboot while the control plane is unreachable: it
// replays the last config the control plane applied (dataplane.Restorable).
//
// The balancer's eBPF objects are embedded in the binary (l4lbdrv/embedded.go):
// they run when the control plane selected none, or selected ones this binary cannot
// drive. --check-object tells beforehand whether it can, and <data>/status.l4lb.json
// tells on the node whether the balancer runs (dataplane.LocalStatus).
package main

import (
	"flag"
	"log/slog"
	"os"
	"time"

	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/internal/sigctx"
	"github.com/on-keyday/kscale/l4lb/control"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	"github.com/on-keyday/kscale/logbuf"
)

// domain is the CA domain; default "kscale.local", overridden by --ca-domain at startup.
// It MUST match the control plane's --ca-domain (it forms this node's cert CommonName).
var domain = "kscale.local"

func main() {
	logger := logbuf.NewStderrLogger(os.Stderr, slog.LevelInfo)
	fs := flag.NewFlagSet("dpagent", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:9443", "control-plane UDP address")
	dataDir := fs.String("data", "/tmp/kscale-ca", "dir holding the l4lb bootstrap token / saved cert")
	requireCAPin := client.RequireCAPinFlag(fs)
	keyStore := client.KeyStoreFlag(fs)
	node := fs.String("node", "node1", "this l4lb node's name")
	driverKind := fs.String("driver", "stub", "VIP driver: stub | l4lb (l4lb needs an XDP host + eBPF objects)")
	autoStart := fs.Bool("auto-start", false, "start the dataplane on connect; default off — wait for an explicit StartDataplane (node start)")
	binPath := fs.String("bin-path", "", "l4lb: compiled XDP balancer object (with --crypto-bin; neither: the pair embedded in this binary)")
	xdpHook := fs.String("xdp-hook", "", "l4lb: XDP cap-hook object")
	cryptoBin := fs.String("crypto-bin", "", "l4lb: crypto eBPF object")
	pinDir := fs.String("ebpf-pin-dir", "", "l4lb: eBPF pin directory")
	fileDir := fs.String("file-dir", "", "node-local file store (default <data>/dp_files)")
	domainFlag := fs.String("ca-domain", domain, "CA domain — must match the control plane's --ca-domain")
	restoreAfter := fs.Duration("restore-after", time.Minute, "if the control plane has not connected this long after startup, restore the last config it applied (<data>/applied.l4lb.json, which holds the QUIC-LB shared secret); 0 disables and deletes that file")
	restoreMaxAge := fs.Duration("restore-max-age", 7*24*time.Hour, "do not restore a config last confirmed by a connected control plane longer ago than this (0 = no limit)")
	checkObject := fs.String("check-object", "", "l4lb: check that this binary can drive the balancer object at this path (and the one at --crypto-bin, if given), or, with \"embedded\", the pair embedded in it, then exit: 0 yes, 1 no. Reads the files only: no privilege, control plane or kernel involved, so the kernel's verifier may still refuse an object that passes")
	_ = fs.Parse(os.Args[1:])
	checking := false // given at all: an empty path (an unset shell variable) must not start the agent
	fs.Visit(func(f *flag.Flag) { checking = checking || f.Name == "check-object" })
	if checking {
		slog.SetDefault(slog.New(slog.DiscardHandler)) // the DWARF reader warns about every bit field it skips
		os.Exit(runCheckObject(os.Stdout, os.Stderr, *checkObject, *cryptoBin))
	}
	domain = *domainFlag
	ctx, stop := sigctx.Context()
	defer stop()

	var factory control.DriverFactory
	switch *driverKind {
	case "stub", "":
		factory = control.StubFactory(logger)
	case "l4lb":
		factory = control.L4lbdrvFactory(logger)
	default:
		logger.Error("unknown driver", "driver", *driverKind)
		os.Exit(1)
	}
	ctrl := control.New(&l4lbdrv.FixedConfig{
		BinPath: *binPath, XdpCapHookPath: *xdpHook, CryptoBin: *cryptoBin, EBPFPinDir: *pinDir,
	}, factory, logger)

	if *autoStart {
		if *restoreAfter > 0 {
			// The node starts without the control plane already; a restore would
			// then fail binding the interface of a running dataplane.
			logger.Info("--auto-start: restoring the last applied config is disabled")
			*restoreAfter = 0
		}
		if err := ctrl.Start(ctx); err != nil {
			logger.Error("auto-start", "error", err)
			os.Exit(1)
		}
	}

	// The BGP speaker (bgp_speaker resource) runs only once the control plane
	// declares a session for this node. On the way out the XDP program stays
	// attached and forwarding (only StopDataplane detaches it), so the speaker
	// leaves for a restart: a router that helps graceful restart keeps this
	// node's VIP routes until the next process's End-of-RIB or the restart
	// time. With nothing attached it sends Cease, and the router drops the
	// routes at once instead of at hold expiry (control.Controller.CloseBGP).
	defer ctrl.CloseBGP()
	if *driverKind == "l4lb" {
		go func() {
			defer safe.Recover(logger, "path probes")
			ctrl.RunPathProbes(ctx)
		}()
		go func() {
			defer safe.Recover(logger, "source block resync")
			ctrl.RunSourceBlockResync(ctx)
		}()
	}
	if err := dataplane.Run(ctx, dataplane.Config{
		Addr:         *addr,
		DataDir:      *dataDir,
		RequireCAPin: *requireCAPin,
		Keys:         *keyStore,
		Node:         *node,
		App:          "l4lb",
		Domain:       domain,
		FileDir:      *fileDir,
		Hooks:        ctrl,
		Restore:      dataplane.RestoreConfig{After: *restoreAfter, MaxAge: *restoreMaxAge},
	}, logger); err != nil && ctx.Err() == nil {
		logger.Error("dpagent exited", "error", err)
		ctrl.CloseBGP()
		os.Exit(1)
	}
}
