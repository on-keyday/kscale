// Command controlplane is the kscale control plane daemon. It runs a self-signed
// CA, seeds the demo admin/viewer authorities + the per-dp-kind node authorities,
// issues bootstrap tokens, and hosts every resource's generated ABAC gate over the
// peer/RPC transport. It owns the dataplane broker (node inventory), the stat
// collector, and the reconcile loops (vip/secret/wasm_module/popcache_config) that
// fan desired state out to the connected dataplane agents.
//
// `controlplane restore` unpacks and checks a backup of a control plane (restore.go).
//
// The admin-facing client is a separate binary, cmd/cli.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/alert"
	"github.com/on-keyday/kscale/ca"
	castorage "github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/cpbackup"
	"github.com/on-keyday/kscale/desiredstate"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/buildinfo"
	"github.com/on-keyday/kscale/internal/demo"
	"github.com/on-keyday/kscale/internal/epclean"
	"github.com/on-keyday/kscale/internal/httpserver"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/internal/sigctx"
	"github.com/on-keyday/kscale/logbuf"
	"github.com/on-keyday/kscale/nodeclock"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/rpc"
	rpcwire "github.com/on-keyday/kscale/rpc/wire"
	"github.com/on-keyday/kscale/service"
	"github.com/on-keyday/kscale/service/acme"
	alertsvc "github.com/on-keyday/kscale/service/alert"
	"github.com/on-keyday/kscale/service/bgpspeaker"
	"github.com/on-keyday/kscale/service/bootstraptoken"
	"github.com/on-keyday/kscale/service/certificate"
	"github.com/on-keyday/kscale/service/connection"
	"github.com/on-keyday/kscale/service/connector"
	"github.com/on-keyday/kscale/service/container"
	"github.com/on-keyday/kscale/service/controlplane"
	"github.com/on-keyday/kscale/service/cplanefile"
	"github.com/on-keyday/kscale/service/dataplanenode"
	"github.com/on-keyday/kscale/service/dnsconfig"
	"github.com/on-keyday/kscale/service/dpfile"
	"github.com/on-keyday/kscale/service/dpobject"
	"github.com/on-keyday/kscale/service/edgecertificate"
	"github.com/on-keyday/kscale/service/edgesite"
	"github.com/on-keyday/kscale/service/expectednode"
	"github.com/on-keyday/kscale/service/iface"
	"github.com/on-keyday/kscale/service/imagepolicy"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/logs"
	"github.com/on-keyday/kscale/service/monitorchat"
	"github.com/on-keyday/kscale/service/netservice"
	"github.com/on-keyday/kscale/service/openport"
	"github.com/on-keyday/kscale/service/podsubnet"
	"github.com/on-keyday/kscale/service/rolebinding"
	"github.com/on-keyday/kscale/service/secret"
	"github.com/on-keyday/kscale/service/sourceblock"
	"github.com/on-keyday/kscale/service/stats"
	"github.com/on-keyday/kscale/service/userhierarchyauthority"
	"github.com/on-keyday/kscale/service/vip"
	"github.com/on-keyday/kscale/service/wasmmodule"
	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/transport"
	"github.com/on-keyday/objtrsf/trsf"
	"github.com/on-keyday/objtrsf/trsf/wire"
)

func main() {
	// Capture the control plane's own logs into logbuf so `cli logs` (empty
	// common_name) can stream them, just like the dataplane agents do.
	logger := logbuf.NewStderrLogger(os.Stderr, slog.LevelInfo)
	if len(os.Args) > 1 && os.Args[1] == "restore" {
		if err := runRestore(logger, os.Args[2:], os.Stdin, os.Stdout); err != nil {
			logger.Error("restore failed", "error", err)
			os.Exit(1)
		}
		return
	}
	ctx, stop := sigctx.Context()
	defer stop()
	if err := run(ctx, logger, os.Args[1:]); err != nil {
		if errors.Is(err, context.Canceled) {
			// Signal-driven shutdown (sigctx cancelled the root ctx): a clean stop,
			// not a failure.
			logger.Info("controlplane stopped")
			return
		}
		logger.Error("controlplane failed", "error", err)
		os.Exit(1)
	}
}

func setupCA(dir string) (*ca.CA, error) {
	c, _, err := setupCAWith(dir, 0, nil)
	return c, err
}

// setupCAWith opens the CA in dir, or creates it when there is none (made).
//
// Minting a new root invalidates every certificate issued under the old one: the agents then
// fail the handshake with "x509: Ed25519 verification failure ... kscale Root CA" until each
// is enrolled again. So neither a new CA nor a new CA secret is made, and the error says why,
// when
//   - ca_state.dat is there but does not load, or is a link that leads nowhere;
//   - ca_state.dat is not there, but the CA's storage shows that a CA was in use;
//   - ca_state.dat or the storage is there, but the secret that opens them is not;
//   - the storage has lost its index;
//   - pins (--ca-pin) name the CA to expect, and dir has none, or another one. Only this tells
//     the empty directory under a volume that is not mounted from a first start.
//
// The rest of dir does not count: desired.dat outlives the CA on purpose.
//
// The storage keeps an expired certificate's record for expiredCertRetention past its
// NotAfter (castorage.DirStorageOptions).
func setupCAWith(dir string, expiredCertRetention time.Duration, pins [][sha256.Size]byte) (_ *ca.CA, made bool, _ error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	// Before anything is written to dir.
	statePath := filepath.Join(dir, cpbackup.StatePath)
	encState, err := castorage.ReadFile(statePath)
	if err != nil {
		if err := castorage.NotThere(statePath, err); err != nil {
			return nil, false, fmt.Errorf("load CA state %s: %w", statePath, err)
		}
		if len(pins) > 0 {
			return nil, false, fmt.Errorf("--ca-pin names a CA, and %s has none (no %s): is its volume mounted? No CA was made. To make a new one on purpose, start without --ca-pin, on a directory without the old one's %s/ (docs/cp-data-dir.md)", dir, cpbackup.StatePath, cpbackup.StorageDir)
		}
	}
	haveState := err == nil
	storageDir := filepath.Join(dir, cpbackup.StorageDir)
	if err := os.MkdirAll(storageDir, 0o700); err != nil {
		return nil, false, err
	}
	haveStorage, indexLost, err := castorage.RecordFiles(storageDir)
	if err != nil {
		return nil, false, err
	}
	if indexLost {
		return nil, false, fmt.Errorf("%s has the files of a CA's records but not their index (index.dat). No new CA was made: every node would have to enroll again. "+
			"Restore the CA from a backup (docs/cp-backup.md)", storageDir)
	}
	secret, err := loadCASecret(dir)
	if err != nil {
		return nil, false, err
	}
	if secret == nil {
		if haveState || haveStorage {
			return nil, false, fmt.Errorf("%s has a CA, but not the secret that opens it ($%s, or %s), and none was made: put back the one it had", dir, caSecretEnv, cpbackup.SecretPath)
		}
		if secret, err = loadOrCreateCASecret(dir); err != nil {
			return nil, false, err
		}
	}
	st, err := castorage.NewDirStorageWithOptions(storageDir, time.Now, secret, castorage.DirStorageOptions{ExpiredCertRetention: expiredCertRetention})
	if err != nil {
		return nil, false, err
	}
	if haveState {
		data, err := castorage.DecryptAESGCM(encState, secret)
		if err != nil {
			return nil, false, fmt.Errorf("load CA state %s: %w", statePath, err)
		}
		c, err := ca.NewFromCAState(data, st, statePath, secret)
		if err != nil {
			return nil, false, err
		}
		if err := checkCAPin(c, pins); err != nil {
			return nil, false, err
		}
		// Only now that the index is known not to be older than the CA state.
		if n, err := castorage.RemoveUnreferencedFiles(st); err != nil {
			slog.Warn("could not remove the files in the CA storage that no record names", "dir", storageDir, "error", err)
		} else if n > 0 {
			slog.Info("removed files from the CA storage that no record names, left by a write that was cut off", "dir", storageDir, "files", n)
		}
		return c, false, nil
	}
	used, err := castorage.HoldsMoreThanNewCAs(st)
	if err != nil {
		return nil, false, err
	}
	if used {
		return nil, false, fmt.Errorf("%s is not there, but %s has the records of a CA that was in use. No new CA was made: every node would have to enroll again. "+
			"Put %s back, from a backup of this CA if need be, also an older one. To replace the CA on purpose, move %s away too (docs/cp-data-dir.md)", statePath, storageDir, cpbackup.StatePath, storageDir)
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, false, err
	}
	c, err := ca.NewSelfSignedCA(priv, "kscale Root CA", st, statePath, secret)
	return c, err == nil, err
}

// logCAPin logs the pin an enrolling client checks this CA against. Printed at startup (as
// kmgm's serve and kubeadm init do) so the operator can hand it out with tokens. Without
// --ca-pin (pinned false) nothing tells a data directory whose volume is not mounted from a
// first start, so a CA made just now is a warning, and an older one says what to set.
func logCAPin(logger *slog.Logger, c *ca.CA, made, pinned bool) {
	attrs := []any{"ca_pin", c.CAInfo().PublicKeyPin, "ca", c.CommonName()}
	logger.Info("root CA public key pin: give it to an enrolling client as <data>/bootstrap.<role>.ca-pin", attrs...)
	switch {
	case made:
		logger.Warn("made a new root CA, because the data directory had none. Right for a first start only: if this control plane had a CA before, "+
			"stop it and look whether the volume is mounted (docs/cp-data-dir.md). From the next start on, give --ca-pin", attrs...)
	case !pinned:
		logger.Info("started without --ca-pin: should the data directory's volume be missing at a later start, a new root CA would be made. Give this pin as --ca-pin (docs/cp-data-dir.md)", attrs...)
	}
}

// checkCAPin fails when there are pins and none names c.
func checkCAPin(c *ca.CA, pins [][sha256.Size]byte) error {
	if len(pins) == 0 {
		return nil
	}
	have := c.CAInfo().PublicKeyPin
	pin, err := ca.ParseCAPin(have)
	if err != nil {
		return err
	}
	if !slices.Contains(pins, pin) {
		return fmt.Errorf("the CA in the data directory has the pin %s, which --ca-pin does not name: is it the right directory?", have)
	}
	return nil
}

// commonNameToAuthority resolves a verified cert CommonName to a leaf authority
// in the root tree (ported from ksdk agent/incoming/handshake.go).
func commonNameToAuthority(cn string, root access.RootAuthority) (access.Authority, error) {
	fn, err := access.ParseCommonNameToFullNameStrict(cn, demo.Domain)
	if err != nil {
		return nil, err
	}
	a, ok := root.GetDescendant(fn)
	if !ok {
		// Lazy-create is restricted to MANAGEMENT identities (admin.ca.manager.*: admin /
		// viewer / monitor, incl. the nodewatch/metricsgw monitor CNs). A dataplane/machine
		// authority (system.dp.*, etc.) must be created explicitly by an admin
		// (`authority apply`) before its node enrolls — so every dp kind is uniform (no
		// l4lb/popcache hardcoded seed vs dns/router special case) and nothing self-registers
		// an authority just by holding a cert. The startup ListCommonNames replay still
		// reconstructs already-enrolled nodes' authorities from their persisted certs.
		if !(len(fn.Names) >= 3 && fn.Names[0] == "admin" && fn.Names[1] == "ca" && fn.Names[2] == "manager") {
			return nil, fmt.Errorf("unknown authority for %q — an admin must create it (authority apply) before this node can enroll", cn)
		}
		la, err := root.CreateLeafDescendant(fn, true)
		if err != nil {
			return nil, fmt.Errorf("unknown authority for %q (lazy create failed: %w)", cn, err)
		}
		a = la
	}
	if !a.IsLeaf() {
		return nil, fmt.Errorf("authority for %q is not a leaf", cn)
	}
	return a, nil
}

// declaredAuthorities is list without the containers' identities. `authority list` is what
// `cli --dump` writes for a later `--apply`, and those names are not declared: the control
// plane makes and removes them with the containers (`certificate list` has them).
func declaredAuthorities(list func() ([]string, error)) func() ([]string, error) {
	return func() ([]string, error) {
		names, err := list()
		return slices.DeleteFunc(names, func(cn string) bool { return reconcile.IsContainerIdentity(cn, demo.Domain) }), err
	}
}

// l4RouteStartupGrace is how long after the control plane starts the l4_route loop
// keeps from pushing a port-route set that leaves a member out (reconcile.L4Route):
// the time the nodes have to reconnect (a dataplane retries every 5s) and send their
// first stats (every 2s) before a member still missing is taken as down. A running l4lb
// keeps the routes of its checkpoint meanwhile.
const l4RouteStartupGrace = 60 * time.Second

// sessionGuardInterval is how often the control plane checks the certificates of the
// connections it has admitted (ca.SessionGuard.Sweep): the most a connection outlives its
// certificate's NotAfter. A revoke does not wait for it.
const sessionGuardInterval = 15 * time.Second

// fileCheckInterval is how often every node is asked again whether it still holds the
// files (node_file, edge_certificate) it was sent. A node hashes them to answer: with
// the geoip databases, tens of MB.
const fileCheckInterval = 10 * time.Minute

// recordIssuance returns a ca.CA.OnIssuance that records enrollments and renewals: they are
// asked for in the CA's handshake, not through a gate. An enrollment, which needs a token an
// administrator issued, is kept with the changes; a renewal with what peers cause, since the
// holder of a certificate can repeat it.
func recordIssuance(logger *slog.Logger) func(ca.Issuance) {
	enrollments := audit.WithChangeLog(audit.NewLoggerAudit(nil), logbuf.Changes(logger))
	renewals := audit.WithChangeLog(audit.NewLoggerAudit(nil), logbuf.FromPeers(logger))
	return func(i ca.Issuance) {
		changes := renewals
		r := audit.ChangeRecord{Resource: "certificate", Action: "renew", Key: i.CommonName, Caller: i.CommonName, Cause: "handshake from " + i.From, Err: i.Err}
		if i.TokenID != "" {
			// Nobody but the token vouches for the name.
			changes = enrollments
			r.Action, r.Caller, r.Cause = "enroll", "", "bootstrap token "+i.TokenID+" from "+i.From
		}
		audit.RecordUngated(changes, r)
	}
}

// runRootIssuer is the production bootstrap of the trust chain: while the CA has no
// admin (and no outstanding bootstrap token), it auto-issues a single first-admin
// bootstrap token to <data>/bootstrap.admin.token, then stops once an admin enrolls
// (removing the now-stale file; the CA pin it writes beside it, bootstrap.admin.ca-pin,
// is public and stays). Every other role's token is minted on demand by
// that admin. Ported from ksdk's agent/system/root_issuer.go. The admin is the first
// management-tier cert to appear (the operator), since all other tokens require an
// already-authenticated admin to mint.
func runRootIssuer(ctx context.Context, caObj *ca.CA, dataDir string, tokenTTL, certExp time.Duration, changes audit.ChangeAudit, logger *slog.Logger) {
	// The first-admin identity is exactly ClientCN("admin") = admin.manager.ca.admin.<domain>.
	// We must match THIS, not the whole "manager.ca.admin.<domain>" management-tier suffix:
	// viewer and monitor (nodewatch, metricsgw) enroll with CNs that share that suffix but
	// are NOT admins, so a broad suffix count wedged the re-issue gate forever once any
	// monitor held a (valid, auto-renewed) cert. The cert index carries no role, so we key
	// on the admin's deterministic CN. GetSuffixCommonNames already drops expired certs, so a
	// merely-lapsed admin correctly reads as absent and the root-issuer self-heals.
	adminCN := demo.ClientCN("admin")
	mgmtSuffix := "manager.ca.admin." + demo.Domain
	tokenPath := client.BootstrapTokenPath(dataDir, "admin")
	pinPath := client.CAPinPath(dataDir, "admin")
	// fileToken is the state of the token in the file, "" when the file or the CA's record of
	// the token is gone, or the token has expired.
	fileToken := func() ca.BootstrapTokenState {
		b, err := os.ReadFile(tokenPath)
		if err != nil {
			return ""
		}
		if t, ok := caObj.BootstrapToken(ca.BootstrapTokenID(b)); ok && time.Now().Before(t.ExpiresAt) {
			return t.State
		}
		return ""
	}
	startup := true
	tick := func() {
		mgmt, err := caObj.GetSuffixCommonNames(mgmtSuffix)
		if err != nil {
			logger.Error("root issuer: failed to count admins", "error", err)
			return
		}
		adminExists := false
		for _, cn := range mgmt {
			if cn == adminCN { // an actual admin, not a viewer/monitor sharing the suffix
				adminExists = true
				break
			}
		}
		if adminExists {
			// An admin exists; drop the now-stale token file, unless its certificate may not
			// have reached it: then it enrolls again with the same token.
			if fileToken() != ca.BootstrapTokenUnconfirmed {
				_ = os.Remove(tokenPath)
			}
			return
		}
		// A token is already outstanding: wait for it to be used or expire. (The count leaves
		// expired tokens out, so one that is never used does not stop the next.) At startup
		// only the token in the file counts: tokens survive a restart, and the last run may
		// have ended between issuing one and writing it.
		if caObj.GetBootstrapTokenCount() > 0 && (!startup || fileToken() == ca.BootstrapTokenUnused) {
			return
		}
		// The pin before the token: a client that finds the token finds its pin
		// beside it. The pin is public, so a copy of the token's directory carries
		// it to the node.
		if err := client.WriteCAPin(pinPath, caObj.CACertificate()); err != nil {
			logger.Error("root issuer: failed to write CA pin", "error", err)
			return
		}
		token, err := caObj.GenerateBootstrapToken(tokenTTL, "admin", demo.Domain, certExp)
		record := audit.ChangeRecord{Resource: "bootstrap_token", Action: "generate", Key: "admin", Cause: "root issuer: no admin is enrolled", Err: err}
		if err == nil {
			record.Key = "admin/" + ca.BootstrapTokenID(token)
		}
		audit.RecordUngated(changes, record)
		if err != nil {
			logger.Error("root issuer: failed to generate token", "error", err)
			return
		}
		if err := os.WriteFile(tokenPath, token, 0o600); err != nil {
			logger.Error("root issuer: failed to write token", "error", err)
			_, err := caObj.RevokeBootstrapToken(ca.BootstrapTokenID(token))
			audit.RecordUngated(changes, audit.ChangeRecord{Resource: "bootstrap_token", Action: "revoke", Key: ca.BootstrapTokenID(token), Cause: "root issuer: the token could not be written to its file", Err: err})
			if err != nil {
				logger.Error("root issuer: failed to revoke the token it could not write", "error", err)
			}
			return
		}
		logger.Info("root issuer: issued first-admin bootstrap token", "path", tokenPath, "token_id", ca.BootstrapTokenID(token), "ttl", tokenTTL.String())
	}
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	tick() // immediately on startup
	startup = false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick()
		}
	}
}

func run(ctx context.Context, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("controlplane", flag.ExitOnError)
	port := fs.Uint("port", 9443, "UDP listen port")
	wsPort := fs.Uint("ws-port", 9444, "WebSocket (TCP) transport listen port, for clients that can't reach the UDP port (e.g. an admin CLI over an SSH-forwarded port). 0 disables it.")
	dataDir := fs.String("data", "/tmp/kscale-ca", "CA + bootstrap-token data dir")
	caPin := fs.String("ca-pin", "", "refuse to start unless the data dir holds the root CA this names (sha256:<hex> of its public key, as cli --resource certificate --op ca prints it; several separated by commas). Set it after the first start: then a data dir whose volume is not mounted stops the control plane, which would otherwise make a new CA there and lose every node. Empty (default): a data dir without a CA gets a new one.")
	demoSeed := fs.Bool("demo", false, "demo mode: unconditionally seed a short-lived bootstrap token for every role (admin/viewer/monitor/l4lb/popcache) at startup so a local CP + agents sharing one --data dir can all enroll. Off (default, production) uses the root-issuer: a first-admin token is auto-issued only while no admin exists; everything else is minted on demand by that admin.")
	adminTokenTTL := fs.Duration("admin-token-ttl", time.Hour, "validity of the auto-issued first-admin bootstrap token (production mode)")
	adminCertExp := fs.Duration("admin-cert-exp", 168*time.Hour, "validity of the admin certificate issued from the first-admin token (production mode)")
	machineCertExp := fs.Duration("machine-cert-exp", 168*time.Hour, "validity a dataplane (machine) certificate adopts on RENEWAL. Renewal used to carry the issued period forward forever, so the only way to change a node's lifetime was to re-enroll it. This does not change what a FRESH enrollment gets — that comes from the expires_period the admin minted the token with, capped by the bootstrap policy.")
	expiredRenewWindow := fs.Duration("expired-renew-window", 0, "how long after its expiry a machine (system.*) or monitor certificate may still RENEW (update_cert only; nothing else accepts an expired certificate), as long as it is not revoked and its name was not enrolled again. Lets the fleet renew by itself after a control-plane outage longer than the certificate lifetime. The CA storage keeps an expired certificate's record this long. 0 (default) disables it. A node taken out of service must then be revoked, not left to expire.")
	auditTrace := fs.Bool("audit", false, "print the full ABAC policy evaluation (resolved attribute values + per-condition results + decision) to stderr — use to see why a request is allowed/denied")
	domainFlag := fs.String("ca-domain", demo.Domain, "CA domain: the authority-tree root + cert CommonName suffix. MUST match every client and dataplane agent's --ca-domain.")
	sourceBlockProtect := fs.String("source-block-protect", "", "comma-separated CIDRs or addresses no source_block may overlap: the router, the administrators' addresses, the out-of-band path to the nodes. Set it before declaring a wasm_module with can_block_sources (docs/source-block-verdicts.md). Non-global ranges (private, CGNAT, loopback, link-local, multicast, ULA) are always protected, and no single block may cover a whole allow_sources entry of an l4_route.")
	alertDiskPct := fs.Float64("alert-disk-low-pct", alert.DefaultDiskLowPct, "alert disk_low when less than this percentage of a node's root filesystem is available, and less than --alert-disk-low-bytes; critical at half; 0 = the default, negative = never")
	alertDiskBytes := fs.Uint64("alert-disk-low-bytes", alert.DefaultDiskLowBytes, "see --alert-disk-low-pct; 0 = the default")
	alertMemoryPct := fs.Float64("alert-memory-low-pct", alert.DefaultMemoryLowPct, "alert memory_low when less than this percentage of a node's memory is available, and less than --alert-memory-low-bytes; critical at half; 0 = the default, negative = never")
	alertMemoryBytes := fs.Uint64("alert-memory-low-bytes", alert.DefaultMemoryLowBytes, "see --alert-memory-low-pct; 0 = the default")
	alertCPUPressure := fs.Float64("alert-cpu-pressure-pct", alert.DefaultCPUPressurePct, "alert resource_high when tasks of a node waited for a CPU for more than this percentage of the last minute (PSI cpu some), and its CPU usage is above it too; 0 = the default, negative = never. A node without PSI is judged by CPU usage (90%) and load (2 per core) whatever this is")
	alertMemoryPressure := fs.Float64("alert-memory-pressure-pct", alert.DefaultMemoryPressurePct, "alert resource_high when all tasks of a node waited for memory for more than this percentage of the last minute (PSI memory full); 0 = the default, negative = never")
	alertIOPressure := fs.Float64("alert-io-pressure-pct", alert.DefaultIOPressurePct, "alert resource_high when all tasks of a node waited for I/O for more than this percentage of the last minute (PSI io full), and its load is above 2 per core; 0 = the default, negative = never")
	alertClockOffset := fs.Duration("alert-clock-offset", alert.DefaultClockOffset, "alert clock_offset when a node's clock is further than this from the control plane's; critical when it is so far behind that the node refuses its renewed certificates (5m); 0 = the default, negative = never")
	cplaneFileMaxBytes := fs.Int64("cplane-file-max-bytes", cplanefile.DefaultMaxFileBytes, "largest file one cplane-file upload may carry, in bytes")
	cplaneFileMaxTotalBytes := fs.Int64("cplane-file-max-total-bytes", cplanefile.DefaultMaxTotalBytes, "most bytes the cplane-file store may hold, counting each distinct content once (previous versions included); an upload that would exceed it is refused")
	backupRecipientsFile := fs.String("backup-recipients", "", "file of age recipients (public keys, one per line) that `cli --backup` archives are encrypted to. Keep the matching identity off this host. Empty (default): the backup op is refused.")
	maxUnauth := fs.Int("max-unauthenticated", peer.DefaultMaxUnauthenticated, "most connections that may be waiting for authentication at once. At the limit a new one replaces the one silent longest, if that is a few seconds, and is refused otherwise")
	maxUnauthPerSource := fs.Int("max-unauthenticated-per-source", peer.DefaultMaxUnauthenticatedPerSource, "the same limit for one source: an IPv4 address or an IPv6 /64. Clients behind one NAT or one SSH forward are one source")
	_ = fs.Parse(args)
	demo.Domain = *domainFlag // configure the shared CA domain before it's used below

	if *expiredRenewWindow < 0 {
		return fmt.Errorf("--expired-renew-window must not be negative")
	}
	if *maxUnauth <= 0 || *maxUnauthPerSource <= 0 {
		return fmt.Errorf("--max-unauthenticated and --max-unauthenticated-per-source must be positive")
	}
	sourceBlockProtected, err := sourceblock.ParseProtected(*sourceBlockProtect)
	if err != nil {
		return fmt.Errorf("--source-block-protect: %w", err)
	}
	var backupRecipients []age.Recipient
	if *backupRecipientsFile != "" {
		if backupRecipients, err = readBackupRecipients(*backupRecipientsFile); err != nil {
			return fmt.Errorf("--backup-recipients: %w", err)
		}
	}
	expectedCA, err := ca.ParseCAPinPolicy(*caPin, false)
	if err != nil {
		return fmt.Errorf("--ca-pin: %w", err)
	}
	if *caPin != "" && len(expectedCA.Pins) == 0 {
		return fmt.Errorf("--ca-pin: %q holds no CA pin", *caPin)
	}
	caObj, caMade, err := setupCAWith(*dataDir, *expiredRenewWindow, expectedCA.Pins)
	if err != nil {
		return fmt.Errorf("setup CA: %w", err)
	}
	logCAExpiry(logger, caObj.CAInfo(), time.Now())
	auditWriter := io.Writer(io.Discard)
	if *auditTrace {
		// Print the full ABAC evaluation (policy start, each attribute's resolved
		// value, every condition's compare result, the decision) to stderr — the
		// way to see WHY a request was allowed/denied and what an attribute like
		// $env.authority.system.dp.popcache actually resolves to.
		auditWriter = os.Stderr
	}
	// Changes (apply, delete, ...) are always recorded, in the CP's own log. The generated
	// gates record what callers ask for; other changes are recorded where they are made
	// (automaticLog, recordIssuance). Not recorded: the pruning of records that have expired
	// (ca-gc), and the control plane's own certificate (ca/cp_identity.go).
	auditLog := audit.WithChangeLog(audit.NewLoggerAudit(auditWriter), logger)
	// peerLogger is for what a peer can cause as often as it likes, authenticated or not:
	// those lines are kept in memory apart from the others (logs tail).
	peerLogger := logbuf.FromPeers(logger)
	automaticLog := audit.WithChangeLog(audit.NewLoggerAudit(nil), logbuf.Automatic(logger))
	caObj.OnIssuance = recordIssuance(logger)

	logCAPin(logger, caObj, caMade, len(expectedCA.Pins) > 0)
	// Without it no client can connect, so there is nothing to start for. Its serial goes into
	// ca_state.dat: a full disk or a directory that cannot be written to shows here.
	if err := caObj.PrepareControlPlaneCertificate(logger); err != nil {
		return fmt.Errorf("the CA in %s cannot be used (docs/cp-data-dir.md): %w", *dataDir, err)
	}
	// Let a renewing machine (dataplane) cert pick up the currently configured lifetime.
	// Without this the period is frozen at enrollment: on 2026-09-13 the fleet's 24h certs
	// had lapsed during a multi-week CP outage, and raising the lifetime would have meant
	// re-enrolling every node.
	//
	// "Machine" is tested POSITIVELY, as system.* — the same thing the bootstrap policy
	// means by it ($env.args.domain suffix $env.authority.system.). Everything else returns
	// 0 and keeps the period it has: the admin's comes from the root-issuer at
	// --admin-cert-exp, the monitors' from a minted token, and neither should be reshaped by
	// a renewal. Asking "is it NOT management?" instead would look equivalent and is not —
	// admin.dp.manager is an admin-tier identity the bootstrap policy issues for, and it
	// would fall through to the machine period, as would any tier added later. An unknown
	// CN must keep its lifetime, not inherit the dataplane's.
	caObj.RenewCertExp = func(_ string, cn string) time.Duration {
		fn, err := access.ParseCommonNameToFullNameStrict(cn, demo.Domain)
		if err != nil {
			return 0 // not a CN we can classify — leave its period alone
		}
		if len(fn.Names) >= 1 && fn.Names[0] == "system" {
			return *machineCertExp
		}
		return 0
	}
	// Renewal of an expired certificate (ca/renew_expired.go): for the identities that renew
	// unattended — machines (system.*, tested positively as above) and the monitor agents
	// (nodewatch, metricsgw; app "monitor", fixed in the cert at enrollment). Not for the
	// people's certificates (admin, viewer): those can get a new token from the root-issuer
	// or an admin, and a lost laptop's expired cert should stay dead.
	caObj.ExpiredRenewWindow = func(app string, cn string) time.Duration {
		if app == "monitor" {
			return *expiredRenewWindow
		}
		fn, err := access.ParseCommonNameToFullNameStrict(cn, demo.Domain)
		if err != nil {
			return 0
		}
		if len(fn.Names) >= 1 && fn.Names[0] == "system" {
			return *expiredRenewWindow
		}
		return 0
	}

	// A container's identity is replaced by the control plane while the container is declared
	// (reconcile/container_identity.go). If it could renew itself, a stolen copy could too.
	caObj.NoSelfRenewal = func(app string, cn string) bool {
		return app == reconcile.ContainerIdentityApp || reconcile.IsContainerIdentity(cn, demo.Domain)
	}

	// Seed each demo principal as a leaf under admin.ca.manager so its issued cert
	// can authenticate (commonNameToAuthority requires an existing leaf).
	// The root authority is named with the domain (ksdk convention,
	// cmd/agent/main.go) so the tree is domain-rooted: $env.authority.* and
	// $user.authority.full_name carry the domain, matching the certificate CNs
	// and the domain-qualified authority paths the bootstrap policy compares.
	root := access.NewRootAuthority(demo.Domain)
	for _, role := range demo.ManagerRoles {
		if _, err := root.CreateLeafDescendant(access.NewFullName([]string{"admin", "ca", "manager", role}), true); err != nil {
			return fmt.Errorf("seed authority %s: %w", role, err)
		}
	}
	// No dataplane seeding in production: create_authority gates the authority_name with a
	// literal (label-anchored suffix), not $env.authority, so an admin can `authority apply`
	// the first node under system.dp even though system.dp doesn't exist yet
	// (CreateLeafDescendant makeParent builds the chain). Every dp kind is uniform.
	if *demoSeed {
		// Demo convenience only: seed every dp kind's node authority so a local dp-agent can
		// enroll without an explicit `authority apply` (production requires the apply).
		for _, kind := range predefined.DataplaneTypes() {
			if _, err := root.CreateLeafDescendant(access.NewFullName([]string{"system", "dp", kind, "node1"}), true); err != nil {
				return fmt.Errorf("seed %s authority: %w", kind, err)
			}
		}
	}

	// Rebuild the authority tree from the persisted CA storage on every startup
	// (ported from ksdk cmd/agent/main.go setupAuthorityFromCA). The authority tree
	// is in-memory: descendants created at enroll time (UserHierarchyAuthorityService
	// .Create -> root.CreateLeafDescendant) live only in `root`, NOT in ca_state.dat.
	// Without this replay a CP restart drops every dynamically-enrolled node (s1/s2/s3,
	// dns/router) back to just the hardcoded seeds above, so their already-issued certs
	// verify but then fail authentication with "unknown authority for ..." forever (no
	// re-enroll converges across the next restart). The certs themselves ARE persisted
	// in castorage, so replaying ListCommonNames reconstructs the full tree idempotently
	// (CreateLeafDescendant reuses any node already seeded). See notes/bugs/bug_2026_06_30_*.
	cns, err := caObj.ListCommonNames()
	if err != nil {
		return fmt.Errorf("list common names for authority rebuild: %w", err)
	}
	for _, cn := range cns {
		if _, err := root.CreateLeafDescendant(access.ParseCommonNameToFullName(cn, demo.Domain), true); err != nil {
			return fmt.Errorf("rebuild authority for %q: %w", cn, err)
		}
	}
	logger.Info("rebuilt authority tree from persisted CA storage", "common_names", len(cns))

	// Bootstrap tokens: admin (policy allows), viewer (policy denies), monitor
	// (read-only nodewatch agent), and every dataplane kind. The role/app is carried
	// as the cert app.
	if *demoSeed {
		// Demo/dev convenience: seed a short-lived token for every role so a local CP
		// + agents sharing one --data dir can all enroll without minting. Derived from
		// the same sources as the authority seeds above (a hand list here had silently
		// left out workload/dns/router).
		roles := append(append([]string{}, demo.ManagerRoles...), predefined.DataplaneTypes()...)
		for _, role := range roles {
			token, err := caObj.GenerateBootstrapToken(10*time.Minute, role, demo.Domain, time.Hour)
			if err != nil {
				return fmt.Errorf("generate %s token: %w", role, err)
			}
			audit.RecordUngated(automaticLog, audit.ChangeRecord{Resource: "bootstrap_token", Action: "generate", Key: role + "/" + ca.BootstrapTokenID(token), Cause: "demo mode"})
			if err := client.WriteCAPin(client.CAPinPath(*dataDir, role), caObj.CACertificate()); err != nil {
				return err
			}
			if err := os.WriteFile(client.BootstrapTokenPath(*dataDir, role), token, 0o600); err != nil {
				return err
			}
		}
		logger.Info("demo: seeded bootstrap tokens", "roles", strings.Join(roles, ","))
	} else {
		// Production: a root-issuer auto-issues the FIRST admin bootstrap token (only
		// while no admin exists) to <data>/bootstrap.admin.token, then stops once an
		// admin enrolls; every other role's token is minted on demand by that admin.
		// Mirrors ksdk's agent/system/root_issuer.
		safe.Go(logger, "root-issuer", func() { runRootIssuer(ctx, caObj, *dataDir, *adminTokenTTL, *adminCertExp, automaticLog, logger) })
	}

	// Dual-stack endpoint: a single objproto endpoint served over BOTH UDP and (when
	// --ws-port > 0) WebSocket. UDP is the dataplane default; the WS leg lets a client
	// reach the CP over an SSH-forwarded TCP port when the UDP port isn't routable.
	// It logs through peerLogger: any packet, also one of no connection, can make it log.
	var ep objproto.Endpoint
	if *wsPort > 0 {
		mux := http.NewServeMux()
		ds, err := transport.UDPWebsocketDualStackEndpoint(transport.UDPWebsocketDualStackConfig{
			Logger:  peerLogger,
			UDPBind: netip.AddrPortFrom(netip.Addr{}, uint16(*port)), // every address, as before
			Mux:     mux,
			WS:      transport.WebSocketConfig{Logger: peerLogger, Path: demo.WebSocketPath, Mode: objproto.EndpointModeServer},
		})
		if err != nil {
			return err
		}
		ep = ds.Endpoint
		wsAddr := fmt.Sprintf(":%d", *wsPort)
		safe.Go(logger, "ws-transport", func() {
			logger.Info("websocket transport serving", "addr", wsAddr, "path", demo.WebSocketPath)
			if err := httpserver.New(wsAddr, mux).ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Error("websocket transport serve failed", "addr", wsAddr, "error", err)
			}
		})
	} else {
		ep, err = transport.UDPEndpoint(peerLogger, netip.AddrPortFrom(netip.Addr{}, uint16(*port)), objproto.EndpointModeServer)
		if err != nil {
			return err
		}
	}

	// Evict stale endpoint state (handshakes / inactive connections / proxies) and expired
	// CA material periodically — ksdk's agent/system/cleaner ran these every 10s; without
	// them the endpoint + CA storage grow unboundedly. (DeleteExpiredBootstrapTokens
	// also drops the records of tokens that expired a while ago.)
	safe.Go(logger, "endpoint-cleaner", func() { epclean.Run(ctx, ep, logger) })
	safe.Go(logger, "ca-gc", func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				caObj.DeleteExpiredBootstrapTokens(logger)
				if err := caObj.DeleteExpiredCertificates(logger); err != nil {
					logger.Warn("ca-gc: prune expired certificates", "error", err)
				}
			}
		}
	})
	// Connections stay up after the handshake that checked their certificate. A revoke
	// closes the name's connections at once; the sweep closes a connection when its
	// certificate passes NotAfter (and catches a name gone from the index any other way).
	sessionGuard := caObj.NewSessionGuard(peerLogger)
	safe.Go(logger, "ca-session-guard", func() { sessionGuard.Run(ctx, sessionGuardInterval) })

	controller := access.NewAccessController(predefined.PolicyMap)
	resources := predefined.ResourceMap()

	mgr := rpc.NewRPCManager()
	// gd bundles the singletons every gated adapter needs; the generated
	// service.Register<R>(mgr, gd, inner) wraps each business handler in its
	// <R>Gated authz+audit gate and registers it — so only the resource-specific
	// Inner is hand-written, and no registration can omit/mismatch the gate fields.
	gd := service.GateDeps{Controller: controller, Root: root, Audit: auditLog, Resources: resources}

	// The broker (dataplane inventory) and the stat cache are created up front: the
	// reconcile loops + DataplaneNode/Stats/Logs services share the broker, and the
	// Vip resource reflects its status (applied_on) from the stat cache.
	broker := dpbroker.New()
	agents := dpbroker.NewAgentRegistry()    // client agents (monitor/nodewatch) that serve their own logs
	reconcileStatus := reconcile.NewStatus() // last per-node push result of each declarative resource
	statCache := stats.NewCache()

	// The CP's own prometheus surface (drift gauge, future CP metrics). Not served
	// on a plain port — StatsService.ScrapeMetrics returns it for the "controlplane"
	// target, so the metrics gateway (cmd/metricsgw) pulls it over the authenticated
	// transport alongside the dataplane nodes' metrics.
	driftGauge := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kscale_resource_drift",
		Help: "Count of items a node reports that are not in the resource's desired set.",
	}, []string{"resource", "node"})
	cpMetrics := prometheus.NewRegistry()
	cpMetrics.MustRegister(driftGauge)
	cpMetrics.MustRegister(newCAExpiryGauge(caObj))
	cpMetrics.MustRegister(newCAOperationsCollector(caObj))
	// How far each node's clock is from this one, measured while the node is connected.
	clocks := nodeclock.New(logger)
	cpMetrics.MustRegister(newNodeClockCollector(clocks.Fresh))

	service.RegisterUserHierarchyAuthority(mgr, gd, &userhierarchyauthority.Handlers{Authorities: declaredAuthorities(caObj.ListCommonNames), Root: root, Domain: demo.Domain})
	service.RegisterCertificate(mgr, gd, &certificate.Handlers{
		Certs:  caObj.ListCertificates,
		Revoke: caObj.RevokeCertificate,
		Prune: func() error {
			caObj.DeleteExpiredBootstrapTokens(logger)
			return caObj.DeleteExpiredCertificates(logger)
		},
		Count:  caObj.GetCertificateCount,
		CAInfo: caObj.CAInfo,
	})
	// Every store desired.dat persists (desired_stores.go).
	stores := newDesiredStores()
	wasmStore := stores.wasm
	// Register the Service wrapper (generated store + hand-written Diff action, which
	// queries each popcache node's actual attached modules); wasmStore is still used
	// directly below for reconcile, desired-state, and ConfirmPush.
	service.RegisterWasmModule(mgr, gd, &wasmmodule.Service{Handlers: wasmStore, Broker: broker, Logger: logger})
	popcacheConfigStore := stores.popcacheConfig
	service.RegisterPopcacheConfig(mgr, gd, popcacheConfigStore)
	// edge_site: host names with their own certificate on the popcache nodes. The
	// Service wrapper validates and reports a site a node could not load.
	edgeSiteStore := stores.edgeSite
	service.RegisterEdgeSite(mgr, gd, &edgesite.Service{
		Handlers:    edgeSiteStore,
		NotLoadedOn: func(hostname string) []string { return reconcileStatus.Withheld(reconcile.EdgeSiteResource, hostname) },
		PushError:   func() error { return reconcileStatus.ResourceError(reconcile.EdgeSiteResource) },
	})
	// edge_certificate: public certificates obtained and renewed by ACME. The
	// Renewer decides when; reconcile.EdgeCertificates delivers (both started below).
	edgeCertStore, edgeCertRenewer := stores.edgeCert, stores.edgeCertRenewer
	acmeChallenges := acme.NewChallenges(ctx, broker, logger)
	edgeCertRenewer.Issuer = &acme.Issuer{CA: caObj, Broker: broker, Logger: logger, Challenges: acmeChallenges}
	edgeCertRenewer.Logger = logger
	service.RegisterEdgeCertificate(mgr, gd, &edgecertificate.Service{
		Handlers: edgeCertStore,
		Renewer:  edgeCertRenewer,
		NotDelivered: func() []string {
			var out []string
			if err := reconcileStatus.ResourceError(reconcile.EdgeCertificateResource); err != nil {
				out = append(out, err.Error())
			}
			for _, r := range reconcileStatus.Withheld(reconcile.EdgeCertificateResource, reconcile.EdgeCertificateReload) {
				out = append(out, "delivered, but the TLS reload failed on "+r)
			}
			for _, r := range reconcileStatus.Withheld(reconcile.EdgeCertificateResource, reconcile.EdgeCertificateUnread) {
				out = append(out, "not all certificates could be read for "+r)
			}
			return out
		},
	})
	routerConfigStore := stores.routerConfig
	service.RegisterRouterConfig(mgr, gd, routerConfigStore)
	dnsConfigStore := stores.dnsConfig
	service.RegisterDnsConfig(mgr, gd, &dnsconfig.Service{Handlers: dnsConfigStore})
	mtuStore := stores.mtu
	service.RegisterMtu(mgr, gd, mtuStore)
	// declaredNodes is the declared inventory, common_name -> dp_type.
	declaredNodes := func() map[string]string {
		resp, err := stores.expectedNode.List(ctx, &pbaccess.ResourceExpectedNodeActionListArgsDTO{})
		if err != nil {
			return nil
		}
		m := make(map[string]string, len(resp.Items))
		for _, it := range resp.Items {
			m[it.CommonName] = it.DpType
		}
		return m
	}
	// knownNodes adds the connected nodes to it. A connected node's dp_type wins
	// over a stale declaration.
	knownNodes := func() map[string]string {
		nodes := declaredNodes()
		if nodes == nil {
			nodes = map[string]string{}
		}
		for _, n := range broker.Nodes() {
			nodes[n.CommonName] = n.DpType
		}
		return nodes
	}
	openPortStore := stores.openPort
	// net_service + connector: a published service (router ACL, ports) and its
	// backends (nodes, or containers), connected or cut. They are not reconciled on their own: the
	// router ACL and the l4lb routes are derived from them, merged into open_port's
	// and l4_route's sets (aclSource / routeSource below feed those loops).
	netServiceStore := stores.netService
	connectorStore := stores.connector
	// One lock over the applies of l4_route, net_service, connector, open_port and vip: each
	// checks the others' stores before it stores, and two at once could both pass.
	publishLock := &sync.Mutex{}
	// What those applies put in the l4lbs' port table.
	portTable := func() l4route.PortTable {
		return l4route.PortTable{
			Routes: append(netservice.Claims(netServiceStore.Desired()), stores.l4Route.Desired()...),
			ACLs:   openPortStore.Desired(), Filtered: stores.vip.Filtered(),
		}
	}
	// Which backend containers are up, for the routes' pools (started below).
	portReadiness := reconcile.NewPortReadiness(stores.container, statCache, broker, logger)
	aclSource, routeSource := publishSources(stores, knownNodes, portReadiness)
	// Register the Service wrapper (generated store + hand-written Diff action, which
	// needs the broker to query routers; it dry-runs the merged ACL set); the inner
	// store is still used for persistence and ConfirmPush below.
	// The ACLs the open_port loop leaves alone for now, for the applies that change them.
	aclWithheld := func(acl string) []string { return reconcileStatus.Withheld("open_port", acl) }
	service.RegisterOpenPort(mgr, gd, &openport.Service{Handlers: openPortStore, Broker: broker, Logger: logger, ACLs: aclSource.Desired, Withheld: aclWithheld,
		Lock: publishLock, CheckTable: func(after []*pbaccess.ResourceOpenPortActionGetResponseDTO) error {
			before := portTable()
			t := before
			t.ACLs = after
			return t.Check(before)
		}})
	nodeFileStore := stores.nodeFile
	service.RegisterNodeFile(mgr, gd, nodeFileStore)
	// What writes files on the nodes on request (dp-file, acme) leaves the declared ones alone.
	fileOwner := func(commonName, file string) string {
		return reconcile.FileOwner(broker, nodeFileStore, edgeCertStore, commonName, file)
	}
	// container: declarative container workloads reconciled to nodes over CRI. The
	// store is live (admin CRUD) now; the reconcile consumer lands with the workload
	// dp_type agent (reconcile/container.go).
	containerStore := stores.container
	// Register the Service wrapper (generated store + hand-written Diff action, which
	// queries each workload node's actual CRI state); containerStore is still used
	// directly below for reconcile, desired-state, and ConfirmPush.
	// Nodes and Reached are set below, with the store's Delivery hook.
	containerSvc := &container.Service{Handlers: containerStore, Broker: broker, Logger: logger,
		Withheld:     func(name string) []string { return reconcileStatus.Withheld("container", name) },
		NamesLeftOut: func(name string) []string { return reconcileStatus.Withheld(reconcile.ContainerNamesResource, name) },
		HostSpec:     statCache.HostSpec, Reserved: stores.expectedNode.Reserved, CheckImage: stores.imagePolicy.Check,
		CheckVIPPorts: routeSource.CheckContainer}
	service.RegisterContainer(mgr, gd, containerSvc)
	// image_policy: which images container apply accepts (CP-only).
	service.RegisterImagePolicy(mgr, gd, &imagepolicy.Service{Handlers: stores.imagePolicy, Containers: containerStore.Desired})
	// workload_secret: values containers receive by name (secret_env,
	// secret_files). Write-only northbound; the container reconcile sends each node only the ones its own
	// containers reference.
	workloadSecretStore := stores.workloadSecret
	service.RegisterWorkloadSecret(mgr, gd, workloadSecretStore)
	l4lbObjectStore := stores.l4lbObject
	service.RegisterL4LbObject(mgr, gd, l4lbObjectStore)
	// l4_route: VIP proto:port sent to one node or a pool (B6). The Service wrapper adds
	// apply-time validation and Diff (route resolution + open_port coverage); the
	// inner store feeds the reconcile loop, persistence and ConfirmPush.
	l4RouteStore := stores.l4Route
	// The nodes in maintenance (`node drain`), which the pools and the l4lbs' BGP
	// announcements leave out.
	nodeDrains := reconcile.NewNodeDrains(stores.expectedNode, statCache)
	portReadiness.Drains = nodeDrains
	service.RegisterL4Route(mgr, gd, &l4route.Service{
		Handlers: l4RouteStore, Broker: broker, Cache: statCache, OpenPorts: aclSource, Ready: portReadiness,
		Lock: publishLock, Table: portTable,
		Claimed: func() []*pbaccess.ResourceL4RouteActionGetResponseDTO {
			return netservice.Claims(netServiceStore.Desired())
		},
		PushError: func() error { return reconcileStatus.ResourceError("l4_route") }, Logger: logger,
		Withheld: func(port string) []string { return reconcileStatus.Withheld("l4_route", port) },
	})
	// source_block: source prefixes every l4lb drops (VIP-destined) until an expiry.
	// The Service wrapper adds the apply-time bounds (width, non-global and
	// --source-block-protect ranges, sources an l4_route admits, overlap, count) and Diff.
	// The popcache nodes' wasm modules add single addresses for a short time
	// (reconcile.SourceVerdicts); those are kept in memory only.
	sourceBlockStore := stores.sourceBlock
	sourceBlockGuard := sourceblock.Protect(sourceBlockProtected, func() []*pbaccess.ResourceL4RouteActionGetResponseDTO {
		return append(netservice.Claims(netServiceStore.Desired()), l4RouteStore.Desired()...)
	})
	sourceVerdicts := sourceblock.NewVerdicts(sourceBlockGuard, stores.wasm.SourceBlockers)
	service.RegisterSourceBlock(mgr, gd, &sourceblock.Service{
		Handlers: sourceBlockStore, Protected: sourceBlockGuard, FromNodes: sourceVerdicts,
		PushError: func() error { return reconcileStatus.ResourceError("source_block") }, Logger: logger,
	})
	// bgp_speaker: the BGP session each l4lb node announces its VIP routes over.
	// The Service wrapper refuses a session the l4lb could not run.
	bgpSpeakerStore := stores.bgpSpeaker
	service.RegisterBgpSpeaker(mgr, gd, &bgpspeaker.Service{Handlers: bgpSpeakerStore})
	service.RegisterNetService(mgr, gd, &netservice.Service{
		Handlers: netServiceStore, Connectors: connectorStore, L4Routes: l4RouteStore, OpenPorts: openPortStore, Placement: routeSource.Placement,
		Broker: broker, Cache: statCache, Ready: portReadiness, Lock: publishLock, Table: portTable, Withheld: aclWithheld,
		PushError: func() error {
			return errors.Join(reconcileStatus.ResourceError("open_port"), reconcileStatus.ResourceError("l4_route"))
		},
	})
	service.RegisterConnector(mgr, gd, &connector.Service{Handlers: connectorStore, Services: netServiceStore, Placement: routeSource.Placement, Withheld: aclWithheld, Lock: publishLock})
	netdpObjectStore := stores.netdpObject
	service.RegisterWorkloadNetdpObject(mgr, gd, netdpObjectStore)
	// pod_subnet: each workload node's pod subnet; the Service wrapper refuses
	// one that overlaps another node's.
	podSubnetStore := stores.podSubnet
	service.RegisterPodSubnet(mgr, gd, &podsubnet.Service{Handlers: podSubnetStore})
	dpObjectStore := stores.dpObject
	// The Service wrapper adds confirm and diff, for the sets on trial (confirm_within).
	dpObjectTrials := reconcile.NewDpObjectTrials()
	service.RegisterDpObject(mgr, gd, &dpobject.Service{
		Handlers: dpObjectStore, Trials: dpObjectTrials, Logger: logger, Nodes: dpobject.ConnectedNodes(broker, logger),
		PushError: func() error { return reconcileStatus.ResourceError("dp_object") },
	})
	// agent_memory: notes the monitoring agents carry across runs (CP-only, nothing
	// reconciled); persisted with the rest of the desired state.
	agentMemoryStore := stores.agentMemory
	service.RegisterAgentMemory(mgr, gd, agentMemoryStore)
	// apply_set: the inventory of each named yaml-apply document (`cli --apply
	// --set`), which the next apply of the set prunes against (CP-only).
	applySetStore := stores.applySet
	service.RegisterApplySet(mgr, gd, applySetStore)
	// role_binding: roles besides the one in the certificate (CP-only). SetAuthenticate
	// below takes every connection's roles from it.
	roleBindings := &rolebinding.Service{Handlers: stores.roleBinding, Domain: demo.Domain, Changes: automaticLog, Logger: logger}
	service.RegisterRoleBinding(mgr, gd, roleBindings)
	service.RegisterBootstrapToken(mgr, gd, &bootstraptoken.Handlers{Generate: caObj.GenerateBootstrapToken, Tokens: caObj.ListBootstrapTokens, Token: caObj.BootstrapToken, RevokeToken: caObj.RevokeBootstrapToken, Domain: demo.Domain, CAPin: func() string { return caObj.CAInfo().PublicKeyPin }})
	// acme: obtain Let's Encrypt certs via DNS-01 (fanned to the dns dataplane) and
	// distribute to popcache over the transport.
	service.RegisterAcme(mgr, gd, &acme.Handlers{CA: caObj, Broker: broker, Logger: logger, Challenges: acmeChallenges, SiteUses: edgeSiteStore.UsesFiles, ManagedBy: edgeCertStore.ManagedBy, FileOwner: fileOwner})

	// Vip's desired-state store is shared with the reconcile loop (M3); its status
	// (applied_on) is observed from the actual VIP set the dataplane reports.
	vipStore := stores.vip
	vipObserver := reconcile.NewVipObserver(statCache, broker)
	// Which VIPs the l4lbs serve: the dns nodes answer with those.
	vipHealth := reconcile.NewVipHealth(statCache, broker, logger)
	service.RegisterVip(mgr, gd, &vip.Handlers{Store: vipStore, Observer: vipObserver, DnsWithheld: vipHealth.Withheld, Withheld: func(v string) []string { return reconcileStatus.Withheld("vip", v) }, Lock: publishLock, CheckTable: func() error {
		before := portTable()
		t := before
		t.Filtered = true
		return t.Check(before)
	}, ConfirmPush: func(gen uint64) error {
		// port_filter is pushed by reconcile.PortFilter, not with UpdateVip, and the
		// dns nodes publish the set reconcile.DnsVips pushes.
		return errors.Join(reconcileStatus.ResourceErrorSince("vip", gen), reconcileStatus.ResourceErrorSince(reconcile.PortFilterResource, gen),
			reconcileStatus.ResourceErrorSince(reconcile.DnsVipsResource, gen))
	}})
	secretStore := stores.secret
	service.RegisterSecret(mgr, gd, &secret.Handlers{Store: secretStore, ConfirmPush: func(gen uint64) error { return reconcileStatus.ResourceErrorSince("secret", gen) }})
	// interface: the XDP interface l4lb nodes attach to, reconciled via BindInterface.
	ifaceStore := stores.iface
	ifaceObserver := reconcile.NewInterfaceObserver(statCache, broker)
	service.RegisterInterface(mgr, gd, &iface.Handlers{Store: ifaceStore, Observer: ifaceObserver, Broker: broker, ConfirmPush: func(gen uint64) error { return reconcileStatus.ResourceErrorSince("interface", gen) }})
	// expected_node: the declared node inventory (written by the deploy tooling)
	// plus each node's desired run-state (written by `node start`/`stop`) and
	// maintenance state (`node drain`/`undrain`). Feeds
	// dataplane_node's NotConnected fold-in below; the run-state is converged by
	// reconcile.NodeRun (wired after the desired-state load, into nodeRunCtrl).
	expectedNodeStore := stores.expectedNode
	// The Service wrapper adds retire, which revokes a node's certificate.
	expectedNodes := &expectednode.Service{
		Handlers: expectedNodeStore, Domain: demo.Domain, Logger: logger,
		RevokeCertificate: caObj.RevokeCertificate, CertificateNames: caObj.ListCommonNames,
		Connected: func(cn string) bool { _, ok := broker.Find(cn); return ok },
	}
	service.RegisterExpectedNode(mgr, gd, expectedNodes)
	// appStatusOf reads a node's observed lifecycle state (Running/Stopped/
	// Initialized/Error) from the stat cache — Unknown until it has reported.
	// Shared by the northbound app_status column and the node_run reconcile.
	appStatusOf := func(cn string) consts.AppStatus {
		if sb := statCache.Get(cn); sb != nil {
			for _, st := range sb.Stats {
				if st != nil && st.CdnAppRealtime != nil && st.CdnAppRealtime.Appstat != nil {
					return consts.AppStatus(*st.CdnAppRealtime.Appstat)
				}
			}
		}
		return consts.AppStatusUnknown
	}
	// nodeRunCtrl is assigned below (after the desired-state load); the handler
	// closures guard nil so registration order stays a non-issue — nothing calls
	// them until the server starts serving.
	var nodeRunCtrl *reconcile.NodeRunController
	var containerDeliveries *reconcile.ContainerDeliveries
	service.RegisterDataplaneNode(mgr, gd, &dataplanenode.Handlers{
		Broker: broker, Logger: logger,
		// surface each node's dataplane running state (Running/Stopped/…) from the stat
		// cache, so `node list/get` shows current state alongside start/stop.
		AppStatus: func(cn string) string { return appStatusOf(cn).String() },
		// Push failures, plus objects the agent took but could not run (it runs its
		// embedded ones). Shown only: node_run's start gate reads reconcileStatus,
		// so a refusal reported this way does not hold back a start.
		ReconcileErrors: func(cn string) []string {
			return reconcile.WithRefusedObjects(reconcileStatus.ErrorsForNode(cn), statCache.Get(cn))
		},
		ReconcilePending: func(cn, dpType string) []string {
			if dpType == "workload" && containerDeliveries.Pending(cn) {
				return []string{"container"}
			}
			return nil
		},
		// the build each node's agent reports on its stat stream (Stats.build), so
		// `node list/get` shows which commit every node really runs.
		Build: statCache.Build,
		ContainerRuntime: func(cn, connID string) []string {
			return workload.RuntimeVersions(statCache.ContainerRuntime(cn, connID))
		},
		// what a workload node has, and what the containers declared on it may use.
		AddCapacity: containerSvc.AddCapacity,
		// the certificate a node really holds, not the one the CA issued last.
		PresentedCert: caObj.PresentedCertificate,
		// start/stop as declarative sugar: write desired_run + generation bump,
		// then read back the inline node_run push outcome per node.
		SetDesiredRun:  expectedNodeStore.SetDesiredRun,
		ConfirmRunNode: func(cn string) error { return reconcileStatus.NodeError(reconcile.NodeRunResource, cn) },
		ForceRun: func(cn string) {
			if nodeRunCtrl != nil {
				nodeRunCtrl.ForceNext(cn)
			}
		},
		// Declared inventory: node list shows a declared-but-unconnected CN as a
		// NotConnected row instead of silently omitting it.
		ExpectedNodes: declaredNodes,
		DrainedAt: func(cn string) string {
			if n, err := expectedNodeStore.Get(ctx, &pbaccess.ResourceExpectedNodeActionGetArgsDTO{CommonName: cn}); err == nil {
				return n.DrainedAt
			}
			return ""
		},
		DrainRemaining: nodeDrains.Remaining,
		SetDrained:     expectedNodeStore.SetDrained,
	})
	// control_plane: the CP's own build (`cplane version`), to compare with the nodes'.
	// Its Backup is set below, once everything it backs up is there.
	cplaneSvc := &controlplane.Handlers{Logger: logger}
	service.RegisterControlPlane(mgr, gd, cplaneSvc)
	// cplane_store keeps content by digest with history; cplane_files, the store of
	// control planes before it, stays holding every file's current content so a
	// rollback to such a binary serves the same files, and what that binary changed
	// there is taken in on the next start here.
	// An upload is one RPC request, which the frame caps at MAX_BODY_LEN (rpc/wire/
	// frame.bgn); content above that, less the request's protobuf framing, can never
	// arrive, whatever this flag allows.
	if *cplaneFileMaxBytes > int64(rpcwire.MAX_BODY_LEN)-(1<<20) {
		logger.Warn("cplane-file-max-bytes is above what one RPC request can carry; larger uploads are refused by the RPC frame limit",
			"cplane_file_max_bytes", *cplaneFileMaxBytes, "rpc_max_body_bytes", rpcwire.MAX_BODY_LEN)
	}
	cplaneFiles, err := cplanefile.NewStore(filepath.Join(*dataDir, "cplane_store"), cplanefile.Options{
		MaxFileBytes:  *cplaneFileMaxBytes,
		MaxTotalBytes: *cplaneFileMaxTotalBytes,
		FlatDir:       filepath.Join(*dataDir, "cplane_files"),
		Logger:        logger,
	})
	if err != nil {
		return err
	}
	// connection: every live transport connection on the endpoint (churn/leak view),
	// CN-labeled via the broker — distinct from dataplane_node's one-per-node view.
	service.RegisterConnection(mgr, gd, &connection.Handlers{Endpoint: ep, Broker: broker})
	// alert: deterministic evaluator over broker / stat cache / reconcile status / CA cert
	// validity. Logs transitions (so they hit the log feed) and exposes the active set.
	alertEval := newAlertEvaluator(stores, cplaneFiles)
	alertEval.Broker, alertEval.Stat, alertEval.Reconcile, alertEval.CA, alertEval.Logger = broker, statCache, reconcileStatus, caObj, logger
	alertEval.UndeclaredNodes, alertEval.NeedsPodNetwork = expectedNodes.Undeclared, containerSvc.NeedsPodNetwork
	alertEval.DiskLowPct, alertEval.DiskLowBytes = *alertDiskPct, *alertDiskBytes
	alertEval.MemoryLowPct, alertEval.MemoryLowBytes = *alertMemoryPct, *alertMemoryBytes
	alertEval.CPUPressurePct, alertEval.MemoryPressurePct, alertEval.IOPressurePct = *alertCPUPressure, *alertMemoryPressure, *alertIOPressure
	alertEval.Clock, alertEval.ClockOffset = clocks.Get, *alertClockOffset
	safe.Go(logger, "alert-evaluator", func() { alertEval.Run(ctx, 30*time.Second) })
	service.RegisterAlert(mgr, gd, &alertsvc.Handlers{Eval: alertEval})
	service.RegisterCplaneFile(mgr, gd, &cplanefile.Handlers{Store: cplaneFiles, Logger: logger, InUse: func(name string) []string {
		var users []string
		for _, ref := range reconcile.DpObjectReferences(dpObjectStore.Desired(), name) {
			users = append(users, "dp_object "+ref)
		}
		return users
	}})
	service.RegisterDpFile(mgr, gd, &dpfile.Handlers{Broker: broker, CplaneFiles: cplaneFiles, Logger: logger, Owner: fileOwner})
	service.RegisterStats(mgr, gd, &stats.Handlers{Cache: statCache, Broker: broker, Logger: logger, SelfGatherer: cpMetrics})
	service.RegisterLogs(mgr, gd, &logs.Handlers{Broker: broker, Logger: logger, ResolveAgent: agents.Resolve, ListAgents: agents.List})
	service.RegisterMonitorChat(mgr, gd, &monitorchat.Handlers{Logger: logger, ResolveAgent: agents.Resolve, ListAgents: agents.List})
	// Stat collector: on each node connect, open the southbound StreamStats and
	// feed the latest batch into the cache that Stats.get/watch read.
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		safe.Go(logger, "stat-collector", func() {
			c := pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
			stream, err := c.StreamStats(ctx, &wkt.Empty{})
			if err != nil {
				logger.Error("stat collector: StreamStats", "node", p.CommonName(), "error", err)
				return
			}
			connID := p.Connection().ConnectionID().String()
			for {
				batch, err := stream.Recv(ctx)
				if err != nil {
					return
				}
				// Stamp the canonical CP-side transport connection id onto each
				// Stats' ConnectionStat (the dp only sets rtt; it can't know its
				// CP-side id). connection.conn_id then matches the connection
				// resource's connection_id for the same peer.
				for _, st := range batch.Stats {
					if st.Connection == nil {
						st.Connection = &pbstat.ConnectionStat{}
					}
					st.Connection.ConnId = connID
				}
				statCache.Set(p.CommonName(), batch)
			}
		})
	})
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		safe.Go(logger, "node-clock", func() {
			clocks.Follow(ctx, p.CommonName(), pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger)), p.Connection().Done())
		})
	})
	// Drop a disconnected node's cached stats — but only if no live peer with the
	// same CommonName remains (a reconnect supersedes the old peer and is already
	// repopulating the cache; deleting on the old peer's late disconnect would wipe
	// the live data).
	broker.OnDisconnect(func(dpType string, p *peer.Peer) {
		if _, live := broker.Find(p.CommonName()); !live {
			statCache.Delete(p.CommonName())
			reconcileStatus.ClearNode(p.CommonName()) // drop its now-stale reconcile status
		}
	})

	// Desired-state persistence: every declarative store is in-memory, so without this
	// a CP restart drops ALL desired state (blanking `* list`, breaking drift, leaving
	// the fleet un-reconciled until a human re-applies). Persist the combined snapshot
	// to ONE encrypted file — it carries write-only secrets (secret values, router
	// passwords, dns tokens), so it must not be plaintext. Load BEFORE the reconcile
	// loops so a restored VIP/router/etc. is pushed to nodes as they (re)connect.
	caSecret, err := loadOrCreateCASecret(*dataDir)
	if err != nil {
		return err
	}
	desiredKeys, err := loadDesiredKeys(*dataDir, caSecret)
	if err != nil {
		return err
	}
	desiredMgr := desiredstate.NewManager(filepath.Join(*dataDir, cpbackup.DesiredPath), desiredKeys, logger)
	stores.register(desiredMgr)
	if err := desiredMgr.Load(); err != nil {
		return err
	}
	if names := secretStore.WithoutConfigID(); len(names) > 0 {
		logger.Warn("more QUIC-LB secrets than config IDs: the oldest go to no node; delete the ones that are not needed", "secrets", names, "config_ids", secret.MaxConfigID+1)
	}
	if len(backupRecipients) > 0 {
		src := cpbackup.Source{CA: caObj, CASecret: caSecret, Desired: desiredMgr, Files: cplaneFiles}
		cplaneSvc.WriteBackup = func(w io.Writer) (int, error) {
			m, err := cpbackup.Write(w, src, backupRecipients)
			if err != nil {
				return 0, err
			}
			if len(m.DamagedBlobs) > 0 {
				logger.Error("cplane file versions lost on this disk are not in the backup; upload the files again", "digests", m.DamagedBlobs)
			}
			return len(m.DamagedBlobs), nil
		}
	}
	safe.Go(logger, "desired-state-persist", func() { desiredMgr.Run(ctx, 5*time.Second) })
	roleBindings.Flush = desiredMgr.Flush
	safe.Go(logger, "role-binding-expiry", func() { roleBindings.Run(ctx, 5*time.Second) })

	// M3 reconcile: push desired state to nodes on change and on connect.
	reconcile.Vip(ctx, vipStore, broker, reconcileStatus, logger)
	reconcile.Secret(ctx, secretStore, broker, reconcileStatus, logger)
	reconcile.Interface(ctx, ifaceStore, broker, reconcileStatus, logger)
	// Membership-driven peering, every binding in resource.yaml's peering: section
	// (popcache backends -> l4lb dest table; l4lb fronts -> popcache decap tunnels and
	// -> workload decap allowlist). Generated, so a new binding needs no edit here.
	reconcile.StartPeerings(ctx, statCache, broker, *dataDir, logger)

	// Drift detection: for each resource with an observed status, periodically diff
	// the nodes' actual reported set against desired and warn + gauge on undesired
	// items (kscale_resource_drift{resource,node}). The gauge is exposed on the CP's
	// own /metrics when --metrics-port is set (a foothold for CP-side scraping).
	reconcile.WatchDrift(ctx, "vip", vip.DriftLister{Store: vipStore}, vipObserver, driftGauge, logger, 10*time.Second)
	reconcile.WatchDrift(ctx, "interface", iface.DriftLister{Store: ifaceStore}, ifaceObserver, driftGauge, logger, 10*time.Second)
	// Reconcile desired wasm modules onto popcache nodes (replaces the old
	// imperative dataplane_node.register_wasm op).
	reconcile.WasmModule(ctx, wasmStore, broker, reconcileStatus, logger)
	// Reconcile desired popcache config onto popcache nodes (replaces the old
	// imperative dataplane_node.configure_popcache op).
	reconcile.PopcacheConfig(ctx, popcacheConfigStore, broker, reconcileStatus, logger)
	// Push every popcache node the full set of edge sites
	// (PopcacheControlService.SetSites), and again on the tick, on which the
	// nodes re-read the certificate files.
	reconcile.EdgeSites(ctx, edgeSiteStore, broker, reconcileStatus, logger, 30*time.Second)
	// Deliver the managed public certificates to the popcache nodes, and renew them.
	reconcile.EdgeCertificates(ctx, edgeCertRenewer, broker, reconcileStatus, logger, 30*time.Second, fileCheckInterval)
	edgeCertRenewer.Flush = desiredMgr.Flush
	edgeCertRenewer.Changes = automaticLog
	safe.Go(logger, "edge-certificate-renewal", func() { edgeCertRenewer.Run(ctx, time.Minute) })
	// Reconcile each router node's desired connection config (hostname/login) onto
	// that node (replaces ksdk's GenericControl set-router-* ops).
	reconcile.RouterConfig(ctx, routerConfigStore, broker, reconcileStatus, logger)
	// Reconcile the DNS upstream-provider config onto dns nodes, and each l4lb node's
	// MTU (replace ksdk's GenericControl set-dns-* and update-mtu ops).
	reconcile.DnsConfig(ctx, dnsConfigStore, broker, reconcileStatus, logger)
	reconcile.Mtu(ctx, mtuStore, broker, reconcileStatus, logger)
	// Reconcile desired node files: ship each declared cplane_file to its node as save_as,
	// unless the node holds that content already
	// (the declarative counterpart of the imperative dp-file send).
	reconcile.NodeFile(ctx, nodeFileStore, edgeCertStore, broker, cplaneFiles, reconcileStatus, logger,
		reconcile.NodeFileTimes{Check: fileCheckInterval, Retry: 30 * time.Second, Answer: time.Minute})
	// Reconcile desired containers onto workload nodes via WorkloadService.ApplyContainers
	// (each node gets its full matching set; the agent converges it to containerd over CRI).
	containerDeliveries = reconcile.Container(ctx, containerStore, workloadSecretStore, broker, reconcileStatus, logger,
		&reconcile.ContainerIdentities{CA: caObj, Root: root, Domain: demo.Domain, Desired: containerStore.Desired, Changes: automaticLog, Logger: logger})
	// Reconcile desired router ACLs (open_port, with the net_services' ports merged in)
	// onto router nodes via RouterService.DesireOpenPort — hand-written
	// (reconcile/open_port.go) to parse the "proto:port" strings into PortInfo. This is
	// what makes open-port actually converge the device instead of being a disconnected
	// desired-state store. After Container, whose change callback then runs first: a
	// container change that also changes an ACL reaches the nodes without waiting for the
	// routers.
	reconcile.OpenPort(ctx, aclSource, aclSource.Unplaced, broker, reconcileStatus, l4RouteStartupGrace, logger)
	// Reconcile which eBPF objects each l4lb node loads (DataplaneService.SetBalancerObject).
	reconcile.L4LbObject(ctx, l4lbObjectStore, broker, reconcileStatus, logger)
	// Push every l4lb its full port-route set (DataplaneService.SetPortRoutes): the
	// l4_routes plus a route per port of each net_service with a connected connector.
	// A pool member whose container for the port is not up is left out: portReadiness
	// asks the workload nodes that run such containers for their state.
	portReadiness.Run(ctx, routeSource)
	l4RouteGate := reconcile.L4Route(ctx, routeSource, statCache, portReadiness, broker, reconcileStatus, l4RouteStartupGrace, logger)
	// Push every l4lb its full set of live source blocks (DataplaneService.SetSourceBlocks)
	// plus the popcache nodes' verdicts, and delete expired declarations.
	reconcile.SourceBlocks(ctx, sourceBlockStore, sourceVerdicts, sourceBlockGuard, broker, reconcileStatus, automaticLog, logger, nil, 5*time.Second)
	reconcile.SourceVerdicts(ctx, sourceVerdicts, sourceBlockStore, broker, logger, nil, 5*time.Second)
	// Push every l4lb its port filter (DataplaneService.SetPortFilter, B7): for each
	// VIP with port_filter on, the TCP/UDP ports the router ACL declarations
	// (open_port + net_service, the same aclSource the open_port loop pushes) open.
	reconcile.PortFilter(ctx, vipStore, aclSource, broker, reconcileStatus, logger, 5*time.Second)
	// Push every l4lb its BGP session (or none) and the desired VIP set
	// (DataplaneService.SetBgpSpeaker).
	reconcile.BgpSpeakers(ctx, bgpSpeakerStore, vipStore, nodeDrains, broker, reconcileStatus, l4RouteStartupGrace, logger, 10*time.Second)
	// Push every dns node the desired VIPs and those to withdraw, deleted or served by
	// no l4lb (DnsControlService.SetVips), from which it keeps the domain's A records.
	reconcile.DnsVips(ctx, vipStore, vipHealth, broker, reconcileStatus, logger, 30*time.Second)
	reconcile.WorkloadNetdpObject(ctx, netdpObjectStore, broker, reconcileStatus, logger)
	// Push every workload node its pod subnet, or "" with none declared
	// (WorkloadService.SetPodSubnet).
	reconcile.PodSubnet(ctx, podSubnetStore, broker, reconcileStatus, logger)
	// Tell every workload node the containers of other nodes that peer_ports
	// connect with its own (WorkloadService.SetRemoteEndpoints), from the pod IPs
	// the nodes report. Held after a start as the port routes are: the nodes keep
	// the sets they have until the others have reconnected.
	reconcile.PeerEndpoints(ctx, containerStore, podSubnetStore, statCache, broker, reconcileStatus, l4RouteStartupGrace, logger)
	// Reconcile dp_object: each node's full set of slot load units, with the contents
	// the node does not hold (DataplaneService.SyncObjectsByDigest).
	reconcile.DpObject(ctx, dpObjectStore, dpObjectTrials, broker, cplaneFiles, reconcileStatus, logger)
	// node_run: converge each declared node's desired run-state (`node start`/`stop`
	// intent) — start survives agent/CP restarts, failures back off then hold.
	// Registered LAST so its OnConnect fires after every config plane has pushed:
	// a reconnected node gets its declarative config staged before any start (the
	// Unknown-status guard delays the start to the first stat report anyway, and
	// the reconcile-errors gate holds it if any of those pushes failed).
	nodeRunCtrl = reconcile.NodeRun(ctx, expectedNodeStore, broker, appStatusOf, l4RouteGate.StartBlocked, reconcileStatus, logger, 5*time.Second)

	// Synchronous apply feedback: a store's notify() runs the reconcile push inline, so
	// the apply handler can read back this resource's current per-node push status and
	// return any error — surfacing a failed push at `<resource> apply` instead of a
	// silent OK (the reconcile loop still retries on reconnect / future change).
	wasmStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("wasm_module", gen) }
	popcacheConfigStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("popcache_config", gen) }
	edgeSiteStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince(reconcile.EdgeSiteResource, gen) }
	edgeCertStore.ConfirmPush = func(gen uint64) error {
		return reconcileStatus.ResourceErrorSince(reconcile.EdgeCertificateResource, gen)
	}
	routerConfigStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("router_config", gen) }
	dnsConfigStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("dns_config", gen) }
	mtuStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("mtu", gen) }
	openPortStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("open_port", gen) }
	// A net_service or connector apply re-pushes the router ACL and the l4lb routes,
	// stamped with the newest generation of the stores merged (aclSource /
	// routeSource), so it confirms against both.
	confirmDerived := func(gen uint64) error {
		return errors.Join(reconcileStatus.ResourceErrorSince("open_port", gen), reconcileStatus.ResourceErrorSince("l4_route", gen))
	}
	netServiceStore.ConfirmPush = confirmDerived
	connectorStore.ConfirmPush = confirmDerived
	nodeFileStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("node_file", gen) }
	// A container that is a net_service's backend can open or close router ports; the
	// apply reports when that push failed (the loop retries it). Any other
	// container change pushes no ACL, and no open_port result has its generation.
	containerStore.ConfirmPush = func(gen uint64) error {
		return errors.Join(reconcileStatus.ResourceErrorSince("container", gen), reconcileStatus.ResourceErrorSince("open_port", gen))
	}
	// apply's pushed_to / pending_on: the declared and connected workload nodes the
	// change targets.
	containerSvc.Nodes = knownNodes
	containerSvc.Reached = containerDeliveries.Split
	containerStore.Delivery = containerSvc.Delivery
	// A secret apply re-pushes the container reconcile, whose pushes carry the larger of
	// the container and secret generations, so it confirms like a container apply.
	workloadSecretStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("container", gen) }
	workloadSecretStore.InUse = func(name string) []string { return reconcile.ContainersUsingSecret(containerStore.Desired(), name) }
	l4lbObjectStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("l4lb_object", gen) }
	l4RouteStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("l4_route", gen) }
	sourceBlockStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("source_block", gen) }
	bgpSpeakerStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("bgp_speaker", gen) }
	netdpObjectStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("workload_netdp_object", gen) }
	podSubnetStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("pod_subnet", gen) }
	dpObjectStore.ConfirmPush = func(gen uint64) error { return reconcileStatus.ResourceErrorSince("dp_object", gen) }

	srv := peer.NewServer(ep, demo.PingInterval, access.NewContextCollector())
	srv.SetAdmissionLimits(peer.AdmissionLimits{Total: *maxUnauth, PerSource: *maxUnauthPerSource}, peerLogger)
	cpMetrics.MustRegister(newAdmissionCollector(srv.AdmissionStats))
	// Dataplane peers (app = a dp type) are registered in the broker for the
	// reconcile loop to drive; admin peers fall through to the normal serving.
	srv.SetOnPeer(func(p *peer.Peer, user access.UserContext) bool {
		if user == nil {
			return false
		}
		app, ok := user.GetAttribute("application")
		if !ok {
			return false
		}
		s, _ := app.Value().(string)
		// Dataplane peers (app = a reconcile dp_type) are registered in the broker for
		// the reconcile loop to drive. The dp_type set is generated from resource.yaml's
		// reconcile.dp_type declarations (predefined.IsDataplaneType) — a new dp_type is
		// recognized automatically without editing this switch.
		if predefined.IsDataplaneType(s) {
			broker.Add(s, p)
			peerLogger.Info("dataplane node joined", "dp_type", s, "common_name", p.CommonName())
			return true
		}
		if s == "monitor" {
			// A client agent (nodewatch) that serves its own logs over the peer — tracked
			// separately from the dataplane broker (so reconcile never targets it) so the
			// control plane can relay `logs stream monitor`. Served as a normal client.
			// Registration is per-connection: the agent's cert renewals ride the same CN,
			// so cleanup removes exactly this connection, never the CN wholesale.
			cn := p.CommonName()
			agents.Add(cn, p)
			safe.Go(logger, "agent-cleanup", func() { <-p.Connection().Done(); agents.Remove(cn, p) })
			peerLogger.Info("monitor agent joined", "common_name", cn)
		}
		return false
	})
	// Every accepted connection runs the CA handshake first. A bootstrap request
	// gets a cert issued (don't serve RPC over it); an authenticated request is
	// resolved to a leaf authority + roles=[app, bound roles] UserContext for the ABAC gate.
	srv.SetAuthenticate(func(ctx context.Context, conn objproto.Connection) (access.UserContext, bool, error) {
		res, err := caObj.CAHandshake(ctx, peerLogger, conn, "server", ca.EqualAppName, func(cn string) error { return nil })
		if err != nil {
			return nil, false, err
		}
		if res.OneShot() {
			return nil, false, nil
		}
		authority, err := commonNameToAuthority(res.CommonName, root)
		if err != nil {
			return nil, false, err
		}
		// Every kind of connection (dataplane, monitor agent, admin) is tracked alike: what
		// it may do rests on the certificate it was admitted with. Closing the objproto
		// connection ends the peer built on it (its AutoReceive fails and cancels the peer's
		// context); the trsf close before it tells the client why, so it reconnects at once
		// instead of after its liveness timeout.
		closeConn := func(reason string) {
			_ = trsf.SendCloseBody(conn, wire.CloseStatus_Failed, []byte(reason))
			conn.Close()
		}
		release := sessionGuard.Track(res.Certificate, closeConn)
		// The roles the certificate's app and the role_bindings give; the connection is
		// closed when it made requests with one that ended.
		session := roleBindings.Track(res.CommonName, res.App, closeConn)
		safe.Go(logger, "session-guard-release", func() { <-conn.Done(); release(); session.Release() })
		select {
		case <-conn.Done():
			return nil, false, fmt.Errorf("connection of %s closed: certificate no longer valid", res.CommonName)
		default:
		}
		return newUserContext(authority, res.App, session.Roles, time.Now()), true, nil
	})
	srv.SetOnStream(func(ctx context.Context, logger *slog.Logger, stream trsf.BidirectionalStream) {
		if p := peer.GetPeer(ctx); p != nil {
			// Every line about this stream names its caller: a request HandleService
			// refuses (over the frame limit, past the read deadline) is logged with it.
			logger = logger.With("common_name", p.CommonName())
			// Debug, not Info: this fires on EVERY rpc stream (every katui/cli poll), so at
			// Info it floods the log feed with routine "rpc stream from …" noise.
			logger.Debug("rpc stream from authenticated caller")
		}
		magic, err := rpc.DecodeMagic(ctx, stream)
		if err != nil {
			return
		}
		switch magic {
		case rpc.StreamMagicRPCS:
			mgr.HandleService(ctx, logger, stream)
		case consts.StreamMagicEXEC:
			// Remote shell: ABAC-gate + relay to the target dp (or run on the CP).
			handleExecStream(ctx, logger, gd, broker, stream)
		default:
			stream.CloseBoth()
		}
	})

	if b := buildinfo.Read(); b.Revision != "" {
		logger.Info("control plane build", "revision", b.Revision, "revision_time", b.Time, "modified", b.Modified)
	} else {
		logger.Warn("control plane build: no VCS stamp in the binary (revision unknown)")
	}
	fmt.Fprintf(os.Stderr, "serving on udp :%d\n", *port)
	return srv.Serve(ctx, peerLogger)
}
