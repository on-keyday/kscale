// Package alert is the control plane's deterministic alert evaluator. On a timer it
// re-derives the set of active alerts purely from state the CP already holds — broker
// membership, the stat cache, the reconcile status, the measured clocks of the nodes, and
// the CA's cert validity — so there
// is no LLM and no extra reporting path. New alerts are logged (WARN/critical→ERROR) so they
// flow into the live log feed, and the current set is exposed via the `alert` resource.
//
// This exists because the failures that bite hardest are the SILENT ones (a cert renewal
// that quietly stalled until every node's cert expired — see notes/bugs/bug_2026_06_30_*). An
// alert turns "only in the logs" into "surfaced".
package alert

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/nodeclock"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/service/edgecertificate"
	"github.com/on-keyday/kscale/service/stats"
)

const (
	KindCertExpiring = "cert_expiring"
	// A node goes on with its previous certificate although renewed ones were issued to it.
	KindCertNotAdopted = "cert_not_adopted"
	KindReconcileError = "reconcile_error"
	KindAppError       = "app_error"
	// Work on the host waits for its CPUs, memory or I/O.
	KindResourceHigh = "resource_high"
	// A connected node's stats no longer arrive: its CPU, memory and disk are not judged.
	KindStatsStale = "stats_stale"
	// The host's root filesystem, or its memory, has little left.
	KindDiskLow   = "disk_low"
	KindMemoryLow = "memory_low"
	// A managed public certificate (edge_certificate) that runs out, or that cannot
	// be renewed. Node names the certificate: "edge_certificate/<name>".
	KindEdgeCertExpiring = "edge_cert_expiring"
	KindEdgeCertRenewal  = "edge_cert_renewal"
	// A popcache node has the managed certificates but its TLS reload failed: it may
	// go on serving an old one.
	KindEdgeCertNotLoaded = "edge_cert_not_loaded"
	// A node that is not in the declared inventory holds a certificate, connected or
	// not: it was taken out and not retired, or nobody declared it.
	KindUndeclaredNode = "undeclared_node"
	// A node's clock is away from the control plane's.
	KindClockOffset = "clock_offset"
	// Nothing keeps the clock of a node's host right: no time daemon runs, or it reaches
	// no time server. The clock may still be near the control plane's.
	KindClockUnsynced = "clock_unsynced"

	// The container runtime of a workload node does not answer or says it is not ready: no
	// container can be created there.
	KindContainerRuntime = "container_runtime"
	// Files of deleted volumes that the agent of a workload node could not remove take disk there.
	KindVolumeFilesLeft = "volume_files_left"

	// Nodes run different contents of one eBPF object, and none is declared (an embedded
	// object, for one). Node names the object: "<slot>/<role>=<file>".
	KindObjectMismatch = "object_mismatch"
	// A node runs another content of an eBPF object than is declared for it.
	KindObjectOutdated = "object_outdated"
	// Nobody confirmed a dp_object's trial on a node in time: the node went back to what it
	// ran before, or tries to.
	KindObjectReverted = "object_reverted"

	// A net node's kernel lacks what it takes the packets of a declared VIP with, although
	// the VIP was pushed to it: what the l4lbs send there for that VIP is lost.
	KindVipNotTaken = "vip_not_taken"

	SevWarning  = "warning"
	SevCritical = "critical"
)

// certNotAdoptedAfter is how many renewed certificates in a row must not have come into
// use before it is an alert. A single one happens to a healthy node (a lost response, a
// reconnect while the renewal runs), and its next renewal makes it good.
const certNotAdoptedAfter = 2

// The defaults of the Evaluator's Disk* and Memory* thresholds. By the percentage alone a
// large disk or memory would alert with plenty left; the bytes bound that.
const (
	DefaultDiskLowPct     = 10
	DefaultDiskLowBytes   = 20 << 30
	DefaultMemoryLowPct   = 10
	DefaultMemoryLowBytes = 4 << 30
)

// DefaultClockOffset is a fifth of what a node may be behind before it refuses its renewed
// certificates (ca.CertBackdate). Synchronized clocks are milliseconds apart.
const DefaultClockOffset = ca.CertBackdate / 5

// clearRatio is how far on the good side of its threshold a value must be before a disk_low,
// memory_low, clock_offset or (by pressure) resource_high alert ends, so that one at the threshold does
// not come and go. A disk_low or memory_low uses the same width at its critical line, so its
// severity does not come and go either. The load that goes with the "io full" pressure has the
// same width: one that wobbles over its line ends the alert and starts it again, and an alert
// whose start time keeps moving never stays long enough for anything that waits for it.
const clearRatio = 1.25

// The defaults of the Evaluator's *PressurePct thresholds: percentages of the last minute.
const (
	DefaultCPUPressurePct    = 60
	DefaultMemoryPressurePct = 10
	DefaultIOPressurePct     = 50
)

// statMaxAge is how old a node's stats may be to be judged. Agents report every 2s.
const statMaxAge = 30 * time.Second

// networkCondition starts what an agent reports of a CNI plugin that is not ready
// (workload.RuntimeInfo).
const networkCondition = "NetworkReady: "

// Alert is one active condition. Since is when it was first observed.
type Alert struct {
	Kind     string
	Severity string
	Node     string
	Message  string
	Since    time.Time
}

func key(kind, node string) string { return kind + "\x00" + node }

// reconcileKey: each resource that fails on a node is an alert of its own, so that a
// second one is not hidden behind the first.
func reconcileKey(node, resource string) string {
	return key(KindReconcileError, node) + "\x00" + resource
}

// Evaluator periodically derives and tracks the active alert set.
type Evaluator struct {
	Broker    *dpbroker.Broker
	Stat      *stats.Cache
	Reconcile *reconcile.Status
	CA        *ca.CA
	Logger    *slog.Logger
	// EdgeCertificates returns the state of the managed public certificates (nil: none).
	EdgeCertificates func() []edgecertificate.Status
	// UndeclaredNodes returns the nodes that hold a certificate without being in the
	// declared inventory (nil: not checked).
	UndeclaredNodes func() ([]string, error)
	// DeclaredObjects returns the declared digest of each eBPF object of a node
	// (reconcile.ObjectDeclarations.For; nil: none is declared).
	DeclaredObjects func(dpType, commonName string) map[string]string
	// DeclaredVIPs returns the declared VIPs (nil: not checked).
	DeclaredVIPs func() []string
	// Clock returns the latest measurement of a node's clock (nil: not checked).
	Clock func(commonName string) (nodeclock.Reading, bool)

	// NeedsPodNetwork reports whether a declared container needs the CNI plugin of a node
	// (nil: assumed). Without one, that the plugin is not ready is no alert.
	NeedsPodNetwork func(commonName string) bool

	// Thresholds (zero -> a sensible default in Run).
	CertExpiryWarn time.Duration // alert when a connected node's cert expires within this
	// Alert when the host's tasks waited for more than this percentage of the last minute:
	// some of them for a CPU, all of them for memory or I/O (PSI). Negative: never.
	CPUPressurePct    float64
	MemoryPressurePct float64
	IOPressurePct     float64 // and load1 / cores exceeds LoadPerCore
	// Without pressure, only for a node that does not report it for the CPU (a kernel
	// without PSI, an older agent).
	CPUHighPct  float64 // alert when mean CPU% exceeds this
	LoadPerCore float64 // alert when load1 / cores exceeds this
	// Alert when less than both the percentage of the total and the bytes are available;
	// critical at half of that. Both lines are wider once the alert fires (clearRatio).
	DiskLowPct     float64
	DiskLowBytes   uint64
	MemoryLowPct   float64
	MemoryLowBytes uint64
	// Alert when a node's clock is certainly further than this from the control plane's;
	// critical once it is so far behind that the node refuses its renewed certificates.
	// Negative: never.
	ClockOffset time.Duration

	mu     sync.Mutex
	active map[string]Alert
	hosts  map[string]hostState // by node; only evaluate uses it
}

// hostState is what one evaluation of a node's host leaves for the next.
type hostState struct {
	cpu  float64         // CPU usage, smoothed
	high map[string]bool // the pressures ("cpu some") that were over their threshold
}

// Run evaluates every `every` until ctx ends, logging alert transitions. Defaults are
// filled in for any unset threshold.
func (e *Evaluator) Run(ctx context.Context, every time.Duration) {
	e.setDefaults()
	if every <= 0 {
		every = 30 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		e.tick(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (e *Evaluator) setDefaults() {
	if e.CertExpiryWarn == 0 {
		e.CertExpiryWarn = 8 * time.Hour
	}
	if e.CPUPressurePct == 0 {
		e.CPUPressurePct = DefaultCPUPressurePct
	}
	if e.MemoryPressurePct == 0 {
		e.MemoryPressurePct = DefaultMemoryPressurePct
	}
	if e.IOPressurePct == 0 {
		e.IOPressurePct = DefaultIOPressurePct
	}
	if e.CPUHighPct == 0 {
		e.CPUHighPct = 90
	}
	if e.LoadPerCore == 0 {
		e.LoadPerCore = 2
	}
	if e.DiskLowPct == 0 {
		e.DiskLowPct = DefaultDiskLowPct
	}
	if e.DiskLowBytes == 0 {
		e.DiskLowBytes = DefaultDiskLowBytes
	}
	if e.MemoryLowPct == 0 {
		e.MemoryLowPct = DefaultMemoryLowPct
	}
	if e.MemoryLowBytes == 0 {
		e.MemoryLowBytes = DefaultMemoryLowBytes
	}
	if e.ClockOffset == 0 {
		e.ClockOffset = DefaultClockOffset
	}
}

func (e *Evaluator) tick(now time.Time) {
	next := e.evaluate(now)
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, a := range next {
		if old, ok := e.active[k]; ok {
			a.Since = old.Since // keep first-seen time
			next[k] = a
			if a.Severity == old.Severity || a.Severity != SevCritical {
				continue
			}
		}
		// newly firing, or critical now — surface it.
		msg := "alert"
		args := []any{"kind", a.Kind, "node", a.Node, "detail", a.Message}
		if a.Severity == SevCritical {
			e.Logger.Error(msg, args...)
		} else {
			e.Logger.Warn(msg, args...)
		}
	}
	for k, old := range e.active {
		if _, ok := next[k]; !ok {
			e.Logger.Info("alert resolved", "kind", old.Kind, "node", old.Node)
		}
	}
	e.active = next
}

// evaluate runs all rules over the current CP state and returns the firing alerts.
func (e *Evaluator) evaluate(now time.Time) map[string]Alert {
	out := map[string]Alert{}
	add := func(kind, sev, node, msg string) {
		out[key(kind, node)] = Alert{Kind: kind, Severity: sev, Node: node, Message: msg, Since: now}
	}

	// Expiry of the cert the CA issued last, per CN.
	expiry := map[string]time.Time{}
	if e.CA != nil {
		for _, c := range e.CA.ListCertificates() {
			if c.ExpiresAt.After(expiry[c.CommonName]) {
				expiry[c.CommonName] = c.ExpiresAt
			}
		}
	}

	if e.EdgeCertificates != nil {
		for _, st := range e.EdgeCertificates() {
			for _, p := range st.Problems(now) {
				kind, sev := KindEdgeCertRenewal, SevWarning
				if p.Expiring {
					kind = KindEdgeCertExpiring
				}
				if p.Critical {
					sev = SevCritical
				}
				add(kind, sev, "edge_certificate/"+st.Name, p.Message)
			}
		}
	}

	if e.UndeclaredNodes != nil {
		names, err := e.UndeclaredNodes()
		if err != nil { // the storage is being migrated: the next pass sees it
			e.Logger.Warn("could not check for undeclared nodes", "error", err)
		}
		for _, cn := range names {
			add(KindUndeclaredNode, SevWarning, cn, "holds a certificate but is not declared: declare it (expected-node apply), or if it is out of service revoke the certificate (expected-node retire)")
		}
	}

	e.judgeObjects(now, add)

	diskUse := e.diskUse(now)
	last := e.hosts
	e.hosts = map[string]hostState{}
	for _, n := range e.Broker.Nodes() {
		cn := n.CommonName

		// 1. cert expiring soon (also catches a stalled renewal: if renewal worked the
		// cert would always be ~a full TTL out, never inside the warn window).
		// A node known to go on with an older certificate than the one the CA issued last
		// (it cannot save the renewed ones) is judged by the one it holds. Without such
		// evidence the issued one counts: a renewal presents the certificate it replaces,
		// so until the next one the presented certificate is the old one for a healthy
		// node too.
		ea, ok := expiry[cn]
		if e.CA != nil {
			if p, _ := e.CA.PresentedCertificate(cn); p.Unadopted > 0 {
				ea, ok = p.NotAfter, true
				if p.Unadopted >= certNotAdoptedAfter {
					add(KindCertNotAdopted, SevWarning, cn, p.NotAdopted())
				}
			}
		}
		if ok {
			if left := ea.Sub(now); left < e.CertExpiryWarn {
				sev := SevWarning
				if left < e.CertExpiryWarn/3 {
					sev = SevCritical
				}
				add(KindCertExpiring, sev, cn, fmt.Sprintf("cert expires in %s — renewal may be stalled", left.Round(time.Minute)))
			}
		}

		// 2. reconcile push failing for this node, or objects its agent could not run.
		for _, msg := range reconcile.WithRefusedObjects(e.Reconcile.ErrorsForNode(cn), e.Stat.Get(cn)) {
			resource, _, _ := strings.Cut(msg, ": ")
			k := reconcileKey(cn, resource)
			if prev, ok := out[k]; ok { // several objects refused
				msg = prev.Message + "; " + strings.TrimPrefix(msg, resource+": ")
			}
			out[k] = Alert{Kind: KindReconcileError, Severity: SevWarning, Node: cn, Message: msg, Since: now}
		}

		if why := e.Reconcile.WithheldOn(reconcile.EdgeCertificateResource, cn)[reconcile.EdgeCertificateReload]; why != "" {
			add(KindEdgeCertNotLoaded, SevWarning, cn, "renewed certificates delivered, but the TLS reload failed: "+why)
		}

		if e.Clock != nil {
			if r, ok := e.Clock(cn); ok {
				for kind, a := range e.judgeClock(cn, r, now) {
					add(kind, a.Severity, cn, a.Message)
				}
			}
		}

		// 3 & 4: app state + host resource, from the stat cache.
		sb, spec := e.Stat.Get(cn), e.Stat.HostSpec(cn)
		// low judges what is left of a total. No total: not reported, not judged.
		low := func(kind, what, more string, avail, total uint64, pct float64, bytes uint64) {
			if total == 0 {
				return
			}
			line := min(float64(total)*pct/100, float64(bytes))
			limit, critical := line, line/2
			if a, firing := e.active[key(kind, cn)]; firing {
				limit *= clearRatio
				// The line between warning and critical has the same width: without it a value
				// near that line is critical again on every dip, and every one of those is an
				// ERROR line.
				if a.Severity == SevCritical {
					critical *= clearRatio
				}
			}
			if float64(avail) >= limit {
				return
			}
			sev := SevWarning
			if float64(avail) < critical {
				sev = SevCritical
			}
			add(kind, sev, cn, fmt.Sprintf("%s: %.1f GiB of %.1f GiB available (%.1f%%)%s", what,
				float64(avail)/(1<<30), float64(total)/(1<<30), 100*float64(avail)/float64(total), more))
		}
		// Readings that are old or missing say nothing about now: they neither start nor end
		// an alert.
		keep := func(kind string) {
			if a, firing := e.active[key(kind, cn)]; firing {
				out[key(kind, cn)] = a
			}
			if h, ok := last[cn]; ok {
				e.hosts[cn] = h
			}
		}
		received := e.Stat.ReceivedAt(cn)
		fresh := now.Sub(received) <= statMaxAge
		if !fresh {
			for _, kind := range []string{KindResourceHigh, KindDiskLow, KindMemoryLow, KindContainerRuntime, KindVolumeFilesLeft, KindVipNotTaken, KindObjectReverted} {
				keep(kind)
			}
			if !received.IsZero() { // zero: it connected just now
				add(KindStatsStale, SevWarning, cn, fmt.Sprintf("connected, but its last stats came at %s: its CPU, memory and disk are not judged", received.UTC().Format(time.RFC3339)))
			}
		}
		if n.DpType == "net" && fresh {
			if why, judged := e.vipNotTaken(cn, sb, received); !judged {
				keep(KindVipNotTaken)
			} else if why != "" {
				add(KindVipNotTaken, SevWarning, cn, why)
			}
		}
		if reverted := reconcile.RevertedTrials(sb); fresh && len(reverted) > 0 {
			add(KindObjectReverted, SevWarning, cn, "dp_object not confirmed in time: "+strings.Join(reverted, "; ")+" (dp-object diff)")
		}
		for _, st := range sb.Stats {
			if st == nil {
				continue
			}
			if st.CdnAppRealtime != nil && st.CdnAppRealtime.Appstat != nil &&
				*st.CdnAppRealtime.Appstat == uint32(consts.AppStatusError) {
				add(KindAppError, SevCritical, cn, "dataplane app is in Error state")
			}
			if st.ContainerRuntime != nil && fresh {
				if why := e.runtimeNotReady(cn, st.ContainerRuntime); why != "" {
					add(KindContainerRuntime, SevWarning, cn, why)
				}
			}
			if v := st.DeletedVolumes; v != nil && v.LeftoverCount > 0 && fresh {
				add(KindVolumeFilesLeft, SevWarning, cn, fmt.Sprintf("files of %d deleted volume(s) are left, %.1f GiB or more: %s (container volumes says why)",
					v.LeftoverCount, float64(v.LeftoverBytes)/(1<<30), v.LeftoverExample))
			}
			if st.HostRealtime != nil && fresh {
				// A total that is not known, or a usage of 0, is a reading the agent did not
				// take (an older agent, a failed read). It says nothing about now: it neither
				// starts an alert nor ends one that is firing, which is what a batch that did
				// not come at all does (the `keep` for stale stats above). Only a reading that
				// is back, and good, ends it. One unreadable reading does not stop the other
				// from being judged.
				if hr := st.HostRealtime; spec != nil && spec.DiskTotal > 0 && hr.DiskUsage > 0 {
					low(KindDiskLow, "disk /", diskUse[machineOf(cn)], hr.DiskAvailable, spec.DiskTotal, e.DiskLowPct, e.DiskLowBytes)
				} else {
					keep(KindDiskLow)
				}
				// memory_usage is the total less what is available (MemAvailable): the page
				// cache is not in it. A usage over the total is a reading that does not make
				// sense, so it is as unread as none.
				if hr := st.HostRealtime; spec != nil && spec.MemoryTotal > 0 && hr.MemoryUsage > 0 && hr.MemoryUsage <= spec.MemoryTotal {
					low(KindMemoryLow, "memory", "", spec.MemoryTotal-hr.MemoryUsage, spec.MemoryTotal, e.MemoryLowPct, e.MemoryLowBytes)
				} else {
					keep(KindMemoryLow)
				}
				if hr := st.HostRealtime; len(hr.CpuUsages) == 0 && len(hr.Pressure) == 0 {
					keep(KindResourceHigh) // the agent could not read them
				} else {
					var why string
					if why, e.hosts[cn] = e.resourceHigh(hr, last[cn]); why != "" {
						add(KindResourceHigh, SevWarning, cn, why)
					}
				}
			}
		}
	}
	return out
}

// judgeObjects adds the alerts about the contents of the eBPF objects that the nodes run:
// an object with a declared content is compared with that, any other with the same one on
// the other nodes. What a node last said before its stats stopped coming does not start an
// alert, but goes on with one for as long as it still gives a reason for it.
func (e *Evaluator) judgeObjects(now time.Time, add func(kind, sev, node, msg string)) {
	undeclared := map[string][]reconcile.LoadedObject{} // on every node
	fresh := map[string][]reconcile.LoadedObject{}      // on those with fresh stats
	firing := func(kind, node string) bool { return e.active[key(kind, node)].Kind != "" }
	for _, n := range e.Broker.Nodes() {
		cn := n.CommonName
		batch := e.Stat.Get(cn)
		objects := reconcile.LoadedObjects(batch)
		if len(objects) == 0 {
			continue
		}
		isFresh := now.Sub(e.Stat.ReceivedAt(cn)) <= statMaxAge
		errs := reconcile.WithRefusedObjects(e.Reconcile.ErrorsForNode(cn), batch)
		var declared map[string]string
		if e.DeclaredObjects != nil {
			declared = e.DeclaredObjects(n.DpType, cn)
		}
		var outdated []string
		for _, o := range objects {
			// It was refused, or what is to run cannot be told: a reconcile_error, which
			// says why.
			if slices.ContainsFunc(o.Selectors(), func(r string) bool { return reconcile.HasErrorOf(errs, r) }) {
				continue
			}
			digest, ok := declared[o.Name()]
			if !ok {
				undeclared[cn] = append(undeclared[cn], o)
				if isFresh {
					fresh[cn] = append(fresh[cn], o)
				}
				continue
			}
			// "" and a file that did not get there are a reconcile_error too.
			if digest == "" || e.Reconcile.ItemFailed("node_file", cn, o.File) {
				continue
			}
			if msg := o.Outdated(digest); msg != "" {
				outdated = append(outdated, msg)
			}
		}
		if len(outdated) > 0 && (isFresh || firing(KindObjectOutdated, cn)) {
			slices.Sort(outdated)
			add(KindObjectOutdated, SevWarning, cn, strings.Join(outdated, "; "))
		}
	}
	started := reconcile.ObjectMismatches(fresh)
	for object, msg := range reconcile.ObjectMismatches(undeclared) {
		if started[object] != "" || firing(KindObjectMismatch, object) {
			add(KindObjectMismatch, SevWarning, object, msg)
		}
	}
}

// machineOf is the part of a common name that the agents of one machine share: nodewatch
// takes their alerts about it as one by the same rule.
func machineOf(cn string) string {
	host, _, _ := strings.Cut(cn, ".")
	return host
}

// diskUse is what uses the most disk on each machine, as the end of the message of its
// disk_low. Only the workload agent knows it, but each agent of the machine reports the
// disk, and any of them may be the one that nodewatch tells of.
func (e *Evaluator) diskUse(now time.Time) map[string]string {
	out := map[string]string{}
	for _, n := range e.Broker.Nodes() {
		if now.Sub(e.Stat.ReceivedAt(n.CommonName)) > statMaxAge {
			continue
		}
		for _, st := range e.Stat.Get(n.CommonName).Stats {
			if st == nil || st.DiskUse == nil {
				continue
			}
			var most []string
			for i, name := range st.DiskUse.DiskUsers {
				if i < len(st.DiskUse.DiskUserBytes) {
					most = append(most, fmt.Sprintf("%s %.1f GiB", name, float64(st.DiskUse.DiskUserBytes[i])/(1<<30)))
				}
			}
			if len(most) > 0 {
				out[machineOf(n.CommonName)] = "; largest: " + strings.Join(most, ", ")
			}
		}
	}
	return out
}

// statDelay is how long after a push the stats may still be of before it: agents report
// every 2s.
const statDelay = 5 * time.Second

// vipNotTaken returns which declared VIPs the net node cn does not take, "" if none. It
// cannot judge before the VIPs were pushed and stats of after that came. A push that failed
// is a reconcile_error instead. A node holds one VIP of each family, so of several declared ones any will do.
func (e *Evaluator) vipNotTaken(cn string, batch *pbstat.StatBatch, received time.Time) (why string, judged bool) {
	if e.DeclaredVIPs == nil {
		return "", true
	}
	push, ok := e.Reconcile.Get("vip", cn)
	switch {
	case !ok || push.Pending || push.OK && !received.After(push.Time.Add(statDelay)):
		return "", false
	case !push.OK:
		return "", true
	}
	taken := map[bool]bool{} // by whether it is IPv4
	for _, st := range batch.Stats {
		if st == nil || st.CdnAppRealtime == nil || st.CdnAppRealtime.Vip == nil {
			continue
		}
		for _, v := range st.CdnAppRealtime.Vip.Items {
			if a, err := netip.ParseAddr(v); err == nil {
				taken[a.Unmap().Is4()] = true
			}
		}
	}
	withheld := e.Reconcile.WithheldOn("vip", cn)
	var missing []string
	for _, v := range e.DeclaredVIPs() {
		if a, err := netip.ParseAddr(v); err == nil && !taken[a.Unmap().Is4()] && withheld[v] == "" {
			missing = append(missing, v)
		}
	}
	if len(missing) == 0 {
		return "", true
	}
	return "does not take packets for the VIP " + strings.Join(missing, ", ") + ": its tunnels, its interface's address or the VIP on lo cannot be set up; netagent's log says why", true
}

// runtimeNotReady returns why the container runtime of node cn cannot run what is declared
// there, "" if it can. An OCI runtime whose version is not known is no reason.
func (e *Evaluator) runtimeNotReady(cn string, st *pbstat.ContainerRuntimeStat) string {
	if st.RuntimeError != "" {
		return "the container runtime does not answer: " + st.RuntimeError
	}
	var why []string
	for _, c := range st.RuntimeNotReady {
		if strings.HasPrefix(c, networkCondition) && e.NeedsPodNetwork != nil && !e.NeedsPodNetwork(cn) {
			continue
		}
		why = append(why, c)
	}
	if len(why) == 0 {
		return ""
	}
	return "the container runtime is not ready: " + strings.Join(why, "; ")
}

// judgeClock returns the alerts, by kind, about the clock of node cn. A reading that is old
// neither starts nor ends one.
func (e *Evaluator) judgeClock(cn string, r nodeclock.Reading, now time.Time) map[string]Alert {
	out := map[string]Alert{}
	if !r.Fresh(now) {
		for _, kind := range []string{KindClockOffset, KindClockUnsynced} {
			if a, firing := e.active[key(kind, cn)]; firing {
				out[kind] = a
			}
		}
		return out
	}
	limit := e.ClockOffset
	if _, firing := e.active[key(KindClockOffset, cn)]; firing {
		limit = time.Duration(float64(limit) / clearRatio)
	}
	if r.Offset < 0 {
		limit = min(limit, ca.CertBackdate) // a higher limit does not hide this
	}
	// What is certain: a slow answer makes a node look off that need not be.
	if off := r.Offset.Abs() - r.Error; limit > 0 && off > limit {
		sev, side, effect := SevWarning, "ahead of", ""
		if r.Offset < 0 {
			side = "behind"
			effect = fmt.Sprintf("; from %s on it refuses its renewed certificates", ca.CertBackdate)
			if off > ca.CertBackdate {
				sev, effect = SevCritical, ": it refuses its renewed certificates"
			}
		}
		out[KindClockOffset] = Alert{Severity: sev, Message: fmt.Sprintf("clock is %s %s the control plane's%s", r.Offset.Abs().Round(time.Second), side, effect)}
	}
	if r.Kernel != nil && !r.Kernel.Synced {
		out[KindClockUnsynced] = Alert{Severity: SevWarning, Message: "no time daemon has set the host's clock for hours, or since it started or was set by hand: check the daemon and that it reaches a time server"}
	}
	return out
}

// resourceHigh returns what of the host is saturated, "" if nothing is, and the state for
// the next evaluation.
func (e *Evaluator) resourceHigh(hr *pbstat.HostRealtimeStat, last hostState) (string, hostState) {
	var why []string
	cpu := meanCPU(hr.CpuUsages)
	// The usage is of the 2s before the report, the pressure of the last minute: smoothed, a
	// moment of less work does not end the alert.
	next := hostState{cpu: cpu, high: map[string]bool{}}
	if last.high != nil {
		next.cpu = (last.cpu + cpu) / 2
	}
	var loadPerCore float64
	if cores := len(hr.CpuUsages); cores > 0 && len(hr.LoadAvg) > 0 {
		loadPerCore = hr.LoadAvg[0] / float64(cores)
	}
	judge := func(what string, pct, threshold float64, msg string) {
		if last.high[what] {
			threshold /= clearRatio
		}
		if threshold > 0 && pct > threshold {
			next.high[what] = true
			why = append(why, msg)
		}
	}
	cpuPressure := false
	for _, p := range hr.Pressure {
		if p == nil {
			continue
		}
		switch what := p.Resource + " " + p.Kind; what {
		case "cpu some":
			cpuPressure = true
			// A container held back by its own CPU limit, or tasks pinned to one CPU, wait
			// while the host has CPUs to spare. Tasks that wait because the host has none
			// left do so while every CPU is busy: the usage is then at least as high.
			judge(what, min(p.Avg60, next.cpu), e.CPUPressurePct,
				fmt.Sprintf("tasks waited for a CPU %.0f%% of the last minute (usage %.0f%%)", p.Avg60, next.cpu))
		case "memory full":
			judge(what, p.Avg60, e.MemoryPressurePct,
				fmt.Sprintf("all tasks waited for memory %.0f%% of the last minute (the host is short of it, or a container is at its limit)", p.Avg60))
		case "io full":
			// A single task that does nothing but I/O (a backup) on an idle host is "all
			// tasks" too. The load, which counts the waiting tasks, tells it from a queue.
			// The load has the same width as the pressure: the load of a busy host is not a
			// steady number, and one pass under the line would end the alert.
			limit := e.LoadPerCore
			if last.high[what] {
				limit /= clearRatio
			}
			if loadPerCore > limit {
				judge(what, p.Avg60, e.IOPressurePct,
					fmt.Sprintf("all tasks waited for I/O %.0f%% of the last minute (load %.2f)", p.Avg60, hr.LoadAvg[0]))
			}
		}
	}
	if !cpuPressure {
		if cpu > e.CPUHighPct {
			why = append(why, fmt.Sprintf("CPU %.0f%%", cpu))
		}
		if loadPerCore > e.LoadPerCore {
			why = append(why, fmt.Sprintf("load %.2f over %d cores", hr.LoadAvg[0], len(hr.CpuUsages)))
		}
	}
	return strings.Join(why, "; "), next
}

func meanCPU(cpus []float64) float64 {
	if len(cpus) == 0 {
		return 0
	}
	var s float64
	for _, c := range cpus {
		s += c
	}
	return s / float64(len(cpus))
}

// Active returns the current alerts, criticals first then by node.
func (e *Evaluator) Active() []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Alert, 0, len(e.active))
	for _, a := range e.active {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity == SevCritical // critical first
		}
		if out[i].Node != out[j].Node {
			return out[i].Node < out[j].Node
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Message < out[j].Message
	})
	return out
}
