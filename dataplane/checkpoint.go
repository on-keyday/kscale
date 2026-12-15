package dataplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/stat"
)

// Restorable is an optional Hooks capability. For an agent that implements it,
// the substrate checkpoints every value the control plane pushes through the
// Hooks (and that the Hooks accepted) to <DataDir>/applied.<App>.json, and at
// startup, if no control-plane connection has settled within
// Config.Restore.After, replays that checkpoint into the Hooks so the node
// serves again without the control plane. The checkpoint is not authoritative:
// once the control plane connects, its pushes replace the restored values.
//
// An agent opts in only when replaying its pushes in restoreOrder, before any
// control-plane contact, reproduces what it served (l4lb). popcache's config
// arrives over PopcacheControlService, which does not pass through Hooks.
type Restorable interface {
	RestoresAppliedConfig()
}

// RestoreConfig bounds the restore. After is how long Run waits at startup for a
// control-plane connection to settle before restoring; it is also how long a
// connection must stay up to count as settled (see checkpoint.settle). 0
// disables checkpointing and restoring, and removes an existing checkpoint so no
// copy of the shared secret stays on disk. MaxAge rejects a checkpoint last
// confirmed by a settled connection longer ago than this (0 = no limit).
type RestoreConfig struct {
	After  time.Duration
	MaxAge time.Duration
}

// CheckpointPath is where an agent's applied config is kept.
func CheckpointPath(cfg Config) string {
	return filepath.Join(cfg.DataDir, "applied."+cfg.App+".json")
}

// checkpointVersion is bumped on an incompatible change of AppliedConfig; a
// checkpoint of another version is not restored.
const checkpointVersion = 1

// Run states recorded from Start/StopDataplane.
const (
	runRunning = "running"
	runStopped = "stopped"
)

// AppliedConfig is the checkpoint: the last value of each push the Hooks
// accepted. A nil field was not pushed and is not replayed.
type AppliedConfig struct {
	Version int    `json:"version"`
	DpType  string `json:"dp_type"`
	// SavedAt is when a settled control-plane connection last confirmed this
	// content. Writes before a connection settles keep it.
	SavedAt time.Time `json:"saved_at"`

	Interface *string `json:"interface,omitempty"`
	MTU       *uint16 `json:"mtu,omitempty"`
	// Secret is the pre-config-ID form (one key, config 0); readCheckpoint moves
	// it into Secrets, and it is never written.
	Secret     *[]byte         `json:"secret,omitempty"`
	Secrets    []AppliedSecret `json:"secrets,omitempty"` // in push order, one entry per config ID, the active one last
	Vips       []AppliedVip    `json:"vips,omitempty"`    // in push order, one entry per VIP, latest push last
	Dests      *[]AppliedDest  `json:"dests,omitempty"`
	Remotes    *[]AppliedDest  `json:"remotes,omitempty"`
	PortRoutes *[]AppliedRoute `json:"port_routes,omitempty"`
	// SourceBlocks carry wall-clock expiries, so a replay after a reboot drops
	// only until the declared time as the node's clock reads it (an expired one
	// is not programmed).
	SourceBlocks *[]AppliedSourceBlock `json:"source_blocks,omitempty"`
	// PortFilter is the last SetPortFilter set: a node that comes back without
	// the control plane keeps filtering the VIPs it filtered.
	PortFilter     *[]PortFilterVIP `json:"port_filter,omitempty"`
	BalancerObject *AppliedObject   `json:"balancer_object,omitempty"`
	// BgpSpeaker is the last SetBgpSpeaker push that named a speaker (nil once a
	// push names none: no speaker is the default and needs no replay). A node
	// that restores without the control plane announces again, as it would
	// have kept doing had it not restarted.
	BgpSpeaker *BgpSpeakerSetting `json:"bgp_speaker,omitempty"`
	Run        string             `json:"run,omitempty"` // runRunning / runStopped / "" (not started or stopped)
}

// AppliedSecret is one SyncSecret push (a SecretConfig).
type AppliedSecret struct {
	ConfigID   uint8  `json:"config_id"`
	Key        []byte `json:"key"`
	AcceptOnly bool   `json:"accept_only,omitempty"`
}

// AppliedVip is one UpdateVip push.
type AppliedVip struct {
	Vip      netip.Addr `json:"vip"`
	IcmpEcho bool       `json:"icmp_echo"`
}

// AppliedDest is one stat.DestEntry.
type AppliedDest struct {
	ServerID     uint32     `json:"server_id"`
	HardwareAddr []byte     `json:"hardware_addr,omitempty"`
	IPAddr       netip.Addr `json:"ip"`
}

// AppliedRoute is one PortRoute.
type AppliedRoute struct {
	Proto string      `json:"proto"`
	Port  uint16      `json:"port"`
	Dest  AppliedDest `json:"dest"`
}

// AppliedSourceBlock is one SourceBlock.
type AppliedSourceBlock struct {
	Prefix  netip.Prefix `json:"prefix"`
	Expires time.Time    `json:"expires"`
}

// AppliedObject is a SetBalancerObject push as the control plane sent it: names
// in the file store (resolved again on replay) and the pin dir.
type AppliedObject struct {
	Object       string `json:"object"`
	CryptoObject string `json:"crypto_object"`
	PinDir       string `json:"pin_dir"`
}

// field names the part of AppliedConfig one kind of push sets.
type field int

const (
	fieldInterface field = iota
	fieldMTU
	fieldSecret
	fieldVips
	fieldDests
	fieldRemotes
	fieldPortRoutes
	fieldObject
	fieldRun
	fieldSourceBlocks
	fieldPortFilter
	fieldBgpSpeaker
)

// copyField sets dst's f to src's.
func (dst *AppliedConfig) copyField(src *AppliedConfig, f field) {
	switch f {
	case fieldInterface:
		dst.Interface = src.Interface
	case fieldMTU:
		dst.MTU = src.MTU
	case fieldSecret:
		dst.Secrets = append([]AppliedSecret(nil), src.Secrets...)
	case fieldVips:
		dst.Vips = append([]AppliedVip(nil), src.Vips...)
	case fieldDests:
		dst.Dests = src.Dests
	case fieldRemotes:
		dst.Remotes = src.Remotes
	case fieldPortRoutes:
		dst.PortRoutes = src.PortRoutes
	case fieldSourceBlocks:
		dst.SourceBlocks = src.SourceBlocks
	case fieldPortFilter:
		dst.PortFilter = src.PortFilter
	case fieldObject:
		dst.BalancerObject = src.BalancerObject
	case fieldBgpSpeaker:
		dst.BgpSpeaker = src.BgpSpeaker
	case fieldRun:
		dst.Run = src.Run
	}
}

func toApplied(ds []stat.DestEntry) *[]AppliedDest {
	out := make([]AppliedDest, len(ds))
	for i, d := range ds {
		out[i] = AppliedDest{ServerID: d.ServerID, HardwareAddr: []byte(d.HardwareAddr), IPAddr: d.IPAddr}
	}
	return &out
}

func fromApplied(ds []AppliedDest) []stat.DestEntry {
	out := make([]stat.DestEntry, len(ds))
	for i, d := range ds {
		out[i] = stat.DestEntry{ServerID: d.ServerID, HardwareAddr: net.HardwareAddr(d.HardwareAddr), IPAddr: d.IPAddr}
	}
	return out
}

// setSecret records a SyncSecret push: it replaces the entry of the same config ID
// and goes last. An active push leaves every other entry accept-only, as a node
// has one active config, so a replay ends on the config that was active. An
// accept-only push does not change which config is active: one for the active
// entry's ID leaves that entry as it is (the push of the new active config that
// should follow may fail, and the node keeps issuing with the old one).
func (c *AppliedConfig) setSecret(cfg SecretConfig) {
	if cfg.AcceptOnly {
		for _, e := range c.Secrets {
			if e.ConfigID == cfg.ConfigID && !e.AcceptOnly {
				return
			}
		}
	}
	secrets := make([]AppliedSecret, 0, len(c.Secrets)+1)
	for _, e := range c.Secrets {
		if e.ConfigID == cfg.ConfigID {
			continue
		}
		if !cfg.AcceptOnly {
			e.AcceptOnly = true
		}
		secrets = append(secrets, e)
	}
	c.Secrets = append(secrets, AppliedSecret{ConfigID: cfg.ConfigID, Key: append([]byte(nil), cfg.Key...), AcceptOnly: cfg.AcceptOnly})
}

func (c *AppliedConfig) setVip(vip netip.Addr, icmpEcho bool) {
	vips := make([]AppliedVip, 0, len(c.Vips)+1)
	for _, v := range c.Vips {
		if v.Vip != vip {
			vips = append(vips, v)
		}
	}
	c.Vips = append(vips, AppliedVip{Vip: vip, IcmpEcho: icmpEcho})
}

// empty reports whether nothing is recorded.
func (c *AppliedConfig) empty() bool {
	return c.Interface == nil && c.MTU == nil && len(c.Secrets) == 0 && len(c.Vips) == 0 && c.Dests == nil &&
		c.Remotes == nil && c.PortRoutes == nil && c.SourceBlocks == nil && c.PortFilter == nil && c.BalancerObject == nil && c.BgpSpeaker == nil && c.Run == ""
}

// body is the content without SavedAt: what "changed" is compared on.
func (c *AppliedConfig) body() ([]byte, error) {
	cp := *c
	cp.SavedAt = time.Time{}
	return json.Marshal(&cp)
}

// checkpoint records what the Hooks accepted and restores it.
//
// cur starts as the checkpoint on disk, and every accepted push is merged into
// it, so a process that has not yet heard everything from the control plane
// (a connection that drops right after connecting) does not overwrite a complete
// checkpoint with a partial one. When a connection settles (stays up for
// Restore.After), cur is rebased onto what that connection pushed: values the
// control plane no longer pushes (a deleted VIP or object) drop out, values whose
// push failed keep what is applied, and the run state is this process's.
//
// The mutex also serializes the recorded Hooks calls against the restore, so a
// control-plane push that races the restore lands after it and wins.
type checkpoint struct {
	path   string
	dpType string
	now    func() time.Time
	logger *slog.Logger

	mu        sync.Mutex
	cur       AppliedConfig
	persisted []byte // body() of the file as last read or written; nil = no file
	// procRun is the lifecycle this process applied (a Start/Stop push, or a
	// restore that started); "" = neither.
	procRun string
	// conn is the generation of the latest connection; connected whether it is up.
	conn      int
	connected bool
	// settledConn is the generation of the latest settled connection (0 = none).
	settledConn int
	// session is what the current connection pushed and the Hooks accepted;
	// failed, the fields whose latest push on it was refused.
	session AppliedConfig
	failed  map[field]bool
	// changed is closed and replaced on connect, disconnect and settle.
	changed chan struct{}
}

// newCheckpoint starts from the checkpoint at path; an unusable one is logged
// and ignored (the first write replaces it).
func newCheckpoint(path, dpType string, now func() time.Time, logger *slog.Logger) *checkpoint {
	c := &checkpoint{
		path:    path,
		dpType:  dpType,
		now:     now,
		logger:  logger,
		cur:     AppliedConfig{Version: checkpointVersion, DpType: dpType},
		failed:  map[field]bool{},
		changed: make(chan struct{}),
	}
	ac, err := readCheckpoint(path, dpType)
	switch {
	case err != nil:
		logger.Warn("dataplane: ignoring the checkpoint", "error", err)
	case ac != nil:
		c.cur = *ac
		c.persisted, _ = ac.body()
	}
	return c
}

func (c *checkpoint) notifyLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

// isSettledLocked reports whether the current connection has settled.
func (c *checkpoint) isSettledLocked() bool {
	return c.connected && c.settledConn == c.conn
}

// record runs a Hooks call and, when it succeeds, folds its value into the
// checkpoint and persists it if the content changed. A failed call leaves the
// checkpoint as it was. A failed write is logged, not returned: the value is
// applied, and failing the push would make the control plane retry an applied
// value.
func (c *checkpoint) record(f field, call func() error, update func(*AppliedConfig)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := call(); err != nil {
		if c.connected {
			c.failed[f] = true
		}
		return err
	}
	update(&c.cur)
	if c.connected {
		update(&c.session)
		// VIPs and secrets are pushed one per call: another one's success does
		// not undo a refused one, so a failed one keeps every applied one at settle.
		if f != fieldVips && f != fieldSecret {
			delete(c.failed, f)
		}
	}
	if f == fieldRun {
		c.procRun = c.cur.Run
	}
	c.persistLocked(false, c.isSettledLocked())
	return nil
}

// persistLocked writes cur when it differs from the file, or always with force.
// stamp moves SavedAt to now (a settled connection confirms the content); a new
// checkpoint gets now as well. An empty cur removes the file.
func (c *checkpoint) persistLocked(force, stamp bool) {
	if c.cur.empty() {
		if err := os.Remove(c.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			c.logger.Error("dataplane: checkpoint remove", "path", c.path, "error", err)
			return
		}
		c.persisted = nil
		return
	}
	body, err := c.cur.body()
	if err != nil {
		c.logger.Error("dataplane: checkpoint encode", "error", err)
		return
	}
	if !force && bytes.Equal(body, c.persisted) {
		return
	}
	if stamp || c.cur.SavedAt.IsZero() {
		c.cur.SavedAt = c.now().UTC()
	}
	data, err := json.MarshalIndent(&c.cur, "", "  ")
	if err != nil {
		c.logger.Error("dataplane: checkpoint encode", "error", err)
		return
	}
	if err := writeFileDurable(c.path, data, 0o600); err != nil {
		c.logger.Error("dataplane: checkpoint write (the node will not restore this change)", "path", c.path, "error", err)
		return
	}
	c.persisted = body
}

// markConnected opens a new connection generation and returns it.
func (c *checkpoint) markConnected() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn++
	c.connected = true
	c.session = AppliedConfig{Version: checkpointVersion, DpType: c.dpType}
	c.failed = map[field]bool{}
	c.notifyLocked()
	return c.conn
}

// markDisconnected ends connection gen (a later connection is left alone).
func (c *checkpoint) markDisconnected(gen int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen == c.conn && c.connected {
		c.connected = false
		c.notifyLocked()
	}
}

// settle marks connection gen as having stayed up long enough for the control
// plane's on-connect pushes to have arrived, and rebases the checkpoint onto
// them (see checkpoint).
func (c *checkpoint) settle(gen int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.conn || !c.connected {
		return
	}
	next := c.session
	for f := range c.failed {
		next.copyField(&c.cur, f)
	}
	next.Run = c.procRun
	next.SavedAt = c.cur.SavedAt
	c.cur = next
	c.settledConn = gen
	c.persistLocked(true, true)
	c.notifyLocked()
}

// refresh re-stamps SavedAt while connection gen is settled: pushes come only on
// change and on connect, so an unchanged config confirmed by a long-lived
// connection would otherwise age past MaxAge.
func (c *checkpoint) refresh(gen int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen == c.conn && c.isSettledLocked() {
		c.persistLocked(true, true)
	}
}

// watchConnection drives connection gen until ctx (the connection) ends: settle
// after settleAfter, refresh every refreshEvery, then markDisconnected.
func (c *checkpoint) watchConnection(ctx context.Context, gen int, settleAfter, refreshEvery time.Duration) {
	defer c.markDisconnected(gen)
	st := time.NewTimer(settleAfter)
	defer st.Stop()
	rt := time.NewTicker(refreshEvery)
	defer rt.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-st.C:
			c.settle(gen)
		case <-rt.C:
			c.refresh(gen)
		}
	}
}

// readCheckpoint reads and validates the checkpoint at path. A missing file is
// (nil, nil). The file must belong to this user and be private to it: the agent
// runs privileged and the checkpoint names the eBPF objects it loads.
func readCheckpoint(path, dpType string) (*AppliedConfig, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: mode %v, want a regular file private to its owner", path, fi.Mode())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s: owned by uid %d, not this agent (%d)", path, st.Uid, os.Geteuid())
	}
	var ac AppliedConfig
	if err := json.NewDecoder(f).Decode(&ac); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if ac.Version != checkpointVersion {
		return nil, fmt.Errorf("%s: version %d, want %d", path, ac.Version, checkpointVersion)
	}
	if ac.DpType != dpType {
		return nil, fmt.Errorf("%s: dp_type %q, this agent is %q", path, ac.DpType, dpType)
	}
	if ac.SavedAt.IsZero() {
		return nil, fmt.Errorf("%s: no saved_at", path)
	}
	if ac.Secret != nil {
		// Written before config IDs: the one key was config 0, active.
		if len(ac.Secrets) == 0 {
			ac.setSecret(SecretConfig{ConfigID: 0, Key: *ac.Secret})
		}
		ac.Secret = nil
	}
	for _, e := range ac.Secrets {
		if e.ConfigID > MaxSecretConfigID {
			return nil, fmt.Errorf("%s: secret config_id %d out of range", path, e.ConfigID)
		}
	}
	if o := ac.BalancerObject; o != nil {
		for _, name := range []string{o.Object, o.CryptoObject} {
			if name != "" && !filepath.IsLocal(name) {
				return nil, fmt.Errorf("%s: object %q is outside the file store", path, name)
			}
		}
	}
	return &ac, nil
}

// restorableLocked returns a copy of cur if it may be restored now.
func (c *checkpoint) restorableLocked(maxAge time.Duration) (*AppliedConfig, error) {
	if c.cur.empty() {
		return nil, fmt.Errorf("no checkpoint at %s", c.path)
	}
	// Both ways: a clock behind SavedAt (no RTC after a reboot) gives a negative
	// age, and a checkpoint stamped by a clock far ahead must not live forever.
	age := c.now().Sub(c.cur.SavedAt)
	if maxAge > 0 && (age > maxAge || -age > maxAge) {
		return nil, fmt.Errorf("%s: saved at %s, %s from now, beyond the %s limit", c.path, c.cur.SavedAt, age.Round(time.Second), maxAge)
	}
	ac := c.cur
	return &ac, nil
}

type restoreStep int

const (
	stepRestore restoreStep = iota
	stepWait                // a connection is up but not settled: wait for it to settle or drop
	stepGiveUp              // the control plane is in charge
)

// restoreStepLocked decides what a due restore does now. The control plane is in
// charge once a connection has settled or it started or stopped this process.
func (c *checkpoint) restoreStepLocked() restoreStep {
	switch {
	case c.settledConn != 0 || c.procRun != "":
		return stepGiveUp
	case c.connected:
		return stepWait
	default:
		return stepRestore
	}
}

// waitAndRestore waits for timeout, then restores the checkpoint through apply
// unless the control plane has taken charge: a connection settled, or a
// Start/Stop push arrived. While a connection is up but not settled it waits for
// that connection to settle or drop. A failed restore is retried when retry
// fires (apply stops before Start on the first failing step, so nothing started).
// The restore writes nothing: SavedAt is kept, so restoring again after another
// reboot does not extend the checkpoint's life. It reports whether apply
// succeeded.
func (c *checkpoint) waitAndRestore(ctx context.Context, timeout <-chan time.Time, retry func() <-chan time.Time, maxAge time.Duration, apply func(*AppliedConfig) error) bool {
	select {
	case <-ctx.Done():
		return false
	case <-timeout:
	}
	for {
		c.mu.Lock()
		changed := c.changed
		switch c.restoreStepLocked() {
		case stepGiveUp:
			c.mu.Unlock()
			return false // the control plane is in charge
		case stepWait:
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return false
			case <-changed:
			}
			continue
		}
		ac, err := c.restorableLocked(maxAge)
		if err != nil {
			c.mu.Unlock()
			c.logger.Warn("dataplane: control plane unreachable; nothing restored", "error", err)
			return false
		}
		c.logger.Warn("dataplane: control plane unreachable; restoring the last applied config until it connects",
			"path", c.path, "saved_at", ac.SavedAt, "run", ac.Run)
		err = apply(ac)
		if err == nil && ac.Run == runRunning {
			c.procRun = runRunning
		}
		c.mu.Unlock()
		if err == nil {
			return true
		}
		c.logger.Error("dataplane: checkpoint restore failed; not started, will retry", "error", err)
		select {
		case <-ctx.Done():
			return false
		case <-retry():
		case <-changed:
		}
	}
}

// restoreOrder replays ac into hooks: interface, MTU, secrets, VIPs,
// destinations, remotes, port routes, source blocks, port filter, balancer object, BGP speaker, then Start when the
// checkpoint says running. The first failing step stops the replay before Start,
// so a partly restored config is never started.
func restoreOrder(ctx context.Context, hooks Hooks, fileDir string, ac *AppliedConfig) error {
	if ac.Interface != nil {
		if err := hooks.BindInterface(*ac.Interface); err != nil {
			return fmt.Errorf("restore interface: %w", err)
		}
	}
	if ac.MTU != nil {
		if err := hooks.UpdateMtu(*ac.MTU); err != nil {
			return fmt.Errorf("restore mtu: %w", err)
		}
	}
	// Accept-only configs first and the active one last, as the control plane sends them.
	secrets := append([]AppliedSecret(nil), ac.Secrets...)
	sort.SliceStable(secrets, func(i, j int) bool { return secrets[i].AcceptOnly && !secrets[j].AcceptOnly })
	for _, e := range secrets {
		if err := hooks.SyncSecret(SecretConfig{ConfigID: e.ConfigID, Key: e.Key, AcceptOnly: e.AcceptOnly}); err != nil {
			return fmt.Errorf("restore secret config %d: %w", e.ConfigID, err)
		}
	}
	for _, v := range ac.Vips {
		if err := hooks.UpdateVip(v.Vip, v.IcmpEcho); err != nil {
			return fmt.Errorf("restore vip %s: %w", v.Vip, err)
		}
	}
	if ac.Dests != nil {
		if err := hooks.UpdateDestinations(fromApplied(*ac.Dests)); err != nil {
			return fmt.Errorf("restore destinations: %w", err)
		}
	}
	if ac.Remotes != nil {
		if err := hooks.UpdateRemote(fromApplied(*ac.Remotes)); err != nil {
			return fmt.Errorf("restore remotes: %w", err)
		}
	}
	if ac.PortRoutes != nil {
		setter, ok := hooks.(portRouteSetter)
		if !ok {
			return fmt.Errorf("restore port routes: this node does not support port routes")
		}
		routes := make([]PortRoute, len(*ac.PortRoutes))
		for i, r := range *ac.PortRoutes {
			routes[i] = PortRoute{Proto: r.Proto, Port: r.Port, Dest: fromApplied([]AppliedDest{r.Dest})[0]}
		}
		if err := setter.SetPortRoutes(routes); err != nil {
			return fmt.Errorf("restore port routes: %w", err)
		}
	}
	if ac.SourceBlocks != nil {
		setter, ok := hooks.(sourceBlockSetter)
		if !ok {
			return fmt.Errorf("restore source blocks: this node does not support source blocks")
		}
		blocks := make([]SourceBlock, len(*ac.SourceBlocks))
		for i, b := range *ac.SourceBlocks {
			blocks[i] = SourceBlock{Prefix: b.Prefix, Expires: b.Expires}
		}
		if err := setter.SetSourceBlocks(blocks); err != nil {
			return fmt.Errorf("restore source blocks: %w", err)
		}
	}
	if ac.PortFilter != nil {
		setter, ok := hooks.(portFilterSetter)
		if !ok {
			return fmt.Errorf("restore port filter: this node does not support a port filter")
		}
		if err := setter.SetPortFilter(*ac.PortFilter); err != nil {
			return fmt.Errorf("restore port filter: %w", err)
		}
	}
	if o := ac.BalancerObject; o != nil {
		setter, ok := hooks.(balancerObjectSetter)
		if !ok {
			return fmt.Errorf("restore balancer object: this node does not support balancer objects")
		}
		if err := setter.SetBalancerObject(storePath(fileDir, o.Object), storePath(fileDir, o.CryptoObject), o.PinDir); err != nil {
			return fmt.Errorf("restore balancer object: %w", err)
		}
	}
	if ac.BgpSpeaker != nil {
		setter, ok := hooks.(bgpSpeakerSetter)
		if !ok {
			return fmt.Errorf("restore bgp speaker: this node does not support a bgp speaker")
		}
		if err := setter.SetBgpSpeaker(*ac.BgpSpeaker); err != nil {
			return fmt.Errorf("restore bgp speaker: %w", err)
		}
	}
	if ac.Run == runRunning {
		if err := hooks.Start(ctx); err != nil {
			return fmt.Errorf("restore start: %w", err)
		}
	}
	return nil
}

// startCheckpoint returns the agent's checkpoint and starts its restore timer, or
// returns nil when the Hooks are not Restorable or restore is disabled.
func startCheckpoint(ctx context.Context, cfg Config, fileDir string, logger *slog.Logger) *checkpoint {
	if _, ok := cfg.Hooks.(Restorable); !ok {
		return nil
	}
	path := CheckpointPath(cfg)
	// Temp files a crash left behind hold the secret too.
	if tmps, err := filepath.Glob(filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")); err == nil {
		for _, t := range tmps {
			_ = os.Remove(t)
		}
	}
	if cfg.Restore.After <= 0 {
		// Disabled: keep no copy of the shared secret at rest.
		if err := os.Remove(path); err == nil {
			logger.Info("dataplane: restore disabled; removed the checkpoint", "path", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			logger.Warn("dataplane: restore disabled; could not remove the checkpoint", "path", path, "error", err)
		}
		return nil
	}
	cp := newCheckpoint(path, cfg.Hooks.DpType(), time.Now, logger)
	safe.Go(logger, "checkpoint-restore", func() {
		t := time.NewTimer(cfg.Restore.After)
		defer t.Stop()
		cp.waitAndRestore(ctx, t.C, func() <-chan time.Time { return time.After(cfg.Restore.After) }, cfg.Restore.MaxAge,
			func(ac *AppliedConfig) error { return restoreOrder(ctx, cfg.Hooks, fileDir, ac) })
	})
	return cp
}

// refreshInterval is how often a connected agent re-stamps its checkpoint: a
// quarter of maxAge, within [1m, 1h].
func refreshInterval(maxAge time.Duration) time.Duration {
	d := maxAge / 4
	if maxAge <= 0 || d > time.Hour {
		d = time.Hour
	}
	if d < time.Minute {
		d = time.Minute
	}
	return d
}

// RestoreCheckpoint replays ac into hooks exactly as Run does when the control
// plane stays unreachable (restoreOrder). Exported for agents' tests.
func RestoreCheckpoint(ctx context.Context, hooks Hooks, fileDir string, ac *AppliedConfig) error {
	return restoreOrder(ctx, hooks, fileDir, ac)
}

// writeFileDurable is writeFileAtomic plus fsync of the file and its directory:
// the checkpoint exists to survive a reboot, which an unsynced rename may not.
func writeFileDurable(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op once renamed
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
