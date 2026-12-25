package dataplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/on-keyday/kscale/internal/privfile"
	"github.com/on-keyday/kscale/internal/safe"
	pb "github.com/on-keyday/kscale/protobuf/proto"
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
// control-plane contact, reproduces what it served (l4lb). What arrives over the
// agent's own services, not through Hooks (popcache's config), is part of it when
// the agent records it (Config.Services). The dp_object sets of the agent's slots
// are too (ObjectManager.Recorded).
type Restorable interface {
	RestoresAppliedConfig()
}

// RestoreOmitter is an optional capability of Restorable Hooks: the pushes that
// mean nothing to this agent and stay out of its checkpoint.
type RestoreOmitter interface {
	RestoreOmits() RestoreOmits
}

// RestoreOmits: Secret for an agent that does not use the QUIC-LB secret (the
// control plane sends it to every node; it is not written to the disk of a node
// that has no use for it), Run for one without a start gate (a Start or Stop
// push then does not count as the control plane having taken charge).
// InactiveSecrets for one that uses the active config only (a server, which
// issues connection IDs with it): the other keys are not written to its disk.
type RestoreOmits struct {
	Secret          bool
	InactiveSecrets bool
	Run             bool
}

func restoreOmits(h Hooks) RestoreOmits {
	if o, ok := h.(RestoreOmitter); ok {
		return o.RestoreOmits()
	}
	return RestoreOmits{}
}

// RestoreConfig bounds the restore. After is how long Run waits at startup for a
// control-plane connection to settle before restoring; it is also how long a
// connection must stay up to count as settled (see checkpoint.settle). 0
// disables checkpointing and restoring, and removes an existing checkpoint so no
// copy of the shared secret stays on disk. MaxAge rejects a checkpoint last
// confirmed by a settled connection longer ago than this (0 = no limit).
// Restored (optional) is called once after a restore that succeeded.
type RestoreConfig struct {
	After    time.Duration
	MaxAge   time.Duration
	Restored func()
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
	Secret  *[]byte         `json:"secret,omitempty"`
	Secrets []AppliedSecret `json:"secrets,omitempty"` // see setSecret
	Vips    []AppliedVip    `json:"vips,omitempty"`    // in push order, one entry per VIP, latest push last
	Dests   *[]AppliedDest  `json:"dests,omitempty"`
	Remotes *[]AppliedDest  `json:"remotes,omitempty"`
	// PortRoutes are the routes of ports without a source policy, FilteredRoutes the
	// others with the policies: an agent from before source policies ignores the
	// second and restores no route it would leave open to every source.
	PortRoutes     *[]AppliedRoute        `json:"port_routes,omitempty"`
	FilteredRoutes *AppliedFilteredRoutes `json:"filtered_port_routes,omitempty"`
	// SourceBlocks carry wall-clock expiries, so a replay after a reboot drops
	// only until the declared time as the node's clock reads it (an expired one
	// is not programmed).
	SourceBlocks *[]AppliedSourceBlock `json:"source_blocks,omitempty"`
	// PortFilter is the last SetPortFilter set: a node that comes back without
	// the control plane keeps filtering the VIPs it filtered.
	PortFilter     *[]PortFilterVIP `json:"port_filter,omitempty"`
	BalancerObject *AppliedObject   `json:"balancer_object,omitempty"`
	// Objects are the dp_object sets to load again (ObjectManager.Recorded).
	Objects []AppliedObjectSet `json:"objects,omitempty"`
	// BgpSpeaker is the last SetBgpSpeaker push that named a speaker (nil once a
	// push names none: no speaker is the default and needs no replay). A node
	// that restores without the control plane announces again, as it would
	// have kept doing had it not restarted.
	BgpSpeaker *BgpSpeakerSetting `json:"bgp_speaker,omitempty"`
	// Services are the sections of the agent's own services (ServiceRecord).
	Services map[string]json.RawMessage `json:"services,omitempty"`
	Run      string                     `json:"run,omitempty"` // runRunning / runStopped / "" (not started or stopped)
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
	Node  string      `json:"node,omitempty"`
}

// AppliedFilteredRoutes are the source policies and the routes of their ports.
type AppliedFilteredRoutes struct {
	Routes   []AppliedRoute `json:"routes"`
	Policies []SourcePolicy `json:"policies"`
}

// setPortRoutes records a SetPortRoutes or SetFilteredPortRoutes push.
func (c *AppliedConfig) setPortRoutes(routes []PortRoute, policies []SourcePolicy) {
	type port struct {
		proto string
		port  uint16
	}
	filtered := map[port]bool{}
	for _, p := range policies {
		filtered[port{p.Proto, p.Port}] = true
	}
	open, rest := []AppliedRoute{}, []AppliedRoute{}
	for _, r := range routes {
		a := AppliedRoute{Proto: r.Proto, Port: r.Port, Dest: (*toApplied([]stat.DestEntry{r.Dest}))[0], Node: r.Node}
		if filtered[port{r.Proto, r.Port}] {
			rest = append(rest, a)
		} else {
			open = append(open, a)
		}
	}
	c.PortRoutes, c.FilteredRoutes = &open, nil
	if len(policies) > 0 {
		c.FilteredRoutes = &AppliedFilteredRoutes{Routes: rest, Policies: policies}
	}
}

// portRoutes is what setPortRoutes recorded.
func (c *AppliedConfig) portRoutes() (routes []PortRoute, policies []SourcePolicy) {
	var applied []AppliedRoute
	if c.PortRoutes != nil {
		applied = append(applied, *c.PortRoutes...)
	}
	if f := c.FilteredRoutes; f != nil {
		applied, policies = append(applied, f.Routes...), f.Policies
	}
	routes = make([]PortRoute, len(applied))
	for i, r := range applied {
		routes[i] = PortRoute{Proto: r.Proto, Port: r.Port, Dest: fromApplied([]AppliedDest{r.Dest})[0], Node: r.Node}
	}
	return routes, policies
}

// AppliedSourceBlock is one SourceBlock.
type AppliedSourceBlock struct {
	Prefix  netip.Prefix `json:"prefix"`
	Expires time.Time    `json:"expires"`
}

// sourceBlocks is SourceBlocks as the Hooks take them.
func (c *AppliedConfig) sourceBlocks() []SourceBlock {
	blocks := make([]SourceBlock, len(*c.SourceBlocks))
	for i, b := range *c.SourceBlocks {
		blocks[i] = SourceBlock{Prefix: b.Prefix, Expires: b.Expires}
	}
	return blocks
}

// AppliedObject is a SetBalancerObject push as the control plane sent it: names
// in the file store (resolved again on replay) and the pin dir.
type AppliedObject struct {
	Object       string `json:"object"`
	CryptoObject string `json:"crypto_object"`
	PinDir       string `json:"pin_dir"`
}

// AppliedObjectSet is the dp_object set of one slot. The files are in the
// ObjectManager's directory; the digest says whether they still are what the
// control plane sent.
type AppliedObjectSet struct {
	Slot  string              `json:"slot"`
	Files []AppliedObjectFile `json:"files"`
}

// AppliedObjectFile is one file of an AppliedObjectSet.
type AppliedObjectFile struct {
	Role   string `json:"role"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"` // hex, of the whole content
}

func (s AppliedObjectSet) check() error {
	if s.Slot == "" || len(s.Files) == 0 {
		return fmt.Errorf("object set of slot %q: no slot or no files", s.Slot)
	}
	roles := map[string]bool{}
	for _, f := range s.Files {
		if f.Role == "" || roles[f.Role] {
			return fmt.Errorf("object set of slot %q: role %q is empty or repeated", s.Slot, f.Role)
		}
		roles[f.Role] = true
		if !filepath.IsLocal(f.Name) || filepath.Base(f.Name) != f.Name {
			return fmt.Errorf("object set of slot %q: %q is not a plain file name", s.Slot, f.Name)
		}
		if b, err := hex.DecodeString(f.SHA256); err != nil || len(b) != sha256.Size {
			return fmt.Errorf("object set of slot %q: %q has no sha256", s.Slot, f.Name)
		}
	}
	return nil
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
		dst.PortRoutes, dst.FilteredRoutes = src.PortRoutes, src.FilteredRoutes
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
// should follow may fail, and the node keeps issuing with the old one). If it has
// another key, because the ID went to another secret, it is an entry beside the
// active one, and replaces it at the next active push.
func (c *AppliedConfig) setSecret(cfg SecretConfig) {
	secrets := make([]AppliedSecret, 0, len(c.Secrets)+1)
	add := true
	for _, e := range c.Secrets {
		switch {
		case e.ConfigID == cfg.ConfigID:
			if e.AcceptOnly || !cfg.AcceptOnly {
				continue
			}
			add = !bytes.Equal(e.Key, cfg.Key)
		case !cfg.AcceptOnly && !e.AcceptOnly:
			if slices.ContainsFunc(c.Secrets, func(o AppliedSecret) bool { return o.AcceptOnly && o.ConfigID == e.ConfigID }) {
				continue
			}
			e.AcceptOnly = true
		}
		secrets = append(secrets, e)
	}
	if add {
		secrets = append(secrets, AppliedSecret{ConfigID: cfg.ConfigID, Key: append([]byte(nil), cfg.Key...), AcceptOnly: cfg.AcceptOnly})
	}
	c.Secrets = secrets
}

// keepSecrets drops the keys of the config IDs that are neither active nor in ids: the
// control plane no longer has them (their secrets were deleted). It makes a new slice, as
// removeVip does.
func (c *AppliedConfig) keepSecrets(active uint8, ids []uint32) {
	c.Secrets = slices.DeleteFunc(slices.Clone(c.Secrets), func(e AppliedSecret) bool {
		return e.ConfigID != active && !slices.Contains(ids, uint32(e.ConfigID))
	})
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

// removeVip makes a new slice: a copy of the config may share the old one.
func (c *AppliedConfig) removeVip(vip netip.Addr) {
	c.Vips = slices.DeleteFunc(slices.Clone(c.Vips), func(v AppliedVip) bool { return v.Vip == vip })
}

// empty reports whether nothing is recorded.
func (c *AppliedConfig) empty() bool {
	return c.Interface == nil && c.MTU == nil && len(c.Secrets) == 0 && len(c.Vips) == 0 && c.Dests == nil &&
		c.Remotes == nil && c.PortRoutes == nil && c.FilteredRoutes == nil && c.SourceBlocks == nil && c.PortFilter == nil && c.BalancerObject == nil && len(c.Objects) == 0 && c.BgpSpeaker == nil && len(c.Services) == 0 && c.Run == ""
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
	maxAge time.Duration // RestoreConfig.MaxAge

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
	// found is the checkpoint as this process found it on the disk; nil: none.
	found *AppliedConfig
	// given are the fields this process was given by a push the Hooks accepted, on any
	// connection; restored: a restore gave it all there is. See fillLocked.
	given    map[field]bool
	restored bool
	// failedServices are the sections with a refused push on the connection.
	failedServices map[string]bool
	// applied holds the sections as this process has them, over all its
	// connections and a restore (only Services is used). cur may hold more: what
	// the file on disk had and this process never applied.
	applied AppliedConfig
	// changed is closed and replaced on connect, disconnect and settle.
	changed chan struct{}
}

// newCheckpoint starts from the checkpoint at path; an unusable one is logged
// and ignored (the first write replaces it).
func newCheckpoint(path, dpType string, services *ServiceRecord, now func() time.Time, logger *slog.Logger) *checkpoint {
	c := &checkpoint{
		path:    path,
		dpType:  dpType,
		now:     now,
		logger:  logger,
		cur:     AppliedConfig{Version: checkpointVersion, DpType: dpType},
		failed:  map[field]bool{},
		given:   map[field]bool{},
		changed: make(chan struct{}),

		failedServices: map[string]bool{},
	}
	ac, err := readCheckpoint(path, dpType)
	if err == nil && ac != nil {
		if err = services.checkSections(ac); err != nil {
			err = fmt.Errorf("%s: %w", path, err)
		}
	}
	switch {
	case err != nil:
		logger.Warn("dataplane: ignoring the checkpoint", "error", err)
	case ac != nil:
		c.cur = *ac
		found := *ac
		c.found = &found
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
	c.given[f] = true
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

// fillLocked gives hooks, before a Start that the control plane pushed, what the
// checkpoint has and this process was not given yet of the destinations, port routes,
// source blocks and port filter. The balancer that Start builds replaces the one an
// earlier process left forwarding (l4lbdrv.AttachToLink), which has them; the control
// plane may push Start first (it holds the port routes back for a while after its own
// start), and the destinations it can in some cases only send once the node runs
// (reconcile's peering takes the node's own entry from its stats). What is filled is what
// the earlier one had, and the pushes that follow replace it.
//
// The destinations are those of the file as this process found it: settle drops them from
// cur, as the control plane did not send them. Nothing is taken from a
// checkpoint too old to be restored. A part that cannot be filled does not keep
// the node from starting: the control plane did not ask for it. The other fields are
// not filled; the control plane sends them on connect, before the node has reported the
// state that it waits for to push Start, and a refused one holds the start back
// (reconcile, node_run).
//
// Nothing is filled once a Start or Stop has succeeded in this process. The Hooks then have
// what it was filled with, and perhaps something newer that no field here tells of: a set
// that the running balancer could not program is refused, but staged (l4lb/control), and
// the next Start is to have that one, not the checkpoint's. A repeated Start of a running
// node would put the older set into the balancer that forwards. Caller holds mu.
func (c *checkpoint) fillLocked(hooks Hooks) {
	if c.restored || c.procRun != "" {
		return
	}
	fill := func(f field, what string, have bool, set func() error) {
		if !have || c.given[f] {
			return
		}
		if err := set(); err != nil {
			c.logger.Warn("dataplane: start: not taken from the checkpoint", "what", what, "error", err)
			return
		}
		c.logger.Info("dataplane: start: the control plane has not sent this yet; the last applied one is used", "what", what)
	}
	if found := c.found; found != nil && c.checkAge(found.SavedAt, c.maxAge) == nil {
		fill(fieldDests, "destinations", found.Dests != nil, func() error { return hooks.UpdateDestinations(fromApplied(*found.Dests)) })
	}
	ac, err := c.restorableLocked(c.maxAge)
	if err != nil {
		return
	}
	if h, ok := hooks.(portRouteSetter); ok {
		fill(fieldPortRoutes, "port routes", ac.PortRoutes != nil || ac.FilteredRoutes != nil, func() error { return h.SetPortRoutes(ac.portRoutes()) })
	}
	if h, ok := hooks.(sourceBlockSetter); ok {
		fill(fieldSourceBlocks, "source blocks", ac.SourceBlocks != nil, func() error { return h.SetSourceBlocks(ac.sourceBlocks()) })
	}
	if h, ok := hooks.(portFilterSetter); ok {
		fill(fieldPortFilter, "port filter", ac.PortFilter != nil, func() error { return h.SetPortFilter(*ac.PortFilter) })
	}
}

// recordObjects runs a call that may change what the slots run (a dp_object sync
// or a trial's confirm) and records the sets to restore as they are after it,
// also when it fails: the call may have changed some slots and not others. The
// files no set needs go last, and only if the checkpoint on disk is the new one:
// the old one still names them.
func (c *checkpoint) recordObjects(objects *ObjectManager, call func() error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := call()
	c.cur.Objects = objects.Recorded()
	if c.persistLocked(false, c.isSettledLocked()) {
		if cerr := objects.collect(); cerr != nil {
			c.logger.Error("dp_object: remove unreferenced files", "error", cerr)
		}
	}
	return err
}

// persistLocked writes cur when it differs from the file, or always with force.
// stamp moves SavedAt to now (a settled connection confirms the content); a new
// checkpoint gets now as well. An empty cur removes the file. It reports whether
// the file now says what cur says.
func (c *checkpoint) persistLocked(force, stamp bool) bool {
	if c.cur.empty() {
		if err := os.Remove(c.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			c.logger.Error("dataplane: checkpoint remove", "path", c.path, "error", err)
			return false
		}
		c.persisted = nil
		return true
	}
	body, err := c.cur.body()
	if err != nil {
		c.logger.Error("dataplane: checkpoint encode", "error", err)
		return false
	}
	if !force && bytes.Equal(body, c.persisted) {
		return true
	}
	if stamp || c.cur.SavedAt.IsZero() {
		c.cur.SavedAt = c.now().UTC()
	}
	data, err := json.MarshalIndent(&c.cur, "", "  ")
	if err != nil {
		c.logger.Error("dataplane: checkpoint encode", "error", err)
		return false
	}
	if err := privfile.WriteDurable(c.path, data, 0o600); err != nil {
		c.logger.Error("dataplane: checkpoint write (the node will not restore this change)", "path", c.path, "error", err)
		return false
	}
	c.persisted = body
	return true
}

// markConnected opens a new connection generation and returns it.
func (c *checkpoint) markConnected() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn++
	c.connected = true
	c.session = AppliedConfig{Version: checkpointVersion, DpType: c.dpType}
	c.failed = map[field]bool{}
	c.failedServices = map[string]bool{}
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
	for name := range c.failedServices {
		next.setService(name, c.applied.Services[name])
	}
	// Not taken from the session: a control plane that cannot build the node's set
	// (an ambiguous slot, an unreadable file) sends none, and withdraws nothing. One that declares nothing sends an empty set.
	next.Objects = c.cur.Objects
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
	f, err := privfile.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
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
	slots := map[string]bool{}
	for _, s := range ac.Objects {
		if err := s.check(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if slots[s.Slot] {
			return nil, fmt.Errorf("%s: slot %q repeated", path, s.Slot)
		}
		slots[s.Slot] = true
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
	if err := c.checkAge(c.cur.SavedAt, maxAge); err != nil {
		return nil, err
	}
	ac := c.cur
	return &ac, nil
}

// checkAge says why a checkpoint saved at savedAt is too old to be used, nil if it is not.
func (c *checkpoint) checkAge(savedAt time.Time, maxAge time.Duration) error {
	// Both ways: a clock behind savedAt (no RTC after a reboot) gives a negative
	// age, and a checkpoint stamped by a clock far ahead must not live forever.
	age := c.now().Sub(savedAt)
	if maxAge > 0 && (age > maxAge || -age > maxAge) {
		return fmt.Errorf("%s: saved at %s, %s from now, beyond the %s limit", c.path, savedAt, age.Round(time.Second), maxAge)
	}
	return nil
}

// keepRoutesLocked is routes plus, for each incomplete port, up to Keep of the
// destinations the checkpoint has for it that are neither in routes nor in Drop, and are on
// one of Nodes if the checkpoint knows on which node they are. So a set that the control plane
// sends before it knows every node takes none away from an l4lb that does not run,
// nor from one whose agent has just restarted, for which only the file knows them. A
// checkpoint too old to be restored gives nothing, nor does a route that closes its port
// (to 0.0.0.0, which this agent was sent when it did not know source policies).
func (c *checkpoint) keepRoutesLocked(routes []PortRoute, incomplete []*pb.IncompletePort) []PortRoute {
	if len(incomplete) == 0 {
		return routes
	}
	ac, err := c.restorableLocked(c.maxAge)
	if err != nil {
		return routes
	}
	had, _ := ac.portRoutes()
	for _, p := range incomplete {
		keep := p.Keep
		for _, r := range had {
			if keep == 0 {
				break
			}
			if r.Proto != p.Proto || uint32(r.Port) != p.Port || r.Dest.IPAddr.IsUnspecified() ||
				slices.Contains(p.Drop, r.Dest.IPAddr.String()) ||
				len(p.Nodes) > 0 && r.Node != "" && !slices.Contains(p.Nodes, r.Node) ||
				slices.ContainsFunc(routes, func(n PortRoute) bool {
					return n.Proto == r.Proto && n.Port == r.Port && n.Dest.IPAddr == r.Dest.IPAddr
				}) {
				continue
			}
			routes = append(routes, r)
			keep--
		}
	}
	return routes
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
		if err == nil {
			c.applied.Services = ac.Services
			c.restored = true
		}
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
// destinations, remotes, port routes, source blocks, port filter, balancer object, dp_object sets (those of
// objects, which was seeded from ac; nil: the agent has none), BGP speaker, the agent's own
// services (services; nil: it records none), then Start when the checkpoint says running. The first failing step stops the replay before Start,
// so a partly restored config is never started.
func restoreOrder(ctx context.Context, hooks Hooks, fileDir string, objects *ObjectManager, services *ServiceRecord, ac *AppliedConfig) error {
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
	if ac.PortRoutes != nil || ac.FilteredRoutes != nil {
		setter, ok := hooks.(portRouteSetter)
		if !ok {
			return fmt.Errorf("restore port routes: this node does not support port routes")
		}
		routes, policies := ac.portRoutes()
		if err := setter.SetPortRoutes(routes, policies); err != nil {
			return fmt.Errorf("restore port routes: %w", err)
		}
	}
	if ac.SourceBlocks != nil {
		setter, ok := hooks.(sourceBlockSetter)
		if !ok {
			return fmt.Errorf("restore source blocks: this node does not support source blocks")
		}
		if err := setter.SetSourceBlocks(ac.sourceBlocks()); err != nil {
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
	if objects != nil {
		if err := objects.restore(); err != nil {
			return fmt.Errorf("restore objects: %w", err)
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
	if services != nil {
		if err := services.replay(ctx, ac); err != nil {
			return fmt.Errorf("restore services: %w", err)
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
func startCheckpoint(ctx context.Context, cfg Config, fileDir string, objects *ObjectManager, logger *slog.Logger) *checkpoint {
	if _, ok := cfg.Hooks.(Restorable); !ok {
		return nil
	}
	path := CheckpointPath(cfg)
	// Temp files a crash left behind hold the secret too.
	privfile.RemoveTemps(path)
	if cfg.Restore.After <= 0 {
		// Disabled: keep no copy of the shared secret at rest.
		if err := os.Remove(path); err == nil {
			logger.Info("dataplane: restore disabled; removed the checkpoint", "path", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			logger.Warn("dataplane: restore disabled; could not remove the checkpoint", "path", path, "error", err)
		}
		return nil
	}
	cp := newCheckpoint(path, cfg.Hooks.DpType(), cfg.Services, time.Now, logger)
	cp.maxAge = cfg.Restore.MaxAge
	if cfg.Services != nil {
		cfg.Services.cp = cp
	}
	objects.seed(cp.cur.Objects)
	safe.Go(logger, "checkpoint-restore", func() {
		t := time.NewTimer(cfg.Restore.After)
		defer t.Stop()
		restored := cp.waitAndRestore(ctx, t.C, func() <-chan time.Time { return time.After(cfg.Restore.After) }, cfg.Restore.MaxAge,
			func(ac *AppliedConfig) error { return restoreOrder(ctx, cfg.Hooks, fileDir, objects, cfg.Services, ac) })
		if restored && cfg.Restore.Restored != nil {
			cfg.Restore.Restored()
		}
	})
	return cp
}

// RefreshInterval is how often a connected agent re-stamps what it restores
// from, so that a record confirmed by a long-lived connection does not age past
// maxAge: a quarter of maxAge, within [1m, 1h].
func RefreshInterval(maxAge time.Duration) time.Duration {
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
// plane stays unreachable (restoreOrder), the dp_object sets through objects (nil:
// the agent has no slots), without the sections of the agent's own services.
// Exported for agents' tests.
func RestoreCheckpoint(ctx context.Context, hooks Hooks, fileDir string, objects *ObjectManager, ac *AppliedConfig) error {
	if objects != nil {
		objects.seed(ac.Objects)
	}
	return restoreOrder(ctx, hooks, fileDir, objects, nil, ac)
}
