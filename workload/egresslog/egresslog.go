// Package egresslog keeps on a workload node whose the egress sessions of its
// pod-network containers were: which container sent from the node's address and a
// port at a given time (docs/egress-owner.md).
//
// The directory holds one series of segment files for each sandbox, with one JSON
// line for each session that is over, and state.json. The sessions that are not
// over are the caller's (netdp's session table). What is known to be missing is
// kept too, so that Find can tell "nobody" from "not known".
//
// The files are written by a goroutine of the Log's own: no method but Open, Find and
// Flush waits for the disk. Until the sessions, the gaps and the owners are in the files,
// Behind says so. It does not for the table and the address: the node may stop for
// good between the first sessions of a table and the first state that names it. If the
// state named no table before, the next process does not see that they are lost.
package egresslog

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/internal/privfile"
)

// Owner is the pod that has a pod IP.
type Owner struct {
	Container string     `json:"container"`
	Sandbox   string     `json:"sandbox"`
	PodIP     netip.Addr `json:"pod_ip"`
	Ifindex   uint32     `json:"ifindex,omitempty"` // its host veth, in the boot Boot
	Boot      string     `json:"boot,omitempty"`
	// Unsure: another pod may have had the address since (UseTable).
	Unsure bool `json:"unsure,omitempty"`
}

// Session is one egress session: PodIP:PodPort left as Addr:Port to Remote.
type Session struct {
	Owner   Owner // Container "": not known whose
	Proto   uint8
	PodPort uint16
	Addr    netip.Addr
	Port    uint16
	Remote  netip.AddrPort
	// First is when it began (zero: not known), Last when the pod last sent, to
	// about a second, and Until the latest that it can have sent.
	First, Last, Until time.Time
	// Moved: it was on another port at first, not known which.
	Moved bool
	// Open: it is not over.
	Open bool
}

// Options are the limits of a Log.
type Options struct {
	// MaxBytes is the size of all segments together. When they exceed it, the
	// oldest of the container that has the most goes, so a container that opens many
	// sessions pushes out its own and no other's.
	MaxBytes int64
	// Keep is how long a segment stays after its last session. A segment takes
	// sessions for a thirtieth of that, so none stays much longer.
	Keep time.Duration
	// SegmentBytes is the size at which a segment is full (0: 1 MiB).
	SegmentBytes int64
	// Logger is told of what could not be written (nil: nobody).
	Logger *slog.Logger
}

const (
	stateFile    = "state.json"
	stateVersion = 1
	segSuffix    = ".jsonl"
	// maxGaps bounds the gaps kept; the two oldest become one beyond it.
	maxGaps = 100
	// maxAddrs bounds the addresses remembered.
	maxAddrs = 8
	// blockBytes is what a file is counted in, so that many small ones count too.
	blockBytes = 4096
	// maxFound bounds what Find returns.
	maxFound = 500
	// maxPending bounds the sessions that wait for the disk, about 250 bytes each: twice
	// netdp's session table, all of which can be over at once.
	maxPending = 2 * 65536
)

// Gap is a time in which sessions may have been that are not recorded.
type Gap struct {
	From  time.Time `json:"from"` // zero: any time before To
	To    time.Time `json:"to"`
	Lost  int       `json:"lost,omitempty"` // sessions known to be missing
	Cause string    `json:"cause"`
}

type state struct {
	Version int `json:"version"`
	// Since is the start of the record: nothing before it is known.
	Since time.Time `json:"since"`
	table
	// Addrs are the addresses the sessions leave from: now, and before.
	Addrs  []netip.Addr         `json:"addrs"`
	Addrs6 []netip.Addr         `json:"addrs6,omitempty"` // likewise, of the sessions over IPv6
	Owners map[netip.Addr]Owner `json:"owners"`           // by pod IP, the last one each
	Gaps   []Gap                `json:"gaps"`
	// Removed is until when each container's sessions were removed to make room.
	Removed map[string]time.Time `json:"removed"`
}

// table is the session table in use (Table ""; none), and Checkpoint when it was last
// seen, with Open sessions, the oldest from Oldest (zero: not known).
type table struct {
	Table      string    `json:"table"`
	Checkpoint time.Time `json:"checkpoint"`
	Open       int       `json:"open"`
	Oldest     time.Time `json:"oldest"`
}

// gap is what is missing when the table is gone unrecorded by the time now.
func (t *table) gap(now time.Time) Gap {
	g := Gap{From: t.Checkpoint, To: now, Lost: t.Open, Cause: "the node restarted, or its sessions were lost with the datapath"}
	if t.Open > 0 && t.Oldest.Before(g.From) {
		g.From = t.Oldest
	}
	return g
}

type segment struct {
	name string
	head header
	size int64
	born time.Time // when this process made it
	last time.Time // when it was last written
}

func (s *segment) disk() int64 { return (s.size + blockBytes - 1) / blockBytes * blockBytes }

// header is the first line of a segment: what its sessions have in common.
type header struct {
	Container string     `json:"container"`
	Sandbox   string     `json:"sandbox"`
	PodIP     netip.Addr `json:"pod_ip"`
	Addr      netip.Addr `json:"addr"`
}

// size is how long the header is in a file.
func (h header) size() int64 {
	b, _ := json.Marshal(h)
	return int64(len(b)) + 1
}

// line is one session of a segment. Times are Unix milliseconds, Until rounded up.
type line struct {
	Proto   uint8          `json:"proto"`
	PodPort uint16         `json:"pod_port"`
	Port    uint16         `json:"port"`
	Remote  netip.AddrPort `json:"remote"`
	First   int64          `json:"first,omitempty"`
	Last    int64          `json:"last"`
	Until   int64          `json:"until"`
	Moved   bool           `json:"moved,omitempty"`
}

// Log is the record of one node. One process uses a directory at a time.
type Log struct {
	dir string
	opt Options

	// mu is not held while a file is read or written.
	mu   sync.Mutex
	st   state
	segs []*segment // the oldest first
	lost uint64
	// pending are the sessions that wait to be written, the last from the time at, and
	// writing those that the writer has taken and not written yet.
	pending []Session
	at      time.Time
	writing map[header][]Session
	expire  time.Time // Expire was called with it (zero: done)
	// changed counts the gaps and owners that the state file must have, saved is up to
	// which it has them, and savedTable the table it has.
	changed, saved uint64
	savedTable     table
	// dirty: there is something to write. idle is closed when the writer ends (nil: none runs).
	dirty bool
	idle  chan struct{}
	err   error // of the writer's last pass

	// The writer's own. It alone changes segs and what they point at, with mu.
	cur map[header]*segment // those that take more
	seq int
	// stubs are the files of removed segments, cut to their header, whose removal is
	// not in the state file.
	stubs []string
}

// Open opens the log in dir, which it creates if missing (0700). A state file it
// cannot read is put aside and the record begins anew: err is nil then, and warn
// says why.
func Open(dir string, opt Options, now time.Time) (l *Log, warn, err error) {
	if opt.SegmentBytes <= 0 {
		opt.SegmentBytes = 1 << 20
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("egress log: %w", err)
	}
	l = &Log{dir: dir, opt: opt, cur: map[header]*segment{}}
	path := filepath.Join(dir, stateFile)
	privfile.RemoveTemps(path)
	if warn = l.readState(path); warn != nil {
		if err := os.Rename(path, path+".bad"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("egress log: %w", err)
		}
	}
	if warn != nil || l.st.Since.IsZero() {
		l.st = state{Since: now}
	}
	if l.st.Since.After(now) {
		l.st.Since = now // the clock was ahead
	}
	// What Expire removed, should it not have been able to save that.
	if limit := now.Add(-opt.Keep); l.st.Since.Before(limit) {
		l.st.Since = limit
	}
	if l.st.Owners == nil {
		l.st.Owners = map[netip.Addr]Owner{}
	}
	if l.st.Removed == nil {
		l.st.Removed = map[string]time.Time{}
	}
	entries, err := os.ReadDir(dir) // sorted by name: the oldest first
	if err != nil {
		return nil, nil, fmt.Errorf("egress log: %w", err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), segSuffix) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return nil, nil, fmt.Errorf("egress log: %w", err)
		}
		s := &segment{name: e.Name(), size: info.Size(), last: info.ModTime()}
		// Without a header it is still counted, and Find reports it.
		if l.scan(s, func(h header) bool { s.head = h; return false }, nil) == nil && s.size == s.head.size() {
			// makeRoom could not save that it removed the sessions.
			if s.last.After(l.st.Removed[s.head.Container]) {
				l.st.Removed[s.head.Container] = s.last
			}
			l.stubs = append(l.stubs, s.name)
			continue
		}
		l.segs = append(l.segs, s)
	}
	return l, warn, l.save()
}

func (l *Log) readState(path string) error {
	f, err := privfile.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	var st state
	if err := json.NewDecoder(f).Decode(&st); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if st.Version != stateVersion {
		return fmt.Errorf("%s: version %d, want %d", path, st.Version, stateVersion)
	}
	l.st = st
	return nil
}

// wakeLocked has the writer write what there is, or try again what it could not.
func (l *Log) wakeLocked() {
	l.dirty = true
	if l.idle == nil {
		l.idle = make(chan struct{})
		go l.write()
	}
}

// write is the writer: it runs until there is nothing to write. What fails is not
// tried again before the next change.
func (l *Log) write() {
	for {
		l.mu.Lock()
		if !l.dirty {
			close(l.idle)
			l.idle = nil
			l.mu.Unlock()
			return
		}
		l.dirty = false
		for _, s := range l.pending {
			h := header{Container: s.Owner.Container, Sandbox: s.Owner.Sandbox, PodIP: s.Owner.PodIP, Addr: s.Addr}
			if l.writing == nil {
				l.writing = map[header][]Session{}
			}
			l.writing[h] = append(l.writing[h], s)
		}
		l.pending = nil
		headers, at, expire := slices.Collect(maps.Keys(l.writing)), l.at, l.expire
		l.expire = time.Time{}
		l.mu.Unlock()

		var errs []error
		if !expire.IsZero() {
			errs = append(errs, l.expireSegments(expire))
		}
		for _, h := range headers {
			errs = append(errs, l.writeSessions(h, at))
		}
		errs = append(errs, l.makeRoom(), l.save())
		err := errors.Join(errs...)
		if err != nil && l.opt.Logger != nil {
			l.opt.Logger.Warn("egress log: not all is written", "error", err)
		}
		l.mu.Lock()
		l.err = err
		l.mu.Unlock()
	}
}

// Flush waits until the writer has nothing left to do, and returns what it could not
// do in its last pass.
func (l *Log) Flush(ctx context.Context) error {
	for {
		l.mu.Lock()
		idle, err := l.idle, l.err
		l.mu.Unlock()
		if idle == nil {
			return err
		}
		select {
		case <-idle:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// save writes the state file. While sessions wait to be written it keeps the table as it
// was: a later one no longer counts them as open, and should they be lost, the next
// process would not know of them.
func (l *Log) save() error {
	l.mu.Lock()
	st, changed := l.st, l.changed
	st.Version = stateVersion
	if len(l.pending)+len(l.writing) > 0 {
		st.table = l.savedTable
	}
	b, err := json.Marshal(&st)
	l.mu.Unlock()
	if err == nil {
		err = privfile.WriteDurable(filepath.Join(l.dir, stateFile), b, 0o600)
	}
	if err != nil {
		return fmt.Errorf("egress log: state: %w", err)
	}
	l.mu.Lock()
	l.saved, l.savedTable = changed, st.table
	l.mu.Unlock()
	l.stubs = slices.DeleteFunc(l.stubs, func(name string) bool {
		err := os.Remove(filepath.Join(l.dir, name))
		return err == nil || errors.Is(err, os.ErrNotExist)
	})
	return nil
}

// Behind: the files lack sessions that are over, or that some are missing, or whose a
// pod IP is. If the process ends now, the next one does not know.
func (l *Log) Behind() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.pending)+len(l.writing) > 0 || l.changed > l.saved
}

// Lost is how many sessions are known to be missing from the record since the
// process started (0 for a nil Log).
func (l *Log) Lost() uint64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lost
}

func (l *Log) gapLocked(g Gap) {
	l.lost += uint64(g.Lost)
	l.changed++
	l.st.Gaps = append(l.st.Gaps, g)
	if n := len(l.st.Gaps); n > maxGaps {
		a, b := l.st.Gaps[0], l.st.Gaps[1]
		if b.From.Before(a.From) {
			a.From = b.From
		}
		if b.To.After(a.To) {
			a.To = b.To
		}
		a.Lost += b.Lost
		if a.Cause != b.Cause {
			a.Cause = "several causes"
		}
		l.st.Gaps = append([]Gap{a}, l.st.Gaps[2:]...)
	}
}

// UseTable says which session table is in use. When it is another one than
// before and EndTable was not called for that, its sessions are gone unrecorded.
// So may be some of the same one when it is not intact: something else than this
// log's user took sessions out of it. adopted: this process did not make the
// table. If that one is not intact, the owners are Unsure until they are set again.
func (l *Log) UseTable(id string, intact, adopted bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.st.Table == id && intact {
		return
	}
	if adopted && !intact {
		for ip, o := range l.st.Owners {
			o.Unsure = true
			l.st.Owners[ip] = o
		}
	}
	if l.st.Table != "" || adopted && !intact && !l.st.Checkpoint.IsZero() {
		g := l.st.gap(now)
		if l.st.Table == id || l.st.Table == "" {
			g.Lost, g.Cause = 0, "an agent ran that did not record them, or could not save what it knew"
		}
		l.gapLocked(g)
	}
	l.st.table = table{Table: id, Checkpoint: now}
	l.wakeLocked()
}

// EndTable says that every session of the table is recorded and the table is gone.
func (l *Log) EndTable(id string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.st.Table != "" && l.st.Table != id {
		return // of another one: UseTable finds the gap
	}
	l.st.table = table{Checkpoint: now}
	l.wakeLocked()
}

// Checkpoint notes that the table holds open sessions, the oldest from oldest
// (zero: not known).
func (l *Log) Checkpoint(now time.Time, open int, oldest time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.st.Checkpoint, l.st.Open, l.st.Oldest = now, open, oldest
	l.wakeLocked()
}

// Expire removes what is older than the log keeps.
func (l *Log) Expire(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expire = now
	l.wakeLocked()
}

func (l *Log) expireSegments(now time.Time) error {
	for h, s := range l.cur {
		if now.Sub(s.born) >= l.opt.Keep/30 {
			delete(l.cur, h)
		}
	}
	limit := now.Add(-l.opt.Keep)
	var errs []error
	for _, s := range slices.Clone(l.segs) {
		if s.last.Before(limit) {
			if err := l.remove(s); err != nil {
				errs = append(errs, err)
				continue
			}
			l.mu.Lock()
			if s.last.After(l.st.Since) {
				l.st.Since = s.last
			}
			l.mu.Unlock()
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.st.Gaps = slices.DeleteFunc(l.st.Gaps, func(g Gap) bool { return g.To.Before(l.st.Since) || g.To.Before(limit) })
	for c, t := range l.st.Removed {
		if t.Before(l.st.Since) || t.Before(limit) {
			delete(l.st.Removed, c)
		}
	}
	return errors.Join(errs...)
}

// Addr is the address the sessions over IPv4 leave from (invalid: not set yet).
func (l *Log) Addr() netip.Addr { return l.firstOf(&l.st.Addrs) }

// Addr6 is Addr of the sessions over IPv6.
func (l *Log) Addr6() netip.Addr { return l.firstOf(&l.st.Addrs6) }

func (l *Log) firstOf(addrs *[]netip.Addr) netip.Addr {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(*addrs) == 0 {
		return netip.Addr{}
	}
	return (*addrs)[0]
}

// Addrs is Addr and those before it, the latest first, then the same of Addr6.
func (l *Log) Addrs() []netip.Addr {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Concat(l.st.Addrs, l.st.Addrs6)
}

// SetAddr sets Addr, or Addr6 if a is an IPv6 address.
func (l *Log) SetAddr(a netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	addrs := &l.st.Addrs
	if a.Is6() {
		addrs = &l.st.Addrs6
	}
	if len(*addrs) > 0 && (*addrs)[0] == a {
		return
	}
	rest := slices.DeleteFunc(slices.Clone(*addrs), func(o netip.Addr) bool { return o == a })
	*addrs = append([]netip.Addr{a}, rest[:min(len(rest), maxAddrs-1)]...)
	l.wakeLocked()
}

// Owner is the pod that has podIP, or had it last.
func (l *Log) Owner(podIP netip.Addr) (Owner, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	o, ok := l.st.Owners[podIP]
	return o, ok
}

// SetOwners notes the pods of the pod IPs in owners. The other pod IPs keep theirs.
func (l *Log) SetOwners(owners []Owner) {
	l.mu.Lock()
	defer l.mu.Unlock()
	changed := false
	for _, o := range owners {
		if l.st.Owners[o.PodIP] != o {
			l.st.Owners[o.PodIP] = o
			changed = true
		}
	}
	if changed {
		l.changed++
		l.wakeLocked()
	}
}

// Append records sessions that are over. Those that cannot be written, or for which the
// disk is too far behind, become a gap.
func (l *Log) Append(ss []Session, now time.Time) {
	if len(ss) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range ss {
		if s.Moved {
			l.lost++
		}
	}
	waiting := len(l.pending)
	for _, g := range l.writing {
		waiting += len(g)
	}
	room := min(len(ss), max(maxPending-waiting, 0))
	l.pending = append(l.pending, ss[:room]...)
	l.at = now
	if left := ss[room:]; len(left) > 0 {
		l.gapLocked(notWritten("some containers", left))
	}
	l.wakeLocked()
}

// notWritten is the gap that the sessions leave.
func notWritten(whose string, ss []Session) Gap {
	g := Gap{From: ss[0].First, To: ss[0].Until, Lost: len(ss), Cause: fmt.Sprintf("sessions of %s could not be written", whose)}
	for _, s := range ss {
		if s.First.Before(g.From) {
			g.From = s.First
		}
		if s.Until.After(g.To) {
			g.To = s.Until
		}
	}
	return g
}

// writeSessions writes the sessions of h in writing.
func (l *Log) writeSessions(h header, now time.Time) error {
	for {
		l.mu.Lock()
		ss := l.writing[h]
		l.mu.Unlock()
		if len(ss) == 0 {
			return nil
		}
		if err := l.writeSegment(h, ss, now); err != nil {
			return err
		}
	}
}

// writeSegment writes the first of ss that fit into the segment of h, at least one, and
// takes them out of writing. If that fails, all go, and leave a gap.
func (l *Log) writeSegment(h header, ss []Session, now time.Time) error {
	seg := l.cur[h]
	made := seg == nil
	if made {
		l.seq++
		seg = &segment{name: fmt.Sprintf("%013d-%06d%s", now.UnixMilli(), l.seq, segSuffix), head: h, born: now}
	}
	b, n, err := l.encode(seg, made, ss)
	written := 0
	path := filepath.Join(l.dir, seg.name)
	if err == nil {
		flags := os.O_WRONLY | os.O_APPEND
		if made {
			flags |= os.O_CREATE | os.O_EXCL
		}
		written, err = l.appendFile(path, flags, b)
	}
	if err != nil && made && written == 0 {
		_ = os.Remove(path)
	}
	full := seg.size+int64(written) >= l.opt.SegmentBytes
	if err != nil || full {
		delete(l.cur, h) // after a failure its end may be half a line
	} else {
		l.cur[h] = seg
	}
	// At once, so that Find has each session either from writing or from the segment.
	l.mu.Lock()
	defer l.mu.Unlock()
	seg.size += int64(written)
	seg.last = now
	if made && written > 0 {
		l.segs = append(l.segs, seg)
	}
	if err != nil {
		l.gapLocked(notWritten(cmp.Or(h.Container, "?"), ss))
		delete(l.writing, h)
		return fmt.Errorf("egress log: %w", err)
	}
	if l.writing[h] = ss[n:]; n == len(ss) {
		delete(l.writing, h)
	}
	return nil
}

// encode is what to add to seg, which is empty if made, for the first n of ss.
func (l *Log) encode(seg *segment, made bool, ss []Session) (b []byte, n int, err error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	if made {
		if err := enc.Encode(seg.head); err != nil {
			return nil, 0, err
		}
	}
	for _, s := range ss {
		if n > 0 && seg.size+int64(buf.Len()) >= l.opt.SegmentBytes {
			break
		}
		ln := line{Proto: s.Proto, PodPort: s.PodPort, Port: s.Port, Remote: s.Remote,
			Last: s.Last.UnixMilli(), Until: s.Until.Add(time.Millisecond - 1).UnixMilli(), Moved: s.Moved}
		if !s.First.IsZero() {
			ln.First = s.First.UnixMilli()
		}
		if err := enc.Encode(ln); err != nil {
			return nil, 0, err
		}
		n++
	}
	return buf.Bytes(), n, nil
}

func (l *Log) appendFile(path string, flags int, b []byte) (int, error) {
	f, err := os.OpenFile(path, flags|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := f.Write(b)
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil && flags&os.O_CREATE != 0 {
		var d *os.File
		if d, err = os.Open(l.dir); err == nil {
			err = errors.Join(d.Sync(), d.Close())
		}
	}
	return n, err
}

func (l *Log) remove(s *segment) error {
	if err := os.Remove(filepath.Join(l.dir, s.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("egress log: %w", err)
	}
	l.forget(s)
	return nil
}

func (l *Log) forget(s *segment) {
	if l.cur[s.head] == s {
		delete(l.cur, s.head)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.segs = slices.DeleteFunc(l.segs, func(o *segment) bool { return o == s })
}

// cut is remove for when the state file cannot be written, as on a
// full disk: the header stays, and says to the next process what is gone.
func (l *Log) cut(s *segment) error {
	path := filepath.Join(l.dir, s.name)
	if err := os.Truncate(path, min(s.size, s.head.size())); err != nil {
		return fmt.Errorf("egress log: %w", err)
	}
	_ = os.Chtimes(path, s.last, s.last) // else it says that more is gone
	l.forget(s)
	l.stubs = append(l.stubs, s.name)
	return nil
}

// makeRoom removes segments until the rest is within MaxBytes.
func (l *Log) makeRoom() error {
	var total int64
	per := map[string]int64{}
	for _, s := range l.segs {
		total += s.disk()
		per[s.head.Container] += s.disk()
	}
	var victims []*segment
	left := slices.Clone(l.segs)
	for total > l.opt.MaxBytes && len(left) > 0 {
		var most string
		first := true
		for c, n := range per {
			if first || n > per[most] || n == per[most] && c < most {
				most, first = c, false
			}
		}
		i := slices.IndexFunc(left, func(s *segment) bool { return s.head.Container == most })
		s := left[i]
		left = slices.Delete(left, i, i+1)
		victims = append(victims, s)
		l.mu.Lock()
		if s.last.After(l.st.Removed[most]) {
			l.st.Removed[most] = s.last
		}
		l.mu.Unlock()
		total -= s.disk()
		if per[most] -= s.disk(); per[most] <= 0 {
			delete(per, most)
		}
	}
	if len(victims) == 0 {
		return nil
	}
	// Noted before they go: a crash in between leaves it said, not hidden.
	remove := l.remove
	if l.save() != nil {
		remove = l.cut
	}
	var errs []error
	for _, s := range victims {
		errs = append(errs, remove(s))
	}
	return errors.Join(errs...) // the writer saves the state after this: there may be room now
}

// Query asks who sent from Addr between From and To.
type Query struct {
	Addr     netip.AddrPort
	From, To time.Time
	// Remote narrows it to one destination (invalid: all; port 0: all its ports).
	Remote netip.AddrPort
	Proto  uint8 // 0: all
}

// Result is what Find found.
type Result struct {
	// KnownAddr: the node sends from the address asked for, or did.
	KnownAddr bool
	Sessions  []Session // the earliest first
	// Unknown says, one reason each, why a session of that time may be missing
	// from Sessions.
	Unknown []string
}

func (q *Query) matches(s *Session) bool {
	return s.Addr == q.Addr.Addr() && q.overlaps(s) && s.Port == q.Addr.Port()
}

// overlaps is matches but for the node's address and port.
func (q *Query) overlaps(s *Session) bool {
	if s.Until.Before(q.From) || s.First.After(q.To) || q.Proto != 0 && s.Proto != q.Proto {
		return false
	}
	return !q.Remote.IsValid() || s.Remote.Addr() == q.Remote.Addr() && (q.Remote.Port() == 0 || s.Remote.Port() == q.Remote.Port())
}

// Find returns the sessions that match q: of the recorded ones and of open, the
// caller's sessions that are not over. noTable: the caller has no session table to find
// those in. If the log knows of one, it is lost, or not to be read for now.
func (l *Log) Find(ctx context.Context, q Query, open []Session, noTable bool) (Result, error) {
	l.mu.Lock()
	st := l.st
	st.Addrs, st.Gaps, st.Removed = slices.Concat(st.Addrs, st.Addrs6), slices.Clone(st.Gaps), maps.Clone(st.Removed)
	segs := make([]segment, len(l.segs))
	for i, s := range l.segs {
		segs[i] = *s
	}
	waiting := slices.Clone(l.pending)
	for _, ss := range l.writing {
		waiting = append(waiting, ss...)
	}
	l.mu.Unlock()
	if noTable && st.Table != "" {
		st.Gaps = append(st.Gaps, st.gap(time.Now()))
	}
	var r Result
	r.KnownAddr = slices.Contains(st.Addrs, q.Addr.Addr())
	more, moved := 0, map[string]bool{}
	take := func(s Session) {
		if s.Moved && s.Addr == q.Addr.Addr() && q.overlaps(&s) && !moved[s.Owner.Container] {
			moved[s.Owner.Container] = true
			r.Unknown = append(r.Unknown, fmt.Sprintf("%s: had a session to %s in that time that was on another port before %d, not known which",
				cmp.Or(s.Owner.Container, "?"), s.Remote, s.Port))
		}
		if !q.matches(&s) {
			return
		}
		if len(r.Sessions) == maxFound {
			more++
			return
		}
		r.Sessions = append(r.Sessions, s)
	}
	for _, s := range slices.Concat(open, waiting) {
		take(s)
	}
	for i := range segs {
		seg := &segs[i]
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		if seg.head.Addr == q.Addr.Addr() {
			r.KnownAddr = true
		}
		// A session is written once it is over; the hour is for a clock that was set.
		if seg.last.Before(q.From.Add(-time.Hour)) || seg.head.Addr.IsValid() && seg.head.Addr != q.Addr.Addr() {
			continue
		}
		var head header
		err := l.scan(seg, func(h header) bool { head = h; return true }, func(ln line) {
			s := Session{
				Owner: Owner{Container: head.Container, Sandbox: head.Sandbox, PodIP: head.PodIP},
				Proto: ln.Proto, PodPort: ln.PodPort, Addr: head.Addr, Port: ln.Port, Remote: ln.Remote,
				Last: time.UnixMilli(ln.Last), Until: time.UnixMilli(ln.Until), Moved: ln.Moved,
			}
			if ln.First != 0 {
				s.First = time.UnixMilli(ln.First)
			}
			take(s)
		})
		if err != nil {
			r.Unknown = append(r.Unknown, fmt.Sprintf("%s: a part of the record cannot be read: %v", cmp.Or(seg.head.Container, "?"), err))
		}
	}
	ts := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	if more > 0 {
		r.Unknown = append(r.Unknown, fmt.Sprintf("%d more sessions match", more))
	}
	if q.From.Before(st.Since) {
		r.Unknown = append(r.Unknown, "the record begins at "+ts(st.Since))
	}
	for c, t := range st.Removed {
		if !q.From.After(t) {
			r.Unknown = append(r.Unknown, fmt.Sprintf("%s: sessions that ended before %s were removed to make room", cmp.Or(c, "?"), ts(t)))
		}
	}
	for _, g := range st.Gaps {
		if q.From.After(g.To) || q.To.Before(g.From) {
			continue
		}
		from := "before"
		if !g.From.IsZero() {
			from = "from " + ts(g.From) + " to"
		}
		r.Unknown = append(r.Unknown, fmt.Sprintf("sessions %s %s may be missing (%d known to be): %s", from, ts(g.To), g.Lost, g.Cause))
	}
	slices.Sort(r.Unknown)
	slices.SortStableFunc(r.Sessions, func(a, b Session) int { return a.First.Compare(b.First) })
	return r, nil
}

// scan reads a segment, as far as it was written when s was read: its header, and
// unless head returns false every session.
func (l *Log) scan(s *segment, head func(header) bool, each func(line)) error {
	f, err := os.Open(filepath.Join(l.dir, s.name))
	if err != nil {
		return err
	}
	defer f.Close()
	r, left := bufio.NewReader(io.LimitReader(f, s.size)), s.size
	for i := 0; ; i++ {
		b, err := r.ReadBytes('\n')
		left -= int64(len(b))
		if err == io.EOF && len(b) == 0 && i > 0 && left == 0 { // else it was cut meanwhile
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: line %d: %w", s.name, i+1, err)
		}
		if i == 0 {
			var h header
			if err := json.Unmarshal(b, &h); err != nil {
				return fmt.Errorf("%s: header: %w", s.name, err)
			}
			if !head(h) {
				return nil
			}
			continue
		}
		var ln line
		if err := json.Unmarshal(b, &ln); err != nil {
			return fmt.Errorf("%s: line %d: %w", s.name, i+1, err)
		}
		each(ln)
	}
}
