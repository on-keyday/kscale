package reqlog

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Inserter stores records in the collecting database. Insert must be idempotent
// per Record.ID: a batch whose success was not yet recorded is sent again.
type Inserter interface {
	Insert(ctx context.Context, rs []Record) error
	// Ping reports whether the database is reachable — how a failed batch tells a
	// down database (retry later) from a record it refuses (skip that record).
	Ping(ctx context.Context) error
}

// Pruner drops records older than the retention.
type Pruner interface {
	Prune(ctx context.Context, keepDays int) error
}

// Shipper copies the FileSink's records into the database. The JSON lines on disk
// stay the source of truth: the shipper keeps its position (file identity +
// offset) in <dir>/ship.state, so a down database, a restart or a rotation loses
// nothing that is still on disk.
type Shipper struct {
	Dir      string
	Ins      Inserter
	Batch    int           // records per insert; 0 = 200
	Interval time.Duration // between rounds; 0 = 5s
	KeepDays int           // retention passed to a Pruner; 0 = 90
	Logger   *slog.Logger
}

type shipState struct {
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
	Off int64  `json:"off"`
}

func (s *Shipper) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.New(slog.DiscardHandler)
}

func (s *Shipper) statePath() string { return filepath.Join(s.Dir, "ship.state") }

func (s *Shipper) loadState() shipState {
	var st shipState
	if b, err := os.ReadFile(s.statePath()); err == nil {
		json.Unmarshal(b, &st)
	}
	return st
}

func (s *Shipper) saveState(st shipState) error {
	b, _ := json.Marshal(st)
	tmp := s.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, s.statePath())
}

func fileID(path string) (dev, ino uint64, ok bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, 0, false
	}
	st, isUnix := fi.Sys().(*syscall.Stat_t)
	if !isUnix {
		return 0, 0, false
	}
	return uint64(st.Dev), st.Ino, true
}

// ShipOnce sends what was written since the last round and returns how many
// records went in. An error means the database is down; the position stays put.
func (s *Shipper) ShipOnce(ctx context.Context) (int, error) {
	st := s.loadState()
	cur := filepath.Join(s.Dir, "requests.jsonl")
	old := cur + ".1"
	total := 0

	// Finish the rotated file first if it is the one we were reading — or, on the
	// very first round, backfill it whole.
	if odev, oino, ok := fileID(old); ok && ((st.Ino == oino && st.Dev == odev) || st.Ino == 0) {
		from := st.Off
		if st.Ino == 0 {
			from = 0
		}
		n, _, err := s.shipFile(ctx, old, from, func(off int64) error {
			return s.saveState(shipState{Dev: odev, Ino: oino, Off: off})
		})
		total += n
		if err != nil {
			return total, err
		}
		st = shipState{} // the current file starts from 0
	}
	cdev, cino, ok := fileID(cur)
	if !ok {
		return total, nil
	}
	if st.Ino != cino || st.Dev != cdev {
		st = shipState{Dev: cdev, Ino: cino}
	}
	n, _, err := s.shipFile(ctx, cur, st.Off, func(off int64) error {
		return s.saveState(shipState{Dev: cdev, Ino: cino, Off: off})
	})
	return total + n, err
}

// shipFile sends the complete lines of path from off, calling save with the new
// offset after every stored batch.
func (s *Shipper) shipFile(ctx context.Context, path string, off int64, save func(int64) error) (int, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, off, nil
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return 0, off, err
	}
	batch := s.Batch
	if batch <= 0 {
		batch = 200
	}
	r := bufio.NewReader(f)
	var recs []Record
	pos, end := off, off
	shipped := 0
	flush := func() error {
		if len(recs) == 0 {
			if end != off {
				off = end
				return save(off)
			}
			return nil
		}
		n, err := s.insert(ctx, recs)
		shipped += n
		if err != nil {
			return err
		}
		recs = recs[:0]
		off = end
		return save(off)
	}
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			break // EOF, or a line still being written: left for the next round
		}
		pos += int64(len(line))
		var rec Record
		if jerr := json.Unmarshal(line, &rec); jerr != nil {
			s.logger().Warn("reqlog: skipping an unreadable line", "file", path, "offset", pos-int64(len(line)), "error", jerr)
		} else {
			recs = append(recs, rec.sanitized())
		}
		end = pos
		if len(recs) >= batch {
			if err := flush(); err != nil {
				return shipped, off, err
			}
		}
	}
	if err := flush(); err != nil {
		return shipped, off, err
	}
	return shipped, off, nil
}

// insert stores recs. When the batch fails but the database answers, the batch
// held a record it refuses: insert one by one and skip those, so one bad record
// cannot stall shipping for good.
func (s *Shipper) insert(ctx context.Context, recs []Record) (int, error) {
	err := s.Ins.Insert(ctx, recs)
	if err == nil {
		return len(recs), nil
	}
	if perr := s.Ins.Ping(ctx); perr != nil {
		return 0, fmt.Errorf("reqlog: database unreachable: %w", errors.Join(err, perr))
	}
	n := 0
	for _, r := range recs {
		if err := s.Ins.Insert(ctx, []Record{r}); err != nil {
			if perr := s.Ins.Ping(ctx); perr != nil {
				return n, fmt.Errorf("reqlog: database unreachable: %w", errors.Join(err, perr))
			}
			s.logger().Warn("reqlog: database refused a record; skipped", "id", r.ID, "error", err)
			continue
		}
		n++
	}
	return n, nil
}

// Run ships every Interval until ctx ends, and prunes old records hourly when the
// inserter is also a Pruner.
func (s *Shipper) Run(ctx context.Context) {
	every := s.Interval
	if every <= 0 {
		every = 5 * time.Second
	}
	keep := s.KeepDays
	if keep <= 0 {
		keep = 90
	}
	t := time.NewTicker(every)
	defer t.Stop()
	var lastPrune time.Time
	failing := false
	for {
		if _, err := s.ShipOnce(ctx); err != nil {
			if !failing {
				s.logger().Warn("reqlog: shipping paused; records stay on disk", "error", err)
			}
			failing = true
		} else if failing {
			s.logger().Info("reqlog: shipping resumed")
			failing = false
		}
		if p, ok := s.Ins.(Pruner); ok && !failing && time.Since(lastPrune) >= time.Hour {
			if err := p.Prune(ctx, keep); err != nil {
				s.logger().Warn("reqlog: prune failed", "error", err)
			}
			lastPrune = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// sanitized returns r with NUL removed from every string (Postgres text and jsonb
// cannot hold it): it becomes U+2400 "␀", so its presence stays visible. The body
// is stored as bytes and keeps it.
func (r Record) sanitized() Record {
	fix := func(s string) string { return strings.ReplaceAll(s, "\x00", "␀") }
	r.ID, r.Node, r.SrcIP, r.Proto, r.LocalAddr = fix(r.ID), fix(r.Node), fix(r.SrcIP), fix(r.Proto), fix(r.LocalAddr)
	r.Method, r.Host, r.Path, r.Query, r.Handler = fix(r.Method), fix(r.Host), fix(r.Path), fix(r.Query), fix(r.Handler)
	r.Kind, r.ConnID = fix(r.Kind), fix(r.ConnID)
	if r.Conn != nil {
		c := *r.Conn
		c.HandshakeErr, c.Version, c.ALPN, c.CloseReason = fix(c.HandshakeErr), fix(c.Version), fix(c.ALPN), fix(c.CloseReason)
		if c.Hello != nil {
			h := *c.Hello
			h.SNI = fix(h.SNI)
			h.ALPN = slices.Clone(h.ALPN)
			for i := range h.ALPN {
				h.ALPN[i] = fix(h.ALPN[i])
			}
			c.Hello = &h
		}
		r.Conn = &c
	}
	if r.Headers != nil {
		h := make(map[string][]string, len(r.Headers))
		for k, vs := range r.Headers {
			out := make([]string, len(vs))
			for i, v := range vs {
				out[i] = fix(v)
			}
			h[fix(k)] = out
		}
		r.Headers = h
	}
	if r.Geo != nil {
		g := *r.Geo
		g.Org, g.Country, g.City = fix(g.Org), fix(g.Country), fix(g.City)
		r.Geo = &g
	}
	if r.TLS != nil {
		t := *r.TLS
		t.SNI, t.ALPN, t.Version = fix(t.SNI), fix(t.ALPN), fix(t.Version)
		r.TLS = &t
	}
	return r
}
