package control

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
)

type blockDriver struct {
	StubDriver
	got [][]l4lbdrv.SourceBlock
	// what ResyncSourceBlocks answers
	resynced  int
	resyncErr error
}

func (d *blockDriver) ResyncSourceBlocks() (bool, error) {
	d.resynced++
	return true, d.resyncErr
}

func (d *blockDriver) UpdateSourceBlocks(b []l4lbdrv.SourceBlock) error {
	d.got = append(d.got, b)
	return nil
}

// TestSetSourceBlocksStagedThenApplied: a push before StartDataplane is staged
// in the dynamic config the driver is built from; after start it goes to the
// live driver. A set the l4lb cannot hold is refused either way and changes
// nothing.
func TestSetSourceBlocksStagedThenApplied(t *testing.T) {
	d := &blockDriver{StubDriver: StubDriver{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}}
	var builtWith []l4lbdrv.SourceBlock
	c := New(&l4lbdrv.FixedConfig{}, func(_ *l4lbdrv.FixedConfig, dyn *l4lbdrv.DynamicConfig, _ Driver) (Driver, error) {
		builtWith = dyn.SourceBlocks
		return d, nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	exp := time.Now().Add(time.Hour)
	blocks := []dataplane.SourceBlock{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Expires: exp},
		{Prefix: netip.MustParsePrefix("2001:db8:bad::/48"), Expires: exp},
	}
	if err := c.SetSourceBlocks(blocks); err != nil {
		t.Fatal(err)
	}
	if len(d.got) != 0 {
		t.Fatal("a push before start reached the driver")
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(builtWith) != 2 || builtWith[0].Prefix != blocks[0].Prefix {
		t.Fatalf("driver built with %v", builtWith)
	}
	if err := c.SetSourceBlocks(blocks[:1]); err != nil {
		t.Fatal(err)
	}
	if len(d.got) != 1 || len(d.got[0]) != 1 {
		t.Fatalf("live pushes = %v", d.got)
	}
	for _, bad := range [][]dataplane.SourceBlock{
		{{Prefix: netip.MustParsePrefix("203.0.0.0/8"), Expires: exp}},
		{{Prefix: netip.MustParsePrefix("203.0.113.0/24")}},
		{blocks[0], {Prefix: netip.MustParsePrefix("203.0.113.7/32"), Expires: exp}},
	} {
		if err := c.SetSourceBlocks(bad); err == nil {
			t.Fatalf("SetSourceBlocks(%v) accepted", bad)
		}
	}
	if len(d.got) != 1 {
		t.Fatalf("a refused set reached the driver: %v", d.got)
	}
}

// A round of the resync does nothing before the start, and logs an error that stays once.
func TestResyncSourceBlocks(t *testing.T) {
	var log bytes.Buffer
	d := &blockDriver{StubDriver: StubDriver{logger: slog.New(slog.DiscardHandler)}}
	c := New(&l4lbdrv.FixedConfig{}, func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) {
		return d, nil
	}, slog.New(slog.NewTextHandler(&log, nil)))
	last := c.resyncSourceBlocks("")
	if d.resynced != 0 {
		t.Fatal("resynced before the start")
	}
	if err := c.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.resyncErr = errors.New("map full")
	for range 3 {
		last = c.resyncSourceBlocks(last)
	}
	if n := strings.Count(log.String(), "map full"); d.resynced != 3 || n != 1 {
		t.Errorf("%d rounds logged the error %d times, want 3 and 1", d.resynced, n)
	}
	d.resyncErr = nil
	if last = c.resyncSourceBlocks(last); last != "" || !strings.Contains(log.String(), "programmed again") {
		t.Errorf("after it worked: %q, log %s", last, log.String())
	}
}
