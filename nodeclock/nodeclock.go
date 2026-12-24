// Package nodeclock measures, on the control plane, how far the clock of each connected
// node is from the control plane's own. A node that is behind by more than ca.CertBackdate
// refuses the certificates it is renewed with, and nothing else shows it before the one it
// holds expires.
//
// The control plane asks the node for its time (DataplaneService.GetClock) and takes the
// answer to be from halfway between question and answer: Cristian's algorithm, which is
// NTP's (RFC 5905, section 8) for a server that answers at once. The error is at most half
// of the round trip.
//
// Two clocks that are wrong by the same amount look right here. Whether anything keeps a
// node's clock right is a question to its kernel, whose answer comes along (Kernel).
package nodeclock

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
)

const (
	// interval is how often a node is asked.
	interval = 30 * time.Second
	// maxRoundTrip bounds the error of a measurement: a slower answer is not used.
	maxRoundTrip = 5 * time.Second
	// maxAge is how old a reading may be to say something about now.
	maxAge = 2 * time.Minute
	// unsyncedMaxError is the largest error the kernel counts up to. It reaches that about
	// nine hours after the time daemon last set the clock, and at once when the host
	// starts or somebody sets the clock by hand.
	unsyncedMaxError = 16 * time.Second
)

// Reading is one measurement of a node's clock.
type Reading struct {
	Offset time.Duration // the node's clock less the control plane's: negative is behind
	Error  time.Duration // Offset is off by at most this
	At     time.Time     // when, on the control plane's clock
	Kernel *Kernel       // nil: the node could not tell
}

// Kernel is what a node's kernel says about its clock.
type Kernel struct {
	// Synced is false when the kernel calls the clock unsynchronized and its maximum error
	// has reached the limit. The flag alone does not count: chrony without rtcsync, and
	// systemd-timesyncd with the hardware clock in local time, leave it set while they
	// synchronize the clock.
	Synced   bool
	MaxError time.Duration
}

// Fresh reports whether the reading still says something about now.
func (r Reading) Fresh(now time.Time) bool { return now.Sub(r.At) <= maxAge }

// Client is the part of pb.DataplaneServiceClient that is used.
type Client interface {
	GetClock(context.Context, *wkt.Empty) (*pb.DataplaneServiceGetClockResponse, error)
}

// Clocks holds the latest reading of each connected node.
type Clocks struct {
	logger *slog.Logger
	now    func() time.Time

	mu       sync.Mutex
	readings map[string]entry // by common name
}

// entry is a reading and the connection (Follow call) it came over.
type entry struct {
	Reading
	from *byte
}

func New(logger *slog.Logger) *Clocks {
	return &Clocks{logger: logger, now: time.Now, readings: map[string]entry{}}
}

// Get returns the latest reading of a connected node, which may be old (Reading.Fresh);
// false when there is none: the node just connected, or its agent predates GetClock.
func (c *Clocks) Get(commonName string) (Reading, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.readings[commonName]
	return e.Reading, ok
}

// Fresh returns the readings that are not old, by common name.
func (c *Clocks) Fresh() map[string]Reading {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]Reading{}
	for cn, e := range c.readings {
		if e.Fresh(now) {
			out[cn] = e.Reading
		}
	}
	return out
}

// Follow measures the clock of a node over one connection, now and every interval, until
// ctx ends or done is closed. The node's reading goes with the connection, unless a newer
// connection has replaced it.
func (c *Clocks) Follow(ctx context.Context, commonName string, client Client, done <-chan struct{}) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
		}
	}()
	from := new(byte)
	defer func() {
		c.mu.Lock()
		if c.readings[commonName].from == from {
			delete(c.readings, commonName)
		}
		c.mu.Unlock()
	}()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failing := false // logged once, not every interval
	for {
		r, err := c.measure(ctx, client)
		switch {
		case ctx.Err() != nil:
			return
		case isUnimplemented(err):
			c.logger.Info("the node's agent predates GetClock: its clock is not measured", "node", commonName)
			return
		case err != nil:
			if !failing {
				c.logger.Warn("could not measure the node's clock; trying again", "node", commonName, "every", interval, "error", err)
			}
			failing = true
		default:
			failing = false
			c.mu.Lock()
			c.readings[commonName] = entry{r, from}
			c.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *Clocks) measure(ctx context.Context, client Client) (Reading, error) {
	ctx, cancel := context.WithTimeout(ctx, maxRoundTrip)
	defer cancel()
	sent := c.now()
	resp, err := client.GetClock(ctx, &wkt.Empty{})
	if err != nil {
		return Reading{}, err
	}
	// By the monotonic clock: a step of the wall clock meanwhile does not count.
	roundTrip := c.now().Sub(sent)
	if roundTrip > maxRoundTrip {
		return Reading{}, errors.New("the answer took too long")
	}
	r := Reading{
		Offset: time.Unix(0, resp.UnixNano).Sub(sent.Add(roundTrip / 2)),
		Error:  roundTrip / 2,
		At:     sent.Add(roundTrip),
	}
	if k := resp.Kernel; k != nil {
		maxError := time.Duration(k.MaxErrorUs) * time.Microsecond
		r.Kernel = &Kernel{Synced: !k.Unsynced || maxError < unsyncedMaxError, MaxError: maxError}
	}
	return r, nil
}

func isUnimplemented(err error) bool {
	var rpcErr *rpc.RPCError
	return errors.As(err, &rpcErr) && rpcErr.Status == framewire.RPCStatus_Unimplemented
}
