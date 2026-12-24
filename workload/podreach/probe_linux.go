package podreach

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload/podnet"
)

// maxDials is how many paths Measure dials at once. Each takes a thread.
const maxDials = 64

// Drops is what the datapath dropped so far, counted by what sent it (netdp's Drops).
type Drops struct {
	Packets map[Path]uint64
	Reason  map[Path]string
	// Unrecorded counts the dropped packets that are in no entry of Packets, such as
	// those whose sender is not known.
	Unrecorded uint64
}

// Prober dials paths from inside the pods. It needs CAP_SYS_ADMIN to enter them.
type Prober struct {
	Netns map[string]netns.NsHandle // by container name
	// Timeout is how long to wait for an answer. A lost SYN is sent again after 1s.
	Timeout time.Duration
	// Drops tells a packet that was dropped from one that nobody answered. Without it
	// (nil), a path without an answer is a Timeout. A pod that sends to the same
	// destination on its own meanwhile is counted too: the datapath treats both alike.
	Drops func() (Drops, error)
}

// Measure dials every path once. A TCP connection is closed as soon as it is made; UDP
// sends a short text, which the service there receives.
func (p *Prober) Measure(paths []Path) (map[Path]Observation, error) {
	if p.Timeout <= 0 {
		return nil, errors.New("podreach: no timeout")
	}
	var before Drops
	if p.Drops != nil {
		var err error
		if before, err = p.Drops(); err != nil {
			return nil, fmt.Errorf("drops before: %w", err)
		}
	}
	results := make([]Observation, len(paths))
	slots := make(chan struct{}, maxDials)
	var wg sync.WaitGroup
	for i, path := range paths {
		ns, ok := p.Netns[path.From]
		if !ok {
			results[i] = Observation{Failed, "no netns for " + path.From}
			continue
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			results[i] = dial(ns, path.To, p.Timeout)
		}()
	}
	wg.Wait()

	out := make(map[Path]Observation, len(paths))
	for i, path := range paths {
		out[path] = results[i]
	}
	if p.Drops == nil {
		return out, nil
	}
	after, err := p.Drops()
	if err != nil {
		return nil, fmt.Errorf("drops after: %w", err)
	}
	for path, o := range out {
		if o.Result != Timeout {
			continue
		}
		sent := Path{path.From, path.To.unmapped()}
		// Less than before: the entry had aged out and was made again. If it then came
		// to the same number, the result is Silent: wrong, but a mismatch to look at.
		switch n := after.Packets[sent]; {
		case n > 0 && n != before.Packets[sent]:
			out[path] = Observation{Dropped, after.Reason[sent]}
		case after.Unrecorded != before.Unrecorded:
			out[path] = Observation{Timeout, "the datapath dropped packets that it did not record"}
		default:
			out[path] = Observation{Result: Silent}
		}
	}
	return out, nil
}

// dial tries to from inside ns: Open, Refused, Timeout or Failed.
func dial(ns netns.NsHandle, to Dest, timeout time.Duration) Observation {
	if to.Proto != "tcp" && to.Proto != "udp" {
		return Observation{Failed, "cannot dial " + to.Proto}
	}
	deadline := time.Now().Add(timeout)
	var c net.Conn
	err := podnet.InNetns(ns, func() (err error) {
		// An address, not a name: the socket is made on this thread.
		c, err = (&net.Dialer{Deadline: deadline}).Dial(to.Proto, to.Addr.String())
		return err
	})
	if c != nil {
		defer c.Close()
	}
	if err == nil && to.Proto == "udp" {
		err = askUDP(c, deadline, timeout)
	}
	var ne net.Error
	switch {
	case err == nil:
		return Observation{Result: Open}
	case errors.Is(err, unix.ECONNREFUSED):
		return Observation{Result: Refused}
	case errors.As(err, &ne) && ne.Timeout():
		return Observation{Result: Timeout}
	}
	// Such as no route: from here or from a router on the way, which look the same.
	return Observation{Failed, err.Error()}
}

// askUDP sends a datagram, and again halfway, as nothing else repeats a lost one. It
// returns nil on any answer.
func askUDP(c net.Conn, deadline time.Time, timeout time.Duration) error {
	buf := make([]byte, 1)
	var err error
	for _, until := range []time.Time{deadline.Add(-timeout / 2), deadline} {
		if err = c.SetDeadline(until); err != nil {
			return err
		}
		if _, err = c.Write([]byte("kscale podreach\n")); err != nil {
			return err
		}
		var ne net.Error
		if _, err = c.Read(buf); err == nil || !errors.As(err, &ne) || !ne.Timeout() {
			return err
		}
	}
	return err
}
