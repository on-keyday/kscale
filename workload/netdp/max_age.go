package netdp

import (
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// A pod's egress can depend on how old the declarations are
// (workload.Endpoint.EgressMaxAge). The datapath compares, on every packet, the time
// the control plane last confirmed them (Confirm) with the pod's limit, so the
// egress stops at the limit whether the agent has lost the control plane or does
// not run at all. The next confirmation opens it again.

const (
	mapMaxAge    = "netdp_egress_max_age"
	mapConfirmed = "netdp_confirmed"
)

// errNoMaxAge: an object that would ignore the limit gets no egress it applies to.
var errNoMaxAge = errors.New("egress_max_age is declared, but the netdp object was built before it")

func hasMaxAge(coll *ebpf.Collection) bool {
	return coll.Maps[mapMaxAge] != nil && coll.Maps[mapConfirmed] != nil
}

// putMaxAge writes the pods' limits and deletes none. If it fails, the allows that are
// there run on under the limit of before, or none (ErrNotWithdrawn). In an object that does not know
// them the pods that have one have no allows (SetEndpoints, withholdLimitedLocked).
func putMaxAge(coll *ebpf.Collection, maxAge map[[4]byte]uint64) error {
	if !hasMaxAge(coll) {
		return nil
	}
	var errs []error
	for pod, limit := range maxAge {
		if err := coll.Maps[mapMaxAge].Put(pod, limit); err != nil {
			errs = append(errs, fmt.Errorf("netdp: %s: %w", mapMaxAge, err))
		}
	}
	return notWithdrawn(errors.Join(errs...))
}

// pruneMaxAge deletes the limits of the pods that have none in maxAge.
func pruneMaxAge(coll *ebpf.Collection, maxAge map[[4]byte]uint64) error {
	if !hasMaxAge(coll) {
		return nil
	}
	return pruneMap(coll.Maps[mapMaxAge], maxAge)
}

// withholdLimitedLocked takes the egress of the pods with a limit out of the state
// that is about to go into coll, if coll would ignore the limit. The other pods run on
// it; refusing the object would leave them without a datapath. The next SetEndpoints
// after a newer object is loaded brings the egress back. It also does if the load of
// coll fails after this; until then the running object lacks what those pods learned
// from DNS, since the two share that table.
func (d *Datapath) withholdLimitedLocked(coll *ebpf.Collection) error {
	if hasMaxAge(coll) || len(d.maxAge) == 0 {
		return nil
	}
	d.logger.Warn("netdp: the object was built before egress_max_age: the pods that declare it get no egress", "pods", len(d.maxAge))
	limited := func(pod [4]byte) bool { _, ok := d.maxAge[pod]; return ok }
	maps.DeleteFunc(d.egress, func(k egressAllowKey, _ uint8) bool { return limited(k.PodIP) })
	maps.DeleteFunc(d.egress6, func(k egressAllow6Key, _ uint8) bool { return limited(k.PodIP) })
	maps.DeleteFunc(d.names, func(k egressNameKey, _ egressName) bool { return limited(k.PodIP) })
	maps.DeleteFunc(d.dns, func(k egressDNSKey, _ bool) bool { return limited(k.PodIP) })
	return d.pruneNamesLocked(coll) // what they learned is carried over
}

func writeConfirmed(coll *ebpf.Collection, at uint64) error {
	if !hasMaxAge(coll) {
		return nil
	}
	return coll.Maps[mapConfirmed].Put(uint32(0), at)
}

// BootTime is the clock of Confirm: nanoseconds since the node booted, time
// suspended included (bpf_ktime_get_boot_ns).
func BootTime() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, fmt.Errorf("netdp: clock: %w", err)
	}
	return uint64(ts.Nano()), nil
}

// Confirm records that at the time at (BootTime) the control plane's declarations
// were those of the last SetEndpoints. An earlier time than the last one changes
// nothing. It fails while the loaded object may hold something else, because
// writing them into it failed.
func (d *Datapath) Confirm(at uint64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.coll != nil && d.mapsErr != nil {
		return fmt.Errorf("netdp: declarations not confirmed: the last sync failed: %w", d.mapsErr)
	}
	if at <= d.confirmed {
		return nil
	}
	if d.coll != nil {
		if err := writeConfirmed(d.coll, at); err != nil {
			return fmt.Errorf("netdp: %s: %w", mapConfirmed, err)
		}
	}
	d.confirmed = at
	return nil
}

// Confirmed is when the control plane last confirmed the declarations the datapath
// runs with; false: not since the node booted, or, on a datapath that was not taken
// over, since the agent started.
func (d *Datapath) Confirmed() (time.Time, bool, error) {
	d.mu.Lock()
	at := d.confirmed
	d.mu.Unlock()
	if at == 0 {
		return time.Time{}, false, nil
	}
	now, err := BootTime()
	if err != nil {
		return time.Time{}, false, err
	}
	return time.Now().Add(-time.Duration(now - at)), true, nil
}
