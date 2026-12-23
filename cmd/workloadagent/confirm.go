package main

import (
	"context"
	"reflect"
	"sync"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/netdp"
)

// confirmations matches what the control plane says is current with what the
// datapath runs. The control plane names a push (heard); the set that push brought
// (arrived) has to be the one the datapath holds (synced). Only then is the datapath as
// old as the confirmation, and no older: a push that has arrived but is not in the
// datapath yet (a long converge, a runtime that does not answer) confirms nothing,
// unless it brought the set that is there already.
//
// It has a lock of its own and asks the engine nothing: a converge holds the engine for
// as long as the runtime takes to answer, and a node for which nothing changed must not
// lose its egress over that.
type confirmations struct {
	mu   sync.Mutex
	last workload.PushOrder // the push last heard of
	at   uint64             // when (netdp.BootTime; 0: none was)

	pushed  workload.PushOrder // the last push that arrived, and its set (nil: none did)
	want    map[string]workload.Spec
	have    map[string]workload.Spec // the set in the datapath (nil: not known)
	matches bool                     // have is want
}

// heard records that the set of push was current at the time at. What an earlier
// connection or push says after a later one is ignored.
func (c *confirmations) heard(push workload.PushOrder, at uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.at != 0 && (push.Before(c.last) || push == c.last && at < c.at) {
		return
	}
	c.last, c.at = push, at
}

// arrived records the set a push brought, before the engine takes it.
func (c *confirmations) arrived(push workload.PushOrder, specs []workload.Spec) {
	set := make(map[string]workload.Spec, len(specs))
	for _, s := range specs {
		set[s.Name] = s
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.want != nil && push.Before(c.pushed) {
		return
	}
	c.pushed, c.want = push, set
	c.matches = c.have != nil && reflect.DeepEqual(c.have, c.want)
}

// syncing records that the datapath is about to get set: from here until synced it
// holds neither this one nor the last one, unless they are the same.
func (c *confirmations) syncing(set map[string]workload.Spec) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.have != nil && !reflect.DeepEqual(c.have, set) {
		c.have, c.matches = nil, false
	}
}

// synced records that the datapath has got set.
func (c *confirmations) synced(set map[string]workload.Spec) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.have = set
	c.matches = c.want != nil && reflect.DeepEqual(c.have, c.want)
}

// apply calls confirm with the time of the last confirmation if that is about the set in
// the datapath. The lock is held meanwhile, so that no other set gets there in between.
func (c *confirmations) apply(confirm func(at uint64) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.at == 0 || !c.matches || c.last != c.pushed {
		return nil
	}
	return confirm(c.at)
}

// applyConfirmation passes the last confirmation on to the datapath if it is about
// what the datapath runs.
func (s *endpointSync) applyConfirmation() {
	if err := s.confirms.apply(s.dp.Confirm); err != nil {
		s.logger.Warn("netdp: confirmation of the declarations", "error", err)
	}
}

// ConfirmContainers takes the control plane's word that the set of its push
// req.Generation is still current.
func (s *workloadService) ConfirmContainers(ctx context.Context, req *pb.WorkloadServiceConfirmContainersRequest) (*wkt.Empty, error) {
	at, err := netdp.BootTime()
	if err != nil {
		return nil, err
	}
	s.sync.confirms.heard(workload.PushOrder{Conn: s.conn, Gen: req.Generation}, at)
	s.sync.applyConfirmation()
	return &wkt.Empty{}, nil
}
