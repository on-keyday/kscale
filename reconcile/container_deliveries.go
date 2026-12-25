package reconcile

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"sync"

	pb "github.com/on-keyday/kscale/protobuf/proto"
)

// ContainerDeliveries tells which workload nodes hold the container set that is declared
// for them now. It is computed when asked: the set a push to the node would carry against
// the one the node last took. So whatever changes a node's set counts (a container applied,
// moved or deleted, a workload_secret, a member of a peer group), and a change that is
// undone, or a node taken out of the inventory, leaves nothing behind.
//
// What a node took is kept over its disconnects, but only in memory: after a restart of
// the control plane a node counts as not holding its set until it has taken a push.
type ContainerDeliveries struct {
	// request is what a push would bring the node named cn, whose agent knows the fields
	// known, and the containers it would leave out.
	request func(cn string, known ContainerSpecFields) (req *pb.WorkloadServiceApplyContainersRequest, withheld map[string]string)
	status  *Status

	mu    sync.Mutex
	taken map[string]takenSet // by common name
}

// takenSet is the last set sent to a node.
type takenSet struct {
	gen    uint64
	digest [sha256.Size]byte
	known  ContainerSpecFields
	// ok: the node took it. false: it was sent and the push has not succeeded, so what
	// the node holds is not known.
	ok bool
}

// setDigest is equal for two requests that sameSet calls the same. The digest is kept in
// place of the request, which has the values of secrets.
func setDigest(req *pb.WorkloadServiceApplyContainersRequest) [sha256.Size]byte {
	b, err := json.Marshal([]any{req.Containers, req.Secrets})
	if err != nil {
		panic(err) // strings, numbers and lists of them: caught by the tests
	}
	return sha256.Sum256(b)
}

// sending notes that req is about to be sent to cn. A node that holds the same set already
// goes on holding it, whatever becomes of the push.
func (d *ContainerDeliveries) sending(cn string, req *pb.WorkloadServiceApplyContainersRequest, known ContainerSpecFields) {
	digest := setDigest(req)
	d.mu.Lock()
	defer d.mu.Unlock()
	last := d.taken[cn]
	// The late push of a connection that was replaced: the agent refuses it.
	if req.Generation < last.gen || last.ok && last.digest == digest {
		return
	}
	d.taken[cn] = takenSet{gen: req.Generation, digest: digest, known: known}
}

// took notes that cn applied req.
func (d *ContainerDeliveries) took(cn string, req *pb.WorkloadServiceApplyContainersRequest, known ContainerSpecFields) {
	digest := setDigest(req)
	d.mu.Lock()
	defer d.mu.Unlock()
	if req.Generation >= d.taken[cn].gen {
		d.taken[cn] = takenSet{gen: req.Generation, digest: digest, known: known, ok: true}
	}
}

// holds reports whether the node named cn took a set of generation gen or later, or one
// with everything that is declared for it now.
func (d *ContainerDeliveries) holds(cn string, gen uint64) bool {
	d.mu.Lock()
	last := d.taken[cn]
	d.mu.Unlock()
	return last.ok && last.gen >= gen || d.current(cn, last)
}

func (d *ContainerDeliveries) current(cn string, last takenSet) bool {
	if !last.ok {
		return false
	}
	req, withheld := d.request(cn, last.known)
	return len(withheld) == 0 && setDigest(req) == last.digest
}

// Pending reports whether the workload node named cn, connected or not, is not known to
// hold all that is declared for it now.
func (d *ContainerDeliveries) Pending(cn string) bool {
	d.mu.Lock()
	last := d.taken[cn]
	d.mu.Unlock()
	return !d.current(cn, last)
}

// Split splits the nodes that a change of generation gen targets, read right after its
// push: pushed are those that hold the change, pending those that do not, because they are
// not connected or their push has not finished. A node whose push failed is in neither:
// ResourceErrorSince reports it. Both are sorted.
func (d *ContainerDeliveries) Split(gen uint64, targets []string) (pushed, pending []string) {
	for _, cn := range slices.Sorted(slices.Values(targets)) {
		if e, ok := d.status.Get("container", cn); ok && !e.OK && e.Generation >= gen {
			continue
		}
		if d.holds(cn, gen) {
			pushed = append(pushed, cn)
		} else {
			pending = append(pending, cn)
		}
	}
	return pushed, pending
}
