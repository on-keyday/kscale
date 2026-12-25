package reconcile

import (
	"errors"
	"slices"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Whether a node holds what is declared for it follows from what it took and what is
// declared now: every kind of change counts, one that is undone does not, and neither the
// push of a replaced connection nor a failed one is taken for more than it is.
func TestContainerDeliveries(t *testing.T) {
	const cn = "w1.workload.dp.system.example"
	secret := "v1"
	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{
		{Name: "a", Node: "w1", Image: "a:1", SecretEnv: []string{"K=s"}},
		{Name: "b", Node: "w2", Image: "b:1"},
	}
	status := NewStatus()
	d := &ContainerDeliveries{status: status, taken: map[string]takenSet{},
		request: func(cn string, known ContainerSpecFields) (*pb.WorkloadServiceApplyContainersRequest, map[string]string) {
			return containerRequest(desired, func(item *pbaccess.ResourceContainerActionGetResponseDTO) bool {
				return item.Node == "w1"
			}, fakeSecrets{"s": secret}, known)
		}}
	req := func(gen uint64) *pb.WorkloadServiceApplyContainersRequest {
		r, _ := d.request(cn, AllContainerSpecFields())
		r.Generation = gen
		return r
	}
	want := func(what string, pending bool) {
		t.Helper()
		if got := d.Pending(cn); got != pending {
			t.Errorf("%s: pending %v, want %v", what, got, pending)
		}
	}
	split := func(what string, gen uint64, wantPushed, wantPending bool) {
		t.Helper()
		pushed, pending := d.Split(gen, []string{cn})
		if slices.Contains(pushed, cn) != wantPushed || slices.Contains(pending, cn) != wantPending {
			t.Errorf("%s: pushed %v pending %v", what, pushed, pending)
		}
	}

	want("before any push, as after a restart", true)
	split("before any push", 1, false, true)
	first := req(10)
	d.sending(cn, first, AllContainerSpecFields())
	want("while the push runs", true)
	d.took(cn, first, AllContainerSpecFields())
	want("after the push", false)
	split("after the push", 10, true, false)

	secret = "v2"
	want("a secret changed", true)
	split("a secret changed", 11, false, true)
	split("the change before that", 10, true, false)
	secret = "v1"
	want("the secret is as before", false)
	desired[1].Image = "b:2"
	want("a container of another node changed", false)

	deleted := desired
	desired = nil
	want("its container deleted", true)
	desired = deleted

	// Sent again and failed: the node still holds the set, and the failure is told apart.
	d.sending(cn, req(12), AllContainerSpecFields())
	status.Record("container", cn, 12, time.Now(), errors.New("boom"))
	want("the same set sent again without success", false)
	split("a failed push", 12, false, false)
	status.ClearNode(cn)

	// Another set was sent and its outcome is not known: not even the former one is sure.
	desired[0].Image = "a:2"
	second := req(13)
	d.sending(cn, second, AllContainerSpecFields())
	desired[0].Image = "a:1"
	want("back to the former set after a failed push", true)

	// The late push of the connection before.
	d.took(cn, first, AllContainerSpecFields())
	want("a late older push", true)
	desired[0].Image = "a:2"
	d.took(cn, second, AllContainerSpecFields())
	d.sending(cn, first, AllContainerSpecFields())
	want("a late older push after a newer one", false)

	// An agent too old for a container is not sent it: the node does not hold all.
	desired[0].MemoryLimitBytes = 1 << 30
	old := fieldsUpTo(16)
	r, withheld := d.request(cn, old)
	if len(withheld) != 1 {
		t.Fatalf("withheld %v", withheld)
	}
	r.Generation = 14
	d.took(cn, r, old)
	want("a container withheld", true)
	split("applied again while the node is away", 15, false, true)
}
