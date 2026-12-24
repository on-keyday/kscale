package service_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/desiredstate"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service"
	"github.com/on-keyday/kscale/service/routerconfig"
)

const domain = "kscale.local"

// recorder keeps the change records and drops the rest.
type recorder struct {
	audit.Audit
	changes []audit.ChangeRecord
	started []audit.ChangeRecord
}

func newRecorder() *recorder { return &recorder{Audit: audit.NewLoggerAudit(io.Discard)} }

func (r *recorder) RecordChange(c *audit.ChangeRecord) {
	if c.Outcome == audit.ChangeStarted {
		r.started = append(r.started, *c)
		return
	}
	r.changes = append(r.changes, *c)
}

// last returns the only record made since the previous call.
func (r *recorder) last(t *testing.T) audit.ChangeRecord {
	t.Helper()
	if len(r.changes) != 1 {
		t.Fatalf("%d change records, want 1: %+v", len(r.changes), r.changes)
	}
	c := r.changes[0]
	r.changes = nil
	return c
}

// caller returns a root authority and a context whose peer is authenticated under
// admin.ca.manager with the given role, as the control plane builds it.
func caller(t *testing.T, role string) (access.RootAuthority, context.Context, string) {
	t.Helper()
	cn := role + ".manager.ca.admin." + domain
	root := access.NewRootAuthority(domain)
	fn, err := access.ParseCommonNameToFullNameStrict(cn, domain)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := root.CreateLeafDescendant(fn, true)
	if err != nil {
		t.Fatal(err)
	}
	user := access.NewUserContext(leaf, []access.Attribute{
		access.NewAttribute("application", role),
		access.NewAttribute("roles", []string{role}),
	})
	return root, peer.WithPeer(context.Background(), peer.NewPeer(nil, access.NewContextCollector().CollectUser(user))), cn
}

type fakeNodeFile struct {
	pb.NodeFileServiceServer
	err    error
	stored bool // Apply returns the object next to err
	panic  bool
	calls  int
	during func()
}

func (f *fakeNodeFile) Apply(_ context.Context, req *pbaccess.ResourceNodeFileActionApplyArgsDTO) (*pbaccess.ResourceNodeFileActionApplyResponseDTO, error) {
	f.calls++
	if f.during != nil {
		f.during()
	}
	if f.panic {
		panic("boom")
	}
	if f.err != nil && !f.stored {
		return nil, f.err
	}
	return &pbaccess.ResourceNodeFileActionApplyResponseDTO{Name: req.Name, Revision: 42}, f.err
}

func (f *fakeNodeFile) Delete(_ context.Context, req *pbaccess.ResourceNodeFileActionDeleteArgsDTO) (*pbaccess.ResourceNodeFileActionDeleteResponseDTO, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return &pbaccess.ResourceNodeFileActionDeleteResponseDTO{Name: req.Name}, nil
}

func (f *fakeNodeFile) List(context.Context, *pbaccess.ResourceNodeFileActionListArgsDTO) (*pbaccess.ResourceNodeFileActionListResponseDTO, error) {
	return &pbaccess.ResourceNodeFileActionListResponseDTO{}, nil
}

func nodeFileGate(root access.RootAuthority, inner *fakeNodeFile, rec *recorder) *service.NodeFileGated {
	return &service.NodeFileGated{
		Inner:      inner,
		Controller: access.NewAccessController(predefined.PolicyMap),
		Resource:   predefined.ResourceMap()[predefined.ResourceNodeFile],
		Root:       root,
		Audit:      rec,
	}
}

func TestNodeFileChangesAreRecorded(t *testing.T) {
	failure := errors.New("disk full")
	conflict := fmt.Errorf("node_file: %w", desiredstate.ErrConflict)
	for _, c := range []struct {
		name, role string
		innerErr   error
		outcome    audit.ChangeOutcome
	}{
		{"allowed", "admin", nil, audit.ChangeAllowed},
		{"denied", "viewer", nil, audit.ChangeDenied},
		{"conflict", "admin", conflict, audit.ChangeConflict},
		{"failed", "admin", failure, audit.ChangeFailed},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, ctx, cn := caller(t, c.role)
			inner, rec := &fakeNodeFile{err: c.innerErr}, newRecorder()
			g := nodeFileGate(root, inner, rec)
			check := func(action string, revision uint64, err error) {
				t.Helper()
				got := rec.last(t)
				if (err == nil) != (c.outcome == audit.ChangeAllowed) {
					t.Errorf("%s: err = %v", action, err)
				}
				if got.Err != err {
					t.Errorf("%s: recorded error %v, returned %v", action, got.Err, err)
				}
				got.Err = nil
				want := audit.ChangeRecord{Caller: cn, Resource: "node_file", Action: action, Key: "motd", ExpectRevision: 41, Outcome: c.outcome, Revision: revision}
				if got != want {
					t.Errorf("%s: recorded %+v, want %+v", action, got, want)
				}
			}
			var revision uint64
			if c.outcome == audit.ChangeAllowed {
				revision = 42
			}
			_, err := g.Apply(ctx, &pbaccess.ResourceNodeFileActionApplyArgsDTO{Name: "motd", ExpectRevision: 41})
			check("apply", revision, err)
			_, err = g.Delete(ctx, &pbaccess.ResourceNodeFileActionDeleteArgsDTO{Name: "motd", ExpectRevision: 41})
			check("delete", 0, err)
			if ran := inner.calls > 0; ran == (c.outcome == audit.ChangeDenied) {
				t.Errorf("inner ran %d times", inner.calls)
			}
		})
	}
}

// The generated stores return the stored object next to the error when the push to
// a node failed: the record says which revision was stored.
func TestStoredButUndeliveredChangeKeepsItsRevision(t *testing.T) {
	root, ctx, _ := caller(t, "admin")
	rec := newRecorder()
	inner := &fakeNodeFile{err: errors.New("push to node1 failed"), stored: true}
	if _, err := nodeFileGate(root, inner, rec).Apply(ctx, &pbaccess.ResourceNodeFileActionApplyArgsDTO{Name: "motd"}); err == nil {
		t.Error("the push error was lost")
	}
	if got := rec.last(t); got.Outcome != audit.ChangeFailed || got.Revision != 42 {
		t.Errorf("recorded %+v", got)
	}
}

func TestUnauthenticatedChangeIsRecorded(t *testing.T) {
	root, _, _ := caller(t, "admin")
	rec := newRecorder()
	if _, err := nodeFileGate(root, &fakeNodeFile{}, rec).Apply(context.Background(), &pbaccess.ResourceNodeFileActionApplyArgsDTO{Name: "motd"}); err == nil {
		t.Error("allowed without a peer")
	}
	if got := rec.last(t); got.Caller != "" || got.Outcome != audit.ChangeDenied {
		t.Errorf("recorded %+v", got)
	}
}

// A panic after the gate passed may have changed something: it must not go
// unrecorded, nor read as a success.
func TestPanickingChangeIsRecordedAsFailed(t *testing.T) {
	root, ctx, _ := caller(t, "admin")
	rec := newRecorder()
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the gate swallowed the panic")
			}
		}()
		_, _ = nodeFileGate(root, &fakeNodeFile{panic: true}, rec).Apply(ctx, &pbaccess.ResourceNodeFileActionApplyArgsDTO{Name: "motd"})
	}()
	if got := rec.last(t); got.Outcome != audit.ChangeFailed {
		t.Errorf("recorded %+v", got)
	}
}

func TestReadsAreNotRecorded(t *testing.T) {
	root, ctx, _ := caller(t, "admin")
	rec := newRecorder()
	if _, err := nodeFileGate(root, &fakeNodeFile{}, rec).List(ctx, &pbaccess.ResourceNodeFileActionListArgsDTO{}); err != nil {
		t.Fatal(err)
	}
	if len(rec.changes) != 0 {
		t.Errorf("a list was recorded: %+v", rec.changes)
	}
}

// A request refused while its value is put in canonical form (before the policy
// runs) is a denied change too.
func TestRefusedPolicyValueIsRecorded(t *testing.T) {
	root, ctx, _ := caller(t, "admin")
	rec := newRecorder()
	g := &service.OpenPortGated{
		Controller: access.NewAccessController(predefined.PolicyMap),
		Resource:   predefined.ResourceMap()[predefined.ResourceOpenPort],
		Root:       root,
		Audit:      rec,
	}
	if _, err := g.Apply(ctx, &pbaccess.ResourceOpenPortActionApplyArgsDTO{AclName: "web", Ports: []string{"not a port"}}); err == nil {
		t.Error("allowed")
	}
	if got := rec.last(t); got.Key != "web" || got.Outcome != audit.ChangeDenied || got.Err == nil {
		t.Errorf("recorded %+v", got)
	}
}

type fakeImagePolicy struct {
	pb.ImagePolicyServiceServer
	err   error
	calls int
}

func (f *fakeImagePolicy) Apply(_ context.Context, req *pbaccess.ResourceImagePolicyActionApplyArgsDTO) (*pbaccess.ResourceImagePolicyActionApplyResponseDTO, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return &pbaccess.ResourceImagePolicyActionApplyResponseDTO{Name: req.Name, Allow: req.Allow, Revision: 42}, nil
}

func (f *fakeImagePolicy) Delete(_ context.Context, req *pbaccess.ResourceImagePolicyActionDeleteArgsDTO) (*pbaccess.ResourceImagePolicyActionDeleteResponseDTO, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return &pbaccess.ResourceImagePolicyActionDeleteResponseDTO{Name: req.Name}, nil
}

func (f *fakeImagePolicy) List(context.Context, *pbaccess.ResourceImagePolicyActionListArgsDTO) (*pbaccess.ResourceImagePolicyActionListResponseDTO, error) {
	return &pbaccess.ResourceImagePolicyActionListResponseDTO{}, nil
}

func imagePolicyGate(root access.RootAuthority, inner *fakeImagePolicy, rec *recorder) *service.ImagePolicyGated {
	return &service.ImagePolicyGated{
		Inner:      inner,
		Controller: access.NewAccessController(predefined.PolicyMap),
		Resource:   predefined.ResourceMap()[predefined.ResourceImagePolicy],
		Root:       root,
		Audit:      rec,
	}
}

// An image_policy is worth finding in the change log after the fact: a re-apply may widen
// what containers may run with, and a delete takes the limit away whole. Neither shows up
// as a change to a container, so the record of the policy action is the trace.
func TestImagePolicyChangesAreRecorded(t *testing.T) {
	for _, c := range []struct {
		role    string
		outcome audit.ChangeOutcome
	}{
		{"admin", audit.ChangeAllowed},
		{"viewer", audit.ChangeDenied},
		{"monitor", audit.ChangeDenied},
	} {
		t.Run(c.role, func(t *testing.T) {
			root, ctx, cn := caller(t, c.role)
			inner, rec := &fakeImagePolicy{}, newRecorder()
			g := imagePolicyGate(root, inner, rec)
			denied := c.outcome == audit.ChangeDenied
			revision := uint64(42)
			if denied {
				revision = 0
			}
			check := func(action string, wantRevision uint64, err error) {
				t.Helper()
				got := rec.last(t)
				if (err == nil) != (c.outcome == audit.ChangeAllowed) {
					t.Errorf("%s: err = %v", action, err)
				}
				if got.Err != err {
					t.Errorf("%s: recorded error %v, returned %v", action, got.Err, err)
				}
				got.Err = nil
				want := audit.ChangeRecord{Caller: cn, Resource: "image_policy", Action: action, Key: "team", ExpectRevision: 41, Outcome: c.outcome, Revision: wantRevision}
				if got != want {
					t.Errorf("%s: recorded %+v, want %+v", action, got, want)
				}
			}
			_, err := g.Apply(ctx, &pbaccess.ResourceImagePolicyActionApplyArgsDTO{Name: "team", Allow: []string{"registry.example/team/*"}, ExpectRevision: 41})
			check("apply", revision, err)
			_, err = g.Delete(ctx, &pbaccess.ResourceImagePolicyActionDeleteArgsDTO{Name: "team", ExpectRevision: 41})
			check("delete", 0, err)
			if ran := inner.calls > 0; ran == denied {
				t.Errorf("inner ran %d times", inner.calls)
			}
		})
	}
}

type fakeVolumeDeleter struct {
	pb.ContainerServiceServer
	err   error
	calls int
}

func (f *fakeVolumeDeleter) DeleteVolume(context.Context, *pbaccess.ResourceContainerActionDeleteVolumeArgsDTO) (*pbaccess.ResourceContainerActionDeleteVolumeResponseDTO, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return &pbaccess.ResourceContainerActionDeleteVolumeResponseDTO{Note: "deleted"}, nil
}

func (f *fakeVolumeDeleter) Volumes(context.Context, *pbaccess.ResourceContainerActionVolumesArgsDTO) (*pbaccess.ResourceContainerActionVolumesResponseDTO, error) {
	f.calls++
	return &pbaccess.ResourceContainerActionVolumesResponseDTO{}, nil
}

// Only the admin role lists and deletes volumes, and each attempt to delete one is recorded
// with the node and the volume.
func TestVolumeDeletionsAreRecorded(t *testing.T) {
	for _, c := range []struct {
		role     string
		innerErr error
		outcome  audit.ChangeOutcome
	}{
		{"admin", nil, audit.ChangeAllowed},
		{"admin", errors.New("in use by web"), audit.ChangeFailed},
		{"viewer", nil, audit.ChangeDenied},
		{"monitor", nil, audit.ChangeDenied},
	} {
		t.Run(c.role+"/"+string(c.outcome), func(t *testing.T) {
			root, ctx, cn := caller(t, c.role)
			inner, rec := &fakeVolumeDeleter{err: c.innerErr}, newRecorder()
			g := &service.ContainerGated{
				Inner:      inner,
				Controller: access.NewAccessController(predefined.PolicyMap),
				Resource:   predefined.ResourceMap()[predefined.ResourceContainer],
				Root:       root,
				Audit:      rec,
			}
			denied := c.outcome == audit.ChangeDenied
			if _, err := g.Volumes(ctx, &pbaccess.ResourceContainerActionVolumesArgsDTO{}); (err != nil) != denied {
				t.Errorf("volumes: %v", err)
			}
			inner.calls = 0
			_, err := g.DeleteVolume(ctx, &pbaccess.ResourceContainerActionDeleteVolumeArgsDTO{Volume: "data", Node: "workload/n1"})
			got := rec.last(t)
			if got.Err != err || (err == nil) != (c.outcome == audit.ChangeAllowed) {
				t.Errorf("recorded error %v, returned %v", got.Err, err)
			}
			got.Err = nil
			if want := (audit.ChangeRecord{Caller: cn, Resource: "container", Action: "delete_volume", Key: "workload/n1/data", Outcome: c.outcome}); got != want {
				t.Errorf("recorded %+v, want %+v", got, want)
			}
			if ran := inner.calls > 0; ran == denied {
				t.Errorf("inner ran %d times", inner.calls)
			}
		})
	}
}

// The record of an apply says whether the secret was set or kept, never its value.
func TestApplyRecordsWhatHappenedToTheSecret(t *testing.T) {
	root, ctx, _ := caller(t, "admin")
	rec := newRecorder()
	g := &service.RouterConfigGated{
		Inner:      routerconfig.New(),
		Controller: access.NewAccessController(predefined.PolicyMap),
		Resource:   predefined.ResourceMap()[predefined.ResourceRouterConfig],
		Root:       root,
		Audit:      rec,
	}
	apply := func(host, password string) (audit.ChangeRecord, error) {
		_, err := g.Apply(ctx, &pbaccess.ResourceRouterConfigActionApplyArgsDTO{Node: "r1", Hostname: host, Password: password})
		return rec.last(t), err
	}
	for _, c := range []struct{ password, want string }{{"", "password=none"}, {"pw-1", "password=set"}, {"", "password=kept"}} {
		if got, err := apply("198.51.100.1", c.password); err != nil || got.Secrets != c.want || got.Outcome != audit.ChangeAllowed {
			t.Errorf("apply with password %q: %v, recorded %+v, want secrets %q", c.password, err, got, c.want)
		}
	}
	if got, err := apply("203.0.113.9", ""); err == nil || got.Outcome != audit.ChangeFailed || got.Secrets != "" {
		t.Errorf("apply of another hostname without the password: %v, recorded %+v", err, got)
	}
	if _, err := g.Delete(ctx, &pbaccess.ResourceRouterConfigActionDeleteArgsDTO{Node: "r1"}); err != nil {
		t.Errorf("an admin cannot delete the entry: %v", err)
	}
}

// The record that a change is about to run is there before it runs, and only for one that
// the gate let through.
func TestChangeIsRecordedBeforeItRuns(t *testing.T) {
	for _, role := range []string{"admin", "viewer"} {
		root, ctx, cn := caller(t, role)
		rec := newRecorder()
		inner := &fakeNodeFile{}
		inner.during = func() {
			want := audit.ChangeRecord{Caller: cn, Resource: "node_file", Action: "apply", Key: "motd", ExpectRevision: 41, Outcome: audit.ChangeStarted}
			if len(rec.started) != 1 || rec.started[0] != want || len(rec.changes) != 0 {
				t.Errorf("while it runs: started %+v, ended %+v", rec.started, rec.changes)
			}
		}
		_, _ = nodeFileGate(root, inner, rec).Apply(ctx, &pbaccess.ResourceNodeFileActionApplyArgsDTO{Name: "motd", ExpectRevision: 41})
		if inner.calls != len(rec.started) {
			t.Errorf("%s: %d calls, %d started records", role, inner.calls, len(rec.started))
		}
	}
}

// ApplyIf and DeleteIf are apply and delete to the policy and in the change log, and
// refuse a request without a precondition.
func TestConditionalRPCsPassTheSameGate(t *testing.T) {
	for _, role := range []string{"admin", "viewer"} {
		root, ctx, _ := caller(t, role)
		inner, rec := &fakeNodeFile{}, newRecorder()
		g := nodeFileGate(root, inner, rec)
		want := audit.ChangeAllowed
		if role == "viewer" {
			want = audit.ChangeDenied
		}
		_, err := g.ApplyIf(ctx, &pbaccess.ResourceNodeFileActionApplyArgsDTO{Name: "motd", ExpectAbsent: true})
		if c := rec.last(t); c.Action != "apply" || c.Outcome != want || !c.ExpectAbsent || (err == nil) != (role == "admin") {
			t.Errorf("%s: ApplyIf: %v, recorded %+v", role, err, c)
		}
		_, err = g.DeleteIf(ctx, &pbaccess.ResourceNodeFileActionDeleteArgsDTO{Name: "motd", ExpectRevision: 41})
		if c := rec.last(t); c.Action != "delete" || c.Outcome != want || c.ExpectRevision != 41 || (err == nil) != (role == "admin") {
			t.Errorf("%s: DeleteIf: %v, recorded %+v", role, err, c)
		}
		calls := inner.calls
		if _, err := g.ApplyIf(ctx, &pbaccess.ResourceNodeFileActionApplyArgsDTO{Name: "motd"}); err == nil {
			t.Errorf("%s: ApplyIf without a precondition was accepted", role)
		}
		if _, err := g.DeleteIf(ctx, &pbaccess.ResourceNodeFileActionDeleteArgsDTO{Name: "motd"}); err == nil {
			t.Errorf("%s: DeleteIf without a precondition was accepted", role)
		}
		if inner.calls != calls {
			t.Errorf("%s: a refused conditional RPC ran", role)
		}
	}
}

// fakeCplaneFile counts the writes its Upload and Restore receive.
type fakeCplaneFile struct {
	pb.CplaneFileServiceServer
	writes int
}

func (f *fakeCplaneFile) Upload(_ context.Context, req *pbaccess.ResourceCplaneFileActionUploadArgsDTO) (*pbaccess.ResourceCplaneFileActionUploadResponseDTO, error) {
	f.writes++
	return &pbaccess.ResourceCplaneFileActionUploadResponseDTO{FileName: req.FileName, Sha256: "2b9c"}, nil
}

func (f *fakeCplaneFile) Restore(_ context.Context, req *pbaccess.ResourceCplaneFileActionRestoreArgsDTO) (*pbaccess.ResourceCplaneFileActionRestoreResponseDTO, error) {
	f.writes++
	return &pbaccess.ResourceCplaneFileActionRestoreResponseDTO{FileName: req.FileName, Sha256: req.Sha256}, nil
}

func cplaneFileGate(root access.RootAuthority, inner *fakeCplaneFile, rec *recorder) *service.CplaneFileGated {
	return &service.CplaneFileGated{
		Inner:      inner,
		Controller: access.NewAccessController(predefined.PolicyMap),
		Resource:   predefined.ResourceMap()[predefined.ResourceCplaneFile],
		Root:       root,
		Audit:      rec,
	}
}

// UploadIf and RestoreIf are upload and restore to the policy and in the change log, and
// refuse a request without a precondition. A cplane_file is written by digest, not by
// revision, so the precondition the caller states is expect_digest or expect_absent.
func TestConditionalCplaneFileRPCsPassTheSameGate(t *testing.T) {
	const digest = "0f8e5c1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6"
	for _, role := range []string{"admin", "viewer"} {
		root, ctx, cn := caller(t, role)
		inner, rec := &fakeCplaneFile{}, newRecorder()
		g := cplaneFileGate(root, inner, rec)
		outcome, ran := audit.ChangeDenied, false
		if role == "admin" {
			outcome, ran = audit.ChangeAllowed, true
		}
		check := func(action string, expectAbsent bool, err error) {
			t.Helper()
			got := rec.last(t)
			if (err == nil) != ran {
				t.Errorf("%s: %s: err = %v", role, action, err)
			}
			if got.Err != err {
				t.Errorf("%s: %s: recorded error %v, returned %v", role, action, got.Err, err)
			}
			got.Err = nil
			want := audit.ChangeRecord{Caller: cn, Resource: "cplane_file", Action: action, Key: "hosts.json", ExpectAbsent: expectAbsent, Outcome: outcome}
			if got != want {
				t.Errorf("%s: %s: recorded %+v, want %+v", role, action, got, want)
			}
		}
		_, err := g.UploadIf(ctx, &pbaccess.ResourceCplaneFileActionUploadArgsDTO{FileName: "hosts.json", Content: []byte("10.0.0.1 hosts\n"), ExpectAbsent: true})
		check("upload", true, err)
		_, err = g.UploadIf(ctx, &pbaccess.ResourceCplaneFileActionUploadArgsDTO{FileName: "hosts.json", Content: []byte("10.0.0.2 hosts\n"), ExpectDigest: digest})
		check("upload", false, err)
		_, err = g.RestoreIf(ctx, &pbaccess.ResourceCplaneFileActionRestoreArgsDTO{FileName: "hosts.json", Sha256: digest, ExpectDigest: digest})
		check("restore", false, err)
		writes := 0
		if ran {
			writes = 3
		}
		if inner.writes != writes {
			t.Errorf("%s: inner wrote %d times, want %d", role, inner.writes, writes)
		}
		if _, err := g.UploadIf(ctx, &pbaccess.ResourceCplaneFileActionUploadArgsDTO{FileName: "hosts.json", Content: []byte("10.0.0.3 hosts\n")}); err == nil {
			t.Errorf("%s: UploadIf without a precondition was accepted", role)
		}
		if _, err := g.RestoreIf(ctx, &pbaccess.ResourceCplaneFileActionRestoreArgsDTO{FileName: "hosts.json", Sha256: digest}); err == nil {
			t.Errorf("%s: RestoreIf without a precondition was accepted", role)
		}
		if inner.writes != writes {
			t.Errorf("%s: a refused conditional RPC ran", role)
		}
		if len(rec.changes) != 0 {
			t.Errorf("%s: a refused conditional RPC was recorded: %+v", role, rec.changes)
		}
	}
}
