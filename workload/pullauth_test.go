package workload

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

const (
	loginUser     = "robot-user"
	loginPassword = "p@ss:w0rd/+secret"
)

// fakeRegistry is a Puller that lets in who logs in with password, and puts what it
// was sent into the error for everyone else, as a runtime may.
type fakeRegistry struct {
	f        *fakeRuntime
	mu       sync.Mutex
	password string
	got      []*criapi.PullImageRequest
}

// leakedForms is the login as a URL and a header hold it.
var leakedForms = "p%40ss%3Aw0rd%2F%2Bsecret p@ss:w0rd%2F+secret " +
	base64.StdEncoding.EncodeToString([]byte(loginUser+":"+loginPassword))

func (r *fakeRegistry) PullImage(ctx context.Context, req *criapi.PullImageRequest) (*criapi.PullImageResponse, error) {
	r.mu.Lock()
	r.got = append(r.got, req)
	r.mu.Unlock()
	if a := req.Auth; r.password != "" && (a == nil || a.Password != r.password) {
		return nil, fmt.Errorf("pull %s: 401 with %+v, %s", req.Image.Image, a, leakedForms)
	}
	return r.f.PullImage(ctx, req)
}

func (r *fakeRegistry) requests() []*criapi.PullImageRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*criapi.PullImageRequest(nil), r.got...)
}

func dockerConfigFor(registry, password string) string {
	return fmt.Sprintf(`{"auths": {%q: {"auth": %q}}}`, registry, base64.StdEncoding.EncodeToString([]byte(loginUser+":"+password)))
}

// private is a container whose image is pulled with the secret "regcred".
func private(name, password, tag string) Spec {
	return Spec{Name: name, Image: "registry.example/team/app:1", Restart: "always", ImagePullSecret: "regcred",
		Secrets: map[string]Secret{"regcred": {Value: dockerConfigFor("registry.example", password), Tag: tag}}}
}

// The runtime gets the login of the image's registry for a container that declares
// one, and none for a container that does not.
func TestPullCarriesTheDeclaredLogin(t *testing.T) {
	f := newFake()
	reg := &fakeRegistry{f: f}
	e := NewEngine(f, nil, WithPuller(reg))
	defer e.Close()
	if err := applySettled(context.Background(), e, []Spec{private("app", loginPassword, "t1"), nginx()}); err != nil {
		t.Fatal(err)
	}
	reqs := reg.requests()
	if len(reqs) != 2 {
		t.Fatalf("%d pulls, want 2", len(reqs))
	}
	for _, r := range reqs {
		if r.Image.Image == "nginx:1" {
			if r.Auth != nil {
				t.Errorf("a pull without a secret has a login")
			}
			continue
		}
		if r.Auth == nil || *r.Auth != (criapi.AuthConfig{Username: loginUser, Password: loginPassword, ServerAddress: "https://registry.example"}) {
			t.Errorf("auth = %+v", r.Auth)
		}
	}
	if f.byName("app") == nil || f.byName("web") == nil {
		t.Fatal("not both containers were created")
	}
}

// A secret that is missing, or has no login for the registry, is reported and nothing
// is pulled; what runs stays.
func TestUnusablePullSecretIsReported(t *testing.T) {
	f := newFake()
	reg := &fakeRegistry{f: f}
	e := NewEngine(f, nil, WithPuller(reg))
	defer e.Close()
	ctx := context.Background()
	old := nginx()
	if err := applySettled(ctx, e, []Spec{old}); err != nil {
		t.Fatal(err)
	}
	running := f.byName("web").Id
	pulls := len(reg.requests())

	s := private("web", loginPassword, "t1")
	other := private("web", loginPassword, "t2")
	other.Secrets["regcred"] = Secret{Value: dockerConfigFor("other.example", loginPassword), Tag: "t2"}
	missing := s
	missing.Secrets = nil
	for _, c := range []struct {
		spec         Spec
		reason, text string
	}{
		{missing, ReasonSecretMissing, `workload_secret "regcred" does not exist`},
		{other, ReasonPullSecretInvalid, "no entry for the registry registry.example"},
	} {
		err := applySettled(ctx, e, []Spec{c.spec})
		if err == nil || !strings.Contains(err.Error(), c.text) {
			t.Fatalf("err = %v, want %q", err, c.text)
		}
		wantProblem(t, e, "web", AreaContainer, c.reason, c.text)
		if ctr := f.byName("web"); ctr == nil || ctr.Id != running {
			t.Fatal("the running container was touched")
		}
	}
	if n := len(reg.requests()); n != pulls {
		t.Fatalf("%d pulls without a login", n-pulls)
	}

	// The image is there already: nothing has to be pulled.
	f.images[s.Image] = true
	if err := applySettled(ctx, e, []Spec{missing}); err != nil {
		t.Fatal(err)
	}
	wantNoProblems(t, e, "web")
}

// Nothing of the login is in the log, the status, the errors of the engine or the
// update's state when the runtime repeats it in its error.
func TestPullErrorHidesTheLogin(t *testing.T) {
	f := newFake()
	var log bytes.Buffer
	reg := &fakeRegistry{f: f, password: "another one"}
	e := NewEngine(f, slog.New(slog.NewTextHandler(&log, nil)), WithPuller(reg))
	s := private("app", loginPassword, "t1")
	s.UpdateDeadline, s.Revision = 60, 1
	if err := applySettled(context.Background(), e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	st := statusOf(t, e, "app")
	e.Close() // no goroutine writes the log any more
	if st.Pull.State != PullStateFailed || !strings.Contains(st.Pull.Error, "401") {
		t.Fatalf("pull = %+v", st.Pull)
	}
	all := fmt.Sprintf("%+v\n%s", st, log.String())
	for _, v := range []string{ // written out: not what authValues says
		loginUser, loginPassword, "p%40ss%3Aw0rd%2F%2Bsecret", "p@ss:w0rd%2F+secret",
		base64.StdEncoding.EncodeToString([]byte(loginUser + ":" + loginPassword)),
	} {
		if strings.Contains(all, v) {
			t.Errorf("%q is in %s", v, all)
		}
	}
	if !strings.Contains(log.String(), "image pull failed") {
		t.Fatalf("log: %s", log.String())
	}
}

// Two containers with one image and different logins pull apart: the wrong login holds
// the other back neither by its failure nor by its backoff.
func TestLoginsOfOneImageAreSeparatePulls(t *testing.T) {
	f := newFake()
	reg := &fakeRegistry{f: f, password: loginPassword}
	e := NewEngine(f, nil, WithPuller(reg))
	defer e.Close()
	ctx := context.Background()
	bad := private("bad", "wrong", "t0")
	if err := applySettled(ctx, e, []Spec{bad}); err != nil {
		t.Fatal(err)
	}
	if st := statusOf(t, e, "bad"); st.Pull.State != PullStateFailed {
		t.Fatalf("pull = %+v", st.Pull)
	}
	f.pullGate = make(chan struct{}) // no pull lands before all three have asked for theirs
	all := []Spec{bad, private("good", loginPassword, "t1"), private("same", loginPassword, "t1")}
	if err := e.Apply(ctx, all); err != nil {
		t.Fatal(err)
	}
	close(f.pullGate)
	e.pullWG.Wait()
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(reg.requests()); n != 2 {
		t.Fatalf("%d pulls, want one per login", n)
	}
	for _, name := range []string{"bad", "good", "same"} { // the image is there for all
		if f.byName(name) == nil {
			t.Errorf("%s was not created", name)
		}
	}
	if len(e.pulls) != 0 {
		t.Errorf("pull records left: %d", len(e.pulls))
	}
}

// A corrected value is tried at once, not after the backoff of the wrong one.
func TestCorrectedLoginIsTriedAtOnce(t *testing.T) {
	f := newFake()
	reg := &fakeRegistry{f: f, password: loginPassword}
	e := NewEngine(f, nil, WithPuller(reg))
	defer e.Close()
	e.now = func() time.Time { return time.Unix(1_000_000, 0) }
	ctx := context.Background()
	for _, s := range []Spec{private("app", "wrong", "t1"), private("app", loginPassword, "t2")} {
		if err := applySettled(ctx, e, []Spec{s}); err != nil {
			t.Fatal(err)
		}
	}
	if f.byName("app") == nil {
		t.Fatal("not created with the corrected login")
	}
}

// The login decides how the image gets here, not what runs: declaring it, naming
// another secret and changing its value recreate nothing.
func TestPullSecretIsNotInTheHash(t *testing.T) {
	a, b, none := private("app", "one", "t1"), private("app", "two", "t2"), private("app", "", "")
	none.ImagePullSecret, none.Secrets = "", nil
	if specHash(a) != specHash(b) || specHash(a) != specHash(none) {
		t.Fatal("the pull secret changes the hash")
	}
	b.SecretEnv = []string{"K=regcred"} // the same secret inside the container does
	c := b
	c.Secrets = a.Secrets
	if specHash(b) == specHash(c) {
		t.Fatal("the tag of a secret_env is not in the hash")
	}
}

// Going back pulls with the current login if it is for the same repository, else with
// the last one that the healthy declaration had, also when only that had changed.
func TestRollbackPullSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rollout.json")
	rt := newRolloutTest(t, WithRolloutRecord(path))
	s := version("registry.example/app:1", 1)
	s.ImagePullSecret, s.Secrets = "old", map[string]Secret{"old": {Value: dockerConfigFor("registry.example", "one"), Tag: "1"}}
	rt.apply(s)
	rt.after(healthyAfter)
	id := rt.wantRuns("registry.example/app:1").Id
	s.ImagePullSecret, s.Secrets = "new", map[string]Secret{"new": {Value: dockerConfigFor("registry.example", "two"), Tag: "2"}}
	s.Revision = 2
	rt.apply(s)
	if rt.wantRuns("registry.example/app:1").Id != id {
		t.Fatal("another pull secret recreated the container")
	}
	good := *rt.e.rollouts["web"].good
	if good.ImagePullSecret != "new" || len(good.Secrets) != 1 || good.Secrets["new"].Tag != "2" {
		t.Fatalf("healthy declaration: secret %q of %d", good.ImagePullSecret, len(good.Secrets))
	}
	if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), `"image_pull_secret": "new"`) {
		t.Fatalf("not recorded: %v", err)
	}

	next := version("other.example/app:2", 3)
	next.ImagePullSecret, next.Secrets = "third", map[string]Secret{"third": {Value: "x", Tag: "3"}}
	back, err := rollbackSpec(&good, next)
	if err != nil || back.ImagePullSecret != "new" || back.Secrets["new"].Tag != "2" {
		t.Fatalf("from another registry: %q, %v", back.ImagePullSecret, err)
	}
	next.Image = "registry.example/other:2"
	if back, err = rollbackSpec(&good, next); err != nil || back.ImagePullSecret != "new" {
		t.Fatalf("from another repository: %q, %v", back.ImagePullSecret, err)
	}
	open := version("registry.example/app:2", 3)
	if back, err = rollbackSpec(&good, open); err != nil || back.ImagePullSecret != "new" || back.Secrets["new"].Tag != "2" {
		t.Fatalf("from a declaration without a login: %q, %v", back.ImagePullSecret, err)
	}
	next.Image = "registry.example/app:2"
	back, err = rollbackSpec(&good, next)
	if err != nil || back.ImagePullSecret != "third" || len(back.Secrets) != 1 || back.Secrets["third"].Tag != "3" {
		t.Fatalf("from the same repository: %q, %v", back.ImagePullSecret, err)
	}
}

func TestImageRegistry(t *testing.T) {
	for image, want := range map[string]string{
		"nginx": "docker.io", "nginx:1": "docker.io", "team/app:1": "docker.io", "docker.io/library/nginx": "docker.io",
		"index.docker.io/team/app": "docker.io", "registry.example/app@sha256:aa": "registry.example",
		"Registry.Example/app": "Registry.Example", "registry:5000/app": "registry:5000", "localhost/app": "localhost",
		"[2001:db8::1]:5000/app": "[2001:db8::1]:5000",
	} {
		if got := imageRegistry(image); got != want {
			t.Errorf("%s: %s, want %s", image, got, want)
		}
	}
}

func TestImageRepository(t *testing.T) {
	for image, want := range map[string]string{
		"nginx": "nginx", "nginx:1": "nginx", "registry:5000/app": "registry:5000/app",
		"registry:5000/app:1": "registry:5000/app", "registry.example/app:1@sha256:aa": "registry.example/app",
	} {
		if got := imageRepository(image); got != want {
			t.Errorf("%s: %s, want %s", image, got, want)
		}
	}
}

func TestRegistryLogin(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	up := b64([]byte("u:p:q"))
	const reg = "registry.example"
	for name, c := range map[string]struct {
		config, registry string
		want             criapi.AuthConfig
	}{
		"auth":         {`{"auths":{"registry.example":{"auth":"` + up + `"}},"credsStore":"x"}`, reg, criapi.AuthConfig{Username: "u", Password: "p:q"}},
		"no padding":   {`{"auths":{"registry.example":{"auth":"` + strings.TrimRight(b64([]byte("u:pq")), "=") + `"}}}`, reg, criapi.AuthConfig{Username: "u", Password: "pq"}},
		"user":         {`{"auths":{"registry.example":{"username":"u","password":"p"}}}`, reg, criapi.AuthConfig{Username: "u", Password: "p"}},
		"url":          {`{"auths":{"https://Registry.example/v2/":{"username":"u","password":"p"}}}`, reg, criapi.AuthConfig{Username: "u", Password: "p"}},
		"case":         {`{"auths":{"registry.example":{"username":"u","password":"p"}}}`, "Registry.Example", criapi.AuthConfig{Username: "u", Password: "p"}},
		"port":         {`{"auths":{"registry.example":{"username":"x","password":"x"},"registry.example:5000":{"username":"u","password":"p"}}}`, "registry.example:5000", criapi.AuthConfig{Username: "u", Password: "p"}},
		"token":        {`{"auths":{"registry.example":{"auth":"` + b64([]byte("u:")) + `","identitytoken":"T"}}}`, reg, criapi.AuthConfig{IdentityToken: "T"}},
		"hub":          {`{"auths":{"https://index.docker.io/v1/access-token":{"username":"x","password":"x"},"https://index.docker.io/v1/":{"auth":"` + up + `"}}}`, "docker.io", criapi.AuthConfig{Username: "u", Password: "p:q"}},
		"second entry": {`{"auths":{"https://registry.example":{},"registry.example":{"auth":"` + up + `"}}}`, reg, criapi.AuthConfig{Username: "u", Password: "p:q"}},
	} {
		c.want.ServerAddress = "https://" + c.registry
		if c.registry == "docker.io" {
			c.want.ServerAddress = "https://registry-1.docker.io"
		}
		if got, err := registryLogin(c.config, c.registry); err != nil || *got != c.want {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for name, c := range map[string][2]string{ // config, error
		"not JSON":       {"hunter22", "not a docker config.json"},
		"a string":       {`"hunter22"`, "not a docker config.json"},
		"no auths":       {`{"registry.example":{"auth":"hunter22"}}`, "not a docker config.json"},
		"wrong type":     {`{"auths":{"registry.example":{"auth":["hunter22"]}}}`, "not a docker config.json"},
		"other registry": {`{"auths":{"hunter22.example":{"auth":"` + up + `"}}}`, "no entry"},
		"a path":         {`{"auths":{"registry.example/hunter22":{"auth":"` + up + `"}}}`, "no entry"},
		"helper":         {`{"auths":{"registry.example":{}},"credsStore":"hunter22"}`, "credential helper"},
		"not base64":     {`{"auths":{"registry.example":{"auth":"hunter22!"}}}`, "not base64"},
		"no colon":       {`{"auths":{"registry.example":{"auth":"` + b64([]byte("hunter22")) + `"}}}`, "not user:password"},
		"registrytoken":  {`{"auths":{"registry.example":{"registrytoken":"hunter22"}}}`, "registrytoken"},
	} {
		_, err := registryLogin(c[0], reg)
		if err == nil || !strings.Contains(err.Error(), c[1]) || strings.Contains(err.Error(), "hunter22") {
			t.Errorf("%s: %v, want %q", name, err, c[1])
		}
	}
	if err := (Spec{Image: "x", ImagePullSecret: "a/b"}).Validate(); err == nil {
		t.Error("a malformed name was accepted")
	}
	var step *stepError
	if _, err := pullAuth(Spec{Image: "x", ImagePullSecret: "a"}); !errors.As(err, &step) || step.reason != ReasonSecretMissing {
		t.Errorf("missing secret: %v", err)
	}
}
