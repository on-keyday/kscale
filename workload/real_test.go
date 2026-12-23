package workload_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/cri"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/on-keyday/kscale/workload"
)

// TestRealConverge drives the Engine against a real containerd, running an actual
// busybox container under host network (no CNI). Opt-in — needs a CRI-enabled
// containerd, runc, and image-pull egress:
//
//	CRI_SOCKET=/run/user/1000/kscri/containerd.sock go test ./workload/ -run TestRealConverge -v
func TestRealConverge(t *testing.T) {
	socket := os.Getenv("CRI_SOCKET")
	if socket == "" {
		t.Skip("set CRI_SOCKET to run against a real containerd")
	}
	client := cri.NewClient(socket, nil)
	e := workload.NewEngine(client, nil)
	defer e.Close()
	ctx := context.Background()

	spec := workload.Spec{
		Name:    "kscale-selftest",
		Image:   "docker.io/library/busybox:latest",
		Command: []string{"sleep"},
		Args:    []string{"3600"},
		Env:     []string{"FOO=bar"},
		Restart: "always",
	}
	// Best-effort cleanup even if an assertion fails midway.
	defer func() {
		if err := e.Apply(context.Background(), nil); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()

	if err := e.Apply(ctx, []workload.Spec{spec}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// Poll until the container reports RUNNING. The pull runs in the background, so
	// converge each round (what the agent's loop does on Wake / its ticker).
	var final workload.Status
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if err := e.Converge(ctx); err != nil {
			t.Fatalf("Converge: %v", err)
		}
		list, err := e.List(ctx)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(list) == 1 {
			final = list[0]
			if final.State == "RUNNING" {
				break
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	if final.State != "RUNNING" {
		t.Fatalf("container never reached RUNNING: %+v", final)
	}
	t.Logf("running: name=%s id=%s image=%s", final.Name, final.ContainerID, final.Image)

	// Idempotency against the real runtime: re-Apply the same spec keeps the same
	// container (no recreate).
	if err := e.Apply(ctx, []workload.Spec{spec}); err != nil {
		t.Fatalf("re-Apply: %v", err)
	}
	list, _ := e.List(ctx)
	if len(list) != 1 || list[0].ContainerID != final.ContainerID {
		t.Fatalf("re-Apply recreated the container: %+v", list)
	}

	// Removal: empty desired set tears it down.
	if err := e.Apply(ctx, nil); err != nil {
		t.Fatalf("remove Apply: %v", err)
	}
	if list, _ := e.List(ctx); len(list) != 0 {
		t.Fatalf("container not removed: %+v", list)
	}
}

// TestRealSeccomp reads the Seccomp mode a container sees under each declared
// one. Same requirements as TestRealConverge; the volume root must be a path the
// runtime sees too.
func TestRealSeccomp(t *testing.T) {
	socket := os.Getenv("CRI_SOCKET")
	if socket == "" {
		t.Skip("set CRI_SOCKET to run against a real containerd")
	}
	root := t.TempDir()
	e := workload.NewEngine(cri.NewClient(socket, nil), nil, workload.WithVolumeRoot(root))
	defer e.Close()
	ctx := context.Background()
	defer func() {
		if err := e.Apply(context.Background(), nil); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()
	out := filepath.Join(root, "out", "mode")
	for _, c := range []struct{ mode, want string }{
		{"", "2"}, {workload.SeccompUnconfined, "0"}, {workload.SeccompRuntimeDefault, "2"},
	} {
		_ = os.Remove(out)
		spec := workload.Spec{
			Name: "kscale-seccomp-selftest", Image: "docker.io/library/busybox:latest", Restart: "always",
			Volumes: []string{"out:/out"}, Seccomp: c.mode,
			Command: []string{"sh", "-c", `grep ^Seccomp: /proc/self/status > /out/tmp; mv /out/tmp /out/mode; exec sleep 3600`},
		}
		if err := e.Apply(ctx, []workload.Spec{spec}); err != nil {
			t.Fatalf("%q: Apply: %v", c.mode, err)
		}
		var got []byte
		for deadline := time.Now().Add(60 * time.Second); len(got) == 0 && time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
			if err := e.Converge(ctx); err != nil {
				t.Fatalf("%q: Converge: %v", c.mode, err)
			}
			got, _ = os.ReadFile(out)
		}
		if f := strings.Fields(string(got)); len(f) != 2 || f[1] != c.want {
			t.Fatalf("seccomp %q: the container sees %q, want mode %s", c.mode, got, c.want)
		}
		t.Logf("seccomp %q: %s", c.mode, strings.TrimSpace(string(got)))
	}
}

// TestRealSecretFiles gives one container a secret both ways and looks for the
// values where the runtime shows them (ContainerStatus verbose, what crictl
// inspect prints): the environment variable's is there, the file's is not. Same
// requirements as TestRealSeccomp, and /run/kscale-workload-test on a tmpfs.
func TestRealSecretFiles(t *testing.T) {
	socket := os.Getenv("CRI_SOCKET")
	if socket == "" {
		t.Skip("set CRI_SOCKET to run against a real containerd")
	}
	root, secrets := t.TempDir(), "/run/kscale-workload-test"
	client := cri.NewClient(socket, nil)
	e := workload.NewEngine(client, nil, workload.WithVolumeRoot(root), workload.WithSecretRoot(secrets))
	defer e.Close()
	ctx := context.Background()
	const envValue, fileValue = "value-given-as-env", "value-given-as-file"
	spec := workload.Spec{
		Name: "kscale-secretfile-selftest", Image: "docker.io/library/busybox:latest", Restart: "always",
		Volumes: []string{"out:/out"}, SecretEnv: []string{"BY_ENV=e"}, SecretFiles: []string{"/etc/app/key=f"},
		Secrets: map[string]workload.Secret{"e": {Value: envValue, Tag: "1"}, "f": {Value: fileValue, Tag: "2"}},
		Command: []string{"sh", "-c", `w=ro; { echo x > /etc/app/key; } 2>/dev/null && w=rw; echo "$(cat /etc/app/key) $(stat -c %a /etc/app/key) $w" > /out/tmp; mv /out/tmp /out/seen; exec sleep 3600`},
	}
	if err := e.Apply(ctx, []workload.Spec{spec}); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for deadline := time.Now().Add(60 * time.Second); len(got) == 0 && time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		if err := e.Converge(ctx); err != nil {
			t.Fatal(err)
		}
		got, _ = os.ReadFile(filepath.Join(root, "out", "seen"))
	}
	if want := fileValue + " 444 ro\n"; string(got) != want {
		t.Fatalf("the container sees %q, want %q", got, want)
	}
	list, err := e.List(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %+v, %v", list, err)
	}
	st, err := client.ContainerStatus(ctx, &criapi.ContainerStatusRequest{ContainerId: list[0].ContainerID, Verbose: true})
	if err != nil {
		t.Fatal(err)
	}
	info := st.Info["info"]
	if !strings.Contains(info, envValue) || strings.Contains(info, fileValue) {
		t.Fatalf("the runtime's record: env value %v (want true), file value %v (want false)", strings.Contains(info, envValue), strings.Contains(info, fileValue))
	}
	if hold := os.Getenv("HOLD"); hold != "" { // to look at the runtime's files meanwhile
		d, _ := time.ParseDuration(hold)
		time.Sleep(d)
	}
	if err := e.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(secrets); len(left) != 0 {
		t.Fatalf("left after the container was removed: %v", left)
	}
}
