package workload_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/on-keyday/kscale/cri"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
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
	t.Logf("running: name=%s id=%s image=%s digest=%s image id=%s", final.Name, final.ContainerID, final.Image, final.ImageDigest, final.ImageID)
	if !strings.HasPrefix(final.ImageDigest, "docker.io/library/busybox@sha256:") || !strings.HasPrefix(final.ImageID, "sha256:") {
		t.Fatalf("made from digest %q, image ID %q", final.ImageDigest, final.ImageID)
	}

	// Idempotency against the real runtime: re-Apply the same spec keeps the same
	// container (no recreate).
	if err := e.Apply(ctx, []workload.Spec{spec}); err != nil {
		t.Fatalf("re-Apply: %v", err)
	}
	list, _ := e.List(ctx)
	if len(list) != 1 || list[0].ContainerID != final.ContainerID {
		t.Fatalf("re-Apply recreated the container: %+v", list)
	}

	// Declared by the digest it reported, it is made from the same image.
	pinned := spec
	pinned.Image = final.ImageDigest
	if err := e.Apply(ctx, []workload.Spec{pinned}); err != nil {
		t.Fatalf("Apply by digest: %v", err)
	}
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if err := e.Converge(ctx); err != nil {
			t.Fatalf("Converge: %v", err)
		}
		if list, _ = e.List(ctx); len(list) == 1 && list[0].Image == pinned.Image && list[0].State == "RUNNING" {
			break
		}
	}
	if len(list) != 1 || list[0].Image != pinned.Image || list[0].State != "RUNNING" || list[0].ImageDigest != final.ImageDigest || list[0].ImageID != final.ImageID {
		t.Fatalf("declared by digest: %+v, want it running from %s", list, final.ImageID)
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

// TestRealUserNamespace runs a container in a user namespace of its own and looks
// at it from both sides: which uid of the node its root is, and whether that root
// still has its volume, its secret file and the seccomp filter. Same requirements
// as TestRealSecretFiles, in the runtime's pid namespace and as root (it reads the
// container's /proc entry), and an OCI runtime with ID-mapped mounts among the
// runtime's handlers. With CRI_POD_NETWORK set, also on the pod network (the
// kscale CNI plugin).
func TestRealUserNamespace(t *testing.T) {
	socket := os.Getenv("CRI_SOCKET")
	if socket == "" {
		t.Skip("set CRI_SOCKET to run against a real containerd")
	}
	networks := []string{workload.NetworkHost}
	if os.Getenv("CRI_POD_NETWORK") != "" {
		networks = append(networks, workload.NetworkPod)
	}
	root := t.TempDir()
	client := cri.NewClient(socket, nil)
	e := workload.NewEngine(client, nil, workload.WithVolumeRoot(root), workload.WithSecretRoot("/run/kscale-workload-test"))
	defer e.Close()
	ctx := context.Background()
	defer func() {
		if err := e.Apply(context.Background(), nil); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()
	vol := filepath.Join(root, "out")
	if err := os.Mkdir(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, network := range networks {
		_ = os.Remove(filepath.Join(vol, "seen"))
		// Only the node's root may read it, as one a container without a user
		// namespace left there.
		if err := os.WriteFile(filepath.Join(vol, "before"), []byte("kept"), 0o600); err != nil {
			t.Fatal(err)
		}
		spec := workload.Spec{
			Name: "kscale-userns-selftest", Image: "docker.io/library/busybox:latest", Restart: "always", Network: network,
			UserNamespace: workload.UserNamespacePod,
			Volumes:       []string{"out:/out"}, SecretFiles: []string{"/etc/app/key=f"},
			Secrets: map[string]workload.Secret{"f": {Value: "the-secret", Tag: "1"}},
			Command: []string{"sh", "-c", `echo $(id -u) $(cat /out/before) $(stat -c %u /out/before) $(cat /etc/app/key) $(grep ^Seccomp: /proc/self/status) $(cat /proc/self/uid_map) > /out/tmp; mv /out/tmp /out/seen; exec sleep 3600`},
		}
		if err := e.Apply(ctx, []workload.Spec{spec}); err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		var got []byte
		for deadline := time.Now().Add(60 * time.Second); len(got) == 0 && time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
			if err := e.Converge(ctx); err != nil {
				t.Fatalf("%s: %v", network, err)
			}
			got, _ = os.ReadFile(filepath.Join(vol, "seen"))
		}
		var base uint32
		if _, err := fmt.Sscanf(string(got), "0 kept 0 the-secret Seccomp: 2 0 %d 65536\n", &base); err != nil || base < 1879048192 {
			t.Fatalf("%s: the container sees %q (%v)", network, got, err)
		}
		fi, err := os.Stat(filepath.Join(vol, "seen"))
		if err != nil || fi.Sys().(*syscall.Stat_t).Uid != 0 {
			t.Fatalf("%s: what it wrote to the volume: %+v, %v, want uid 0's", network, fi, err)
		}
		list, err := e.List(ctx)
		if err != nil || len(list) != 1 {
			t.Fatalf("%s: List = %+v, %v", network, list, err)
		}
		st, err := client.ContainerStatus(ctx, &criapi.ContainerStatusRequest{ContainerId: list[0].ContainerID, Verbose: true})
		if err != nil {
			t.Fatal(err)
		}
		var info struct {
			Pid int `json:"pid"`
		}
		if err := json.Unmarshal([]byte(st.Info["info"]), &info); err != nil || info.Pid == 0 {
			t.Fatalf("%s: pid %d, %v", network, info.Pid, err)
		}
		pfi, err := os.Stat(fmt.Sprintf("/proc/%d", info.Pid))
		if err != nil || pfi.Sys().(*syscall.Stat_t).Uid != base {
			t.Fatalf("%s: the container's process on the node: %+v, %v, want uid %d", network, pfi, err, base)
		}
		t.Logf("%s: %s", network, strings.TrimSpace(string(got)))
	}
}

// TestRealRunAs runs containers as a declared user and has them say who they are,
// whether they can write to a new volume, and what the runtime made of
// no_new_privs, the read-only root filesystem and an added capability: in the node's user namespace, and
// with CRI_USERNS set also in one of their own (TMPDIR must then be on a filesystem
// with ID-mapped mounts: not overlayfs). Same requirements as TestRealSecretFiles.
func TestRealRunAs(t *testing.T) {
	socket := os.Getenv("CRI_SOCKET")
	if socket == "" {
		t.Skip("set CRI_SOCKET to run against a real containerd")
	}
	modes := []string{workload.UserNamespaceHost}
	if os.Getenv("CRI_USERNS") != "" {
		modes = append(modes, workload.UserNamespacePod)
	}
	const report = `w=rw; touch /probe 2>/dev/null || w=ro; echo "$(id -u):$(id -g) $w $(grep ^NoNewPrivs: /proc/self/status | tr -d '[:space:]') $(cat /etc/app/key) lock=$((0x$(sed -n "s/^CapEff:[[:space:]]*//p" /proc/self/status) >> 14 & 1))" > /out/tmp && mv /out/tmp /out/seen; exec sleep 3600`
	for _, mode := range modes {
		for i, c := range []struct {
			runAs, nnp string
			readonly   bool
			caps       []string // refused with user_namespace pod
			want       string
		}{
			{"1000", "", false, nil, "1000:1000 ro NoNewPrivs:1 the-secret lock=0"}, // "ro": / is root's
			{"1000:0", workload.NoNewPrivsOff, false, nil, "1000:0 ro NoNewPrivs:0 the-secret lock=0"},
			{"1000", workload.NoNewPrivsOff, false, []string{"IPC_LOCK"}, "1000:1000 ro NoNewPrivs:0 the-secret lock=0"}, // why Validate refuses it with no_new_privs
			{"0", workload.NoNewPrivsOn, false, []string{"IPC_LOCK"}, "0:0 rw NoNewPrivs:1 the-secret lock=1"},
			{"0", "", false, nil, "0:0 rw NoNewPrivs:0 the-secret lock=0"},
			{"", workload.NoNewPrivsOn, true, nil, "0:0 ro NoNewPrivs:1 the-secret lock=0"},
		} {
			if mode == workload.UserNamespacePod && len(c.caps) > 0 {
				continue
			}
			t.Run(fmt.Sprintf("%s/%d", mode, i), func(t *testing.T) {
				root := t.TempDir()
				e := workload.NewEngine(cri.NewClient(socket, nil), nil, workload.WithVolumeRoot(root), workload.WithSecretRoot("/run/kscale-workload-test"))
				defer e.Close()
				ctx := context.Background()
				defer func() {
					if err := e.Apply(ctx, nil); err != nil {
						t.Logf("cleanup: %v", err)
					}
				}()
				if err := e.Apply(ctx, []workload.Spec{{
					Name: "kscale-runas-selftest", Image: "docker.io/library/busybox:latest", Restart: "always",
					UserNamespace: mode, RunAs: c.runAs, NoNewPrivs: c.nnp, ReadonlyRootfs: c.readonly, Capabilities: c.caps,
					Volumes: []string{"out:/out"}, SecretFiles: []string{"/etc/app/key=f"},
					Secrets: map[string]workload.Secret{"f": {Value: "the-secret", Tag: "1"}},
					Command: []string{"sh", "-c", report},
				}}); err != nil {
					t.Fatal(err)
				}
				var got []byte
				for deadline := time.Now().Add(60 * time.Second); len(got) == 0 && time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
					if err := e.Converge(ctx); err != nil {
						t.Fatal(err)
					}
					got, _ = os.ReadFile(filepath.Join(root, "out", "seen"))
				}
				if strings.TrimSpace(string(got)) != c.want {
					t.Fatalf("the container says %q, want %q", got, c.want)
				}
			})
		}
	}
}

// TestRealPodNetwork: the runtime takes the two addresses the CNI plugin gives a
// pod-network sandbox, and the engine reports both. Same requirements as
// TestRealConverge, and the runtime's CNI network must be kscale-cni.
func TestRealPodNetwork(t *testing.T) {
	socket := os.Getenv("CRI_SOCKET")
	if socket == "" || os.Getenv("KSCALE_CNI_TEST") == "" {
		t.Skip("set CRI_SOCKET and KSCALE_CNI_TEST=1 to run against a real containerd with kscale-cni")
	}
	e := workload.NewEngine(cri.NewClient(socket, nil), nil)
	defer e.Close()
	ctx := context.Background()
	defer func() {
		if err := e.Apply(context.Background(), nil); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()
	spec := workload.Spec{Name: "kscale-podnet", Image: "docker.io/library/busybox:1.37", Command: []string{"sleep", "3600"},
		Network: workload.NetworkPod, Ports: []string{"tcp:8080"}, Restart: "always"}
	if err := e.Apply(ctx, []workload.Spec{spec}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	var eps []workload.Endpoint
	var err error
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline) && len(eps) == 0; time.Sleep(500 * time.Millisecond) {
		if err := e.Converge(ctx); err != nil {
			t.Fatalf("Converge: %v", err)
		}
		eps, err = e.Endpoints(ctx)
	}
	if err != nil || len(eps) != 1 {
		t.Fatalf("Endpoints = %+v, %v; want the pod", eps, err)
	}
	if want := podnet.PodIPv6(eps[0].PodIP); eps[0].PodIP6 != want {
		t.Errorf("pod %v has IPv6 address %v, want %v", eps[0].PodIP, eps[0].PodIP6, want)
	}
	t.Logf("pod addresses: %v, %v", eps[0].PodIP, eps[0].PodIP6)
}
