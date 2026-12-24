package workload

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// User namespaces (Spec.UserNamespace "pod"). Uid 0 in the container is an
// unprivileged uid of the node, so a process that gets out of the container is
// not the node's root.
//
//   - Each such container has usernsSize uids and gids of its own: container IDs
//     0-65535 are the node's base to base+65535. A base is given out here and
//     recorded only as a label of the container's sandbox. The runtime's list of
//     sandboxes is therefore the record of what is taken: it survives the agent
//     and cannot disagree with what exists.
//   - Files keep the ids the container sees: the runtime mounts volumes and secret
//     files ID-mapped, so root in the container reads and writes a volume as uid 0
//     and nothing on the disk depends on the base. A recreated container may get
//     another base, and volumes can be shared with containers that have no user
//     namespace.
//   - ID-mapped mounts need the OCI runtime's support, and one without it may start
//     the container all the same, with volumes its root cannot write. So the agent
//     uses only a runtime handler that says it can (usernsHandler), and creates
//     nothing if the node has none, or if the declared one does not say so.
//   - ID-mapped, root in the container can leave a setuid file of the node's root
//     in a volume. A process that got out must not reach it to run it: the volume
//     root has to be closed to other users (openToOthers).
//   - The kernel and the volumes' filesystem must support ID-mapped mounts too.
//     The agent cannot tell beforehand: the runtime then refuses the create.
const (
	UserNamespaceHost = "host" // the node's: root in the container is the node's uid 0
	UserNamespacePod  = "pod"  // its own

	// labelUserns is the base of a sandbox's IDs on the node.
	labelUserns = "kscale-userns-base"

	// The bases are usernsFirst, usernsFirst+usernsSize, ... below usernsEnd. That
	// range has no assigned use on a systemd system (https://systemd.io/UIDS-GIDS/):
	// it lies above login users, /etc/subuid's defaults and systemd-nspawn's
	// containers, and below 2^31.
	usernsSize  = 1 << 16
	usernsFirst = 0x70000000
	usernsEnd   = 0x7FFE0000
)

func (s Spec) ownUserns() bool { return s.UserNamespace == UserNamespacePod }

func validateUserNamespace(s Spec) error {
	switch s.UserNamespace {
	case "", UserNamespaceHost:
		return nil
	case UserNamespacePod:
	default:
		return fmt.Errorf("user_namespace %q: want %s (the default) or %s", s.UserNamespace, UserNamespaceHost, UserNamespacePod)
	}
	if len(s.Capabilities) > 0 {
		// The kernel asks for IPC_LOCK and SYS_RESOURCE in the node's user namespace.
		return fmt.Errorf("capabilities %v have no effect in a user namespace of the container's own (user_namespace %q)", s.Capabilities, UserNamespacePod)
	}
	return nil
}

// checkUserns reports why spec's user namespace cannot be created on this node,
// and otherwise the runtime handler for spec's sandbox ("" = the node's default): the
// declared one, else one that has user namespaces if spec needs that. Called after
// ensureVolumes and checkRuntimeHandler.
func (e *Engine) checkUserns(ctx context.Context, spec Spec) (string, error) {
	if !spec.ownUserns() {
		return spec.RuntimeHandler, nil
	}
	if len(spec.Volumes) > 0 {
		open, err := usernsOpenPath(e.volumeRoot)
		if err != nil {
			return "", fmt.Errorf("user namespace: volume root: %w", err)
		}
		if open {
			return "", fmt.Errorf("user namespace: every user of the node gets to the volumes, so a process that got out of the container could run as root what it left in one: chmod o-rwx %s", e.volumeRoot)
		}
	}
	return e.usernsHandler(ctx, spec.RuntimeHandler)
}

// usernsOpenPath is openToOthers (a test replaces it; openVolume asks it too).
var usernsOpenPath = openToOthers

// openToOthers reports whether a user who owns nothing on the way gets to what is
// in dir: every directory from / down to it lets others through.
func openToOthers(dir string) (bool, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return false, err
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return false, err
	}
	for {
		fi, err := os.Lstat(dir)
		if err != nil {
			return false, err
		}
		if fi.Mode().Perm()&0o001 == 0 {
			return false, nil
		}
		up := filepath.Dir(dir)
		if up == dir {
			return true, nil
		}
		dir = up
	}
}

// usernsHandler is the runtime handler for a sandbox with a user namespace: declared if
// that is not "" and supports it (never another one in its place), else "",
// the node's default, if that supports it, else the first by name that does. containerd reports
// the support only for handlers of the runc shim, so a VM or another sandbox is
// never picked.
func (e *Engine) usernsHandler(ctx context.Context, declared string) (string, error) {
	st, err := e.rt.Status(ctx, &criapi.StatusRequest{})
	if err != nil {
		return "", fmt.Errorf("user namespace: runtime status: %w", err)
	}
	found, handler := false, ""
	for _, h := range st.RuntimeHandlers {
		if h == nil || h.Features == nil || !h.Features.UserNamespaces || declared != "" && h.Name != declared {
			continue
		}
		if !found || h.Name < handler { // the default's name is ""
			found, handler = true, h.Name
		}
	}
	if !found && declared != "" {
		return "", fmt.Errorf("user namespace: the declared runtime handler %q does not support user namespaces with ID-mapped mounts", declared)
	}
	if !found {
		return "", errors.New("user namespace: no OCI runtime of this node's container runtime supports user namespaces with ID-mapped mounts (runc does from 1.2)")
	}
	return handler, nil
}

// allocUserns returns the user namespace for a new sandbox of spec (nil = the
// node's): the lowest base no managed sandbox has, the one it replaces included.
// Called with e.mu held until the sandbox exists.
func (e *Engine) allocUserns(ctx context.Context, spec Spec) (*criapi.UserNamespace, error) {
	if !spec.ownUserns() {
		return nil, nil
	}
	// Not managed(): that has one sandbox per name, and a leftover counts too.
	list, err := e.rt.ListPodSandbox(ctx, &criapi.ListPodSandboxRequest{
		Filter: &criapi.PodSandboxFilter{LabelSelector: map[string]string{labelManaged: "true"}},
	})
	if err != nil {
		return nil, fmt.Errorf("user namespace: list sandboxes: %w", err)
	}
	taken := map[string]bool{}
	for _, p := range list.Items {
		taken[p.Labels[labelUserns]] = true
	}
	for base := uint32(usernsFirst); base < usernsEnd; base += usernsSize {
		if !taken[usernsLabel(base)] {
			// One each: the runtime takes no more.
			return &criapi.UserNamespace{Mode: criapi.NamespaceMode_POD, Uids: idMappings(base), Gids: idMappings(base)}, nil
		}
	}
	return nil, errors.New("user namespace: every ID range of this node is taken")
}

func usernsLabel(base uint32) string { return strconv.FormatUint(uint64(base), 10) }

func idMappings(base uint32) []*criapi.IDMapping {
	return []*criapi.IDMapping{{HostId: base, ContainerId: 0, Length: usernsSize}}
}

// idMapped has the runtime mount mounts through userns's mapping.
func idMapped(mounts []*criapi.Mount, userns *criapi.UserNamespace) {
	if userns == nil {
		return
	}
	for _, m := range mounts {
		m.UidMappings, m.GidMappings = userns.Uids, userns.Gids
	}
}
