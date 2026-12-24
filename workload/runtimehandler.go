package workload

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// RuntimeHandler is the name of an entry in the container runtime's configuration
// (containerd: runtimes.<name>), handed to CRI as RunPodSandboxRequest.runtime_handler.
//
// Only the name's syntax is checked at apply. What a name can grant is bounded by the
// node, as with Devices: a handler exists only if the node's root configured it.

// handlerName is a DNS label, what Kubernetes takes as the handler of a RuntimeClass.
var handlerName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

func validateRuntimeHandler(name string) error {
	if name != "" && !handlerName.MatchString(name) {
		return fmt.Errorf("runtime_handler %q: must match %s", name, handlerName)
	}
	return nil
}

// checkRuntimeHandler reports why spec's declared runtime handler cannot be used on this
// node. The runtime would refuse an unknown one too, but only in RunPodSandbox, when the
// container that runs is gone already.
func (e *Engine) checkRuntimeHandler(ctx context.Context, spec Spec) error {
	if spec.RuntimeHandler == "" {
		return nil
	}
	st, err := e.rt.Status(ctx, &criapi.StatusRequest{})
	if err != nil {
		return fmt.Errorf("runtime handler %q: runtime status: %w", spec.RuntimeHandler, err)
	}
	var names []string
	for _, h := range st.RuntimeHandlers {
		if h == nil || h.Name == "" { // the default, which is listed under its name too
			continue
		}
		if h.Name == spec.RuntimeHandler {
			return nil
		}
		names = append(names, h.Name)
	}
	if len(names) == 0 {
		return fmt.Errorf("runtime handler %q: this node's container runtime does not say which handlers it has (containerd does from 2.0)", spec.RuntimeHandler)
	}
	slices.Sort(names) // containerd lists them in any order
	return fmt.Errorf("runtime handler %q: not configured in this node's container runtime, which has %s", spec.RuntimeHandler, strings.Join(names, ", "))
}
