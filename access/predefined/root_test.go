package predefined_test

import (
	"fmt"
	"testing"

	"github.com/on-keyday/kscale/access/predefined"
)

func TestRoot(t *testing.T) {
	_ = predefined.Resources()
	pol := predefined.AllowPolicies()
	for _, p := range pol {
		fmt.Println(p.String())
	}
	pol = predefined.DenyPolicies()
	for _, p := range pol {
		fmt.Println(p.String())
	}
}

// allowNames reports the names of the policies allowed for resource/action,
// and whether the entry exists at all.
func allowNames(t *testing.T, resource, action string) (names []string, ok bool) {
	t.Helper()
	actions := predefined.PolicyMap[resource]
	if actions == nil {
		return nil, false
	}
	list := actions[action]
	if list == nil {
		return nil, false
	}
	for _, p := range list.Allow {
		names = append(names, p.Name())
	}
	return names, true
}

func contains(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

// TestWasmModuleDiffAllowsManager: an admin that can apply a WASM module must be
// able to read back the actual-vs-desired attach drift with the same credential.
func TestWasmModuleDiffAllowsManager(t *testing.T) {
	names, ok := allowNames(t, "wasm_module", "diff")
	if !ok {
		t.Fatalf("no policy entry for wasm_module diff")
	}
	if !contains(names, "WasmManager") {
		t.Errorf("wasm_module diff allows %v, want it to include WasmManager", names)
	}
}

// TestContainerDiffAllowsManager: the same holds for container, which already
// grants diff to ContainerManager; this is the pattern wasm_module follows.
func TestContainerDiffAllowsManager(t *testing.T) {
	names, ok := allowNames(t, "container", "diff")
	if !ok {
		t.Fatalf("no policy entry for container diff")
	}
	if !contains(names, "ContainerManager") {
		t.Errorf("container diff allows %v, want it to include ContainerManager", names)
	}
}
