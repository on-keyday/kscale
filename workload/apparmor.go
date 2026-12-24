package workload

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const defaultSysRoot = "/sys"

// apparmorProfile is the form of Spec.ApparmorProfile. The prefix keeps a profile that
// the node has for something else (often one that confines nothing) from being taken by
// mistake. The characters are part of that: to the kernel "a//&b" is two profiles at
// once and ":ns:a" one of another namespace.
var apparmorProfile = regexp.MustCompile(`^kscale-[A-Za-z0-9][A-Za-z0-9._-]{0,119}$`)

// validateApparmorProfile accepts "" and the name of a profile meant for kscale's
// containers. This guards against mistakes, it is no boundary: what the profile allows
// is up to the node's root, who loaded it.
func validateApparmorProfile(name string) error {
	if name == "" || apparmorProfile.MatchString(name) {
		return nil
	}
	return fmt.Errorf("apparmor_profile %q: want the name of a profile loaded on the node, matching %s", name, apparmorProfile)
}

// checkApparmorProfile reports why spec's declared profile cannot be used on this node.
// The runtime refuses it too, but only in CreateContainer, when the container that runs
// is gone already. What the agent cannot tell is left to the runtime: the kernel shows
// the list of profiles to root only.
func (e *Engine) checkApparmorProfile(spec Spec) error {
	name := spec.ApparmorProfile
	if name == "" {
		return nil
	}
	enabled, err := os.ReadFile(filepath.Join(e.sysRoot, "module/apparmor/parameters/enabled"))
	if errors.Is(err, fs.ErrNotExist) || err == nil && !strings.HasPrefix(string(enabled), "Y") {
		return fmt.Errorf("apparmor profile %q: this node's kernel runs without AppArmor", name)
	}
	f, err := os.Open(filepath.Join(e.sysRoot, "kernel/security/apparmor/profiles"))
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f) // lines of "<name> (<mode>)"
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), name+" (") {
			return nil
		}
	}
	if sc.Err() != nil {
		return nil
	}
	return fmt.Errorf("apparmor profile %q: not loaded on this node", name)
}
