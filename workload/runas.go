package workload

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// The user of a container (Spec.RunAs) and what keeps it from getting more
// privileges (Spec.NoNewPrivs).
//
//   - RunAs holds numbers only. The image resolves a name, so the same name is
//     another uid in another image, root included.
//   - A uid other than 0 comes with no_new_privs unless the declaration says
//     otherwise: a setuid program in the image would make the process root.
//   - The ids are the container's. In its own user namespace they are others on the
//     node (userns.go), but on the disk they are the same either way: volumes are
//     mounted ID-mapped there.
//   - A volume: openVolume.

// NoNewPrivs values (Spec.NoNewPrivs). "" is on with a RunAs other than root, and
// off otherwise, as every container was before the field existed.
const (
	NoNewPrivsOn  = "true"
	NoNewPrivsOff = "false"
)

// maxRunAsID is the highest uid and gid that containerd and runc take.
const maxRunAsID = math.MaxInt32

// RunAs is a parsed Spec.RunAs.
type RunAs struct{ UID, GID uint32 }

// ParseRunAs parses "uid" or "uid:gid"; a gid that is left out is the uid's
// number. Each number has one spelling, so an access policy can match the text (the
// uid 1000 is "1000" and "1000:" with any gid). nil: s is "", the user is the image's.
func ParseRunAs(s string) (*RunAs, error) {
	if s == "" {
		return nil, nil
	}
	uid, gid, ok := strings.Cut(s, ":")
	if !ok {
		gid = uid
	}
	var ids [2]uint32
	for i, part := range []string{uid, gid} {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil || n > maxRunAsID || strconv.FormatUint(n, 10) != part {
			return nil, fmt.Errorf("run_as %q: want uid or uid:gid, decimal numbers from 0 to %d (a name is resolved by the image, so it is not taken)", s, maxRunAsID)
		}
		ids[i] = uint32(n)
	}
	return &RunAs{UID: ids[0], GID: ids[1]}, nil
}

func (r *RunAs) String() string { return fmt.Sprintf("%d:%d", r.UID, r.GID) }

// nonRoot reports whether s declares a uid other than 0. False is not root for
// sure: the image may name another user.
func (s Spec) nonRoot() bool {
	r, err := ParseRunAs(s.RunAs)
	return err == nil && r != nil && r.UID != 0
}

// noNewPrivs is whether a container of s is created with no_new_privs.
func (s Spec) noNewPrivs() bool {
	if s.NoNewPrivs == "" {
		return s.nonRoot()
	}
	return s.NoNewPrivs == NoNewPrivsOn
}

// validateRunAs checks RunAs and NoNewPrivs against the rest of s.
func validateRunAs(s Spec) error {
	switch s.NoNewPrivs {
	case "", NoNewPrivsOn, NoNewPrivsOff:
	default:
		return fmt.Errorf("no_new_privs %q: want %s or %s", s.NoNewPrivs, NoNewPrivsOn, NoNewPrivsOff)
	}
	r, err := ParseRunAs(s.RunAs)
	if err != nil || r == nil {
		return err
	}
	for _, id := range []uint32{r.UID, r.GID} {
		if s.ownUserns() {
			if id >= usernsSize {
				return fmt.Errorf("run_as %q: a user namespace of the container's own (user_namespace %q) has the ids 0 to %d only", s.RunAs, UserNamespacePod, usernsSize-1)
			}
		} else if id >= usernsFirst && id < usernsEnd {
			return fmt.Errorf("run_as %q: %d to %d are the node's ids for containers with a user namespace of their own", s.RunAs, uint32(usernsFirst), uint32(usernsEnd)-1)
		}
	}
	if len(s.Capabilities) > 0 && r.UID != 0 && s.noNewPrivs() {
		// The kernel drops an added capability when a user other than root executes
		// the program. Only a program file that has it gives it back, and not under
		// no_new_privs. The ambient set would keep it, but containerd clears that.
		return fmt.Errorf("capabilities %v have no effect for run_as %q: only a program file with that capability set on it gets it, and only with no_new_privs %q", s.Capabilities, s.RunAs, NoNewPrivsOff)
	}
	return nil
}

// openVolume lets user, which is not root, write to the volume directory dir (fi).
//
// The directory belongs to the agent's user, 0755. It is opened to every uid, as a
// Kubernetes emptyDir is, and not handed to user: an agent that is not root would
// need CAP_CHOWN for that, and containers with different users may share a
// volume. The volume is reachable only through the volume root, so "every uid" is
// those of the containers that mount it; if the root is open to the node's own
// users, the container is refused.
//
// Only a directory just created, or one that is as the agent creates it (its owner
// and mode) and still empty, is opened. Any other has permissions that somebody
// chose, or content that somebody put there under them: the files of a container that ran
// as root would not be user's anyway, and a chown of all of them is the
// operator's decision. The container is created all the same, as it may only read
// there, or write in a subdirectory; the log says so.
func (e *Engine) openVolume(name, dir string, fi os.FileInfo, created bool, user RunAs) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("no owner in the stat result")
	}
	if mayWrite(fi.Mode(), st, user) {
		return nil
	}
	untouched, err := created, error(nil)
	if !created && int(st.Uid) == agentUID() && fi.Mode() == os.ModeDir|volumeMode {
		untouched, err = isEmptyDir(dir)
	}
	if !untouched {
		e.logger.Warn("workload: the container's user cannot write to the top of its volume; give it the volume on the node (chown) if it has to",
			"volume", name, "run_as", user.String(), "owner", fmt.Sprintf("%d:%d", st.Uid, st.Gid), "mode", fi.Mode().Perm(), "error", err)
		return nil
	}
	open, err := usernsOpenPath(e.volumeRoot)
	if err != nil {
		return fmt.Errorf("volume root: %w", err)
	}
	if open {
		return fmt.Errorf("run_as %s needs it writable for every user, and every user of the node gets to the volumes: chmod o-rwx %s", user.String(), e.volumeRoot)
	}
	return os.Chmod(dir, 0o777) // not a symlink: the caller's Lstat, and no container gets to this path
}

// agentUID is os.Geteuid (a test replaces it).
var agentUID = os.Geteuid

// mayWrite reports whether user can add files to a directory with this mode and
// owner, by the one permission class that applies.
func mayWrite(mode os.FileMode, st *syscall.Stat_t, user RunAs) bool {
	need := os.FileMode(0o003)
	switch {
	case st.Uid == user.UID:
		need = 0o300
	case st.Gid == user.GID:
		need = 0o030
	}
	return mode.Perm()&need == need
}

func isEmptyDir(dir string) (bool, error) {
	f, err := os.Open(dir)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if _, err := f.Readdirnames(1); err != io.EOF {
		return false, err
	}
	return true, nil
}
