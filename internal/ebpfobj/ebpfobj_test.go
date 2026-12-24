package ebpfobj

import (
	"errors"
	"fmt"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// TestLoadErrorClasses: only what the same objects would meet again is their fault.
func TestLoadErrorClasses(t *testing.T) {
	log := []string{"R1 type=ctx expected=fp"}
	for _, c := range []struct {
		name    string
		err     error
		objects bool
	}{
		{"verifier refusal", &ebpf.VerifierError{Cause: unix.EACCES, Log: log}, true},
		{"verifier refusal, EINVAL", &ebpf.VerifierError{Cause: unix.EINVAL, Log: log}, true},
		{"pinned map of another size", fmt.Errorf("map: %w", ebpf.ErrMapIncompatible), true},
		{"no memory for the program", &ebpf.VerifierError{Cause: unix.ENOMEM, Log: log}, false},
		{"no privilege", &ebpf.VerifierError{Cause: unix.EPERM, Log: log}, false},
		{"refused without a word from the verifier", &ebpf.VerifierError{Cause: unix.EINVAL}, false},
		{"no memory for a map", fmt.Errorf("map create: %w", unix.ENOMEM), false},
		{"pin failure", fmt.Errorf("pin map: %w", unix.EINVAL), false},
	} {
		var oe *Error
		got := LoadError(fmt.Errorf("load: %w", c.err))
		if errors.As(got, &oe) != c.objects || !errors.Is(got, c.err) {
			t.Errorf("%s: %v (Error %v), want Error %v", c.name, got, oe != nil, c.objects)
		}
	}
}

// TestReadErrorClasses: a missing file is the selection's fault, one that cannot be
// read now is not.
func TestReadErrorClasses(t *testing.T) {
	var oe *Error
	dir := t.TempDir()
	if _, err := Read(dir + "/missing.o"); !errors.As(err, &oe) {
		t.Errorf("missing file: %v is no Error", err)
	}
	if _, err := Read(dir); err == nil || errors.As(err, &oe) {
		t.Errorf("unreadable path: %v, want an error that is no Error", err)
	}
}
