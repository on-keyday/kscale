// Package ebpfobj is what the agents share about the eBPF object files they are told to
// load: reading one, and telling a failure that is the object's own from one that another
// object would meet too.
package ebpfobj

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Object is one eBPF object file. Name is for messages: its path, or
// "embedded:<file>".
type Object struct {
	Name string
	Data []byte
}

// Sum is the hex SHA-256 of the object.
func (o Object) Sum() string {
	s := sha256.Sum256(o.Data)
	return hex.EncodeToString(s[:])
}

// Error wraps a failure that is the objects' own: missing files, another layout, a
// verifier refusal, a declaration that does not fit a pinned map. The same objects fail
// the same way again, and others may load. Every other failure (memory, privilege, a pin
// dir, attach) is returned without it: trying the same objects again may succeed.
type Error struct{ Err error }

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// Read reads the object file at path. A missing file is an Error; one that is there but
// cannot be read is not.
func Read(path string) (Object, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		err = fmt.Errorf("read eBPF object: %w", err)
		if errors.Is(err, os.ErrNotExist) {
			err = &Error{Err: err}
		}
		return Object{}, err
	}
	return Object{Name: path, Data: b}, nil
}

// notTheObjects are the causes of a refused program load that say nothing about the
// program, even when the verifier had already written to its log.
var notTheObjects = []error{unix.ENOMEM, unix.EPERM, unix.EAGAIN, unix.EINTR, unix.ENOSPC, unix.EMFILE, unix.ENFILE, unix.EBUSY}

// LoadError classifies a failure to load a collection: an Error when the kernel's
// verifier refused a program (it says why in its log) or a map does not fit the pinned
// one, else err. What it cannot tell counts as not the objects' fault.
func LoadError(err error) error {
	if errors.Is(err, ebpf.ErrMapIncompatible) {
		return &Error{Err: err}
	}
	var ve *ebpf.VerifierError
	if !errors.As(err, &ve) || len(ve.Log) == 0 {
		return err
	}
	for _, cause := range notTheObjects {
		if errors.Is(ve.Cause, cause) {
			return err
		}
	}
	return &Error{Err: err}
}
