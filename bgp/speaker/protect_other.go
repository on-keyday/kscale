//go:build !linux

package speaker

import (
	"errors"
	"syscall"
)

func (p Protection) control(_, _ string, _ syscall.RawConn) error {
	if p == (Protection{}) {
		return nil
	}
	return errors.New("bgp session protection: only on Linux")
}
