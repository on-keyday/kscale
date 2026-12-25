//go:build !linux

package storage

import (
	"errors"
	"os"
)

var exchangeNames = func(*os.Root, string, string) error { return errors.ErrUnsupported }
