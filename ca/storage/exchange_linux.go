package storage

import (
	"os"

	"golang.org/x/sys/unix"
)

// exchangeNames makes each of the files a and b in dir have the other's name, at once. Tests
// replace it.
var exchangeNames = func(dir *os.Root, a, b string) error {
	d, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	fd := int(d.Fd())
	return unix.Renameat2(fd, a, fd, b, unix.RENAME_EXCHANGE)
}
