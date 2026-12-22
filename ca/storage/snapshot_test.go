package storage

import "testing"

func TestIsStorageFile(t *testing.T) {
	for _, n := range []string{"index.dat", fileName(0), fileName(3), fileName(1<<64 - 1)} {
		if !IsStorageFile(n) {
			t.Errorf("%q is refused", n)
		}
	}
	for _, n := range []string{"", "file_", "file_3.bak", "file_03", "file_+3", "file_-1", "file_18446744073709551616", "file_3/x", "index.dat~", "xfile_3"} {
		if IsStorageFile(n) {
			t.Errorf("%q is accepted", n)
		}
	}
}
