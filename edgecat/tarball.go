// Package edgecat keeps the catalog of attack targets (notes/ai/2026_12_03_edge_catalog.md):
// the reference data (nuclei templates, Recog fingerprints), the protocol rules
// and the reqlog.targets table that nodewatch's edge pass fills.
package edgecat

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"path"
	"strings"
)

// maxRefFile bounds one file read out of a reference tarball.
const maxRefFile = 4 << 20

// walkTarball calls fn for each regular file of a gzipped tar whose path (with
// the archive's top directory removed) keep accepts.
func walkTarball(r io.Reader, keep func(name string) bool, fn func(name string, body []byte) error) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(h.Name)
		if _, rest, ok := strings.Cut(name, "/"); ok {
			name = rest
		}
		if !keep(name) || h.Size > maxRefFile {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(tr, maxRefFile))
		if err != nil {
			return err
		}
		if err := fn(name, body); err != nil {
			return err
		}
	}
}
