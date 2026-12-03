package edgecat

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"
)

// tarball builds a gzipped tar of name -> content, as GitHub's archive endpoint
// serves a repository (everything under one top directory).
func tarball(t *testing.T, files map[string]string) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: "repo-main/" + name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return bytes.NewReader(buf.Bytes())
}
