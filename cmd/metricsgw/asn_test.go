package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The ASN file is fetched gzipped and handed on decompressed; an HTTP error is
// an error (the old table then stays).
func TestFetchASN(t *testing.T) {
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte("1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n"))
	w.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			http.NotFound(rw, r)
			return
		}
		rw.Write(gz.Bytes())
	}))
	defer srv.Close()

	rc, err := fetchASN(context.Background(), srv.URL+"/ip2asn.tsv.gz")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	if string(b) != "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n" {
		t.Fatalf("%q", b)
	}
	if _, err := fetchASN(context.Background(), srv.URL+"/missing"); err == nil {
		t.Fatal("404 accepted")
	}
}
