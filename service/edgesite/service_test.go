package edgesite

import (
	"strings"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

func TestParseHostname(t *testing.T) {
	for in, want := range map[string]string{
		"www.example.com": "www.example.com", "WWW.Example.COM": "www.example.com",
		"xn--eckwd4c7c.example": "xn--eckwd4c7c.example", "edge": "edge",
	} {
		if got, err := ParseHostname(in); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, in := range []string{
		"", "*.example.com", "a.example.com:443", "https://a.example.com", "a..example.com", "a.example.com.",
		"203.0.113.1", "2001:db8::1", "-a.example.com", "a-.example.com", "a b.example.com", "a.example.com\n", "ドメイン.example",
		strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 127) + "example",
	} {
		if got, err := ParseHostname(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestApplyGetDeleteDiff(t *testing.T) {
	ctx := t.Context()
	var notLoaded []string
	s := &Service{Handlers: New(), NotLoadedOn: func(host string) []string {
		if host != "b.example" {
			return nil
		}
		return notLoaded
	}}
	apply := func(host, cert, key string) error {
		_, err := s.Apply(ctx, &pbaccess.ResourceEdgeSiteActionApplyArgsDTO{Hostname: host, CertPath: cert, KeyPath: key})
		return err
	}
	for _, bad := range [][3]string{{"*.example", "a.crt", "a.key"}, {"a.example", "", "a.key"}, {"a.example", "a.crt", ""}, {"a.example", "/etc/a.crt", "a.key"}, {"a.example", "a.crt", "../a.key"}} {
		if err := apply(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if n := len(s.Desired()); n != 0 {
		t.Fatalf("%d refused sites stored", n)
	}

	notLoaded = []string{"n1: no such file"}
	if err := apply("A.example", "./a.crt", "a.key"); err != nil {
		t.Errorf("a's apply reports b's certificate: %v", err)
	}
	if err := apply("b.example", "b.crt", "b.key"); err == nil || !strings.Contains(err.Error(), "n1: no such file") {
		t.Errorf("b's apply: %v", err)
	}
	if d, err := s.Diff(ctx, nil); err != nil || len(d.Entries) != 1 || !strings.HasPrefix(d.Entries[0], "b.example: ") {
		t.Errorf("diff: %v, %v", d, err)
	}
	if !s.UsesFiles("a.crt", "a.key") || s.UsesFiles("a.crt", "b.key") {
		t.Error("UsesFiles")
	}
	if got, err := s.Get(ctx, &pbaccess.ResourceEdgeSiteActionGetArgsDTO{Hostname: "a.EXAMPLE"}); err != nil || got.CertPath != "a.crt" {
		t.Errorf("get: %v, %v", got, err)
	}
	if _, err := s.Delete(ctx, &pbaccess.ResourceEdgeSiteActionDeleteArgsDTO{Hostname: "a.EXAMPLE"}); err != nil || len(s.Desired()) != 1 {
		t.Errorf("delete: %v, %d left", err, len(s.Desired()))
	}
}
