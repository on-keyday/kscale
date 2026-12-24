package dnsconfig

import (
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

func TestApplyStoresNothingANodeWouldRefuse(t *testing.T) {
	type dto = pbaccess.ResourceDnsConfigActionApplyArgsDTO
	s := &Service{Handlers: New()}
	for _, bad := range []*dto{
		{Name: "default", Domain: "example.com", Nameservers: []string{"ns1.example.com=192.0.2.300"}},
		{Name: "default", Domain: "example.com", Nameservers: []string{"ns1.example.com=192.0.2.53", ""}},
		{Name: "default", Domain: "example..com"},
		{Name: "default", Domain: "example.com", Port: 65536 + 53},
	} {
		if _, err := s.Apply(t.Context(), bad); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	if d := s.Desired(); len(d) != 0 {
		t.Fatalf("stored: %v", d)
	}
	for _, good := range []*dto{
		{Name: "default"},
		{Name: "default", Port: 53, Domain: "Example.com.", Nameservers: []string{"ns1.example.com=192.0.2.53", "ns1.example.com=2001:db8::53", "ns.example.net"}},
	} {
		if _, err := s.Apply(t.Context(), good); err != nil {
			t.Errorf("%v: %v", good, err)
		}
	}
	if d := s.Desired(); len(d) != 1 || d[0].Domain != "Example.com." {
		t.Fatalf("stored: %v", d)
	}
}
