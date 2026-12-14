package speaker

import (
	"bytes"
	"context"
	"net/netip"
	"testing"

	"github.com/on-keyday/kscale/bgp/wire"
)

// iBGP: empty AS_PATH and a LOCAL_PREF (RFC 4271 5.1.2, 5.1.5); ORIGIN,
// AS_PATH and NEXT_HOP are well-known transitive.
func TestEncodeIBGPAttributes(t *testing.T) {
	msgs, _, _, err := encodeDiff(nil, map[netip.Prefix]Route{p1: {Prefix: p1, NextHop: nh1}}, 64497, true)
	if err != nil {
		t.Fatal(err)
	}
	var p wire.BGPPacket
	if err := p.Read(bytes.NewReader(msgs[0])); err != nil {
		t.Fatal(err)
	}
	seen := map[wire.AttributeCode]bool{}
	for i := range p.Update().PathAttr.Data {
		a := &p.Update().PathAttr.Data[i]
		seen[a.Type.Code] = true
		switch a.Type.Code {
		case wire.AttributeCode_ORIGIN, wire.AttributeCode_AS_PATH, wire.AttributeCode_NEXT_HOP, wire.AttributeCode_LOCAL_PREF:
			if a.Type.Optional() || !a.Type.Transitive() {
				t.Errorf("%v: optional=%v transitive=%v, want well-known transitive", a.Type.Code, a.Type.Optional(), a.Type.Transitive())
			}
		}
		if ap := a.AsPath(); ap != nil && len(ap.Segments) != 0 {
			t.Errorf("iBGP AS_PATH = %+v, want empty", ap.Segments)
		}
	}
	for _, c := range []wire.AttributeCode{wire.AttributeCode_ORIGIN, wire.AttributeCode_AS_PATH, wire.AttributeCode_NEXT_HOP, wire.AttributeCode_MULTI_EXIT_DISC, wire.AttributeCode_LOCAL_PREF} {
		if !seen[c] {
			t.Errorf("attribute %v missing", c)
		}
	}
}

func TestRunRefusesBadConfig(t *testing.T) {
	good := Config{Peer: "127.0.0.1:1", LocalAS: 64497, RouterID: nh1}
	for name, mod := range map[string]func(*Config){
		"no router id":   func(c *Config) { c.RouterID = netip.Addr{} },
		"zero router id": func(c *Config) { c.RouterID = netip.MustParseAddr("0.0.0.0") },
		"IPv6 router id": func(c *Config) { c.RouterID = netip.MustParseAddr("2001:db8::1") },
		"no local AS":    func(c *Config) { c.LocalAS = 0 },
		"hold time 2":    func(c *Config) { c.HoldTime = 2 },
	} {
		cfg := good
		mod(&cfg)
		// A valid config would dial and retry until ctx ends; a bad one returns at once.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := New(cfg).Run(ctx); err == nil || err == context.Canceled {
			t.Errorf("%s: Run = %v, want a config error", name, err)
		}
	}
}
