package client

import (
	"context"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/bgpspeaker"
	"github.com/on-keyday/kscale/service/dnsconfig"
	"github.com/on-keyday/kscale/service/routerconfig"
	"github.com/on-keyday/kscale/service/secret"
	"github.com/on-keyday/objtrsf/trsf/mock"
)

// A `--dump` carries sensitive fields blank (it is built from list). Applying that
// dump back must leave the stored secrets as they were: the router password and the
// dns api_token and the BGP key, which reconcile pushes to the nodes from Desired().
//
// The QUIC-LB secrets have no sensitive field, the control plane makes their values:
// the dump must leave the values, their config IDs and which one is active.
func TestDumpReapplyKeepsSensitiveFields(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	clientT, serverT := mock.SetupClientServerEx(t, slog.LevelWarn)
	mock.BackgroundIO(t, clientT, serverT)

	routers := routerconfig.New()
	dns := dnsconfig.New()
	speakers := bgpspeaker.New()
	quicLB := secret.NewStore()
	mgr := rpc.NewRPCManager()
	pb.RegisterSecretServiceServer(mgr, &secret.Handlers{Store: quicLB})
	pb.RegisterRouterConfigServiceServer(mgr, routers)
	pb.RegisterDnsConfigServiceServer(mgr, dns)
	pb.RegisterBgpSpeakerServiceServer(mgr, &bgpspeaker.Service{Handlers: speakers})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	go func() {
		for {
			conn, err := serverT.AcceptBidirectionalStream(ctx)
			if err != nil {
				return
			}
			go func() {
				magic, err := rpc.DecodeMagic(ctx, conn)
				if err != nil || magic != rpc.StreamMagicRPCS {
					conn.CloseBoth()
					return
				}
				mgr.HandleService(ctx, logger, conn)
			}()
		}
	}()
	src := rpc.NewTrsfStreamSource(clientT, logger)

	const password, token, bgpKey = "p:w@ss", "cf-token-0123", "bgp-k3y"
	if _, err := ApplyConfig(ctx, src, []byte(
		ApplyEntryYAML("router-config", map[string]string{"node": "r1", "hostname": "198.51.100.1", "username": "admin", "password": password})+
			ApplyEntryYAML("dns-config", map[string]string{"name": "default", "port": "53", "domain": "example.com", "nameservers": "ns1.example.com=192.0.2.53,ns.example.net", "api_token": token})+
			ApplyEntryYAML("bgp-speaker", map[string]string{"node": "l4lb/*", "peer": "198.51.100.1", "local_as": "64497", "peer_as": "64496", "tcp_auth": "md5", "tcp_auth_key": bgpKey}))); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	// The active secret is the last created, here not the last by name.
	for _, n := range []string{"lb-2", "lb-1"} {
		if _, err := ApplyConfig(ctx, src, []byte(ApplyEntryYAML("secret", map[string]string{"name": n, "length": "16"}))); err != nil {
			t.Fatalf("apply of secret %s: %v", n, err)
		}
	}
	quicLBBefore := quicLB.Desired()

	dump, err := DumpDesired(ctx, src)
	if err != nil {
		t.Fatalf("dump: %v", err)
	}
	if strings.Contains(dump, password) || strings.Contains(dump, token) || strings.Contains(dump, bgpKey) {
		t.Fatalf("the dump exposes a secret:\n%s", dump)
	}
	if !strings.Contains(dump, "resource: router-config") || !strings.Contains(dump, "resource: dns-config") || !strings.Contains(dump, "resource: bgp-speaker") || strings.Count(dump, "resource: secret\n") != 2 {
		t.Fatalf("the dump lacks the applied entries:\n%s", dump)
	}
	results, err := ApplyConfig(ctx, src, []byte(dump))
	if err != nil {
		t.Fatalf("re-apply of the dump: %v\n%s", err, dump)
	}
	wantSecretStatus(t, results, map[string]string{"router-config": "password=kept", "dns-config": "api_token=kept", "bgp-speaker": "tcp_auth_key=kept"})

	if got := desiredOne(t, routers.Desired()); got.Password != password || got.Hostname != "198.51.100.1" {
		t.Fatalf("router_config after the dump round trip: %+v", got)
	}
	if got := desiredOne(t, dns.Desired()); got.ApiToken != token || got.Domain != "example.com" || got.Port != 53 ||
		!slices.Equal(got.Nameservers, []string{"ns1.example.com=192.0.2.53", "ns.example.net"}) {
		t.Fatalf("dns_config after the dump round trip: %+v", got)
	}
	if got := desiredOne(t, speakers.Desired()); got.TcpAuthKey != bgpKey || got.TcpAuth != "md5" {
		t.Fatalf("bgp_speaker after the dump round trip: %+v", got)
	}

	if got := quicLB.Desired(); !reflect.DeepEqual(got, quicLBBefore) {
		t.Fatal("the dump round trip changed the QUIC-LB secrets")
	}

	// A control plane that has lost the entries gets them without the secrets, and the
	// apply says so.
	var lost []string
	for _, e := range strings.SplitAfter(dump, "\n\n") {
		if strings.Contains(e, "resource: router-config") || strings.Contains(e, "resource: dns-config") {
			lost = append(lost, e)
		}
	}
	for res, args := range map[string]map[string]string{"router-config": {"node": "r1"}, "dns-config": {"name": "default"}} {
		if _, err := DispatchResource(ctx, src, res, "delete", args); err != nil {
			t.Fatalf("delete of %s: %v", res, err)
		}
	}
	if results, err = ApplyConfig(ctx, src, []byte(strings.Join(lost, ""))); err != nil {
		t.Fatalf("apply of the dump without the stored entries: %v", err)
	}
	wantSecretStatus(t, results, map[string]string{"router-config": "password=none", "dns-config": "api_token=none"})
	if r, d := desiredOne(t, routers.Desired()), desiredOne(t, dns.Desired()); r.Password != "" || d.ApiToken != "" {
		t.Fatalf("deleted secrets came back: %+v, %+v", r, d)
	}

	// A non-empty value replaces the stored one.
	if _, err := ApplyConfig(ctx, src, []byte(ApplyEntryYAML("router-config", map[string]string{"node": "r1", "hostname": "198.51.100.1", "username": "admin", "password": "new"}))); err != nil {
		t.Fatalf("apply of a new password: %v", err)
	}
	if got := desiredOne(t, routers.Desired()); got.Password != "new" {
		t.Fatalf("a new password was not stored: %+v", got)
	}
	if _, err := ApplyConfig(ctx, src, []byte(ApplyEntryYAML("dns-config", map[string]string{"name": "default", "port": "53", "domain": "example.com", "api_token": "new-token"}))); err != nil {
		t.Fatalf("apply of a new api_token: %v", err)
	}
	if got := desiredOne(t, dns.Desired()); got.ApiToken != "new-token" {
		t.Fatalf("a new api_token was not stored: %+v", got)
	}
}

// wantSecretStatus checks what the applies said of the secrets, by resource; a resource
// not in want must say nothing.
func wantSecretStatus(t *testing.T, results []ApplyResult, want map[string]string) {
	t.Helper()
	got := map[string]string{}
	for _, r := range results {
		if s := r.SecretStatus(); s != "" {
			got[r.Resource] = s
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("secret status %v, want %v", got, want)
	}
}

func desiredOne[T any](t *testing.T, items []*T) *T {
	t.Helper()
	if len(items) != 1 {
		t.Fatalf("want 1 desired entry, got %d", len(items))
	}
	return items[0]
}
