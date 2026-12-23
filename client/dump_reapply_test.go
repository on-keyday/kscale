package client

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/dnsconfig"
	"github.com/on-keyday/kscale/service/routerconfig"
	"github.com/on-keyday/objtrsf/trsf/mock"
)

// A `--dump` carries sensitive fields blank (it is built from list). Applying that
// dump back must leave the stored secrets as they were: the router password and the
// dns api_token, which reconcile pushes to the nodes from Desired().
func TestDumpReapplyKeepsSensitiveFields(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	clientT, serverT := mock.SetupClientServerEx(t, slog.LevelWarn)
	mock.BackgroundIO(t, clientT, serverT)

	routers := routerconfig.New()
	dns := dnsconfig.New()
	mgr := rpc.NewRPCManager()
	pb.RegisterRouterConfigServiceServer(mgr, routers)
	pb.RegisterDnsConfigServiceServer(mgr, dns)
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

	const password, token = "p:w@ss", "cf-token-0123"
	if _, err := ApplyConfig(ctx, src, []byte(
		ApplyEntryYAML("router-config", map[string]string{"node": "r1", "hostname": "198.51.100.1", "username": "admin", "password": password})+
			ApplyEntryYAML("dns-config", map[string]string{"name": "default", "port": "53", "domain": "example.com", "nameservers": "ns1.example.com=192.0.2.53,ns.example.net", "api_token": token}))); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	dump, err := DumpDesired(ctx, src)
	if err != nil {
		t.Fatalf("dump: %v", err)
	}
	if strings.Contains(dump, password) || strings.Contains(dump, token) {
		t.Fatalf("the dump exposes a secret:\n%s", dump)
	}
	if !strings.Contains(dump, "resource: router-config") || !strings.Contains(dump, "resource: dns-config") {
		t.Fatalf("the dump lacks the applied entries:\n%s", dump)
	}
	if _, err := ApplyConfig(ctx, src, []byte(dump)); err != nil {
		t.Fatalf("re-apply of the dump: %v\n%s", err, dump)
	}

	if got := desiredOne(t, routers.Desired()); got.Password != password || got.Hostname != "198.51.100.1" {
		t.Fatalf("router_config after the dump round trip: %+v", got)
	}
	if got := desiredOne(t, dns.Desired()); got.ApiToken != token || got.Domain != "example.com" || got.Port != 53 ||
		!slices.Equal(got.Nameservers, []string{"ns1.example.com=192.0.2.53", "ns.example.net"}) {
		t.Fatalf("dns_config after the dump round trip: %+v", got)
	}

	// A non-empty value still replaces the stored one.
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

func desiredOne[T any](t *testing.T, items []*T) *T {
	t.Helper()
	if len(items) != 1 {
		t.Fatalf("want 1 desired entry, got %d", len(items))
	}
	return items[0]
}
