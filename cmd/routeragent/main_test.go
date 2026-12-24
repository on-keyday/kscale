package main

import (
	"log/slog"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/router/dev"
)

// A pushed config without a password must not send the present one to another host.
func TestApplyConfigRefusesAnotherHostWithoutPassword(t *testing.T) {
	c := dev.NewClient("", "", "")
	s := &routerService{client: c, logger: slog.New(slog.DiscardHandler)}
	if _, err := s.ApplyConfig(t.Context(), &pb.RouterServiceApplyConfigRequest{Hostname: "198.51.100.1", Username: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyConfig(t.Context(), &pb.RouterServiceApplyConfigRequest{Hostname: "203.0.113.9", Username: "other"}); err == nil {
		t.Error("another host without a password was taken")
	}
	if c.Host != "198.51.100.1" || c.Username != "admin" || c.Password != "pw" {
		t.Errorf("a refused config changed the connection to %s as %s", c.Host, c.Username)
	}
}
