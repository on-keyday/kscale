package main

import (
	"context"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/workload"
)

// Features reports every ContainerSpec field the generated type has, so a
// field must reach the engine: each field set alone changes the engine's spec.
// A field added to the proto but not carried into workload.Spec fails here
// instead of being reported as known and dropped.
func TestSpecFromProtoCarriesEveryField(t *testing.T) {
	fields, err := pb.KnownFields[pb.WorkloadServiceContainerSpec]()
	if err != nil {
		t.Fatal(err)
	}
	zero := specFromProto(&pb.WorkloadServiceContainerSpec{}, nil)
	for _, f := range fields {
		if reflect.DeepEqual(specFromProto(f.Sample, nil), zero) {
			t.Errorf("field %d (%s) does not reach workload.Spec", f.Number, f.Name)
		}
	}
}

func TestFeaturesReportsEveryField(t *testing.T) {
	resp, err := (&workloadService{}).Features(context.Background(), &wkt.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.ContainerSpecFields) != 32 || resp.ContainerSpecFields[0] != 1 || resp.ContainerSpecFields[31] != 32 {
		t.Fatalf("fields = %v", resp.ContainerSpecFields)
	}
}

// The two calls that deliver a container's identity reach the engine.
func TestIdentityCallsReachTheEngine(t *testing.T) {
	s := &workloadService{engine: workload.NewEngine(nil, nil), logger: slog.New(slog.DiscardHandler)}
	defer s.engine.Close()
	// This engine has no secret root: both are refused for that reason, by the engine.
	if _, err := s.NewIdentityKey(context.Background(), &pb.WorkloadServiceNewIdentityKeyRequest{Spec: &pb.WorkloadServiceContainerSpec{Name: "web"}}); err == nil || !strings.Contains(err.Error(), "no directory for secrets") {
		t.Errorf("NewIdentityKey: %v", err)
	}
	if _, err := s.InstallIdentity(context.Background(), &pb.WorkloadServiceInstallIdentityRequest{Container: "web"}); err == nil || !strings.Contains(err.Error(), "no directory for secrets") {
		t.Errorf("InstallIdentity: %v", err)
	}
}
