package main

import (
	"context"
	"reflect"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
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
	if len(resp.ContainerSpecFields) != 24 || resp.ContainerSpecFields[0] != 1 || resp.ContainerSpecFields[23] != 24 {
		t.Fatalf("fields = %v", resp.ContainerSpecFields)
	}
}
