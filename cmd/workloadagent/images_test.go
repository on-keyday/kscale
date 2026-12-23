package main

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
)

// An image declared by digest reaches the runtime as it is, and ListContainers
// answers with what the runtime says the container was made from.
func TestImageByDigest(t *testing.T) {
	const id = "sha256:1d"
	digest := "registry.example/web@sha256:" + strings.Repeat("a", 64)
	rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}, imageID: id, imageDigest: digest}
	dp := &gateDatapath{attached: true}
	engine := newEngine(rt, dp, nil)
	defer engine.Close()
	logger := slog.New(slog.DiscardHandler)
	svc := &workloadService{engine: engine, sync: &endpointSync{engine: engine, dp: dp, logger: logger}, conn: 1, logger: logger}
	req := &pb.WorkloadServiceApplyContainersRequest{Containers: []*pb.WorkloadServiceContainerSpec{{Name: "web", Image: digest, Restart: "always"}}}
	if _, err := svc.ApplyContainers(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	for _, c := range rt.ctrs {
		if c.Image.Image != digest {
			t.Fatalf("the runtime was given image %q, want %q", c.Image.Image, digest)
		}
	}
	resp, err := svc.ListContainers(context.Background(), &wkt.Empty{})
	if err != nil || len(resp.Containers) != 1 {
		t.Fatalf("ListContainers = %+v, %v", resp, err)
	}
	if c := resp.Containers[0]; c.Image != digest || c.ImageDigest != digest || c.ImageId != id {
		t.Fatalf("status has image %q, digest %q, ID %q", c.Image, c.ImageDigest, c.ImageId)
	}
}
