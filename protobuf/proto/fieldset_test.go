package proto

import (
	"slices"
	"testing"
)

// The field list comes from the generated type: every ContainerSpec field, in
// number order, under its proto name.
func TestKnownFieldsReadsTheGeneratedType(t *testing.T) {
	fields, err := KnownFields[WorkloadServiceContainerSpec]()
	if err != nil {
		t.Fatal(err)
	}
	if len(fields) != 25 {
		t.Fatalf("ContainerSpec fields = %d, want 25", len(fields))
	}
	for i, f := range fields {
		if f.Number != uint64(i+1) {
			t.Fatalf("field %d has number %d", i, f.Number)
		}
		b, err := f.Sample.Append(nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := PresentFields(b); !slices.Equal(got, []uint64{f.Number}) {
			t.Fatalf("sample of %s encodes fields %v", f.Name, got)
		}
	}
	if fields[16].Name != "memory_limit_bytes" || fields[17].Name != "secret_env" {
		t.Fatalf("names = %q, %q", fields[16].Name, fields[17].Name)
	}

	// A message with message-typed fields works too.
	req, err := KnownFields[WorkloadServiceApplyContainersRequest]()
	if err != nil || len(req) != 3 || req[0].Name != "containers" || req[1].Name != "secrets" || req[2].Name != "generation" {
		t.Fatalf("ApplyContainersRequest fields = %+v, %v", req, err)
	}
}

// PresentFields reads only what is set: zero values are not on the wire.
func TestPresentFields(t *testing.T) {
	spec := &WorkloadServiceContainerSpec{Name: "a", Image: "img", MemoryLimitBytes: 1 << 20, SecretEnv: []string{"K=s"}}
	b, err := spec.Append(nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PresentFields(b)
	if err != nil || !slices.Equal(got, []uint64{1, 2, 17, 18}) {
		t.Fatalf("present = %v, %v", got, err)
	}
	if got, err := PresentFields(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty message: %v, %v", got, err)
	}
	if _, err := PresentFields([]byte{0x0a, 0x05, 'a'}); err == nil {
		t.Fatal("truncated message decoded")
	}
}
