package stat

import "testing"

func TestGetHostCapacity(t *testing.T) {
	got, err := GetHostCapacity()
	if err != nil {
		t.Fatal(err)
	}
	if got.CpuCount == 0 || got.MemoryTotal == 0 || got.Arch == "" {
		t.Fatalf("got %+v", got)
	}
	if got.KernelVersion != "" || got.DiskTotal != 0 {
		t.Fatalf("more than the capacity is reported: %+v", got)
	}
}
