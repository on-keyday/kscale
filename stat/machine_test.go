package stat

import "testing"

func TestGetHostCapacity(t *testing.T) {
	got, err := GetHostCapacity()
	if err != nil {
		t.Fatal(err)
	}
	if got.CpuCount == 0 || got.MemoryTotal == 0 || got.DiskTotal == 0 || got.Arch == "" {
		t.Fatalf("got %+v", got)
	}
	if got.KernelVersion != "" || got.Os != "" || got.Platform != "" {
		t.Fatalf("more than the capacity is reported: %+v", got)
	}
}

// The control plane judges the disk by what the stat stream carries.
func TestGetMachineStatDisk(t *testing.T) {
	got, err := GetMachineStat()
	if err != nil {
		t.Fatal(err)
	}
	if got.DiskUsage == 0 || got.DiskAvailable == 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestGetMachineStatPressure(t *testing.T) {
	want, err := ReadPressure()
	if err != nil {
		t.Fatal(err)
	}
	if len(want) == 0 {
		t.Skip("no PSI on this kernel")
	}
	got, err := GetMachineStat()
	if err != nil || len(got.Pressure) != len(want) {
		t.Fatalf("got %+v, %v, want %d entries", got, err, len(want))
	}
}
