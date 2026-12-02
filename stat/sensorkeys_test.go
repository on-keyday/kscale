package stat

import (
	"slices"
	"testing"
)

// Several DDR5 DIMMs each report a "spd5118" sensor: the keys must come out unique,
// or the node's metrics exposition fails as a whole (duplicate label set).
func TestUniqueSensorKeys(t *testing.T) {
	got := uniqueSensorKeys([]string{"spd5118", "coretemp_core_0", "spd5118", "spd5118", "nvme_composite"})
	want := []string{"spd5118", "coretemp_core_0", "spd5118#2", "spd5118#3", "nvme_composite"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
