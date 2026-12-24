package stat

import (
	"fmt"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	"golang.org/x/sys/unix"
)

// ReadKernelClock returns what the kernel knows of how its wall clock is synchronized. It
// changes nothing and needs no privilege.
func ReadKernelClock() (*pb.KernelClock, error) {
	var t unix.Timex // no modes: only read
	if _, err := unix.Adjtimex(&t); err != nil {
		return nil, fmt.Errorf("adjtimex: %w", err)
	}
	return &pb.KernelClock{Unsynced: t.Status&unix.STA_UNSYNC != 0, MaxErrorUs: int64(t.Maxerror)}, nil
}
