package reconcile

import (
	"sync"

	"github.com/on-keyday/kscale/access/audit"
)

type changeRecorder struct {
	mu   sync.Mutex
	recs []audit.ChangeRecord
}

func (c *changeRecorder) RecordChange(r *audit.ChangeRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recs = append(c.recs, *r)
}

// lines returns "action key outcome" of every record.
func (c *changeRecorder) lines() (out []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.recs {
		out = append(out, r.Action+" "+r.Key+" "+string(r.Outcome))
	}
	return out
}
