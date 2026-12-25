package nodewatch

import (
	"context"
	"encoding/json"
	"time"
)

// reconnectSettle is how long what a node lacks right after it connected (Finding.Node)
// may take to arrive. The metrics of all nodes are back within a minute after a restart
// of the control plane, and so is what it sends to an agent that was restarted.
const reconnectSettle = 5 * time.Minute

// settleReconnected marks as Settling the findings about a node that connected less than
// reconnectSettle ago, unless they have been there for that long already: a node that
// connects anew again and again must not keep them from being told. (So two short gaps
// that two passes in a row happen to hit are told too.) When the connections cannot be
// read, nothing is held back. What was seen when is in memory only: with --interval 0,
// which runs one pass per process, the age of the connection alone decides.
func (m *Monitor) settleReconnected(ctx context.Context, now time.Time, findings []Finding) {
	since := map[string]time.Time{}
	var ages map[string]time.Duration
	for i := range findings {
		f := &findings[i]
		if f.Node == "" {
			continue
		}
		first, known := m.reconnectSince[f.Key]
		if !known {
			first = now
		}
		since[f.Key] = first
		if now.Sub(first) >= reconnectSettle {
			continue
		}
		if ages == nil {
			var err error
			if ages, err = connectionAges(ctx, m.Rules); err != nil {
				m.Logger.Warn("nodewatch: connection_list unreadable; what a node lacks because it just connected is told at once", "error", err)
				ages = map[string]time.Duration{}
			}
		}
		if age, ok := ages[f.Node]; ok && age < reconnectSettle {
			f.Settling = true
			m.Logger.Info("nodewatch: not told yet, the node just connected", "finding", f.Key, "connected_for", age)
		}
	}
	m.reconnectSince = since
}

// connectionAges returns how long each node has been connected, by its common name.
// Should it have several connections, the newest counts.
func connectionAges(ctx context.Context, call ToolCaller) (map[string]time.Duration, error) {
	raw, err := call(ctx, "connection_list")
	if err != nil {
		return nil, err
	}
	var conns struct {
		Items []struct {
			CommonName string `json:"common_name"`
			Age        string `json:"age"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(raw), &conns); err != nil {
		return nil, err
	}
	ages := map[string]time.Duration{}
	for _, c := range conns.Items {
		age, err := time.ParseDuration(c.Age)
		if c.CommonName == "" || err != nil {
			continue
		}
		if old, ok := ages[c.CommonName]; !ok || age < old {
			ages[c.CommonName] = age
		}
	}
	return ages, nil
}
