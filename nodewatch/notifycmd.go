package nodewatch

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// DefaultNotifyTimeout bounds one notification command.
const DefaultNotifyTimeout = 30 * time.Second

// CommandSink delivers a notice by running an operator-supplied executable, so
// nodewatch stays agnostic of the channel (chat, push, an agent harness, …): the
// command gets NODEWATCH_LEVEL (info|warn|error, or heartbeat when Heartbeat is used)
// and NODEWATCH_TITLE in its environment and the body on stdin, and exit 0 means
// delivered.
type CommandSink struct {
	Path    string
	Timeout time.Duration // 0 = DefaultNotifyTimeout
}

// Send runs the command once for n.
func (c CommandSink) Send(ctx context.Context, n Notice) error {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultNotifyTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Path)
	cmd.Env = append(os.Environ(), "NODEWATCH_LEVEL="+n.Level, "NODEWATCH_TITLE="+n.Title)
	cmd.Stdin = strings.NewReader(n.Text)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	// A hook's own children may hold stderr open past its exit; don't wait on them.
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("notify command %s: %w: %s", c.Path, err, capRunes(strings.TrimSpace(stderr.String()), 500))
	}
	return nil
}
