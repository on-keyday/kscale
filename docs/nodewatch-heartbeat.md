# Heartbeats of nodewatch

nodewatch tells the operator of anomalies through the executable `--notify-cmd`. When
nothing arrives, either there is nothing to tell, or the way there is broken: nodewatch
stopped or hangs, the command fails, a credential expired, the network is down. nodewatch
cannot report that itself. With `--heartbeat-every` it sends a heartbeat the same way as
the notices, and a receiver elsewhere raises the alarm when they stop coming.

It is off by default. **nodewatch only sends the heartbeats: without a receiver that
notices their absence, they detect nothing.**

## The command

`--notify-cmd` is run as for a notice, with the body on stdin and exit 0 for delivered, but
with `NODEWATCH_LEVEL=heartbeat`. Make the command handle that level before turning
heartbeats on. It should pass them along the same way as notices, and to the receiver, not
to a human. What it handles otherwise than a notice is not tested by the heartbeat.

```
last pass: 2026-01-02T03:04:05Z, took 1m30s
failed checks: 0
model: ok
undelivered notices: 1
failed deliveries since the last heartbeat: 3, last 2026-01-02T03:04:01Z: "notify command …"
```

| line | |
|---|---|
| `last pass` | when the last monitoring pass ended |
| `failed checks` | findings of that pass that say a rule could not do its work (`check …` in the notices); one rule can have several |
| `model` | `ok`, or `failed` when its run ended with an error (which is in the log). One that ran out of `--max-steps`, or that did not report, is `ok`. The rules work without the model |
| `undelivered notices` | notices that failed and will be sent again. If it stays above 0 in heartbeats that do arrive, for longer than `--interval` and `--edge-every`, the command refuses these notices in particular, for instance as too long (`--notice-max-bytes`) |
| `failed deliveries since the last heartbeat` | attempts, those of heartbeats included, and the last error |

The error is quoted and cut to 200 bytes, and the body keeps to `--notice-max-bytes`. It holds
the path of the command and what that wrote to stderr: the command must not write a
credential there. Failures of the edge pass and of the memory consolidation are in the log
only.

## The receiver

It must not depend on what it watches: not on the host of nodewatch, nor on the network or
the channel the notices take, and it needs another way to reach the operator.

There is no timer behind the heartbeats. One is sent when all that nodewatch does in a
round (the monitoring pass, and at times the edge pass and the memory consolidation) has
returned, if the last one delivered is at least `--heartbeat-every` old; one that fails is
tried again after the next round. So a pass that hangs stops them too, and they come up
to `--interval` and a round later than `--heartbeat-every`. The first comes after the first pass.

Raise the alarm when none has arrived for `--heartbeat-every` + 2 × (`--interval` + the
longest round). That allows for one failed attempt; one that is lost although the command
exited 0 costs another `--heartbeat-every`. A round takes minutes with a slow model, and
the edge pass may add 15, and so may the memory consolidation (`--consolidate-every`). Judge by when a heartbeat arrived, not by
the times in it, which are of the clock of nodewatch's host. The receiver must also raise
the alarm when it has never seen one.

With `--interval 0` nodewatch runs once, and sends a heartbeat in every run.
