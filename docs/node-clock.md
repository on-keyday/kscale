# The clocks of the nodes

The control plane and the nodes compare certificates and other times with their own
clocks, so these have to be close. A node that is more than 5 minutes behind the control
plane refuses the certificates it is renewed with, as not valid yet, and is cut off once
the one it holds expires. So does one that is further ahead than its certificates last: to
it they have expired.

The control plane asks every connected node for its time, on connect and every 30 seconds,
and computes the difference. It is off by at most half of the round trip; an answer that
takes more than 5 seconds is not used.

## Alerts

In `cli --resource alert --op list`, in the control plane's log, and told by nodewatch:

| kind | what it means | what to do |
|---|---|---|
| `clock_offset` | the node's clock is more than a minute (`--alert-clock-offset`) from the control plane's. Critical: more than 5 minutes behind | set the clock of the host that is wrong. If every node is off by about the same, that is the control plane's; if each by another amount, nothing synchronizes them |
| `clock_unsynced` | the kernel of the node's host has had no time from a time daemon for about nine hours, or since it started or somebody set the clock by hand | check the time daemon, and that it reaches a time server |

The first compares two clocks, and does not see that both are wrong. The second does not
see a daemon that follows a wrong server, and is not checked for the control plane's own
host unless an agent runs there. nodewatch tells of a warning only when it has
lasted for 5 minutes (`clock_offset`) or 15 (`clock_unsynced`), since a host that has just
started synchronizes its clock by itself, and once for all agents of a host.

## Metrics

The control plane's own metrics ([metrics-gateway.md](metrics-gateway.md)) have, for each
`node`:

| metric | |
|---|---|
| `kscale_node_clock_offset_seconds` | the node's clock less the control plane's; negative is behind |
| `kscale_node_clock_offset_error_seconds` | the most that the offset can be off |
| `kscale_node_clock_synced` | 0 when `clock_unsynced` holds, else 1 |
| `kscale_node_clock_max_error_seconds` | the kernel's maximum error. It grows by 0.5 ms per second until a time daemon sets the clock, up to 16 s |

A node that was not measured in the last 2 minutes has none of them. Neither has a node
whose agent is older than this feature, nor does it get these alerts. The last two are
missing also where the agent may not call `adjtimex`.
