# Metrics gateway

`metricsgw` serves the metrics of the control plane and of all dataplane nodes on one
plain HTTP `/metrics`. For each scrape it reads all of them through the control plane,
side by side. A node that does not answer in time costs only its own metrics.

## Which node is missing

Every scrape reports on every target, the control plane (`controlplane`) and each node by
its common name:

| metric | |
|---|---|
| `metricsgw_target_up{target}` | 1: the scrape has the target's metrics; 0: they could not be read |
| `metricsgw_target_scrape_duration_seconds{target}` | how long it took to read them, or to give up |

The metrics of a target with 0 are absent from that scrape; old values are not repeated.
The log of `metricsgw` says why. If `metricsgw` cannot reach the control plane at all, it
answers 503, and Prometheus's own `up` is 0.

To alert on a node: `metricsgw_target_up == 0`. The label is `target` and not `instance`,
which is on the metrics that the node itself reports. To join the two:

    label_replace(metricsgw_target_up, "instance", "$1", "target", "(.*)")

## Limits

- The targets get Prometheus's `scrape_timeout` (which it sends along) less half a second,
  and at most 9.5 seconds.
- A node's answer may be up to 16 MiB, 200000 lines and 500000 labels, 64 on a line, and
  8 MiB as the gateway writes it. A larger one counts as not read. So does one that is
  not text exposition 0.0.4, such as with quoted metric or label names.
- 32 targets are read at the same time, and 4 scrapes. One more scrape gets a 503.
- If targets disagree on the type of a metric, say during an update, it is passed on as
  `untyped`, with all samples.
