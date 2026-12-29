# Replacing popcacheagent on a node

Restart the agents one node at a time, and wait until a node serves again before the next.
New connections through the VIP are then answered all the time:

1. On SIGTERM (or SIGINT) the agent reports that it is leaving and serves on for
   `--leave-wait` (default 10s: time for one push to an l4lb that fails and is repeated).
2. The control plane takes the node out of the l4lbs' destinations, within about 5s
   (stats every 2s, a pass every 3s). New connections go to the other popcache nodes.
3. The agent closes its listeners, gives open requests up to 5s, tells the clients of what
   is left, and exits. So a stop takes 10 to 17s (a request that has not ended 7s after the
   listeners were told to close is not waited for); the service manager must allow that
   (systemd's default is 90s, `docker stop` kills after 10s, so give it `--time 20`).
4. The new process is a destination again once it serves.

A second signal ends the process at once. `--leave-wait 0` closes at once.

## What it does not cover

- **Open connections.** The l4lb has no table of popcache connections, it hashes every
  packet. When a node leaves the destinations, the packets of its TCP connections go to
  another node, which resets them. When the node is back, the same happens to connections
  that another node took for it meanwhile. To keep these few, the leaving agent closes
  idle HTTP/1.1 connections, ends HTTP/1.1 and HTTP/2 ones with their next answer, and
  tells HTTP/3 clients to go at once, closing what is left of theirs after 5s. An idle
  HTTP/2 connection stays until the end. A long download through the node is cut. An
  HTTP/3 connection opened in the seconds before the l4lbs change gets no answer after
  that until the agent closes it.
- **An l4lb that is connected but does not answer.** The control plane pushes to one after
  the other, so such an l4lb can delay the others beyond `--leave-wait`.
- **The only popcache node.** It stays a destination while no other one serves, and
  answers until it closes. Requests fail from then until the next process serves.
- **All popcache nodes at once.** While all are leaving, the one that began last (as the
  control plane saw it) is the only destination, and is then as above. Those that it saw
  begin in the same pass all stay destinations until they close.
- **A crash, SIGKILL or a power loss**, `node stop`, and a control plane that is out of
  reach: the l4lbs go on sending to the node until the control plane has noticed.
- **An older version.** The old process decides, so the update from an agent without
  `--leave-wait` still has the gap once. A control plane that does not know the report
  ignores it: update the control plane first.

`node drain` does not take a popcache node out of the l4lbs' destinations, and is not
needed for a restart.
