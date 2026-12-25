# Trying an eBPF object: `confirm_within`

A `dp_object` with `confirm_within` (seconds) is loaded on trial. A node where nobody confirms
it in that time goes back by itself to the set it ran before, or unloads the slot if there was
none. It needs no connection for that, so it also undoes an object that cut it off.

    cli --resource dp-object --op apply --name netdp --node '*' --slot netdp \
        --files main=netdp-2.o --confirm_within 300
    # check the nodes, from outside kscale too; then, with the revision that apply answered:
    cli --resource dp-object --op confirm --name netdp --node 'workload/*' --revision <n>

`--node` of `confirm` is a selector, as in the declaration. It reaches the connected nodes on
which the entry is in force; name one node to confirm only the one that was checked. If any of
them did not confirm, the call fails and names those that did and those that did not. An entry
that was applied again meanwhile is another trial, and the old revision is refused.

`cli --resource dp-object --op diff` asks the nodes, and has a line for each trial that waits
for its confirm, was reverted, or was never loaded.

## When all nodes confirmed

Apply the entry again without `confirm_within`. Nothing is loaded again. Do not leave this
out: while `confirm_within` stays, a node that joins later gets a trial of its own. If nobody
confirms that one, the node goes back to nothing, as it had no `dp_object` before. For the slot
`netdp` this cuts its pods off the network until a set is loaded again. The same holds for the
first trial on a node that ran the agent's embedded object or a `workload_netdp_object`.

## After a revert

The node runs its previous set, and the alert `object_reverted` stays until one of these:

| What to do | What happens |
|---|---|
| apply the entry with other files | they are loaded |
| apply it again with `confirm_within` | the same files are on trial again |
| apply it again without | the same files are in force, on every node that the entry selects |
| delete it | the slot gets the next matching entry, or is unloaded |

`cli --apply --set` leaves out an entry that its document did not change, so for the second row
use `--op apply`.

Until then the other `dp_object` entries of the node are applied as always.

Applying without `confirm_within` also ends a trial that still waits: the set stays, and nothing
reverts it. Do that only once the nodes were checked.

## Limits

- An agent that does not know trials gets no `dp_object` at all while an entry with
  `confirm_within` selects its node, because it would load the set for good. `reconcile_errors`
  of the node says so. Update the agent, or apply without `confirm_within`.
- Agents from before `confirm` (the first that knew trials) take only a confirm. Applied without
  `confirm_within`, a trial that waits is still reverted at its deadline, although the apply
  succeeds; after a revert the same files are refused, and each push is an error, which fails the
  apply of other entries. There, apply with `confirm_within`, confirm, and only then without.
- A control plane from before `confirm` shows a revert on a newer agent only in the
  `object_trials` of the node's stats.
- An agent that restarts forgets its trials. It loads an unconfirmed or reverted set on trial
  again when it connects; if nobody confirms, it goes back to the set that was last in force.
