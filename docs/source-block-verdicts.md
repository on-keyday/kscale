# Letting a wasm module block a client's address

A popcache wasm module declared with `can_block_sources` can ask that the address
that sent it a request be blocked (`block_source` in `edge_api`). The control plane
reads the requests from the popcache nodes and has every l4lb drop the address's TCP
and UDP to the VIP, on all ports, for at most an hour. `cli --resource source-block
--op verdicts` lists what is blocked, by which node and module and why, and what the
control plane refused.

## Before the first module gets the permission

Set the control plane's `--source-block-protect` to the public addresses that must
never be blocked: the administrators', the router's, monitoring from outside. It is
empty by default, and then every global address can be blocked, yours included, except
those below. Nothing warns about that when the module is declared; applying a
`source_block` does, if an `l4_route` or a `net_service` lets in sources of its prefix.
Private and other non-global addresses are always refused.

What an `l4_route` lists in `allow_sources` is protected in part without the flag: a
module's request for a listed address is refused, and so is a `source_block` that covers a
whole entry. A block inside a wider entry is accepted, so only entries of one address are
safe; ranges belong in the flag. An address added to `allow_sources` later ends a module's
block of it within seconds, on every port. A `source_block` that was there before stays in
force; `source-block diff` lists it, and it has to be deleted or declared narrower. To block
an address that is listed, take it off `allow_sources`, or add it to the route's
`deny_sources`.

The permission also decides what a popcache node that was taken over can do. Without
a declared module that has it, the control plane refuses everything the nodes send.
With one, such a node can block addresses of its choice, in the module's name,
outside `--source-block-protect` and the addresses in `allow_sources`: up to 128 at a
time, and other ones every few seconds.

A block only affects packets to the VIP. ssh to a node's own address and the control
plane's connections keep working.

## Undoing a block

- One address: `source-block` `delete` with that address. New requests to block it
  are ignored for an hour. After that a module can have it blocked again.
- All of a module's blocks: declare the module without `can_block_sources`, or delete
  it. This also works while a popcache node is out of reach; the blocks that node
  asked for come back if the module gets the permission back before they have ended.
- For good: add the address to `--source-block-protect` and restart the control plane.

## Restarts

The control plane keeps neither the blocks asked for by modules nor the releases.
When it restarts:

- An l4lb that reconnects before the popcache nodes have been read gets the declared
  blocks only, so the addresses the modules had blocked get through until then. The
  nodes still hold their requests, and the blocks come back once they are read:
  seconds after a node reconnects, a minute later if the first read fails.
- An address released with `delete` less than an hour ago is blocked again if a node
  still holds a request for it. Delete it again, or protect it.

When popcacheagent restarts, the blocks only that node had asked for end.
