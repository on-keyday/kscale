# The geoip databases of popcache

popcache looks source addresses up in two databases in MaxMind DB format. They fill
the `geo_*` columns of the request log and answer the wasm modules' `api::geoloc()`.
kscale does not ship or download them: you obtain them, and the control plane
delivers them to the nodes.

| file name (fixed) | gives |
|---|---|
| `GeoLite2-ASN.mmdb` | AS number and organization |
| `GeoLite2-City.mmdb` | country and city |

Each works without the other.

## Set up once

1. Get the files with MaxMind's
   [geoipupdate](https://github.com/maxmind/geoipupdate) on a machine that can run
   the `cli`. It needs a (free) MaxMind account ID and license key; they stay on that
   machine. Use `EditionIDs GeoLite2-ASN GeoLite2-City`.
2. Upload them and declare them for the popcache nodes:

   ```sh
   for db in ASN City; do
     f=GeoLite2-$db.mmdb
     cli --resource cplane-file --op upload --file-name $f --content /var/lib/GeoIP/$f
     cli --resource node-file --op apply --name geoloc-$db --node 'popcache/*' --cplane-file $f --save-as $f
   done
   ```

## Update

Run geoipupdate and the two uploads again, at least weekly (see the license below).
The nodes get the new files at once and use them without a restart.

- `ksdk_popcache_geoloc_asn_build_timestamp` and `ksdk_popcache_geoloc_city_build_timestamp`
  say when the database a node uses was built (Unix seconds, 0 = none loaded). If a
  value stays behind after an upload, either the file did not arrive (`node list` shows
  a `node_file` error) or the node refused it (its log has
  `geoloc: the database does not load` with the reason).
- A node reads the whole file before using it. If that fails, it keeps the database it
  has. A restart loses that one, and lookups go without until a good file arrives:
  `cli --resource cplane-file --op restore --file-name <file> --sha256 <digest>` (digests:
  `--op get`) brings back the previous upload.
- A file that a node could not read (its log has `geoloc: the database cannot be read`,
  with `too many open files`, say) is tried again by itself: after 5 seconds, then after
  twice as long each time, up to 5 minutes.
- Removing the node-file does not remove the file from the nodes. To turn lookups off,
  also delete the file there (`cli --resource dp-file --op delete --common-name popcache/<node> --file <file>`) and restart popcacheagent.

## Size

GeoLite2-City is about 50 MB (62 MB before October 2026). An upload may have 64 MiB; raise
`--cplane-file-max-bytes` on the control plane for more, up to 127 MiB, which is what
one RPC request can carry. popcache holds both databases in memory, and during an
update the new one, the old one and the received file at the same time.

On every reconnect, when a node-file or its cplane-file changes, and every 10 minutes, the
control plane asks the node about each of its files and sends only those it does not hold
(by SHA-256 of the file on the node's disk). So a file removed or edited on the node comes
back while the node-file is declared. If that happened while the node was connected, the
control plane's log has `a file on the node was removed or changed there`. An agent older
than this gets all of them on each reconnect and change, and none in between.

## License

GeoLite2 is under the [GeoLite EULA](https://www.maxmind.com/en/geolite/eula). Read it;
what matters most here:

- Old versions must be destroyed within 30 days of a newer release. The control plane
  keeps the last 3 replaced versions of a file. With weekly uploads each is gone
  in time. If uploads stopped for longer, delete the cplane-file and upload the current
  one. Backups of the control plane hold copies too.
- Using the data requires attribution to MaxMind.
- Giving the databases to third parties is restricted, so do not commit them to a
  repository or put them in an image.

Any other database works if it has the record layout and type name of GeoLite2-ASN or
GeoLite2-City, or one of the compatible types geoip2-golang accepts (such as DB-IP Lite),
under the file names above. Its own license applies.
