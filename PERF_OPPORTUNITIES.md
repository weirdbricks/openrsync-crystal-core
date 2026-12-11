# Performance benchmarks

Historical record: this file began as an audit (`post-6a3823f`); the
opportunities were implemented in the commits after it (wire scratch,
owner-name cache, allocation-free sort, stat-once walk, destination
probes, identity caches, per-entry churn, matched-block window reuse,
matcher pointer walk, digest-while-writing, one codec/reader per
transfer, frame recycling, cache lookups, chunk cursors, chmod/chown
skips, libxxhash, frame coalescing). What remains open lives in issues
#20-#23. Only the measurements are kept here. All numbers are
`--release` builds; unoptimized builds are not benchmarked.

Method: this side vs stock rsync 3.5.0 `--server` over pipes
(`Transport::Child`), protocol 31, medians of 3, this host. The bench
driver is a small program driving `Sender`/`Receiver` against a stock
peer.

## Kernel digests (100 MiB, 32 KiB updates)

| kernel | `--release` |
|---|---:|
| xxh128 (negotiated at 30+) | 4,600 MB/s |
| xxh64 | 10,000 MB/s |
| md4 (default below 30) | 1,270 MB/s |
| md5 | 970 MB/s (LibCrypto) |
| `Checksum.fast` | 4,900 MB/s |

`shards build` defaults to unoptimized codegen; build with `--release`
(the CLI shard pins `flags: --release`).

## End-to-end, cold transfers (protocol 31)

Original audit (`post-6a3823f`):

| case | `--release` |
|---|---:|
| 100 MiB random push (this side sends) | 0.13 s |
| 100 MiB random pull (this side receives) | 0.12 s |
| 5000 x 4 KiB push | 0.18 s |
| 5000 x 4 KiB pull | 0.21 s |

Receiver review harness (stock client pushing into this side's
`--server` receiver): 5000 x 4 KiB 0.33 s vs stock 0.20 s; 100 MiB
0.25 s vs 0.17 s.

Re-measured 2026-12-11 at `f522d36` (0.6.0), medians of 3, same shapes
plus stock-vs-stock baseline on the same trees/host:

| case | ours | stock 3.5.0 |
|---|---:|---:|
| 100 MiB random push | 0.151 s | 0.182 s |
| 100 MiB random pull | 0.110 s | 0.175 s |
| 5000 x 4 KiB push | 0.187 s | 0.202 s |
| 5000 x 4 KiB pull | 0.201 s | 0.206 s |

Reading: release small-file transfer is now at stock parity (was
~1.5x behind in the receiver harness above). No regression vs the
original release numbers within host noise.

## Near-cold delta (protocol 31, 2026-12-11)

100 MiB file, destination pre-seeded with the same-size copy and
1000 scattered single-byte changes, differing mtime (delta offered):

| case | median |
|---|---:|
| ours pull | 0.230 s |
| ours push | 0.297 s |
| stock (either direction) | 0.188 s |

This is the shape issue #21 tracks.
