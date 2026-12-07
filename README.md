# openrsync-crystal-core

An independent Crystal port of the [kristapsdz/openrsync][openrsync] protocol
core. It speaks the real rsync wire protocol (protocol 27 to begin with), so it
interoperates with stock `rsync`, and it works on any `IO`.

This is **not** an official openrsync project. It is a from-scratch Crystal
translation of the OpenBSD-style C in openrsync, tracked against openrsync
commits rather than rsync or Apple's fork. rsync itself is GPLv3 and is used
only as a protocol reference (`csprotocol.txt`, packet captures), never
translated.

The shard deliberately ships **no transport and no CLI**:

| Shard | Role |
|---|---|
| `openrsync-crystal-core` (this repo) | handshake, file list, checksums, delta algorithm, sender and receiver roles, filter rules, server argv builder |
| `openrsync-crystal-ssh` | spawns `ssh` and exposes it as a transport |
| `openrsync-crystal-ssm` | SSM session plus bridge framing |
| `openrsync-crystal` | thin `rsync`-style command wiring core and transports |

## Status

Phase 1 (protocol 27 client) works in both roles: push and pull against stock
rsync 3.5, including a delta pull that reuses the destination's existing copy.
The suite drives a real `rsync --server` over pipes and compares whole trees,
exit status and stderr.

Ported so far, each with byte-level goldens captured from openrsync's own C:

| openrsync | Crystal | Notes |
|---|---|---|
| `md4.c` | `MD4` | RFC 1320 vectors plus reference goldens |
| `hash.c` | `Checksum` | fast sum, seeded block and whole-file digests, seedless list digest |
| `blocks.c` | `BlockBuilder`, `BlkSet`, `BlkSetReader`, `BlkMatcher` | no append mode, no `fmap` |
| `io.c` | `Mplex`, `Wire` | no `iobuf`; reads block on a fiber instead |
| `flist.c` | `FileEntry`, `FileList`, `LocalTree` | send/recv plus the argv and explicit-name walks; no `fts` |
| `fargs.c` | `ServerArgs`, `Options` | remote-shell mode only |
| `rules.c`, `rmatch.c` | `Rules`, `FilterRule`, `RMatch` | include/exclude, merge and dir-merge, side-specific rules |
| `rules.c` (wire) | `Rules#write`, `Rules#read` | the rule list both ends exchange before the file list |
| `client.c` | `Session`, `Handshake` | version, seed, framing directions |
| `sender.c`, `receiver.c`, `uploader.c`, `downloader.c` | `Sender`, `Receiver`, `LocalTree` | whole-file and delta |
| `flist.c` (deletes) | `Delete` | scan and apply, before or after the transfer |
| `receiver.c` (`-H`) | `HardLinks`, `FileIdentity` | group by device and inode, link followers afterwards |
| `copy.c` | `LinkTarget` | the textual test for a target that could leave the tree |
| none | `FilesFrom` | `--files-from`, modelled on rsync: openrsync has no such option |

Filter rules cover what the reference client does at this protocol:
`-`/`+`, `!`, the long command names, every modifier, merge files,
dir-merge files with per-directory inheritance, CVS ignores, and the
show/hide/protect/risk split between sender and receiver. The list travels
between the two ends before the file list. A dir-merge directive needs
protocol 29 and is refused below it, as openrsync's `check_send_rules` does.

`--files-from` keeps the place of every name under the source directory,
adds the implied directories it hangs off, and hands a pull's list to the
remote sender over the wire. `--delete` removes what the sink holds and the
sender no longer offers, keeping whatever the rules protect unless
`--delete-excluded` says otherwise; `--max-delete` and dry runs are honoured.
`--delete-during` deletes after the transfer rather than per directory, since
this port has no uploader state machine to interleave with.

`-H` sends every regular file's device and inode, groups the names that share
one, asks the peer for the leader only and links the rest to it once the
transfer is done. `--checksum` puts each file's seedless whole-file MD4 in the
list and skips a destination copy whose digest matches, even when its
timestamp moved; `--size-only` and attribute repair on a skipped file follow.
`--update`, `--ignore-existing` and `--ignore-non-existing` rule a file out
completely, attributes included. `-x` keeps both the sending walk and the
delete scan on the filesystem they started from: a mount point is listed but
never entered.

Symlinks are handled on both sides: `-L`, `-k` and `--copy-unsafe-links`
decide which links the sending walk describes by their target, `--safe-links`
drops a received target that could leave the tree, and a destination dirlink
is replaced rather than written through unless `-K` keeps it, which it does
only when the link resolves inside the sink.

Not ported yet: `--no-implied-dirs` (and the `--relative` names it modifies),
itemized output, stats and progress, `--bwlimit`, sparse files, and the redo
phase for files that fail their checksum. Files are read whole into memory for
now.

The phased plan lives in the workspace at `../OPENRSYNC_PLAN.md`.

## Requirements

Crystal >= 1.20.0. Syscalls the stdlib lacks (the `*at` family, xattrs, ACLs)
are declared through `lib LibC`, as the stdlib does itself.

The test suite spawns stock `rsync` (3.x, protocol 27 or newer) as the
reference peer, so it must be on `PATH`.

## Commands

```sh
shards install                       # once per clone
crystal run spec/all_spec.cr         # the whole suite (minitest, not std Spec)
crystal build spec/all_spec.cr -o bin/specs && bin/specs   # same, cached build
lib/ameba/bin/ameba --no-color       # lint: must be fully clean
crystal tool format --check src spec # format gate
crystal build --no-codegen --warnings all --exclude-warnings lib \
  --error-on-warnings src/openrsync_crystal_core.cr
```

`spec/all_spec.cr` is the single entry point: minitest runs from an `at_exit`
hook, so a new spec file must be added to that glom.

## Quality gates

Every commit must have ameba fully clean (no exclusions, no inline
`# ameba:disable`) and be compiler-warning-free, deprecations included. A
pre-commit hook enforces both over `src/` and the specs. Enable it once per
clone:

```sh
git config core.hooksPath .githooks
```

## Attribution

ISC, inherited from openrsync; see `LICENSE` and `NOTICE`. Every ported file
keeps the copyright header of the C file it came from. BSD-licensed upstream
files (`misc.c` Friedl/Miller, `mkpath.c` and `rmatch.c` Regents of the
University of California) additionally require their notice in binary
distributions.

[openrsync]: https://github.com/kristapsdz/openrsync
