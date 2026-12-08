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

The one exception is `Transport::Child`: it spawns exactly the argv it is handed
over plain pipes, with no shell and no knowledge of ssh, so the specs drive a
stock `rsync --server` through the same seam a transport shard uses. It remembers
the peer's status whole: `#exit_code` keeps a normal exit's code (a signal death
reads as `-1`), `#signaled?` says whether the peer died on its own signal, and a
kill this side sent is marked, so a deadlined teardown is never read as a crash.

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
| `ids.c` | `Idents` | uid and gid names travel with the list, the peer remaps them |
| `downloader.c` (`-S`) | `SparseWriter` | a long run of zeros becomes a hole |
| `log.c` (`-i`) | `Itemized` | the change string, filled in by the receiver |
| `log.c`, `session.c` (`--stats`), `client.c` (`--progress`) | `TransferStats`, `Progress` | counters and lines, printed only where a caller points them |
| none | `Chunks` | bounded file reads and writes with `Fiber.yield` |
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
`--delete-excluded` says otherwise; that option asks for the scan on its own,
because stock rsync reads it as a delete transfer and the two ends have to
reach the same names. An unqualified `--delete` is spelled `--delete-before`
on the peer's command line, matching what openrsync's `main.c` makes of it.
`--max-delete` and dry runs are honoured. `--delete-during` deletes after the
transfer rather than per directory, since this port has no uploader state
machine to interleave with.

`-H` sends every regular file's device and inode, groups the names that share
one, asks the peer for the leader only and links the rest to it once the
transfer is done. `--checksum` puts each file's seedless whole-file MD4 in the
list and skips a destination copy whose digest matches, even when its
timestamp moved; `--size-only` and attribute repair on a skipped file follow.
`--update`, `--ignore-existing` and `--ignore-non-existing` rule a file out
completely, attributes included, and a dry run changes nothing on disk while
still reporting what it would have done. `-x` keeps both the sending walk and the
delete scan on the filesystem they started from: a mount point is listed but
never entered.

`--relative` keeps the whole named path on the wire and sends the directories
it hangs off, attributes included; `--no-implied-dirs` leaves them out, and the
receiving side makes them with default permissions. The interop suite pins that
receiving side only: a stock protocol 27 receiver insists every entry's parent is
in the file list, so it refuses a list whose implied directories were left out,
while our own receiver makes them; the sending walk honours the option for that
receiver and a later server role. `-o`/`-g` name every owner in the lists that
follow the file list, the receiving side looks those names up and uses its own
numbers, and the file is handed over with `lchown` (`--numeric-ids` sends no
list at all). A file whose bytes fail their checksum is dropped and asked for
again in the redo phase, with the full-length strong checksums the second look
needs. `-S` leaves a run of zeros at least a filesystem block long as a hole,
`--bwlimit` paces the write side, and `-i`, `--stats` and `--progress` report
what moved once a caller hands them somewhere to say it.

A push reports what it could not send the way a pull does: `Sender#errors`
counts the sources the walk could not read, the ones that changed size before
the peer asked for them, and the ones that could not be opened or read while
being sent, and the transfer carries on past each. The file list trailer tells
the peer when the list is incomplete, and the receiving side counts a request
the sender gave up on instead of waiting for bytes that are never coming, so a
partial push can return rsync's exit 23 rather than claiming a clean run.

Symlinks are handled on both sides: `-L`, `-k` and `--copy-unsafe-links`
decide which links the sending walk describes by their target, `--safe-links`
drops a received target that could leave the tree, and a destination dirlink
is replaced rather than written through unless `-K` keeps it, which it does
only when the link resolves inside the sink.

File I/O runs in bounded chunks that yield the fiber between them, and the wire
runs a reader fiber so a peer's log and error frames are drained while a large
file is being written.

## Hostile peers

Both roles assume the other end is hostile, so the guards are part of the
protocol core rather than an optional hardening pass:

- **Nothing is written through a path the list did not describe.** Every name a
  list carries is checked component by component below the sink before it is
  created, used as a delta basis or renamed into place, and a symlink the same
  list offered is refused as a parent unless `-K` legitimately keeps it. This
  closes the `a -> /etc` plus `a/passwd` escape, in both the write and the
  basis-read direction.
- **Every wire-supplied length has a ceiling.** Pathnames and link targets stop
  at `MAX_PATH`, a received literal at the sender's chunk size, a rule at
  `MAX_RULE`, an id name at the 255 bytes its one-byte length can carry, and a
  block prologue at a megabyte per block and sixteen million blocks. The bound
  is checked before the length is used, so a claimed size never becomes an
  allocation.
- **A name that would change the remote command line is refused.** The argv
  builder rejects control bytes everywhere, an option-shaped path or option
  value, and a host that starts with `-`, refuses an address family other than
  unspecified, `4` or `6` before it can be spelled as a nonsense `-N`, and it
  shell-quotes the words ssh space-joins for the remote login shell so a name
  with a space stays one name.
- **A rule the peer sends cannot read a local file of its choosing.** A plain
  `merge` directive from the wire is refused outright, since the peer's rule
  file is not ours; a `dir-merge` is still honoured, but only for a relative
  pattern whose file resolves inside the directory being walked. A parse error
  in a received rule is reported without the line that caused it.
- **The delete scan deletes only what it can see.** Names are compared in one
  canonical form on both sides, `-x` stops at a mount boundary even for a
  directory the sender named, a symlink is a leaf rather than a subtree, and an
  unreadable directory is kept instead of emptied.
- **A stalled peer cannot wedge the transfer.** `Wire#timeout` applies a read
  deadline where the stream supports one, the retained peer messages are bounded
  twice (64 frames and a megabyte of payload, each frame cut at 4 KiB), and a
  failure in the reader fiber surfaces as its own error rather than as a clean
  end of stream.

Both sides of a delta read the file by offset through one bounded window, so a
source or a basis at or above 2 GiB transfers like any other; a peer's block
geometry is bounded before it can size a buffer. `Chunks.read` still builds a
whole-file image and keeps its 2 GiB refusal, but nothing on a transfer path
calls it any more.

Not ported yet: the alternate basis directories (`--compare-dest`,
`--copy-dest`, `--link-dest`), `--temp-dir` on the receiving side (the rename
into place has to stay on one filesystem), and the `fmap`/`copy`/`mkpath`
helpers, for which stdlib file operations stand in. Some switches only reach the
peer's command line and change nothing on this side, the way openrsync's
`fargs.c` passes them through: `--partial`, `--backup` with `--backup-dir` and
`--suffix`, `--max-size`, `--min-size`, `--ignore-errors`, `--force` and `-J`.
`--out-format` is forwarded the same way; the itemize report a caller wants is
`Itemized` through `Receiver#itemize_io`, not a format string.

The phased plan lives in the workspace at `../OPENRSYNC_PLAN.md`.

## Requirements

Crystal >= 1.20.0. Metadata comes from the stdlib's own `LibC` bindings
(`lstat`, `fstat`, `mkfifo`, `mknod`, `lchown`, an `open` with `O_EXCL`, and
`ftruncate`), and offset reads from `IO::FileDescriptor#system_pread`. The one
declaration this shard adds is `geteuid`, which the stdlib does not expose.
xattrs and ACLs are not ported.

The test suite spawns stock `rsync` (3.x, protocol 27 or newer) as the
reference peer, so it must be on `PATH`. The paths a cooperative peer never
takes, a corrupt answer, a redo, a stray block token, are covered by specs that
drive a fake peer over a pair of pipes in a fiber.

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
