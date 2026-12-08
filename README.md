# openrsync-crystal-core

An independent Crystal port of the [kristapsdz/openrsync][openrsync] protocol
core. It speaks the real rsync wire protocol (27 through 33 so far), so it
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

Phase 2 adds protocols 28 and 29. A session negotiates down to whichever
version is older, the default stays 27, and every difference is gated on what
the handshake settled on:

- the file-list flag word grows a second byte, and with it the hard-link,
  same-device and split-device-number flags;
- a device numbers its major and minor halves separately, and a fifo or socket
  is encoded the same way;
- only an entry that really shares its inode carries an identity, and only a
  regular file carries a list digest;
- filter rules use the modern grammar, so modifiers and the four sided types
  can travel at last;
- the request channel carries a change-flag word after every index, and one
  more end-of-phase round is exchanged for rsync's delay-updates phase;
- the closing statistics gain the two file-list times.

Phase 3 adds protocol 30, still opt-in. The preamble grows a
compatibility-flags word between the versions and the checksum seed, and the
client's `-e` capability string is what decides which features the peer may
announce; this port advertises the safe end-of-list marker (`f`), the checksum
seed order it computes (`C`) and the xattr optimization it does not want (`x`),
and refuses a flag it cannot honour instead of misreading the format. What
changes on the wire:

- names, sizes, times, owners and device halves travel in rsync's
  byte-reduced integer forms, and the id lists use them too;
- a hard-link group is named once, by the wire index of its first entry, and a
  follower's entry is nothing but its name and that index;
- a directory the sender carries no content for is marked instead of left out,
  which is what makes `--relative --no-implied-dirs` work;
- file-list indexes are byte-reduced, with `NDX_DONE` as a lone zero byte, and
  both sides frame their writes, not just the server;
- the strong checksum is MD5. A file's transfer digest hashes the seed first
  below 30 and is seedless at 30 with `CF_CHKSUM_SEED_FIX`, while block
  checksums hash the seed first there and last below, which stock rsync's own
  generator was seen to send;
- the word that closes the list can carry an `IOERR_*` count instead of a
  bare zero.

Incremental recursion and iconv are not carried yet, so their capability
letters are not advertised and a peer that announces them is refused. The
negotiated strings are advertised only when `-z` asks for a compression method;
the list carries `md5 md4` and `zstd lz4 zlibx zlib` (`lz4` left out when its
library is missing), and a peer that shares none of them is refused.

Phase 4 adds protocols 31 and 33, still opt-in. What changes on the wire:

- a modification time carries its nanoseconds in a varint after the seconds
  (`XMIT_MOD_NSEC`), so a file stamped inside a second arrives with the stamp
  it left with;
- a fifo or a socket stops carrying the historical device number, which only a
  real device has;
- the end-of-list marker that can carry an `IOERR_*` count becomes a rule
  rather than a negotiated capability;
- the receiving side closes with one more round, the deletion round, and its
  report of what was removed travels in front of the marker that ends it
  (`NDX_DEL_STATS`);
- the receiving side stamps the symlinks the sender described, through the
  link rather than through its target;
- protocol 33 adds one message, `MSG_BLOCK_STATS`, the count of 4 KiB blocks
  the receiver touched.

Protocol 32 changes nothing on the wire, so a 33 client that meets a 32 peer
speaks 32 and leaves the block statistics out. The daemon's timeout notice
(`MSG_IO_TIMEOUT`) is not carried: there is no daemon here.

Phase 5 adds compression: `zstd`, the method a modern rsync prefers, `lz4`
(where the shared library is installed), `zlibx` for peers without either, and
the legacy `zlib` stream. `--compress-choice` names one of them explicitly,
`--compress-level` sets the level (and, at zero for the zlib methods, turns
compression off entirely, as rsync reads it), and `--skip-compress` is passed
to a sending peer. What it changes on the wire:

- a client that compresses adds `v` to its capability string, and the server
  answers by announcing the byte-reduced file-list flag word;
- each side writes its own checksum and compression name lists before reading
  the peer's, and a method the two do not share is refused;
- the flag word of every file-list entry then travels as one varint, and the
  list closes with a zero followed by its I/O error count;
- a file's token stream is deflate frames behind a two-byte flag, block
  references as flags with a 16-bit run count, and an end flag per file, with
  the four bytes of each run's sync flush trimmed and re-supplied by the
  receiver.

What is not ported yet, and what this port does instead:

| Missing | This port's answer |
|---|---|
| alternate basis directories (`--compare-dest`, `--copy-dest`, `--link-dest`) | not implemented; the sink's own copy is the only basis |
| `--temp-dir` on the receiving side | the temp file is built beside its target, so the rename stays on one filesystem |
| `fmap`, `copy`, `mkpath` helpers | stdlib file operations stand in, through `Chunks` |
| append mode | a file is built whole, then renamed into place |
| `fts` | `Delete`, `LocalTree` and the sending walk walk their own trees |
| `iobuf` | a blocking read on a fiber that yields; `Wire` hands back whole messages |
| xattrs and ACLs | not carried at all |
| `-z` compression | `zstd`, `lz4` (when liblz4 is installed), `zlibx` and the legacy `zlib`, negotiated over the protocol-30 strings or named with `--compress-choice`; `--compress-level` and `--skip-compress` are carried as rsync carries them |
| `--partial`, `--backup` with `--backup-dir` and `--suffix`, `--max-size`, `--min-size`, `--ignore-errors`, `--force`, `-J` | forwarded to the peer's command line and acted on there only, as `fargs.c` passes them through |
| `--out-format` | forwarded the same way; the report a caller wants is `Itemized` through `Receiver#itemize_io` |
| incremental recursion, iconv, protocol 34 and above | gated on the capability string or on negotiation |
| the server role, daemon mode | outside this shard's scope |

Covered, in brief:

- **Filter rules** cover what the reference client does at this protocol, every
  modifier included, and travel before the file list; dir-merge needs protocol 29.
- **`--files-from` and `--delete`** keep a name's place under the source and
  remove what the sender stopped offering, timed as asked.
- **`-H`, `--checksum` and the skip switches.** Identities group followers, a
  matching digest skips a copy, and `--update` or a dry run rules a file out whole.
- **Paths and owners.** `--relative` keeps the named path, `-o`/`-g` send names
  the receiver remaps, and `-x` lists a mount point without entering it.
- **`--no-implied-dirs`** is honoured by the sending walk; a stock receiver
  below protocol 30 refuses such a list, so the interop suite pins our
  receiving side only. From 30 the peer marks the implied directories instead
  of leaving them out, and they keep the sink's own attributes.
- **Reports are pulled.** `-i`, `--stats` and `--progress` print only where a
  caller hands them an `IO`; `-S` holes block-long zero runs and `--bwlimit` paces writes.
- **Transfers continue past damage.** A bad digest is re-asked in the redo phase,
  a failed source is counted in `Sender#errors`, and a partial push still exits 23.
- **Symlinks** are described by target only where `-L`, `-k` or
  `--copy-unsafe-links` says so; `--safe-links` drops escapes and `-K` keeps a dirlink.
- **File I/O** runs in bounded chunks that yield the fiber, and a reader fiber
  drains the peer's log and error frames while a large file is written.

Where this port deliberately says something different from the C, `AGENTS.md`
records the reason.

## Hostile peers

Both roles assume the other end is hostile, so the guards are part of the
protocol core rather than an optional hardening pass:

- **Nothing is written through a path the list did not describe.** Names are
  checked below the sink before a create, a basis read or a rename, closing `a -> /etc`.
- **Every wire-supplied length has a ceiling.** Paths, literals, rules, id names
  and block geometry are all bounded before the length is trusted.
- **A name that would change the remote command line is refused.** Control
  bytes, option-shaped paths and hosts are rejected, and ssh's words are quoted.
- **A received rule cannot read a local file of the peer's choosing.** A `merge`
  is refused; a `dir-merge` must resolve inside the directory being walked.
- **The delete scan deletes only what it can see.** `-x` stops at a mount
  boundary, a symlink is a leaf, and an unreadable directory is kept.
- **A stalled peer cannot wedge the transfer.** A read deadline, bounded peer
  messages and a reader-fiber failure that surfaces as an error cover it.
- **Large files still transfer.** Both delta sides read by offset through one
  bounded window, so a source or basis at or above 2 GiB needs no special path.

## Requirements

Crystal >= 1.20.0. Metadata comes from the stdlib's own `LibC` bindings
(`lstat`, `fstat`, `mkfifo`, `mknod`, `lchown`, an `open` with `O_EXCL`, and
`ftruncate`), and offset reads from `IO::FileDescriptor#system_pread`. The one
declaration this shard adds is `geteuid`, which the stdlib does not expose.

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
