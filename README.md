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
| `-z` compression | refused rather than advertised, since nothing here deflates |
| `--partial`, `--backup` with `--backup-dir` and `--suffix`, `--max-size`, `--min-size`, `--ignore-errors`, `--force`, `-J` | forwarded to the peer's command line and acted on there only, as `fargs.c` passes them through |
| `--out-format` | forwarded the same way; the report a caller wants is `Itemized` through `Receiver#itemize_io` |
| protocol 28 and above, the server role, daemon mode | gated on negotiation or outside this shard's scope |

Covered, in brief:

- **Filter rules** cover what the reference client does at this protocol, every
  modifier included, and travel before the file list; dir-merge needs protocol 29.
- **`--files-from` and `--delete`** keep a name's place under the source and
  remove what the sender stopped offering, timed as asked.
- **`-H`, `--checksum` and the skip switches.** Identities group followers, a
  matching digest skips a copy, and `--update` or a dry run rules a file out whole.
- **Paths and owners.** `--relative` keeps the named path, `-o`/`-g` send names
  the receiver remaps, and `-x` lists a mount point without entering it.
- **`--no-implied-dirs`** is honoured by the sending walk; a stock protocol 27
  receiver refuses such a list, so the interop suite pins our receiving side only.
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

The phased plan lives in the workspace at `../OPENRSYNC_PLAN.md`.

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
