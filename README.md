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
| `openrsync-crystal-core` (this repo) | handshake, file list, checksums, delta algorithm, sender and receiver roles, filter rules, server argv builder, the server role |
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
and refuses a flag it cannot honour instead of misreading the format. The `i`
letter that asks for a chunked file list is added by a run whose options allow
one, in either direction; see "Incremental recursion" below. What changes on
the wire:

- names, sizes, times, owners and device halves travel in rsync's
  byte-reduced integer forms, and the id lists use them too;
- a hard-link group is named once, by the wire index of its first entry, and a
  follower's entry is nothing but its name and that index;
- a directory the sender carries no content for is marked instead of left out,
  which is what makes `--relative --no-implied-dirs` work;
- file-list indexes are byte-reduced, with `NDX_DONE` as a lone zero byte, and
  both sides frame their writes, not just the server;
- the strong checksum is negotiated over the name lists in rsync's own order,
  `xxh128 xxh3 xxh64 md5 md4`, and both ends take the first name the peer
  offered, so `--checksum-choice` is a shortcut around the lists rather than a
  different protocol. The settled algorithm sizes every digest — 16 bytes for
  md5, md4 and xxh128, 8 for xxh64 and xxh3 — in the file list, the block sums,
  the redo request and the sender's own digest. A file's transfer digest hashes
  the seed first below 30 and is seedless at 30 with `CF_CHKSUM_SEED_FIX`, while
  block checksums hash the seed first there and last below, which stock rsync's
  own generator was seen to send;
- the word that closes the list can carry an `IOERR_*` count instead of a
  bare zero.

iconv is not carried, so its capability letter is not advertised and a peer
that announces it is refused. The
negotiated strings are advertised whenever this side has a checksum name to
trade, which is every run without a named `--checksum-choice`, and whenever `-z`
asks for a compression method;
the lists carry `xxh128 xxh3 xxh64 md5 md4` and `zstd lz4 zlibx zlib` (`lz4`
left out when its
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

- a client that compresses, or that has a checksum name to trade, adds `v` to
  its capability string, and the server answers by announcing the byte-reduced
  file-list flag word;
- each side writes its own checksum and compression name lists before reading
  the peer's, and a method the two do not share is refused;
- the flag word of every file-list entry then travels as one varint, and the
  list closes with a zero followed by its I/O error count;
- a file's token stream is deflate frames behind a two-byte flag, block
  references as flags with a 16-bit run count, and an end flag per file, with
  the four bytes of each run's sync flush trimmed and re-supplied by the
  receiver.

Phase 5 also carries extended attributes: `-X` moves each file-list entry's
attribute set, in both roles, against stock rsync 3.5 at 30 and 31. What it
changes on the wire:

- every entry, symlinks included, ends with an attribute block: a reference to
  a set already sent, or a literal count followed by that many name/value
  pairs, sorted by name;
- a value of 32 bytes or less travels whole, and a longer one travels as its
  real length and a seedless MD5 of it;
- the sets are cached per file list on both sides, so a tree whose files share
  one set pays for it once;
- the values the list could only describe are fetched afterwards by the request
  round: a receiver that finds a difference sets `ITEM_REPORT_XATTR` and writes
  the positions of the values it needs after its flags, a sender answers them
  between its flags and the block checksums, and a report-only item — an entry
  whose data already matches — is answered the same way, so an attributes-only
  update can fetch a long value without the file travelling;
- a value the destination's own copy already answers for is not asked for at
  all, and is copied from that copy when the file itself is rewritten, so a
  delta over a file whose long attributes did not change costs no attribute
  bytes;
- a receiver applies a set to a received file through the temp file's own
  descriptor before the rename, and through the path for an attribute-only
  update, a symlink and a directory, deleting the destination names the sender
  did not send.

A non-root receiver only writes and removes `user.*` names. A peer that offers
an ACL name under `-X` alone is refused with it, since an ACL is `-A`'s to
carry. `--fake-super` is carried too: it changes no wire bytes, and what it
changes is what each side does with the stat — a sending walk describes the
owner, mode and device stored in each name's `user.rsync.%stat`, and a
receiving side stores what it could not apply there instead. A doubled `-X` is
not a spelling of it: `-XX` copies rsync's own names as data, and rsync refuses
the two together, which this side does as well.

The access-control-list work (`-A`) follows it, and is complete in both
directions. What it changes on the wire:

- every entry but a symlink's carries an access ACL, and every directory a
  default ACL after it, both before the attribute block: a reference to an ACL
  already sent, or a literal flag byte, one permission for each object entry
  that travelled, and then the named users and groups with their ids;
- only what the mode cannot say travels — the owner and other entries always,
  and the owning group, plus the mask when named entries sit beside it,
  whenever the mode's group bits already spell them — so a file with no ACL of
  its own is `00 00`, and access and default ACLs are cached separately;
- the ACL ids ride in the id lists, which is why `-A` sends both of them even
  without `-o` and `-g`.

On the sending side each name's ACL is read with `lgetxattr` and stripped before
it is listed; a file system that has none, a name that carries none and a name
this side may not look at all travel as the ACL the mode describes. On the
receiving side an ACL is written as the kernel's own
`system.posix_acl_access`/`_default` attribute, so no libacl is involved: a
received file takes its ACL on the temp file's descriptor before the rename, the
directory default ACLs go in before any child of theirs is created, and the
chmod stays the last metadata step because it is what settles the mask. `-A`
implies `-p` on the peer's command line, since an ACL's mask is the mode's group
bits, and `-i` reports an ACL or attribute set that changed on its own with the
`a` and `x` slots at the end of the line.

## Incremental recursion (`i`)

A transfer can carry its file list *in chunks, during the transfer*, instead of
one list before it — rsync's incremental recursion, in both directions. A pull
asks its sending peer for one; a push asks its receiving peer whether it can
read one. Either way `i` goes into the `-e` capability letters, the peer
answers `CF_INC_RECURSE`, and the list travels as the walk finds it: the first
chunk is the command-line arguments, and every directory below them follows,
introduced by an index of its own and closed by its own end-of-list marker.
`FileChunks` reads them, `FlistWriter` writes them, `Receiver` walks them, and
the wire index of an entry becomes its position in the sorted chunk rather than
a position in one sorted list.

What the receiving side has to get right, all of it measured against stock
rsync 3.5.0:

- **the index space is one, and it is not contiguous.** A chunk starts one
  index past where the last one ended, so the numbers have gaps between chunks
  and begin at 1. A hard-link follower may name a leader in an earlier chunk
  (`first_hlink_ndx < first_ndx`); that reference is not abbreviated and the
  follower carries its own fields, because the chunk holding the leader may
  already be retired;
- **there are no id lists.** Owners travel inline instead: a flag bit, then a
  byte of length and the name, right after the id, resolved locally the way an
  id list would resolve it;
- **every chunk costs a round.** Each `NDX_DONE` retires one chunk and is
  answered with `NDX_DONE`, and the sender's phase counter only moves when its
  last chunk retires, so the first phase of a chunked pull is one round per
  chunk;
- **chunks arrive between answers.** The receiver writes a window of requests,
  reads their answers — reading any chunk that lands between them — and only
  then writes the next window, since a directory of thousands of files would
  otherwise fill both pipes at once;
- **a directory's attributes go on when its chunk retires**, and again with
  every other directory at the end.

What the sending side has to get right, measured the same way:

- **the walk pauses.** `LocalTree::Walk` stops after the current directory, so
  the sender writes a chunk, serves the requests that come back, and only then
  lists the next one. It stays `FlistWriter::MIN_FILECNT_LOOKAHEAD` (1000)
  entries ahead of the receiver and no further, which is rsync's own number;
- **the marker loop is dynamic.** Every `NDX_DONE` from the receiver retires
  one chunk, and the sender's phase counter moves on only when the last one
  goes — so a chunked transfer costs one round per chunk plus the phases a
  single list would cost, less the one they share;
- **a chunk is one directory, introduced by its position in the directory
  list**, and closed by its own end-of-list marker; the walk that produced it
  is resumed from the directory's frame, rule files and all;
- **hard-link leaders are found across chunks.** One `{device, inode}` map spans
  the transfer, so a follower whose leader arrived in an earlier chunk still
  names it — and carries its own fields, since that chunk may already be gone
  on the other side;
- **owners travel inline and no id list follows a chunk**, exactly as they do on
  the reading side. The closing totals a receiving peer reads carry the two
  file-list times, measured rather than left at zero.

Which runs ask for it is rsync's own rule (`set_allow_inc_recurse()`), and it
is asymmetric: `-r` and no `--use-qsort` are needed in either direction, and
`--delete-before`, `--delete-after`, `-m` and `--delay-updates` narrow a
*receiving* side only, so a push keeps the letter under all four and its
receiving peer — the narrowed half — answers with one whole list, while a pull
loses the letter outright. A bare `--delete` is settled by the protocol: a
before-run below 30, a during-run from 30, so it narrows only below 30. `-A`
asks for it like anything else: a chunked list names an ACL's named entries by
name inline, which both sides write and read, so the block is the same one a
single list sends. A run that asks for it and a peer that answers with the flag
is what `Session#inc_recurse?` reports; the interop suite covers both directions
at protocols 27, 30 and 31 over a tree larger than rsync's 1000-file lookahead,
which is what makes the two sides interleave, plus every option above in both
directions, hard links across chunks, a delta, `-A`, and the single-entry
cases. The *server* role speaks the same framing in both
directions — a stock client that pulls writes nothing and reads chunks from
this side, and one that pushes writes chunks this side reads — and announces the
flag from the client's `i` letter, narrowed the same way by the options on its
own command line in the role it performs (see "The server role" below).

On the receiving side of a push, `--delete-during` removes a directory's
extraneous names when that directory's chunk retires, which is what the
reference's generator does. A chunked *pull* still applies its deletions after
the last chunk; that divergence is recorded in `AGENTS.md` and reaches the same
entries.

## The server role

`OpenRsyncCrystalCore::Server` runs the half a stock `rsync` client expects to
find on the far side of its connection: it reads the remote command line
(`ServerArgv`, the inverse of `ServerArgs.build`), answers the handshake as a
server, decides from `--sender` whether it sends or receives, and drives
`Sender` or `Receiver` over the IO pair it is handed. `Server.run` takes the
words the remote login shell left after the program name, so a peer is a
program that reads `ARGV`; by default it uses stdin and stdout, and the specs
hand it pipes instead. Diagnostics go to stderr, since the output stream
carries the protocol, and the return value is rsync's own exit status
(`RERR_SYNTAX`, `RERR_PROTOCOL`, `RERR_STREAMIO`, `RERR_PARTIAL`).

What a server has to do that a client does not:

- **Answer the preamble**: version, then the protocol-30 compatibility flags
  derived from the client's `-e` letters (the seven this port can honour —
  incremental recursion included when the letter asks for it and this side's
  own command line can chunk, so a stock client's `-i` pull or push is spoken in
  chunks — and never the byte-reduced flag word, id-0 names or
  inplace-partial), then the checksum seed — the client's when it named one
  with `--checksum-seed`, otherwise the clock and the process.
- **Read the client's filter list, not write one**: only a client sends its
  rules, so a sending server reads the peer's before it builds its list, and a
  receiving server reads them only when its own options asked for a delete
  transfer. A server writes none, which is the opposite of the client side.
- **Report the closing totals**: only a server sender writes them, and they
  sit between the round that ends the transfer and the answer
  `read_final_goodbye()` sends, which is one more marker from protocol 31.
- **Resolve the destination**: a receiving server reads `get_local_name()`'s
  three answers from the list it gets — an existing directory is the sink, a
  path that has to become one is made, and a transfer of one entry takes the
  name it was given.
- **Refuse what it cannot act on**: `--append`, batch files, iconv,
  `--protect-args`, `--dirs` and the rest
  of rsync's options that change what a transfer does are refused with the
  reason, rather than dropped. `-X`/`--xattrs`, `-A`/`--acls`, `--fake-super`,
  `-XX`, backups (`-b`, `--backup-dir`, `--suffix`), `--temp-dir`, `--partial`,
  `--partial-dir`, `--inplace`, `--mkpath`, `--fuzzy`, the alternate basis
  directories (`--compare-dest`,
  `--copy-dest`, `--link-dest`) and the
  compression options (`-z`, `--compress-choice`, `--compress-level`,
  `--skip-compress`) are accepted, since both roles here carry them: the
  server announces no `v` capability, so a stock client's `-z` settles on the
  legacy `zlib` stream with nothing negotiated. A peer below protocol 27 or
  above every rsync version is refused the way the client refuses one.

The interop suite drives a *stock rsync 3.5 client* against a small program
built from `spec/support/rsync_server.cr` and reached through `--rsync-path`
and a stand-in for ssh, covering push, pull, a delta in both directions, nested
trees, `--delete`, excludes and `--files-from` at protocols 27, 30 and 31.

What is not ported yet, and what this port does instead:

| Missing | This port's answer |
|---|---|
| alternate basis directories | `--compare-dest`, `--copy-dest` and `--link-dest` are searched in the order given, for a name the sink does not hold: the first copy is the delta basis and the first agreeing copy leaves the name absent, copies it, or hard-links it. Nothing is ever written into those directories, and a linked name keeps the attributes it already has |
| `fmap`, `copy`, `mkpath` helpers | stdlib file operations stand in, through `Chunks` |
| append mode | a file is built whole, then renamed into place |
| `fts` | `Delete`, `LocalTree` and the sending walk walk their own trees |
| `iobuf` | a blocking read on a fiber that yields; `Wire` hands back whole messages |
| extended attributes | complete in both directions, a value over 32 bytes included: the list names it by digest and the request round fetches it (stages X1 and X2), and stage X4 added `--fake-super` below. What is left of the attribute feature is `--fake-super`'s ACL half |
| ACLs (`-A`) | complete in both directions as the kernel's `system.posix_acl_access`/`_default` attribute (stages A1 and A2): nothing of either stage is left |
| `--fake-super` | the `rsync.%stat` encoding of owner, mode, device and the placeholder a special or a symlink becomes, in both roles; the ACL half (`rsync.%aacl`/`%dacl`) is not implemented. It never travels to a peer, and `-XX` is not a spelling of it but a doubled `-X`, refused together with it |
| `-z` compression | `zstd`, `lz4` (when liblz4 is installed), `zlibx` and the legacy `zlib`, negotiated over the protocol-30 strings or named with `--compress-choice`; `--compress-level` and `--skip-compress` are carried as rsync carries them |
| `--max-size`, `--min-size`, `--ignore-errors`, `--force`, `-J` | forwarded to the peer's command line and acted on there only, as `fargs.c` passes them through |
| `--out-format` | forwarded the same way; the report a caller wants is `Itemized` through `Receiver#itemize_io` |
| incremental recursion in **both directions** | a pull asks for a chunked list and reads it (`i`, `CF_INC_RECURSE`, `FileChunks`); a push asks for one and writes it (`FlistWriter`, `LocalTree::Walk`). A chunked *pull* applies its deletions after the last chunk rather than per directory, which reaches the same entries (recorded in `AGENTS.md`) |
| iconv, protocol 34 and above | gated on the capability string or on negotiation |
| daemon mode (`rsync://`, `rsyncd.conf`) | outside this shard's scope; remote-shell mode only |

Covered, in brief:

- **Filter rules** cover what the reference client does at this protocol, every
  modifier included, and travel before the file list; dir-merge needs protocol 29.
- **`--files-from` and `--delete`** keep a name's place under the source and
  remove what the sender stopped offering, timed as asked.
- **Checksum choices.** `--checksum-choice` names `xxh128`, `xxh3`, `xxh64`,
  `md5` or `md4` and skips the negotiation lists, in both roles; without it the
  two ends settle on the strongest name they share.
- **`-H`, `--checksum` and the skip switches.** Identities group followers, a
  matching digest skips a copy, and `--update` or a dry run rules a file out whole.
- **Paths and owners.** `--relative` keeps the named path, `-o`/`-g` send names
  the receiver remaps, and `-x` lists a mount point without entering it.
- **`-A` and `-X`** carry each entry's access control list (and a directory's
  default ACL) and its attribute set in both roles, listed by the sending walk
  and applied as the kernel's own attributes by the receiving one. A tree the
  sender could not describe honestly can carry its stat in `rsync.%stat`
  instead (`--fake-super`), in both directions.
- **Scratch and part files.** `--temp-dir` builds the copy in the named
  directory and renames it in (a cross-filesystem rename is refused, not
  copied); `--partial` keeps an interrupted transfer's bytes at the
  destination's name, `--partial-dir` in the named directory, and the next run
  offers them as the delta basis. `--inplace` skips all of that and writes into
  the destination itself, keeping its inode, and `--mkpath` makes a missing
  destination path first.
- **`--fuzzy`** offers a similarly named file already in the destination's
  directory as a last-resort delta basis, ranked by rsync's own distance rule.
- **Backups.** `-b` keeps a replaced or deleted name as `name<suffix>` or, with
  `--backup-dir`, as the same path under it; `--suffix` names the suffix and
  `--backup-dir` implies `-b`.
- **Alternate basis directories.** `--compare-dest`, `--copy-dest` and
  `--link-dest` give the receiver more places to look for a file the sink does
  not hold, so an unchanged copy costs no transfer and a changed one travels as
  a delta against it.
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
