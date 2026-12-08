# AGENTS.md

Guidance for AI agents working in this repository.

## What this project is

`openrsync-crystal-core` is a Crystal port of the [kristapsdz/openrsync][or]
protocol core: handshake, file list, checksums, delta algorithm, sender and
receiver roles, filter rules, and the remote server argv builder. It works on
any `IO`. No transport, no CLI, no daemon mode, no server role yet.

The workspace plan lives at `../OPENRSYNC_PLAN.md` and is the source of truth
for phases, gates, and scope. Read it before starting work.

## Hard rules

- **Protocol reference only from rsync.** rsync is GPLv3. Use it (and
  `csprotocol.txt`, packet captures) to learn the wire format; never translate
  its code line by line. openrsync (ISC) is the code source.
- **Keep upstream headers.** Every `.cr` file ported from a C file carries that
  file's copyright and permission notice verbatim, and `NOTICE` lists every
  upstream holder.
- **Hostile peer in both roles.** Path validation, name-in-args checks, and
  checksum length bounds are part of core, not a later hardening pass. See the
  CVE list in the plan. In practice that means: a wire-supplied length is
  bounded before it can allocate, a received name is checked component by
  component below the sink before it is created, used as a delta basis or
  renamed into place, and the argv builder refuses whatever the remote command
  line would read as one of its own options. Add the guard with the feature.
- **No transport policy here.** `ssh`, SSM, and the decision of how a peer is
  reached live in the sibling shards. `Transport::Child` is the one exception
  by design: it spawns exactly the argv it is handed, over pipes, with no shell
  and no knowledge of ssh, so the specs drive a stock `rsync --server` through
  the same seam a shard uses. Do not grow it into a command builder.
- **Framing is one-way per side at protocol 27.** Only the server multiplexes
  its writes; the client reads frames but writes raw. `Wire` keeps the two
  directions apart (`multiplex_reads?` / `multiplex_writes?`) for that reason.
- **Protocol 27 first.** Newer-protocol features are gated on negotiation; do
  not send flags the peer did not advertise.

## Protocol versions

`Session` speaks 27, 28 and 29 and settles on the lower of the two
announcements, as rsync does. The default is still 27, so speaking a newer
version is a caller's choice rather than a surprise. Everything that differs
between the three hangs off `Session#protocol`; nothing else may assume a
version.

What 28 changes: the file-list flag word gains a second byte (so 0x04 turns
from "same rdev" into "extended flags"), a device sends its major and minor
halves apart with `SAME_RDEV_MAJOR` and a one-byte minor when it fits, only an
entry whose inode is really shared sets `HARDLINKED` and carries an identity,
and only a regular file carries a list digest. What 29 adds: filter rules may
use the modern grammar (modifiers, the four sided types, a merge directive),
every request carries a change-flag word, one more end-of-phase round is
exchanged for rsync's delay-updates phase, and the closing statistics carry the
two file-list times.

Three things to know before touching the channel between the two roles. The
change-flag word after an index has to be consumed even when it asks for
nothing, and the two fields it can promise (a basis byte and a basis name) have
to be read with it, or the next index is read out of their middle. A 29 peer
keeps the pipe alive by naming the index just past the list with `ITEM_IS_NEW`
alone, which is not a request and has no answer. And every item it names gets
an answer even when no data follows: its report reads what happened to a
directory or a link from that answer, which is why `Sender` answers a
non-transfer item with its index and flags alone.

The other thing 29 changes is the order of the list itself. A wire index is a
position in the list the *peer* sorted, and from 29 the list is sorted as
paths: a directory's name carries a trailing slash, so a file comes before its
sibling directory and a directory before its own children. The slash is part of
the bytes compared, so `a b/` sorts before `a/` even though `a` sorts before
`a b`. `FileList.compare_entries` is that comparison; both roles sort with it,
and using the plain byte order of 27 at 29 makes the peer refuse a request for
a file it knows as a directory.

Two numeric layouts in the file list are easy to get wrong. A device number is
not split on the byte boundary: a Linux `dev_t` puts the major in the twelve
bits above the low half of the minor and the rest of the minor above the fourth
byte, so `major()`/`minor()`/`makedev()` are the only correct views of it, and
a minor above 255 travels as a full int rather than the one-byte form.

## Commands

The suite spawns stock `rsync` as the reference peer, so it must be on
`PATH`.

```sh
shards install                             # once per clone; builds lib/ameba
crystal run spec/all_spec.cr               # full suite (minitest fork)
crystal run spec/all_spec.cr -- --seed 42  # reproduce a random order
lib/ameba/bin/ameba --no-color             # must be fully clean
crystal tool format --check src spec
```

Tests use `weirdbricks/minitest.cr` (`v1.8.2-weirdbricks.1`, bumped together
with krikri), **not** std `Spec`. minitest registers tests in-process and runs
them from an `at_exit` hook, so a new spec file has to be required from
`spec/all_spec.cr`.

## Gates

`git config core.hooksPath .githooks` enables the pre-commit hook: a
`crystal tool format --check src spec` that reports no drift, ameba over the
whole repo, and a warning-free `crystal build --no-codegen` of
`src/openrsync_crystal_core.cr` and `spec/all_spec.cr`. No exclusions, no
inline `# ameba:disable`, deprecations included. The hook is bash; Crystal is
used for everything else.

## Deliberate divergences from the C

- **No `iobuf`.** openrsync fills `struct iobuf` with non-blocking reads and
  re-enters its parsers until enough bytes arrive. Crystal blocks a fiber
  instead, so the wire reader (src/openrsync_crystal_core/wire.cr) hands back
  whole messages and parsers consume them in order. Do not port
  `iobuf_fill`'s poll loop or repack thresholds; a parse that needs to pause
  mid-message gets a message boundary, not a re-entrant parser. Three
  consequences worth keeping: a received literal token is capped at the
  sender's chunk size (`Receiver::MAX_LITERAL`, `Sender::MAX_LITERAL`) instead
  of allocating whatever four bytes asked for; `Wire#timeout` is the caller's
  policy applied to a stream that understands `read_timeout=` (the reference
  has no deadline); and `Wire` flushes pending writes before it waits for an
  answer, so handing it an `IO::Buffered` cannot deadlock. `peer_messages` is
  bounded too, since nothing reads it.

- **Ids are named and remapped, never invented.** `Idents` resolves each
  uid/gid a list carries to the name it has here and sends that name; the
  receiving side looks the name up locally and uses its own number (port of
  `ids.c`). Root, an id with no name and a name the receiving host does not
  know all keep the number that was sent. `--numeric-ids` sends no list at
  all, and its stealth form keeps the reference's empty-list framing while
  naming nothing, so neither side has names to remap. Do not fabricate a name
  for an id the system did not return.

- **`-i` is the receiving side's report, and it computes its flags.** Only
  the generator can compare the sink as it was against what the sender
  described, so `Itemized` is filled by `Receiver`; a pushing sender knows
  nothing but that a file was asked for. openrsync's downloader hardcodes
  `IT_TRANSFER | IT_MISSING_DATA` for every item it transfers, so its `-i`
  prints `>f?????????` for all of them, which is the one thing this port
  deliberately does not copy.

- **Stats and progress are pulled, not pushed.** `TransferStats` and
  `Progress` hold and print the numbers openrsync keeps in `struct sess`, but
  nothing prints unless a caller hands them an `IO` (`Sender#progress`,
  `Receiver#itemize_io`). This shard has no terminal. `Progress` restarts its
  clock and byte counter at every file, so a line describes the file it names
  instead of the run behind it.

- **No per-file success ack.** openrsync's receiver sends an `IT_SUCCESS`
  message after each file, but at protocol 27 the client does not multiplex
  its writes, so the reference aborts on its own assert. Do not port that ack
  below protocol 29; our receiver closes each phase with the plain `-1`
  markers only.

- **An answer is only good for a file that was asked for.** `Receiver` keeps
  the indexes it requested and accepts exactly those, once each, in range, on
  a regular entry. Crystal reads a negative index from the end of an array, so
  a bare `entries[index]?` would let a peer answer a skipped index and rewrite
  a file `--ignore-existing` or `--update` promised to leave alone. The sender
  side checks its own bounds for the same reason.

- **A push counts what it could not send.** `Sender#errors` mirrors
  `Receiver#errors`: a source the walk could not read, one whose size moved
  since the walk described it, and one that could not be opened or read while
  the peer was asking each count once, and the transfer carries on. A skipped
  entry is not answered at all, which is what the reference's failed `openat()`
  in `send_files()` does, so the receiving side reads the next answer in its
  place and counts every request still outstanding when the phase's marker
  arrives. A source that goes short after its answer has started cannot be
  skipped: its frame ends with the token terminator and a digest nothing can
  match, forcing the redo that `sender_terminate_file()` asks for, and the
  redo may then be skipped in turn. The file list trailer carries a flag, not
  the count, because stock rsync reads that word below protocol 30 as a bitmask
  of its `IOERR_*` bits: a `2` there means "files vanished" and settles its own
  exit code at 24 rather than 23. Errors met while answering come after the
  trailer is on the wire and stay in `#errors` for the caller, which is how a
  push reaches rsync's exit 23 the way a pull already does.

- **Filter rules are per-transfer state.** openrsync keeps one global
  `ruleset` plus a global `rule_dir_depth`; here `Rules` is an object the
  caller owns and passes to `Sender`/`Receiver`, and a dir-merge tree shares
  its depth through one internal state object. Do not go back to module-level
  mutable state, and do not spawn a second `Rules` for a single transfer: the
  wires and the directory stack would diverge.

- **A received rule cannot name a local file of the peer's choosing.** A plain
  `merge` directive arriving over the wire is refused outright: the peer's rule
  file is not our rule file, and the name would resolve against our working
  directory. Nothing is lost with stock rsync, which reads a single-instance
  merge itself and sends only the expanded rules (its `send_filter_list` is the
  client's, and a per-dir merge cannot travel below protocol 29 at all). A
  `dir-merge` directive is still accepted, because a per-directory rule file is
  meaningful on both ends: its pattern is refused when absolute, carrying a
  `..` or `-`, and the file it names has to resolve inside the directory being
  walked, by `realpath` as well as textually. A parse failure in a received
  rule is reported without the line, because that line is file content.
  Locally supplied rule files (`-f`, `--exclude-from`, a rule file's own
  directive) keep their detailed errors and their freedom to name a path. Two
  known limits, both unreachable from the wire in this port's client-only
  roles: a directive inside a per-directory rule file is followed without the
  same confinement (that file is local content, and a future server sender
  would have to treat it as client-controlled), and a protocol-29 peer spells
  an anchored dir-merge as `: /.rsync-filter`, whose leading slash is that
  anchoring marker rather than an absolute path.

- **A clear rule does not survive the wire.** A `!` rule has no pattern, and
  the receiving parser ignores an empty line, so both openrsync and this port
  drop it in transit. That is faithful, not a bug to fix.

- **A pattern that opens like a command is re-read as one on the wire.** The
  receiving parser re-probes a pattern that begins with `- ` or `+ `, or
  equals `!`, exactly as `parse_rule_impl` in the C does whenever a default
  type is set (and `recv_rules` always sets one), so an exclude of `- foo`
  arrives as an exclude of `foo` and an exclude of `!` arrives as a clear
  rule. That is faithful, not a bug to fix: escaping the pattern on this end
  would speak a grammar the peer's parser does not. The round trip is pinned
  in the specs.

- **`--files-from` has no openrsync counterpart.** `fargs.c` and `flist.c`
  know nothing about it, so the behaviour follows stock rsync's documentation
  and `sanitize_path()`: names stay relative to the source directory, leading
  slashes and surplus `..` components are folded away, and a trailing slash
  keeps asking for the directory's contents. A pull forwards the names to the
  remote sender NUL separated, told by `--files-from=-` and `--from0`, and
  writes them from a fiber so neither side fills its pipe. Do not model this
  on the C; there is nothing to model it on.

- **`--no-implied-dirs` cannot work against stock rsync below protocol 30.**
  A protocol 27 receiver insists that every entry's parent directory is in the
  file list, so a peer refuses a list whose implied directories were left out.
  The sending walk still honours the option, which is what our own receiver
  (and a later server role) reads; the interop suite pins the receiving side
  only.

- **`--delete-during` deletes after the transfer.** openrsync interleaves the
  scan with the uploader's per-directory state machine. This port has no
  uploader, so the scan runs up front and the deletions land at the end; the
  entries reached are the same. `--delete-before`, `--delete-after` and
  `--delete-delay` keep their timing. An unqualified `--delete` goes out as
  `--delete-before`, because `main.c` turns `DMODE_UNSPECIFIED` into
  `DMODE_BEFORE` and a bare flag would let the peer pick its own timing, and
  `--delete-excluded` on its own asks for the scan here as well as there,
  since stock rsync reads that flag as a delete transfer.

- **`-8` is not `--dirs`.** openrsync `fargs.c` emits `--dirs` for `bit8` as
  well as `-8`; `-8` is `--8-bit-output` and `--dirs` is `-d`, so the duplicate
  is an upstream bug and this port sends only `-8`, in line with the
  "what the C meant" policy above.

- **The remote command line has two parses.** Our own argv keeps one element
  per entry, but ssh space-joins the words from the remote program onwards and
  the remote login shell splits them again, so those words are validated
  (no control bytes, no option-shaped path or option value) and shell-quoted
  there. A `--` guard goes in front of the host only when the command really
  is ssh, since a custom `-e` command need not understand it.

- **The walks have no `fts`.** `Delete`, `LocalTree` and the sending walk
  walk their trees themselves instead of porting `fts`: the delete scan has no
  `--dirs` gate (a transfer has to be recursive), and `-x` is one device
  comparison per directory rather than an `fts` flag. A directory is only
  scheduled for deletion once nothing inside it survived, so a protected entry
  keeps its parents alive; a removal that finds a directory non-empty is not an
  error. The delete scan folds names into one canonical form on both sides
  (the wire accepts `./` and doubled slashes, and a trailing slash on a
  directory, that a name met on disk never has), stops at a mount boundary
  even for a directory the sender named, and treats a symlink as a leaf so a
  kept dirlink is not walked as a subtree.

- **Wire names never backtrack.** `LocalTree.normalise` folds `..` away the way
  `FilesFrom.parse` and `sanitize_path` do, rather than keeping it as
  `flist_path_normalize` does: a name is relative to the transfer root, and a
  conforming receiver rejects one that rises above it. The local path an entry
  was read from keeps its own `..`; only the name on the wire is folded.

- **Whole-file and delta both work, but the receiver always offers blocks.**
  It sends real block checksums when a copy exists, and the sender matches
  them.

- **The delta's geometry is bounded at both ends.** A block prologue sizes the
  sender's window and the receiver's block buffer, so `BlkSet::MAX_BLOCK_LEN`
  (1 MiB, eight times rsync's own `MAX_BLOCK_SIZE`) and
  `BlkSet::MAX_BLOCK_COUNT` (16M) are checked by both wire-side parsers before
  anything is allocated. `BlockBuilder.block_length` stays under the same
  ceiling, so the list this side sends is one this side would accept; openrsync
  has neither bound and `calloc`s whatever it is told. The C's ack reader
  (`blk_send_ack()`) skips every check that involves a zero block length, and
  the goldens captured from it pin that leniency; the shape is refused again
  where the ack would be served, before any block is read.

- **Two digests, never interchangeable.** The digest that travels in the file
  list under `--checksum` is the seedless whole-file MD4, and every entry
  carries 16 bytes at protocol 27 (zeros for anything but a regular file).
  The digest that follows a transferred file is seeded, seed first. Mixing
  them up desynchronises nothing but makes every peer re-send everything.

- **`--checksum` implements what the C meant, not what it does.** openrsync's
  `check_file()` tests a `bool` hash result as `== 0`, so a matching digest
  never returns "same", and the digest-filling path inside its recursive walk
  is broken too. Both are upstream bugs; the port compares the digest and
  skips, which is what stock rsync does.

- **Hard links are made once the transfer is done.** openrsync builds its
  `struct hardlinks` table before the transfer and links at phase completion,
  but its `make_hardlinks()` call sits after a loop that breaks first, so
  followers never appear at all. The port keeps the grouping and linking and
  wires them to its own end of the transfer: followers are never asked for,
  and their paths are unlinked and relinked to the leader afterwards.

- **Symlink policy is one decision per direction.** The sending walk
  (`LocalTree::Follow`) describes a link's target instead of the link when
  `-L` says every link, when `-k` says only the ones naming a directory, or
  when `--copy-unsafe-links` says only the ones that could leave the tree;
  `-L` decides alone because it makes the whole walk logical in the C.
  `LinkTarget` is the reference's textual depth test, and it is what
  `--safe-links` uses to drop a received target that could escape. Two
  deliberate divergences: a link whose target is gone stays a link instead of
  counting an error, and a link back at a directory already on the way here
  ends the walk instead of spiralling.

- **A destination dirlink is not followed unless `-K` says so.** Keeping one
  would write the subtree through a path the sender never described. Under
  `-K` a link is kept only when it resolves inside the sink; openrsync
  follows it anywhere on Linux, because the `AT_RESOLVE_BENEATH` guard it
  leans on is not defined there, and stock rsync refuses instead, so this port
  replaces the link and documents the choice.

- **No received name is used as a path until its parents are real.** A list
  may ship `a -> /etc` and then `a/passwd`; both names pass `validate_path!`
  on their own, and `prepare_links` would have created the link before the
  data arrived. `Receiver#guard_parents!` lstat-walks every component below
  the sink and requires a real directory, allowing only a `-K` dirlink that
  resolves inside the sink. It runs before a directory or link is created,
  before a delta basis is read, before the temp file and rename, and before
  the hard-link pass. The window between the check and the write stays open
  because both open by name; closing it needs `openat2()` with
  `RESOLVE_BENEATH`, which this port does not have. `-i`'s read-only pass runs
  before those repairs, so it cannot use `guard_parents!` without rejecting a
  legitimate list over the sink's own state; instead `digest_readable?` makes
  the file's directory resolve to the sink or below before `--checksum` hashes
  anything, and a copy reached through a link in the sink counts as one to
  transfer, so neither the digest nor the block offer describes a file outside
  the sink.

- **Device and inode travel for every regular file.** At protocol 27 the
  identity is sent for all regular entries, not only for names with `nlink >
  1`, and stock rsync refuses a zero inode outright. `FileIdentity` reads the
  pair with `lstat()`, because Crystal's `File::Info` keeps it private.

## File I/O strategy (decided)

A blocking regular-file read on the default scheduler stalls every fiber,
including the reader fiber that must never stop draining the peer. The choice
is **bounded chunks with `Fiber.yield`**, not threading:

- **Never `-Dpreview_mt`.** It is a legacy flag (Crystal now spells the real
  API `Fiber::ExecutionContext::Parallel`, and the old
  `MultiThreaded`/`preview_mt` pair is on its way out). Nothing in this repo
  may depend on it, and the pre-commit hook builds without it.
- **Do not spawn a parallel execution context** for file I/O unless a
  measurement shows the chunked path starving the protocol. If that day
  comes, use `Fiber::ExecutionContext::Parallel` directly; it needs no
  preview flag.
- **Chunk and yield.** Read and write in bounded pieces, calling
  `Fiber.yield` between them, so the reader fiber keeps draining non-data
  frames. This is also what keeps the peer's `MSG_INFO` traffic from filling
  the pipe while a large file is in flight.

`Chunks` is the only file reader and writer in the transfer paths: it is what
`Sender`, `Receiver` and the `--checksum` digest walk use. `Wire#start_reader`
runs the draining fiber, started by `Handshake.client` once framing begins, so
the bytes a peer sends while this side is writing a file are already off the
pipe. Keep new file I/O on `Chunks`; a whole-file `File.read` in a transfer
path is a bug, not a shortcut.

Two readers cover the transfer paths. `Chunks.each` walks a file front to back,
which is what a whole-file digest needs. `Chunks::Reader` addresses a file by
`Int64` offset through `IO::FileDescriptor#system_pread` (the scheduler-aware
`pread` under `File#read_at`, without that method's per-call `PReader`), and it
yields after every read. That is what the delta uses on both sides: the sender's
matcher walks a window (`BlkSource::FromFile`, one block plus one read-ahead
piece, moved to the front as it slides) and the receiver copies one block out
of the basis per token. Neither holds the file, so a file at or above 2 GiB
deltas like any other.

`Chunks.read` still builds one `Bytes`/`IO::Memory` image, whose length is an
`Int32`, so it refuses a file at or above 2 GiB with a clear error. Nothing on a
transfer path calls it any more; treat it as the small-file convenience its doc
comment says it is, not as a licence to reintroduce whole-file images.

The sender's whole-file digest is a second streaming pass over the file, because
the matcher no longer holds the bytes it hashed. A file modified between the two
passes can therefore produce a digest describing bytes it did not send; the
reference hashes the mmap it just walked and pays nothing extra, so this is the
price of not having a mmap.

## Smaller notes

- **The peer's log channel is bounded in bytes.** Retained non-data frames are
  truncated to `Wire::PEER_MESSAGE_MAX` and the stash keeps under
  `Wire::PEER_MESSAGE_BUDGET` in total, so a peer streaming big `MSG_INFO`
  frames cannot pin memory by frame count alone. Data frames are never
  truncated.

- **Compression is refused, not advertised.** Nothing in this shard deflates,
  so `compress: true` raises rather than putting `-z` on the peer's command
  line: an advertised `-z` makes stock rsync send a token stream the parser
  would misread. Lift this when compression lands.

- **Specials are made on pull, honestly.** Fifos are created with `mkfifo`,
  and device nodes and sockets with `mknod` when the process is root and the
  options ask for them; anything this side cannot make is a counted error
  with no itemize line, never a silent drop (`-i` must not claim a `cD` that
  never happened).

- **The temporary file is created exclusively.** `Receiver` builds a received
  file at a random name beside its target, with `O_CREAT|O_EXCL` and mode
  `0600`, so a peer cannot pre-create a link there and redirect the write
  (openrsync's `mkstempat()`). `--temp-dir` is not honoured on the receiving
  side yet: the rename into place has to stay within one filesystem.

- **A dry run changes nothing on disk.** `--dry-run` creates no directory,
  link or file, applies no attributes and deletes nothing. Its full form does
  not even ask the peer for a file (`-n` is on the peer's command line too);
  the transfer-only form does ask, reads the data to keep the stream in step
  and drops it. The report still says what a real run would have done.

- **Directory attributes are set last.** `Receiver` applies a directory's
  mode and mtime once the transfer and the deletions are done, because writing
  or removing a child puts the mtime back. `--omit-dir-times` skips the time
  and keeps the mode.

[or]: https://github.com/kristapsdz/openrsync
