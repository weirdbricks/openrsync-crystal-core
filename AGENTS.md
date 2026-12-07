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
  CVE list in the plan.
- **No transport code here.** `ssh`, SSM, and process spawning live in the
  sibling shards.
- **Framing is one-way per side at protocol 27.** Only the server multiplexes
  its writes; the client reads frames but writes raw. `Wire` keeps the two
  directions apart (`multiplex_reads?` / `multiplex_writes?`) for that reason.
- **Protocol 27 first.** Newer-protocol features are gated on negotiation; do
  not send flags the peer did not advertise.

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

`git config core.hooksPath .githooks` enables the pre-commit hook: ameba over
the whole repo plus a warning-free `crystal build --no-codegen` of
`src/openrsync_crystal_core.cr` and `spec/all_spec.cr`. No exclusions, no
inline `# ameba:disable`, deprecations included. The hook is bash; Crystal is
used for everything else.

## Deliberate divergences from the C

- **No `iobuf`.** openrsync fills `struct iobuf` with non-blocking reads and
  re-enters its parsers until enough bytes arrive. Crystal blocks a fiber
  instead, so the wire reader (lib/openrsync_crystal_core/wire.cr) hands back
  whole messages and parsers consume them in order. Do not port
  `iobuf_fill`'s poll loop or repack thresholds; if a parse needs to pause
  mid-message, that belongs in the reader fiber from the plan, not in a
  re-entrant parser.

- **No id-name resolution yet.** openrsync's sender resolves each uid/gid to a
  name (`ids.c`) so the peer can remap it. Until that is ported, `FileList`
  sends empty id lists: peers fall back to numeric ids, which is correct but
  loses cross-host remapping. Do not invent names for ids we did not look up.

- **No per-file success ack.** openrsync's receiver sends an `IT_SUCCESS`
  message after each file, but at protocol 27 the client does not multiplex
  its writes, so the reference aborts on its own assert. Do not port that ack
  below protocol 29; our receiver closes each phase with the plain `-1`
  markers only.
- **Filter rules are per-transfer state.** openrsync keeps one global
  `ruleset` plus a global `rule_dir_depth`; here `Rules` is an object the
  caller owns and passes to `Sender`/`Receiver`, and a dir-merge tree shares
  its depth through one internal state object. Do not go back to module-level
  mutable state, and do not spawn a second `Rules` for a single transfer: the
  wires and the directory stack would diverge.

- **A clear rule does not survive the wire.** A `!` rule has no pattern, and
  the receiving parser ignores an empty line, so both openrsync and this port
  drop it in transit. That is faithful, not a bug to fix.

- **`--files-from` has no openrsync counterpart.** `fargs.c` and `flist.c`
  know nothing about it, so the behaviour follows stock rsync's documentation
  and `sanitize_path()`: names stay relative to the source directory, leading
  slashes and surplus `..` components are folded away, and a trailing slash
  keeps asking for the directory's contents. A pull forwards the names to the
  remote sender NUL separated, told by `--files-from=-` and `--from0`, and
  writes them from a fiber so neither side fills its pipe. Do not model this
  on the C; there is nothing to model it on.

- **`--delete-during` deletes after the transfer.** openrsync interleaves the
  scan with the uploader's per-directory state machine. This port has no
  uploader, so the scan runs up front and the deletions land at the end; the
  entries reached are the same. `--delete-before`, `--delete-after`,
  `--delete-delay` and an unqualified `--delete` (which `main.c` turns into
  `DMODE_BEFORE`) keep their timing.

- **The walks have no `fts`.** `Delete`, `LocalTree` and the sending walk
  walk their trees themselves instead of porting `fts`: the delete scan has no
  `--dirs` gate (a transfer has to be recursive), and `-x` is one device
  comparison per directory rather than an `fts` flag. A directory is only
  scheduled for deletion once nothing inside it survived, so a protected entry
  keeps its parents alive; a removal that finds a directory non-empty is not an
  error.

- **Whole-file and delta both work, but the receiver always offers blocks.**
  It sends real block checksums when a copy exists, and the sender matches
  them.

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

Today `LocalTree`/`Sender`/`Receiver` still do whole-file `File.read`, which
is acceptable only because a single fiber currently owns the whole session.
Chunk them as soon as the dedicated reader fiber lands.

[or]: https://github.com/kristapsdz/openrsync
