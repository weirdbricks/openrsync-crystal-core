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
- **Whole-file and delta both work, but the receiver always offers blocks.**
  It sends real block checksums when a copy exists, and the sender matches
  them; nothing yet skips a file on `--checksum` or honours `--ignore-times`
  beyond the quick check.

## Open decision

Phase 1 needs the file I/O strategy settled before the multi-file transfer
loop exists: on Crystal's default single thread a blocking regular-file read
stalls every fiber, including the reader fiber that must never stop draining
the socket. Either run file I/O in a separate execution context
(`Fiber::ExecutionContext::MultiThreaded` under `-Dpreview_mt`) or transfer in
bounded chunks with `Fiber.yield`. Record the choice here when it is made.

[or]: https://github.com/kristapsdz/openrsync
