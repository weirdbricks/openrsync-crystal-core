# `--files-from` with the list on the remote host — progress note

The last open bullet of Phase 4. A `--files-from` list can now live on the far
end of a transfer, in both directions, at protocols 27, 30 and 31, against
stock rsync 3.5.0.

Branch: `agent/remoteff` of `openrsync-crystal-core`, worktree
`/home/labros/git_work/openrsync-worktrees/remoteff`. Nothing tagged, pushed or
merged.

## What was measured first

All behaviour was measured through a logging stand-in for the remote shell (a
program named by `--rsync-path` and a fake `-e` shell that drops the host), which
records the exact remote command line and taps both directions of the wire. What
that showed, at 27, 30 and 31:

| arrangement | remote command line the peer receives |
|---|---|
| pull, list on the far end | `--server --sender -… --files-from /path . src/` |
| push, list on the far end | `--server -… --files-from /path . dst/` |
| pull, list in hand | `--server --sender -… --files-from=- --from0 . src/` |
| push, list in hand | no `--files-from` word at all |

and, on the wire:

* **push with a remote list at 30** — the *receiving server* writes
  `a.txt\0sub/b.txt\0\0` **unframed** right after the handshake, then re-enables
  its framing and reads the file list; the client sender reads those names raw.
* **push with a remote list at 31** — the same names arrive **framed**:
  `10 00 00 07 "a.txt\0sub/b.txt\0"` then `01 00 00 07 "\0"` (the terminator in
  a frame of its own). Both sides stay framed.
* **pull with a remote list** — no name crosses the connection in either
  direction; the sending server builds the list from its own file.
* Order in all four: this side's filter list first (when the peer wants one),
  then the names, then the file list.

Also measured on stock 3.5.0 (all four arrangements agree): a name in a list
*file* is cleaned by `sanitize_path()` at depth zero — `../hello.txt` →
`hello.txt`, `/sub/nested.txt` → `sub/nested.txt`, `a/../..` → `.`; an empty list
transfers nothing and exits 0; repeated names are listed once; implied parents
are added; `-a --files-from` stops implying `-r`; `--from0` keeps `\r` and `\n`
inside names; a relative list path is resolved against the peer's own working
directory. Refusals: a host prefix that is not the transfer's far end exits 1
with `--files-from hostname is not the same as the transfer hostname`; a remote
list on a local transfer exits 1 with `--files-from cannot be remote when the
transfer is local`; `:-` exits 1 with `Invalid --files-from remote filename`; a
list file the peer cannot open makes the server exit 1 and a client below 31
report a broken stream (12); `rsync://host/module/file` and `host::module/file`
are quietly reduced to `module/file` and forwarded, which this port refuses by
name instead.

## What was implemented

* **`src/openrsync_crystal_core/files_from.cr`** — `FilesFrom.parse_argument`
  (the `FILE`, `-`, `:FILE` and `HOST:FILE` spellings, with `/` before `:`
  meaning a local path, as rsync's `parse_hostspec()` reads it),
  `FilesFrom::Source` (`origin`, `path`, `host`, `remote?`),
  `FilesFrom.read_file` (size-bounded), `FilesFrom.read_connection` /
  `write_connection` (the NUL-separated stream, both framed and raw),
  `FilesFrom.parse_connection` (strict), `MAX_NAME` and `MAX_LIST` (16 MiB).
* **`Wire#raw_reads`** — the unframed-read window below protocol 31.
* **`Options#files_from_source`**, `#remote_list?`, `#files_from_path`.
* **`ServerArgs.append_list_flags`** — writes `--files-from PATH` (two words,
  stock's own shape) for a far-end list in either direction, keeps
  `--files-from=- --from0` for a list in hand on a pull, and adds
  `--no-relative` when the caller turned `-R` off. **`ServerArgs.build`**
  validates the host prefix (`validate_files_from_host!`).
* **`ServerArgv`** — accepts `--files-from PATH` and `--files-from=PATH` on
  either server role (`store_files_from`), implies `-R` from a list
  (`relative?`), keeps refusing `--files-from=-` of a receiving side and a host
  prefix on a server's own command line.
* **`Sender#run`** — reads the names off the connection
  (`Sender#forwarded_names`) when the list lives on the far end, after the
  filter list and before the list is built, then starts the draining fiber.
* **`Receiver#forward_names`/`#wait_for`** — the forwarding fiber now flushes
  and restores whatever framing it found rather than assuming; used by a server
  receiver too (the push direction).
* **`Server#list_names` / `#read_names`** — a sending server reads the file a
  peer named and builds its list from it; a receiving server reads it and
  forwards the names back. A file that cannot be opened is exit 1, as stock
  does.
* **`Handshake.client` no longer starts the draining fiber** — the roles do
  (`Sender#run`, `Receiver#run`, `Server#run_role`), because a push has a raw
  read to do before any framed read may begin. This is the one behavioural
  change outside the feature, and it is documented.

## Spec files and counts

| file | tests |
|---|---|
| `spec/files_from_spec.cr` (13 → 34) | +21 |
| `spec/interop_files_from_remote_spec.cr` (new) | 23 (18 our client vs stock, 5 stock client vs our server) |
| `spec/server_args_spec.cr` (39 → 44) | +5 |
| `spec/server_argv_spec.cr` (46 → 50) | +4 |

`spec/all_spec.cr` requires the new file. Two existing interop specs and the
`--files-from` argv spec were updated to pass `relative: true`, because
`--files-from` now brings its implied `-R` with it and a caller that turns it
off is told `--no-relative` (which is what stock rsync writes and what changes
where a listed name lands).

The interop coverage, all against stock rsync 3.5.0:

* pull and push with `--files-from=:file` at **27, 30 and 31**;
* `--files-from=HOST:file` with the matching host, and the refusal of any other
  host and of a remote list on a local transfer;
* `--from0`, a relative list path, directories and files and repeated names,
  implied parents, a trailing slash, an empty list;
* a missing list (client and server side), the daemon spellings;
* `..` and absolute names: a list *file* is folded like stock's
  `sanitize_path()`; a name that arrives over the connection is refused
  (divergence, below);
* incremental recursion: a chunked push with a forwarded list (`chunks_written
  > 1`), a chunked pull of a far-end list, a local list forwarded at 27/30/31,
  and a stock client that asks for chunks against our server;
* a delete transfer on top of a forwarded list, checking that only a listed
  directory loses its extraneous names (stock's own rule).

## Full suite

`crystal run spec/all_spec.cr` → **1146 tests, 0 failures, 0 errors, 0 skips**
(baseline at 417da6a was 1094). `lib/ameba/bin/ameba --no-color` → 106 files, 0
failures, no exclusions and no inline disables. `crystal tool format --check src
spec` → clean. The pre-commit gate's three `--error-on-warnings` builds are
clean.

## What was left out, and why

* **`--iconv` name translation for a forwarded list.** rsync converts a
  forwarded name between the two hosts' charsets; this port has no iconv
  (`--iconv` is refused by name), so there is nothing to convert.
* **`--secluded-args`/`-s`.** Same reason: the names would travel through the
  protected-args channel, which this port refuses.
* **Daemon module lists** (`rsync://host/module/file`, `host::module/file`):
  refused by name. Stock does not refuse them, it forwards a `module/file` tail
  and lets the far end fail to open it — not a behaviour worth copying.
* **A bound equal to rsync's.** rsync streams a list of any length; this port
  holds one whole and forwards it, so `FilesFrom::MAX_LIST` (16 MiB) and
  `MAX_NAME` are its own caps, checked before anything is allocated.
* **The `--files-from` list as a *source* of the `-d`/`-r` decisions.** The
  implication (`-R` on, `-a`'s hidden `-r` off) is a command-line question and
  belongs to the CLI; the core exposes what it needs (`Options#relative`,
  `#recursive`, `#files_from_source`) and documents the rule.
* **No combination was found genuinely impossible against stock.** The one
  combination this port refuses where stock does not is a *name* that arrives
  over the connection and would have to be folded to stay inside the transfer
  root; that is a deliberate hardening choice, not a protocol limit.

## AGENTS.md bullets added or changed (verbatim)

Added, as a new section before "The server role":

> ### `--files-from`, and where its list lives
>
> openrsync has no `--files-from`, so all of this is measured against stock rsync
> 3.5.0 through a logging stand-in for the remote shell (the exact remote command
> line and both directions of the wire, at 27, 30 and 31). The list has three
> shapes, and *which end reads it* is the whole feature:
>
> - **`--files-from=FILE`** names a file on this host. This side reads it — with
>   `FilesFrom.read_file` — before the transfer starts, and hands the names to
>   `Sender`/`Receiver`. Nothing about it travels.
> - **`--files-from=-`** means the names come over the connection. A pull writes
>   them from a fiber while the list comes back (`Receiver#forward_names`), and a
>   sending server reads them (`Server#read_names`).
> - **`--files-from=[HOST:]FILE`** names a file on the *far* end, where an empty
>   HOST is the `:` shortcut for "the far end of the transfer". Both ends are
>   then handed `--files-from PATH` on the *peer's* own command line:
>   - a **pull** tells the remote sender, which opens the file and builds the
>     list from it. No name crosses the connection in either direction;
>   - a **push** tells the remote receiving server, which opens the file and
>     **forwards the names back** to this side's sender (`do_server_recv()`'s
>     `start_filesfrom_forwarding()`, run in the reverse direction). This side is
>     still the side that builds the list, so `Sender#forwarded_names` reads the
>     names off the connection before it builds anything.
>
>   `FilesFrom.parse_argument` reads the spelling (`/` before `:` makes it a
>   local path, as rsync's own `parse_hostspec()` does, so `./a:b` still names a
>   file with a colon), `ServerArgs.validate_files_from_host!` settles the host
>   and refuses one that is not the transfer's far end (rsync's "--files-from
>   hostname is not the same as the transfer hostname", exit 1) or a remote list
>   on a transfer with no far end ("cannot be remote when the transfer is
>   local", exit 1). The daemon spellings — `rsync://host/module/file` and
>   `host::module/file` — are refused by name: rsync forwards the `module/file`
>   tail and lets the server fail to open it, which is not a behaviour worth
>   copying.
>
> **The order, which is what makes it work.** A push reads its names *after* the
> filter list has gone out and *before* the first byte of the file list:
>
> 1. this side writes its filter list (only when the receiving peer wants one);
> 2. the peer opens its list file and starts forwarding names;
> 3. this side reads them, NUL separated, ended by an empty name;
> 4. this side builds and writes the list, then serves requests.
>
> Below protocol 31 the names travel **unframed** in both directions, because the
> forwarding side turns its multiplexing off for exactly that stretch — measured
> at 30, where a framed read there would take a frame header out of the middle of
> a name. From 31 they travel inside data frames like everything else. That is
> `Wire#raw_reads` on the reading side and the `multiplex_writes` window
> `Receiver#forward_names`/`#wait_for` opens and closes on the writing side, which
> **restores whatever the framing was** rather than assuming: a client receiver
> below 30 never framed its writes, and a server receiver frames every one from
> 23 on. The window also has to close *early* — `FilesFrom.write_connection`
> flushes, because the writing side is a fiber whose main side is blocked reading
> the peer, and a name list left in a buffered stream deadlocks both ends.
>
> **A list file and a name stream are not the same list.** Measured against stock,
> and both follow it:
>
> - a list **file** is delimited by a newline (`--from0` switches to NUL), drops
>   whole-entry comments that start with `#` or `;`, and has every entry cleaned
>   by rsync's `sanitize_path()` at depth zero — `../foo` becomes `foo`, `/sub/b`
>   becomes `sub/b`, `a/../..` becomes `.`;
> - a name **stream** is always NUL separated whatever `--from0` says, strips no
>   comments (rsync clears `RL_DUMP_COMMENTS` for it, so `#foo` is a name), and
>   may hold any byte but NUL — a newline included, which is the only way such a
>   file can be listed. Its entries are *not* cleaned: see "Deliberate
>   divergences".
>
> **Bounds, before anything is allocated.** A name may not exceed
> `FilesFrom::MAX_NAME` (the file-list limit, `FileList::MAX_PATH`), and a whole
> list may not exceed `FilesFrom::MAX_LIST` (16 MiB), counted as it is read for a
> stream and read off the file's size for a file. rsync has neither bound and
> streams; this port holds a list whole, so a peer could otherwise pin memory
> with one message.
>
> `--files-from` also **implies `-R`** on whichever side reads the command line
> (rsync's `relative_paths < 0 ? files_from ? 1 : 0`), and `--no-relative` is the
> word that turns it off again — which is why `ServerArgs` writes `--no-relative`
> when the caller left `relative` false, and why `ServerArgv` reads `-R` back as
> implied. A caller therefore passes `relative: true` with a list unless the user
> asked for `--no-relative`, and must remember the other half of rsync's rule:
> `-a` stops implying `-r` once a list is in play (`options.c`: `if (recurse ==
> 1) recurse = 0`, which leaves an *explicit* `-r` standing), so a list that names
> a directory is only walked into when `recursive` was asked for.

Added, in "Incremental recursion":

> - **The name stream comes before the first chunk.** `-i` changes nothing about
>   *when* a `--files-from` list is read: a push whose list lives on the far end
>   reads every forwarded name first, and only then writes the first chunk, so
>   where the name stream sits relative to the chunks is "before all of them" —
>   chunk 1 is built *from* the names. From there it is the ordinary chunked
>   transfer of a list in hand (`plan_chunks`). A pull's names never cross the
>   connection at all, so its chunks are the plain ones whatever the list says;
>   the writing side's framing window (`Receiver#forward_names`) is closed before
>   the first request goes out, so no raw name can land between two chunks. A
>   server never announces `CF_INC_RECURSE`, so a stock client that asks for
>   chunks is answered with one whole list and its forwarded names are written
>   around that one list. Interop covers all of it at 31
>   (`spec/interop_files_from_remote_spec.cr`).

Added, in "Deliberate divergences":

> - **A name that arrives over the connection is refused, not folded.** rsync
>   cleans every `--files-from` entry with `sanitize_path()` at depth zero
>   whichever side reads it, so a remote list holding `../hello.txt` or
>   `/sub/nested.txt` transfers `hello.txt` and `sub/nested.txt`; measured, on a
>   push and on a pull. This port folds a list *file* the same way (those names
>   are the caller's, and folding cannot leave the root), but a name that arrives
>   over the connection is the *peer's*: `FilesFrom.parse_connection` refuses an
>   absolute name, any `..` component and a doubled slash with a
>   `ProtocolError`, rather than silently sending a file the caller never named.
>   So a stock client pushing `--files-from=:list` with such an entry against
>   this port's server is refused where stock folds it — deliberate, and the one
>   place where a stock-legal list is not accepted. A `./` component is dropped,
>   because it names the same entry and cannot escape.
>
> - **A name list is bounded.** `FilesFrom::MAX_LIST` (16 MiB) and
>   `FilesFrom::MAX_NAME` (the file list's own limit) are checked before
>   anything is held: rsync streams a list of any length, this port holds one
>   whole and forwards it, so a peer could otherwise pin memory with a single
>   message. A name list *file* is bounded by its size before it is read.
>
> - **The daemon spellings of a list are refused by name.** `rsync://host/module
>   /file` and `host::module/file` both mean "a list in a module", and this port
>   has no daemon: stock rsync quietly forwards the `module/file` tail to the far
>   end and lets it fail to open it, which is not worth copying.

Changed, "The server role":

> - **`--files-from` has three shapes, and the server role reads two of them.**
>   With `--files-from=-` the names arrive over the connection, unframed below
>   protocol 31 and inside a frame at 31, NUL separated and ended by an empty
>   name (`Server#read_names`). With `--files-from FILE` the file is *this
>   host's* and this side opens it (`Server#list_names`): a sending server builds
>   its list from those names, and a receiving server reads them and forwards
>   them back to the client's sender, which is the side that builds a push's
>   list. That forwarding is what makes the window below protocol 31 exist on a
>   server's *write* side too — see "`--files-from`, and where its list lives".
>   The draining fiber must not be running while
>   a name stream is read raw, so the server starts it after those reads rather
>   than at the handshake, and `Sender#run` does the same on a client.

Changed, "File I/O strategy":

> `Chunks` is the only file reader and writer in the transfer paths: it is what
> `Sender`, `Receiver` and the `--checksum` digest walk use. `Wire#start_reader`
> runs the draining fiber, so the bytes a peer sends while this side is writing a
> file are already off the pipe. The *roles* start it, not the handshake:
> `Sender#run`, `Receiver#run` and `Server#run_role` each call it once their own
> raw reads are done, because a `--files-from` name stream can arrive unframed
> and a fiber parked in `Mplex.read` would eat it as a frame header (see
> "`--files-from`, and where its list lives"). It is idempotent, so a role that
> starts it twice costs nothing.

Changed, the old `--files-from` divergence bullet: kept, with its last sentence
pointing at the new section for the remote shapes ("The remote-list shapes, the
ordering and the two bounds are under …; three things there are this port's own
and are listed below.").

## CLI wiring notes (`openrsync-crystal`, not edited)

The sibling CLI must accept and forward these spellings; each maps to one core
call.

* `--files-from=FILE`, `--files-from FILE`, `--files-from=-` and `-0`/`--from0`
  (also `--files-from FILE` as two argv words, which is how a user may type it).
  * A **local** file: the CLI reads it itself —
    `names = OpenRsyncCrystalCore::FilesFrom.read_file(path, options.from_delimiter)`
    — passes `names: names` to `Sender`/`Receiver`, and sets
    `files_from: true` with `files_from_source: nil`. `-` (stdin) is
    `read_file("-", …)`, which reads `STDIN`.
  * A **far-end** file: `source = FilesFrom.parse_argument(value)` (it raises
    `OpenRsyncCrystalCore::Error` for a daemon spelling, `:-`, or an empty
    path — report it and exit 1), then `files_from: true,
    files_from_source: source` and **no** `names:` argument. The core reads the
    names off the connection itself.
  * The CLI must pass `host:` to `ServerArgs.build` (the destination host for a
    push, the source host for a pull): that is what the prefix is checked
    against, and a mismatch or a host-less transfer raises `Error` before a peer
    is spawned (stock's exit 1, with stock's two messages).
* `--no-relative` / `--no-R` → `relative: false`; and because `--files-from`
  implies `-R`, the CLI sets `relative: true` whenever a list is given unless
  the user asked for `--no-relative`. (`ServerArgs` then writes `-R` on the
  peer's command line, or `--no-relative`, exactly as stock does.)
* `-r` / `--recursive` → `recursive: true`. A `--files-from` run must *not* let
  `-a` imply recursion: rsync drops `-a`'s implicit `-r` once a list is in play
  and keeps only an explicit `-r`, so the CLI should track "was `-r` given"
  separately from "was `-a` given" when a list is present.
* `--files-from` with `--iconv`/`-s`/`--protect-args` has no meaning here (the
  core refuses those options); the CLI can leave that to the core's refusals.

Core API now offered (all in `OpenRsyncCrystalCore`):

* `FilesFrom.parse_argument(String) : FilesFrom::Source` — the `FILE`, `-`,
  `:FILE`, `HOST:FILE` spellings; raises `Error`.
* `FilesFrom::Source#origin` (`FilesFrom::Origin::Local|Remote`), `#path`,
  `#host` (`""` for the `:` shortcut, `nil` for none), `#remote?`.
* `FilesFrom.read_file(path, delimiter = '\n')`, `FilesFrom.read(io, delimiter)`,
  `FilesFrom.parse_all(text, delimiter)`, `FilesFrom.parse(entry, delimiter)`.
* `FilesFrom.read_connection(wire, limit = FilesFrom::MAX_LIST)`,
  `FilesFrom.write_connection(wire, names)`, `FilesFrom.parse_connection(entry)`
  — the stream form, with `MAX_NAME`/`MAX_LIST` bounds.
* `FilesFrom::Name` and `FilesFrom.parse_all` as before.
* `Options#files_from`, `#files_from_source`, `#remote_list?`,
  `#files_from_path`, `#from_delimiter`.
* `Sender#names` (the resolved names, also when they came off the connection),
  `Sender#run` doing the forwarded read itself; `Receiver.new(…, names: …)` for
  a list this side holds.
* `ServerArgs.build` / `ServerArgs.asks_for_inc_recurse?` unchanged in shape;
  `build` now also validates the list's host prefix.
* `Wire#raw_reads(&)` — the unframed window, if a caller ever needs one.
* Note for any caller that hand-drives the wire: `Handshake.client` no longer
  starts the draining fiber. A role does (`Sender#run`, `Receiver#run`,
  `Server#run_role`); a caller that reads frames by hand should call
  `session.wire.start_reader` itself once its raw reads are done.

## Progress entry for OPENRSYNC_PLAN.md

```markdown
## Progress (2026-12-08): Phase 4, `--files-from` with a remote list

The last open bullet of Phase 4. A `--files-from` list can live on the far end
of a transfer, in both directions, at 27, 30 and 31 — measured against stock
rsync 3.5.0 through a logging stand-in for the remote shell.

- **The spellings**: `FILE`, `-`, `:FILE` and `HOST:FILE`, with `/` before `:`
  meaning a local path. A prefix that is not the transfer's far end, or a
  remote list on a local transfer, is refused with stock's own messages and
  exit 1; the daemon spellings are refused by name.
- **Who reads what**: a pull tells the remote sender `--files-from PATH` and no
  name crosses the wire; a push tells the remote receiving server the same and
  it forwards the names back, so the sender reads them after its filter list
  and before the first byte of the file list. Below 31 they travel unframed in
  both directions, from 31 inside data frames.
- **The draining fiber is the roles' now**, not the handshake's: a push has a
  raw read to do first, and a fiber parked in a framed read would eat the names
  as a frame header. `Wire#raw_reads` is that window.
- **Bounds and refusals**: `FilesFrom::MAX_LIST` (16 MiB) and `MAX_NAME` before
  anything is allocated; a name that arrives over the connection is refused
  rather than folded when it is absolute or holds `..` — the one stock-legal
  list this port declines, and a documented divergence. A list *file* is folded
  the way `sanitize_path()` folds it.
- **`--files-from` implies `-R`**, and `--no-relative` travels when it is
  turned off; `-a` still stops implying `-r`.
- **`-i`**: the name stream comes before the first chunk, and chunk 1 is built
  from it; a server never announces `CF_INC_RECURSE`, so a stock client's
  chunked push is answered with one list around the forwarded names.

1146 tests, 0 failures (from 1094); ameba and the formatter clean.
```
