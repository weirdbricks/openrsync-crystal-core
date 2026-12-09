# PROGRESS_NOTE — the I/O and argument options

Branch `agent/ioknobs`, worktree `/home/labros/git_work/openrsync-worktrees/ioknobs`.
Base commit `243a55e`, four commits on top:

| commit | what |
| --- | --- |
| `84d14fb` | `--fsync`, `--preallocate`, `--open-noatime` |
| `2a2309e` | `--max-alloc` |
| `614b1f5` | `--log-file`, `--log-file-format`, `--out-format` |
| `d8de3c2` | `--secluded-args`/`-s`/`--protect-args`, and the measured refusals |

## What was implemented

**`--fsync`** — a received file is flushed before it is renamed into place
(`Receiver#sync_written`, called right after the length is settled and before
the digest is compared, which is where rsync's own `receive_data()` flushes).
The in-place path flushes after its `ftruncate()`, because that is where its
length is settled. A failure raises `File::Error`, so the server role answers
with rsync's exit 11 rather than with the syntax code: announced, not swallowed.

**`--preallocate`** — `Preallocation.reserve` (`fallocate(2)`, declared in
`src/openrsync_crystal_core/preallocation.cr` because Crystal binds none of it)
with `FALLOC_FL_KEEP_SIZE`, and the reservation length is never the file's own
length (odd → +1, even → −1), which is rsync's `do_fallocate()` trick so a later
`ftruncate()` to the real size is not a no-op. A filesystem that refuses is not
fatal; the extending form is tried and the file trimmed back.

**`--open-noatime`** — `O_NOATIME` on every open of the transfer paths (the
receiver's temporary file, its in-place destination, `Chunks.each` and
`Chunks::Reader` for a basis, a source read and a digest), with a fallback to a
plain open on `EPERM`. The fallback is this port's own: stock rsync 3.5.0 does
not retry and loses the entry instead (recorded in AGENTS.md as a divergence,
with the measurement).

**`--max-alloc=SIZE`** — `Wire#max_alloc`, checked in `Wire#read_bytes` and in
`Mplex.read` for a frame's payload, both before a buffer exists; both roles set
it from the options before the first message. The value is parsed by `SizeArg`
(a port of `parse_size_arg()`), refused with rsync's own wording, and forwarded
on the peer's command line in the spelling it was given, in both directions,
unless it names rsync's default gibibyte.

**`--log-file=FILE`, `--log-file-format=FORMAT`, `--out-format=FORMAT`** — a
receiving side writes one line per item it acted on, in rsync's own shape
(`<stamp> [<pid>] <format>`, default `%i %n%L`), through `LogFile` and
`LogFile::Format`. Every per-file line matches a stock rsync 3.5 server's log
for the same tree byte for byte, the transfer root included. Escapes this port
cannot fill are refused by name; a received name's control bytes are escaped as
rsync escapes them. `--out-format`/`--log-format` name the caller's sink
(`Receiver#itemize_io`), and a push writes rsync's reduced
`--log-format=%i|%o|X` hint for its peer.

**`--secluded-args` / `-s` / `--protect-args`** — the client stops its remote
command line where rsync stops it, writes `-s` last, and sends the tail of the
command line over the connection before the version banner
(`ServerArgs.protected_arguments` + `Handshake.client(arguments:)`); the server
reads those words before anything else (`ServerArgv.parse(words, arguments)`,
handed `@streams` by `Server#run`) and parses them with the same loop as its own
command line, so the paths, `--sender` and value-taking options all arrive the
same way. Bounded at `MAX_PROTECTED_BYTES` (64 KiB) in total and
`FileList::MAX_PATH` per word.

## Spec files and counts

All are required from `spec/all_spec.cr`.

| file | tests | what it pins |
| --- | --- | --- |
| `spec/io_write_options_spec.cr` | 12 | the three write options: argv tables, builder sides, the reservation length and its failure path, `O_NOATIME` on the descriptor, a push and an in-place push through all three |
| `spec/max_alloc_spec.cr` | 12 | the size grammar and every refusal message, the forwarding rule, a read and a frame past the ceiling, a transfer under one |
| `spec/log_file_spec.cr` | 19 | the line shape, every fillable escape, every refused one, the control-byte escaping, the argv forms and the reduced hint, a push's lines, an unchanged re-run, a dry run, an unopenable and a symlinked file, `--out-format` for `-i` |
| `spec/protect_args_spec.cr` | 10 | the builder's stop, the word list, parsing it back (paths, options, `--sender`), the refusals (no connection, endless list, empty list), a push to a stock rsync server and to this port's own |
| `spec/refused_options_spec.cr` | 3 | the four options that stay refused, with their measured reasons |
| `spec/interop_io_options_spec.cr` | 12 | stock rsync 3.5.0 driving this side's server at protocols 27, 30 and 31: each write option alone and all together, an in-place push, the three syscalls under `strace`, two `--max-alloc` runs, the log file compared line for line with a stock server's (default and named format), and `--secluded-args`/`-s`/`--protect-args` pushes and pulls |
| `spec/server_argv_spec.cr` | +1 | one new case: `--secluded-args` is carried now and needs the connection, replacing the old "refused" case |

68 new tests plus that one case.

## Full suite

`crystal run spec/all_spec.cr` — **1197 tests, 0 failures, 0 errors, 0 skips**
(1m20s). Baseline at the branch point was 1128 tests, 0 failures, 0 skips.
`lib/ameba/bin/ameba --no-color` — 116 files, 0 failures, no exclusions and no
inline disables. `crystal tool format --check src spec` — clean.

## What is still refused, and why (measured)

* `--delay-symlinks`, `--update-links` — **not options rsync has**: stock rsync
  3.5.0 answers `rsync: --delay-symlinks: unknown option` and exits 1 (likewise
  for `--update-links`), so a command line carrying one was not written by a
  stock client. Refused by name with that measurement.
* `--copy-devices` — measured, it describes a device as a regular file whose
  length comes from `lseek(SEEK_END)`, whose mtime is "now" and whose permission
  bits are the device's (`rsync -a --copy-devices /dev/null dst/` leaves an empty
  regular file; without it, `skipping non-regular file`), and rsync's manual says
  it "is refused by default by an rsync daemon". A server here is exactly the
  side a peer drives, so sending a device's contents out is refused by name with
  those measurements rather than half-implemented.
* `--write-devices` — measured, a stock client writes `--inplace
  --write-devices`; the write is refused because this port's in-place write
  refuses a destination that is not a regular file (that refusal is what keeps a
  peer's bytes out of a device node), and rsync's manual warns that the operator
  must know what devices exist on the receiving side, "especially when running
  rsync as root".
* `--debug` — unchanged: diagnostics are the caller's, not the peer's.

## AGENTS.md bullets added (verbatim)

- **`--fsync`, `--preallocate` and `--open-noatime` are three flags on the
  write, and only the first two are the receiving side's.** A stock client
  writes `--fsync` and `--preallocate` onto a *receiving* peer's command line
  and onto nothing else (measured through a logging stand-in for ssh: a push
  carries both, a pull neither), because a pull's peer sends and never writes a
  file; `--open-noatime` is written onto either end's, because a sender opens
  its sources too. `ServerArgs` follows that split and `ServerArgv` reads all
  three in both roles, since a sending end that keeps a flag and does nothing
  with it is what rsync's own sender does. `--fsync` is not swallowed: a failed
  flush raises `File::Error`, which the server role answers with rsync's exit
  11 (`rsync: fsync failed on ...`, `exit_cleanup(RERR_FILEIO)`) rather than
  with the syntax code every other refusal gets. The flush sits where rsync's
  own `receive_data()` puts it — after the length is settled and *before* the
  digest is compared, so the attribute and ACL writes that follow are not
  covered — and the in-place path is the one exception: there is no rename
  there and the length is settled last, so that flush comes after
  `ftruncate()`.

- **A reservation is measured, not guessed.** `Preallocation` is
  `fallocate(2)`, which Crystal binds none of, so the call is declared in
  `preallocation.cr`. Two numbers come from rsync's own `do_fallocate()`
  (`syscall.c`) and were checked with `strace`: the mode is
  `FALLOC_FL_KEEP_SIZE` (so the file's length does not move until data is
  written) and the length asked for is **never the file's own length** — a
  100000-byte file is reserved with 99999 bytes, a 3-byte one with 4 — because
  a reservation of exactly the final size would make the later `ftruncate()` to
  that size a no-op. A filesystem that refuses the call is not fatal: measured
  with an `LD_PRELOAD` shim failing `fallocate()` with `EOPNOTSUPP`, stock rsync
  prints `do_fallocate "<path>": Operation not supported (95)` and writes the
  file anyway, exit 0. This port does the same and then tries the *extending*
  form (`mode` 0, which is what rsync itself uses when `--sparse` also asks for
  holes to be punched) and trims the file back: a warning has no sink here, so
  a reservation that silently did nothing would be a cost paid for nothing.
  `--preallocate` reserves nothing for an in-place write whose destination is
  already the longer of the two, which is rsync's own condition
  (`!inplace_sizing || total_size > size_r`).

- **`--open-noatime` falls back where stock rsync gives up.** The flag only
  belongs to the file's owner or a holder of `CAP_FOWNER`: measured,
  `rsync -a --open-noatime /etc/passwd dst/` as a non-root user answers
  `[sender] send_files failed to open "/etc/passwd": Operation not permitted`
  and exits 23, losing the entry. That is a deliberate divergence here:
  `Chunks.open_descriptor` retries the open without the flag on `EPERM`, so a
  file this side may read is read. The flag reaches every open of the transfer
  paths — the receiver's temporary file and its in-place destination,
  `Chunks.each` and `Chunks::Reader` for a basis, a source read and a digest —
  and it is a flag on the open, not a policy: a descriptor opened without it
  reads exactly the same bytes.

- **`--max-alloc` is one ceiling on every peer-named length, and rsync's own
  minimum is what refuses a small one.** rsync caps a *single*
  `malloc`/`realloc` with it, so here it caps a single allocation made from a
  length the peer chose: `Wire#max_alloc`, checked in `Wire#read_bytes` and in
  `Mplex.read` for a frame's own payload, both *before* a buffer exists. Every
  site that already bounds its own length (a literal run, a block size, a
  pathname, an attribute value) keeps its bound; this sits on top of them, and
  both roles set it from the options before the first message is read. The
  value is parsed by `SizeArg`, the port of `parse_size_arg()`: the suffix
  grammar (`1.5M`, `2g+1`, `1mb` for a decimal multiplier, `1MiB`) and the
  refusals are rsync's own words, measured on its command line —
  `--max-alloc=1` is "too small (min: 1.00M or 0 for unlimited)",
  `--max-alloc=abc` and `--max-alloc=+5` are "invalid", `--max-alloc=-5` and a
  value past a signed 64-bit count are "too large", and `0` is accepted as "the
  largest limit this build supports", which for a ceiling is no limit. The
  option travels on the peer's command line in the spelling it was given, in
  both directions (measured), and only when the resolved value differs from
  rsync's default gibibyte, because rsync deliberately leaves an explicit
  `--max-alloc=1g` off so that a peer which never heard of the option is not
  handed one.

- **`--log-file` is one line per item, and the line was measured.** A
  receiving side writes `<YYYY/MM/DD HH:MM:SS> [<pid>] <format>` into the file,
  the format being `--log-file-format`'s or rsync's own default `%i %n%L`
  (`LogFile`). Measured off stock rsync 3.5.0's receiving server — a push with
  `-M--log-file=FILE` through a logging stand-in for ssh — the lines are
  compared with a stock server's for the same tree in
  `spec/interop_io_options_spec.cr`, and every per-file line matches it byte for
  byte, the transfer root's `.d..t...... ./` included. Two of rsync's lines are
  **not** written because they are not per-file: `receiving file list` when the
  list arrives, and the closing `sent N bytes  received M bytes  total size T`.
  The item set is the one `-i` reports, so a dry run logs nothing and creates no
  file at all (rsync creates an empty one). A *sending* side logs nothing —
  rsync's own sending server has no sink state to describe — and `--log-file`
  never travels: measured, a `--log-file` run's remote command line carries no
  word for it, which is why it reaches a server only through `-M--log-file=…`.
  A line is **never** the peer's bytes unfiltered: a control byte, a C1 byte or
  an existing `\#ddd` sequence in a received name is written as `\#ooo`, which
  is rsync's own CWE-117 guard (`filtered_fwrite()`), and the file is opened
  `O_APPEND|O_CREAT|O_NOFOLLOW` mode 0644 so a planted link cannot redirect it.

- **A log format is expanded, not guessed at.** `LogFile::Format` fills `%i`
  (the eleven change characters), `%n` (the name, with a directory's trailing
  slash), `%L` (a link's ` -> target` or a hard link's ` => leader`, nothing
  otherwise), `%l`, `%M` (the entry's stamp as `YYYY/MM/DD-HH:MM:SS`), `%o`
  (`recv` from this side), `%p`, `%t`, `%B` (the nine permission characters) and
  `%%` — and **refuses every other escape by name**, with a width or quote
  modifier too, because it cannot fill it: `%b` is the bytes a file *cost*
  rather than its length, `%f`/`%h`/`%m`/`%P`/`%u` are a daemon's, `%U`/`%G`
  depend on whether the run carries ids, `%C` is the digest and `%I`/`%e` are
  the two-field itemize forms. Writing something a reader would believe is worse
  than refusing. `--out-format` and `--log-format` are one switch in rsync, and
  they name the *caller's* sink: `Receiver#itemize_io` prints with it, where the
  default stays `%i %n` — rsync's own `-i` default appends `%L`, which this port
  has never printed, so a symlink's target appears only when asked for. The log
  file keeps its own format; rsync's two sinks are two formats.

- **A push tells its peer only whether it wants itemized output.** rsync's own
  comment is the whole contract ("The server side doesn't use our log-format,
  but in certain circumstances they need to know a little about the option"), and
  its reduced hint was measured: `--out-format=%i%n` asks the peer for
  `--log-format=%i`, a format with `%o` and no `%i` asks for `--log-format=%o`,
  one with neither asks for `--log-format=X` when the run is not verbose, and a
  pull asks for nothing, because its peer sends and never reports.

- **`--secluded-args` (`-s`, once called `--protect-args`) moves the tail of
  the command line onto the connection, and the words arrive first.** Measured
  against a stock rsync 3.5.0 client through a logging stand-in for ssh: it
  starts its peer as `--server -slogDtpre.iLsfxCIvu` — no full stop, no path —
  and the connection opens with `rsync\0.\0<path>\0\0`, the version banner
  coming only after it, at protocols 27, 29, 30 and 31 alike. So there is no
  version gate on the *transport*; the one gate is that a server which was
  given `-s` must read the words before it does anything else, which is why
  `ServerArgv.parse` takes the connection and `Server#run` hands it `@streams`.
  The words are the *tail of the same command line*: `rsync` first (rsync's own
  writer puts its program name there and its parser skips `argv[0]`), one
  option per word with a value in a word of its own, then the full stop and the
  paths, and an empty word ends the list. They are parsed by the same loop as
  the command line, so `--sender` may arrive in them too. `ServerArgs.build`
  stops where rsync stops ("unprotected args stop here", `options.c`) and writes
  `-s` as the last word; `ServerArgs.protected_arguments` builds the words and
  `Handshake.client(arguments:)` writes them — **the two calls belong
  together**, or the peer waits for a list that never comes. One divergence:
  this port leaves the options that take values on the command line where rsync
  moves them into the stream, which a peer reads the same way, because it parses
  its command line before the words. Two bounds are this port's own — rsync
  caps nothing here — at `MAX_PROTECTED_BYTES` (64 KiB) in total and
  `FileList::MAX_PATH` per word, so a peer cannot make a parser hold an
  unbounded list.

- **Four options stay refused, and three of them now say what was measured.**
  `--delay-symlinks` and `--update-links` are not options rsync has at all:
  measured, stock rsync 3.5.0 answers "unknown option" and exits 1 for both, so a
  command line carrying one was not written by a stock client. `--copy-devices`
  and `--write-devices` stay refused because a *server* here is the side a peer
  drives: the first would read a device node the peer named out to it (rsync's
  own manual says the option "is refused by default by an rsync daemon", which
  is this position, and measured it describes the device as a regular file whose
  length comes from `lseek(SEEK_END)` and whose mtime is "now"), and the second
  would write a peer's bytes through a device node (measured, a stock client
  writes `--inplace --write-devices`, and this port's in-place write refuses a
  destination that is not a regular file — that refusal is what keeps a peer's
  bytes out of a device). `--debug` is refused on principle rather than for lack
  of an implementation: diagnostics are the caller's, not the peer's.

Also edited, not quoted in full: the "server refuses what it cannot act on"
paragraph now lists the nine options that came off the refused list, and drops
`--protect-args` and `--log-format` from the two lists it had them on.

## Progress entry for OPENRSYNC_PLAN.md

```
## Progress (2026-12-08): the I/O and argument options

Eight options the server role refused by name are carried, in both roles where
each is meaningful, and the four that stay refused now say what was measured.

- **The three flags on the write.** `--fsync` flushes a received file before the
  rename (and after the `ftruncate` of an in-place write), announcing a failure
  with rsync's file-I/O status rather than swallowing it; `--preallocate`
  reserves the destination with `fallocate(FALLOC_FL_KEEP_SIZE)` and rsync's
  "never the file's own length" trick, falling back to the extending form;
  `--open-noatime` opens every transfer path with `O_NOATIME`, and falls back to
  a plain open on `EPERM` where stock rsync 3.5.0 gives the entry up (a recorded
  divergence). The syscall-level shapes were measured first with `strace`.
- **`--max-alloc`** is one ceiling on any single allocation made from a length
  the peer named (`Wire#read_bytes`, `Mplex.read`), parsed and refused in
  rsync's own words and forwarded in the caller's own spelling, in both
  directions, unless it names rsync's default gibibyte.
- **The peer's log file.** `--log-file` writes one line per item a receiving
  side acted on, `--log-file-format` shapes it and `--out-format` names the
  caller's own `-i` sink; every per-file line matches a stock server's log byte
  for byte, escapes that cannot be filled are refused by name, and a received
  name's control bytes are escaped as rsync escapes them.
- **`--secluded-args` (`-s`, `--protect-args`)** moves the tail of the remote
  command line onto the connection: the client writes `-s` last and the words
  first, before the version banner, and a server reads them before anything
  else — the same ordering at 27, 30 and 31, which is why there is no version
  gate.
- **Tested** in `spec/io_write_options_spec.cr`, `spec/max_alloc_spec.cr`,
  `spec/log_file_spec.cr`, `spec/protect_args_spec.cr`,
  `spec/refused_options_spec.cr` and `spec/interop_io_options_spec.cr` (68 new
  tests), against stock rsync 3.5.0 at protocols 27, 30 and 31 through the
  server role. Full suite: 1197 tests, 0 failures, 0 skips.

Still refused by name, with the measurement: `--delay-symlinks` and
`--update-links`, which rsync 3.5.0 does not have at all ("unknown option",
exit 1), and the two device-contents modes, which a peer-driven receiving side
must not carry out — and `--debug`, which is the caller's business rather than
the peer's.
```
