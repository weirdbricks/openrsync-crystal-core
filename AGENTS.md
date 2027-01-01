# AGENTS.md

Guidance for AI agents working in this repository.

## What this project is

`openrsync-crystal-core` is a Crystal port of the [kristapsdz/openrsync][or]
protocol core: handshake, file list, checksums, delta algorithm, sender and
receiver roles, filter rules, the remote server argv builder, and the server
half a stock client talks to. It works on any `IO`. No transport, no CLI, no
daemon mode.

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
  A pull's name-in-args check is `RequestedNames` ("The names a pull may
  receive"). A **signed** wire value is checked for its sign where it is read,
  before it sizes or indexes anything: a file's length (`read_size` in
  `FileList`, from protocol 30 where the form is signed), a name's and a link
  target's length (`read_length`; a negative one used to reach `Bytes.new` and
  raise `ArgumentError`), an extended-attribute count and length, an ACL's
  permission and entry count, and a block header's four words each refuse a
  negative one with a `ProtocolError`. What is *not* a length is not refused:
  a time and an owner id are plain bit patterns (an ACL entry's id of 2^31 or
  more arrives as a negative varint, exactly as stock writes it, and
  `Acls.read` takes the same bits back as a `UInt32`). Sums over a peer's
  claims (`TransferStats#count_list`, `#add_transferred`) stop at
  `Int64::MAX` rather than raising `OverflowError`, which is outside the
  library's `Error` classes and so is not turned into an exit status.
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

`Session` speaks 27 through 33 and settles on the lower of the two
announcements, as rsync does. The default is still 27, so speaking a newer
version is a caller's choice rather than a surprise. Everything that differs
between them hangs off `Session#protocol`; nothing else may assume a version.

What 28 changes: the file-list flag word gains a second byte (so 0x04 turns
from "same rdev" into "extended flags"), a device sends its major and minor
halves apart with `SAME_RDEV_MAJOR` and a one-byte minor when it fits, only an
entry whose inode is really shared sets `HARDLINKED` and carries an identity,
and only a regular file carries a list digest. A link or a special sharing an
identity is hard-linked from 28 (stock makes each name on its own at 27), and a
directory never is. What 29 adds: filter rules may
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

### Protocol 30

What 30 changes, in the order a transfer meets it:

- **The preamble grows a word.** After the two versions the server sends its
  compatibility flags as a byte-reduced integer, and only then the checksum
  seed. `Handshake.client` reads them and `Session#negotiate_flags` refuses any
  flag `CompatFlags::SUPPORTED` does not list, because each unsupported one
  names a format this side would misread.
- **The client frames its writes too.** From 30 the server's receiving side
  turns multiplexed input on before it reads the filter list, so a raw write
  there is read as a frame header. `Handshake.client` sets `multiplex_writes`
  as soon as the negotiated version reaches 30.
- **The client's `-e` capability string is what asks for the features.**
  `ServerArgs` appends `-e.fxC` from protocol 30 (rsync packs the same letters
  onto its option cluster): `f` for the safe end-of-list marker, `x` for the
  xattr hard-link optimization this side does not want, `C` for the checksum
  seed order it computes. Leave a letter out and the peer will not announce the
  matching flag; send one whose feature is not implemented and the peer starts
  a format this side cannot parse.
- **Numbers become byte-reduced.** File-list name lengths, sizes, times,
  owners, device halves, the closing I/O error count and the wire ids in the id
  lists all use rsync's `varint`/`varlong` forms (`Wire#write_varint`,
  `#write_varlong`, `#write_varlong30`, `#write_varint30`). A varlong carries a
  minimum width, which is why a size or a time never collapses to one byte.
- **Indexes become byte-reduced too.** `Wire#write_ndx`/`#read_ndx` name an
  index by its distance from the previous one of the same sign, and
  `NDX_DONE` is a lone zero byte. The bases are per direction: the writer's and
  the reader's do not share state, and `NDX_DONE` moves neither.
- **A hard-link group is named once.** From 30 the list carries the wire index
  of a group's first entry (`HARDLINKED|HARDLINK_FIRST`), and a follower's entry
  stops at that reference: no size, time, mode, owner, device or link. The
  reader copies them from the leader (`FileList.read_follower`) and records the
  leader's name, which is what `HardLinks.build` groups by. No device or inode
  travels at 30 at all.
- **A directory with no content is marked**, not left out (`NO_CONTENT_DIR`).
  That is what makes `--relative --no-implied-dirs` work against stock rsync:
  the implied parents are in the list, and `Receiver#apply_directory_metadata`
  leaves their attributes to the sink. An argument spelled `./name` implies the
  transfer root itself, so a `.` marked the same way travels in front of it
  (`LocalTree.implied_dirs`, `#implies_root?`); a `./` argument *is* that entry
  and travels unmarked, because its contents are the first chunk's.
  The pair is a 30+ form: measured, the reference writes a lone `NAME_LONG` and
  no semantic bit for an implied `.` at protocol 27, so
  `FileList.writes_top_level?` drops the top-dir bit below 30 for an entry the
  walk marked implied and leaves every other entry's bit alone.
  Below 30 a stock receiver under `--relative` also reads a directory below a
  top directory as having content only when its entry carries `NAME_SAME`
  (stock always shares the previous name's prefix); without it the names under
  that directory are out of `--delete`'s reach (issue 181). So a `--relative`
  list below 30 is written with the prefix shared (`FileList.prefix_shared?`),
  and only that.
  `--no-implied-dirs` therefore *omits* the parents below 30
  (`LocalTree::Settings#implies_parents?`) — no bit exists to carry the option
  there, and a peer below 30 refuses a name whose parent is not in the list
  (measured: stock rsync 3.5.0 against itself at 27 aborts with "ABORTING due to
  invalid path from sender", exit 12; at 30 and 31 the same run exits 0) — and
  names them, marked, from 30 on. An argument spelled `.` with no trailing slash
  is the transfer root like `./`: `-R .` and `-R ./` are the same walk, with the
  root's contents in the first chunk (`Walk#dot_directory?`).
- **The strong checksum is negotiated, and its length is part of the wire.**
  The menu is rsync's own order, `xxh128 xxh3 xxh64 md5 md4`, and both ends
  take the first name the peer offered, so the order is the protocol
  (`Handshake::CHECKSUM_MENU`, `Session#settle_checksum`); a peer sharing none
  is refused. A name given with `--checksum-choice` (or read off the server's
  argv) skips both lists, because rsync forwards it on the peer's command line
  instead. The settled algorithm sizes every digest: 16 bytes for md5, md4 and
  xxh128, 8 for xxh64 and xxh3 (`Session#checksum_length`), which is what the
  file-list field, the block sums, the redo request and the sender's whole-file
  digest all follow — a wrong-width digest from a peer is refused rather than
  padded. `xxh64` and `xxh3`/`xxh128` are `XXHash` in this repo, written from
  the algorithm spec, and a default build runs only those pure-Crystal states:
  the optional `LibXxhash` binding `dlopen`s `libxxhash.so.0` only in a build
  compiled with `-Dallow_native_dlopen` (review finding CP-4: peer input must
  not drive loading native code, so the probe is opt-in, and the digests are
  the same bytes either way). Even the opt-in probe loads it from an absolute
  path in a trusted system directory only — `/lib`, `/usr/lib` and the
  multiarch tuple dirs, the versioned soname, and the loaded entry checked
  against that file with `dladdr` — never through `LD_LIBRARY_PATH` or the
  process's library search path, and never an unversioned soname (review
  finding DP-3, `NativeLibrary`). Two seeds, and they are not
  the same: `Session#checksum_seed` is non-nil only for the protocol-implied
  pre-30 MD4, and at 30 with `CF_CHKSUM_SEED_FIX` a file's digest is seedless,
  while block checksums always keep the seed and hash it *first* at 30 and last
  below (`Session#block_seed`/`#block_seed_first?`, which only an algorithm that
  honours the flag follows — MD4 appends the seed whatever the flag says).
  rsync 3.5's own generator was
  captured for both.
- **The closing word can carry an error count.** With the `f` capability a
  non-zero `IOERR_*` count rides in an end-of-list marker
  (`EXTENDED_FLAGS|IO_ERROR_ENDLIST` then a varint) instead of the plain zero
  below 30, and the separate integer after the id lists disappears
  (`FileList#write`, whose caller writes that integer only below 30).
- **Block sizes are bounded by the peer.** rsync refuses a block longer than
  its own `MAX_BLOCK_SIZE`, which is 128 KiB from 30 and 512 MiB below, so
  `BlockBuilder.block_length` takes the protocol and caps accordingly. An
  explicit request above the ceiling is refused rather than silently narrowed,
  and the square root is capped before it is narrowed to `Int32` so a file of
  about 2^62 bytes and above does not overflow. Both wire parsers validate the
  prologue against the same per-protocol cap, and a zero block count with a
  nonzero remainder is refused because its rebuilt append prefix would be
  negative.

Incremental recursion is carried in both roles and both directions; see the two
sections below.
Not carried at 30, and therefore not advertised: iconv, id-0 names,
inplace-partial handling, and hard links sent by anything other than reference.
The negotiated checksum and compression strings travel from a client that has a
name to trade — which is every run without a named `--checksum-choice`, since
`v` is what asks for the lists (`Session.capability_string`) — and from a
client that compresses; the server role never asks for them, for the
reason under "The server role". A server that sets `ID0_NAMES` or
`INPLACE_PARTIAL_DIR` is refused, `INC_RECURSE` only when this side never asked
for it, and `VARINT_FLIST_FLAGS` only arrives when this side's own `v` asked for
it.

### Incremental recursion (`CF_INC_RECURSE`, the `i` letter)

A transfer can carry the file list *in chunks during the transfer* instead of in
one piece before it, in either direction: a pull asks its sending peer to write
it that way and reads the chunks, a push asks its receiving peer whether it can
read one and writes them. It is the only feature where the framing of the whole
connection changes, so it is the one to be careful with.

- **The letter is asked for, in either direction, and only when the caller says
  so.** `i` goes into the `-e` capability string that `ServerArgs.build` writes
  (`ServerArgs.asks_for_inc_recurse?`, `Options#inc_recurse?`), and the peer
  answers with `CF_INC_RECURSE` only because it was asked. The `Session` must
  then be built with `inc_recurse_requested: true`, since that is what makes
  `Session#supported_flags` accept the flag: on every other session it is still
  refused as a layout this side would misread, and a peer that announces it
  unasked is refused too. Both halves of that decision come from the same
  predicate; keep them together.
- **The rule is the reference's, and it is asymmetric.** `set_allow_inc_recurse()`
  (`compat.c:162`) reads

      if (!recurse || use_qsort) allow = 0;
      else if (!am_sender && (delete_before || delete_after
                              || delay_updates || prune_empty_dirs)) allow = 0;
      else if (am_server && client did not ask for 'i') allow = 0;

  so the four options in the middle clause narrow a **receiving side only**: a
  client *sender* (a push) keeps the `i` letter under `--delete-before`,
  `--delete-after`, `-m` and `--delay-updates`, while a client *receiver* (a
  pull) loses it. `--use-qsort` and a missing `-r` narrow both roles, and a bare
  `--delete` is settled by the protocol — `delete_before` below 30 and
  `delete_during` from 30 (`compat.c:683`) — so it narrows only a receiver, and
  only below 30. `Options#inc_recurse?(protocol, role)` is the one predicate:
  it takes the role because the same command line answers differently in the
  two directions, and both halves — the letter `ServerArgs.build(inc_recurse:)`
  writes and the `Session` built with `inc_recurse_requested:` — must be given
  its answer, or one side reads a chunked stream as one list.
- **A push that keeps the letter still ends up with one list.** The narrowed
  side is the peer's, and the peer answers without the flag (`Session#inc_recurse?`
  needs both halves), so a push under one of those four options sends `i`, is
  answered with one whole list, and runs as a single list. That is measured
  against stock rsync 3.5.0 at protocols 30 and 31, in both directions, over
  every one of the options above (`spec/interop_inc_spec.cr`).
- **A bare `--delete` keeps its letter, and it is settled by the protocol.**
  An untimed delete names no timing, so the protocol settles it — a before-run
  below 30 and a during-run from 30 (`DeleteMode#settled`, rsync's
  `compat.c:683`) — and both halves read that one answer: the word
  `ServerArgs#append_delete` writes on the peer's command line, and the moment a
  receiving side deletes. A push therefore sends `i`, is answered with
  `CF_INC_RECURSE` at 30 and 31, and chunks; below 30 the word is
  `--delete-before` and the run is one list, exactly as it was. Measured against
  stock rsync 3.5.0 at protocols 27, 30 and 31 in both directions
  (`spec/interop_inc_spec.cr`), and in the server role against a stock client
  (`spec/interop_server_inc_spec.cr`).
- **`-A` does not disarm it.** A chunked list has no id list beside it, so an
  ACL's named entries carry their ids by name inline, which is stock rsync's
  own form whenever `inc_recurse` is on (`send_ida_entries()`): `Acls.write`
  takes a name cache and writes the name, and `Acls#read_names` resolves one
  through `Idents.resolve_name`, leaving the sender's number only for a name
  this host does not know. A single list still names ids through the id lists,
  which is why the block is otherwise unchanged.
- **The first chunk is the command-line arguments**, and every directory below
  it arrives later, introduced by `write_ndx(NDX_FLIST_OFFSET - dir_ndx)` and
  closed by its own end-of-list marker. `Wire::NDX_FLIST_EOF` says the walk has
  no more. `NDX_FLIST_OFFSET` is -101 and `NDX_FLIST_EOF` -2; they travel
  through the same negative delta base `write_ndx`/`read_ndx` keep for
  `NDX_DEL_STATS`, and only `NDX_DONE` leaves both bases alone. **One base for
  the whole session**: resetting it per chunk desynchronises the next index.
- **An entry is in the chunk of the directory it sits in, and a chunk belongs to
  one directory.** The receiving side checks it on every entry — the name's
  parent has to match the directory the chunk's marker named (`flist.c`,
  "ABORTING due to invalid path from sender", `RERR_UNSUPPORTED`) — so the
  first chunk can hold only names in the transfer root. A directory's *contents*
  are one chunk (`FlistWriter#write` with that directory as the parent), and
  under `--relative` the directories an argument implies are chunks of their
  own: the first chunk holds the outermost implied parent, and each one below it
  is a chunk carrying the next name down. That is the reference's split —
  `send_implied_dirs()` with `inc_recurse` writes the outermost parent and keeps
  the rest of the path as a relname of the directory above it, which
  `send1extra()` turns into entries when that directory's chunk is written — and
  `LocalTree::Walk` does it as it places each argument (`#imply`, `#queue`,
  `#open_implied`). The `.` an argument's own `./` implies heads no chunk: the
  first chunk is already that directory's, so it is only an entry of it and
  never a frame, because a frame would ask the peer for a second chunk for a
  directory it has read one for. A named directory keeps its contents for its
  own chunk even when a trailing slash asked for them; only the transfer root
  (`.`, whatever the source was called) has its contents in the first chunk. A
  directory reached both ways — implied by one argument and named by another,
  or named outright and listed again by a walk — is one frame and one chunk
  (`Walk#descend` and `#open_argument` share `@frames`), because a peer refuses
  a second chunk for a directory it has already read one for.
- **`--delete-missing-args` places a typeless entry by the same rule.** The
  directories `--relative` implies for a name this side does not have are
  described as an argument's parents are (`LocalTree.missing_nodes`,
  `Walk#add_missing`), so the deletion request travels in the chunk of the
  directory it would have sat in. Without them a stock receiver answers
  "WARNING: parent dir is absent in the file list" and leaves the sink alone.
  A parent that is not there either is where the two list shapes part. In a
  single list the parents that exist are sent, the first absent one is
  vanished (exit 24), and the typeless entry goes alone (`LocalTree.missing_nodes`,
  measured at 27 to 31 with `-R --delete-missing-args`, where stock's receiver
  deletes the sink's copy). In an incremental list the entry is dropped and
  the bit is set (`Walk#add_missing`), which is what stock does there too.
  Without `--relative`, a name whose directory is absent is not a missing
  argument: stock's sender fails to change into that directory, sets
  `IOERR_GENERAL` (so its receiver deletes nothing), exits 23 under any of the
  missing-argument options, and sends nothing of the name. This side does the
  same in `Sender#reachable_sources`, before the walk sees the name.
- **Chunks cost a round each.** Every `NDX_DONE` the receiver sends retires one
  chunk and is answered with `NDX_DONE`, and the sender's phase counter only
  advances when it retired its *last* chunk — the round that retires it doubles
  as the first phase's. So a chunked transfer costs one round per chunk plus the
  phases a single list costs, less that one (`Sender#serve_requests`: retire one
  chunk, and only count a phase round when none is left).
- **A redo never costs a round of its own.** A file whose digest did not match is
  asked for again inside the round it failed in, never in a round of its own,
  because a round is what the sending peer counts phases with. With chunks, that
  means *before* the `NDX_DONE` that retires the file's chunk, which is also the
  only moment the peer still holds the index: asked after the last chunk retired,
  the request names an index a stock peer no longer holds and is refused
  outright — "File-list index N not in 0 - -1 (read_ndx_and_attrs)", exit 2,
  measured against stock rsync 3.5.0. So `Receiver#close_chunk_round` asks for
  the round's failures and then ends the round, and nothing is left to redo once
  the walk is over. With one list, the redo rides the round the *second phase's*
  marker ends (`Receiver#run_single`), so a run that redoes a file writes exactly
  the markers a run that does not does — 100 bytes at protocol 27 either way,
  which is what stock's own client receiver writes (measured with a tap between
  two stock processes). A marker of its own there is a round too many: the
  sending peer retires a phase early, its closing message answers a round this
  side is not waiting for, and its exit then races the goodbye — measured as an
  intermittent "Broken pipe" while writing it, and pinned by
  `spec/interop_append_spec.cr#test_a_single_list_redo_costs_no_round_of_its_own`.
  rsync agrees on both counts: `check_for_finished_files()` will not retire a list
  while its `to_redo` is non-zero, and it emits the requests before the phase's
  `write_ndx()`. The other half is per *entry* rather than per round: a request
  naming an index this side has already answered is read as a whole-file prologue
  with its block list (`Sender#@sent`, rsync's `FLAG_FILE_SENT`), since a redo
  arrives with no phase marker in front of it to say so. A chunked
  `--append-verify` run therefore completes against stock rsync in both
  directions (`spec/interop_append_spec.cr`).
- **The wire index is the chunk's sorted position, in one growing space.** Each
  chunk starts one index past where the last ended (rsync's `flist_new()`), so
  the space has a gap between chunks and starts at 1. Both sides sort a chunk
  the moment it is complete, so `FileEntry#wire_index` is the position in the
  *sorted* chunk — not the order the walk found the names in, and not a position
  in any list this side sorts later. `FileChunks` assigns it; `Receiver` asks
  for it rather than for an array position.
- **The directory list is per-chunk too.** A marker names `dir_ndx`, a position
  in the list of directories read so far: the chunks concatenated, each with its
  own directories sorted inside it (`FileChunks#sort_directories`). The sender
  numbers them the same way (`stats.num_dirs`), and a marker is refused unless
  it names a directory this side has already read, once.
- **No id lists, owners inline.** `FileList::USER_NAME_FOLLOWS` and
  `GROUP_NAME_FOLLOWS` (bits 10 and 11, which below 30 are `DEV_SAME` and
  `RDEV_MINOR_8`) say a byte of length and then the owner's name follow the id.
  The name resolves to this host's id exactly as an id list would
  (`Idents.resolve_name`); a name that is not read is refused rather than
  skipped.
- **A hard link may point into an earlier chunk.** A follower whose leader is in
  the same chunk is abbreviated as always; one whose leader is in an earlier
  chunk carries its own full field set, because that chunk (and its entries) may
  already be retired. That is rsync's `first_hlink_ndx < first_ndx`, and it is
  the only place a hard-link reference is not abbreviated.
- **Directory attributes go on when their chunk retires**, since the walk sends
  a directory's contents before anything a sibling holds
  (`Receiver#stamp_chunk_directory`), and again at the end with every other
  directory. A directory whose final mode lacks owner write or search waits for
  the closing pass while this run still has work inside it: a follower not yet
  linked (linked at the retire when its leader has landed and the directory is
  writable), a delayed update, or a removal still to come in the directory: a
  push's `--delete-delay`, which holds its removals to the end of the transfer,
  or a pull's `--delete`, `--delete-delay`, `--delete-after`. A push's
  `--delete-during` has made its removals by the retire, so it is no work. Without
  such work it goes on at the retire, as stock's does, so a run cut short leaves
  the directory read-only (issues 153 and 172).
- **The one-entry case**: if the first chunk holds exactly one entry, the
  receiving side reads one more message before the transfer starts, which is
  either `NDX_FLIST_EOF` or the next chunk's marker. A single-file or
  single-empty-directory pull is exactly that shape.
- **Requests are written while their answers are read.** rsync's generator
  writes every request while a separate receiver child reads the answers; one
  process doing both has to keep the two directions moving at once, or the
  requests fill the pipe to a peer whose answers fill the pipe back and both
  ends park. `Receiver#exchange_requests` is that split: one round's requests
  go out from a fiber of their own and their answers are read on the main one.
  The redo round is the one round still written whole before it is read
  (`redo_requests` and then `read_redo_answers`), which is the very shape this
  replaces: a redo batch whose requests overflow the pipe parks both ends the
  same way (see issue #20).
  The list keeps growing while requests are in flight, so a chunk's requests go
  out a `WINDOW` at a time, which is what bounds how much one batch holds that
  nobody has answered yet.
- **A skipped file is announced, and the announcement ends the wait.** A sender
  that cannot send a file it was asked for (it cannot be opened, it is gone, it
  is no longer a regular file; a size that moved is *not* a reason, see
  "A source that changes while it is sent") counts an
  error and writes `MSG_NO_SEND` (`IOTag::NoSend`, 102): a frame of its own
  holding the requested index as four bytes, written at the moment of the skip
  and ahead of the next answer. Stock rsync does this from protocol 30 and not
  below it (measured by capturing a sender's writes at 27, 29, 30 and 31), and
  the message needs a framed stream, so `Sender#announce_no_send` writes it only
  when the protocol is 30 or more *and* `Wire#multiplex_writes?` (see "Framing
  is one-way per side"). The receiving side reads it at the one place it waits
  for an index: `Wire#data_or_no_send?` returns as soon as a no-send frame has
  been queued, `Receiver#read_answer_index_or_no_send` hands each queued index
  to the collector, and the collector counts it as an error and takes it out of
  what is waiting, so the window ends and its chunk retires like any other.
  The wire only collects them for a receiving side at protocol 30 or more
  (`Wire#collect_no_sends=`), because nothing else drains the queue; the queue
  is bounded (`Wire::MAX_NO_SENDS`), and a payload that is not four bytes is a
  `ProtocolError`. Hostile cases are refused the way an answer to the same index
  would be: an index the list does not hold, one that is not a regular file,
  one that is not waiting (never requested, already answered or reported, or in
  a chunk that retired, since only the current window is waiting), and any
  no-send at a place that waits for nothing (the leftovers read before a
  round's marker). A redo round settles it by position instead
  (`#collect_redo_answers`): it needs an index the redo asked for, once per
  time it asked, and the cursor steps over it so a no-send is never counted a
  second time as a silent skip. A follower of a skipped hard-link leader waits
  for nothing (followers are linked at the end and only when the leader
  exists), so a skipped leader, in the first round or the redo, cannot hang. A
  sender below 30 still says nothing, and its single list's marker is where the
  missing answer is counted, which is why the single-list paths exit 23 at every
  protocol. Not done: a source swapped for a FIFO still blocks in `open` (stock
  was not measured), and a growing file is skipped here where stock sends it as
  found (exit 23 against 0).
- **The sending side walks with a pause.** `LocalTree::Walk` is the same walk
  `LocalTree.scan` performs, handing its entries over a directory at a time:
  `#start` is the first chunk (each argument, the directories `--relative`
  implies for it, and the contents of an argument shaped like a dot directory),
  and `#next_chunk` is one directory after that, depth first. `Sender` writes a
  chunk, serves what the receiver asks about it, and only then lists the next
  one, so `FlistWriter::MIN_FILECNT_LOOKAHEAD` (rsync's 1000) entries are
  written ahead of the receiver and no more. The frame of a directory carries
  its rule-file state and its ancestors, so a walk that is resumed lists a
  directory inside exactly the rules its parent contributed.
- **A chunk is introduced by its directory's position in the directory list**,
  as above, and `FlistWriter` keeps that list by appending each chunk's
  directories in the order they were written (sorted within the chunk), which is
  what the receiving side builds from the same bytes.
- **A request may name a chunk's parent.** The index one below a chunk's first
  is not an entry: it names the directory whose contents the chunk carries, which
  is the one entry a chunk does not hold itself (`FlistWriter#node_at`,
  rsync's `flist_for_ndx()`). The receiving side asks about it first thing in every
  round, and a request for it that the chunk has no parent for — a walk that
  began somewhere other than a dot directory — is refused. The first chunk's
  parent is the "." argument.
- **Hard-link leaders are found across chunks.** One `{device, inode}` map spans
  the transfer (`FileList::ChunkState#groups`), and a group's wire index is the
  one its first entry had *when it was written*, not where it sorts. Both sides
  number it that way, which is why `FileChunks` keeps each chunk's arrival order
  beside the sorted one and `LeaderLookup#leader_at` asks for it: a reference is
  an arrival position and a request is a sorted one, and only a chunked transfer
  can tell the two apart.
- **Under `-H` the first burst is read before the first answer (issue 278).**
  A stock sender writes its first entries and then waits for an answer, and it
  stops writing once 1000 entries lie beyond its first chunk
  (`FlistWriter::MIN_FILECNT_LOOKAHEAD`). Measured against stock 3.5.0, with the
  port's sender both ways: the stop comes at exactly 1000, on lists whose chunks
  give 998 to 1002 entries beyond the first, with one huge first chunk, one-file
  directories, a one-entry first chunk, and directories with no content (a list
  of 1100 empty directories is sent whole, with its end marker). So a receiver
  cannot read to `NDX_FLIST_EOF` before it answers, or the two wait for each
  other. `Receiver#read_ahead` reads on while fewer than 1000 entries lie beyond
  the first chunk and no end marker has come. Fewer than that means the sender
  has more to send, so the receiver waits for it with no timer; 1000 or more
  means the sender has stopped, so the receiver answers at once. A list that
  fits the burst is read to its end, and pays nothing. A safety silence covers a
  peer that follows some other rule: after 20 s with no frame (keepalives count,
  `Wire#await_data?`), or 0.8 times the `--timeout` the run was given when that
  is shorter (`READ_AHEAD_SILENCE`, `Receiver#read_ahead_silence`), the burst is
  taken as it stands. A sender that pauses mid-list (a second of silence, in the
  spec's paused transport) keeps every entry. A read-ahead replay (`--read-batch`)
  reads nothing ahead, since its recording already holds the answers.
  The port's sender has one difference from stock here: when its walk ends
  exactly at that limit, it withholds `NDX_FLIST_EOF` until the receiver
  answers, where stock sends it at once. Both finish; it is not a deadlock.
  Two things then follow from the burst. A hard-link group is elected once for
  the whole burst (`Receiver#chunk_links` reads `@burst_links`), so a name the
  sink holds in a later chunk of the burst leads its group, and the sink is not
  looked at again for each chunk. A run with `--remove-source-files` keeps the
  election by chunk: a leader in a later chunk has its followers linked after
  their chunk is retired, too late to be reported, and their sources stayed
  (`test_every_name_of_a_hard_linked_file_is_removed`). And a removal under `-H` is judged by the
  I/O-error bits the way stock sees them (`Receiver#chunk_blocked?`):
  * for a list whose burst holds the whole list and which sends at most 500
    entries (`WHOLE_LIST_ENTRIES`), by all the bits of the list;
  * for a chunk inside a longer burst, by the bits through its own position, so
    the directories before the error chunk go;
  * for a chunk after the burst, by the bits read when it is walked (recorded
    once per position, so a later read cannot change an earlier decision).
  Measured against stock 3.5.0 (`spec/interop_hard_chunk_spec.cr`, protocols 27,
  30 and 31): a dangling link in the last directory keeps every directory's extra
  names under `--delete`, `--delete-delay`, `--delete-after`,
  `--delete-excluded --force`, `--max-delete` and `-n`, and a group over three
  directories is linked to the name the sink holds. The removal rule is measured
  at 496 and 497 files beside the same dangling directory (500 and 501 sent
  entries): stock keeps the early extras at 500 and removes them at 501, in both
  directions. On 500 directories with the error in the first, middle or last one
  (stock, 10 runs each), stock keeps 500, 250 and 166 directories and removes the
  rest; the port keeps the same counts in every run (10 per position, push and
  pull). A list longer than the burst keeps the per-chunk election after it. A
  list that fits pays nothing; a list longer than the burst pays only the
  count-based wait above, which ends as soon as the sender stops.
- **Deletions follow the chunks on the receiving side of a push.** There a
  directory's extraneous names are decided when that directory's chunk retires
  (`Receiver#delete_chunk_directory`, rsync's `delete_in_dir()`), comparing that
  one directory against the chunk that describes it (`Delete.scan_one`).
  `--delete-during` removes them then. `--delete-delay` removes them once the
  transfer's data is in, before the directories are closed
  (`Receiver#apply_held_deletions`), which is where stock removes them. An
  untimed `--delete` is the during-run from protocol 30 (`DeleteMode#settled`).
  The directory's own line is compared before its names are removed and printed
  after them, so a removal does not make its time look changed (issue 245). A
  chunked *pull* below 31 still deletes once the whole tree is known; from 31 it
  removes each directory's names as its chunk is handled, as a push does (issue
  286). The entries reached and the result are the same, only the moment differs
  (see "Deliberate divergences"). Under `-H` a pull's removals are judged by the I/O-error bits
  as the first burst describes them (issue 278).
- **The name stream comes before the first chunk.** `-i` changes nothing about
  *when* a `--files-from` list is read: a push whose list lives on the far end
  reads every forwarded name first, and only then writes the first chunk, so
  where the name stream sits relative to the chunks is "before all of them" —
  chunk 1 is built *from* the names. From there it is the ordinary chunked
  transfer of a list in hand (`plan_chunks`). A pull's names never cross the
  connection at all, so its chunks are the plain ones whatever the list says;
  the writing side's framing window (`Receiver#forward_names`) is closed before
  the first request goes out, so no raw name can land between two chunks. A
  server never announces `CF_INC_RECURSE`, so a stock client that asks for
  chunks is answered with one whole list and its forwarded names are written
  around that one list. Interop covers all of it at 31
  (`spec/interop_files_from_remote_spec.cr`).
- **A list already in hand is split like a walk's.** rsync reads every
  `--files-from` name before it writes anything, so such a push has no walk to
  pause; `Sender#plan_chunks` breaks the resolved list into the same chunks a
  walk would have produced — the transfer root's entries, then one per
  directory, a directory before its children and siblings in entry order. It
  has to: a stock receiver compares each entry's parent with the directory its
  chunk belongs to and aborts the run on anything else (`flist.c`, "invalid
  path from sender").

### Incremental recursion in the server role

The server role speaks the same chunked framing, in both directions: a stock
client that pulls with the letter is answered by a *writing* server, and one
that pushes with it by a *reading* server. Nothing about the framing changes;
what is new is that this side decides the flag, so the decision is written down
here.

- **The server announces the flag when the client's letter asks, and this
  side's own options still allow it.** The `i` letter is the first half
  (`CompatFlags.asks_inc_recurse?`, rsync's own test in
  `set_allow_inc_recurse()`); `Server#announces_inc_recurse?` reads it together
  with the options on this side's own command line, measured with the role this
  side performs (`invocation.sender?`). A *receiving* server cannot carry a list
  that arrives mid-transfer under `--delete-before`, `--delete-after`, `-m` or
  `--delay-updates`; a *sending* server is not narrowed by any of them, so a
  stock client that pulls with one of them still gets the chunks it asked for.
  The session is
  built from that one answer — `Session.new(inc_recurse_requested: …)` — so
  `Session#supported_flags` accepts the flag for exactly the runs that may
  honour it, and `Handshake.server_flags` announces it from the same field. A
  session that was never told it was asked still refuses `CF_INC_RECURSE`, so a
  caller that builds one without the request cannot be handed a chunked stream.
  The two halves must stay on one predicate.
- **A client that asked and was answered without the flag falls back
  cleanly.** rsync's client sends the letter whenever *its* options allow it —
  for a push it is the sender, so `--delete-before`, `--delete-after`, `-m` and
  `--delay-updates` do not narrow it, while for a pull it is the receiver and
  they do — and reads the server's flag word to decide. Answering without the
  flag is a whole list, which is what it does against any server that does not
  chunk, and it is exactly what a narrowed receiving server says to a push that
  asked.
- **The writing half is the same `Sender`.** With the flag announced, a sending
  server walks with `LocalTree::Walk` and writes through `FlistWriter` exactly
  as a client's push does: per-directory chunk frames, per-chunk end-of-list
  markers, `NDX_FLIST_EOF` at the end, one growing sorted index space with its
  inter-chunk gaps, owners inline, hard-link leaders numbered by arrival across
  chunks, the 1000-entry lookahead, and `(chunks - 1) + markers_needed` rounds.
  Only a server sender writes the closing totals (`handle_stats()`), so those
  ride between the last round and the goodbye, and the two file-list times in
  them are real measurements (`Sender#record_list_times`, build floored at
  1 ms as rsync floors it) — a stock client's `--stats` prints a generation
  time from them. A dry run costs the same chunks and the same rounds, because
  the receiving side retires and closes them as usual and only leaves the block
  prologues out (`Sender#takes_no_data?`; see "A dry run changes nothing on
  disk").
- **The reading half is the same `Receiver`.** `FileChunks` accumulates the one
  index space, resolves the inline owners, resolves a follower whose leader
  arrived in an earlier chunk, and refuses a marker naming a directory this side
  never read, a second chunk for one directory, an index that is not a chunk
  marker and the two duplicate-pathname shapes a fold cannot take (see "A
  pathname named twice is folded") — the same refusals a client's pull makes.
  `--delete-during` and `--delete-delay` are the timings that decide per chunk
  (`Receiver#delete_chunk_directory`): the first removes as the chunk retires,
  the second holds its removals to the end of the transfer. An untimed `--delete`
  is the during-run from protocol 30, where the flag is a during-run
  (`DeleteMode#settled`); below 30 it is a before-run, whose chunked push is
  narrowed away and answered with one whole list.
- **`-A` works in both directions.** See the `-A` bullet above: the block a
  chunk carries is the block a single list carries, with its named entries'
  ids named inline.

### Protocol 31 and 33

What 31 changes, in the order a transfer meets it:

- **A time is a signed 64-bit count.** From protocol 30 the modification time
  is `write_varlong(…, 4)` of any `Int64`: `FileEntry#mtime` (and `#atime`) is
  an `Int64`, a file stamped in 1965 or 2110 is an ordinary entry, and the
  reader accepts whatever the peer sends, `Int64::MIN` and `MAX` included. A
  negative time or one past 2^56 uses all eight value bytes, a nine-byte form
  (measured: stock sends 1965 as `f8 00 ad 98 f6 ff ff ff ff`);
  `Wire#write_varlong` writes it for any minimum of three bytes or more and
  refuses a narrower one, whose lead byte could not name it. **Below 30 the
  field is four bytes**, and stock keeps the low 32 bits and reads them back
  as *unsigned* on both ends (measured with stock on both sides: a 1965 file
  lands in 2101, a 2110 file in 1973, `Int64::MAX` as 4294967295 and
  `Int64::MIN` as 0): the writer masks, the reader zero-extends, and the
  entry holds the whole value on the sending side so nothing else narrows.
  **An access time (`-U`) is the same signed 64-bit count at every protocol
  that carries it (28 and up)**, measured: stock round-trips a 1965 and a 2110
  access time at 28, 29 and 31. Users of the stamp read it from `lstat`
  (`FileStat`, `Timestamps.atime`) and never through `File::Info`, whose
  `modification_time` is a `Time` that raises for a year outside 1 to 9999;
  they write it with `utimensat` straight from the seconds and nanoseconds, and
  `Timestamps.same?` widens before it subtracts so no pair of stamps
  overflows. A listing (`Timestamps.render`) and a `%M` log escape go through
  `localtime_r` like stock: `(time out of range)` where the C library cannot
  make a date, and the 19 characters stock's buffer keeps for a year that is
  not four digits. Stock's own comparisons wrap at the extremes (a window
  between `MIN` and `MAX` calls the two the same, `-u` skips nothing); this
  port compares exactly, which is the one deliberate difference. A file system
  that clamps a stamp (ext4) takes the clamp from `utimensat` and nothing
  here notices, as in stock. `FileEntry.new(mtime: 1_700_000_000_u32)` and
  `entry.mtime = a_u32` still work, because the initializer and the setters
  take any integer.
- **A time carries its nanoseconds.** `XMIT_MOD_NSEC` (0x2000) is followed by a
  varint of the sub-second count right after the seconds, and only when that
  count is not zero. `FileEntry#mtime_nsec` holds it; below 31 it is always
  zero, since nothing on the wire fills it. The reader refuses a count past
  `MAX_NSEC` rather than handing it to a clock.
- **A fifo or a socket carries no device number.** Below 31 rsync still spends
  the fields on the historical zero, which is why `sends_device_number?` reads
  the protocol; a real device keeps its two halves.
- **The safe end-of-list marker becomes a rule.** `CF_SAFE_FLIST` is what asks
  for it at 30; from 31 `use_safe_inc_flist` is `flag || protocol >= 31`, so
  both the writer and `Session#safe_flist?` treat it as unconditional.
- **The receiving side closes with one more round.** The generator's deletion
  round writes its report (`NDX_DEL_STATS`, then a varint per kind with the
  regular files first) in front of the marker that ends it, and the sender
  answers that marker like any other. The marker after it is the goodbye, which
  the sender reads and leaves unanswered. `Session#delete_phase?` is that rule
  and `TransferStats#write_delete_stats`/`#read_delete_stats` the message. The
  report goes out under `--delete` and under `--force` alone, counting what
  `--force` removes to make way (issue 254). Measured with stock 3.5.0 at 31,
  pushing and pulling: a `--force` run sends it with zeros when nothing was
  removed, `-n --force` sends it too, and a run with neither option sends
  nothing. At 30 there is no round, so nothing is sent.
- **A symlink gets its own stamp.** `File.utime` follows a link, so the
  receiving side uses `utimensat` with `AT_SYMLINK_NOFOLLOW` instead.

Protocol 33 adds one message, `MSG_BLOCK_STATS` (tag 11): the 64-bit count of
4 KiB blocks the receiver touched, sent beside the byte count (`MSG_STATS`,
tag 10) once the transfer is done. Nothing here acts on either, but the tags
have to be known or a healthy peer's message reads as a protocol error, and
`Session#block_stats?` is the gate. Protocol 32 changes nothing on the wire, so
a 33 client meeting a 32 peer speaks 32 and leaves the message out.

The byte count is a little-endian **64-bit** integer, eight bytes. It was four
(`total_read.to_i32`), which raised `OverflowError` once a connection had read
2 GiB. Stock rsync 3.5.0's `MSG_STATS` carries `stats.total_read` as an
`int64`, measured at protocol 32 as an 8-byte message with tag 10 (it is sent
between the receiver and generator processes of one host there, never over the
network). Stock speaks nothing above 32, so the width at 33 is this port's own
choice, made to match stock's; nothing on the sending side reads the count.
`spec/interop_number_ranges_spec.cr` seeds the receiver's `Wire#total_read`
instead of moving 2 GiB and reads the frame off the sender.

The two roles close a transfer by a count, not by hope: below 29 the sender
answers two markers, 29 adds the delay-updates round, and 31 adds the deletion
round, so `Sender#markers_needed` is the number of markers answered and the
goodbye is the one read after them. One marker too few leaves stock rsync
waiting and one too many loses the goodbye in its statistics frame.

`--delay-updates` is the option that round exists for, and it adds none of its
own: the round is already exchanged at 29 and above on every transfer, and what
the option changes is what the *receiving* side does at the end of the first
phase — the renames — rather than how many markers cross. `--append`,
`--append-verify` and a batch recording cost no round either: they change what
a request carries and where the bytes it answers with start, not how many times
the ends take turns.

### Extended attributes (`-X`)

`-X` is the first feature whose wire format has no openrsync counterpart, so
everything about it comes from stock rsync 3.5.0 measured byte for byte
(`xattrs.c`, `flist.c`): the goldens in `spec/xattrs_spec.cr` are captured
lists, and the block is `src/openrsync_crystal_core/xattrs.cr`.

- **Every entry ends with a block**, after every other field the entry has —
  the digest `--checksum` puts in the list included — and for every kind of
  entry, symlinks too. It is one byte-reduced integer: `0` says a literal set
  follows, and `k > 0` says "reuse cached set #k-1" and ends the entry.
- **A literal set** is a count (bounded at 65536) and then that many items,
  sorted bytewise by name: the name's length including its trailing NUL
  (bounded at 4096, and it must end in one), the value's real length, the name
  with its NUL, and then either the value itself when it is 32 bytes or less or
  the 16-byte seedless MD5 of it when it is longer. Only those 16 bytes are
  read for a long value, whatever length it claims.
- **One cache per file list**, on both sides, in the order the sets appeared —
  a tree whose files share an attribute set pays for it once, and the empty set
  that every attribute-less entry shares is set #0.
- **A hard-link follower carries a block too.** Its entry stops at the
  reference to its group's first entry, and the set follows that reference;
  reading the entry as anything shorter takes the next entry's flags out of the
  middle of the block.
- **Namespaces.** A name without a `user.`-style prefix is refused, and the
  names rsync keeps its own metadata in — `user.rsync.%*`, and the bare
  `rsync.%*` spelling — are dropped under `-X` (read past so the stream stays in
  step) and carried as data under `-XX`, which is what a doubled `-X` means (see
  `--fake-super` below); `user.rsync.foo` is an ordinary attribute. A
  `system.posix_acl_*` name is refused without `-A`: an ACL is
  `-A`'s to carry, and `-X` alone must not import one through the back door. A
  stock peer with `-AX` does copy the ACL into the set as well, so with `-A` the
  name is accepted and then dropped by a non-root receiver (which may write
  only `user.*`); the ACL block is the authoritative copy either way. Nothing
  ever removes a `system.*` name.
- **Where a set is applied.** A transferred file takes it on the temp file's
  descriptor before the rename, so the file never exists in place without it; an
  attribute-only update, a symlink and a directory take it through the path,
  after `guard_parents!`, and the destination names the sender did not send are
  deleted there. A dry run changes nothing. X2's round moves the link and
  attributes-only cases to `Receiver#apply_reported_xattrs`, which runs once the
  answers are in (see below); a directory still goes last.
- **Bounds, all with a spec** (`spec/xattrs_spec.cr`): a set index past the
  cache is refused rather than clamped, a count over 65536, a name length over
  4096, a name that does not end in a NUL or holds one inside it, a value over
  1 MiB, and a set whose values total over 8 MiB. The sender is held to the
  same numbers, so this port never writes a block its own reader would refuse.
- **`-X` adds no capability letter and no compat flag.** `-rtpX` and `-rtp`
  handshake identically against stock rsync 3.5.0; the block is asked for by
  the flag on both command lines and nothing else. `-X` below protocol 30 is
  refused in `ServerArgs.build`.
- **The request round (stage X2) moves the values the list could not carry.**
  Two messages, both spelled with the byte-reduced integer `Wire#write_varint`
  sends and both ended by a single zero byte, so a step of zero is a terminator
  and **a position can never repeat**:
  - the receiver's, written after `ndx + iflags + [basis] + [xname]` and
    **before** the block prologue: one position per value wanted, 1-based in
    the entry's sorted set, each relative to the one before it. rsync's reader
    tolerates a negative step (its writer only ever sends ascending ones), so
    a position may go backwards; rsync's sender also answers from an order of
    its own choosing, so the receiver must locate each position rather than
    assume the order (this port indexes the set, which is stricter and enough);
  - the sender's, in the same message as the answer's own flags, after
    `ndx + iflags + [basis] + [xname]` and **before** the sum-head echo:
    position, length, bytes, repeated, then the zero. A report-only item (no
    `ITEM_TRANSFER`) answers in exactly the same way, which is what makes an
    attributes-only update able to fetch a long value.
- **The flag both sides gate on is `ITEM_REPORT_XATTR` (0x0100)**, plus "not a
  dry run". The receiver sets it in a request whose set differs *and* that has
  at least one value it could only describe by digest; it writes the message
  when it sets the flag and nothing when it does not, which is the pair the
  peer keys on (rsync's generator uses the same condition, `preserve_xattrs &&
  do_xfers && iflags & ITEM_REPORT_XATTR`). The dry-run term takes the form each
  role can see: the receiver asks only when `dry_run.disabled?` — a full dry
  run told the peer `-n` so it asks nothing itself, and a transfer-only one
  leaves the peer believing it may transfer, so a flag fetched for a sink this
  side never writes would be bytes paid for and thrown away — and the sender
  answers unless `dry_run.full?`, which is the only case where its peer was
  told `-n`.
- **What the receiver asks for** is `Xattrs.wanted`: a still-abbreviated value
  of a name this side may write (`Policy#manages?`) whose length or digest the
  sink's own copy does not already answer. A value the sink already answers for
  is not asked for at all — rsync's `XSTATE_ABBREV` case — and a delta over a
  file whose long attributes did not change therefore pays nothing.
- **A value that did not cross is resolved locally.** `Xattrs.apply_fd` takes it
  from the copy the destination already held (the basis, which is still in place
  until the rename) when that copy is the value the digest stands for — rsync's
  `rsync_xal_set()` compares length and checksum against its basis file — and
  counts it as missing otherwise. `Xattrs.apply_path` treats a digest the path
  already satisfies as "already set" (rsync's comment) and counts anything else.
  So a zero-byte answer for a name the list described with forty is legal (a
  value really can be empty) and an unresolved digest is one error, not a
  silently skipped name. The two counts a spec reads are
  `Receiver#xattr_values_received` and `Sender#xattr_values_answered`: a
  transfer that resolved a long value locally leaves both at zero, which is how
  the "no value crossed" specs tell a local resolution from a fetched one.
- **Where the receiving side applies a fetched set.** A transferred file takes
  it on the temp descriptor as before. A file whose data already matched (the
  report-only answer) and a symlink take it in `apply_reported_xattrs`, which
  runs after the round — a link cannot be dressed where it is made any more,
  because its value only arrives later. A directory still takes its set last,
  with the rest of its metadata, and a special file takes none (unchanged from
  X1). `collect_files` waits for both queues, the file answers and the
  report-only ones, or a report that arrives last is read as the round's
  closing marker. The set of files owed a value (`@xattr_deferred`) holds wire
  indexes, so `apply_reported_xattrs` looks an entry up by `entry.wire_index`
  when the list is chunked and by its position when it is one list: a chunked
  list starts at 1 and has a gap between chunks, and comparing a position with
  it applied values to the wrong files or none (#30; the other receiver code
  that numbers entries was checked and takes its index from the request).
- **Bounds and refusals of the round, all with a spec** (`spec/xattrs_spec.cr`
  and `spec/xattr_round_spec.cr`): a position the set does not hold, a value
  nothing abbreviated stands at (asked for or answered), a message that names
  more positions than the set holds (with the terminator, one entry per
  attribute and no more), an answered value past the 1 MiB per-value cap and an
  answered set past the 8 MiB one — the answered lengths count, not the listed
  ones — an answer for an entry this side never reported (the flag is the peer's
  claim), and the 32-bit accumulator guard rsync keeps (`advance`), which the
  position bounds make unreachable from the wire but which stays because the
  accumulator is a peer's number. The sender is held to the same caps, so it
  never writes an answer its own reader would refuse.
- **Divergences from stock rsync, all deliberate.** The port's 1 MiB per value
  and 8 MiB per set are its own caps (rsync allows 128 MiB per answered value
  and has no per-set cap on the answer channel), and it asks only for values it
  would apply (rsync asks for every differing abbreviated value, including ones
  a non-root receiver then drops). An answer rewrites the cached set in place,
  as rsync's `recv_xattr_request()` does, so every entry sharing that set sees
  the resolved value and none asks for it again (issue 152). And the sending
  side has no diagnostic sink, so a value that has gone since the walk is
  answered with a zero length silently where rsync prints "failed to re-read
  xattr".
- **A symlink's own set cannot be exercised here.** Linux refuses every
  extended attribute on a symbolic link to an unprivileged process (`user.*`
  and `trusted.*` alike), so the interop suite covers a directory's long value
  and leaves a link's to the codec specs.
- **Filter matching follows stock rsync, not openrsync's `rmatch.c`.** The C
  disagrees with stock on a leading `**/` (stock lets it match nothing, so
  `**/secret*` hides a top-level `secret.txt`), on a negated rule (it also holds
  back a path too short for the pattern), on `**` inside a name (`f**r` crosses
  separators), on `a/***/` (the directory and what is below it) and on an
  unclosed bracket (it matches nothing, not itself). `RMatch` walks the set of
  pattern positions, so it costs pattern times name however hostile the pattern;
  `Rules#match_action` decides which part of the path the pattern meets.
  `spec/interop_filter_match_spec.cr` compares fixed-seed random rule sets with
  the stock binary on the sending and the deleting side; a difference there is
  a bug in the port unless it is shown to be stock's own quirk.
- **A rule that names both sides (`-rs`, `+sr`) is not an unsided one.**
  `FilterRule.promote` respells a rule that names one side (`-s` is a hide, `-r`
  a protect) and drops the letters; a rule that names both keeps `s` and `r`,
  because stock sends it as `-sr` and `--delete-excluded` treats it differently:
  an unsided exclude or include stops protecting on the receiving side
  (`Rules#match`'s `protections_only`) and is not sent by a sender, while a
  both-sided one still protects there and is still sent (measured against 3.5.0:
  `-a --delete --delete-excluded --filter='-rs *.o'` keeps every `*.o` in the
  sink, `- *.o` takes them). The letters of a `:rs` directive reach the rules its
  file holds (`dir_push_rule`), and a sender hands the receiver a per-directory
  directive (`: .f`, `:r .f`, `:sr .f`) but not a sender-only one (`:s`) or, under
  `--delete-excluded`, one of `:-`/`:+`/`:C`.
- **A directory named like a per-directory rule file is no rules for a sender**
  (#157): stock takes it as a directory holding none of its own, so both
  sending roles skip it in `LocalTree`'s walk. The delete scan below keeps its
  refusal of a rule file that is not a regular file.
- **A per-directory rule file a sending walk cannot read is no rules** (#211).
  Stock reads it as none, silently, and the file itself then fails to send
  (exit 23, the walk goes on; with `:e` or `-FF` the file is excluded and the
  exit is 0). `dir_push(sending: true)` does the same; the delete scan keeps its
  refusal (`UnreadableRuleFile`, a `FilterError`), so the directory stays whole.
- **A rule file named on the command line that cannot be read is a `RuleFileError`** (#212):
  `--exclude-from`, `--include-from`, `--filter='. FILE'` and `merge FILE` raise it with
  stock's words, `failed to open exclude file F: Permission denied (13)` (`include` for
  `--include-from`). Stock exits 11 (`RERR_FILEIO`, `Server::EXIT_FILEIO`), and the CLI, not
  the core, maps the error to that status. A directory there is no rules (stock exits 0),
  and an optional `~/.cvsignore` that cannot be opened is no rules, as in stock.
- **The delete scan reads the sink's per-directory rule files** (`Delete.scan`,
  `scan_one`; #49). Each directory's files are pushed and popped around its
  scan like the sending walk does (`n` stops inheritance, the pop is in an
  `ensure`), the per-chunk cleanup first pushes the parents' files from the
  list's top directory down, and a `--delete-after` run scans again at the end
  (`Rules#fresh`) and removes only what both scans agree on, plus the copies
  the run made (issue 210; stock reads the copy the transfer left; before,
  during and delay read the copy the sink had).
  The other timings judge by the files the sink held *before the run touched
  them*: `Rules#snapshot!` keeps each rule file as the first look found it
  (text, absence, or "unusable"; 64 MiB in all, past which a file is unusable),
  keyed by the path it was named at, and a chunked run looks at a directory's
  files as its chunk arrives (`Delete.capture`, before anything in it is
  written). So a file the run replaces (rename, `--inplace`, a link or special
  in its place), removes or backs up still counts as it was, and one delivered
  where there was none protects nothing, as in stock. A file that cannot be
  used (unreadable, malformed, over 8 MiB, not a regular file, escaping the
  directory) keeps its directory whole and counts one error naming the
  directory, never the contents; `Rules#dir_push` undoes itself when it raises.
  Known: stock's `--delete-delay` removes a directory the list does not name
  without the files of the directories above it, and `--delete-after` takes
  the replaced file's new rules, where this port keeps what the old and new
  files protect.
- **A directive keeps its letters over the wire, and `-`/`+` mean patterns
  only** (#50): `Rules#read` parses a received dir-merge frame as a rule of its
  own, and the file a `-` or `+` directive reads is read without prefixes
  (`- *.o` there is the pattern "- *.o"; `--exclude-from` still reads it).
- **What a receiving side writes is stock's list** (#52, measured at 29, 30,
  31): receiver-only rules (`P`, `R`, `-r`, `+r`, `:r`), clears and what they
  cleared, and the rules `-C` stands for are not sent; `-s`/`H` go as `-s`,
  `S` as `+s`, an unsided rule too under `--delete-excluded`; `p` needs 30.
  At 27 a receiving side sends the plain rule for what only letters made
  sided (`-s`, `H`, `-rs`, `-p`), and a sender sends it for `-rs`, `-r`, `P`,
  `+r`, `R`, refused under `--delete-excluded` even when no list is asked for;
  `-p` and a per-directory rule that travels (`: .f`, and `:- .f` without
  `--delete-excluded`) are refused (#54; measured pushing at 27).
  A plain merge (`. FILE`) is never written: this side read the file in place
  when it parsed the list, and the peer gets only its rules, as stock's client
  sends them. A merge sent on was read from the peer's disk (measured pulling at
  29 and 30 with the file only on the client). Below 29 a `-C` rule is left off
  the list, since no pre-29 spelling carries its letter, and the names it
  expanded go as plain excludes (#198, measured pulling and pushing at 27 and 28).
  The one exception is a push below 30 whose `--filter=-C` came *before*
  `--protocol` on the command line: stock's client refuses it, with or without a
  delete, and runs it when the protocol comes first (measured at 27 to 29, locally
  and over ssh; a pull and `--cvs-exclude` are not refused). The rule text does not
  carry that order, so the command-line parser sets `Rules#cvs_before_protocol`
  and `Sender#send_rules` refuses.
- **`-C` in a sending server and the perishable list** (#51, #53): for
  `--cvs-exclude` a stock pulling client writes no `-C` rule (it sends the `C`
  letter), so `Sender` expands them for itself (after the list it read, at
  every protocol, the `:C` directive included). For `--filter=-C` the stock
  client sends the rule `-C ` (no letter, and no per-directory half: measured
  at 29, 30 and 31), which `Rules#read` expands where it arrives, with the
  built-in names alone (#200).
  The built-in list is stock's (`.nse_depinfo`, `.git/ .hg/ .bzr/`) and is
  perishable from protocol 30 only, so it does not protect a name inside a
  directory being deleted.
- **An `x` rule filters attribute names, not paths.** Stock rsync's `x`
  modifier (`--filter='-x system.*'`) turns a rule into one about the names
  `-X` carries, and `xattrs.c` asks that one question at every site it has:
  what a set lists (`rsync_xal_get`), what a peer's set keeps
  (`receive_xattr`), what a copy carries (`copy_xattrs`) and what a sink may
  lose (`rsync_xal_set`'s removal loop). `Rules#xattr_excluded?` is the
  question, `Rules#match` is the other one, and neither answers for the other's
  subject — a rule carrying `x` decides nothing about a path and a rule without
  it decides nothing about an attribute, which is the reference's own test in
  `rule_matches`. The patterns are the path grammar (`user.test*` is a
  wildcard, `!` negates, a trailing `/` is a rule about directories and so
  matches no name), the side letters work as they do for paths (`-xr *` is a
  protect rule: it hides every name from the receiving side, which is both
  halves of the receiving answer — nothing is applied and nothing is removed —
  and hides nothing from a sender), and the sending side filters as the set is
  collected, before the entry's block is built and its set index is computed,
  so both ends number the same sets.
- **One rule switches the built-in default off, for the whole process.** With
  no `x` rule the default is rsync's: a super-user may handle every namespace
  except `system.*`, an ordinary user only `user.*`, and no `system.*` name
  travels or is removed — that is `Xattrs::Policy` and was the whole story
  before this rule existed. `Rules#saw_xattr_filter?` is the reference's
  `saw_xattr_filter`, set where a rule is *parsed*: a merge directive's `x`
  counts, a one-sided rule that decides nothing here counts, and a rule a later
  clear rule retires counts, because the flag is a fact about the transfer. It
  lives on `RulesState`, so a dir-merge file raises it for the whole transfer.
  `Policy#owns_namespace?` is the switch and `Policy#filtered?` the per-name
  answer layered over it; the privilege test stays whatever the rules say,
  because "an unprivileged process may only write `user.*`" is the kernel's
  answer rather than a filter. `Xattrs.collect` asks the same switch for the
  listing half, where the default is "no `system.*` name ever travels".
- **The `x` modifier travels in the rule, and needs a protocol-29 peer.** It is
  one letter of the rule's prefix, so it crosses with the rest of the rule
  (`Rules#write`): measured at 3.5.0, a pull sends `-!x user.*` and a push with
  `--delete` sends `-xr *`, both framed from protocol 30. Below 29 there is no
  room for a modifier at all and the transfer fails as it does for any other
  modern rule ("filter rules are too modern"); `-X` itself already needs 30.
  A one-sided rule travels as the letter it was promoted to — `-xr *` is sent
  as `Px *` — which is openrsync's `rule_modified` and is a spelling the
  reference reads as the same rule (measured: `--filter='Px *'` in stock rsync
  hides every name on the receiving side and nothing on the sending one).
- **A merge directive may carry `x`, and its file's rules do not inherit it.**
  `.x- <file>` sets the flag (so the built-in default is off) while the rules
  the file holds stay path rules: the reference inherits a directive's
  modifiers into those rules through `FILTRULES_FROM_CONTAINER`, which does not
  list `FILTRULE_XATTR`. Measured, and `Rules#load_merge` strips it for the same
  reason. A per-directory file that writes its own `-x` rule is the other way
  round: that rule is an xattr rule, and it raises the flag for the transfer.
- **An x rule's refusals, each with a spec** (`spec/xattr_filter_spec.cr`): a
  rule with no pattern ("an xattr rule needs a pattern"), and a control byte
  in the pattern, reported by its number rather than replayed with the line.
  The last one is this port's own — stock rsync accepts such a pattern —
  and it is made only where `x` is. A merge-only modifier on an x rule is the
  general modifier refusal below (#218), with stock's words.
  Everything the reference refuses here, this port refuses the same way.
- **A modifier stock refuses on a rule is refused on every rule** (#218,
  `Rules#refuse_modifiers`, `FilterRule.refused_modifiers`; specs in
  `spec/rules_spec.cr` and `spec/interop_filter_match_spec.cr`). Measured with
  stock rsync 3.5.0 on each type: an exclude or include refuses `n`, `w`, `e`,
  `-`, `+`; a hide, show, protect or risk also refuses `C`, `s`, `r`; a merge
  or dir-merge refuses `!`; a clear refuses any modifier ("'!' rule has
  trailing characters"). The words are stock's: a command-line rule gives
  "invalid modifier 'X' at position N in filter rule: RULE", a rule read from
  a file gives "invalid modifier in filter rule: <rule from FILE line N>", and
  a word of a word-split file "<rule from FILE>". `add_file` passes the origin
  (`RuleOrigin`), counting every entry as a line. The CVS word lists and the
  `-`/`+` merges read patterns, so they are not checked.
- **Divergences from stock rsync, all deliberate.** A caller's rules can narrow
  what is removed and never widen it, so no rule makes a `system.*` name the
  sink's to lose (rsync's switch-off would let a *root* receiver remove one).
  A stock sender that has an `x` rule lists its `system.*` names, and this port
  reads such a name and then leaves it to `Policy`: a non-root side may not
  write it, so it is dropped, where the reference renames its copy into
  `user.rsync.%system.posix_acl_access` (the `--fake-super` namespace, which
  this port does not implement). The same name is still *refused* when no `x`
  rule is in play, because `-X` alone must not import an ACL through the back
  door. A non-root receiver under an `x` rule therefore keeps its own
  `system.*` names and stores none of the sender's, and a push with a rule from
  this side's sender leaves that to the peer, exactly as the reference does.

### Access control lists (`-A`)

`-A` also has no openrsync counterpart, so its format comes from stock rsync
3.5.0 the same way `-X`'s did: the golden in `spec/acls_spec.cr` is a captured
`-rtpA` list (and a second `-rtpAX` one, which is what pins the order of the
two blocks), and the codec is `src/openrsync_crystal_core/acls.cr`. Both
directions are carried: the file-list block and the receiving side were stage
A1, the sending walk and the report were stage A2, and nothing of either is
left.

- **Two blobs per entry, the access ACL first.** After every other field of an
  entry, and *before* the attribute block, come the access ACL and then — for a
  directory only — its default ACL. A symlink carries neither: a link has no
  permissions of its own. Each blob is one byte-reduced integer: `0` says a
  literal ACL follows, `k > 0` says "reuse cached ACL #k-1" and ends the blob.
  **Access and default ACLs have separate caches**, one of each per file list on
  both sides, so an index means a different ACL in each.
- **A literal ACL** is a flag byte (`1` owner, `2` owning group, `4` mask,
  `8` other, `0x10` a name list), then one permission varint for each object bit
  set in that order (0..7 each), then — with `0x10` — a count (bounded at 65536)
  and that many `(id, (perm & 7) << 2 | xflags)` pairs, where `xflags` bit 0 says
  a name follows the entry and bit 1 says it is a user rather than a group. The
  inline name is the incremental-recursion form: a chunked list has no id list
  beside it, so the id is named the way an owner's is — a byte of length and
  then the name — and `Acls#read_names` resolves it through
  `Idents.resolve_name`, keeping the sender's number for a name this host does
  not know. A name is never longer than 255 bytes, since its length is one byte.
- **What travels is what the mode cannot say**, which is `Acls.strip`, the port
  of `rsync_acl_strip_perms()`, and the exact rules are: the owner and other
  entries always go (they *are* the mode's user and other bits); the owning
  group goes when it equals the mode's group bits; and the mask goes when it
  equals those bits **and** named entries exist, because that is when the mode's
  group bits hold the mask. A mask with no named entries therefore travels even
  when the numbers agree — those bits are then the owning group's own
  permissions. That is why a file with no ACL is a literal ACL with no flag
  bits (`00 00`), and why the encoder and the cache need no further reduction:
  the cache compares what travels, so two names whose ACLs differ on disk but
  strip alike are one cache entry. A *default* ACL is not stripped (there is no
  mode for it), so it is the one blob that carries all four object entries.
  Every rule above was measured against stock rsync 3.5.0's own list for the
  same tree (`spec/acls_spec.cr`), and the push interop test is what fails when
  one drifts.
- **The kernel side is the raw attribute, not libacl.** The blob is a four-byte
  little-endian version (2) and then eight-byte entries `{u16 tag, u16 perm,
  u32 id}` in the order `USER_OBJ`, `USER*`, `GROUP_OBJ`, `GROUP*`, `MASK`,
  `OTHER`, with `0xffffffff` where an id does not apply. This host has no
  `libacl` development symlink either, so a second dlopen path would be worse
  than writing eight bytes.
- **A nil object entry is filled in from the mode**, which is exactly why an
  empty access ACL becomes the three-entry mode-derived ACL the kernel does not
  store — and that is how a stale ACL is cleared. With named entries and no
  mask the mask is derived: the mode's group bits for an access ACL, and the
  union of the named entries and the owning group for a default ACL. An empty
  *default* ACL removes `system.posix_acl_default` instead.
- **Ordering, which is where this goes wrong.** A transferred file takes its
  access ACL on the temp file's own descriptor before the rename, next to its
  attribute set. The **chmod is the last metadata step** — applying an access
  ACL rewrites the mode's group bits with the ACL's mask, so a chmod before it
  would be undone by it. A directory's *default* ACL goes in
  `prepare_directories`, before a single child is created, because that is what
  children inherit; the directory's own attributes (its access ACL included)
  still land late with its mode and stamp. The transfer root completes its own
  ACL from the sink's mode when `-p` is off, since its mode then stays the
  caller's.
- **`-A` is inert under both dry-run forms**, like every other metadata step.
- **Bounds, all with a spec** (`spec/acls_spec.cr`): an ACL index past the cache
  is refused rather than clamped, a name count over 65536, an object permission
  over 7, a flag byte with a bit above `0x1f`, and a resulting kernel entry
  count over 4096 (checked before `setxattr`, so the kernel's `EINVAL` stays a
  backstop). An inline name is bounded by its own length byte, and one carrying
  a NUL is refused rather than handed to the system's user and group tables. The
  encoder is held to the same numbers.
- **The id lists travel with `-A` whatever `-o`/`-g` say**, because an ACL
  names users and groups by number: `sends_idents?` is now
  `preserve_uids || preserve_acls` and `preserve_gids || preserve_acls`. The
  names are registered on the side that builds the list (`Idents.collect`) and
  remapped on the side that reads it (`Idents.assign`, the reference's
  `match_acl_ids()`), for the entries of a received ACL as well as for owners.
- **`-A` adds no capability letter and no compat flag**, needs protocol 30
  (refused below it in `ServerArgs.build`, the same gate as `-X`), and is
  accepted by `ServerArgv` in both spellings (`-A`, `--acls`) so a stock
  client's `-A` works against this side's server role.
- **A `--fake-super` receiver stores the ACL instead of applying it.** The two
  names are `user.rsync.%aacl` for the access ACL and `user.rsync.%dacl` for a
  directory's default one, and a fake-super *sender* reads those back as the
  entry's ACL instead of asking the kernel — which is the whole reason the
  encoding exists, since a file a fake-super sink holds has no ACL of its own.
  The blob is rsync's own `rsync_acl`: four little-endian 32-bit words for the
  owner, owning group, mask and other entries, each a permission (0..7) or
  `0x80` for one that is absent (`Acls::NO_ENTRY`), then one `(id, access)`
  pair per named entry, also little-endian, where the access is the permission
  bits with bit 31 set for a user. There is no count — the value's length is
  the count — which is why a length that is not `16 + 8n` is refused.
  `Acls.stored_bytes`/`#parse_stored` are the codec, and the golden table in
  `spec/fake_super_acl_spec.cr` is stock rsync 3.5.0's own bytes.
- **The stored blob is not the stripped one.** What crosses the wire is
  stripped, and the receiving side then puts the mask *back*: the mode's group
  bits for an access ACL, the union of what the named entries and the owning
  group grant for a default one. That is rsync's `recv_rsync_acl()` at
  file-list read time, and it is why an entry with named entries always stores
  a mask even though the wire carried none. The completion is from the
  *entry's* mode and never the sink's, the transfer root included, because the
  stored blob is what a later fake-super sender reads back beside the stored
  stat.
- **The two kinds are cleaned differently, and both were measured.** An entry
  with nothing to keep stores nothing, so a sink that already held an access
  ACL and is sent one the mode explains is given the all-`NO_ENTRY` blob (four
  `0x80` words) rather than having the attribute removed; an *empty default*
  ACL instead *removes* `%dacl`, because that is how rsync says "this directory
  has no default ACL". A second run of the same transfer rewrites neither:
  `Acls.stored_same?` is rsync's `rsync_acl_equal_enough()` for an access ACL
  (owner and other are the mode's, the mask must be there in both or neither,
  the owning group only matters under a mask) and `rsync_acl_equal()` for a
  default one, which has no mode to be completed from and is compared whole.
- **Bounds, all with a spec** (`spec/fake_super_acl_spec.cr`): a length that is
  not `16 + 8n`, a value past `Acls::MAX_STORED` (which is
  `16 + 8 × MAX_NAMES`, so the length is the name count's bound as well), an
  object word that is neither a permission nor `NO_ENTRY`, a named entry with a
  bit other than its permissions and its user bit, and a named entry with no id.
  A malformed stored value stops the run the way a malformed `rsync.%stat`
  does; the encoder is held to the same numbers.
- **`-X` carries none of these names as data, `-XX` carries all of them.**
  `rsync.%` is one rule and the new names sit behind it with `%stat`:
  `user.rsync.%aacl`, `%dacl` and `%stat` are dropped under a plain `-X` and
  copied byte for byte under a doubled one, and `Xattrs::Policy#removable?`
  keeps the attribute pass from taking away what the ACL pass just wrote.
- **The sending side reads each name's ACL in the walk** (`Sender#fill_acls`,
  beside `fill_xattrs`, `fill_identities` and `fill_digests`), with
  `Acls.fetch_path` — or `Acls.read_stored` under `--fake-super`, see above —
  and then the strip, and fills
  `FileEntry#access_acl`/`#default_acl`. `ENODATA`, `ENOTSUP`/`EOPNOTSUPP` and
  `EPERM` are all "no ACL here", never an error: a file system without ACLs, a
  name without one and one this side may not look at are the same absence, and
  the entry still has to travel with the ACL its mode describes. A symlink
  carries neither, and a directory without a default ACL carries the empty one,
  which is what tells the peer to remove the sink's.
- **`-A` implies `-p`** (rsync's `options.c:1967-1971`): `Options#preserve_perms?`
  is `preserve_perms || acls`, `ServerArgs` puts `-p` on the peer's command line
  from it, and the receiver's chmod and the `-i` perms slot read the same
  method. A receiving peer that kept its own mode would end up with an ACL whose
  mask no longer matches the mode's group bits.
- **The `-i` report gains its `a` and `x` slots**, which are the receiver's to
  fill like every other slot (`Itemized#acl`/`#xattr`): the sink's own
  `system.posix_acl_access`/`_default` bytes are compared against the blob this
  run would write, and the sink's attribute names against the set the sender
  sent (only names this side may write or remove, which is `Xattrs::Policy`'s
  rule). The ACLs are compared as blobs rather than entry by entry because what
  the sender listed is stripped: compared the other way, every file that merely
  repeats its mode would report an ACL change. This is what makes an
  attributes-only update print `.f.......a.` or `.f........x` instead of
  nothing.

### The id maps (`--usermap`, `--groupmap`)

`IdMap` is the port of rsync's `parse_name_map()` and `recv_add_id()`
(`uidlist.c`), and it is the largest of the metadata options because it changes
what the *receiving* side applies: an entry's owner is rewritten before it is
used, so what lands is not what the sender described. Every rule below was
measured against stock rsync 3.5.0, the owner half through `--super` (a mapping
to an id the process cannot set fails the chown, one to its own id does not) and
the group half through a group a non-root process *can* set.

- **The grammar is four shapes of `FROM`, and the first match wins.** A numeric
  id (`1000:root`), an inclusive range (`0-99:nobody`), a name compared exactly
  (`wayne:admin`), or a name pattern matched with the filter rules' own
  wildcards (`*:normal`). A `FROM` value that opens with a digit is a number or
  a range and nothing else, so `10x:root` is refused rather than read as a name.
  A `TO` value is an id or a name resolved on *this* host.
- **A wildcard only ever matches a name.** An id the sender could not name has
  the empty name, which is why `*` and an empty `FROM` (`:nobody`) match it and
  nothing else does — the manual says so and the measurement agrees.
  `RMatch` is the filter rules' matcher and lets `*` match nothing, so the empty
  name needs no special case there; a pattern with a `?` or a bracket still
  needs a byte and matches nothing.
- **Resolution order: the map, then the name, then the number.** rsync's
  `recv_add_id()`: a matching rule wins outright; otherwise a name this host
  knows replaces the sender's number; otherwise the number stays. An id zero and
  a nameless id have nothing to look up, so they keep their number unless a rule
  names them — and id zero is *assumed to be called "root"*, which is what makes
  `--usermap=*:nobody` reach root's files (`parse_name_map()`'s last step, spelled
  `Idents::ROOT_NAME` here).
- **Two paths reach it, and each applies it once.** A chunked list carries the
  sender's names inline, so `FileList.read_one_owner` resolves the owner as it
  reads it (`Options#inline_ids`); a single list carries no names inline and is
  resolved afterwards from its id lists (`FileList#assign_idents` →
  `Idents.assign`). Applying it in both places would map a rule's own output a
  second time.
- **It works under `--numeric-ids` too.** No names travel then, so every id is
  nameless and only a numeric rule or `*` can match — which is exactly why
  `assign_idents` is no longer skipped in that mode when a map is in play.
- **`--usermap` implies `-o` and `--groupmap` implies `-g`**, on the command
  line and in what this side applies: `Options#preserve_uids?`/`#preserve_gids?`
  are the one place, and every reader of the ids asks them (the chown, the id
  lists, the `-i` owner and group slots).
- **Both travel to a *receiving* peer only**, with the value attached
  (`--usermap=0-99:nobody,wayne:admin,*:normal`), because that is the side that
  applies them; a pull keeps them here and writes nothing. A value this side
  cannot act on is refused where the command line is read
  (`Options#validate_id_maps!`), which is both parsers.
- **Refused by name, each with its reason**: a pair with no colon, a pair with
  nothing after it, a numeric `FROM` that is not a number or a range, a number
  that does not fit 32 bits, and a `TO` value this host does not know. The last
  one is a divergence: the reference prints "Unknown --usermap name on receiver"
  and silently drops that pair, which is a transfer that differs from the one
  that was asked for. `--chown` is refused too, with the two options it stands
  for, because that is exactly what rsync's own parser turns it into.

### `--super`

`--super` tells the receiving side that it is (or may act as) the super-user, so
it *attempts* the work a super-user does instead of quietly leaving the sink's
own values. rsync keeps it in the same integer as `am_root` — 1 for a process
that really is root, 2 for `--super`, -1 for `--fake-super` — which is why the
rules below are all `am_root` tests upstream.

- **It travels to a *receiving* peer only**, and only from a client that asked
  for it: `server_options()` writes it for `am_root > 1 && am_sender`. Measured,
  a push from a *non-root* client that asked for it still writes the word, and a
  plain root run writes nothing, so `Options#super_user` is the whole of the
  condition. `--no-super` is read as clearing it.
- **What it turns on** is `Options#super_work?` = `super_user || getuid.zero?`,
  and it decides two things: whether an *owner* is set at all (`-o`'s chown;
  `Receiver#apply_owner`), and whether a device node is attempted
  (`Receiver#skipped_special?`). Without it a non-root receiver sets no owner at
  all, which is rsync's `change_uid = am_root && uid_ndx && …`.
- **A gid is a different question**, and not `--super`'s alone: the reference
  gives a file to a group this process is already a member of, and *skips* one it
  is not (`uidlist.c`'s `FLAG_SKIP_GROUP`), so a plain non-root receiver never
  reports a `chgrp` failure the reference does not. `Permissions.in_group?` is
  that test, and it is why the group map is measurable without any privilege.
- **A chown that was attempted and refused fails the file and the run.**
  Measured with `--super` and `--usermap=*:root` as a non-root user: the file
  keeps the temporary mode `0600` and the stamp it was created with, and the
  status is 23. `apply_owner` returns false and the rest of the file's metadata
  (`apply_metadata`) stops there, which is rsync's `goto cleanup` after a failed
  `lchown`. A removal of the old behaviour: this port used to swallow `EPERM`
  and go on to set the mode and the times. The line is stock's, `chown "PATH"
  failed: Operation not permitted (1)` with PATH in full, once per name, and
  `chgrp` when the uid is not being changed (issue 231). PATH is the name the
  chown was really tried on (issue 244, measured with `--super` at protocols 27,
  29, 30 and 31, with and without incremental recursion, and with
  `--inplace`, `--delay-updates`, `--partial-dir`, `--backup`, `--copy-dest`,
  `--link-dest`, `-n`, and with symlinks and fifos under `-D`). A received file
  is chowned as its temporary file, before the rename, so the line names
  `NAME.openrsync.HEX` in the destination (or in `--temp-dir`, `--partial-dir`,
  or the holding name under `--delay-updates`), and `apply_metadata` takes that
  answer (`@owner_settled`). Stock names its temporary file too, with its own
  format (`.NAME.XXXXXX`), which this port does not copy. A file written in
  place (`--inplace`), one that was up to date and only changed owner, a link, a
  special, a directory and the transfer root (`PATH/.`) keep their own name.
  The lines are said in stock's order, and the port holds them until the
  transfer has finished (`Receiver#flush_owner_lines`, at most `MAX_OWNER_LINES`
  at a time), because the port reaches its directories and files in another
  order, and with incremental recursion in segments. The order is the generator's
  lines first, each group in the walk of the list: the transfer root first, a
  directory's files before its subdirectories, and a directory sorted as its
  name with a `/` after it, so `sib-x` comes before `sib` (`owner_line_key`).
  From protocol 29 the walk is depth first; at 27 it is the whole name, so
  `sib/sub3/z` comes before `sib/x`. Then the receiver's lines, in the same
  walk. Stock's order holds for a small run; a larger one interleaves its
  receiver lines with the generator's, and a receiver line can come early in a
  run whatever the size (measured, and it changes between runs under load). The
  transfer root's owner is asked for when the generator begins its list, as
  stock does (`settle_root_owner`), and the closing pass uses that answer. A
  directory this run makes keeps the mode stock gives it although its owner was
  refused (issue 237, `Receiver#apply_made_mode`): stock makes it with the
  sender's mode before the chown (`mkdirat`, then
  `fchownat`), and a refused owner does not take it back. The port sets that
  mode when it makes the directory (`settle_made_owner`, issue 242), so the
  contents are made under it: a read-only directory holds no new child, where
  stock's `mkstemp` or `mkdir` fails and everything below is skipped. That mode
  is `mkdir`'s, so the umask applies under `-p` too (measured under umask 022:
  777 lands as 755), and a directory with owner write but no owner execute
  keeps its mode (600), with no `u+x` added as `apply_mode` does for an
  accepted owner. The exception is `-t` under incremental recursion without
  `-O`, at protocols 30 and 31: the directory is made `mode & 0700` and the
  rest is set by a later `fchmod` that the refused owner skips, so `--chmod`
  does not reach it. `--backup` without `--backup-dir` counts as `-O` here
  (issue 249, measured at 30 and 31, push and pull: `--backup` and
  `--backup --suffix=.x` give 775 as stock does, `--backup-dir` gives 700);
  `omit_dir_times?` is the one test for it. With `--no-inc-recursive`, with `-O`, below protocol 30 or
  without `-t` the sent mode (`--chmod` included) stands (measured, 120 cases).
  A directory that already held its name keeps its own mode (issue 110). A
  refused owner does not stop a directory's time: under `-t` stock stamps the
  transfer root, the directories the run makes and an existing one with the
  sender's time (issue 241), but not a file's or a symlink's, which keep the
  time the run gave them.
- **Under `--super` a directory is worked in as stock works in it (issue 252).**
  Stock never adds the owner's write or search bit to a directory under
  `--super` (`directory_final_mode` adds none here, `super_directory?`). It gives
  a directory its final attributes first, the owner and under `-p` the sender's
  mode, and then works in whatever mode it has. The port does the same: an
  existing directory is handed to `settle_super_directory` when it is reached
  (no `chmod` to `rwx` as for an ordinary owner), and a new one takes its sent
  mode when its owner is accepted (`settle_made_owner`) as well as when it is
  refused. Measured with stock 3.5.0 as a non-root user at protocols 27 to 31: a push
  to the port server (`-rlpt`, `-rlt`, `-rlt -O`, `-rlptog`, `-n`, `--delete`
  at every timing, `--delay-updates`, `--inplace`, `--backup` with a suffix or a
  backup dir, incremental and single lists, new and existing sinks, a nested
  directory, the transfer root) and a push with `--chmod=D700` to the port
  server. A pull's receiver is the library one, which the specs drive, because
  `port-cli` takes neither `--super` nor `--chmod`: a pull through it is only
  measured without them. The rule that
  came out: a directory the run works in with owner write and search is filled,
  and any other is left empty with exit 23, each thing that cannot be made in it
  being one error. `600`, `300` and `200` keep the sent mode, `500` too. Without
  `--super`, and with `--fake-super`, nothing here applies. A process that really
  is root keeps the old path (`super_directory?` is false for it).
- **`--super` and `--fake-super` together are refused by name.** They are one
  value upstream, so a command line carrying both means whichever came last
  (measured: `--super --fake-super` lands a stored mode, `--fake-super --super`
  lands the real one) — and this side keeps no order to read that from. A
  refusal says so instead of picking one.

### Deleting safely (`--delete`, `--max-delete`; issues 25 and 26)

Everything here was measured against stock rsync 3.5.0 at 27, 29, 30 and 31, as
a local run, a pull and a push.

- **An unreadable source directory is an I/O error, not an empty directory.**
  The walks (`LocalTree::Problems`, used by `scan`, `from_list` and the chunked
  `Walk`) record a directory they cannot read, and an entry below one they
  cannot examine, in `failures` as well as `errors`. The sender sends
  `IOERR_GENERAL` from `failures` only (the integer after the list below 30, the
  end-of-list marker with `f`, and the closing word of every chunk) and counts
  the error toward exit 23. An entry that went between listing and describing
  is `IOERR_VANISHED` (exit 24, deletions go on). A missing source *argument* is
  an error but is **not** flagged: stock still deletes then and exits 23.
- **The receiving side does not delete after the general bit**, in every
  timing, a single list or chunks, unless `--ignore-errors`
  (`Receiver#apply_deletions`). The bit comes from the list's closing word, a
  chunk's, or a `MSG_IO_ERROR` (4-byte little-endian mask; `Wire#peer_io_error`,
  anything of another length is stashed like any other message). Stock decides
  once per timing: before, during and delay look when they scan, and only
  `--delete-after` looks again at the end, so a file the sender could not open
  keeps `--delete-after` from deleting at 30 and 31 and not the other timings.
  Our sender follows `MSG_NO_SEND` with `MSG_IO_ERROR` (1 for a file it could
  not read, 2 for one that was gone, as stock does). Stock's own message is
  queued behind other output and can arrive after the phase markers, so a
  `--delete-after` receiver that has a skipped file (or a redo) and no *general*
  bit yet (a vanished bit may belong to another file) does not decide at the second marker: it finishes the transfer (the goodbye
  is the last thing a sender writes, and the bit has always been in by then,
  measured) and decides then. Vanished only (bit 2, no bit 1) deletes and is
  exit 24, as stock; the general bit, or no bit at all, holds the deletions
  back. The cost is that the delete count in the closing statistics reads 0 in
  those runs, since the removals run after they are written.
- **Chunked during-runs are racy in stock, and here.** A directory handled
  before the chunk that carries the error arrives is cleaned in both (stock
  deleted `topold` locally and kept it over ssh). Nothing at or after the
  unreadable directory is deleted. A chunked pull below 31 keeps the whole-list
  scan: it deletes nothing once the bit is known. From 31 it judges each
  directory by its own chunk, as a push does (issue 286; the bullet after the
  next one).
  The skip line (`IO error encountered -- skipping file deletion`) of a client
  goes to `Receiver#info_output`, stock's stdout, whatever `-i` says, so the CLI
  must set `info_output` to its stdout (issue 288). A server still sends it as
  an info message. The port's pull also looks at the destination while its
  removals are held back, so an unreadable destination directory gets a
  `[generator] opendir` line stock never prints (not fixed; the same
  destination scan as the one for the removals).
- **`Options#max_delete` is `Int64?`.** nil is no cap, 0 and any negative number
  delete nothing, a positive number is the cap for the whole run (a per-chunk
  run is handed what is left). A peer's `--max-delete=-1` reads as 0; ours spells
  0 as `-1` on a peer's command line, as stock does for 0, -1 and -3.
  `Delete::Counts#skipped` counts what the cap kept, by stock's rule (issue 248,
  measured on stock 3.5.0 over many trees and every timing): a name the cap
  keeps is one skip, and a name already gone is not counted; a directory with
  nothing left when its turn comes is one skip; a directory still holding a
  name at its turn is named "cannot delete non-empty directory" and is one skip,
  except a top directory (one directly inside a listed directory, or a child of
  the chunk's directory), which is named but not counted. A directory a protect
  rule keeps (a `keeps` candidate, issue 270) is named the same way and never
  counted: twice for a non-top one inside another directory the run empties when
  the cap has room at its turn, else once (measured against stock 3.5.0). Each name counts once
  across the make-way and before-run passes (`Receiver`'s `@counted_skips`), a
  dry run counts what a real run does, and 0 and negative caps count as 0. The
  caller's exit-25 state is `Receiver#deletions_skipped` and
  `#delete_limit_reached?`, and the server settles 23 over 24 over 25 (measured:
  an error and the cap exit 23, vanished and the cap exit 24; at 27 stock lets
  25 win in a local run). The "Deletions stopped due to --max-delete limit (N
  skipped)" line goes through `Receiver#announce_delete_limit`: a server sends
  it once, as an error message from protocol 29 and as an info message below, so
  a stock client shows it on stderr or on stdout as it does with a stock server.
  It is sent before the final NDX_DONE because a stock client drops anything
  after it. A pulling client writes it to
  `diagnostics`, as its other notices. The CLI does not set `diagnostics`, so the
  CLI does not print it (not changed).
  Every removal stock counts against the cap counts here too, with one budget
  for the run (`@deleted_total`, through `Receiver#perform_deletions`): the
  scans of every timing and chunk, a make-way's contents
  (`clear_replaced_directory`), and the `--delete-missing-args` removals
  (`Receiver#delete_missing`, issue 253), which include a missing directory's
  contents (`Delete.scan_replaced`) and the directory itself, last and as a top
  directory. Measured at 27, 29, 30 and 31, push and pull, with `-R` and
  without, one list and incremental, with `--force`, every timing, `-n`, and
  caps 0, 1, 2, 3 and none, over a file, an empty and a full directory, a
  symlink, a nested name and a name the sink does not hold: the exit, the names
  left, the skip count, the `*deleting` lines and the `--stats` deletions match
  stock, except for the order differences below. A missing argument's removal
  is in `--stats` only under `--force` or a delete timing (stock's count reads 0
  otherwise, in a push and a pull; its removal still counts against the cap and
  is printed). A make-way of a regular file, and a type change, add nothing to
  the count (measured: stock keeps them out of the cap); the directory a make-way
  empties is not counted either.
  A scan does not take a missing argument's name for an extraneous one
  (`Delete.described?` keeps it, as stock's list does): the name is removed
  once, by `delete_missing`, and counted there, so a before-run cap spends
  on the names it should (issue 253; measured with `-R -i --stats
  --delete-missing-args --delete-before --max-delete=1`, an empty missing
  `gone` and an extraneous `topold`: stock removes `topold` and keeps `gone`).
  Nor does it search a directory such a name holds.
  Order differences. The budget goes to other names here than in stock, but
  never to more names than the cap, and never to a name stock keeps (issue 263:
  measured with the last rule over every case below, and no case that the old
  build got right differs now).
  - Fixed (issue 263): a make-way is in list order with the missing arguments.
    A list with a missing argument is walked once, by `Receiver#prepare_ways`,
    in list order: a missing argument's removal (`delete_missing`), a link's or
    a special's make-way (`prepare_link`, `prepare_special`) and a regular
    file's make-way (`make_way_early`) are made when their name comes up, as
    stock's generator makes them. A regular file's directory is emptied in the
    walk when its request would make the way anyway (the verdict on the
    directory is a transfer, and the name is not a hard-link follower); a
    refusal is kept in `@early_ways` and read by `#request_file`, which then
    asks for nothing. Stock empties the directory before it asks for the data,
    so the directory is empty even when the file then fails: measured with an
    unreadable source at 27 to 31 under `--delete-after`, where the directory is
    gone and no file lands. A list without a missing argument and without a
    hard-link follower over a directory keeps the passes it had (`prepare_links`,
    `prepare_specials`, `check_ways`), so its lines do not change (issue 269). Measured against stock 3.5.0 at 27, 29, 30 and 31, push and
    pull, with a file, a link and a fifo over a directory, both list shapes,
    missing names before, between and after the replaced ones, at top level and
    under a listed `k`, with `--delete-before`, `--delete`, `--delete-delay`,
    `--delete-after` and `--force`, caps 0 to 6, 8 and none, and with `-n`,
    `-b`, `--backup-dir`, `--delay-updates`, `-u`, `--inplace`, unreadable
    sources, a directory made 555 or 000, and a protect rule on a replaced name.
    Push at `--no-inc-recursive` 30 and 31 too. The rest of this list is what
    still differs.
  - Fixed (issue 269): a hard-link follower over a directory is cleared where
    the list reaches its name, as stock's generator clears it, so a cap spends
    its budget on the names stock spends it on. A list with a follower over a
    directory is walked in list order by `Receiver#prepare_ways`, as a list with
    a missing argument is: `#make_way_follower_early` clears the follower's
    directory at its place, through `#early_clear?`, which allows the removal
    unless something other than the cap keeps it (a protected name, a copy `-b`
    leaves, a candidate in a directory that cannot be written). A cap with no
    room for all of it removes what it leaves, as stock does, and the directory
    stays. A refusal is kept in `@early_followers`, which makes `#unlinkable?`
    true, so `#link_followers` makes no link and says nothing more. Measured
    against stock 3.5.0 at 27, 29, 30 and 31, push, and pull through the port's
    CLI and as the sender; `--delete-before`, `-during`, `-delay`, `-after`,
    `--force` and none; caps none and 0 to 3. The groups: regular files,
    symlinks and fifos over directories, a regular file between the names,
    names in different directories, missing arguments, a leader that is absent,
    up to date, older or unreadable, and the tree of `InteropDeleteSafetyTest`
    (`:follower_order`). A single list (`--no-inc-recursive`) too. Over 4,800
    configurations, each checked for the tree and exit status, the output and
    its lines, the port matches stock in 1,121 checks where the old build does
    not. No check the old build passed fails now, except one order of `-i`
    lines in a pull where the port only sends, which stock's own runs vary in.
    `-n`, `-b`, `--backup-dir`, `--existing`, `--ignore-existing`, `--update`
    and `--max-size` were measured in their own passes with no check the old
    build passed failing now.
  - The walk can empty a follower's directory whose leader then does not land: a
    leader refused at its own place (a cap spent before it), or one that cannot be
    read. The directory is then gone and nothing is linked, as with stock. Measured
    with an unreadable leader and five followers, four of them over directories that
    hold files, at 27, 30 and 31, with `--delete-before`, `--delete-after`, the same
    with `--max-delete=2`, `--force`, and no delete option: the files left are
    stock's in all of them. At 30 and 31 stock's own run then ends with a protocol error (exit 2)
    under `--delete-before` and `--delete-after`, and hangs with no delete option;
    the port ends with 23. The build before kept these directories.
  - Not fixed, a pull where the port is the sender (`--rsync-path` of a pull):
    under a cap with `--delete-during`, `--delete-delay` or `--force` at 30 and
    31 it can hang, as the old build does (90 of 4,800 configurations for each;
    stock hangs in 360 of them). The receiver never hangs in these runs.
  - Not fixed, `-b` or `--backup-dir` with `--force` and no delete timing, and a
    file or a link over a non-empty directory: stock refuses the way when it
    reaches the name, printing `could not make way`, and empties the directory
    later, one directory at a time. This side empties it at the name and then
    refuses. With a cap the names left differ. With a plain list (no `-R`) and
    a missing directory, this side also removes the backup copies `b/i~` that
    stock keeps (`b/` stays in stock). The old build did the same (measured:
    `--force -b`, push and pull, 27 and 31). No name the old build kept is
    deleted that stock keeps.
  - Not fixed, a pull at 27 (and an unreadable source at 31): the itemized line of
    a regular file that waits for its request comes after a directory's line
    where stock prints it before, with or without a missing argument (`>f` and
    `.d` lines; the old build too). Only the order of those lines differs.
  - Under `--delete-during` with a single list (29 and 27, or
    `--no-inc-recursive` at 30 and 31) a listed directory's removals still come
    after the missing arguments and the make-ways, where stock has them in list
    order: here a `k/old` under a listed `k` goes last, after `k/z/i`, and stock
    removes it before `k/a/i` (push at 31 `--no-inc-recursive --delete` with
    `-R`; pull at 27, `--no-inc-recursive`, caps 2 to 6; issue 258). The names
    and the tree are the same.
  - Since issue 258 the before-run does not read a directory the list holds as
    a file, so that directory's contents go with the file's make-way, when its
    data is asked for. Its `*deleting` lines then come just before the file's
    own line, where stock at 29 and 27 prints them with the before-run's,
    ahead of the first file (`--delete`, `--delete-before`, a push and a pull).
    The same lines, the same tree.
  Under `--delete-before` and a single list's `--delete-during` the scan reads
  only the directories the list holds as directories (issue 258). A name the
  list holds as a link or a file is not searched: its directory is emptied when
  it makes way, in the list's order, as stock does. Since issue 260 this holds at
  every timing: the after-run, the delay-run and a chunked pull's whole-list scan
  keep such a name out too (`Receiver#scan_for_removals`, `names_not_directories`).
  Before, a directory a link had replaced was entered again after the transfer,
  and its refused removal was said twice (measured with a push at 31; stock says
  it once). Before issue 258, the scan removed
  what was in such a directory first, so a cap that bit spent itself on those
  names too early. A single list's during-run also takes the root's own removals
  (a name no listed directory above it holds, `Delete.split_rooted`) before the
  missing arguments and the make-ways, as stock's generator reaches the root
  first. Measured with a push and a pull (stock 3.5.0 and the port's CLI) at 27,
  29, 30 and 31, with and without `-b` and `-n`, caps 0 to 6 and none, both
  list shapes (`-R` with `s/./.` and a plain `s/`), with and without missing
  arguments (`:linked_dir` and `:root_first` in the safety spec).
  A directory a protect rule keeps is named "cannot delete non-empty directory"
  and not counted (issue 270; the counts above).
  The `--delete-missing-args` notices (`cannot delete non-empty directory`)
  come before the make-way's in this order, and stock prints them in list
  order; the spec compares them as a set for that reason. The `*deleting` lines
  of a missing argument meet the before- and after-run's in a different order
  too (measured at 31 with `-R -i --delete-before` and `--delete-after --force`,
  no cap): the same names, another order. The spec compares these lines as sets;
  the destination tree, the exit and the counts are compared as they are. A cap
  that bites can keep a different name where the order differs (above); caps 0,
  1 and 2 matched in the spec.
  Not changed, pre-existing: the CLI's pull does not exit 25 when the cap stops
  it (stock's does; `pull -a --delete --max-delete=1` with an extra name in the
  destination, measured before and after this change). The CLI is in the sibling
  repo and was not touched; the library's pull is covered by the specs.

- **A receiving side's own scan error stops the later removals (issue 221).**
  A directory the delete scan cannot read, or an entry in one it cannot look
  at (`Delete::READ_FAILED`, `LOOK_FAILED`), is stock's I/O error of the delete
  pass: each listed directory after the failing one is skipped, and
  `IO error encountered -- skipping file deletion` is printed once, after the
  removals of the directories before it (`Receiver#without_unsearched`,
  `Delete.keep_before_failure`). The failing directory's own names still go, as
  do the names before it. Measured at 27 to 31, single and inc-recursive
  lists, before, during and after: skipped. `--delete-delay` is not held back
  (its check runs once, before its scan), `--ignore-errors` deletes anyway, and
  `-n` prints the same lines. A removal the filesystem refuses (`unlink`,
  `rmdir`) is not an error here: the run goes on past it (measured).
- **A removal the sender's I/O error holds back says the same line (issue 229).**
  When the general bit blocks a removal (`deletions_blocked?`), stock prints
  `IO error encountered -- skipping file deletion` where it would have removed,
  once per run, through the same `#announce_skipped_deletions` as the #221 line.
  It prints with nothing to remove and under `-n`, and not with
  `--ignore-errors` (measured at 27 to 31). A `--delete-after` run that waits
  for the goodbye (`#close_after_deleting`) says it before its final request when
  the bit is already in: a line written after that request never reaches a stock
  sender, which has stopped reading.
- **A chunked list at 31 is judged per directory (issue 233).** Stock removes a
  directory's names when its chunk is reached, so the bits that hold a removal
  back are the ones the chunks up to and including that directory's own carried
  (`FileChunks#io_error_through`, `Receiver#chunk_blocked?`). A directory the
  sender's error comes after is cleaned; the error's own directory and the ones
  after it are kept. This holds for `--delete-during` and `--delete-delay` in
  both roles (a push and a pull from 31 decide per chunk in
  `Receiver#delete_chunk_directory`, issue 286; a pull below 31 decides once the
  whole list is in), and the skip line is said once when the run's last chunk is
  held back. Measured at 31 with a looping `-k`
  link, a dangling `-L` link and an unreadable directory, placed before, in and
  after the stale directories. An unreadable file is not in any chunk's word,
  so it is judged as before. At 30 stock's answer depends on the direction (a
  pull keeps every directory once the bit is in the list; a push cleans what the
  root chunk holds, unless the root's own chunk carries the bit), and the port
  keeps the bits read so far, which is what matches it there.
- **The order of the removals is stock's** (issue 59, measured at 27, 29, 30 and
  31 in every timing, one list and chunked). A directory's names go in reverse
  sorted order, which decides what `--max-delete` keeps and the order of the
  `*deleting` lines: below 29 by name, from 29 a file before a directory (so
  directories first when reversed) and a directory's name compared with its
  slash. A directory that is removed goes with its contents at its place; a
  directory the sender offered is searched after the names of its parent, in
  sorted order, depth first. `Delete.scan` and `scan_one` take the protocol
  (`protocol:`, 31 when a library caller leaves it out).

- **A directory under a name the list skips keeps its content (issue 73).** The
  scan searches a directory the list names, for what the sender no longer has.
  When the list holds that name as a *non-directory* the run leaves alone
  (`--ignore-existing`, a size limit, `-u`, `--no-l`, `--safe-links`, a special it
  does not carry), the directory stays whole in stock at every protocol and every
  `--delete-*` timing; below protocol 30 (one scan of the whole list) and under
  the before/delay/after timings this port went in and emptied it.
  `Receiver#names_left_alone` gives `Delete.scan` those names (`kept:`) and the
  scan does not search them. A non-directory that *will* replace the directory is
  not in the set and its content is deleted as before.
- **A read-only directory the removals empty (issue 173).** Before the scan reads
  an extraneous directory without owner write, stock adds that bit and nothing
  else (measured at 31: `0555` becomes `0755`, `0100` `0300`, `0000` `0200`). The
  mode is not put back when the directory is kept (a protected name, `--max-delete`,
  a backup suffix). It happens even under `--max-delete=0`, not in a dry run, and
  not for the superuser (stock's `am_root`, measured in `unshare -r`), nor under
  `--super` as a process that is not root (`am_root` is 2 there too: a directory
  not in the source keeps its 555 for the scan, and its removals fail with 23,
  measured, issue 256). `Delete.make_writable` does it in `scan_child`, for a
  directory the scan enters, and in `clear_replaced_directory`, for a directory a
  regular file replaces, whatever the options (issue 260: measured with neither
  option, a file over `0555` gives `0755`, `0455` gives `0655` and `0000` gives
  `0200`; under `--super` nothing changes). A link or a special (a fifo, a
  socket, or a hard link of one) that replaces a read-only directory gets no such
  bit: the directory keeps its mode, its contents are refused and it is kept, as
  stock does (issue 260: `--delete` at every timing, `--force`, neither, with and
  without `--super`, `-b`, `--backup-dir`, `--max-delete` and `-n`; push and
  pull, protocols 27 to 31, but for the mode of the `--backup-dir` copy's own
  directory, see the "Deletions that fail" bullet). A directory nested in a replaced one gets the bit
  when the scan enters it. A dry run gives nothing. Not matched (issue 260): under
  `--super`, when something inside a nested read-only directory cannot go, stock
  also names `rmdir(sub) failed: Permission denied`, and this port does not.
  A directory in the way that cannot be read is an I/O error of the generator
  (`Receiver#way_trouble`, issue 260): `opendir "..." failed` is said whatever
  the options, the names of each directory reached after the one it stands in
  stay, for a during- and a delay-run alike, and a `--delete-after` run removes
  nothing; `--ignore-errors` removes them. At protocol 27 a single list's
  during- and delay-run keep one directory more than stock (one that sorts
  before the name in the way).
  A directory it cannot read, or an entry in one it cannot search, is one failure
  (exit 23) and is kept. A directory another user
  owns keeps its mode (not measured: it needs a second user). A listed directory
  is opened before the scan of every timing but `--delete-before`, which removes
  first and keeps a read-only listed directory's contents, as stock does.

### Removing source files (`--remove-source-files`)

The only wire element here that travels *backwards*: a sending side removes a
source file once the receiving side has reported that file as landed, and that
report is `MSG_SUCCESS` (tag 100). Measured off stock rsync 3.5.0 at protocols
27, 30 and 31 — a push and a pull, a fresh sink and a settled one.

- **`MSG_SUCCESS` carries a four-byte index**, and — only when the peer is a
  *local* rsync rather than a remote one — the device and inode of the file it
  landed (twelve bytes). `Wire#confirmed` is the queue and
  `Wire::Confirmation` the record; a length that is neither of the two is
  refused as a protocol error, which is what the reference does with it
  (`invalid multi-message`). The pair exists for one reason: a transfer from a
  directory into a subdirectory of itself would otherwise delete what it just
  wrote, so a sender compares the two numbers before it unlinks anything.
- **A receiving side below protocol 30 has to frame its writes.**
  `Session#generator_messages?` is rsync's `need_messages_from_generator`: a
  client receiver that reports per-file success frames everything it writes at
  *every* protocol, and the peer's sending side reads frames at every protocol
  for the same reason (`Handshake.client` and `Handshake.server` both read the
  one field). This is the single exception to "only the server multiplexes its
  writes" at protocol 27, and it is measured: a stock client pulling with the
  option writes a framed filter list, framed requests and framed success reports
  at 27. Only a *sending* server is told about it
  (`Server#reports_per_file?`); a receiving one's peer is a stock client's
  sender, which writes raw until 30 whatever its options say, and a server's own
  writes are framed at every version anyway.
- **What is reported.** Every file that landed: a transferred file under either
  spelling, and — only under the *modern* spelling — a file that needed no
  transfer at all (already right, or settled by an alternate basis), a symlink
  whose target is the sender's, and a special file that is there and of the
  right kind. A directory is never reported, so a source tree keeps its shape;
  a dry run reports nothing, because nothing landed. The split is rsync's own:
  its receiver reports a received file whatever `remove_source_files` is, while
  its generator's "no need to send" reports are guarded by
  `remove_source_files == 1`.
- **Every name of a hard-link group is reported** under the modern spelling
  (issue 74), once it is a link to its leader, and only when the leader itself
  was reported (`Receiver#report_linked`): the sender deletes what is named.
  A chunked run links and reports a chunk's names before the marker that retires
  the chunk (`#link_chunk_followers`), because stock ends the run over a report
  for a chunk it has freed. A name whose leader went to a redo is linked at the
  end and not reported, so its source stays.
- **A redo's reports go before the marker** of a chunked run
  (`Receiver#exchange_redo`, issue 77), for the same reason: with
  `--remove-source-files` the marker that retires the chunk waits for the redo's
  answers instead of riding behind its requests.
- **`--append` with a basis directory differs from stock on purpose.** Where the
  sink has no copy, stock 3.5.0 appends to the length of the basis file and ends
  with no file, or with zeros before the tail, at exit 0; this port asks for the
  whole file. A copy the append leaves alone also stays here where stock's
  `--compare-dest` removes it and `--link-dest` links over it.
- **The two spellings are different values, not a repeat.**
  `--remove-source-files` is 1 and `--remove-sent-files` is 2
  (`Options#remove_source_files`), which is how rsync's own table encodes them,
  and the difference is visible: with the old spelling a source whose copy the
  sink already held is *kept*. Both travel in both directions, and
  `ServerArgs` writes each in rsync's spelling.
- **What a sending side does with a report** (`Sender#remove_confirmed_sources`,
  the port of `successful_send()`): it is drained wherever the sender next reads
  from the wire — after each round's marker and once the goodbye has gone by,
  which is the one point every report is certainly in hand. The queue is bounded
  by `Wire#confirmable`, the entries this side has put on the wire: a stock
  receiver reports every up-to-date file as its list arrives, before any
  request, so 1025 reports can be owed ahead of the first request (measured). A
  second report for an index is refused, since stock reports each file once,
  with `-H` too. An index the list never held is refused rather than looked up,
  so a hostile peer cannot name a path of its choosing and Crystal cannot read a
  negative index from the end of the array. A removal is skipped — and counted
  as an error, which is what makes the run end at rsync's 23 — when the source
  no longer matches what the list described (its size or its stamp moved under
  the transfer), when a local peer reported the source's own device and inode,
  or when the unlink itself fails. A path a followed link describes (`-L`) is
  compared through the link, as the reference does. Because nothing in this
  shard prints, a refusal leaves a line in `Sender#removal_diagnostics` and one
  more in `Sender#errors`.

### The modification-time window (`--modify-window` / `-@`)

Two stamps are "the same" as `--modify-window` says, and that one question is
asked in four places. `Timestamps.same?` is the rule, ported from rsync's
`same_time()`: no window means equal seconds and nothing said about the
nanoseconds, a positive window means the two may differ by that many seconds
(still ignoring the nanoseconds, because a time window is about seconds), and a
**negative** window is the opposite extreme — both halves must be equal, which
is how a file system with sub-second stamps is compared at that accuracy.

- **Where it is asked.** Whether a file has to travel
  (`Receiver#quick_check` → `same_stamp?`), what `-i` says about its time (the
  same helper, so a stamp the window calls the same earns no `t`), whether a
  `--link-dest` or `--copy-dest` copy is the file the sender described
  (`Receiver#basis_agrees?`), and the `same_attributes?` gate a link has to
  pass. There is no fifth place: this port's sender answers what the receiver
  asks for, so it never makes an up-to-date decision of its own.
- **`--checksum` is the exception on the stamp.** A file whose content its
  digest found identical is stamped with the sender's time whenever the two
  differ, nanoseconds included, and the window does not apply
  (`Receiver#apply_metadata(exact_time:)`). Stock's `set_file_attrs()` compares
  that way, and this is measured: `-c` with a nanosecond-only difference clears
  the sink's nanoseconds below protocol 31, where the sender sends none. Without
  `-c` the quick check above decides, and nothing is stamped.
- **The basis rules follow the window, deliberately.** Measured against stock
  rsync 3.5.0: a `--link-dest` copy two seconds off the sender's stamp is linked
  under `--modify-window=5` and left to the delta without it, and
  `--compare-dest` leaves the name absent in the same case. So a basis copy
  inside the window counts as agreeing, and the sink keeps the *basis's* stamp
  because a hard link cannot be given another one. With no window nothing about
  this changes, which is why the exact-stamp rule the basis section above
  describes still holds there.
- **A stamp inside the window is not written back.** An attribute-only update
  leaves the sink's own stamp alone when the window already calls it the same —
  measured: a sink copy two seconds off is not touched under
  `--modify-window=5`, where a window of 1 transfers the file and writes the
  sender's exact stamp. That is rsync's `ATTRS_ACCURATE_TIME`: the paths that
  have *just written* the file (a transfer, a `--copy-dest` copy) always write
  the sender's stamp exactly, window or no window, and the generator's
  attribute-only updates do not. `Receiver#apply_metadata` takes it as
  `accurate_time`, and only the two post-write call sites set it.
- **It travels to a receiving peer only, in rsync's two spellings.** A push
  writes `--modify-window=5`, a negative number is written `-@-3`, and a pull
  writes nothing because this side compares its own stamps. A *named* zero
  travels (`--modify-window=0`), because a peer's own default is not this side's
  answer; an unnamed one does not, which is why `Options` keeps the number as
  `Int32?` and `stamp_window` is what every comparison reads. `ServerArgv` reads
  both spellings, the `-@` cluster taking its number the way `-B` does, and
  refuses a value that is not a number or does not fit 32 bits rather than
  clamping it into a window nobody asked for.

- **`--update` asks the window too, in whole seconds.** `Receiver#newer?` keeps
  the sink's copy when the sender's stamp minus the sink's is *less than* the
  window (measured against stock 3.5.0, with sizes differing, `-c`, `-I` and
  `--inplace` changing nothing): window 5 keeps copies up to 4 seconds older
  than the sender's and equal ones, replaces at exactly 5; none or 0 keeps only
  strictly newer copies; `-3` keeps a copy only when it is more than 3 seconds
  newer. The nanoseconds are never looked at here, even for a negative window.
  Symlinks are not subject to `--update` at all, in stock or here, and what it
  keeps is a regular file only: a newer link, fifo or directory at the name of a
  listed file is replaced (issue 69).

### Executability (`-E`)

`-E` is the only permission rule that moves a bit without `-p`, and the whole of
it is `Permissions.dest_mode`, the port of rsync's `dest_mode()`. It was
measured with a umask of 022 over modes 0700, 0640, 0740, 0755, 0777 and 04755,
with an existing sink name and without one (`spec/executability_spec.cr` is the
rule table and `spec/interop_executability_spec.cr` drives it through a real
transfer against stock rsync 3.5.0).

- **With `-p` off the mode is the sink's, not the sender's.** An existing name
  keeps every bit it had, including its special bits, and the sender contributes
  nothing. A name the sink did not hold takes the sender's mode masked by the
  receiving process's default permissions (`0777 & ~umask`), so `0640` lands
  `0640` and `04755` lands `0755`: the special bits are dropped, because a
  default permission set cannot grant them. `Permissions.default_perms` reads
  the umask without keeping it changed (`umask(0)` then straight back).
- **`-E` moves the execute bits of a regular file, and only those.** When the
  sender's file is not executable every `x` bit is cleared (`0755` lands
  `0644`); when it is executable and the sink's copy was not, `x` is granted to
  everyone who may already read it (`0600` lands `0700`, never `0755`); when the
  two agree nothing moves at all. A directory, a link or a special file is
  never touched, and neither is a name the sink did not hold — a new file's mode
  already carries the sender's execute bits.
- **This is what a landed new file's mode is now, with or without `-E`.** A run
  without `-p` used to leave a received file at the `0600` the temporary file
  was created with; it now gets the sender's mode without the default
  permissions, which is what stock rsync has always done. The field that decides
  it is `FileEntry#sink_mode` — the mode the sink held before the run touched
  the name, recorded off the stat the run already takes in
  `Receiver#request_file`, nil for a name that was not there — because by the
  time the mode is applied the temporary copy has hidden whether the name
  existed.
  Only a **regular file** lends its mode to a regular file that replaces it: a
  link (0777), a directory or a fifo at the name is replaced, so the file that
  takes its place is new and gets the sender's mode under the umask (a file that
  replaced a link used to land world-writable). Measured against 3.5.0 for
  `--no-p`, `-E`, `--inplace`, `--delay-updates`, `--backup`, `--partial-dir`,
  `-c` and several umasks, in both directions. One deliberate difference: with
  `--copy-dest` and a matching basis, stock keeps the link's or the fifo's own
  mode (0777 for a link); this port gives the new file the sender's mode as
  everywhere else.
- **A fifo, socket or node lends its mode to the node that takes its name
  (issue 281).** Without `-p` stock gives a fifo that takes a name the mode of
  what stood there, as for a regular file: over a 0600 file 0600, over a 0444
  file 0444, over an existing fifo that fifo's own mode (stock leaves it), over a
  socket 0700. The port did give the sender's mode, so a fifo could end up open
  to more users. `Receiver#held_special_mode` reads it before the name is
  cleared, `Receiver#special_mode` makes the node with that mode (so a node is
  never open wider than its final mode, the umask only removing bits), and
  `apply_mode` sets it. A symbolic link at the name lends nothing: stock gives
  the link's 0777, which this port does not take (see "Known, and not to be
  filed again"), and an empty directory lends nothing either. Measured with a
  push to the port as server and a pull by the port's CLI, protocols 27 and 31,
  umask 022: a new name, a fifo of 0600 and 0644, a regular file of 0600, 0644,
  0755 and 0444, a symlink, an empty directory, `-rtD` with and without
  `--chmod=go-r`, and `-a` (which keeps the sender's mode). Not measured here:
  other umasks, sockets as the destination, protocols 29 and 30, the basis
  directories and the port CLI's pushes (it refuses `-i` on a push). A wider
  matrix (`-E`, `-b`, `--existing`, `--fake-super`, `--delete`, `-H` groups)
  showed no change against stock where the port already matched it.
- **`-p` wins, and so does the `-p` that `-A` implies.** rsync reads `-E` only
  in the `else` branch of `if (preserve_perms)`, so `Options#executability?` is
  `executability && !preserve_perms?` and every reader asks that; `-a -E` writes
  no letter and reports the whole mode.
- **The letter only travels to a *receiving* peer.**
  `server_options()` writes it for `preserve_executability && am_sender` — a
  push, where the peer is the side that acts on it — and a pull writes nothing
  because this side's own receiver reads its own options. Measured with a
  logging stand-in for ssh: `rsync -rE src/ host:dst/` hands over `-Ere.iLsfxCIvu`
  and `rsync -rE host:src/ dst/` hands over `-re.iLsfxCIvu`. `ServerArgv` reads
  it in either role anyway, which is what rsync's own parser does.
- **`-i`'s perms slot follows the same split.** Under `-p` it is the whole
  mode; under `-E` it is executability alone, so a sink copy whose other bits
  differ earns no line at all (measured: `0640` against a sender's `0600`
  prints nothing) and one whose execute bits differ prints `.f...p.....`.
- **`--link-dest`'s gate compares executability alone under `-E`.** A basis copy
  of `0754` against a sender's `0750` is linked and keeps its own bits; one of
  `0640` against `0750` is copied, because a hard link cannot be given a mode
  without changing the copy too. `Receiver#same_attributes?` is the one place
  that asks, so the copy path and the report cannot disagree about it.

### Creation times (`-N`) are refused, and that is the whole contract

Linux keeps a creation time in no `stat` field it publishes, and stock rsync
3.5.0 is built without creation-time support there (`SUPPORT_CRTIMES` is a
Darwin and Cygwin feature). Measured, both spellings, before a byte moves:
`rsync --crtimes` answers "This rsync does not support --crtimes (-N)" and exits
1 on the client's own command line, `rsync --server … -N` answers "The server
does not support --crtimes (-N)" and exits 1, and a remote transfer never spawns
its peer at all. So this port refuses `--crtimes` and `-N` with the same status,
`ServerArgv::CRTIMES_REFUSAL` is the reason it gives, and **no wire field is
invented for it** — `Options` has no `crtimes` field, so `ServerArgs.build`
writes no word for it either, which is what rsync's own `server_options()` does
when every `-N` in its `#ifdef SUPPORT_CRTIMES` is compiled out. A peer that
sends `--no-crtimes` gets the unknown-option answer, because this side has no
such option to turn off.

### Access times (`-U`)

Like `-A` and `-X`, an access time has no openrsync counterpart, so the wire
came from stock rsync 3.5.0 measured (`spec/fixtures/atimes/p28-list.hex` is a
captured `-rltU --numeric-ids` list) and both roles carry it.

- **It is a field of the entry, right after the mode**, for every entry that is
  not a directory: `XMIT_SAME_ATIME` (0x4000, in the flag word's high byte) says
  the value repeats the last one that went out, and otherwise a four-byte
  minimum `varlong` follows. `FileEntry#atime` holds it in seconds; there is no
  nanosecond half, because the reference zeroes the sub-second count whenever it
  writes one. A directory carries neither the bit nor the field — writing a
  child puts its parent's access time back anyway — so `FileList.carries_atime?`
  is the one predicate, and `entry.atime` is meaningless for a directory.
- **The abbreviation is against the last value that went out, not the entry
  before.** A directory between two files carries no access time and so leaves
  the state alone, and the second file still repeats the first one's value;
  `ListState#last_atime` is that state, on both sides, and it is the reference's
  own static. Comparing `state.previous.atime` instead reads zero for the
  directory, so the writer would spend four bytes the reference does not — and
  in the one case where it did set the bit and the reader's previous entry was a
  directory, the reader would hand the file the wrong value.
- **Protocol 28 is the floor, and below it stock rsync 3.5.0 breaks its own
  list.** The bit lives in the second flag byte, which only 28 has: at 27 the
  writer drops the bit, still leaves out the value it abbreviated, and the
  reader — seeing no bit — reads a value nobody wrote. Measured at 27, two
  entries that share an access time desynchronise the list ("rejecting
  unrequested file-list name") and a host can hang on the read. So
  `ServerArgs.build` refuses `-U` below 28 with the version, and the server role
  refuses it after the handshake (`Server#refuse_atimes`), where the negotiated
  version is what decides.
- **The receiving side stamps it late, in one call with the modification
  time.** `Receiver#stamp_entry` writes both with `utimensat`, and the half the
  run does not carry is `UTIME_OMIT` — so a run *without* `-U` no longer sets an
  access time at all (it used to pass the mtime as both, which is not what stock
  rsync does and would have made "the atime moved" untestable). Every caller is
  after the reads that would undo it: the delta basis, the partial copy and the
  digest are all behind `apply_metadata`, and the transfer root, a directory and
  a symlink reach the same helper. A directory's is never stamped.
- **Reading a file spends its access time, so `-U` cannot preserve a source's
  own.** The walk describes the value it found and the sender then reads the
  file to send it, which sets the source's access time to that moment; `readlink`
  spends a symlink's the same way. Measured against stock rsync 3.5.0, which
  behaves identically: a first run lands the value the walk saw, and every run
  after it lands the moment of the previous run's read (one run behind). A
  symlink is never stable at all, because the walk reads every link it meets.
  `--open-noatime` is the option that avoids all of it, and this port refuses it
  by name (`--open-noatime`, and a doubled `-UU`, are both still refused).
- **A file whose data matches but whose access time moved is not transferred.**
  `Verdict::Same` reaches `apply_metadata`, which stamps it, so the file keeps
  its inode and `-i` prints `.f......u..`: `Itemized#atime` is the `u` slot, and
  `Receiver#atime_moved?` fills it for a name that is neither a directory nor a
  symlink — a link's stamp is written but never reported, which is the
  reference's own pair of tests.
- **`-U` travels as a letter in both directions**, after `-t`
  (`-logDtUpre.iLsfxCIvu`), and it is *counted* rather than flagged because a
  doubled `-UU` is a different option on stock rsync. `Options#preserve_atimes?`
  reads the count and is the one place the decision is made.

### `--files-from`, and where its list lives

openrsync has no `--files-from`, so all of this is measured against stock rsync
3.5.0 through a logging stand-in for the remote shell (the exact remote command
line and both directions of the wire, at 27, 30 and 31). The list has three
shapes, and *which end reads it* is the whole feature:

- **`--files-from=FILE`** names a file on this host. This side reads it — with
  `FilesFrom.read_file` — before the transfer starts, and hands the names to
  `Sender`/`Receiver`. Nothing about it travels.
- **`--files-from=-`** means the names come over the connection. A pull writes
  them from a fiber while the list comes back (`Receiver#forward_names`), and a
  sending server reads them (`Server#read_names`).
- **`--files-from=[HOST:]FILE`** names a file on the *far* end, where an empty
  HOST is the `:` shortcut for "the far end of the transfer". Both ends are
  then handed `--files-from PATH` on the *peer's* own command line:
  - a **pull** tells the remote sender, which opens the file and builds the
    list from it. No name crosses the connection in either direction;
  - a **push** tells the remote receiving server, which opens the file and
    **forwards the names back** to this side's sender (`do_server_recv()`'s
    `start_filesfrom_forwarding()`, run in the reverse direction). This side is
    still the side that builds the list, so `Sender#forwarded_names` reads the
    names off the connection before it builds anything.

  `FilesFrom.parse_argument` reads the spelling (`/` before `:` makes it a
  local path, as rsync's own `parse_hostspec()` does, so `./a:b` still names a
  file with a colon), `ServerArgs.validate_files_from_host!` settles the host
  and refuses one that is not the transfer's far end (rsync's "--files-from
  hostname is not the same as the transfer hostname", exit 1) or a remote list
  on a transfer with no far end ("cannot be remote when the transfer is
  local", exit 1). The daemon spellings — `rsync://host/module/file` and
  `host::module/file` — are refused by name: rsync forwards the `module/file`
  tail and lets the server fail to open it, which is not a behaviour worth
  copying.

**The order, which is what makes it work.** A push reads its names *after* the
filter list has gone out and *before* the first byte of the file list:

1. this side writes its filter list (only when the receiving peer wants one);
2. the peer opens its list file and starts forwarding names;
3. this side reads them, NUL separated, ended by an empty name;
4. this side builds and writes the list, then serves requests.

Below protocol 31 the names travel **unframed** in both directions, because the
forwarding side turns its multiplexing off for exactly that stretch — measured
at 30, where a framed read there would take a frame header out of the middle of
a name. From 31 they travel inside data frames like everything else. That is
`Wire#raw_reads` on the reading side and the `multiplex_writes` window
`Receiver#forward_names`/`#wait_for` opens and closes on the writing side, which
**restores whatever the framing was** rather than assuming: a client receiver
below 30 never framed its writes, and a server receiver frames every one from
23 on. The window also has to close *early* — `FilesFrom.write_connection`
flushes, because the writing side is a fiber whose main side is blocked reading
the peer, and a name list left in a buffered stream deadlocks both ends.

**A list file and a name stream are not the same list.** Measured against stock,
and both follow it:

- a list **file** has its entries ended by a newline, a carriage return or a
  NUL (`--from0` leaves only the NUL), so a name holds any other byte, a tab or
  a control byte included, and a `#` or `;` piece after a CR is a comment line
  of its own. Stock does this, measured on 3.5.0. Every entry is cleaned by
  rsync's `sanitize_path()` at depth zero — `../foo` becomes `foo`, `/sub/b`
  becomes `sub/b`, `a/../..` becomes `.`. A list the reading side *forwards*
  (a client's pull, a receiving server's push) keeps its comment lines as names,
  and one it builds drops them; `FilesFrom.parse_all(..., comments: false)` is
  the forwarded reading. Known, not fixed here: stock's own builder drops the
  rest of a line after a NUL (`a<NUL>b` is `a` there, `a` and `b` when forwarded),
  and the CLI's `names_for` reads a pull's local list with comments dropped,
  which stock forwards (`openrsync-crystal-cli`, `transfer.cr`);
- a name **stream** is always NUL separated whatever `--from0` says, strips no
  comments (rsync clears `RL_DUMP_COMMENTS` for it, so `#foo` is a name), and
  may hold any byte but NUL — a newline included, which is the only way such a
  file can be listed. Its entries are *not* cleaned: see "Deliberate
  divergences".

**Bounds, before anything is allocated.** A name may not exceed
`FilesFrom::MAX_NAME` (the file-list limit, `FileList::MAX_PATH`), and a whole
list may not exceed `FilesFrom::MAX_LIST` (16 MiB), counted as it is read for a
stream and read off the file's size for a file. rsync has neither bound and
streams; this port holds a list whole, so a peer could otherwise pin memory
with one message.

`--files-from` also **implies `-R`** on whichever side reads the command line
(rsync's `relative_paths < 0 ? files_from ? 1 : 0`), and `--no-relative` is the
word that turns it off again — which is why `ServerArgs` writes `--no-relative`
when the caller left `relative` false, and why `ServerArgv` reads `-R` back as
implied. A caller therefore passes `relative: true` with a list unless the user
asked for `--no-relative`, and must remember the other half of rsync's rule:
`-a` stops implying `-r` once a list is in play (`options.c`: `if (recurse ==
1) recurse = 0`, which leaves an *explicit* `-r` standing), so a list that names
a directory is only walked into when `recursive` was asked for.

**A list that reaches one directory twice (issue 273).** A list can name a
directory a walk of another name already reached (`a/b` with `a/b/sub`, `.`
with `a/b/`, `sub/` with a bare `sub/deep`, `a/b/f` with `a/b`). Stock lists the
entry twice, but sends a directory's contents in one chunk. The port sent a second
chunk as well, and a stock receiver at 30 and up refuses that (`refusing flist for
cleared dir_ndx`, exit 2). `LocalTree.from_list` now keeps one node per name and
kind (`merge_described`, as `Walk#admit?` does for a chunked walk). The copy the
list spells out is kept, then a walk's copy, and an implied parent comes last;
the merged entry has no content only when both copies have none (as
`FileList.settle_repeat` reads two copies). The directory is still walked once
for each name that reaches it. Measured against
stock 3.5.0 at 27, 29, 30 and 31, pulls and pushes, chunked and whole, with and
without `--delete`, `-n`, `-a -H`, `--no-implied-dirs`, `-d`, `--no-relative`,
the `/./` marker, `..`, a symlink to a directory, an unreadable directory and
three repeats of one name: the trees, exit status and `--list-only` entries
agree wherever stock and the port agree on the list. Since the port lists a repeat
once, its `--stats` count of files is lower than stock's for such a list
(`d0`, `d0/f0.txt`, `d1/f0.txt`, `d1` with `-rR`: stock says 10, the port 6).

**Issue 275, a list naming `.` beside a directory below it.** Two cases, measured
against stock 3.5.0 with a source `s/a/b/f`, `s/x/h` and a sink holding `a/b/old`,
`x/old`. The receiver case is fixed (see the `-d` note above): `-tdR --delete`
with `.` and `a/b/` as a port receiver now deletes `a/b/old` at 27, 30 and 31.
Still different, base the same:
- A port *sender* at 27, 28 and 29 (30 and 31 agree). With `-trR --delete` and
  a list of `.` and `a` (or `a/b/`, or either order), the stock receiver deletes
  `x/old`, and the port's list keeps it. It is so for the directories the list
  does not name, not for `x` alone (`.`+`m` keeps `x/old`, `z/old`, `z/q/old`).
  The port keeps more than stock here, so
  nothing stock keeps is deleted (measured at 27, 28 and 29; the name-prefix
  rule `FileList.prefix_shared?` is not the cause: it still happens with that
  rule off).
  What the stock receiver needs, measured by changing one thing at a time in an
  experiment sender: (1) the entries in stock's wire order, which is the walk of
  `.` breadth first (`x`, `a`, then `x/h`, `a/b`, then `a/b/f`), and (2) the
  named argument's own walk after that, `a` with the top mark, `a/b` and `a/b/f`
  again. Order alone deletes `x/old` (as stock does) but keeps `a/b/old`, which
  stock deletes; the repeats alone keep `x/old`; the `a` repeat without `a/b`
  and `a/b/f` is not enough. Both together give stock's tree for `.`+`a`,
  `a`+`.` and `.`+`a/b/` at 27, 28 and 29. The order is not a rule the port can
  follow yet: a breadth-first order by reverse name matched those trees, but
  readdir order or sorted order does not (a second tree with `m`, `c`, `z` under
  `.` differs under every order tried, and `.`+`z` alone matches stock with the
  port's own order, which breadth first breaks). Why the port does not send
  them: `from_list` folds the repeats into one node (issue 273, a second chunk
  is refused at 30 and up), and `run_single` sorts the names by name, which
  `wire_order` only changes to put `.` first. Sending the repeats and a
  breadth-first order would change the bytes of every 27 to 29 list that reaches
  a name twice, and the receiver's deletions depend on that order, so neither
  is made here.
- At 27 and 29 with `--no-implied-dirs` and a list of `a/b/`, stock's own run stops
  (`ABORTING due to invalid path from sender: a/b`, exit 2 or 12), so the sink keeps
  `a/b/old`. The port as sender ends with 0 and `a/b/old` is deleted, as the options
  ask. Compare the exit status before calling that a wrong deletion.

Known, not fixed (base the same): with `--exclude=b/` and `a/b/sub` named, stock
sends `a/b` as the implied parent of `a/b/sub` and its client refuses it
("rejecting excluded file-list name", exit 4); the port drops the name and exits
0. The same for `--exclude=*/` with `--include=a/ ...` and `a/b/f`. The port
drops a name whose implied parent its rules exclude (`add_parents`).

**Without `--relative` a sender's names lose their place (issue 216).**
`LocalTree.from_list(relative: false)` sends each name's last component and no
implied parent: stock's sender lists `a/b/f` as `f`, and a stock client refuses
a parent it did not ask for. `a/b/` puts the contents at the top with no entry
for `b`, but a `.` for the top, which takes `b`'s mode and stamp and is the
root `--delete` clears (issue 271: without it the port sent no root and kept
the destination's extra names at the top; stock's `.` is what clears them). A
top stock cannot search (`change_dir` fails) gets no `.`. A trailing `/.` (and
a last component of `..`) asks for the contents like a trailing slash (issue
268, measured: `a/b/.` without `-R` sends `f`, and
with `-R` `a/b` and its contents; `a/b/c/..` sends the contents of `a/b`).
Without `-R` a `..` folds over the marker, as stock's local path does
(`a/./../x/./z` is `x/z`, and `a/x/z` under `-R`); a forwarded name is written
with its marker under `-R` and as its plain path without it. Known, not fixed:
a `..` after a `/./` that folds back over the marker (`a/./..`, `a/./b/../..`)
and a second `/./` after such a fold. Stock sends `a` with its contents for
`a/./..`; the port sends the transfer root's contents, as it did before issue 267.

**A name the list gives that is not there (issue 240).** Stock's sender decides
by whether the name's directory is there and by the missing-argument option
(measured at 27, 29, 30 and 31, with and without `-r`, incremental recursion,
`--relative` and `--no-relative`):

- Under `--delete-missing-args` the name travels as the typeless entry, beside
  its parent, and the receiver deletes its copy (exit 0). `--ignore-missing-args`
  drops it in silence (exit 0), parent included: nothing of the name travels
  (measured with the port as the sender: `a/./b/nothere` sends no `b`, as
  stock's does not). With neither, the sender says
  `link_stat "PATH" failed: No such file or directory (2)` and exits 23. A rule
  that excludes the name does not stop the entry; the receiver refuses it (exit 4).
  The line goes to `Sender#diagnostics` with the path as stock prints it (joined
  to the working directory when relative), for a name whose directory can be
  searched (`Problems#argument`, issue 288). An unreadable directory gets
  `opendir "PATH" failed: REASON` there (`Problems#unreadable_directory`), and a
  directory that lists but cannot be searched gets it once
  (`Problems#unsearchable`). A missing or unsearchable parent is not said here:
  stock says `change_dir` for it, which is a separate line.
- With `--relative` and a missing directory above the name, stock says
  `file has vanished: "DIR"` (exit 24) for each missing directory, and sends the
  typeless entry under `--delete-missing-args`. An incremental recursive run
  (`-r`, inc-recursive, protocol 30 or more) reports only the first missing
  directory and sends no entry for the name.
- With `--no-relative` a missing directory is `change_dir "DIR" failed: No such
  file or directory (2)` (exit 23) whatever the option.
- The `link_stat` line of a name that is not there is an error (exit 23) but
  **not an I/O error** (issue 274): the receiving side still deletes. Measured
  at 27, 29, 30 and 31, with and without `-r`, inc-recursive and
  `--no-inc-recursive`, `--delete`, `--delete-before`, `--delete-after -n`,
  `--ignore-errors` and `--delete-missing-args`: stock and the port both leave
  the copy a list does not name removed (`.` and `gone` with `-r --delete`).
  The `change_dir` line is an I/O error, as before.

`LocalTree.from_list` takes these as `MissingNames`. Known, not measured: a
missing directory in a list with `--no-implied-dirs`, and an exclusion rule with
`--ignore-missing-args` alone.

**An empty list ends a sending server's run, and a client receiver's.** Both are
rsync's own rule and both sides of it are here. `do_server_sender()` returns as
soon as the first file list holds nothing, so the reference's server writes the
list, writes `NDX_FLIST_EOF` and exits 0 without serving a round;
`Sender#exits_on_empty_list?` (`@server && entries.zero?`, read by `#run_single`
and `#run_chunked`) is that branch, and a client *sender* keeps serving the
rounds because its peer is a receiving server that walks them (measured: a stock
client's empty-list push to a stock receiving server exits 0). The client's own
copy of the rule is `client_run()`'s `if (flist->used > 0)` around `do_recv()`:
it writes no marker and reads no statistics either, which is
`Receiver#leaves_empty_list?` (`#run_single`, and the chunked shape of it —
`#run_chunked`, where the walk must also have said it is over). Measured at 27,
30 and 31, with and without `-n`, chunked and whole, with the list read by the
peer (`--files-from=:FILE`, whose wire is the empty chunk's closing word then
`NDX_FLIST_EOF` and nothing else) or forwarded by the client
(`--files-from=FILE`): exit 0, no stderr, an unchanged sink. A peek at the very
first chunk reads one more message whenever it holds fewer than two entries, not
only one, which is what makes an *empty* walk readable at all.

### The file-list shape: `-d`, `-m`, `-C`, `--force`, `--list-only`

Five options change what the list holds rather than how it travels, and one of
them (`-d`) changes the shape of the walk itself. Each was measured against
stock rsync 3.5.0 first — its remote command line through a logging stand-in for
ssh, its file list read back with this port's own reader, and the exit status and
tree its runs leave behind — and each has a spec of its own in
`spec/walkshape_spec.cr` and `spec/interop_walkshape_spec.cr`.

- **`-d` is a listing depth, not a filter.** A directory named as an argument
  contributes its immediate contents when the name ends in a slash or in `/.`
  and its own entry alone otherwise ("a directory's contents are not copied
  unless the directory name specified is \".\" or ends with a trailing slash"),
  and every directory in that listing travels as a bare entry with no content.
  `LocalTree.scan`/`Walk` take `dirs:`, `Options#walks_directories?` is
  `recursive || dirs`, and **`-r` wins over `-d`** (`ServerArgs` writes one or
  the other; `ServerArgv` clears `dirs` when it saw `-r`).
- **A bare directory is `NO_CONTENT_DIR` from 30, and nothing below it.** The
  flag is the same bit `--relative`'s implied parents use, because it means the
  same thing on the wire ("this directory has no content in this list"): the
  bit does not exist below 30, where a stock sender's `-d` list simply leaves
  the contents out. Measured off stock rsync 3.5.0's own sender, byte for byte
  at protocols 27, 28, 29, 30, 31 and 32 with `-p`/`-t` in every combination:
  the root's word is `19` at every version, a subdirectory's is `98`/`1a` at 27,
  28 and 29 (one byte, no bit to spare) and `9c 01`/`1e 01` from 30 — the high
  byte's `0x01` is the mark — and a directory named as the argument itself is
  marked too (`0x011c` at 30). `--debug=FLIST4` cannot settle this: its
  `flags=` is not the wire word (it prints `0` for an entry whose word is
  `1e 01` and `5` for the root's `19`, having dropped the "same as the entry
  before" bits and renumbered the rest), so a reading taken from it says nothing
  about this bit.
- **Which is why the receiving side tells the two runs apart by the *option*,
  not by the mark.** The mark says "this list carries none of its content", and
  only `--no-implied-dirs` says "so leave the sink's copy alone":
  `Receiver#apply_directory_metadata` and `#apply_dir_default_acl` therefore skip
  a marked directory only under that option. Measured on stock rsync 3.5.0:
  `-dpt` gives a listed directory the source's `0775` and stamp (not a fresh
  mkdir's), `-Rpt` gives an implied parent the source's `0775` and
  `2020-01-02` stamp, and `-Rpt --no-implied-dirs` leaves it at the sink's own
  `0755` and its 1999 stamp — and `-dptA` at 30 puts the source's *default ACL*
  and its 64-byte `user.*` attribute on the listed directory, which is why the
  ACL path and `request_entry_xattrs` take the same gate. The per-chunk delete
  scan still skips a marked directory: it has no content to carry it.
  "Implied" is the pair, not the bit alone: an implied parent carries
  `TOP_LEVEL` beside `NO_CONTENT_DIR`, and a directory the list *names* without
  its content (`-d`, or a `--files-from` name, which stock sends the same way)
  carries `NO_CONTENT_DIR` alone and is read as named. Under
  `--no-implied-dirs` a named one still takes the sender's mode and time, as
  under any other option (issue 179). An implied parent under the option prints
  no `-i` line. The sender marks a `--files-from` name that is not walked the
  same way (`LocalTree.from_list`, `bare_dirs`; issue 205): unmarked, a receiver
  took the directory as complete and deleted what it does not hold.
- **A mount point under `-x` is listed with no content (issue 223).** The
  sender marks it `NO_CONTENT_DIR` alone from 30, sends it an empty chunk under
  inc-recursion, and does not enter it; the receiver's `no_content?` keeps it
  whole in the delete scan and per chunk, wherever it sits in the list, as stock
  does. Under `-xx` it is left out of the list, as stock leaves it out. Below
  30 there is no mark, so stock (and so this port) deletes inside it.
- **The delete scan under `-d` compares one level.** `Delete.scan` runs when
  `Options#deletes_directories?` (`-r` or `-d`) and scans a top directory with
  `one_level: !recursive`: a directory the list *names* is never entered (its
  contents are none of this run's business, measured: `sub/extra.txt` survives
  `-d --delete`), while a directory the list does not name is emptied and
  removed whole, contents included. A `.` top covers the tree only when the scan
  recurses: under `-d` the sink's scan looks at its own children alone, so a
  directory the list names below `.` (`.` with `a/b/`) still gets its one-level
  scan, and its stray file goes as stock's goes (issue 275).
- **`-m` is judged on the side that reads the list, after the rules.**
  `LocalTree` prunes in the walk as well, so a stock receiver sees the list it
  would have produced, but the authority is the receiving side: stock rsync
  writes `-m` onto a *receiving* peer's command line and never onto a sending
  one's (measured: a push asks for `-nme…`, a pull for `-ne…`), so a pull
  prunes a list the stock sender sent unpruned. A directory survives when
  something that is not a directory sits below it or a rule protects it: a `P`,
  or a receiving-side exclude such as `-r`, matched on the receiving side
  (`Rules#protects_empty_dir?`, issue 226; measured, the protected directory
  stays and its parents with it, the unprotected chain under it goes). A `P` in
  a per-directory merge file does not count, since stock's receiver never has
  that file's rules. A chain of empty directories otherwise goes as a whole,
  and the transfer root always survives (measured: a source of empty
  directories alone still lists and makes `.`).
- **A pruned entry is marked, not removed** (`FileEntry#pruned?`). A wire index
  is a position in the list the *peer* numbered, so removing entries would make
  every later request name the wrong file; the receiver marks them and they are
  skipped by creation, metadata, the `-X` round, the itemized report and the
  delete scan's "wanted" set. rsync compacts its own array instead.
- **`-m` disarms a chunked *pull*, not a push**, like the delete timings do:
  emptiness is a property of the whole tree, and a chunked *receive* makes a
  directory as soon as its parent's chunk retires — before the chunk that would
  prove it empty has arrived. That is the receiving side's problem, so
  `Options#inc_recurse?` answers without the flag for a receiver and with it for
  a sender (`set_allow_inc_recurse()` reads `!am_sender`). A push therefore
  sends the letter and its receiving peer, which is the pruned side, answers
  with one whole list.
- **`-m` is also a rule-list request.** A receiver that was told `-m` expects
  the client's filter list *before* the file list — rsync's
  `receiver_wants_list` is `prune_empty_dirs || delete_mode …`, because the
  emptiness is judged after the rules. `Sender#receiver_wants_list?` and
  `Receiver#peer_sends_rules?` both say so; without it a stock 3.5.0 receiver
  reads the file list as a rule list (measured: "buffer overflow: recv_rules").
- **`-C` is a local expansion of the rule list, and the `C` letter is what the
  peer expands.** `Rules#add_cvs_exclude` appends rsync's own two rules in
  rsync's own order — `:C` (the per-directory `.cvsignore` dir-merge, whose CVS
  modifier implies `-nw`) and then `-C` (the built-in list with `~/.cvsignore`
  and `$CVSIGNORE`) — and the `C` letter on both command lines is what makes
  each end do the same. Below protocol 29 neither rule can travel in that
  spelling, so the built-in list goes as plain excludes and the `:C` directive
  stays on this side (`wire_spelling` leaves it off; stock's sender applies the
  `.cvsignore` files it finds and exits 0, also with `--delete-excluded`);
  each end's own expansion is what carries the same names there (measured:
  stock rsync excludes identically at 27 in either direction). A client receiver and a sending server add the list for
  their own tree but do not write it for `--cvs-exclude` (stock's pulling
  client sends none; `--filter=-C` reaches the wire as the rule `-C `, which
  stock's client writes alone and this port's client writes with the names
  it expands, measured at 29 to 31); a client sender adds the whole thing,
  because its rules only travel when the peer asked for a list at all. The names a client receiver adds are
  protections under `--delete-excluded` (a pull keeps `core` and `x.o`, #193),
  which is `add_cvs_exclude(..., protects_deletions:)` and
  `Rules#protected_cvs_name?`; a receiving server's names and a peer's are
  unsided, so a push deletes them, as stock does. Only the built-in list
  (with `~/.cvsignore` and `$CVSIGNORE`) protects: the per-directory half does not.
  A receiving server reads the client's rules before it adds `-C`, as stock's
  server does, so a `+ y.o` the client sent is judged first (#193). A
  receiver's per-directory half is added at every protocol, 27 included, so a
  `.cvsignore` in the sink protects its names under `--delete` there too.
- **`-C PATTERN` and `+C PATTERN` drop the word** (#220, measured at 29 and 31
  on the command line, in a `.` file and in a `:` file). Stock reads the word
  after the C and does not use it, so `-C k` is the CVS list alone and `k` is
  not excluded. `+C` names the same list as includes: after `+C` and `- *` only
  the list's names stay (the built-in names, `~/.cvsignore`, `$CVSIGNORE`, not
  a per-directory `.cvsignore`). On the wire a stock client sends `-C ` with no
  word, which the port's server takes as the rule.
- **The CVS dir-merge travels as `:C` alone.** Its modifier is the whole
  modifier string: rsync's parser refuses a dir-merge that spells the implied
  `-nw` beside it ("invalid modifier 'C' at position 2 in filter rule:
  `:-Cnw .cvsignore`", measured), and it refuses `-` after any other modifier
  too, which is why `-` and `+` lead the `FilterRule::MODIFIERS` order.
- **A non-empty directory a name has to replace goes when the run deletes**
  (`--force` *or any delete timing*, issue 65; measured against stock 3.5.0 at
  every timing, `--delete-excluded` included): an *empty* one is replaced
  without being asked (measured: exit 0, no option). `Receiver#make_way!` runs
  before a regular file's request, before a link is made (`place_link`) and
  before a special is made (`clear_for_special`), and before a hard-link
  follower is linked (`#make_way_for_follower` in `#link_followers`, issue 171:
  the follower's entry comes from `HardLinks#member`, since `elect` keeps the
  members under the list's leader; a dry run asks it in `#check_follower_ways`).
  A follower's `*deleting` lines come at its place in the list when the walk
  of `#prepare_ways` clears its directory (issue 269, `#make_way_follower_early`),
  where stock prints them, and at its link otherwise (a directory the cap leaves
  stays and is refused at the link, as before). A directory the walk clears is
  emptied before its leader's transfer, as stock empties it: see issue 269 above.
  All of them go through `#clear_replaced_directory`, which scans the
  directory with `Delete.scan_replaced` (children before parents, in the order `--max-delete`
  counts, no link followed) and applies the candidates with the run's cap, so
  the same things hold as for any deletion: under a delete timing a name a
  filter rule protects (or hides, without `--delete-excluded`) stays and keeps
  the directory, `--max-delete` stops the removal part way (the rest stays,
  exit 23), `--backup` keeps each file beside its place (which keeps the
  directory too: exit 23) and `--backup-dir` moves it away. `--force` alone
  honours only the rules a side holds: a pulling client its own, and a
  receiving server the list its client sent for a delete, so without `--delete`
  it removes everything (issue 232). Each name removed is reported as a
  deletion, the directory itself neither counted nor reported. Without the
  option the entry
  counts one error and is left alone, with stock's "cannot delete non-empty
  directory: x" line to the client, and such a name is not itemized either
  (`#way_refused?`, issue 228: nothing is made beside it, so the parent keeps
  its time). Under `--delete` or `--force` the removal is tried first, so a
  symlink, fifo, socket or device whose removal is refused (`-b`,
  `--max-delete=0`, a protected name inside the directory, `--force -b`) earns
  no `-i` line, no `--stats` created count and no wire item, as stock's do
  (issue 247: `#survey_items` keeps what a pending name says, `#report_settled`
  decides once `#prepare_ways` has tried it, and `#settle_item` drops a refused
  one). The lines before the first such name are printed at once, as before.
  A name that is cleared keeps its line and count. A pulling client now prints
  that line after its `*deleting` lines, as stock does (measured: stock prints
  `*deleting n/i` then `cL+++++++++ n -> x`; the port printed the line first).
  A link or special hard-link follower whose leader is refused is read as a
  link of its own, `cL+++++++++ b -> x`, and counted as one name (measured with
  3.5.0 under `--no-inc-recursive`, pushing and pulling: stock prints no line
  for the leader). A regular follower of such a leader is refused with it and
  earns no line or count, as stock does (issue 228 shape). A symlink that is a
  hard link of a symlink, over a name the sink holds (a directory, a file or a
  symlink), says `hL...p` and is not counted as created (pulling, measured at 31
  over each; issue 254). A regular file whose name holds a directory, and a
  regular follower of a leader whose name holds one, wait for their request
  (`#settle_late`, issue 254): a regular file's way is made when its data is
  asked for, so its `>f+++` line, its count and the follower's `hf` line and
  wire item come once that request is written, and a refused one earns none of
  them. The lines of the names after the first such name wait with it, so the
  list's order is kept. Measured at 31 with `--delete -b`, `--max-delete=0`, `--force -b` and
  `-n`: the port prints the follower's line in the round, where stock prints it
  at the link, so their order differs (still so: a follower's line comes before
  its leader's `<f`, where stock's comes after).
  A follower whose own name holds a directory that its link's removal will not
  clear earns no line and no count, and the refusal is said at the link as
  before (issue 257). That is decided before the transfer by
  `#follower_way_stays?`, a read-only answer from `Delete.scan_replaced`: the
  removal runs in the walk (`#make_way_follower_early`, issue 269) or in
  `#link_followers`, after the transfer, and the answer says "stays" only
  where that removal would stay too. It stays for an
  unreadable directory, a name a rule protects, a copy `-b` leaves in place, a
  cap with no room left, and a candidate whose directory cannot be written (a
  link gets no owner write bit, a regular file gets one, as
  `#clear_replaced_directory` gives it). Measured with `--delete -b`,
  `--delete --max-delete=0`, `--delete --exclude=i` and `--delete --super` (at
  31) over a directory of mode `0755`, `0555` and `0000`, with a regular
  leader, a symlink group and a fifo group, a plain list and a list chunked
  over two directories, pushing and pulling, at 27, 29, 30 and 31. Not fixed:
  a cap that a removal made after the lines are said uses up (the during-run's
  deferred names, the delay run) is not known yet at that point, so the line
  and the count are still given (`--max-delete=1` with a removal the run makes
  first).
  A dry run's follower over another kind of name is compared with what the name
  holds and is not counted (issue 257): `hf.s.p.....` over a symlink or a
  directory, `hf.s.......` over a fifo, as stock prints them (measured with `-n`
  at 31, pushing and pulling). A dry run over a directory it would clear (`-n
  --delete`) gives the same line. A dry run makes no name, so this is the
  comparison, not a `+`. The real run is unchanged: it makes the link and counts it.
  Otherwise a link is made beside its name first and
  moved in once the directory is gone (`link_beside`), and a directory that
  replaces a file moves the file aside first (`make_directory_over`), so a
  failure loses only one of the two. A deletion pass that finds a name below
  what became a file (`--delete-after`) is not an error (`ENOTDIR` is gone).
  A dry run asks the same questions and removes nothing (see "A dry run
  changes nothing on disk"). `--force` travels only onto a receiving peer's
  command line (measured: a push asks for `--force`, a pull asks for nothing).
- **A copy this run makes for `--backup` is kept, on purpose (issue 264).** When
  a directory must give way to a hard link, stock 3.5.0 moves `n/i` to `n/i~`,
  cannot remove `n` because the copy is in it, and then, when it makes the link,
  deletes `n/i~` again. The old bytes are gone although `-b` asked to keep them.
  This side does not do that and will not: no copy a run makes for `--backup` is
  removed by that same run. The copy stays in its directory, the directory
  stays, the link is refused and the run exits 23. A difference from stock here
  is deliberate, so do not file it. Measured with stock 3.5.0 and this side
  over `--force -b`, `--force -b --suffix=.old`, `--backup-dir` (absolute, and
  relative inside the destination), `--delete -b` at every timing and
  `--delete --force -b`; groups of two and three regular files, symlinks or
  fifos, with the directory at the leader's name or at a follower's; a directory
  holding one file, several files or a nested directory; single lists at 27, 29,
  30 and 31, and chunked lists at 30 and 31 where stock did not hang (288 of the
  720 chunked configurations were left out, since stock's push over `-H` hung
  under `timeout 8`). Of the 1,872 configurations compared, the first run of
  this side's server (a stock client pushing) and of `port-cli` pulling kept
  every old copy; stock's own push lost them in 204 (its pull in 204 too), all under
  `--force -b`, with or without a suffix. A push through `port-cli` to a stock
  server loses the same copies as stock's push, because the stock receiver makes
  that removal. A second run is another run, and stock's rule decides it. Under
  `--delete -b` at every timing, and under `--force -b --backup-dir` (absolute
  or relative), a second run removes no copy (measured: none lost in any
  configuration). Under `--force -b` and `--force -b --suffix=.old` without
  `--delete`, a second run removes the copies the first run left in a directory
  it replaces with a file or a link: 336 of 336 configurations. Stock's second
  run does the same on this side's first-run state (72 of 72 configurations,
  protocol 31, a single list, a push and a pull). Exit statuses match stock's
  except in 72 configurations where
  stock exits 13 (three-name symlink or fifo groups, chunked, at 30 and 31, the
  directory at a follower's name) and this side exits 23 with the same copies.
  Pinned by `test_a_pull_keeps_the_copy_a_run_makes_where_a_link_cannot_replace_its_directory`
  and `test_a_push_keeps_the_copy_a_run_makes_where_a_link_cannot_replace_its_directory`
  in `spec/interop_backup_spec.cr`, which assert this side's tree, not stock's.
- **`--list-only` speaks the wire of a transfer that asks for no file.** A
  receiving side reads the list, prints it and creates nothing; the phases close
  the way an empty transfer's do (`Receiver#run_listing`), and the sink is never
  resolved. Stock rsync writes the option onto both command lines, and a *stock
  client's* push prints the listing its receiving peer sends back and leaves
  the destination untouched (measured: empty destination, exit 0), so a sending
  side only has to accept the word. A receiving server sends each listing line
  to its peer as a `MSG_INFO` frame (`Receiver`'s `InfoLines` sink for a
  server's `--list-only`, issue 164), which is what makes a stock client's push
  print the same lines against this port's server as against stock's. The
  listing is rsync's `list_file_entry()`: the ten permission
  characters, the size right-aligned in fourteen columns, `YYYY/MM/DD HH:MM:SS`
  and the name. A link's target is part of that line only when the run preserves
  links — `alink -> a.txt` under `-l`, the name alone without it, measured at 27,
  30 and 31 (`Listing#name`) — and a `--delete-missing-args` entry prints as
  `*missing` in the same column. Nothing prints unless a caller
  hands over an IO (`Sender#listing_io`, `Receiver#listing_io`), like `-i`.
  **A listing is chunked like any other run, in both roles.** `--list-only` used
  to withhold the `i` letter here — the last narrowing that was this port's own —
  because `Receiver#run_listing` read one list; the reader is
  `Receiver#run_listed_chunks` now, and the reference's answer is kept.
  Measured at 30 and 31: a tree of 1,247 entries in 42 directories is 43 chunks,
  a chunk costs one `NDX_DONE` and nothing else (a listing asks for no file and
  no attribute, so the client's whole write stream is its negotiation, one empty
  rule list and those markers), and the rounds are a chunked transfer's — one
  per chunk, the last of which *is* the first phase's own, then the second
  phase, the delay-updates round of 29 and the deletion round of 31, plus the
  goodbye: `chunks + 3` markers at 30 and `chunks + 4` at 31, read off a tap
  between two stock processes, which is exactly what this side writes. Every
  entry is printed once, a directory's contents where that directory stands
  (`Receiver#write_listed_tree`), which is stock's order — at 30 and 31 it is
  also the order a one-piece listing prints, because the list's own order
  already groups a directory's contents with it — and the closing I/O error
  count is the one each chunk's end-of-list marker carries, added up across the
  walk, with no word after the last chunk.
  **A push prints its own listing in both list shapes.** A chunked push prints a
  directory at a time, in the order a receiving peer prints — a directory's
  contents where that directory stands (`Sender#advance_listing`, the same walk
  `Receiver#write_listed_tree` does over the chunks), never the order the
  batches travelled in: measured at 30 and 31, `-r --list-only` over a root file
  and two sibling directories prints `.`, `root.txt`, `aaa`, `aaa/x.txt`,
  `aaa/nested`, `aaa/nested/n.txt`, `bbb`, `bbb/y.txt`, which is what this
  side's own client receiver captures from a stock sender, line for line. A
  directory whose chunk has not arrived holds the rest of its chunk until it
  does, and the end-of-walk marker settles a directory the walk never enters
  (`-d`, an implied parent), so every entry prints exactly once. Stock's client
  prints nothing itself on a push — its receiving peer prints and the lines
  cross back as `MSG_INFO` frames — so a pushing client sees them only through
  its peer's messages. This port's receiving server sends its listing the same
  way, so a stock client pushing to it prints the lines, while a port's own
  `Sender` still prints a local listing when its caller hands it a
  `listing_io`.
- **`--use-qsort` acts on nothing but is read, because it narrows the flag.**
  rsync's own sort is chosen at build time and only picks a routine over the
  same comparison, so the list is byte-identical either way; this port's list is
  always sorted the protocol's way (`FileList.compare_entries`). It is kept in
  `Options#use_qsort` all the same, because it is one of the two clauses that
  narrow a chunked list in *both* roles (`flist.c:1953`: a list built by `fsort`
  is not the one a chunked transfer writes). `ServerArgs` writes no word for it.
  A stock client never sends the letter under its own `--qsort` either — the
  reference's first clause reads `use_qsort` — so the server-side half is
  reachable only from a hand-built command line; `spec/server_chunked_spec.cr`
  pins it. Measured: a stock client's `--qsort` push writes
  `rsync --server -vlogDtpre.LsfxCIvu --use-qsort . dest/` — no `i` — and a
  stock *server* refuses the word outright ("--use-qsort: unknown option",
  exit 1), so the option cannot cross a stock-to-stock transfer at all.
- **A link that must be followed and cannot be is not sent as a link (issue 46).**
  `LocalTree#resolved` (every sending path: the whole-tree scan, `from_list`
  for `--files-from`, and the chunked walk) raises when `-L`, or
  `--copy-unsafe-links` for an unsafe link, has to follow a link whose target
  cannot be `stat`ed (gone, a loop, behind a directory that cannot be
  searched). The caller counts it as a failure, so exit 23 and deletions
  stop unless `--ignore-errors` (measured against stock 3.5.0, "symlink has no
  referent" / "readlink_stat failed" / "link_stat failed"; `Problems#link_failure`
  writes the line on `Sender#diagnostics`, which the server sets and the CLI
  must set too). The rules are asked as stock asks them (issue 189): a walked
  link they hide as a file *or* as a directory is left alone (exit 0), so
  `--exclude=a/` hides it; a named argument or `--files-from` name under -L is
  never hidden (stock's `link_stat` fails first), and under
  `--copy-unsafe-links` alone it is hidden as a file only. `-k` and a safe link
  under `--copy-unsafe-links` keep a dangling link as a link, and `-n` and
  `--safe-links` change nothing.
- **A walked directory that loops back at an ancestor is a failure (issue 225).**
  Under `-k`, `-L` or `--copy-unsafe-links`, a directory already on the walk's
  way (the source's root included) is listed as an empty directory and not
  entered again. Its line is stock's failed opendir, `rsync: [sender] opendir
  "PATH" failed: Too many levels of symbolic links (40)`, counted, so exit 23
  and deletions stop (`Problems#loop`). Its chunk is empty, which the receiving
  side needs under incremental recursion. Deliberate: stock descends such a
  loop about 40 levels, to the kernel's ELOOP, and with two links to an
  ancestor in one directory it roughly doubles per level (measured: 230k
  entries in 10 s and not finished), so the walk stops at the first return
  to an ancestor.
- **`--ignore-missing-args` and `--delete-missing-args` are the sender's, and
  only the second changes the wire.** A named source that does not exist is a
  skip with no error under the first (rsync's exit 23 becomes 0), and an entry
  with **no file type at all** under the second (measured: `mode=0`, size 0,
  mtime 0 — `FileEntry#mode_less?`/`#missing?`), which the receiving side reads
  as "delete the sink's copy of this name". `LocalTree.split_missing` splits
  with `lstat`, so a dangling symlink is a name the transfer carries.
  `Options#missing_args_ignored?` is the one predicate (`--delete-missing-args`
  implies the other), and it travels where the side that acts on it is: a pull
  asks its sending peer for `--ignore-missing-args`, while
  `--delete-missing-args` goes on both command lines (measured). A receiving
  side refuses a typeless entry unless its own options asked for one. The
  deletion honours rsync's own limits: a non-empty directory goes only under
  `--force` or a delete timing, and a dry run removes nothing. A name a rule
  protects stays, as for any deletion (`Delete.protected?` with the receiver's
  own `Rules`); a protected directory stays whole, and a protected name keeps
  the directory above it (`cannot delete non-empty directory`). A pulling client
  has its own rules; a server has the list it holds (issue 232). A file it
  removes is kept as a backup first under `-b` (issue 224), through
  `Backup#keep` as `Delete.apply` does. Its removals go through
  `Receiver#perform_deletions` like any other (issue 253): they spend
  `--max-delete` from the run's one budget, are counted as skips, and are
  printed as `Delete.apply` prints them. Measured against stock at 27 to 31,
  push and pull: a missing directory the cap leaves holding a name is named
  "cannot delete non-empty directory" and not counted, and the name of a
  missing directory's own removal is counted only when it goes.
  **The writing half is carried in both roles and both list shapes.** A push's
  typeless entry is the one stock rsync's receiving server reads as a deletion
  request, and the two things it needs are the option on the peer's *command
  line* (`flist.c` only accepts a mode-0 entry when its own
  `missing_args == 2`, and without the word the peer answers "invalid file mode
  00 ... protocol incompatibility (code 2)") and, for a chunked list, the entry
  *in the first chunk*: a walk never describes a name that is not there, so the
  sender appends it to the chunk the command-line arguments make up
  (`Sender#missing_nodes`, `#run_chunked`). Both were broken and both are
  measured now (`spec/interop_walkshape_spec.cr`: a single list at 27/30/31, a
  chunked one at 30/31, `--force`, both delete timings, a dry run, and
  `--ignore-missing-args` on its own, where nothing may travel at all — the
  first version sent a typeless entry there too, which is exactly the shape
  stock refuses). Three things follow from the same measurement: the entry
  travels with **no ACL block read from the disk** (`-A` used to raise `ENOENT`
  asking a name that is not there for its `system.posix_acl_access`; the empty
  block stock sends is what it becomes), it takes the **empty attribute set**
  the same way, and `--relative` is the one shape where this side's list is
  smaller than stock's — see "Deliberate divergences".
- **A directory with neither `-r` nor `-d` is skipped**, entry included, which
  is rsync's "skipping directory": `LocalTree.scan` lists nothing of it. Every
  internal caller that wants a directory entry passes `dirs:` now.

### The names a pull may receive (`RequestedNames`)

A client receiver holds every name the peer's list offers against what it asked
for and against its own filter rules, before anything is created, deleted,
listed or requested for it, and a name that fails either stops the transfer with
a `RefusedName` (a `ProtocolError`) naming it. Stock's client exits 4
(`RERR_UNSUPPORTED`, `Server::EXIT_UNSUPPORTED`) for these, measured at protocols
27 and 31 for `--exclude=/a/`, `--exclude=b/`, `--exclude=a`, `--exclude=*/`,
`--include=c/ --include=f --exclude=*` (pull, `-rtR`, the name `a/b/c/f`), and for
an unrequested name (a port server with `--no-relative --files-from` of `a/b/f`,
which sent `a`): a CLI maps `RefusedName#exit_status`, not 2. It is stock rsync's
"rejecting unrequested file-list name" and "rejecting excluded file-list name"
(the answer to CVE-2022-29154, where a hostile server added files to a pull),
measured against stock 3.5.0's sender by reading its list back with this port's
own reader.
`Receiver.new` takes **`sources:` as a required keyword**, so a caller that
forgets it does not compile; nil is "trust the sender's names" and turns both
checks off (the server role, whose push is limited by the client's own
destination; a batch replay, which has no peer and no arguments; a caller that
opts out knowingly). It is the source arguments exactly as given to
`ServerArgs.build`, path part only. `RequestedNames` is the matcher: built once
in `Receiver#run` (after `-C` has added its rules), asked per entry in
`Receiver#check_requested!` for a single list and in `FileChunks#read_one` for a
chunk, so a chunk that arrives in the middle of an exchange is held to the same.

What an argument accounts for, as measured (`spec/interop_requested_names_spec.cr`
pulls each shape at 27, 30 and 31, whole and chunked, and compares the tree with
a run that trusts the peer):

| Argument | Names the sender writes |
| --- | --- |
| `a/b/c` | `c` (a directory also `c/...` under `-r`; under `-d` only `c`) |
| `dir/`, `dir/.`, `.`, `""`, `dir/..`, `dir//` | `.` and the directory's children as top-level names; one level under `-d`; **nothing at all** with neither `-r` nor `-d` ("skipping directory") |
| `dir//sub`, `./dir`, `dir/./sub`, `dir/../d2` | `sub`, `dir`, `sub`, `d2`: only the last component counts |
| `-R a/b` | `a` (a directory, implied) and `a/b`, with `a/b/...` under `-r` |
| `-R a/./b/c` | `b` (implied) and `b/c`: the path counts from the first `/./` |
| `-R a/././b/c`, `-R a/b/././c` | `.` plus `b` and `b/c`, or `c`: a repeated `/./` leaves a leading `./` after the first and brings the root along |
| `-R a/b/./` | `.` and the contents, like `a/b/` without `-R` |
| `--files-from` names with a `/./` (issue 267), `-R` | what follows the first `/./` travels, as for an argument: `a/./b/f` is `b` and `b/f`, `a/././b/f` brings `.` too, `a/./` is the contents of `a` with no entry for `a`, `a/./b/../c` is `c` under `a` |
| `-R ./a/b` | `.`, `a` and `a/b`: a leading `./` brings the root along |
| `-R a/b/c/.` | `a`, `a/b`, `a/b/c`, and `c`'s contents (a `--files-from` name ending in `/.` or `/..` asks for the contents too, as `dir/` does) |
| `-R /x/a` | leading slashes are dropped |
| `-R -d a/b/` and `-R -d a/b/.` | `a/b` and its children, one level; `-R -d a/b` is `a/b` alone |
| wildcards in a source under `--secluded-args` | the server expands `* ? [..]` itself, as stock's server does (`ServerArgv#expand_secluded`): a `*` matches hidden names too, `\*` is a literal star, each match is an argument of its own, an expansion that matches nothing is the literal text; a match whose name starts with `-` is left out of the sources, since stock reads such a word as an option (see the next row), and when every match is one, those matches are the sources |
| dash words after the full stop, without `--secluded-args` | the shell's expansion of a wildcard can put `--delete`, `-e` or `-n` after `.`. Stock's server reads those as options: `-e` takes the next word, `-n` is a dry run, and `--log-file=` and `--files-from=` act. This side reads none of them. A word after the stop that starts with `-` (and is longer than `-`) is absorbed, except `--link-dest`, `--copy-dest` and `--compare-dest`, which are read there as they are anywhere; when every word after the stop is absorbed, those words are the sources. A bare `-` is a path. The client's own names are `./`-prefixed, so they never reach this rule. Measured against stock 3.5.0: the port and stock agree on the tree and exit status except where stock acts on the word (`-e`, `-n`, `--files-from`, `--log-file`); the port then transfers what the other names name |
| the same without `--secluded-args` | the **remote shell** expands them, as it does for stock: `ServerArgs.quote_remote_path` leaves `* ? [ ]` unescaped in a source or destination path, and a backslash before one as an escape of it (`x\*` is a literal `x*`); every other special byte is escaped, so nothing else is expanded. Option values and the host are always quoted whole. Measured: `[ks]s`, `k?`, `*`, `d*/`, `d*/sub`, `-d` and `.hid` expand as stock's do; `[!a]s` and `{ks,bs}` match nothing in stock or the port alike, because stock escapes `!` and braces |
| `~`, `~user`, `~/x` | a leading `~` with a `/` after it stays unescaped, so the remote shell expands it as it does for stock (`~/x` is the remote home's `x`); a bare `~` and `~x` are escaped. Under `--secluded-args` the server does not expand a tilde at all (measured: not found) |
| a wildcard destination (a push) | the same rules; a destination that matches **two or more** names is refused (`a receiver takes one destination`), where stock takes the first without `-s` and the last with it. The receiver cannot tell an expanded wildcard from a peer's extra word, so the guard stays |
| `--files-from` names | the names are the arguments below the source directory, and the list implies `-d`; without `-R` a name is its last component and `dir/` brings its contents to the root |
| `--list-only` | implies `-d` |
| `--delete-missing-args` | a typeless entry under the argument's own name (the full path under `-R`), and never below it |

Three things a *sender* does with the rules, which the filter half copies:
an argument named explicitly **is** filtered (`--exclude=a1.txt` drops
`a1.txt` from `host:a1.txt host:a2.txt`); the implied parents of an argument
are **not** (`--exclude=a` still sends `a` for `-R a/b`), but they go with an
argument that is excluded; and a typeless entry is not filtered either, except
one below the first chunk of an incremental list, which stock's sender leaves
out when its rules exclude the name (issue 236, measured at 30 and 31 with
`-R`, `- gone` and `-s gone`; the walk does it in `LocalTree::Walk#add_missing`).
The receiver is stricter than the sender here: stock's client refuses an implied
parent that its own rules exclude ("rejecting excluded file-list name: a", with
`--exclude=/a/`, `a/`, `a`, `*/`, `a*`, `--include=c/ --include=f --exclude=*`,
or an inner `b/` or `a/b/`), at protocols 27, 29, 30 and 31, with and without
inc-recursive, with `-d`, with `--no-implied-dirs` from 30, in a list from the
far host, and with several arguments. It leaves the destination as far as the
walk got, as the port does. Measured and not refused: a protect rule, an
argument that is excluded (the sender drops it and its implied parents), and
the root `.`. The matcher therefore asks `Rules#sender_excludes?` about the
name, about each implied parent as a directory from the top down, and about the
directories it sits in from the argument's own depth down. A typeless entry
(`--delete-missing-args`) is asked about as a name: a `-`, `-s` or `H` rule that
names it refuses it (stock's client, measured at 27 to 31, before anything is
deleted), while `-r`, `P` and `R` do not. The exception is one in an incremental
segment below the first chunk, which stock's client does not ask about (measured
at 30 and 31 with `-r`, from stock's sender); `FileChunks#read_one` says which
entries those are. That method reads the rules this side holds in order, acts only on
what a sender acts on (not protect/risk, not `x` rules), and never touches the
per-directory lists a delete scan pushes and pops. A list that holds any
per-directory merge (`:`, `dir-merge`, in any position, with any modifiers, even
one a later `!` retired) asks nothing at all, as stock's client does (measured
with `:C`, `dir-merge .r`, `:r`, `:s`, `:-`, `:n` and `!` at 29 to 31, and with
`-C` at 27 to 31, where stock refuses a written merge): the sender reads that
file in the source tree and may include a name these rules exclude. Only this
filter half is skipped, and a hostile sender gets the same latitude as an honest
one under it: a name no argument accounts for is still refused
(`test_a_per_directory_merge_still_refuses_an_unrequested_name`).
`-C` adds one (its `.cvsignore`), so its built-in names are not held
either. A plain `merge` does not switch the check off (measured), and a `-C` given
as a plain exclude (`--filter=-C`) adds no merge, so its names are held.

Where this knowingly differs from stock (the check is looser, never stricter,
than what a legitimate sender writes):

- **A list on the far host** (`--files-from=:FILE`) switches the argument check
  off, as stock does, but keeps the filter check, directories included: an
  excluded directory the list holds is an implied parent, which stock refuses
  too (measured). Stock switches both off for a per-directory merge file and for
  `--old-args`; this port narrows the filter check to the rules it can read and
  has no `--old-args`.
- **`dir/` accounts for every top-level name**, not just the children of the
  one directory (this side cannot tell which names are in it), and a wildcard
  argument accounts for the names its pattern matches whether or not the
  transfer used `--secluded-args`, so a hostile sender can add a name a
  wildcard argument matches.
  Under `-r` anything below an argument's name is accounted for, since this
  side cannot tell a file argument from a directory one.
- **`--relative` with `~`** cannot know the expanded path, so that argument
  accounts for every name. A bare `~` accounts for one top-level name per
  argument, whichever name arrives first.
- **A name with a `.` component** (`./x`) is refused outright; stock's sender
  never writes one, and the sink would resolve it to the root.
- **The shell's expansion on the far side is what stock does, measured, and
  nothing more.** A source or destination path keeps stock's wildcards and its
  leading `~`, and has every other special byte escaped, so `$VAR`, braces,
  quotes and word splitting do not happen (`ServerArgs.quote_remote_path`).
  Option values and the host are quoted whole. A transport that hands the words
  to a shell unquoted, or an `--old-args` style caller, must pass
  `sources: nil` or the expanded names it expects.
- **`--delete-excluded` changes nothing here**: measured, a sender still
  leaves an excluded name out of a pull's list, so the rules count as they do
  without it.

### Batch files (`--write-batch`, `--only-write-batch`, `--read-batch`)

openrsync has no batch mode, so this is rsync's format read off files stock 3.5.0
wrote (`batch.c` is the only specification, and every field below was checked
against a real recording). A batch is *a sender's stream in a file*: recording it
and replaying it is the same thing as capturing a peer's bytes and then being the
receiver of a peer that is a file. `src/openrsync_crystal_core/batch.cr` is the
whole of it.

- **What the file holds**, in order: a 32-bit **stream-flags word** with one bit
  per option that shaped the stream (`-r`, `-o`, `-g`, `-l`, `-D`, `-H`, `-c`,
  `-d`, `-z`, iconv, `-A`, `-X`, `--inplace`, `--append`, `--append-verify`, in
  rsync's own order); the **preamble the recording settled on** (the protocol as
  a 32-bit word, the protocol-30 compatibility flags as a byte-reduced integer,
  and the checksum seed as a 32-bit word); the **stream itself**, unframed and
  starting with the file list; and the **closing totals** (three byte-reduced
  integers, five from 29). A recording is armed after the filter list — which is
  where rsync's own sender and receiver arm it — so the filter list is not in the
  file and neither is the handshake.
- **Who writes the totals.** Only a *sending* recorder appends them, and it must:
  a client sender never puts them on a wire, so a replay would otherwise have no
  statistics at all (rsync's `handle_stats()` writes them to the batch file for
  exactly this case). A *receiving* recorder copies the sending peer's own totals,
  which are already in the stream, and must not add a second set.
- **A recording pins the two methods the file cannot carry.** The header has no
  field for a checksum or a compression name, so rsync forces both on a writer
  (`compat.c`: `getenv_nstr()` hands a batch writer `md5` — or `md4` below 30 —
  and `zlib`). This port does the same by narrowing the two name lists to that one
  name each (`Session#recorded_checksum_menu`, `RECORDED_COMPRESSION_MENU`) and
  settling on it, and `Session.new(recording: true)` is how a caller asks for it.
  A session that settled on anything else is refused at the point the recording
  starts, because its digests would replay against a method the reader never
  learns.
- **A replay is a receiver whose peer is a file.** `Batch.replay` builds a
  `Session` from the header (no handshake: the protocol, the flags and the seed
  are read, not negotiated), points a `Wire` at a stream that reads the file and
  writes into nothing, and runs `Receiver` against it. The requests a replay
  makes go nowhere and need not: the answers in the file were drawn by the
  original run's requests, and a replay that asks for the same files reads the
  same answers. That is rsync's own arrangement (`*f_out_p = from_gen_pipe[1]`, a
  pipe nobody reads), and it is why a replay must start from the destination the
  recording started from: a delta token names a block of *that* basis.
- **The flags say the layout.** A recorded run may have chunked its list
  (`CF_INC_RECURSE`), which the replay arms its session for, and may have
  announced the id-0 name form (`CF_ID0_NAMES`), which a *batch* session accepts
  even though a live peer that announces it is refused: stock sets it on every
  recording made with `-o` or `-g` (its `-e` string carries `u`), and the one
  place it changes a byte is the id list's terminator, which
  `FileList::Options#id0_names` reads. `CF_INPLACE_PARTIAL_DIR` is dropped
  because it names a behaviour and not a byte.
- **Nothing else travels with the file.** The flag word covers thirteen options;
  everything else that shapes the stream — `--numeric-ids`, the rules a delete
  transfer needs, a `--files-from` list — is the caller's to pass again, which is
  exactly why stock rsync writes a `FILE.sh` replay script beside the batch. This
  shard writes no script (there is no command line here to replay) and does not
  read one.
- **`--only-write-batch` keeps a push's file data out of the peer's stream.** A
  push sends its receiving server `--only-write-batch=X` (the literal `X`: stock
  sends it that way, and the server never opens the name; under `-s` it
  travels with the protected words, because a stock server does not honour it on
  the command line there and waits for the data, exit 12; a stock server under
  `-s` still creates the new directories, whichever client pushes, and this
  port's server creates nothing). That server asks for the files as it does in a
  real run, so it sends block sums, but takes no bytes for any of them and changes
  nothing: its answers carry the index, the flags and the attributes, and that is
  all it reads (`Receiver#answers_without_bytes?`). This side's sender writes the
  file list, the indexes, the flags and the phase markers to the socket, and the
  sum head, the tokens and the digest of each answer to the recording alone
  (`Wire#batch_only`, which is stock's `f_xfer`). Those bytes are not counted as
  sent, so the recording's closing totals and the summary's "sent" are what
  crossed the wire, as stock's are. Stock's `--only-write-batch` recording differs
  from its `--write-batch` recording only in the checksum seed and those two
  totals, and so does this port's from its own (both measured at 31). A dry run
  records nothing (`-n` drops
  the option from the command line and `Batch::Writer.for` returns nil, as stock
  creates no file). A pull sends nothing, and its receiver reads the bytes and
  drops them (this port's transfer-only dry run, `Receiver#initialize`). A
  *sending* server that is given the option fails with exit 12 (`RERR_STREAMIO`),
  as stock does at its first write to a batch file it does not have
  (`ServerArgv#refuse_batch_on_sender!`). Measured with stock 3.5.0: `--delete`
  prints `deleting` and removes nothing; `-i` and `-v` print what a real run
  prints; `--remove-source-files` removes no source; `-z` records the compressed
  tokens; a destination that does not exist is announced as created and is not.
  With stock on the client and this port as the receiving server, the output, the
  exit status and the tree match in those cases; a file that cannot be read gets
  stock's exit 23 and tree from this port's sender.
- **The file is hostile input.** It is a recorded peer stream: the header is read
  field by field with its own bounds, the protocol has to be one this port speaks
  (`27..33`, refused by name otherwise), the path has to be a regular file, and
  every name in the stream goes through the same `validate_path!` and
  `guard_parents!` a wire name does. `--read-batch` with `--files-from` is
  refused, and so is naming both a writer and a reader (rsync refuses both).
- **What is not implemented, and why.** A batch *recorded* below protocol 30 is
  refused by name: its answers carry no change-flag word, so a report the
  recording's own generator asked for — a directory's metadata, which rsync's
  generator does ask for — cannot be told from a file this side asked for.
  Measured: such a batch replays to nothing here, because its first answer is for
  the transfer root. A *live* 27 transfer is unaffected, since there this side
  asks and a peer answers only what it was asked. Also left out: a stream
  compressed with anything but the legacy `zlib` stream (refused where the
  methods are settled), and the `FILE.sh` replay script. A recording is written
  with mode `0600`, refuses a symlink at its own name, and is replayed from a
  regular file only.

Tested against stock rsync 3.5.0 at protocols 30 and 31
(`spec/interop_batch_spec.cr`): a batch this side's sender writes on a push and
stock replays, a batch this side's receiver records on a pull and stock replays, a
batch stock writes and this side replays (both protocols), the round trip through
this side alone, `--only-write-batch` on a pull, a push with it in both directions
(this side's sender to stock's receiver, and stock's sender to this side's
receiver) at 30 and 31 with and without incremental recursion, with `--delete`,
with `-z`, and under `-n`, the header and flag decoding, the refusals, and the
layouts a recorded flag word selects.

### Stopping a run (`Server#stop`; issue 62)

The library installs no signal handlers. A program calls `Server#stop` (or
`Session#stop`, `Receiver#stop`, `Sender#stop` for a client it drives itself)
from its own `Signal` traps; `spec/support/rsync_server.cr` is the model, with
`HUP`, `TERM` and `INT`. It is idempotent, safe from any fiber or thread, before
`run` (which then returns 20 at once) and after it; it never waits.

Mechanism: `Wire#stop` sets an atomic flag, and every wire read and write then
raises `Stopped` (a `StreamError`, so a stopped run takes the error path a closed
connection takes and a temporary file is settled by `settle_temp` exactly as
then). `Wire#stop` closes the stream to wake a fiber blocked in a read or a
write; `Server#stop` instead closes only the input (and the output when a write
is in progress, through `Streams#stop`) so that the exit-status message of
protocol 31 still reaches the client. Loops that do local work without touching
the wire call `Wire#check_stopped!` (`Delete.apply`'s `interrupt`, the
delayed-update renames). `rescue ... Error` clauses that count a failed entry and
carry on must re-raise `Stopped` (`apply_delayed_updates` does).

Measured on stock rsync 3.5.0 (an 8 MB push, signal to the server a megabyte
in): all of HUP, TERM and INT give server status 20 and client status 20
(`received SIGINT, SIGTERM, or SIGHUP (code 20)`); files that were finished stay;
no option or `--temp-dir`: the temporary file is removed; `--partial`: `big`
stays at the destination (also with `--temp-dir`); `--partial-dir=D`: `D/big`
stays and `D` is left; `--inplace`: `big` is the partial file; `--delay-updates`:
the finished files and the cut `big` stay in `.~tmp~`, which is left, and
nothing is renamed into place. `--delay-updates` keeps its cut file in the holding
directory for a closed connection too (the port used to drop it).

`Server.new` turns off `exit_on_broken_pipe` on the output and the diagnostics:
Crystal sets it on `STDOUT` and `STDERR`, and a write to a client that is gone
then ends the process with 141 and cleans nothing up.

Left different: a deletion scan of a huge sink is not interrupted until it
ends (only the removals are); below protocol 31 there is no exit message, so the
client sees the stream end; a stop that finds a write in progress closes the
output and the status message is not delivered; when input and output are one
object it is closed whole. The specs are `spec/interop_stop_spec.cr`; they wait
for the file to reach a size, never for a clock.

### The server role

`Server` runs the half a stock client expects on the far side, over any IO
pair. `ServerArgv` reads the client's remote command line back into options —
the inverse of `ServerArgs.build`, and the only place a peer's argv is trusted
at all. What the server does that the client does not:

- **The preamble answers instead of asking.** `Handshake.server` writes this
  side's version, the protocol-30 compatibility flags the client's `-e`
  letters ask for (only the flags this port honours — incremental recursion
  included, when the letter asks for it and this side's own command line can
  chunk, see "Incremental recursion in the server role", and the varint flag
  word when the `v` letter asks for the name lists, issue 296 — and never
  id-0 names or inplace-partial), then the name lists when `v` was asked
  for, then the seed: the client's `--checksum-seed`, or the clock and the
  process. Measured against stock rsync 3.5.0's server at 31: with `v` the
  checksum list follows the flags word, the compression list follows it
  only when the client compresses with no method named, and the seed comes
  last; a named `--checksum-choice` or `--compress-choice` skips its list
  on both ends, because the name travelled on the command line.
- **The name lists are negotiated when the client asks for them, and the
  argv settles everything else.** `ServerArgv` reads every form a stock
  client writes — the `z` letter in its flag cluster (and a doubled `-zz`,
  which rsync spells `zlibx`), `--compress`, `--old-compress`,
  `--new-compress`, `--compress-choice=<zlib|zlibx|lz4|zstd|none|auto>`,
  `--no-compress`, `--compress-level=<n>` and a `--skip-compress` list it
  reads and ignores — and keeps the named choice (`auto` clears one) apart
  from the bare request. The session is built from both, so the handshake's
  `negotiate_strings` runs in the server role exactly as it does for a
  client: each side writes its lists first, then reads the peer's, and both
  settle on the first shared name (xxh128 between this port's menus, zstd
  for compression (its pure-Crystal `zstd` shard is always available)
  — a bare `-z` against this port's server now negotiates the first codec both
  ends can write instead of the legacy stream (issue 296). The level rides along as
  `compression_level_request` into the same `CompressionLevel.resolve`,
  so a zlib level of zero leaves a named zlib method plain on both ends
  (a negotiated zstd reads its level zero as its own default, as stock's
  does). Without `v` — and below
  protocol 30, where there is no flag word — nothing is negotiated:
  `Server#apply_compression` settles the legacy `zlib` stream the flag
  names (or the named choice) from the argv, and the handshake applies
  a named choice below 30 too (`apply_explicit_compression`), which is
  the stream in both
  roles this port already writes, including the dictionary insert
  (`TokenWriter#insert_matched`) and the receiver's history rebuild from
  its basis (`TokenReader#see_token`). Both directions are covered: a
  compressed push (including a delta, where the dictionary is rebuilt from
  the basis) and a compressed pull. The same client path serves a peer at
  30 and above that does not announce `v` and gets no method named, so a
  stock client against an older server settles on the legacy stream there
  too (`Handshake.client`). Measured against stock rsync 3.5.0 at 27, 28
  and 29, both directions: `-z`, `--compress-choice` set to zstd, lz4,
  zlibx and zlib, and `--compress-level` 9 and 0; and at 30 and 31, both
  directions, with `v` and without it.
- **The rule list travels the other way.** Only a client sends its own rules.
  A sending server reads the peer's before it builds a list (`Sender` writes
  none in that role), and a receiving server reads them only when its own
  options asked for a delete transfer (`Receiver#peer_sends_rules?`). Getting
  this backwards deadlocks both ends, and it is the reason `Sender` and
  `Receiver` carry a `server` flag at all.
- **A server sender reports the closing totals**, because only a client
  receiver reads them (`handle_stats()`). They sit between the round that ends
  the transfer and the answer `read_final_goodbye()` sends, which from
  protocol 31 is one marker later than the rounds below it — `Sender` counts
  that in `stats_at`. One marker early and every later read lands in the
  middle of a varlong. From 31 a deletion report the client sends
  (`NDX_DEL_STATS` and the counts) is echoed as soon as it is read
  (`Sender#read_request_index`), as stock's sending server does; a stock client
  takes the deletion count it prints from the echo.
- **A receiving server resolves its destination from the list**
  (`Receiver#dest`), the way `get_local_name()` does: an existing directory is
  the sink, a path that has to become one is made, and a transfer of a single
  entry takes the name it was given.
- **`--files-from` has three shapes, and the server role reads two of them.**
  With `--files-from=-` the names arrive over the connection, unframed below
  protocol 31 and inside a frame at 31, NUL separated and ended by an empty
  name (`Server#read_names`). With `--files-from FILE` the file is *this
  host's* and this side opens it (`Server#list_names`): a sending server builds
  its list from those names, and a receiving server reads them and forwards
  them back to the client's sender, which is the side that builds a push's
  list. That forwarding is what makes the window below protocol 31 exist on a
  server's *write* side too — see "`--files-from`, and where its list lives".
  The draining fiber must not be running while a name stream is read raw, so
  the server starts it after those reads rather than at the handshake, and
  `Sender#run` does the same on a client.
- **Errors are announced, not just printed.** A diagnostic goes to stderr,
  because the output stream carries the protocol, and the status is rsync's:
  1 for a command line this port will not act on, 2 for a peer that breaks the
  protocol or speaks a version outside 27..33, 11 for a local file, 12 for the
  stream itself, 23 for a transfer that lost entries. From protocol 31 the
  code also travels as `MSG_ERROR_EXIT`, which is what settles the client's own
  exit status instead of leaving it to read a truncated stream.

### A local failure of one entry, and read-only directories

The receiver separates "this one entry could not be made or written" from "the
run cannot go on", measured against stock rsync 3.5.0 (not as root; protocols
27, 30 and 31, one list and chunked, a pull and a receiving server).

- **One entry fails, the run goes on and ends in 23.** `Receiver#entry_failed`
  counts it in `#errors`, describes it and keeps the line in `#problems` (only
  the first `MAX_PROBLEMS` are kept; stock describes every failure, so every one
  is still said, measured at 1100). The line is rsync's own words, with the
  `rsync: [generator]` or `rsync: [receiver]` prefix of its `rsyserr()` and the
  strerror and errno in brackets. Names are written as stock writes them: a
  removal's name is relative to the destination and unquoted (see "Deletions
  that fail are counted"). What this side writes itself is escaped by
  `LogFile.escaped`, the rule of every other line (a valid UTF-8 character stays,
  as stock's does under a UTF-8 locale), and cut at `MAX_PROBLEM_TEXT` by
  `problem_text`, which does not escape. A server writes its line to its client
  raw, because the stock client escapes what it prints (an escape made on the
  wire would be escaped again); a client role keeps the escaped line in
  `#diagnostics`. The line goes to the client as a transfer error (stderr
  there, as above). The lines stock sends as info, such as
  `skipping non-regular file "p"`, go to stdout (`report_info`, `#info_output`
  on a client). The sites: a directory (`make_directory`; its name goes
  into `@failed_dirs` and everything below it is skipped with rsync's one
  "Skipping any contents from this failed directory" line), implied
  directories, symlinks, specials, a basis copy (`settle_from_basis`: the file
  is then asked for as if no basis held it), a file's temporary copy, the
  rename, the staging of a delayed update, the `chmod` of a landed name, and a
  hard-link follower. A follower of a leader in `@failed_files` is left as it
  was.
- **A name whose sink entry cannot be looked at (issue 191).** A `File::Error`
  from a destination lookup of one name (a loop through a link above it, a
  parent that cannot be searched, a name too long) is that entry's failure:
  `Receiver#unreachable!` counts it once through `entry_failed`, and
  `#undescribed?` then skips the name in every later step, as stock's generator
  returns after its failed stat. The passes that look at names before the
  directories above them are made or opened (`#quietly`: `open_directories`,
  the `--delete` pre-scan, the `-i` report and a receiving server's wire items)
  do not count. Stock makes each name after its parents, so a failure there is
  retried by the pass that makes the name and counted only if it stays. A
  `-K` link that cannot be followed is not a dirlink and is replaced, as stock
  does. Not counted here, measured as stock's own or left alone: a `--delete`
  scan of an unreadable directory (stock counts the failed `opendir`, this port
  keeps it quietly), paths longer than `PATH_MAX` (stock succeeds), and a name
  under a loop whose parent a `--delay-updates` run makes after the wire-items
  pass: its file arrives as stock's does, but the `-i` line the client gets
  reads unchanged where stock reads new. A `--delete` scan that finds a name the
  sink cannot look at says it as stock does (issue 256): `readlink_stat("PATH")
  failed` for a name in a directory the scan cannot search, `opendir "PATH"
  failed` for that directory, and a name the source holds keeps its
  `recv_generator: failed to stat "PATH"` where stock says it. Rule-file
  trouble keeps its own line. Measured at 27, 30 and 31, with and without `-n`;
  at `--delete-after` the scan's lines come after the transfer's in the port and
  before them in stock (order only; the text is the same).
- **The wire stays in step.** A file whose copy cannot be opened has its answer
  read to the end and dropped (`refuse_answer`), read to its end whatever
  its length (`Discard`, no limit: a file that grew while its answer was being
  dropped must not end the run) and with the block tokens
  still read out of the basis, because a compressed stream needs them. The file
  is not asked for again (`Landing::Failed`, as against `Landing::Redo`), is not
  reported to `--remove-source-files`, and nothing is kept as a partial. A
  destination that cannot be read is no basis: the file is asked for whole and
  nothing is counted (stock exits 0). `--delete` is not gated by these errors.
  An unreadable destination (no owner read bit) is also *new* to the mode rules
  without `-p`: measured, stock ends it with the sender's mode under the umask
  where a readable one keeps its own (`Receiver#lent_mode`); its `-i` line says
  `+++++++++` in stock and this port's does not (not changed).
- **`--inplace` and `--append` update a file its owner may not write (issue 67).**
  Stock 3.5.0 (strace): the open is refused (EACCES), `chmod(held | 0200)`, the
  open is made again, and `chmod(held)` goes back *at once*, before the first
  byte, so the file is writable only for the moment of the open and a run that
  fails or is cut leaves the mode it found; the run's own mode pass then ends
  it at the sender's mode under `-p` or leaves it. The same for every mode
  that lacks `u+w` (`0444`, `0400`, `0555`, `0440`, `0004`, `0000`...), in a
  read-only directory too. `Receiver#open_unwritable_destination` does the same
  and is stricter in three ways: only a regular file this process owns is
  touched, the mode goes up through `fchmodat(AT_SYMLINK_NOFOLLOW)` (never
  through a link) and back through the descriptor the open returned after
  checking its device and inode against the stat the decision was made on, and
  when the mode cannot go back the descriptor is closed and the file refused,
  so nothing is left writable. A file that is not ours keeps the old refusal
  (exit 23, "open failed"). Not measured: a file owned by someone else (a
  normal user cannot make one). Under `--super` only, a name that is not there at
  all, where the create is refused, is reported as stock reports it: stock's second open,
  without `O_CREAT`, gives ENOENT (strace at 3.5.0; `--inplace --super` into a
  new `555` directory says "open ... failed: No such file or directory", where
  EACCES was said before; issue 252, `plain_open_refusal`).
- **A file whose redo fails its checksum again** is counted, its old
  destination is kept, and the run goes on; each such file is counted.
- **Still ends the run** (stock agrees where it was measured): every
  `ProtocolError` and refusal (`guard_parents!`, `RequestedNames`, a block
  outside the basis), a dead connection, a
  failed write of the file's own bytes (all of them are written before the
  rename, `SparseWriter#finish`, so the old copy survives a full disk;
  `WriteFailure`, a `File::Error` so the
  server answers 11; ENOSPC while writing is 11 in stock, while *creating* a
  temp file, directory or open is a counted entry, as here), `fsync`, a failed
  backup (`keep_backup` marks it so no per-entry rescue takes it), a
  `--temp-dir` on another filesystem, and the destination root itself
  (missing parent: 11; not a directory: 3, both unchanged).
- **Modes while a directory is written (issue 266).** A directory takes its
  mode when the generator reaches it; only its time waits for the closing pass.
  A new one is made with its work mode (the sent mode, or what a `-p`-less run
  gives, plus the owner's `rwx`: `directory_work_mode`), no wider than the mode
  it keeps if its owner is refused (`directory_creation_mode`). Its owner is set
  first, then its mode (`settle_made_owner`, `apply_work_mode`). The transfer
  root is made the same way (`root_creation_mode`, `settle_created_root`). An
  existing directory under `-p` takes its sent mode, with the owner's `rwx`, when
  the generator reaches it (`open_mode`), after its owner is asked for. A final
  mode without owner write still waits while work is left in the directory
  (`work_left_in?`), and `stamp_chunk_directory` no longer holds back a `-p`
  directory the run opened. Not changed: the `p` in `-i` (the survey reads the
  held mode, `@opened_dirs`), the sink's mode without `-p`, `--no-implied-dirs`
  parents, and directories `--existing` leaves out.
  Measured against stock 3.5.0 (base is 25feb06): a 2 MB file under `--bwlimit`
  (pushes by the client's limit, pulls by a limit on the stock sender), the
  client ended with SIGTERM after 1.3 s, source modes 700, 755, 500, 2750 and
  1777, destination absent, 777 or 700, with `-a` (both directions) and `-rt`
  (pushes), protocols 31 and 27: 90 cases. Every push matches stock in the modes
  of the directory being written, after the signal, and in the whole tree (60
  cases); base differs in 57 of the 90. The same holds for `-a -O`, `--delay-updates`,
  `--super`, and `--super --chown=root:root` as a process that is not root (a
  refused owner, 24 cases), and for protocols 30 and 29 with `-a`. Still
  different from stock: a `500` directory is worked in as `700` during the run,
  and an interrupted run leaves it at `700` where stock's keeps `500` (the owner
  needs `rwx` while the run writes into it); a chunked pull at protocol 31 (and
  30) keeps such a parent at `700` until its phase ends, where stock sets `500`
  when its chunk retires (base leaves it `775` or `777`); and a pull through
  `port-cli` exits `143` on the signal where stock's client exits `20` (base
  the same). The `-O` tree differs only in directory times, as stock's own runs
  do. Measured by hand: `-A` gives the same end state as stock. Not measured:
  `-n`, `--existing`, `--no-implied-dirs`, `--fake-super`, `-E`, `--delete`, the
  transfer root created by the run, backup and partial directories, a lost
  connection, and `-A` during the run.

- **Read-only directories.** A directory this process owns (or any one, as
  root) whose mode lacks `rwx` for the owner is given `rwx` before anything
  inside it is read (`open_directories`, via `fchmodat(AT_SYMLINK_NOFOLLOW)`;
  never for a dry run, a symlink, a `--no-implied-dirs` parent, or under
  `--super` as a non-root process) and put back in the closing pass, children
  before parents. But not when an owner change is
  asked for and refused: then it is left as it is, read-only and empty, and
  nothing new is made in it (issue 250, `open_for_transfer?`; measured
  with `--super --chown=root:root` and `--super --usermap=*:root` as a non-root
  user, at protocols 27, 29, 30 and 31, with and without `-p`, `--delete` at
  every timing, `--delay-updates`, `--inplace`, `-n`, one list and chunked, a
  nested directory and the transfer root). The owner is asked for in
  `open_directory`, and its answer kept in `@owner_settled` for the closing
  pass. An accepted owner, or none asked for, opens the directory as before;
  under `-p` the directory takes its sent mode with the owner's `rwx` at that
  point (`open_mode`, issue 266, see the next bullet).
  Under `--super`, as a process that is not root, nothing is opened (issue 252,
  `super_directory?`, `settle_super_directory`; see "`--super`" below). A
  refused owner's lines are said at the end of the run (#244's order), so they
  come after the failure lines of the entries in the same run, where stock
  says them first. Under `-p` that is the sender's
  mode; without it the old mode comes back if the owner could not write it, and
  a directory that could write but lacked `r`/`x` stays at its mode `| 0700`
  (measured: `0300` ends `0700`). A new directory whose sent mode gives the
  owner write ends `| 0700` the same way, under `-p` and without it, from a
  sender that could not read it (issue 214: `644` ends `744`, `200` `700`);
  `receiver.cr`'s `directory_final_mode` (not under `--super`, issue 252). The chunked pull holds every opened directory
  to the closing pass (later chunks reach through it, and deletions, delayed
  renames and links come last). A run that raises leaves them open, as stock
  does after exit 11. Deletions at protocol 27 and `--delete-before` run before
  the directories are opened, as stock's do, and fail there.
- **Deletions that fail are counted** (`Delete::Counts#failed`, told to the
  caller as an `rsync: [generator] delete_file: ... failed` line): a name the
  filesystem refuses ends the run in 23 at every timing, and, measured, does
  not count against `--max-delete` (three refused names under
  `--max-delete=1` are all tried, none is a skip). A name that is already gone
  is neither. `--delete-after` removes after the second marker and
  `--delete-delay` after the transfer's data, so the directories are still open
  then: the closing pass (modes, stamps) runs after them, which is what leaves a
  directory's own stamp the sender's. `--delete-before` and, below protocol 30, plain `--delete` run
  before the directories are opened, as stock's do, and fail in a read-only
  one (23, the file stays).
  The line names the entry as stock does (issue 256): `delete_file: unlink(sub/x)
  failed` or `rmdir(sub/x)`, relative to the destination and unquoted (a root
  name is `unlink(x)`). A missing argument's removal under
  `--delete-missing-args` is refused the same way (`refuse_removal`, which
  is what `perform_deletions` calls). Under `--backup`, a regular
  file whose copy is kept first is said in three lines, as stock says them: the
  copy's `open "T"` (only when its directory can be made, else the last line
  alone), `keep_backup failed: "P" -> "C"`, and `delete_file: make_backup(NAME)
  failed`, the last one not when the copy failed with ENOENT (issue 265, below).
  Measured at 27 to 31, every timing, with a suffix and with
  `--backup-dir` (the lines; the directory the copy makes under `--backup-dir`
  is mode 755 where stock's is 555, a separate difference); at 29 and 27 with
  `--delete-during` the removal's line may
  come before the transfer's `mkstemp` line where stock prints it first (order
  only). A symlink or a fifo keeps the one line: stock's sequence for those
  differs (a `link` and a `stat` line, or no removal line) and is not matched.
- **A stamp or a mode that cannot be set is that entry's failure**
  (`stamp_entry`, `change_mode`; rsync's "failed to set times on"). The
  transfer root is one of those entries ("The transfer root" below).
- **The transfer root is dressed like any other directory** (issue 47).
  `rsync -a src/ dest/` gives `dest` the source's mode, time and, with `-g`, group,
  in the closing pass (`apply_one_directory`), after everything inside has been
  created, renamed or deleted, in every `--delete` timing and with
  `--delay-updates`; a read-only root is opened for the run and ends with the mode
  it was sent (without `-p`, the one it had). `-O`, `-p`/`-t` alone, `-n`, `-E`,
  `--existing` and `--ignore-existing` act on it as on any directory, and a root
  a list marks implied under `--no-implied-dirs`, a source named without its slash
  and a single file source leave it alone (all measured against stock 3.5.0, at
  27, 30 and 31, one list and chunked, pull and receiving server). A root the
  user may not change (a shared `/tmp`; measured in a user namespace with
  `unshare --map-root-user --map-auto` and `setpriv`) is counted once, exit 23,
  and the run goes on; as for a file, a failed `chgrp` ends that entry's
  attributes, so mode and time are not tried after it. Without `-p` a
  `--fake-super` root stores the mode it kept. The root is the one directory
  that may be a symlink to a directory, because it is the destination the caller
  named: `root_path` resolves it, and every other directory that is a link is
  skipped or replaced as before, so nothing a peer sent is followed. The delete
  scan follows it too (issue 55, `Delete.named_root`: `realpath` of the root once,
  everything below is lstat'ed as before, a dangling link scans as nothing), in
  every timing, per chunk, with `-x`, `-K`, `--backup` and `--max-delete`.
  `Permissions.in_group?` counts the process's effective group as well as its
  supplementary ones, as rsync's own `is_in_group` does.
- **A file that is rewritten keeps its mode without `-p`.** The temporary file
  is `0600`, so `apply_mode` gives a regular file the sink held its old mode
  back (special bits included) and a new one the sender's less the umask;
  before, only the in-place paths kept it and a renamed file landed `0600`
  (since the `-E` change, `8316fcf`). Directories, links and specials the sink
  held are left as they are.
- **Not matched.** Stock leaves a nested directory at `0700` when its parent was
  put back without search permission and `-p` is off; this port puts both back.
  `--chmod` is not implemented at all.

### Modes of the directories this side makes (issue 57)

Measured against stock 3.5.0 under umasks 0, 002, 022 and 077, a pull and a
receiving server, one list and chunked. The parents `--relative --no-implied-dirs`
leaves to the receiver, the `--mkpath` path and the `--backup-dir` tree are
`0777` less the umask (`Dir.mkdir_p`'s default; `create_implied_dirs` used to
say `0755`). The holding directories of `--partial-dir` and `--delay-updates`
are `0700` whatever the umask (`Receiver::HOLDING_DIR_MODE`; they used to take
the umask). Not matched: stock does not make a nested `--partial-dir=a/b` (it
keeps no partial there), this port makes the whole path.

### A source that changes while it is sent (issues 43 and 44)

Measured against stock rsync 3.5.0 (`-a --delete-after --bwlimit`, one file
changed while another is on the wire; protocols 27, 30 and 31, one list and
chunked, all four roles; `spec/interop_changing_source_spec.cr`).

| source `b` ... | stock to stock |
| --- | --- |
| grows or shrinks | exit 0, the new content lands, deletions run |
| is removed | exit 24, deletions run |
| is cut again while read | exit 23 (read error), deletions held back, `b` right after the redo |

- **The sender sends what the file holds when opened** (`fstat` at open), not
  what the list said (`Sender#open_source` no longer compares sizes). A file
  that goes short *while* it is read ends its token stream, sends a digest that
  cannot match and a general `MSG_IO_ERROR`, so it is redone and nothing is
  deleted (`@read_failed`). A name that is gone (`ENOENT` from
  `Chunks.open_descriptor`) is `IOERR_VANISHED` (`#vanished`, exit 24); anything
  else that cannot be opened stays general/23. Both say why, as stock does
  (`#report_unopened`, issue 207): `file has vanished: "P"` and
  `rsync: [sender] send_files failed to open "P": REASON (N)`. At protocol 27 a
  server sends the line to its client on the stream (the error tag for the
  open, the info tag for the vanished name); from 29 stock's server writes it to
  its own stderr, which is where the port's server writes it too; a client
  writes it to `Sender#diagnostics`, which the CLI must set. The answer-time counts are kept apart
  from the walk's (`@answer_errors`, `@answer_vanished`), because a chunk
  refreshes the walk's own.
- **The receiver takes the body it is given.** The listed length is not an
  identity check: `SparseWriter#finish` ends the file where the bytes ended
  (`#written`; a trailing hole is truncated to the real position, an in-place
  or append write is cut with `set_length` to what arrived), and only the
  whole-file digest judges the content. Stock does the same in every mode
  measured (plain, `--inplace`, `--append`, `--sparse`, `--partial`, `-W`, `-z`,
  `--preallocate`, with and without a basis, longer and shorter: exit 0). A
  local `--copy-dest` copy has no digest, so it still insists on the length.
- **What bounds a peer's body is not the list.** The listed size is itself the
  peer's claim, so checking against it bounds nothing a hostile sender cannot
  restate. The real bounds are unchanged and kept: every token's length, a
  block reference inside the basis, `--max-alloc` for any single allocation,
  streaming to disk (no memory from the body), a failed write ending the run
  (11), and the disk itself. `--max-size` is honoured where stock honours it, in
  deciding what to ask for, not on the stream. Size sums stay saturating, and a
  listed size of `Int64::MAX` no longer overflows `Preallocation`.
- **Vanished, below protocol 30.** There is no `MSG_NO_SEND` and stock sends no
  `MSG_IO_ERROR` either: the receiving side learns of it from the notice
  `file has vanished: ...` (`Wire#note_vanished` sets the bit from it), and an
  unanswered file counts as an error only on a stream that could have said
  more (`Receiver#count_unanswered`: a server receiver whose peer writes raw
  leaves it to the sender's own status, as stock does).
- **`--remove-source-files`** is untouched: the sender removes a source only if
  its size and time still match the list, so a file that grew is landed and kept
  (counted, exit 23), never removed unlanded.

### `--existing`, `--ignore-existing`, and owners of links and directories

- **Every kind of name follows the two options**, not only regular files
  (`Receiver#wanted?`, asked once per name before the run has written
  anything there). `--existing` wants only a name the sink holds,
  `--ignore-existing` only one it does not; a directory the sink holds is still
  given the sender's mode and stamp under `--ignore-existing` (measured). A name
  that is not wanted is `undescribed?`, so no step creates, dresses or reports
  it: a symlink or special is neither made nor replaced, and a directory
  `--existing` does not want is put in `@failed_dirs` silently, so everything
  below it is skipped without a message (stock says nothing either). The
  itemized report leaves out what is not wanted, regular files included.
- **The parents of a name under `--relative --no-implied-dirs` are made for
  the names this run makes, and no others** (issue 182).
  `Receiver#create_implied_dirs` skips what is `undescribed?` or not `wanted?`,
  so a pruned directory (`-m`), and a name `--existing` leaves out with the
  directories above it, are not created (measured at 30 and 31, push and pull;
  stock makes nothing either). Below 30 a single list has no parents to go by,
  and stock refuses it (see "Protocol 30", on `--no-implied-dirs`); so does this
  side's receiver, which checks that every parent is listed
  (`FileList.check_parents_listed!`, issue 209). A missing argument (a typeless
  entry under `--delete-missing-args`) is exempt: stock takes it with a warning.
- **`--ignore-existing` keeps whatever stands where the source has a
  directory** (measured: a file, link or special there stays, not replaced),
  and every name the list puts directly below it fails (`@held_dirs`, one error
  each, exit 23 as stock); an empty directory over it is exit 0. A link to a
  directory is kept too, and stock writes *through* it where this port does
  not (exit 23 here, 0 there). Stock also sets the directory's stamp (not its
  mode) on the file, fifo or link it kept, and so does this port (`-t`, not `-O`).
- **Hard-link followers.** A follower the options leave alone is not linked
  (`@unlinked_followers`). A follower whose *leader* is not wanted is a file of
  its own: it is asked for like any other (stock does the same, measured with a
  leader `--existing` skips and a follower the sink holds). The leader is asked
  about by name, because a follower can come first in a list. A hard-link group
  stock leaves unmade as a whole (`group_left_alone?`, issue 192; measured with
  `-aH --ignore-existing` and a kept symlink to a directory outside, list runs):
  when its last member in list order lies below a directory the run keeps. The
  list is the sender's order, and from 29 a directory's files come before its
  subdirectories. Otherwise the members outside the kept directory are made, as
  the group is, and a follower of a leader below the kept directory is a file of
  its own (`link_leader`). The link pass does not walk the parents of a name
  below a kept directory (`guard_linked_parents!`), where the walk would end the
  run. A chunked run elects a group's leader in the first chunk that holds one of
  its members, so it can leave a name unmade that a list run makes (stock hangs
  on that run and is not compared). Stock writes through a kept link inside the
  destination; this port does not.
- **A link's owner and group** are applied with `lchown` (never following the
  link) in `apply_symlink_times`, and a directory's in `apply_one_directory`,
  under the rule of every other name: a group only when this process is a
  member of it, a user only for the superuser or `--super`. Specials and files
  already did. The transfer root's own group is applied like its mode and time.
  The superuser's side (`lchown` of a user) was not run here: the specs need an
  unprivileged user with a supplementary group and skip without one.
- **Names a run leaves alone** (measured). A special it does not carry, or a
  device node an ordinary user cannot make, is a notice and exits 0; a socket is
  made by any user under `--specials`. Without `-l` a link the sink holds keeps
  its stamp and group. A hard-link group of regular files outside
  `--max-size`/`--min-size` is not linked either; the limits judge regular files
  only, so a link or a special (and its group) is never ruled out by them
  (measured: stock makes a symlink under `--max-size=5`).
- **`-i` against stock** (issue 48). `%i %n%L` is the default, so a link's
  ` -> target` and a hard-link follower's ` => leader` are printed; a link whose
  target is made again earns `cLc........` (the checksum slot) and a name that
  replaces another kind of thing (a link over a file, a file over a directory) is
  a new name, `+` in every slot; the transfer root has its line
  (`.d..t...... ./`); a removed name is `*deleting   name` (`%i` is
  `*deleting  `, `%o` is `del.`, and a format with neither prints
  `deleting name`); every line a caller's `itemize_io` gets is escaped (`\#ooo`
  for a control byte, a stray byte and a C1 control; a whole UTF-8 character is
  kept, which is stock's output under a UTF-8 locale). A hard-link group of regular
  files is led, as in stock, by the first name the sink already holds as a regular
  file, else, without `-p`, by the first name an alternate basis directory holds
  a copy of (the file is then built from that copy: it keeps the copy's mode and
  is not linked to another name's copy, issue 183), else by the last name of
  the group. A name earlier in the list than that leader which has a partial
  copy or, under `--fuzzy`, a near name to start from leads instead
  (`Receiver#started_before`, issue 278; not under `--append`). Under `--delete`
  stock has removed the near name by then and another name leads: the tree
  agrees, the `-i` lines do not. Names an option leaves alone (`-u`, `--existing`,
  `--ignore-existing`, size limits) never lead (`HardLinks#elect`, issue 58). A
  group that holds a link or a special is led by its first name in the list, not
  by the name the sender marked (stock does the same, measured with a sender that
  writes the group in another order; issue 175), and its followers are linked
  to it whatever kind of name the sink holds at theirs: a link or a special
  follower over a file or a directory is an attribute change in `-i`, as stock
  prints it, where a regular follower is a new name;
  nor does a file an append leaves alone for being long enough: it is out of its
  group altogether (`Receiver#kept_by_append?`, issue 75).
  A receiving server tells its client what it would print (issue 56): from
  protocol 29 the change flags ride after each request (`TRANSFER|IS_NEW` for a
  new file, `LOCAL_CHANGE|IS_NEW` for a directory, `...|0x2` for a link or
  special, the changed attributes for the rest, `XNAME_FOLLOWS` plus the
  leader's name for a follower), a name needing no data is a request of its own,
  `-ii` (`--log-format=%i%I`, whose `%I` is only the request) names unchanged
  names too, a `-n` run sends its flags with no data after them (the sender's
  echo is `echo_only?`), and every removal is a `MSG_DELETED` frame (a directory
  ends in a NUL byte). Below 29 a removal is an `Info` line and a dry run names
  only the files by index. Known divergences left: the chunked list knows only
  the members of the first burst (or, after it and under
  `--remove-source-files`, of the chunk), so a fresh group is led by the last
  name known (stock: the last of all) and a name held only in a chunk after
  that cannot lead (trees agree, but without `-p` the mode can be another
  name's, and `-i` lines differ); a `--copy-dest` basis-only follower prints
  `+++` where stock prints `hf          h2 => h0`; a leader that fails is not
  replaced by another member; protocol 27 (stock prints `>f?????????` and no
  other line for `-H`); a receiving server does not send `--max-delete` notices
  or `-v` name lists at 27. A pushing sender prints the item lines from the
  peer's change flags from 29, and the peer's own `created` and `*deleting`
  messages through a sink (`Wire#message_sink`, read in stream order); below 29
  its item lines are all `?` slots (the CLI refuses `-i` on a push there).

## Commands

The suite spawns stock `rsync` as the reference peer, so it must be on
`PATH`.

```sh
shards install                             # once per clone
crystal build lib/ameba/src/cli.cr -o lib/ameba/bin/ameba  # once, with an official Crystal
crystal run spec/all_spec.cr               # full suite (minitest fork)
crystal run spec/all_spec.cr -- --seed 42  # reproduce a random order
crystal run tools/spec_shards.cr -- check 5  # every spec file in exactly one of 5 shards
lib/ameba/bin/ameba --no-color             # must be fully clean
crystal tool format --check src spec tools
```

Tests use `weirdbricks/minitest.cr` (`v1.8.2-weirdbricks.1`, bumped together
with krikri), **not** std `Spec`. minitest registers tests in-process and runs
them from an `at_exit` hook, so a new spec file has to be required from
`spec/all_spec.cr`. CI fails if one is not.

A spec file must not require another spec file: CI splits the suite by file, so
the required file's tests would run in more than one shard. Code that specs
share goes in `spec/support/`.

`.github/workflows/ci.yml` runs on every push to `main` and on pull requests,
against a stock rsync built from a pinned release. Its `quick` job runs the
format, ameba, the warnings build, the native LZ4 build and specs, the check
that no codec library is mandatory, and the shard check. Its `specs` matrix runs
the suite in 5 shards, and `specs-ok` is the one check to require: it fails
unless `quick` and every shard succeeded. When the reference version moves,
change the version and checksum there. When the shard count changes, change
`SPEC_SHARDS` and the matrix list in `ci.yml` together.

### Spec shards

`spec/all_spec.cr` stays the single entry point for a full local run and for
the pre-commit hook. CI does not build it. `tools/spec_shards.cr` writes one
entry file per shard, which requires `spec/spec_helper.cr` and that shard's spec
files, so each shard compiles only its own share.

- A file's shard comes from `tools/spec_times.txt` (seconds per spec file). The
  slowest files go first, each to the shard with the least time so far. A file
  the list does not name takes the median time, so a new spec needs no change
  to the list. An entry for a file that no longer exists is ignored.
- `check N` fails if a `spec/*_spec.cr` file is not required by `all_spec.cr`,
  if `all_spec.cr` requires a missing file, or if the N shards do not cover each
  file exactly once.
- To run one shard locally, from the repo root (the compiler finds `lib/` there):

  ```sh
  crystal run tools/spec_shards.cr -- entry 2 5 /tmp/shard-2.cr
  crystal build /tmp/shard-2.cr -o /tmp/shard-2
  mkdir -p /tmp/specs-2 && TMPDIR=/tmp/specs-2 /tmp/shard-2
  ```

- To refresh `tools/spec_times.txt`, run the whole suite once, serially, and
  write the list from its JUnit report. The probe lists every test with its
  class; the times tool joins the two:

  ```sh
  crystal run tools/spec_shards.cr -- probe /tmp/probe.cr
  crystal build /tmp/probe.cr -o /tmp/probe          # from the repo root
  /tmp/probe > /tmp/tests.tsv
  crystal build spec/all_spec.cr -o /tmp/all-spec
  mkdir -p /tmp/specs-all && TMPDIR=/tmp/specs-all /tmp/all-spec --junit /tmp/junit.xml
  crystal run tools/spec_shards.cr -- times /tmp/tests.tsv /tmp/junit.xml > tools/spec_times.txt
  ```

  A run with `--junit` exits 255 even when every test passes: the JUnit reporter
  of the minitest fork inherits `passed?` from the summary reporter, which
  expects only failures in its results. Read the summary line (`N tests, 0
  failures, 0 errors`) instead of the exit status.

## Comparing with stock (`tools/`)

Two programs run the same transfer with stock rsync alone and with this port on
one side, and report where the exit status, the tree or the output differ. They
find what the suite does not think to ask; CI does not run them. Mode `srv` is a
stock client with this port's server, `cli` is the sibling
`openrsync-crystal-cli` with a stock server. They look for each other and for
the port's binaries in the directory they are run from:

```sh
mkdir -p bin                                    # ignored by git
for t in fuzz cases lsh; do crystal build tools/$t.cr -o bin/$t; done
crystal build tools/server.cr -o bin/port-server
(cd ../openrsync-crystal-cli && crystal build src/cli.cr -o "$OLDPWD/bin/port-cli")
export FUZZ_ROOT=$(mktemp -d /dev/shm/fuzz.XXXXXX)

bin/fuzz srv 1 50                               # random trees and options, seeds from 1, 50 s
bin/fuzz srv 1234 show                          # one seed, its trees kept
bin/fuzz srv 1234 show -a --delete              # the same trees, other options
bin/cases tree                                  # the fixed matrix: its tree, once
for p in 0 1 2 3; do bin/cases srv $p 14 & done; wait   # parts 0-3 of 14
```

- `port-server` has to be rebuilt after a change to `src/`; an old one is
  compared without a word.
- A difference is a lead, not a bug: some are deliberate (next sections), some
  are stock's own, and some options the CLI does not know. Reduce it by hand
  before filing it.
- A seed names a tree and options only while the order of the random draws in
  `tools/fuzz.cr` stays the same.
- `tools/cases.txt` holds the matrix. Give a new option a line there, and a
  weight in `options` in `tools/fuzz.cr`.

### What to do with a difference

1. Look for it in "Deliberate divergences from the C", in the list below and in
   the issues, closed ones included (`gh issue list --state all`).
2. Cut it down by hand to a tree of two or three names and as few options as
   still show it. Run that six ways: push and pull, each with stock on both
   sides, with the port's CLI as the client, and with the port as the server.
   Compare the exit status and the tree (type, mode, link count, size, time),
   not only the output:

   ```sh
   rsync OPTS -e bin/lsh s/ h:$PWD/d/                                 # stock
   bin/port-cli OPTS -e bin/lsh s/ h:$PWD/d/                          # port as client
   rsync OPTS -e bin/lsh --rsync-path=bin/port-server s/ h:$PWD/d/    # port as server
   ```

   `h:` paths are absolute. The CLI speaks protocol 27 unless told
   `--protocol=31`, so give both sides the same protocol before blaming the port.
3. File what is real and new, labelled `bug`: severity, the command, a table of
   stock against port, the cause if known, the tree's commit, and what was not
   measured. A fault of the CLI belongs in its own repository.

Known, and not to be filed again:

- With `--fake-super` but without `-o`/`-g`, stock writes meaningless ids into
  `user.rsync.%stat`.
- With `--copy-dest`, stock gives a file that replaces a symlink the link's 0777.
- Stock adds the owner's write bit to a read-only file before it removes it, so
  its `-b --delete` copy, or a file `--max-delete` then keeps, is 0644 where the
  port leaves 0444 (issue 289).
- Links that lead back into the tree with `-L`, `-k` or `--copy-unsafe-links`:
  how deep each side follows the loop before it stops.
- Reports only, same tree: which name of a hard-linked group is shown as sent;
  a second `.f...p` line for a linked name; `cd+++` against `.d..t` for
  directories under `-R --no-implied-dirs`; no `cd` line for a directory whose
  `mkdir` failed.
- `-m` with one source given twice (`-rlm s/ s/`, 29 and up): stock keeps an empty
  directory it prunes when the source is given once; the port prunes it.
- `deleting in .` under `-avv --delete` when only a file is named, at 27 and 29:
  stock does not say it. Nothing is deleted on either side.
- The line orders listed as not done under issues 272 and 277 (closed so).
- `skipped` in the summary of `fuzz` counts runs where one side refused an
  option or the tester itself failed (`HARNESS`); look at the latter.

### Before a fix is called done

Issue fixes here have caused new issues (#123 caused #170) and covered only the
reported example (#65 left #171, #165 left #183). So for each fix:

- Test the family, not the example: push and pull, the port as client and as
  server, protocols 31, 30, 29 and 27, an empty destination and one that already
  holds a file, a symlink, a directory with contents or a read-only directory at
  the name, and with and without `--delete`, `-H` and incremental recursion.
- Add specs for the family, and run the whole suite.
- Rebuild `bin/port-server` and `bin/port-cli`, run `fuzz` for a few minutes in
  both modes on new seeds, and the parts of `cases` that hold the option.
- A new limit on what a peer may send needs a measurement of what an honest
  stock peer sends for a large tree.

Before a release: all 14 parts of `cases` and several thousand new `fuzz` seeds
in both modes, with every remaining difference explained.

## Gates

`git config core.hooksPath .githooks` enables the pre-commit hook: a
`crystal tool format --check src spec tools` that reports no drift, ameba over the
whole repo, and a warning-free `crystal build --no-codegen` of
`src/openrsync_crystal_core.cr`, `spec/all_spec.cr` and the programs in
`tools/`, plus the native LZ4 build compiled with `-Dwith_flint` and the
native dlopen opt-in build compiled with `-Dallow_native_dlopen`. No exclusions, no
inline `# ameba:disable`, deprecations included. The hook is bash; Crystal is
used for everything else. CI's `quick` job runs the same checks over the same
entry points, so change the list in both places together.

## Deliberate divergences from the C

- **A chunked pull is not rsync's split process.** rsync's receiving side is a
  generator and a receiver child that talk over a socketpair, so its generator
  can write every request and let the child read the answers in parallel. This
  port is one process, so the same split is two fibers instead of two
  (`Receiver#exchange_requests` writes a round's requests while their answers
  are read), and a chunk's requests go out a window at a time
  (`Receiver::WINDOW`) so that only so much of one chunk is ever in flight
  unanswered. One consequence of the one process remains: a chunked pull below
  31 applies its deletions after the last chunk instead of per directory. From
  31 it removes per directory as its chunk is handled (issue 286), each removal
  judged by the bits of its own directory's chunk, so the result is stock's
  (issue 233). Below 31 the moment differs, and stock keeps every directory once
  the bit is in the list, which a later chunk can bring, so the end is the only
  safe point there. Under `-H` the judge follows the
  first burst (issue 278, "Under `-H` the first burst is read"). The receiving side of a *push* is
  not affected: its peer is a stock client's sender and it deletes per chunk, as
  the reference does. (The other
  consequence, a skipped file leaving the window's reader waiting, is closed by
  `MSG_NO_SEND`; see "Incremental recursion".)

- **A chunked sender's lookahead is counted, not estimated.** rsync's
  `file_old_total` is adjusted in two places that do not quite agree (a chunk
  that retires subtracts, a chunk that is served adds everything before it), and
  what it bounds is how far the walk runs ahead of the receiver. `FlistWriter`
  keeps one watermark instead — the entries of the chunks the receiver has
  reached, retired or asked about, whichever is further — so `#ahead` is exactly
  the entries in chunks the receiver has not started. Retiring a chunk also
  reaches the next one, since the receiver starts that one straight away: stock
  sends the next directory's list right after the marker, even while a
  1100-entry directory it has only begun is still unretired (measured; without
  this the list stalled at a directory of about 1000 up-to-date files, issue
  170's family). The number it is compared against is the reference's own 1000.

- **No `iobuf`.** openrsync fills `struct iobuf` with non-blocking reads and
  re-enters its parsers until enough bytes arrive. Crystal blocks a fiber
  instead, so the wire reader (src/openrsync_crystal_core/wire.cr) hands back
  whole messages and parsers consume them in order. Do not port
  `iobuf_fill`'s poll loop or repack thresholds; a parse that needs to pause
  mid-message gets a message boundary, not a re-entrant parser. Frame
  boundaries are not part of the compatibility contract either: a peer
  reassembles a message across frames, so `Wire#coalesced_writes` gathers the
  fields of one message into a frame per `COALESCE_MAX` (64 KiB), and a file
  list chunk, a request or an answer costs a handful of frames instead of one
  per field. A block is one fiber's: a second fiber writing while one is open
  is refused rather than folded into the message, and anything a frame cannot
  share (a tagged message, a framing change, a flush) pushes what was gathered
  first. Three
  consequences worth keeping: a received literal token is capped at the
  sender's chunk size (`Receiver::MAX_LITERAL`, `Sender::MAX_LITERAL`) instead
  of allocating whatever four bytes asked for; `Wire#timeout` is the caller's
  policy applied to a stream that understands `read_timeout=` (the reference
  has no deadline); and `Wire` flushes pending writes before it waits for an
  answer, so handing it an `IO::Buffered` cannot deadlock. `peer_messages` is
  bounded too; it keeps only the messages no sink takes (a pull or a server has
  none, and a push with `-i` or `--log-file` routes its info and deletion frames
  to the sink instead).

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
  nothing but that a file was asked for. Every line under `--fake-super` is
  stock's, column for column, the root's included
  (`spec/interop_fake_super_spec.cr`, which compares a stock client's
  own `-i` output with this side's for the same transfer). That includes the two attribute slots
  at the end of the string (`a` for an access control list, `x` for an
  attribute set), because only the receiver can read the sink's own
  `system.posix_acl_*` bytes and attribute names and say whether they are what
  the sender described. openrsync's downloader hardcodes
  `IT_TRANSFER | IT_MISSING_DATA` for every item it transfers, so its `-i`
  prints `>f?????????` for all of them, which is the one thing this port
  deliberately does not copy.

- **Compression is zstd, lz4, zlibx or the legacy zlib, and rides on the name
  lists.** `-z` offers `zstd lz4 zlibx zlib` over the protocol-30 strings that
  the `v` capability opens, and the pick is the first of those the peer also
  offered (src/openrsync_crystal_core/compress.cr). `zstd` is always offered:
  its codec is the pure-Crystal `zstd` shard, with no shared library to load.
  `lz4` is offered only by the pure-Crystal Flint build (`-Dwith_flint`, a
  development dependency here): the default build never `dlopen`s a native
  codec, so a peer's name list cannot make this side load `liblz4.so.1` and
  decompress its bytes in native code (review finding CP-4). A build that
  wants the native library compiles with `-Dallow_native_dlopen`, which
  restores the run-time probe of `liblz4.so.1` rsync's own build-time check
  applies, so such a host without the library still builds and offers
  `zlibx`/`zlib`. The probe loads it from an absolute path in a trusted
  system directory only (`NativeLibrary`, review finding DP-3): the versioned
  soname under `/lib`, `/usr/lib` and the multiarch tuple dirs, never through
  `LD_LIBRARY_PATH` or the process's library search path, and the loaded
  entry is checked against that file with `dladdr` before it is used.
  A `--compress-choice` is different: it travels
  on the peer's command line (`--new-compress`, `--old-compress`,
  `--compress-choice=lz4|zstd`) and both sides then skip the compression lists,
  which is rsync's own rule; the server role refuses a named method whose
  library is absent (lz4 only; zstd's codec is always present). `--compress-level` follows rsync's
  `init_compression_level()` to the letter, including a zlib level of zero
  turning compression off on both ends (which is why the level is resolved when
  the method is settled on, not when the option is parsed); `--skip-compress`
  is forwarded to a sending peer. Because `v` also turns on
  `CF_VARINT_FLIST_FLAGS`, asking for compression changes the file list too
  (`FileList::Options#varint_flags`), and a flag word is then one varint with no
  marker bit. The codecs are raw bindings: `lib LibZ` for both deflate methods,
  sync-flushed per literal run with the four marker bytes trimmed from the wire
  and supplied by the receiving side; the pure-Crystal `zstd` shard's
  streaming encoder/decoder for zstd, where nothing is trimmed and one frame
  spans the whole transfer (so the session owns the encoder and decoder, not
  the per-file writer and reader); and for lz4, whose frames are independent
  blocks, the pure-Crystal Flint backend, or a `dlopen` of `liblz4.so.1` in a
  build compiled with `-Dallow_native_dlopen`. The legacy `zlib`
  stream is the one method whose matched data also enters the compressor's
  dictionary: rsync does that with its bundled zlib's `Z_INSERT_ONLY`, and this
  port does what rsync does against a system zlib, flushing the insert and
  throwing the output away, with the receiver rebuilding the same history from
  the blocks it copies out of its basis. That is why a `TokenWriter` in legacy
  mode needs the bytes the matcher found (they are not at the block's own
  position in the source) and why `TokenReader#see_token` exists. The client
  role takes this route to a method when the peer announces `v`. A peer that
  does not sends no lists, and the client then settles on the legacy `zlib`
  stream without one, as the server role does when the client's letters ask
  for no `v` and as a stock client's `-z` does below protocol 30 (see "The
  server role").

- **Stats and progress are pulled, not pushed.** `TransferStats` and
  `Progress` hold and print the numbers openrsync keeps in `struct sess`, but
  nothing prints unless a caller hands them an `IO` (`Sender#progress`,
  `Receiver#itemize_io`). This shard has no terminal. `Progress` restarts its
  clock and byte counter at every file (`Progress#start` when the data begins
  to move), so a line describes the file it names instead of the run behind it.

- **The `--stats` block and the summary are stock's text (issue 246).**
  `TransferStats#report` starts with a blank line and prints stock's lines in
  stock's order and wording, with counts grouped by commas (`5,008 bytes`).
  Measured with rsync 3.5.0 for pulls, pushes and dry runs at 27, 29, 30 and 31.
  - **Total file size** counts every entry's length except a directory's. A
    symbolic link counts its target's length, a hard link counts each name it
    has, and a fifo, socket or device counts its size (0 on Linux). A sender's
    `File list size` is 0, as stock's is, because stock only counts the list
    it receives.
  - **Breakdowns** (`(reg: 3, dir: 2, link: 2, dev: 1, special: 2)`) name only
    the kinds with an entry, in that order, and are left out when the count is
    0. `Number of files` counts the list; `created` counts the names this run
    made (a dry run counts the names a real run would make); `deleted` counts
    what was removed.
  - **Which lines a protocol prints:** `created` from 29 and `deleted` from 31,
    as stock does. The file-list generation and transfer times are printed by a
    sender at every protocol and by a receiver from 29 (the peer's values).
  - **Created** on a sender comes from the request flags a peer sends
    (`ITEM_IS_NEW`, protocol 29 and up). Push tests against stock match, so
    this is how the port learns it. On a receiver a name is created when the sink does not hold
    it or holds another kind, and the run is not refused and does not leave the
    name alone (`--existing`, `--update`, a skipped special, an ignored link).
  - **Deletions** on a pull: a stock client prints the count its server echoes
    (see "The server role"), and 0 when there is no echo.
  - **Summary:** a blank line, then `sent N bytes  received M bytes  R bytes/sec`
    with R in comma format and two decimals, then `total size is T  speedup is
    S` with ` (DRY RUN)` after S for a dry run.
  - **Progress lines** start with a carriage return and keep stock's columns:
    the count in 15 places, the percentage in 3, the rate as kB/s, MB/s past
    1 MiB/s (`%7.2f`), and the time as `h:mm:ss` with the hours in 4 places. A
    file's last line ends with `(xfr#N, to-chk=R/T)`, and `ir-chk` when the
    list is still arriving (incremental recursion). R comes from the entry's
    position in the list (`position_of`), not its wire index, which has a gap
    at every chunk. Stock writes the same bytes
    to a pipe and to a pty. This port writes one line per file, at its end (no
    line within a file), and the file-name line stays with the CLI.
  - **Not matched:** while an incremental list is still arriving, stock's
    `ir-chk` numerator is 1000 for most files (measured on 3,000 entries), not
    the file's position. In the measured runs (3,000 entries, pulls and pushes)
    this port printed `to-chk`, never `ir-chk`, so that case is not matched.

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
  side checks its own bounds for the same reason. A chunked pull holds to it
  after the requests too: the answers read up to a round's closing marker
  (`Receiver#read_until_done`) come when nothing is waiting any more, so a data
  answer there is refused and only a report without data is consumed. A replayed
  batch is the exception, because its recording ran ahead of its own markers:
  there a data answer for a regular file is taken once, ahead of the request.

- **A push counts what it could not send.** `Sender#errors` mirrors
  `Receiver#errors`: a source the walk could not read, and one that could not be opened or read while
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
  meaningful on both ends: its pattern is refused when carrying a `..` or `-`
  (which `add_file` maps to our own standard input), and the file it names has
  to resolve inside the directory being walked, by `realpath` as well as
  textually. A leading `/` is the anchoring marker a stock client writes for
  `-F` (`: /.rsync-filter`), not an absolute path; this port accepts it and
  reads the name as an unanchored per-directory file, without stock's pre-scan
  of the parent directories above the transfer (#155). A parse failure in a
  received rule is reported without the line, because that line is file
  content. Locally supplied rule files (`-f`, `--exclude-from`, a rule file's
  own directive) keep their detailed errors and their freedom to name a path.
  One known limit: a directive inside a per-directory rule file is followed
  without the same confinement, because the file is read where it lies — a
  server sender reads those of the tree it is sending, which its peer cannot
  write, and a server receiver's delete scan reads those of the sink, which is
  rsync's own arrangement for the receiving side.

- **A clear rule does not survive the wire.** A `!` rule has no pattern, and
  the receiving parser ignores an empty line, so both openrsync and this port
  drop it in transit. That is faithful, not a bug to fix.

- **A pattern that opens like a command is one pattern on the wire** (#201).
  The text after a rule's command is the pattern whatever it opens with: an
  exclude of `- foo` arrives as an exclude of `- foo`, and an exclude of `!`
  (a `.w-` merge's `!` word, sent as `- !`) arrives as an exclude of the name
  `!`, not a clear. Measured with stock pulling at 29, 30 and 31. `Rules#read`
  adds such a pattern with `literal: true`, which skips the command probe.

- **Only a rule file has comments** (#168). `Rules#add_file` skips a whole
  line that starts with `#` or `;` (`comment_line?`), as stock's
  `parse_filter_file` does, and does so for `-0` too. `Rules#add` never does:
  a `--exclude`, `--filter`, `--include` or wire pattern beginning with `#`
  or `;` is a pattern (`--exclude='#*#'`), and `--filter='#x'` with no command
  is refused ("no rule command"), as stock refuses it. A word-split line
  (`w`, a `.cvsignore`, `CVSIGNORE`) has no comments: its words are rules.
  A `w` word is a rule of its own (#213, measured with `.w`): a merge-only
  letter is an invalid modifier (`-n`, with stock's words, #218), and so is any
  letter stock does not know after a command (`-k`, `-C,`, `exclude,k`, #220: a
  comma separates only after a long name or right after the one-letter command),
  a command followed by a blank has no pattern (`- n` is refused), a `!` takes no
  pattern (`!_` is refused), and only `_` joins a pattern to its command
  (`-_k` is an exclude of `k`).
  The words of a CVS list (`:C`, `-C`, `CVSIGNORE`) are patterns, so `- plain`
  is the patterns `-` and `plain`, and a word that is exactly `!` is the clear
  (#201, measured). A `-`/`+` merge's words are patterns too, but its `!` is a
  pattern: `.w- FILE` with `z ! plain` keeps `z` out. A clear in a CVS list
  retires only that list's names before it (`Rules#cleared?`): `--exclude=foo -C`
  still excludes `foo` with CVSIGNORE='!', and a `.cvsignore` still applies.

- **A carriage return ends a line of a newline-delimited file** (#178).
  `Rules#add_file` and `FilesFrom.parse_all` share `FilesFrom.each_entry`, which
  splits on CR as well as LF, as stock does: `plone\rq` is the rules `plone` and
  `q`, and a CRLF line keeps no CR. A rule line also stops at a NUL, and the rest
  of it is dropped. With `--from0` both bytes stay in the pattern or name, and a pattern from
  the command line or the wire is never split, so keeps its CR.

- **`--files-from` has no openrsync counterpart.** `fargs.c` and `flist.c`
  know nothing about it, so the behaviour follows stock rsync's documentation
  and `sanitize_path()`, measured: names stay relative to the source directory,
  leading slashes and surplus `..` components are folded away, and a trailing
  slash keeps asking for the directory's contents. A pull forwards the names to
  the remote sender NUL separated, told by `--files-from=-` and `--from0`, and
  writes them from a fiber so neither side fills its pipe. Below protocol 31
  the peer turns multiplexing off to read them as bare text, so
  `Receiver#forward_names` turns this side's framing off for exactly that
  window and back on once every name is out (`start_filesfrom_forwarding()`
  in rsync's `io.c`); at 30 a framed name list is read as a frame header and
  the peer aborts. Do not model the rest on the C; there is nothing to model
  it on. The remote-list shapes, the ordering and the two bounds are under
  "`--files-from`, and where its list lives"; three things there are this
  port's own and are listed below.

- **A `..` in a name that arrives over the connection is refused, not folded.** rsync
  cleans every `--files-from` entry with `sanitize_path()` at depth zero
  whichever side reads it, so a remote list holding `../hello.txt` transfers
  `hello.txt`; measured, on a push and on a pull. This port folds a list *file*
  the same way (those names are the caller's, and folding cannot leave the root),
  but a name that arrives over the connection is the *peer's*:
  `FilesFrom.parse_connection` refuses any `..` component with a `ProtocolError`,
  rather than silently sending a file the caller never named. Deliberate, and a
  stock-legal list that is not accepted. An absolute name and a doubled slash were
  refused too until issue 276 (next bullet). A `.` component is read as
  a relative-root marker, as a list file's is (`a/./b` is `b` under `a`, and a
  leading `./` implies the root), and it cannot escape.

- **Issue 276: a forwarded leading slash or doubled slash folds, as a list file's
  does.** `FilesFrom.parse_connection` folds them with `shape`,
  the fold a list file's names go through, so `/a/f`, `//a/f` and `a//f` are
  `a/f` below the transfer root, `/` and `//` are the root's contents, and
  `/etc/passwd` is `ROOT/etc/passwd`, never the system file. Measured against
  stock 3.5.0 as the server at 27, 28, 29, 30 and 31, with `-a`, `-r`, `-d`, `-L`,
  `--no-relative`, `--delete`, `--delete-after`, `--from0`, a `:FILE` list on the
  server, and `/./` markers with a leading slash: the tree, exit status and
  `--list-only` output (implied directories included) agree. A leading marker
  with nothing above it (`/./a/f`, `//./a/`) implies the root, as `./a/f` does;
  `shape` does that in the list file's path too, and not when a `..` follows
  the marker (`/./../a/f` is refused as a forwarded name, and `a/f` in a list
  file, as stock sends it). A `..` is still refused in every spelling, before
  the fold (`/..`, `//../x`, `a//../b`, `/./../x`). The name's length is checked
  on its bytes before the fold. Known differences, not fixed: `a/link/` (a
  trailing slash on a symlinked directory) is followed by stock and kept as a
  link by the port, before and after this change; `/./a/./f` is refused by
  stock's client (exit 4) when forwarded and transferred by the port (`a/f`),
  while its `:FILE` form agrees. A symlinked directory named in a forwarded name
  (`/a/link/secret`, `a/link/secret`) reads the file through the link, as stock
  does; this fold does not change that, and it is for the caller to decide.

- **A name list is bounded.** `FilesFrom::MAX_LIST` (16 MiB) and
  `FilesFrom::MAX_NAME` (the file list's own limit) are checked before
  anything is held: rsync streams a list of any length, this port holds one
  whole and forwards it, so a peer could otherwise pin memory with a single
  message. A name list *file* is bounded by its size before it is read.

- **The daemon spellings of a list are refused by name.** `rsync://host/module
  /file` and `host::module/file` both mean "a list in a module", and this port
  has no daemon: stock rsync quietly forwards the `module/file` tail to the far
  end and lets it fail to open it, which is not worth copying.

- **A single list leaves `--relative`'s implied parents out under
  `--no-implied-dirs`; a chunked one always names them.** The option asks the
  sink to keep its own attributes for the directories a path hangs off, and a
  single list says so by omitting them — which a receiving side refuses
  whenever a name's parent is not in the list, at 27 *and* at 30 and 31
  (measured: this side's single-list `--no-implied-dirs` push is answered with
  `RERR_PROTOCOL` by stock rsync 3.5.0 at every protocol, because stock's own
  sender only omits them below 30 and names them marked from 30 — so this
  omission is a defect of this side rather than a form stock accepts). A
  chunked list cannot omit them: a name below the transfer root has nowhere
  else to go, so they travel marked as carrying no content (`NO_CONTENT_DIR`,
  rsync's `FLAG_IMPLIED_DIR`), and that mark is the option's meaning at 30 and
  above — the sink leaves the attributes of such a directory to itself. Stock
  rsync does the same (`send_implied_dirs()` is not gated on the option while
  `inc_recurse` is on), and the entry and chunk counts are the same with the
  option as without it. The `.` an argument's `./` implies follows the same
  rule: a single list leaves it out under the option too (a name needs no
  parent of its own), and a chunked one names it. Only the client's receiving
  side, and a chunked push, are interop-tested against stock rsync for this
  option.

- **A pathname named twice is folded by the receiving side, whatever list it
  arrived in.** Stock rsync's sender names a path twice when one argument
  implies a directory another one names — `rsync -aR dir/ dir/file` writes
  `dir` twice in the first chunk and `dir/file` twice in the chunk of `dir`,
  and `-aR a/b/c.txt a/b` does the same for `a/b` — and its own receiving side
  clears the repeat (`flist.c`, `flist_sort_and_clean()`). Both readers here do
  the same: `FileChunks#fold` for a chunk, `FileList.settle_repeat` for one list.
  The copy that arrived first keeps the name, the repeat keeps its place in the
  index space (a wire index is a position in the list the peer numbered — in a
  chunk the chunk's own, one past which the next chunk starts, and in a single
  list the *sorted* position, which the peer's own list keeps for the repeat
  too), and everything that creates, dresses, reports or deletes a name skips
  it (`FileEntry#folded?`, folded into `Receiver#undescribed?`). Two copies of
  one directory fold by the marks a scan reads: the merged entry is a scan root
  (top and not implied) when either copy is one, and implied only when both
  copies are. So a bare name (`NO_CONTENT_DIR` alone) beside the implied parent
  of a file below it is neither, in either order, and `--delete` scans it only
  when a copy gives it content, as stock does (issue 208: the implied copy's top
  mark used to make it a root). Any named copy clears the implied mark, so a
  `-aR` sink takes the source's mode and stamp whichever order the two arguments
  came in (measured; the reversed order's directory takes the source's
  attributes too). A request or a hard-link
  reference that names an emptied index is answered with the copy that
  survived, and a
  single list's requests never name one: its fold leaves the survivor in the
  first slot of the run, which is the slot stock 3.5.0's own receiving side
  asks in (measured off the wire at protocol 27, in both argument orders —
  index 2 of the four a `-aR dir/ dir/file` list holds, and 3 of the five and 4
  of the six the two orders of `-aR a/b/c.txt a/b` hold, the repeats keeping
  their slots; asking the other slot of a run would name the copy a fold
  emptied). Measured against stock 3.5.0: the tree is the same, "Number of
  files" is the same (both copies count, as they do in the peer's own list — 4
  (reg: 2, dir: 2) for `dir/ dir/file`, 5 and 6 for the two orders of
  `a/b/c.txt a/b`) and one copy of the file travels, at 30 and 31 chunked and
  at 27, 30 and 31 with one list (below 30, or from 30 under `-m`,
  `--delete-before`, `--delete-after` or `--delay-updates`), in both
  directions — a stock client's push into this side's *receiving server* is the
  same reader and is not interop-tested here. Two shapes stay refusals for a
  chunked list: a repeat of an entry from an *earlier* chunk (a walk this side
  has already written, and no stock sender splits one name over two chunks),
  and a chunk marker naming a directory a fold emptied. A single list has no
  earlier chunk to guard and no marker, so neither has a counterpart there.

  A directory and a non-directory of one name are one name, and the directory
  keeps it whichever copy came first (`FileList.settle_repeat`). Stock 3.5.0
  does not refuse this: it sends both copies and keeps the
  directory: `rsync -a p q/` with a file `p` and a directory `q/p`, the same
  with a symlink or a fifo in the file's place, in both argument orders, in one
  list and chunked, at 27, 29, 30 and 31, with and without `-D`, `--delete`,
  `-n` and `-H`; `-aR link link/sub/f` with `link` a symlink does the same. The
  emptied copy is never created, so nothing is written through a symlink a peer
  names beside a directory. A hard-link follower of an emptied copy takes that
  copy's fields and is not linked (`HardLinks.build` links only to a name a
  regular, kept entry holds), which is what stock does. The chunked sender
  admits one copy of each kind per name (`LocalTree::Walk#admit?`), so both
  copies travel as stock's do, and `--list-only` prints the directory alone
  (`Sender#listing_shadowed`, as stock does). Neither listing shape
  prints the repeat: `Listing.write` skips a folded copy, so
  `-aR dir/ dir/file` at 27 prints the entry once, as stock does, while stock's
  own stats still count both copies. This port's own *chunked* sending walk describes
  such a name once, so a chunked push is the two entries; its single-list walk
  does not — measured, `-aR dir/ dir/file` at 27 is `dir`, `dir/file`,
  `dir/file` (3 entries) and the two arguments reversed is 4 — which a stock
  receiver folds the same way, and which a port receiving *server* folds now
  that one list folds too.

- **A missing named source whose parents are missing too.** Both sides send
  nothing for the argument and both report it as vanished: the sender sets
  `IOERR_VANISHED` (2) in its list's closing word and counts it in
  `#vanished` rather than `#errors`, and a receiving side records the bit
  (`Receiver#vanished?`) and carries on with the rest of the list instead of
  stopping on it, settling exit 24 when nothing else failed and 23 beside a
  general error (measured against stock rsync 3.5.0 at 27, 30 and 31, in both
  directions and both list shapes). With `--relative` this is the shape of
  `-R --delete-missing-args zzz/nope.txt` where `zzz` is not there either. In a
  single list the typeless entry still travels and the sink's copy is deleted;
  in an incremental list nothing travels. See "`--delete-missing-args` places a
  typeless entry" above.

- **`--delete-during` deletes after the transfer on a pull.** openrsync
  interleaves the scan with the uploader's per-directory state machine. This
  port has no uploader, so on a *pull* the scan runs up front and the deletions
  land at the end; the entries reached are the same. A chunked pull from 31 is
  the exception (issue 286): it decides each directory as its chunk retires, as a
  push does. The receiving side of a *push* does not have this: it decides each
  directory's removals as its chunk retires (`Receiver#delete_chunk_directory`), removes them then under
  `--delete-during`, and holds them to the end of the transfer under
  `--delete-delay`. A single list (`--no-inc-recursive`, and protocols 27 and
  29) is different on a push too: its `--delete-during` names are removed after
  the transfer, so `*deleting` comes last where stock prints it first. The root's
  own line is right there, since it is compared before its names go. Moving the
  removal ahead of the transfer was tried and not kept: it removed backup copies
  inside a directory the list names as a special file, which stock keeps
  (`bin/fuzz srv 5268`, `-a --no-inc-recursive --delete-excluded -b`). A
  single-list *pull* does the same, as described here. `--delete-before` and
  `--delete-after` keep their timing, and so does `--delete-delay` on a pull. An
  unqualified `--delete` carries no timing, so it goes out as the one the
  protocol settles it to (`DeleteMode#settled`): `--delete-before` below 30 and
  `--delete-during` from 30, where the reference's own server reads the bare flag
  as a during-run (`compat.c:683`). Spelling it out is this port's choice —
  stock's client writes the bare word and lets its peer settle it — and both ends
  then agree by construction. `--delete-excluded` on its own names the same
  untimed timing, so it is settled the same way, and it asks for the scan here as
  well as there, since stock rsync reads that flag as a delete transfer. On a
  chunked *pull* below 31 an unqualified `--delete` deletes once the last chunk is
  in (`Receiver#run_chunked`), because that is the first moment the whole list is
  in hand, and nothing a chunk describes is up for deletion, so the entries reached
  and the tree left behind are the ones an up-front scan would have taken. From 31
  the pull decides per directory as its chunk is handled (issue 286), as a push
  does.

- **A subdirectory's own line comes before its removals on a push (issue 245).**
  A directory's line is sent with its entry, in the chunk that names the
  directory, so it is printed before the chunk that holds the directory's
  names retires and its extraneous names go. Stock prints a directory's line
  after its own removals under `--delete-during` (subdirectory whose time
  differs, extraneous name in it, measured at 30 and 31: `*deleting sub/z2`
  came before `.d..t...... sub/` in six runs of six). Under `--delete-delay`
  the port's order is stock's, since the removal waits for the end. The root's
  line is not
  affected: it comes after the root's own removals, as stock's does. Also, the
  order of a subdirectory's removal against the root's files is a race in stock:
  it came before the root's files in five runs of six for a subdirectory whose
  time matches, and in four of six for a read-only one. The port puts it after
  the root's files, which is the other of stock's two orders. The same lines and
  the same tree result.

- **`-8` is not `--dirs`.** openrsync `fargs.c` emits `--dirs` for `bit8` as
  well as `-8`; `-8` is `--8-bit-output` and `--dirs` is `-d`, so the duplicate
  is an upstream bug and this port sends only `-8`, in line with the
  "what the C meant" policy above.

- **The remote command line has two parses.** Our own argv keeps one element
  per entry, but ssh space-joins the words from the remote program onwards and
  the remote login shell splits them again, so those words are validated
  (no control bytes, no option-shaped path or option value) and shell-quoted
  there. A path is quoted as stock quotes it (`ServerArgs.quote_remote_path`),
  which leaves its wildcards to the remote shell; the rest is quoted whole.
  A `--` guard goes in front of the host only when the command really is ssh,
  since a custom `-e` command need not understand it.

- **The walks have no `fts`.** `Delete`, `LocalTree` and the sending walk
  walk their trees themselves instead of porting `fts`: `-x` is one device
  comparison per directory rather than an `fts` flag, and where `fts` gives the
  reference a depth-first order that interleaves a directory's entries with its
  subtrees, this port lists a directory's entries and then enters its
  subdirectories. Both sides sort the list before anything names a position in
  it, so only a `--list-only` listing shows the difference (its lines are the
  same, in a different order). A directory is only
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
  was read from keeps its own `..`; only the name on the wire is folded. A
  `./` in front of a path is folded the same way, and what it leaves behind is
  an *implied parent* rather than noise: `./name` names the transfer root, so
  the list carries a `.` entry for it (`LocalTree.implied_dirs`). A `/./`
  inside the path is the reference's relative-root marker instead, and only the
  *first* one splits: everything above it names the directory the transfer is
  rooted at on this side and only what follows it travels, so `rsync -R a/./b/c`
  sends `b` (implied) and `b/c`, `././a` travels as `a` with no root implied,
  and `a/././b/c` leaves `./b/c` behind — a leading `./`, so the root *is*
  implied, describing the directory above the marker. `a/./` leaves nothing to
  travel, which makes the argument the transfer root itself.
  `Steps#relative_root` / `#relative_path` are that split (measured at 27, 30 and
  31); the local path an entry is read from still keeps the marker, only the
  wire name is measured from it.

- **Whole-file and delta both work.** The receiver sends real block checksums
  when a copy exists, and the sender matches them, except under `-W`
  (`Options#whole_file`, on either side): then it offers an empty block set
  and the sender sends the file whole, as stock does. Measured against stock
  3.5.0 at 27, 29, 30 and 31, push and pull, with `--inplace`, `--partial`,
  `--no-inc-recursive`, `-H`, `--delete`, an empty destination, and
  `--compare-dest`, `--copy-dest`, `--link-dest`, `--fuzzy` (the same trees and
  exit statuses; the CLI prints nothing and has no `--fuzzy`). `-W --append` is
  refused by both, with the same message.

- **Extended attributes are rsync's, not openrsync's.** openrsync carries none
  at all, so the block and the request round follow stock rsync's format (see
  "Extended attributes" above) and one thing is this port's own: a name the
  sender did not send is only deleted from the namespaces this side may write —
  never `system.*`, and nothing outside `user.*` without root — so a file
  system's own attribute is not `-X`'s to take away. A followed symlink
  (`-L`, `-k`) carries its own
  attributes rather than its target's, because the walk reads them with
  `llistxattr` the way rsync does.

- **The delta's geometry is bounded at both ends.** A block prologue sizes the
  sender's window and the receiver's block buffer, so `BlkSet::MAX_BLOCK_LEN`
  (512 MiB below protocol 30, rsync's `OLD_MAX_BLOCK_SIZE`),
  `BlkSet::MAX_BLOCK_LEN_30` (128 KiB, rsync's `MAX_BLOCK_SIZE`) and
  `BlkSet::MAX_BLOCK_COUNT` (16M) are checked by both wire-side parsers before
  anything is allocated. `BlockBuilder.block_length` uses the same
  per-protocol ceiling, so the list this side sends is one this side would
  accept; openrsync has neither bound and `calloc`s whatever it is told. The
  C's ack reader (`blk_send_ack()`) skips every check that involves a zero
  block length, and the goldens captured from it pin that leniency; the shape
  is refused again where the ack would be served, before any block is read.
  A prologue with no blocks and a nonzero remainder is refused on both wire
  paths, since its append prefix would be negative.
  The count and length bounds alone still leave the geometry the peer's to
  choose, and the widest shape they allow -- `MAX_BLOCK_COUNT` blocks of the
  protocol's longest -- describes 2^41 bytes at protocol 30 and more below it,
  whatever the file is, so on a push a hostile receiver could make the sender
  read a list and hold an array of blocks no transfer of the file asked for
  needs (finding CP-3). The sender therefore names the file's size to
  `BlkSetReader` (`BlkSet.check_size_consistency`), which refuses at the
  prologue -- before a single block row is read -- a geometry whose described
  total (`BlkSet.prefix_length`, which accounts for the last partial block and
  the remainder) stands more than `BlkSet::SIZE_FACTOR` (16) times the file's
  size plus `BlkSet::SIZE_SLACK` (64 KiB) past it. The bound is generous
  because the list describes the peer's own copy of the file, which is its
  size plus or minus whatever changed between runs; a copy that grew or
  shrank by a factor is read, and only a geometry wildly past the file is
  refused. A reader that is not named a file size (a library caller, or a role
  that does not hold one) keeps the bounds alone. `spec/block_list_size_spec.cr`
  pins the refusal and the shapes that still read.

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

- **A relative `--temp-dir` is below the sink, and a link there is refused
  (issue 251).** Stock reads a relative `--temp-dir` from the destination, and
  so does this port. Measured against stock 3.5.0 at protocols 27, 29, 30 and
  31, push and pull, for a destination that exists, a single file to a new name
  and into a directory: a missing directory is refused with "The temp-dir does
  not exist: t" after the list is in and after the destination is made, exit 1
  (a push below protocol 31 exits 12, stock and port alike), and the same with
  `-n`, `--inplace` and `--delay-updates`. `--delete` (during, or
  before) removes a directory the source does not have, and the transfer then
  fails with 23 as stock's does; `--delete-after` and `--delete-delay` remove
  it after, and the run completes. Where stock follows a link at that name, this
  port does not. A peer can send a link where the directory is, in the same run
  (`a -> /outside` sorted ahead of the files, over an empty directory `a`) or in
  an earlier one. Stock then builds its temporary files outside the sink and
  leaves three of them there when the rename fails (exit 23). Here a link below
  the sink is refused at the start (exit 1, the message names the directory,
  `Receiver#check_temp_dir!`), or, in the same run, before the next temporary
  file is created (`Receiver#guard_temp_dir!`: a `ProtocolError`, exit 2, nothing
  written outside). The walk is the one the holding directories use (issue 83).
  An absolute `--temp-dir` is not changed, a link in it included, since the
  caller named it. A `..` in `--temp-dir` is refused when the option is read
  (exit 1, nothing written); stock refuses each file with `mkstemp` EINVAL and
  exit 23, and makes the destination first.

- **`--fake-super` is rsync's, and it changes no wire bytes.** The file list is
  identical with and without it, so `FileList::Options` knows nothing about it;
  what changes is what each side does with the stat. A *sending* walk reads each
  name's `user.rsync.%stat` and describes the stored owner, mode and device
  (`Xattrs::Stat`, measured off stock rsync 3.5.0: `<octal mode with type bits>
  <major>,<minor> <uid>:<gid>`) instead of the real ones, and a described symlink
  takes its target from the regular file a fake-super sink stores it in. A
  *receiving* side writes the attribute when the landed stat differs from what
  the sender described and removes it when they agree, masks the mode to `0777`
  (a stored `4755` lands as `0755`, the setuid bit living in the attribute),
  never `chown`s, and turns a fifo, socket, device or symlink into an empty
  regular file plus the attribute, which is exactly what stock rsync leaves
  behind, except that a fifo or socket already at its name is kept and gets its
  attributes, as stock keeps it (issue 196; a device node takes the same test,
  which could not be measured as a normal user). A malformed attribute stops
  the run rather than being guessed at, and nothing reads it unless the option
  says so: a foreign `user.rsync.%stat` never becomes an owner, mode or device. **The flag never travels** — stock rsync
  puts no `--fake-super` and no `-X` on the peer's command line, so `ServerArgs`
  writes neither, and the server role meets the option only through the
  `-M--fake-super` a client can pass. `-XX` is *not* a spelling of it: a doubled
  `-X` copies rsync's own names as data, and rsync refuses the two together,
  which this side does too. The ACL half is `rsync.%aacl`/`%dacl` and lives in
  "Access control lists" above; it is stored and read in both roles. Three
  things about it are this port's own. A stored object word that is neither a
  permission nor `NO_ENTRY` is refused, where stock rsync reads it into its ACL
  and lets `pack_smb_acl()` write whatever the kernel makes of it — measured: a
  `0x90` word silently became a different mask, which is a change to a file's
  permissions nobody described. A value past `Acls::MAX_STORED` is refused
  before it is read, where rsync reads whatever the file system hands it. And
  the group word a stored access ACL's mask is compared against comes from the
  entry's mode, where rsync completes the *sink's* own ACL from the mode the
  file landed with: the two agree on every re-run of a fake-super transfer,
  which is where the comparison decides anything. One measurement rule for
  anyone adding a spec here: a *local* `rsync -aA --fake-super src/ dst/` puts
  the option on both ends of one command line, so its sender reads the stored
  ACL instead of the kernel and an ordinary source's ACLs never travel at all.
  A reference sink therefore needs `--fake-super` on its receiving side alone.

- **A fake-super sink is measured against stock rsync from four more sides.**
  Each was verified at 30 and 31 in `spec/interop_fake_super_spec.cr`, and two
  of them closed a defect.
  - **An in-place write corrects the attributes it finds rather than losing
    them.** `--inplace` spends the destination, so the `%stat` and `%aacl` a
    fake-super sink already carries survive the write and are what the run has
    to put right: stock rsync 3.5.0 replaces a `%stat` its sender's description
    disagrees with, replaces a `%aacl` that differs with the blob the run would
    store, and keeps the inode. Measured over a sink planted with a stale
    owner, a stale mode and an ACL with a named entry, this side's sink and
    stock's are the same bytes and the same permission bits afterwards.
  - **A second run writes nothing and reports nothing.** rsync's generator
    compares a link's target and calls `set_file_attrs`; this port used to
    delete and rewrite a fake-super link's placeholder on every run, which gave
    the sink a fresh inode each time and printed `cL.........` in `-i` for a
    link nothing had happened to. `Receiver#placeholder_settled?` (and
    `#link_settled?` for a real link, which had the same churn) skips the
    creation while the metadata still goes on.
  - **The `-i` report compares what the sink *describes*.** A fake-super sink
    keeps an owner, a mode or a device it could not apply in `%stat`, and
    rsync's `itemize()` reads that attribute back (`get_stat_xattr()`) before
    it compares. Comparing the name's own stat instead reported `p` on every
    run of a key setuid file and on a sticky directory, which is three lines
    stock never prints. `receiver_itemize.cr#held_mode`/`#held_owner`
    /`#held_group` ask the stored stat first. Measured, `-i` and stock's own
    `-i` agree column for column and name for name on the first run and on the
    second.
  - **The server role is a fake-super receiver when a client says
    `-M--fake-super`.** No spec reached that route before, because the option
    never travels on a command line this port builds. Measured: a stock client
    pushing `-aX -M--fake-super` at this side's server leaves the same names,
    attributes and permission bits as a stock `rsync --fake-super` receiving
    server of the same source.
  - **One removal difference is deliberate, and narrow.** rsync's `-X` pass
    removes every attribute name the sender did not send, and the only name it
    spares under fake-super is `%stat` (`xattrs.c`: `am_root < 0 && name ==
    XSTAT_ATTR`); this port protects `%aacl` and `%dacl` as well, through
    `Xattrs::Policy#removable?`. It shows only where the ACL pass then writes
    nothing: a *transferred* name whose stored `%aacl` already equals the value
    the run would store (the inert four-`NO_ENTRY` blob) has that attribute
    removed by stock rsync and kept here. Measured both ways at 31
    (`--fake-super --inplace` over a planted sink); where the stored blob really
    differs both sides end with the same re-written blob, and a name the run
    does not write keeps both attributes on both sides. The ACL the file has is
    the same either way — only the attribute's presence differs, and a
    fake-super backup is better for keeping it.
  - **An unchanged `%stat` is not rewritten.** Stock rsync 3.5.0 does not
    reach the write on a re-run that changes nothing (measured: a second
    `--fake-super -a` over an unchanged setuid file — stored
    `104755 0,0 1000:1000`, landed `0755` — makes no `*setxattr` call at all),
    but the moment a run reaches `set_file_attrs()` for any other reason — an
    mtime-only update is enough (measured: the same file with only its stamp
    moved, and again after a mode change to `2755` with only the stamp moved)
    — it writes the identical `user.rsync.%stat` through an open descriptor
    (`fsetxattr(fd, "user.rsync.%stat", "104755 0,0 1000:1000", 20, 0) = 0`),
    moving the name's ctime for nothing and undoing the chmod skip that
    keeps an unchanged mode's ctime put. This port compares against the
    stored attribute instead (`Xattrs.write_stat`, the way
    `Acls.store_path` skips an unchanged ACL blob), so a re-run over an
    unchanged description leaves both the bytes and the attribute's ctime
    alone (`spec/fake_super_stat_skip_spec.cr`). The stored value is the
    same either way — only the redundant write is skipped.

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
  (`!inplace_sizing || total_size > size_r`). The append path reserves and
  flushes like the in-place path. If the extending fallback cannot trim the
  file back to the length it had, the failed rollback raises `WriteFailure`
  instead of returning false with the file left extended.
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

- **A file list is held to a memory budget.** A list has no length on the
  wire, so the entries of one list (or of every chunk of one incremental
  transfer, which share one budget) are charged as they arrive:
  `FileList::ENTRY_BYTES` (768) plus `NAME_FACTOR` (3) times the name's bytes,
  refused when the total would pass the ceiling. The charge is taken after the
  name is read and before the entry object exists; a refused entry costs one
  name of at most `MAX_PATH` bytes. The refusal names the figure exceeded and
  says `--max-alloc=SIZE` raises it.
- **The ceiling is `--max-alloc` itself** (`FileList.list_ceiling`): a peer's
  file list is never charged more memory than one allocation the connection
  already allows, whatever the host's physical memory is — a 32 GiB host does
  not give a peer a 16 GiB list. `--max-alloc=0` asks for no limit, and a peer
  must not be able to fill memory just because the limit was turned off, so 0
  gives `LARGEST_CEILING` (4 GiB). The bound stays: a hostile peer cannot take
  more than that. Before issue 176 the limits were 1,048,576 entries and 64 MiB
  of names for one list, and 4,194,304 and 256 MiB for chunks; stock has no
  such count, it bounds each allocation by `--max-alloc`.
- **Memory of a file list, measured (issue 176).** Peak `VmHWM` of the process,
  with about 8 MB idle subtracted for the server figures. Port, 12-byte names:
  sender of one list 510 bytes an entry (120,005 entries: 66 MiB; 1,020,035:
  494 MiB); receiver of chunks 594 bytes at 1,020,035 (586 MiB), 607 at
  510,018, 690 at 120,005. Port, 197-byte names, receiver: about 1,000 to 1,110
  bytes an entry. Port client pulling 5,010,168 names from a stock server
  (chunked, dry run): peak 2.13 and 2.48 GiB in two runs, 455 to 530 bytes an
  entry. Stock 3.5.0,
  12-byte names: 49 to 58 bytes an entry (510,018 entries: 32 to 36 MiB);
  197-byte names: about 250. The port costs about ten times what stock does
  per entry, so its honest limit is lower than stock's. The charge (804 for
  12-byte names, 1,359 for 197-byte names) is above the port figures.
  Consequences with the ceiling at the default `--max-alloc` of 1 GiB: roughly
  1.3 million 12-byte names pass by the charge, and a larger list needs
  `--max-alloc=SIZE`. Measured with a
  test build whose reader held 4,096 frames: a receive of 1,335,506 names of
  11 bytes was refused with a 1 GiB ceiling, peak 839 MiB; the 16-frame build
  gave the same figures on the lists that finished.
  Verified end to end (before the ceiling was tied to `--max-alloc`; the same
  pull now needs `--max-alloc=8g`): `port-cli -rLn` pulling 5,010,168 names
  (one 30,000-file directory and 167 symlinks to it) from a stock server,
  default options, exit 0. The refusal over the ceiling is covered by
  `spec/receiver_fix_spec.cr`, which injects a small ceiling and sets a small
  `--max-alloc` on the wire to prove the ceiling is that figure and not half
  the machine's memory.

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
  default is rsync's own `%i %n%L`. The log file keeps its own format; rsync's
  two sinks are two formats.
- **A push tells its peer only whether it wants itemized output.** rsync's own
  comment is the whole contract ("The server side doesn't use our log-format,
  but in certain circumstances they need to know a little about the option"), and
  its reduced hint was measured: `--out-format=%i%n` asks the peer for
  `--log-format=%i`, a format with `%o` and no `%i` asks for `--log-format=%o`,
  one with neither asks for `--log-format=X` when the run is not verbose, and a
  pull asks for nothing, because its peer sends and never reports.
- **Below 29 a receiving server prints its deletions only when asked** (issue
  206, measured with rsync 3.5.0). `deleting NAME` (or the line a log format
  gives) goes to the client when the client passed `-v`, a log format (`-i` and
  `--out-format` both send one) or an `--info` level for `DEL` or `ALL`. `--delete`
  alone, `-n` alone and `--info=nonreg` print nothing. From 29 the names are
  messages (`announce_deletion`) and the client prints them by its own verbosity.
- **Below 29 a receiving server also names, under `-v`, what its dry run would
  create and what a real run changes** (issue 203, measured with rsync 3.5.0).
  It sends `NAME/` for a directory a dry run would create, and for a new directory
  of a real run whose time is set (not with `-O` or `--no-times`). An existing
  directory is named, in a dry run or a real one, when its time or attributes
  differ from the sender's (a removal inside it moves its time, so `./` appears
  with `--delete`). It also sends `NAME -> TARGET` for a symlink a run creates or
  replaces, `created directory PATH` for a destination it makes, `deleting in NAME`
  under `-vv` for a before- or after-run, once for each listed top-level directory
  (`.` for the transfer root) in the list's order, each before its first removal
  (every protocol, measured at 27 to 31; a listed `src/d` is `deleting in d`),
  and the removal lines of a missing argument. `-i` and `--out-format`
  name none of these. Still left out: the `./` line of a destination a real run
  makes at 29 and up (not measured again for issue 270), and the order of the
  directory lines at 30 and up.
- **Issue 270: four lines the server left out are said**, measured with rsync
  3.5.0 as a push at 27, 29, 30 and 31, and as a pull. `cannot delete non-empty
  directory: NAME` for a directory a protect rule keeps (`Delete.apply`'s `kept`;
  at every verbosity, not counted, silent under `-q`). `created directory PATH`
  when `-v`, `-i` or `--info=name` asks, and `--mkpath` says `created N
  directories for PATH` for the run's own directories. Under `-vv` (or
  `--info=name2`, and from 29 not with `-i`): `delta-transmission enabled` before the names
  (`... disabled for local transfer or --whole-file` under `-W`), and
  `NAME is uptodate` for an unchanged regular file, symlink, special or linked
  follower, not for a directory. A name whose mode, time or owner alone is set is
  said bare (`NAME`), a link and a special too (`attributes_only?`); for the same
  reason a link that only takes a new time is not named `NAME -> TARGET` below 29.
  From the sender, after its last file phase,
  `total: matches=N  hash_hits=N  false_alarms=N data=N` (`BlkMatcher`'s
  `blocks_matched`, `hash_hits`, `false_alarms`, and the literal bytes). Not
  done: `-vvv`, and the rest of issue 272 (below).
- **Issue 277: a refused name is not "is uptodate", and a name given twice is said
  removed.** Measured with rsync 3.5.0. A regular file, symlink or special whose
  name a non-empty directory holds, with no `--delete`, `--force` or delete timing,
  is refused (exit 23) and earns no `is uptodate` line. Under `-vv` the refusal
  line and `cannot delete non-empty directory: NAME` come in stock's order: a
  receiving server says the refusal first from protocol 29 and `cannot delete`
  first at 27; a stock client that receives says `cannot delete` first at every
  protocol (`say_refused_way`, `make_way!`, the special path in `Receiver`). Only
  a run that deletes or forces could refuse a way by a held name; any run can by
  a non-empty directory (`pending_way?`, so its line waits for settlement). A run
  that neither deletes nor forces looks for that only when "is uptodate" lines are
  asked for: it costs a `stat` for each file.
  A list that names a repeat (`rsync -avv s/d s/d h:t/`) makes the receiving side
  say `removing duplicate name NAME from file list (N)` at `-vv` (not `-v`, not
  `--info=flist2`), one line per removed copy, in the sorted list's order. The
  receiver says it, not the sender: stock's receiver prints it when a stock sender
  pushes to it, and a stock client prints it when it pulls. `N` is the copy's
  position in the sorted list: from 0 at 27 and 29, where the list is one piece
  (`d d` gives `d (1)`, `d/f (3)`, `d/in (5)`, `d/in/g (7)`, because the children
  repeat too); from 30, where the top-level chunk starts with the transfer root
  that the wire does not name, so `d d` gives `d (2)` and `f f` `f (2)`, and a
  child chunk counts from the wire index (`FileChunks#sort_chunk`,
  `FileList.each_repeat`, `FileList#sort_by_name!`). Measured as a push to this
  port at 27, 29, 30 and 31 with `-avv`, `-avvn` and `-avvi` (`d d`, `d d d`,
  `f f`, `a/d b/d`); the same lines as stock except below. Not matched: `d d d`
  at 30 and 31, where stock says each child's repeat twice and this port once;
  a pull from this port as the sender at 31 says nothing (the port's sender merges
  a repeated top-level name, `Walk`'s `merge_described`, so the list it sends has
  one copy; stock sends two, and the tree is the same); a regular follower whose
  own name holds a non-empty directory gets stock's second pair at its link and a
  first one at its turn, this port only the one at its link (the follower's way is
  decided at the link); the order of the refusal lines against the other names'
  lines (a changed name is said before them here, after them in stock, as in the
  base build, and the root's `./` as in issue 272). Not measured: an unwritable
  directory refusal (stock writes into a 555 directory as its owner, so none was
  made as a non-root user), and the port client's own lines, which this port's
  command-line client does not print (it passes no verbosity, see the CLI note
  under issue 272).
- **Issue 272, in part: `NAME exists`, `not creating new file`, the unchanged
  items under `-vvi`, a new special named under `-v` at 27.** Measured with
  rsync 3.5.0 as a push to this server, at 27 to 31 (`left_out_said`,
  `unchanged_items_asked?`, `below_29_name` in receiver_itemize.cr):
  - `NAME exists` for a name `--ignore-existing` leaves alone (the sink holds
    it, and it is not a directory) and `not creating new file "NAME"` (or
    `directory`) for a name `--existing` leaves out, both only at `-vv`
    (`--info=name2` does not say them), with `-i` too, nothing at `-v`. They
    come in the list's order with the "is uptodate" lines (`emit_said` now
    keeps each name's uptodate line and its name below 29 in list order).
  - Under `-vvi` from 29 a name nothing changes for is sent as an item (flags
    alone, no transfer request), as `-ii` does: stock's rule is `-ii`, or `-i`
    with `-vv` (`--log-format=%i`). Not counted as transferred; the counts of
    `--stats` and `--remove-source-files` match stock. The byte totals of
    `--stats` do not: the items cost more bytes than stock's (one file: sent 83
    against stock's 80, received 60 against 53; base sent 73 and 46).
  - Below 29 under `-v` a special this run makes is named (`NAME`, as a new
    file is), at 27 and with `-n` too.
  - Still differing from stock: the order of directory lines against the
    file lines (the root's `./` at 29; `NAME/` and `not creating new directory`
    at 30 and up, and `sub/x exists` against `d1/` at 31, where stock prints the
    directory last). Measured with the lists above, not all cases.
  - The `--max-delete` skip count (`Delete.apply`, `kept_under_cap`): a
    directory the scan keeps that the cap comes too late for is one skip when it
    is not a top directory, as stock counts a nested kept directory (measured
    with `--filter='P keep'` at 27, 30 and 31, every timing, caps 0 to 6: the
    counts and the names match).
  - A dry run says a nested kept directory `deleting NAME/` without a cap, or while
    the cap has room at its turn (`dry_room_for_kept?`), and counts it against the cap, as
    stock does (measured at 27, 30 and 31, `-n` and `-b` too, every timing,
    caps 0 to 6: the counts and the names match).
  - `[generator] protecting file|directory NAME` placement (`protects_by_entry`,
    `Delete.apply`): stock tells a directory's protected names before anything
    under that directory is deleted, the nearer directory first, then in the order
    its entries are read (readdir, measured on tmpfs). A protected name's line is
    told before the first candidate under its directory and the deletions keep
    their order. Measured with rsync 3.5.0 at 27, 30 and 31 over four layouts,
    every timing and `-n`: the same lines in the same order (96 cases). Trees at
    `-a`, `-av` and `-avv` equal, 64 cases with `-b`, `-n`, `--max-delete`.
  - `cannot delete non-empty directory: NAME` under `-b` (`Delete.apply`,
    `left_behind`, `held_directory?`): a non-top directory a removal left behind
    that still holds a directory the run left behind is named a second time, as
    stock names it (`top/keepd` when `top/keepd/q` is kept); the top one and the one
    below it are named once. Measured with rsync 3.5.0 at 27, 30 and 31, every
    timing, `-n` and `-b --max-delete`: the same names and counts, and the same
    trees at `-a`, `-av` and `-avv`.
  - `[sender] hiding file|directory NAME because of pattern P` at -vv on a pull
    from this port as the sending server (`Rules#hiding_pattern`,
    `Rules#notice_hiding`, `Sender#report_hiding`): the notice is set on the
    sender's rules only when the run says its names, and `hidden?` is the one
    place the walk asks, so a name is told where the list leaves it out, once per
    occurrence (stock tells a name given twice twice). A built-in CVS list's name
    is `[global CVS]`, a per-directory `.cvsignore` name is `<rule from a file read
    earlier> [per-dir .cvsignore]`, and `--delete-excluded`, `-m`, `--files-from`,
    `-R`, symlinks and protocols 27 to 31 match stock (measured line for line, 90
    combinations of options and protocols on pulls). An absolute `--relative`
    argument with no `/./` marker keeps its leading slash in the line, as stock
    says it (`/tmp/x/a/f.o`); the match and the wire name have none
    (`Rules#note_absolute_root`, `Rules#notice_name`, `Steps#note_absolute`).
    Measured: a relative source, the marker form, `-R` with a directory and with
    a `/.` argument, and two arguments, same lines as stock. Not done here: two arguments given in
    reverse order, or `-m` with several arguments, come out in the order given,
    which stock does not do (the base build has the same order; the file-list lines
    come out in that order too, so the hiding lines follow the transfer's order).
    A `--files-from` list in any order matches stock's hiding lines, without `-r`
    and at 27, 29 and 31. With `-r` and a list that names a file under a directory
    the list also names a sibling of, stock walks the implied directory when its
    first child comes up, so a hidden name of that directory is told there, while
    the port tells it at its own list entry (measured with `c/k7`, `a/sub/k3`, `b`,
    `a/k2`: stock's order `a/k2` before `b/k5`, the port's after; stable in 6 runs).
  - A `--files-from` list that reaches a directory twice tells that directory's
    hidden names once, as stock does under incremental recursion (`i` in the
    compat letters): `Rules#listed_hidden` is set by `LocalTree.from_list` only
    then, and `collect`'s child check passes `once:` to `notice_hiding`. Without
    `i` (`-m` drops it, so the list is sent whole) stock tells them twice, and so
    does the port; an argument given twice is told as before. Measured at 30 and
    31 with `-r`, `-m`, `--delete` and `-n` over five lists (`.` with `a/`, `a/b`
    with `.`, `a/b/` with `a/`, `a/` with a file it holds): the same counts as stock.
    Not matched: the order. Stock prints a list's hidden names in reverse-sorted
    walk order (`top.o a/f.o a/b/h.o`); the port prints them in the order its list
    names them (`a/f.o a/b/h.o top.o`), as the base build does.
  - `backed up NAME to COPY` at -vv on a receiving server under -b (`Delete.apply`'s
    `backed_up`, `Delete#remove`, `Delete#say_backup`, `Receiver#backed_up_notice`):
    said once a copy is made, before the removal's `deleting` line; a dry run says
    it too (stock does, though it makes no copy); a copy of a backup is removed
    without one, and a directory has none; a cap that stops a removal, and a copy
    that fails, say nothing. `COPY` is `Backup#copy_name`: `d/g~`, `d/g.old`, or the
    `--backup-dir` as given with the name (`bk/d/g`, or the absolute form). Measured
    as a push to this server at 27 to 31, with -b, --backup-dir (relative and
    absolute), --suffix, --max-delete and -n: the same lines in the same order.
  - `(new) backup_dir is NAME` at -vv on a receiving server, first among the lines
    (`Backup#named_line`, told from `Receiver#build_backup`): `(new) ` when the
    directory is not there yet, the name as given without trailing slashes. Measured
    as a push at 27 to 31, with and without `-n`; a pull's client says none of it.
    `-v` says none. Measured at 27, 29, 30 and 31 (the line is the same at each).
  - `backed up NAME to COPY` where a directory takes a file's place, and where a
    transfer replaces a regular file, at -vv under -b or `--backup-dir`: said by
    `Receiver#tell_backup_copy` from `keep_or_refuse` once the copy is made (not for
    a copy of a backup). Measured as a push at 27, 29 and 31 (a directory over a
    file: the copy before the directory's line, `x~` and `bk/x`; a single file over
    a file: the same as stock). Not done, see below: a link's order, and several
    overwritten files.
  - Not done, with the reasons (the rest of the list in issue 272 is above):
    - `Deletions stopped due to --max-delete limit (N skipped)` with
      `--delete-after` and `--delete-delay` under a cap. At 27 and 28 stock prints
      it last, as the port does. At 29 to 31 stock prints it first, before the
      after or delay pass's `deleting` and `cannot delete` lines (measured with the
      stock client's stdout and stderr unbuffered, `stdbuf -o0 -e0`; the summary is
      an error message from 29). The port knows the skip count only when the pass
      has ended (`Delete.apply`), so moving the line first would mean holding the
      pass's own lines back until then, which changes the receiver's output across
      the whole pass.
    - The arrow lines `NAME => LEADER` when there are several, at 27 to 31: their
      order and their place among the file lines come from when and in what order
      `link_followers` makes the links, which is the link timing being merged
      (issue 269), so they are left as they are.
    - `backed up NAME to COPY` in a dry run (`Receiver#dry_backup_line`,
      `dry_directory_copy`, `Backup#would_copy?`): a dry run says the copy a real run
      would make, and makes none, for a directory over a file, a link over a file or
      a link, and a file over a link (said before its line), under `-b` or
      `--backup-dir` at -vv; a file over a file says nothing, as stock does. Measured
      with `-n` at 27 to 31 with one or two names: the copy lines match stock (the
      directory lines at 30 and up do not, above). A directory's
      copy comes before its own line at 27 (said with the line), and from 29 in the
      step before the transfer's lines. With `--backup-dir` and times kept (`-t`, not
      `-O`) at 30 and 31, stock says a directory's copy twice, and so does the port,
      only under incremental recursion: with `--delete-after`, `--delete-before` or
      `--no-inc-recursive` (stock runs those without it) it says it once, as the port
      does now (`Session#inc_recurse?`; measured with `--delete`, `--delete-during
      --max-delete=1`, `--delete-delay` and the others, and with `-O`,
      `--omit-dir-times`, `-b` and `--no-times`, which say it once, as stock does).
      Not matched: several replaced names in one dry run, where stock's order of the
      copies among each other and against the directory lines differs (measured at
      31 with `-avvn --backup-dir`, a file over a link and a directory over a file:
      stock `backed up y`, `backed up x`, `y`, `backed up x`, `x/`; the port's
      `backed up x` comes first), and the directory lines at 30 and up (above).
      The `(new) backup_dir is NAME` line comes before `delta-transmission enabled`
      in a dry run and a real run at 27 to 31, with and without incremental
      recursion (under incremental recursion the chunked list's setup told the delta
      line first).
      Found, not changed: a real push at 27 with `-avv --backup-dir=bk` on a directory
      over a file says `x/` before `backed up x to bk/x`; stock says the copy first.
      Base does the same, so it is not this item's change (`-rlvv -b` matches).
      The names are looked at only when such a line can be said, and one that cannot be
      looked at (a link that leads to itself on the way) has no line and is no failure
      (issue 279; a plain `-n` ended with exit 23 there).
    - The `backed up NAME to COPY` of a link or a file over a link is said after the
      link's `NAME -> TARGET` line, where stock says it before (under `-b`, at 27 to
      31). The link is made under a temporary name and renamed into place (issue 269
      timing), and the copy is made at the rename, so the order is the link timing's.
    - The `backed up NAME to COPY` of a regular file that a transfer overwrites, with
      several files in the transfer: not reproduced. Measured with `-avv -b` and
      `-avvi -b` at 27 and 31, over 3 layouts (changed `a`, `c`, `e` with
      uptodate `b`, `d` between them, 300 KB and 1 KB files), stock and the port print
      the same lines in the same order (the copies after the changed files' lines).
      The earlier note that stock says a copy after the uptodate lines of later files,
      and the port right after the file's own line, did not show up in these runs.
    - `d/` under `-avvi --backup-dir --delete` at 27: the port named an existing
      directory whose time a removal moved in 1 of 10 runs, stock in 0 of 10, with
      the times left as the test made them. With every time pinned to one past
      second both print it in every run, so this is a timing race in the one-second
      comparison, not a message difference. No `./` line appeared at 27 in any case
      (with or without `-i`, a root removal, `-n`); `./` agreed at 29 and 31.
    - An unwritable `--backup-dir` (a file in its way) gives
      stock's usage error with exit 1 where the port's server says nothing.
  - Left out, needs the CLI (not done here, no change to the CLI repo): the
    client side of a push, where stock's own sender says the `hiding` lines and
    the port client says none (its sender has no output IO for them; the CLI would
    have to give the sender an info IO at -vv), and the `protecting` lines of a
    pull by the port client. The receiver's client path would print them through
    `tell_peer` (its `itemize_io`, which the CLI sets only under `-i`), but the CLI
    passes `options.verbose` 0 to the client, so no protected candidate is made
    (`port-cli -avvi` pull prints none, stock prints them). A core-only change to
    print them was tried and reverted for that reason: the CLI would need to pass
    the verbose level and an output for -vv.
  - `[generator] protecting file|directory NAME because of pattern P` under `-vv`
    (`note_protected`, `Rules#protecting_pattern`, `Delete.apply`'s `protecting`):
    a protected name is a candidate that is only told and not counted, so the
    deletions, the counts and the exit status are as before. The pattern is the
    rule as written (`/keep`, `keepdir/`, `*eep`, `/***` put back), a negated rule
    (`P! keep`) names the pattern it does not match, a rule read from a
    per-directory file is `<rule from a file read earlier> [per-dir .rf]` as stock
    prints it, and a name the sender sent that a rule protects is told too.
    Measured against stock as a push with `-avv`: `--exclude` and `--filter`
    rules at 31 under every timing, and at 27 and with `-n` too. Every reader of
    the candidates has to skip these (`protects?`): `settled_at_end` took one for a
    name the start scan would remove, and `-avv --delete-after` then deleted what
    `-av` keeps. Their line comes before the first deletion under its directory,
    in the directory's read order (`protects_by_entry`), in a listed directory
    too (measured with `src/d` as the argument, with and without `--delete-after`).
    A `-vv` before- or after-run names each listed top-level directory's pass
    (`deleting in d`, `deleting in e`), in list order, whether or not it removes
    anything, and tells its removals after that name (`Delete.tops_of`,
    `Delete.owning_top`); a blocked run names them all at once. Measured with
    stock as a push at 27, 29, 30 and 31, with and without `-n`.
  - A hard link a receiving server makes below 29 under `-v` is named
    `NAME => LEADER` after the transfer, as stock does (`report_made_link`,
    measured at 27 with `-aHv`, `-aHvv`, `-aHvi` and `-aHvvi`, one pair, and in a
    dry run where it stands in the list (`dry_run_follower_name`, with `-aHvvn`).
    Under `-i` the line is said too (the item line is the item's own; the arrow
    line is an extra line below 29). Still differing: at -vv the arrow lines come
    after stock's `total:` line, because this port makes the links once at the end
    of the file phase (`link_followers`) and stock makes each as its leader
    arrives; with several links stock's order is not the list's, and this port's
    order is the same as before (base binary, `-aHv`); and at 29 and 31 the arrow
    line comes before its follower's file line here and after it in stock.
- **`Delete.scan_directory` pops its rules by hand, not in an `ensure`.** A build
  of Crystal 1.22.3 with incremental-compilation patches (LLVM 23) runs that
  `ensure` twice, so the scan lost the root's rule file and removed a name it
  protects (issue 270). The official 1.22.3, which CI uses, builds it right. An
  `ensure` that must run once deserves a test when such a compiler is in use.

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
  the command line, so `--sender` may arrive in them too. The paths among them
  are expanded here when they hold a wildcard (`ServerArgv#expand_secluded`), as
  stock's server expands them, since no shell has done it; a destination that
  matches two or more names is refused. A name a wildcard matched that starts
  with `-` is left out of the sources, as the dash-words row of the table says,
  while a name the client wrote in the stream is a path whatever it starts with.
  `ServerArgs.build` stops where rsync stops ("unprotected args stop here",
  `options.c`) and writes `-s` as the last word; `ServerArgs.protected_arguments`
  builds the words and `Handshake.client(arguments:)` writes them — **the two calls belong
  together**, or the peer waits for a list that never comes. One divergence:
  this port leaves the options that take values on the command line where rsync
  moves them into the stream, which a peer reads the same way, because it parses
  its command line before the words. Two bounds are this port's own — rsync
  caps nothing here — at `MAX_PROTECTED_BYTES` (64 KiB) in total and
  `FileList::MAX_PATH` per word, so a peer cannot make a parser hold an
  unbounded list.

- **Backups are rsync's too, and the rules were measured off it.** `Backup`
  owns the scheme: in place a replaced name becomes `name<suffix>` (default
  `~`), inside `--backup-dir` it becomes `dir/<same path>` with an empty default
  suffix that an explicit `--suffix` fills in, and `--backup-dir` alone implies
  `--backup`. A directory is never copied, an in-place name that already ends in
  the suffix is removed rather than copied twice (a directory taking its place,
  or a regular file taking a symlink's, removes it too; a link or a file over a
  file copies it, as stock does; issue 195), and `--delete` grows rsync's
  `P *<suffix>` protection only for the in-place form and not under
  `--delete-excluded`. The sender puts that rule on the list it sends a stock
  receiver when it pushes: `-r *<suffix>` from protocol 29, and below it the plain
  exclude `- *<suffix>`, which has the same result as stock's bare pattern (issue
  169; `Sender#copy_protection`, `Rules#copy_protection_line`). The receiving side
  also applies it in its own delete scan (`Backup#delete_protected?`), which a
  pull needs, since a stock client receiver never sends the rule; the suffix is a
  glob there, as the rule is, so a wildcard suffix matches as rsync matches it.
  The copy rule is last, so the scan asks the user's rules first: the first one
  that matches decides (`R`, `+r` or `--include` lifts the protection, as
  `--filter='R *~'` does in stock), and the copy rule answers only for a name no
  rule matches (issue 197; measured at 27, 29, 30 and 31, push and pull, and
  under all four timings at 31). A copy the run makes is a new name in the
  sink, and `Backup#made` keeps it (issue 210). The start scan does not see
  it, so under `--delete-after` `settled_at_end` scans again and adds the made
  names a rule lets go (`--filter='R *~'` with `-b`, a copy of a changed `a`
  made as `a~` goes at the end, as stock does, at 27, 29, 30 and 31); a
  chunked pull below 31, whose whole-list scan under `--delete-delay` and
  `--delete-during` drops them (`without_copies_made`), since stock's scan comes
  before the copy. From 31 the scan of a directory comes before its own files are
  written, so no copy of them is there yet.
  The directories a backup makes (`Backup#make_noted`, `make_directories`) are
  in `made` as well, so the same end scan removes an emptied one, and a
  directory that still holds a name gets stock's "cannot delete non-empty
  directory" (`Delete.apply`'s `kept`; issue 227). Measured at 30 and 31 under
  `--delete-after`. At 27 stock also removes a copy a removal makes in the same
  run, which this port does not (not fixed). A directory kept only because a
  protected name is in it (`old/keep~` under `-b --delete`) is offered to the
  removal as a `keeps` candidate, so stock's message for it is said too (issue 270).
  Divergences: the copy of a replaced name is taken just
  before the rename into place, so the destination is still the delta basis
  and a failed transfer moves nothing; and a backup that straddles filesystems
  is copied for a file, recreated for a link, and made again as a node for a fifo or
  socket (issue 217; a fifo is never opened, since that waits for its other end). The copy
  takes the stamp of the run without `-t` and the old one with it, as stock does
  (issues 184 and 204), and the group of the old file under `-g` (`Backup#owner`,
  set by `Receiver#build_backup`; see `Backup#copy_across`).
  `RSYNC_BACKUP_SUFFIX` is not read, because rsync 3.5.0 ignores it too.
  **The directories `--backup-dir` makes (issue 70).** A copy at `dir/a/b/f`
  needs `dir/a` and `dir/a/b`, and stock dresses each one it makes like the
  directory it stands for: the mode, exactly (not the umask's), with `rwx` for
  the owner added (`0555` is made `0755`, `0300` `0700`; measured without
  `--super`, where the owner's bits are not added; see issue 259 below); the mode
  the *list* holds under `-p` unless the owner or group is refused, and
  otherwise the mode the sink holds when the copy is made (one opened up for the
  run counts as opened). The closing pass sets the owner after the copies are
  made, so `dir_owner_refused?` asks for it at the first copy, without a line of
  its own. So a refused owner or group leaves
  the sink's mode, and a `750` sent over a `755` sink gives `755` below the
  backup directory, where an accepted owner gives `750` (issue 255). Measured
  against stock at protocols 27, 29, 30 and 31, push and pull, with `--super
  --usermap=*:root` and `--groupmap=*:root`, with and without `-O`,
  `--delay-updates`, `--no-inc-recursive`, `--delete` of a directory only the
  sink holds, a relative `--backup-dir`, one made beforehand, and nested
  directories. The group under `-g` and the owner
  under `-o` as root, from the list when the directory is in it and from the
  sink's copy when it is not (a directory under `--delete`). The stamp is not
  copied (it is the time the copy was made), a directory the backup directory
  already holds is left alone, and a `chown` that is refused is not reported.
  `Backup#dress` asks the receiver (`Receiver#backup_dress`, from the
  directories `open_directories` met); the backup directory itself and what is
  above it are made with `mkdir -p` as before. Not measured: the owner (root
  only) and a name under `--fake-super`, which gets the mode alone here. Not
  changed and seen on the way: `--delete` with `--backup-dir` inside the
  destination, chunked, can move the backup directory into itself (`bk/bk`).

  **Under `--super` no `rwx` is added (issue 259).** The receiver adds the
  owner's bits in `backup_dress` only when `--super` is not in force, as stock
  does: stock never adds them under `--super` (#252), so a sender's `555`
  directory gives a `555` copy directory, and nothing can be copied into it.
  Measured with stock 3.5.0 at protocols 27, 29, 30 and 31, push, `--inplace`,
  with an accepted owner, a refused one, none asked for, and source modes 755,
  555, 500, 300 and 600 (sink modes 755, 700 and 555), and at 30 and 31 under
  every timing with a backup directory made beforehand at 755 or 555 or made by
  the run. Without `--super`, and with `--fake-super`, the mode is as before.

  **A copy that cannot be made (issue 259).** `Backup#keep` raises
  `Backup::CopyFailed` when it is asked to name the step (`named:`: an in-place
  copy, and a delayed rename or a rename that replaces a name). The step is named
  as stock names it: `open "<copy>"` when the copy itself fails, and
  `backup mkdir <dir> failed` when a directory it needs cannot be made. An
  in-place answer is refused with that line (`refuse_copy_in_place`): the
  destination keeps its bytes, the answer is read and dropped, and the run goes
  on with exit 23, which is what stock does. A delayed rename leaves its staged
  file in the holding directory and goes on the same way (exit 23). Where the copy
  itself failed, stock also says `keep_backup failed: "<dest>" -> "<copy>"`, and
  so does the port, for a delayed or a rename-path copy. A rename whose copy fails
  ends the run with exit 11, as stock does (`keep_replaced_copy`); the closing
  line is the port's own. Measured with stock, push: under `--super` at
  protocols 27 to 31 with `--inplace` (960 runs); without `--super` at 27 and 31
  with `--inplace` and `--delete --inplace` (640 runs); and at 30 and 31 under
  each timing (1,008 runs). Exit status, destination tree and backup tree match
  in all of them except 16 runs of the timing set (below). In the timing set the
  error lines of the runs that end with exit 23 differ only in the removals (below)
  and in how often `backup mkdir` repeats with them. The runs that end with exit
  11 or 12 differ after the abort: the port's closing line, the lines stock's
  peer prints for it, and the owner's `chown` lines that stock says at the end of
  the run and an aborted run does not reach (the base aborts the same way). A
  removal whose copy cannot be made was `delete_file: unlink(...)` here until
  issue 265 said the copy's lines as stock does (issue 265, below). After an
  exit-11 run a directory the closing pass would set (`sub/in`) kept its old
  mode where stock's is set (16 of 1,008 runs, the `--delete-during` and
  `--delete-delay` ones under a read-only backup directory). That was issue
  266's cause, and the mode is now set when the generator reaches the
  directory. Measured with a rename copy that fails (a read-only `bk/sub`,
  `-a -b` with `--delete-during`, `--delete-delay` or none, source `755` and
  `700`, destination `777`): exit 11 in all three ways, `sub` at the source's
  mode in stock and the port (base kept `777`). The 1,008-run sweep was not
  rerun. Without `--super` this changes the runs that refused an in-place copy: they exited 11
  or 12 and now exit 23, as stock does (320 of 640 runs, all with a read-only
  backup directory; the others are as before).

  **A name whose copy cannot be made is refused (issue 261).** This differs from
  stock on purpose: a name whose copy failed is never destroyed. A symlink, a
  special (fifo, socket, device), a hard-link follower over one, or a directory
  over one is refused when the copy that keeps its old bytes cannot be made
  (`Backup#keep` raises `Backup::CopyFailed`; `Receiver#refuse_copy` says it).
  The name stays exactly as it was: nothing is linked, copied, renamed or removed
  in its place, and the new bytes are dropped. The step is said as stock says it:
  `link "<copy>" -> "<target>"` for a symlink, `mknod "<copy>" failed` for a
  special, `open "<copy>"` for a regular file, the `stat "<copy>" failed` line
  stock adds after a failed link or node, and `keep_backup failed` where stock
  says it. The name is one failed entry: it is not itemized, and not counted as
  created or removed. The other names are transferred, and the run exits 23. A
  `--delete` removal of a link or a special whose copy cannot be made is refused
  the same way. Under `--remove-source-files` the source of a refused name is
  kept. A regular file whose rename copy fails still ends the run with exit 11
  or 12, as before (issue 259); the copy directory's own failure (`backup mkdir
  ... failed`) refuses the name with exit 23.

  Stock does not do this. Where its copy fails it replaces the name anyway (exit
  23, with the link and stat lines), so the only copy of what `--backup` keeps is
  lost. When the copy's sub-directory cannot be made (`backup mkdir <dir>/sub
  failed`), stock exits 0 for a symlink, special or follower and the port exits
  23 for the same refused name. Stock also did not finish in some hard-link
  follower shapes (killed after 20 s, exit 124; 16 of 850 runs at protocol 31,
  12 of 595 at 30, 4 of 595 at 27), and exited 2 for a hard-link leader under a
  sub-directory; the port exits 23 in those.

  Measured with stock (client and server), the base and the port, push and pull,
  protocols 27 to 31: 17 sink and source kinds, five backup shapes (writable,
  read-only, read-only sub-directory, non-directory, read-only sink with
  `--suffix`), and the options `--inplace --delay-updates --delete --force
  --remove-source-files -n -i --stats --no-inc-recursive`. The 1,326 configs with
  a writable backup directory give the same output as the base in every one. The
  pull configs with `--delay-updates` or `--remove-source-files` (680) are not
  measured: `port-cli` rejects both options. Pull through `port-cli` prints none
  of the words of a refused name (the CLI gives the receiver no diagnostics
  stream, and the base prints none for a failed rename either), so there only the
  exit status and the trees show the refusal. Still different from stock, not
  fixed: the port's closing line on the exit 11 and 12 paths; and under
  `--inplace` at protocol 27, stock exits 23 with a `backup mkdir` line for three
  unrelated sub-directory names where the port exits 0 (the base does the same).
  A non-directory `--backup-dir` is refused now (issue 262, below).

  Another difference seen in the review: at protocol 27 with `--inplace` stock
  leaves an empty copy directory (`bk/sub`) for a file whose data turned out to
  be the same; the port makes the directory only for a copy.

  **A `--backup-dir` that is not a directory is refused first (issue 262).**
  Stock checks the backup directory once the destination is settled and the list
  is in, before it writes a name. `Backup#check_directory!` does the same, from
  `Receiver#build_backup`, which now runs before `--temp-dir` is checked (stock
  reports the backup directory first, measured). A name that is not a directory
  is `The backup-dir is not a directory: <name>` with exit 1; a name whose lookup
  fails with anything but ENOENT is `Failed to stat <name>: <reason>` with exit
  11. The name is said as it was given. A missing name and a dangling link are
  not refused: their copies are made, or fail later as stock's do. A link to a
  directory is followed and used. The server role maps `Backup::Refused` to its
  status; a pulling client raises it from `Receiver#run`. A destination that does
  not exist is made before the refusal unless `-n` or `--list-only` is given, as
  stock does. `--list-only` checks in the listing (`Receiver#check_listing_backup!`),
  which never settles the destination: stock looks the name up as it was given,
  from the process's working directory, so a relative name inside the
  destination is not seen and one in the working directory is. A run without a
  backup scheme, or with `-b` alone, makes no system call here.
  Measured with stock 3.5.0, push and pull, through the server and through this
  library: a regular file, a fifo, a symlink to a file (exit 1); a symlink to a
  directory, a dangling link, a missing name (no refusal); a parent that is a
  file and a parent of mode 000 (exit 11); absolute and relative names; `-b
  --backup-dir`, and `--backup-dir` alone; `-n`, `--list-only`, `--inplace`,
  `--delete` (at protocol 31); a destination that does not exist; the regular
  file, fifo, link and parent-file shapes at protocols 27, 29, 30 and 31 with and
  without `--no-inc-recursive`. The port matches stock's line, status, tree and
  untouched destination in all of these, except as listed here.
  Still different, not fixed: a pull through `port-cli` exits 2 for this refusal,
  where stock exits 1 (and 11 for the stat line), because the CLI maps the
  library's error to its usage status, as it does for `--temp-dir`; the CLI
  also passes through the peer's status, so a push through `port-cli` exits 1
  where a stock client exits 12 below protocol 31 (stock's own client exit, which
  the port's server gives too); the sending port server adds `openrsync-crystal-core: the connection failed:
  peer closed the stream` after a stock receiver refuses, which it does for every
  refusal of that kind (`--temp-dir` too); and a pull of a dangling link through
  `port-cli` exits 10 or 12 where stock exits 11.
  Two more, for a relative name that is a symlink in the destination (measured
  at 31 and 29, a push). A dangling one with `--delete`: stock removes the link
  itself without a copy, makes the directory and exits 23, where the port keeps
  the link (issue 261) and ends the run (exit 11, or 12 below 31) with every
  file as it was. One to a directory outside the destination, with
  `--inplace`: stock makes the copy there and then says `stat "<bk>/a" failed:
  Too many levels of symbolic links` (exit 23); the port makes the same copy
  and exits 0. Without `--inplace` both write through the link and exit 0.

  **A dangling `--backup-dir` (issue 265).** A backup directory that is a
  dangling link (`bk -> nowhere`), or a directory whose `bk/sub` is one, is kept.
  The copy is tried through it and fails at its own open, as stock's does. A name
  that is there is not made again (`make_noted` skips a link, as `make_directories`
  already did), and `guard_directories` ends its walk at a dangling link, so
  nothing is created at the link's target, in the destination or outside it
  (`nowhere` is checked both ways). The lines are stock's. A regular file renamed
  gives `open "<copy>": No such file or directory (2)` and `keep_backup failed:
  "<dest>" -> "<name as given>"` (`bk/a`, `bk/sub/f`), exit 11 at protocols 30 and
  31 (12 below), as a rename copy does; `--inplace` gives the `open` line from the
  generator and exit 23; `--delay-updates` gives both lines from the receiver and
  exit 23. A symlink at the name gives `link "<copy>" -> "<target>"` and `stat
  "<copy>" failed`, exit 23. A fifo gives `mknod` and `stat`. A hard-link follower
  gives the link's lines. The copy's full path is in `open`, `link` and `mknod`,
  and the backup directory as given is in `keep_backup failed` and `backup mkdir`
  (`copy_as_given`; a relative `--backup-dir` names `bk/...`). A removal under
  `--delete` of a regular file gives `open` and `keep_backup failed` and no
  `delete_file: make_backup` line (ENOENT: `refuse_removal_copy`); a read-only
  backup directory (EACCES) keeps that third line, as stock does at 27. The
  dangling link itself, when `--delete` would take it, is kept and its copy's
  `link` and `stat` lines are said. With the link protected (`--exclude=/bk`),
  stock and the port end the same way: exit 11, the same lines, the same tree.
  Measured with stock 3.5.0 (push, the port as the server): kinds file, symlink,
  fifo and hard-link follower; rename, `--inplace`, `--delay-updates` and
  `--delete` at each timing; relative and absolute names; top-level and
  `sub/`; `--no-inc-recursive` and not; protocols 27, 29, 30 and 31. A
  pull through `port-cli` prints none of these lines. Stock's push printed the
  `make_backup` line for a read-only backup directory (EACCES, at 27), and never
  for the dangling link (ENOENT, at 27 to 31). Not measured: a removal whose copy
  directory could not be made (stock recreates the read-only directories a
  `--delete` run needs, so no failing removal copy was found there).
  Still different, not fixed:
  - Below a dangling link in the backup directory (`bk/sub`), stock replaces the
    link with a directory and succeeds (exit 0, `bk/sub/f` written). The port keeps
    the link and fails that copy (exit 11 for a rename, 23 otherwise), as the
    issue decided.
  - A regular file that replaces a symlink or a fifo at the name, with the
    backup directory dangling or read-only: stock's receiver makes the copy again
    and exits 11 (for a symlink at the top level), and stock replaces the name,
    destroying the link. The port refuses the name in the generator, keeps it and
    exits 23 (issue 261). The port does not say stock's receiver line, and under a
    read-only sub-directory it does not say stock's `delete_file:
    make_backup(sub/f) failed` and `could not make way for new regular file` lines.
  - Stock hangs with a fifo at the name under a dangling backup directory (killed
    after 8 s, exit 124); the port finishes with exit 23 and the lines as stock's.
  - `--delete-delay` and `--delete-after` with a read-only backup directory
    inside the destination that no rule protects: stock exits 11 at the rename
    copy. The port's scan has given the directory its owner write by then, so the
    copies are made and the run exits 0 (with `--delete-after` the older one is
    at `bk/bk/a`). Nothing is lost in either.
  - `port-cli` as the receiver of a pull at protocols 27 and 29 with a dangling
    link exits 12 (the stock sender closes the stream), before and after this
    change. Not fixed.
  - The closing line after an exit-11 run (`a local file could not be reached:
    Error renaming file`) is the port's own, as before.
  - With a suffix only, a failed copy's `keep_backup failed` line names the copy
    by its full path, as before; not measured against stock.

  An in-place copy (`--inplace -b`) of a fifo or a socket replaces a copy an
  earlier run left under that name, as stock does. It failed with `File exists`
  and refused the file until issue 265.

- **An alternate basis directory is read, never written.** `BasisDirs` searches
  the caller's `--compare-dest`/`--copy-dest`/`--link-dest` directories in the
  order given (an absolute one as it stands, a relative one against the
  destination, as rsync resolves it) and only for a plain relative name whose
  existing parents are all real directories and whose copy is not a symlink
  standing in for a regular file. The destination's own copy is looked at
  first, so a directory only answers for a name the sink does not hold; the
  first copy found is the delta basis and the first copy that agrees is the one
  that settles the file (size, then `--size-only`/`--ignore-times` unless `-c`, then the
  stamp, then the digest under `-c`). `--compare-dest` leaves a stale
  destination copy removed (without a backup) and writes nothing; `--copy-dest` and `--link-dest`
  build through the exclusive temp name like a received file, a link falling
  back to a copy when the link itself fails. Three divergences: a hard-linked
  name is never given metadata, since after linking that name *is* the caller's
  inode (a preserved attribute that disagrees refuses the link instead), which
  means `--link-dest` with `-X` leaves the copy's own attributes and the
  directory is never written; a symlink is linked only when its own stamp
  agrees, because this port stamps link times; and a relative `--partial-dir`
  copy is preferred over the caller's directories, where rsync keeps both in
  one list.

- **A basis copy that agrees only in size and stamp settles a name the sink
  holds nothing at (issue 280).** Measured against stock rsync 3.5.0 at 27, 29,
  30 and 31 with the basis copy differing in content or mode. For a name the
  sink holds nothing at, or holds a symlink, fifo or empty directory at, a copy
  that agrees in every preserved attribute (`linkable?`) comes first, in
  directory order: `--link-dest` links it, `--copy-dest` copies it with no line,
  `--compare-dest` leaves the name absent. Without one, a quick match settles
  it: `--link-dest` and `--copy-dest` make a local copy of the basis copy's bytes
  with the source's attributes, itemized against that copy (`cf...p.....`;
  `cf..T......` without `-t`); `--compare-dest` copies the bytes too, which this
  port does not (stock's fault, above). Where the sink holds a regular file the
  quick check refuses, stock transfers the source, and so does a full
  `--copy-dest` copy; a full `--link-dest` copy still links over it. A transfer
  into a name whose basis copy exists is itemized against that copy
  (`>f.s.p.....`, not `>f+++++++++`), and at protocol 27, where stock prints
  `>f?????????` for it, this port prints `>f.s.p.....`. Not matched, and not
  fixed: a destination that is a hard link to the basis copy (the same inode)
  takes the source's mode through the shared inode, so the basis copy's mode
  changes; stock does the same (measured with `-a` under all three options, and
  the base commit the same). `settling_copy` (receiver.cr) and `basis_file_flags`
  (receiver_itemize.cr) carry this. (`spec/interop_basis_quick_spec.cr`.)

- **A fifo, socket or device node in a basis directory settles its name like a
  symlink (issue 188).** Measured against stock 3.5.0 at 27, 29, 30 and 31: a
  basis node of the same kind with the attributes this run preserves
  (without `-p` the copy's mode is its own) makes `--compare-dest` leave an
  absent name absent and `--link-dest` hard-link the node into it; a name the
  sink already holds goes the ordinary way (stock keeps a node of the same kind
  and makes a new one over anything else); `--copy-dest` makes the node anew.
  A node the basis settles earns no `-i` line; one made over a basis node that
  does not settle it is itemized as a local change against that node (`cSc`,
  with `p` or `t` where the mode or stamp differ), not as a new name.
  A basis link is never followed to reach a node outside the basis directories.

- **A basis directory that is not there is a notice, not a refusal (issue
  174).** A missing one, a dangling symlink and a file are left out of the
  search with the line stock prints (`--link-dest arg does not exist: DIR`,
  `... is not a dir: DIR`), and the run goes on and exits 0. A receiving server
  sends the line to its client as an error message from protocol 29 and as an
  info message below it (measured: stock prints it on stdout at 27). A client
  keeps it in `BasisDirs#notices`, which `Receiver#problems` carries; the CLI
  does not print `problems` yet, so a pull through it is silent. A directory
  whose parent the run may not search reads as absent; one it may not search
  itself holds no copy. Not matched: stock refuses more than one basis
  directory below protocol 29 (`Using more than one --link-dest option requires
  protocol 29`), and this port does not. Rotating backups rely on it: the first
  run's `--link-dest` names a directory that does not exist yet.

- **A basis directory also settles a name the sink already holds.** Measured
  against stock rsync 3.5.0: when the sink's copy passes the quick check
  (`Verdict::Same`) and a `--link-dest` copy is the same file in content *and* in
  every attribute the run preserves (`linkable?`: `basis_agrees?` plus
  `link_agrees?`), stock replaces the sink's copy by a link to it, whatever the
  sink's own mode or stamp. `Receiver#settle_held_from_basis` does the same, and
  `--compare-dest` removes the sink's copy (no backup is kept for either: stock
  makes none). `--copy-dest` leaves it. Nothing happens under `-n`, `-I` without `-c`
  (with `-c` the digest decides and `-I` is ignored, as in `quick_check`; issue 194),
  `--update` (when the sink's copy is newer), `--ignore-existing`, `--existing`
  with no sink copy, or when the two names already share an inode; `--inplace`,
  `--backup`, `--delay-updates`, `-c`, `--size-only` and `-H` (the group follows
  the basis copy, a name outside the transfer stays linked to the old inode) link
  as usual. With several directories, one whose copy differs in an attribute does
  not end the search: the next directory's full match links (a `--link-dest`
  whose only copies differ in attributes still copies the first agreeing one),
  and `--compare-dest` treats such a copy as no match, so the name is transferred
  rather than left absent. `link_from_basis` makes the link under a fresh
  `.rsync-link-*` name beside the target (an exclusive `link(2)`, which does not
  follow a symlink at the basis) and renames it over the name, so the sink's copy
  is never missing and a link that cannot be made (another file system) leaves it
  untouched; a symlink standing at the name is replaced, never followed. Stock
  refuses a second `--link-dest`, and `--link-dest` with `--inplace`, below
  protocol 29. Stock hangs on a chunked `--compare-dest -H`. Not
  matched: when `--compare-dest` names the destination itself, stock removes the
  only copy and this port keeps it (`same_name?`). With `-H` a name the
  compare directory holds never leads its group (`kept_elsewhere?`); stock lets it,
  and then a name the directory does not hold is in neither place.
  (`spec/interop_link_dest_same_spec.cr`.) Where the sink holds a regular file, a basis copy settles the name only as a
  full match (`held_regular?` in `settling_copy`, issues 80 and 81; a directory,
  a link or a special at the name counts as no file). Under `--size-only`
  (without `-c`, which outranks it) the sink's own size decides a name it holds,
  so the file is kept or transferred and the basis copy is not read.
  Not matched: stock's `--compare-dest` copies a basis copy that passes the
  quick check into an absent name (the basis content, not the source's), and
  under `--size-only` one of another stamp or mode too; this port transfers the
  source's. See the next paragraph (issue 280) for the rest of that rule.

- **Device and inode travel for every regular file.** At protocol 27 the
  identity is sent for all regular entries, not only for names with `nlink >
  1`, and stock rsync refuses a zero inode outright. The sending walk reads
  the pair — with the link count and the access time — out of the one
  `stat()` that describes each name (`FileStat`), because Crystal's
  `File::Info` keeps them private, so a name is stated once whatever the
  options ask for. `FileIdentity` answers the same question on its own for
  the callers away from the walk.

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

- **The server refuses what it cannot act on instead of dropping it.**
  `ServerArgv` names every rsync option the roles cannot carry out — iconv,
  `--protect-args`, a client-supplied rule file, and a compression
  method this port does not write (an unknown name, `auto`, or `lz4` where its
  library is absent) — and refuses the command line with the reason,
  because a dropped flag runs a different transfer than the one that was asked
  for. `--stream-source` stays on that list and is *not* a gap: measured, stock
  rsync 3.5.0 has no such option (it is absent from its `options.c`, its manual
  and its `--help`), and a server command line carrying one is refused by its own
  parser as an unknown option with exit 1, so nothing a stock client writes can
  name it. Backups (`-b`, `--backup-dir`, `--suffix`), `--temp-dir`, `--partial`,
  `--partial-dir`, `--fake-super`, `-XX`, `--inplace`, `--mkpath`, `--fuzzy`,
  `--append`, `--append-verify`, `--delay-updates`, `-d`/`--dirs`,
  `-m`/`--prune-empty-dirs`, `-C`/`--cvs-exclude`, `--force`, `--list-only`,
  `--use-qsort` (which acts on nothing but narrows a chunked list in both roles,
  and is not an option the reference build has), the two missing-argument
  options, the metadata options (`--atimes`, `--executability`,
  `--modify-window`, `--super`, `--usermap`, `--groupmap` and
  `--remove-source-files`, each with its own section above), `--fsync`,
  `--preallocate`, `--open-noatime`, `--max-alloc`, `--log-file`,
  `--log-file-format`, `--out-format`, `--secluded-args`/`-s`
  and the alternate basis directories
  (`--compare-dest`, `--copy-dest`, `--link-dest`) were on that list and are
  carried in both roles now. `-F` stays
  refused: its `/.rsync-filter` form is an anchored dir-merge whose
  parent-directory pre-scan this port does not model (a received anchored
  rule is still accepted as an unanchored per-directory one, #155), and the
  option never travels to the peer anyway (measured: a stock client that passed
  it wrote nothing extra on the remote command line). What is left of that list
  in the metadata family is
  `--crtimes`, which stock rsync refuses on Linux too, `--chown`, and a
  combination this side cannot read an order from (`--super` beside
  `--fake-super`).
  The options that are read and act on nothing are the ones
  where doing nothing *is* the faithful answer: `--skip-compress`, whose per-file
  skip logic rsync 3.5 compiles out so the list changes no bytes, `-J` and `-O`
  on a receiver, `--stats` and `--info`, which name output this shard does not print,
  and a size filter on a receiving side, whose sender has already dropped what
  the filter hides.

- **A server sender's totals carry real file-list times.** Protocol 29 added
  them to the closing statistics, and this side measures both — how long the
  first chunk took to build, floored at 1 ms as rsync floors it, and how long it
  took to write (`Sender#record_list_times`) — so a stock client's `--stats`
  prints a generation time rather than nothing. In a chunked transfer both
  numbers describe the chunk that is complete when the client reads them.

- **An untimed `--delete` is settled by the protocol.** rsync's server turns the
  bare flag into a before-run below protocol 30 and a during-run from it, and
  this side reads it the same way (`DeleteMode#settled`): a receiving server that
  is handed the bare flag from 30 cleans a directory as that directory's chunk
  retires, and scans up front below 30, where a chunked list does not exist. The
  entries reached are the same.

- **A destination that cannot hold the list is a protocol error.** A peer that
  names a file where the arriving list needs a directory is refused with
  `EXIT_PROTOCOL` and a diagnostic, where rsync settles on its own
  `RERR_FILESELECT`.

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
runs the draining fiber, so the bytes a peer sends while this side is writing a
file are already off the pipe. The *roles* start it, not the handshake:
`Sender#run`, `Receiver#run` and `Server#run_role` each call it once their own
raw reads are done, because a `--files-from` name stream can arrive unframed
and a fiber parked in `Mplex.read` would eat it as a frame header (see
"`--files-from`, and where its list lives"). It is idempotent, so a role that
starts it twice costs nothing. Keep new file I/O on `Chunks`; a whole-file `File.read` in a transfer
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

The sender's whole-file digest is hashed as the token stream is written: a
literal run is hashed where it is read, and a matched block where it is read
back for the codec's dictionary, so the two together cover the file in order
and there is no second pass. The one exception is `--append-verify`, whose
digest covers a prefix that never crosses the write path and so keeps a pass
of its own. A file modified under an answer can still produce a digest
describing bytes no single version of it has; the redo phase settles that, as
it did when every answer took the second pass.

## Smaller notes

- **`-h` is a level of the statistics and the progress line (issue 285).**
  `HumanLevel` is stock's `human_readable`: `Plain` (`--no-h`, digits), `Grouped`
  (the default, commas), `Decimal` (`-h`, base 1000) and `Binary` (`-hh`, base
  1024, and a third `h` changes nothing). `TransferStats#report` and `#summary`
  take it, and so does `Progress.new`. Byte counts, the rate and the progress
  column scale under `Decimal` and `Binary`; counts and the speedup keep their
  commas; the progress counters (`xfr#`, `to-chk=`) are plain at every level.
  `-i --out-format=%l|%b` ignores the level in stock (measured), so it has none.

- **A source stock cannot change into is announced (issue 284).** Without
  `--relative` the sender changes into the directory a name sits in, so a
  missing parent (`no/such` names `no`) fails there, and a name with a trailing
  slash is its own directory (`gone/` names `gone`, `s/sub/nope/` names
  `s/sub/nope`). `LocalTree.unenterable_source` gives that directory, and the
  sender writes `rsync: [sender] change_dir "ABS" failed: No such file or
  directory (2)` on its diagnostics (the wire on a server), counts an I/O error
  and leaves the name out, exit 23, even under `--ignore-missing-args`
  (measured with stock 3.5.0). Under `--relative` nothing is changed into.

- **`--no-dirs` skips a listed directory on a push (issue 283).** With
  `--files-from` and no `-r`, a named directory (`dir`, `dir/`, `.`) is left
  out, and a sending client prints "skipping directory NAME" on `info_output`,
  as stock prints it on stdout (measured). That is `Options#nodirs`, which a
  caller sets only when `--no-dirs` was written, since `dirs` is true by
  default under a list. A server sender (a pull) never skips: stock's receiver
  creates the directory it lists bare. Its parents still travel. Not matched:
  under `--no-dirs`, a pull of `dir/` (stock refuses the contents with exit 4).

- **`--bwlimit` reaches the peer in KiB rounded to the nearest, half up.**
  Measured on stock 3.5.0: `0.5` and `1.5` (KiB) send 1 and 2, `1.9k` sends 2,
  `1MB` sends 977, and a value under 512 bytes is refused as "too small (min:
  512 or 0 for unlimited)". `ServerArgs` follows that rounding (it used to
  truncate, and dropped anything under 1 KiB), and never sends 0 for a limit
  that is set. The peer's value is read back through `SizeArg` as KiB.

- **The peer's log channel is bounded in bytes.** Retained non-data frames are
  truncated to `Wire::PEER_MESSAGE_MAX` and the stash keeps under
  `Wire::PEER_MESSAGE_BUDGET` in total, so a peer streaming big `MSG_INFO`
  frames cannot pin memory by frame count alone. Data frames are never
  truncated.

- **`v` is what makes checksums and compression a negotiation.** A client that
  has a checksum name to trade, or that compresses, puts the `v` capability on
  the peer's command line: `v` opens the checksum and compression name lists,
  and the two
  ends then agree on a method between them. The server role answers the `v`
  letter the same way: it announces `VARINT_FLIST_FLAGS` and exchanges the
  lists, so a stock client driving it negotiates both names (issue 296); a
  client that named a method on the command line skips its list there and
  here (see "The server role").

- **Specials are made on pull, honestly.** Fifos are created with `mkfifo`,
  and device nodes and sockets with `mknod` when the process is root and the
  options ask for them; anything this side cannot make is a counted error
  with no itemize line, never a silent drop (`-i` must not claim a `cD` that
  never happened).

- **The temporary file is created exclusively.** `Receiver` builds a received
  file at `<last component>.openrsync.<random>`, beside its target or inside
  `--temp-dir` when one is named (the last component is cut so the whole name
  fits `NAME_MAX`, as stock cuts its own, so a name of 229 bytes or more is
  still copied: issue 235), with `O_CREAT|O_EXCL` and mode `0600`, so a
  peer cannot pre-create a link there and redirect the write (openrsync's
  `mkstempat()`), and renames it into place from there. A rename that crosses
  filesystems is refused with the reason rather than copied, which is where this
  port refuses something stock rsync does silently (`rename_into_place`). Only
  the last component of a `validate_path!`-validated name is spent. The
  directories are checked when they are named (`Receiver.work_dir`: an empty
  name, a `/`, a control byte or a `..` component is refused), and an absolute
  `--temp-dir` must exist before the list is read. A relative one is below the
  sink, so it is checked once the sink is settled, after the list and as stock
  does it (issue 251); every temporary file then re-walks its components below
  the sink, since a link can arrive in the same run (see the deliberate
  divergence on links below the sink).

- **A file written in place is the destination itself.** `--inplace` skips the
  temp file and the rename: the receiver opens the destination
  (`O_WRONLY|O_CREAT|O_NOFOLLOW|O_NONBLOCK`, mode `0600`) after `guard_parents!`,
  clears a link or a fifo standing at the name first (a fifo would otherwise
  block the open forever), writes the tokens into it with the destination's own
  bytes as the delta basis, verifies the digest and only then applies the
  attributes and `ftruncate`s to the final length, so an interrupted write
  cannot pass the next run's size-and-time check. The inode survives, which is
  what distinguishes it from every other path here. Three things follow and are
  accepted: the destination is visible and inconsistent for the whole transfer,
  `--sparse` writes zero runs rather than punching holes (that needs
  `fallocate`, which this port does not bind), and a redo re-opens the
  destination rather than a pristine copy. `--partial-dir` is refused with it
  as rsync refuses it, `--partial` is accepted and inert, `--temp-dir` is accepted
  and inert but its directory is still checked as stock checks it (a missing one
  is exit 1 with `-n` and `--inplace` too, issue 251), and `--backup` copies the
  old bytes aside first, which makes that copy the basis.

  **A basis that changed under its own answer fails that file, not the run.**
  Two names of one inode in the destination do it: updating the first rewrites
  (and may shrink) the second between its block sums going out and its answer
  being applied. Stock rsync 3.5.0 finds the copied blocks wrong, prints
  "failed verification -- update retained (will try again)", asks for the file
  again and exits 0, whatever the protocol, with or without `-H`. `Receiver`
  records the length the sums described (`FileEntry#offered_size`, set in
  `#request`) and `Basis#block` tells the two cases apart by it: a block the
  copy cannot fill is still a `ProtocolError` (the peer's claim), except when
  the copy is now shorter than what was offered, or ended inside a read, and
  the block lay inside the offer; then the basis is `stale?` (a vanished or
  link-replaced copy counts, a copy that merely grew does not: the digest
  judges it). The rest of the file's tokens are read and dropped, nothing more
  is written, and the landing is a redo like a digest failure. The legacy
  `zlib` stream cannot be read past a block it never saw (`see_token` rebuilds
  its dictionary from the basis), so there the old error stands. A basis that
  shrinks *while its sums are built* (`BasisShrank`) offers nothing instead,
  which used to kill the generator fiber and hang the run. A stock `--backup
  --inplace` over such a pair leaves NUL-padded bytes, which this port does not
  copy (spec/interop_basis_changed_spec.cr leaves that shape out).

  The sender cooperates (`BlkMatcher`'s `inplace`, `Sender#overwritten_basis`):
  a block whose old offset is below the walk's offset has been written over by
  the time it would be copied, so it is not offered; one at or past that offset
  (including the same offset, a block already in place) is. When the earliest of
  several equal blocks is behind the walk, a later copy is taken by bisection.
  Measured against stock rsync 3.5.0 (`--stats`) this gives the same matched and
  literal counts at protocols 27, 30 and 31, and one pass instead of two
  (`spec/interop_inplace_blocks_spec.cr`). The restriction is off when the old
  copy survives: `--backup` (known from the option, since below protocol 29
  nothing else says so) and, from protocol 29, a request whose basis byte is
  anything but the destination itself (`--copy-dest`, `--link-dest`, `--fuzzy`,
  a partial copy). The answer repeats the request's basis byte and name, which
  it used to drop: a stock receiver reads matched blocks out of the basis the
  answer names, so `--backup`, `--copy-dest` and `--fuzzy` against this side's
  sender read the wrong file. A redo is restricted like the first pass; it asks
  with the destination as written so far, which the same rule covers. This port's
  *receiver* names the backup copy as the basis for an in-place `--backup`
  transfer (the basis byte `0x82`, issue 166), so a stock sender offers every
  block there too; it still does not set the basis byte for a basis directory
  or a fuzzy match, so a stock sender restricts such a pull more than it needs
  to (still correct).

- **`--fuzzy` is the receiver's last resort for a basis.** When neither the
  destination, nor a `--partial-dir` copy, nor an alternate basis directory
  holds a basis, `FuzzyBasis` scans the arriving file's own directory (and,
  with a repeated `-y`, each alternate basis directory at the same relative
  path) for a similarly named regular file and offers it. The rules were
  measured off rsync's own `--debug=FUZZY2`: a candidate of the same size and
  stamp wins outright whatever its name; otherwise a weighted Levenshtein
  distance in 1/65536 units (substitution costs the unit plus the byte
  difference, insertion and deletion the unit plus the byte's value), with the
  two names' filename suffixes weighted ten times; a ceiling of 25 whole units
  and rsync's length-difference shortcut bound the scan; a tie goes to the
  later name in byte order. A candidate is only ever read, never written, and a
  name that no longer resolves inside its own directory is refused like any
  other basis. Divergences: rsync's `FLAG_FILE_SENT` bookkeeping is not ported
  (a file this run is rewriting cannot become a later basis here, because every
  received file is built elsewhere and renamed), `--fuzzy=DIR` is refused
  because stock rsync has no such form (the directory form is a repeated `-y`),
  and there is no diagnostic output.

- **`--mkpath` makes the caller's destination, and only that.** Without it a
  destination whose parent directories are missing is refused the way rsync
  refuses one (exit 11 from protocol 31, 12 below), instead of the tree being
  invented by the first received directory. A list of one entry whose argument
  carries no trailing slash names a *file*, so only the directories above it are
  made; every other shape makes the whole path; a dry run makes nothing. The
  server role makes its own resolved sink and the client role the sink it
  resolved, and no component ever comes from a name the peer chose.

- **`--append` grows the destination and trusts what is already there.** A
  destination shorter than the source is updated by writing only what the source
  has past the destination's end; a destination at least as long is skipped
  outright — not transferred, not shortened, and (measured against stock rsync
  3.5.0) not even given the sender's attributes. The wire is the interesting
  part: the receiver's offer is the *prologue alone*, with no block checksum
  behind it, and the length it describes is the geometry
  `count * blength - (remainder ? blength - remainder : 0)` that both ends
  rebuild from it (`BlkSet.append_head`, `BlkSet.prefix_length`,
  `BlkSetReader` with `append: true`), and a prologue with no blocks and a
  nonzero remainder is refused rather than rebuilding a negative prefix. The sender starts its literal run at that
  offset and hashes the file from there, which is where the two spellings part:
  `--append` hashes only what it sent, and `--append-verify` hashes the
  destination's prefix as well, so a destination whose leading bytes are not the
  source's fails its digest and is asked for again as a whole file. Which
  request is which is a property of the *entry*, not of a run or a round: on the
  receiving side an index joins `Receiver#@redone`, and on the sending side one
  it has already answered joins `Sender#@sent` — the question rsync asks with
  `FLAG_FILE_SENT`, flipping `append_mode` per file (`send_files()`). That is
  what lets the redo travel inside a chunk's round (see "Incremental recursion").
  Both roles carry it: rsync writes `--append` once for the trusting form and
  twice for the verifying one, which is how its own server counts them. One
  divergence, measured and on the receiving side of a *pull*: a failed
  verification earns one `-i` line there where stock prints two (`-i` is computed
  once, up front; the receiving side of a push reports both). A verifying append
  asks for a chunked list exactly like any other run, in both roles — measured at
  30 and 31 in both directions, where the letter and `CF_INC_RECURSE` survive,
  the failed files are redone and the trees match stock's
  (`spec/interop_append_spec.cr`).
- **A redo's limit on reports counts the echoes the round still owes (issue 71).**
  A receiving server's request for a name that only has something to say (a new
  directory, say) has no data to wait for, and its peer echoes it back as a
  report with no data, in order and behind the data answers written before it. A
  round ends when its last *data* answer is in, so the echoes of the requests
  written after the failing file are still on the wire when the redo's answers
  are read; the redo's limit used to be one report per file asked for again plus
  one, and a push of several new directories behind a failed `--append-verify`
  or `--fuzzy` file ended with "peer sent N reports without the redo they
  answer". `@echoes_owed` counts the requests written without a transfer minus
  the reports read (all three readers decrement it), and the redo allows
  `asked.size + 1 + owed` where `owed` is read as the redo begins; the redo's own
  requests are transfers and add none. A peer still cannot stream reports: the
  bound is the requests this side really wrote.
- **Echoes are read while the requests go out (issue 202).** A receiving
  server's full dry run echoes each request for a name with nothing pending, and
  the answer loop reads those echoes even when no data answer is pending
  (`#echoes_owed?`, used by `#collect_answers` and `#redo_answer_due?`).
  Otherwise a push of 60,000 names left the echoes on the wire, the stock sender
  stopped reading our requests, and the writer blocked behind them. Only that
  case is waited on: a replayed recording or a pull's attribute request may never
  be echoed.

- **`--delay-updates` stages files and renames them at the end.** Every received
  file is written into a holding directory — `--partial-dir` when the caller
  named one, and `.~tmp~` in the file's own directory otherwise — and renamed
  into place once the first phase's data is in, before the redo phase and before
  this side's own deletions, which is the moment rsync's receiving side does the
  same thing. The backup of a replaced name is taken at the rename rather than
  during the transfer, so a file that never lands moves nothing. It is spelled
  as a partial directory because that is what it is: rsync's own parser settles
  `partial_dir = tmp_partialdir` for it, which is why it conflicts with
  `--inplace` and `--append` (neither keeps a copy to hold back), and why it
  disarms incremental recursion here as it does there (the whole list has to be
  in hand before a rename is owed). Its round cost is none: the end-of-phase
  round protocol 29 added is exchanged by every transfer at 29 and above, and
  this option only decides what the receiving side does with it.

  A file redone after a failed checksum is staged like any other, and a single
  list renames it in a second pass right after the redo, before the hard links,
  the directory times and the end of the run (a chunked transfer redoes inside
  its chunk's round and has one pass, at the end). Without that pass the good
  copy stayed in `.~tmp~` while the run reported success (#28). A
  `--remove-source-files` report for a staged file is held until its rename
  succeeds, so a rename that fails leaves the sender's copy in place. A redo that
  is skipped, or that fails again, never reaches the holding directory: the old
  file stays and the error is counted.

- **A part file outlives the run that made it.** An aborted transfer keeps its
  temp file at the destination's own name under `--partial` or inside
  `--partial-dir` (relative to the destination file's directory when the option
  is relative, as stock rsync resolves it), and the next run offers it as the
  delta basis before the destination's own copy. The copy is removed once the
  file lands, and the directory with it when it was relative. `--partial-dir`
  implies `--partial`, a file that failed its digest is a redo rather than an
  abort so its bytes are still discarded, and a leftover partial copy is used as
  a basis only when it is a real file that resolves inside the directory it
  appears to be in.

- **A dry run changes nothing on disk.** `--dry-run` creates no directory,
  link or file, applies no attributes and deletes nothing. Its full form does
  not even ask the peer for a file (`-n` is on the peer's command line too);
  the transfer-only form does ask, reads the data to keep the stream in step
  and drops it. The report still says what a real run would have done.

  What a real run would refuse, a dry run reports too (issue 66): a link, a
  special or a file whose name holds a directory it may not remove ends in 23
  (`Receiver#check_ways`, `#make_way!`), and a directory the list puts where the
  sink holds a file, a link or a special goes on instead of ending the run: the
  sink guard (`x is not a directory inside the sink`) stays for every run that
  writes, and in a dry run only (`guard_parents!`) a name below such a thing is
  one the real run would make, so `replaced_below?` reads it as absent. A name
  that the delete pass and the make-way scan both find is counted once
  (`@dry_named`), because nothing was removed between them.


  The *sending* side of the full form has to know that its peer asked for
  nothing, and `-n` rides on its own command line too, so the request it reads
  names the entry and stops: no block prologue behind the name. rsync's
  `send_files()` takes the same branch when `do_xfers` is off, logging the item
  and answering it and never reaching `receive_sums()`, where a prologue would
  be read; the answer is therefore the attributes-only message a report-only
  item earns, with no sum head, no token stream and no digest, written by
  `Sender#answer_without_data`. The rounds do not change — a peer retires its
  chunks and closes its phases exactly as it does when every byte crosses, it
  simply writes no prologue — so the count is `markers_needed` either way. A
  sender that reads one anyway takes the next request's bytes for a sum head
  and either refuses them ("negative size", which a client reports as a broken
  pipe) or parks both ends. Measured against stock rsync 3.5.0 into an empty
  sink: at 27 the peer names four files with no prologue and writes three
  markers (two rounds and the goodbye), at 30 six (two chunk retirements, three
  rounds and the goodbye) and at 31 seven (two, four and the goodbye).
  `Sender#takes_no_data?` is the one predicate; `spec/sender_chunked_spec.cr`
  counts the rounds hermetically, in both list shapes, and
  `spec/server_interop_spec.cr` drives a stock client's `-n` pull at 27, 30 and
  31.

- **Directory attributes are set last.** `Receiver` applies a directory's
  mode and mtime once the transfer and the deletions are done, because writing
  or removing a child puts the mtime back. `--omit-dir-times` skips the time
  and keeps the mode, and an in-place `--backup` turns it on as rsync does.

- **Size limits and link times belong to the receiving side.** `--max-size` and
  `--min-size` are applied by `Receiver#verdict` (`outside_size_limits?`) to
  regular files: a stock sender lists every file and sends the limit to nobody
  that sends (measured: a pull sends no `--max-size` word, a push sends it to
  the server), so a push of a large file reaches this side and must be skipped
  here. A sending server still refuses the word. `--omit-link-times` (`-J`) makes
  `apply_symlink_times` leave each link with the stamp it was created with. A
  device node's number comes from `st_rdev` (`FileStat::Info#rdev`); it used to
  be sent as 0,0, which an unprivileged receiver can make. The interop specs
  for these and for `-B`, `-x`, `--ignore-errors`, `--super` and `-XX` are in
  `spec/interop_option_coverage_spec.cr`.

- **`--no-W` is read on a server command line (issue 187).** A stock client
  writes `--no-W` when `--inplace` and an explicit `--no-W` come together (not
  with `--append`, and not for `--no-W` alone), so `ServerArgv` reads `-W`,
  `--whole-file`, `--no-W` and `--no-whole-file` last-one-wins, as stock does.
  The flag decides the `--append` refusal, and whether the receiver offers
  block sums: `-W` offers none (issue 272), `--no-W` offers them. This port's
  client never writes `--no-W` and does not need to: a stock server gives it a
  delta with or without the word.

[or]: https://github.com/kristapsdz/openrsync
