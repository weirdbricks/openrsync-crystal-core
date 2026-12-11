# Performance opportunities: full code pass (post-`6a3823f`)

Status at `0f21ff6`: the opportunities below were implemented after this
audit — wire scalar scratch (`720d54a`), owner-name cache (`b0a1f5a`),
allocation-free list sort (`6ab18bc`), stat-once walk (`689629a`), destination
probes (`3b0e527`), identity caches (`1334765`), per-entry list churn
(`615005e`, `2783ff9`), matched-block window reuse (`b6d25e1`), matcher
pointer walk (`35dec07`), digest-while-writing (`927aacf`), one codec/reader
per transfer (`c9ba609`, `d181b8f`), literal-buffer reuse (`7864399`),
frame-payload recycling (`22ebd64`), xattr/ACL cache lookup (`a8bba16`),
parent-guard allocations (`cf44e68`), chunk/plan cursors (`3ab6c60`),
chmod/chown skips (`ee9b3e4`, `20f4957`, `309e016`), libxxhash (`3b74ca8`),
and wire-frame coalescing (`0f21ff6`). Kept as the record of the audit
and its measurements; re-measure before acting on anything left here.

Scope: everything after the two optimization passes recorded in issue #2.
Method: full read of the data path (wire, mplex, transport, chunks, compress,
blocks, sender, receiver, file list, digests) plus release-mode micro- and
end-to-end benchmarks on this host. Ranked by expected win. Wire behavior is
unchanged for every item unless flagged.

## 0. The benchmark binary was a debug build (dominant finding)

The bench harness deploys `bin/openrsync-crystal` built by the documented
command, `shards build` (README/AGENTS), and `shard.yml` has no `flags:
--release`; `shards build` delegates to `crystal build` with no flags, which
is Crystal's default (unoptimized) codegen. Worth verifying on the deployed
binary either way, because the difference is enormous. Measured on this host
with the same code compiled both ways:

| kernel (100 MiB, 32 KiB updates) | debug build | `--release` |
|---|---:|---:|
| xxh128 (the negotiated digest at 30+) | 175 MB/s | 4,600 MB/s |
| xxh64 | 235 MB/s | 10,000 MB/s |
| md4 (default below 30) | 52 MB/s | 1,270 MB/s |
| md5 | 925 MB/s | 970 MB/s (LibCrypto) |
| `Checksum.fast` | 104 MB/s | 4,900 MB/s |

Every bounds check, every non-inlined call and every unoptimized loop in the
hot path pays this tax. This alone can account for the ~3x cold gap in issue
#2 on top of the pre-fix costs the two passes already removed.

Fix (outside this shard): build with `shards build --release`, or add
`flags: --release` to the target in the CLI shard's `shard.yml`, and re-run the
SSH matrix. Nothing in core needs to change for this.

Note the harness also compiles `spec/support/rsync_server.cr` with
`--no-debug` (interop helpers) and the CLI shard pins core at a released tag,
so a bench run may not even contain the local perf commits.

## 1. Per-entry allocation churn on the file-list path (the `small` dataset)

All wire-legal, all internal.

1. **Wire scalars allocate on every field, both directions** (`wire.cr`).
   `int_bytes`/`short_bytes`/`long_bytes`/`varint_bytes`/`varlong_bytes`/
   `ndx_bytes` allocate 2-10 bytes per call, and every scalar read goes through
   `read_bytes`, which allocates its result (`read_byte` = `read_bytes(1)`).
   An entry's decode is 25-40 small allocations, its encode 10-16. Route the
   fixed-width scalars through one per-`Wire` scratch (`read_bytes_into` already
   exists for reads; writes consume synchronously so a write scratch is safe).
   Keep the `max_alloc` check ahead of any allocation and keep fresh buffers
   where callers retain them (ack echo, `read_vstring`).
2. **Owner names are resolved through NSS per entry** (`file_list.cr`
   `read_one_owner`/`resolve_owner`, `acls.cr` `read_names`): the writer sets
   `USER_NAME_FOLLOWS`/`GROUP_NAME_FOLLOWS` on every named owner and never uses
   `UID_SAME`/`GID_SAME`, so the reader does `getpwnam_r`/`getgrnam_r` plus
   allocations twice per file (5000 files = ~10k lookups of constant data).
   The write side caches this (`ChunkState#names`); the read side should too.
3. **The list sort allocates per comparison** (`file_list.cr` `pieces` /
   `path_pieces`): `split('/')`, a `"#{part}/"` map and an array concat on both
   sides of every comparison in `sort_by_name!`, `FileChunks#sort_chunk`,
   `FlistWriter::Chunk#sort!`. An allocation-free comparator (byte walk with
   the trailing slash appended virtually) or one precomputed key per entry
   removes ~10^6 small allocations on a 5000-entry list.
4. **`read_name` builds a name in 3 allocations and validates in ~6 scans**
   (`file_list.cr` `read_name`/`validate_path!`): read into one buffer, one
   `String.new`, one or two validation passes. Every refusal must stay.
5. **`FileEntry` allocates a 16-byte zero digest per entry** even without
   `--checksum` (`file_list.cr` `FileEntry#digest`): a shared read-only zero
   constant, replaced (never mutated) when a digest is filled.
6. **Eight dead destination probes per received file** (measured with
   strace: 25k failed `lstat` + 15k failed `stat` on a cold 5000-file sink,
   40k of ~60k file syscalls): `request_file` stats `path` and `make_way!`
   stats it again (`receiver.cr:2394`, `:2317`); `usable_copy?` runs
   (`File.symlink?` + `File.file?`) twice per file, once in `basis_blocks` and
   again in `Basis.new`, with `File.file?` a third time (`receiver.cr:2882`,
   `:2585-2586`, `receiver_intake.cr:52`). Pass the stat fact between the
   adjacent calls. Low-medium risk (narrows a documented TOCTOU window by
   microseconds); `guard_parents!` and the exclusive create stay as they are.
7. **Process-constant identity lookups per file**: `Permissions.in_group?`
   does `getgroups(2)` twice plus an allocation per transferred file (10k
   calls for 5000 files) and `super_work?` calls `getuid` per file
   (`permissions.cr:107-115`, `server_args.cr:680-681`). Cache per process, as
   stock does in `uidlist.c`. No risk.
8. **`guard_parents!` allocates per component** (`receiver.cr:1944-1961`):
   `name.split('/')` and `File.join` per parent, at least twice per entry.
   Make it allocation-free (scan the bytes, early-out on names without `/`).
   Do **not** memoize verified prefixes: `make_way!`, `remove_tree` and
   `clear_for_link` can change a parent's kind mid-run and chunked arrival
   order means each call must re-stat (the hostile-peer guard).
9. **The sender's 32 KiB literal buffer is allocated per file**
   (`sender.cr` `send_tokens`): 5000 files = 5000 x 32 KiB zero-fills. Hoist to
   a reused `Sender` buffer (the same for `matched_buffer`).
10. **One `TokenReader` per file** (`receiver_intake.cr:114`): two Proc
    allocations and `LibZ::ZStream` setup per file even uncompressed, and a
    full `inflateInit2`/`inflateEnd` (~40 KiB zlib window through the GC) per
    file when compressed, so the class's documented `inflateReset` reuse path
    is dead code. The class is already designed to span files (`start_file`);
    hoist one reader per transfer. Wire behavior unchanged.
11. **A fresh `FileIdentity`/stat per directory entered and a second lstat per
    regular file with `-H`** (`local_tree.cr`, `sender.cr` `fill_identities`):
    one `fstatat`-style read returning the whole stat would serve both.
12. **`-X`/`-A` set caches are linear scans** (`xattrs.cr` `cache.index`,
    `acls.cr`): quadratic when many distinct sets appear. Add a `Hash` beside
    the ordered array (both value types already define `==`/`hash`).
13. Smaller: `Acl.empty` allocates per entry with `-A`; `prune_empty_dirs`
    allocates a substring per component with `-m`; `FlistWriter#pending?`
    rescans all chunks per round; `@plan.shift?` is O(n) per chunk
    (`sender.cr:463`); `path_for` rebuilds a `File.join` 4-6 times per entry
    (`receiver.cr:4342-4348`).

## 2. Metadata syscalls that change nothing (policy decision)

`apply_mode` runs `chmod` unconditionally under `-p` and `apply_owner` runs
`lchown` whenever an id is settable (`receiver.cr:3896-3901`, `:4121-4153`),
even when the value already matches; stock compares against the stat and
skips. The cold path needs the chmod (the temp file is created 0600), so the
win is in attribute-only updates, re-runs and directory stamping. Not free: a
same-value chmod/lchown still moves ctime, so this needs an explicit sign-off
(the `-p`-off branch already accepts the trade, `receiver.cr:3913-3915`).

## 3. Delta path: the digest is a second full pass

`inline_digest?` folds the whole-file digest into literal writes only for the
cold path and trusting appends; a delta (`blksz > 0`) reopens the file and
re-reads every byte in `file_digest` (`sender.cr:1539-1562`, `1466-1498`). The
matcher already walks every byte in order, so the digest can be fed from the
scan (or at least from the already-open reader). For a 100 MiB delta that
removes ~100 MiB of preads and one whole-file hash; for 5000 small delta
files, 5000 open+fstat+close cycles. Keep the `SourceShrank` fallback (a
partial digest must never be sent) and the append variants.

## 4. Matcher scan loop (near-cold deltas)

`BlkMatcher#find` (`blocks.cr:864-881`) re-fetches the window through the
abstract `BlkSource#at` (virtual call plus `FromFile#fill` bookkeeping and two
slice constructions) for every byte scanned, though only one byte changes per
slide. `BlkSource#byte` exists for exactly this and is dead code. A tight loop
over one buffer with pointer reads would cut the per-byte cost that currently
dwarfs `RollingChecksum#slide`. Related small items: `window_digest` builds a
fresh digest state (and for xxhash a fresh custom secret, a pure function of
the per-file seed) per candidate; `digest_key` shifts a `UInt128` per byte;
`BlkSet#initialize` re-validates and `block_set` dups the block array per
request (`blocks.cr:509-512`).

## 5. Framing and plumbing (mostly safe)

1. **One multiplex frame per wire field** (issue #11, landed). Fields written
   inside a `Wire#coalesced_writes` block now leave as one frame per
   `Wire::COALESCE_MAX` (64 KiB) instead of one per `write_bytes`: a file list
   chunk, a request or an answer costs a handful of frames rather than ~10-13
   per entry. The demux reassembles arbitrary frame boundaries, so the payload
   bytes are unchanged and stock rsync reads the gathered frames as readily as
   the scattered ones; only the frame layout differs, which is now explicitly
   outside the compatibility contract. The blocks sit on the message writers
   (`FileList#write`/`write_chunk`, `FlistWriter#write`, `Rules#write`,
   `Receiver#request`, `Sender#answer`/`#write_answer_attrs`); markers, stats
   and the handshake stay one frame each, and `--files-from` forwarding keeps
   one frame per `CHUNK` piece on purpose. The allocation-free scalar scratch
   (1.1) is the other half of this.
2. **A fresh codec writer per file when compressing** (`sender.cr:1648-1661`):
   `TokenWriter` documents a per-file `deflateReset` path that never runs
   because the sender builds a new writer (and `deflateInit2`) per file, plus
   two ~16 KiB buffers. Hoist one writer per session. (No effect on the
   uncompressed benchmark.)
3. **Payload buffer churn in the reader**: `Mplex.read` allocates per frame and
   the reader fiber passes frames through a channel; the allocation churn is
   the likely source of the `futex` storm in strace (19-23k per run). A small
   payload free-list would cut GC pressure on the bulk path; the zero-copy
   `read_transient` already avoids the second copy for literals. Medium-high
   risk: it must not collide with the zero-copy contract (a caller retaining a
   literal across the next read) and `max_alloc` must stay at frame-read time.
4. `read_bytes` flushes the write side before every read (`wire.cr:493`), i.e.
   per scalar; harmless when the buffer is empty, but it is a branch and two
   virtual calls per read.

## 6. Micro items worth knowing (measured, release mode)

Release-mode kernels are already fast: xxh128 4.6 GB/s, xxh64 10 GB/s, md4
1.3 GB/s, `Checksum.fast` 4.9 GB/s, file read 7 GB/s, file write 2-3 GB/s. So
the pure-Crystal digests are **not** the bottleneck in a release build and the
"already optimal" list is large: the cold literal path is single-pass with
inline digest, the ack echo is verbatim, block-list reads are batched 4096 at a
time, matcher keys are packed structs, `Transport::Child` buffers 256 KiB.

Remaining digest micro-optimizations, for completeness: XXH3 keeps its
accumulators in a heap `Array(UInt64)` (`StaticArray` would likely close part
of the gap to xxh64's 10 GB/s); per-stripe helpers lack `@[AlwaysInline]`;
`Checksum.seed_bytes` allocates 4 bytes per stream; `checksum.cr`'s
`fast` could delegate to `RollingChecksum.of` (same semantics, one
implementation). An optional libxxhash dlopen (like the lz4 precedent) would
reach the C library's 15-25 GB/s but is a dependency tradeoff against the
deliberate pure-Crystal choice.

## 7. Correctness items found along the way

1. **A cold pull of many small files deadlocks** — fixed. This side receiving
   from a stock `--server --sender` hung in both debug and release builds: all
   directories landed, zero files did, and both processes went idle.
   Reproduced at 4090 and 5000 files, fine at 2000 (10 or 50 dirs made no
   difference), so the trigger was the request volume.

   **Root cause**: `run_single` wrote *every* request (and `NDX_DONE`) before
   it read a single answer: `request_files` filled the 64 KiB pipe to the
   sender, the eager sender's answers filled the 64 KiB pipe back (the reader
   fiber only drains 16 frames ahead, `Wire::READER_BUFFER`), and both ends
   blocked on a full pipe. ~2000 requests fit under the pipe, more did not.
   rsync has no such problem: its generator writes requests while a separate
   receiver child reads answers.

   **Fix**: one round's requests now go out from a fiber while their answers
   are read on the main one (`Receiver#exchange_requests`), which is rsync's
   own split with two fibers in place of two processes. The chunked path uses
   the same exchange (`Receiver#request_window`), and `Receiver::WINDOW` is now
   only what bounds how much of one chunk is in flight unanswered.
   Regression tests: `receiver_spec`'s "a large batch of requests moves while
   its answers are read" (narrowed pipes, so a few hundred messages fill one)
   and `interop_spec`'s "pull of thousands of small files keeps both pipes
   moving" (the issue's own shape: 5000 x 4 KiB against stock rsync at 31).
2. The pre-existing near-cold pull deadlock (5x20MiB, disjoint basis, chunked,
   protocol 31) from the pass-2 notes is the same mechanism — one window's
   block-sum requests (~100 KB each) written whole before any answer is read —
   and the exchange above removes the mechanism: a window's requests now cross
   while its answers are read. Not reproduced on this host, before or after
   the change: at 5 x 20 MiB, 5 x 20 MiB with forced full transfers, and 30 x
   4 MiB (a ~360 KB stream of requests) the pull completes either way, in
   ~2.5-3.5 s, because the requests fit whatever slack the peer's buffers and
   the frame queue leave. The shape that reliably parks both ends is a request
   stream past that slack (7.1's thousands of small files); the exchange is
   what makes the question moot.
3. **The redo round is still written whole before it is read**, the one round
   the exchange does not cover: `redo_requests` writes every redo request (with
   full-checksum block sums, so a large basis makes one request tens of KB) and
   `NDX_DONE` before `read_redo_answers` reads anything. A redo batch whose
   requests fill the pipe parks both ends exactly as 7.1 did. Triggered by a
   batch of failed digests — a corrupt stream, or a source that changed under
   the transfer — so it is rarer than 7.1 and no new way for a peer to hang
   this side (a peer that goes silent hangs every wait point already), but the
   fix is the same one: `redo_requests`/`read_redo_answers` through the
   exchange, with `read_redo_answers`'s positional bookkeeping rewritten as a
   cursor over the shared queue. The chunked shape of the same round
   (`Receiver#close_chunk_round`) is covered by the same change.

## Suggested order

1. Rebuild the bench binary with `--release` and re-run the SSH matrix (zero
   code change; likely the whole gap).
2. Per-entry work (section 1): wire scalar scratch, owner-name cache,
   allocation-free sort, the eight dead probes per file, identity-lookup
   caches, name read.
3. Delta digest folding (section 3) and the matcher scan loop (section 4).
4. TokenReader reuse (1.10) and the compression writer reuse (5.2).
5. The ctime-touching metadata skips (section 2), once signed off.

## Measured end-to-end on this host (pipes, this side vs stock 3.5.0 peer)

Protocol 31, medians of 3, the same driver built both ways (`bench_tmp.cr`,
stock `rsync --server` as the peer over `Transport::Child`):

| case | debug build | `--release` |
|---|---:|---:|
| 100 MiB random push (this side sends) | 0.72 s | 0.13 s |
| 100 MiB random pull (this side receives) | 0.77 s | 0.12 s |
| 5000 x 4 KiB push | 0.36 s | 0.18 s |
| 5000 x 4 KiB pull | 0.48 s | 0.21 s |

The receiver review's own harness (stock client pushing into this side's
`--server` receiver) puts 5000 x 4 KiB at 0.33 s vs stock's 0.20 s and 100 MiB
at 0.25 s vs 0.17 s, so in optimized shape the remaining gap is ~1.5x per
side, concentrated in the per-file syscall waste of section 1.
