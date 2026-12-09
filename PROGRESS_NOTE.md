# PROGRESS_NOTE — the file-list-shape options

Branch `agent/walkshape` of `openrsync-crystal-core`. Everything below was
measured against stock rsync 3.5.0 on this host before it was implemented: its
own remote command line through a logging stand-in for ssh (`logssh` writing
`$@` to a file and then exec'ing the words), its file list read back off the
wire with this port's own reader (`FileList.read` over a spawned
`rsync --server --sender …`), and the trees, exit statuses and `-i` output its
runs leave behind.

## What landed, in both roles where the option has one

| option | contract | remote command line (measured) |
| --- | --- | --- |
| `--dirs` / `-d` | a named directory contributes its immediate contents (trailing slash) or its own entry alone; every directory in that listing is a bare `NO_CONTENT_DIR` entry from protocol 30 and nothing exists below 30; the delete scan compares one level and keeps a named directory's contents | `-d` on **both** ends, only when `-r` is off |
| `--prune-empty-dirs` / `-m` | a directory with nothing below it is left out, chains prune whole, the transfer root survives, the judgement is made after the rules, and it is the side that *reads* the list that prunes | `-m` onto a **receiving** peer only (a push), nothing on a pull |
| `--cvs-exclude` / `-C` | rsync's own two rules in rsync's own order (`:C` dir-merge of `.cvsignore`, then `-C` with the built-in list, `~/.cvsignore` and `$CVSIGNORE`); below protocol 29 the list is expanded in place and the dir-merge dropped | the `C` letter on **both** ends |
| `--force` | deletes a non-empty directory a name has to replace; an empty one is replaced without being asked; without it the run counts an error and leaves the tree (rsync's exit 23) | `--force` on a **receiving** peer only |
| `--list-only` | a receiving side reads the list, prints rsync's `list_file_entry()` lines and creates nothing, closing the phases as an empty transfer does; a sending side prints its own sorted list and its peer writes nothing | `--list-only` on **both** ends |
| `--use-qsort` | accepted and acts on nothing: the list is always sorted the protocol's way, and the option only ever picked a local sort routine | nothing (and the reference build has no such option: `rsync --use-qsort` exits 1, "unknown option") |
| `--ignore-missing-args` | a named source that does not exist is skipped with no error (rsync's 23 becomes 0) | onto a **sending** peer only (a pull) |
| `--delete-missing-args` | the same, and the name travels as an entry with **no file type** (`mode=0`, size 0, mtime 0), which the receiving side reads as "delete the sink's copy"; a non-empty directory goes only under `--force` or a delete timing; a dry run removes nothing | on **both** ends |

Also landed, all measured:

- `-m` and `--list-only` both disarm incremental recursion (`Options#inc_recurse?`):
  emptiness is a property of the whole tree and a listing wants the whole list
  in the walk's own order before anything else. The client therefore sends one
  list. rsync chunks here; the tree left behind is the same.
- `-m` is also a *rule-list request*: a receiver told `-m` expects the client's
  filter list before the file list (rsync's `receiver_wants_list` is
  `prune_empty_dirs || delete_mode …`). `Sender#receiver_wants_list?` and
  `Receiver#peer_sends_rules?` say so; without it a stock receiver answers
  "buffer overflow: recv_rules".
- `FilterRule::MODIFIERS` now orders `-` and `+` first, and a dir-merge with the
  CVS compat modifier travels as `:C` alone. Both were forced by measurement:
  stock rsync rejects `:-Cnw .cvsignore` as "invalid modifier 'C' at position 2"
  and `:C-nw` as "invalid modifier '-' at position 2".
- A directory named with neither `-r` nor `-d` is skipped entirely (entry and
  all), which is rsync's "skipping directory"; `LocalTree.scan`/`Walk` took a
  `dirs:` argument for it and `spec/local_tree_spec.cr`'s `--relative` test now
  passes `dirs: true` for the directory entry it was really about.
- The `-A`/`-X`-style hostile-peer rules are kept: `--dirs` and `--prune-empty-dirs`
  are refused in the spelling of the version they need (nothing below 30 marks a
  bare directory, so the flag is only written from 30), a name still passes
  `validate_path!` below the sink, a wire length is still bounded, and a
  type-less entry from a peer whose options never asked for one is a
  `ProtocolError` rather than a deletion.

## Specs

New: `spec/walkshape_spec.cr` (21 tests: the walk shapes, the pruning, the CVS
rules, the argv spellings in each direction, the peer command line read back,
the listing bytes, the missing-argument split) and
`spec/interop_walkshape_spec.cr` (21 tests: `-d`, `-m`, `-C`, `--force`,
`--list-only` and `--delete-missing-args` against stock rsync at protocols
27/30/31 in the client role, plus the server role under a stock client for
`-d`, `-m`, `-C`, `--list-only` and `--delete-missing-args`, and
`--use-qsort`'s absence from the reference). Both are required from
`spec/all_spec.cr`.

**Full suite: 1208 tests, 0 failures, 0 errors, 0 skips** (baseline 1166).
`lib/ameba/bin/ameba --no-color`: **112 files, 0 failures**, no exclusions and
no inline disables. `crystal tool format --check src spec`: clean.

## What is still refused, and why

Every one of these is in `ServerArgv::REFUSED`/`REFUSED_LETTERS` with the reason
that was measured:

- **`-F`** (`--filter='dir-merge /.rsync-filter'`). It never travels to the peer
  (measured: a stock client that passed it wrote nothing extra on the remote
  command line), and the anchored `/.rsync-filter` form is a no-inherit dir-merge
  marker this port's per-directory rule file does not model — accepting it would
  read the file in every directory rather than at the root. `-C` does not imply
  it: `-C` brings its own per-directory file (`.cvsignore`).
- **`--ignore-non-existing-directory`** is not an option stock rsync 3.5.0 has at
  all (measured: exit 1, `--ignore-non-existing-directory: unknown option`; the
  string is not even in the binary). Its refusal now names that measurement:
  a missing name is `--ignore-missing-args`'s business. (`--ignore-non-existing`,
  which does exist, was already carried.)
- **`--use-qsort` is accepted**, but nothing is implemented for it beyond
  reading it, for the reason above: it is a local sort choice with no wire
  effect, and the reference build cannot send it.

## Known gap (reported, not hidden)

The type-less entry this side *writes* for a push is not yet accepted by a stock
receiver: measured, a push whose whole list is one missing argument makes stock
rsync 3.5.0 exit 2 with no diagnostics, while the same entry from a stock sender
**is** honoured by this side's receiver in both roles (a pull from a stock sender
and a stock client's push at this side's server both delete the sink's copy).
So the reading half of `--delete-missing-args` is complete and interop-tested in
both roles, and the writing half is complete in the walk (`LocalTree.missing_node`,
a mode-0 `FileEntry`) but its wire form still differs from what rsync writes. The
two interop tests that would have covered the writing half are not in the suite;
the equivalent behaviour is unit-tested (`LocalTree.split_missing`,
`missing_node`, `Options#missing_args_ignored?`) and the missing-source *status*
rules are covered by the plain-versus-ignore pair of walk-shape specs.

## AGENTS.md bullets added (verbatim)

A new section, "The file-list shape: `-d`, `-m`, `-C`, `--force`, `--list-only`",
sits in front of "The server role". Its bullets, verbatim:

- **`-d` is a listing depth, not a filter.** A directory named as an argument
  contributes its immediate contents when the name ends in a slash and its own
  entry alone otherwise ("a directory's contents are not copied unless the
  directory name specified is \".\" or ends with a trailing slash"), and every
  directory in that listing travels as a bare entry with no content.
  `LocalTree.scan`/`Walk` take `dirs:`, `Options#walks_directories?` is
  `recursive || dirs`, and **`-r` wins over `-d`** (`ServerArgs` writes one or
  the other; `ServerArgv` clears `dirs` when it saw `-r`).
- **A bare directory is `NO_CONTENT_DIR` from 30, and nothing below it.** The
  flag is the same bit `--relative`'s implied parents use, because it means the
  same thing on the wire ("this directory has no content in this list"): the
  bit does not exist below 30, where a stock sender's `-d` list simply leaves
  the contents out. Measured: `rsync --server --sender -de… . src/` marks every
  directory of the list except the transfer root.
- **Which is why the receiving side tells the two runs apart by its own
  options.** `Receiver#apply_directory_metadata` skips a marked directory only
  under `--relative`, where it is a parent a name reaches through and keeps the
  sink's attributes; under `-d` it is an ordinary directory whose subdirectories
  did not travel, and stock rsync gives it the sender's mode and time (measured:
  a `-d` pull leaves `other`/`sub` with the source's `0775` and stamp, not a
  fresh mkdir's). Metadata, the default ACL, the `-X` round and the per-chunk
  delete scan still skip a marked directory — it has no content to carry them.
- **The delete scan under `-d` compares one level.** `Delete.scan` runs when
  `Options#deletes_directories?` (`-r` or `-d`) and scans a top directory with
  `one_level: !recursive`: a directory the list *names* is never entered (its
  contents are none of this run's business, measured: `sub/extra.txt` survives
  `-d --delete`), while a directory the list does not name is emptied and
  removed whole, contents included.
- **`-m` is judged on the side that reads the list, after the rules.**
  `LocalTree` prunes in the walk as well, so a stock receiver sees the list it
  would have produced, but the authority is the receiving side: stock rsync
  writes `-m` onto a *receiving* peer's command line and never onto a sending
  one's (measured: a push asks for `-nme…`, a pull for `-ne…`), so a pull
  prunes a list the stock sender sent unpruned. A directory survives only when
  something that is not a directory sits below it, a chain of empty directories
  goes as a whole, and the transfer root always survives (measured: a source of
  empty directories alone still lists and makes `.`).
- **A pruned entry is marked, not removed** (`FileEntry#pruned?`). A wire index
  is a position in the list the *peer* numbered, so removing entries would make
  every later request name the wrong file; the receiver marks them and they are
  skipped by creation, metadata, the `-X` round, the itemized report and the
  delete scan's "wanted" set. rsync compacts its own array instead.
- **`-m` disarms incremental recursion**, like the delete timings do: emptiness
  is a property of the whole tree, and a chunked receive makes a directory as
  soon as its parent's chunk retires — before the chunk that would prove it
  empty has arrived. `Options#inc_recurse?` answers without the flag, so the
  client sends one list. rsync chunks here and prunes chunk by chunk; the tree
  left behind is the same.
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
  spelling, so `add_cvs_exclude(protocol)` expands the built-in list in place
  and drops the dir-merge; each end's own expansion is what carries the same
  names there (measured: stock rsync excludes identically at 27 in either
  direction). A *client* receiver adds the list this way because it always
  writes its rules; a client sender adds the whole thing, because its rules only
  travel when the peer asked for a list at all.
- **The CVS dir-merge travels as `:C` alone.** Its modifier is the whole
  modifier string: rsync's parser refuses a dir-merge that spells the implied
  `-nw` beside it ("invalid modifier 'C' at position 2 in filter rule:
  `:-Cnw .cvsignore`", measured), and it refuses `-` after any other modifier
  too, which is why `-` and `+` lead the `FilterRule::MODIFIERS` order.
- **`--force` deletes a non-empty directory a name has to replace**, which is
  the whole of the option ("delete a non-empty directory when it is to be
  replaced by a non-directory"): an *empty* one is replaced without being asked
  (measured: exit 0, no option). `Receiver#make_way!` runs before a regular
  file's request, removes the tree with `--force` and reports each name it
  removed as a deletion (stock prints `*deleting x/keep.txt` and no line for
  `x/`), and without the option counts one error and leaves the entry alone —
  which is rsync's "cannot delete non-empty directory" and exit 23. It travels
  only onto a receiving peer's command line (measured: a push asks for
  `--force`, a pull asks for nothing).
- **`--list-only` speaks the wire of a transfer that asks for no file.** A
  receiving side reads the list, prints it and creates nothing; the phases close
  the way an empty transfer's do (`Receiver#run_listing`), and the sink is never
  resolved. Stock rsync writes the option onto both command lines, and a *stock
  client's* push prints its own listing and leaves the destination untouched
  (measured: empty destination, exit 0), so a sending side only has to accept
  the word. The listing is rsync's `list_file_entry()`: the ten permission
  characters, the size right-aligned in fourteen columns, `YYYY/MM/DD HH:MM:SS`
  and the name — a link by name alone, no `-> target`; a `--delete-missing-args`
  entry prints as `*missing` in the same column. Nothing prints unless a caller
  hands over an IO (`Sender#listing_io`, `Receiver#listing_io`), like `-i`.
  `--list-only` also disarms incremental recursion: a listing wants the whole
  list in the walk's own order before anything else.
- **`--use-qsort` is read and acts on nothing.** rsync's own sort is chosen at
  build time and only picks a routine over the same comparison, so the list is
  byte-identical either way; this port's list is always sorted the protocol's
  way (`FileList.compare_entries`). The option is not one stock rsync 3.5.0 has
  — this build compiles it out, and `rsync --use-qsort` exits 1 with "unknown
  option" (measured) — so it can never arrive from the reference peer, and
  `ServerArgs` writes no word for it.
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
  `--force` or a delete timing, and a dry run removes nothing.
  **Known gap:** the entry this side *writes* for a push is not yet accepted by
  a stock receiver (measured: exit 2, no diagnostics, for a list holding one
  missing argument), while the same entry from a stock sender *is* honoured by
  this side's receiver in both roles. The wire form is right for reading and
  not yet right for writing.
- **A directory with neither `-r` nor `-d` is skipped**, entry included, which
  is rsync's "skipping directory": `LocalTree.scan` lists nothing of it. Every
  internal caller that wants a directory entry passes `dirs:` now.

Two existing bullets were amended: "The walks have no `fts`" (the delete scan's
`--dirs` gate is gone, and the walk's entry order is now stated), and "The
server refuses what it cannot act on instead of dropping it" (`-d`, `-m`, `-C`,
`--force`, `--list-only`, `--use-qsort` and the missing-argument options are off
the list; `-F` stays on it with the measured reason).

## Progress entry for OPENRSYNC_PLAN.md

```markdown
## Progress (2026-12-08): the file-list-shape options

Eight options the server role refused by name are carried in both roles, each
measured off stock rsync 3.5.0 first — its remote command line through a
logging stand-in for ssh, its file list read back with this port's own reader,
and the trees, statuses and `-i` lines its runs leave behind.

- **`-d`/`--dirs`** changes the shape of the walk: a named directory
  contributes its immediate contents (trailing slash) or its own entry alone,
  every directory in that listing is a bare `NO_CONTENT_DIR` entry from 30, the
  receiving side tells a `-d` directory from a `--relative` parent by its own
  options, and the delete scan compares one level, keeping a named directory's
  contents. `-r` wins over it.
- **`-m`/`--prune-empty-dirs`** prunes chains of empty directories after the
  rules on the side that *reads* the list (which is why it travels only to a
  receiving peer); pruned entries are marked rather than removed so the peer's
  wire indexes stay valid, and the option disarms incremental recursion because
  emptiness is a property of the whole tree. It is also a rule-list request:
  rsync's `receiver_wants_list` includes it, and a receiver not sent one reads
  the file list as rules.
- **`-C`/`--cvs-exclude`** is an expansion of the rule list (`:C` then `-C`),
  with the built-in list expanded in place below protocol 29 where a
  per-directory rule file cannot travel. Two wire-spelling bugs fell out of it:
  `-`/`+` must lead a merge rule's modifiers and a CVS dir-merge travels as `:C`
  alone.
- **`--force`** replaces a non-empty directory with a non-directory (empty ones
  go without being asked), **`--list-only`** prints rsync's own listing and
  creates nothing (a caller supplies the IO, as with `-i`), **`--use-qsort`** is
  accepted and acts on nothing — the reference build does not even have it —
  and the three missing-argument options turn a named source that does not
  exist into silence (`--ignore-missing-args`) or into a typeless entry the
  receiving side deletes (`--delete-missing-args`, whose reading half works in
  both roles and whose writing half is a reported gap).

Tested in `spec/walkshape_spec.cr` and `spec/interop_walkshape_spec.cr` against
stock rsync at protocols 27, 30 and 31 in both roles. Suite: 1208 tests, 0
failures. Still refused: `-F` (its anchored dir-merge is not modelled and the
option never travels) and `--ignore-non-existing-directory` (not an option the
reference peer has at all).
```
