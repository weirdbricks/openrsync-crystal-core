# Progress note: xattr filter rules (`-x`, `+x`, the `x` rule modifier)

Branch `agent/xfilter`, worktree `/home/labros/git_work/openrsync-worktrees/xfilter`.
Baseline commit `417da6a` (1094 tests, 0 failures). Three commits on top:

- `794e43b` feat: parse rsync's xattr filter rule
- `d1f2865` feat: filter extended-attribute names with an xattr rule
- `2309aae` feat: prove xattr filter rules against stock rsync

## What I implemented

`-X` now filters extended-attribute *names* through the filter list, the way
stock rsync does, and one rule carrying the `x` modifier switches off the
built-in namespace filtering the port applied before.

- **Grammar.** `RuleModifier::Xattr` is rsync's `x`. It parses on any rule type
  (short form `-x`, `-xr`, `-x!`, long form `exclude,x`), it is part of the
  rule's wire spelling, and it is preserved through `promote`/`restrict`.
  `Rules#xattr_excluded?(name, side)` is rsync's
  `name_is_excluded(name, NAME_IS_XATTR, ALL_FILTERS)`; `Rules#match` is the
  path question. A rule carrying `x` never answers about a path and a rule
  without it never answers about an attribute name (rsync's own test in
  `rule_matches`), which is what keeps the file-name grammar untouched.
  Negation, the side letters and wildcards all behave as they do for paths
  (`-x! user.*`, `-xr *`, `-x user.test*`).
- **The switch.** `Rules#saw_xattr_filter?` is rsync's `saw_xattr_filter`: set
  where a rule is *parsed* — a merge directive's `x` counts, a one-sided rule
  that decides nothing here counts, a rule a later clear rule retires counts —
  and kept on `RulesState`, so a dir-merge file raises it for the whole
  transfer. `Xattrs::Policy#owns_namespace?` is the switch and
  `Policy#filtered?` the per-name answer; `manages?`/`removable?` consult it,
  so the listing, apply and removal halves and the `-i` `x` slot all follow one
  decision.
- **The sender** filters as the set is collected (`Xattrs.collect(path,
  copy_all, rules)`), before the entry's block is built and its set index is
  computed, so both ends number the same sets. With no rule the default is
  rsync's: no `system.*` name travels (it was the two `system.posix_acl_*`
  names before).
- **The receiver** applies and removes only what the rules allow, refuses no
  name the rule list legitimately carries (a stock sender lists its `system.*`
  names once the caller owns the namespaces, so `Xattrs::Policy` reaches the
  file-list reader through `FileList::Options#xattr_policy`), and reports no
  `.x` itemized change for a name the rules hide. A name hidden from the
  receiving side is not applied *and* not removed, which is what `-xr *` means.
- **Refusals**, each named: an `x` rule with no pattern ("an xattr rule needs a
  pattern"), a merge-only modifier (`e`, `n`, `w`, `-`, `+`) on a rule that is
  not a directive, a control byte in the pattern (reported by its number, not
  replayed with the line), plus rsync's own "filter rules are too modern" for a
  peer below protocol 29. Stock rsync 3.5.0 accepts a control byte in such a
  pattern; that one refusal is the port's own (see AGENTS.md).

## Measurement first

Every behaviour was measured against stock rsync 3.5.0 before it was written,
with `--debug=FILTER3` (sender/generator/receiver hide/protect decisions) and
with the sink's own attribute names read back afterwards; the wire spellings
were captured by teeing the client's and the server's streams through a
stand-in for ssh. Pinned facts:

- with no rule, `-X` copies `user.*` (non-root) and never touches `system.*`;
- `-x system.*` hides the namespace and the sink's `system.*` name survives;
  the sink's extra `user.*` names are still removed;
- `-x! user.*` hides every non-`user.` name on both sides;
- `-xr *` hides every name from the *receiving* side, so nothing is applied and
  nothing is removed; `-xr user.a` leaves the sink's own value in place;
- `-x user.test*` hides the names it names and protects the sink's copies of
  them from removal;
- once *any* `x` rule exists the sender lists `system.*` names it skipped
  before (measured: `system.posix_acl_access` appears in the list under
  `-f'-x user.test*'`, and a delete push with a rule makes a stock non-root
  receiver store it as `user.rsync.%system.posix_acl_access`);
- the `x` modifier travels as part of the rule prefix: a pull at 31 sends
  `-!x user.*`, a push with `--delete` sends `-xr *`, and below protocol 29 the
  transfer fails with "filter rules are too modern";
- a `.x- <file>` merge directive sets the flag but its file's rules stay path
  rules (rsync's `FILTRULES_FROM_CONTAINER` has no `FILTRULE_XATTR`), and
  rsync 3.5.0 refuses a *prefixed* line inside a merge file altogether.

## Specs and counts

New: `spec/xattr_filter_spec.cr` (38 tests), `spec/interop_xattr_filter_spec.cr`
(8 tests), `spec/server_interop_spec.cr` (+4 tests), `spec/filter_rule_spec.cr`
(+1 test: the `x` modifier is rsync's). Two lines of the rules golden moved from `-x bad` to `-z bad` in `spec/fixtures/rules_script.txt` and
`spec/fixtures/rules_match_golden.txt`, because `-x` is no longer an unknown
modifier and the section is about rules that fail to parse.

| class | tests |
| --- | --- |
| `XattrFilterGrammarTest` | 19 |
| `XattrFilterMatchTest` | 10 |
| `XattrFilterFileSystemTest` | 9 |
| `InteropXattrFilterTest` | 8 |
| `ServerInteropTest` (xattr-filter additions) | 4 |
| `FilterRuleTest` (addition) | 1 |

Full suite: `crystal run spec/all_spec.cr` → **1145 tests, 0 failures, 0 errors,
0 skips** (baseline 1094). `lib/ameba/bin/ameba --no-color` → 107 files
inspected, 0 failures, no exclusions and no inline disables.
`crystal tool format --check src spec` → clean.

Four full runs were made; three were clean and one reported an *error* (not a
failure) in `InteropInplaceTest`, from `crystal build` of
`spec/support/rsync_server.cr` failing with "getcwd() failed: No such file or directory"
while another suite run was in flight in the same worktree. It does not
reproduce, including with the same seed (7104), and nothing in this change
touches the working directory or that spec.

## What I left out, and why

- **rsync's non-root `user.rsync.%<name>` rename.** With an `x` rule in play a
  stock sender lists `system.*` names, and rsync's non-root receiver stores
  them as `user.rsync.%system.posix_acl_access`. This port reads such a name
  and drops it (its privilege test refuses it), because the rename is the
  `--fake-super` namespace, which this port does not implement. Divergence
  recorded in AGENTS.md; the case is covered by a spec on each side.
- **Widening what may be removed.** No rule makes a `system.*` name the sink's
  to lose, where rsync's switch-off would let a *root* receiver remove one.
  That is the existing `-X` rule kept as is, and it cannot be measured here
  (a non-root process cannot create a `system.*` name other than an ACL, and
  cannot remove one).
- **A control byte in an xattr pattern is refused** where stock rsync accepts
  it. This is the port's own hardening (a rule that fails to parse is reported
  with its line) and it is made only for `x` rules, so the path grammar keeps
  its leniency.
- **No fixture sets an attribute on a symlink**, for the reason already
  recorded: Linux refuses every extended attribute on a link to an unprivileged
  process. The `-x` behaviour for a link's set is the same code path as a
  file's.
- **A pull whose source holds an ACL and whose rule does *not* exclude
  `system.*`** is read here rather than refused, but the ACL is then dropped by
  the non-root policy: the sink's own ACL stands and the source's does not
  arrive. rsync's answer is the `user.rsync.%` copy above. Both are pinned.

## AGENTS.md bullets added (verbatim, in "Extended attributes (`-X`)")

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
  rule with no pattern ("an xattr rule needs a pattern"), a merge-only modifier
  (`e`, `n`, `w`, `-`, `+`) on a rule that is not a directive, and a control
  byte in the pattern, reported by its number rather than replayed with the
  line. The last one is this port's own — stock rsync accepts such a pattern —
  and it is made only where `x` is: a path rule keeps openrsync's leniency.
  Everything the reference refuses here, this port refuses the same way.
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

## Progress entry for OPENRSYNC_PLAN.md

```markdown
## Progress (2026-12-08): Phase 5, extended attributes (`-X`, stage X3: an xattr filter)

The gap the X2 entry left open — an xattr filter (`--filter='-x ...'`) — is
in, in both roles and against stock rsync 3.5.0 at 30 and 31. Stock rsync's `x`
rule modifier filters extended-attribute *names*, and one such rule switches off
the built-in namespace filtering this port applied before, so `-x system.*`,
`-x! user.*` and `-xr *` now do what the manual says: the sending side lists
only the names the rules allow (before the entry's block is built, so the set
cache stays honest), and the receiving side applies and removes only those,
without reporting a `.x` itemized change for a hidden name. Every behaviour was
measured off 3.5.0 first, wire spellings included; the refusals (no pattern, a
merge-only modifier, a control byte, and rsync's own "too modern" below 29) and
the interop runs — pull, push, itemize and a stock client driving this side's
server in either role — are in `spec/xattr_filter_spec.cr`,
`spec/interop_xattr_filter_spec.cr` and `spec/server_interop_spec.cr`. 1145
tests, 0 failures; ameba and the formatter clean. Two divergences are recorded
in AGENTS.md: no `user.rsync.%<name>` rename for a non-root receiver, and no
rule ever makes a `system.*` name the sink's to lose.
```
