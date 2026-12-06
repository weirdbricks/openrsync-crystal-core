# openrsync-crystal-core

An independent Crystal port of the [kristapsdz/openrsync][openrsync] protocol
core. It speaks the real rsync wire protocol (protocol 27 to begin with), so it
interoperates with stock `rsync`, and it works on any `IO`.

This is **not** an official openrsync project. It is a from-scratch Crystal
translation of the OpenBSD-style C in openrsync, tracked against openrsync
commits rather than rsync or Apple's fork. rsync itself is GPLv3 and is used
only as a protocol reference (`csprotocol.txt`, packet captures), never
translated.

The shard deliberately ships **no transport and no CLI**:

| Shard | Role |
|---|---|
| `openrsync-crystal-core` (this repo) | handshake, file list, checksums, delta algorithm, sender and receiver roles, filter rules, server argv builder |
| `openrsync-crystal-ssh` | spawns `ssh` and exposes it as a transport |
| `openrsync-crystal-ssm` | SSM session plus bridge framing |
| `openrsync-crystal` | thin `rsync`-style command wiring core and transports |

## Status

Phase 1 (protocol 27 client) has started. Ported so far, each with golden
tests captured from openrsync's own C: MD4 and the fast, seeded MD4 and rolling
checksums (`hash.c`, plus the window `blocks.c` slides), the multiplexed
framing (`Mplex`), the typed stream (`Wire`) from `io.c`, and the file list
(`FileList`) from `flist.c`, the version/seed handshake (`Session`), the
remote argv builder (`fargs.c` from `server_args.cr`), block transfer
(`blocks.c`), and both client roles (`sender.c`, `receiver.c`). Push and pull
are tested end to end against stock rsync. Next are the remaining protocol-27
edges: `--checksum`, `--delete`, hard links, and itemized output. Everything
else is still to come; see the workspace plan in `../OPENRSYNC_PLAN.md`.

## Requirements

Crystal >= 1.20.0. Syscalls the stdlib lacks (the `*at` family, xattrs, ACLs)
are declared through `lib LibC`, as the stdlib does itself.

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
files (`misc.c` Friedl/Miller, `mkpath.c` Regents of the University of
California) additionally require their notice in binary distributions.

[openrsync]: https://github.com/kristapsdz/openrsync
