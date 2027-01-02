# openrsync-crystal-core

A Crystal port of the [kristapsdz/openrsync][openrsync] protocol core: the
rsync wire protocol (27-33), handshake, file list, checksums, delta transfer,
sender/receiver roles, filter rules, the remote server argv builder, and
`rsync --server` role. Works on any `IO`; interoperability tested against
stock rsync 3.5.0.

Not an official openrsync project. Based on the ISC-licensed C sources
(see `LICENSE` / `NOTICE`); rsync (GPLv3) used only as a protocol reference,
never translated.

No CLI and no transport policy here (no ssh/daemon decisions):

| Shard | Role |
|---|---|
| [`openrsync-crystal-core` (this)][core] | protocol core, `Sender` / `Receiver` / `Server` |
| [`openrsync-crystal-ssh`][ssh] | ssh transport |
| [`openrsync-crystal-ssm`][ssm] | SSM transport |
| [`openrsync-crystal`][cli] | CLI wiring |

Exception: `Transport::Child` spawns the exact argv given, over pipes, no
shell — used by specs to drive a stock `rsync --server`.

## Status

- **Protocols 27-33**, negotiated down to the lower version; **default 27**.
  Everything version-specific hangs off `Session#protocol`.
- **Carried in both roles/directions where applicable:**
  - delta transfer (incl. ≥2 GiB by offset)
  - chunked file lists / incremental recursion (`i`, protocol-gated)
  - filter rules + dir-merge (`-F` refused), `-H`
  - `--checksum` / `--checksum-choice` (`xxh128 xxh3 xxh64 md5 md4`)
  - compression (`zstd lz4 zlibx zlib`)
  - `-A` ACLs, `-X`/`-XX` xattrs (incl. request round), `--fake-super`
  - `--usermap`/`--groupmap`, `--super`, `--modify-window`, `-E`, `-U` (≥28)
  - `--files-from` (local, `-`, remote), `-d/-m/-C`, `--force`, `--list-only`
  - delete timings, `--remove-source-files`
  - `--fsync`/`--preallocate`/`--open-noatime`, `--max-alloc`, `-i`/log-file
  - inplace/partial/backup/fuzzy/basis-dest
  - batch files (`--write-batch`, `--only-write-batch`, `--read-batch`; record
    ≥30 only), `--secluded-args`, `--mkpath`
- **Not implemented:** daemon mode, iconv, `--crtimes`/`-N` (refused, as
  stock rsync on Linux), protocol 34+.
- **Both peers are treated as hostile:** wire lengths bounded before
  allocation, received names validated component-by-component below the
  sink, argv builder rejects option-shaped names. Details, protocol
  deltas, and deliberate divergences from openrsync/rsync: **`AGENTS.md`**
  (source of truth for agents/contributors).

## Use

```yaml
# shard.yml
dependencies:
  openrsync-crystal-core:
    github: weirdbricks/openrsync-crystal-core
    version: ~> 0.8.4
```

```crystal
require "openrsync-crystal-core"

options = OpenRsyncCrystalCore::Options.new(recursive: true)

sources = ["src/"]

argv = OpenRsyncCrystalCore::ServerArgs.build(
  options, :receiver,
  sources: sources, host: "host",
)

child = OpenRsyncCrystalCore::Transport::Child.new(argv)

session = OpenRsyncCrystalCore::Session.new(
  OpenRsyncCrystalCore::Wire.new(child),
)

OpenRsyncCrystalCore::Handshake.client(session)

OpenRsyncCrystalCore::Receiver.new(session, options, "./dst", sources: sources).run
```

A pull must say which sources it asked for (the same strings it gave
`ServerArgs.build`, path part only): `Receiver` refuses any name in the peer's
list that no source accounts for, or that its own filter rules would have
excluded, the way stock rsync does. `sources: nil` trusts the peer's names and
turns both checks off; use it only where no peer is live (a batch replay) or the
peer is trusted.

Push: swap `Handshake.client` + `Receiver` for
`Sender.new(session, options, sources).run`. Server half (what
`rsync --rsync-path` spawns):

```crystal
exit OpenRsyncCrystalCore::Server.new(
  ARGV, STDIN, STDOUT, STDERR,
).run
```

Reports are pulled, not pushed: hand an `IO` to `Receiver#itemize_io` /
`Sender#progress` etc. only if wanted.

## Requirements / commands

Crystal ≥ 1.20.0 and, for the default build, zlib. A binary compiled with
`-Dno_zlib` drops the zlib binding entirely: it links no `libz.so.1`, offers
only `zstd` and `lz4`, refuses the deflate methods, and refuses compressed
batch recordings. `zstd` is provided by the pure-Crystal
[zstd.cr](https://github.com/weirdbricks/zstd.cr) shard and `lz4` by the
pure-Crystal [flint.cr](https://github.com/paddor/flint.cr) shard (neither
`libzstd` nor `liblz4` is needed), and both are always offered. The xxhash
digests are pure-Crystal (`XXHash`) by default, and a default build never
`dlopen`s a native library, so a peer's name list cannot make this side load
native code. A build compiled with `-Dallow_native_dlopen` restores the
run-time probe of `libxxhash.so.0`, left out when absent the way rsync's
build-time check behaves. Even that opt-in probe loads it from an absolute path
in a trusted system directory only — the versioned soname under `/lib`,
`/usr/lib` and the multiarch tuple dirs (`x86_64-linux-gnu`,
`aarch64-linux-gnu`, …), the loaded entry checked against that file with
`dladdr` — never through `LD_LIBRARY_PATH` or the process's library search
path, and never an unversioned soname (review finding DP-3, `NativeLibrary`).
No OpenSSL: MD5 comes from [beryl](https://github.com/amberframework/beryl).
Build with `-Dno_zlib` when no `libz.so.1` may be linked.
Tests spawn stock `rsync` (3.x) — must be on `PATH`.

```sh
shards install
crystal run spec/all_spec.cr            # full suite (minitest, not std Spec)
lib/ameba/bin/ameba --no-color          # must be clean
crystal tool format --check src spec
git config core.hooksPath .githooks     # pre-commit: format + ameba + warnings
```

New spec files must be required from `spec/all_spec.cr`; CI splits the suite
into five shards by file, and `crystal run tools/spec_shards.cr -- check 5`
fails until a new file is required. See "Spec shards" in `AGENTS.md`.

## Attribution

ISC, inherited from openrsync; see `LICENSE` and `NOTICE`. Every ported
file keeps its upstream copyright header. The LZ4 codec uses
[Flint](https://github.com/paddor/flint.cr), MIT.

[openrsync]: https://github.com/kristapsdz/openrsync
[core]: https://github.com/weirdbricks/openrsync-crystal-core
[ssh]: https://github.com/weirdbricks/openrsync-crystal-ssh
[ssm]: https://github.com/weirdbricks/openrsync-crystal-ssm
[cli]: https://github.com/weirdbricks/openrsync-crystal
