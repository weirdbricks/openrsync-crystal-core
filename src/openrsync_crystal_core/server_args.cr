# Copyright (c) 2019 Kristaps Dzonsons <kristaps@bsd.lv>
# Copyright (c) 2024, Klara, Inc.
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

module OpenRsyncCrystalCore
  # How the remote end should delete files that are gone from the source,
  # ported from `enum delmode` in openrsync `extern.h`.
  enum DeleteMode
    # `DMODE_NONE`: no deletion.
    None

    # `DMODE_UNSPECIFIED`: `--delete` without a timing hint.
    Unspecified

    # `DMODE_BEFORE`: compute and delete up front.
    Before

    # `DMODE_DURING`: compute and delete during the transfer.
    During

    # `DMODE_DELAY`: compute during the transfer, delete afterwards.
    Delay

    # `DMODE_AFTER`: compute and delete after the transfer.
    After

    # Whether the deletions happen before the transfer starts. openrsync
    # turns an unqualified `--delete` into `DMODE_BEFORE` in `main.c`.
    def deletes_first? : Bool
      before? || unspecified?
    end
  end

  # How much of a run to skip, ported from `enum dryrun` in openrsync
  # `extern.h`.
  enum DryRun
    # `DRY_DISABLED`: transfer for real.
    Disabled

    # `DRY_XFER`: read the sender's data and throw it away. Nothing on disk
    # changes, but the peer was not told `-n`, so its bytes have to be
    # consumed for the stream to stay in step.
    TransferOnly

    # `DRY_FULL`: `-n`, change nothing on either side, and ask the peer for
    # no file at all.
    Full
  end

  # How far numeric uids and gids travel, ported from `enum nidsmode` in
  # openrsync `extern.h`.
  enum NumericIds
    # `NIDS_OFF`: resolve ids to names and let the peer remap them.
    Off

    # `NIDS_STEALTH`: numeric ids, but the peer does not know it.
    Stealth

    # `NIDS_FULL`: `--numeric-ids`, numeric ids on both sides.
    Full
  end

  # Which `--xxx-dest` family the peer should use for its basis files,
  # ported from `enum altbasemode` in openrsync `extern.h`.
  enum BaseMode
    # `BASE_MODE_OFF`: no alternate basis directory.
    Off

    # `BASE_MODE_COMPARE`: `--compare-dest`.
    Compare

    # `BASE_MODE_COPY`: `--copy-dest`.
    Copy

    # `BASE_MODE_LINK`: `--link-dest`.
    Link
  end

  # The options the remote command line depends on: the fields of
  # `struct opts` in openrsync `extern.h` that `fargs_cmdline()` reads.
  #
  # Fields `struct opts` carries but `fargs_cmdline()` never looks at are
  # left out, because no argv element depends on them. Defaults are what
  # openrsync `main.c` starts with, so `Options.new` produces the command
  # line of a flagless `rsync` run.
  record Options,
    # The remote program (`--rsync-path`), as given.
    rsync_path : String? = nil,

    # `-e`, the remote shell command, split on whitespace when used.
    ssh_prog : String? = nil,

    # `-T`, the temporary directory.
    temp_dir : String? = nil,

    # `--backup-dir` and `--suffix`.
    backup_dir : String? = nil,
    backup_suffix : String? = nil,

    # `--out-format`, the sender's log format.
    out_format : String? = nil,

    # `--compare/copy/link-dest` directories, in the order given.
    basedir : Array(String) = [] of String,

    # Which `--xxx-dest` family `basedir` belongs to.
    alt_base_mode : BaseMode = BaseMode::Off,

    # `--delete` and how it is timed.
    del : DeleteMode = DeleteMode::None,

    # `-n` and how much it suppresses.
    dry_run : DryRun = DryRun::Disabled,

    # `--numeric-ids` and how far it reaches.
    numeric_ids : NumericIds = NumericIds::Off,

    # 0 for unspecified, 4 for `-4`, 6 for `-6`.
    ipf : Int32 = 0,

    # `-x`, doubled when given twice.
    one_file_system : Int32 = 0,

    # `--max-size` and `--min-size` in bytes, -1 when unset.
    max_size : Int64 = -1_i64,
    min_size : Int64 = -1_i64,

    # `--max-delete`, 0 when unset.
    max_delete : Int64 = 0_i64,

    # `--bwlimit` in bytes per second, 0 when unset.
    bwlimit : Int64 = 0_i64,

    # `-B`, 0 when unset.
    block_size : Int64 = 0_i64,

    # `--suffix` was named on the command line, even if it is the default.
    backup_suffix_given : Bool = false,

    # The plain switches, in openrsync's spelling.
    backup : Bool = false,
    bit8 : Bool = false,
    checksum : Bool = false,
    compress : Bool = false,
    copy_dirlinks : Bool = false,
    copy_links : Bool = false,
    copy_unsafe_links : Bool = false,
    del_excl : Bool = false,
    devices : Bool = false,
    force_delete : Bool = false,
    from0 : Bool = false,
    files_from : Bool = false,
    hard_links : Bool = false,
    ignore_errors : Bool = false,
    ignore_existing : Bool = false,
    ignore_non_existing : Bool = false,
    ignore_times : Bool = false,
    keep_dirlinks : Bool = false,
    noimpdirs : Bool = false,
    omit_dir_times : Bool = false,
    omit_link_times : Bool = false,
    partial : Bool = false,
    preserve_gids : Bool = false,
    preserve_links : Bool = false,
    preserve_perms : Bool = false,
    preserve_times : Bool = false,
    preserve_uids : Bool = false,
    recursive : Bool = false,
    relative : Bool = false,
    safe_links : Bool = false,
    size_only : Bool = false,
    sparse : Bool = false,
    specials : Bool = false,
    update : Bool = false,
    whole_file : Bool = false

  # The remote command line: the argv this port spawns on the far side of a
  # remote-shell connection, ported from openrsync `fargs_cmdline()`
  # (`fargs.c`).
  #
  # The result is the exact argv stock `rsync` needs to see as
  # `rsync --server ...` (push) or `rsync --server --sender ...` (pull). It
  # is not a shell string: every element is one argv entry, so a path with
  # spaces in it stays a single element.
  #
  # Remote-shell only: the daemon form (`rsync://`, `socket.c`) is out of
  # scope, so the `host` is passed to the ssh command and never turned into
  # a socket address. Passing no `host` builds the local form, which is what
  # openrsync uses when it forks its own server over a socketpair.
  module ServerArgs
    extend self

    # Name of the remote program when `rsync_path` is unset (`RSYNC_PATH`).
    RSYNC_PATH = "rsync"

    # Default backup suffix (`--suffix`), which is left off the command line
    # unless it was named explicitly.
    DEFAULT_BACKUP_SUFFIX = "~"

    # The full stop every rsync server command line carries before the paths
    # ("for reasons unknown" upstream), and the stand-in for an empty path.
    DOT = "."

    # Builds the argv for the remote server.
    #
    # *mode* is `:sender` when we are the sender and the remote end is the
    # receiver (a push), and `:receiver` when the remote end sends to us (a
    # pull, which adds `--sender`). It stands in for `struct fargs`' `mode`
    # field, `FARGS_SENDER` or `FARGS_RECEIVER`.
    #
    # *sources* are the source arguments and *sink* is the destination, as
    # in `struct fargs`. Only the receiver's sources and the sender's sink
    # reach the remote command line: the other side's paths are ours, not
    # theirs.
    #
    # *host* is the remote host name, or nil for a local (forked) server.
    #
    # *verbose* is openrsync's global `verbose`: each level past zero adds
    # another `-v`, and a negative level asks for `-q`.
    def build(options : Options,
              mode : Symbol,
              *,
              sources : Array(String) = [] of String,
              sink : String? = nil,
              host : String? = nil,
              verbose : Int32 = 0) : Array(String)
      receiver = receiver?(mode)
      args = [] of String

      append_connection(args, options, host)
      args << "--server"
      args << "--sender" if receiver

      append_delete(args, options)
      append_transfer_flags(args, options, receiver)
      append_attribute_flags(args, options)
      append_verbosity(args, verbose)
      append_limits(args, options)
      append_update_flags(args, options)
      append_size_flags(args, options)
      append_wire_flags(args, options, receiver, verbose)
      append_direction_flags(args, options, receiver)
      append_list_flags(args, options, receiver)

      args << DOT
      append_paths(args, receiver, sources, sink)
      args
    end

    # `FARGS_RECEIVER` means the remote end is the sender.
    private def receiver?(mode : Symbol) : Bool
      case mode
      when :sender
        false
      when :receiver
        true
      else
        raise ArgumentError.new("unknown mode #{mode.inspect}, expected :sender or :receiver")
      end
    end

    # The ssh (or `-e`) command, the host, the remote rsync program and
    # `--server`.
    private def append_connection(args : Array(String), options : Options, host : String?) : Nil
      rsync_path = options.rsync_path || RSYNC_PATH

      unless host
        args << rsync_path
        return
      end

      append_ssh(args, options)
      # If specified, pass IPV4 or IPV6 to ssh -- but only when the command
      # really is ssh, which an `-e` command need not be.
      args << "-#{options.ipf}" if options.ipf != 0 && ssh?(args.first?)
      args << host
      args << rsync_path
    end

    # Splices `-e "foo bar baz"` into separate argv elements. openrsync
    # splits on spaces and tabs, without any shell quoting.
    #
    # Deliberate divergence: openrsync's `strsep()` loop does `ap++` when it
    # meets an empty token, which steps over the first byte of the next
    # argument and, at the end of the string, reads past it. A double space,
    # a leading space or an empty `-e` can therefore corrupt the ssh
    # arguments or crash. Splitting on runs of whitespace is what the
    # upstream comment says the loop does, so that is what this does.
    private def append_ssh(args : Array(String), options : Options) : Nil
      prog = options.ssh_prog

      if prog
        prog.split(/[ \t]+/).each { |arg| args << arg unless arg.empty? }
      else
        args << "ssh"
      end
    end

    # Whether a program name is ssh: the last path component is `ssh`.
    private def ssh?(prog : String?) : Bool
      return false unless prog

      prog.rpartition('/')[2] == "ssh"
    end

    # The `--delete*` timing flag.
    private def append_delete(args : Array(String), options : Options) : Nil
      case options.del
      when DeleteMode::After
        args << "--delete-after"
      when DeleteMode::Before
        args << "--delete-before"
      when DeleteMode::Delay
        args << "--delete-delay"
      when DeleteMode::During
        args << "--delete-during"
      when DeleteMode::Unspecified
        args << "--delete"
      when DeleteMode::None
      end
    end

    # Which side keeps what: checksums, excluded deletes, numeric ids, group
    # and link preservation, dry runs and partial transfers.
    private def append_transfer_flags(args : Array(String), options : Options, receiver : Bool) : Nil
      args << "-c" if options.checksum
      args << "--delete-excluded" if options.del_excl
      args << "--numeric-ids" if options.numeric_ids.full?
      args << "-g" if options.preserve_gids
      args << "-l" if options.preserve_links
      args << "-n" if options.dry_run.full?
      args << "--partial" if options.partial && !receiver
    end

    # Preservation and metadata flags, in openrsync's order: uids, perms,
    # devices, recursion, times, directory times, sparse, hard links,
    # updates.
    private def append_attribute_flags(args : Array(String), options : Options) : Nil
      args << "-o" if options.preserve_uids
      args << "-p" if options.preserve_perms
      args << "-D" if options.devices
      args << "-r" if options.recursive
      args << "-t" if options.preserve_times
      args << "-O" if options.omit_dir_times
      args << "-S" if options.sparse
      args << "-H" if options.hard_links
      args << "-u" if options.update
    end

    # One `-v` per verbose level, or `-q` when quiet: openrsync repeats the
    # flag because rsync counts occurrences.
    private def append_verbosity(args : Array(String), verbose : Int32) : Nil
      args << "-v" if verbose > 3
      args << "-v" if verbose > 2
      args << "-v" if verbose > 1
      args << "-v" if verbose > 0
      args << "-q" if verbose < 0
    end

    # Transfer limits: how many deletes, whole-file mode and the backup
    # scheme.
    private def append_limits(args : Array(String), options : Options) : Nil
      args << "--max-delete=#{options.max_delete}" unless options.max_delete.zero?
      args << "-W" if options.whole_file
      args << "--backup" if options.backup
      append_backup_names(args, options)
    end

    # The backup directory and suffix.
    private def append_backup_names(args : Array(String), options : Options) : Nil
      if dir = options.backup_dir
        args << "--backup-dir"
        args << dir
      end

      # The default suffix is implied, so it only goes on the command line
      # when it was named or differs from the default.
      suffix = options.backup_suffix
      if suffix && !suffix.empty? &&
         (options.backup_suffix_given || suffix != DEFAULT_BACKUP_SUFFIX)
        args << "--suffix"
        args << suffix
      end
    end

    # Skipping rules and mounts: ignore one or other side's existing files,
    # stay on one file system, compress, and the `--specials`/`--devices`
    # pairing.
    private def append_update_flags(args : Array(String), options : Options) : Nil
      args << "--ignore-existing" if options.ignore_existing
      args << "--ignore-non-existing" if options.ignore_non_existing

      # Two `-x` flags mean the doubled one-file-system.
      args << "-x" if options.one_file_system > 1
      args << "-x" if options.one_file_system > 0

      args << "-z" if options.compress
      args << "--specials" if options.specials && !options.devices
      # --devices is sent as -D --no-specials.
      args << "--no-specials" if !options.specials && options.devices
    end

    # Size bounds and name handling: relative paths, `--dirs`, implied
    # directories, unsafe and safe symlinks.
    private def append_size_flags(args : Array(String), options : Options) : Nil
      args << "--max-size=#{options.max_size}" if options.max_size >= 0
      args << "--min-size=#{options.min_size}" if options.min_size >= 0
      args << "--relative" if options.relative
      args << "--dirs" if options.bit8
      args << "--no-implied-dirs" if options.noimpdirs
      args << "--copy-unsafe-links" if options.copy_unsafe_links
      args << "--safe-links" if options.safe_links
    end

    # Flags that describe the transfer itself rather than the file
    # attributes: timestamps, log format, 8-bit names, the rate limit, the
    # temporary directory, the block size and the error policy.
    private def append_wire_flags(args : Array(String), options : Options, receiver : Bool, verbose : Int32) : Nil
      args << "--ignore-times" if options.ignore_times && !receiver

      # Only the sender sends a log format, and only when it is not verbose:
      # a verbose run has rsync pick its own.
      if options.out_format && !receiver && verbose.zero?
        args << "--log-format=X"
      end

      args << "-8" if options.bit8
      # Whole KiB per second: openrsync divides and truncates.
      args << "--bwlimit=#{options.bwlimit // 1024}" if options.bwlimit >= 1024
      append_temp_dir(args, options) unless receiver
      args << "-B#{options.block_size}" if options.block_size > 0
      args << "--force" if options.force_delete
      args << "--ignore-errors" if options.ignore_errors
    end

    # `-T`, which only the sender sends.
    private def append_temp_dir(args : Array(String), options : Options) : Nil
      return unless dir = options.temp_dir

      args << "--temp-dir"
      args << dir
    end

    # Options only the receiving side may send: link times, size-only
    # matching, basis directories and directory-symlink handling.
    private def append_direction_flags(args : Array(String), options : Options, receiver : Bool) : Nil
      if receiver
        args << "-L" if options.copy_links
        args << "-k" if options.copy_dirlinks
        return
      end

      args << "-J" if options.omit_link_times
      args << "--size-only" if options.size_only
      append_basedirs(args, options)
      args << "-K" if options.keep_dirlinks
    end

    # `--compare-dest=`, `--copy-dest=` or `--link-dest=`, one per directory,
    # and only for the sender.
    private def append_basedirs(args : Array(String), options : Options) : Nil
      prefix = base_mode_arg(options.alt_base_mode)
      return unless prefix

      options.basedir.each { |dir| args << "#{prefix}=#{dir}" }
    end

    # The argv spelling of the alternate base mode, or nil when unset.
    private def base_mode_arg(mode : BaseMode) : String?
      case mode
      when BaseMode::Compare
        "--compare-dest"
      when BaseMode::Copy
        "--copy-dest"
      when BaseMode::Link
        "--link-dest"
      when BaseMode::Off
      end
    end

    # `--files-from` has no counterpart in openrsync, whose `fargs_cmdline()`
    # knows nothing about it; this is rsync's own argv contract. Only a pull
    # needs it: the remote end is the sender, and this side forwards the
    # names over the wire, so the sender has to be told to read them before
    # it builds the list. They travel NUL separated, which is why `--from0`
    # rides along, and a push needs neither because this side builds the list
    # itself.
    private def append_list_flags(args : Array(String), options : Options, receiver : Bool) : Nil
      return unless receiver && options.files_from

      args << "--files-from=-"
      args << "--from0"
    end

    # The paths the remote end works on: the receiver's sources, or the
    # sender's sink. An empty path means the current directory.
    private def append_paths(args : Array(String), receiver : Bool, sources : Array(String), sink : String?) : Nil
      if receiver
        sources.each { |source| args << (source.empty? ? DOT : source) }
      elsif sink
        args << (sink.empty? ? DOT : sink)
      end
    end
  end
end
