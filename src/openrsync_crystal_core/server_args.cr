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

    # `DMODE_UNSPECIFIED`: `--delete` without a timing hint. openrsync
    # `main.c` turns it into `DMODE_BEFORE`, and the argv builder spells that
    # out as `--delete-before`; a bare `--delete` would let the peer choose
    # its own timing instead.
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

    # Whether this timing rules incremental recursion out on the receiving
    # side, which is rsync's own `set_allow_inc_recurse()`: a chunked list
    # arrives while the transfer runs, so a run that wants the sink settled
    # before the first byte (`--delete-before`) or the whole list in hand
    # (`--delete-after`) cannot have one. `--delete-during` and `--delete-delay`
    # are the two timings that fit, and the only two a chunked transfer is
    # asked for with.
    def disarms_inc_recurse? : Bool
      before? || unspecified? || after?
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

    # The option that names this family, or nil for `Off`. One spelling for
    # both directions: `ServerArgs` writes it onto the peer's command line and
    # `ServerArgv` reads it back and diagnoses with it, so the two cannot drift.
    def label : String?
      case self
      when Compare then "--compare-dest"
      when Copy    then "--copy-dest"
      when Link    then "--link-dest"
      when Off     then nil
      end
    end

    # The family one option name spells, or nil for a word that is not one of
    # the three. `ServerArgv` is the only caller: a stock client's command line
    # names the family once per directory.
    def self.from_option(name : String) : BaseMode?
      case name
      when "compare-dest" then Compare
      when "copy-dest"    then Copy
      when "link-dest"    then Link
      end
    end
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

    # `--compress-choice`, when the caller named a method instead of letting
    # the protocol-30 name lists pick one.
    compress_choice : Compression? = nil,

    # `--checksum-choice`, when the caller named a digest instead of letting
    # the protocol-30 name lists pick one. Like a named compression method it
    # travels to the peer's command line, because both ends have to skip the
    # same list: a peer that wrote one while this side did not would leave the
    # list in the stream unread.
    checksum_choice : Checksum::Algorithm? = nil,

    # `--compress-level`, or nil when no number was named. rsync's own value
    # for that absence is `CLVL_NOT_SPECIFIED`, which it never forwards.
    compress_level : Int32? = nil,

    # `--skip-compress`, the suffix list rsync hands the sending side. Only a
    # peer that sends can use it, so the builder emits it for a pull.
    skip_compress : String? = nil,
    copy_dirlinks : Bool = false,
    copy_links : Bool = false,
    copy_unsafe_links : Bool = false,
    del_excl : Bool = false,
    devices : Bool = false,
    force_delete : Bool = false,
    from0 : Bool = false,

    # `--files-from`: whether a name list is in use at all, in any of its
    # three shapes.
    files_from : Bool = false,

    # Where that list's file lives, when there is one and neither end has read
    # it yet: `FilesFrom::Source.new(Origin::Remote, path, host)` for a list
    # the far end opens (rsync's `--files-from=[HOST:]FILE`), and
    # `Origin::Local` for the file a peer named on this side's own command
    # line. Nil is a list already in hand — the caller read its own file and
    # passed the names — and also `--files-from=-`, whose names arrive over
    # the connection.
    files_from_source : FilesFrom::Source? = nil,

    hard_links : Bool = false,
    ignore_errors : Bool = false,
    ignore_existing : Bool = false,
    ignore_non_existing : Bool = false,
    ignore_times : Bool = false,
    keep_dirlinks : Bool = false,
    noimpdirs : Bool = false,
    omit_dir_times : Bool = false,
    omit_link_times : Bool = false,

    # `--mkpath`: make the destination path's missing components instead of
    # failing when the directory the caller named is not there. It applies to
    # the destination the caller named and to nothing inside the transfer, so
    # only a receiving side has anything to do with it; stock rsync writes it
    # onto a receiving peer's command line and never onto a sender's, which is
    # why `ServerArgs` spells it out for a push only.
    mkpath : Bool = false,

    # `--fuzzy`, rsync's `-y`, counted rather than flagged: one asks the
    # receiving side for a delta basis under a near name in the destination's
    # own directory, and a second one adds each alternate basis directory
    # (`--compare-dest` and its siblings) to that search. `Options#fuzzy?`
    # reads it and `FuzzyBasis` is what acts on it; a sending side has no
    # destination to look in, so the count changes nothing there.
    fuzzy : Int32 = 0,

    # `--partial`: keep the part of a file a transfer got through when it is
    # interrupted, at the destination's own name, so the next run has a copy
    # to resume from.
    partial : Bool = false,

    # `--partial-dir`: keep that part in this directory instead, and look there
    # for the basis of the next run. A relative directory is resolved against
    # the destination file's own directory. Naming one implies `partial`, which
    # is what rsync's parser settles on and what `Options#keeps_partial?`
    # reads.
    partial_dir : String? = nil,

    # `--inplace`: write a received file into the destination itself instead of
    # building a temporary copy and renaming that into place. The destination's
    # own bytes stay the delta basis, so a name that already holds a copy of the
    # file is updated where it lies rather than replaced.
    #
    # Stock rsync 3.5.0 writes this option onto the remote command line in both
    # directions of a transfer (`--server --sender … --inplace . src/` for a
    # pull, measured through a logging stand-in for ssh), even though only the
    # receiving end acts on it, which is why `ServerArgs` writes it for both and
    # `ServerArgv` accepts it for either role.
    inplace : Bool = false,
    preserve_gids : Bool = false,
    preserve_links : Bool = false,
    preserve_perms : Bool = false,
    preserve_times : Bool = false,
    preserve_uids : Bool = false,

    # `--usermap` and `--groupmap`: the id mappings a *receiving* side applies,
    # as written. They imply `-o` and `-g` (rsync's own parser turns each on
    # because the mapping needs the ids to be preserved at all), and they travel
    # to a receiving peer only — a pull keeps them here, where this side is the
    # one that applies them.
    #
    # A value naming an id or a name this host does not know is refused by
    # `IdMap.parse`, which is where the whole grammar lives.
    usermap : String? = nil,
    groupmap : String? = nil,

    # `--super`: the receiving side really is the super-user, so it attempts the
    # work a super-user does — `-o`'s chown and `--devices`' `mknod` — even when
    # the process is not root, and reports the work it cannot do instead of
    # quietly leaving the sink's own values. `--no-super` turns it back off,
    # which is the one form a super-user has to undo it with.
    #
    # It travels only to a *receiving* peer, and only from a client that is root
    # or that asked for it (rsync's `am_root > 1`), which is why a plain root run
    # writes nothing.
    super_user : Bool = false,

    # `--remove-source-files`, counted rather than flagged: 1 is that option and
    # 2 is its deprecated spelling `--remove-sent-files`, which rsync keeps as a
    # distinct *value* and not as a repeat. The two differ in more than a name —
    # the modern one is also told about a file the sink already had, so a source
    # whose copy was up to date is removed as well, where the old one only hears
    # about files that really travelled (measured).
    remove_source_files : Int32 = 0,

    # `--modify-window` / `-@`: how many seconds two stamps may differ by and
    # still count as the same file. nil when the caller named none, which is a
    # different thing from naming zero — a named number travels on the peer's
    # command line and the default does not — and `stamp_window` is the value
    # every comparison reads.
    #
    # A negative window is not a smaller window but the opposite extreme: it
    # asks for the nanoseconds to be equal as well, which is how a file system
    # with sub-second stamps is compared at that accuracy.
    modify_window : Int32? = nil,

    # `-E`: with `-p` off, let a regular file's execute bits follow the sender
    # while every other permission bit stays the sink's. It is the receiving
    # side's option, so stock rsync 3.5.0 writes the letter only when the side
    # holding it is the *sender* — a push, where the peer receives — and never
    # for a pull, whose receiver is this side and reads its own options.
    executability : Bool = false,

    # `-U`: carry and preserve access times. An access time is a field of every
    # entry that is not a directory, so both command lines have to ask for it,
    # and it needs protocol 28: below that the flag word is one byte and the bit
    # that abbreviates a repeated access time has nowhere to go.
    #
    # The count is kept rather than a flag because a doubled `-UU` is stock
    # rsync's other half — "open files without reading their access time"
    # (`--open-noatime`) — which this port refuses by name.
    atimes : Int32 = 0,

    # `-X`: carry extended attributes. It changes the file list itself, so
    # both command lines have to ask for it.
    xattrs : Bool = false,

    # `-A`: carry access control lists. Like `-X` it changes the file list
    # itself, so both command lines have to ask for it.
    acls : Bool = false,

    # A doubled `-X`: carry rsync's own attribute names (`rsync.%stat` and
    # friends) as ordinary data too. It is the one mode in which such a name is
    # the sender's to send, and stock rsync refuses it together with
    # `--fake-super`. It implies `-X`, so a caller sets `xattrs` beside it.
    copy_all_xattrs : Bool = false,

    # `--fake-super`: keep the owner, mode and device a receiver cannot apply
    # in the `rsync.%stat` attribute instead, and describe that attribute
    # rather than the file's own stat when this side sends.
    #
    # It never travels to the peer. Stock rsync 3.5.0 leaves it off its own
    # server command line (`rsync -a --fake-super -e … src/ host:dst/` asks the
    # peer for `-logDtpre.iLsfxCIvu` and nothing more), because the option
    # describes what *this* side does with metadata it cannot express, so
    # `ServerArgs.build` writes no word for it and `ServerArgv` reads the one a
    # peer sends with `-M--fake-super`.
    fake_super : Bool = false,
    recursive : Bool = false,
    relative : Bool = false,
    safe_links : Bool = false,
    size_only : Bool = false,
    sparse : Bool = false,
    specials : Bool = false,
    update : Bool = false,
    whole_file : Bool = false do
    # Whether compression was asked for in any of the forms rsync accepts: the
    # flag, a method by name, or only a level, which turns compression on by
    # itself.
    def compression? : Bool
      return true if compress || !compress_level.nil?

      choice = compress_choice
      !choice.nil? && !choice.none?
    end

    # Whether permission bits are kept, which `-A` implies (rsync's
    # `options.c:1967-1971`). An access ACL is written as the kernel's
    # `system.posix_acl_access` attribute, and the mode's group bits *are* that
    # ACL's mask: a receiving peer that kept its own mode would end up with an
    # ACL that no longer matches the bits beside it. So `-p` travels with `-A`
    # on the peer's command line, and every local step that reads
    # `preserve_perms` reads this instead — the same normalisation rsync makes
    # while parsing, where the remote command line is built from the settled
    # value rather than from what was typed.
    def preserve_perms? : Bool
      preserve_perms || acls
    end

    # Whether executability alone is preserved, which only means anything while
    # the whole mode is not: `-p` and the `-p` that `-A` implies both win, which
    # is rsync's own rule (`options.c` reads `-E` only in the `else` branch of
    # `if (preserve_perms)`).
    def executability? : Bool
      executability && !preserve_perms?
    end

    # The compiled id maps, or nil when the caller named none. Both are built
    # once per run: parsing resolves every target name against this host, which
    # is work no per-entry path should repeat.
    def user_map : IdMap?
      usermap.try { |spec| IdMap.parse(spec, usernames: true) }
    end

    def group_map : IdMap?
      groupmap.try { |spec| IdMap.parse(spec, usernames: false) }
    end

    # Compiles both maps and throws them away, so a spelling this side cannot
    # act on is refused where the command line is read rather than in the middle
    # of a transfer. `IdMap.parse` is the one place the grammar lives, so this
    # cannot drift from what the roles actually use.
    def validate_id_maps! : Nil
      user_map
      group_map
    end

    # Whether the owners travel and are applied: `-o`, which a user map implies.
    def preserve_uids? : Bool
      preserve_uids || !usermap.nil?
    end

    # Whether the groups travel and are applied: `-g`, which a group map
    # implies.
    def preserve_gids? : Bool
      preserve_gids || !groupmap.nil?
    end

    # Whether this side should attempt super-user work, which is `--super` or a
    # process that really is root: rsync's `am_root` is one value for both, and
    # every reader of it asks this question.
    def super_work? : Bool
      super_user || LibC.getuid.zero?
    end

    # Whether a sending side removes each source file once the receiving side
    # has confirmed it landed.
    def removes_sources? : Bool
      remove_source_files > 0
    end

    # Whether the modern spelling was asked for, which is the one that also
    # removes a source the sink already held (rsync's `remove_source_files == 1`
    # tests are exactly that).
    def modern_removal? : Bool
      remove_source_files == 1
    end

    # The stamp window every comparison of two times reads, 0 when the caller
    # named none: equal seconds, and nothing said about the nanoseconds.
    def stamp_window : Int32
      modify_window || 0
    end

    # Whether access times are carried and preserved (`-U`), which is one
    # decision with two halves — the file-list field and the stamp the
    # receiving side puts on a landed file — so nothing else asks `atimes`.
    def preserve_atimes? : Bool
      atimes > 0
    end

    # Whether the name list lives on the far end of the transfer, so that the
    # peer opens it and this side never sees the file.
    def remote_list? : Bool
      !!(files_from && files_from_source.try(&.remote?))
    end

    # The file a name list comes from, when there is one: the peer's path for
    # a remote list, and this side's own for the file a peer named on this
    # side's command line. Nil for a list already in hand or one that arrives
    # over the connection.
    def files_from_path : String?
      files_from_source.try(&.path)
    end

    # Whether a run with these options honours incremental recursion, ported
    # from rsync's `set_allow_inc_recurse()`.
    #
    # It needs `-r`, since nothing chunks a directory tree that is not walked,
    # and it needs a delete timing that fits a list arriving mid-transfer.
    # `-A` does not disarm it: a chunked list names an ACL's ids inline, and
    # this side writes and reads that form (`Acls.write` with a name cache,
    # `Acls#read_names` resolving one through `Idents`), which is exactly what
    # stock rsync does whenever incremental recursion is on.
    def inc_recurse?(protocol : Int32 = Session::SUPPORTED_MAX) : Bool
      return false if protocol < 30
      return false unless recursive

      !del.disarms_inc_recurse?
    end
  end

  # The remote command line: the argv this port spawns on the far side of a
  # remote-shell connection, ported from openrsync `fargs_cmdline()`
  # (`fargs.c`).
  #
  # Two different parses meet in this builder. Every element before the
  # remote program is our own argv: the ssh command (or a custom `-e`
  # command), its options, the `--` guard and the host name, each kept as one
  # element by our own exec. From the remote program onwards the elements are
  # words of one remote command: ssh joins them with spaces and the remote
  # login shell splits them again. Those words are therefore validated and
  # shell quoted here, so a path with a space still arrives as one remote
  # argument -- it simply travels as `'my path'`. The `--` guard is only put
  # in front of a host when the command really is ssh; an arbitrary `-e`
  # command need not understand it.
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

    # Bytes a remote login shell leaves alone, so a word made only of them
    # needs no quoting: letters, digits and the punctuation that rsync
    # options, `--foo=bar` values and ordinary paths use.
    SAFE_REMOTE_CHARACTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/=:+,@%-"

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
    #
    # *protocol* is the version this side will announce. It is not one of the
    # transfer options: openrsync's `fargs_cmdline()` knows nothing of it, and
    # rsync reads its own global for the same purpose. From 30 the command line
    # has to carry the `-e` capability string, which is the only thing here
    # that depends on it.
    #
    # *inc_recurse* asks for a chunked file list, which is the `i` letter: a
    # pull asks its sending peer to write one, a push asks its receiving peer
    # whether it can read one. Like *protocol* it is a caller's choice rather
    # than something the options imply: the peer announces `CF_INC_RECURSE` only
    # when it is asked, and the session has to be built to honour that
    # (`Session#inc_recurse?`), so the two must be given the same answer.
    # `asks_for_inc_recurse?` is what says whether the options allow it at all.
    def build(options : Options,
              mode : Symbol,
              *,
              sources : Array(String) = [] of String,
              sink : String? = nil,
              host : String? = nil,
              verbose : Int32 = 0,
              protocol : Int32 = Session::DEFAULT_PROTOCOL,
              inc_recurse : Bool = false) : Array(String)
      refuse_protocol_gates!(options, protocol)
      options.validate_id_maps!

      # `Options#ipf` holds only 0 (unspecified), 4 (`-4`) or 6 (`-6`); another
      # value would put a nonsense `-N` on the remote command line. Checked
      # here so no caller reaches argv with an out-of-range field.
      validate_ipf!(options)

      # A combination the transfer cannot mean is refused before a peer is
      # spawned, which is where stock rsync 3.5.0 makes the same refusals: it
      # parses its own command line first and exits 1 without connecting.
      options.refuse_inplace_conflicts!

      # `--files-from=[HOST:]FILE` names the host whose file the peer reads,
      # so the prefix has to be this transfer's far end. Stock rsync compares
      # it with the remote shell's machine and nothing else (`main.c`: "--files
      # -from hostname is not the same as the transfer hostname", exit 1), and
      # a list on the far end of a transfer that has no far end is refused too
      # ("--files-from cannot be remote when the transfer is local", exit 1).
      validate_files_from_host!(options, host)

      receiver = receiver?(mode)
      args = [] of String

      remote_start = append_connection(args, options, host)
      args << "--server"
      args << "--sender" if receiver

      append_delete(args, options)
      append_transfer_flags(args, options, receiver)
      append_attribute_flags(args, options, receiver)
      append_verbosity(args, verbose)
      append_limits(args, options)
      append_update_flags(args, options, receiver)
      append_size_flags(args, options)
      append_wire_flags(args, options, receiver, verbose)
      # `v` asks for the negotiated strings, so it travels whenever this side
      # has a name to agree on: a checksum method nobody named, or any
      # compression at all.
      append_capabilities(args, protocol,
        options.compression? || options.checksum_choice.nil?, inc_recurse)
      append_direction_flags(args, options, receiver)
      append_list_flags(args, options, receiver)

      args << DOT
      append_paths(args, receiver, sources, sink)
      # Only the remote form has a login shell between us and rsync; the
      # local form is exec'd with its argv intact.
      quote_remote_command(args, remote_start) if host
      args
    end

    # The options whose wire format an older protocol cannot spell, refused by
    # name with the version this run announces. Every one of them changes what
    # an entry holds, so a run that carried the option at a protocol without it
    # would either write a field the peer does not read or read one it wrote
    # elsewhere.
    private def refuse_protocol_gates!(options : Options, protocol : Int32) : Nil
      # Compression only exists over the protocol-30 negotiation (or a named
      # method only a protocol-30 rsync knows), so a run below 30 would tell the
      # peer to compress and then have no way to agree on a stream both ends
      # can write.
      if options.compression? && protocol < 30
        raise Error.new(
          "compression needs protocol 30 or higher, and this run announces #{protocol}")
      end

      # An attribute set is written with the byte-reduced integers protocol 30
      # added, so a run below it would put a block on the peer's command line
      # that this side cannot spell.
      if options.carries_attributes? && protocol < 30
        raise Error.new(
          "extended attributes need protocol 30 or higher, and this run announces #{protocol}")
      end

      # An ACL block is spelled the same way, so the same gate applies to it.
      if options.acls && protocol < 30
        raise Error.new(
          "access control lists need protocol 30 or higher, and this run announces #{protocol}")
      end

      # An access time is a file-list field like the digest, but the bit that
      # abbreviates a repeated one lives in the *high* byte of the flag word,
      # which only protocol 28 has. Below that the bit is written away while the
      # value it abbreviated is still left out, and the reader — seeing no bit —
      # reads a value that was never written: measured at 27, two entries that
      # share an access time desynchronise the list ("rejecting unrequested
      # file-list name") and a host can hang. This port refuses rather than
      # copy that.
      if options.preserve_atimes? && protocol < 28
        raise Error.new(
          "access times need protocol 28 or higher, and this run announces #{protocol}")
      end

      # `--fuzzy` needs a change-flag word in every request, which is protocol
      # 29's, so rsync refuses the option below it ("--fuzzy requires protocol
      # 29 or higher") and this side does the same. It refuses in both
      # directions, which is rsync's own behaviour: the check sits in its
      # handshake, so a pull that keeps the option to itself is refused too.
      return unless options.fuzzy? && protocol < 29

      raise Error.new(
        "--fuzzy needs protocol 29 or higher, and this run announces #{protocol}")
    end

    # Whether this run asks for incremental recursion, which is the one
    # decision the remote command line and the session must agree on: the `i`
    # letter in the capability string is what makes the peer announce
    # `CF_INC_RECURSE`, and from then on one side writes chunks and the other
    # reads them.
    #
    # It is the same letter in both directions. A pull asks its sending peer
    # for a chunked list and reads the chunks; a push asks its receiving peer
    # whether it can read one, and writes them. rsync sends the letter whenever
    # its options allow it (`set_allow_inc_recurse()`), whichever side it is on,
    # and the answer to whether they allow it here is `Options#inc_recurse?`,
    # which is also what disarms the letter for `--delete-before`,
    # `--delete-after` and a bare `--delete`.
    def asks_for_inc_recurse?(options : Options, protocol : Int32) : Bool
      options.inc_recurse?(protocol)
    end

    # The host a `--files-from=[HOST:]FILE` prefix has to name: the far end of
    # the transfer, and nothing else, which is what stock rsync compares it
    # with. An empty prefix is the `:` shortcut and names no host.
    private def validate_files_from_host!(options : Options, host : String?) : Nil
      source = options.files_from_source
      return unless source
      return unless source.remote?

      prefix = source.host
      remote = host
      unless remote
        raise Error.new("refusing --files-from=#{source.path.inspect}: a name " \
                        "list cannot be remote when the transfer is local")
      end
      return if prefix.nil? || prefix.empty?
      return if prefix == remote

      raise Error.new("refusing --files-from=#{prefix}:#{source.path}: the host " \
                      "prefix is not the same as the transfer hostname #{remote}")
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
    # `--server`. Returns the index of the remote program, the first word the
    # remote login shell parses instead of this process.
    private def append_connection(args : Array(String), options : Options, host : String?) : Int32
      rsync_path = options.rsync_path || RSYNC_PATH
      raise Error.new("remote rsync program name is empty") if rsync_path.empty?

      validate_word!("remote rsync program", rsync_path)

      unless host
        args << rsync_path
        return args.size - 1
      end

      validate_host!(host)
      append_ssh(args, options)
      real_ssh = ssh?(args.first?)
      # If specified, pass IPV4 or IPV6 to ssh -- but only when the command
      # really is ssh, which an `-e` command need not be.
      args << "-#{options.ipf}" if options.ipf != 0 && real_ssh
      # `--` ends ssh's own option parsing so the host can never be taken for
      # an option. A custom `-e` command is not guaranteed to accept it, so
      # only real ssh gets the guard; the host validation above still keeps a
      # leading dash away from the other shells.
      args << "--" if real_ssh
      args << host
      args << rsync_path
      args.size - 1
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
        prog.split(/[ \t]+/).each do |arg|
          next if arg.empty?

          # These words stay in our own argv, so they need no shell quoting,
          # but a control byte in one is still not a shell command.
          reject_control!("remote shell command", arg)
          args << arg
        end
      else
        args << "ssh"
      end
    end

    # Whether a program name is ssh: the last path component is `ssh`.
    private def ssh?(prog : String?) : Bool
      return false unless prog

      prog.rpartition('/')[2] == "ssh"
    end

    # Rejects a NUL or control byte before it reaches either parse. The
    # diagnostic uses `String#inspect`, which spells a control byte as an
    # escape, so it names the value without printing the raw byte.
    private def reject_control!(label : String, value : String) : Nil
      value.to_slice.each_with_index do |byte, index|
        next unless byte < 0x20 || byte == 0x7f

        code = byte.to_s(16).rjust(2, '0')
        raise Error.new("#{label} holds a control byte (0x#{code}) at offset #{index}: #{value.inspect}")
      end
    end

    # Rejects a word the remote command line would read as one of its own
    # options: an option-shaped path would change what the remote rsync does,
    # and an option-shaped host would change what ssh does.
    private def reject_leading_dash!(label : String, value : String) : Nil
      return unless value.starts_with?('-')

      raise Error.new("#{label} starts with '-', which the remote command line would read as an option: #{value.inspect}")
    end

    # Checks a value that lands on the remote command line as an option value
    # or a path.
    private def validate_word!(label : String, value : String) : Nil
      reject_control!(label, value)
      reject_leading_dash!(label, value)
    end

    # Appends an option value or path after the same checks.
    private def append_word(args : Array(String), label : String, value : String) : Nil
      validate_word!(label, value)
      args << value
    end

    # The host is one of our argv elements, not a remote word: ssh receives
    # it intact. An empty name or one beginning with '-' would be read as an
    # option (or replace the command) before ssh ever connects.
    private def validate_host!(host : String) : Nil
      raise Error.new("remote host is empty") if host.empty?

      validate_word!("remote host", host)
    end

    # `Options#ipf` promises 0 (unspecified), 4 (`-4`) or 6 (`-6`). Any other
    # value would land on the remote command line as a nonsense `-N`, so it is
    # refused before argv is assembled.
    private def validate_ipf!(options : Options) : Nil
      return if options.ipf == 0 || options.ipf == 4 || options.ipf == 6

      raise Error.new("ipf must be 0, 4 or 6, got #{options.ipf}")
    end

    # Quotes the words from the remote program onwards for the remote login
    # shell, after checking each one for control bytes. Options are already
    # safe words; option values and paths may need wrapping.
    private def quote_remote_command(args : Array(String), start : Int32) : Nil
      start.upto(args.size - 1) do |index|
        word = args[index]
        reject_control!("remote command word", word)
        args[index] = quote_remote_word(word)
      end
    end

    # A plain word travels unchanged so ordinary command lines keep their
    # exact spelling. Anything else becomes one single-quoted word, with the
    # standard `'\''` escape for an embedded single quote.
    private def quote_remote_word(word : String) : String
      return "''" if word.empty?
      return word if word.each_byte.all? { |byte| SAFE_REMOTE_CHARACTERS.includes?(byte.unsafe_chr) }

      "'#{word.gsub("'", "'\\''")}'"
    end

    # The `--delete*` timing flag.
    #
    # An unqualified `--delete` carries no timing and stock rsync reads it as
    # its own default, while openrsync `main.c` turns it into `DMODE_BEFORE`.
    # The peer only sees the flag on its own command line, so spell the timing
    # out rather than let both ends pick differently.
    private def append_delete(args : Array(String), options : Options) : Nil
      case options.del
      when DeleteMode::After
        args << "--delete-after"
      when DeleteMode::Before, DeleteMode::Unspecified
        args << "--delete-before"
      when DeleteMode::Delay
        args << "--delete-delay"
      when DeleteMode::During
        args << "--delete-during"
      when DeleteMode::None
        # `--delete-excluded` alone makes stock rsync delete, while this side
        # runs no scan unless the receiver is told to. Name the timing so both
        # ends agree; the receiver scans when `del_excl` is set.
        args << "--delete-before" if options.del_excl
      end
    end

    # Which side keeps what: checksums, excluded deletes, numeric ids, group
    # and link preservation, dry runs and partial transfers.
    #
    # The three partial-file options are the receiving side's, so only a push
    # carries them: a pull keeps its partial copies here and its peer, the
    # sender, has nothing to do with them. rsync spells `--partial-dir` as the
    # option and its directory as a second word, and does not write `--partial`
    # beside it — naming a directory is the stronger request, and the flag it
    # implies is settled by the peer's own parser.
    private def append_transfer_flags(args : Array(String), options : Options, receiver : Bool) : Nil
      args << "-c" if options.checksum
      args << "--delete-excluded" if options.del_excl
      # `--inplace` is the one receiving-side option that travels in both
      # directions. Stock rsync 3.5.0 writes it whichever end it is on (measured
      # with a logging stand-in for ssh: a pull's sender is started as
      # `--server --sender -logDtpre.iLsfxCIvu --inplace . src/`), because the
      # flag describes the transfer rather than the side, so it goes on the
      # peer's command line here too.
      args << "--inplace" if options.inplace
      append_removal(args, options)
      args << "--numeric-ids" if options.numeric_ids.full?
      args << "-g" if options.preserve_gids?
      args << "-l" if options.preserve_links
      args << "-n" if options.dry_run.full?
      args << "--partial" if options.partial && !receiver
      append_partial_dir(args, options) unless receiver
    end

    # `--remove-source-files`, in rsync's own two spellings: the modern name for
    # its value 1 and the deprecated `--remove-sent-files` for anything else,
    # which is what its `server_options()` writes. It travels in *both*
    # directions — the side that removes the sources is the sender, which is the
    # peer of a pull and this side on a push.
    private def append_removal(args : Array(String), options : Options) : Nil
      return unless options.removes_sources?

      args << (options.modern_removal? ? "--remove-source-files" : "--remove-sent-files")
    end

    # `--partial-dir`, which only a receiving peer acts on.
    private def append_partial_dir(args : Array(String), options : Options) : Nil
      return unless dir = options.partial_dir

      args << "--partial-dir"
      append_word(args, "partial directory", dir)
    end

    # Preservation and metadata flags, in openrsync's order: uids, perms,
    # devices, recursion, times, access times, directory times, sparse, hard
    # links, updates. `-p` is asked of `preserve_perms?`, so a run that carries
    # access control lists sends it too: an ACL's mask is the mode's group bits,
    # and a peer that keeps its own mode ends up with the two disagreeing.
    private def append_attribute_flags(args : Array(String), options : Options,
                                       receiver : Bool) : Nil
      args << "-o" if options.preserve_uids?
      args << "-p" if options.preserve_perms?
      append_executability(args, options, receiver)
      args << "-D" if options.devices
      args << "-r" if options.recursive
      args << "-t" if options.preserve_times
      append_atimes(args, options)
      args << "-O" if options.omit_dir_times
      args << "-S" if options.sparse
      args << "-H" if options.hard_links
      append_attribute_data(args, options)
      args << "-A" if options.acls
      args << "-u" if options.update
    end

    # `-E`, in rsync's own place and only in its own direction.
    #
    # `server_options()` writes the letter when this side is the *sender* and
    # the whole mode is not preserved (`preserve_executability && am_sender`),
    # because the side that has to act on it is the peer, which is then the
    # receiver. Measured with a logging stand-in for ssh: `rsync -rE src/ host:dst/`
    # hands over `-Ere.iLsfxCIvu` and `rsync -rE host:src/ dst/` hands over
    # `-re.iLsfxCIvu`, with no letter at all, because this side is the one that
    # acts on it. `-a` beside it writes nothing either, since `-p` is what wins.
    private def append_executability(args : Array(String), options : Options,
                                     receiver : Bool) : Nil
      # *receiver* is "the far end sends" — a pull — so the receiving end whose
      # mode this option shapes is this side's own and nothing travels.
      args << "-E" if !receiver && options.executability?
    end

    # `-U`, once per occurrence and right after `-t`, which is the place stock
    # rsync 3.5.0 writes it in its own cluster (`-logDtUpre.iLsfxCIvu`). The
    # count matters to the peer the same way it does to rsync's parser, so a
    # doubled request travels doubled rather than as one flag.
    private def append_atimes(args : Array(String), options : Options) : Nil
      options.atimes.times { args << "-U" }
    end

    # The two attribute switches, in the order rsync writes them. The doubled
    # form travels as the same letter twice, which is how rsync spells `-XX` on
    # a peer's command line.
    private def append_attribute_data(args : Array(String), options : Options) : Nil
      args << "-X" if options.carries_attributes?
      args << "-X" if options.copy_all_xattrs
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
        append_word(args, "backup directory", dir)
      end

      # The default suffix is implied, so it only goes on the command line
      # when it was named or differs from the default.
      suffix = options.backup_suffix
      if suffix && !suffix.empty? &&
         (options.backup_suffix_given || suffix != DEFAULT_BACKUP_SUFFIX)
        args << "--suffix"
        append_word(args, "backup suffix", suffix)
      end
    end

    # Skipping rules and mounts: ignore one or other side's existing files,
    # stay on one file system, and the `--specials`/`--devices` pairing.
    private def append_update_flags(args : Array(String), options : Options,
                                    receiver : Bool) : Nil
      args << "--ignore-existing" if options.ignore_existing
      args << "--ignore-non-existing" if options.ignore_non_existing

      # Two `-x` flags mean the doubled one-file-system.
      args << "-x" if options.one_file_system > 1
      args << "-x" if options.one_file_system > 0

      # A digest the caller named skips the checksum name lists, exactly as a
      # named compression method skips its own: the peer is told which one to
      # use instead of the two ends trading lists.
      append_checksum(args, options)
      append_modify_window(args, options, receiver)

      # `-z` alone asks the peer to compress and lets the name lists pick the
      # method, which is exactly what this side does with it. A named method
      # travels instead, the way rsync spells it: `--new-compress` for zlibx and
      # `--compress-choice=` for the others, so neither side has to negotiate.
      append_compression(args, options, receiver)
      args << "--specials" if options.specials && !options.devices
      # --devices is sent as -D --no-specials.
      args << "--no-specials" if !options.specials && options.devices
    end

    # Size bounds and name handling: relative paths, implied directories,
    # unsafe and safe symlinks.
    private def append_size_flags(args : Array(String), options : Options) : Nil
      args << "--max-size=#{options.max_size}" if options.max_size >= 0
      args << "--min-size=#{options.min_size}" if options.min_size >= 0
      args << "--relative" if options.relative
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

      # `-8` is `--8-bit-output`. openrsync `fargs.c` also emits `--dirs` for
      # this option, mistaking the digit for `-d`; that is an upstream bug,
      # and this port sends what the C meant, not what it does.
      args << "-8" if options.bit8
      # Whole KiB per second: openrsync divides and truncates.
      args << "--bwlimit=#{options.bwlimit // 1024}" if options.bwlimit >= 1024
      append_temp_dir(args, options) unless receiver
      args << "-B#{options.block_size}" if options.block_size > 0
      append_super(args, options, receiver)
      append_id_maps(args, options, receiver)
      args << "--force" if options.force_delete
      args << "--ignore-errors" if options.ignore_errors
    end

    # `--super`, which tells a *receiving* peer that this side expects it to
    # behave as the super-user. rsync's own `server_options()` writes it for
    # `am_root > 1` and `am_sender`, which is a client that is root or that asked
    # for the option; measured, a push from a non-root client that asked for it
    # still writes the word, and a plain root run writes nothing.
    private def append_super(args : Array(String), options : Options,
                             receiver : Bool) : Nil
      args << "--super" if !receiver && options.super_user
    end

    # `--usermap` and `--groupmap`, which only a *receiving* peer is given: it
    # is the side that applies them, so a pull keeps them here and writes
    # nothing. Stock rsync 3.5.0 writes them with the value attached
    # (`--usermap=0-99:nobody,wayne:admin,*:normal`), and a value with a
    # wildcard in it is shell-quoted on the way out like any other word.
    private def append_id_maps(args : Array(String), options : Options,
                               receiver : Bool) : Nil
      return if receiver

      if spec = options.usermap
        args << "--usermap=#{checked_value("--usermap", spec)}"
      end
      if spec = options.groupmap
        args << "--groupmap=#{checked_value("--groupmap", spec)}"
      end
    end

    # A one-word option value: it lands on the remote command line as one word,
    # so a control byte in it is refused the way every other value is.
    private def checked_value(label : String, value : String) : String
      reject_control!("#{label} value", value)
      reject_leading_dash!(label, value)
      value
    end

    # The `-e` capability string, from protocol 30 on. rsync packs it onto the
    # end of its short-option cluster; this builder keeps one element per
    # option, so it travels as an element of its own. The letters are what the
    # server reads to decide which protocol-30 features it may announce, so
    # leaving it off would silently downgrade every transfer to the plain
    # byte-oriented forms.
    #
    # `i` asks for a chunked file list. Either direction sends it: a pull asks
    # its sending peer to write the list in chunks, and a push asks its
    # receiving peer whether it can read them.
    private def append_capabilities(args : Array(String), protocol : Int32,
                                    negotiate : Bool, inc_recurse : Bool) : Nil
      return unless capabilities = Session.capability_string(protocol, negotiate, inc_recurse)

      args << "-#{capabilities}"
    end

    # `--checksum-choice` and the name it takes, written the way rsync's own
    # `server_options()` writes them: two words, so the peer's parser reads the
    # name as the option's value and never as a path. A name this port has no
    # digest for cannot reach here, since the option is a `Checksum::Algorithm`.
    private def append_checksum(args : Array(String), options : Options) : Nil
      return unless algorithm = options.checksum_choice

      args << "--checksum-choice"
      args << algorithm.name
    end

    # `--modify-window`, in the two spellings rsync's own `server_options()`
    # writes and in its own direction: a *receiving* peer is the side that has
    # to compare stamps, so a push writes the number and a pull keeps it.
    # Measured with a logging stand-in for ssh: `--modify-window=5` for a
    # positive number and `-@-3` for a negative one, and nothing at all for a
    # pull. A named zero travels, because the peer's own default is not this
    # side's answer.
    private def append_modify_window(args : Array(String), options : Options,
                                     receiver : Bool) : Nil
      window = options.modify_window
      return if receiver || window.nil?

      args << (window.negative? ? "-@#{window}" : "--modify-window=#{window}")
    end

    # The compression request, in the form that tells the peer which stream to
    # expect. A named method skips the name lists entirely, which is why it
    # must be named here rather than negotiated. A level travels only once
    # there is compression to level, which is also rsync's condition: a number
    # alone turns compression on, and is then forwarded along with it.
    private def append_compression(args : Array(String), options : Options, receiver : Bool) : Nil
      case options.compress_choice
      when Compression::Zlibx then args << "--new-compress"
      when Compression::Zlib
        # rsync spells the legacy method both ways: `z` in the option cluster,
        # which is the flag that turns compression on, and the name itself.
        args << "-z"
        args << "--old-compress"
      when Compression::Lz4  then args << "--compress-choice=lz4"
      when Compression::Zstd then args << "--compress-choice=zstd"
      else
        # `-z` asks for the name lists, and a level on its own asks for them
        # too: rsync reads a level with no method as compression at the zlib
        # method's default.
        args << "-z" if options.compression?
      end

      if options.compression? && (level = options.compress_level)
        args << "--compress-level=#{level}"
      end

      # The suffix list is the receiving client's to send, because the side it
      # changes is the sender's, which is the peer of a pull.
      if receiver && (skip = options.skip_compress)
        reject_control!("--skip-compress list", skip)
        args << "--skip-compress=#{skip}"
      end
    end

    # `-T`, which only the sender sends.
    private def append_temp_dir(args : Array(String), options : Options) : Nil
      return unless dir = options.temp_dir

      args << "--temp-dir"
      append_word(args, "temporary directory", dir)
    end

    # Options only a *receiving* side acts on: link times, size-only matching,
    # basis directories, the fuzzy scan, the destination path and
    # directory-symlink handling.
    #
    # A push sends them to its peer, which is the side that keeps the
    # destination; a pull keeps them here, because its peer sends and never
    # writes. That is rsync's own split — `server_options()` writes all of
    # these only when this side is the sender — and getting it backwards would
    # ask a sending peer to look for a basis in a directory it does not have.
    private def append_direction_flags(args : Array(String), options : Options, receiver : Bool) : Nil
      if receiver
        args << "-L" if options.copy_links
        args << "-k" if options.copy_dirlinks
        return
      end

      args << "-J" if options.omit_link_times
      args << "--size-only" if options.size_only
      append_basedirs(args, options)
      append_fuzzy(args, options)
      args << "--mkpath" if options.mkpath
      args << "-K" if options.keep_dirlinks
    end

    # `-y`, twice when the option was given twice.
    #
    # rsync counts the flag rather than setting it, and packs the repeats into
    # its option cluster (`-yyre.iLsfxCIvu`); one element per flag is this
    # builder's spelling of the same thing, and a peer reads either. The count
    # is what says whether the alternate basis directories are searched as
    # well, so the repeats have to survive the trip.
    private def append_fuzzy(args : Array(String), options : Options) : Nil
      options.fuzzy.times { args << "-y" }
    end

    # `--compare-dest=`, `--copy-dest=` or `--link-dest=`, one per directory,
    # and only for the sender.
    #
    # The basis directories are the *receiving* side's to honour, which for a
    # push means the peer's, so they go to a receiving peer and never to a
    # sending one: a pull's directories are this side's own business and it
    # reads them itself (see `BasisDirs`), exactly as stock rsync leaves them
    # off the command line it hands a sender. The order they were given in is
    # the order they are searched in, so it is the order they are written in.
    private def append_basedirs(args : Array(String), options : Options) : Nil
      prefix = options.alt_base_mode.label
      return unless prefix

      options.basedir.each do |dir|
        validate_word!("alternate base directory", dir)
        args << "#{prefix}=#{dir}"
      end
    end

    # `--files-from` has no counterpart in openrsync, whose `fargs_cmdline()`
    # knows nothing about it; this is rsync's own argv contract, measured
    # against stock 3.5.0 for all four arrangements.
    #
    # * A list **on the far end** (`--files-from=[HOST:]FILE`) is written as
    #   `--files-from PATH` in either direction, because the peer is the side
    #   that opens it: for a pull the remote end is the sender and builds the
    #   list from its own file, and for a push it is the receiving server,
    #   which reads the file and forwards the names back to this side's
    #   sender. `--from0` rides along only when the caller asked for it, since
    #   it decides that file's own delimiters.
    # * A list **in hand** (`--files-from=FILE` on this side, or the names
    #   already read) needs a word only for a pull: the remote sender is told
    #   `--files-from=-` and reads the names off the connection, which is why
    #   `--from0` rides along (rsync always separates a forwarded list with
    #   NULs). A push builds the list itself and says nothing.
    # * `--no-relative` travels with either form when the caller turned `-R`
    #   off, because the peer implies `-R` from `--files-from` alone
    #   (`options.c`: `relative_paths < 0 ? files_from ? 1 : 0`).
    private def append_list_flags(args : Array(String), options : Options, receiver : Bool) : Nil
      return unless options.files_from

      if source = options.files_from_source
        args << "--files-from"
        append_word(args, "--files-from path", source.path)
        args << "--from0" if options.from0
      elsif receiver
        args << "--files-from=-"
        args << "--from0"
      end
      args << "--no-relative" unless options.relative
    end

    # The paths the remote end works on: the receiver's sources, or the
    # sender's sink. An empty path means the current directory.
    private def append_paths(args : Array(String), receiver : Bool, sources : Array(String), sink : String?) : Nil
      if receiver
        sources.each { |source| append_path(args, "source path", source) }
      elsif sink
        append_path(args, "sink path", sink)
      end
    end

    # A path is one remote argument too: empty means the current directory,
    # and anything else must not look like an option to the remote rsync.
    private def append_path(args : Array(String), label : String, path : String) : Nil
      append_word(args, label, path.empty? ? DOT : path)
    end
  end
end
