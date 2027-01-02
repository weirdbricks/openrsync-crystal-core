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

    # `DMODE_UNSPECIFIED`: `--delete` without a timing hint. It names no
    # timing of its own — the protocol settles that (`#settled` below), so the
    # value says only that the caller asked for deletions and not when.
    Unspecified

    # `DMODE_BEFORE`: compute and delete up front.
    Before

    # `DMODE_DURING`: compute and delete during the transfer.
    During

    # `DMODE_DELAY`: compute during the transfer, delete afterwards.
    Delay

    # `DMODE_AFTER`: compute and delete after the transfer.
    After

    # Whether this timing deletes before the transfer starts, as spelled.
    # openrsync turns an unqualified `--delete` into `DMODE_BEFORE` in
    # `main.c`, while the reference settles it by the protocol — `#settled`
    # is where that is read, and it is what a run of this port performs.
    def deletes_first? : Bool
      before? || unspecified?
    end

    # The timing a run really uses: an untimed `--delete` is settled by the
    # protocol, exactly as rsync settles it in `compat.c:683` — a before-run
    # below 30, a during-run from 30. Every other timing is itself, so nothing
    # else here needs the protocol.
    #
    # One answer, two readers, and they must agree: the word the argv builder
    # writes for the peer (`ServerArgs#append_delete`) and the moment a
    # receiving side deletes (see `Receiver`). Spelling an untimed delete as
    # `--delete-before` at every protocol is what used to keep a stock peer —
    # and this port's own receiving side — from chunking a bare `--delete`,
    # since a before-run is the one timing that cannot carry a list arriving
    # mid-transfer.
    def settled(protocol : Int32) : DeleteMode
      return self unless unspecified?

      protocol >= 30 ? DeleteMode::During : DeleteMode::Before
    end

    # Whether this timing rules a chunked list out on a *receiving* side,
    # which is the second clause of rsync's `set_allow_inc_recurse()`
    # (`compat.c:174`): a list that arrives while the transfer runs cannot be
    # had by a run that wants the sink settled before the first byte
    # (`--delete-before`) or the whole list in hand before it writes
    # (`--delete-after`). `--delete-during` and `--delete-delay` are the two
    # timings that fit.
    #
    # An untimed `--delete` answers through `#settled`, so the same command
    # line narrows a chunked list below 30 and leaves it alone at 30 and 31.
    #
    # Nothing here narrows a *sending* side: the reference's clause is
    # `!am_sender && (…)`, so a push keeps the letter under every one of these
    # timings, and `Options#inc_recurse?` is where the role is read.
    def disarms_inc_recurse?(protocol : Int32) : Bool
      timing = settled(protocol)
      timing.before? || timing.after?
    end
  end

  # Which half of one transfer this side performs, rsync's `am_sender`. It is a
  # parameter of `Options#inc_recurse?` rather than a property of the options,
  # because the same command line asks for a chunked list in one direction and
  # not in the other: `set_allow_inc_recurse()` narrows the receiving side for
  # the delete timings, `-m` and `--delay-updates`, and narrows both sides only
  # for `--use-qsort` and a missing `-r`.
  enum TransferRole
    # This side sends: a push from a client, or a client's pull served by this
    # port's sending server.
    Sender

    # This side receives: a pull into a client, or a client's push served by
    # this port's receiving server.
    Receiver

    # The role a `ServerArgs` mode names, which is the spelling the argv
    # builder and its callers already use.
    def self.for(mode : Symbol) : TransferRole
      case mode
      when :sender
        Sender
      when :receiver
        Receiver
      else
        raise ArgumentError.new("unknown mode #{mode.inspect}, expected :sender or :receiver")
      end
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

  # How much of a destination's own prefix an update trusts, ported from
  # rsync's `append_mode`.
  #
  # A growing file is updated by writing only what the source has past the
  # destination's end, so the destination's length is what the receiver tells
  # the sender and the sender starts there. The two spellings differ in one
  # thing only: whether the bytes already in place are hashed into the file's
  # digest, which is what makes a wrong prefix an error instead of a
  # corruption.
  enum AppendMode
    # No appending: the file is rebuilt from the tokens and lands whole.
    Off

    # `--append`: the prefix is trusted and the digest covers only the tail.
    Append

    # `--append-verify`: the prefix is part of the digest, so a destination
    # whose leading bytes are not the source's fails verification.
    Verify

    # Whether this run appends at all.
    def appending? : Bool
      !off?
    end

    # Whether the destination's own prefix joins the file's digest.
    def verifies? : Bool
      verify?
    end

    # How many `--append` words rsync writes on the peer's command line for
    # this mode: one for the trusting form, two for the verifying one, which is
    # how its own server counts them (`options.c`: `if (append_mode > 1)
    # args[ac++] = "--append"; args[ac++] = "--append";`).
    def words : Int32
      case self
      when Verify then 2
      when Append then 1
      else             0
      end
    end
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

    # `-ii`: the peer itemizes the names that did not change as well, which a
    # receiving server says by asking for `--log-format=%i%I`.
    itemize_all : Bool = false,

    # How many `-v` the peer's command line carries. A receiving server below
    # protocol 29 prints the names it deletes for its client only when this is
    # above zero, or a log format or a deletion `--info` level is asked for.
    verbose : Int32 = 0,

    # The peer's `--info=` value, as it was sent (`DEL`, `ALL`, ...).
    info : String? = nil,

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

    # `--max-delete`: nil when not given (no limit), a positive count for the
    # cap, and 0 for "delete nothing" (a negative number means the same and is
    # carried as 0 or as stock's -1 on the peer's command line).
    max_delete : Int64? = nil,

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

    # `--checksum-seed=N`, or nil when none was named. Stock forwards it to the
    # peer as one word whichever way the transfer runs, and the seed the peer
    # sends back is what both ends then use, so forwarding it is all a client
    # has to do.
    checksum_seed : Int32? = nil,

    # `-M`/`--remote-option` words, in the order they were given. They go on the
    # peer's command line exactly as written (each one is shell-quoted as one
    # word, as stock escapes it), and nothing else reads them here.
    remote_options : Array(String) = [] of String,

    # `--compress-level`, or nil when no number was named. rsync's own value
    # for that absence is `CLVL_NOT_SPECIFIED`, which it never forwards.
    compress_level : Int32? = nil,

    # The number of zstd compression workers the local compressor uses. This is
    # a local knob and never travels on the wire or on a peer's command line;
    # the default of one keeps the output byte-identical to the single-threaded
    # stream.
    compress_workers : Int32 = 1,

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

    # `--delay-updates`: keep every updated file in a holding directory until the
    # transfer is done, then rename them all into place in one pass. The
    # directory is `--partial-dir` when the caller named one and `.~tmp~` in the
    # file's own directory otherwise, which is rsync's own arrangement (`options.c`
    # sets `partial_dir = tmp_partialdir` for exactly this option).
    #
    # It is the receiving side's, so only a push carries it on the peer's command
    # line, and it conflicts with the two options that write a file in place
    # (`--inplace` and `--append`) because neither keeps a copy to rename.
    delay_updates : Bool = false,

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

    # `--fsync`: flush every written file to the disk before it is renamed into
    # place, or before an in-place write is finished. Only a receiving side
    # writes a file, and stock rsync 3.5.0 writes this option onto a peer's
    # command line for a push only — measured: a push carries `--fsync`, a pull
    # does not, because a pull's peer sends and never writes.
    fsync : Bool = false,

    # `--preallocate`: reserve the destination file's eventual length before
    # writing into it, with `fallocate(2)` and `FALLOC_FL_KEEP_SIZE`. The
    # receiving side's, and forwarded for a push only, for the same reason as
    # `--fsync`.
    preallocate : Bool = false,

    # `--open-noatime`: open files with `O_NOATIME`, so a transfer does not move
    # an access time. Both ends open files — a sender reads its sources and a
    # receiver writes the destination — and stock rsync 3.5.0 writes the option
    # onto either end's command line (measured in both directions).
    open_noatime : Bool = false,

    # `--max-alloc`: the ceiling on any *single* allocation this process makes
    # from a length the peer named, which is what rsync caps with the option
    # (its own comment: "a sanity-check value for each individual allocation").
    # The value is the resolved byte count, 0 for rsync's "no limit", and it
    # defaults to rsync's own one gibibyte (`Session::DEFAULT_MAX_ALLOC`).
    # Nothing about it travels on the wire; it travels on the peer's command
    # line, which is why `max_alloc_arg` keeps the spelling the caller used.
    max_alloc : Int64 = Session::DEFAULT_MAX_ALLOC,

    # The `--max-alloc` value as it was written (`100M`, `0`), which is what
    # the peer's command line carries: rsync forwards the argument it was
    # given rather than the number it resolved, and only when the two ends
    # would otherwise disagree (see `ServerArgs`).
    max_alloc_arg : String? = nil,

    # `--log-file=FILE`: the file a receiving side writes one line per item it
    # acted on into, in `log_format`'s shape. Stock rsync 3.5.0 never puts the
    # option on a peer's command line — measured, a `--log-file` run's remote
    # argv carries no word for it — so `ServerArgs` writes none either: a
    # server meets it only through the `-M--log-file=…` a client can pass.
    log_file : String? = nil,

    # `--log-file-format=FORMAT`: what those lines look like, with
    # `LogFile::DEFAULT_FORMAT` (`%i %n%L`) when it was not named. A format this
    # port cannot fill is refused rather than expanded into something else.
    log_format : String? = nil,
    # `--write-batch=FILE`: record this transfer so it can be replayed, in
    # either direction, against another destination with no source and no peer.
    write_batch : String? = nil,

    # `--only-write-batch=FILE`: the same recording, with nothing written to the
    # destination. A push sends it to its receiving server as
    # `--only-write-batch=X`, and that server asks for the files and takes no
    # bytes, so the sender keeps its file data out of the peer's stream and
    # writes it to the recording alone. A pull's sending server is never told.
    only_write_batch : String? = nil,

    # `--read-batch=FILE`: replay a recording into this side's destination.
    read_batch : String? = nil,

    # `--append` and `--append-verify`: an update that only ever grows the
    # destination, so the receiver tells the sender how much of it to trust and
    # the sender starts there instead of offering a block list.
    #
    # The two are one option with two strengths, which is how rsync reads them:
    # `--append` trusts the destination's prefix and `--append-verify` includes
    # it in the file's digest. rsync writes the weaker spelling on the peer's
    # command line and repeats it for the stronger one (`--append --append`,
    # measured through a logging stand-in for ssh), which is why this is a mode
    # and `ServerArgs` writes one or two words for it.
    append : AppendMode = AppendMode::Off,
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

    # `--timeout=N`: the I/O timeout in seconds, 0 for none. It is sent to the
    # peer, whose reads of this side wait that long, and a client keeps the peer
    # alive through its own quiet phases (`Wire#keep_alive`).
    timeout : Int32 = 0,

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

    # `--chmod`: the permission edits both ends make to the modes of the list
    # (`ChmodSpec`). Stock never sends it to the peer, so no word is written for
    # it; the side that applies it is whichever one builds or reads the list.
    chmod : ChmodSpec? = nil,

    # `--munge-links`: the side that receives symlinks prefixes every target it
    # writes with `/rsyncd-munged/`, as stock does (measured on a pull). Stock
    # never sends it to the peer, so no word is written for it.
    munge_links : Bool = false,

    # `--dirs` (`-d`): list a directory the command line names without walking
    # below it. What it contributes is that directory's immediate contents when
    # the argument ends in a slash, and the directory entry alone otherwise,
    # and every directory in that listing travels as a bare entry with no
    # content — which a protocol-30 list marks with `NO_CONTENT_DIR`. `-r`
    # takes precedence, as it does in rsync ("If you specify both --dirs and
    # --recursive, --recursive takes precedence").
    #
    # Stock rsync 3.5.0 writes `-d` onto the remote command line in both
    # directions (measured through a logging stand-in for ssh: a push asks for
    # `--server -nldtpe…`, a pull for `--server --sender -nldtpe…`), and only
    # when recursion is off.
    dirs : Bool = false,

    # `--no-dirs` as the caller wrote it, which is not the same as `dirs`
    # left at its default: with `--files-from` and no recursion, a listed
    # directory is skipped, with "skipping directory NAME" and nothing sent
    # for it, as stock's sending client does. A sender that serves a pull
    # (`Sender` with `server: true`) still lists it bare, and stock's receiver
    # creates it (measured). Only a client that sends reads this.
    nodirs : Bool = false,

    # `--prune-empty-dirs` (`-m`): leave out a directory that ends up with
    # nothing below it. The emptiness is judged after the filter rules, and a
    # chain of empty directories prunes as a whole.
    #
    # It is the side that *reads* the list that prunes (rsync's man page: "This
    # option tells the receiving rsync to get rid of empty directories from the
    # file-list"), which is why stock rsync writes `-m` onto a receiving peer's
    # command line and not onto a sending one's — measured: a push asks for
    # `-nme…`, a pull for `-ne…`. This port prunes in the walk as well, so a
    # stock receiver sees the list it would have produced itself, and marks the
    # entries a list from a stock sender still carries.
    prune_empty : Bool = false,

    # `-C`/`--cvs-exclude`: the CVS ignore list, the per-directory
    # `.cvsignore` files beside it, and `~/.cvsignore`/`$CVSIGNORE`. It is a
    # local expansion of the rule list (`Rules#add_cvs_exclude`), and the `C`
    # letter it travels as asks the peer for the same thing.
    cvs_exclude : Bool = false,

    # `--list-only`: list the transfer instead of making it. A receiving side
    # prints the list and creates nothing; the wire it speaks is the one a
    # transfer that asks for no file speaks. Stock rsync 3.5.0 writes it onto
    # the remote command line in both directions.
    list_only : Bool = false,

    # `--use-qsort`: sort a file list with `qsort` instead of the merge sort the
    # protocol's order comes from. Only a peer can be asked for it — rsync's own
    # client spells the client-side option `--qsort` and writes `--use-qsort`
    # onto the remote command line (`options.c:3079`) — and this port never
    # writes the word, since its lists are already in the order the protocol
    # fixes. It is kept because it is one of the two things that narrow a
    # chunked list in *both* roles (`Options#inc_recurse?`), so a command line
    # that carries it has to be answered with one whole list.
    use_qsort : Bool = false,

    # `--ignore-missing-args`: a named source that does not exist is skipped in
    # silence instead of failing the run. `--delete-missing-args` takes it a
    # step further: the missing name becomes a deletion request on the
    # receiving side, which travels as an entry of mode 0.
    ignore_missing_args : Bool = false,
    delete_missing_args : Bool = false,
    recursive : Bool = false,
    relative : Bool = false,
    safe_links : Bool = false,
    size_only : Bool = false,
    sparse : Bool = false,
    specials : Bool = false,
    update : Bool = false,
    whole_file : Bool = false do
    # The zstd worker count under the names the session and the codec use.
    def compression_workers : Int32
      compress_workers
    end

    def workers : Int32
      compress_workers
    end

    def self.new(*, workers : Int32, **rest)
      new(**rest, compress_workers: workers)
    end

    def self.new(*, compression_workers : Int32, **rest)
      new(**rest, compress_workers: compression_workers)
    end

    # Refuses a worker count the zstd encoder cannot take. Kept beside the
    # option so both command-line parsers and the server role refuse it before
    # a transfer starts.
    def validate_compression_workers! : Nil
      return if compress_workers >= 1

      raise Error.new("compression workers must be 1 or more, got #{compress_workers}")
    end

    # Whether compression was asked for in any of the forms rsync accepts: the
    # flag, a method by name, or only a level, which turns compression on by
    # itself. An explicit `--compress-choice=none` wins over the flag and the
    # level, so neither turns compression back on beside it.
    def compression? : Bool
      choice = compress_choice
      return !choice.none? unless choice.nil?

      compress || !compress_level.nil?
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
    # every reader of it asks this question. The root test is the cached one
    # (`Permissions.root?`), since every landed file asks it.
    def super_work? : Bool
      super_user || Permissions.root?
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

    # Whether a run of *this* side honours incremental recursion, which is
    # rsync's `set_allow_inc_recurse()` (`compat.c:162`):
    #
    #     if (!recurse || use_qsort)
    #             allow = 0;
    #     else if (!am_sender && (delete_before || delete_after
    #                             || delay_updates || prune_empty_dirs))
    #             allow = 0;
    #     else if (am_server && client did not ask for 'i')
    #             allow = 0;
    #
    # The rule is asymmetric, and that is the part to keep: the four options in
    # the middle clause narrow only a *receiving* side, so a client sender (a
    # push) keeps the letter under `--delete-before`, `--delete-after`, `-m`
    # and `--delay-updates` while a client receiver (a pull) loses it. Only
    # `--use-qsort` and a missing `-r` narrow both roles. The third clause is
    # the server's and lives in `Server#announces_inc_recurse?`, which is where
    # the client's capability string is read.
    #
    # *role* is therefore not optional: measure the same options on the wrong
    # side and one end asks for a chunked list the other never writes, which is
    # a stream read as one list. `ServerArgs.asks_for_inc_recurse?` is what the
    # capability letter is built from and `Session#inc_recurse_requested` is
    # what accepts the announced flag, so both must be given this one answer.
    #
    # `-A` does not disarm it: a chunked list names an ACL's ids inline, and
    # this side writes and reads that form (`Acls.write` with a name cache,
    # `Acls#read_names` resolving one through `Idents`), which is exactly what
    # stock rsync does whenever incremental recursion is on.
    def inc_recurse?(protocol : Int32, role : TransferRole) : Bool
      return false if protocol < 30
      # Nothing chunks a directory tree that is not walked.
      return false unless recursive
      # `--use-qsort` is the reference's other both-role narrowing: the sort
      # routine decides how the list is built, and a list built by `fsort` is
      # never the one a chunked transfer writes (`flist.c:1953`).
      return false if use_qsort
      # `--list-only` is not one of the reference's narrowings: rsync chunks a
      # listing in both directions (measured at 30 and 31, and the rounds are a
      # chunked transfer's), and a receiving side here prints a listing that
      # arrives in pieces (#run_listed_chunks). It used to be withheld in both
      # roles, which was the last narrowing this port had recorded as its own.
      #
      # `--append-verify` is deliberately absent: its redo is asked inside the
      # round of the chunk the failed file belongs to
      # (`Receiver#close_chunk_round`), which is the only moment the peer still
      # holds that index, so a verifying append chunks exactly like any other run
      # and the reference keeps the letter for it too.
      #
      # Everything below narrows the receiving side only, which is the
      # reference's `!am_sender` clause. A push keeps the letter under all of
      # them and reads the peer's answer instead: a receiving server that cannot
      # carry a chunked list announces no flag, and the run falls back to one
      # whole list.
      return true if role.sender?

      # `--prune-empty-dirs` judges emptiness across the whole tree, and a
      # chunked list is written and made a directory at a time: this side would
      # have created a directory before the chunk that proves it empty arrived.
      return false if prune_empty
      # A delayed update needs the whole list in hand to know which names it owes
      # a rename (`compat.c:175` lists `delay_updates` beside the delete
      # timings).
      return false if delay_updates
      # An untimed `--delete` only narrows below protocol 30, where it is a
      # before-run; from 30 it is a during-run
      # (`DeleteMode#disarms_inc_recurse?`, `DeleteMode#settled`).
      # `--delete-excluded` on its own deletes the same way (`delete_timing`).
      !delete_timing.disarms_inc_recurse?(protocol)
    end

    # The delete timing the command line names: `--delete-excluded` on its own
    # makes stock rsync delete (`options.c:2334` sets `delete_mode` from it),
    # and the timing it names is then the untimed one. It is not yet the timing
    # the run performs — `DeleteMode#settled` turns an untimed delete into the
    # protocol's own — so anything that has to act on it asks for the protocol
    # too.
    def delete_timing : DeleteMode
      return del unless del.none?

      del_excl ? DeleteMode::Unspecified : DeleteMode::None
    end

    # Whether a named source that does not exist is skipped rather than counted
    # as an error: `--ignore-missing-args`, or `--delete-missing-args` which
    # implies it ("takes the behavior of the (implied) --ignore-missing-args
    # option a step farther").
    def missing_args_ignored? : Bool
      ignore_missing_args || delete_missing_args
    end

    # Whether the walk goes below a directory at all: `-r` walks every
    # subdirectory, and `-d` lists them without walking into them. With
    # neither, a directory named on the command line is skipped, which is
    # rsync's own answer ("rsync will skip all directories it encounters").
    def walks_directories? : Bool
      recursive || dirs
    end

    # Whether a delete scan has anything to compare against. Both `-r` and `-d`
    # give the transfer a directory whose contents it knows; only `-r` knows
    # what is inside the directories below it, which is why the scan enters a
    # listed directory under `-r` alone.
    def deletes_directories? : Bool
      recursive || dirs
    end

    # The level of one `--info` name (`NAME`, `ALL`), as the peer's `--info=`
    # sets it: a bare word is 1, a word with a digit is that digit, and the
    # highest of the words that name it wins. Zero when none asks for it.
    def info_level(name : String) : Int32
      return 0 unless text = info

      text.split(',').reduce(0) do |level, word|
        upper = word.upcase
        next level unless upper.starts_with?(name) || upper.starts_with?("ALL")

        digits = upper.lchop(name).lchop("ALL")
        asked = digits.empty? ? 1 : (digits.to_i? || 0)
        Math.max(level, asked)
      end
    end

    # Whether the peer's log format itemizes (`%i` in `--out-format` or
    # `--log-format`, which `-i` sends as `--log-format=%i`). Stock then says
    # each changed name in its itemized line and not as "is uptodate".
    def itemizing? : Bool
      format = out_format
      return false unless format

      LogFile::Format.parse(format, "--out-format").has?('i')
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

    # The wildcards a remote login shell expands. Stock rsync leaves them
    # unescaped in a source or destination path, so the remote shell expands
    # them there (and in nothing else: an option value gets them escaped).
    WILDCARD_CHARACTERS = "*?[]"

    TILDE     = '~'.ord.to_u8
    BACKSLASH = '\\'.ord.to_u8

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
    # *protect_args* stops the command line where rsync stops it for
    # `--secluded-args` (`-s`) and moves the rest of it onto the connection:
    # `protected_arguments` is the words, `Handshake.client(arguments:)` writes
    # them, and the two belong together or the peer waits for a list that never
    # comes.
    #
    # *inc_recurse* asks for a chunked file list, which is the `i` letter: a
    # pull asks its sending peer to write one, a push asks its receiving peer
    # whether it can read one. Like *protocol* it is a caller's choice rather
    # than something the options imply: the peer announces `CF_INC_RECURSE` only
    # when it is asked, and the session has to be built to honour that
    # (`Session#inc_recurse?`), so the two must be given the same answer.
    # `asks_for_inc_recurse?` is what says whether the options allow it at all,
    # and it needs the role, since the answer differs between a push and a pull.
    def build(options : Options,
              mode : Symbol,
              *,
              sources : Array(String) = [] of String,
              sink : String? = nil,
              host : String? = nil,
              verbose : Int32 = 0,
              protocol : Int32 = Session::DEFAULT_PROTOCOL,
              inc_recurse : Bool = false,
              protect_args : Bool = false) : Array(String)
      validate!(options, protocol)
      options.validate_id_maps!
      options.refuse_batch_conflicts!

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

      append_delete(args, options, protocol, receiver)
      append_transfer_flags(args, options, receiver)
      append_attribute_flags(args, options, receiver)
      append_verbosity(args, verbose)
      append_limits(args, options, receiver)
      append_update_flags(args, options, receiver)
      append_size_flags(args, options, receiver)
      append_wire_flags(args, options, receiver, verbose)
      append_file_writing(args, options, receiver)
      # `v` asks for the negotiated strings, so it travels whenever this side
      # has a name to agree on: a checksum method nobody named, or any
      # compression at all.
      append_capabilities(args, protocol,
        options.compression? || options.checksum_choice.nil?, inc_recurse)

      # `--secluded-args` stops the command line here, which is where rsync
      # stops it too (`options.c`: "unprotected args stop here"): everything it
      # would have written next — the options that take values, the full stop
      # and the paths — travels over the connection instead. The letter has to be
      # on the command line or the peer never reads the rest, and the two calls
      # belong together: `protected_arguments` builds the words and
      # `Handshake.client` writes them.
      args.concat(options.remote_options)
      args << "-s" if protect_args
      paths_from = nil
      unless protect_args
        paths_from = append_tail(args, options, receiver, sources: sources, sink: sink)
      end
      # Only the remote form has a login shell between us and rsync; the
      # local form is exec'd with its argv intact.
      quote_remote_command(args, remote_start, paths_from) if host
      args
    end

    # The words a client sends over the connection for `--secluded-args`: the
    # same tail `build` would have written on the command line, in the same
    # order, with rsync's own `rsync` placeholder in front. `Handshake.client`
    # writes them and the empty word that ends them.
    #
    # Measured against stock rsync 3.5.0 through a logging stand-in for ssh: a
    # push asking for `--bwlimit=100 --backup-dir D --suffix=.old --max-size=1000
    # --temp-dir T` opened the connection with
    # `rsync\0--bwlimit=100\0--backup-dir\0D\0--suffix=.old\0--max-size=1000\0--temp-dir\0T\0.\0<dest>\0\0`
    # — every word rsync would have put on the command line, the full stop and
    # the paths included, and `rsync` itself as the first word, which its own
    # parser skips as `argv[0]`. Nothing is shell-quoted here: a login shell
    # never sees these words, so a path with a space travels as it is.
    def protected_arguments(options : Options, mode : Symbol, *,
                            sources : Array(String) = [] of String,
                            sink : String? = nil) : Array(String)
      receiver = receiver?(mode)
      words = [] of String
      append_tail(words, options, receiver, sources: sources, sink: sink)
      # The program's own name first, as rsync's writer puts it. The empty word
      # that ends the list is written by the handshake, so the list here is the
      # words themselves.
      ["rsync"] + words
    end

    # The server words of a daemon-mode exchange: `build`'s argv with the
    # program word dropped and each remote path prefixed with `module/`.
    # A daemon parses the words itself, so there is no shell between this
    # side and the daemon and nothing is quoted: measured against stock
    # rsync 3.5.0's daemon, a pull of `testmod/file.txt` sends
    # `--server`, `--sender`, the flag word, `.`, `testmod/file.txt` —
    # starting at `--server`, unlike the ssh form where the program name
    # and host precede it. `Handshake.daemon_client` writes the result
    # NUL-terminated from protocol 30 and LF-terminated below it.
    #
    # The prefix is mechanical: an empty path (the transfer root) becomes
    # `module/` and any other path becomes `module/<path>`. A path that
    # already starts with the module is prefixed again, as stock's client
    # would if handed such a name, so callers pass the path *below* the
    # module, not the daemon spelling.
    def daemon_words(options : Options, mode : Symbol, *, module_name : String,
                     sources : Array(String) = [] of String,
                     sink : String? = nil,
                     protocol : Int32 = Session::DEFAULT_PROTOCOL,
                     inc_recurse : Bool = false) : Array(String)
      prefixed_sources = sources.map { |source| daemon_path(module_name, source) }
      prefixed_sink = sink.try { |path| daemon_path(module_name, path) }
      words = build(options, mode, sources: prefixed_sources, sink: prefixed_sink,
        protocol: protocol, inc_recurse: inc_recurse)
      # `build` with no host puts the program name first and `--server`
      # second; the daemon wants neither the program name nor a shell, so
      # everything from `--server` on is the word list. The program word is
      # the one `Options#rsync_path` named (or the default), so dropping
      # exactly one leading word is what the daemon shape is.
      words[1..]
    end

    # One path below a daemon module, as the daemon spelling writes it.
    private def daemon_path(module_name : String, path : String) : String
      return "#{module_name}/" if path.empty?

      "#{module_name}/#{path}"
    end

    # The part of the command line a `--secluded-args` run sends over the
    # connection instead: everything after the letter cluster.
    #
    # Returns the index of the first path word, so the remote shell's quoting
    # can treat the paths apart from the options.
    private def append_tail(args : Array(String), options : Options, receiver : Bool,
                            *, sources : Array(String) = [] of String,
                            sink : String? = nil) : Int32
      append_only_write_batch(args, options, receiver)
      append_direction_flags(args, options, receiver)
      append_list_flags(args, options, receiver)
      args << DOT
      paths_from = args.size
      append_paths(args, receiver, sources, sink)
      paths_from
    end

    # Whether this run asks for incremental recursion, which is the one
    # decision the remote command line and the session must agree on: the `i`
    # letter in the capability string is what makes the peer announce
    # `CF_INC_RECURSE`, and from then on one side writes chunks and the other
    # reads them.
    #
    # It is the same letter in both directions — a pull asks its sending peer
    # for a chunked list and reads the chunks, a push asks its receiving peer
    # whether it can read one and writes them — but the *answer* is not the same
    # in both, which is why the role is a parameter here and in `Options#
    # inc_recurse?`: rsync's `set_allow_inc_recurse()` narrows a receiving side
    # for `--delete-before`, `--delete-after`, `-m` and `--delay-updates` and
    # leaves a sending side alone. Passing the wrong role asks for a chunked
    # list the peer never writes, or writes one it never asked for, so a caller
    # must pass the role it is really performing — and build the `Session` with
    # `inc_recurse_requested:` from this same answer.
    def asks_for_inc_recurse?(options : Options, protocol : Int32, role : TransferRole) : Bool
      options.inc_recurse?(protocol, role)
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
    # safe words; option values are quoted whole, and paths from *paths_from*
    # on are quoted as `quote_remote_path` says.
    private def quote_remote_command(args : Array(String), start : Int32, paths_from : Int32?) : Nil
      start.upto(args.size - 1) do |index|
        word = args[index]
        reject_control!("remote command word", word)
        args[index] = if paths_from && index >= paths_from
                        quote_remote_path(word)
                      else
                        quote_remote_word(word)
                      end
      end
    end

    # A source or destination path, as the remote shell reads it. A path
    # stock rsync leaves open to the shell (a wildcard, a backslash, or a
    # leading `~` that has a `/` after it) keeps stock's spelling: wildcards
    # and a leading `~` go through unescaped, a backslash before a wildcard is
    # kept as an escape of it, and every other byte that is not a plain
    # character is backslash-escaped, so nothing else is expanded. Any other
    # path is single-quoted as a whole, which the remote shell reads as one
    # literal word.
    #
    # Measured against stock 3.5.0 through a logging stand-in for ssh: `*` and
    # `[ks]s` stay raw, `\*` stays `\*`, `x\y` becomes `x\\y`, `!` `{` `;` `$`
    # and a space are escaped, `~/x` and `~user/x` stay raw, `~x` and a bare
    # `~` become `\~`, and `^` (which stock leaves raw) is escaped here.
    private def quote_remote_path(word : String) : String
      return quote_remote_word(word) unless open_to_remote_shell?(word)

      bytes = word.to_slice
      buffer = IO::Memory.new
      bytes.each_with_index do |byte, index|
        if index == 0 && byte == TILDE && word.includes?('/')
          buffer.write_byte byte
        elsif byte == BACKSLASH
          following = index + 1 < bytes.size ? bytes[index + 1] : nil
          buffer.write_byte BACKSLASH unless following && WILDCARD_CHARACTERS.to_slice.includes?(following)
          buffer.write_byte byte
        elsif WILDCARD_CHARACTERS.to_slice.includes?(byte) ||
              SAFE_REMOTE_CHARACTERS.to_slice.includes?(byte) || byte >= 0x80
          buffer.write_byte byte
        else
          buffer.write_byte BACKSLASH
          buffer.write_byte byte
        end
      end
      String.new(buffer.to_slice)
    end

    # Whether stock rsync would leave this path open to the remote shell.
    private def open_to_remote_shell?(word : String) : Bool
      word.to_slice.any? { |byte| WILDCARD_CHARACTERS.to_slice.includes?(byte) || byte == BACKSLASH } ||
        (word.starts_with?('~') && word.includes?('/'))
    end

    # A plain word travels unchanged so ordinary command lines keep their
    # exact spelling. Anything else becomes one single-quoted word, with the
    # standard `'\''` escape for an embedded single quote.
    private def quote_remote_word(word : String) : String
      return "''" if word.empty?
      return word if word.each_byte.all? { |byte| SAFE_REMOTE_CHARACTERS.includes?(byte.unsafe_chr) }

      "'#{word.gsub("'", "'\\''")}'"
    end

    # The `--delete*` timing flag, spelled as the timing this run performs.
    #
    # An unqualified `--delete` carries no timing of its own, so the word is
    # the one the protocol settles it to (`DeleteMode#settled`):
    # `--delete-before` below 30, exactly as before, and `--delete-during` from
    # 30, which is what rsync's own `compat.c:683` settles an untimed delete to
    # there. That is what lets a bare `--delete` chunk: a stock receiving server
    # narrows itself on `--delete-before` and answers without
    # `CF_INC_RECURSE`, while a during-run is a timing a list arriving
    # mid-transfer fits.
    #
    # `--delete-excluded` alone is a delete transfer too (stock rsync reads it
    # as one, `options.c`), and its timing is the untimed one, so it is
    # settled the same way rather than left to the peer.
    private def append_delete(args : Array(String), options : Options,
                              protocol : Int32, receiver : Bool) : Nil
      # A pull's peer sends and never deletes: the receiving side is this side,
      # which already holds the delete options, so stock rsync writes no
      # timing word onto a sending server's command line (issue 112).
      return if receiver

      case options.delete_timing.settled(protocol)
      when DeleteMode::After
        args << "--delete-after"
      when DeleteMode::Before
        args << "--delete-before"
      when DeleteMode::Delay
        args << "--delete-delay"
      when DeleteMode::During
        args << "--delete-during"
      when DeleteMode::None, DeleteMode::Unspecified
        # `DeleteMode::None` is no delete transfer at all; a settled timing is
        # never `Unspecified`, so there is nothing to write for it.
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
      append_delete_excluded(args, options, receiver)
      # `--inplace` is the one receiving-side option that travels in both
      # directions. Stock rsync 3.5.0 writes it whichever end it is on (measured
      # with a logging stand-in for ssh: a pull's sender is started as
      # `--server --sender -logDtpre.iLsfxCIvu --inplace . src/`), because the
      # flag describes the transfer rather than the side, so it goes on the
      # peer's command line here too.
      append_write_mode(args, options)
      append_removal(args, options)
      args << "--numeric-ids" if options.numeric_ids.full?
      args << "-g" if options.preserve_gids?
      args << "-l" if options.preserve_links
      args << "-n" if options.dry_run.full?
      append_shape_flags(args, options)
      args << "--partial" if options.partial && !receiver
      append_partial_dir(args, options) unless receiver
      args << "--delay-updates" if options.delay_updates && !receiver
    end

    # `--only-write-batch=X` on a push's command line, which is how stock rsync
    # tells its receiving peer to record the transfer and leave the destination
    # alone: the peer reads the file list and the answers, and keeps the bytes
    # back. The name is always the literal `X`, because the peer never opens it
    # (measured at 3.5.0). A pull sends nothing, since its sending peer reads no
    # batch option, and a dry run sends nothing, since stock records nothing
    # under `-n`.
    #
    # It belongs to the tail `--secluded-args` sends over the connection: a stock
    # server under `-s` does not honour the word on its command line, and then
    # waits for the file data this side holds back (measured at 3.5.0, exit 12).
    private def append_only_write_batch(args : Array(String), options : Options,
                                        receiver : Bool) : Nil
      return if receiver || options.dry_run.full?
      return if options.only_write_batch.nil?

      args << "--only-write-batch=X"
    end

    # `--delete-excluded` is the receiving side's to act on, so a pull keeps it
    # here and sends no word to its peer's sender.
    private def append_delete_excluded(args : Array(String), options : Options,
                                       receiver : Bool) : Nil
      args << "--delete-excluded" if options.del_excl && !receiver
    end

    # Where a received file is written, in rsync's own spelling: `--append`
    # once for the trusting form and twice for the verifying one (its server
    # counts the words, `options.c`), and otherwise `--inplace` when the run
    # asked for it. An append holds the same place in the option order as the
    # in-place flag, because that is what rsync's own builder does — the two are
    # one branch there (`if (append_mode) { ... } else if (inplace) { ... }`).
    private def append_write_mode(args : Array(String), options : Options) : Nil
      if options.appending?
        options.append.words.times { args << "--append" }
        return
      end

      args << "--inplace" if options.inplace
    end

    # The two words of this group that travel in both directions. `--list-only`
    # is rsync's own arrangement (measured: a push asks for it and a pull asks
    # for it too) — a receiving peer lists and writes nothing, and a sending
    # peer writes the list it always writes while its peer does the printing.
    # `-C` goes into the option cluster in both directions, which is where stock
    # rsync puts it (`-nlogDtprCe…`): the ignore list is expanded into rules
    # here and travels in the filter list as well, and the letter is what asks
    # the peer for the same expansion on its own side.
    private def append_shape_flags(args : Array(String), options : Options) : Nil
      args << "--list-only" if options.list_only
      args << "-C" if options.cvs_exclude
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
      append_dirs_flag(args, options)
      args << "-t" if options.preserve_times
      append_atimes(args, options)
      # Directory attributes belong to the side that writes the destination,
      # so `-O` is a push's word and never a sending server's (issue 112).
      args << "-O" if options.omit_dir_times && !receiver
      args << "-S" if options.sparse
      args << "-H" if options.hard_links
      append_attribute_data(args, options)
      args << "-A" if options.acls
      args << "-u" if options.update
    end

    # `-d`, written only when recursion is off: rsync writes one or the other,
    # and `-r` is the stronger request ("--recursive takes precedence").
    # `--list-only` implies `-d` when recursion is off, so a nonrecursive
    # listing walks a named directory's immediate contents rather than
    # skipping it, which is what stock rsync 3.5.0 writes on the peer's
    # command line (`-de.LsfxCIvu --list-only`).
    private def append_dirs_flag(args : Array(String), options : Options) : Nil
      args << "-d" if options.lists_dirs? && !options.recursive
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
    private def append_limits(args : Array(String), options : Options,
                              receiver : Bool) : Nil
      # `--max-delete` governs the receiver's delete scan, so a pull's sending
      # peer has no use for it and stock omits the word there (issue 112).
      if limit = options.max_delete
        unless receiver
          # Stock rsync spells "delete nothing" as -1 on a peer's command line
          # (measured for 0, -1 and -3), never as 0.
          args << "--max-delete=#{limit > 0 ? limit : -1}"
        end
      end
      args << "--timeout=#{options.timeout}" if options.timeout > 0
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
      append_existing_flags(args, options, receiver)

      # Two `-x` flags mean the doubled one-file-system.
      args << "-x" if options.one_file_system > 1
      args << "-x" if options.one_file_system > 0

      # A digest the caller named skips the checksum name lists, exactly as a
      # named compression method skips its own: the peer is told which one to
      # use instead of the two ends trading lists.
      append_checksum(args, options)
      append_checksum_seed(args, options)
      append_modify_window(args, options, receiver)

      # `-z` alone asks the peer to compress and lets the name lists pick the
      # method, which is exactly what this side does with it. A named method
      # travels instead, the way rsync spells it: `--new-compress` for zlibx and
      # `--compress-choice=` for the others, so neither side has to negotiate.
      append_compression(args, options, receiver)
      # `--ignore-missing-args` is the *sender's* to act on, so it travels
      # only to a sending peer: stock rsync 3.5.0 writes it onto a pull's
      # sender and never onto a push's receiver (measured: a push asks for
      # the plain cluster, a pull adds `--ignore-missing-args`).
      args << "--ignore-missing-args" if options.ignore_missing_args && receiver
      # `--delete-missing-args` travels either way: a missing source is the
      # sender's to report, and the deletion it asks for is the receiver's to
      # carry out.
      args << "--delete-missing-args" if options.delete_missing_args
      args << "--specials" if options.specials && !options.devices
      # --devices is sent as -D --no-specials.
      args << "--no-specials" if !options.specials && options.devices
    end

    # Both skip rules are applied by the side holding the destination, which
    # for a pull is this side; stock writes neither onto a sending server's
    # command line (issue 112).
    private def append_existing_flags(args : Array(String), options : Options,
                                      receiver : Bool) : Nil
      args << "--ignore-existing" if options.ignore_existing && !receiver
      args << "--ignore-non-existing" if options.ignore_non_existing && !receiver
    end

    # Size bounds and name handling: relative paths, implied directories,
    # unsafe and safe symlinks.
    private def append_size_flags(args : Array(String), options : Options,
                                  receiver : Bool) : Nil
      # A size limit is applied by the receiving side against the entries it
      # receives. Stock keeps it off a pull's sending server (whose list is not
      # filtered) and sends it to a push's receiver, whose peer is the one that
      # writes the files (issue 95).
      unless receiver
        args << "--max-size=#{options.max_size}" if options.max_size >= 0
        args << "--min-size=#{options.min_size}" if options.min_size >= 0
      end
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

      # Only a push carries a log format, and only the reduced form of it: the
      # peer never prints our format, but it has to know whether the caller
      # wants itemized output, because that is what it reports back. rsync's own
      # comment says as much ("The server side doesn't use our log-format, but
      # in certain circumstances they need to know a little about the option"),
      # and its rule was measured: `--out-format=%i%n` on a push asks the peer
      # for `--log-format=%i`, a format with neither `%i` nor `%o` asks for
      # `--log-format=X` when the run is not verbose, and a pull asks for
      # nothing at all, because its peer sends and never reports.
      if (out_format = options.out_format) && !receiver
        if hint = log_format_hint(out_format, verbose)
          args << "--log-format=#{peer_log_hint(options, hint)}"
        end
      end

      # `-8` is `--8-bit-output`. openrsync `fargs.c` also emits `--dirs` for
      # this option, mistaking the digit for `-d`; that is an upstream bug,
      # and this port sends what the C meant, not what it does.
      args << "-8" if options.bit8
      # Whole KiB per second, rounded to the nearest (half up) as stock does, and
      # never 0 for a limit that is set: 0 is "no limit" to the peer.
      if options.bwlimit > 0
        kib = options.bwlimit // 1024 + (options.bwlimit % 1024 >= 512 ? 1 : 0)
        args << "--bwlimit=#{Math.max(kib, 1_i64)}"
      end
      append_temp_dir(args, options) unless receiver
      args << "-B#{options.block_size}" if options.block_size > 0
      append_receiver_flags(args, options, receiver)
      append_super(args, options, receiver)
      append_id_maps(args, options, receiver)
      args << "--ignore-errors" if options.ignore_errors
    end

    # The combinations and versions a command line cannot mean, refused before
    # a peer is spawned — which is where stock rsync 3.5.0 makes the same
    # refusals: it parses its own command line first and exits 1 without
    # connecting. Kept out of `build` so that method stays one screen of words
    # in order.
    private def validate!(options : Options, protocol : Int32) : Nil
      validate_suffix_and_block_size!(options, protocol)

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
      if options.fuzzy? && protocol < 29
        raise Error.new(
          "--fuzzy needs protocol 29 or higher, and this run announces #{protocol}")
      end

      # `Options#ipf` holds only 0 (unspecified), 4 (`-4`) or 6 (`-6`); another
      # value would put a nonsense `-N` on the remote command line. Checked
      # here so no caller reaches argv with an out-of-range field.
      validate_ipf!(options)
      options.validate_compression_workers!

      options.refuse_inplace_conflicts!
    end

    # An empty backup suffix names a backup copy at the file's own name, which
    # is only meaningful inside a `--backup-dir`; stock refuses the empty
    # suffix without one (issue 117). A block size is bounded by the protocol's
    # ceiling: rsync refuses one above 128 KiB from protocol 30 and above
    # 512 MiB below it, and a negative size is refused as too large (issue 113).
    private def validate_suffix_and_block_size!(options : Options,
                                                protocol : Int32) : Nil
      if (suffix = options.backup_suffix) && suffix.empty? && options.backup_dir.nil?
        raise Error.new("--suffix cannot be empty without a --backup-dir")
      end

      if options.block_size < 0 ||
         options.block_size > BlockBuilder.max_block_size(protocol).to_i64
        raise Error.new("--block-size=#{options.block_size} is too large " \
                        "(max: #{BlockBuilder.max_block_size_text(protocol)})")
      end
    end

    # The options that describe how a received file is written: whether it is
    # flushed to the disk, and whether its length is reserved before the bytes
    # arrive.
    #
    # Both are the *receiving* side's, so both are written for a push only —
    # measured against stock rsync 3.5.0's own remote command line through a
    # logging stand-in for ssh: `rsync -a --fsync --preallocate src/ host:dst/`
    # asks its peer for `--fsync` and `--preallocate` and a pull asks for
    # neither, because a pull's peer sends and never writes a file.
    # `--open-noatime` is not one of those: a sender opens its sources too, so
    # rsync writes it whichever end it is on, and so does this.
    private def append_file_writing(args : Array(String), options : Options,
                                    receiver : Bool) : Nil
      unless receiver
        args << "--fsync" if options.fsync
        args << "--preallocate" if options.preallocate
      end
      args << "--open-noatime" if options.open_noatime

      # `--max-alloc` travels in the spelling the caller used and only when the
      # ceiling is not rsync's own default, which is its own rule: "you can
      # override an environmental value by specifying --max-alloc=1g, which will
      # make rsync avoid sending the option to the remote side (because "1G" is
      # the default)". A peer that does not understand the option then never
      # hears it.
      if (arg = options.max_alloc_arg) &&
         options.max_alloc != Session::DEFAULT_MAX_ALLOC
        reject_control!("--max-alloc value", arg)
        args << "--max-alloc=#{arg}"
      end
    end

    # The reduced `--log-format=` a stock client writes onto its peer's command
    # line, from the format the caller named: `%i` when it wants itemized
    # output, `%o` when it only wants the operation, and a bare `X` — a format
    # that expands to one letter and says nothing — when it wants neither and
    # the run is quiet. Nil when there is nothing to say at all.
    # `-ii` asks the receiving peer for the unchanged names as well, which
    # stock's client says with `%I` after the `%i`.
    private def peer_log_hint(options : Options, hint : String) : String
      return hint unless options.itemize_all && hint == "%i"
      "#{hint}%I"
    end

    private def log_format_hint(format : String, verbose : Int32) : String?
      parsed = LogFile::Format.parse(format, "--out-format")
      return "%i" if parsed.has?('i')
      return "%o" if parsed.has?('o')

      verbose.zero? ? "X" : nil
    end

    # The two words only a *receiving* peer acts on: one prunes its own list,
    # the other deletes a directory it has to replace. Stock rsync 3.5.0 writes
    # both onto a push's receiver and neither onto a pull's sender (measured:
    # `-a --force` asks for `--force` on a push and for nothing on a pull;
    # `-a -m` asks for `-me…` on a push and `-e…` on a pull).
    private def append_receiver_flags(args : Array(String), options : Options,
                                      receiver : Bool) : Nil
      return if receiver

      args << "-m" if options.prune_empty
      args << "--force" if options.force_delete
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

    # `--checksum-seed=N` as one word, the way stock's `server_options()` writes
    # it. Stock accepts any 32-bit number, and so does the peer's parser.
    private def append_checksum_seed(args : Array(String), options : Options) : Nil
      return unless seed = options.checksum_seed

      args << "--checksum-seed=#{seed}"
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
    # alone turns compression on, and is then forwarded along with it. An
    # explicit `--compress-choice=none` travels by name and asks for no `-z`,
    # which is how stock rsync spells no compression beside `-z` or a level.
    private def append_compression(args : Array(String), options : Options, receiver : Bool) : Nil
      {% if flag?(:no_zlib) %}
        if choice = options.compress_choice
          if choice.zlib? || choice.zlibx?
            raise ProtocolError.new("#{NO_ZLIB_MESSAGE}, so it cannot write the #{choice} compression method")
          end
        end
      {% end %}
      case options.compress_choice
      when Compression::Zlibx then args << "--new-compress"
      when Compression::Zlib
        # rsync spells the legacy method both ways: `z` in the option cluster,
        # which is the flag that turns compression on, and the name itself.
        args << "-z"
        args << "--old-compress"
      when Compression::Lz4  then args << "--compress-choice=lz4"
      when Compression::Zstd then args << "--compress-choice=zstd"
      when Compression::None then args << "--compress-choice=none"
      else
        # `-z` asks for the name lists, and a level on its own asks for them
        # too: rsync reads a level with no method as compression at the zlib
        # method's default.
        args << "-z" if options.compression?
      end

      # A level travels with any compression request, including an explicit
      # `--compress-choice=none`, which stock rsync writes beside the level even
      # though the choice itself leaves the stream plain.
      if level = options.compress_level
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
