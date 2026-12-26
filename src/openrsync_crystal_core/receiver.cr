# Crystal's own bindings declare `getuid` but not the effective id, which is
# the one that decides whether a device node may be made here.
lib LibC
  fun geteuid : UidT
  fun fchmod(fd : Int, mode : ModeT) : Int
end

module OpenRsyncCrystalCore
  # The receiving half of a transfer, ported from openrsync `receiver.c` and
  # the apply steps of `uploader.c`.
  #
  # The receiver opens with its (empty) filter-rule list, reads the file list,
  # asks for every regular file it does not already have, then rebuilds each
  # answered file from the sender's token stream and checks it against the
  # digest that follows.
  class Receiver
    # Longest strong checksum any algorithm in the list has. The session's own
    # digest may be shorter - `xxh64` and `xxh3` are eight bytes - so every
    # field that travels is sized from `Session#checksum_length` and this is
    # only the buffer ceiling.
    DIGEST_SIZE = Checksum::MAX_DIGEST_SIZE

    # The "leave this owner as it is" id, `(uid_t)-1` in the reference.
    NO_ID = UInt32::MAX

    # `utimensat`'s "do not touch this one" sub-second marker, which the C
    # library spells `UTIME_OMIT` and Crystal's bindings do not declare. The
    # value is the `stat` ABI's: `(1 << 30) - 2`, next to `UTIME_NOW`'s
    # `(1 << 30) - 1`. macOS spells them -2 and -1 (`sys/stat.h`); the Linux
    # number there would be an out-of-range nanosecond count.
    UTIME_OMIT = {% if flag?(:darwin) %} -2_i64 {% else %} 0x3ffffffe_i64 {% end %}

    # Longest literal run a single token may name. A sender reads a file in
    # chunks of this size, so it never writes a longer one; a bigger token is
    # a peer asking this side for a buffer the transfer could not need, and
    # the allocation would happen before a byte of payload arrived. It is the
    # sender's chunk size itself, not a copy of the number, so the two ends
    # cannot drift apart.
    MAX_LITERAL = Sender::MAX_LITERAL

    # The one change flag a request needs to carry at protocol 29: it says the
    # data is wanted. The rest of rsync's `ITEM_*` bits in the same word
    # describe the report, which this side computes itself.
    ITEM_TRANSFER = 0x8000_u16

    # The bits that make a request or answer longer than its flag word. The
    # basis byte names the copy a delta is built from, and the name is the
    # fuzzy match a request points at. This side sends the backup basis type
    # for an in-place transfer that keeps a copy, so a stock sender knows the
    # old bytes are untouched; the rest are read and dropped.
    ITEM_BASIS_TYPE_FOLLOWS = 0x0800_u16
    ITEM_XNAME_FOLLOWS      = 0x1000_u16

    # The basis-type byte for an in-place backup copy (`FNAMECMP_BACKUP` in
    # stock rsync's protocol): the destination's old bytes live in the backup
    # file for the whole transfer, so no block is overwritten before it is read.
    BASIS_BACKUP = 0x82_u8

    # `-X`: this item's attribute set differs from the sink's, so the request
    # carries one more message naming the values the list could only describe
    # by digest, and the answer carries them back. The bit is the sender's own
    # constant, so the two ends cannot drift apart.
    ITEM_REPORT_XATTR = Sender::ITEM_REPORT_XATTR

    # The rules that shape what the peer offers us. They go out before the
    # file list, so the sending peer never even lists what we protect.
    getter rules : Rules

    # The names a `--files-from` list asked for, which a pull hands to the
    # remote sender before the file list arrives.
    getter names : Array(FilesFrom::Name)?

    # The source arguments the pull asked for, or nil when the peer's names are
    # trusted (see #initialize).
    getter sources : Array(String)?

    # What this role moved, for a caller that wants to report on it.
    getter stats : TransferStats

    # Where `--progress` lines go, or nil for no progress reporting.
    property progress : Progress?

    # Where `-i` lines go, or nil to itemize nothing.
    property itemize_io : IO?

    # Where a `--list-only` listing goes, or nil to print nothing. A listing is
    # the whole point of the option, but this shard has no terminal: the caller
    # hands over the stream it wants the lines on, exactly as it does for `-i`
    # and for progress.
    property listing_io : IO?

    # How many extended-attribute values the peer's answers actually carried.
    # A delta over a file whose long attributes did not change resolves them
    # against the copy the sink already holds, so it pays nothing here; a spec
    # reads this to tell that apart from a transfer that had to be given them.
    getter xattr_values_received : Int32

    # How many entries this side could not do anything with: openrsync counts
    # a failed `pre_xxx()` in `sess->total_errors` and warns about the ones it
    # skips on purpose, and this is where both land. The transfer carries on
    # past every one of them.
    def errors : Int64
      # A sender that could not open a file says so twice, `MSG_NO_SEND` and then
      # `MSG_IO_ERROR`, which is one error. The message only adds one when no
      # skipped file was counted beside it, and it may come before or after the
      # no-send is settled, so the sum is made here and not as they arrive. A
      # skipped file the sender reported as vanished and nothing worse is not an
      # error (exit 24, see #vanished?).
      absorb_wire_io_error
      skipped = vanished_only? ? 0_i64 : @not_sent + @unanswered
      @errors + skipped + (@message_io_error && @not_sent.zero? ? 1_i64 : 0_i64)
    end

    # How many names `--max-delete` kept this side from removing. Stock rsync
    # reports it as "Deletions stopped due to --max-delete limit (N skipped)"
    # and ends with exit 25 when nothing worse went wrong; a caller reads
    # #delete_limit_reached? the way it reads #errors.
    getter deletions_skipped : Int64 = 0_i64

    # Where a line about an entry this side could not write goes, or nil to
    # say nothing. The count in #errors is kept either way; this is only the
    # words, which stock rsync prints on its error stream. A server role hands
    # over its own diagnostics stream.
    property diagnostics : IO?

    # Where a client role writes the lines stock prints as info, such as
    # "skipping non-regular file": stock's stdout. Nil (the default) writes them
    # nowhere, as the itemized output is not the place for them.
    property info_output : IO?

    # The first lines #report_problem produced, and the notices about alternate
    # basis directories this run left out, so a caller that has no stream for
    # them can still show what went wrong. Capped (MAX_PROBLEMS) for the first
    # kind: a peer that lists a million names this side cannot write must not
    # grow it.
    getter problems : Array(String)

    # Whether the sending peer reported vanished files (`IOERR_VANISHED` in
    # the word that closed its list): a name the walk found gone below a
    # missing parent, which stock rsync settles on exit 24 when nothing else
    # failed and on 23 beside a general error.
    def vanished? : Bool
      absorb_wire_io_error
      @vanished
    end

    # How many file-list chunks this transfer read. One for a list that
    # arrived in one piece, and one per directory of a chunked pull, which is
    # what tells a spec that incremental recursion really happened.
    getter chunks_received : Int32 = 0

    # The sink as `realpath` resolves it, filled on first use. The prefix test
    # that keeps a write inside the sink runs per entry and per component, so
    # resolving the root every time paid a syscall for each one.
    @sink_root : String?

    # Whether a phase's answer loop already read the marker that closes it.
    # A sender that skipped every file it still had to send ends the phase
    # where an answer would have been, so the marker arrives inside the loop
    # and the step that expects it afterwards must not wait for a second one.
    @marker_seen : Bool

    # The indexes a replay already took data answers for ahead of its own
    # requests (#consume_answer, #collect_answers); each is good for one.
    @replayed : Set(Int32)

    # The links a replayed recording reported: a regular file it answered with a
    # report naming its leader (stock's `hf NAME => LEADER` line), by the name.
    @recorded_links : Hash(String, String)

    # The chunks whose directories a replayed recording's ahead answers have
    # already prepared. A stock recording can place a later chunk's file
    # answers before that chunk is walked, and the file needs its parent
    # directories made before it can land.
    @prepared_chunks : Int32

    # Whether this side is the server half of the connection, which is what
    # rsync's `am_server` decides for a receiver: only a client sends its
    # filter list, so a server writes none and reads the peer's instead, and
    # only when that peer sent one.
    getter? server : Bool

    # The destination exactly as the peer's command line named it, or nil
    # when the caller resolved the sink itself. A server receiver resolves it
    # from the file list, the way rsync's `get_local_name()` does, because
    # whether the argument is a directory or a name the one received file
    # takes depends on how many entries the list turned out to hold.
    getter dest : String?

    # The list this transfer walks: one list read before any data moved, or the
    # one growing index space a chunked transfer accumulates.
    @list : FileList?

    # The list the peer described, or nil before it starts arriving. A caller
    # that wants to report on what was sent - the digests `-c` carried, the
    # entries this side skipped - reads it here rather than re-reading the
    # wire, which is no longer in a state to be read twice.
    def file_list : FileList?
      @list
    end

    # The chunk reader of an incremental-recursion pull, or nil when the whole
    # list arrived at once.
    @chunks : FileChunks?

    # The chunks read ahead of the first answer under `-H` (see #read_ahead):
    # how many chunks that burst holds, and its hard-link groups, elected once
    # over every entry of the burst. Both are nil when nothing was read ahead
    # (no `-H`, or a replay), and the groups also in a run that removes source
    # files, in which case each chunk is elected on its own.
    @burst_chunks : Int32? = nil
    @burst_links : HardLinks? = nil

    # Whether the whole list was read in the first burst, so that its end came
    # before the first answer (see #chunk_blocked?).
    @burst_complete = false

    # The I/O error bits a directory after the first burst was judged with, by
    # its chunk's position: a chunk is judged when the walk reaches it, and the
    # bits are kept from then on (see #chunk_blocked?).
    @judged_bits = {} of Int32 => Int32

    # The chunk position from which an I/O error the wire brought during the
    # read-ahead applies (nil when none did, 0 when one came before it). A chunk
    # before it is not held back by that error, as stock's removals are not.
    @wire_io_from : Int32? = nil

    # The copies this transfer keeps, or nil when the caller asked for none.
    # Built once the destination has settled (see #build_backup), because a
    # relative `--backup-dir` hangs off whichever sink that turned out to be.
    @backup : Backup?

    # The alternate basis directories (`--compare-dest`, `--copy-dest`,
    # `--link-dest`), or nil when the caller named none. Built with the backup
    # scheme and for the same reason: a relative directory is resolved against
    # the destination, which a server receiver only learns once the list is in.
    @basis : BasisDirs?

    # The fuzzy basis scan (`--fuzzy`, `-y`), or nil when the caller asked for
    # none. Built with the basis directories and for the same reason: a repeated
    # option searches those directories too, so they have to be resolved first.
    @fuzzy : FuzzyBasis?

    # `--temp-dir`, as it will be used, or nil to build each file beside its
    # target. Validated once here rather than per file: the value decides where
    # every received file is built, so a value this side cannot use is a
    # refusal before the first byte rather than a failure partway through.
    @temp_dir : String?

    # `--partial-dir`, as it will be used, or nil when a partial copy belongs at
    # the destination's own name. The same argument applies, and the directory
    # itself is made when it is first needed rather than here, because an
    # absolute one belongs to the caller and a relative one to a directory the
    # transfer may never reach.
    @partial_dir : String?

    # The peer's log file (`--log-file`), or nil when the caller named none.
    # Only a receiving side writes one: a sending side has no state of the sink
    # to describe, which is why rsync's own sending server logs nothing.
    @log : LogFile?

    # The names an in-place transfer has already copied aside for `--backup`.
    # The copy is taken before the first byte of an in-place write, so unlike
    # the rename path it cannot be taken again by the redo of a file that failed
    # its digest: the second copy would hold the bytes the first attempt wrote
    # over the copy the caller asked to keep.
    @in_place_backups : Set(String)

    # The framing this side's writes had before a forwarded name list turned it
    # off, so the window can close the way it opened.
    @forwarded_framed : Bool

    # The batch recording this run writes, or nil.
    @batch : Batch::Writer?

    # The decoder one transfer's token streams are read through, built on first
    # use and released when the run ends.
    @token_reader : TokenReader?

    # The holding directory `--delay-updates` stages files in when the caller
    # named no `--partial-dir` of its own: rsync's `tmp_partialdir`.
    DELAY_DIR = ".~tmp~"

    # The files that landed in the holding directory and still owe a rename into
    # place: the entry, the name it belongs at, the copy waiting for it, and the
    # wire index the file was asked for under. Emptied by #apply_delayed_updates.
    @delayed : Array(Tuple(FileEntry, String, String, Int32))

    # The indexes of those files, whose `--remove-source-files` report waits for
    # the rename: the sender deletes its copy when it reads the report, and a
    # file still in the holding directory is not yet the sink's copy.
    @delayed_indexes : Set(Int32)

    # The names reported to a `--remove-source-files` sender as landed, which is
    # what a hard link to one of them rests on (#report_linked).
    @reported_names : Set(String)

    # The index #receive_file is working on, for the staging below it to record.
    @receiving_index : Int32

    # Where the file being received landed, when that is not the destination
    # itself: the holding directory's copy under `--delay-updates`. Nil is the
    # ordinary case, and it is what tells #receive_file where the metadata goes.
    @staged_path : String?

    # The entries this side has asked for a second time, because the bytes that
    # came back did not match their digest. An append asks for such a file as a
    # whole copy rather than as a growth of the destination (rsync flips its own
    # mode, `append_mode = -append_mode`), and that is a property of the *entry*
    # rather than of a round: a chunked transfer asks for a redo inside the round
    # of the chunk the entry belongs to, before the marker that retires it, so
    # there is no round boundary to hang the question on.
    @redone : Set(Int32)

    # The per-file success reports held back while a round's requests are being
    # written from a fiber, so that no wire message is ever half of one fiber's
    # and half of another's. Nil outside such an exchange, when a report goes
    # out as soon as it is made.
    @held_reports : Array(Int32)?

    # The requests written without a transfer (a name that only has something to
    # say) minus the answers read that were a report alone. Each of those
    # requests is echoed back once by the peer, in the order it was written and
    # behind the data answers that came before it, so a round that ends when its
    # last data answer arrived can leave echoes of the requests written after
    # that file still on the wire, for the next read to find (the redo of a file
    # whose digest failed is the case). Below zero means a peer that reported
    # more than it was asked about. The writer and the reader are two fibers.
    @echoes_owed : Atomic(Int64) = Atomic(Int64).new(0_i64)

    SLASH_BYTE = '/'.ord.to_u8
    DOT_BYTE   = '.'.ord.to_u8

    # The mode of the directories that hold a partial file or a delayed update:
    # stock makes them 0700 whatever the umask, since what they hold is not yet
    # the file anyone asked for.
    HOLDING_DIR_MODE = 0o700

    # How many lines about failed entries are kept in #problems. Every line is
    # still described (written to #diagnostics, or sent to the peer), as stock
    # rsync does, so a run with more failures than this describes all of them
    # and keeps only the first MAX_PROBLEMS: a hostile peer chooses how many
    # entries there are, so what is kept is bounded.
    MAX_PROBLEMS = 1000

    # How many refused owners are held for their lines (#flush_owner_lines)
    # before they are said. A run that reaches it says what it holds, in order,
    # and carries on, so the lines of a huge run are kept bounded.
    MAX_OWNER_LINES = 1000

    # The longest name or system message a line carries. A name is at most a
    # path long; a line is not made longer by a peer that picks long ones.
    MAX_PROBLEM_TEXT = 1024

    # What became of one received file. A file that failed its digest is asked
    # for again, which is not the case for one this side could not write: that
    # is counted and left, and asking again would fail the same way.
    private enum Landing
      Landed
      Redo
      Failed

      # The answer carried no bytes, which is what a receiving server of a
      # `--only-write-batch` run is sent: nothing is read or written for it.
      Untouched
    end

    # A refused owner's line, kept until the run's lines are said (see
    # #flush_owner_lines). `role` is 0 for the generator and 1 for the receiver,
    # and `key` orders the line within its role (#owner_line_key).
    private record OwnerLine, role : Int32, key : Array(String), line : String

    # What an alternate basis directory did with one regular file: settled it
    # (removed, copied or linked it as the family asked), did not settle it
    # (no agreeing copy, or a copy/link that could not be made and falls back
    # to the ordinary transfer), or failed to settle it (a removal the sink
    # refused, which is an error and is never confirmed as landed; issue 86).
    private enum BasisSettlement
      NotSettled
      Settled
      Failed

      def settled? : Bool
        self == Settled
      end

      def failed? : Bool
        self == Failed
      end
    end

    # The directories this side could not make, by name. Everything below one
    # is skipped (stock rsync says "Skipping any contents from this failed
    # directory" and goes on), and so is the metadata of the directory itself.
    @failed_dirs : Set(String)
    # Directories the list describes where `--ignore-existing` keeps something
    # that is not one: each name below them fails, as it does in stock.
    @held_dirs : Set(String)

    # What `--existing` / `--ignore-existing` made of each name, asked once, before
    # the run writes anything under it (#wanted?).
    @wanted : Hash(String, Bool)
    # The names whose sink entry could not be looked at (a loop through a link
    # above it, a parent that cannot be searched, a name too long). The failure
    # is counted once, by #unreachable!, and every later step skips the name
    # (#undescribed?), as stock's generator returns after its failed stat.
    @unreachable : Set(String)
    # Whether a pass that looks at names before the directories above them are
    # made is running (#quietly): a lookup that fails there is raised to that
    # pass, which skips the name, and is counted by the pass that makes it.
    @quiet : Bool
    # Hard-link followers this run does not link to their leader: one the
    # options leave alone, or one whose leader is not coming and which is asked
    # for on its own.
    @unlinked_followers : Set(String)
    # The leaders of hard-link groups left unmade whole (issue 192).
    @spoiled_groups : Set(String)
    # The members of each hard-link group by name, for the list `@group_index_for` names.
    @group_index : Hash(String, Array(FileEntry)) = {} of String => Array(FileEntry)
    @group_index_for : HardLinks? = nil

    # Whether an option leaves a regular file as the sink holds it, by name, as
    # it was before the run touched anything (see #left_alone?).
    @left_alone : Hash(String, Bool)
    @held_at_start : Hash(String, Bool)
    # What a dry run has already counted as removed, so no scan counts it twice.
    @dry_named : Set(String)
    # The names a delete scan could not read or look at (Delete::READ_FAILED and
    # LOOK_FAILED), and whether the skip message for them is out yet.
    @scan_failures : Array(String)
    # The replaced directories, and the names in them, a make-way could not read
    # (#way_trouble): stock's I/O error of the generator, which stops the
    # removals of every directory it reaches later (issue 260).
    @way_failures : Array(String)
    @skip_announced : Bool
    # Whether the `--max-delete` line is out yet (#announce_delete_limit).
    @limit_announced : Bool
    # The names `--max-delete` has kept so far this run, each counted once
    # (Delete.apply `counted:`).
    @counted_skips : Set(String)
    # The removals a `--delete-delay` push decided chunk by chunk and holds
    # until the transfer's data is in, each with the I/O-error answer it was
    # decided under (#delete_chunk_directory, #apply_held_deletions).
    @held_deletions : Array({Array(Delete::Candidate), Bool})

    # What a receiving server sends its sender about each name for `-i`: the
    # change flags and, for a hard link, the leader's name (#wire_item_for).
    @wire_items : Hash(String, {UInt16, String?})

    # The names whose way a removal refused in this run (#make_way! and
    # #make_special): a name a pending report line waits on (issue 247).
    @refused_ways : Set(String)

    # The followers of a regular leader whose item waits for the leader's request
    # (#settle_late).
    @late_names : Set(String)

    # The leader elected for each hard-link group, by the name the list gave its
    # leader (see #elect_leaders).
    @group_leaders : Hash(String, String)

    # The regular files whose transfer failed here, by name, which is what a
    # hard-link follower looks at before it links itself to a leader that was
    # never put in place.
    @failed_files : Set(String)

    # The one backup failure that has been raised, so a rescue meant for "this
    # entry could not be written" can tell it from a failure that is the run's
    # (#keep_backup).
    @backup_failure : Exception?

    # The directories this side made usable for the length of the transfer,
    # with the mode each one had: a directory it owns that lacks owner write or
    # search permission (a Go module cache is the usual one) cannot have
    # anything made or removed inside it, which rsync gets round by giving the
    # owner `rwx` for as long as the directory's contents are being written and
    # putting the mode back afterwards (#open_directory, #close_directory).
    @opened_dirs : Hash(String, UInt32)

    # The names this run wrote itself: a hard-link follower it produced needs
    # no backup of its own bytes when it is linked to its leader (issue 154).
    @landed_files : Set(String)

    # The directories of the list by name, kept only for a run that makes
    # backups: the directories a backup directory makes are dressed from them.
    @backup_dirs : Hash(String, FileEntry)

    # The one remembered join of the sink and a name, kept whole in one object
    # (see #path_for_name).
    @path_memo : PathMemo?

    @guard_buffer : Bytes?

    # What the peer may put in its list (see #initialize), built once the
    # rules are final.
    @requested : RequestedNames?

    # *sources* is what a pull asked the peer for: the source arguments exactly
    # as the caller handed them to `ServerArgs.build` (the path part only, with
    # no `host:`). Every name the peer's list holds is held against them and
    # against this side's own filter rules (`RequestedNames`), because a
    # hostile server could otherwise add files to a pull — `wanted.txt` also
    # bringing `.bashrc` — the way CVE-2022-29154 did to rsync. A name that
    # nothing asked for, or that the rules would have kept from the list, stops
    # the transfer with a `ProtocolError` before anything is created.
    #
    # There is no default, so a caller that forgets the argument does not
    # compile instead of being left open. Nil means "trust the sender's names"
    # and turns both checks off: it is for the server role (the client's push is
    # limited by the client's own destination), for a batch replay (no live
    # peer, and no arguments), and for a caller that opts out knowingly.
    def initialize(@session : Session, @options : Options, @sink : String,
                   @rules : Rules = Rules.new, @names : Array(FilesFrom::Name)? = nil,
                   *, @sources : Array(String)?, @server : Bool = false,
                   @dest : String? = nil)
      # A recording that is not allowed to touch the destination reads the
      # bytes and throws them away, which is this port's transfer-only dry run:
      # the peer was not told `-n`, so its data has to be consumed for the
      # stream to stay in step, and nothing on disk changes. A receiving server
      # of a push is the exception: its peer keeps the bytes back (see
      # #answers_without_bytes?), so it reads none, and this run is the same
      # dry run with that one difference.
      if @options.only_write_batch && @options.dry_run.disabled?
        @options = @options.copy_with(dry_run: DryRun::TransferOnly)
      end
      @stats = TransferStats.new
      @progress = nil
      @itemize_io = nil
      @listing_io = nil
      # The receiving process's default permissions, which is what a name the
      # sink did not hold is given when `-p` is off (`Permissions.dest_mode`).
      @default_perms = Permissions.default_perms
      @errors = 0_i64
      @problems = [] of String
      @diagnostics = nil
      @failed_dirs = Set(String).new
      @held_dirs = Set(String).new
      @owner_refusals = Set(String).new
      @owner_lines = [] of OwnerLine
      @owner_settled = {} of String => Bool
      @made_dirs = Set(String).new
      @wanted = {} of String => Bool
      @unreachable = Set(String).new
      @quiet = false
      @unlinked_followers = Set(String).new
      @spoiled_groups = Set(String).new
      @left_alone = {} of String => Bool
      @held_at_start = {} of String => Bool
      @group_leaders = {} of String => String
      @wire_items = {} of String => {UInt16, String?}
      @refused_ways = Set(String).new
      @early_ways = {} of String => Bool
      @early_followers = {} of String => Bool
      @late_names = Set(String).new
      @failed_files = Set(String).new
      @backup_failure = nil
      @opened_dirs = {} of String => UInt32
      # Whether this run made the transfer root itself (#resolve_destination).
      @root_created = false
      @landed_files = Set(String).new
      @backup_dirs = {} of String => FileEntry
      @vanished = false
      @peer_io_error = 0
      @not_sent = 0_i64
      @unanswered = 0_i64
      @message_io_error = false
      @deleted_total = 0_i64
      @dry_named = Set(String).new
      @scan_tops = [] of String
      @scan_failures = [] of String
      @way_failures = [] of String
      @skip_announced = false
      @limit_announced = false
      @counted_skips = Set(String).new
      @held_deletions = [] of {Array(Delete::Candidate), Bool}
      @wire_io_seen = 0
      @marker_seen = false
      @replayed = Set(Int32).new
      @recorded_links = {} of String => String
      @prepared_chunks = 0
      @xattr_values_received = 0
      @in_place_backups = Set(String).new
      @forwarded_framed = true
      @redone = Set(Int32).new
      @held_reports = nil
      @guard_buffer = nil
      @requested = nil
      @delayed = [] of Tuple(FileEntry, String, String, Int32)
      @delayed_indexes = Set(Int32).new
      @reported_names = Set(String).new
      @receiving_index = -1
      @staged_path = nil
      @batch = nil
      @token_reader = nil
      # The entries whose request carried `ITEM_REPORT_XATTR`, so an answer's
      # own flag can be checked against a report this side really sent, and the
      # ones that asked for attributes alone, whose set is applied once the
      # round's answers are in.
      @xattr_reported = Set(Int32).new
      @xattr_deferred = Set(Int32).new
      @xattr_answered = Set(Int32).new
      # The positions of an abbreviated value already asked for in each shared
      # cached set, so a second entry with the same set does not request it
      # again: stock rsync's sender keeps one copy per set and has released the
      # value after the first request (issue 152). Keyed by the set's object id
      # because the file list shares one Array for every entry that names it.
      @xattr_requested = Hash(UInt64, Set(Int32)).new
      # The basis type a request names for an entry, when it is not the
      # destination itself (only the in-place backup copy today).
      @request_basis = Hash(Int32, UInt8).new
      # The bookkeeping the two fibers of a round's exchange share: the reported
      # and deferred sets and the held success reports. The first are written by
      # the fiber that writes the requests and read by the one that reads their
      # answers, and the reports are appended by both, so each is touched under
      # this lock the way a round's request set is touched under its own.
      @share_lock = Mutex.new
      # Both are settled once the destination has, because a repeated
      # `--fuzzy` searches the alternate basis directories and a relative one
      # of those hangs off the sink.
      @basis = nil
      @fuzzy = nil
      # The list this transfer walks, and - for a transfer that arrives in
      # chunks - the reader that accumulates it. Which one a run uses is what
      # the handshake settled on, so both are set once the transfer starts.
      @list = nil
      @chunks = nil
      @burst_chunks = nil
      @burst_links = nil
      @burst_complete = false
      @judged_bits = {} of Int32 => Int32
      @wire_io_from = nil
      # Every path this side builds joins the sink to a received name, and the
      # prefix tests that keep a write inside it spell that prefix with one
      # slash, so a sink handed over with a trailing one is folded once here.
      @sink = fold_sink(sink)
      # The destination as it was named, trailing slash and all, which is what
      # `#resolve_destination` settles from: a server's is the path its peer
      # sent, and a client's the sink its caller resolved.
      @dest ||= sink
      @temp_dir = Receiver.work_dir("--temp-dir", @options.temp_dir)
      # `--delay-updates` stages files in `--partial-dir` when the caller named
      # one, and in a `.~tmp~` of each destination's own directory otherwise.
      @partial_dir = Receiver.work_dir("--partial-dir",
        @options.delay_updates ? @options.delay_holding_dir : @options.partial_dir)
      @log = build_log
      # An absolute `--temp-dir` is checked here, as it always was. A relative
      # one is checked once the sink is settled (`#resolve_destination`'s
      # callers), since it is below that.
      check_temp_dir! if @temp_dir.try(&.starts_with?('/'))
    end

    # A client prints the peer's info lines as they arrive, in stream order. With
    # no output to print them on they stay in `Wire#peer_messages`.
    private def print_peer_info_as_it_arrives : Nil
      return if @server || !(@info_output || @itemize_io)

      @session.wire.message_sink = ->(frame : Mplex::Frame) { report_peer_info(frame) }
    end

    # One info message from the peer a client receives (stock's `MSG_INFO`, such
    # as a remote sender's `skipping directory`), printed on the caller's output
    # where it arrives. `-q` leaves no output to take it.
    private def report_peer_info(frame : Mplex::Frame) : Nil
      return if @listing_io

      sink = @info_output || @itemize_io
      String.new(frame.payload).each_line(chomp: true) do |line|
        sink.try(&.puts(LogFile.escaped(line)))
      end
    end

    # The line a client receiver prints at `-v` as it starts a recursive list:
    # stock's `receiving incremental file list`, or `receiving file list ... done`
    # where the list is not chunked.
    private def announce_list : Nil
      return if @server || !@options.recursive || @options.verbose < 1

      @info_output.try(&.puts(@session.inc_recurse? ? "receiving incremental file list" : "receiving file list ... done"))
    end

    # Writes one of the lines a client's log file opens or closes with, which a
    # server never writes.
    private def log_line(text : String) : Nil
      @log.try(&.write(text)) unless @server
    end

    # Opens the peer's log file, or nil when none was named. A dry run opens it
    # too, and writes its opening and closing lines there, but no item.
    private def build_log : LogFile?
      # The name comes from the peer's command line, and the open itself refuses
      # a symlink, so a peer cannot redirect this run's log over a name it planted
      # (`LogFile.for_run`).
      LogFile.for_run(@options.log_file, @options.log_format, dry: !@options.dry_run.disabled?)
    end

    # The directory temporary files are built in, as this side uses it: an
    # absolute `--temp-dir` as it stands, and a relative one below the sink,
    # as stock's is (`--temp-dir=t` is the destination's `t`). Nil when none
    # was named. The sink is settled by the time a file is written.
    private def temp_dir_path : String?
      dir = @temp_dir
      return unless dir

      dir.starts_with?('/') ? dir : File.join(@sink, dir)
    end

    # The first component of a relative `--temp-dir` below the sink that is not
    # a real directory (a link the peer sent or left there), or nil.
    private def broken_temp_parent : String?
      dir = @temp_dir
      return if dir.nil? || dir.starts_with?('/')

      Receiver.broken_below(@sink, dir)
    end

    # Refuses a `--temp-dir` this side cannot build a file in. It is not made
    # here, unlike a partial directory: the caller named a scratch space, and
    # one that is not there is a wrong arrangement rather than something to
    # invent. Checked once the sink is settled, as stock does it (after the
    # list, after the destination is made, before any transfer, and with
    # `-n` or `--inplace` too). rsync 3.5.0 refuses the same value with its own
    # "the temp-dir does not exist" and exit 1, so a caller already knows this
    # refusal.
    private def check_temp_dir! : Nil
      dir = temp_dir_path
      return unless dir
      return if broken_temp_parent.nil? && File.directory?(dir)

      raise Error.new("--temp-dir: #{dir} is not a directory this side can build a file in")
    end

    # Refuses a relative `--temp-dir` whose components below the sink have
    # become links since the check: a name the peer sent can replace the
    # directory in the same run, and a file built through it would be written
    # outside the destination (issue 251; the same rule as the holding
    # directories of issue 83). Run before every temporary file is created.
    private def guard_temp_dir!(entry : FileEntry) : Nil
      component = broken_temp_parent
      return unless component

      raise ProtocolError.new(
        "#{entry.name}: #{component} is not a directory inside the sink")
    end

    # Holds every name of a list that arrived in one piece against what was
    # asked for, before anything is made of it. A chunked list is held to the
    # same as each chunk is read (`FileChunks#requested`).
    private def check_requested!(list : FileList) : Nil
      requested = @requested
      return unless requested && requested.enabled?

      list.entries.each { |entry| requested.check!(entry) }
    end

    # Asks this role's run to end now (`Session#stop`): safe from any fiber or
    # thread, before `run`, during it and after it. `run` raises `Stopped`.
    def stop : Nil
      @session.stop
    end

    # Reads the file list and writes everything the sender offers.
    def run : Nil
      settle_stats
      @session.wire.bwlimit = @options.bwlimit
      # `--max-alloc` bounds every allocation this process makes from a
      # length the peer named, so it is set before the first message is read.
      @session.wire.max_alloc = @options.max_alloc
      # A server receiver never writes its own list: the client sender sent its
      # own when this side asked for one, and reads nothing back. It reads that
      # list before `-C` is added, because stock's server judges the rules the
      # client sent ahead of the built-in names (`+ core` before `-C`, #193).
      @rules.read(@session.wire, @session.protocol) if @server && peer_sends_rules?

      # `-C` is an expansion of the rule list, so it happens before the list is
      # written to the peer or used against the sink. A client receiver sends
      # its own list, so the rules travel and the peer ends up with the same
      # ones — which the `C` letter on its command line asks it for anyway.
      @rules.add_cvs_exclude(@session.protocol, true, protects_deletions: !@server) if @options.cvs_exclude
      # The rules are final from here, which is what the question about the
      # names they would have excluded is built from.
      @requested = RequestedNames.new(@sources, @options, @rules, @names)

      unless @server
        # The receiver always sends its filter rules first; an empty list is a
        # single zero, and stock rsync desyncs without it.
        @rules.write(@session.wire, Side::Receiver, @session.protocol,
          @options.del_excl)
      end

      # `--write-batch` records what the sending peer writes, from here on: the
      # filter list is behind us, so the recording begins with the file list a
      # replay reads first, which is the same point rsync's own receiver starts
      # at (see #start_recording for the server, which keeps none).
      start_recording

      # The peer frames everything it writes from here on, so a fiber can drain
      # it while this side is busy with a file. Started here rather than at the
      # handshake because a sender that is reading a forwarded name list needs
      # that read to itself (`Sender#run`); a receiver only ever writes one.
      @session.wire.start_reader
      print_peer_info_as_it_arrives

      # A pull with --files-from sends the names while the list comes back,
      # so neither side can fill its pipe and block the other. A *server*
      # receiver forwards the same way when the client's list is the remote
      # one: the file is on this host, and the client's sender is the side that
      # builds the list from them (`do_server_recv`'s
      # `start_filesfrom_forwarding()`).
      forwarding = forward_names

      # A receiving server sends a `--list-only` listing back to its client as
      # info messages, one per line, which is what stock rsync does (issue
      # 164): a push's client prints the lines the receiving side returns.
      if @options.list_only && @server && @listing_io.nil? && @session.wire.multiplex_writes?
        @listing_io = InfoLines.new(@session.wire)
      end

      announce_list
      log_line("receiving file list")
      if @options.list_only
        run_listing(forwarding)
      elsif @session.inc_recurse?
        run_chunked(forwarding)
      else
        run_single(forwarding)
      end
      announce_delete_limit
      close_batch
      log_line(@stats.log_closing)
    ensure
      # One reader serves the whole transfer (a compressed stream's
      # decompressor is reset between files), so it is released here rather
      # than per file.
      @token_reader.try(&.close)
      @session.wire.message_sink = nil
      # A run that ends badly still says the refusals it made (close_transfer
      # says them on a good end); a peer that is gone cannot be told.
      begin
        flush_owner_lines
      rescue IO::Error
      end
      # Every line was flushed as it was written, so this is the descriptor
      # rather than the log: a run that ends badly still leaves a whole file.
      @log.try(&.close)
    end

    # `--list-only`: read the list, print it, and create nothing.
    #
    # The wire it speaks is the one a transfer that asks for no file speaks,
    # because that is what this is: the peer's sender sees the rounds a full dry
    # run asks for and sends no data. Measured against stock rsync 3.5.0, a
    # client pull prints the entries and leaves the destination exactly as it
    # was, exit 0.
    #
    # A list that arrives in one piece is sorted the way the receiving side
    # sorts it before printing, because a pushing client may send it in walk
    # order (`list.sort_by_name!`). A list that arrives in chunks is the other
    # half: #run_listed_chunks.
    private def run_listing(forwarding : Channel(Exception?)?) : Nil
      return run_listed_chunks(forwarding) if @session.inc_recurse?

      before = @session.wire.total_read
      list = FileList.read(@session.wire, flist_options)
      check_requested!(list)
      @list = list
      @chunks_received = 1
      @stats.file_list_size = @session.wire.total_read - before
      @stats.count_list(list.entries)
      # The receiving side sorts a list into the order its wire indices refer
      # to (rsync's `flist_sort_and_clean`), and its listing prints that order.
      # A pushing client may send its one-piece list in walk order, as stock
      # rsync 3.5.0 does at protocol 27, so the listing must sort it here too
      # (issue 164).
      list.sort_by_name!(@session.protocol, duplicate_notice)
      wait_for(forwarding)
      errors = @session.protocol >= 30 ? list.io_error : @session.wire.read_int
      record_io_error(errors)

      return finish_empty_list if leaves_empty_list?(list.entries.size)
      check_listing_backup!
      prune_empty_dirs(list) if @options.prune_empty

      if io = @listing_io
        Listing.write(io, list, @options.preserve_links)
      end

      # Nothing is created, so the sink is never resolved and no name is ever
      # looked up through it; the phases close the way an empty transfer's do.
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
      expect_marker("the first phase")
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
      expect_marker("the second phase")
      close_transfer
      @stats.count_wire(@session.wire)
    end

    # The chunk reader of this transfer, which says each repeat its list sort
    # removes (#report_duplicate).
    private def new_chunks : FileChunks
      chunks = FileChunks.new(flist_options(inline_ids: true))
      chunks.requested = @requested
      chunks.on_duplicate = duplicate_notice
      chunks
    end

    # What a list sort tells its repeats to: nothing below `-vv`, so the sorted
    # list is not looked through for them.
    private def duplicate_notice : Proc(String, Int32, Nil)?
      return unless @options.verbose > 1

      ->(name : String, index : Int32) { report_duplicate(name, index) }
    end

    # Stock's line for a repeat its list sort removes, at `-vv`: the name as
    # the list gives it, and the repeat's position in stock's list (the transfer
    # root counts when the wire does not name it, see FileChunks#sort_chunk).
    # Measured with rsync 3.5.0 as a push (the receiving server says it) and as a
    # pull (the receiving client says it).
    private def report_duplicate(name : String, index : Int32) : Nil
      report_info("removing duplicate name #{problem_text(name)} from file list (#{index})")
    end

    # The listing of a walk that arrives in chunks: incremental recursion.
    #
    # Stock rsync chunks a listing in both directions — measured at protocols 30
    # and 31 on a tree of 1,247 entries in 42 directories, it arrives as 43
    # chunks — and it costs the rounds a chunked *transfer* of the same tree
    # costs: one `NDX_DONE` per chunk, the last of which doubles as the first
    # phase's, and then the second phase's marker, the delay-updates round from
    # 29 and the deletion round from 31. Measured through a tap between two
    # stock processes, the client writes `chunks + 3` markers at protocol 30 and
    # `chunks + 4` at 31 (46 and 47 for that tree), and it writes no marker of
    # its own for the listing itself — one more than the peer's phase count is
    # enough to make the peer retire a phase early.
    #
    # A listing asks for no file, so a round is the marker and nothing else: the
    # client's whole write stream is its checksum negotiation, one empty rule
    # list and those markers. The chunks arrive in batches — the sending walk
    # writes a directory's chunk while the receiver is still printing the one
    # before it, up to its 1,000-entry lookahead — so one round can bring
    # several of them, which is why the walk is counted in retirements and not
    # in rounds.
    #
    # The closing I/O error count is the one each chunk's end-of-list marker
    # carries, added up across the walk (`FileChunks#record_io_error`); there is
    # no separate word after the last chunk, and #read_control_index refuses a
    # non-zero count the moment a chunk brings one.
    private def run_listed_chunks(forwarding : Channel(Exception?)?) : Nil
      before = @session.wire.total_read
      chunks = new_chunks
      @chunks = chunks
      @list = chunks.list
      chunks.read_chunk(@session.wire)
      # rsync reads one more message when the first chunk holds a single entry:
      # a walk that began at one file, or at one directory with no contents of
      # its own, would otherwise leave the receiving side with nothing to print
      # and no way to learn that the walk is over.
      chunks.read_extra(@session.wire) if chunks.entries.size < 2
      wait_for(forwarding)
      refuse_io_errors(chunks)

      # The same empty-list branch the transfer takes: nothing arrived and the
      # walk said it was over, so the peer serves no round and a marker written
      # here would land in a closed stream.
      if leaves_empty_list?(chunks)
        @chunks_received = chunks.chunks.size
        @stats.file_list_size = @session.wire.total_read - before
        @stats.count_list(chunks.entries)
        return finish_empty_list
      end
      check_listing_backup!

      # One round retires one chunk, and the peer counts its phases on exactly
      # those retirements: while it still holds a chunk it answers the marker
      # without moving on, and the round that retires its last one *is* the
      # first phase's. A chunk that arrives while this side is still printing
      # the one before it joins the queue rather than waiting for a round of its
      # own (#close_listed_round reads whatever the round brings).
      index = 0
      while index < chunks.chunks.size
        index += 1
        close_listed_round
      end

      @chunks_received = chunks.chunks.size
      @stats.file_list_size = @session.wire.total_read - before
      @stats.count_list(chunks.entries)
      prune_empty_dirs(chunks.list) if @options.prune_empty

      if io = @listing_io
        write_listed_tree(chunks, io)
      end

      # Every chunk is in, so the first phase is over and the rounds left are
      # the ones a chunked transfer closes with. Nothing is created, so the sink
      # is never resolved and no name is ever looked up through it.
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
      expect_marker("the second phase")
      close_transfer
      @stats.count_wire(@session.wire)
    end

    # Ends one chunk's round of a listing. The marker is the whole of it: a
    # listing asks for no file and for no entry's attributes, so nothing may
    # come back in answer, and an index that does is a peer talking a shape this
    # run never asked for. A chunk, the end of the walk and a deletion report
    # are not answers and are consumed on the way past.
    private def close_listed_round : Nil
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
      loop do
        index = read_answer_index
        return if index == Wire::NDX_DONE

        raise ProtocolError.new(
          "peer answered file index #{index} in a listing, which asked for nothing")
      end
    end

    # Prints the walk's entries, a directory at a time.
    #
    # A directory's own entries are printed where that directory stands, and
    # everything below it comes before the next name beside it: the walk's
    # order, which is the order stock rsync's listing prints. The chunk the walk
    # wrote for a directory is found by the directory its marker named, so the
    # chunks can be printed as a tree however they were batched on the wire —
    # measured on a tree of 40 directories, where a receiver that printed each
    # chunk where it arrived would put all 40 directories before any of their
    # contents.
    #
    # At protocols 30 and 31 this is also the order a one-piece listing prints,
    # because the list's own comparison already sorts a directory's contents
    # with it (`FileList.compare_entries` compares path pieces); a chunked
    # listing and a one-piece one of the same tree are byte for byte the same
    # (measured). At protocol 27, where the comparison is the whole name, a
    # one-piece listing sorts a root file named `zz.txt` after every directory's
    # contents instead.
    #
    # A directory with no chunk of its own — an empty one, one `-d` describes,
    # one `--relative` implies — costs a comparison and nothing else, since the
    # marker's own answer is the question and not "does this directory have
    # contents". A chunk whose directory this walk has already passed is printed
    # after the walk, in arrival order: every entry the peer wrote is one the
    # listing owes, and a walk that does not nest as a tree is not a shape to
    # lose names over.
    private def write_listed_tree(chunks : FileChunks, io : IO) : Nil
      frames = [] of Tuple(FileChunks::Chunk, Int32)
      frames << {chunks.chunks[0], 0}
      index = 1
      until frames.empty?
        chunk, cursor = frames.last
        entries = chunk_entries(chunks, chunk)
        if cursor >= entries.size
          frames.pop
          next
        end

        frames[frames.size - 1] = {chunk, cursor + 1}
        entry = entries[cursor]
        next if entry.folded? || entry.pruned?

        Listing.write(io, entry, @options.preserve_links)

        child = chunks.chunks[index]?
        next unless child && listed_child?(chunks, child, entry)

        index += 1
        frames << {child, 0}
      end

      while index < chunks.chunks.size
        write_listed_chunk(chunks, chunks.chunks[index], io)
        index += 1
      end
    end

    # Prints one chunk's entries, in the order the peer numbered that chunk.
    private def write_listed_chunk(chunks : FileChunks, chunk : FileChunks::Chunk,
                                   io : IO) : Nil
      chunk_entries(chunks, chunk).each do |entry|
        next if entry.folded? || entry.pruned?

        Listing.write(io, entry, @options.preserve_links)
      end
    end

    # Whether *chunk* carries the contents of the directory *entry* names, which
    # is the marker's directory matching the entry this side is standing on. A
    # directory nobody will write a chunk for belongs to no marker at all, so
    # this is the question and not "does this directory have contents".
    private def listed_child?(chunks : FileChunks, chunk : FileChunks::Chunk,
                              entry : FileEntry) : Bool
      parent = chunk.parent
      return false unless parent

      directory = chunks.directories[parent]?
      !directory.nil? && directory.same?(entry)
    end

    # Arms the recording a receiving client keeps, if the run has one. A
    # receiving server keeps none: its `--only-write-batch` names a file its
    # peer's recording is kept in, and this side never opens it.
    private def start_recording : Nil
      return if @server

      @batch = Batch::Writer.for(@options, @session, sender: false)
      @session.wire.batch_record = @batch.try(&.io)
    end

    # Ends the recording a `--write-batch` run keeps. A receiving recorder
    # writes no totals of its own: the sending peer's are already in the stream
    # it copied.
    private def close_batch : Nil
      batch = @batch
      return unless batch

      @session.wire.batch_record = nil
      batch.close(nil, nil)
      @batch = nil
    end

    # Whether this run stops after an empty list, which is rsync's own question
    # about the list a client receiver is handed (`client_run()`:
    # `if (flist->used > 0)`). Only a client takes this branch: a receiving
    # *server* is answered by a client sender that serves the rounds whatever
    # its list holds, which is what makes an empty-list push to stock's
    # receiving server run them.
    private def leaves_empty_list?(entries : Int32) : Bool
      !@server && entries.zero?
    end

    # The chunked shape of the same question: the walk is empty only once it has
    # also said that it is over, since an empty first chunk is a walk that still
    # owes directories.
    private def leaves_empty_list?(chunks : FileChunks) : Bool
      leaves_empty_list?(chunks.entries.size) && chunks.eof?
    end

    # Leaves the way rsync's client does on an empty list: the list is read and
    # that is all, because the peer has served its last message.
    private def finish_empty_list : Nil
      @stats.count_wire(@session.wire)
    end

    # The pull of a list that arrived in one piece, which is every transfer
    # below protocol 30 and every one whose peer did not announce
    # `CF_INC_RECURSE`.
    private def run_single(forwarding : Channel(Exception?)?) : Nil
      before = @session.wire.total_read
      list = FileList.read(@session.wire, flist_options)
      check_requested!(list)
      @list = list
      @chunks_received = 1
      @stats.file_list_size = @session.wire.total_read - before
      @stats.count_list(list.entries)
      wait_for(forwarding)
      # The count arrives in the word that closed the list from protocol 30
      # (when the safe marker was negotiated) and as a separate word after the
      # id lists below it.
      errors = @session.protocol >= 30 ? list.io_error : @session.wire.read_int
      record_io_error(errors)

      # A client receiver with nothing to receive stops here, ported from
      # rsync's `client_run()`: its transfer half runs only
      # `if (flist->used > 0)`, and a peer whose own list was empty has already
      # gone home (its `do_server_sender()` returns on the same condition, so it
      # writes nothing more and serves no round). Measured against stock rsync
      # 3.5.0 at protocols 27, 30 and 31: a pull of a `--files-from` list that
      # names nothing finishes with exit 0 and an unchanged sink, where this
      # side used to write a round into the peer's closed end (a `Broken pipe`
      # in `#close_transfer`, the peer exiting 0).
      return finish_empty_list if leaves_empty_list?(list.entries.size)

      # The peer indexes files by their sorted position, so the order has to
      # match the sender's before any request goes out.
      list.sort_by_name!(@session.protocol, duplicate_notice)
      list.assign_idents(@options.flist_options(@session.protocol,
        @session.safe_flist?, @session.varint_flist_flags?,
        @session.checksum_length))
      # A server receiver reads its destination from the peer's command line,
      # and what that argument means depends on the list that just arrived.
      # This runs before anything is created, so every path below is resolved
      # against the sink it settles on.
      resolve_destination(list)
      # The backup scheme is settled first, for the same reason and so that
      # one this side cannot run is refused before the first name is written
      # rather than at the first file that would need a copy. The removals
      # below keep copies through it, so it has to be set before they run (as
      # it is for a chunked list, which builds it before #settle_list too).
      # Stock refuses a `--backup-dir` before it checks `--temp-dir` (measured,
      # issue 262), so the scheme comes first.
      @backup = build_backup
      check_temp_dir!
      settle_rules_base
      # The entries the list does not describe as names to write: a missing
      # argument the peer asks this side to delete, and the directories
      # `--prune-empty-dirs` takes back out. Both are settled before anything is
      # created or removed, because they decide what this side creates and what
      # it takes away.
      settle_list(list)
      # The alternate basis directories are resolved here for the same reason.
      # One that is not there is reported now and left out of the search, as
      # stock rsync does, rather than found missing at the first file.
      @basis = BasisDirs.for(@options, @sink)
      report_basis_notices
      # And the fuzzy scan, which a repeated option points at those same
      # directories: one that cannot be run is refused here for the third time
      # in the same way, before anything is written.
      @fuzzy = FuzzyBasis.for(@options, @basis, @session.protocol)

      # With -H the list says which names are one file: neither copy of the
      # bytes crosses the wire, and the rest of the group is linked to the
      # first name afterwards.
      links = @options.hard_links ? elect_leaders(HardLinks.build(list)) : nil

      # The scan runs up front whatever the timing: it needs the file list and
      # nothing else, so only the deletions themselves move. openrsync walks
      # each directory as it transfers it under --delete-during, which needs
      # the uploader's state machine; here that mode deletes afterwards, which
      # reaches the same entries and so the same result.
      #
      # Which moment this run takes is `DeleteMode#settled`, the same predicate
      # the peer's command line was built from: an untimed `--delete` is a
      # before-run below protocol 30 and a during-run from 30, where the
      # reference settles it (`compat.c:683`). The scan itself does not move —
      # a candidate is a name the list does not carry, and the list is in hand
      # either way — so both moments reach the entries the tree says must go.
      #
      # --delete-excluded asks for the scan on its own. The peer reads the pair
      # as a delete transfer and removes what the rules hide, so this side has
      # to reach the same names or the two ends disagree about what the sink
      # holds, one deleting and the other keeping.
      #
      # The scan runs before anything this side makes, because a name the
      # transfer creates is not one the sender stopped offering: a link or a
      # special the list describes, an implied directory, and — under a backup
      # scheme — the copy an overwritten name leaves behind. rsync has the same
      # ordering for its before, during and delay timings, where a directory is
      # scanned before its entries are written; only its `--delete-after` runs
      # late enough to see what the transfer just made, and its own auto-added
      # protect rule covers the ordinary `--delete` case there.
      timing = delete_timing
      # Every timing but `--delete-before` opens the directories the list names
      # before the scan, because stock opens them before its during, delay and
      # after removals: a read-only one the list keeps is then readable, and
      # what it holds is scanned (issue 173). A before-run removes first, before
      # stock has opened anything (measured: a read-only one keeps its contents).
      deletions = scan_for_removals(list, timing)
      # Whether the list already carries the error bit. Only `--delete-after`
      # looks again later (a `MSG_IO_ERROR` for a file that failed to send
      # keeps it from deleting; measured at 30 and 31, while before, during and
      # delay still delete there).
      blocked_at_scan = deletions_blocked?
      apply_timed(deletions, timing, blocked_at_scan, first: true)
      # The generator starts after a before-run's removals (stock prints its
      # `deleting in .` and the names it removed first, measured at 27).
      announce_delta_transfer
      # A single list's during-run takes the root's own names before the missing
      # arguments and the make-ways, as stock's generator reaches the root first
      # (issue 258). The rest waits for the transfer, as before.
      slots = survey_before_removals(list, links, deletions, timing)
      waiting = apply_rooted_removals(deletions, timing, list, blocked_at_scan)
      # The missing arguments' removals come after the before-run, as stock's
      # generator reaches them after its before-run (issue 253). They are made
      # by #prepare_ways, in list order with the make-ways (issue 263).

      open_directories(list) if timing.deletes_first?
      create_implied_dirs(list)
      count_created(list.entries, links)
      rest = report_ready(slots || survey_items(list, links))
      prepare_directories(list)
      prepare_ways(list, links)
      check_follower_ways(links) if links
      deferred = report_settled(rest)

      failed = exchange_requests do |requests|
        request_files(list, links, requests)
        settle_late(deferred, requests)
        @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
      end
      # The round is over, so the values it fetched are in hand: a file whose
      # own data already matched and a link that reported its set take it here,
      # which is later than X1 applied them because the answer could not have
      # arrived any sooner. A directory's set still goes last, with the rest of
      # its metadata.
      apply_reported_xattrs(list)
      # A delayed update puts its files in place here: the first phase's data is
      # in, the redo has not started, and a name this run deletes below is
      # deleted from a tree that already holds what this run brought.
      apply_delayed_updates

      apply_timed(waiting, timing, blocked_at_scan, first: false)

      # The sender closes the first phase with its own marker. A file whose
      # bytes did not match its digest is asked for again in the round the
      # second phase's marker ends — the redo costs no round of its own, which is
      # what a stock receiver does too: its generator writes the failed files'
      # requests *between* the two markers (`check_for_finished_files()` runs
      # before the phase's `write_ndx()`), so a run with a redo crosses the same
      # number of markers as one without. A marker written for the redo alone
      # makes the peer retire a phase too early, and its final message then lands
      # where this side still expects a round: measured as an intermittent
      # "Broken pipe" on the goodbye, because that peer has already exited.
      expect_marker("the first phase")
      redone = !failed.empty?
      @marker_seen = true if exchange_redo(failed)
      # A file the redo brought is staged like the rest and is renamed here,
      # before anything that depends on its place: the hard links below, the
      # directories' stamps and the success reports. Without this it stayed in
      # the holding directory while the run reported success.
      apply_delayed_updates
      # The hard links are made once nothing else is going to rewrite a leader.
      link_followers(links) if links
      # The links' own stamps go first: a directory this side closes again may
      # no longer be searchable, and a link inside it could not be reached.
      late = !deletions.nil? && timing.after?
      close_directories(list) unless late
      expect_marker("the second phase")
      # `--delete-after` waits for the second marker: a sender's `MSG_IO_ERROR`
      # for a file it could not open comes after the first phase's marker and
      # before this one (measured at 30 and 31). The directories are closed
      # after it, so a read-only one is still open for the removals and each
      # directory's time is set once they are done.
      close_after_deleting(deletions, list, late, redone)
      @stats.count_wire(@session.wire)
    end

    # The links' own stamps go first: a directory this side closes again may no
    # longer be searchable, and a link inside it could not be reached.
    private def close_directories(list : FileList) : Nil
      apply_symlink_times(list)
      apply_directory_metadata(list)
    end

    # Ends the transfer, with a `--delete-after` run's removals (*late*) on the
    # right side of the goodbye.
    #
    # When a file was skipped, or failed its digest, and the sender has not said
    # that it met a real error, the decision waits for the goodbye, the last
    # thing the sender writes: stock's `MSG_IO_ERROR` is queued behind other
    # output and can land after the markers (measured). A skipped file whose bit
    # is still missing then is not a vanished one, and nothing is deleted.
    private def close_after_deleting(deletions : Array(Delete::Candidate)?, list : FileList,
                                     late : Bool, redone : Bool) : Nil
      waits = late && why_pending?(redone)
      # The line for a removal the bit holds back is said before the final
      # request, if the bit is in by then: the sender stops reading after its
      # goodbye, so a line written after it never reaches a stock sender.
      close_transfer(-> { announce_held_back(deletions) }) if waits
      delete_then_close(deletions, list) if late
      close_transfer unless waits
    end

    # The skip line for a `--delete-after` run that waits (see
    # #close_after_deleting), said only when the bits already say the removals
    # are held back. The bits only accumulate, so the removals are held back
    # too when they are judged after the goodbye.
    private def announce_held_back(deletions : Array(Delete::Candidate)?) : Nil
      announce_skipped_deletions if deletions && deletions_blocked?(true)
    end

    # A `--delete-after` run removes what the sink holds beyond the list while
    # its directories are still open, and closes them after, so the stamps the
    # removals just moved are the sender's again.
    private def delete_then_close(deletions : Array(Delete::Candidate)?, list : FileList) : Nil
      deletions = settled_at_end(deletions, list) if deletions
      apply_deletions(deletions, late: true, scan: true) if deletions
      close_directories(list)
    end

    # The removals of a timing other than `--delete-after`, without the copies
    # this run has already made. The whole-list scan of a chunked pull runs once
    # the files are in, so it can meet a copy that stock's delay and during scans
    # (which come first) never see: measured, stock keeps it.
    private def without_copies_made(deletions : Array(Delete::Candidate)?,
                                    timing : DeleteMode) : Array(Delete::Candidate)?
      return deletions if deletions.nil? || timing.after?

      made = @backup.try(&.made)
      return deletions if made.nil? || made.empty?

      deletions.reject { |candidate| made.includes?(candidate.name) }
    end

    # A `--delete-after` run judges the sink by what it holds at the end, as
    # stock does, and the scan ran at the start. Two things can differ by then.
    # The rule files the transfer delivered (measured: a `.f` the transfer
    # delivered protects what it names, where before, during and delay read the
    # copy the sink had before): with per-directory rules a name the start
    # scan named goes only when both scans agree, so a file the transfer
    # replaced can only protect more than stock does, never less. And the
    # backup copies this run made, which stock removes when a rule lifts the
    # copy rule's protection (`R *~`): those are added. Nothing else is new,
    # since a copy a removal makes is not in this scan (the removals come after
    # it), and the transfer's own names are kept by the list.
    private def settled_at_end(deletions : Array(Delete::Candidate),
                               list : FileList) : Array(Delete::Candidate)
      made = @backup.try(&.made) || Set(String).new
      return deletions if made.empty? && !@rules.per_directory?

      scanned = @rules.fresh do
        Delete.scan(@sink, list, @rules, @options, backup: backup_protect,
          protocol: @session.protocol, kept: names_left_alone(list))
      end
      # A name the start scan only told as protected (-vv) was not one it would
      # remove, so it does not count as named there.
      started = deletions.reject(&.protects?).map(&.path).to_set
      scanned.select do |candidate|
        candidate.protects? || started.includes?(candidate.path) || made.includes?(candidate.name)
      end
    end

    # The candidates a run's delete timing removes, or nil when it removes
    # nothing. Every timing but `--delete-before` opens the directories the list
    # names before the scan, because stock opens them before its during, delay
    # and after removals: a read-only one the list keeps is then readable, and
    # what it holds is scanned (issue 173). A before-run removes first, before
    # stock has opened anything (measured: a read-only one keeps its contents).
    private def scan_for_removals(list : FileList, timing : DeleteMode) : Array(Delete::Candidate)?
      open_directories(list) unless timing.deletes_first?
      return unless deleting?

      @scan_tops = Delete.tops_of(list)
      @scan_tops = ["."] if @scan_tops.empty?

      @rules.snapshot! if @rules.per_directory?
      kept = names_left_alone(list)
      # Every timing reads only the directories the list holds as directories,
      # as stock does. A name the list holds as a link or a file is made way for
      # later, and what is in its directory goes then, in the list's order
      # (issue 258). The after- and delay-runs did not hold to that: they went
      # into a directory a link had replaced, and reported what it refused twice
      # (issue 260).
      kept |= names_not_directories(list)
      Delete.scan(@sink, list, @rules, @options, backup: backup_protect,
        trouble: delete_trouble, protocol: @session.protocol, kept: kept)
    end

    # The names the list holds as something other than a directory. A scan does
    # not go into a directory under one of them (see #scan_for_removals).
    private def names_not_directories(list : FileList) : Set(String)
      names = Set(String).new
      list.entries.each { |entry| names << entry.name unless entry.directory? }
      names
    end

    # The report of a run whose root's own removals come first
    # (#apply_rooted_removals), nil for any other. Stock compares the root before
    # them, so the report is taken now, or a removal's new time on the root would
    # be said as a change (#process_chunk does the same).
    private def survey_before_removals(list : FileList, links : HardLinks?,
                                       deletions : Array(Delete::Candidate)?,
                                       timing : DeleteMode) : Array(ItemSlot)?
      survey_items(list, links) if deletions && timing.during?
    end

    # The removals of a single list's during-run that the root makes itself, run
    # before the missing arguments and the make-ways (see #run_single). Returns
    # the ones that wait for the transfer. A scan that could not read a directory
    # keeps its order (`#without_unsearched`), so nothing moves then.
    private def apply_rooted_removals(deletions : Array(Delete::Candidate)?, timing : DeleteMode,
                                      list : FileList, blocked : Bool) : Array(Delete::Candidate)?
      return deletions unless deletions && timing.during? && @scan_failures.empty?

      rooted, deferred = Delete.split_rooted(deletions, list)
      apply_deletions(rooted, blocked) unless rooted.empty?
      deferred
    end

    # Runs the deletions at the moment the timing names: before the transfer
    # for a before-run, after its requests for a during- or delay-run. A
    # `--delete-after` run waits for the end (#run_single).
    private def apply_timed(deletions : Array(Delete::Candidate)?, timing : DeleteMode,
                            blocked : Bool, first : Bool) : Nil
      return unless deletions
      return unless first ? timing.deletes_first? : !(timing.deletes_first? || timing.after?)

      apply_deletions(deletions, blocked, scan: timing.deletes_first?)
    end

    # How many requests of one chunk go out in one batch. The requests are
    # written from a fiber while their answers are read on this one, so the two
    # directions move at once and neither pipe fills; the window is what bounds
    # how much one batch holds in flight, which keeps a directory with thousands
    # of files from being one batch of requests nobody has answered yet.
    WINDOW = 64

    # The pull of a list that arrives in chunks: incremental recursion.
    #
    # The first chunk is the list the transfer opens with, and every chunk after
    # it arrives during the transfer, introduced by
    # `Wire::NDX_FLIST_OFFSET - dir_ndx`. Each chunk this side retires costs one
    # round of `NDX_DONE` answered with `NDX_DONE`, and the sender's phase
    # counter only moves when its last chunk is retired, so the first phase of
    # the transfer is exactly those rounds.
    #
    # What this side gets out of it is the same transfer as a single list
    # would give: every entry, every file, every directory's attributes. The
    # difference is when they arrive, which is why this walks the chunks in
    # order instead of one list.
    private def run_chunked(forwarding : Channel(Exception?)?) : Nil
      before = @session.wire.total_read
      chunks = new_chunks
      @chunks = chunks
      @list = chunks.list
      chunks.read_chunk(@session.wire)
      # rsync reads one more message when the very first chunk holds fewer than
      # two entries: a walk whose first directory is empty would otherwise leave
      # the generator with nothing to do and no way to learn that it is over.
      # Below two the walk can also be over entirely, which is the empty
      # `--files-from` shape.
      chunks.read_extra(@session.wire) if chunks.entries.size < 2
      wait_for(forwarding)
      refuse_io_errors(chunks)

      # The same branch #run_single takes: nothing arrived and the walk said it
      # was over, so the peer is not going to answer anything again and a marker
      # written here would land in a closed stream.
      if leaves_empty_list?(chunks)
        @chunks_received = chunks.chunks.size
        @stats.file_list_size = @session.wire.total_read - before
        @stats.count_list(chunks.entries)
        return finish_empty_list
      end

      # No id lists travel with a chunked list — every entry carried its
      # owners' names — and each chunk was sorted as it was read, so there is
      # nothing left to sort here: the wire index is the position in the sorted
      # chunk that `FileChunks` assigned.
      resolve_destination(chunks.list)
      # The backup scheme is settled before the delta line and the temporary
      # directory, as for a whole list (stock says a `--backup-dir` line first).
      @backup = build_backup
      announce_delta_transfer
      check_temp_dir!
      settle_rules_base
      @basis = BasisDirs.for(@options, @sink)
      report_basis_notices
      @fuzzy = FuzzyBasis.for(@options, @basis, @session.protocol)
      read_ahead(chunks)
      transfer_chunks(chunks)

      # Every chunk is in, so a directory `--prune-empty-dirs` takes back out is
      # settled here; settling it earlier would judge a directory empty on the
      # chunk that happened to arrive first. A missing argument was settled and
      # removed with its own chunk (#process_chunk).
      settle_list(chunks.list)

      @chunks_received = chunks.chunks.size
      @stats.file_list_size = @session.wire.total_read - before
      @stats.count_list(chunks.entries)

      # Every chunk is in, so the scan sees the whole tree, and it is the last
      # moment a chunked transfer has a whole list in hand. `--delete-before`
      # and `--delete-after` never reach here on a *receiving* side: rsync's
      # `set_allow_inc_recurse()` narrows those away, and `Options#inc_recurse?`
      # asks the same question of this side's own command line, so the two ends
      # cannot disagree about what the sink holds.
      #
      # An untimed `--delete` does reach here at protocol 30 and above, where
      # `DeleteMode#settled` reads it as a during-run (`compat.c:683`). A
      # during- or delay-run is decided per directory as its chunk retires
      # (#process_chunk, `#deletes_per_chunk?`), so a second scan here would find
      # nothing left to do. A chunked *pull* below protocol 31 keeps the
      # whole-list scan: stock keeps every directory once the I/O-error bit is in
      # the list, and that bit can come in a later chunk than the directory's
      # own, so only the end of the list says it (issue 286, "Deliberate
      # divergences"). Nothing a chunk describes is up for deletion
      # (`Delete.scan` skips what the list names), so the entries reached and the
      # tree left behind are the ones the reference's own during-run reaches.
      apply_delayed_updates
      # A delay-run's removals, decided as each chunk retired, land here: after
      # the data is in and before the directories are closed (as the single
      # list's delay-run does in #run_single).
      apply_held_deletions
      deletions = deleting? && !deletes_per_chunk? ? Delete.scan(@sink, chunks.list, @rules, @options, backup: backup_protect, trouble: delete_trouble,
        protocol: @session.protocol, kept: names_left_alone(chunks.list) | names_not_directories(chunks.list)) : nil
      # Only `--delete-after` looks again after the transfer (see #run_single).
      timing = delete_timing
      deletions = without_copies_made(deletions, timing)
      blocked_at_scan = deletions_blocked?
      if deletions && !timing.after?
        if @session.protocol >= 31
          apply_chunked_deletions(deletions, chunks)
        else
          apply_deletions(deletions, blocked_at_scan)
        end
      end

      apply_reported_xattrs(chunks.list)
      # With -H the whole list says which names are one file, including the
      # followers whose leader arrived in an earlier chunk.
      links = @options.hard_links ? final_links(chunks.list) : nil
      # Nothing is left to redo: a file that failed its digest was asked for
      # again inside the round of the chunk it belongs to (#close_chunk_round),
      # which is the only moment the peer still holds that chunk. The chunk
      # rounds also end the first phase, so there is no marker left to read
      # here.
      link_followers(links) if links
      late = !deletions.nil? && timing.after?
      close_directories(chunks.list) unless late
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
      expect_marker("the second phase")
      # Which chunk redid a file is not kept, so a late run always waits here.
      close_after_deleting(deletions, chunks.list, late, redone: true)
      @stats.count_wire(@session.wire)
    end

    # Under `-H` the chunks a sending walk writes before it waits for an answer
    # are read before the first answer goes out, so the hard-link groups and the
    # I/O error bits of that burst are known together.
    #
    # The sender writes a chunk only while fewer than
    # `FlistWriter::MIN_FILECNT_LOOKAHEAD` entries lie beyond the first chunk
    # (`FlistWriter#ahead`, the same count rule stock's `MIN_FILECNT_LOOKAHEAD`
    # uses), and then waits for an answer. So the receiver knows from the count
    # alone whether more is coming: with fewer entries beyond the first chunk the
    # sender is still writing and the next message is on its way, so the read
    # waits for it; at or over the limit the sender has stopped, and the burst is
    # complete. The wait has no short timer, so a slow link or a slow directory
    # scan does not end the burst early. A peer that goes silent for longer than
    # READ_AHEAD_SILENCE (or four fifths of the run's `--timeout`, when that is
    # shorter) is one that waits for an answer by another rule, and the burst ends
    # there as it did before this read existed.
    # Nothing is written here, so the answers do not depend on the timing.
    READ_AHEAD_SILENCE = 20.seconds

    # The longest list, in the entries it sends (a dangling link under `-L` is
    # not one of them), whose removals are judged by all of its error bits (see
    # #chunk_blocked?). Measured against stock 3.5.0 at protocol 31: with an error
    # in the last directory, a directory's extra name is kept at 500 sent entries
    # and removed at 501 (one directory of 495 to 498 files beside two more, and
    # two directories of 300 and 196 files; the spec checks it at 30 and 31).
    WHOLE_LIST_ENTRIES = 500

    private def read_ahead(chunks : FileChunks) : Nil
      return if !@options.hard_links || @options.replaying?

      wire = @session.wire
      silence = read_ahead_silence
      lookahead = chunks.chunks.skip(1).sum(&.count)
      seen = wire.peer_io_error
      @wire_io_from = 0 unless seen.zero?
      until chunks.eof? || lookahead >= FlistWriter::MIN_FILECNT_LOOKAHEAD
        break unless wire.await_data?(silence)

        # A bit that came with the peer's frames before the next chunk applies
        # from that chunk; one that came with a chunk applies from it.
        if wire.peer_io_error != seen
          @wire_io_from ||= chunks.chunks.size
          seen = wire.peer_io_error
        end
        if chunk = chunks.read_extra(wire)
          lookahead += chunk.count
        end
        if wire.peer_io_error != seen
          @wire_io_from ||= chunks.chunks.size - 1
          seen = wire.peer_io_error
        end
      end
      refuse_io_errors(chunks)
      @burst_complete = chunks.eof?
      @burst_chunks = chunks.chunks.size
      # A run that reports what landed (`--remove-source-files`) keeps the election
      # by chunk: a leader in a later chunk would have its followers linked after
      # their own chunk was retired, too late to report, and their sources would
      # stay where stock removes them.
      return if @options.modern_removal?

      @burst_links = elect_leaders(HardLinks.build(FileList.new(chunks.entries)))
    end

    # The longest silence the read-ahead waits through: #READ_AHEAD_SILENCE, or
    # 80% of the run's `--timeout` when that is shorter, so that the read ends
    # before the run's own timeout ends the transfer.
    private def read_ahead_silence : Time::Span
      timeout = @session.wire.timeout
      return READ_AHEAD_SILENCE unless timeout

      Math.min(READ_AHEAD_SILENCE.total_seconds, timeout.total_seconds * 0.8).seconds
    end

    # The leaders and followers of one chunk under `-H`. A chunk of the first
    # burst takes its links from the burst's election (made once, before any
    # name is written), keeping only this chunk's followers; the rest are placed
    # when their own chunk is walked and linked at the end of the transfer. A
    # chunk after the burst is elected over its own entries, as it always was.
    private def chunk_links(position : Int32, view : FileList) : HardLinks
      elected = @burst_links
      burst_chunks = @burst_chunks
      unless elected && burst_chunks && position < burst_chunks
        return elect_leaders(HardLinks.build(view))
      end

      followers = {} of String => String
      view.entries.each do |entry|
        if leader = elected.followers[entry.name]?
          followers[entry.name] = leader
        end
      end
      HardLinks.new(followers, elected.members, elected.irregular)
    end

    # Walks the chunks as they arrive, one round of requests and answers each.
    # A chunk that arrives while the previous one is being answered joins the
    # queue rather than waiting for the round to end.
    private def transfer_chunks(chunks : FileChunks) : Nil
      # `chunks.chunks` grows as the transfer runs: a chunk that arrives while
      # the previous one is being answered is queued and walked in its turn,
      # and the loop ends when nothing is left to walk. That is also what says
      # the first phase is over — the sender answers every `NDX_DONE` it has a
      # successor for without advancing its phase, so the round that retires the
      # last chunk is the one that moves it on.
      #
      # The queue of files that failed their digest belongs to one round rather
      # than to the transfer: it is drained by the redo that closes the round it
      # was filled in (#close_chunk_round), so nothing carries over.
      failed = [] of Int32
      index = 0
      while index < chunks.chunks.size
        chunk = chunks.chunks[index]
        position = index
        index += 1
        process_chunk(chunks, chunk, position, failed)
        close_chunk_round(chunks, failed)
        stamp_chunk_directory(chunks, chunk)
      end
    end

    # Ends one chunk's round: the files of that round whose digest did not match
    # are asked for again, and the marker that retires the chunk closes it.
    #
    # The redo goes out *here*, while the chunk is still the one the sending walk
    # is serving, because that is the only moment the peer can answer it: rsync's
    # generator asks for a chunk's redos before it sends the marker that retires
    # the chunk (`check_for_finished_files()` refuses to retire a list with
    # `to_redo` left), and its sender frees a chunk's index range once that
    # marker retires it, so a request naming one of those indexes later is
    # refused outright ("File-list index N not in 0 - -1 (read_ndx_and_attrs)",
    # measured against stock rsync 3.5.0 under `--append-verify`).
    private def close_chunk_round(chunks : FileChunks, failed : Array(Int32)) : Nil
      return if exchange_redo(failed)

      # The peer answered every redo before the marker, so the round's end is
      # still to come; anything a live peer sends first can only be a report
      # without data, because no request of this round is still waiting for its
      # bytes.
      read_until_done(chunks, failed)
    end

    # Makes what one chunk describes and asks for its files, a window of
    # requests at a time.
    private def process_chunk(chunks : FileChunks, chunk : FileChunks::Chunk,
                              position : Int32, failed : Array(Int32)) : Nil
      entries = chunk_entries(chunks, chunk)
      entries.each { |entry| settle_missing(entry) }
      capture_rule_files(chunks, chunk, entries)
      open_directories(entries)
      view = FileList.new(entries)
      # The chunk says which of its names are one file, so the group is built
      # once for the chunk: a follower needs no request of its own, and the
      # leader it names may be in a chunk this one never carried.
      links = @options.hard_links ? chunk_links(position, view) : nil
      # The chunk's lines are worked out before its directory's extraneous names
      # go: the directory's own line compares its time, and a removal moves
      # that. Stock compares first, removes, and then says the line, so the
      # lines are printed after the removals (measured: `*deleting` first, then
      # `.d..t ./` where the root's time really differs).
      slots = survey_items(view, links)
      delete_chunk_directory(chunks, chunk, entries, position)
      # A missing argument of this chunk goes once the directory's own removals
      # are made, before the chunk's ways, as stock's generator reaches it
      # (issue 253).
      return if entries.empty?

      create_implied_dirs(view)
      count_created(view.entries, links)
      rest = report_ready(slots)
      prepare_directories(view)
      prepare_ways(view, links)
      check_follower_ways(links) if links
      deferred = report_settled(rest)
      windows = entries.each_slice(WINDOW).to_a
      windows.each_with_index do |window, i|
        request_window(window, links, failed, i == windows.size - 1 ? deferred : [] of ItemSlot)
      end
      link_chunk_followers(entries, links) if links && @options.modern_removal?
    end

    # A run that reports what landed links a chunk's names before the marker that
    # retires the chunk: stock forgets the chunk there, and a report of one of its
    # names afterwards ends the run. A name whose leader is still waiting for its
    # redo is linked at the end of the run like any other and is not reported, so
    # its source stays.
    private def link_chunk_followers(entries : Array(FileEntry), links : HardLinks) : Nil
      indexes = {} of String => Int32
      entries.each do |entry|
        leader = links.followers[entry.name]?
        indexes[entry.name] = entry.wire_index if leader && @reported_names.includes?(leader)
      end
      links.followers.select! { |name, _| indexes.has_key?(name) }
      link_followers(links, indexes)
    end

    # The entries of one chunk, as its own slice of the accumulated list.
    private def chunk_entries(chunks : FileChunks, chunk : FileChunks::Chunk) : Array(FileEntry)
      return [] of FileEntry if chunk.count.zero?

      chunks.entries[chunk.first, chunk.count]
    end

    # One window of a chunk: the requests for what it holds and the answers
    # those requests and the window's attribute reports asked for, written and
    # read at the same time.
    private def request_window(entries : Array(FileEntry), links : HardLinks?,
                               failed : Array(Int32), late : Array(ItemSlot)) : Nil
      failed.concat(exchange_requests do |requests|
        entries.each do |entry|
          request_entry(entry.wire_index, entry, links, requests)
        end
        settle_late(late, requests)
      end)
    end

    # Reads what the peer still has to say in one round until the marker that
    # ends it. Every request of the round has been answered by now (an exchange
    # only ends once each one has, or an early marker gave up on the rest), so
    # nothing is waiting for a file's bytes: a peer that left a request
    # unanswered in its own round — it could not read the source, say — sends
    # nothing in here, and the only thing a live peer may say is a report
    # without data. A replayed recording is the exception (#consume_answer).
    private def read_until_done(chunks : FileChunks, failed : Array(Int32)) : Nil
      reports = 0
      loop do
        index = read_answer_index
        return if index == Wire::NDX_DONE

        reports += 1
        if reports > chunks.entries.size + 1
          raise ProtocolError.new("peer sent #{reports} answers in one round of #{chunks.entries.size} entries")
        end
        consume_answer(index, failed)
      end
    end

    # One answer nothing is waiting for any more: its flags and the attribute
    # values it may carry, taken off the wire so the next index is read in step.
    #
    # A live peer's answer that says file bytes follow is refused, whatever it
    # names — a file this side left alone, a directory, one it already received,
    # an entry of a chunk it has not walked yet or has retired — because a data
    # answer is only good for a request still waiting (see #collect_answers),
    # and none is.
    #
    # A *replayed recording* is the one peer that legitimately answers ahead of
    # the requests: stock rsync's generator ran ahead of its own markers when it
    # was recorded, so a later chunk's answers sit in the file before the round
    # that retires the chunk before them, and the replay has not yet asked for
    # those files (a request it makes later finds the name already landed and
    # asks for nothing). Such an answer is taken for a regular file, once.
    # A server's dry run asks for no data, so what its sender answers with the
    # transfer flag set is the echo of an item (the client prints its line from
    # it) and carries nothing more.
    private def reported_only?(flags : UInt16) : Bool
      (flags & ITEM_TRANSFER).zero? || (@server && @options.dry_run.full?)
    end

    private def consume_answer(index : Int32, failed : Array(Int32)) : Nil
      flags, link = read_answer_flags
      entry = entry_at(index)
      read_xattr_answer(entry, index, flags)
      if reported_only?(flags)
        recorded_link(entry, index, link, nil)
        @echoes_owed.sub(1_i64)
        return
      end

      unless entry
        raise ProtocolError.new("peer answered unknown file index #{index}")
      end

      unless @session.batch?
        raise ProtocolError.new("peer answered #{entry.name}, which was not asked for")
      end
      unless entry.regular?
        raise ProtocolError.new("peer answered #{entry.name}, which is not a regular file")
      end
      unless @replayed.add?(index)
        raise ProtocolError.new("peer answered #{entry.name} twice")
      end

      prepare_replayed_entry(entry)
      failed << index if receive_file(entry, index).redo?
    end

    # The delete timing this run performs, which is the peer's command line's
    # answer as `DeleteMode#settled` settles it: an untimed `--delete` (and
    # `--delete-excluded` on its own, which names no timing either) is a
    # before-run below protocol 30 and a during-run from 30, where the
    # reference reads it as `delete_during` (`compat.c:683`). Both the moment
    # a one-piece list deletes and the per-chunk cleanup below read this one
    # answer, so the two cannot disagree.
    private def delete_timing : DeleteMode
      @options.delete_timing.settled(@session.protocol)
    end

    # Whether the deletions of this transfer are decided as each chunk retires,
    # which is the receiving side of a *push* under a during- or delay-run (and
    # a pull from protocol 31, see below): the peer is a stock client's sender,
    # and its generator decides a directory's
    # removals the moment that directory's chunk is done (`delete_in_dir()`),
    # not once the whole tree is known. A during-run removes them then; a
    # delay-run holds them until the transfer's data is in
    # (#apply_held_deletions), as stock does. The I/O-error answer is taken as
    # the chunk retires for both (measured at 30 and 31: a directory before the
    # sender's I/O error is cleaned, and the ones after it are not).
    #
    # A chunked *pull* decides per chunk too from protocol 31, where stock judges
    # each directory by the I/O-error bits its own chunk carried (issue 233).
    # Below 31 it still scans once the last chunk is in: stock's pull keeps every
    # directory once the bit is in the list, and a later chunk can carry it
    # (issue 286). The removals are then the same, only their moment differs.
    private def deletes_per_chunk? : Bool
      return false unless deleting? && (delete_timing.during? || delete_timing.delay?)

      @server || @session.protocol >= 31
    end

    # Remembers the rule files of the directory a chunk is about as the sink holds
    # them now, before anything in that chunk is written: the scan that judges by
    # them runs later (the whole-list scan of a chunked pull, a delayed run) or
    # after the writes (the per-chunk cleanup), and stock judges by the files the
    # sink had.
    private def capture_rule_files(chunks : FileChunks, chunk : FileChunks::Chunk,
                                   entries : Array(FileEntry)) : Nil
      return unless deleting? && @rules.per_directory?

      @rules.snapshot!
      parent = chunk.parent
      directory = parent ? chunks.directories[parent] : entries.find { |entry| entry.name == "." }
      return unless directory

      Delete.capture(@sink, directory.name, @rules, chunks.list)
    end

    # Removes what one directory of the sink holds and the chunk that just
    # arrived does not name.
    #
    # The chunk is the whole of that directory's contents, so this is the
    # complete answer for one directory and a much smaller question than the
    # whole-list scan: nothing a later chunk describes is up for deletion,
    # because none of it is in this directory.
    private def delete_chunk_directory(chunks : FileChunks, chunk : FileChunks::Chunk,
                                       entries : Array(FileEntry), position : Int32) : Nil
      return unless deletes_per_chunk?

      # The chunk's parent is the directory its contents came from; the first
      # chunk's is the transfer root itself, which the list names "." and
      # `FileChunks` does not record as a parent (the reference gives that
      # chunk the "." entry's directory index, `parent_ndx`).
      parent = chunk.parent
      directory = if parent
                    chunks.directories[parent]
                  else
                    entries.find { |entry| entry.name == "." }
                  end
      return unless directory
      # A directory the list holds without content has an empty chunk, which
      # says nothing about what is inside it: the sink keeps it whole.
      return if directory.implied_dir? || directory.no_content?

      view = FileList.new(entries)
      deletions = Delete.scan_one(@sink, directory.name, view, @rules, @options,
        backup: backup_protect, known: chunks.list, trouble: delete_trouble,
        protocol: @session.protocol)
      blocked = chunk_blocked?(chunks, position)
      # A delay-run decides its names here, as the chunk retires, and removes
      # them once the transfer's data is in (#apply_held_deletions), where stock
      # removes them. The I/O-error answer is taken here too: the bits read so
      # far decide, below 31 as well (`nil` means `deletions_blocked?` now).
      if delete_timing.delay?
        blocked = deletions_blocked? if blocked.nil?
        @held_deletions << {deletions, blocked}
      else
        apply_deletions(deletions, blocked)
      end
    end

    # Removes what #delete_chunk_directory held back for a delay-run, in the
    # order the chunks were scanned. Called once the transfer's data is in and
    # before the directories are closed, so a directory's time and mode are set
    # after its last removal, as stock sets them.
    private def apply_held_deletions : Nil
      held = @held_deletions
      @held_deletions = [] of {Array(Delete::Candidate), Bool}
      held.each { |deletions, blocked| apply_deletions(deletions, blocked) }
    end

    # A directory's own attributes go on when the chunk it owns retires, which
    # is when nothing is left to write inside it: the walk sends a directory's
    # contents before it sends anything a sibling holds. They go on again at the
    # end of the transfer with the rest of the directories, which is what covers
    # a name a later round rewrote.
    private def stamp_chunk_directory(chunks : FileChunks, chunk : FileChunks::Chunk) : Nil
      return unless @options.dry_run.disabled?

      parent = chunk.parent
      return if parent.nil?

      entry = chunks.directories[parent]
      # The same option gate as the closing pass (#apply_directory_metadata):
      # only `--no-implied-dirs` leaves a marked directory's attributes to the
      # sink, so an ordinary implied parent is stamped here as anywhere else.
      return if entry.implied_dir? && @options.noimpdirs
      # A directory made usable stays so until the closing pass: what is below
      # it is reached through it in later chunks, and a deletion pass, the
      # renames of a delayed update and the hard links come after the last one.
      # Under `-p` the directory's mode is its sent mode, and the owner's `rwx`
      # that was added for the run is not what it keeps: it is set here like any
      # other directory, which the test below holds back when work is left.
      return if @opened_dirs.has_key?(entry.name) && !@options.preserve_perms?
      # A directory that was never made has nothing to dress.
      return if @failed_dirs.includes?(entry.name) || under_failed_dir?(entry.name)
      # A final mode that would take away owner write or search waits for the
      # closing pass while this run still has work inside the directory, whether
      # the run made it or found it (issues 153 and 172). Without such work the
      # mode goes on now, as stock's does: a run that is cut short leaves the
      # directory read-only.
      return if !directory_stays_usable?(entry) && work_left_in?(chunks, chunk, entry)

      apply_one_directory(entry)
    end

    # Whether this run still has to write, link or remove inside a directory once
    # its chunk has retired: a follower of a hard link that is not linked yet, a
    # delayed update's renames, and the removals still to come inside the
    # directory of a name the list does not name (a push's `--delete-delay`
    # holds them to the end of the transfer, a pull below 31 makes them after its
    # last chunk). A push's `--delete-during` removal is already made by now.
    # Conservative where it cannot tell: a directory it cannot list counts as
    # having work left.
    private def work_left_in?(chunks : FileChunks, chunk : FileChunks::Chunk,
                              entry : FileEntry) : Bool
      entries = chunk_entries(chunks, chunk)
      path = path_for(entry)
      if @options.hard_links && entries.any?(&.hard_link_leader)
        link_landed_followers(entries, path)
        return true if entries.any? { |member| unlinked_follower?(member) }
      end
      return true if @options.delay_updates && entries.any?(&.regular?)
      return false unless deleting?
      return false if delete_timing.during? && deletes_per_chunk?

      named = entries.map { |member| File.basename(member.name) }.to_set
      Dir.children(path).any? { |name| !named.includes?(name) }
    rescue File::Error
      true
    end

    # Links the followers of a chunk into a directory whose final mode is about
    # to take away owner write, so that a link stock makes as the chunk retires
    # is made then, and the directory is not left writable for it. Only where
    # this is safe: the directory is writable by this run, no delayed update
    # holds the leaders' final bytes, and no follower stands on a directory (a
    # name the closing pass may have to make way for). Anything else is left to
    # the closing pass, which makes the same attempt once.
    private def link_landed_followers(entries : Array(FileEntry), path : String) : Nil
      return if @options.delay_updates

      info = File.info?(path, follow_symlinks: false)
      return unless info && info.directory?
      return unless (Permissions.mode_of(info) & 0o300_u32) == 0o300_u32

      links = elect_leaders(HardLinks.build(FileList.new(entries)))
      on_directory = links.followers.each_key.any? do |name|
        found = File.info?(path_for_name(name), follow_symlinks: false)
        found && found.directory?
      end
      return if on_directory

      link_followers(links)
    end

    # Whether a follower of a chunk is not yet the same file as its leader.
    private def unlinked_follower?(member : FileEntry) : Bool
      leader = member.hard_link_leader
      return false unless leader

      follower_info = File.info?(path_for_name(member.name), follow_symlinks: false)
      leader_info = File.info?(path_for_name(leader), follow_symlinks: false)
      !(follower_info && leader_info && follower_info.same_file?(leader_info))
    end

    # Whether a directory's final mode still lets this run write and search
    # inside it. Only a final mode without owner write or search waits for the
    # closing pass (see #work_left_in?); the rest goes on as the chunk retires.
    private def directory_stays_usable?(entry : FileEntry) : Bool
      mode = if @options.preserve_perms?
               entry.mode & (@options.fake_super ? 0o777_u32 : 0o7777_u32)
             else
               Permissions.dest_mode(entry.mode, nil, @options.executability, @default_perms)
             end
      mode = directory_final_mode(mode) if entry.directory?
      (mode & 0o300_u32) == 0o300_u32
    end

    # Records a chunk's closing I/O-error word, which rides in the same field
    # as a whole list's, without stopping the transfer on it.
    private def refuse_io_errors(chunks : FileChunks) : Nil
      record_io_error(chunks.list.io_error)
    end

    # What the delete scan reports when it cannot use a name: a directory whose
    # rule file it could not use, a directory it could not read, or an entry it
    # could not look at. Each is kept, and the run counts one error and names
    # the name (never what a rule file held).
    private def delete_trouble : Delete::Trouble
      ->(what : String, name : String, error : Exception) do
        @scan_failures << name if what == Delete::READ_FAILED || what == Delete::LOOK_FAILED
        path = path_for_name(name)
        if what == Delete::READ_FAILED
          entry_failed("generator", %(opendir "#{problem_text(path)}" failed), error)
        elsif what == Delete::LOOK_FAILED
          entry_failed("generator", %(readlink_stat("#{problem_text(path)}") failed), error)
        else
          entry_failed("generator", %(recv_generator: failed to stat "#{problem_text(path)}"), error)
        end
      end
    end

    # What a make-way reports when it cannot read the directory it is to empty.
    # The same lines as the delete scan's, and the name counts for every timing.
    private def way_trouble : Delete::Trouble
      report = delete_trouble
      ->(what : String, name : String, error : Exception) do
        @way_failures << name if what == Delete::READ_FAILED || what == Delete::LOOK_FAILED
        report.call(what, name, error)
      end
    end

    # Whether a removal in the chunk at *position* is held back by the sender's
    # I/O error bits. From protocol 31 the bits are the ones the chunks up to
    # and including that one carried, and what the wire has reported: stock's
    # generator removes a directory's names when it reaches that directory,
    # before a later chunk's bits are read, so a directory the error comes
    # after is cleaned (measured at 31 in every timing). Below 31 the bits read
    # so far decide, as before (`nil`, see #apply_deletions).
    private def chunk_blocked?(chunks : FileChunks, position : Int32) : Bool?
      return if @session.protocol < 31

      absorb_wire_io_error
      return false if @options.ignore_errors

      # Under `-H` the bits that decide a directory's removals depend on where
      # its chunk sits (measured against stock 3.5.0 on 500 directories with the
      # error in the first, middle and last directory, 10 runs each, and on a
      # list that reaches the sender's limit before its end):
      # * a chunk in the first burst, when the burst holds the whole list and
      #   the list is short (#WHOLE_LIST_ENTRIES), is judged by all the bits of
      #   the list (issue 278);
      # * a chunk in the first burst of a longer list is judged by the bits
      #   through its own position: the directories before the error chunk go;
      # * a chunk after the burst is judged by the bits read by the time it is
      #   walked, which is what stock has when it reaches that chunk.
      # Without `-H` the bits through the position decide, as they always did.
      bits = @wire_io_seen | chunks.io_error_through(position)
      if @options.hard_links
        if (burst = @burst_chunks) && position >= burst
          bits = @judged_bits.fetch(position) do
            @judged_bits[position] = @wire_io_seen | chunks.list.io_error
          end
        elsif @burst_complete && chunks.chunks.sum(&.count) <= WHOLE_LIST_ENTRIES
          bits = @wire_io_seen | chunks.list.io_error
        elsif (from = @wire_io_from) && position < from
          bits = chunks.io_error_through(position)
        end
      end
      !(bits & (FileList::IOERR_GENERAL | FileList::IOERR_DEL_LIMIT)).zero?
    end

    # The removals of a chunked pull at protocol 31: each candidate is judged by
    # the bits of its own directory's chunk (see #chunk_blocked?). The bits only
    # accumulate, so the skip line is said once if the run's last chunk is held
    # back, which is the same as any chunk being held back.
    private def apply_chunked_deletions(deletions : Array(Delete::Candidate),
                                        chunks : FileChunks) : Nil
      positions = chunks.positions_by_directory
      held = {} of Int32 => Bool
      kept = deletions.reject do |candidate|
        position = chunk_position(candidate, positions)
        held.fetch(position) { held[position] = chunk_blocked?(chunks, position) || false }
      end
      apply_deletions(kept, false)
      announce_skipped_deletions if chunk_blocked?(chunks, chunks.chunks.size - 1)
    end

    # The position of the chunk that carries a candidate's directory: the
    # nearest ancestor that has one, and the transfer root's chunk otherwise.
    private def chunk_position(candidate : Delete::Candidate,
                               positions : Hash(String, Int32)) : Int32
      dir = FileList.clean_name(candidate.name)
      dir = dir.rindex('/').try { |slash| dir[0, slash] } || ""
      until positions.has_key?(dir) || dir.empty?
        dir = dir.rindex('/').try { |slash| dir[0, slash] } || ""
      end
      positions.fetch(dir, 0)
    end

    # Removes what a scan found, unless an I/O error on the sending side says
    # the list may be short: a name missing from it might be one the peer could
    # not read, and deleting the sink's copy would turn a read error into data
    # loss. Stock rsync skips every delete mode on the general bit (measured:
    # before, during, after and delay, a single list and a chunked one), and
    # `--ignore-errors` turns the check off. The bit can come in the list's
    # closing word, in a chunk's, or later in a `MSG_IO_ERROR`, so it is read
    # when the removal is about to happen and not once at the start.
    private def apply_deletions(deletions : Array(Delete::Candidate),
                                blocked : Bool? = nil, late : Bool = false,
                                scan : Bool = false) : Nil
      if blocked.nil? ? deletions_blocked?(late) : blocked
        # Stock says so at the point it would have removed, even with nothing
        # to remove and in a dry run (measured at 27 to 31, every timing).
        announce_deletion_tops if scan
        announce_skipped_deletions
        return
      end

      deletions, skipped = without_unsearched(deletions)
      perform_deletions(deletions, scan_tops: scan ? @scan_tops : nil)
      # Stock says so when it reaches the first directory it skips, which is
      # after the removals of the directories before it.
      announce_skipped_deletions if skipped
    end

    # The line `--max-delete` stopped the run with, once, with the count of
    # names the cap kept (`Delete::Counts#skipped`). It goes the way the other
    # notices of this side go (#report_notice): a stock client shows it on
    # stderr from protocol 29 and on stdout below, as with a stock server
    # (measured at 27, 28 and 29).
    private def announce_delete_limit : Nil
      return if @limit_announced || @deletions_skipped.zero?

      @limit_announced = true
      report_notice("Deletions stopped due to --max-delete limit (#{@deletions_skipped} skipped)")
    end

    # The one line both skips print, once per run: stock's receiver says it
    # when a removal is held back by an I/O error, from either side.
    private def announce_skipped_deletions : Nil
      return if @skip_announced

      line = "IO error encountered -- skipping file deletion"
      if @server
        tell_peer(line)
      else
        # Stock prints it on stdout whatever -i says, so it is an info line of a
        # client (#info_output), not an itemize line.
        begin
          @info_output.try(&.puts(LogFile.escaped(line)))
        rescue IO::Error
          # A stream nobody reads is not a reason to stop the transfer.
        end
      end
      @skip_announced = true
    end

    # The removals stock keeps when its own delete scan could not read a
    # directory or look at an entry: it skips each directory it reaches after
    # that, and says so once. A `--delete-delay` run is not held back by it
    # (measured at 27, 29, 30 and 31: the delay pass checks once, before it
    # scans), and `--ignore-errors` deletes anyway. A directory in the way that
    # could not be read holds a delay-run back too (issue 260, measured).
    private def without_unsearched(deletions : Array(Delete::Candidate)) : {Array(Delete::Candidate), Bool}
      failures = delete_timing == DeleteMode::Delay ? @way_failures : @scan_failures
      return {deletions, false} if failures.empty? || @options.ignore_errors
      return {deletions, false} unless list = @list

      Delete.keep_before_failure(deletions, failures, list)
    end

    # Removes (or, in a dry run, names) the candidates, within what `--max-delete`
    # has left of the run's cap, and keeps the run's tallies.
    private def perform_deletions(deletions : Array(Delete::Candidate), in_stats : Bool = true,
                                  scan_tops : Array(String)? = nil) : Delete::Counts
      unless @options.dry_run.disabled?
        # A dry run removes nothing, so a name that two scans of the run both
        # find (the delete pass and the directory a link replaces) is named,
        # counted and held against `--max-delete` once.
        deletions = deletions.reject { |candidate| @dry_named.includes?(candidate.path) }
        @dry_named.concat(deletions.reject(&.protects?).map(&.path))
      end
      # The cap is for the whole run, and a during-run removes one directory
      # at a time, so each call is given what the earlier ones left.
      options = @options
      if limit = options.max_delete
        options = options.copy_with(max_delete: Math.max(limit - @deleted_total, 0_i64))
      end
      refused = ->(candidate : Delete::Candidate, error : File::Error) do
        refuse_removal(candidate.name, candidate.path, candidate.directory?, error)
      end
      report = @itemize_io
      if @server && @session.protocol < 29
        # Below 29 a server tells its client in a line of text, in the
        # `--log-format` it was given (`*deleting  ` for `%i`, which names
        # nothing) or as `deleting NAME`, and only when the client asked for
        # such lines (`deletion_lines_asked?`).
        if deletion_lines_asked?
          report = InfoLines.new(@session.wire)
          options = options.copy_with(out_format: options.out_format || "%n")
        else
          report = nil
        end
      end
      # Stock's words for a directory that still holds a name when its removal
      # is tried (a copy this run made under it, say); the run goes on.
      kept = ->(candidate : Delete::Candidate) do
        report_kept_directory(problem_text(candidate.name))
        nil
      end
      # A link or a special whose copy cannot be made stays, and the step is said
      # as stock says it (issue 261).
      copy_refused = ->(candidate : Delete::Candidate, error : Backup::CopyFailed) do
        if regular_path?(candidate.path)
          refuse_removal_copy(candidate.name, candidate.path, error)
        else
          refuse_copy(candidate.name, candidate.path, error)
        end
      end
      # A protecting rule's name is told as stock's generator says it (-vv).
      protecting = ->(candidate : Delete::Candidate) do
        if @server
          kind = candidate.directory? ? "directory" : "file"
          tell_peer("[generator] protecting #{kind} #{problem_text(candidate.name)} because of pattern #{problem_text(candidate.protects || "")}")
        end
        nil
      end
      counts = Delete.apply(deletions, options, report, backup: @backup, warn: refused,
        copy_refused: copy_refused, kept: kept, announce: deletion_announcer, interrupt: -> { @session.wire.check_stopped! },
        log: @log, counted: @counted_skips, protecting: protecting, backed_up: backed_up_notice,
        tops: scan_tops, told_top: deletion_top_teller)
      @deleted_total += counts.total
      @stats.count_deletions(counts) if in_stats
      @deletions_skipped += counts.skipped
      counts
    end

    # A stream whose lines go to the peer as `MSG_INFO` messages, one per line.
    private class InfoLines < IO
      def initialize(@wire : Wire)
        @line = IO::Memory.new
      end

      def write(slice : Bytes) : Nil
        slice.each do |byte|
          @line.write_byte(byte)
          next unless byte == '\n'.ord

          @wire.write_bytes(@line.to_slice, IOTag::Info)
          @wire.flush
          @line.clear
        end
      end

      def read(slice : Bytes) : Int32
        raise IO::Error.new("write only")
      end
    end

    # Whether a receiving server below protocol 29 prints its deletions for its
    # client. Stock's does when the client passed `-v`, a log format (`-i` and
    # `--out-format` both send one) or an `--info` level for deletions (`DEL` or
    # `ALL`, 1 or more): measured with rsync 3.5.0, `--delete` alone and `-n`
    # print nothing, `--info=nonreg` prints nothing, and `--info=del`,
    # `--info=name` or `-v` print the names.
    private def deletion_lines_asked? : Bool
      return true if @options.verbose > 0 || @options.out_format
      return false unless info = @options.info

      info.split(',').any? { |word| deletion_info_level?(word) }
    end

    # Whether one `--info` word asks for deletions: `DEL` or `ALL`, with no
    # level or a level above zero.
    private def deletion_info_level?(word : String) : Bool
      return false unless word.starts_with?("DEL") || word.starts_with?("ALL")

      level = word[3..]
      level.empty? || (level.to_i?.try { |number| number > 0 } || false)
    end

    # What a receiving server tells its client about each name it removes: the
    # name as a message (a directory's ends in a NUL byte where the client would
    # print a slash), from protocol 29, which is what a stock client's `-i` and
    # `-v` print `*deleting` and `deleting` from (measured; nothing below 29).
    private def deletion_announcer : Proc(Delete::Candidate, Nil)?
      return unless @server && @session.protocol >= 29 && @session.wire.multiplex_writes?

      ->(candidate : Delete::Candidate) do
        announce_deletion(candidate.name, candidate.directory?)
      end
    end

    # Whether the peer's reported I/O errors forbid deleting now.
    #
    # *late* is a `--delete-after` run's question: it also counts a file the
    # peer announced it would not send, unless the bits the peer reported say
    # that every such file was gone (measured at 30 and 31: stock deletes then,
    # and does not after a file it could not read). Before, during and delay
    # still delete after such a file.
    private def deletions_blocked?(late : Bool = false) : Bool
      absorb_wire_io_error

      return false if @options.ignore_errors
      return true if late && @not_sent > 0 && !vanished_only?
      return true if late && !@way_failures.empty?

      !(@peer_io_error & (FileList::IOERR_GENERAL | FileList::IOERR_DEL_LIMIT)).zero?
    end

    # Whether a `--delete-after` run has a skipped file, or one that failed its
    # digest and is being redone (a source cut short under its own answer is
    # that, and its read error is the general bit), and no general bit yet. The
    # vanished bit does not settle it: the bits are one word for the whole run,
    # so it can belong to another file while this one's general bit is still on
    # its way.
    private def why_pending?(redone : Bool) : Bool
      absorb_wire_io_error
      return false if @options.ignore_errors
      return false unless (@peer_io_error & FileList::IOERR_GENERAL).zero?

      @not_sent > 0 || redone
    end

    # Whether the peer's I/O-error bits say files vanished and nothing else
    # went wrong. A bit can trail its `MSG_NO_SEND` past the phase markers, so
    # the answer is final only once the goodbye has been read, which is why a
    # `--delete-after` run waits for it (#why_pending?). With no bit at all, or
    # the general one, a skipped file is an error.
    private def vanished_only? : Bool
      bits = @peer_io_error
      !(bits & FileList::IOERR_VANISHED).zero? && (bits & FileList::IOERR_GENERAL).zero?
    end

    # Takes in the `MSG_IO_ERROR` bits the wire has collected since the last
    # look.
    private def absorb_wire_io_error : Nil
      news = @session.wire.peer_io_error & ~@wire_io_seen
      return if news.zero?

      @wire_io_seen |= news
      @peer_io_error |= news
      @message_io_error = true unless (news & FileList::IOERR_GENERAL).zero?
      @vanished = true unless (news & FileList::IOERR_VANISHED).zero?
    end

    # Whether `--max-delete` stopped this run's deletions, which stock rsync
    # settles on exit 25 when nothing else failed.
    def delete_limit_reached? : Bool
      @deletions_skipped > 0
    end

    # Records the `IOERR_*` bitmask a sending peer put in the closing word of
    # its list, instead of stopping the transfer on it: stock rsync carries
    # on with what the list holds and settles its exit code on the bits — the
    # general bit counts as an error here (exit 23), and the vanished bit is
    # remembered on its own (exit 24 when nothing else failed). A peer that
    # stops the transfer at this point leaves the sender writing into a
    # closed end, which is the exit-12 the reference never produces.
    #
    # A chunked list's closing word is cumulative (`FileChunks#record_io_error`
    # ORs each chunk's bits into `list.io_error`), so the same bit arrives
    # again with every later chunk. Only a bit this side has not seen yet is a
    # new error; counting the word each time inflated #errors by one per chunk
    # for one general bit.
    private def record_io_error(errors : Int32) : Nil
      news = errors & ~@peer_io_error
      return if news.zero?

      @peer_io_error |= news
      @errors += 1 unless (news & FileList::IOERR_GENERAL).zero?
      @vanished = true unless (news & FileList::IOERR_VANISHED).zero?
    end

    # The rounds that follow the redo, each one closed by a marker the sender
    # answers, and then the goodbye. Protocol 29 adds the delay-updates round
    # and 31 the deletion round; the marker after the last of them is the
    # goodbye, which the sender reads and leaves unanswered.
    private def close_transfer(before_final : Proc(Nil)? = nil) : Nil
      flush_owner_lines
      delay_phase if @session.protocol >= 29
      # Only a server sender reports its totals (`handle_stats()` writes them
      # for `am_server && am_sender`), so only a client receiver has anything
      # to read here. A server receiver's peer is a client sender, which
      # reports nothing.
      read_peer_stats unless @server
      deletion_phase if @session.delete_phase?
      before_final.try &.call
      # Before the final request: a stock client stops reading after its own
      # goodbye, so a line sent after it is lost (measured at 29 to 31).
      announce_delete_limit
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
      report_stats_messages
    end

    # rsync's generator runs one more round at 29 for its delay-updates phase.
    # Nothing is left to do here, but the peer closes that round with a marker
    # of its own, and a side that stopped talking would leave it waiting.
    private def delay_phase : Nil
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
      expect_marker("the third phase")
    end

    # The round protocol 31 gives the generator's deletions. The report of what
    # was removed travels in front of the marker that ends it. `--force` alone
    # sends it too: what it removes to make way is counted (measured with stock
    # 3.5.0 at 31, pushing and pulling, with and without a removal and with -n;
    # without `--delete` or `--force` nothing is sent).
    private def deletion_phase : Nil
      @stats.write_delete_stats(@session.wire, @session.protocol) if deleting? || @options.force_delete
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
      expect_marker("the deletion phase")
    end

    # Reports what this side read and, from protocol 33, how many 4 KiB blocks
    # it touched: the two messages stock rsync's receiver child sends its
    # sender once the bytes are in place (`main.c`). Nothing on the sending
    # side acts on either, but the peer's own bookkeeping reads them, and a
    # protocol-33 sender knows to expect the pair.
    #
    # The byte count is a 64-bit integer, as stock's `MSG_STATS` payload is
    # (measured at protocol 32: an 8-byte message, tag 10, carrying the count
    # as a little-endian `int64`). A 32-bit field raised `OverflowError` once
    # the connection had read 2 GiB. Stock never speaks 33, so the width at 33
    # is this port's own choice, made to match the width stock uses at 32.
    private def report_stats_messages : Nil
      return unless @session.block_stats?

      read = Bytes.new(8)
      IO::ByteFormat::LittleEndian.encode(@session.wire.total_read, read)
      @session.wire.write_bytes(read, IOTag::Stats)

      blocks = Bytes.new(8)
      IO::ByteFormat::LittleEndian.encode(@stats.touched_blocks_4k, blocks)
      @session.wire.write_bytes(blocks, IOTag::BlockStats)
    end

    # Whether this transfer removes anything at all: a delete timing named on
    # the command line, or `--delete-excluded`, which the reference also reads
    # as a transfer that deletes.
    private def deleting? : Bool
      @options.del != DeleteMode::None || @options.del_excl
    end

    # What the list says that is not a name to write.
    #
    # An entry with no file type at all is a named source the sender does not
    # have, which only `--delete-missing-args` may ask anything of: it becomes a
    # deletion of the sink's own copy (#delete_missing, which runs where the
    # entry's removal falls in the order of work), and a peer that sent one
    # without the option is refused rather than obeyed — an entry that describes
    # no file is not a name this side is going to act on for anybody.
    #
    # `--prune-empty-dirs` then marks every directory that has nothing below it.
    # The entries stay in the list, because a wire index is a position in it and
    # the peer numbered that list; what changes is that nothing is created,
    # dressed or deleted because of a marked one.
    private def settle_list(list : FileList) : Nil
      list.entries.each { |entry| settle_missing(entry) }
      prune_empty_dirs(list) if @options.prune_empty
    end

    # Marks one entry as a missing argument or not, and refuses a peer's missing
    # argument it may not ask for (see #settle_list). A chunked list settles
    # each chunk's entries as the chunk arrives, because the chunk's own
    # removals and ways need the marks.
    private def settle_missing(entry : FileEntry) : Nil
      entry.missing = entry.mode_less?
      return unless entry.missing?

      unless @options.delete_missing_args
        raise ProtocolError.new("#{entry.name}: the peer asked for a deletion " \
                                "of a missing argument without --delete-missing-args")
      end
    end

    # Marks the directories `--prune-empty-dirs` leaves out: one survives when
    # something below it is not a directory, or a rule protects it, so a chain
    # of empty directories goes as a whole. The transfer root always survives,
    # which is what stock rsync 3.5.0 does with a source of empty directories
    # alone (measured: it lists and makes ".", and nothing else).
    private def prune_empty_dirs(list : FileList) : Nil
      kept = Set(Bytes).new
      list.entries.each do |entry|
        next if entry.missing?
        next if entry.directory? && !@rules.protects_empty_dir?(entry.name)

        bytes = entry.name.to_slice
        kept << bytes
        offset = 0
        while slash = bytes.index('/'.ord.to_u8, offset)
          kept << bytes[0, slash]
          offset = slash + 1
        end
      end

      list.entries.each do |entry|
        next unless entry.directory?
        next if entry.name == "."

        entry.pruned = true unless kept.includes?(entry.name.to_slice)
      end
    end

    # Deletes the sink's copy of a name the peer reported missing (called for each
    # such name, in list order, by #prepare_ways), which is `--delete-missing-args`:
    # "each missing argument will become a deletion request of the corresponding
    # destination file on the receiving side".
    # rsync's own limits come with it — a non-empty directory only goes under
    # `--force` or a delete timing, and a dry run removes nothing.
    #
    # A name the sink does not hold is not an error; there is nothing to delete.
    # A non-empty directory without `--force` or a delete timing is left as it
    # is and reported in stock's own words, with exit 0 rather than a counted
    # failure (issue 161).
    #
    # Every removal goes through #perform_deletions, so it spends the run's
    # `--max-delete` like any other and is reported the same way (issue 253).
    # Stock leaves these removals out of the `--stats` deletions unless `--force`
    # or a delete timing is given (measured at 27 to 31, push and pull: a name
    # `--delete-missing-args` alone removes is printed and counted against the
    # cap, but the count reads 0), so the same condition is passed on.
    #
    # A name a rule protects stays, and so does a directory a rule protects
    # with everything in it. Which rules count is the receiver's own list, as
    # for any deletion: a pulling client's own rules, and for a server the list
    # its client sent when `peer_sends_rules?`. A stock client sends no list
    # for this option alone, so a push without `--delete` removes a name its
    # client's protect rule names, as stock's server does (issue 232).
    private def delete_missing(entry : FileEntry) : Nil
      in_stats = @options.force_delete || deleting?
      path = path_for(entry)
      info = File.info?(path, follow_symlinks: false)
      return unless info

      guard_parents!(entry.name)
      return if Delete.protected?(entry.name, info, @rules, @options, false, backup_protect)

      if info.directory? && !info.symlink?
        delete_missing_directory(entry, path, in_stats)
        return
      end

      perform_deletions([Delete::Candidate.new(entry.name, path, false)], in_stats)
    rescue File::Error
      # A name that would not go is a counted error, which is how every other
      # removal here reports one.
      @errors += 1
    end

    # The directory a missing argument names: removed when empty, removed with
    # its contents under `--force` or a delete timing, and otherwise left with
    # rsync's own answer for a non-empty directory (which a dry run gives too).
    #
    # The contents are the candidates `Delete.scan_replaced` finds, children
    # before parents and in the order `--max-delete` counts them, and the
    # directory itself goes last. It is a `top` candidate: stock names a
    # directory it cannot empty because of the cap and does not count it, which
    # is what #perform_deletions does with a top directory. When something below
    # is kept (a rule protects it), the directory stays and is named.
    private def delete_missing_directory(entry : FileEntry, path : String, in_stats : Bool) : Nil
      unless @options.force_delete || deleting? || Dir.empty?(path)
        report_kept_directory(entry.name)
        return
      end

      candidates, kept = Delete.scan_replaced(path, entry.name, @rules, @options,
        backup: backup_protect, trouble: delete_trouble, protocol: @session.protocol)
      if kept
        perform_deletions(candidates, in_stats)
        report_kept_directory(entry.name)
      else
        candidates << Delete::Candidate.new(entry.name, path, true, top: true)
        perform_deletions(candidates, in_stats)
      end
    end

    # `-vv` names the scan of a before- or after-run as `deleting in NAME`, once
    # for each top-level directory the list names (`.` for the transfer root),
    # in the list's order, whether or not anything is found, at every protocol
    # (measured with rsync 3.5.0 as a push at 27, 29, 30 and 31). The name is
    # the directory's own (`deleting in d` for a listed `d`). `--delete-during`
    # and `--delete-delay` never do. The removals of each pass are told after
    # its name (see Delete.apply); a blocked run tells all of them here.
    private def announce_deletion_tops : Nil
      return unless @server && @options.verbose > 1

      @scan_tops.each { |top| tell_deletion_top(top) }
    end

    private def deletion_top_teller : Proc(String, Nil)?
      return unless @server && @options.verbose > 1

      ->(top : String) do
        tell_deletion_top(top)
        nil
      end
    end

    private def tell_deletion_top(top : String) : Nil
      InfoLines.new(@session.wire).puts("deleting in #{top}")
    end

    # Tells a stock client's sender that this side removed `name`, the message
    # its own `-i` and `-v` print `*deleting` from: a directory's name ends in
    # a NUL byte where the client would print a slash (measured).
    private def announce_deletion(name : String, directory : Bool) : Nil
      return unless @server && @session.protocol >= 29 && @session.wire.multiplex_writes?

      text = directory ? "#{name}\0" : name
      @session.wire.write_bytes(text.to_slice, IOTag::Deleted)
      @session.wire.flush
    end

    # The copies this transfer keeps, or nil when the caller asked for none.
    # The sink has to be settled first, because a `--backup-dir` that is not
    # absolute hangs off it.
    private def build_backup : Backup?
      backup = Backup.for(@options, @sink)
      backup.try do |scheme|
        # A backup directory that is not one is refused here, before anything
        # is written (issue 262).
        scheme.check_directory!
        # The receiving server says which backup directory it uses, at `-vv`
        # and before any file line (stock does the same; a pull's client does
        # not, so only the server tells it).
        scheme.named_line.try { |line| tell_peer(line) } if @server && @options.verbose > 1
        scheme.dress = ->(name : String) { backup_dress(name) }
        # A copy of a file keeps the owner and group of the file it copies, as
        # stock's does (issue 204): the old file's ids, by the rules that
        # decide what a landed name is given.
        scheme.owner = ->(held : FileStat::Info) { backup_ids(nil, held) }
      end
      backup
    end

    # The `--backup-dir` check of a listing (issue 262). A listing never settles
    # the destination, and stock looks the name up as it was given, from the
    # directory the process runs in (measured: with `--list-only` a relative
    # name inside the destination is not seen, one in the working directory is).
    # So the check resolves against the working directory. A run that names no
    # backup directory, with or without `-b`, makes no system call here.
    private def check_listing_backup! : Nil
      return unless @options.backup_dir

      Backup.for(@options, Dir.current).try(&.check_directory!)
    end

    # How a directory the backup directory has to make is dressed (issue 70),
    # as stock dresses it. Under `-p` that is the list's mode, unless the owner
    # or group the list names is refused, which leaves the sink's own mode
    # (issue 255). Otherwise it is the sink's mode now, with the one a run opened
    # up counting as opened. The owner and group follow `-o` and `-g` by the same
    # rules as a landed name (#apply_owner), and the list supplies them when the
    # directory is in it.
    private def backup_dress(name : String) : Backup::Dress?
      path = path_for_name(name)
      held = FileStat.of?(path)
      return unless held && held.directory?

      entry = @backup_dirs[fold_name(name)]?
      uid, gid = backup_ids(entry, held)
      sent = entry && @options.preserve_perms? && !dir_owner_refused?(entry, path, uid, gid, held)
      mode = entry && sent ? entry.mode : held.permissions
      # `rwx` for the owner is added so a copy can be put in the directory, but
      # not under `--super`: stock never adds it there, so a `555` directory
      # stays `555` and takes no copy (issue 259, measured).
      mode |= 0o700_u32 unless super_directory?
      {mode, uid, gid}
    end

    # Whether the owner or group the list names for a directory of the sink is
    # refused. The closing pass asks for it, which is after the copies are made,
    # so without an answer yet it is asked for here, as stock's generator has by
    # then. A refusal is not said here: the closing pass meets it again and says
    # it in its place.
    private def dir_owner_refused?(entry : FileEntry, path : String, uid : UInt32,
                                   gid : UInt32, held : FileStat::Info) : Bool
      settled = @owner_settled[entry.name]?
      return !settled unless settled.nil?
      return false if (uid == NO_ID && gid == NO_ID) || owner_held?(uid, gid, held)

      !LibC.lchown(path, uid, gid).zero?
    end

    # The owner and group a backup directory or a copy of a file is given: those
    # of the list's directory or, without one, of the sink's (for a copy, of the
    # file it copies), by `-o` and `-g` and the rules of #apply_owner.
    private def backup_ids(entry : FileEntry?, held : FileStat::Info) : {UInt32, UInt32}
      return {NO_ID, NO_ID} if @options.fake_super

      privileged = @options.super_work?
      uid = entry ? entry.uid : held.uid
      gid = entry ? entry.gid : held.gid
      {@options.preserve_uids? && privileged ? uid : NO_ID,
       @options.preserve_gids? && (privileged || Permissions.in_group?(gid)) ? gid : NO_ID}
    end

    # A name as the backup scheme folds it: no empty or `.` component.
    private def fold_name(name : String) : String
      name.split('/').reject { |part| part.empty? || part == "." }.join('/')
    end

    # The scheme a delete scan has to keep copies out of, or nil when this run
    # protects nothing.
    #
    # rsync adds a `P *<suffix>` rule to the end of the filter list for an
    # in-place scheme, and only for a run that deletes and does not say
    # `--delete-excluded`; a `--backup-dir` writes no suffix into the sink and
    # so needs no rule. A receiver does not send the rule: a stock client
    # receiver's list never carries it (measured on pulls), and this port's
    # client receiver writes its list the same way. A client sender that pushes
    # does put it on its own list for a stock receiver (`Sender#copy_protection`,
    # issue 169), and the receiver that gets that list applies it as any other
    # rule. Protection is what the scan below needs, so the scan applies it
    # itself, whichever side sent the list.
    private def backup_protect : Backup?
      return unless deleting?
      return if @options.del_excl

      @backup
    end

    # Whether the sending peer sent a filter list of its own. A client sender
    # sends one when the receiving side wants it, which is what rsync's
    # `receiver_wants_list` decides on both ends: a delete transfer asks for
    # it, and `--delete-excluded` below protocol 29 does not, because there
    # the sender has already dropped what the rules hide.
    private def peer_sends_rules? : Bool
      # `--prune-empty-dirs` is the third case, and the only one that is not a
      # delete: the emptiness is judged after the rules, so a receiving server
      # told `-m` reads the client sender's list before it reads the file list
      # (rsync's `receiver_wants_list = prune_empty_dirs || delete_mode …`, on
      # the sending side of the pair; the same flag is what tells this side to
      # expect it).
      return true if @options.prune_empty && !deleting?
      return false unless deleting?
      return false if @options.del_excl && @session.protocol < 29

      true
    end

    # Absolute filter rules on the receiving side resolve against the sink's
    # root, the tree whose names this side checks and deletes.
    private def settle_rules_base : Nil
      @rules.base = @sink unless @sink.empty?
    end

    # The sink with the frame the rest of this class expects: no trailing
    # slash, and a root that is still a root.
    private def fold_sink(path : String) : String
      folded = path.rstrip('/')
      folded.empty? && !path.empty? ? "/" : folded
    end

    # Resolves the destination the transfer was given, the way rsync's
    # `get_local_name()` does once the file list is in hand: a server's is the
    # path its peer named, a client's the sink its caller named, and the same
    # rules settle both. Three answers, all decided by what is at the path and
    # how many entries the list holds:
    #
    # * an existing directory is the sink itself, and the names land inside;
    # * a path that has to become a directory — because the list holds more
    #   than one entry or the argument ended in a slash — is made here and is
    #   the sink;
    # * anything else is a name for a transfer of one entry, so its directory
    #   is the sink and the entry takes the name.
    #
    # `--mkpath` is the one thing that runs before any of that: a destination
    # that is not there has its missing components made first, so the three
    # answers above are reached with a destination that exists.
    #
    # A peer that named a file where the list needs a directory is refused
    # rather than having its entries scattered over a name it called a file.
    private def resolve_destination(list : FileList) : Nil
      dest = @dest || @sink
      path = dest.empty? ? ServerArgv::DOT : dest
      trailing = path.ends_with?('/')

      # A single entry with no directory part of its own is the one shape a
      # destination can name: a longer name describes a tree the destination
      # is a directory of, whatever the argument was called. An existing file
      # at that name is replaced, which is what rsync does with the same
      # shape; a directory under a name the peer called a file is refused
      # instead of being scattered over it.
      single = list.entries.size == 1 && !list.entries.first.name.includes?('/')
      # `--mkpath` runs before any of that, because whether the destination is
      # a directory is exactly what the three answers below ask: making it is
      # what turns a missing name into the sink. Which components it makes is
      # the reference's own rule — a list of one entry whose argument does not
      # end in a slash names a *file*, so only the directories above it are
      # made, and every other shape is a directory of the transfer.
      make_destination_path(path, whole: list.entries.size > 1 || trailing,
        mode: root_creation_mode(list)) if File.info?(path).nil?

      info = File.info?(path)
      if info.try(&.directory?)
        @sink = fold_sink(path)
      elsif single && !trailing
        name_the_single_entry(list, path, info)
      elsif info && list.entries.size > 1
        raise DestinationNotDirectory.new("destination must be a directory when copying more than 1 file")
      else
        make_sink_directory(path, info, root_creation_mode(list))
      end
    end

    # The destination names the one entry the list holds, so its directory is
    # the sink and the entry takes the name it was given. A directory arriving
    # under a name that is an existing file is refused rather than written
    # over it.
    private def name_the_single_entry(list : FileList, path : String, info : File::Info?) : Nil
      if info && list.entries.first.directory?
        raise ProtocolError.new("#{path}: cannot overwrite a non-directory with a directory")
      end

      @sink = fold_sink(parent_of(path))
      name_single_entry(list, File.basename(path))
    end

    # The destination has to become a directory of the transfer: more than one
    # entry arrives, or the argument ended in a slash. A path that is already
    # something else is a list this side cannot lay out.
    #
    # Only the last component is made — a longer path is what `--mkpath` is for,
    # and without it rsync refuses the run rather than inventing the directories
    # above the one it was given (`mkdir … failed: No such file or directory`,
    # its exit 11). A dry run makes nothing, which is rsync's own `do_mkdir`.
    private def make_sink_directory(path : String, info : File::Info?, mode : UInt32) : Nil
      raise ProtocolError.new("#{path}: the destination is not a directory") if info

      if @options.dry_run.disabled?
        reaching_destination { Dir.mkdir(fold_sink(path), mode.to_i) }
        @root_created = true
      end
      @sink = fold_sink(path)
      report_created(path)
    end

    # The destination is made and named as `created directory PATH` by the
    # receiving side, at every protocol, dry run or not, with the path as it was
    # given and no trailing slash. A server tells its client; a client prints
    # it to its itemized output (`-i`), which is where stock's client prints it
    # (measured with rsync 3.5.0, a pull with `-i` and with `-v`, and a push's
    # server at 27, 29, 30 and 31). It is named under `-v` or `-i` (`--info=name`
    # too), and not under `-q`, `--out-format` without `%i` or `--log-file`
    # alone.
    private def report_created(path : String) : Nil
      return unless created_lines_asked?

      tell_peer("created directory #{problem_text(path.rstrip('/'))}")
    end

    # Whether the receiving side names what it creates: `-v`, `--info=name`, or
    # an itemized format with `%i`.
    private def created_lines_asked? : Bool
      @options.verbose > 0 || @options.info_level("NAME") > 0 || itemized_here?
    end

    # Whether the itemized output this side prints holds `%i`. A server's is the
    # format its client gave; a client prints its own (`print_items`), whose
    # format is `--out-format` or the default `%i %n%L` that `-i` means.
    private def itemized_here? : Bool
      return @options.itemizing? if @server
      return false unless @itemize_io

      LogFile::Format.parse(@options.out_format || LogFile::DEFAULT_FORMAT,
        "--out-format").has?('i')
    end

    # `-vv` says at the start of the generator whether the delta transfer is on,
    # before any name (measured: `delta-transmission enabled`, and `disabled for
    # local transfer or --whole-file` under `-W`). Only `-v` counts, not
    # `--info=name2`.
    private def announce_delta_transfer : Nil
      return unless @options.verbose > 1

      tell_peer(@options.whole_file ? "delta-transmission disabled for local transfer or --whole-file" : "delta-transmission enabled")
    end

    # `--mkpath`: makes the destination a caller named, and nothing else.
    #
    # The components made are the ones between an existing directory and that
    # path — `mkdir -p` over the caller's own destination — so no name a peer
    # chose inside the transfer ever becomes a path component of this side's.
    # Two rules come from stock rsync 3.5.0's `get_local_name()`, measured:
    #
    # * with a single entry and no trailing slash the destination *is* the
    #   file, so only the directories above it are made (`--mkpath` of
    #   `host:a/b/c` makes `a/b` and leaves `c` to the transfer);
    # * otherwise the path is a directory of the transfer, so the whole of it
    #   is made.
    #
    # A destination with no directory part at all is left alone: there is
    # nothing to make, which is rsync's own condition on the same argument, and
    # a dry run makes nothing either — rsync's `do_mkdir` is a no-op there. A
    # component that exists as something other than a directory is an error
    # rather than something to replace, so `Dir.mkdir_p`'s refusal stands and
    # reaches the caller as the local file error it is (rsync's exit 11).
    private def make_destination_path(path : String, whole : Bool, mode : UInt32) : Nil
      return unless @options.mkpath

      shown = (whole ? path : parent_of(path)).rstrip('/')
      target = fold_sink(whole ? path : parent_of(path))
      return if target.empty? || target == ServerArgv::DOT || File.directory?(target)

      count = missing_directories(target)
      make_destination(target, whole, mode) if @options.dry_run.disabled?
      report_made_directories(count, shown)
    end

    # Makes what `--mkpath` asks for. Only the last component can be the transfer
    # root; the ones above it are made as `mkdir -p` makes them.
    private def make_destination(target : String, whole : Bool, mode : UInt32) : Nil
      if whole
        reaching_destination { create_path(target, mode) }
        @root_created = true
      else
        reaching_destination { Dir.mkdir_p(target) }
      end
    end

    # Runs a step that makes or reaches a directory the destination needs. The
    # file system's refusal becomes a `LocalFileError`, so the status is rsync's
    # RERR_FILEIO whichever role made the call.
    private def reaching_destination(& : -> Nil) : Nil
      yield
    rescue error : File::Error
      raise LocalFileError.new("a local file could not be reached: #{error.message}")
    end

    # Makes the directory a caller's destination names and the directories
    # above it, the last one with *mode* (the root's creation mode).
    private def create_path(path : String, mode : UInt32) : Nil
      Dir.mkdir_p(File.dirname(path))
      Dir.mkdir(path, mode.to_i)
    end

    # The mode the transfer root is made with: its work mode (#directory_work_mode)
    # less what its owner may not keep, and the default permissions when the root
    # is not in the list (`mkdir`'s own). The owner is settled afterwards
    # (#settle_created_root), which sets the work mode when it is accepted.
    private def root_creation_mode(list : FileList) : UInt32
      root = list.entries.find { |entry| entry.name == "." && entry.directory? }
      work = root.try { |entry| directory_work_mode(entry) }
      return @default_perms unless work

      work & (@default_perms | 0o700_u32)
    end

    # The transfer root this run has just made: its work mode once its owner is
    # accepted, and the default permissions, as `mkdir` gives a directory, when
    # the owner is refused (what a refused root keeps, as stock's).
    private def settle_created_root(entry : FileEntry, path : String) : Nil
      return unless @root_created

      if @owner_settled[entry.name]? == true
        apply_work_mode(entry, path)
      else
        change_mode(entry, path, @default_perms)
      end
    end

    # How many directories a `--mkpath` of *target* makes: the components below
    # the nearest one that is there already.
    private def missing_directories(target : String) : Int32
      count = 0
      current = target
      until current.empty? || current == "/" || File.info?(current)
        count += 1
        current = File.dirname(current)
      end
      count
    end

    # Stock's line for the directories `--mkpath` made, `created N directories
    # for PATH` (or `created 1 directory for PATH`), named under the same
    # condition as `created directory` (measured with rsync 3.5.0: `-v` or `-i`,
    # a dry run too, nothing for `-a` alone or `--out-format=%n`).
    private def report_made_directories(count : Int32, shown : String) : Nil
      return unless count > 0 && created_lines_asked?

      noun = count == 1 ? "directory" : "directories"
      tell_peer("created #{count} #{noun} for #{problem_text(shown)}")
    end

    # The one entry a destination can name, renamed to the name it was given.
    # Only the name the peer chose for the bytes changes; the entry itself is
    # the transfer.
    private def name_single_entry(list : FileList, name : String) : Nil
      entry = list.entries.first
      return if entry.name == name

      entry.name = name
    end

    # The directory a destination path lives in, spelled so the empty prefix
    # of a bare name is the current directory rather than nothing at all.
    private def parent_of(path : String) : String
      parent = File.dirname(fold_sink(path))
      parent.empty? ? ServerArgv::DOT : parent
    end

    # The sending side closes with how much it wrote, how much it read and the
    # size of the whole transfer, ported from `sess_stats_send()`. Only a
    # server sends them, which at this protocol means the sender of a pull.
    # Protocol 29 adds the two file-list times to the same message.
    private def read_peer_stats : Nil
      @stats.peer_sent = @session.wire.read_varlong30(3, @session.protocol)
      @stats.peer_received = @session.wire.read_varlong30(3, @session.protocol)
      @session.wire.read_varlong30(3, @session.protocol) # the sender's own total size
      return if @session.protocol < 29

      @stats.file_list_build_ms = @session.wire.read_varlong30(3, @session.protocol)
      @stats.file_list_xfer_ms = @session.wire.read_varlong30(3, @session.protocol)
    end

    # Tells the statistics what this run is: the protocol the peers settled on,
    # that this side received the list, and the note the summary ends with. A
    # dry run and a batch-only run make no change, and say so on the summary.
    private def settle_stats : Nil
      @stats.protocol = @session.protocol
      @stats.sending = false
      @stats.summary_note = if @options.dry_run.full?
                              " (DRY RUN)"
                            elsif @options.only_write_batch
                              " (BATCH ONLY)"
                            else
                              ""
                            end
    end

    # What one round of requests shares between the fiber that writes them and
    # the one that reads their answers: the indexes asked for and not yet
    # answered, and a nudge for the reader when it has gone to sleep on an
    # empty queue. A request enters the set before its bytes go out, so an
    # answer can never arrive ahead of the bookkeeping that validates it.
    #
    # The two fibers run at the same time, on the workers of the parallel
    # execution context Crystal starts by default, so the set is only ever
    # touched under the lock that guards it. An unguarded `Set` shared between
    # two threads corrupts as it grows: a still-waiting index goes missing and
    # its answer is then refused as one this side never asked for, or a slot
    # never added shows up and is waited on forever.
    class Requests
      @pending = Set(Int32).new
      @lock = Mutex.new

      def initialize
        @nudge = Channel(Nil).new(1)
        @finished = false
        @error = nil
      end

      # Registers one request, before it is written.
      def asked(index : Int32) : Nil
        @lock.synchronize { @pending.add(index) }
      end

      # Whether an index has been asked for and not yet answered.
      def waiting?(index : Int32) : Bool
        @lock.synchronize { @pending.includes?(index) }
      end

      # Takes one answered index out of the set and reports whether it was
      # still waiting. An answer to an index that is not is a peer answering
      # something this side never asked for, or answering one thing twice.
      def answered?(index : Int32) : Bool
        @lock.synchronize { @pending.delete(index) }
      end

      # Whether anything asked for is still unanswered.
      def outstanding? : Bool
        @lock.synchronize { !@pending.empty? }
      end

      # The indexes still waiting for an answer, so a phase that ends without
      # them can record each one as an entry that did not land (issue 85).
      def waiting_indexes : Array(Int32)
        @lock.synchronize { @pending.to_a }
      end

      # How many requests are still waiting for their answer.
      def waiting : Int32
        @lock.synchronize { @pending.size }
      end

      # One request is on the wire. The reader is woken if it is asleep; a
      # nudge already waiting carries the same news, and the set is what the
      # reader consults when it wakes, so this never blocks the writer.
      def sent : Nil
        select
        when @nudge.send(nil)
        else
          # Already queued; the reader will see the set when it takes it.
        end
      end

      # The writer's last word: why it stopped, or nil when it wrote every
      # request it set out to.
      def finish(error : Exception?) : Nil
        @lock.synchronize do
          @error = error
          @finished = true
        end
        @nudge.close
      end

      def finished? : Bool
        @lock.synchronize { @finished }
      end

      def error : Exception?
        @lock.synchronize { @error }
      end

      # Sleeps until another request goes out or the writer is done.
      def wait : Nil
        @nudge.receive
      rescue Channel::ClosedError
        # The writer is done; its queue is the caller's to look at again.
      end

      # Sleeps until the writer is done, whatever it has left to say.
      def join : Nil
        until finished?
          wait
        end
      end
    end

    # Writes one round of requests and reads the answers to them at the same
    # time, on two fibers: rsync's generator writes requests while a separate
    # receiver child reads answers, and one process doing both has to keep the
    # two directions moving at once. A batch written whole and read afterwards
    # fills both pipes of a busy peer and parks both ends — a pull of a few
    # thousand files, or of a handful of large ones whose requests carry every
    # block checksum, used to end that way.
    #
    # The writer owns the wire for the length of the exchange: a per-file
    # success report is held back until it is done, so no message is ever half
    # of one fiber's and half of another's. A writer that cannot finish closes
    # the stream, which is what wakes a reader that would else wait for answers
    # that will never come.
    private def exchange_requests(&write : Requests ->) : Array(Int32)
      run_exchange(->(requests : Requests) { write.call(requests) },
        ->(requests : Requests) { collect_files(requests) })
    end

    # Writes one round of requests from a fiber while this fiber runs `collect`
    # over them: the exchange the normal round and a redo share, differing only
    # in what the answers are collected into. The writer owns the wire for the
    # length of the exchange (see #exchange_requests), and the success reports
    # collected meanwhile wait their turn in the same held queue.
    private def run_exchange(write : Requests ->, collect : Requests -> Array(Int32)) : Array(Int32)
      requests = Requests.new
      held = @held_reports = [] of Int32
      # The writer pushes what it writes, at the end of every message, so a
      # read on this fiber leaves the shared buffer alone (Wire#writes_owned?):
      # two fibers moving one buffer at once lose or repeat bytes mid-message.
      @session.wire.writes_owned = true
      failed = begin
        spawn do
          error = nil
          begin
            write.call(requests)
            @session.wire.flush
          rescue ex
            error = ex
            @session.wire.close rescue nil
          end
          requests.finish(error)
        end

        begin
          collect.call(requests)
        rescue error
          @session.wire.close rescue nil
          requests.join
          writer = requests.error
          # The writer closes the stream to wake a reader waiting for answers
          # that will never come, so a stream failure here is often its reason
          # arriving late. A refusal this side made stands on its own.
          raise error unless writer && stream_failure?(error)

          raise writer
        end
      ensure
        requests.join
        @held_reports = nil
        @session.wire.writes_owned = false
      end
      if error = requests.error
        raise error
      end

      held.each { |index| @session.wire.write_int(index, IOTag::Success) }
      failed
    end

    # The success reports held back while an exchange's writer owned the wire,
    # once that writer is done and the reports are this fiber's to send. The
    # redo's collection reports a file it landed on the way through that same
    # queue, so the flush is the exchange's to make and not the normal round's
    # alone.
    private def held_reports_flush : Nil
      return unless held = @held_reports

      held.each { |index| @session.wire.write_int(index, IOTag::Success) }
    end

    # Whether an error is one of the stream's own, which a writer that closed
    # it can be the real reason behind.
    private def stream_failure?(error : Exception) : Bool
      error.is_a?(IO::Error) || error.is_a?(StreamError)
    end

    # Reads the answers to the requests that were sent, and reports the indexes
    # whose bytes did not survive their checksum.
    private def collect_files(requests : Requests) : Array(Int32)
      failed = [] of Int32
      # The entries that asked for their attributes alone are answered in the
      # same round, so the loop runs until both queues are empty: a report that
      # arrived last would otherwise be read as the round's closing marker.
      collect_answers(requests, failed)
      failed
    end

    # The answer loop itself: everything the round asked for, answered in the
    # order the peer chose, until nothing is left waiting.
    #
    # An answer is only good for a file this side really asked for: the index
    # has to name an entry this side holds, it has to name a regular file, and
    # it has to be one of the requests still waiting for its bytes. Crystal
    # reads a negative index from the end of an array, so a peer answering `-2`
    # would otherwise be handed a file nobody named and overwrite one that
    # `--ignore-existing` or `--update` promised to leave alone; a directory
    # index would reach the rename and the symlink calls.
    private def collect_answers(requests : Requests,
                                failed : Array(Int32)) : Nil
      reports = 0

      until requests.finished? && !answers_outstanding?(requests)
        # A dry run's echo still owed (see #echoes_owed?) counts as an answer to
        # read: nothing else takes it off the wire while the writer runs. Left
        # there, the echoes fill the pipe back to the peer, the peer stops taking
        # our requests, and the writer blocks behind it (issue 202).
        unless answers_outstanding?(requests) || echoes_owed?
          # Nothing asked for is unanswered, so there is no answer to read and
          # the round's marker is not this loop's to take. Asleep here, the
          # writer's next request going out (or its end) is what wakes this.
          requests.wait
          next
        end

        index = read_answer_index_or_no_send { |skipped| settle_no_send(skipped, requests) }
        # A no-send settled a request instead of answering one, so what is
        # still waiting is looked at again before the next read.
        next unless index
        if index == Wire::NDX_DONE
          # A sender below protocol 30 that cannot read a file leaves it
          # unanswered and counts an error instead of ending the transfer, so
          # the end of the phase turns up where an answer would have been.
          # Whatever is still pending at that point is what it gave up on, and
          # each one is an entry that did not land (issue 85).
          pending = requests.waiting_indexes
          pending.each { |waiting| note_unanswered(waiting) }
          count_unanswered(pending.size)
          @marker_seen = true
          break
        end

        entry = entry_at(index)
        flags, link = read_answer_flags
        # `-X`: the answer carries the values this side's own report asked for,
        # and they have to be in hand before the file's bytes are applied.
        read_xattr_answer(entry, index, flags)
        # An answer for something this side is not receiving data for is the
        # peer's report of it, and carries its change flags alone. The index
        # after it is the next answer, so both have to come off the wire in
        # order. Each one is a frame a hostile peer could stream forever
        # without ever answering, so they are counted: the peer can have one
        # report per entry it holds.
        if reported_only?(flags)
          recorded_link(entry, index, link, requests)
          @xattr_answered << index
          @echoes_owed.sub(1_i64)
          reports += 1
          if reports > entry_limit + 1
            raise ProtocolError.new("peer sent #{reports} reports without the files they answer")
          end
          next
        end

        unless entry
          raise ProtocolError.new("peer answered unknown file index #{index}")
        end

        unless entry.regular?
          raise ProtocolError.new("peer answered #{entry.name}, which is not a regular file")
        end
        claim_answer(entry, index, requests)

        case answer_landing(entry, index)
        in .landed?              then report_success(index, entry)
        in .redo?                then failed << index
        in .failed?, .untouched? then nil
        end
      end
    end

    # Claims one data answer for a pending request, or for an index a replayed
    # recording's generator answered ahead of the request. A live peer's answer
    # for something this side did not ask for is refused, and a batch answer
    # that arrives twice is refused as well.
    private def claim_answer(entry : FileEntry, index : Int32,
                             requests : Requests) : Nil
      asked = requests.answered?(index)
      unless @session.batch?
        return if asked

        raise ProtocolError.new("peer answered #{entry.name}, which was not asked for")
      end
      unless @replayed.add?(index)
        raise ProtocolError.new("peer answered #{entry.name} twice")
      end
      prepare_replayed_entry(entry) unless asked
    end

    # Whether an entry is still owed its attribute values: a report-only
    # request with no answer yet. What arrived is recorded apart from the
    # transfer-wide deferred set — a chunked pull collects one window at a time
    # and the next window has to find the previous windows' unanswered reports
    # here too — while #apply_reported_xattrs still finds every deferred entry.
    #
    # The deferred set is written by the fiber that writes the requests while
    # this one reads answers, so it is looked at under the lock that guards it.
    private def awaiting_xattrs? : Bool
      @share_lock.synchronize do
        @xattr_deferred.any? { |index| !@xattr_answered.includes?(index) }
      end
    end

    # Whether the round still has an answer coming: a request with no answer
    # yet, or a report-only request whose attribute values have not arrived.
    private def answers_outstanding?(requests : Requests) : Bool
      requests.outstanding? || awaiting_xattrs?
    end

    # Whether this run is a receiving server recording with `--only-write-batch`:
    # the peer's sender writes a file's bytes into its own recording and not
    # onto the wire, so an answer that asked for a file carries no data after
    # its flags (see #answer_landing).
    private def answers_without_bytes? : Bool
      @server && !@options.only_write_batch.nil?
    end

    # What one data answer does to its file, once its claim is settled. The
    # bytes of an answer are received, except in a receiving server of a
    # `--only-write-batch` run: its sender keeps the sum head, the tokens and the
    # digest for the recording it writes, so nothing is read, written or
    # reported here (`Landing::Untouched`).
    private def answer_landing(entry : FileEntry, index : Int32) : Landing
      return Landing::Untouched if answers_without_bytes?

      receive_file(entry, index)
    end

    # Whether the peer still owes the echo of a request written without a
    # transfer (see #collect_answers). Only a receiving server's full dry run
    # writes those for names nothing is pending on, and its sender always
    # echoes them; a replayed recording or a pull's attribute request may never
    # be echoed, so waiting for one there would wait for ever.
    private def echoes_owed? : Bool
      @server && @options.dry_run.full? && @echoes_owed.get > 0
    end

    # The entry a wire index names. One list's index is a position in the list
    # this side sorted into the sender's order; a chunked list's is arrival
    # order in the one space every chunk shares.
    private def entry_at(index : Int32) : FileEntry?
      chunks = @chunks
      return chunks.entry_at(index) if chunks

      list = @list
      list ? list.entry_at(index) : nil
    end

    # How many entries this side holds, however the list arrived.
    private def entry_limit : Int32
      chunks = @chunks
      return chunks.entries.size if chunks

      @list.try(&.entries.size) || 0
    end

    # A report a replayed recording sends for a regular file with no data, which
    # names a leader, is the recording's own link: stock's `hf NAME => LEADER`.
    # It is that file's answer whether the file was asked for (a request in the
    # window waiting on it) or came ahead of its request, so the request is
    # settled here and the link is made at the end (#recorded_groups).
    private def recorded_link(entry : FileEntry?, index : Int32, link : String?,
                              requests : Requests?) : Nil
      # An empty name is stock's word for a link made to an alternate basis
      # directory's file, which names no member of the group.
      return if link.nil? || link.empty?
      return unless entry && entry.regular? && @session.batch?

      requests.try(&.answered?(index))
      @replayed << index
      @recorded_links[entry.name] = link
    end

    # The groups of a whole chunked list at the end of the run, as a replayed
    # recording settles them (#recorded_groups).
    private def final_links(list : FileList) : HardLinks
      recorded_groups(elect_leaders(HardLinks.build(list)))
    end

    # The groups a replayed recording settled. A name it sent data for holds its
    # file, so it is no follower, and a name it reported as a link follows the
    # leader its report named. A chunked election cannot tell which member of a
    # group carries the data when the leader is in a later chunk (it takes the
    # last member it has seen), so the recording's own answers outrank it.
    #
    # The leader's name is the recording's word, unlike the names of the list,
    # which were checked as they were read. One that is no member of a group of
    # this list is refused: `../x` would link a file outside the destination.
    private def recorded_groups(links : HardLinks) : HardLinks
      return links if @recorded_links.empty?

      @recorded_links.each do |name, leader|
        next if links.member(leader)

        raise ProtocolError.new("the recording links #{name.inspect} to #{leader.inspect}, " \
                                "which is not in a hard-link group of its file list")
      end

      replayed = @replayed.compact_map { |index| entry_at(index).try(&.name) }.to_set
      followers = links.followers.reject { |name, _| replayed.includes?(name) }
      followers.merge!(@recorded_links)
      HardLinks.new(followers, links.members, links.irregular)
    end

    # The change flags an answer carries, and the name its XNAME field gives:
    # a protocol-29 answer has its own word, and below that the wire says
    # nothing and every answer is a file this side asked for.
    private def read_answer_flags : {UInt16, String?}
      return {ITEM_TRANSFER, nil} unless @session.protocol >= 29

      read_answer_attrs
    end

    # The change flags an answer carries at protocol 29, plus the two fields
    # they can promise: a byte naming the basis the delta came from and a
    # short string naming it. Neither changes what this side does with the
    # answer, but both have to be read or the next index is read out of their
    # middle. The short string is kept: a replayed recording names a link's
    # leader in it (#recorded_link).
    private def read_answer_attrs : {UInt16, String?}
      flags = @session.wire.read_short
      @session.wire.read_byte unless (flags & ITEM_BASIS_TYPE_FOLLOWS).zero?
      xname = (flags & ITEM_XNAME_FOLLOWS).zero? ? nil : String.new(@session.wire.read_vstring)
      {flags, xname}
    rescue IO::EOFError
      raise ProtocolError.new("peer stopped answering in the middle of an answer")
    end

    # One answer's index, with a peer that falls silent turned into the
    # protocol error it is: the transfer cannot finish without the file it
    # asked for, and a bare end of stream would report that as a transport
    # fault rather than a peer that never answered.
    #
    # A deletion report is not an index at all: a server sender echoes the
    # counts this side sent it (`read_ndx_and_attrs()`), so the report has to
    # be consumed wherever an index is expected or the next one is read out of
    # its middle.
    #
    # A caller with nothing waiting for a file's bytes has no use for a
    # no-send message either, so one arriving here is refused: it can only
    # name a file nobody is waiting for.
    private def read_answer_index : Int32
      read_answer_index_or_no_send do |index|
        raise ProtocolError.new(
          "peer reported file index #{index} as not sent, which nothing is waiting for")
      end || raise ProtocolError.new("peer stopped answering before every requested file was sent")
    end

    # The same read for a caller that is waiting for files: a no-send message
    # (`MSG_NO_SEND`) ahead of the next index is handed to the block, and the
    # read then ends with nil, so the caller looks again at what it is still
    # waiting for before it blocks on an index that may never come. The wire
    # holds the message until this side asks (`Wire#data_or_no_send?`), which
    # is why it is only collected from protocol 30, the first to send it.
    private def read_answer_index_or_no_send(& : Int32 -> Nil) : Int32?
      wire = @session.wire
      wire.collect_no_sends = @session.protocol >= 30
      loop do
        unless wire.data_or_no_send?
          while index = wire.no_sends.shift?
            yield index
          end
          return
        end

        index = wire.read_ndx(@session.protocol)
        return index if index >= 0
        return index if index == Wire::NDX_DONE

        read_control_index(index)
      end
    rescue IO::EOFError
      raise ProtocolError.new("peer stopped answering before every requested file was sent")
    end

    # Takes a file out of the answers a round is waiting for because the peer
    # said it would not send it, and counts it as an error, which is what the
    # sender counts on its side too. The index has to be one this side asked
    # about and has not had an answer to: anything else is a peer reporting on
    # a file it was never asked for, one it already answered, or one of a chunk
    # that has retired, and each of those is refused like an answer to it
    # would be.
    private def settle_no_send(index : Int32, requests : Requests) : Nil
      entry = no_send_entry(index)
      unless requests.answered?(index)
        raise ProtocolError.new("peer reported #{entry.name} as not sent, which was not asked for")
      end

      count_no_send(index)
    end

    private def no_send_entry(index : Int32) : FileEntry
      entry = entry_at(index) || raise ProtocolError.new(
        "peer reported unknown file index #{index} as not sent")
      unless entry.regular?
        raise ProtocolError.new("peer reported #{entry.name}, which is not a regular file, as not sent")
      end

      entry
    end

    # Files a sender below protocol 30 gave up on, which turn up as a round's
    # marker where their answers should have been. They are errors only to a
    # side that can be told otherwise: a peer whose writes are not framed has
    # no message to say a file was gone, and counts what it could not read in
    # its own exit status (stock's receiver counts nothing here either), so
    # this side's status does not stand in for it.
    private def count_unanswered(count : Int32 | Int64) : Nil
      return if @server && !@session.wire.multiplex_reads?

      @unanswered += count
    end

    # A file the peer will not send is an error here too, and its attribute
    # values, if it was owed any, are not coming either. It also did not land:
    # the sink may still hold an older copy of it, which a hard-link follower
    # must not be linked to (issue 85).
    private def count_no_send(index : Int32) : Nil
      @xattr_answered << index
      note_unanswered(index)
      # Whether it is an error is the sender's word in `MSG_IO_ERROR`, which can
      # arrive later than this: see #errors and #why_pending?.
      @not_sent += 1
    end

    # One file that was asked for and never answered, or that the peer said it
    # would not send: it did not land, like one whose write failed. A hard-link
    # follower consults @failed_files before it links itself to its leader's
    # name, because the sink may still hold what an earlier run left there.
    private def note_unanswered(index : Int32) : Nil
      entry = entry_at(index)
      mark_not_landed(entry.name) if entry
    end

    # The one place that records an entry as not put in place by this run,
    # whether it failed to write, was not sent, went unanswered, failed its
    # redo or could not be renamed out of a holding directory (issue 85).
    private def mark_not_landed(name : String) : Nil
      @failed_files << name
    end

    # A negative index that is not the end of a round: a deletion report to
    # swallow, or — with incremental recursion — a file-list chunk to read or
    # the news that the sending walk is over. None of them is an answer, so the
    # caller is looped back for the next one.
    private def read_control_index(index : Int32) : Nil
      case index
      when Wire::NDX_DEL_STATS
        @stats.read_delete_stats(@session.wire)
      when Wire::NDX_FLIST_EOF
        # The sending walk has no more chunks. A single list has no such
        # message at all, so one here means the peer is talking a shape this
        # side never asked for.
        chunks = @chunks || raise ProtocolError.new(
          "peer ended a chunked file list this transfer never asked for")
        chunks.eof!
      else
        chunks = @chunks || raise ProtocolError.new(
          "peer sent file-list chunk #{Wire.flist_dir(index)}, which only a " \
          "chunked transfer carries")
        chunks.read_marked_chunk(@session.wire, index)
        refuse_io_errors(chunks)
      end
    end

    # Asks for the files that failed their checksum a second time, ported
    # from the redo phase of openrsync's `receiver.c`. The second request
    # carries the full-length strong checksums, since the short ones the first
    # pass traded for speed already let a bad file through.
    #
    # A sender that could not open a file the first time round skips it again
    # here, and one whose source went away mid-file closes it out with a
    # digest nothing can match, so a redo can fail to arrive or fail its
    # check. The answers that do come are the requests that were sent, in
    # order and minus the ones skipped; a file that never arrives is counted
    # and the transfer carries on without it.
    #
    # The redo is never a round of its own: a single list asks for it inside the
    # round the second phase's marker ends (`Receiver#run_single`), and a chunked
    # transfer inside the round of the chunk the file belongs to
    # (`Receiver#close_chunk_round`), which is the only moment that peer still
    # holds the index.
    #
    # This writes the second request for every file of one round whose digest did
    # not match. A file asked for again is asked for as a whole copy, whatever
    # the first round was doing with it: an append's destination has already been
    # grown by the bytes that failed, so `@redone` is what turns the mode off
    # for this entry alone (`--append` implies `--inplace`, so the copy is still
    # written into the destination rather than built beside it).
    private def redo_requests(failed : Array(Int32), requests : Requests) : Nil
      failed.each do |index|
        entry = entry_at(index)
        raise ProtocolError.new("the redo names file index #{index}, which this side never read") unless entry

        @redone << index
        # A value the first round never delivered is asked for again with the
        # file, which is what a redo of an entry the peer skipped entirely
        # needs; one it did answer is no longer abbreviated, so nothing is
        # named and no message goes out.
        requests.asked(index)
        request(index, entry, full_csum_size, xattr_requests(entry, path_for(entry)))
        request_sent(requests)
      end
    end

    # Exchanges one redo: the requests go out from a fiber while their answers
    # are read here, through the same exchange as the normal round, because a
    # redo batch written whole first fills the pipe exactly as a normal round
    # once did — every request carries full-checksum block sums. The round's
    # closing marker goes out with the requests, as it always did, and the
    # answers are read over the shared queue throughout. Reports whether the
    # marker that ends the round arrived inside the exchange, which a peer
    # that gave up on some of the redo sends instead of an answer.
    private def exchange_redo(failed : Array(Int32)) : Bool
      # Nothing failed, so there is nothing to exchange: the round's marker
      # goes out alone and whatever the peer still has to say is the next
      # round's business, not this one's.
      if failed.empty?
        @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
        return false
      end

      asked = failed.dup
      failed.clear
      # `marker` is a reference the collector sets: a plain local read back
      # after the exchange would never see it, because the collector runs as a
      # proc, not as this method's own body.
      marker = [false]
      # The marker retires a chunk at the sender, and stock ends the run over a
      # success report for a chunk it has retired (issue 77): a run that makes
      # such reports sends the marker after them, once the redo is answered.
      late_marker = !@chunks.nil? && @options.removes_sources?
      failed_redo = run_exchange(
        ->(requests : Requests) {
          redo_requests(asked, requests)
          @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol) unless late_marker
        },
        ->(requests : Requests) { collect_redo_answers(requests, asked, marker) })
      # A file whose second copy fails its digest too is not the run's end: the
      # copy is thrown away (the destination keeps the bytes it had), the file
      # is counted, and the others go on. rsync says "failed verification --
      # update discarded" and ends in 23. Each one is counted once, however many
      # of them there are, and there can be no more of them than files asked
      # for.
      failed_redo.each do |index|
        name = entry_at(index).try(&.name) || index.to_s
        mark_not_landed(name)
        @errors += 1
        report_problem("ERROR: #{problem_text(name)} failed verification -- update discarded.")
      end

      held_reports_flush
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol) if late_marker
      marker.first
    end

    # Reads the answers to a redo until every file asked for has been answered
    # or the round's marker turns up where an answer would have been. The
    # indexes asked for are the shared queue in the order they went out, and
    # the cursor walks it: an answer names its place in that order, and every
    # index before it that no answer named was skipped by the peer and is
    # counted. A transfer answer is only good for a file this side really
    # asked for again, which is still in the queue; a second failure of the
    # digest is returned rather than raised here, so the exchange can finish
    # draining the writer before the refusal goes out.
    private def collect_redo_answers(requests : Requests, asked : Array(Int32),
                                     marker : Array(Bool)) : Array(Int32)
      failed = [] of Int32
      reports = 0
      # What the round's own earlier requests still owe, as the redo begins: the
      # writer adds none to it (a redo request carries a transfer).
      owed = Math.max(@echoes_owed.get, 0_i64)
      cursor = 0
      taken = Hash(Int32, Int32).new
      # The files the peer announced it would not send again, and how many of
      # those the cursor has already passed.
      skipped = Hash(Int32, Int32).new(0)
      passed = Hash(Int32, Int32).new(0)
      # The loop runs until the writer is done *and* every redo is answered or
      # the round's marker has been met: a marker read before the writer has
      # written all its requests is the peer giving up on the rest, which the
      # cursor already counts when the marker arrives. While the writer is
      # still writing there may be nothing to read, and the writer's next
      # request (or its end) is what wakes this side; once it is done the
      # answers are the only thing coming — a skipped redo arrives as that
      # marker, never as silence.
      until requests.finished? && (cursor >= asked.size || marker.first)
        next unless redo_answer_due?(requests, asked, cursor)

        answer = read_answer_index_or_no_send do |index|
          settle_redo_no_send(index, requests, asked, taken, skipped)
        end
        # A file the peer will not send is settled where it stands in the
        # queue, so the cursor steps over it and it is not counted a second
        # time as one that was silently skipped.
        cursor = advance_past_skipped(asked, cursor, skipped, passed)
        next unless answer

        if answer == Wire::NDX_DONE
          unanswered = unanswered_places(asked, cursor, asked.size, skipped, passed)
          unanswered.each { |left| note_unanswered(left) }
          count_unanswered(unanswered.size)
          marker[0] = true
          break
        end

        entry = entry_at(answer)
        flags, _link = read_answer_flags
        read_xattr_answer(entry, answer, flags)
        # The change flags a 29 answer carries, and the report-only answers
        # that are not this side's file: a redo asks for data, so anything
        # without the transfer bit here is still a frame that has to be read,
        # and counted, since it never shortens the queue.
        if (flags & ITEM_TRANSFER).zero?
          reports += 1
          refuse_redo_reports(reports, asked, owed)
          @echoes_owed.sub(1_i64)
          @xattr_answered << answer
          next
        end

        # An index can be asked for twice in one redo — the same file
        # failing in two windows of a chunk, say — and each occurrence
        # expects its own answer. An answer is taken for the earliest
        # occurrence at or after the cursor nothing has answered yet; one
        # naming only occurrences already passed is an answer to a question
        # nobody is still asking.
        position, occurrence = redo_position(asked, answer, cursor, taken)
        unless position
          expected = cursor < asked.size ? asked[cursor].to_s : answer.to_s
          raise ProtocolError.new(
            "peer answered #{answer} where the redo of #{expected} was asked for")
        end
        unanswered = unanswered_places(asked, cursor, position, skipped, passed)
        unanswered.each { |left| note_unanswered(left) }
        count_unanswered(unanswered.size)
        cursor = position + 1
        taken[answer] = (taken[answer]? || 0) + 1

        unless entry
          raise ProtocolError.new("peer answered unknown file index #{answer}")
        end
        collect_redo_file(entry, answer, requests, occurrence.zero?, failed)
      end
      failed
    end

    # Each report-only answer in a redo is a frame a hostile peer could stream
    # for ever without answering, so they are counted: the peer may have one per
    # request of the redo and one more, plus the echoes the earlier requests of
    # the round still owed when the redo began (they are written behind the data
    # answers, which is where the round stopped reading).
    private def refuse_redo_reports(reports : Int32, asked : Array(Int32), owed : Int64) : Nil
      return unless reports > asked.size + 1 + owed

      raise ProtocolError.new("peer sent #{reports} reports without the redo they answer")
    end

    # A no-send message in a redo round: the peer will not send a file it was
    # asked for a second time. It has to name an index this round asked for, once
    # per time it asked (an index can be in the queue twice, and each asking is
    # answered or refused on its own). Like an answer, the first one for an index
    # waits for the writer to have asked, and takes the index out of the shared
    # queue; the later ones have nothing left to take.
    private def settle_redo_no_send(index : Int32, requests : Requests, asked : Array(Int32),
                                    taken : Hash(Int32, Int32),
                                    skipped : Hash(Int32, Int32)) : Nil
      entry = no_send_entry(index)
      settled = (taken[index]? || 0) + skipped[index]
      if settled >= asked.count(index)
        raise ProtocolError.new(
          "peer reported #{entry.name} as not sent, which the redo did not ask for again")
      end

      if settled.zero?
        until requests.waiting?(index) || requests.finished?
          requests.wait
        end
        unless requests.answered?(index)
          raise ProtocolError.new(
            "peer reported #{entry.name} as not sent, which was not asked for")
        end
      end

      skipped[index] += 1
      count_no_send(index)
    end

    # Moves the cursor over the places of the redo queue the peer said it would
    # not send: each one it passes uses up one no-send of its index, and was
    # already counted when the message arrived.
    private def advance_past_skipped(asked : Array(Int32), cursor : Int32,
                                     skipped : Hash(Int32, Int32),
                                     passed : Hash(Int32, Int32)) : Int32
      while cursor < asked.size && passed[asked[cursor]] < skipped[asked[cursor]]
        passed[asked[cursor]] += 1
        cursor += 1
      end
      cursor
    end

    # The places in `from...to` the peer left unanswered, using up the no-sends
    # that explain the ones it said it would not send. Each returned index is a
    # file whose answer never came, so the caller can count it and record that
    # it did not land (issue 85).
    private def unanswered_places(asked : Array(Int32), from : Int32, to : Int32,
                                  skipped : Hash(Int32, Int32),
                                  passed : Hash(Int32, Int32)) : Array(Int32)
      unanswered = [] of Int32
      (from...to).each do |place|
        index = asked[place]
        if passed[index] < skipped[index]
          passed[index] += 1
        else
          unanswered << index
        end
      end
      unanswered
    end

    # The place in the redo queue an answer belongs to: the earliest
    # occurrence of its index at or after `cursor` that no earlier answer
    # has settled. Returns that place and which occurrence of the index it
    # is, or nothing when every occurrence has been passed or answered.
    private def redo_position(asked : Array(Int32), answer : Int32, cursor : Int32,
                              taken : Hash(Int32, Int32)) : Tuple(Int32?, Int32)
      occurrence = 0
      asked.each_with_index do |index, place|
        next if index != answer
        if place >= cursor && occurrence >= (taken[answer]? || 0)
          return {place, occurrence}
        end
        occurrence += 1
      end
      {nil, occurrence}
    end

    # Whether an answer can be read now: while the writer is still writing
    # there may be nothing to read and its next request (or its end) is what
    # wakes this side; once it is done the answers are the only thing coming.
    private def redo_answer_due?(requests : Requests, asked : Array(Int32), cursor : Int32) : Bool
      return true if cursor < asked.size
      # An echo still owed is read now, for the reason #collect_answers gives.
      return true if echoes_owed?
      return true unless requests.finished?

      requests.wait
      false
    end

    # One redo answer taken off the shared queue: it has to name a request
    # still waiting, and its bytes either land — and are reported — or come
    # back as a second failure for the caller to refuse once the writer has
    # been drained.
    private def collect_redo_file(entry : FileEntry, answer : Int32, requests : Requests,
                                  first_for_index : Bool, failed : Array(Int32)) : Nil
      # The shared queue holds an index once however often the redo asked
      # for it, so only the first answer for an index takes it out of the
      # queue; a later occurrence's answer has nothing to take. The first
      # waits for the writer to ask, which a recorded answer can outrun —
      # the bytes are already there to read — and is refused when the writer
      # is done and never asked.
      if first_for_index
        until requests.waiting?(answer) || requests.finished?
          requests.wait
        end
        unless requests.answered?(answer)
          raise ProtocolError.new(
            "peer answered #{answer} where the redo of #{answer} was asked for")
        end
      end
      case answer_landing(entry, answer)
      in .landed?              then report_success(answer, entry)
      in .redo?                then failed << answer
      in .failed?, .untouched? then nil
      end
    end

    # Starts writing the name list to the peer and returns the channel that
    # reports how it went, or nil when there is no list to forward.
    #
    # Below protocol 31 the peer turns multiplexing off to read the names as
    # bare text, so this side turns it off too for the length of the forward
    # (`start_filesfrom_forwarding()` in rsync's `io.c`). From 31 the list
    # travels inside a data frame like everything else.
    #
    # What the framing goes back to is whatever it was: a client receiver below
    # protocol 30 never framed its writes, and a *server* receiver frames every
    # one of them from protocol 23 on, so the window has to close the way it
    # opened for the peer's next read to make sense.
    private def forward_names : Channel(Exception?)?
      names = @names
      return unless names

      written = Channel(Exception?).new(1)
      @forwarded_framed = @session.wire.multiplex_writes?
      @session.wire.multiplex_writes = false if forwarded_raw?
      # What this side wrote so far goes out first, and then the stream's buffer
      # is the fiber's until the names are through. This fiber goes on to read
      # the file list, and a read pushes buffered writes out: two fibers pushing
      # one buffer sent the filter list twice, the peer took the second copy for
      # the end of the names, and the run succeeded without moving anything.
      @session.wire.flush
      @session.wire.writes_owned = true
      spawn do
        exception = nil
        begin
          FilesFrom.write_connection(@session.wire, names, @options.relative)
        rescue error
          exception = error
        ensure
          @session.wire.writes_owned = false
        end
        written.send(exception)
      end
      written
    end

    # Whether the forwarded names travel unframed.
    private def forwarded_raw? : Bool
      @session.protocol < 31
    end

    private def wait_for(written : Channel(Exception?)?) : Nil
      return unless written

      if exception = written.receive
        raise exception
      end
      # Every name is on the wire, which is what the peer waits for before it
      # takes frames again.
      @session.wire.multiplex_writes = @forwarded_framed if forwarded_raw?
    end

    # Reads the marker that closes a phase, unless the answer loop above it
    # already met one: a phase with skipped files ends early, and the marker
    # it ends with is the same word this would otherwise wait for.
    private def expect_marker(what : String) : Nil
      if @marker_seen
        @marker_seen = false
        return
      end

      # The peer's report of a name it was told needs no data (a server's
      # request for it carries the change flags alone) is the one thing that may
      # come before the marker; each answers a request this side made.
      reports = 0
      loop do
        marker = read_answer_index
        return if marker == Wire::NDX_DONE

        reports += 1
        # A replayed recording may carry a report the recording's own generator
        # asked for, even though this replay asked for nothing, so a batch
        # session accepts it before the marker as a live one accepts the echo
        # of its own request.
        if reports > entry_limit + 1 || marker < 0 ||
           (@wire_items.empty? && !@session.batch?)
          raise ProtocolError.new("expected #{what} to end, got #{marker}")
        end
        consume_answer(marker, [] of Int32)
      end
    end

    # Prepares the directories of every chunk read so far when a replayed
    # recording hands this side a file answer before its chunk is walked.
    # Stock's generator runs ahead of its own markers, so a later chunk's
    # answer can arrive while the parent directory exists only as a list entry;
    # making it now lets the file land where the recording expects.
    private def prepare_replayed_entry(entry : FileEntry) : Nil
      chunks = @chunks
      return unless chunks

      from = @prepared_chunks
      return if from >= chunks.chunks.size

      entries = [] of FileEntry
      index = from
      while index < chunks.chunks.size
        entries.concat(chunk_entries(chunks, chunks.chunks[index]))
        index += 1
      end
      @prepared_chunks = index

      view = FileList.new(entries)
      open_directories(view)
      create_implied_dirs(view)
      prepare_directories(view)
    end

    # Makes every directory the sender offered, in list order so a parent
    # comes before its children. Something else in the way, a symlink to a
    # directory included, is removed rather than followed, as openrsync's
    # `pre_dir()` does: keeping it would write the transfer through a path
    # the sender never described, which can lead out of the sink.
    private def prepare_directories(list : FileList) : Nil
      list.entries.each do |entry|
        next unless entry.directory?
        next if unwanted_directory?(entry)
        next if undescribed?(entry)
        next if under_failed_dir?(entry.name)
        # A dry run makes no directory. From protocol 29 its `backed up` line for
        # a copy is told here, before the lines of the transfer; below it the
        # directory's own line carries it (#survey_entry).
        unless @options.dry_run.disabled?
          dry_directory_copy(entry).try { |line| tell_peer(line) } if @session.protocol >= 29
          next
        end

        path = path_for(entry)
        # The sink itself is the caller's, not something a list creates, but
        # its default ACL is still the peer's to describe: it is the names
        # below it that inherit it.
        unless entry.name == "."
          next if keep_dirlink?(path)
          next unless make_directory(entry, path)
        end

        # The transfer root's owner is asked for first, as stock's generator asks
        # for it before anything else (issue 244), so its refusal is the first line.
        if entry.name == "."
          settle_root_owner(entry)
          settle_created_root(entry, root_path(path))
        end
        # Before any child is created, because a child inherits it.
        apply_dir_default_acl(entry, path)
      end
    end

    # A directory `--existing` does not want is not made, and nothing below it is
    # wanted either (stock skips the contents without a word); one
    # `--ignore-existing` keeps something else at is the same, and its names fail.
    private def unwanted_directory?(entry : FileEntry) : Bool
      return false if entry.pruned? || entry.missing? || entry.folded? || wanted?(entry)

      @failed_dirs << entry.name
      @held_dirs << entry.name if held_by_other?(entry)
      true
    end

    # Makes one directory the list describes, and reports whether it is there.
    # A directory that cannot be made is one failure, and nothing below it is
    # tried (#under_failed_dir?): rsync says so once, "Skipping any contents
    # from this failed directory", and the run ends in 23 with the rest done.
    #
    # A new directory is made with the mode it is worked in (#directory_work_mode,
    # narrowed to what it may keep if its owner is refused), so nothing is put
    # in it while it is wider than that. Its owner comes next and then its mode,
    # so a chown never sees a directory whose mode is still to be set.
    private def make_directory(entry : FileEntry, path : String) : Bool
      guard_parents!(entry.name)
      info = File.info?(path, follow_symlinks: false)
      # Whatever the directory replaces is kept when a backup scheme is on, so
      # a file becoming a directory leaves its old bytes beside it rather than
      # losing them; rsync does the same.
      kept = false
      if info && !info.directory?
        # A copy that cannot be made refuses the directory: the name stays and
        # nothing below it is tried (issue 261).
        answer = keep_or_refuse(entry.name, path, deleting: true)
        if answer.nil?
          @failed_dirs << entry.name
          return false
        end
        kept = answer
      end
      unless info && info.directory?
        if info && !kept
          make_directory_over(path, entry)
        else
          create_directory(path, entry)
        end
        @made_dirs << entry.name
        settle_made_owner(entry, path)
      end
      true
    rescue error : File::Error
      entry_failed("generator", %(recv_generator: mkdir "#{problem_text(path)}" failed), error)
      @failed_dirs << entry.name
      report_problem("*** Skipping any contents from this failed directory ***")
      false
    end

    # Makes the directory a new name is given: its parents as `mkdir -p` makes
    # them (with the default mode), and the directory itself with its creation
    # mode (#directory_creation_mode). `mkdir` refuses a name that is there, so
    # a caller that has moved the old one aside gets a fresh directory.
    private def create_directory(path : String, entry : FileEntry) : Nil
      Dir.mkdir_p(File.dirname(path))
      Dir.mkdir(path, directory_creation_mode(entry).to_i)
    end

    # A directory this run has just made asks for its owner now, as stock does
    # (`mkdirat`, then `fchownat`, issue 242), and is then given its mode before
    # anything is made in it. When the owner is refused, the directory takes the
    # mode stock gives it at once: its contents are then made under that mode,
    # so a read-only directory holds no new child, where a directory left with
    # the default mode until the end of the run filled up. Under `--super` the
    # sent mode is set now as well (#super_directory?).
    private def settle_made_owner(entry : FileEntry, path : String) : Nil
      if apply_owner(entry, path)
        apply_work_mode(entry, path)
        # Under `--super` the sent mode is set before anything is made in it: a
        # new `555` directory stays empty, as stock's (measured).
        apply_mode(entry, path) if super_directory?
        return
      end

      apply_made_mode(entry, path)
    end

    # Makes a directory where the sink holds something that is not one. The
    # old name is moved aside first and only removed once the directory is
    # there, so a directory that cannot be made does not cost the file as well.
    private def make_directory_over(path : String, entry : FileEntry) : Nil
      aside = File.join(File.dirname(path), ".rsync-aside-#{Random::Secure.hex(6)}")
      File.rename(path, aside)
      begin
        create_directory(path, entry)
      rescue error : File::Error
        File.rename(aside, path)
        raise error
      end
      File.delete?(aside)
    end

    # Makes every directory of a list that the sink already holds usable (see
    # #open_directory). It runs before anything else looks inside the sink for
    # this list: the report of what would change, the deletions of a chunk and
    # the requests all read the directories they name.
    private def open_directories(list : FileList | Array(FileEntry)) : Nil
      return unless @options.dry_run.disabled?

      entries = list.is_a?(FileList) ? list.entries : list
      quietly do
        entries.each do |entry|
          next unless entry.directory?
          next if undescribed?(entry)
          next if under_failed_dir?(entry.name)

          @backup_dirs[fold_name(entry.name)] = entry if @backup
          open_directory(entry, path_for(entry))
        rescue File::Error
          # Not opened: the pass that makes this name looks at it again, after
          # the directories above it, and counts the failure if it stays.
        end
      end
    end

    # Makes a directory the sink already holds usable for the transfer, and
    # remembers the mode it had so #close_directory can put it back.
    #
    # Only a directory this process owns, or any one as root (#open_for_transfer?).
    # Under `-p` the directory takes its sent mode now (#open_mode), and a
    # directory whose sent mode lacks the owner's `rwx` is worked in with it
    # added. Without `-p` the owner gets `rwx` on top of the mode it has, special
    # bits kept (rsync does the same, and leaves a directory that was merely
    # missing `r` or `x` in that state; see #close_directory). A name that is a
    # symlink is not touched, and the change itself refuses to follow one, so a
    # link the peer planted at a directory's name cannot send a `chmod` outside
    # the sink. A dry run never gets here: it makes no directory at all.
    private def open_directory(entry : FileEntry, path : String) : Nil
      # `--no-implied-dirs` leaves a parent the list only names for the sink's
      # own use: its mode is the sink's business, and rsync never touches it.
      return if entry.implied_dir? && @options.noimpdirs

      # A parent that is not a plain directory is the ordinary pass's to refuse
      # or replace (a link at the name of a directory it is about to swap out);
      # opening only skips it, so no `chmod` goes near it.
      begin
        guard_parents!(entry.name)
      rescue ProtocolError
        return
      end
      return if keep_dirlink?(path)

      # The transfer root is the destination the caller named, and a link to a
      # directory there is written through (see #apply_one_directory).
      path = root_path(path) if entry.name == "."
      info = File.info?(path, follow_symlinks: false)
      return unless info && info.directory?

      held = Permissions.mode_of(info) & 0o7777_u32
      # What the sink held is also what `-p`-less runs keep (`apply_mode`).
      # A fake-super directory describes itself through its stored stat, and
      # stock's generator takes the mode from there.
      remember_sink_mode(entry, path, info)
      return settle_super_directory(entry, path) if super_directory?
      target = open_mode(entry, held)
      return unless target
      return unless open_for_transfer?(entry, path)

      begin
        Permissions.chmod_directory(path, target)
      rescue error : File::Error
        entry_failed("generator", %(failed to set permissions on "#{problem_text(path)}"), error)
        return
      end
      @opened_dirs[entry.name] = held
    end

    # The mode an existing directory is set to when the generator reaches it,
    # or nil when it keeps the one it has. Under `-p` that is its work mode
    # (#directory_work_mode), the sent mode with the owner's `rwx` added, so
    # the sent mode is in place before anything is put in the directory and
    # the closing pass sets the sent mode alone. Without `-p` the held mode
    # only gets the owner's `rwx`, and the closing pass puts the sink's mode
    # back.
    private def open_mode(entry : FileEntry, held : UInt32) : UInt32?
      if @options.preserve_perms?
        work = directory_work_mode(entry)
        return unless work
        mask = @options.fake_super ? 0o777_u32 : Permissions::CHMOD_BITS
        return if (held & mask) == work

        return work
      end
      return if (held & 0o700_u32) == 0o700_u32

      held | 0o700_u32
    end

    # The mode a directory is worked in, from the moment the generator reaches it
    # until the closing pass: the sent mode under `-p` (its special bits too,
    # `--fake-super` keeps the access bits), or what a `-p`-less run gives a
    # directory it makes (`dest_mode`, the umask applied). The owner's `rwx` is
    # added to it, as #directory_final_mode does, and kept until the closing pass
    # when the sent mode lacks it, so a `500` directory is written to as `700`
    # during the run. Under `--super` nothing is added (stock does not). Nil for
    # an implied parent `--no-implied-dirs` leaves alone: its mode is the sink's.
    private def directory_work_mode(entry : FileEntry) : UInt32?
      return if entry.implied_dir? && @options.noimpdirs

      mode = if @options.preserve_perms?
               entry.mode & (@options.fake_super ? 0o777_u32 : Permissions::CHMOD_BITS)
             else
               Permissions.dest_mode(entry.mode, nil, false, @default_perms) & Permissions::CHMOD_BITS
             end
      return mode if super_directory?

      mode | 0o700_u32
    end

    # The mode `mkdir` is given for a new directory: its work mode, but no
    # wider than the mode it keeps if its owner is refused (#made_dir_mode, or
    # the default permissions), so the group and other bits never sit wider
    # than the directory's final mode, not even between `mkdir` and the `chmod`.
    # A directory `--no-implied-dirs` leaves alone is made with the default.
    private def directory_creation_mode(entry : FileEntry) : UInt32
      work = directory_work_mode(entry)
      return 0o777_u32 unless work

      work & (made_dir_mode(entry) | 0o700_u32)
    end

    # Sets a directory to its work mode (#directory_work_mode) when the mode it
    # has is not that already. It is called once the owner of the directory has
    # been set, so a `chown` never sees a mode still to be set (and a setgid bit
    # a chown would clear is put back after it).
    private def apply_work_mode(entry : FileEntry, path : String) : Nil
      work = directory_work_mode(entry)
      return unless work
      return if current_mode(path).try { |held| (held & Permissions::CHMOD_BITS) == work }

      change_mode(entry, path, work)
    end

    # Whether an existing directory may be opened for the run: one this process
    # owns, or any one as root, which may change what it does not own. Its owner
    # is asked for here, before its mode is changed (a chown must not follow a
    # chmod), as it is when the directory is usable (issue 250). Stock makes such a
    # directory usable only once its owner is accepted: a refused owner leaves it
    # read-only and empty, so nothing new is made in it. The answer is kept for
    # the closing pass (#owner_settled_or_asked), which does not ask again; a
    # directory that is not opened is asked for there, as before.
    private def open_for_transfer?(entry : FileEntry, path : String) : Bool
      return false unless LibC.geteuid.zero? || FileStat.of(path).uid == LibC.geteuid

      @owner_settled[entry.name] = apply_owner(entry, path)
    end

    # Whether this run acts as the superuser for its directories without being
    # root: `--super` in a process whose uid is not zero. Measured with stock
    # 3.5.0 as a non-root user, protocols 27 to 31: stock never adds the owner's
    # write or search bit to a directory it works in, so each directory keeps
    # the mode it is given, and what cannot be made in it is an error.
    private def super_directory? : Bool
      @options.super_user && !Permissions.root?
    end

    # Under `--super` a directory takes its final attributes before anything
    # inside it is made, and is then worked in with the mode it has (#open_directory
    # does not open it). Its owner is asked for here and the answer is kept for the
    # closing pass; under `-p` an accepted owner gets the sender's mode now, as
    # stock's generator sets it. A refused owner leaves the mode as it is, as
    # stock does. Measured: a `555` directory that takes `755` from the source is
    # filled, one that keeps `555` is left empty with exit 23.
    private def settle_super_directory(entry : FileEntry, path : String) : Nil
      owned = apply_owner(entry, path)
      @owner_settled[entry.name] = owned
      apply_mode(entry, path) if owned
    end

    # Puts a directory back as the transfer leaves it, once nothing is left to
    # write inside it. Under `-p` the sender's mode is what it ends with (the
    # ordinary pass has just set it; the transfer root is the one directory
    # that pass leaves alone, so it is set here). Without `-p` the mode it had
    # comes back if the owner could not write it; one that could write and was
    # only missing `r` or `x` keeps the `rwx` it was given, which is where
    # rsync leaves it (measured: `0300` ends as `0700` under `-rt`).
    private def close_directory(entry : FileEntry, path : String,
                                restore : Bool = false) : Nil
      original = @opened_dirs.delete(entry.name)
      return unless original

      if restore
        # A failed owner leaves the directory as the run found it, including
        # the mode #open_directory widened to make it usable.
        Permissions.chmod_directory(path, original)
      elsif @options.preserve_perms?
        apply_mode(entry, path) if entry.name == "."
      elsif (original & 0o200_u32).zero?
        Permissions.chmod_directory(path, original)
      end
    rescue error : File::Error
      entry_failed("generator", %(failed to set permissions on "#{problem_text(path)}"), error)
    end

    # `--relative --no-implied-dirs` leaves the directories a name hangs off
    # out of the list, so the receiver makes them itself with default
    # permissions, ported from `createdirs()`. Without the pair the list
    # already carries them and `prepare_directories()` makes them. Only a name
    # this run will make makes its parents: a pruned directory, a name
    # `--existing` or `--ignore-existing` leaves out, or a missing argument
    # creates nothing, not even the directories above it (issue 182).
    private def create_implied_dirs(list : FileList) : Nil
      return unless @options.dry_run.disabled?
      return unless @options.relative && @options.noimpdirs

      carried = listed_directories(list)
      list.entries.each do |entry|
        next if entry.name == "."
        next if undescribed?(entry)
        next unless wanted?(entry)
        next if under_failed_dir?(entry.name)
        next if carried_parent?(carried, entry.name)

        make_implied_parent(entry)
      end
    end

    # Makes the directories above one name, when they are not there and lie in the
    # sink. A failure is said here, and the name below it is refused for want of a
    # directory and counted again on its own, which is what rsync's receiver does.
    private def make_implied_parent(entry : FileEntry) : Nil
      guard_parents!(entry.name)
      parent = File.dirname(path_for(entry))
      return if parent == @sink || parent == "."
      # Nothing outside the sink is ours to create.
      return unless parent.starts_with?("#{@sink}/")

      begin
        Dir.mkdir_p(parent)
      rescue error : File::Error
        entry_failed("generator", %(recv_generator: mkdir "#{problem_text(path_for_name(File.dirname(entry.name)))}" failed), error)
      end
    end

    # The directories the list carries, by name.
    private def listed_directories(list : FileList) : Hash(String, FileEntry)
      carried = {} of String => FileEntry
      list.entries.each { |entry| carried[entry.name] = entry if entry.directory? }
      carried
    end

    # Whether the parent of *name* is a directory the list carries and will make.
    # It is made in its own turn, where a failure is said once and the names below
    # it are skipped; making it here too would say the same failure twice.
    private def carried_parent?(carried : Hash(String, FileEntry), name : String) : Bool
      parent = carried[File.dirname(name)]?
      !parent.nil? && wanted?(parent)
    end

    # `-K` keeps a destination symlink that points at a directory, ported from
    # `keep_dirlinks_applies()`, and the subtree is then written through the
    # link instead of replacing it.
    #
    # Deliberate divergence: a link whose target resolves outside the sink is
    # not written through. openrsync follows one anywhere on Linux, because
    # the `AT_RESOLVE_BENEATH` guard it leans on is not defined there, while
    # stock rsync refuses; this port replaces the link instead, which keeps
    # the subtree where the sink is.
    private def keep_dirlink?(path : String) : Bool
      return false unless @options.keep_dirlinks
      return false unless File.symlink?(path)

      # A link that cannot be followed (a loop, a parent that cannot be searched)
      # is not a directory to keep: it is replaced as a link is, as stock does.
      target = begin
        File.info?(path)
      rescue File::Error
        nil
      end
      return false unless target && target.directory?

      below_sink?(path)
    end

    # Whether `path` resolves to the sink or below it: the one realpath-prefix
    # test both the `-i` digest pass and the `-K` dirlink check need. The
    # sink's own root is resolved once and reused (see `@sink_root`), since a
    # relative sink is perfectly normal but resolving it per component is not.
    private def below_sink?(path : String) : Bool
      root = sink_root
      resolved = File.realpath(path)
      resolved == root || resolved.starts_with?("#{root}/")
    rescue File::Error
      false
    end

    private def sink_root : String
      root = @sink_root
      return root if root

      root = File.realpath(@sink)
      @sink_root = root
      root
    end

    # Refuses a received name whose parent path is not made of real
    # directories inside the sink.
    #
    # A list is trusted no further than its syntax. Names are already free of
    # a leading slash and of `..`, but a symlink the same list offers is
    # created before any data arrives, and every name below that link would
    # then be written through it: a list of `a -> /etc` followed by
    # `a/passwd` puts a file outside the sink although neither name looks
    # wrong on its own, and the block checksums the receiver offers for such a
    # file carry its contents out as well. Walking the components below the
    # sink and requiring each to be a real directory is what stops it, so
    # every place a received name reaches the filesystem calls this first.
    #
    # A component that is not there yet ends the walk: nothing below a missing
    # directory exists to be escaped through, and the creation that follows
    # makes it a real one. The one link written through is a `-K` destination
    # dirlink that resolves inside the sink, which is what keeping it means.
    #
    # The window between this check and the write that follows stays open:
    # both open the path by name, so a peer that could change the sink in
    # between would still win. Nothing here can, because only this process
    # writes below the sink, and pinning a directory for the whole write needs
    # `openat2()` with `RESOLVE_BENEATH`, which this port does not have.
    #
    # A dry run writes nothing, so the sink's own state is all it reads, and a
    # name below something that is not a directory is simply not there (the
    # list replaces that something with a directory, as the real run does):
    # only a real run refuses, and #replaced_below? tells a dry run which names
    # are in that case.
    private def guard_parents!(name : String) : Nil
      component = broken_parent(name)
      return unless component
      return unless @options.dry_run.disabled?

      raise ProtocolError.new("#{name}: #{component} is not a directory inside the sink")
    end

    # Whether a dry run must take *name* for absent because a parent of it is
    # held by a file, a link or a special, which the list's directory replaces.
    # Always false for a real run, which refuses such a name instead.
    private def replaced_below?(name : String) : Bool
      return false if @options.dry_run.disabled?

      !broken_parent(name).nil?
    rescue File::Error
      false
    end

    # The first component of *name*'s parent path that is not a real directory
    # (or a kept dirlink inside the sink), or nil when the path is sound or
    # ends in a component that is not there yet.
    private def broken_parent(name : String) : String?
      bytes = name.to_slice
      return unless bytes.index(SLASH_BYTE)

      sink_bytes = @sink.to_slice
      buffer = guard_scratch(sink_bytes.size + bytes.size + 2)
      buffer[0, sink_bytes.size].copy_from(sink_bytes)
      used = sink_bytes.size
      if used.zero? || buffer[used - 1] != SLASH_BYTE
        buffer[used] = SLASH_BYTE
        used += 1
      end

      offset = 0
      while at = bytes.index(SLASH_BYTE, offset)
        length = at - offset
        if length > 1 || (length == 1 && bytes[offset] != DOT_BYTE)
          buffer[used, length].copy_from(bytes[offset, length])
          buffer[used + length] = 0_u8
          stat = LibC::Stat.new
          if LibC.lstat(buffer.to_unsafe, pointerof(stat)) != 0
            return if File::NotFoundError.os_error?(Errno.value)

            raise File::Error.from_errno("Unable to get file info",
              file: String.new(buffer.to_unsafe, used + length))
          end
          if (stat.st_mode & FileEntry::FORMAT_MASK) != FileEntry::FORMAT_DIR &&
             !dirlink_component?(buffer.to_unsafe, used + length)
            return name.byte_slice(offset, length)
          end
          # The NUL above was for lstat; the next component needs the separator.
          buffer[used + length] = SLASH_BYTE
          used += length + 1
        end
        offset = at + 1
      end
      nil
    end

    private def guard_scratch(needed : Int32) : Bytes
      buffer = @guard_buffer
      return buffer if buffer && needed <= buffer.size

      @guard_buffer = Bytes.new(needed)
    end

    private def dirlink_component?(path : UInt8*, length : Int32) : Bool
      return false unless @options.keep_dirlinks

      stat = LibC::Stat.new
      return false unless LibC.lstat(path, pointerof(stat)).zero?
      return false unless (stat.st_mode & FileEntry::FORMAT_MASK) == FileEntry::FORMAT_LINK

      target = LibC::Stat.new
      return false unless LibC.stat(path, pointerof(target)).zero?
      return false unless (target.st_mode & FileEntry::FORMAT_MASK) == FileEntry::FORMAT_DIR

      below_sink?(String.new(path, length))
    end

    private def prepare_links(list : FileList, linked : Set(String)) : Nil
      # A dry run makes no link, but it still says the link it does not carry
      # (`skipping non-regular file`, measured with stock at -n).
      return if !@options.dry_run.disabled? && @options.preserve_links

      list.entries.each { |entry| prepare_link(entry, linked) }
    end

    # One entry of #prepare_links. A list with a missing argument walks its
    # entries in order instead (see #prepare_ways), so the links and the
    # missing arguments are settled in the list's order.
    private def prepare_link(entry : FileEntry, linked : Set(String)) : Nil
      return unless entry.symlink?
      return if undescribed?(entry)
      return if under_failed_dir?(entry.name)
      return if linked.includes?(entry.name)

      # Without -l a link is a non-regular file to this side, and the reference
      # says so as it does for a special it does not carry, then goes on.
      unless @options.preserve_links
        report_info(%(skipping non-regular file "#{problem_text(entry.name)}"))
        return
      end
      return unless @options.dry_run.disabled?

      target = entry.link
      raise ProtocolError.new("#{entry.name}: symlink without a target") unless target

      # --safe-links drops a link whose target could leave the tree, and
      # drops it silently: the reference creates nothing and reports
      # nothing, since the peer is the one that offered the target.
      return if @options.safe_links && LinkTarget.unsafe?(target, entry.name)

      make_link(entry, target)
    end

    # One symlink of the list. A link that cannot be made (a non-empty
    # directory in its way, a directory this side may not write to) is one
    # failed entry and the rest carry on, as in rsync.
    private def make_link(entry : FileEntry, target : String) : Nil
      target = "/rsyncd-munged/#{target}" if @options.munge_links
      path = path_for(entry)
      # An alternate basis directory may hold this very link, which settles it
      # without either side making anything.
      return if settle_basis_link(entry, path, target)

      # A link is made before any data arrives, so a link below a link the
      # peer already made is the first half of an escape on its own.
      guard_parents!(entry.name)
      if @options.fake_super
        # A link cannot carry the attribute that says what it really was: an
        # unprivileged process may not set `user.*` on a symlink at all. So a
        # fake-super sink keeps the target as the *content* of a regular file
        # and the link's own stat in `rsync.%stat`, which is exactly what
        # stock rsync 3.5.0 leaves behind, and what its sender reads back
        # into a link (`Sender#fill_fake_super`).
        #
        # A placeholder that already holds this target is not written again:
        # stock rsync 3.5.0 keeps the name's inode on a second run of the same
        # transfer (measured: a rewritten one changes it, and `-i` reports
        # `cL` for a link nothing happened to). Its metadata still goes on,
        # because the stored stat and the stamp are what make it a link.
        unless placeholder_settled?(path, target)
          return unless make_way_for_link(entry, path)
          return unless clear_for_link(entry, path)

          write_placeholder(path, target)
        end
        apply_metadata(entry, path)
      else
        unless link_settled?(path, target)
          place_link(entry, path, target)
        end
      end
      # Its attribute set goes on later, in `apply_reported_xattrs()`: a value
      # the list could only describe by digest only arrives with the round
      # that follows every link this list makes.


    rescue error : File::Error
      entry_failed("generator", %(symlink "#{problem_text(path_for_name(entry.name))}" -> "#{problem_text(target)}" failed), error)
    end

    # Puts the link at its name. A directory standing there is replaced only
    # once the link is known to be makeable: it is made beside the name first,
    # and moved into place after the directory has gone, so a link that cannot
    # be made (a target the file system refuses) does not cost the directory
    # as well, and neither does a directory that cannot be removed.
    private def place_link(entry : FileEntry, path : String, target : String) : Nil
      info = File.info?(path, follow_symlinks: false)
      if info && info.directory? && !keep_dirlink?(path)
        # A directory this run may not empty refuses the link as it stands.
        # Nothing is made beside the name then: a temporary there would
        # change the parent's time, which stock leaves alone (issue 228).
        if way_refused?(path)
          make_way!(entry, path, info)
          return
        end
        temp = link_beside(path, target)
        begin
          if make_way!(entry, path, info) && @options.dry_run.disabled?
            File.rename(temp, path)
            temp = nil
          end
        ensure
          File.delete?(temp) if temp
        end
      else
        return unless clear_for_link(entry, path)

        File.symlink(target, path)
      end
    end

    # Makes way for a link where the sink holds a directory, for the fake-super
    # form that has no second name to move: true when the name is free.
    private def make_way_for_link(entry : FileEntry, path : String) : Bool
      info = File.info?(path, follow_symlinks: false)
      return true unless info && info.directory?

      make_way!(entry, path, info)
    end

    # A fresh link of the target beside `path`; the create is exclusive.
    private def link_beside(path : String, target : String) : String
      tries = 0
      loop do
        temp = File.join(File.dirname(path), ".rsync-link-#{Random::Secure.hex(6)}")
        begin
          File.symlink(target, temp)
          return temp
        rescue error : File::AlreadyExistsError
          raise error if (tries += 1) >= 8
        end
      end
    end

    # Whether the name already holds the link the entry describes, which is what
    # makes a second run of the same transfer leave it alone: rsync's generator
    # compares the target and calls `set_file_attrs` without making anything,
    # and this port's own stamp for a link is applied by `apply_symlink_times`
    # whatever this decides.
    private def link_settled?(path : String, target : String) : Bool
      File.symlink?(path) && File.readlink(path) == target
    rescue File::Error
      false
    end

    # The same question for the regular file a fake-super sink stands in for a
    # link: the target is that file's content and the kind it really had is the
    # reserved one in the stored stat. A name holding a file something else
    # described — or no stored stat at all — is not settled, and a malformed
    # value still stops the run rather than being read as "no link here".
    private def placeholder_settled?(path : String, target : String) : Bool
      stored = Xattrs.read_stat(path)
      return false unless stored
      return false unless (stored.mode & FileEntry::FORMAT_MASK) == FileEntry::FORMAT_LINK

      Xattrs.placeholder_link(path) == target
    rescue File::Error
      false
    end

    # Clears the name a link is about to take. A link replaces whatever was
    # there, and a backup scheme keeps a copy of it first: rsync backs up a
    # regular file a link takes the place of, and the copy of a link is the link
    # itself. A directory is left alone here: making way for a non-directory is
    # `--force`'s business (`make_way!`).
    #
    # Answers whether the name may take the link: a copy that cannot be made
    # refuses it, and the name stays (issue 261).
    private def clear_for_link(entry : FileEntry, path : String) : Bool
      info = File.info?(path, follow_symlinks: false)
      return true if info.nil? || info.directory?

      kept = keep_or_refuse(entry.name, path)
      return false if kept.nil?

      File.delete(path) unless kept
      true
    end

    # What the alternate basis directories make of one symlink, and whether
    # they settled it.
    #
    # A link has no contents - its target is the whole of what the entry
    # describes - so the "agrees" test here is the target, read with `readlink`
    # and never followed. `--compare-dest` then leaves the name absent, and
    # only when the destination does not already hold one: stock rsync 3.5.0
    # replaces a stale link beside a matching basis instead of keeping the
    # sink's own, which is the ordinary path below. `--link-dest` hard-links the
    # copy, which a symlink can be, and `--copy-dest` needs nothing here: the
    # link this method would make is the one the caller makes anyway.
    private def settle_basis_link(entry : FileEntry, path : String, target : String) : Bool
      dirs = @basis
      return false unless dirs

      matched = dirs.match(entry.name, BasisDirs::Kind::Symlink) do |candidate|
        link_target(candidate) == target && link_agrees_link?(entry, candidate)
      end
      return false unless matched

      case dirs.mode
      when BaseMode::Compare
        !File.exists?(path) && !File.symlink?(path)
      when BaseMode::Link
        # A sink name that already holds this link is settled: replacing it
        # with another name for the same target would touch the directory's
        # mtime and, under `-b`, copy the link aside every run (issue 158).
        return true if link_settled?(path, target)

        link_from_basis(entry, path, matched)
      else
        false
      end
    end

    # A symlink's target, or nil when the name is not a link any more.
    private def link_target(path : String) : String?
      File.readlink(path)
    rescue File::Error
      nil
    end

    # Whether a symlink in a basis directory may be hard-linked into place.
    #
    # The target is what made it a match, and what is left is what a link
    # cannot be given without writing to the copy: this run would stamp the
    # destination link's own time (`apply_symlink_times`) and a hard link shares
    # that stamp with the caller's copy, so an entry whose stamp differs lands
    # as a new link instead. A link's permissions are not its own, so there is
    # nothing else to compare.
    private def link_agrees_link?(entry : FileEntry, candidate : String) : Bool
      stat = File.info?(candidate, follow_symlinks: false)
      return false unless stat && stat.symlink?

      same_attributes?(entry, stat, candidate, perms: false)
    end

    # Makes the fifos, sockets and device nodes the list carries. They have no
    # data behind them, so openrsync makes each one in `pre_fifo()`,
    # `pre_sock()` and `pre_dev()` while it walks the list; here they are made
    # with the rest of the tree, before anything is asked for.
    private def prepare_specials(list : FileList, linked : Set(String)) : Nil
      return unless @options.dry_run.disabled?

      list.entries.each { |entry| prepare_special(entry, linked) }
    end

    # One entry of #prepare_specials (see #prepare_link for the walk in order).
    private def prepare_special(entry : FileEntry, linked : Set(String)) : Nil
      return unless special?(entry)
      return if undescribed?(entry)
      return if under_failed_dir?(entry.name)
      return if linked.includes?(entry.name)

      # The reference warns "skipping non-regular file" and goes on when the
      # transfer does not carry the kind, or when a node needs a privilege
      # this side does not have. It is a notice and not an error: stock still
      # exits 0 (measured), and the itemized report has no line for it.
      if skipped_special?(entry)
        report_info(%(skipping non-regular file "#{problem_text(entry.name)}"))
        return
      end

      make_special(entry)
    end

    # What a dry run can say of the names a real run makes before any data
    # arrives: a link or a special that has to replace a directory the run may
    # not remove fails there, and so does the dry run (exit 23, as stock's).
    # Nothing is removed.
    private def check_ways(list : FileList, linked : Set(String)) : Nil
      return if @options.dry_run.disabled?

      list.entries.each { |entry| check_way(entry, linked) }
    end

    # One entry of #check_ways.
    private def check_way(entry : FileEntry, linked : Set(String)) : Nil
      return if linked.includes?(entry.name)
      return unless way_made?(entry)

      path = path_for(entry)
      # A link a real run would put at a name that holds something else keeps
      # that something as a copy, which a dry run tells as well.
      if entry.symlink? && !link_settled?(path, entry.link || "")
        dry_backup_line(entry.name, path).try { |line| tell_peer(line) }
      end
      make_way!(entry, path, File.info?(path, follow_symlinks: false))
    rescue error : File::Error
      unreachable!(entry.name, error)
    end

    # Whether a real run makes this link or special before any data arrives.
    private def way_made?(entry : FileEntry) : Bool
      return false unless entry.symlink? || special?(entry)
      return false if undescribed?(entry) || under_failed_dir?(entry.name)
      return false if replaced_below?(entry.name)
      return skipped_special?(entry) == false unless entry.symlink?

      @options.preserve_links && !(@options.safe_links && LinkTarget.unsafe?(entry.link || "", entry.name))
    end

    # The sink's own lstat of a name, or nothing for a name a dry run knows to
    # be below what the list replaces.
    private def held_info(entry : FileEntry, path : String) : File::Info?
      return if replaced_below?(entry.name)

      File.info?(path, follow_symlinks: false)
    end

    # Whether the entry is one of the things with no data behind it.
    private def special?(entry : FileEntry) : Bool
      entry.fifo? || entry.socket? || entry.char_device? || entry.block_device?
    end

    # Whether this side will not make a special entry at all. A fifo or a socket
    # only needs the option that carries specials (Linux lets anyone `mknod` a
    # socket, and stock tries it as any user, measured); a device node is a
    # `mknod()` call that only a superuser may make, which is the test
    # openrsync's `pre_dev()` makes before it tries.
    private def skipped_special?(entry : FileEntry) : Bool
      return false unless special?(entry)
      return !@options.specials if entry.fifo? || entry.socket?

      # A device node is a `mknod()` call only a super-user may make, which is
      # the test `--super` is for: with it this side attempts one anyway and
      # reports what it could not do, instead of leaving the peer's entry out. A fake-super transfer always has
      # somewhere to put a special it may not create — the placeholder
      # `create_special` makes — so that one never needs the privilege.
      privileged = @options.super_work?
      return true unless @options.devices

      !@options.fake_super && !privileged
    end

    # One special entry made where it belongs, with the attributes the sender
    # described. Whatever is in the way goes first, the way openrsync's
    # `pre_fifo()` unlinks a name that is not the thing being made. A name
    # that cannot be made is one error, and the transfer carries on.
    private def make_special(entry : FileEntry) : Nil
      guard_parents!(entry.name)
      path = path_for(entry)
      return if settle_basis_special(entry, path)

      info = File.info?(path, follow_symlinks: false)
      # Without `-p` the node takes the mode the name held (see #held_special_mode),
      # and it is read before anything below removes the name.
      entry.sink_mode = held_special_mode(info)

      if info && !same_special?(entry, info, path)
        cleared = clear_for_special(entry, path, info)
        # A copy that could not be made said why, and the name stays (issue 261).
        return if cleared.nil?
        unless cleared
          @refused_ways << entry.name
          @errors += 1
          way = "could not make way for new special file: #{problem_text(entry.name)}"
          info.directory? ? say_refused_way(way, entry.name) : report_problem(way)
          return
        end
        info = nil
      end

      unless info
        begin
          create_special(entry, path)
        rescue error : File::Error
          entry_failed("generator", %(mknod "#{problem_text(path)}" failed), error)
          return
        end
      end

      apply_metadata(entry, path)
    rescue error : File::Error
      entry_failed("generator", %(recv_generator: failed to stat "#{problem_text(path_for(entry))}"), error)
    end

    # What the alternate basis directories make of one fifo, socket or device
    # node, and whether they settled it. A node has no contents, so the copy
    # that agrees is a node of the same kind with the attributes this run
    # preserves (issue 188, measured against stock 3.5.0 at 27, 29, 30 and 31:
    # without `-p` a copy's mode is its own). `--compare-dest` leaves an absent
    # name absent, and `--link-dest` hard-links the node into an absent name, as
    # for a symlink. A name the sink already holds goes the ordinary way: stock
    # keeps a node of the same kind there and makes a new one over anything else
    # (measured). A `--copy-dest` copy is no basis for a node: stock makes the
    # node anew.
    private def settle_basis_special(entry : FileEntry, path : String) : Bool
      dirs = @basis
      return false unless dirs

      matched = settling_special(entry)
      return false unless matched

      case dirs.mode
      when BaseMode::Compare
        !File.exists?(path) && !File.symlink?(path)
      when BaseMode::Link
        return false if File.info?(path, follow_symlinks: false)

        link_from_basis(entry, path, matched)
      else
        false
      end
    end

    # The first copy of a fifo, socket or device node a basis directory holds
    # that agrees with the entry, or nil when none does.
    private def settling_special(entry : FileEntry) : String?
      dirs = @basis
      return unless dirs

      dirs.match(entry.name, BasisDirs::Kind::Special) do |candidate|
        special_agrees?(entry, candidate)
      end
    end

    # Whether a basis node is the kind of node the entry describes and carries
    # the attributes this run preserves. Its kind is compared through
    # `same_special?`, so a fifo never agrees with a socket or a device.
    private def special_agrees?(entry : FileEntry, candidate : String) : Bool
      stat = File.info?(candidate, follow_symlinks: false)
      return false unless stat && same_special?(entry, stat, candidate)

      same_attributes?(entry, stat, candidate)
    end

    # Whether what is already at the path is the thing the list describes. The
    # device number is not compared: `File::Info` does not carry one, so a
    # node of the right kind is left as it is.
    #
    # That holds under `--fake-super` too: a fifo or socket that is already
    # there is kept and gets its attributes, as stock keeps it (issue 196). A
    # special that is not a node there is a regular placeholder under
    # `--fake-super`. It is the same thing only when it is empty and its stored
    # stat describes the same kind, so a stale regular file keeps no payload and
    # a placeholder for another kind is replaced instead of re-described (issue
    # 109).
    private def same_special?(entry : FileEntry, info : File::Info,
                              path : String) : Bool
      return true if special_node?(entry, info)
      return false unless @options.fake_super
      return false unless info.file? && info.size.zero?

      stored = Xattrs.read_stat(path)
      return false unless stored

      (stored.mode & FileEntry::FORMAT_MASK) == (entry.mode & FileEntry::FORMAT_MASK)
    end

    # Whether the name is a fifo, socket or device node of the entry's own kind.
    private def special_node?(entry : FileEntry, info : File::Info) : Bool
      kind = info.type
      if entry.fifo?
        kind.pipe?
      elsif entry.socket?
        kind.socket?
      elsif entry.char_device?
        kind.character_device?
      else
        kind.block_device?
      end
    end

    # Empties the name a special entry is about to take: a file or a link is
    # unlinked, a directory is emptied as #make_way! empties one (only when it
    # is empty, unless the run forces or deletes). A directory that stays is
    # left alone, and the entry fails instead of the transfer.
    #
    # Under a backup scheme a file or a link is moved aside rather than
    # unlinked: rsync copies a regular file a fifo takes the place of, so the
    # bytes are still there afterwards. A directory is never copied, so an
    # empty one goes the way it always did.
    #
    # Answers true when the name is clear, false when it could not be, and nil
    # when its copy could not be made and the name is refused (issue 261).
    private def clear_for_special(entry : FileEntry, path : String,
                                  info : File::Info) : Bool?
      if info.directory?
        return clear_replaced_directory(entry.name, path, entry.regular?)
      else
        kept = keep_or_refuse(entry.name, path)
        return if kept.nil?
        return true if kept

        File.delete(path)
      end
      true
    rescue File::Error
      false
    end

    # Makes the regular file a fake-super sink stands a name in for: a device,
    # a fifo, a socket with no content, and a symlink with its target as the
    # content. The mode, the times and the `rsync.%stat` that says what it
    # really was all follow in `apply_metadata()`.
    #
    # The create is exclusive so a peer cannot have pre-created a link there
    # and redirected the write, which is the same guard the received file's own
    # temporary name makes.
    private def write_placeholder(path : String, content : String) : Bool
      fd = LibC.open(path, LibC::O_WRONLY | LibC::O_CREAT | LibC::O_EXCL, 0o600)
      return false if fd.negative?

      io = IO::FileDescriptor.new(fd)
      begin
        io.write(content.to_slice)
        io.flush
      ensure
        io.close
      end
      true
    rescue IO::Error
      false
    end

    # The mode a fifo, socket or device node lends to the node that takes its
    # name when `-p` is off: the mode of whatever regular file, fifo, socket or
    # device the name held, kept or replaced (measured against stock 3.5.0: a
    # fifo over a 0600 file is 0600, over a 0444 file 0444, over an existing
    # fifo it keeps that fifo's mode, and over a socket the socket's 0700). A
    # file the process cannot read lends its mode all the same (0000 and 0200
    # measured). A symbolic link lends nothing, since stock would give its 0777
    # and this port never takes a link's mode for a file, and an empty directory
    # lends nothing either: the node gets the sender's mode under the umask, as
    # a new name does. Under `--fake-super` the stored stat says what the name
    # held, so nothing is lent here.
    private def held_special_mode(info : File::Info?) : UInt32?
      return if @options.fake_super
      return unless info
      return if info.directory? || info.symlink?

      Permissions.mode_of(info)
    end

    # The permission bits a new fifo or node is made with. It is the mode
    # `apply_mode()` sets once the entry exists: `mkfifo()` and `mknod()` only
    # remove bits with the umask, so the node is never open to more users than
    # its final mode allows, even for the moment before the chmod.
    private def special_mode(entry : FileEntry) : UInt32
      return entry.mode & 0o7777_u32 if @options.preserve_perms?

      Permissions.dest_mode(entry.mode, entry.sink_mode, @options.executability,
        @default_perms) & 0o7777_u32
    end

    # Makes one fifo or node. The mode is set by `apply_metadata()` once the
    # entry exists, because `mkfifo()` answers to the umask. A device number
    # the peer sent as a negative int is taken as the bits it carries rather
    # than raising where a node is what was asked for.
    private def create_special(entry : FileEntry, path : String) : Nil
      # A fake-super sink cannot have the fifo, the socket or the node itself —
      # or at least cannot dress it — so it keeps an empty regular file with
      # the described stat beside it, and the sender reads the kind back out of
      # that attribute. Stock rsync 3.5.0 leaves a regular file of the
      # described access permissions behind for every one of them.
      if @options.fake_super
        raise File::Error.from_errno("mknod", file: path) unless write_placeholder(path, "")
        return
      end

      if entry.fifo?
        raise File::Error.from_errno("mknod", file: path) unless LibC.mkfifo(path, special_mode(entry).to_u).zero?
        return
      end

      kind = LibC::ModeT.new(entry.mode & FileEntry::FORMAT_MASK)
      device = LibC::DevT.new!(entry.rdev.unsafe_as(UInt32))
      raise File::Error.from_errno("mknod", file: path) unless LibC.mknod(path, kind | special_mode(entry).to_u, device).zero?
    end

    # Asks for every regular file of one batch that is missing or differs, and
    # for the attribute values the batch could only describe. Each request is
    # registered with *requests* before its bytes go out, which is what the
    # fiber reading their answers matches them against.
    #
    # A copy that already matches is left as it is but still gets the
    # attributes the transfer asked for, which is what the reference does
    # with its "up to date" outcome; a file one of the skip options rules out
    # is left completely alone.
    private def request_files(list : FileList, links : HardLinks?,
                              requests : Requests) : Nil
      list.entries.each_with_index do |entry, index|
        request_entry(index, entry, links, requests)
      end
    end

    # A name that needs no data but has something to say, as a request of its
    # own: its change flags (and its leader's name), which a receiving server's
    # client prints. Nothing is sent when there is nothing to say or this side
    # is not a server.
    private def request_item(index : Int32, entry : FileEntry, requests : Requests) : Nil
      return unless @wire_items.has_key?(entry.name)
      # A follower whose leader's way is not settled yet is sent by #settle_late.
      return if @late_names.includes?(entry.name)

      # Stock's dry run says a directory's copy a second time, just before the
      # directory's line, when the session uses incremental recursion and the
      # run keeps the times of directories under `--backup-dir` (measured at 30
      # and 31 with `--delete`, `--delete-during`, `--delete-delay`, and not with
      # `--delete-after`, `--delete-before` or `--no-inc-recursive`, which stock
      # runs without incremental recursion; not with `-b`, `-O` or `--no-times`).
      if @session.inc_recurse? && @options.dry_run.full? && @options.backup_dir &&
         @options.preserve_times && !omit_dir_times?
        dry_directory_copy(entry).try { |line| tell_peer(line) }
      end
      request(index, entry, transfer: false)
      request_sent(requests)
    end

    # The verdict for a regular file's request. A directory the walk of
    # #prepare_ways already made way for (`early`) is gone, so its verdict is the
    # transfer it was judged to be then.
    private def request_verdict(entry : FileEntry, stat : File::Info?, path : String,
                                early : Bool?) : Verdict
      early.nil? ? verdict(entry, stat, path) : Verdict::Transfer
    end

    # Whether the way for a regular file's name is free when its request is
    # written: made now, or made by the walk of #prepare_ways (`early`), where a
    # refusal is `false`.
    private def regular_way_free?(entry : FileEntry, path : String, stat : File::Info?,
                                  early : Bool?) : Bool
      early.nil? ? make_way!(entry, path, stat) : early
    end

    # One entry's share of a batch: its transfer request, or its attribute
    # values alone when it is not a regular file, or nothing at all when the
    # list does not describe it as a name to write — which is a copy of a name
    # a fold emptied, a directory `--prune-empty-dirs` took back out, or a
    # missing argument that only asks for a deletion.
    private def request_entry(index : Int32, entry : FileEntry, links : HardLinks?,
                              requests : Requests) : Nil
      return if undescribed?(entry)
      return if skipped_below_failed?(entry, links)
      # Asked before this file can land, which is when its answer is true.
      wanted?(entry)
      # With -H even a name with no group yet: the rest of its group may come in
      # a later chunk, and the links made at the end must not replace a file an
      # option kept.
      left_alone?(entry) if links && entry.regular?
      if links && links.follows?(entry.name)
        if link_leader(entry, links)
          request_item(index, entry, requests)
          return
        end

        # Not linked: left alone, or asked for as a file of its own.
        @unlinked_followers << entry.name
        return unless wanted?(entry)
      end
      guard_parents!(entry.name)

      if entry.regular?
        # A replayed recording holds one answer per file: one its generator ran
        # ahead with has already landed this entry, so asking again would wait
        # for an answer the file does not hold.
        request_file(index, entry, requests) unless @replayed.includes?(index)
      else
        report_placed(index, entry)
        request_entry_xattrs(index, entry, requests)
      end
    rescue error : File::Error
      # Whatever failed here happened before this entry's request began to be
      # written (see #request), so the stream is still in step.
      mark_not_landed(entry.name)
      unreachable!(entry.name, error)
    end

    # Whether the entry is below a directory that was not made, which skips it;
    # a name `--ignore-existing` left below something it kept is also a failure.
    # A name of a hard-link group left unmade as a whole is skipped too (issue 192).
    private def skipped_below_failed?(entry : FileEntry, links : HardLinks?) : Bool
      return spoiled_group?(entry.name, links) unless under_failed_dir?(entry.name)

      held_child_failed(entry) if !@held_dirs.empty? && held_child?(entry.name) && wanted?(entry)
      true
    end

    private def held_child?(name : String) : Bool
      parent = name.rpartition('/')[0]
      !parent.empty? && @held_dirs.includes?(parent)
    end

    # One name below a directory `--ignore-existing` did not make. A dry run
    # makes no directory, so a directory below it does not fail, and a name below
    # a link does not either (measured: stock looks at `x/y` through the link,
    # finds nothing and says it is new, where a file at `x` fails).
    private def held_child_failed(entry : FileEntry) : Nil
      unless @options.dry_run.disabled?
        return if entry.directory?
        return if File.symlink?(path_for_name(entry.name.rpartition('/')[0]))
      end

      @errors += 1
    end

    # The names the list holds as something other than a directory that this run
    # will not write (`--ignore-existing`, a size limit, `-u`, a link or special
    # it does not carry or may not make). Where the sink holds a directory at one
    # of them the directory stays whole, and so does what is in it: a delete scan
    # does not go in (issue 73; measured: stock rsync 3.5.0 keeps the content at
    # every protocol and every `--delete-*` timing). A name that *will* replace
    # the directory is not in the set, and its content is deleted as before.
    private def names_left_alone(list : FileList) : Set(String)
      names = Set(String).new
      quietly do
        list.entries.each do |entry|
          next if entry.directory? || entry.pruned? || entry.missing?

          names << entry.name if entry_skipped?(entry)
        rescue File::Error
          # A name that cannot be looked at yet is kept whole, as a scan keeps
          # what it cannot read. Nothing is counted here: the transfer's own
          # lookup of the name counts it, once the directories above it are open.
          names << entry.name
        end
      end
      names
    end

    private def entry_skipped?(entry : FileEntry) : Bool
      return true unless wanted_name?(entry.name, entry.directory?)
      return leaves_alone?(entry) if entry.regular?
      return !@options.preserve_links || (@options.safe_links && unsafe_link?(entry)) if entry.symlink?

      special?(entry) && skipped_special?(entry)
    end

    private def unsafe_link?(entry : FileEntry) : Bool
      target = entry.link
      !target.nil? && LinkTarget.unsafe?(target, entry.name)
    end

    # Whether the list carries this entry without describing a name to write:
    # a directory `--prune-empty-dirs` took back out, a missing argument that
    # only asks for a deletion, or a second copy of a name a fold emptied. Such
    # an entry is skipped by every step that creates, dresses or reports
    # something.
    private def undescribed?(entry : FileEntry) : Bool
      entry.pruned? || entry.missing? || entry.mode_less? || entry.folded? ||
        @unreachable.includes?(entry.name) || (!entry.regular? && !wanted?(entry))
    end

    # Runs a pass that looks at the names of the list before the directories above
    # them are made or opened (stock looks at each name when it makes it, after
    # its parents). A lookup that fails inside it is not counted there: it raises
    # to the pass, which skips the name, and the later pass counts it if it still
    # fails.
    private def quietly(& : -> Nil) : Nil
      previous = @quiet
      @quiet = true
      begin
        yield
      ensure
        @quiet = previous
      end
    end

    # One name whose sink entry could not be looked at: a failure of that entry,
    # counted once, and the name is skipped from here on (#undescribed?). A lookup
    # that is not a File::Error is not this entry's and is not caught here.
    private def unreachable!(name : String, error : File::Error) : Nil
      raise error if @quiet
      return if @unreachable.includes?(name)

      @unreachable << name
      entry_failed("generator", %(recv_generator: failed to stat "#{problem_text(path_for_name(name))}"), error)
    end

    # Whether `--existing` and `--ignore-existing` leave this name to the run:
    # `--existing` wants only a name the sink already holds, `--ignore-existing`
    # only one it does not. A directory is the exception to the second: one the
    # sink holds still takes the sender's mode and stamp (measured), while a
    # directory `--existing` does not want is not made and takes everything below
    # it with it (#prepare_directories).
    #
    # The sink is asked once per name, before the run has put anything there: a
    # file this run lands would otherwise answer differently afterwards, and a
    # hard-link follower is judged by what became of its leader.
    private def wanted?(entry : FileEntry) : Bool
      wanted_name?(entry.name, entry.directory?)
    rescue error : File::Error
      # The sink cannot say whether it holds the name: that is this entry's
      # failure, and the entry is skipped (#undescribed?) rather than taken as
      # one the options leave out, which would skip what is below it silently.
      unreachable!(entry.name, error)
      true
    end

    private def wanted_name?(name : String, directory : Bool = false) : Bool
      return true unless @options.ignore_existing || @options.ignore_non_existing

      @wanted.fetch(name) do
        held = !File.info?(path_for_name(name), follow_symlinks: false).nil?
        missing_unwanted = @options.ignore_non_existing && !held
        present_unwanted = @options.ignore_existing && held && !(directory && sink_directory?(name))
        @wanted[name] = !(missing_unwanted || present_unwanted)
      end
    end

    # Whether the sink holds *name* as a real directory (a link to one is not).
    private def sink_directory?(name : String) : Bool
      File.info?(path_for_name(name), follow_symlinks: false).try(&.directory?) == true
    end

    # Whether this directory is not made because `--ignore-existing` keeps a
    # file, a link or a special at its name (measured: stock keeps it, and every
    # name the list puts below it fails, so the run ends in 23).
    private def held_by_other?(entry : FileEntry) : Bool
      @options.ignore_existing && !sink_directory?(entry.name) &&
        !File.info?(path_for(entry), follow_symlinks: false).nil?
    end

    # What the list makes before anything is requested: the directories are done
    # above; here the links, specials and the ways they need are settled, leaving
    # out the followers that will be linked to their leader (issue 175).
    #
    # A list with a missing argument, or with a hard-link follower over a
    # directory, is walked once, in list order, as stock's generator walks it: a
    # missing argument's removal, a link's or a special's way, a regular file's
    # way and a follower's way are each made when their name comes up (issues 263
    # and 269), so a directory that a name replaces is emptied before the next
    # name and not after it. Any other list keeps the passes it always had, so
    # its lines come out as before.
    private def prepare_ways(list : FileList, links : HardLinks?) : Nil
      linked = links ? linked_followers(list, links) : Set(String).new
      unless list.entries.any?(&.missing?) || (links && follower_over_directory?(list, links))
        prepare_links(list, linked)
        prepare_specials(list, linked)
        check_ways(list, linked)
        return
      end

      list.entries.each_with_index do |entry, index|
        if entry.missing?
          delete_missing(entry)
        elsif links && @options.dry_run.disabled? && early_follower?(entry, links)
          make_way_follower_early(entry, links)
        elsif entry.regular?
          make_way_early(entry, index, links)
        elsif @options.dry_run.disabled?
          prepare_link(entry, linked)
          prepare_special(entry, linked)
        else
          check_way(entry, linked)
        end
      end
    end

    # Makes way early for a regular file that a directory holds, in the walk of
    # #prepare_ways, when the request for the file would make it anyway: the
    # verdict on the directory is a transfer, and the request is not held back
    # by a link group or an earlier failure (which is what #request_entry
    # checks). A follower of a hard-link group is asked for in its own place
    # (#request_entry), so its way is left to that. Stock's generator empties
    # the directory when it reaches the file, before it asks for the data, so
    # the directory is empty even when the file then fails to transfer
    # (measured with an unreadable source at 27 to 31). The refusal is kept in
    # `@early_ways`, so #request_file does not ask for a file whose way was
    # refused, and does not make way twice.
    private def make_way_early(entry : FileEntry, index : Int32, links : HardLinks?) : Nil
      return if @replayed.includes?(index)
      return if undescribed?(entry) || under_failed_dir?(entry.name)
      return if links && (links.follows?(entry.name) || spoiled_group?(entry.name, links))

      path = path_for(entry)
      stat = held_info(entry, path)
      return unless stat && stat.directory?
      return unless verdict(entry, stat, path) == Verdict::Transfer

      guard_parents!(entry.name)
      @early_ways[entry.name] = make_way!(entry, path, stat)
    rescue error : File::Error
      @early_ways[entry.name] = false
      mark_not_landed(entry.name)
      unreachable!(entry.name, error)
    end

    # Whether a name of the list is a hard-link follower that #link_followers
    # will link to its leader, and so may have its way made in the walk of
    # #prepare_ways (#make_way_follower_early).
    private def early_follower?(entry : FileEntry, links : HardLinks) : Bool
      leader = links.followers[entry.name]?
      return false unless leader && leader != entry.name
      return false unless link_leader(entry, links)

      !unlinkable?(entry.name, leader)
    end

    # Whether a follower of the list stands on a directory, which is when the
    # walk of #prepare_ways has to make way for it at its place in the list.
    # Nothing is asked of a dry run, which removes nothing.
    private def follower_over_directory?(list : FileList, links : HardLinks) : Bool
      return false unless @options.dry_run.disabled?

      list.entries.any? do |entry|
        next false unless links.followers.has_key?(entry.name)

        info = File.info?(path_for(entry), follow_symlinks: false)
        !info.nil? && info.directory?
      end
    rescue File::Error
      false
    end

    # Makes way for a hard-link follower over a directory at its place in the
    # walk of #prepare_ways, as stock's generator empties a directory when it
    # reaches the name, so a cap spends its budget in list order (issue 269).
    # The walk makes way only where #early_clear? allows it: what a cap leaves
    # stays, as stock leaves it. The answer is kept in `@early_followers`, which
    # makes #link_followers leave a refused name alone and make no link.
    private def make_way_follower_early(entry : FileEntry, links : HardLinks) : Nil
      path = path_for(entry)
      info = File.info?(path, follow_symlinks: false)
      return unless info && info.directory?
      return unless parents_are_real?(entry.name)
      return unless early_clear?(entry, path)

      @early_followers[entry.name] = make_way_for_follower(links, entry.name, path, info)
    rescue error : File::Error
      @early_followers[entry.name] = false
      unreachable!(entry.name, error)
    end

    # Whether the removal that #link_followers would make for a follower over a
    # directory is made now, in the walk: an empty directory always is; another
    # one only under a delete or `--force`, and only where nothing keeps it for a
    # reason other than the cap (a name a rule protects, a backup copy left in
    # place, a candidate in a directory that cannot be written). A cap that has
    # no room for all of it does not stop the walk: stock removes what the cap
    # leaves, in list order, and the directory stays. Read without removing
    # anything; a directory that cannot be listed is left to #link_followers.
    private def early_clear?(entry : FileEntry, path : String) : Bool
      empty = begin
        Dir.empty?(path)
      rescue File::Error
        return false
      end
      return true if empty
      return false unless @options.force_delete || deleting?

      candidates, kept = follower_scan(entry, path) || return false
      !(kept || copy_keeps?(candidates) || unwritable_below?(entry, path, candidates))
    end

    # The names of the followers that will be linked to their leader, among the
    # links and specials of a list: they are not made on their own account first,
    # since the link replaces them and a directory in the way is dealt with once
    # (issue 175). Asked before anything is made, so the answers are those a name
    # gives before this run lands it.
    private def linked_followers(list : FileList, links : HardLinks) : Set(String)
      names = Set(String).new
      list.entries.each do |entry|
        next if entry.regular? || entry.directory?
        names << entry.name if link_leader(entry, links)
      end
      names
    end

    # Whether the hard-link group of *name* is left unmade as a whole, which
    # records its leader for the link pass (issue 192).
    private def spoiled_group?(name : String, links : HardLinks?) : Bool
      return false unless links && group_left_alone?(name, links)

      @spoiled_groups << (links.followers[name]? || name)
      true
    end

    # Whether the hard-link group *name* is in is left unmade as a whole, as stock
    # leaves it (measured with 3.5.0, list runs, `-aH --ignore-existing`, a kept
    # symlink to a directory outside the destination, issue 192): when the last
    # member in list order lies below a directory the run keeps. The list is the
    # sender's order, which is the order stock reads it in (from 29 a directory's
    # files come before its subdirectories), so the last member is stock's.
    private def group_left_alone?(name : String, links : HardLinks) : Bool
      return false if @held_dirs.empty?

      last = group_of(name, links).try(&.last?)
      return false unless last

      below_held_dir?(last.name)
    end

    # The members of the hard-link group *name* is in. `HardLinks#members` is
    # keyed by the first name of a group, not by its elected leader, so the index
    # is built once for each list (or chunk) that is asked about.
    private def group_of(name : String, links : HardLinks) : Array(FileEntry)?
      unless @group_index_for.try &.same?(links)
        index = {} of String => Array(FileEntry)
        links.members.each_value { |members| members.each { |member| index[member.name] = members } }
        @group_index = index
        @group_index_for = links
      end
      @group_index[name]?
    end

    # The leader a hard-link follower is to be linked to, when it is to be
    # linked at all: the follower and its leader are both wanted. A follower
    # whose leader is skipped is a file of its own (stock asks for it, measured),
    # and a follower the options leave alone is not touched.
    private def link_leader(entry : FileEntry, links : HardLinks?) : String?
      leader = links.try(&.followers[entry.name]?)
      return unless leader && leader != entry.name
      return if left_alone?(entry)
      # `--max-size` and `--min-size` leave the whole group alone: its members
      # are one file of one size.
      return if outside_size_limits?(entry)
      # A leader below a directory this run keeps is no leader: nothing is
      # written there, so a group that is made has a follower that is a file of
      # its own (issue 192).
      return if below_held_dir?(leader)
      return leader unless @options.ignore_existing || @options.ignore_non_existing

      # The leader is asked about by name: a follower can come before it in the
      # list. A link or a special leader is never asked for (it has no data).
      leader if wanted?(entry) && wanted_name?(leader)
    end

    # Which name of each hard-link group is transferred and the rest linked to
    # (issue 58, measured against stock 3.5.0 at 27, 29, 30 and 31): the first
    # member, in list order, that the sink already holds as a regular file; else,
    # without `-p`, the first member an alternate basis directory holds a copy of
    # (the file is then built from that copy, so it keeps the copy's mode and is
    # not hard-linked to another name's copy: issue 183); else the first member a
    # `--copy-dest` or `--link-dest` directory settles; a member before that one
    # with a partial copy or a near name under `--fuzzy` leads instead
    # (#started_before); a group that holds none transfers its last member. A member an option leaves alone
    # (`--update` keeps it, `--existing`, `--ignore-existing`, a size limit) is
    # nobody's leader and is not linked; one a `--compare-dest` directory holds
    # does not lead either (#kept_elsewhere?). A chunked list only knows the
    # members that have arrived, so a name held in a later chunk cannot be the
    # leader.
    private def elect_leaders(links : HardLinks) : HardLinks
      share_digests(links)
      links.elect(@group_leaders) do |members|
        candidates = members.reject { |entry| left_alone?(entry) || kept_elsewhere?(entry) }
        leader = candidates.find { |entry| holds_regular?(entry) } ||
                 (@options.preserve_perms? ? nil : candidates.find { |entry| basis_copy?(entry) }) ||
                 candidates.find { |entry| holds_for_link?(entry) }
        leader = started_before(candidates, leader) || leader || candidates.last?
        leader.try(&.name)
      end
    end

    # The first member ahead of *held* (of them all when it is nil) that has
    # something to start from though the sink holds no file under its name: a
    # partial copy, or a near name under `--fuzzy`. Stock takes the first member
    # with a basis of any kind, in list order (measured at 27, 29, 30 and 31,
    # issue 278), except that an append starts from the name's own file alone.
    # The scan is the election's own: `@fuzzy` keeps the directory it scanned
    # last, and a request must see it as the removals left it.
    private def started_before(candidates : Array(FileEntry), held : FileEntry?) : FileEntry?
      return if @options.appending? || (@partial_dir.nil? && @fuzzy.nil?)

      scan = @fuzzy.try { |fuzzy| FuzzyBasis.new(fuzzy.extras) }
      candidates.each do |entry|
        return if entry.same?(held)

        path = path_for(entry)
        return entry if partial_basis(entry, path) || scan.try(&.find(entry, path))
      end
      nil
    end

    # The list carries a group's one digest on one of its names, zeros on the
    # others, and
    # `--checksum` compares any name of the group the sink or a basis directory
    # holds against it, so the others take it over before one is chosen.
    private def share_digests(links : HardLinks) : Nil
      links.members.each_value do |entries|
        next unless digest = entries.find { |entry| !entry.digest.all?(&.zero?) }.try(&.digest)

        entries.each { |entry| entry.digest = digest if entry.digest.all?(&.zero?) }
      end
    end

    # Whether an option leaves this regular file as it is: `--existing` or
    # `--ignore-existing` do not want it, a size limit rules it out, or
    # `--update` keeps a newer copy. Asked once per name, before the run has put
    # anything there: a file this run lands would answer differently afterwards.
    private def left_alone?(entry : FileEntry) : Bool
      @left_alone.fetch(entry.name) { |name| @left_alone[name] = leaves_alone?(entry) }
    rescue error : File::Error
      unreachable!(entry.name, error)
      true
    end

    # Whether a `--compare-dest` directory holds this file, so the sink is not to
    # have it on its own account. Such a name cannot lead its group: the others
    # would be linked to a file that is not there, and be missing from both
    # places. It is still linked to a leader that is.
    private def kept_elsewhere?(entry : FileEntry) : Bool
      dirs = @basis
      !dirs.nil? && dirs.mode.compare? && basis_settles?(entry)
    end

    private def leaves_alone?(entry : FileEntry) : Bool
      return true unless wanted_name?(entry.name, entry.directory?)
      return true if outside_size_limits?(entry)

      return true if kept_by_append?(entry)

      @options.update && newer?(path_for(entry), entry)
    end

    # Whether an append leaves the sink's copy as it is though it is not the
    # sender's file: it is at least as long, so there is nothing to add. It is
    # then no copy of its group (measured, issue 75): linking the other names to
    # it would give them its content, and linking it would lose that content.
    private def kept_by_append?(entry : FileEntry) : Bool
      return false unless @options.appending? && entry.regular?

      path = path_for(entry)
      info = File.info?(path, follow_symlinks: false)
      return false unless info && info.file? && info.size >= entry.size

      !quick_check(entry, info, path, true)
    end

    # Whether the sink holds this name as a regular file, or a basis directory
    # that copies or links settles it, either of which is a copy of the group
    # the other names can be linked to without a byte crossing.
    private def holds_for_link?(entry : FileEntry) : Bool
      return true if holds_regular?(entry)

      dirs = @basis
      !dirs.nil? && dirs.mode.in?(BaseMode::Copy, BaseMode::Link) && basis_settles?(entry)
    end

    # Whether the sink holds this name as a regular file.
    private def holds_regular?(entry : FileEntry) : Bool
      info = File.info?(path_for(entry), follow_symlinks: false)
      info.try(&.file?) || false
    end

    # Whether an alternate basis directory holds a regular file under this name,
    # which a delta is built from. Without `-p` the file this name becomes keeps
    # the mode of that copy (stock 3.5.0, measured), so the name that has one
    # leads its group ahead of the last name (issue 183).
    private def basis_copy?(entry : FileEntry) : Bool
      !@basis.try(&.first_copy(entry.name)).nil?
    end

    # Makes way for a name the list describes as something other than a
    # directory, where the sink holds a directory. An empty one always goes —
    # rsync replaces it without being asked (measured: a file arriving over an
    # empty directory of the same name lands with exit 0 and no option) — and a
    # non-empty one only when the run deletes: `--force`, or any delete timing
    # (measured against stock rsync 3.5.0: without either it reports "cannot
    # delete non-empty directory" and exits 23, keeping the tree; with either
    # the tree goes and the name is replaced, at every delete timing). A link
    # and a special file make way the same way a file does.
    #
    # Returns whether the name is free for what the list describes, so the
    # caller can leave the entry alone instead of asking for bytes it has
    # nowhere to put. A dry run removes nothing and answers what a real run
    # would.
    private def make_way!(entry : FileEntry, path : String, info : File::Info?,
                          noun : String? = nil) : Bool
      return true if entry.directory? || entry.missing? || entry.pruned?
      return true unless info
      return true unless info.directory?

      # A dirlink kept under `-K` is the sink's own, and the subtree is written
      # through it.
      return true if keep_dirlink?(path)
      return true if clear_replaced_directory(entry.name, path, entry.regular?)

      @refused_ways << entry.name
      @errors += 1
      say_refused_way("could not make way for new #{noun || way_noun(entry)}: #{problem_text(entry.name)}", entry.name)
      false
    rescue error : File::Error
      @refused_ways << entry.name
      entry_failed("generator", "could not make way for new #{noun || way_noun(entry)}: #{problem_text(entry.name)}", error)
      false
    end

    # The lines about alternate basis directories this run leaves out. Stock
    # prints them once the options are read, before anything is transferred,
    # and goes on without them, so this does the same and counts none of them
    # as an error.
    private def report_basis_notices : Nil
      @basis.try(&.notices.each { |line| report_notice(line) })
    end

    # One such line. A receiving server sends it to its client on the stream:
    # from protocol 29 as an error message, which is how stock's client shows
    # it on stderr, and below that as an info message, which stock's client
    # prints on stdout (both measured). A client role keeps it in #problems
    # and, when a stream was given, writes it there as it is.
    private def report_notice(line : String) : Nil
      @problems << line
      if @server
        return unless @session.wire.multiplex_writes?

        tag = @session.protocol >= 29 ? IOTag::Error : IOTag::Info
        @session.wire.write_bytes("#{line}\n".to_slice, tag)
      else
        @diagnostics.try(&.puts(line))
      end
    rescue IO::Error
      # A stream nobody reads is not a reason to stop the transfer.
    end

    # A copy a removal makes is told at -vv by a receiving server, as stock says it
    # (`backed up NAME to COPY`); a client's own copies are not said here.
    private def backed_up_notice : Proc(Delete::Candidate, String, Nil)?
      return unless @server && @options.verbose > 1

      ->(candidate : Delete::Candidate, copy : String) do
        tell_peer("backed up #{problem_text(candidate.name)} to #{problem_text(copy)}")
        nil
      end
    end

    # A line of ordinary output, which stock prints on the client's side: a
    # receiving server sends it as an info message, a client prints it.
    private def tell_peer(line : String) : Nil
      if @server
        return unless @session.wire.multiplex_writes?

        # Raw, as #report_problem sends: the client escapes what it prints.
        @session.wire.write_bytes("#{line}\n".to_slice, IOTag::Info)
      else
        @itemize_io.try(&.puts(LogFile.escaped(line)))
      end
    end

    # The two lines a refused way gets: the refusal and, where a non-empty
    # directory stands, "cannot delete non-empty directory". The order is stock's
    # (measured with rsync 3.5.0). A receiving server sends the refusal first from
    # protocol 29 and the "cannot" line first at 27; a stock client that receives
    # says "cannot delete" first at every protocol, push and pull.
    private def say_refused_way(way : String, name : String) : Nil
      cannot = "cannot delete non-empty directory: #{name}"
      if @server && @session.protocol >= 29
        report_problem(way)
        tell_peer(cannot)
      else
        tell_peer(cannot)
        report_problem(way)
      end
    end

    private def way_noun(entry : FileEntry) : String
      if entry.regular?
        "regular file"
      elsif entry.symlink?
        "symlink"
      else
        "special file"
      end
    end

    # Empties a directory a non-directory is to replace and removes it, and
    # reports whether it is gone (in a dry run: whether it would be). The
    # directory's contents go the way stock's `--force` and `--delete` send
    # them: children before parents and counted against `--max-delete`, and
    # under a delete timing with the run's filter rules, so a name a rule
    # protects (or hides, without `--delete-excluded`) stays and keeps the
    # directory with it. `--force` alone removes whatever the rules this side
    # holds do not protect, and a receiving server holds none without a delete
    # timing, so it removes everything.
    # A backup scheme keeps each file beside its place, which also keeps the
    # directory. No link is followed, so a link in the tree is removed, not
    # entered.
    private def clear_replaced_directory(name : String, path : String, regular : Bool) : Bool
      # Stock gives the directory its owner write before it reads it when a
      # regular file replaces it, whatever the options (see Delete.make_writable).
      # A link or a special that replaces it gets no such bit, so the directory
      # stays read-only and what is inside it is refused (measured).
      Delete.make_writable(path, @options) if regular
      empty = begin
        Dir.empty?(path)
      rescue error : File::Error
        way_trouble.call(Delete::READ_FAILED, name, error)
        return false
      end
      unless empty
        return false unless @options.force_delete || deleting?

        guard_parents!(name)
        candidates, kept = Delete.scan_replaced(path, name, @rules, @options,
          backup: backup_protect, trouble: way_trouble, protocol: @session.protocol)
        counts = perform_deletions(candidates)
        return false if !@options.dry_run.disabled? && (kept || counts.skipped > 0 || counts.failed > 0)
      end
      return true unless @options.dry_run.disabled?

      Dir.delete(path)
      true
    rescue File::Error
      # What is left in the directory (or a refusal to remove it) is the
      # caller's "cannot make way".
      false
    end

    # Whether `make_way!` refuses the directory at *path* before it removes
    # anything: a run that neither forces nor deletes does not empty a
    # non-empty one, so a non-directory cannot take its name. A directory that
    # cannot be listed is refused too, as #clear_replaced_directory finds it.
    private def way_refused?(path : String) : Bool
      return false if @options.force_delete || deleting?

      !Dir.empty?(path)
    rescue File::Error
      true
    end

    # Whether the name in the transfer holds a directory that #way_refused?
    # refuses, which is what a link to that name would be refused by.
    private def refused_name?(name : String) : Bool
      path = path_for_name(name)
      info = File.info?(path, follow_symlinks: false)
      !info.nil? && info.directory? && way_refused?(path)
    end

    # The per-file report `--remove-source-files` is built on: the index of a
    # file this side has landed, as `MSG_SUCCESS`. It is the one message of the
    # protocol that travels *from* a receiving side to a sending one, and the
    # only thing that lets a sender remove a source file it has sent.
    #
    # Nothing is reported for a directory (a source tree keeps its shape), in
    # a dry run (nothing landed), for an entry a skip option ruled out, or when
    # the option was not asked for at all. *confirmed* is the wider case — a
    # file that was already right, or that an alternate basis settled — which
    # only the modern spelling acts on: rsync's own generator reports those
    # under `remove_source_files == 1` alone, so `--remove-sent-files` removes
    # only what really travelled.
    private def report_success(index : Int32, entry : FileEntry,
                               confirmed : Bool = false) : Nil
      return unless @options.removes_sources?
      return unless @options.dry_run.disabled?
      return if entry.directory?
      return if confirmed && !@options.modern_removal?
      # A staged file is reported when it has been renamed into place.
      return if !confirmed && @delayed_indexes.includes?(index)

      @share_lock.synchronize { @reported_names << entry.name }
      # While a round's requests are written from a fiber, the wire is that
      # fiber's: the report waits its turn. The sender drains these wherever it
      # next reads, and the goodbye is the one point where every report is
      # certainly in hand, so a report that waits for the writer is one the
      # sender still acts on. Both fibers of the exchange make reports, so the
      # queue is appended under the lock that guards the shared bookkeeping.
      if held = @held_reports
        @share_lock.synchronize { held << index }
        return
      end

      @session.wire.write_int(index, IOTag::Success)
    end

    # The report for an entry that carries no data at all: a link whose target
    # is the sender's, and a special file that is there and is the right kind.
    # Both are "already landed" in the only sense the sender can check, and a
    # directory is neither — a source tree keeps its shape, so no report of a
    # directory ever removes one.
    private def report_placed(index : Int32, entry : FileEntry) : Nil
      return unless @options.removes_sources?

      path = path_for(entry)
      info = File.info?(path, follow_symlinks: false)
      return unless info

      if entry.symlink?
        report_confirmed(index, entry) unless link_moved?(path, entry)
      elsif special?(entry)
        report_confirmed(index, entry) if same_special?(entry, info, path)
      end
    end

    # The report for a name that is now a hard link to its group's leader, which
    # stock makes for every name of the group (issue 74). The sender deletes what
    # is reported, so it is made only when the leader itself was reported: a
    # leader that stands at the sink without being the sender's file (one an
    # append left alone, say) speaks for no other name.
    private def report_linked(follower : String, leader : String,
                              indexes : Hash(String, Int32)) : Nil
      return unless @reported_names.includes?(leader)
      return if @reported_names.includes?(follower)
      return unless index = indexes[follower]?
      return unless entry = entry_at(index)

      report_confirmed(index, entry)
    end

    # Where a list that came whole holds each follower, for a run that reports
    # them. A chunked one reports them as each chunk ends
    # (#link_chunk_followers).
    private def follower_indexes(links : HardLinks) : Hash(String, Int32)
      indexes = {} of String => Int32
      return indexes unless @options.modern_removal? && @chunks.nil?

      entry_limit.times do |index|
        name = entry_at(index).try(&.name)
        indexes[name] = index if name && links.followers.has_key?(name)
      end
      indexes
    end

    # The wider report: this file is in place without a byte having crossed.
    private def report_confirmed(index : Int32, entry : FileEntry) : Nil
      report_success(index, entry, confirmed: true)
    end

    # The mode a fake-super sink describes for *path* through its stored stat,
    # which a run without `-p` keeps when the name already held it. Nil when
    # `-p` preserves the sender's mode or this is not a fake-super run.
    private def fake_stored_mode(path : String) : UInt32?
      return unless @options.fake_super
      return if @options.preserve_perms?

      Xattrs.read_stat(path).try(&.mode)
    end

    # The mode a directory's existing name lends a `-p`-less run, from its
    # fake-super stat when there is one and its real stat otherwise.
    private def remember_sink_mode(entry : FileEntry, path : String,
                                   info : File::Info) : Nil
      entry.sink_mode = fake_stored_mode(path) || Permissions.mode_of(info)
    end

    # The attribute-only update's version: the stored description replaces
    # the real one when fake-super holds it, since nothing is being opened as
    # a fresh transfer basis.
    private def adopt_stored_sink_mode(entry : FileEntry, path : String) : Nil
      entry.sink_mode = fake_stored_mode(path) || entry.sink_mode
    end

    # The mode a name lends to the regular file that lands on it: a regular
    # file's own, nothing for a link, a directory or a special (they are
    # replaced; a special lends through #held_special_mode), and nothing for a
    # file this process cannot read either (measured: stock ends a file it
    # could not open as a basis with the sender's mode, as a new one).
    private def lent_mode(info : File::Info?, path : String) : UInt32?
      return unless info && info.file?
      return if !@options.preserve_perms? && !File::Info.readable?(path)

      Permissions.mode_of(info)
    end

    # A delta whose basis is another copy lends that copy's mode when `-p` is
    # off, just as the destination itself does: stock opens the basis as its
    # `fd1` and treats it as the existing file, so a file built from a
    # `--copy-dest` or `--fuzzy` copy keeps the copy's permissions (issue 165).
    private def lend_basis_mode(entry : FileEntry, source : String) : Nil
      return if @options.preserve_perms? || entry.sink_mode

      entry.sink_mode = lent_mode(File.info?(source, follow_symlinks: false), source)
    end

    # Records that this entry's delta is built from the backup copy an
    # `--inplace --backup` run makes before the first byte lands: stock's
    # receiver names that copy as the basis so the sender may offer blocks the
    # in-place write has already passed (issue 166).
    private def mark_inplace_backup_basis(index : Int32, path : String) : Nil
      return unless @options.dry_run.disabled?
      return unless @options.inplace
      return if @options.appending?
      return unless @backup

      info = File.info?(path, follow_symlinks: false)
      return unless info && info.file? && File::Info.readable?(path)

      @request_basis[index] = BASIS_BACKUP
    end

    # One regular file's request: the data when the sink does not hold it, or
    # the attribute values alone when it does. A dry run asks for neither, and
    # the attributes still follow locally when nothing has to be fetched.
    private def request_file(index : Int32, entry : FileEntry,
                             requests : Requests) : Nil
      path = path_for(entry)
      stat = held_info(entry, path)
      # What the sink held under this name before this run wrote to it, which
      # is what decides the mode a landed file gets when `-p` is off: the sink's
      # own bits for a name that was there, the sender's masked by the default
      # permissions for one that was not. Only a regular file lends its mode:
      # a link (0777), a directory or a special at the name is replaced, and the
      # file that takes its place is new.
      entry.sink_mode = lent_mode(stat, path)
      early = @early_ways[entry.name]?
      case request_verdict(entry, stat, path, early)
      when Verdict::Skip
        nil
      when Verdict::Same
        # An attribute-only update takes the mode the sink describes through
        # its fake-super stat, which is what stock's generator compares and
        # lands (measured: a re-run of a 0444 file without `-p` keeps 100444).
        adopt_stored_sink_mode(entry, path)
        # An entry whose data is already right still carries attributes that
        # may not be: `-X` compares them here, so a name the source dropped is
        # taken off the sink without the file travelling again. A value the
        # list could only describe by digest is asked for on its own, which is
        # a report and not a transfer.
        #
        # A `--link-dest` copy that is the same file in every attribute this run
        # preserves replaces the sink's copy with a link to it, though the sink's
        # was already right (measured: stock rsync 3.5.0 does, whatever the
        # sink's own mode or stamp, and `-n` makes no link): the space is shared
        # and a `-H` group the name is in follows the basis copy. A matching
        # `--compare-dest` copy takes the sink's away.
        return if settle_held_at_request(index, entry, path)

        request_unchanged_file(index, entry, path, requests)
      when Verdict::Transfer
        # A directory standing where the list describes a file has to go first.
        # An empty one always goes; a non-empty one only under `--force`.
        return unless regular_way_free?(entry, path, stat, early)
        # An appended transfer never makes a file shorter, so a destination that
        # is already at least as long as the source is left exactly as it is:
        # not transferred, not shortened, and — measured against stock rsync
        # 3.5.0 — not even given the sender's attributes, which is the `goto
        # cleanup` its generator takes for this case. A destination that is not
        # a regular file is not one to append to, and goes through the ordinary
        # path.
        return if appending_to_longer?(index, entry, path)
        # An alternate basis directory may already hold the file the sender
        # describes, which settles it without a byte crossing: the sink is left
        # without the name, given a copy of it or given a link to it, by the
        # family the caller named. A copy that does not agree is only the basis
        # of the delta below, which is what `basis_path` finds.
        if settle_from_basis(entry, path).settled?
          report_confirmed(index, entry)
          # A copy that differs from the basis in an attribute is a line of its
          # own, which a receiving server sends as an item with no data (as an
          # unchanged file's attributes are); a link or a full copy has none.
          request_item(index, entry, requests)
          return
        end

        # A dry run still works out what it would do, but asks for nothing:
        # there is no file to write, and the sender is told -n too.
        if @options.dry_run.full?
          # A link a real run would replace is kept as a copy before the file's
          # line, which a dry run tells too (stock; a file over a file is not).
          dry_backup_line(entry.name, path, deleting: true, link: true).try { |line| tell_peer(line) }
          # Nothing is asked for, but stock counts the files a real run would
          # have moved, so the transferred lines count them too.
          @stats.files_transferred += 1
          @stats.add_transferred(entry.size)
          # A receiving server's client still prints the name: the request is
          # its flags alone, and no data follows it or answers it.
          if @server && (item = @wire_items[entry.name]?)
            @wire_items[entry.name] = {item[0] | ITEM_TRANSFER, item[1]}
            request(index, entry, transfer: false)
            request_sent(requests)
          end
          return
        end

        requests.asked(index)
        mark_inplace_backup_basis(index, path)
        request(index, entry, xattr_positions: xattr_requests(entry, path))
        request_sent(requests)
      end
    end

    # One entry whose data the sink already holds: its attributes are applied
    # here, or – when a value longer than the list can carry is owed – it joins
    # the attribute round as a report-only request. A second entry sharing a
    # set whose value another entry already asked for waits for that answer
    # instead of asking again (issue 152).
    private def request_unchanged_file(index : Int32, entry : FileEntry,
                                       path : String, requests : Requests) : Nil
      positions, pending = xattr_request_plan(entry, path)
      # A file the sink already holds as the sender describes it has landed in
      # every sense the sender cares about, so `--remove-source-files` is told
      # about it too — which is what makes the option clean up a source whose
      # copy never had to travel. The deprecated spelling hears only about
      # files that really crossed (`Options#modern_removal?`).
      report_confirmed(index, entry)
      # A partial copy of a file the sink already holds in full has served its
      # purpose without being used, and rsync drops it here too.
      clear_partial(entry, path)
      if positions.empty? && !pending
        apply_metadata(entry, path, exact_time: @options.checksum)
        apply_xattrs(entry, path)
        request_item(index, entry, requests)
      else
        @share_lock.synchronize { @xattr_deferred << index }
        request(index, entry, xattr_positions: positions, transfer: false,
          report_xattrs: pending)
        request_sent(requests)
      end
    end

    # Settles a file the sink already holds against an alternate basis
    # directory, reporting it landed when the basis answered for it. A removal
    # the sink refused is an error and is not a landing: it is neither
    # confirmed nor handed on as up to date, so the sender keeps a source the
    # sink still holds (issue 86). Reports whether the entry was handled here.
    private def settle_held_at_request(index : Int32, entry : FileEntry,
                                       path : String) : Bool
      settlement = settle_held_from_basis(entry, path)
      return false unless settlement.settled? || settlement.failed?

      if settlement.settled?
        report_confirmed(index, entry)
      else
        mark_not_landed(entry.name)
      end
      true
    end

    # A directory, a link or a special file has no data to ask for, but its
    # attributes can still be too long for the list: that is a report-only
    # request, and its answer arrives in the same round as the files' ones. A
    # special file is left out because X1 applies no set to one, and a directory
    # only under `--no-implied-dirs`, which is the one option that leaves a
    # marked directory's attributes to the sink (measured: `rsync -dptAX` at 30
    # puts the source's default ACL *and* its `user.*` attributes on the listed
    # directory).
    # The attribute values asked for a directory or link, none for what this run
    # does not make: an implied directory under `--no-implied-dirs`, or a link
    # without `-l`.
    private def dressed_positions(entry : FileEntry) : Array(Int32)
      return EMPTY_POSITIONS unless entry.directory? || entry.symlink?
      return EMPTY_POSITIONS if entry.implied_dir? && @options.noimpdirs
      return EMPTY_POSITIONS if entry.symlink? && !@options.preserve_links

      xattr_requests(entry, path_for(entry))
    end

    private def request_entry_xattrs(index : Int32, entry : FileEntry,
                                     requests : Requests) : Nil
      positions = dressed_positions(entry)
      return request_item(index, entry, requests) if positions.empty?

      @share_lock.synchronize { @xattr_deferred << index }
      request(index, entry, xattr_positions: positions, transfer: false)
      request_sent(requests)
    end

    # The values this side has to be given for one entry, as positions in the
    # set the list carried. Empty unless `-X` is on and this run really writes:
    # a value fetched for a sink nothing is putting it on would be bytes paid
    # for and thrown away.
    private def xattr_requests(entry : FileEntry, path : String) : Array(Int32)
      xattr_request_plan(entry, path)[0]
    end

    # The values this entry must ask for, and whether it is waiting for a value
    # another entry sharing the set already requested. An entry that needs a
    # value only because the sink lacks it, while an earlier entry of the same
    # set is already asking, gets no second request; it still waits for the
    # round's answer so the shared set resolves before its attributes go on
    # (issue 152).
    private def xattr_request_plan(entry : FileEntry, path : String) : {Array(Int32), Bool}
      return {EMPTY_POSITIONS, false} unless xattr_round?

      shared = nil.as(Array(Xattr)?)
      xattrs = @share_lock.synchronize do
        list = entry.xattrs
        shared = list
        list.dup
      end
      return {EMPTY_POSITIONS, false} unless xattrs.any? { |item| !item.inline? }

      held = Xattrs.collect(path)
      policy = xattr_policy
      @share_lock.synchronize do
        positions = Xattrs.wanted(xattrs, held, policy)
        next {EMPTY_POSITIONS, false} if positions.empty?

        set = shared || entry.xattrs
        asked = @xattr_requested[set.object_id] ||= Set(Int32).new
        fresh = positions.reject { |position| asked.includes?(position) }
        fresh.each { |position| asked << position }
        fresh.empty? ? {EMPTY_POSITIONS, true} : {fresh, false}
      end
    end

    # Whether this side asks the sender for attribute values at all: `-X` on
    # both command lines, a protocol whose requests carry change flags, and a
    # run that really writes. Neither dry mode asks. The full one tells the
    # peer `-n`, so it asks nothing itself, and the transfer-only one leaves
    # the peer believing it may transfer, where a flag this side never applies
    # the answer to would be a value fetched for nothing.
    private def xattr_round? : Bool
      return false unless @options.carries_attributes?
      return false unless @session.protocol >= 29

      @options.dry_run.disabled?
    end

    # The positions of no value, which is what most entries carry.
    EMPTY_POSITIONS = [] of Int32

    private def request(index : Int32, entry : FileEntry, csum : Int32 = PHASE_CSUM_SIZE,
                        xattr_positions : Array(Int32) = EMPTY_POSITIONS,
                        transfer : Bool = true, report_xattrs : Bool = false) : Nil
      # The offer is worked out before the first byte of the request is
      # written: a copy that cannot be read must not leave a request half on
      # the wire (see #offer_for).
      offer = transfer ? offer_for(index, entry, csum) : nil
      @echoes_owed.add(1_i64) unless transfer
      entry.offered_size = offer ? BlkSet.prefix_length(offer.blksz, offer.len, offer.rem) : 0_i64
      reports_xattrs = report_xattrs || !xattr_positions.empty?
      @session.wire.coalesced_writes do
        @session.wire.write_ndx(index, @session.protocol)
        # A protocol-29 generator says what it wants in a change-flag word after
        # every index; without it the peer reads the flags as part of the block
        # prologue below and neither side can make sense of the other.
        write_request_head(index, entry, transfer, reports_xattrs) if @session.protocol >= 29
        # `-X`: the values this side could only name by digest, after the flags
        # and before the block prologue, which the sender answers in the same
        # message as its own flags (`send_xattr_request()`). A second entry of
        # a shared set asks for none but still writes the terminator, the way
        # stock's generator does, so the report-only answer echoes its flag.
        if reports_xattrs
          @share_lock.synchronize { @xattr_reported << index }
          Xattrs.write_request(@session.wire, xattr_positions)
        end
        next unless offer

        basis = offer
        @session.wire.write_bytes(basis.ack_bytes)
        row = 4 + basis.csum
        buffer = Bytes.new(Math.min(basis.blks.size, 4096) * row)
        basis.blks.each_with_index do |block, i|
          pos = (i % 4096) * row
          value = block.chksum_short
          buffer[pos] = (value & 0xff).to_u8
          buffer[pos + 1] = ((value >> 8) & 0xff).to_u8
          buffer[pos + 2] = ((value >> 16) & 0xff).to_u8
          buffer[pos + 3] = ((value >> 24) & 0xff).to_u8
          buffer[pos + 4, basis.csum].copy_from(block.chksum_long) if basis.csum > 0
          if i % 4096 == 4095 || i == basis.blks.size - 1
            @session.wire.write_bytes(buffer[0, ((i % 4096) + 1) * row])
          end
        end
      end
    end

    # The protocol-29 request's flags and the optional basis byte and name
    # that follow them, in rsync's order: `ndx + iflags + [basis] + [xname]`.
    private def write_request_head(index : Int32, entry : FileEntry,
                                   transfer : Bool,
                                   report_xattrs : Bool) : Nil
      flags, xname = request_flags(entry, transfer, report_xattrs)
      basis_type = @request_basis[index]?
      flags |= ITEM_BASIS_TYPE_FOLLOWS if basis_type
      @session.wire.write_short(flags)
      @session.wire.write_byte(basis_type) if basis_type
      @session.wire.write_vstring(xname) if xname
    end

    # The change flags of a request, and the leader's name that follows them
    # when the entry is a hard link. A receiving server also says what changed,
    # so its client can print it (#wire_item_for).
    private def request_flags(entry : FileEntry, transfer : Bool,
                              report_xattrs : Bool) : {UInt16, String?}
      flags = transfer ? ITEM_TRANSFER : 0_u16
      flags |= ITEM_REPORT_XATTR if report_xattrs
      return {flags, nil} unless item = @wire_items[entry.name]?

      # The attribute flag means a request for values follows, which only a
      # request that asks for them may say.
      flags |= item[0] & ~(ITEM_TRANSFER | ITEM_REPORT_XATTR)
      flags |= item[0] & ITEM_TRANSFER if @options.dry_run.full?
      flags |= ITEM_XNAME_FOLLOWS if item[1]
      {flags, item[1]}
    end

    # The block sums a request offers. A destination this side cannot read is
    # no basis: the file is asked for whole, and nothing is counted, which is
    # what rsync does (measured: a mode-000 destination file is replaced by the
    # sender's copy and the run exits 0). The offer has to be settled before any
    # of the request is written, or the failure would leave half of it on the
    # wire.
    #
    # Under `-W` nothing is offered: the sender answers with the whole file
    # (measured: stock sends an empty block set, and its totals read
    # `matches=0 hash_hits=0`, `data=` the file's length, issue 272).
    private def offer_for(index : Int32, entry : FileEntry, csum : Int32) : BlkSet
      return empty_blocks if @options.whole_file
      append_request?(index) ? append_head(entry, path_for(entry)) : basis_blocks(entry, csum)
    rescue File::Error | BasisShrank
      empty_blocks
    end

    # One request is complete on the wire. It is pushed out here rather than
    # when the stream's buffer fills: its answer is what keeps the reading
    # fiber of an exchange busy, and a request left in the buffer while that
    # side waits for the answer to it is the deadlock the exchange exists to
    # avoid. The reader is nudged in case it has gone to sleep on an empty
    # queue.
    private def request_sent(requests : Requests) : Nil
      @session.wire.flush
      requests.sent
    end

    # The values one answer carried, put in place of the digests the list
    # described. Only a report this side really sent may be answered: the flag
    # is the peer's claim, and a value arriving for an entry nothing asked
    # about is a peer writing the sink's attributes out of thin air.
    private def read_xattr_answer(entry : FileEntry?, index : Int32, flags : UInt16) : Nil
      return if (flags & ITEM_REPORT_XATTR).zero?

      entry = entry || raise ProtocolError.new(
        "peer answered attributes for file index #{index}, which the list does not hold")

      unless @share_lock.synchronize { @xattr_reported.includes?(index) }
        raise ProtocolError.new(
          "peer answered attributes for #{entry.name}, which this side never reported")
      end

      items = @share_lock.synchronize { entry.xattrs }
      snapshot = @share_lock.synchronize { items.dup }
      answer = Xattrs.read_answer(@session.wire, snapshot)
      @share_lock.synchronize do
        items.replace(answer.items)
        entry.xattrs = items
      end
      @xattr_values_received += answer.values
    end

    # Strong-checksum bytes the first phase keeps, `CSUM_LENGTH_PHASE1`.
    PHASE_CSUM_SIZE = 2

    # Strong-checksum bytes a redo asks for: the whole digest, not a prefix, so
    # a file that failed the short checksums is checked against all of it. rsync
    # caps the count at `MIN(SUM_LENGTH, xfer_sum_len)`, which is what lets this
    # be the session's digest length rather than a fixed sixteen.
    private def full_csum_size : Int32
      @session.checksum_length
    end

    # The blocks of the copy already at the destination, or an empty set when
    # there is nothing to build on.
    #
    # The set is built straight from the file, one block at a time: the basis
    # may be far larger than the `Bytes` an image could hold, and the sender
    # only ever compares against the checksums, so nothing else is needed.
    # A basis with no blocks at all - an empty file - keeps the zeroed
    # prologue that means "nothing to offer", which is what an empty image
    # produced.
    # `Options#block_size` is an `Int64` so a caller can name any size the
    # command line accepts; the block builder's argument is a 32-bit length.
    # The command-line parsers bound it, and this keeps a caller-built Options
    # from raising `OverflowError` in an unchecked `to_i32`.
    private def block_size_param : Int32
      @options.block_size.clamp(0_i64, Int32::MAX.to_i64).to_i32
    end

    private def basis_blocks(entry : FileEntry, csum : Int32) : BlkSet
      path, known = basis_path(entry, path_for(entry))
      # A link is not a copy to offer either: the token that copied it back
      # would refuse it (see Basis), and offering its checksums would describe
      # a file outside the transfer, and carry its contents out as checksums.
      # A name `basis_path` already looked at is answered from that look.
      copy = known.nil? ? usable_copy?(path) : known
      return empty_blocks unless copy

      blocks = BlkSet.build_file(path, @session.block_seed,
        block_size: block_size_param, csum: csum,
        algorithm: checksum_algorithm, protocol: @session.protocol,
        seed_first: @session.block_seed_first?,
        quiet: -> { @session.wire.keep_alive; nil })
      blocks.blksz.zero? ? empty_blocks : blocks
    end

    private def empty_blocks : BlkSet
      BlkSet.new(0, 0, 0, 0)
    end

    # Whether this entry grows the destination rather than rebuilding it: a
    # first request under an append. A file asked for a second time is asked for
    # whole, whatever the run was doing with it, so the mode is a property of the
    # entry and not of the run alone.
    private def append_request?(index : Int32) : Bool
      @options.appending? && !@redone.includes?(index)
    end

    # Whether the destination already holds at least as many bytes as the
    # sender describes, which is what makes an appended transfer skip it.
    private def appending_to_longer?(index : Int32, entry : FileEntry, path : String) : Bool
      return false unless append_request?(index)

      info = File.info?(path, follow_symlinks: false)
      return false unless info && info.file?

      info.size >= entry.size
    end

    # The offer an append makes: the prologue a plain offer for the
    # destination's current length would carry, and no block checksums behind
    # it. The sender rebuilds that length from the geometry and starts there
    # (`receive_sums()` in `sender.c`), which is the whole of what an append
    # tells it.
    #
    # A destination that does not exist offers nothing: the geometry of a
    # zero-length file describes a zero-length prefix, so the sender sends the
    # file from its first byte and the write below creates it.
    private def append_head(entry : FileEntry, path : String) : BlkSet
      info = File.info?(path, follow_symlinks: false)
      length = info && info.file? ? info.size : 0_i64
      BlkSet.append_head(length, block_size_param, PHASE_CSUM_SIZE,
        @session.protocol)
    end

    # The file a delta is built from, and the one the matched blocks are read
    # back out of: the copy the destination holds when it really is a copy,
    # otherwise the partial one a previous run kept with `--partial-dir`, and
    # otherwise a copy `--compare-dest`, `--copy-dest` or `--link-dest` named.
    # The destination's own copy comes first because it is the copy this run is
    # replacing, and a partial copy is this side's own continuation of the same
    # file, so it stands between that copy and the caller's hierarchy. rsync
    # keeps the partial directory in the same list as the others; which of the
    # two a run prefers when both exist is this side's choice.
    #
    # The partial is guarded like the destination is: a symlink is no copy to
    # describe, and a name that resolves outside the directory it looks like it
    # is in (a `--partial-dir` living in the sink, which a previous list could
    # have planted as a link) would offer a file outside the transfer back to
    # the sender as block checksums. A basis directory's copy is guarded the
    # same way, once per candidate (see `BasisDirs#candidate`).
    #
    # `--fuzzy` is the last chance, and it only ever answers with a *near* name
    # — it never stands in for a copy that agrees, so a file is still
    # transferred and still lands at the destination's own name (see
    # `FuzzyBasis`). It comes after the caller's basis directories because
    # rsync looks for a copy of the arriving name there first, and only then
    # asks which name in the directory comes closest.
    # Returns the name with what this method knows about it as a copy: `true`
    # and `false` for a name it just probed, `nil` for one the basis
    # directories or the fuzzy scan vouched for and this method did not look
    # at, which a caller that needs the answer asks again.
    private def basis_path(entry : FileEntry, path : String) : {String, Bool?}
      return {path, true} if usable_copy?(path)

      # A relative holding directory that is not made of real directories
      # below the destination's own parent is no place to read a basis from:
      # the partial copy is ignored rather than described (issue 83).
      if partial = partial_basis(entry, path)
        return {partial, true}
      end

      if basis = @basis.try(&.first_copy(entry.name))
        return {basis, nil}
      end

      if found = @fuzzy.try(&.find(entry, path))
        return {found, nil}
      end

      # The destination's own name, which the question above already proved is
      # no copy to read: the caller need not ask a third time.
      {path, false}
    end

    # The partial copy a previous run kept of this file, when it is one this run
    # may read.
    private def partial_basis(entry : FileEntry, path : String) : String?
      partial = partial_path(entry, path)
      return unless partial && broken_holding_parent(path).nil?

      partial if usable_copy?(partial) && partial_basis_inside?(partial, path)
    end

    # Whether a copy in an alternate basis directory is the file the sender
    # described: the same size, the same modification time unless
    # `--ignore-times` says a stamp is no evidence, and - under `--checksum` -
    # the same digest as well. `--checksum` outranks `--ignore-times` as it
    # does in `quick_check` (issue 194): with both, the stamp and the digest
    # decide, as they do with `--checksum` alone.
    private def basis_agrees?(entry : FileEntry, candidate : String) : Bool
      stat = File.info?(candidate, follow_symlinks: false)
      return false unless stat && stat.file?
      return false unless stat.size == entry.size
      # Under `--size-only` the stamp is no evidence, and `--checksum` still asks
      # for the content (issue 79): a basis copy of the same size with other
      # content would otherwise be linked, copied or left to stand in for it.
      return !@options.checksum || digest_at?(entry, candidate) if @options.size_only
      return false if @options.ignore_times && !@options.checksum
      # The stamp is required even under `--checksum`, which is where this test
      # is not the sink's own quick check: stock rsync 3.5.0 leaves a copy that
      # agrees in content but not in its stamp to the delta (measured: a
      # `-c --compare-dest` run copies such a file into the destination), and
      # transfers the other way round - same stamp, different content - rather
      # than calling it up to date.
      return false unless same_stamp?(entry, candidate)
      return true unless @options.checksum

      digest_at?(entry, candidate)
    end

    # Whether a copy in an alternate basis directory may be hard-linked into
    # place.
    #
    # The link is the same inode, so every attribute the run preserves has to
    # agree already: this side cannot correct one without changing the copy the
    # caller's directory holds, and an attribute rsync would "fix" on the
    # destination would silently rewrite the basis of every later run. That is
    # rsync's own rule, and the reason a copy that agrees in content but not in
    # its metadata lands as a copy instead of a link.
    private def link_agrees?(entry : FileEntry, candidate : String) : Bool
      stat = File.info?(candidate, follow_symlinks: false)
      return false unless stat && stat.file?

      same_attributes?(entry, stat, candidate)
    end

    # Whether a copy agrees about permissions, which is the whole mode under
    # `-p` and executability alone under `-E`.
    #
    # `-E` is the only permission question a link may be given the answer to: a
    # sink copy whose bits differ but whose executability agrees is the file the
    # sender described, and linking it keeps its own bits — measured, a basis
    # copy of `0754` against a sender's `0750` is linked, and one of `0640`
    # against the same sender is not. With neither option a copy's mode is its
    # own business, so nothing has to agree.
    private def same_manner?(entry : FileEntry, stat : File::Info) : Bool
      held = Permissions.mode_of(stat)
      return (held & 0o7777) == (entry.mode & 0o7777) if @options.preserve_perms?
      return true unless @options.executability && entry.regular?

      Permissions.same_executability?(entry.mode, held)
    end

    # Whether the copy's stored `--fake-super` stat answers for the entry about
    # permissions. The real mode of a fake-super placeholder is the placeholder
    # file's own, not what the stored stat says it stands for, so the stored
    # mode is what a basis comparison has to read (issue 108).
    private def same_stored_manner?(entry : FileEntry, stored : Xattrs::Stat) : Bool
      unless (stored.mode & FileEntry::FORMAT_MASK) == (entry.mode & FileEntry::FORMAT_MASK)
        return false
      end
      return (stored.mode & 0o7777) == (entry.mode & 0o7777) if @options.preserve_perms?
      return true unless @options.executability && entry.regular?

      Permissions.same_executability?(entry.mode, stored.mode)
    end

    # Whether the copy already carries every attribute this run preserves.
    #
    # `perms` is false for a symlink, whose permissions are not its own. The
    # owner and group are compared as numbers: `File::Info` publishes the names
    # the system resolved them to, and an entry carries the id the ids list
    # settled on, which is the same view `LocalTree` and `-i` take.
    #
    # Under `--fake-super` the copy's real mode and ids are the placeholder's,
    # not the described entry's: the stored stat is what carries the description
    # the sender offered, so the comparison reads it whenever it is present.
    #
    # A stamp from protocol 31 carries nanoseconds, and a link cannot be given
    # one the copy does not already have. Below 31 the wire has no sub-second
    # count to compare against, and nothing writes one to a linked file, so
    # there is nothing to disagree about.
    private def same_attributes?(entry : FileEntry, stat : File::Info,
                                 path : String, perms : Bool = true) : Bool
      if @options.fake_super && (stored = Xattrs.read_stat(path))
        return false unless same_stored_attributes?(entry, stored, perms)
      elsif !same_real_attributes?(entry, stat, perms)
        return false
      end
      return true unless @options.preserve_times

      # The stamp is compared with the window the caller asked for, because a
      # linked name keeps the copy's own stamp and there is no way to give it
      # the sender's without writing to the copy: a copy whose stamp is inside
      # the window is the file the sender described, which is what stock rsync
      # 3.5.0 measures too (a basis two seconds off is linked under
      # `--modify-window=5` and left to the delta without it).
      same_stamp?(entry, path)
    end

    # The attributes of a real copy: its own mode, owner and group as `File::Info`
    # reports them.
    private def same_real_attributes?(entry : FileEntry, stat : File::Info,
                                      perms : Bool) : Bool
      return false if perms && !same_manner?(entry, stat)
      return false if @options.preserve_uids? && stat.owner_id.to_u32? != entry.uid
      return false if @options.preserve_gids? && stat.group_id.to_u32? != entry.gid

      true
    end

    # The attributes a fake-super placeholder describes in its stored stat.
    private def same_stored_attributes?(entry : FileEntry, stored : Xattrs::Stat,
                                        perms : Bool) : Bool
      return false if perms && !same_stored_manner?(entry, stored)
      return false if @options.preserve_uids? && stored.uid != entry.uid
      return false if @options.preserve_gids? && stored.gid != entry.gid

      true
    end

    # What a copy that agrees is worth, by the family the caller named.
    #
    # `--compare-dest` writes nothing at all: the name stays absent from the
    # destination, which is what makes a sparse backup sparse. A copy the sink
    # held that is not the file the sender described is removed, which is what
    # stock rsync 3.5.0 does with one - the basis is the answer, and a stale
    # name beside it would make the next run's comparison disagree. `--copy-dest`
    # copies the copy into place locally, and `--link-dest` links it, falling
    # back to a copy when an attribute the run preserves does not agree.
    #
    # Returns whether the directories settled the file, which is what keeps the
    # request from going out. Nothing is done for a dry run beyond the decision
    # itself: a run that changes nothing on disk makes no link and writes no
    # copy either.
    private def settle_from_basis(entry : FileEntry, path : String) : BasisSettlement
      dirs = @basis
      return BasisSettlement::NotSettled unless dirs

      # A link wants a copy that is the file in every attribute too, and the
      # first directory whose copy is not one does not end the search: stock
      # rsync 3.5.0 goes on to the next directory (measured), and only when none
      # has such a copy is the first agreeing one the basis of a copy.
      matched = settling_copy(dirs, entry)
      return BasisSettlement::NotSettled unless matched
      return BasisSettlement::Settled unless @options.dry_run.disabled?

      settle_by_mode(dirs.mode, entry, path, matched)
    rescue error : File::Error
      # A copy that could not be made (an unreadable basis file, no room for a
      # temporary one) is counted, and the sender is asked for the file as if
      # no basis had held it: that is what rsync's generator falls back to.
      entry_failed("generator", %(failed to copy "#{problem_text(path)}"), error)
      BasisSettlement::NotSettled
    end

    # The copy a basis directory settles `entry` with. A link or a
    # `--compare-dest` omission wants a copy that is the file in every
    # attribute this run preserves too, and the first directory whose copy is
    # not one does not end the search: stock rsync 3.5.0 goes on to the next
    # directory (measured). Only a link or a copy may use a copy that agrees in
    # content alone, as the basis of a local copy; a `--compare-dest` name whose
    # attributes differ is transferred, where leaving it absent would lose it.
    private def settling_copy(dirs : BasisDirs, entry : FileEntry) : String?
      return dirs.match(entry.name) { |candidate| linkable?(dirs, entry, candidate) } if dirs.mode.compare?

      # A regular file the sink holds, which the quick check refused, is not
      # replaced by a copy of a basis copy that agrees in size and stamp alone:
      # stock transfers the source (measured, issue 280). A `--link-dest` copy
      # that agrees in every attribute still stands in for it, and a
      # `--copy-dest` copy never does.
      if held_regular?(entry)
        return if dirs.mode.copy?

        return dirs.match(entry.name) { |candidate| linkable?(dirs, entry, candidate) }
      end

      full = dirs.match(entry.name) { |candidate| same_copy?(entry, candidate) }
      return full if full

      dirs.match(entry.name) { |candidate| basis_agrees?(entry, candidate) }
    end

    # Whether a basis copy is the file the sender described in content and in
    # every attribute the run preserves. A copy of that kind is taken whatever
    # the family, and before a copy that agrees in size and stamp alone, which
    # is what stock does with two directories (measured, issue 280).
    private def same_copy?(entry : FileEntry, candidate : String) : Bool
      basis_agrees?(entry, candidate) && link_agrees?(entry, candidate)
    end

    # Whether the sink holds this name as a regular file, asked once, before this
    # run writes to it. Under `--size-only` stock rsync 3.5.0 lets a basis copy
    # that agrees in size stand in only for a name the sink does not hold as a
    # regular file (measured, issue 80), and the same holds for the quick check
    # (issue 280). Only a regular file counts: a directory, a link or a special
    # at the name is no file of any size, and stock uses the basis copy there as
    # for an absent name (measured).
    private def held_regular?(entry : FileEntry) : Bool
      @held_at_start.fetch(entry.name) do |name|
        @held_at_start[name] = File.info?(path_for(entry), follow_symlinks: false).try(&.file?) || false
      end
    end

    # Whether a copy in a `--link-dest` or `--compare-dest` directory is the file the sender
    # described in content and in every attribute this run preserves, so the
    # sink can be made a second name for it.
    private def linkable?(dirs : BasisDirs, entry : FileEntry, candidate : String) : Bool
      !dirs.mode.copy? && basis_agrees?(entry, candidate) && link_agrees?(entry, candidate)
    end

    # What a basis directory does to a sink copy that was already up to date,
    # and whether it settled the name. `--link-dest` replaces the copy by a
    # link to its own when that is the same file (a name that is already the
    # same inode has nothing to change, and a link that cannot be made leaves
    # the sink's copy as it is), and `--compare-dest` takes the copy away,
    # because the directory is where the file is kept. `--copy-dest` leaves it.
    # A dry run does nothing.
    private def settle_held_from_basis(entry : FileEntry, path : String) : BasisSettlement
      dirs = @basis
      return BasisSettlement::NotSettled unless dirs
      return BasisSettlement::NotSettled unless held_basis_mode?(dirs)

      matched = dirs.match(entry.name) { |candidate| linkable?(dirs, entry, candidate) }
      return BasisSettlement::NotSettled unless matched

      held = File.info?(path, follow_symlinks: false)
      copy = File.info?(matched, follow_symlinks: false)
      return BasisSettlement::NotSettled unless held && copy
      if dirs.mode.compare?
        return compare_held_settlement(entry, path, matched)
      end
      return BasisSettlement::NotSettled if held.same_file?(copy)

      link_from_basis(entry, path, matched) ? BasisSettlement::Settled : BasisSettlement::NotSettled
    end

    # Whether a basis directory is one that changes a copy the sink already
    # holds, which only link-dest and compare-dest do, and the run really
    # writes.
    private def held_basis_mode?(dirs : BasisDirs) : Bool
      @options.dry_run.disabled? && !dirs.mode.copy? && !dirs.mode.off?
    end

    # What --compare-dest does to a held copy that agrees with the basis:
    # removes it, and a removal the sink refuses is a failed settlement.
    private def compare_held_settlement(entry : FileEntry, path : String,
                                        matched : String) : BasisSettlement
      return BasisSettlement::NotSettled if same_name?(path, matched)

      remove_stale(entry, path) ? BasisSettlement::Settled : BasisSettlement::Failed
    end

    # Whether the sink's copy and the basis directory's are one name, which is
    # what a `--compare-dest` that names the destination itself comes to. Stock
    # rsync 3.5.0 removes the file there too (measured), and with it the only
    # copy; this port keeps it.
    private def same_name?(path : String, copy : String) : Bool
      File.realpath(path) == File.realpath(copy)
    rescue File::Error
      # Not known to be two names, so nothing is removed.
      true
    end

    # What a basis directory's agreeing copy does to the sink, by family. A
    # removal the sink refuses is a failure, not a settlement (issue 86).
    private def settle_by_mode(mode : BaseMode, entry : FileEntry, path : String,
                               matched : String) : BasisSettlement
      case mode
      when BaseMode::Compare
        remove_stale(entry, path) ? BasisSettlement::Settled : BasisSettlement::Failed
      when BaseMode::Copy
        copy_from_basis(entry, path, matched)
        BasisSettlement::Settled
      when BaseMode::Link
        unless link_agrees?(entry, matched) && link_from_basis(entry, path, matched)
          copy_from_basis(entry, path, matched)
        end
        BasisSettlement::Settled
      when BaseMode::Off
        BasisSettlement::NotSettled
      else
        BasisSettlement::NotSettled
      end
    end

    # Whether an alternate basis directory already holds the file the sender
    # describes, which is what keeps `-i` from claiming it: a file the
    # directories answered for is not one this run touches, whichever family
    # the caller named, and stock rsync 3.5.0 prints no line for one under any
    # of the three. A copy or a link the sink ends up with is not itemized
    # either, which is rsync's own answer even though the run really makes one.
    private def basis_settles?(entry : FileEntry) : Bool
      dirs = @basis
      return false unless dirs

      !settling_copy(dirs, entry).nil?
    end

    # Whether a basis directory answers for the entry with no line of its own:
    # a `--compare-dest` name, a link, or a copy whose attributes already agree.
    # A copy that differs in an attribute is a local change against the copy,
    # and stock prints it (`cf...p.....`, measured issue 280).
    private def basis_quiet?(entry : FileEntry) : Bool
      dirs = @basis
      return false unless dirs

      matched = settling_copy(dirs, entry)
      return false unless matched

      return true if dirs.mode.compare?
      return false unless dirs.mode.link? || @options.preserve_times

      link_agrees?(entry, matched)
    end

    # Removes the sink's own copy of a file the basis directories answered for.
    # Only a name that is there and is not already a directory goes: nothing
    # this side did not write is removed from below the sink otherwise.
    private def remove_stale(entry : FileEntry, path : String) : Bool
      info = File.info?(path, follow_symlinks: false)
      return true if info.nil? || info.directory?

      kept = keep_replaced(entry, path)
      return false if kept.nil?

      File.delete(path) unless kept
      true
    rescue error : File::Error
      raise error if error.same?(@backup_failure)

      @errors += 1
      false
    end

    # The backup of a link or a special that a basis directory's copy replaces.
    # A regular file there is not kept: stock rsync 3.5.0 makes no copy of one it
    # takes away or links over in this case (measured, issue 78).
    #
    # Answers nil when the copy could not be made and the name is refused (issue
    # 261).
    private def keep_replaced(entry : FileEntry, path : String) : Bool?
      info = File.info?(path, follow_symlinks: false)
      return false if info.nil? || info.file? || info.directory?

      keep_or_refuse(entry.name, path)
    end

    # Builds the destination from a copy in a basis directory: a local copy,
    # byte for byte, dressed exactly as a received file is. Nothing goes to the
    # peer for it, which is the whole point of `--copy-dest`.
    #
    # The copy is built under the same exclusive temporary name a received file
    # is, and through the same chunked writer, so a `--temp-dir`, a `--partial`
    # scheme and a sparse destination behave the same way they do for a file
    # that arrived over the wire.
    private def copy_from_basis(entry : FileEntry, path : String, from : String) : Nil
      guard_parents!(entry.name)
      temp, file = open_temp(entry, path)
      begin
        writer = SparseWriter.new(file, @options.sparse ? hole_size(file) : 0_i64, entry.name)
        Chunks.each(from, noatime: @options.open_noatime) { |piece| writer.write(piece) }
        writer.finish
        # A local copy has no digest to judge it, so a basis file that changed
        # size under the copy is not the entry the list described.
        unless writer.written == entry.size
          raise Error.new("#{entry.name}: the basis copy changed while it was being copied")
        end
        apply_temp_xattrs(entry, file, from)
        apply_temp_acls(entry, file)
        if keep_or_refuse(entry.name, path, rename: true).nil?
          # The name stays as it was, and the copy is discarded (issue 261).
          close_spent(file)
          settle_temp(temp, entry, path, landed: false, discard: true)
          return
        end
        File.delete(path) if File.symlink?(path)
        rename_into_place(temp, path, entry)
        file.close
      rescue error
        # The copy never landed. What is left of it is kept the way a transfer
        # that was cut short is - a `--partial` copy at the destination's own
        # name, a `--partial-dir` one in that directory, and nothing at all
        # otherwise - and the reason it stopped goes to the caller.
        close_spent(file)
        settle_temp(temp, entry, path, landed: false, discard: false)
        raise error
      end

      @stats.files_transferred += 1
      @stats.add_transferred(entry.size)
      apply_metadata(entry, path, acls: false, accurate_time: true, who: "receiver")
      @landed_files << entry.name
    end

    # Links the destination to a copy in a basis directory, and reports whether
    # the link was made. Nothing is written to the directory: the name under
    # the sink becomes a second link to the same inode, which is rsync's own
    # arrangement and the reason the attributes had to agree first.
    #
    # A link that cannot be made - the two names on different filesystems, or a
    # directory this side may not write to - is not an error: the caller copies
    # the file instead, which is what stock rsync falls back to.
    private def link_from_basis(entry : FileEntry, path : String, from : String) : Bool
      guard_parents!(entry.name)
      # The link is made under a name of its own and renamed over the sink's
      # copy, so the name is never absent and a link that cannot be made
      # leaves what the sink held. `link(2)` does not follow a symlink at
      # `from`, and the rename replaces a symlink at `path` rather than
      # following it.
      temp = link_temp(path, from)
      begin
        if keep_replaced(entry, path).nil?
          # Refused: the copy said why, the name stays, and nothing is linked
          # or copied in its place (issue 261).
          File.delete?(temp)
          return true
        end
        File.rename(temp, path)
        @landed_files << entry.name
        true
      rescue File::Error
        File.delete?(temp)
        false
      end
    rescue File::Error
      false
    end

    # A fresh name beside `path`, made as a second name of `from`. The create is
    # exclusive, so a name that is already there is never replaced.
    private def link_temp(path : String, from : String) : String
      tries = 0
      loop do
        temp = File.join(File.dirname(path), ".rsync-link-#{Random::Secure.hex(6)}")
        begin
          File.link(from, temp)
          return temp
        rescue error : File::AlreadyExistsError
          raise error if (tries += 1) >= 8
        end
      end
    end

    # Whether the path is a copy this side may read as one: a regular file, and
    # not a link to one. One `lstat` answers both questions, since a link's own
    # kind is not a file's.
    private def usable_copy?(path : String) : Bool
      File.info?(path, follow_symlinks: false).try(&.file?) || false
    end

    # Whether `path` really lies in `dir` once both are resolved: the realpath
    # test that keeps a planted link from turning a copy this side describes
    # into a file somewhere else.
    private def resolves_inside?(path : String, dir : String) : Bool
      root = File.realpath(dir)
      resolved = File.realpath(path)
      resolved == root || resolved.starts_with?("#{root}/")
    rescue File::Error
      false
    end

    # Where the incomplete copy of one file is kept, or nil when no partial
    # directory was named. The rule is rsync's: an absolute directory is used
    # as it stands, and a relative one is resolved against the destination
    # file's own directory, which is what makes `--partial-dir=.rsync-partial`
    # give one such directory per directory of the transfer.
    private def partial_path(entry : FileEntry, path : String) : String?
      Receiver.partial_name(@partial_dir, path, entry.name)
    end

    # The first component of the relative holding directory below the
    # destination's own directory that is not a real directory, or nil when
    # every component is sound or not there yet. The holding directory comes
    # from the caller's `--partial-dir` or `--delay-updates`, but a relative
    # one lives below the sink and can be a name the peer supplied, so a link
    # planted there (`.~tmp~ -> outside`, say) must not carry staging, settling
    # or a basis read out of the tree (issue 83).
    private def broken_holding_parent(path : String) : String?
      dir = @partial_dir
      return if dir.nil? || dir.starts_with?('/')

      Receiver.broken_below(File.dirname(path), dir)
    end

    # The first component of the relative `dir`, walked below `base`, that is
    # not a real directory, or nil when every component is sound or not there
    # yet. Shared by the holding directories and `--temp-dir` (issues 83, 251).
    def self.broken_below(base : String, dir : String) : String?
      current = base
      relative = [] of String
      dir.split('/').each do |part|
        next if part.empty? || part == "."
        return part if part == ".."

        relative << part
        current = File.join(current, part)
        info = File.info?(current, follow_symlinks: false)
        return unless info
        return relative.join('/') unless info.directory?
      end
      nil
    end

    # Refuses a relative holding directory whose components below the
    # destination's directory leave the sink through anything but real
    # directories.
    private def guard_holding_parent!(entry : FileEntry, path : String) : Nil
      component = broken_holding_parent(path)
      return unless component

      raise ProtocolError.new(
        "#{entry.name}: #{component} is not a directory inside the sink")
    end

    # Whether the partial copy a basis is read from stays inside the directory
    # it is supposed to be in: the destination's own parent for a relative
    # holding directory, anchored there because resolving against the partial
    # file's own parent would let the two resolve outside together.
    private def partial_basis_inside?(partial : String, path : String) : Bool
      dir = @partial_dir
      anchor = dir && !dir.starts_with?('/') ? File.dirname(path) : File.dirname(partial)
      resolves_inside?(partial, anchor)
    end

    # The last component of a received name, which is the only part of it that
    # may be spent as a name inside a directory of this side's choosing.
    # `FileList` has already refused a name carrying a `..`, a leading slash, a
    # doubled slash or a NUL, so what is left cannot climb out of the directory
    # it is joined to; the checks here are the last word on that, and they are
    # what a spec pins without a whole transfer.
    def self.file_component(name : String, path : String) : String
      leaf = File.basename(path)
      if leaf.empty? || leaf == "." || leaf == ".." || leaf.includes?('/')
        raise ProtocolError.new("#{name}: #{leaf.inspect} is not a name to build a file under")
      end

      leaf
    end

    # The longest name a file may have on Linux. A temporary name is held to it.
    NAME_MAX = 255

    # The name a received file is built under: beside its destination unless
    # `--temp-dir` named somewhere else, in which case it is the destination's
    # own last component inside that directory. `suffix` is the caller's,
    # because the randomness that makes the create exclusive is not this
    # method's business. The name is shortened to leave room for the suffix
    # (`#fit_name`), so a long destination name still gets a temporary one
    # (issue 235).
    def self.temp_name(dir : String?, path : String, name : String, suffix : String) : String
      leaf = file_component(name, path)
      stem = fit_name(leaf, NAME_MAX - suffix.bytesize - 1)
      return "#{path.rchop(leaf)}#{stem}.#{suffix}" unless dir

      File.join(dir, "#{stem}.#{suffix}")
    end

    # The leading part of `leaf` that is at most `room` bytes. Stock rsync cuts
    # its temporary names to a prefix too, though with its own budget. A cut
    # that would split a UTF-8 character (a continuation byte at the cut) is
    # moved back to that character's start, at most three bytes, so the kept
    # part does not end in a broken character; bytes that are not UTF-8 are cut
    # at `room`.
    def self.fit_name(leaf : String, room : Int32) : String
      return leaf if leaf.bytesize <= room

      bytes = leaf.to_slice
      cut = room
      while cut > room - 4 && (bytes[cut] & 0xC0) == 0x80
        cut -= 1
      end
      cut = room if (bytes[cut] & 0xC0) == 0x80
      leaf.byte_slice(0, cut)
    end

    # Where `--partial-dir` keeps the incomplete copy of one file: see
    # `#partial_path` for the two spellings of a directory.
    def self.partial_name(dir : String?, path : String, name : String) : String?
      return unless dir

      leaf = file_component(name, path)
      return File.join(dir, leaf) if dir.starts_with?('/')

      File.join(File.dirname(path), dir, leaf)
    end

    # A directory this side writes temporary or partial files in, as it will be
    # used, or nil when none was named. Checked once rather than per file: an
    # empty value names nowhere, a control byte would reach a path call as
    # something other than a path, and a `..` component would take the name
    # this side adds out of the directory the caller named. A trailing slash is
    # folded away so every composed name has one spelling.
    #
    # Public because it is the whole of the rule, and a spec pins it without a
    # transfer.
    def self.work_dir(label : String, dir : String?) : String?
      return unless dir

      folded = dir.rstrip('/')
      if folded.empty?
        raise Error.new("#{label}: #{dir.inspect} is not a directory to build a file in")
      end

      folded.to_slice.each_with_index do |byte, index|
        next unless byte < 0x20 || byte == 0x7f

        code = byte.to_s(16).rjust(2, '0')
        raise Error.new("#{label} holds a control byte (0x#{code}) at offset #{index}: #{dir.inspect}")
      end

      folded.split('/').each_with_index do |part, index|
        next if index.zero? && part.empty?
        next unless part == ".."

        raise Error.new("#{label}: #{dir.inspect} climbs out of the directory it names")
      end

      folded
    end

    # The file a received file is built in and the name it is built under.
    #
    # Beside the target unless `--temp-dir` named a directory, so that the
    # rename into place stays atomic; with one it is that directory and the
    # rename crosses directories instead, which only works within one
    # filesystem (`#rename_into_place`). Either way the name is random and the
    # create is exclusive, so a peer that pre-created a file or a link there
    # cannot make this write somewhere else; that is what openrsync's
    # `mkstempat()` guards against.
    #
    # The descriptor the create returned is the one the bytes are written
    # through. Reopening the name instead would leave a window in which the
    # name could be swapped for something else before the write, undoing the
    # exclusivity the create just established. A regular file descriptor
    # always blocks, so wrapping it in an `IO::FileDescriptor` is the whole
    # adoption.
    #
    # `--open-noatime` adds `O_NOATIME` to the create; a file this side has
    # just made is its own, so the fallback in `Chunks.open_descriptor` is only
    # there for the case where the process is writing into somebody else's
    # directory with an id it does not own.
    private def open_temp(entry : FileEntry, path : String) : {String, IO::FileDescriptor}
      guard_temp_dir!(entry)
      loop do
        name = Receiver.temp_name(temp_dir_path, path, entry.name,
          "openrsync.#{Random::Secure.hex(8)}")
        fd = Chunks.open_descriptor(name,
          LibC::O_WRONLY | LibC::O_CREAT | LibC::O_EXCL, 0o600,
          @options.open_noatime)
        if fd < 0
          next if Errno.value == Errno::EEXIST

          raise File::Error.from_errno("Cannot create the temporary file", file: name)
        end

        return {name, IO::FileDescriptor.new(fd)}
      end
    end

    # What the receiver decides about one regular file, standing in for the
    # return codes `check_file()` hands back.
    enum Verdict
      # The destination already matches; its attributes still follow.
      Same

      # The file is left alone completely: `--update`,
      # `--ignore-existing` or `--ignore-non-existing` ruled it out.
      Skip

      # Ask the sender for the file.
      Transfer

      # Whether the receiver is going to ask the sender for this file.
      def transfer? : Bool
        self == Transfer
      end
    end

    # The decision for one regular file, ported from `check_file()`: the
    # missing case first, then the options that rule a file out, then the
    # quick check. `readable` says whether the destination copy may be read at
    # all; only `-i` ever says no, and only its digest comparison notices.
    private def verdict(entry : FileEntry, stat : File::Info?, path : String,
                        readable : Bool = true) : Verdict
      return Verdict::Skip if outside_size_limits?(entry)
      if stat.nil?
        return @options.ignore_non_existing ? Verdict::Skip : Verdict::Transfer
      end
      return Verdict::Skip if @options.update && newer?(path, entry)
      return Verdict::Skip if @options.ignore_existing
      return Verdict::Transfer unless stat.file?

      quick_check(entry, stat, path, readable) ? Verdict::Same : Verdict::Transfer
    end

    # Whether `--max-size` or `--min-size` rules the file out. The receiving
    # side decides it: a stock sender lists every file and sends none of the
    # limits to a peer that sends, so a push of a large file reaches this side.
    # The limits judge a regular file only: a link or a special is made whatever
    # its size (measured against stock 3.5.0, a symlink under `--max-size=5`
    # and a fifo under `--min-size=1`), and so is a hard-link follower of one.
    private def outside_size_limits?(entry : FileEntry) : Bool
      return false unless entry.regular?

      (@options.max_size >= 0 && entry.size > @options.max_size) ||
        (@options.min_size >= 0 && entry.size < @options.min_size)
    end

    # Whether the destination file matches what the sender described: the
    # size comes first, then the digest that `--checksum` put in the list, then
    # `--size-only`, then the timestamp. A digest or size-only match is
    # final, even under `--ignore-times`, and under `--checksum` a size that
    # differs settles it without hashing anything.
    #
    # `--checksum` decides by content, so a copy this pass may not read is no
    # copy at all: there is nothing to compare it against, and the entry is a
    # transfer. The timestamp is not consulted instead, which would let a file
    # that merely shares a size and a time count as present.
    private def quick_check(entry : FileEntry, stat : File::Info, path : String,
                            readable : Bool) : Bool
      return false if stat.size != entry.size
      # `--checksum` outranks `--size-only` (measured, issue 79): a copy of the
      # same size with other content is transferred.
      if @options.checksum
        return readable && digest_matches?(entry)
      end
      return true if @options.size_only
      return false if @options.ignore_times

      same_stamp?(entry, path)
    end

    # Whether the sink's stamp is the sender's, as far as `--modify-window`
    # allows: a window of zero asks for equal seconds and nothing else, which is
    # the default, and a window is the number of seconds two stamps may differ
    # by and still count as the same file.
    #
    # The sink's own stamp is read with `lstat`, not through `File::Info`: that
    # type builds a `Time`, which cannot hold a year outside 1 to 9999, and a
    # file system may hold any 64-bit count. The sums in `Timestamps.same?` are
    # wide enough that no pair of stamps overflows.
    private def same_stamp?(entry : FileEntry, path : String) : Bool
      held = FileStat.of?(path)
      return false unless held

      Timestamps.same?(held.mtime_sec, held.mtime_nsec, entry.mtime,
        entry.mtime_nsec, @options.stamp_window)
    end

    # Whether `--update` keeps the destination copy: the sender's stamp is not
    # newer than the sink's by the window or more. Measured against stock rsync
    # 3.5.0, whole seconds only (no nanoseconds, even for a negative window):
    # the copy stays when the sender's stamp minus the sink's is less than the
    # window, so a window of 5 keeps a copy up to 4 seconds older than the
    # sender's and, with the same stamp, even a copy that differs in size; a
    # window of 0 or none keeps only a copy that is strictly newer; and a
    # negative window of -3 keeps one only when it is more than 3 seconds newer.
    # Only a regular file is kept: a link, a special or a directory at the name
    # is replaced however new it is (measured, issue 69).
    private def newer?(path : String, entry : FileEntry) : Bool
      held = FileStat.of?(path)
      return false unless held && held.type.file?

      (entry.mtime.to_i128 - held.mtime_sec.to_i128) < @options.stamp_window
    end

    # Whether the copy at the destination holds the digest the sender listed.
    # That digest is seedless, unlike the digest that follows every received
    # file, and its algorithm follows the session: MD4 below protocol 30, MD5
    # from it.
    private def digest_matches?(entry : FileEntry) : Bool
      digest_at?(entry, path_for(entry))
    end

    # The same comparison over any copy of the file: the sink's own, or one a
    # basis directory holds, which is what `--checksum` makes a basis match mean
    # there.
    private def digest_at?(entry : FileEntry, path : String) : Bool
      digest = Checksum.file_stream(nil, checksum_algorithm)
      Chunks.each(path, noatime: @options.open_noatime) { |piece| digest.update(piece) }
      digest.final == entry.digest
    rescue File::Error
      false
    end

    # The strong checksum this session speaks.
    private def checksum_algorithm : Checksum::Algorithm
      @session.checksum_algorithm
    end

    # What shapes the list this side reads: the negotiated protocol plus the
    # `f` capability for the closing marker and the varint flag word when it
    # was negotiated, and this side's rules — a list reader has to know them
    # because an `x` rule decides whether a `system.*` name is refused or read.
    private def flist_options(inline_ids : Bool = false) : FileList::Options
      options = @options.flist_options(@session.protocol, @session.safe_flist?,
        @session.varint_flist_flags?, @session.checksum_length, @rules,
        @session.id0_names?)
      inline_ids ? options.with_inline_ids : options
    end

    # Counts the names this run makes, which stock calls created: a name the sink
    # does not hold, or holds as another kind, that the run is neither refused
    # nor told to leave alone. A dry run counts what a real run would make.
    # Asked before the list is applied, so the sink still holds what it held.
    private def count_created(entries : Array(FileEntry), links : HardLinks?) : Nil
      # A server prints no report: its client counts from the change flags.
      return if @server

      entries.each do |entry|
        # A name a removal may refuse is counted once the removal is tried (#settle_item).
        next if pending_way?(entry, links)

        @stats.count_created(entry) if created_by_this_run?(entry, links)
      rescue File::Error
        # A name that cannot be looked at is not counted; the run reports it.
      end
    end

    private def created_by_this_run?(entry : FileEntry, links : HardLinks?) : Bool
      return false if undescribed?(entry) || (entry.regular? && left_alone?(entry))
      return false if skipped_special?(entry) || (entry.symlink? && ignored_link?(entry))

      path = path_for(entry)
      path = root_path(path) if entry.name == "."
      stat = replaced_below?(entry.name) ? nil : File.info?(path, follow_symlinks: false)
      return false if stat && held_as_made?(entry, stat, links)
      !refused_entry?(entry, stat, path, links)
    end

    # Whether what the sink holds at the entry's name is already the name the
    # run would make, so it is not counted as created: the same kind, a hard
    # link of a symlink (issue 254), or a dry run's hard-link follower over a
    # name of another kind. A dry run makes no name, so stock counts none of
    # those, where a real run counts the link it makes (issue 257: `hf.s.p.....`
    # over a symlink, a fifo or a directory, measured with `-n` at 31, pushing
    # and pulling).
    private def held_as_made?(entry : FileEntry, stat : File::Info, links : HardLinks?) : Bool
      return true if same_kind?(entry, stat) || symlink_follower?(entry, links)

      !@options.dry_run.disabled? && !links.try(&.followers[entry.name]?).nil?
    end

    # Whether an entry is a hard link of a symlink. Stock says such a link `hL...p`
    # over anything the sink holds at its name, and counts none of those as
    # created (measured at 31 pulling: over an empty directory, a file or a
    # symlink; issue 254).
    private def symlink_follower?(entry : FileEntry, links : HardLinks?) : Bool
      entry.symlink? && !links.try(&.followers[entry.name]?).nil?
    end

    # The `--progress` line of a file that landed. Stock counts the entries up to
    # this one, directories included, so what is left is the list's size less the
    # position of this name in it.
    private def report_progress(entry : FileEntry, index : Int32) : Nil
      progress = @progress
      return unless progress

      chunks = @chunks
      entries = listed_entries
      position = chunks ? chunks.position_of(index) : index
      left = Math.max(entries - (position + 1), 0_i64)
      progress.update(entry.size, entry.size, true, left, entries,
        chunks ? !chunks.eof? : false)
    end

    # How many entries the list holds so far: every chunk received, or the whole
    # of a single list. Stock's `to-chk` counts against this.
    private def listed_entries : Int64
      chunks = @chunks
      count = chunks ? chunks.entries.size : (@list.try(&.entries.size) || 0)
      count.to_i64
    end

    # Rebuilds one file from the sender's token stream and reports whether it
    # arrived intact. A file that fails its checksum is dropped rather than
    # written: the redo phase asks for it again.
    #
    # Where the bytes go is the one decision `--inplace` changes: a temporary
    # copy renamed into place by default, the destination itself when the option
    # is given. Everything else — the delta, the digest, the attributes and what
    # the numbers say afterwards — is the same on both paths, which is why the
    # second half of this method is shared.
    private def receive_file(entry : FileEntry, index : Int32) : Landing
      @progress.try(&.start)
      # The temporary file, the destination and the rename into place all open
      # the name again, so the parent path is checked once more here rather than
      # trusted from the request that asked for the file.
      guard_parents!(entry.name)

      # The sender echoes the 16-byte prologue it was sent; the checksums are
      # not repeated, only the geometry the tokens refer to.
      blocks = BlkSet.from_ack(@session.wire.read_bytes(BlkSet::ACK_SIZE),
        @session.protocol)
      path = path_for(entry)
      digest = Checksum.file_stream(@session.checksum_seed, checksum_algorithm)

      # A dry run reads the data so the stream stays in step and then drops it:
      # nothing on disk changes, and neither writer below runs.
      unless @options.dry_run.disabled?
        source, vetted = basis_path(entry, path)
        basis = Basis.new(source, blocks, @options.open_noatime, vetted, entry.offered_size)
        begin
          write_tokens(Discard.new, blocks, basis, digest, entry.name)
          intact = matches_digest?(finished_digest(digest))
          return intact || basis.stale? ? Landing::Landed : Landing::Redo
        ensure
          basis.close
        end
      end

      @staged_path = nil
      @receiving_index = index
      landing =
        if append_request?(index)
          receive_appending(entry, path, blocks, digest)
        elsif @options.inplace || @options.appending?
          # `--append` implies `--inplace` (rsync's parser sets it, `options.c`),
          # so a file that is not being appended any more — the redo of one that
          # failed verification, which asks for the whole copy — is still written
          # into the destination rather than built beside it.
          receive_in_place(entry, path, blocks, digest)
        else
          receive_by_rename(entry, path, blocks, digest)
        end
      return landing unless landing.landed?

      @stats.files_transferred += 1
      @stats.add_transferred(entry.size)
      # The ACL and the attribute set already went on through the file's own
      # descriptor (the temporary one, or the destination's under `--inplace`),
      # so this pass is the owner, the mode and the stamp alone — and the stamp
      # is the sender's exact one, because the file has just been built from it.
      # Under `--delay-updates` it goes on the copy waiting in the holding
      # directory, which the rename into place later carries along with the
      # bytes.
      apply_metadata(entry, @staged_path || path, acls: false, accurate_time: true,
        who: "receiver")
      @landed_files << entry.name unless @staged_path
      # A partial copy that has served its purpose goes now the file is in
      # place, which is what rsync's `handle_partial_dir(PDIR_DELETE)` does
      # once a transfer finishes. A staged copy is not one: it is the file
      # itself, waiting for its rename.
      clear_partial(entry, path) unless @staged_path
      report_progress(entry, index)
      Landing::Landed
    end

    # Reads and drops one answer this side cannot write, so the stream stays in
    # step, and counts the entry as failed. rsync does the same for a file whose
    # temporary copy it could not make: it reads the data to its end and goes on
    # to the next answer.
    #
    # Nothing is kept: the bytes are thrown away as they arrive. The total is
    # not held to the length the list gave the file, because a file that grew
    # while its answer was being dropped is longer than its entry and must not
    # end the run (stock rsync takes it). The blocks are still read out of the
    # basis when the answer points at one, because a compressed stream is only
    # readable when the history is rebuilt from them.
    private def refuse_answer(entry : FileEntry, blocks : BlkSet, basis : Basis,
                              digest : Checksum::Stream, who : String,
                              what : String, error : Exception) : Landing
      entry_failed(who, what, error)
      mark_not_landed(entry.name)
      write_tokens(Discard.new, blocks, basis, digest, entry.name)
      @session.wire.read_bytes(@session.checksum_length)
      Landing::Failed
    end

    # Rebuilds one file in a temporary copy beside its target (or inside
    # `--temp-dir`) and renames that into place, which is how every transfer
    # without `--inplace` lands a file. Returns whether the bytes arrived
    # intact.
    private def receive_by_rename(entry : FileEntry, path : String,
                                  blocks : BlkSet,
                                  digest : Checksum::Stream) : Landing
      # The copy the tokens copy from is read a block at a time and closed with
      # the answer, however the answer ends. It is the same file the checksums
      # went out for: the destination's own copy when there is one, and a
      # partial copy a previous run kept otherwise.
      source, vetted = basis_path(entry, path)
      lend_basis_mode(entry, source)
      basis = Basis.new(source, blocks, @options.open_noatime, vetted, entry.offered_size)
      begin
        begin
          temp, file = open_temp(entry, path)
        rescue error : File::Error
          # No temporary copy, so nowhere to put the bytes: they are read and
          # dropped, and this file is the one that failed.
          return refuse_answer(entry, blocks, basis, digest, "receiver",
            %(mkstemp "#{problem_text(error.file.to_s)}" failed), error)
        end
        # What became of the temp file, for the settling below: `landed` says
        # the rename already put it in place, and `redo` that its bytes were
        # judged and found wanting, which is a file the redo phase asks for
        # again rather than a transfer that was cut short.
        landed = false
        redo = false
        refused = false
        failure = nil.as(File::Error?)

        begin
          # The file is empty, so the reservation is for its full length and
          # the trim the fallback would make is a no-op.
          reserve_length(file, entry)
          writer = SparseWriter.new(file, @options.sparse ? hole_size(file) : 0_i64, entry.name)
          write_tokens(writer, blocks, basis, digest, entry.name)
          writer.finish
          # Flushed here rather than after the attributes go on, which is where
          # stock rsync 3.5.0 does it: its `receive_data()` calls `fsync()` on
          # the descriptor once the length is settled and before the digest is
          # compared, so the attribute and ACL writes that follow are not
          # covered — measured with `strace` on `rsync -a --fsync`, which shows
          # one `fsync(3)` immediately before each `renameat()`.
          sync_written(file, entry)
          intact = matches_digest?(finished_digest(digest)) && !basis.stale?
          redo = true unless intact

          if intact
            # The bytes are in and the answer is read, so a failure from here on
            # is this file's alone: the temp copy is dropped and the file is
            # counted, and the next answer is read as usual.
            begin
              # The attributes go on the descriptor the bytes were written
              # through, before the rename: the file that lands in place is the
              # one this side just made, so setting them afterwards would leave a
              # window in which the destination exists without them, and a name
              # the peer planted there could be followed instead.
              apply_temp_xattrs(entry, file, path)
              apply_temp_acls(entry, file)
              # The owner goes on the temporary file before the rename, as stock's
              # `set_file_attrs()` puts it, so a refusal names the file the chown
              # was tried on (issue 244). The rest of the metadata follows the
              # rename, in apply_metadata, which takes this answer.
              @owner_settled[entry.name] = apply_owner(entry, temp, "receiver")
              if @options.delay_updates
                # The copy goes to the holding directory and waits there: the
                # destination keeps its old bytes until every file this run owes
                # has arrived, which is the whole point of the option. The backup
                # of what is being replaced is taken at the rename instead, so a
                # transfer that fails to land leaves the destination untouched.
                staged = staged_name(entry, path)
                stage_file(staged, temp, entry, path)
                @staged_path = staged
                @delayed << {entry, path, staged, @receiving_index}
                @delayed_indexes << @receiving_index
              else
                # A copy of what is being replaced is taken last, once the new
                # bytes are known to be good: the destination was this file's
                # delta basis while the tokens were read, and a transfer that
                # failed must not have moved aside the copy it failed to replace.
                # A link or a special whose copy cannot be made stays, and the new
                # bytes are discarded (issue 261).
                refused = !replace_by_rename(entry, path, temp)
              end
              landed = !refused
            rescue error : File::Error
              failure = error
            end
          end
          file.close
        ensure
          close_spent(file)
          @owner_settled.delete(entry.name) unless landed
          # A refused copy's bytes are discarded, as a redo's are.
          settle_temp(temp, entry, path, landed: landed, discard: redo | refused)
        end

        if failure
          mark_not_landed(entry.name)
          entry_failed("receiver", %(rename "#{problem_text(temp)}" -> "#{problem_text(path)}" failed), failure)
          return Landing::Failed
        end
        if refused
          mark_not_landed(entry.name)
          return Landing::Failed
        end

        intact ? Landing::Landed : Landing::Redo
      ensure
        basis.close
      end
    end

    # Rebuilds one file inside the destination itself, `--inplace`, and returns
    # whether its bytes arrived intact.
    #
    # The destination is not replaced: it is opened, written through and left at
    # the length the sender described, so the inode every hard link and every
    # open descriptor already names keeps naming this file. That is the whole
    # point of the option and also its price, and both halves are deliberate:
    #
    # * the file is in an inconsistent state for as long as the transfer runs,
    #   and anything else reading it sees that state, since there is no second
    #   copy to rename over it;
    # * a transfer that is cut short, or whose digest fails, leaves the
    #   destination half updated. Nothing here repairs that: the sender's
    #   attributes are not applied and the length is not set unless the digest
    #   matched, so the interruption stays visible (the file is not sized and
    #   stamped like the sender's) instead of passing for success, and the file
    #   that failed is counted as a failure and asked for again by the redo
    #   phase, exactly as a temporary copy would be.
    #
    # Stock rsync 3.5.0's manual says the same two things about the option, and
    # adds the rule the basis below follows: it is not a mode to use on a file
    # other things are reading.
    private def receive_in_place(entry : FileEntry, path : String, blocks : BlkSet,
                                 digest : Checksum::Stream) : Landing
      # What the destination held is copied aside before the first byte, and
      # with a backup scheme that copy is what the matched blocks are read back
      # out of. Both are measured from stock rsync 3.5.0: `-b --inplace` leaves
      # the destination's inode where it was with `name<suffix>` holding its old
      # bytes, and a delta whose blocks move backwards then matches the whole
      # file instead of falling back to literals. Without a copy the basis is the
      # destination itself, which is what the block checksums already described.
      backup = @backup
      source, vetted = basis_path(entry, path)
      if backup
        if @in_place_backups.includes?(entry.name)
          # The first pass already copied the old bytes aside; a redo reads
          # its matched blocks from that pristine copy, the basis the sender
          # was told the answer comes from.
          source = backup.path_for(entry.name)
          vetted = nil
        else
          begin
            copied = backup.keep(entry.name, path, in_place: true)
          rescue error : Backup::CopyFailed
            return refuse_copy_in_place(entry, path, blocks, digest, error)
          end
          if copied
            @in_place_backups << entry.name
            source = backup.path_for(entry.name)
            vetted = nil
          end
        end
      end
      lend_basis_mode(entry, source)

      # A link at the name is replaced rather than written through, and it goes
      # before the basis is opened: a link is never a copy to describe, and the
      # write below would otherwise follow it out of the sink.
      cleared = clear_link(path)

      basis = Basis.new(source, blocks, @options.open_noatime, vetted, entry.offered_size)
      begin
        return refuse_answer(entry, blocks, basis, digest, "receiver", open_failed(path), cleared) if cleared
        begin
          file = open_in_place(entry, path)
        rescue error : File::Error
          return refuse_answer(entry, blocks, basis, digest, "receiver", open_failed(path), error)
        end
        begin
          # A zero run is written out rather than seeked over: the destination
          # already holds bytes where the hole would go, and a seek would leave
          # them there. rsync punches a hole in the file it is overwriting, which
          # needs `fallocate`; writing the zeros says the same thing in the
          # destination's bytes, at the cost of a hole this port does not leave.
          # A destination that already holds a longer file has nothing to
          # reserve, which is rsync's own condition (`(!inplace_sizing ||
          # total_size > size_r)`).
          reserve_length(file, entry, current: in_place_length(file))
          writer = SparseWriter.new(file, 0_i64, entry.name)
          write_tokens(writer, blocks, basis, digest, entry.name)
          writer.finish
          intact = matches_digest?(finished_digest(digest)) && !basis.stale?
          if intact
            # The attributes and the length go on only once the bytes are known
            # to be the sender's, which is what keeps a half-written destination
            # from carrying the sender's stamp: a file that looked like the
            # sender's by size and time would be called up to date by the next
            # run's quick check.
            #
            # The copy a long attribute value is resolved against is the one the
            # blocks came from, not the destination's path: an in-place write has
            # already spent the destination's bytes by now, where the rename path
            # still has the old copy under its own name.
            apply_temp_xattrs(entry, file, source)
            apply_temp_acls(entry, file)
            set_length(file, writer.written, entry)
            # There is no rename to flush before here, and the length is only
            # settled by the line above, so the flush comes last: an in-place
            # write that is flushed before its own truncate would leave the
            # file's length unrecorded.
            sync_written(file, entry)
          end
          file.close
          intact ? Landing::Landed : Landing::Redo
        ensure
          close_spent(file)
        end
      ensure
        basis.close
      end
    end

    # Refuses an in-place answer whose copy of the destination could not be made
    # (`Backup::CopyFailed`). The destination keeps its bytes, the answer is read
    # and dropped, and the file counts as failed with the line stock gives for
    # the step that failed, from its generator, not as a run that ends (issue 259;
    # measured: `open "<bk>/f": Permission denied`, `backup mkdir <dir> failed`,
    # exit 23 with the rest of the run done).
    private def refuse_copy_in_place(entry : FileEntry, path : String, blocks : BlkSet,
                                     digest : Checksum::Stream,
                                     error : Backup::CopyFailed) : Landing
      source, vetted = basis_path(entry, path)
      basis = Basis.new(source, blocks, @options.open_noatime, vetted, entry.offered_size)
      begin
        landing = refuse_answer(entry, blocks, basis, digest, "generator", error.what, error.reason)
        if stat = error.stat_error
          report_problem(%(rsync: [generator] stat "#{problem_text(error.target)}" failed: #{system_message(stat)}))
        end
        landing
      ensure
        basis.close
      end
    end

    # Grows the destination, `--append` and `--append-verify`, and returns
    # whether the bytes that arrived are the sender's.
    #
    # The write is an in-place one, and that is not an approximation: rsync's
    # own parser sets `inplace = 1` for both spellings (`options.c`), so the
    # destination keeps its inode and everything already reading it sees the new
    # bytes appear. What differs from `--inplace` is where they go. The first
    # `prefix` bytes are the sender's already — that is what the option assumes
    # — so the file is written from that offset and nothing before it is
    # touched, which is also why a destination longer than the source is never
    # reached: `request_file` skips it.
    #
    # The prefix is the receiver's decision and not the sender's word: this side
    # measured the destination's length when it built the prologue, and the
    # echoed prologue is checked against what it can still see. A peer that
    # claims a longer prefix than the file holds would otherwise choose the
    # offset this side writes at, so it is clamped (`match_sums()` in `match.c`
    # clamps its own copy of the same number for the same reason).
    #
    # `--append-verify` hashes the prefix into the file's digest before the
    # first byte, which is what turns a destination whose leading bytes are not
    # the source's into a failed verification instead of a corrupt file. A
    # plain `--append` trusts them and hashes only what it sent, so the two
    # modes differ by exactly the bytes an interrupted transfer would leave
    # behind.
    private def receive_appending(entry : FileEntry, path : String, blocks : BlkSet,
                                  digest : Checksum::Stream) : Landing
      prefix = Math.min(BlkSet.prefix_length(blocks.blksz, blocks.len, blocks.rem),
        File.info?(path, follow_symlinks: false).try(&.size) || 0_i64)
      hash_prefix(digest, path, prefix) if append_verifies?

      # A copy of what is being grown is taken before the first byte, the way an
      # in-place update takes one: there is no second copy to rename over it, so
      # the caller's `--backup` is the only record of what was there.
      if @backup
        if !@in_place_backups.includes?(entry.name) &&
           keep_backup(entry.name, path, in_place: true)
          @in_place_backups << entry.name
        end
      end

      # A link at the name is replaced rather than written through: an append
      # must not follow it out of the sink.
      cleared = clear_link(path)

      # No block of the set can be asked for — an append sends nothing but
      # literals — so the basis is opened for its guard alone.
      basis = Basis.new(path, blocks, offered: entry.offered_size)
      begin
        return refuse_answer(entry, blocks, basis, digest, "receiver", open_failed(path), cleared) if cleared
        begin
          file = open_in_place(entry, path)
        rescue error : File::Error
          return refuse_answer(entry, blocks, basis, digest, "receiver", open_failed(path), error)
        end
        begin
          reserve_length(file, entry, current: in_place_length(file))
          file.seek(prefix)
          writer = SparseWriter.new(file, 0_i64, entry.name)
          write_tokens(writer, blocks, basis, digest, entry.name)
          # The file's own length is set below, once the bytes are known to be
          # the sender's: the prefix plus whatever the tokens carried.
          writer.finish
          intact = matches_digest?(finished_digest(digest)) && !basis.stale?
          if intact
            apply_temp_xattrs(entry, file, path)
            apply_temp_acls(entry, file)
            set_length(file, prefix + writer.written, entry)
            sync_written(file, entry)
          end
          file.close
          intact ? Landing::Landed : Landing::Redo
        ensure
          close_spent(file)
        end
      ensure
        basis.close
      end
    end

    # Removes a symlink standing at an in-place write's name, and returns the
    # failure when it cannot be removed.
    private def clear_link(path : String) : File::Error?
      File.delete(path) if File.symlink?(path)
      nil
    rescue error : File::Error
      error
    end

    # Whether the destination's own prefix joins the digest. Below protocol 30
    # either spelling means the verifying one (rsync's manual: the trusting
    # `--append` arrived with 3.0.0, and a protocol-30 peer is what tells the two
    # apart), so an older run hashes the prefix whatever the option said.
    private def append_verifies? : Bool
      @options.append.verifies? || @session.protocol < 30
    end

    # Feeds the first `length` bytes of `path` into `digest`, which is what
    # `--append-verify` does with the destination's prefix before the appended
    # bytes are read.
    private def hash_prefix(digest : Checksum::Stream, path : String,
                            length : Int64) : Nil
      return if length <= 0

      Chunks::Reader.open(path) do |reader|
        buffer = Bytes.new(Chunks::SIZE)
        offset = 0_i64
        while offset < length
          want = Math.min(buffer.size.to_i64, length - offset).to_i32
          read = reader.read(offset, buffer[0, want])
          break if read <= 0

          digest.update(buffer[0, read])
          offset += read
          Fiber.yield
        end
      end
    rescue File::Error
      # A destination that vanished between the stat and the read hashes
      # nothing, which is the same digest a zero-length prefix gives.
    end

    # The destination itself, opened for an in-place write.
    #
    # Three things about the open are deliberate, and each of them is a way the
    # temporary-file path is cheaper than this one:
    #
    # * `O_NOFOLLOW`, because the temporary path closes the window between its
    #   `create` and its rename with `O_EXCL` and there is no create here: a link
    #   planted at the destination would take the peer's bytes, and this side's
    #   attributes, somewhere the sink never described. A link that is really
    #   there is cleared and the open retried, the way stock rsync 3.5.0 clears
    #   one (measured: `--inplace` over a link to a file outside the sink leaves
    #   that file alone and puts a regular file at the name);
    # * `O_NONBLOCK`, and a descriptor that is checked for being a regular file
    #   before it is kept. Writing in place opens the name the *peer* chose, and
    #   an `open(O_WRONLY)` on a fifo waits for a reader nobody has to start —
    #   a peer that lists a name the sink holds as a fifo could otherwise wedge
    #   the transfer for ever. A device is the same story in a different
    #   direction: its bytes would leave the sink. Nothing about a regular file
    #   is changed by the flag;
    # * the mode the create asks for is the temporary file's `0600`, so a file
    #   this side makes is not readable by anyone else before the sender's own
    #   mode goes on at the end. An existing file keeps the mode it had
    #   throughout, which is also what rsync leaves behind (measured on a
    #   throttled transfer: `0640` until the chmod at the end).
    #
    # The retry is bounded: a name that keeps turning into something else is a
    # peer that must not be able to spin this side.
    private def open_in_place(entry : FileEntry, path : String) : IO::FileDescriptor
      2.times do
        # A name that is not a regular file goes first: a fifo would block the
        # open, a device would take the bytes out of the sink, and a directory
        # is never a file. Stock rsync 3.5.0 replaces such a name too
        # (measured: a fifo at the destination holds a regular file afterwards).
        clear_in_place_destination(entry, path)

        fd = open_destination(path)
        if fd >= 0
          return IO::FileDescriptor.new(fd) if regular_file?(fd)

          # Something that is not a regular file appeared between the check and
          # the open: it is cleared like the one above, by the next round.
          LibC.close(fd)
          next
        end

        case Errno.value
        when Errno::ELOOP, Errno::EISDIR, Errno::ENXIO, Errno::ENODEV
          # The name changed under the check: the next round clears it.
          next
        else
          raise File::Error.from_errno("Cannot open the destination", file: path)
        end
      end

      raise Error.new("#{entry.name}: the destination kept turning into something else")
    end

    # One open of an in-place destination for writing, which is the descriptor or
    # -1 with `errno` set. A file its owner may not write is the one case that is
    # worked around, as stock rsync 3.5.0 does (measured with strace): the open
    # is refused (EACCES), the owner's write bit is added to the mode the name
    # holds, the open is made again and the mode goes back at once, before the
    # first byte is written, so the file is only writable for the moment of the
    # open and a run that fails or is cut leaves the mode it found. The mode
    # the run ends with is the ordinary pass's (`-p`'s, or the one held).
    private def open_destination(path : String) : Int32
      flags = LibC::O_WRONLY | LibC::O_CREAT | LibC::O_NOFOLLOW | LibC::O_NONBLOCK
      fd = Chunks.open_descriptor(path, flags, 0o600, @options.open_noatime)
      return fd unless fd < 0 && Errno.value == Errno::EACCES

      open_unwritable_destination(path, flags)
    end

    # The second half of #open_destination, for a name that refused the open. Only
    # a regular file this process owns whose owner-write bit is missing is made
    # writable, through a mode change that follows no link, and it is put back
    # through the descriptor that the open returned (or through the name when
    # there is none). A name that is anything else, or not ours, keeps the refusal.
    private def open_unwritable_destination(path : String, flags : Int32) : Int32
      info = begin
        FileStat.of(path)
      rescue File::Error
        nil
      end
      # Under `--super` a name that is not there is refused as stock refuses it:
      # the message is that of stock's second open, without `O_CREAT` (measured
      # with strace at 3.5.0: `O_WRONLY|O_CREAT` gives EACCES, then `O_WRONLY`
      # gives ENOENT, and the message is the second one's). Without `--super` the
      # refusal stays EACCES, as it was, a difference that is not this issue's.
      return plain_open_refusal(path) if !info && super_directory?
      return refused_open unless info && info.type.file? && info.uid == LibC.geteuid
      return refused_open unless (info.permissions & 0o200_u32).zero?
      return refused_open unless chmod_regular(path, info.permissions | 0o200_u32)

      fd = Chunks.open_descriptor(path, flags, 0o600, @options.open_noatime)
      refusal = Errno.value
      if fd < 0
        chmod_regular(path, info.permissions)
        Errno.value = refusal
        return fd
      end

      return fd if same_file?(fd, info) && LibC.fchmod(fd, info.permissions).zero?

      # Not the file that was seen, or the mode would not go back: nothing is
      # left writable and the file is refused.
      LibC.close(fd)
      chmod_regular(path, info.permissions)
      refused_open
    end

    private def refused_open : Int32
      Errno.value = Errno::EACCES
      -1
    end

    # The refusal of a name that was not there when the creating open was
    # refused: the open stock makes next, `O_WRONLY` with no `O_CREAT`, which
    # reports what that name lacks (ENOENT for a missing name, EACCES when the
    # directory cannot be searched). A name that appeared in the meantime is
    # refused as it was before.
    private def plain_open_refusal(path : String) : Int32
      fd = Chunks.open_descriptor(path, LibC::O_WRONLY | LibC::O_NOFOLLOW | LibC::O_NONBLOCK,
        0o600, @options.open_noatime)
      return fd if fd < 0

      LibC.close(fd)
      refused_open
    end

    # Whether a descriptor is the file a stat described.
    private def same_file?(fd : Int32, info : FileStat::Info) : Bool
      stat = LibC::Stat.new
      return false unless LibC.fstat(fd, pointerof(stat)).zero?

      stat.st_dev.to_i64 == info.device && stat.st_ino.to_i64 == info.inode
    end

    # One `chmod` of a regular file's name that does not follow a link, and
    # whether it took. A system whose `fchmodat` cannot refuse a link (no `/proc`
    # for glibc to go through) falls back to a plain `chmod` of a name just seen to
    # be a regular file.
    private def chmod_regular(path : String, mode : UInt32) : Bool
      return true if LibC.fchmodat(LibC::AT_FDCWD, path, mode, LibC::AT_SYMLINK_NOFOLLOW).zero?
      return false unless Errno.value.in?(Errno::EOPNOTSUPP, Errno::ENOSYS)

      info = File.info?(path, follow_symlinks: false)
      return false unless info && info.file?

      File.chmod(path, mode.to_i)
      true
    rescue File::Error
      false
    end

    # Makes way for an in-place write at `path`: a name that is not a regular
    # file cannot have bytes written through it in place, so it is removed and
    # the write creates a regular file in its place. A directory goes only when
    # it is empty, which is stock rsync's own answer ("cannot delete non-empty
    # directory").
    private def clear_in_place_destination(entry : FileEntry, path : String) : Nil
      info = File.info?(path, follow_symlinks: false)
      return unless info
      return if info.file?

      if info.directory?
        begin
          Dir.delete(path)
        rescue File::Error
          raise File::Error.new("cannot make way for the new regular file: " \
                                "the destination is a directory holding something else",
            file: path)
        end
      else
        File.delete?(path)
      end
    end

    # Whether an open descriptor is a regular file, which is the only kind of
    # name an in-place write can be given without changing what the option
    # means: the type bits are the ones a file-list entry carries.
    private def regular_file?(fd : Int32) : Bool
      stat = LibC::Stat.new
      return false unless LibC.fstat(fd, pointerof(stat)).zero?

      (stat.st_mode & FileEntry::FORMAT_MASK) == FileEntry::FORMAT_FILE
    end

    # Reserves the file's eventual length before any byte is written into it,
    # `--preallocate`. Only the receiving side writes files, so this is the
    # only place the option acts.
    #
    # A failure is not the transfer's: the reservation is an optimisation of
    # the file's layout, so a filesystem that will not take it is written the
    # ordinary way (`Preallocation` says what was measured of rsync's own
    # answer to the same refusal).
    private def reserve_length(file : IO::FileDescriptor, entry : FileEntry,
                               current : Int64 = 0_i64) : Nil
      return unless @options.preallocate
      return if entry.size <= current

      Preallocation.reserve(file.fd, entry.size, current, name: entry.name)
    end

    # The length a name already has, for the only caller that asks: an in-place
    # write reserves nothing when the destination is already the longer of the
    # two. A name that cannot be measured counts as empty, which reserves.
    private def in_place_length(file : IO::FileDescriptor) : Int64
      file.info.size
    rescue File::Error
      0_i64
    end

    # Flushes a written file to the disk, `--fsync`.
    #
    # A failure is announced rather than swallowed: stock rsync 3.5.0 treats it
    # as a file I/O error (`rsyserr(FERROR, errno, "fsync failed on %s")` then
    # `exit_cleanup(RERR_FILEIO)`), and this port raises, which the server role
    # reports as exit 11 and the client role hands to its caller. Continuing
    # would promise a durability the transfer did not get.
    private def sync_written(file : IO::FileDescriptor, entry : FileEntry) : Nil
      return unless @options.fsync

      file.fsync
    rescue error : IO::Error
      # `File::Error` is the port's own "a local file could not be reached",
      # which the server role answers with rsync's exit 11; an `IO::Error` left
      # as it is would be reported as a broken stream instead.
      raise File::Error.new("fsync failed: #{error.message}", file: entry.name)
    end

    # Ends an in-place write at the length that arrived, `ftruncate`.
    #
    # An in-place write only ever writes the bytes that arrived, so a destination
    # that was longer still holds its old tail until this runs. The
    # temporary-file path gets the same result for free: the file it renames into
    # place was created empty and only ever grew as far as the bytes that arrived.
    private def set_length(file : IO::FileDescriptor, size : Int64,
                           entry : FileEntry) : Nil
      return if LibC.ftruncate(file.fd, size).zero?

      raise Error.new("#{entry.name}: cannot set the length to #{size} bytes " \
                      "(errno #{Errno.value})")
    end

    # Puts a received file in place.
    #
    # With `--temp-dir` the two names can be on whichever filesystems the
    # caller named, and a rename cannot cross between two of them. rsync's
    # `robust_rename()` copies the file in that case, which builds the
    # destination a second time outside the scratch space the caller arranged
    # for; this port refuses instead, so the caller hears about the
    # arrangement rather than finding a transfer that wrote where it never
    # promised to.
    private def rename_into_place(temp : String, path : String, entry : FileEntry) : Nil
      File.rename(temp, path)
    rescue error : File::Error
      raise error unless error.os_error == Errno::EXDEV

      raise Error.new("#{entry.name}: cannot move the temporary file into place " \
                      "across filesystems (#{temp} -> #{path}); --temp-dir has to be " \
                      "on the destination's own filesystem")
    end

    # Closes a file on the way out of a failure. A write the file system refused
    # left its bytes in the buffer and the close tries them again: that second
    # failure says nothing new, and raised from here it would hide the first one
    # and leave the temporary copy behind.
    private def close_spent(file : IO::FileDescriptor) : Nil
      file.close unless file.closed?
    rescue IO::Error
    end

    # What becomes of a temp file whose file did not arrive in place.
    #
    # `--partial-dir` moves it into that directory, where the next run looks for
    # it as a basis, and so does `--delay-updates` (it implies a partial
    # directory, `.~tmp~`, which is where stock keeps a cut file: measured on a
    # stopped server); `--partial` leaves it at the destination's own name, so the
    # copy that is there is the part this run got through; and with neither it
    # is thrown away, which is rsync's default. A file whose bytes failed their
    # checksum is not an abort - the redo phase asks for it again from nothing -
    # so that one is always discarded.
    #
    # Nothing here may raise: this runs while an abort of its own may be on the
    # way out, and a second failure would replace the reason the caller needs to
    # see. A partial that cannot be kept is therefore dropped where it lies,
    # which is where rsync leaves one when it cannot do better either.
    private def settle_temp(temp : String, entry : FileEntry, path : String,
                            landed : Bool, discard : Bool) : Nil
      return if landed
      return unless @options.dry_run.disabled?
      return unless File.file?(temp)

      begin
        if discard
          File.delete?(temp)
        elsif (@options.keeps_partial? || @options.delay_updates) && (partial = partial_path(entry, path))
          settle_partial_temp(temp, partial, path)
        elsif @options.keeps_partial?
          File.delete(path) if File.symlink?(path)
          File.rename(temp, path)
        else
          File.delete?(temp)
        end
      rescue File::Error | Error
        # A partial that could not be kept leaves the temp file where it is.
      end
    end

    # Moves an unfinished copy into the partial directory, unless a relative
    # holding directory's components are not real directories below the
    # destination's own parent: then the temp file is dropped rather than
    # settled through a link outside the sink (issue 83).
    private def settle_partial_temp(temp : String, partial : String, path : String) : Nil
      if broken_holding_parent(path)
        File.delete?(temp)
        return
      end

      Dir.mkdir_p(File.dirname(partial), HOLDING_DIR_MODE)
      File.delete?(partial) if File.symlink?(partial)
      File.rename(temp, partial)
    end

    # The name a delayed update stages one file under: the destination's own
    # last component inside the holding directory, which is rsync's
    # `partial_dir_fname()` and keeps a relative directory per destination
    # directory.
    private def staged_name(entry : FileEntry, path : String) : String
      partial = partial_path(entry, path)
      raise Error.new("#{entry.name}: --delay-updates has no holding directory") unless partial

      partial
    end

    # Moves a received copy into the holding directory, making it first. What
    # lands there is a complete, verified, attribute-bearing file: only the
    # rename is left.
    private def stage_file(staged : String, temp : String, entry : FileEntry,
                           path : String) : Nil
      guard_holding_parent!(entry, path)
      Dir.mkdir_p(File.dirname(staged), HOLDING_DIR_MODE)
      File.delete?(staged) if File.symlink?(staged)
      rename_into_place(temp, staged, entry)
    end

    # Puts every file a delayed update staged into its place, in one pass, and
    # removes the holding directories this side made.
    #
    # This is the moment rsync's receiving side does the same thing
    # (`handle_delayed_updates()`, called when its second phase starts), which
    # for this port is once the round that asked for the files is over and
    # before the redo phase and the deletions: a name that is deleted by this
    # run's own scan must not be one this run just staged, and a redo must find
    # the destination it knew rather than a half-updated tree.
    #
    # The backup of a replaced name is taken here rather than during the
    # transfer, which is rsync's own ordering: the copy is only owed if the
    # file really lands.
    private def apply_delayed_updates : Nil
      return if @delayed.empty?

      staged = @delayed
      @delayed = [] of Tuple(FileEntry, String, String, Int32)
      staged.each do |entry, path, copy, index|
        # A stop leaves the rest in the holding directory, as a killed stock
        # receiver does.
        @session.wire.check_stopped!
        guard_parents!(entry.name)
        guard_holding_parent!(entry, path)
        begin
          @backup.try(&.keep(entry.name, path, deleting: File.symlink?(path), named: true))
        rescue error : Backup::CopyFailed
          # A copy that cannot be made leaves the file staged and the destination
          # as it was; the run goes on with exit 23, as stock's does, and says
          # the step and the rename it gave up on (issue 259).
          mark_not_landed(entry.name)
          if regular_path?(path)
            entry_failed("receiver", error.what, error.reason)
            if error.keep_backup_named?
              report_problem(%(rsync: [receiver] keep_backup failed: "#{problem_text(path)}" -> "#{problem_text(copy_as_given(entry.name, error))}": #{system_message(error.reason)}))
            end
          else
            # A link or a special is kept when the generator reaches it in stock, so
            # its words are the generator's, with the stat of the copy (issue 265).
            entry_failed("generator", error.what, error.reason)
            if stat = error.stat_error
              report_problem(%(rsync: [generator] stat "#{problem_text(error.target)}" failed: #{system_message(stat)}))
            end
          end
          next
        end
        File.delete(path) if File.symlink?(path)
        File.rename(copy, path)
        @landed_files << entry.name
        remove_holding_dir(copy)
        @delayed_indexes.delete(index)
        report_success(index, entry)
      rescue error : File::Error | Error
        raise error if error.same?(@backup_failure) || error.is_a?(Stopped)

        mark_not_landed(entry.name)
        warn_delayed(path, copy, error)
      end
    end

    # Removes the holding directory of a staged file when it is this side's to
    # remove: only a relative one, which is the per-directory `.~tmp~` the
    # option makes, never a directory the caller named absolutely.
    private def remove_holding_dir(staged : String) : Nil
      dir = @partial_dir
      return unless dir
      return if dir.starts_with?('/')

      Dir.delete?(File.dirname(staged))
    rescue File::Error
      # Not empty, or not this side's to remove: the file it held is in place,
      # which is the part that matters.
    end

    # Reports a rename that could not be made, which is a file that did not
    # land rather than a transfer that stopped: rsync's `handle_delayed_updates`
    # prints it and carries on (`"rename failed for %s (from %s)"`).
    private def warn_delayed(path : String, copy : String, error : Exception) : Nil
      entry_failed("receiver", %(rename failed for "#{problem_text(path)}" (from "#{problem_text(copy)}")), error)
    end

    # One entry this side could not make or write: counted, put in words, and
    # left behind while the run goes on. This is rsync's `FERROR_XFER` class
    # ("mkdir failed", "mkstemp failed", "symlink failed"): it ends in exit 23
    # and not in the exit 11 of a file-I/O abort.
    #
    # What does not belong here is the caller's to keep raising: a refusal of
    # the peer's names, a protocol error, a connection that is gone, a write of
    # the file's own bytes that failed (a full disk among them), and a backup
    # that could not be kept. The last of those travels as a `File::Error` like
    # the entry failures do, so #keep_backup marks the one it raised and this
    # puts it back.
    private def entry_failed(who : String, what : String, error : Exception) : Nil
      raise error if error.same?(@backup_failure) || error.is_a?(WriteFailure)

      @errors += 1
      report_problem("rsync: [#{who}] #{what}: #{system_message(error)}")
    end

    # The reason a failed call gives, written the way rsync's `rsyserr()` writes
    # it: the system message and the errno in brackets.
    private def system_message(error : Exception) : String
      if error.is_a?(IO::Error) && (os = error.os_error)
        "#{os.message} (#{os.value})"
      else
        problem_text(error.message || "")
      end
    end

    # The message of a file that could not be opened for the update, which is
    # the same whether a basis copy or the file itself was refused.
    private def open_failed(path : String) : String
      %(open "#{problem_text(path)}" failed)
    end

    # Describes one line about a failed entry, as stock's FERROR_XFER does: every
    # one is said, with no prefix of its own (the line carries rsync's `rsync: [who]`
    # where stock has one). A server sends it to its client as a transfer error,
    # which stock's client prints on stderr; a client writes it to its diagnostics.
    private def report_problem(line : String) : Nil
      shown = LogFile.escaped(line)
      keep_problem(shown)
      if @server && @session.wire.multiplex_writes?
        @session.wire.write_bytes("#{line}\n".to_slice, IOTag::ErrorXfer)
      else
        describe(shown)
      end
    end

    # Says one line that stock prints as info (FINFO), such as "skipping
    # non-regular file": stdout on the client, which a server sends as an info
    # message. It is not an error and is not counted.
    private def report_info(line : String) : Nil
      shown = LogFile.escaped(line)
      keep_problem(shown)
      if @server
        return unless @session.wire.multiplex_writes?

        @session.wire.write_bytes("#{line}\n".to_slice, IOTag::Info)
      else
        @info_output.try(&.puts(shown))
      end
    end

    # Says that a directory which still holds a name stays. It belongs with the
    # `*deleting` lines, so a client whose caller set only #itemize_io has it
    # there.
    private def report_kept_directory(name : String) : Nil
      line = "cannot delete non-empty directory: #{name}"
      @server || @info_output ? report_info(line) : tell_peer(line)
    end

    # Says what stock says when the removal of the name *name* (at *path*) is
    # refused: `delete_file:` with the name relative to the destination. A regular
    # file's failed copy is said by #refuse_removal_copy. The name is counted once.
    private def refuse_removal(name : String, path : String, directory : Bool, error : File::Error) : Nil
      if (scheme = @backup) && !directory && regular_path?(path) && !scheme.copy_of_backup?(name)
        entry_failed("generator", %(delete_file: make_backup(#{problem_text(name)}) failed), error)
      else
        call = directory ? "rmdir" : "unlink"
        entry_failed("generator", %(delete_file: #{call}(#{problem_text(name)}) failed), error)
      end
    end

    # Says what stock says when the copy of the regular file *name* (at *path*),
    # which a removal takes away, cannot be made. When the copy was opened, stock
    # says the `open` line and the `keep_backup failed` line. It adds the
    # `delete_file: make_backup` line too, unless the copy failed with ENOENT:
    # measured from a stock sender (issue 265), a dangling backup link gives the
    # two lines at 27 to 31 with no third, and a read-only backup directory (EACCES)
    # gives all three at 27. The name stays and counts once. When a directory the
    # copy needed could not be made, the last line is the one this side has always
    # given.
    private def refuse_removal_copy(name : String, path : String, error : Backup::CopyFailed) : Nil
      if error.keep_backup_named?
        report_problem(%(rsync: [generator] #{error.what}: #{system_message(error.reason)}))
        copy = @backup.try(&.copy_name(name)) || error.target
        report_problem(%(rsync: [generator] keep_backup failed: "#{path}" -> "#{copy}": #{system_message(error.reason)}))
        if error.reason.os_error == Errno::ENOENT
          @errors += 1
        else
          entry_failed("generator", %(delete_file: make_backup(#{problem_text(name)}) failed), error.reason)
        end
      else
        entry_failed("generator", %(delete_file: make_backup(#{problem_text(name)}) failed), error.reason)
      end
    end

    # The copy's name in a `keep_backup failed` line. With a `--backup-dir` it is
    # the directory as it was given, then the name, as stock writes it (issue 265).
    # Without one the line keeps the copy's full path, as it did before that issue
    # (a suffix copy's form is not measured against stock here).
    private def copy_as_given(name : String, error : Backup::CopyFailed) : String
      scheme = @backup
      return error.target unless scheme && scheme.dir

      scheme.copy_name(name)
    end

    # Whether the path is a regular file (a link or a special is not).
    private def regular_path?(path : String) : Bool
      File.info?(path, follow_symlinks: false).try(&.file?) || false
    rescue File::Error
      false
    end

    # Keeps one line about a failed entry, while MAX_PROBLEMS of them are kept.
    private def keep_problem(line : String) : Nil
      @problems << line if @problems.size < MAX_PROBLEMS
    end

    # Writes one line to the diagnostics stream of a client role. A stream nobody
    # reads is not a reason to stop the transfer.
    private def describe(line : String) : Nil
      @diagnostics.try(&.puts(line))
    rescue IO::Error
    end

    # A name or a system message as it goes into a line: the text is cut at
    # MAX_PROBLEM_TEXT and otherwise kept as it is. What a server sends is kept
    # raw, because the client prints it and escapes it there, as stock does (a
    # name escaped twice reached a stock client as `\#134#012`, measured).
    # What this side writes itself, or keeps in #problems, goes through
    # `LogFile.escaped`, so a peer's name cannot move the cursor or forge a line.
    # Every caller must end in one of the two.
    private def problem_text(text : String) : String
      return text if text.bytesize <= MAX_PROBLEM_TEXT

      String.new(text.to_slice[0, MAX_PROBLEM_TEXT]) + "..."
    end

    # Whether *name* lies below a directory this run kept in place of a
    # directory the list names (`@held_dirs`): nothing is written below it.
    private def below_held_dir?(name : String) : Bool
      return false if @held_dirs.empty?

      start = 0
      while at = name.byte_index(SLASH_BYTE, start)
        return true if @held_dirs.includes?(name.byte_slice(0, at))
        start = at + 1
      end
      false
    end

    # Whether a name lies below a directory this side failed to make.
    private def under_failed_dir?(name : String) : Bool
      return false if @failed_dirs.empty?

      start = 0
      while at = name.byte_index(SLASH_BYTE, start)
        return true if @failed_dirs.includes?(name.byte_slice(0, at))
        start = at + 1
      end
      false
    end

    # The backup scheme's `keep`, with its failure marked as the run's: stock
    # rsync ends the transfer when it cannot keep a copy ("keep_backup failed",
    # exit 11), so no per-entry rescue may take it for one failed name.
    private def keep_backup(name : String, path : String, in_place : Bool = false,
                            deleting : Bool = false) : Bool
      backup = @backup
      return false unless backup

      backup.keep(name, path, in_place: in_place, deleting: deleting, named: false)
    rescue error : File::Error
      @backup_failure = error
      raise error
    end

    # The backup scheme's copy of the name *name* at *path*, made before the name
    # is replaced. Answers true when the copy was moved aside, false when there
    # was nothing to keep (no scheme, or nothing at the name), and nil when the
    # copy could not be made: the name is then refused and stays as it is (issue
    # 261; see #refuse_copy).
    #
    # With *rename* the name is replaced by a rename, which is stock's regular
    # file path: a regular file whose copy fails there ends the run (exit 11),
    # after the lines stock says for it (issue 259). A link or a special at the
    # name is refused in every case.
    private def keep_or_refuse(name : String, path : String, deleting : Bool = false,
                               rename : Bool = false) : Bool?
      backup = @backup
      return false unless backup

      kept = backup.keep(name, path, deleting: deleting, named: true)
      tell_backup_copy(backup, name) if kept && !(deleting && backup.copy_of_backup?(name))
      kept
    rescue error : Backup::CopyFailed
      if rename && regular_path?(path)
        entry_failed("receiver", error.what, error.reason)
        if error.keep_backup_named?
          report_problem(%(rsync: [receiver] keep_backup failed: "#{problem_text(path)}" -> ) +
                         %("#{problem_text(copy_as_given(name, error))}": #{system_message(error.reason)}))
        end
        @backup_failure = error.reason
        raise error.reason
      end
      refuse_copy(name, path, error)
      nil
    rescue error : File::Error
      @backup_failure = error
      raise error
    end

    # The copy a receiving server makes where a name is replaced is told at -vv,
    # as stock says it (`backed up NAME to COPY`), before the name's own line
    # (measured under -b with a directory over a file, a link over a file and a
    # file over a link, at 31; a copy of a backup is removed and not said).
    private def tell_backup_copy(backup : Backup, name : String) : Nil
      return unless @server && @options.verbose > 1

      tell_peer(backup_line(backup, name))
    end

    # The `backed up NAME to COPY` line of a copy.
    private def backup_line(backup : Backup, name : String) : String
      "backed up #{problem_text(name)} to #{problem_text(backup.copy_name(name))}"
    end

    # The `backed up` line for the copy a real run would make of *name* at
    # *path*, which a dry run tells at -vv as stock does, though nothing is
    # copied (measured at 31: a directory over a file, a link over a file or a
    # link, and a file over a link). Only what `Backup#would_copy?` says is a copy.
    # With *link*, only of a symlink. A name that cannot be looked at (a link that
    # leads to itself on the way) has no line and is no failure (issue 279).
    private def dry_backup_line(name : String, path : String, deleting : Bool = false,
                                link : Bool = false) : String?
      backup = @backup
      return unless backup && dry_copies_told?
      return if link && !File.symlink?(path)
      return unless backup.would_copy?(name, path, deleting: deleting)

      backup_line(backup, name)
    rescue File::Error
      nil
    end

    # Whether a `backed up` line can be said at all. A run that says none looks
    # nothing up for it.
    private def dry_copies_told? : Bool
      @server && @options.verbose > 1 && !@backup.nil?
    end

    # Puts the bytes of a file in place of the name it replaces, by a rename, once
    # the name's copy is made. Answers false when the copy could not be made and
    # the name is refused (issue 261).
    private def replace_by_rename(entry : FileEntry, path : String, temp : String) : Bool
      return false unless keep_replaced_copy(entry, path)

      File.delete(path) if File.symlink?(path)
      rename_into_place(temp, path, entry)
      true
    end

    # Refuses the name *name* at *path* because the copy that should keep its
    # old bytes could not be made (issue 261). Stock replaces such a name without
    # its copy, which would throw away the only copy of what `--backup` keeps; the
    # port keeps the name as it was instead. The step is said as stock says it,
    # and the lstat of the copy too when a link or a node was the step. The name
    # counts as one failed entry, is kept out of the itemized and created names,
    # and the run goes on (exit 23).
    private def refuse_copy(name : String, path : String, error : Backup::CopyFailed) : Nil
      @refused_ways << name
      entry_failed("generator", error.what, error.reason)
      if error.keep_backup_named?
        report_problem(%(rsync: [generator] keep_backup failed: "#{problem_text(path)}" -> ) +
                       %("#{problem_text(copy_as_given(name, error))}": #{system_message(error.reason)}))
      end
      if stat = error.stat_error
        report_problem(%(rsync: [generator] stat "#{problem_text(error.target)}" failed: #{system_message(stat)}))
      end
    end

    # The copy of a name a rename is about to replace. Answers whether the rename
    # may go on: a regular file whose copy cannot be made ends the run, as stock's
    # does (exit 11, issue 259), and a link or a special is refused (issue 261).
    private def keep_replaced_copy(entry : FileEntry, path : String) : Bool
      !keep_or_refuse(entry.name, path, deleting: File.symlink?(path), rename: true).nil?
    end

    # Removes the partial copy of a file that has arrived, and the directory
    # that held it when this side made it: rsync removes the directory only for
    # a relative one, because an absolute one is a directory the caller keeps
    # for this work.
    private def clear_partial(entry : FileEntry, path : String) : Nil
      partial = partial_path(entry, path)
      return unless partial
      return if @options.dry_run.disabled? == false
      return unless broken_holding_parent(path).nil?

      begin
        File.delete?(partial)
        # Only a relative directory is this side's to remove: an absolute one
        # is the caller's, kept for this work.
        dir = @partial_dir
        return unless dir
        return if dir.starts_with?('/')

        Dir.delete?(File.dirname(partial))
      rescue File::Error
        # The directory is not empty or not ours to remove: the file it held is
        # gone, which is the part that matters.
      end
    end

    # The filesystem's preferred block size, which is the shortest run of
    # zeros worth leaving as a hole. openrsync takes it from `fstat()` and
    # then from `fpathconf()`; on Linux the second has nothing to say.
    private def hole_size(file : IO::FileDescriptor) : Int64
      stat = LibC::Stat.new
      return 0_i64 unless LibC.fstat(file.fd, pointerof(stat)).zero?

      stat.st_blksize.to_i64
    end

    private def matches_digest?(actual : Bytes) : Bool
      actual == @session.wire.read_bytes(@session.checksum_length)
    end

    # The digest of the bytes that just arrived. The seed context was chosen
    # when the digest was created (`Session#file_digest_seed`).
    private def finished_digest(digest : Checksum::Stream) : Bytes
      digest.final
    end

    # *accurate_time* is rsync's `ATTRS_ACCURATE_TIME`: set by the paths that
    # have just written the file, where the sender's stamp is written exactly
    # whatever `--modify-window` says, and left off by the generator's own
    # attribute-only updates, where a stamp the window already calls the same is
    # not a change and must not be written. *exact_time* is the generator's
    # attribute-only update of a file `--checksum` found identical: there the
    # stamp is compared with its nanoseconds, as stock's `set_file_attrs()` does,
    # whatever the window says.
    private def apply_metadata(entry : FileEntry, path : String,
                               acls : Bool = true,
                               accurate_time : Bool = false,
                               exact_time : Bool = false,
                               who : String = "generator") : Nil
      return unless @options.dry_run.disabled?

      # A received file's owner was set on its temporary file, before the rename
      # (see #receive_by_rename); a refused one stops the rest here, as it does
      # when this call makes the attempt.
      return unless owner_settled_or_asked(entry, path, who)

      # The ACL goes on before the chmod and never after it: setting an access
      # ACL also sets the mode's group bits to the ACL's mask, so a chmod that
      # ran first would be overwritten by the ACL, and one that runs last is
      # what settles the mode the sender described.
      apply_acls(entry, path) if acls
      apply_mode(entry, path)
      apply_fake_stat(entry, path)
      stamp_entry(entry, path, accurate: accurate_time, exact: exact_time)
    end

    # The two stamps a landed entry carries, written with one `utimensat` so the
    # pair goes on together: its modification time (with the sender's
    # nanoseconds, which protocol 31 carries) and, under `-U`, its access time.
    # A time the entry does not carry is `UTIME_OMIT`, which leaves the file's
    # own value alone: a run without `-U` never disturbs an access time, which
    # is what stock rsync does, and which is why `-U` is the only thing that has
    # to be careful about *when* it stamps.
    #
    # The ordering that makes `-U` work is the caller's: every path that reaches
    # here has finished reading the file it describes — the delta basis, the
    # partial copy and the digest are all behind it — because reading a file
    # sets its access time to the moment of the read. A stamp written before a
    # read would be the value the run itself had just destroyed.
    private def stamp_entry(entry : FileEntry, path : String,
                            link : Bool = false, accurate : Bool = false,
                            exact : Bool = false) : Nil
      times = entry_times(entry, path, accurate, exact)
      return unless times

      flags = link ? LibC::AT_SYMLINK_NOFOLLOW : 0
      return if LibC.utimensat(LibC::AT_FDCWD, path, times, flags).zero?

      # A name this side may not stamp (a directory it does not own, such as a
      # shared sink root) is that entry's failure, counted as rsync counts it
      # ("failed to set times on"): the run goes on and ends in 23. A link on a
      # system that cannot stamp a link at all is not a failure of the entry.
      error = File::Error.from_errno("Unable to set times", file: path)
      return if link && error.os_error.in?(Errno::EOPNOTSUPP, Errno::ENOSYS)

      entry_failed("generator", %(failed to set times on "#{problem_text(path)}"), error)
    end

    # Whether the modification time this run would write is a change at all.
    #
    # After a transfer it always is: rsync writes the sender's stamp exactly,
    # window or no window (`ATTRS_ACCURATE_TIME`, set by `finish_transfer()` and
    # by `--checksum`'s "made this exact" case). An attribute-only update is the
    # other way round, and that is where the window decides: a sink copy whose
    # stamp is inside it is left with the stamp it had, which is why a run with
    # `--modify-window` does not rewrite times that "differ" by a second.
    #
    # `--checksum`'s own attribute-only update (*exact*) is the exception: stock
    # compares the stamps with their nanoseconds there, so a copy whose content
    # matches and whose stamp differs only in nanoseconds is stamped. Below
    # protocol 31 the sender's nanoseconds are not sent, so they count as zero.
    private def mtime_moves?(entry : FileEntry, path : String, accurate : Bool,
                             exact : Bool = false) : Bool
      return true if accurate

      held = FileStat.of?(path)
      return true unless held

      return !Timestamps.same?(held.mtime_sec, held.mtime_nsec, entry.mtime,
        entry.mtime_nsec, -1) if exact

      !same_stamp?(entry, path)
    end

    # The pair of timestamps `stamp_entry` writes, or nil when the caller keeps
    # neither. A directory's access time is never one of them: the sender has no
    # field for it and writing a child puts it back anyway, which is why the
    # reference carries none either.
    private def entry_times(entry : FileEntry, path : String,
                            accurate : Bool, exact : Bool = false) : LibC::Timespec[2]?
      atime = @options.preserve_atimes? && !entry.directory?
      mtime = @options.preserve_times && mtime_moves?(entry, path, accurate, exact)
      return unless atime || mtime

      times = uninitialized LibC::Timespec[2]
      times[0] = if atime
                   LibC::Timespec.new(tv_sec: entry.atime, tv_nsec: 0)
                 else
                   LibC::Timespec.new(tv_sec: 0, tv_nsec: UTIME_OMIT)
                 end
      times[1] = if mtime
                   LibC::Timespec.new(tv_sec: entry.mtime, tv_nsec: entry.mtime_nsec.to_i64)
                 else
                   LibC::Timespec.new(tv_sec: 0, tv_nsec: UTIME_OMIT)
                 end
      times
    end

    # The mode a directory is left with once its contents are written. A
    # directory whose sent mode gives the owner write keeps the owner's `rwx`
    # (stock's receiver does this: measured at 3.5.0 from a sender that could
    # not read the directory, protocols 27 to 31, a pull and a receiving server,
    # `-a` and `-rt`, `644` ends `744`, `600` `700`, `311` `711`, `300` `700`,
    # `200` `700`). A mode without owner write is left as sent (`500`, `400`,
    # `100` and `000` stay as they are). Only the owner's bits are added.
    private def directory_final_mode(mode : UInt32) : UInt32
      # Under `--super` stock adds nothing (measured: `600`, `300` and `200` stay
      # as sent), so the sender's mode is the final one there too.
      return mode if super_directory?

      (mode & 0o200_u32).zero? ? mode : mode | 0o700_u32
    end

    # The permission bits a landed entry carries.
    #
    # `--fake-super` narrows the mask to `0777`: the setuid, setgid and sticky
    # bits are the ones an unprivileged receiver could not be trusted with, so
    # they travel in the entry's `rsync.%stat` and the file itself is given only
    # its access bits — measured off stock rsync 3.5.0, which lands a stored
    # `4755` as `0755` and keeps the `04000` in the attribute.
    private def apply_mode(entry : FileEntry, path : String) : Nil
      if @options.preserve_perms?
        mask = @options.fake_super ? 0o777 : 0o7777
        mode = entry.mode & mask
        mode = directory_final_mode(mode) if entry.directory?
        # Only when it really moves: a chmod that changes nothing still costs
        # a syscall and, on a file system that keeps a change time, still
        # moves it. Stock rsync compares against the stat and skips the same
        # way, which is what the cold path already relies on: the temporary
        # file was made `0600`, so a file the sender describes as `0600`
        # needs no chmod at all once it is in place. This read runs where
        # the chmod ran — after the ACL, whose mask rewrites the mode's
        # group bits — so what it sees is the mode that would be moved from,
        # not the one the rename or the sink started with.
        return if current_mode(path).try { |held| (held & mask) == mode }

        change_mode(entry, path, mode)
        return
      end

      # `-p` is off, so the mode is the sink's own and the sender says nothing
      # about it — with two exceptions, both `Permissions.dest_mode`'s: a name
      # the sink did not hold takes the sender's mode masked by the default
      # permissions, and `-E` lets a regular file's execute bits follow the
      # sender while every other bit stays what the sink had.
      prior = entry.sink_mode
      # A symlink placeholder or special file has no request of its own to
      # remember what the sink described; its stored stat is that description
      # under `--fake-super`.
      if prior.nil? && (stored = fake_stored_mode(path))
        prior = stored
      end
      # A directory or link the sink held is left as it is (a directory opened
      # for the run is put back by #close_directory).
      return if prior && !mode_held_by_name?(entry)

      # A file the sink held keeps its own mode, and one that arrived through a
      # temporary file (made `0600`) has to be given it back: the compare below
      # leaves a name that already has it, as an in-place update does.
      mode = Permissions.dest_mode(entry.mode, prior, @options.executability,
        @default_perms)
      mode = directory_final_mode(mode) if entry.directory?
      # Only when it really moves: a chmod that changes nothing still costs a
      # syscall and, on a file system that keeps a change time, still moves it.
      # Both sides are compared under `CHMOD_BITS`, as in the `-p` branch
      # above, because the target carries the sender's kind bits while the
      # held mode carries the landed name's: a fake-super placeholder for a
      # special file holds the target bits under a regular kind.
      return if current_mode(path).try { |held| (held & Permissions::CHMOD_BITS) == (mode & Permissions::CHMOD_BITS) }

      change_mode(entry, path, mode)
    end

    # Whether the mode a name held decides the mode of the entry that lands on
    # it: a regular file does, and so does a special (#held_special_mode), except
    # under `--fake-super`, where its stored stat is the description and stays.
    private def mode_held_by_name?(entry : FileEntry) : Bool
      entry.regular? || (special?(entry) && !@options.fake_super)
    end

    # One `chmod` of a landed name. A refusal is that entry's failure and the
    # run goes on (rsync: "failed to set permissions on", exit 23).
    private def change_mode(entry : FileEntry, path : String, mode : UInt32) : Nil
      File.chmod(path, mode.to_i)
    rescue error : File::Error
      entry_failed("receiver", %(failed to set permissions on "#{problem_text(path)}"), error)
    end

    # A landed name's own mode, in the four-digit form, or nil when it is not
    # there.
    private def current_mode(path : String) : UInt32?
      File.info?(path, follow_symlinks: false).try { |info| Permissions.mode_of(info) }
    end

    # `--fake-super` keeps what this side could not put on the file.
    #
    # An entry's owner, mode and device are written to `rsync.%stat` whenever
    # the set that landed differs from the one the sender described, and the
    # attribute is removed again when it does not: a file whose mode and ids
    # landed as described has nothing to keep, and a value that only repeated
    # them would be a second truth about it. That is the rule stock rsync 3.5.0
    # follows, measured over files, directories, symlinks and a placeholder for
    # a device, and it is what makes a second run of the same transfer leave
    # the sink exactly as the first one did. Under `--fake-super` the landed
    # set essentially never matches the described one, so the write decision
    # falls to the stored attribute: `Xattrs.write_stat` leaves a value that
    # already says what this run would store untouched, where stock rsync
    # rewrites it whenever the run calls `set_file_attrs()` for any other
    # reason (see "Deliberate divergences" in AGENTS.md).
    #
    # The comparison covers the *kind* as well, which is what makes a symlink
    # or a special always keep its stat: those land as a regular placeholder
    # here (see `prepare_links` and `create_special`), so their described mode
    # can never match what is on disk.
    private def apply_fake_stat(entry : FileEntry, path : String) : Nil
      return unless @options.fake_super

      described = described_fake_stat(entry)
      # Stock's set_stat_xattr dumps the special permission bits and gives the
      # owner full access before writing the attribute, so a read-only file
      # can carry its stored stat and lands with owner write (issue 160).
      make_fake_super_writable(path, described.mode)
      if landed = landed_stat(path)
        if landed == described
          Xattrs.clear_stat(path)
          return
        end
      end

      @errors += 1 unless Xattrs.write_stat(path, described)
    end

    # What the stored stat describes: the sender's mode under `-p`, and
    # otherwise the mode the run would land through `dest_mode` (the sink's own
    # when it held the name, the sender's masked by the default permissions
    # otherwise). A run without `-p` stores that masked mode, which is what
    # stock rsync's receiver writes (issue 160).
    private def described_fake_stat(entry : FileEntry) : Xattrs::Stat
      described = Xattrs::Stat.for_entry(entry)
      mode = if @options.preserve_perms?
               entry.mode
             else
               Permissions.dest_mode(entry.mode, entry.sink_mode,
                 @options.executability, @default_perms)
             end
      return described if mode == entry.mode

      Xattrs::Stat.new(mode, described.uid, described.gid,
        described.major, described.minor)
    end

    # Gives the landed name the owner access the stored attribute needs, the
    # way stock's `set_stat_xattr` does: the described access bits with `rw`
    # for a file or `rwx` for a directory added for the owner.
    private def make_fake_super_writable(path : String, described_mode : UInt32) : Nil
      info = File.info?(path, follow_symlinks: false)
      return unless info

      current = Permissions.mode_of(info)
      extra = info.directory? ? 0o700_u32 : 0o600_u32
      mode = (current & ~0o7777_u32) | (described_mode & 0o777_u32) | extra
      return if current == mode

      File.chmod(path, mode.to_i)
    rescue File::Error
      # The attribute write below reports the same refusal as the entry's
      # failure; leave the mode as it is.
      nil
    end

    # What a landed entry really holds, in the terms the stored stat speaks: the
    # kernel's own mode, ids and device number. `File::Info` publishes the mode
    # and no id or device at all, so this asks the kernel. A name that has gone
    # missing is nil, and then the attribute is written for whatever the sender
    # described, since there is nothing to compare it with.
    private def landed_stat(path : String) : Xattrs::Stat?
      stat = LibC::Stat.new
      return unless LibC.lstat(path, pointerof(stat)).zero?

      major, minor = FileList.rdev_halves(stat.st_rdev.to_u32!.to_i32!)
      Xattrs::Stat.new(stat.st_mode.to_u32, stat.st_uid.to_u32,
        stat.st_gid.to_u32, major, minor)
    end

    # The extended attributes a received file carries, applied to the
    # descriptor its bytes were written through and before the rename into
    # place. A name the sender did not send is removed as well: a temporary
    # file has none, while an in-place or appended update keeps the
    # destination's inode and would otherwise leave stale names behind
    # (issue 100). For the rename path that copy is still in place at `basis`,
    # and it is what a value the list could only describe by digest is read
    # from when the round needs nothing from the peer.
    private def apply_temp_xattrs(entry : FileEntry, file : IO::FileDescriptor,
                                  basis : String) : Nil
      return unless @options.carries_attributes?

      @errors += Xattrs.apply_fd(file.fd, entry.xattrs, xattr_policy, basis)
    end

    # An entry's attributes applied through its path: what an attributes-only
    # update takes, and what a directory and a link take once they are made.
    # Every caller has already run `guard_parents!`, so the path is below the
    # sink and its components are real directories. The destination's own names
    # the sender did not send are removed at the same time, which is what makes
    # `-X` reach the same set on both sides.
    private def apply_xattrs(entry : FileEntry, path : String) : Nil
      return unless @options.carries_attributes?
      return unless @options.dry_run.disabled?

      @errors += Xattrs.apply_path(path, entry.xattrs, xattr_policy)
    end

    # The sets the attribute round fetched, applied once its answers are in:
    # a link, which X1 dressed where it was made, and a file whose own data
    # already matched, which is the report-only answer an attributes-only
    # update takes. A directory is not here: its set still goes last, with the
    # rest of its metadata (`apply_directory_metadata`), and a transferred
    # file took its own through the temp file's descriptor.
    private def apply_reported_xattrs(list : FileList) : Nil
      return unless @options.carries_attributes?
      return unless @options.dry_run.disabled?

      list.entries.each_with_index do |entry, position|
        # The set holds wire indexes. A single list is numbered by position,
        # but a chunked one starts at 1 and leaves a gap between chunks, so its
        # entries carry the index they were asked for under.
        index = @chunks ? entry.wire_index : position
        next if @failed_dirs.includes?(entry.name) || under_failed_dir?(entry.name)

        path = path_for(entry)
        if entry.symlink?
          # A link this run dropped (`--safe-links`) or never made is not one
          # to dress, and the sink's own link is the caller's business. A
          # fake-super sink stood a regular file in for it, and that file is
          # what the set goes on.
          next unless @options.preserve_links
          next unless @options.fake_super ? File.file?(path) : File.symlink?(path)

          guard_parents!(entry.name)
          apply_xattrs(entry, path)
          next
        end
        next unless @xattr_deferred.includes?(index)

        guard_parents!(entry.name)
        apply_metadata(entry, path, exact_time: @options.checksum && entry.regular?)
        apply_xattrs(entry, path)
      end
    end

    # Whose attribute names this side may write and remove: the namespace an
    # unprivileged process owns unless it runs as a superuser, unless the
    # caller's own `x` rules have taken the namespaces over. The rules are this
    # side's — the caller's, or the peer's when this is a receiving *server* and
    # it asked for the list (`#peer_sends_rules?`) — so a `-xr *` that arrived
    # with the peer's command line protects the sink's names here as well.
    private def xattr_policy : Xattrs::Policy
      @options.xattr_policy(@rules)
    end

    # The access ACL a received file carries, applied to the descriptor its
    # bytes were written through and before the rename into place, next to the
    # attribute set: the file lands with the permissions the sender described
    # rather than gaining them later. Nothing is removed here, because the
    # descriptor names a file this side just made.
    private def apply_temp_acls(entry : FileEntry, file : IO::FileDescriptor) : Nil
      return unless @options.acls

      acl = entry.access_acl || Acl.empty
      kept = if @options.fake_super
               Acls.store_fd(file.fd, acl, entry.mode)
             else
               Acls.apply_fd(file.fd, acl, entry.mode)
             end
      @errors += 1 unless kept
    end

    # An entry's access ACL applied through its path: what an attributes-only
    # update and a special file take. An empty ACL is applied as the
    # mode-derived one, which is exactly what clears a stale ACL on the sink.
    # A transferred file took its own through the temp file's descriptor, so it
    # does not come here.
    #
    # `mode` is the mode the kernel blob is completed from, which only the
    # transfer root overrides. A `--fake-super` sink stores the ACL instead of
    # applying it, and does so against the *sender's* mode rather than that
    # override: the stored blob is what a later fake-super sender reads back
    # beside the stored stat, so it has to be complete in the same bits stock
    # rsync completes it in at file-list read time (`recv_rsync_acl()`), which
    # is the entry's own mode whatever the sink's happens to be.
    private def apply_acls(entry : FileEntry, path : String,
                           mode : UInt32? = nil) : Nil
      return unless @options.acls
      return unless @options.dry_run.disabled?
      return if entry.symlink?

      acl = entry.access_acl || Acl.empty
      kept = if @options.fake_super
               Acls.store_path(path, acl, entry.mode)
             else
               Acls.apply_path(path, acl, mode || entry.mode)
             end
      @errors += 1 unless kept
    end

    # A directory's default ACL, installed as soon as the directory exists:
    # every name created below it inherits it, so it has to be there before the
    # first child is made. A directory the sender has no default ACL for has
    # the attribute removed, or its children would inherit entries nobody
    # described. The directory's own attributes still land late.
    private def apply_dir_default_acl(entry : FileEntry, path : String) : Nil
      return unless @options.acls
      # A directory is the sink's own only under `--no-implied-dirs`; the mark
      # on its own says the list carries none of its content, which is true of
      # every subdirectory a `--dirs` listing names and of every `--relative`
      # parent. Measured: `rsync -dptA src/ dst/` at 30 puts the source's default
      # ACL on the listed `sub`, and `-rA` (which has no implied parent at all)
      # always did here.
      return if entry.implied_dir? && @options.noimpdirs
      return if File.symlink?(path) || !File.directory?(path)

      acl = entry.default_acl || Acl.empty
      kept = if @options.fake_super
               Acls.store_path(path, acl, entry.mode, default: true)
             else
               Acls.apply_default(path, acl, entry.mode)
             end
      @errors += 1 unless kept
    end

    # Hands the file to the owner the sender named, ported from the
    # `fchownat()` block of `receive_apply()`. Only a superuser may give a
    # file away, so a non-root run never sets the uid; the group is set
    # whenever `-g` asked for it. A permission failure is not fatal: it means
    # this host cannot express the id, which the reference only warns about.
    private def apply_owner(entry : FileEntry, path : String,
                            who : String = "generator") : Bool
      # `--fake-super` never gives a file away: the owner it describes is the
      # owner the sink's `rsync.%stat` records, and a receiving side that could
      # apply it would not have needed the encoding at all.
      return true if @options.fake_super

      # Which of the two ids this side may attempt is rsync's own decision: a
      # uid only root or `--super` may set (`change_uid` in `set_file_attrs`),
      # and a gid only root, `--super`, or a process that is already a member of
      # it (`uidlist.c` sets `FLAG_SKIP_GROUP` for the others). A gid outside
      # that set is *skipped* rather than attempted, which is why a plain
      # non-root receiver never reports a `chgrp` failure the reference does not
      # report.
      privileged = @options.super_work?
      uid = @options.preserve_uids? && privileged ? entry.uid : NO_ID
      gid = if @options.preserve_gids? && (privileged || Permissions.in_group?(entry.gid))
              entry.gid
            else
              NO_ID
            end
      return true if uid == NO_ID && gid == NO_ID

      # Only when it really moves, as with the chmod in `apply_mode`: a chown
      # that restates the ids the name already holds still moves its change
      # time, so stock rsync compares against the stat and skips it. A skip
      # is a success like any other: the ids are the sender's already, so the
      # rest of the file's metadata goes on and `-i` has nothing to report.
      held = FileStat.of?(path)
      return true if owner_held?(uid, gid, held)

      status = LibC.lchown(path, uid, gid)
      return true if status.zero?

      # A chown that was attempted and refused is a failure of the transfer, not
      # a detail to swallow: rsync reports it, gives up on that file's remaining
      # metadata and settles the run's status on 23. Measured with `--super` as
      # a non-root user, where the file keeps the temporary mode and the stamp
      # it was created with.
      owner_refused(who, entry, path, uid, held,
        File::Error.from_errno("chown", file: path))
      false
    end

    # Counts an owner change the system refused, and describes it the way stock
    # does (issue 231): `rsync: [WHO] chown "PATH" failed: MESSAGE (ERRNO)`,
    # through #entry_failed like the other failures of an entry. `who` is
    # the role that asked: the generator for a directory, a link, a special or
    # an unchanged file, the receiver for a file it received.
    #
    # Stock words the refusal `chown` only when it was asking for a new owner
    # (its `change_uid`: a uid that differs from the name's own), and `chgrp`
    # otherwise, so a `-o` whose uid is already the name's says `chgrp`
    # (measured). The transfer root is named `PATH/.`, as stock names it.
    # A directory is asked for its owner twice, once when it is usable and once
    # in the closing pass, so a path is counted and described only the first
    # time; stock makes one refusal of each name.
    private def owner_refused(who : String, entry : FileEntry, path : String,
                              uid : UInt32, held : FileStat::Info?,
                              error : File::Error) : Nil
      what = uid != NO_ID && (held.nil? || held.uid != uid) ? "chown" : "chgrp"
      shown = entry.name == "." ? File.join(path, ".") : path
      full = shown.starts_with?('/') ? shown : File.join(Dir.current, shown)
      return unless @owner_refusals.add?(full)

      # Counted now; the line is said with the run's others (#flush_owner_lines).
      @errors += 1
      key = owner_line_key(entry)
      role = who == "receiver" ? 1 : 0
      said = %(#{what} "#{problem_text(full)}" failed)
      @owner_lines << OwnerLine.new(role, key, "rsync: [#{who}] #{said}: #{system_message(error)}")
      flush_owner_lines if @owner_lines.size >= MAX_OWNER_LINES
    end

    # The sort key of a name in the lines #flush_owner_lines says. The root is
    # first. Before protocol 29 stock sorts its list by the whole name, and the
    # name is the key (measured at 27: `sib/sub3/z` comes before `sib/x`). From
    # 29 the key is the walk, one component per part of the name: a directory's
    # files come first, sorted by name, then its directories, each sorted as its
    # name with a `/` after it (so `sib-x` comes before `sib`), each followed by
    # its own contents. Measured at 29, 30 and 31, with and without incremental
    # recursion.
    private def owner_line_key(entry : FileEntry) : Array(String)
      return [] of String if entry.name == "."
      return [entry.name] if @session.protocol < 29

      parts = entry.name.split('/')
      parts.map_with_index do |part, index|
        if index == parts.size - 1 && !entry.directory?
          "0#{part}"
        else
          "1#{part}/"
        end
      end
    end

    # Says the refused owners the run has queued, in the order stock says them
    # (issue 244): the generator's lines first, then the receiver's, each group
    # in the walk of the names (#OwnerLine), so the transfer root (`.`, the empty
    # key) comes first and a directory comes before what is below it. Stock makes
    # each line as it goes, so a quick run has its generator lines in that walk
    # before any receiver line (measured at protocols 27 to 31, with and without
    # incremental recursion). This port reaches its directories and files in
    # another order, so the lines are said together, once the transfer has
    # finished (or when #MAX_OWNER_LINES of them are held).
    private def flush_owner_lines : Nil
      return if @owner_lines.empty?

      lines = @owner_lines.sort { |a, b| {a.role, a.key} <=> {b.role, b.key} }
      @owner_lines.clear
      lines.each { |owner| report_problem(owner.line) }
    end

    # Whether the name already holds every id this run may attempt: a `NO_ID`
    # leaves that half of the name as it is, so only the other half is
    # compared. A name that cannot be examined holds nothing certain, so it
    # is not skipped on a guess: the chown is attempted, and its answer is
    # what decides, exactly as it did before the skip existed.
    private def owner_held?(uid : UInt32, gid : UInt32,
                            held : FileStat::Info?) : Bool
      return false unless held

      (uid == NO_ID || held.uid == uid) && (gid == NO_ID || held.gid == gid)
    end

    # Sets the attributes the sender described on the directories of the
    # transfer, ported from `post_dir()`. They go last, once nothing is left
    # to write inside them, or a child would put the mtime back. A name that
    # is a symlink is the caller's business, not this: under `-K` it is a link
    # into the sink that the transfer does not own.
    private def apply_directory_metadata(list : FileList) : Nil
      return unless @options.dry_run.disabled?

      # Children before their parents: a directory this side made usable is put
      # back last, and one that is not searchable again hides what is below it.
      list.entries.reverse_each do |entry|
        next unless entry.directory?
        next if entry.pruned? || entry.folded?
        # From protocol 30 a sender marks the directories it carries no content
        # for. What that means depends on the *option*, not on the mark: under
        # `--no-implied-dirs` such a directory is one the sink keeps, and its
        # attributes stay as they are, while every other run gives it the
        # sender's mode and time — a `--dirs` listing's subdirectory, which
        # merely did not travel, and a `--relative` parent the option did not
        # disown alike. Measured on stock rsync 3.5.0: `-dpt` leaves `sub` with
        # the source's 0775 and stamp, and `-Rpt` gives an implied parent the
        # source's 0775 and 2020-01-02 stamp too, where `-Rpt --no-implied-dirs`
        # leaves it at the sink's own 0755 and its 1999 stamp.
        next if entry.implied_dir? && @options.noimpdirs
        # A directory that was never made has nothing to dress, and what is
        # below it was skipped with it.
        next if under_failed_dir?(entry.name)
        if @failed_dirs.includes?(entry.name)
          # What `--ignore-existing` kept at a directory's name still takes the
          # directory's stamp (measured: stock sets it on the file, fifo or link
          # itself, and nothing else).
          # A link is stamped itself: following it would change a name outside the
          # sink (issue 76).
          stamp_directory(entry, path_for(entry), link: true) if @held_dirs.includes?(entry.name)
          next
        end

        apply_one_directory(entry)
      end
    end

    # One directory's attributes, once nothing is left to write inside it. A
    # name that is a symlink is the caller's business, not this: under `-K` it
    # is a link into the sink that the transfer does not own.
    #
    # The transfer root is a directory like the others: it is given the
    # sender's mode, time and group (rsync does, and counts a root it may not
    # change as that entry's failure), with two differences. It is the one name
    # that may be a link to a directory, because it is the destination the
    # caller named and writing through it is what they asked for; the link is
    # resolved here, so nothing a peer sent is ever followed. And an access ACL
    # that leaves its entries to the mode is completed from the mode the root
    # keeps, which is the sink's own when `-p` is off.
    private def apply_one_directory(entry : FileEntry) : Nil
      path = path_for(entry)
      guard_parents!(entry.name)
      root = entry.name == "."
      path = root_path(path) if root
      return unless File.directory?(path)
      return if !root && File.symlink?(path)

      apply_xattrs(entry, path)
      # An owner that cannot be set ends a directory's mode and ACLs, but not
      # its time: stock stamps a directory whatever its owner (issue 241), where
      # it leaves a file's and a symlink's time alone (`apply_metadata`). The
      # directory still has to be closed.
      if root
        owned = owner_settled_or_asked(entry, path)
        if owned
          keep = @options.preserve_perms? ? nil : @opened_dirs[entry.name]? || sink_mode(path)
          apply_acls(entry, path, keep)
          apply_mode(entry, path)
          apply_fake_stat(entry, path)
        end
        stamp_directory(entry, path)
        close_directory(entry, path, restore: !owned)
        return
      end

      owned = owner_settled_or_asked(entry, path)
      if owned
        apply_acls(entry, path)
        apply_mode(entry, path)
      elsif @made_dirs.includes?(entry.name)
        apply_made_mode(entry, path)
      end
      close_directory(entry, path, restore: !owned)
      apply_fake_stat(entry, path) if owned
      stamp_directory(entry, path)
    end

    # Whether the owner of an entry is set. The answer asked for earlier stands
    # (#settle_root_owner, #receive_by_rename); the owner is asked for here only
    # when no answer was kept (`@owner_settled`, taken once).
    private def owner_settled_or_asked(entry : FileEntry, path : String,
                                       who : String = "generator") : Bool
      settled = @owner_settled.delete(entry.name)
      settled.nil? ? apply_owner(entry, path, who) : settled
    end

    # The transfer root's owner, asked for when the generator begins its list,
    # as stock does, so that its line is said before the others (issue 244). The
    # answer is kept for #apply_one_directory, which does not ask again.
    private def settle_root_owner(entry : FileEntry) : Nil
      path = root_path(path_for(entry))
      return unless File.directory?(path)
      # Asked for already when the root was opened (#open_for_transfer?).
      return if @owner_settled.has_key?(entry.name)

      @owner_settled[entry.name] = apply_owner(entry, path)
    end

    # The mode of a directory this run made whose owner was refused (issues 237
    # and 242). Stock makes it with the sender's mode before it asks for the
    # owner, so a refused owner leaves that mode (`mkdirat`, measured, with no
    # later chmod). The one exception is `-t` under incremental recursion
    # without `-O` (measured at 30 and 31): stock makes the directory with the
    # owner's bits only and sets the rest last, with an `fchmod` that the refused
    # owner skips, so what is left is `mode & 0700`. Below 30, without
    # incremental recursion, with `-O` (or `--backup` without `--backup-dir`,
    # measured at 30 and 31, issue 249), or without `-t`, the sent mode
    # (`--chmod` included) stands. A directory that already held its name is not
    # here: it keeps its mode (issue 110).
    #
    # The mode is the one `mkdir` gives: the umask applies, so `-p` masks the
    # sent bits with the default permissions too (measured under umask 022: 777
    # lands as 755), and a directory the sender left with owner write but no
    # owner execute keeps that mode (measured: 600), where `apply_mode` would
    # widen it for a directory that has its owner's write bit.
    private def apply_made_mode(entry : FileEntry, path : String) : Nil
      mode = made_dir_mode(entry)
      wanted = mode & Permissions::CHMOD_BITS
      return if current_mode(path).try { |held| (held & Permissions::CHMOD_BITS) == wanted }

      change_mode(entry, path, mode)
    end

    # The mode `mkdir` gives a new directory the sender described, for a
    # directory whose owner was refused (see #apply_made_mode).
    private def made_dir_mode(entry : FileEntry) : UInt32
      return entry.mode & 0o700_u32 & @default_perms if masks_made_mode?
      # Under `-p` the special bits the sender named are kept except the set-id
      # ones, which `mkdir` does not take (the sticky bit it does).
      return entry.mode & (0o1000_u32 | @default_perms) if @options.preserve_perms?

      Permissions.dest_mode(entry.mode, nil, false, @default_perms)
    end

    # Whether stock keeps only the owner's bits of a directory it made with a
    # refused owner: `-t` under incremental recursion, without `-O` and without
    # a `--backup` whose copies stay beside their names (issues 237 and 249).
    private def masks_made_mode? : Bool
      @options.preserve_times && !omit_dir_times? && @session.inc_recurse?
    end

    # A directory's modification time, unless the run keeps the sink's own.
    # A directory is the one entry `-U` does not reach: the wire carries no
    # access time for it, and writing a child below it puts its own back
    # anyway.
    private def stamp_directory(entry : FileEntry, path : String, link : Bool = false) : Nil
      return unless @options.preserve_times
      return if omit_dir_times?

      stamp_entry(entry, path, link: link)
    end

    # The directory the transfer root names: the destination the caller gave,
    # with a link to a directory followed.
    private def root_path(path : String) : String
      File.symlink?(path) ? File.realpath(path) : path
    rescue File::Error
      path
    end

    # Whether a directory keeps the sink's own stamp rather than the sender's.
    #
    # `--omit-dir-times` is the caller's answer, and rsync forces the same
    # answer on for an in-place backup scheme: a copy written beside the name
    # it came from puts that directory's stamp back after the receiver has set
    # it, so the run could not promise the sender's. `--backup-dir` writes
    # elsewhere and leaves the option alone. Neither form says so on the wire —
    # a stock client sends no `-O` for `-b` — so the receiving side is where
    # the rule has to live.
    private def omit_dir_times? : Bool
      return true if @options.omit_dir_times

      @options.backups? && @options.backup_dir.nil?
    end

    # Stamps the symlinks the sender described, which `File.utime` cannot do:
    # it follows the link and would set the target's time instead. rsync does
    # this whenever the receiving side can (`receiver_symlink_times`, which a
    # client receiver always is), and from protocol 31 the stamp carries the
    # sender's nanoseconds too. A link carries an access time as well as a
    # modification time, so `-U` reaches it here even though the reference never
    # reports one moving.
    #
    # Only a name whose parents are all real directories below the sink is
    # stamped: the same walk `guard_parents!` does before a link is created. A
    # path reached through a link the sender planted could otherwise put a
    # timestamp outside the sink, which is the write this port refuses
    # everywhere else.
    private def apply_symlink_times(list : FileList) : Nil
      return unless @options.preserve_times || @options.preserve_atimes? ||
                    @options.preserve_uids? || @options.preserve_gids?
      # A run that carries no links leaves one the sink holds alone.
      return unless @options.preserve_links
      return unless @options.dry_run.disabled?

      list.entries.each do |entry|
        next unless entry.symlink?
        next if undescribed?(entry)
        next if under_failed_dir?(entry.name)

        path = path_for(entry)
        next unless File.symlink?(path)
        next unless parents_are_real?(entry.name)

        dress_link(entry, path)
      end
    end

    # The owner and group of the link itself (`lchown` never follows it), under
    # the same rules as any other name: a group only if this process is a
    # member, a user only for the superuser. Then its stamp.
    private def dress_link(entry : FileEntry, path : String) : Nil
      return unless apply_owner(entry, path)
      return unless @options.preserve_times || @options.preserve_atimes?
      # `--omit-link-times` leaves each link with the stamp it was made with.
      return if @options.omit_link_times

      stamp_entry(entry, path, link: true)
    end

    # Whether every parent of a received name is a real directory below the
    # sink, which `guard_parents!` enforces by raising; here a refusal only
    # means there is nothing to stamp.
    private def parents_are_real?(name : String) : Bool
      guard_parents!(name)
      true
    rescue ProtocolError
      false
    end

    # Whether a link between the two names is no longer wanted: a leader that
    # failed, a follower an option left alone or that became a file of its own,
    # or either under a directory that could not be made.
    private def unlinkable?(follower : String, leader : String) : Bool
      return true if @left_alone[follower]?

      @failed_files.includes?(leader) || @unlinked_followers.includes?(follower) ||
        @spoiled_groups.includes?(leader) || @early_followers[follower]? == false ||
        under_failed_dir?(follower) || under_failed_dir?(leader)
    end

    # Whether the way a follower over a directory needs for its link is free: the
    # walk of #prepare_ways made it (`@early_followers`), or it is made now
    # (#make_way_for_follower). A refusal by the walk is #unlinkable?.
    private def follower_way_free?(links : HardLinks, follower : String,
                                   path : String, info : File::Info?) : Bool
      @early_followers[follower]? == true || make_way_for_follower(links, follower, path, info)
    end

    # The parents of both names of a hard-link group, as `guard_parents!` checks
    # them before a link is made. A name below a directory this run kept
    # (`--ignore-existing` over a link, say) is not walked: it is counted where
    # it is asked for (`skipped_below_failed?`) and nothing is linked below that
    # directory, and the walk would end the whole run where a regular name below
    # the same directory fails alone and the rest goes on (issue 192).
    private def guard_linked_parents!(follower : String, leader : String) : Nil
      return if below_held_dir?(follower) || below_held_dir?(leader)

      guard_parents!(follower)
      guard_parents!(leader)
    end

    # Turns every follower of a hard-link group into a link to its leader.
    # openrsync does this once the transfer is done, so a leader that only
    # arrives during this run is already in place.
    #
    # Nothing is cleared before the leader is known to be there and to be the
    # kind of name it is (see #same_kind?). A leader the transfer never wrote
    # (`--ignore-non-existing` skips one, and a group whose leader was skipped
    # needs no link) would
    # otherwise leave the follower's own path unlinked and the link failing,
    # which lets a peer with `-H` erase any name it cares to call a follower.
    private def link_followers(links : HardLinks,
                               indexes : Hash(String, Int32) = follower_indexes(links)) : Nil
      return unless @options.dry_run.disabled?

      links.followers.each do |follower, leader|
        # A name cannot lead a group and follow it at once: linking it would
        # clear the leader's own path first and then fail on the link.
        next if follower == leader
        # Both names are checked even when this pass will skip the link: a
        # name below a link outside the sink is refused rather than silently
        # left alone.
        guard_linked_parents!(follower, leader)
        # A leader that could not be written is not a file to link to, even when
        # the name still holds what an earlier run left there: rsync leaves the
        # follower as it was and counts the leader's failure alone.
        next if unlinkable?(follower, leader)

        follower_path = path_for_name(follower)
        leader_path = path_for_name(leader)

        # The leader has to be what the list says it is, by `lstat()`: a regular
        # file, or a link or a special of the kind the followers share (issue
        # 175). A link the peer made where a regular file leads, or a file left
        # where a link leads, is not something to link to.
        leader_info = settled_leader(links, follower, leader, leader_path)
        next unless leader_info

        follower_info = File.info?(follower_path, follow_symlinks: false)
        if follower_info && follower_info.same_file?(leader_info)
          report_linked(follower, leader, indexes)
          next
        end

        # A directory at the name goes only as an ordinary file's would (issue
        # 171): an empty one always, a non-empty one under a delete or `--force`.
        next unless follower_way_free?(links, follower, follower_path, follower_info)

        # What the link replaces is kept when a backup scheme is on, as stock
        # does for a name it links over, whatever kind it is: a symlink kept
        # as a backup stays a symlink (issue 111). A follower this same run
        # wrote is no copy from before the run, so backing it up would only
        # leave a spurious copy of the first copy (issue 154).
        if follower_info && !@landed_files.includes?(follower)
          # A copy that cannot be made refuses the link, and the name stays (issue 261).
          next if keep_or_refuse(follower, follower_path).nil?
        end
        begin
          clear_for_link(follower_path)
          File.link(leader_path, follower_path)
          report_linked(follower, leader, indexes)
          report_made_link(follower, leader)
        rescue error : File::Error
          # A follower that cannot be linked (a non-empty directory in its way,
          # a directory this side may not write to) is one failed entry, not a
          # reason to end the transfer.
          entry_failed("generator", %(link "#{problem_text(follower_path)}" => "#{problem_text(leader_path)}" failed), error)
        end
      end
    end

    # Below protocol 29 a receiving server names a hard link it has just made as
    # `NAME => LEADER` under `-v` (and under `-i`, which says the item lines too),
    # after the transfer, as stock does (measured at 27 with `-aHv`, `-aHvv`,
    # `-aHvi` and `-aHvvi`; from 29 the client prints it from the item flags).
    private def report_made_link(follower : String, leader : String) : Nil
      return unless @server && @session.protocol < 29 && @options.verbose > 0

      InfoLines.new(@session.wire).puts("#{LogFile.escaped(follower)} => #{LogFile.escaped(leader)}")
    end

    # The leader's `lstat()` when the leader is there as the kind the list says
    # it is, else nil. A link or a special whose leader is not there as its kind
    # failed to be made (a directory in its way, for one): it is made on its own
    # account, and only the leader's failure is counted (measured, issue 175).
    private def settled_leader(links : HardLinks, follower : String, leader : String,
                               path : String) : File::Info?
      entry = links.member(leader)
      info = File.info?(path, follow_symlinks: false)
      return info if info && (entry ? same_kind?(entry, info, path) : info.file?)

      make_alone(links.member(follower)) unless entry.try(&.regular?)
      nil
    end

    # Makes a link or a special that was left to its leader, when the leader is
    # not there to link it to. Its own copy is made as the list's own entry would
    # be (#prepare_links, #prepare_specials), so a link refused by --safe-links
    # stays refused and a special this side does not carry is noticed.
    private def make_alone(entry : FileEntry?) : Nil
      return unless entry
      return if entry.regular? || entry.directory?

      if entry.symlink?
        target = entry.link
        return unless target && @options.preserve_links
        return if @options.safe_links && LinkTarget.unsafe?(target, entry.name)

        make_link(entry, target)
      elsif special?(entry)
        if skipped_special?(entry)
          report_info(%(skipping non-regular file "#{problem_text(entry.name)}"))
        else
          make_special(entry)
        end
      end
    end

    # Empties the follower's name so the link can take it: openrsync unlinks
    # the path first, and removes a directory only when it is empty. The
    # caller has already checked that the leader exists and that the path
    # stays inside the sink, so this only decides what to remove.
    private def clear_for_link(path : String) : Nil
      info = File.info?(path, follow_symlinks: false)
      return unless info

      if info.directory?
        Dir.delete(path) if Dir.empty?(path)
      else
        File.delete(path)
      end
    end

    # Makes way for a follower that stands on a directory, as #make_way! does
    # for an ordinary file at the same name (issue 171): an empty directory
    # always goes, a non-empty one only when the run deletes or forces, and
    # the same lines and exit status follow. A link or a special follower is
    # the same (issue 175), and stock names it a regular file in the message
    # whatever its kind (measured).
    private def make_way_for_follower(links : HardLinks, follower : String,
                                      path : String, info : File::Info?) : Bool
      return true unless info && info.directory?
      return true unless entry = links.member(follower)

      make_way!(entry, path, info, "regular file")
    end

    # Whether what is at *path* is the kind of file *entry* describes, by its
    # `lstat()`: a regular file, a symlink, or a special of the same kind (a
    # fake-super special is a placeholder, see #same_special?).
    private def same_kind?(entry : FileEntry, info : File::Info, path : String) : Bool
      return info.file? if entry.regular?
      return info.symlink? if entry.symlink?
      return false if entry.directory?

      special?(entry) && same_special?(entry, info, path)
    end

    # A dry run's answer for the followers that stand on a directory, which a
    # real run makes way for before it links them (see #link_followers). Asked
    # once per list or chunk, where the other names' ways are checked; nothing
    # is removed.
    private def check_follower_ways(links : HardLinks) : Nil
      return if @options.dry_run.disabled?

      links.followers.each do |follower, leader|
        next if unlinkable?(follower, leader)

        path = path_for_name(follower)
        info = File.info?(path, follow_symlinks: false)
        make_way_for_follower(links, follower, path, info)
      rescue error : File::Error
        entry_failed("generator", %(recv_generator: failed to stat "#{problem_text(path_for_name(follower))}"), error)
      end
    end

    # The permission bits the sink's copy of a directory carries now, which is
    # what the transfer root's ACL is completed from.
    private def sink_mode(path : String) : UInt32
      Permissions.mode_of(File.info(path)) & 0o7777_u32
    end

    private def path_for(entry : FileEntry) : String
      path_for_name(entry.name)
    end

    # One remembered join of the sink and the last name asked for. Both the
    # fiber that writes a round's requests and the one that reads their answers
    # build paths here, so the three fields travel in a single object and the
    # cache is replaced whole, by one reference: separate fields could pair one
    # name with another name's join and hand a caller the wrong path.
    private class PathMemo
      getter name : String
      getter sink : String
      getter joined : String

      def initialize(@name : String, @sink : String, @joined : String)
      end
    end

    private def join_sink(name : String) : String
      return "/" if @sink.empty? && name.empty?
      return name.dup if @sink.empty?

      sink_slash = @sink.byte_at(@sink.bytesize - 1) == SLASH_BYTE
      name_slash = !name.empty? && name.byte_at(0) == SLASH_BYTE
      if sink_slash && name_slash
        "#{@sink}#{name.byte_slice(1)}"
      elsif sink_slash || name_slash
        "#{@sink}#{name}"
      else
        "#{@sink}/#{name}"
      end
    end

    private def path_for_name(name : String) : String
      return @sink if name == "."

      if (memo = @path_memo) && memo.name.same?(name) && memo.sink.same?(@sink)
        return memo.joined
      end

      path = join_sink(name)
      @path_memo = PathMemo.new(name, @sink, path)
      path
    end
  end
end
