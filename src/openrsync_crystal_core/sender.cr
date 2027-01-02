module OpenRsyncCrystalCore
  # The sending half of a transfer, ported from openrsync `sender.c`.
  #
  # The sender announces a sorted file list, then answers the receiver's
  # requests one at a time: for each it echoes the request's index and block
  # prologue, sends the token stream that rebuilds the file on the other side,
  # and finishes with the whole-file digest.
  class Sender
    # Largest literal run sent in one token, matching the reference's chunk
    # size so the peer never has to buffer an entire file.
    MAX_LITERAL = 32768

    # Number of end-of-phase markers that close a transfer below protocol 29.
    # That version adds the round rsync's generator runs for its delay-updates
    # phase, so one more marker arrives and gets its answer.
    MARKERS = 2

    # The change flags a protocol-29 generator puts after every index it asks
    # for. Only the transfer bit asks for data; the rest travel for the
    # report and still have to come off the wire, or the next index would be
    # read out of their middle. The values are rsync's `ITEM_*` bits.
    ITEM_BASIS_TYPE_FOLLOWS = 0x0800_u16
    ITEM_XNAME_FOLLOWS      = 0x1000_u16
    ITEM_IS_NEW             = 0x2000_u16
    ITEM_TRANSFER           = 0x8000_u16

    # The basis-type byte that follows the flags when `ITEM_BASIS_TYPE_FOLLOWS`
    # is set: 0x80 is the destination file itself, which is the one value an
    # in-place receiver overwrites as it writes. The others (a partial copy, a
    # backup, a fuzzy match, a basis directory) are copies it leaves alone.
    BASIS_DESTINATION = 0x80_u8

    # `-X`: the receiver's own comparison of the attribute sets found a
    # difference, which is what asks this side for a second message after the
    # flags of the item (`ITEM_REPORT_XATTR`).
    ITEM_REPORT_XATTR = 0x0100_u16

    # The positions of no value, which is what a request that asks for none
    # names and what an answer writes as a lone terminator.
    EMPTY_POSITIONS = [] of Int32

    # The digest that closes an answer whose source could not be read to the
    # end it was listed with. No received file can match it, so the peer asks
    # for that file again in the redo phase instead of writing a short copy.
    # openrsync's `sender_terminate_file()` sends the same zero word with its
    # first byte bumped to one for the same reason. It is as long as the
    # session's digest - eight bytes for `xxh64` and `xxh3` - because a fixed
    # sixteen would shift the next answer by the half of the field it overran.
    def self.mismatch_digest(length : Int32) : Bytes
      digest = Bytes.new(length)
      digest[0] = 1_u8 unless digest.empty?
      digest
    end

    # The rules that shape the file list. A client sender only has to forward
    # them when the peer will delete, because otherwise it never sees them.
    getter rules : Rules

    # The names a `--files-from` list asked for, relative to the single
    # source directory, or nil to send everything the sources hold.
    getter names : Array(FilesFrom::Name)?

    # What this role moved, for a caller that wants to report on it.
    getter stats : TransferStats

    # How many entries this side could not do anything with: a source the walk
    # could not read, and a file that could not be opened or read while the
    # peer was asking for it. The transfer carries on past every one of them,
    # and the count is what a caller turns into rsync's exit 23, the way it
    # reads `Receiver#errors` after a pull.
    def errors : Int64
      @errors + @answer_errors
    end

    # How many names vanished below a parent that is not there, the
    # `--delete-missing-args` shape stock rsync reports as `IOERR_VANISHED`
    # and exit 24. Kept apart from #errors: a general error anywhere settles
    # the run on 23, and only a vanished-only run exits 24 (measured).
    def vanished : Int64
      @vanished + @answer_vanished
    end

    # How many extended-attribute values this side answered with. A peer that
    # already holds a long value asks for nothing, so a transfer that resolved
    # one locally leaves this at zero; a spec reads it to tell that apart from
    # a value that really crossed the wire.
    getter xattr_values_answered : Int32

    # Where `--progress` lines go, or nil for no progress reporting.
    property progress : Progress?

    # Where a client sender's own information lines go: the list it builds at
    # `-v`, and the directories a run without `-r` skips (`skipping directory`),
    # a listed one under `--no-dirs` among them.
    # Nil (the default) writes them nowhere.
    property info_output : IO?

    # Where the itemized lines a client sender prints go (`-i`, `--out-format`),
    # or nil for none. The peer's own info and deletion messages go there too,
    # in the order they arrive, as stock's client prints them.
    property itemize_io : IO?

    # Where a `--list-only` listing goes, or nil to print nothing. As with the
    # receiving side, this shard has no terminal: the caller hands over the
    # stream the lines go on.
    property listing_io : IO?

    # Where the lines for a link this side cannot follow go, the way stock
    # rsync names it on stderr, or nil to say nothing. The sender's own
    # command is the caller's: a server hands over its diagnostics stream.
    property diagnostics : IO?

    # Whether this side is the server half of the connection, which is what
    # rsync's `am_server` decides in two places a sender can tell. Only a
    # client sends its filter list (`send_filter_list()` is the client's), so
    # a server writes none: its caller has read the peer's list into #rules
    # before this role starts. And only a server sender writes the closing
    # statistics, because only a client receiver reads them (`handle_stats()`).
    getter? server : Bool

    # How many chunks this side wrote: one for a list that arrives in one
    # piece, and one per directory of a chunked walk.
    getter chunks_written : Int32 = 0

    # The walk a chunked transfer resumes, or nil for a run that sends one
    # list: a `--files-from` transfer has its whole list in hand before the
    # first chunk, so it travels as a single chunk.
    @walk : LocalTree::Walk?

    # The chunks written so far, or nil when this run sends one list.
    @chunks : FlistWriter?

    # The list a single-list run announced, which a request names positions in.
    @nodes : Array(LocalTree::Node)?

    # The sources the walk could not read, one entry each. A chunked walk finds
    # them as it goes, so the count `@errors` holds is refreshed from here
    # before each chunk's closing word.
    @skipped : Array(String)

    # The names that vanished below a missing parent, kept apart from
    # @skipped so they travel as `IOERR_VANISHED` rather than a general error.
    @vanished_names : Array(String) = [] of String

    # What answering requests has cost, kept apart from the walk's own counts
    # (a chunk refreshes those from the names it has seen): a file that could
    # not be sent, and one that was gone by the time it was asked for, which
    # is `IOERR_VANISHED` and exit 24 rather than a general error.
    @answer_errors = 0_i64
    @answer_vanished = 0_i64

    # Whether the last #open_source found the name gone, which tells a vanished
    # file from one that cannot be read.
    @source_gone = false

    # Whether the answer being written ended on a source that went short.
    @read_failed = false

    # The part of @skipped that stock rsync sends as `IOERR_GENERAL`: a
    # directory the walk could not read, or an entry below one it could not
    # examine. A source argument that is not there counts as an error but is not
    # in this list, because stock still lets the receiving side delete then
    # (measured), and the flag is what stops it.
    @io_failures : Array(String) = [] of String

    # The named sources this side does not have, when a chunked transfer is the
    # one carrying them: they are not the walk's to describe.
    @missing : Array(String)?
    # The removals this side refused, for a caller that reports them. Nothing in
    # this shard prints, so what a refused removal leaves is the count in
    # #errors and a line here.
    getter removal_diagnostics : Array(String)

    # The chunks a list already in hand still owes, when the transfer is
    # chunked without a walk (`--files-from`).
    @plan : Array(Planned)

    # Where the plan has got to: every entry before it is already written.
    # #next_chunk reads through this cursor rather than shifting the front
    # of the array off, which cost a copy of everything left per chunk;
    # the entries the cursor has passed stay in the array until the run
    # ends, so the run holds no more than the plan it built either way.
    @plan_index : Int32

    # One chunk a list already in hand breaks into: the directory whose contents
    # it holds, and those contents.
    alias Planned = Tuple(LocalTree::Node, Array(LocalTree::Node))

    # The batch recording this run writes, or nil.
    @batch : Batch::Writer?

    # The indexes this side has already answered with data. It is the one thing
    # an append changes back: a file whose digest failed is asked for again as a
    # whole copy, so the second request for one index offers the destination as
    # an ordinary delta basis and sends the file from its start (rsync asks the
    # same question with `FLAG_FILE_SENT` and flips `append_mode` on the answer
    # for the same reason, `send_files()`).
    #
    # The index and not the round, because a chunked transfer's receiver asks
    # for a redo inside the round of the chunk the file belongs to: no marker
    # has gone by, so there is no round to ask about.
    @sent : Set(Int32)

    # The indexes whose report has already been acted on, so a second report
    # for one is refused rather than acted on again. Only indexes the list holds
    # get in here (#remove_source looks each one up first), so it cannot grow
    # past the list.
    @confirmed_indexes : Set(Int32)

    # The basis type the last request named, or nil when it named none (below
    # protocol 29, or the flag was clear, which means the destination itself).
    @basis_type : UInt8?

    # The name that went with it, which the answer repeats.
    @basis_name : String?

    # The chunks a `--list-only` listing is standing in, innermost last: a
    # chunk and how far into its entries the lines have got. A listing prints a
    # directory's contents where that directory stands, which is a tree walk
    # over the chunks rather than the order they were written in
    # (#advance_listing).
    @listing_frames : Array({FlistWriter::Chunk, Int32})
    # The entries a directory of the same name keeps from the `--list-only`
    # listing, as the chunks written so far show them (#listing_shadowed).
    @listing_shadowed : Set(FileEntry)

    # The chunk the listing has not reached yet, as a position in the chunks
    # written so far. Asking whether the entry being printed owns that chunk is
    # the whole of the ordering rule.
    @listing_next : Int32

    # The buffer one file's literal runs are read through, reused for every file
    # of the transfer.
    @literal_buffer : Bytes?

    # The codec one transfer's compressed files are written through, if any.
    @token_sink : TokenSink?

    def initialize(@session : Session, @options : Options, @sources : Array(String),
                   @rules : Rules = Rules.new, @names : Array(FilesFrom::Name)? = nil,
                   *, @server : Bool = false)
      @stats = TransferStats.new
      @errors = 0_i64
      @vanished = 0_i64
      @progress = nil
      @listing_io = nil
      @xattr_values_answered = 0
      @walk = nil
      @chunks = nil
      @nodes = nil
      @skipped = [] of String
      # A sending server at -vv says what its rules hide, each time the walk
      # meets the name, as stock does (an argument given twice is told twice).
      # The list is the same with or without it.
      if @server && @options.verbose > 1
        @rules.hiding_notice = ->(name : String, is_dir : Bool, pattern : String) do
          report_hiding(name, is_dir, pattern)
          nil
        end
      end
      @missing = nil
      @removal_diagnostics = [] of String
      @itemize_io = nil
      @item_format = nil
      # A client sender writes its item lines to `--log-file` as a receiver does,
      # and the peer's messages with them.
      @log = @server ? nil : LogFile.for_run(@options.log_file, @options.log_format,
        dry: !@options.dry_run.disabled?)
      @plan = [] of Planned
      @plan_index = 0
      @sent = Set(Int32).new
      @confirmed_indexes = Set(Int32).new
      @batch = nil
      @listing_frames = [] of {FlistWriter::Chunk, Int32}
      @listing_shadowed = Set(FileEntry).new
      @listing_next = 0
      @literal_buffer = nil
      @token_sink = nil
    end

    # Asks this role's run to end now (`Session#stop`): safe from any fiber or
    # thread, before `run`, during it and after it. `run` raises `Stopped`.
    def stop : Nil
      @session.stop
    end

    # Sends the file list and serves requests until the peer is done.
    #
    # Which of the two shapes the list has is what the handshake settled on:
    # one message before the first byte moves, or the walk's own output spread
    # across the transfer (`CF_INC_RECURSE`).
    def run : Nil
      settle_stats
      # The peer throttles what it sends itself (the flag is on its command
      # line); this keeps our own writes under the same cap.
      @session.wire.bwlimit = @options.bwlimit
      # `--max-alloc` bounds every allocation this process makes from a
      # length the peer named, so it is set before the first message is read.
      @session.wire.max_alloc = @options.max_alloc
      # `-C` expands into rules on the side that holds the tree being sent. A
      # client sender adds the whole thing, because its rules only travel when
      # the peer asked for a list at all (adding the per-directory half
      # regardless of protocol is right here: a run that does send the list
      # below 29 meets the existing refusal for a dir-merge on the wire, which
      # is the same answer openrsync gives).
      #
      # A server sender gets no CVS rule from the client for `--cvs-exclude`:
      # a stock pulling client writes an empty list there (measured at 27, 29,
      # 30 and 31), and the `C` letter on its command line asks this side for
      # the list. For `--filter=-C` the client sends a `-C` rule instead, which
      # `Rules#read` expands where it arrives (#200). The letter's expansion
      # comes after the list read, which is the order stock's server has
      # (`-f '+ s.o' -C` sends `s.o`, `-C -f '+ s.o'` does as well: the user's
      # rules come first either way).
      # Both halves are added at every protocol: nothing a server sender adds
      # goes on the wire, and stock's own sending server applies the per-
      # directory `.cvsignore` files at 27 too (measured).
      @rules.add_cvs_exclude(@session.protocol, true) if @options.cvs_exclude
      send_rules unless @server
      # `--write-batch` records from here on, which is where rsync's own sender
      # starts: after the filter list, so the recording begins with the file
      # list a replay reads first.
      @batch = Batch::Writer.for(@options, @session, sender: true)
      @session.wire.batch_sink = @batch.try(&.io)
      # A push whose list lives on the far end is the one shape with no names
      # yet: the peer reads the file and forwards them, and nobody else can.
      @names = forwarded_names if @names.nil? && @options.remote_list?
      # Only now: below protocol 31 the names above arrive raw, and a draining
      # fiber parked in a framed read would have taken them for a frame header.
      @session.wire.start_reader
      # A client's peer messages are printed as they arrive, in stream order.
      print_peer_messages_as_they_arrive
      begin
        announce_list
        @log.try(&.write("building file list"))
        if @session.inc_recurse?
          run_chunked
        else
          run_single
        end
        @stats.count_wire(@session.wire)
        announce_delta_totals
        @log.try(&.write(@stats.log_closing))
      ensure
        @session.wire.message_sink = nil
        @log.try(&.close)
      end
      # The recording is complete. Its totals went in with the round that ends
      # the transfer (`#close_round`).
      unless @batch.nil?
        @session.wire.batch_sink = nil
        @batch.try(&.close(@session.wire, @stats))
      end
      @token_sink.try(&.close)
    end

    # The line a client sender prints at `-v` as it starts a recursive list:
    # stock's `sending incremental file list`, or `building file list ... done`
    # where the list is not chunked (measured at 29 and 32, push and pull).
    private def announce_list : Nil
      return if @server || !@options.recursive || @options.verbose < 1

      @info_output.try(&.puts(@session.inc_recurse? ? "sending incremental file list" : "building file list ... done"))
    end

    # A source argument that neither recursion nor `-d` walks is named as stock's
    # client says it, `skipping directory NAME`: `.` for a trailing slash, the
    # base name otherwise. A link is followed only under `-L`.
    private def announce_skipped_directories(sources : Array(String)) : Nil
      return if @server || @options.recursive || @options.lists_dirs?

      io = @info_output
      return unless io

      sources.each do |source|
        next unless File.info?(source, follow_symlinks: @options.link_following.enabled?).try(&.directory?)

        name = source.ends_with?('/') ? "." : File.basename(source)
        io.puts "skipping directory #{LogFile.escaped(name)}"
      end
    end

    # The names of a `--files-from` list that lives on the *far* end of a push,
    # read off the connection.
    #
    # This is `start_filesfrom_forwarding()` in the reverse direction, and the
    # ordering is the whole feature. A push's list is this side's to build, and
    # the list file is the receiving server's to read, so stock rsync sets the
    # client sender's `filesfrom_fd` to the connection itself (`main.c`: `if
    # (filesfrom_host) filesfrom_fd = f_in`) and the sender reads the names the
    # server forwards while it writes the file list. It does so *after* the
    # filter list has gone out — the server only starts forwarding once it has
    # read ours — and nothing else may be in flight on the read side, which is
    # why `Wire#raw_reads` is the window and why the draining fiber is not yet
    # running.
    private def forwarded_names : Array(FilesFrom::Name)
      wire = @session.wire
      # Below protocol 31 the server turns its own multiplexing off to write
      # the names, so this side reads them unframed for the same stretch.
      return wire.raw_reads { FilesFrom.read_connection(wire) } if @session.protocol < 31

      FilesFrom.read_connection(wire)
    end

    # The list that arrives in one piece before any data, which is every
    # transfer below protocol 30 and every one whose peer did not announce
    # `CF_INC_RECURSE`.
    private def run_single : Nil
      started = Time.instant
      nodes = local_nodes
      prepare(nodes)
      # The peer asks for files by position in the list it sorted, so this
      # side has to sort the same way or an index names the wrong file.
      nodes.sort! { |a, b| FileList.compare_entries(a.entry, b.entry, @session.protocol) }
      @nodes = nodes
      @stats.count_list(nodes.map(&.entry))
      # `--list-only` prints the list this side is sending and nothing else
      # happens to it: the peer was told `--list-only` on its own command line
      # and creates nothing, which is what stock rsync 3.5.0's push does
      # (measured: an empty destination, the listing on the client's stdout,
      # exit 0). A listing is printed in the sorted order, because that is the
      # list a push has in hand by then.
      if io = @listing_io
        # A name two arguments both describe arrives once in the list the peer
        # folds, so it earns one line rather than a duplicate. The chunked
        # listing already skips the copy a fold emptied; a one-piece list has
        # no fold marker yet, so the first copy wins here as it does there, and
        # a directory keeps its name against a non-directory beside it
        # (`listing_shadowed`).
        listed = Set(String).new
        shadowed = listing_shadowed(nodes.map(&.entry))
        nodes.each do |node|
          entry = node.entry
          next if shadowed.includes?(entry)
          next unless listed.add?(entry.name)

          Listing.write(io, entry, @options.preserve_links)
        end
      end
      built = Time.instant

      @session.wire.confirmable = nodes.size
      send_file_list(nodes)
      @chunks_written = 1
      record_list_times(started, built)
      # A sending server whose list names nothing stops right there, ported from
      # the branch `do_server_sender()` takes on an empty first list. Stock rsync
      # 3.5.0 writes the empty list and exits 0 without serving a single round:
      # it never reaches `send_files()`, and its client — which reads an empty
      # list and so never calls `do_recv()` — writes no marker and reads no
      # statistics either. Measured against stock at protocols 27, 30 and 31: a
      # stock client pulling with a `--files-from` list that is empty finishes
      # with exit 0 and an unchanged sink, where this side used to wait for a
      # round that the reference's client has no reason to send.
      return leave_empty_list if exits_on_empty_list?(nodes.size)

      serve_requests
    end

    # The list that arrives in chunks during the transfer: incremental
    # recursion.
    #
    # The first chunk is what the command-line arguments name. Every chunk
    # after it is one directory the walk has listed, and the walk only goes on
    # once the receiver's progress says it may, which is what interleaves the
    # two directions: a chunk goes out, the receiver asks about what it holds,
    # and the next directory is read while those answers are still moving.
    private def run_chunked : Nil
      started = Time.instant
      chunks = FlistWriter.new(@session.wire, flist_options, @session.protocol)
      @chunks = chunks
      @walk = chunked_walk

      walk = @walk
      first = walk.try(&.start)
      planned = nil
      unless first
        # A list already in hand breaks into chunks the same way the walk
        # produces them, so the same writer serves both.
        first, planned = plan_chunks(local_nodes)
        @plan = planned
        @plan_index = 0
      end

      prepare(first)
      write_chunk(chunks, first, chunk_parent(first))
      @chunks_written = 1
      record_list_times(started, Time.instant)

      # The receiving side reads one more message when the first chunk holds a
      # single entry, because a walk whose first directory was empty would
      # otherwise leave it with nothing to do and no way to learn the walk is
      # over. So a sender with nowhere else to go says so right now, and one
      # with somewhere to go sends a chunk without waiting to be asked.
      if unfinished?(walk, planned)
        top_up(force: true) if first.size == 1
      else
        finish_walk(chunks)
      end

      top_up
      # The same empty-list branch #run_single takes, for the same reason: a
      # sending server whose first chunk holds nothing has nothing to serve, and
      # stock rsync 3.5.0 exits here (`do_server_sender()`'s `flist->used == 0`)
      # with the end-of-walk marker already on the wire. Measured at 27, 30 and
      # 31 against stock, whose server writes the empty list, then
      # `NDX_FLIST_EOF`, then nothing.
      return leave_empty_list if exits_on_empty_list?(first.size) && chunks.count == 1

      serve_requests
    end

    # Whether a sending server stops after an empty list, which is rsync's own
    # question about the *first* list (`do_server_sender()`: `if (!flist ||
    # flist->used == 0)`): the reference's client reads that list, finds it
    # empty and skips the transfer phase altogether, so a server that waited for
    # the rounds of a transfer nobody runs would wait forever. Only a sending
    # *server* takes this branch: a client sender serves the rounds whatever its
    # list holds, because its peer is a receiving server that walks through
    # them.
    private def exits_on_empty_list?(entries : Int32) : Bool
      @server && entries.zero?
    end

    # Leaves the way that branch does: the list is on the wire, nothing else is
    # written and nothing is read, so the stream is flushed and the run ends.
    private def leave_empty_list : Nil
      @session.wire.flush
    end

    # The walk a chunked transfer resumes, or nil when the whole list is
    # already in hand.
    #
    # A `--files-from` list is the one shape that does not walk: rsync reads
    # every name before it writes anything, so the transfer carries them as a
    # single chunk. That is still a chunked list — the receiving side sees the
    # end of the walk immediately after it — and it keeps one code path for the
    # entries themselves.
    private def chunked_walk : LocalTree::Walk?
      return if @names

      # A named source this side does not have is not a directory to walk, but
      # `--delete-missing-args` still owes an entry for it, and that entry
      # belongs in the chunk of the directory it would have sat in — the same
      # place any other argument's entry goes. So the names are handed to the
      # walk to describe rather than appended to the first chunk.
      # `--ignore-missing-args` on its own has nothing to describe, and a name
      # nobody asked to delete is the walk's error, which is why it stays in
      # `sources` then.
      sources, missing = present_sources
      @missing = missing
      LocalTree::Walk.new(sources, @options.recursive, @rules,
        @options.link_following, @options.one_file_system > 0,
        relative: @options.relative, protocol: @session.protocol,
        skip_mounts: @options.one_file_system > 1,
        errors: @skipped, dirs: @options.lists_dirs?,
        prune_empty: @options.prune_empty,
        missing: @options.delete_missing_args ? missing : [] of String,
        vanished: @vanished_names, failures: @io_failures,
        diagnostics: @diagnostics)
    end

    # The typeless entries this side owes for the named sources it does not
    # have, one per name, in the order they were given, each with the
    # directories `--relative` implies for it.
    #
    # Only `--delete-missing-args` asks for one: the entry *is* the deletion
    # request, and the receiving side of a stock peer refuses a typeless entry
    # unless its own command line asked for the option too (`flist.c`:
    # `mode != 0 || missing_args != 2`, "invalid file mode 00", exit 2).
    # `--ignore-missing-args` on its own is the sender's business alone — the
    # name is dropped in silence and nothing about it travels. A name the walk
    # already described is left out: two arguments that share a parent describe
    # it once.
    private def missing_nodes(described : Array(LocalTree::Node)) : Array(LocalTree::Node)
      missing = @missing
      return [] of LocalTree::Node if missing.nil? || !@options.delete_missing_args

      known = described.map(&.entry.name).to_set
      LocalTree.missing_nodes(missing, @options.relative, @options.noimpdirs,
        @skipped, protocol: @session.protocol, vanished: @vanished_names).reject { |node| known.includes?(node.entry.name) }
    end

    # The directory the first chunk's contents came from, which is the "."
    # argument when the walk began at one: the receiving side asks about it with
    # the index below the chunk's first (`Wire` and `FlistWriter#node_at`), so
    # this side has to know which entry that is.
    private def chunk_parent(entries : Array(LocalTree::Node)) : LocalTree::Node?
      entries.find { |node| node.entry.name == "." }
    end

    # Writes the chunks the walk owes until the receiver is
    # `FlistWriter::MIN_FILECNT_LOOKAHEAD` entries behind, or the walk ends.
    # *force* writes one chunk whatever the lookahead says, which is what the
    # one-entry first chunk asks for.
    private def top_up(force : Bool = false) : Nil
      chunks = @chunks
      return unless chunks

      loop do
        break if chunks.eof?
        break unless force || chunks.ahead < FlistWriter::MIN_FILECNT_LOOKAHEAD

        force = false
        step = next_chunk
        unless step
          finish_walk(chunks)
          break
        end

        prepare(step.entries)
        write_chunk(chunks, step.entries, step.parent)
      end
    end

    # One chunk the transfer still owes: the next directory of the walk, or the
    # next one the plan holds, or nil when there is nothing left either way.
    private def next_chunk : LocalTree::Step?
      if planned = planned_chunk
        return LocalTree::Step.new(planned.first, planned.last)
      end

      @walk.try(&.next_chunk)
    end

    # The next chunk the plan holds, or nil when it has none left. Reading
    # through @plan_index keeps the entries already written in place, so
    # taking one is O(1) where `Array#shift?` copied the rest.
    private def planned_chunk : Planned?
      planned = @plan[@plan_index]?
      @plan_index += 1 if planned
      planned
    end

    # Whether the transfer has chunks it has not written yet.
    private def unfinished?(walk : LocalTree::Walk?, planned : Array(Planned)?) : Bool
      pending = planned ? planned.size > @plan_index : @plan_index < @plan.size
      return true if pending

      walk ? !walk.finished? : false
    end

    # The first chunk of a list already in hand, and the chunks after it.
    #
    # A chunked list is one directory per chunk, and the receiving side refuses
    # anything else (its own reader compares each entry's parent with the
    # directory the chunk belongs to), so a list that was resolved in one go has
    # to be split the way a walk would have produced it: the transfer root's own
    # entries first, then one chunk per directory, a directory before its
    # children and siblings in the order the entries sort in.
    private def plan_chunks(nodes : Array(LocalTree::Node)) : {Array(LocalTree::Node), Array(Planned)}
      root = nodes.select { |node| parent_name(node.entry.name).nil? }
      children = Hash(String, Array(LocalTree::Node)).new
      directories = [] of LocalTree::Node

      nodes.each do |node|
        name = parent_name(node.entry.name)
        next unless name

        (children[name] ||= [] of LocalTree::Node) << node
        directories << node if node.entry.directory?
      end

      planned = [] of Planned
      # The transfer root "." is never a planned chunk: its contents are the
      # first chunk's, and planning one for it sent an empty chunk and an
      # extra round stock rsync never writes.
      order(root.select { |node| node.entry.directory? && node.entry.name != "." },
        children).each do |directory|
        planned << {directory, children[directory.entry.name]? || [] of LocalTree::Node}
      end
      {root, planned}
    end

    # The directories of one level, and then everything below them, depth first:
    # the order the reference's directory list holds, which is what a chunk
    # marker's index means.
    private def order(directories : Array(LocalTree::Node),
                      children : Hash(String, Array(LocalTree::Node))) : Array(LocalTree::Node)
      sorted = directories.sort { |a, b| FileList.compare_entries(a.entry, b.entry, @session.protocol) }
      sorted.flat_map do |directory|
        nested = children[directory.entry.name]? || [] of LocalTree::Node
        [directory] + order(nested.select(&.entry.directory?), children)
      end
    end

    # The directory an entry sits in, or nil when it sits in the transfer root.
    # A name of "." is the root itself, which is a chunk's parent rather than a
    # member of one.
    private def parent_name(name : String) : String?
      return if name == "."

      parent = File.dirname(name)
      parent == "." ? nil : parent
    end

    # Writes one chunk and counts it: the entries it holds, the bytes it cost,
    # and the I/O errors the walk has hit so far, which ride in its closing
    # word. The `--list-only` lines the chunk makes printable go out with it
    # (#advance_listing), so a caller's stream fills a directory at a time
    # rather than at the end of the walk.
    private def write_chunk(chunks : FlistWriter, entries : Array(LocalTree::Node),
                            parent : LocalTree::Node?) : Nil
      @errors = @skipped.size.to_i64
      @vanished = @vanished_names.size.to_i64
      before = @session.wire.total_write
      @session.wire.confirmable = chunks.written + entries.size
      written = chunks.write(entries, parent, io_error_flag)
      @chunks_written = chunks.count
      @stats.count_list(entries.map(&.entry))
      @stats.file_list_size += @session.wire.total_write - before
      add_listed_chunk(written)
    end

    # Writes the word that says the walk has no more chunks, and prints the
    # listing lines that word settles: from here on, a directory with no chunk
    # of its own is known to be a directory the walk never entered.
    private def finish_walk(chunks : FlistWriter) : Nil
      chunks.eof!
      advance_listing(complete: true)
    end

    # ---- the `--list-only` listing of a chunked run ------------------------

    # Records a chunk for the listing and prints whatever it has made
    # printable.
    private def add_listed_chunk(chunk : FlistWriter::Chunk) : Nil
      return unless @listing_io

      listing_shadowed(chunk.nodes.map(&.entry)).each { |entry| @listing_shadowed << entry }

      # The first chunk belongs to no directory, so it is where the walk
      # starts: everything else is reached from it.
      if @listing_frames.empty? && @listing_next.zero?
        @listing_frames << {chunk, 0}
        @listing_next = 1
      end
      advance_listing(complete: false)
    end

    # Prints the `--list-only` lines of a chunked list, a directory at a time.
    #
    # A directory's contents print where that directory stands, which is the
    # order stock rsync prints and the order `Receiver#write_listed_tree`
    # produces: measured on a tree of two directories, a stock client lists
    # `other`, `other/x.txt`, `sub`, `sub/nested.txt`, …, so the order is the
    # tree's and *not* the order the chunks went out in (which would put both
    # directories before either directory's contents). Within one chunk the
    # entries print in the order the chunk's own sort gave them, because that is
    # how both ends number it.
    #
    # A chunk's directory entries sit last (the path comparison puts a file
    # before its sibling directory), so the lines before them are always
    # printable at once. The rest is held from the first directory whose chunk
    # has not arrived: it may be the very next chunk written, and a directory
    # the walk never enters — one `-d` describes or `--relative` implies — never
    # gets one at all, which is a question only the end of the walk answers
    # (*complete*). A chunk that belongs to no directory this side has stood on
    # prints after the walk in arrival order, so a walk that does not nest loses
    # no name; that is the receiving side's own rule.
    private def advance_listing(complete : Bool) : Nil
      io = @listing_io
      chunks = @chunks
      return if io.nil? || chunks.nil?

      loop do
        frame = @listing_frames.last?
        unless frame
          if complete
            loop do
              leftover = chunks.chunks[@listing_next]?
              break unless leftover

              print_listed_chunk(io, leftover)
              @listing_next += 1
            end
          end
          return
        end

        listed, cursor = frame
        nodes = listed.nodes
        if cursor >= nodes.size
          @listing_frames.pop
          next
        end

        entry = nodes[cursor].entry
        child = chunks.chunks[@listing_next]?
        if child && child.parent.try { |parent| parent.entry.name == entry.name }
          print_listed_entry(io, entry)
          @listing_next += 1
          @listing_frames[@listing_frames.size - 1] = {listed, cursor + 1}
          @listing_frames << {child, 0}
          next
        end

        return if !complete && entry.directory? && child.nil?

        print_listed_entry(io, entry)
        @listing_frames[@listing_frames.size - 1] = {listed, cursor + 1}
      end
    end

    # One chunk's entries, in the order its own sort gave them.
    private def print_listed_chunk(io : IO, chunk : FlistWriter::Chunk) : Nil
      chunk.nodes.each { |node| print_listed_entry(io, node.entry) }
    end

    # One line. A name a fold emptied keeps its place in the list the transfer
    # indexes into but is not a second name, so it is not a second line either.
    private def print_listed_entry(io : IO, entry : FileEntry) : Nil
      return if entry.folded? || @listing_shadowed.includes?(entry)

      Listing.write(io, entry, @options.preserve_links)
    end

    # The entries of one list that a directory of the same name keeps from
    # being printed: a non-directory beside a directory of its name is the copy
    # the receiving side empties (`FileList.settle_repeat`), and stock's own
    # listing prints the directory alone (measured: `rsync -a --list-only p
    # q/` with a file `p` and a directory `q/p` prints the directory).
    private def listing_shadowed(entries : Array(FileEntry)) : Set(FileEntry)
      directories = entries.select(&.directory?).map(&.name).to_set
      shadowed = Set(FileEntry).new
      return shadowed if directories.empty?

      entries.each do |entry|
        shadowed << entry if !entry.directory? && directories.includes?(entry.name)
      end
      shadowed
    end

    # The two file-list times a receiving peer reads back in the closing
    # statistics, from the one moment this side can measure: how long the walk
    # took to describe the first chunk and how long that chunk took to write.
    # rsync reports both in milliseconds and never reports a build time of
    # zero, which is why the floor is there: a list that was built in no time
    # at all is still a list that was built.
    private def record_list_times(started : Time::Instant, built : Time::Instant) : Nil
      @stats.file_list_build_ms = Math.max(built.duration_since(started).total_milliseconds.to_i64, 1_i64)
      @stats.file_list_xfer_ms = Time.instant.duration_since(built).total_milliseconds.to_i64
    end

    # Describes the entries of one list or one chunk: the mark `-H` leaves on
    # a name of a hard-link group (the identity itself is the walk's), the stat
    # `--fake-super` reads out of an attribute, the digests `--checksum` puts
    # in the list, the two attribute blocks `-X` and `-A` put there, and the
    # `--chmod` edit of each mode. Every chunk goes through here before it is
    # written, whether the list is walked a directory at a time or built whole.
    private def prepare(entries : Array(LocalTree::Node)) : Nil
      apply_chmod(entries)
      fill_identities(entries)
      fill_fake_super(entries)
      fill_digests(entries)
      fill_xattrs(entries)
      fill_acls(entries)
    end

    # What this side has to offer: an explicit name list is resolved against
    # the source directory, otherwise the sources are walked. A source that
    # cannot be examined is left out of the list with an error counted, which
    # is what the reference records in `flist_gen()` and reports to the peer
    # as the io-error word below.
    # Whether a name list keeps the paths it was written with. Only a list read
    # from `--files-from` is flattened by `--no-relative` (issue 216, stock's
    # sender lists the last components); a list the caller hands over in hand
    # keeps its paths whatever `relative` says.
    private def keeps_paths? : Bool
      @options.relative || !@options.files_from
    end

    private def local_nodes : Array(LocalTree::Node)
      names = @names
      follow = @options.link_following
      skipped = @skipped

      nodes =
        if names
          unless @sources.size == 1
            raise ArgumentError.new(
              "--files-from takes one source directory, got #{@sources.size}")
          end

          skipped_dirs = [] of String
          listed = LocalTree.from_list(@sources.first, names, @options.recursive, @rules,
            follow, @options.one_file_system > 0, errors: skipped,
            failures: @io_failures, vanished: @vanished_names,
            diagnostics: @diagnostics, relative: keeps_paths?,
            skip_mounts: @options.one_file_system > 1,
            missing: LocalTree::MissingNames.new(
              delete_missing: @options.delete_missing_args,
              ignore_missing: @options.missing_args_ignored?,
              inc_recurse: @session.inc_recurse?),
            nodirs: @options.nodirs && !@server, skipped_dirs: skipped_dirs)
          skipped_dirs.each do |name|
            @info_output.try(&.puts(LogFile.escaped("skipping directory #{name}")))
          end
          listed
        else
          sources, missing = present_sources
          @missing = missing
          announce_skipped_directories(sources)
          walked = LocalTree.scan(sources, @options.recursive, @rules, follow,
            @options.one_file_system > 0, relative: @options.relative,
            no_implied_dirs: @options.noimpdirs, errors: skipped,
            dirs: @options.lists_dirs?, prune_empty: @options.prune_empty,
            protocol: @session.protocol, failures: @io_failures,
            vanished: @vanished_names, diagnostics: @diagnostics,
            skip_mounts: @options.one_file_system > 1)
          walked.concat(missing_nodes(walked))
        end

      @errors += skipped.size
      @vanished += @vanished_names.size.to_i64
      nodes
    end

    # `--chmod` on the list this side builds, once per entry, before the list is
    # written. A missing name is a request for a deletion (mode 0), not a file,
    # and it is left as it is; a symbolic link keeps the mode it has.
    private def apply_chmod(nodes : Array(LocalTree::Node)) : Nil
      chmod = @options.chmod
      return if chmod.nil?

      nodes.each do |node|
        entry = node.entry
        next if entry.missing?

        entry.mode = chmod.tweak(entry.mode, entry.directory?, entry.symlink?)
      end
    end

    # The sources that are there and the ones that are not, in the order they
    # were given.
    #
    # `--ignore-missing-args` is what makes the difference: without it a source
    # that does not exist is the walk's error (rsync's exit 23), and with it the
    # name is dropped in silence — everything else about the run unchanged, so
    # the transfer succeeds where it used to fail. `--delete-missing-args`
    # implies it and takes the name further, as an entry of mode 0 that asks the
    # receiving side for a deletion.
    private def present_sources : {Array(String), Array(String)}
      sources = reachable_sources
      return {sources, [] of String} unless @options.missing_args_ignored?

      LocalTree.split_missing(sources)
    end

    # Without `--relative` a named source whose directory is not there is not a
    # missing argument: stock's sender changes into that directory first, and
    # the change fails. Stock then sends nothing of the name, sets
    # `IOERR_GENERAL` (so its receiving side deletes nothing) and exits 23, under
    # every missing-argument option alike (measured at 27 to 31, both list
    # shapes). The name is counted as an error and as a general failure here,
    # and left out of the walk.
    private def reachable_sources : Array(String)
      return @sources if @options.relative

      sources = [] of String
      @sources.each do |source|
        if dir = LocalTree.unenterable_source(source)
          report_message(%(rsync: [sender] change_dir "#{dir}" failed: No such file or directory (2)),
            IOTag::Error)
          @skipped << "#{source}: change_dir failed: No such file or directory"
          @io_failures << source
        else
          sources << source
        end
      end
      sources
    end

    # Hands the peer our rules so it can delete what they exclude, ported from
    # the preamble of openrsync `sender.c`: a run that does not delete keeps
    # the list to itself, since it is only needed where the entries are
    # filtered.
    private def send_rules : Nil
      # Stock's client refuses a `--filter=-C` given before `--protocol` when it
      # sends its list below 30, whether or not a delete asks for the list. Given
      # after the protocol, the same rule is accepted, and so is a pull at any
      # protocol (measured at 27, 28, 29 and 30; #198).
      if @rules.cvs_before_protocol? && @session.protocol < 30
        raise FilterError.new("filter rules are too modern for protocol #{@session.protocol}")
      end

      unless receiver_wants_list?
        # Nothing is written, but stock still refuses a rule an old peer could
        # not read, with or without `--delete-excluded` (which changes the
        # spelling of some): a per-directory rule is refused by a push even
        # without a delete (#198, measured at 27 and 28 with stock pushing
        # `: .rules`).
        if @session.protocol < 29
          @rules.write(Wire.new(IO::Memory.new), Side::Sender, @session.protocol,
            @options.del_excl)
        end
        return
      end

      @rules.write(@session.wire, Side::Sender, @session.protocol, @options.del_excl,
        copy_protection)
    end

    # The suffix a stock client protects its in-place copies with, or nil when
    # it adds no such rule. Stock appends `P *<suffix>` to the list it sends when
    # `--delete` runs without `--delete-excluded` and the copies go beside the
    # names, so a receiving peer does not delete the copy an earlier run kept.
    # Not added under `--backup-dir` (the copies live elsewhere) nor under
    # `--delete-excluded`, the same two cases the receiving side's own
    # protection leaves out. The rule goes on the wire here, not into this
    # side's own rules, which a sender does not act on.
    private def copy_protection : String?
      return if @options.del == DeleteMode::None || @options.del_excl
      return unless @options.backups? && @options.backup_dir.nil?

      suffix = @options.backup_suffix_effective
      suffix.empty? ? nil : suffix
    end

    # Whether the receiving peer asked for a filter list, which is rsync's
    # `receiver_wants_list`: a delete transfer asks, `--delete-excluded` alone
    # reads as one too, and below protocol 29 an excluded delete does not ask
    # because the sender has already dropped what the rules hide.
    private def receiver_wants_list? : Bool
      # `--prune-empty-dirs` is judged on the receiving side *after* the rules,
      # so a receiver that was told `-m` expects the client's filter list even
      # with no delete in sight: rsync's own `receiver_wants_list` is
      # `prune_empty_dirs || delete_mode …`, and a peer that is not sent one
      # reads the file list as a rule list (measured: a stock 3.5.0 receiver
      # answers "-m" with "buffer overflow: recv_rules" when the list does not
      # arrive first).
      return true if @options.prune_empty
      return false if @options.del == DeleteMode::None && !@options.del_excl
      return false if @options.del_excl && @session.protocol < 29

      true
    end

    # `-H` carries each file's device and inode, a regular file's or a link's or
    # a special's, so the peer can group the names that share one. Every such
    # file needs a real pair: the reference groups by inode, and zero is a key
    # it refuses. The link count is what says the name is one of a group at
    # all, which the encoder reads when the protocol has room for the flag; a
    # name of a group of one is
    # left exactly as the walk described it.
    #
    # The walk read the pair and the count with the one stat that described
    # the entry (a followed link is known by its target's identity, which is
    # what that stat saw), so this only says what the count means: a file that
    # is not a directory of a group of more than one is hard-linked, and a
    # directory never is. Stock links a symlink or a special the same way from
    # protocol 28 (measured; 27 carries identities for regular files only).
    private def fill_identities(nodes : Array(LocalTree::Node)) : Nil
      return unless @options.hard_links

      nodes.each do |node|
        next if node.entry.directory?

        node.entry.hard_linked = node.entry.nlink > 1
      end
    end

    # `--checksum` puts each regular file's whole-file digest into the list so
    # the peer can skip a copy it already has. The list's form is seedless,
    # unlike the digest that follows a transferred file; directories, links
    # and special files keep the zero digest they always carry at this
    # protocol.
    private def fill_digests(nodes : Array(LocalTree::Node)) : Nil
      return unless @options.checksum

      nodes.each do |node|
        next unless node.entry.regular?

        begin
          digest = Checksum.file_stream(nil, checksum_algorithm)
          Chunks.each(node.path, noatime: @options.open_noatime) { |piece| digest.update(piece) }
          node.entry.digest = digest.final
        rescue File::Error | IO::Error
          # A source this side cannot read still travels in the list with the
          # zero digest it already carries, as stock rsync's checksum pass
          # leaves it: the transfer path counts the failure if the peer asks
          # for the file (issue 151). Aborting here ended the whole transfer
          # before any other entry could be sent.
        end
      end
    end

    # `--fake-super` makes the walk describe what a sink kept in attributes
    # rather than what the name on this machine really is: the owner, the mode
    # and a device's number come out of the entry's `rsync.%stat`, so a backup
    # taken by an unprivileged receiver can be read back and restored by a
    # receiver that is not one either.
    #
    # Two things follow from the same attribute. A described symlink is stored
    # as a regular file whose *content* is the link's target, so the target is
    # read out of the file. And the read is skipped for a name that is already a
    # device or a special, which is what stock rsync 3.5.0 does: a real node's
    # own stat is the truth there, and only a placeholder — a regular file
    # standing in for something else — has anything to recover.
    private def fill_fake_super(nodes : Array(LocalTree::Node)) : Nil
      return unless @options.fake_super

      nodes.each do |node|
        entry = node.entry
        next if entry.char_device? || entry.block_device?
        next if entry.fifo? || entry.socket?

        # The kind the name really has, before the attribute describes another
        # one. A symlink stored by a fake-super sink is a regular file, and its
        # content is what the link pointed at.
        regular = entry.regular?
        stat = Xattrs.read_stat(node.path)
        next unless stat

        entry.mode = stat.mode
        entry.uid = stat.uid
        entry.gid = stat.gid
        entry.rdev = stat.rdev if entry.char_device? || entry.block_device?

        target = Xattrs.placeholder_link(node.path) if entry.symlink? && regular
        entry.link = target if target
      end
    end

    # `-X` puts each entry's extended attributes into the list, which the peer
    # applies before it renames a received file into place. They are read with
    # `llistxattr`/`lgetxattr`, so a name carries its own attributes and a
    # followed link does not describe its target's, and they are sorted by
    # name because the wire carries them that way and two sets that differ
    # only in order are the same set.
    #
    # Names this port does not carry are dropped rather than sent and refused by
    # the peer: rsync's own `user.rsync.%` names are `--fake-super`'s encoding
    # (only a doubled `-X` carries them as data), and a `system.*` name is the
    # file system's own, which the built-in default keeps out of the list.
    #
    # The caller's filter rules decide what else is listed: `-x system.*` keeps
    # the system namespace out, `-x! user.*` keeps everything but `user.` out,
    # and `-xr *` lists everything because it is a rule about the *receiving*
    # side. A rule hides a name here, before the entry's block is built and
    # before the set cache numbers it, so both ends count the same sets.
    private def fill_xattrs(nodes : Array(LocalTree::Node)) : Nil
      return unless @options.carries_attributes?

      nodes.each do |node|
        node.entry.xattrs = Xattrs.collect(node.path, @options.copy_all_xattrs, @rules)
      end
    end

    # `-A` puts each entry's access ACL into the list, and a directory's default
    # ACL right after it. Both are read with `lgetxattr`, so a name carries its
    # own ACL and a followed link does not describe its target's, and the access
    # ACL is then stripped down to what the mode cannot say (`Acls.strip`): that
    # is what makes an entry with no ACL of its own `00 00` on the wire, and why
    # the encoder reduces nothing further. A default ACL travels whole, because a
    # directory's mode says nothing about what the names below it inherit.
    #
    # A file system without ACLs, a name without one and a name this side may
    # not look at are all the same absence here, never a failure: a transfer that
    # cannot see an ACL still has to carry the file, and the mode describes it.
    # A symlink carries neither, because a link has no permissions of its own.
    #
    # An entry with no file type at all is the fourth case, and the one with no
    # name to look at: `--delete-missing-args` travels a named source this side
    # does not have, so asking the kernel for its ACL would be asking about a
    # path that is not there (measured: `Acls.fetch_path` raised `ENOENT`).
    # Stock rsync 3.5.0 sends the empty access ACL for such an entry — the same
    # `00 00` block a file with no ACL gets — which is what the nil left here
    # becomes on the wire.
    private def fill_acls(nodes : Array(LocalTree::Node)) : Nil
      return unless @options.acls

      nodes.each do |node|
        next if node.entry.mode_less?
        next if node.entry.symlink?

        node.entry.access_acl = stripped_acl(node)
        node.entry.default_acl = default_acl(node) if node.entry.directory?
      end
    end

    # One name's access ACL, stripped against the mode the entry carries: the
    # mode is what fills the stripped entries back in on the receiving side, so
    # the two ends have to work from the same bits.
    private def stripped_acl(node : LocalTree::Node) : Acl
      acl = listed_acl(node)
      return Acl.empty if acl.nil?

      Acls.strip(acl, node.entry.mode)
    end

    # One name's ACL as this side sees it. Without `--fake-super` that is the
    # kernel's own attribute, which the file list's mode was read beside. Under
    # it the sink is a backup whose ACLs are in `user.rsync.%aacl`/`%dacl`
    # instead (see `Acls::ACCESS_STORE`), and the kernel's name is not read at
    # all: a placeholder file has no ACL of its own, so reading one would
    # describe "no ACL" for every name in the backup and take the sink's ACLs
    # away on the next push. A malformed stored value stops the run, exactly as
    # a malformed `rsync.%stat` does.
    #
    # The mode the stored blob is completed from is the entry's own, which
    # `fill_fake_super` has already replaced with the stored one: the two sides
    # strip and re-complete against the same bits, which is what makes a
    # fake-super sink reproduce itself byte for byte.
    private def listed_acl(node : LocalTree::Node, default : Bool = false) : Acl?
      if @options.fake_super
        Acls.read_stored(node.path, default: default)
      else
        Acls.fetch_path(node.path, default: default)
      end
    end

    # One directory's default ACL, or the empty ACL that tells the receiving
    # side to remove whatever the sink holds: a directory the sender has no
    # default ACL for must not keep one, or every name created below it would
    # inherit entries nobody described.
    private def default_acl(node : LocalTree::Node) : Acl
      listed_acl(node, default: true) || Acl.empty
    end

    # The `IOERR_*` bitmask this side's walk has earned so far: the general
    # bit for every directory it could not read or entry it could not examine
    # (not for a source argument that is missing), and the vanished bit for a
    # `--delete-missing-args` name below a parent that is not there. Stock
    # rsync sends the same word (measured: a vanished-only walk writes 2), and
    # its receiving side settles 24 on that bit alone and 23 when the general
    # bit is set beside it.
    private def io_error_flag : Int32
      flag = 0
      flag |= FileList::IOERR_GENERAL unless @io_failures.empty?
      # Both walk shapes collect the names as they go (the chunked walk
      # refreshes #vanished from them per chunk), so the names are the count
      # that is never stale.
      flag |= FileList::IOERR_VANISHED unless @vanished_names.empty?
      flag
    end

    # Sends the list, the word that closes it and the id lists, then the error
    # report. The list is missing every entry the walk could not read, and the
    # report is where the peer is told so: the reference sets it from
    # `total_errors` right here, before the first request is served. It is a
    # bitmask rather than the count, because stock rsync reads the word as a
    # bitmask of its own `IOERR_*` bits, where 2 means "files vanished" and
    # settles its exit code. Below protocol 30 the word follows the id lists;
    # from 30 it rides in the closing marker when the peer announced the `f`
    # capability. Errors met while answering come too late to travel and stay
    # in `#errors` for the caller.
    private def send_file_list(nodes : Array(LocalTree::Node)) : Nil
      list = FileList.new(wire_order(nodes).map(&.entry))
      list.resolve_idents(flist_options)

      before = @session.wire.total_write
      error_flag = io_error_flag
      list.write(@session.wire, flist_options, error_flag)
      # Below protocol 30 the count is a word of its own after the id lists.
      @session.wire.write_int(error_flag) if @session.protocol < 30
      @stats.file_list_size = @session.wire.total_write - before
    end

    # The order the one-piece list goes out in. The peer sorts what it receives
    # before it uses an index (`sort_by_name!`), and the indexes this side sends
    # name positions in its own sorted list, so the wire order is free. Below
    # protocol 29 stock sends the transfer root first, and a name that sorts
    # below "." (`*s`) sent ahead of it lost its deletions under `--delete` for
    # a stock receiver (measured at 27 and 28). The rest keep their sorted order.
    # Hard-link leaders are numbered only from protocol 30, where this does not
    # change the order.
    private def wire_order(nodes : Array(LocalTree::Node)) : Array(LocalTree::Node)
      return nodes if @session.protocol >= 29

      root = nodes.index { |node| node.entry.name == "." }
      return nodes unless root

      [nodes[root]] + nodes[0...root] + nodes[(root + 1)..]
    end

    # What shapes the list: the negotiated protocol plus the `f` capability
    # for the closing marker and the varint flag word when it was negotiated.
    private def flist_options : FileList::Options
      @options.flist_options(@session.protocol, @session.safe_flist?,
        @session.varint_flist_flags?, @session.checksum_length)
    end

    # `-vv` on a sending server: the delta totals stock's sender prints once its
    # last file phase is done (`total:` after `send files finished`, measured at
    # 27 to 31, push and pull), counted over the whole run.
    private def report_delta_totals : Nil
      return unless @server && @options.verbose > 1
      return unless @session.wire.multiplex_writes?

      @session.wire.write_bytes("#{delta_totals_line}\n".to_slice, IOTag::Info)
      @session.wire.flush
    end

    # `-vv` on a client sender: the same totals, on its own output, as stock's
    # client prints them once the run is over.
    private def announce_delta_totals : Nil
      return if @server || @options.verbose < 2

      @info_output.try(&.puts(delta_totals_line))
    end

    private def delta_totals_line : String
      "total: matches=#{@stats.matches}  hash_hits=#{@stats.hash_hits}  " \
      "false_alarms=#{@stats.false_alarms} data=#{@stats.unmatched}"
    end

    # Answers one end-of-phase marker, and reports the totals when this is the
    # round the receiving peer reads them after. A client sender has no peer to
    # tell, but its batch recording takes them at the same place.
    private def close_round(marker : Int32, stats_at : Int32) : Nil
      answer_marker
      return unless marker == stats_at

      write_stats if @server
      @batch.try(&.write_totals(@session.wire, @stats))
    end

    # A lone `NDX_DONE`: the answer to a marker that retired a chunk, which the
    # phase counter does not see.
    private def answer_marker : Nil
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
    end

    # The line one name earns on a client sender, as stock's client prints it:
    # the change flags the peer sent for the name, read against this side's own
    # view of the entry. A hard-link follower is one the peer names with local
    # change and a group of its own, and its leader's name rides as the basis
    # name. Below protocol 29 no flags travel, so every attribute is `?`.
    private def report_item(node : LocalTree::Node, flags : UInt16) : Nil
      return unless @itemize_io || @log
      entry = node.entry
      # A symlink's time is reported as `T` (not set) at protocol 29, where
      # stock's sender does not set a link's time, and as `t` from 30 on,
      # with `-t` (measured against stock 3.5.0, push and pull).
      preserving = @options.preserve_times && (!entry.symlink? || @session.protocol >= 30)
      if @session.protocol < 29
        itemized = Itemized.new(transfer: true, sent: true, unknown: true,
          preserving_times: preserving)
        line = LogFile::Line.new(name: entry.name, mode: entry.mode, length: entry.size,
          mtime: entry.mtime, link: nil, hard: false, itemized: itemized, operation: "send")
      else
        hard = (flags & ITEM_TRANSFER).zero? && (flags & 0x4000_u16) != 0 &&
               entry.hard_linked? && !entry.directory?
        itemized = Itemized.from_wire(flags, hard_link: hard, sent: true,
          preserving_times: preserving)
        link = hard ? @basis_name : (entry.symlink? ? entry.link : nil)
        line = LogFile::Line.new(name: entry.name, mode: entry.mode, length: entry.size,
          mtime: entry.mtime, link: link, hard: hard, itemized: itemized, operation: "send")
      end

      write_item(line)
    end

    # Writes one item's line to `--out-format`'s sink and to the log file, each
    # in its own format, and only where that format names the line.
    private def write_item(line : LogFile::Line) : Nil
      if LogFile.named_in?(line, item_format)
        @itemize_io.try(&.puts(LogFile.escaped(item_format.render(line))))
      end
      if (log = @log) && LogFile.named_in?(line, log.format)
        log.item(line)
      end
    end

    # The format the item lines are written in: `--out-format`, or the default.
    private def item_format : LogFile::Format
      @item_format ||= LogFile::Format.parse(
        @options.out_format || LogFile::DEFAULT_FORMAT, "--out-format")
    end

    # A client prints the peer's messages as they arrive, in stream order. With no
    # output and no log file to take them they stay in `Wire#peer_messages`.
    private def print_peer_messages_as_they_arrive : Nil
      return if @server || !(@info_output || @itemize_io || @log)

      @session.wire.message_sink = ->(frame : Mplex::Frame) { report_peer_message(frame) }
    end

    # A message the peer sends while this side sends. An info line is the peer's
    # own text (such as `created directory`), printed as it arrives. A deletion
    # names a removal the peer made, with a NUL where a directory's name ends, and
    # is written in this side's format, as stock's client writes it.
    private def report_peer_message(frame : Mplex::Frame) : Nil
      text = String.new(frame.payload)
      if frame.tag.deleted?
        directory = text.ends_with?('\0')
        name = directory ? text[0...-1] : text
        mode = directory ? FileEntry::FORMAT_DIR : FileEntry::FORMAT_FILE
        line = LogFile::Line.new(name: name, mode: mode, length: 0_i64, mtime: 0_i64,
          link: nil, hard: false, itemized: Itemized.new, operation: "del.", deletion: true)
        @itemize_io.try(&.puts(LogFile.escaped(item_format.render_deletion(line))))
        @log.try(&.deletion(line))
        return
      end

      # An info line is the peer's own text, which the caller's own output takes
      # (`-q` leaves nothing to take it, as stock's quiet client prints nothing).
      # A listing's lines are the listing this side prints (`listing_io`).
      return if @listing_io

      text.each_line(chomp: true) do |line|
        (@info_output || @itemize_io).try(&.puts(LogFile.escaped(line)))
        @log.try(&.write(line))
      end
    end

    # Serves one request from the peer: the index it named, whatever change
    # flags follow it, the values those flags ask for, and the answer all of it
    # earns.
    private def serve_request(index : Int32) : Nil
      # Below 29 a request says nothing but the index: every one of them is a
      # file to send, and no flags travel either way.
      flags = ITEM_TRANSFER
      @basis_type = nil
      @basis_name = nil
      if @session.protocol >= 29
        flags = read_request_attrs
        # A protocol-29 peer keeps the pipe alive by naming the index just past
        # the list with nothing but the new-file bit set. It is not a request
        # and has no answer.
        nodes = @nodes
        return if nodes && index == nodes.size && flags == ITEM_IS_NEW
      end

      # An index names an entry the peer was offered, and Crystal would read a
      # negative one from the end of an array: a peer could ask for `-2` and be
      # answered with a file it never named.
      node = request_node(index)
      unless node
        raise ProtocolError.new("peer requested unknown file index #{index}")
      end

      # A name the peer marks as new is one its run creates (stock's ITEM_IS_NEW,
      # which a protocol-29 peer sends with every request). Below 29 nothing says
      # so, and the created line is left out of the report.
      @stats.count_created(node.entry) if @session.protocol >= 29 && (flags & ITEM_IS_NEW) != 0
      report_item(node, flags)

      # A chunked transfer's one index space says how far the receiving side has
      # come, which is what the lookahead is measured against.
      @chunks.try(&.note_served(index))
      # An item whose attribute set differs from the sink's carries one more
      # message after its flags: the values the receiver could only name by
      # digest, as positions into the set this side sent. It is read here, and
      # answered below in the same message as this side's own flags.
      positions = EMPTY_POSITIONS
      if xattr_request?(flags)
        positions = Xattrs.read_request(@session.wire, node.entry.xattrs)
      end

      if (flags & ITEM_TRANSFER).zero?
        # Every item the peer names is answered, even the ones it is not
        # sending data for: its report reads what happened to a directory or a
        # link from this side's answer (`write_ndx_and_attrs`), and a value it
        # asked for arrives there too.
        write_answer_attrs(index, flags, node, positions) if @session.protocol >= 29
        return
      end

      # The peer asked for a file it will not take a byte of: it was told `-n`,
      # so its request names the entry and stops, with no block prologue behind
      # the name (rsync's generator writes the sum head only when `do_xfers` is
      # on, and its sender reads it in `receive_sums()` for the same reason).
      # The answer is therefore the attributes-only message a report-only item
      # earns, and the file itself is never opened.
      return answer_without_data(index, node, flags) if takes_no_data?

      answer(index, node, flags, positions)
    end

    # Whether the peer's request carries no data, which is what `-n` on its own
    # command line settles: a full dry run is the one dry form the peer is told
    # about, so it is the one where its sender is asked for nothing. rsync
    # reaches the same branch through `do_xfers`, off in every dry run it is
    # given; a *transfer-only* dry run here leaves the peer believing it may
    # transfer, so its requests still carry prologues and still want answers.
    private def takes_no_data? : Bool
      @options.dry_run.full?
    end

    # The answer to a request whose peer takes no data: the entry is named back
    # with the flags it was asked about and nothing follows — no sum head, no
    # token stream, no digest, because the peer reads none of them
    # (`write_ndx_and_attrs` is the whole of rsync's `!do_xfers` answer). The
    # file is still counted, so a report says what a real run would have moved,
    # and a source that has gone since the walk is not an error here: a run that
    # reads no file cannot fail to read one.
    private def answer_without_data(index : Int32, node : LocalTree::Node,
                                    flags : UInt16) : Nil
      require_regular!(node)
      @stats.files_transferred += 1
      @stats.add_transferred(node.entry.size)
      if @session.protocol >= 29
        write_answer_attrs(index, flags, node, EMPTY_POSITIONS)
      else
        @session.wire.write_ndx(index, @session.protocol)
      end
    end

    # The entry a request's index names, or nil when nothing sits there.
    #
    # A list a peer sorted has no gaps, so the index is the position. A chunked
    # list's indexes are the one growing space every chunk of the transfer
    # shares, with a gap between chunks, and the index one below a chunk's first
    # names the directory the chunk's contents came from: `FlistWriter` knows
    # both, which is why this asks it rather than an array.
    private def request_node(index : Int32) : LocalTree::Node?
      if chunks = @chunks
        return chunks.node_at(index)
      end

      nodes = @nodes
      return unless nodes
      return if index < 0 || index >= nodes.size

      nodes[index]
    end

    # Serves the transfer: one answer per request, one round per end-of-phase
    # marker, and — for a chunked run — one round per chunk the receiving side
    # finishes with.
    #
    # The chunk rounds are why the marker count is not a number up front. A
    # chunked transfer's first phase *is* those rounds: every `NDX_DONE` this
    # side reads retires the oldest chunk it still holds, and the sender only
    # moves its phase counter on when that was the *last* chunk (`send_files()`
    # frees `first_flist` and continues while another remains). So the first
    # phase of a chunked transfer costs one round per chunk, and the round that
    # retires the last one doubles as the phase's own.
    private def serve_requests : Nil
      markers = 0
      needed = markers_needed
      # Where the closing totals go when this side is a server: rsync's
      # `handle_stats()` writes them after the round that ends the transfer and
      # before the answer read_final_goodbye() sends, which from protocol 31 is
      # one more marker than the rounds below it. Everywhere else the totals
      # follow the last marker answered. A chunk round is not one of these: it
      # never moves the phase on, so the phases are counted on their own.
      stats_at = @session.protocol >= 31 ? needed - 1 : needed
      loop do
        chunks = @chunks
        top_up if chunks
        index = read_request_index
        if index == Wire::NDX_DONE
          if chunks && chunks.pending? && chunks.retire_oldest && chunks.pending?
            answer_marker
            next
          end

          markers += 1
          report_delta_totals if markers == MARKERS
          close_round(markers, stats_at)
          remove_confirmed_sources
          break if markers >= needed
          next
        end

        top_up if chunks
        serve_request(index)
        remove_confirmed_sources
      end

      # The receiver's goodbye: the marker that follows the last round is read
      # and left unanswered, and from protocol 31 it is a second one (the round
      # added above was the first of the pair).
      tail = read_request_index
      unless tail == Wire::NDX_DONE
        raise ProtocolError.new("expected the end of the transfer, got #{tail}")
      end
      read_block_stats
      # The last files' reports had to be read before the peer could write its
      # goodbye, so this is the one place every one of them is certainly in
      # hand.
      remove_confirmed_sources
    end

    # `--remove-source-files`: every source file the peer has reported as
    # landed is unlinked here, ported from rsync's `successful_send()`.
    #
    # Only the reports that have arrived are acted on, and the peer sends one
    # per file as it writes them, so this is called wherever the sender next
    # reads from the wire: after each answer it serves, after each round's
    # marker, and once the goodbye has gone by. A peer that already holds a file
    # reports it before it asks for anything, so a long run of reports can come
    # in ahead of the first request; the wire does not refuse them while they
    # are at most the entries this side has put on the wire (`Wire#confirmable`),
    # which is what an honest peer can owe. A file the peer is still working on
    # is not removed until its own report arrives.
    #
    # Three things stop a removal, and each is measured off the reference:
    #
    # * the source no longer matches the entry the list described (its size or
    #   its stamp moved), because removing a file that changed under the
    #   transfer would destroy data nobody received;
    # * a *local* peer reported the device and inode of the file it landed and
    #   they are this path's own, which means the sink and the source are one
    #   file — a transfer from a directory into a subdirectory of itself — and
    #   removing it would take what was just written;
    # * the unlink itself failed.
    #
    # All three count an error, which is what makes the run end at rsync's 23
    # rather than claiming a clean transfer of files it is keeping.
    private def remove_confirmed_sources : Nil
      return unless @options.removes_sources?

      wire = @session.wire
      return if wire.confirmed.empty?

      pending = wire.confirmed.dup
      wire.confirmed.clear
      pending.each { |confirmation| remove_source(confirmation) }
    end

    # One confirmed file. A report that names an index this side never put on
    # the wire is the peer's mistake rather than this side's, and refusing it
    # keeps a hostile peer from naming a path of its choosing: only an entry of
    # the list this side built can be removed.
    private def remove_source(confirmation : Wire::Confirmation) : Nil
      node = request_node(confirmation.index)
      unless node
        raise ProtocolError.new(
          "peer confirmed file index #{confirmation.index}, which was never sent")
      end
      # A stock peer reports each file once, so a second report for one is the
      # peer's mistake, and acting on it again could remove a file twice.
      unless @confirmed_indexes.add?(confirmation.index)
        raise ProtocolError.new(
          "peer confirmed file index #{confirmation.index} twice")
      end
      # A directory is never removed: the transfer keeps the source tree's
      # shape, and a conforming peer reports only the entries that have a
      # content to land.
      return if node.entry.directory?
      return if dry_run?

      path = node.path
      # A followed link (`-L`) is described by its target, so that is what the
      # entry's stamp and length are compared against — the reference makes the
      # same choice (`copy_links ? do_stat : do_lstat`).
      # `FileStat` and not `File.info?`: its stamp is a `Time`, which cannot
      # hold a year outside 1 to 9999.
      stat = FileStat.of?(path, follow: @options.copy_links)
      # Already gone is not an error: the reference reports it as information
      # ("sender file already removed") and carries on.
      return unless stat

      if (device = confirmation.device) && (inode = confirmation.inode)
        actual = FileIdentity.of(path, follow: @options.copy_links)
        if actual == {device, inode}
          warn_removal("sink and source are the same file", path)
          return
        end
      end

      unless stat.size == node.entry.size && stat.mtime_sec == node.entry.mtime
        warn_removal("the source changed during the transfer", path)
        return
      end

      begin
        File.delete(path)
      rescue error : File::Error
        warn_removal("could not be removed: #{error.message}", path)
      end
    end

    # A removal this side refused, counted as a transfer error the way rsync's
    # `FERROR_XFER` is: the run is not clean, and its status says so.
    private def warn_removal(reason : String, path : String) : Nil
      @answer_errors += 1
      @removal_diagnostics << "sender skipped removing #{path}: #{reason}"
    end

    # Whether a dry run wrote nothing, so there is nothing to remove.
    private def dry_run? : Bool
      !@options.dry_run.disabled?
    end

    # The closing totals a server sender reports, ported from
    # `handle_stats()`: what it read, what it wrote and the size of the whole
    # transfer, then the two file-list times protocol 29 added. A client
    # receiver reads them in the reverse order because the meaning of read and
    # write swaps between the two ends (`Receiver#read_peer_stats`); nothing
    # acts on the numbers, but a peer waiting for them would otherwise read
    # the goodbye as the first of them.
    private def write_stats : Nil
      wire = @session.wire
      wire.write_varlong30(wire.total_read, 3, @session.protocol)
      wire.write_varlong30(wire.total_write, 3, @session.protocol)
      wire.write_varlong30(@stats.total_size, 3, @session.protocol)
      return if @session.protocol < 29

      # How long the list took to build and how long it took to cross, in
      # milliseconds, which is what `--stats` prints on the other side as the
      # file-list generation and transfer times.
      wire.write_varlong30(@stats.file_list_build_ms, 3, @session.protocol)
      wire.write_varlong30(@stats.file_list_xfer_ms, 3, @session.protocol)
    end

    # Tells the statistics what this run is: the protocol the peers settled on,
    # that this side sent the list, and the note the summary ends with.
    private def settle_stats : Nil
      @stats.protocol = @session.protocol
      @stats.sending = true
      @stats.summary_note = if @options.dry_run.full?
                              " (DRY RUN)"
                            elsif @options.only_write_batch
                              " (BATCH ONLY)"
                            else
                              ""
                            end
    end

    # How many end-of-phase markers close the transfer: the two a protocol-27
    # peer sends, the one the delay-updates round of 29 adds, and the one the
    # deletion round of 31 adds. Each of those gets an answer, which is why the
    # count is what the answer loop runs for; the goodbye that follows the last
    # one does not.
    private def markers_needed : Int32
      return MARKERS unless @session.protocol >= 29

      @session.delete_phase? ? MARKERS + 2 : MARKERS + 1
    end

    # One index from the peer, reading past a deletion report, which names
    # itself instead of an index (`NDX_DEL_STATS`) and carries the counts the
    # generator removed before the marker that closes its round. A server echoes
    # it at once, as stock's does: a stock client takes the count it prints from
    # the echo, and shows 0 without it (measured at 31 and 32).
    private def read_request_index : Int32
      loop do
        index = @session.wire.read_ndx(@session.protocol)
        return index unless index == Wire::NDX_DEL_STATS

        @stats.read_delete_stats(@session.wire)
        @stats.write_delete_stats(@session.wire, @session.protocol) if @server
      end
    end

    # The block count a protocol-33 receiver reports, taken from the message
    # channel: nothing in the transfer reads it as data, so it is picked up
    # from what the wire set aside (`MSG_BLOCK_STATS`). A count that never
    # arrives leaves the field at zero.
    private def read_block_stats : Nil
      return unless @session.block_stats?

      @session.wire.peer_messages.reverse_each do |frame|
        next unless frame.tag.block_stats?
        next unless frame.payload.size == 8

        @stats.touched_blocks_4k = IO::ByteFormat::LittleEndian.decode(Int64, frame.payload)
        return
      end
    end

    # The change flags that follow an index at protocol 29, plus whatever they
    # promise: a byte naming the basis a delta came from and a short string
    # naming it. Neither changes what this side matches, since the block
    # checksums arrived with the request, but the answer has to repeat them:
    # the receiver reads the matched blocks out of the basis the answer names.
    private def read_request_attrs : UInt16
      flags = @session.wire.read_short
      @basis_type = (flags & ITEM_BASIS_TYPE_FOLLOWS).zero? ? nil : @session.wire.read_byte
      @basis_name = (flags & ITEM_XNAME_FOLLOWS).zero? ? nil : String.new(@session.wire.read_vstring)
      flags
    rescue IO::EOFError
      raise ProtocolError.new("peer stopped asking in the middle of a request")
    end

    # The change flags an answer carries at protocol 29, and the values the
    # request message asked for. The basis byte and name the request carried
    # are repeated, because the receiver reads a matched block out of the file
    # the answer names (a backup, a basis directory), not out of the one it
    # would otherwise guess. The attribute bit is kept, because the peer reads
    # the answer to its own request message next, and the answer is written
    # whenever that bit is set — a lone terminator when it asked for nothing,
    # which is what an item whose values all fit in the list gets.
    private def write_answer_attrs(index : Int32, flags : UInt16,
                                   node : LocalTree::Node,
                                   positions : Array(Int32)) : Nil
      @session.wire.coalesced_writes do
        @session.wire.write_ndx(index, @session.protocol)
        @session.wire.write_short(flags)
        @basis_type.try { |type| @session.wire.write_byte(type) }
        @basis_name.try { |name| @session.wire.write_vstring(name) }
        write_xattr_answer(node, positions) if xattr_request?(flags)
      end
    end

    # Whether the peer's flags ask for the attribute message. It is not a
    # protocol rule but a consequence of `-X` on both command lines: this side
    # advertises the "no xattr optimisation" letter (`x` in `-e`), which is what
    # makes a stock peer use the message instead of folding the values into its
    # own requests.
    #
    # A full dry run is the one case where the peer was told `-n`, so it asks
    # nothing and nothing is answered. That is the same "not a dry run" the
    # receiving side applies before it sets the flag, taken here from the side
    # each role can see: the receiver knows whether this run writes, and the
    # sender knows whether the peer was told not to.
    private def xattr_request?(flags : UInt16) : Bool
      return false unless @options.xattrs
      return false unless @session.protocol >= 29
      return false if @options.dry_run.full?

      (flags & ITEM_REPORT_XATTR) != 0
    end

    # The answer to one entry's request message: every value the peer named,
    # each as its position, its length and its bytes, ended by a zero.
    #
    # The value is re-read from the source, because the list itself carries
    # only a digest for a long one and nothing else here holds the bytes; that
    # also keeps the answer honest about a value that changed since the walk.
    # A name that has gone or will not be handed over is answered with a length
    # of zero, which is what rsync's `send_xattr_request()` writes when its own
    # re-read fails. rsync also reports it on the sending side's error stream,
    # which this port's `Sender` has no sink for yet.
    private def write_xattr_answer(node : LocalTree::Node,
                                   positions : Array(Int32)) : Nil
      answers = [] of Tuple(Int32, Bytes)
      positions.each do |position|
        item = node.entry.xattrs[position - 1]
        answers << {position, Xattrs.value_at(node.path, item.name) || Bytes.empty}
      end

      Xattrs.write_answer(@session.wire, answers)
      @xattr_values_answered += answers.size
    end

    # A request names an entry of the list this side sent, and only a regular
    # file has bytes to send: a peer that asks for a directory or a link is
    # refused rather than answered with something the entry never described.
    # The dry-run answer makes the same refusal, because `-n` changes what
    # crosses and not what may be asked for.
    private def require_regular!(node : LocalTree::Node) : Nil
      return if node.entry.regular?

      raise ProtocolError.new("peer asked for #{node.entry.name}, which is not a regular file")
    end

    # Answers one request, or leaves it unanswered when the source cannot be
    # opened: the reference counts a failed `openat()` in `send_files()` as one
    # error and moves on, sending nothing, so the peer reads the next answer in
    # its place and the list entry simply never arrives.
    #
    # Once the answer has started the stream has to stay in step, so a source
    # that goes away mid-file ends its frame the way `sender_terminate_file()`
    # does: the token terminator the peer is waiting for, then a digest that
    # cannot match, which sends the peer back for the file in the redo phase.
    private def answer(index : Int32, node : LocalTree::Node,
                       flags : UInt16 = 0_u16,
                       xattr_positions : Array(Int32) = EMPTY_POSITIONS) : Nil
      require_regular!(node)

      # The request is a block prologue followed by one checksum per block;
      # the echo must be byte-identical, so it is rebuilt from what was read. An
      # append's prologue stands alone, and one naming an index this side has
      # already sent is the peer asking for the whole file instead. An append's
      # described prefix is checked against the file's own size; a block list's
      # rows are bounded absolutely, and a list past the cap is answered with
      # the whole file rather than held (BlkSetReader#read).
      appending = append_request?(index)
      blocks = BlkSetReader.new(@session.wire, node.path,
        @session.checksum_length, appending, @session.protocol,
        node.entry.size).read

      # Opened before the answer begins, so a source this side cannot read is
      # still a skip rather than half an answer on the wire.
      reader = open_source(node)
      unless reader
        skip_answer(index)
        return
      end

      @progress.try(&.start)
      begin
        @session.wire.coalesced_writes do
          @stats.files_transferred += 1
          @stats.add_transferred(node.entry.size)

          if @session.protocol >= 29
            write_answer_attrs(index, flags, node, xattr_positions)
          else
            @session.wire.write_ndx(index, @session.protocol)
          end
          # The sum head, the tokens and the digest are the bytes a
          # `--only-write-batch` run keeps out of the peer's stream: the peer
          # reads none of them, and they go to the recording alone (stock writes
          # them to its batch file in place of the socket).
          if @options.only_write_batch
            @session.wire.batch_only { send_delta(blocks, reader, node.path, appending) }
          else
            send_delta(blocks, reader, node.path, appending)
          end
        end
      ensure
        reader.close
      end
      # A file that changed again while it was being read has been answered with
      # a digest that cannot match, so the peer will ask for it again. Stock
      # rsync also reports the read error (measured: exit 23 and no deletions
      # after `--delete-after`, with the file right once it is redone).
      announce_io_error(FileList::IOERR_GENERAL) if @read_failed
      @read_failed = false
      # Only an append asks the question, so an ordinary run keeps no list of
      # what it has sent.
      @sent << index if @options.appending?

      # Stock counts the entries up to this one, directories included, so what
      # is left is the list's size less the position of this name in it.
      entries = @stats.total_files
      chunks = @chunks
      position = chunks ? chunks.position_of(index) : index
      left = Math.max(entries - (position + 1), 0_i64)
      incremental = chunks ? !chunks.eof? : false
      @progress.try(&.update(node.entry.size, node.entry.size, true, left, entries, incremental))
    end

    # The bytes that follow an answer's attributes: the sum head the peer's
    # blocks were answered with, the token stream that rebuilds the file, and
    # the digest that closes it. The file is walked through a window rather than
    # read into an image, so a source at or above 2 GiB goes out like any other.
    # The reader was opened by #answer and outlives this call, which is why the
    # digest pass opens the file a second time.
    private def send_delta(blocks : BlkSet, reader : Chunks::Reader, path : String,
                           appending : Bool) : Nil
      @session.wire.write_bytes(blocks.ack_bytes)
      @session.wire.write_bytes(answered_digest(blocks, reader, path, appending))
    end

    # Counts a file this side will not answer, and tells the peer so. A name
    # that is gone is `IOERR_VANISHED` (exit 24, and a `--delete-after` run
    # still deletes), anything else that cannot be opened is a general error.
    private def skip_answer(index : Int32) : Nil
      if @source_gone
        @answer_vanished += 1
        announce_no_send(index, FileList::IOERR_VANISHED)
      else
        @answer_errors += 1
        announce_no_send(index, FileList::IOERR_GENERAL)
      end
    end

    # Tells the peer this file will not be answered, so it stops waiting for it
    # (`MSG_NO_SEND`). Stock rsync sends it from protocol 30 and not below
    # (measured at 27, 29, 30 and 31), and the message needs a framed stream to
    # travel in: a side that writes raw has no tag to put it in, which is a
    # protocol 27 client's own case. The peer's single-list round ends at its
    # marker and counts the skipped file there, so a side that cannot say it
    # loses nothing.
    private def announce_no_send(index : Int32, reason : Int32) : Nil
      return unless @session.protocol >= 30 && @session.wire.multiplex_writes?

      @session.wire.write_int(index, IOTag::NoSend)
      # Stock rsync follows it with the `IOERR_*` bit that says why (measured at
      # 31: 1 for a file it could not read, 2 for one that was gone), which is
      # what makes a receiver that deletes late keep what it has in the one case
      # and delete in the other.
      announce_io_error(reason)
    end

    # Tells the peer which kind of error this side met (`MSG_IO_ERROR`, the
    # `IOERR_*` bits), on a stream that can carry the message. Stock rsync sends
    # none below protocol 30.
    private def announce_io_error(bits : Int32) : Nil
      return unless @session.protocol >= 30 && @session.wire.multiplex_writes?

      @session.wire.write_int(bits, IOTag::IOError)
    end

    # The source opened for the answer, or nil when it cannot be sent: it cannot
    # be opened, or it is not a regular file now (#source_gone says if the name
    # is simply gone).
    #
    # The size the file has *now* is what is sent, as stock rsync does (its
    # `fstat` at open is the length its answer carries): a log somebody is
    # appending to is not the size the list said, and refusing it would leave
    # the peer without the file and, under `--delete-after`, without its
    # deletions. The peer's receiver takes the stream for what it is and lets the
    # whole-file digest judge the bytes, so a file that changes yet again while
    # it is read fails that digest and is redone (#answered_digest).
    private def open_source(node : LocalTree::Node) : Chunks::Reader?
      @source_gone = false
      fd = Chunks.open_descriptor(node.path, LibC::O_RDONLY, 0, @options.open_noatime)
      if fd < 0
        report_unopened(node.path, Errno.value)
        return
      end

      reader = Chunks::Reader.new(node.path, IO::FileDescriptor.new(fd))
      return reader if reader.regular?

      reader.close
      nil
    rescue File::Error
      nil
    end

    # `[sender] hiding file|directory NAME because of pattern P`, an info message
    # to the client, as stock's sender says it.
    private def report_hiding(name : String, is_dir : Bool, pattern : String) : Nil
      return unless @session.wire.multiplex_writes?

      kind = is_dir ? "directory" : "file"
      text = LogFile.escaped("[sender] hiding #{kind} #{name} because of pattern #{pattern}")
      @session.wire.write_bytes("#{text}\n".to_slice, IOTag::Info)
      @session.wire.flush
    end

    # Says why a listed name was not sent, the way stock says it: a name that is
    # gone is "file has vanished", an info message, and any other failure is
    # "send_files failed to open" with the system's words (`errno` is what the
    # failed open left). #source_gone is set for the first, which settles
    # `IOERR_VANISHED` rather than `IOERR_GENERAL` in #skip_answer.
    private def report_unopened(path : String, errno : Errno) : Nil
      if errno == Errno::ENOENT
        @source_gone = true
        report_message(%(file has vanished: "#{path}"), IOTag::Info)
      else
        report_message(
          %(rsync: [sender] send_files failed to open "#{path}": #{errno.message} (#{errno.value})),
          IOTag::ErrorXfer)
      end
    end

    # Writes one line about this side's own failure the way stock does. A server
    # at protocol 27 sends it to its client on the stream, with `tag`, since
    # stock's client has no other way to show it there. From protocol 29 stock's
    # server writes it to its own stderr instead, where the client never sees it,
    # and a client writes it to its diagnostics stream.
    private def report_message(line : String, tag : IOTag) : Nil
      text = LogFile.escaped(line)
      if @server && @session.protocol < 29
        return unless @session.wire.multiplex_writes?

        @session.wire.write_bytes("#{text}\n".to_slice, tag)
      else
        @diagnostics.try(&.puts(text))
      end
    rescue IO::Error
      # A stream nobody reads is not a reason to stop the transfer.
    end

    # The whole-file digest of a file whose bytes did not all pass through the
    # token writer: an `--append-verify`, whose digest covers the destination's
    # prefix beside what it sends. Every other answer is hashed as its tokens
    # are written (#inline_digest?), so this pass runs for one spelling of one
    # option.
    #
    # openrsync hashes the mmap it just matched against and pays nothing extra;
    # here the append's prefix is never read by the write path at all, which is
    # what leaves it this pass. The pass streams, so the read is bounded the
    # same way the walk's is.
    private def file_digest(path : String, from : Int64 = 0_i64) : Bytes
      digest = Checksum.file_stream(@session.checksum_seed, checksum_algorithm)
      if from <= 0
        Chunks.each(path, noatime: @options.open_noatime) { |piece| digest.update(piece) }
        return digest.final
      end

      # An append that trusts its prefix hashes only the bytes it sent, so the
      # walk starts where the file it is sending starts.
      Chunks::Reader.open(path) do |reader|
        buffer = Bytes.new(Chunks::SIZE)
        offset = from
        while offset < reader.size
          want = Math.min(buffer.size.to_i64, reader.size - offset).to_i32
          read = reader.read(offset, buffer[0, want])
          break if read <= 0

          digest.update(buffer[0, read])
          offset += read
          Fiber.yield
        end
      end
      digest.final
    end

    # What the digest that closes an answer covers: the whole file, or — for an
    # append that trusts the destination's own bytes — only the part this side
    # sent. `--append-verify` is the other way round and hashes the prefix too,
    # which is what makes a destination whose leading bytes are not the
    # source's fail verification instead of being silently kept
    # (`match_sums()` in `match.c`).
    private def digest_from(blocks : BlkSet, appending : Bool) : Int64
      return 0_i64 unless appending
      return 0_i64 if append_verifies?

      blocks.append_prefix
    end

    # Whether the destination's own prefix joins the digest. Below protocol 30
    # either spelling means the verifying one, which is rsync's own rule: its
    # manual says the trusting `--append` is a 3.0.0 change and a protocol-30
    # peer is what tells the two apart, so an older peer's sender hashes the
    # prefix whatever its command line said.
    private def append_verifies? : Bool
      @options.append.verifies? || @session.protocol < 30
    end

    # Whether this answer grows the destination instead of rebuilding it. The
    # question is about the *entry*: a file the peer asks for a second time is
    # asked for whole, so the mode is not a property of the run alone.
    private def append_request?(index : Int32) : Bool
      @options.appending? && !@sent.includes?(index)
    end

    # Whether the receiver's blocks are read from the file it is writing, so a
    # block it has already written over cannot be named. Not so when it kept a
    # copy aside (`--backup`) or built from another file (a partial copy, a
    # fuzzy match or a basis directory, which only a protocol-29 request says).
    private def overwritten_basis : Bool
      return false unless @options.inplace || @options.appending?
      return false if @options.backup

      type = @basis_type
      type.nil? || type == BASIS_DESTINATION
    end

    # The strong checksum this session speaks: MD4 below protocol 30, MD5
    # from it.
    private def checksum_algorithm : Checksum::Algorithm
      @session.checksum_algorithm
    end

    # The digest that closes one answer: the file's own, or the one nothing
    # received can match when the source went away between the walk and now.
    # Either way the answer ends where the protocol says it does, and the
    # entry is counted once.
    private def answered_digest(blocks : BlkSet, reader : Chunks::Reader,
                                path : String, appending : Bool) : Bytes
      inline = inline_digest?(appending) ? Checksum.file_stream(@session.checksum_seed, checksum_algorithm) : nil
      if send_tokens(blocks, reader, path, appending, inline)
        return inline.final if inline

        begin
          return file_digest(path, digest_from(blocks, appending))
        rescue File::Error
          # The file vanished for the digest pass, after its data had gone.
        end
      end

      @answer_errors += 1
      @read_failed = true
      Sender.mismatch_digest(@session.checksum_length)
    end

    # Whether the whole-file digest is hashed as the token stream is written,
    # which every answer does now: a delta's literal runs are hashed where they
    # are read and its matched blocks where they are read back, and the two
    # partition the file in order. The one answer that cannot do it is an
    # `--append-verify`, whose digest covers a prefix that never crosses this
    # side's write path.
    private def inline_digest?(appending : Bool) : Bool
      !appending || !append_verifies?
    end

    # The buffer one file's literal runs are read through. It is reused for
    # every file of the transfer: a run reaches the wire before the next one is
    # read, so a tree of 5000 files costs one buffer rather than one per file.
    private def literal_buffer : Bytes
      @literal_buffer ||= Bytes.new(MAX_LITERAL)
    end

    # Writes the token stream that rebuilds the file, and reports whether the
    # source was read to the end it was listed with.
    private def send_tokens(blocks : BlkSet, reader : Chunks::Reader, path : String,
                            appending : Bool, digest : Checksum::Stream? = nil) : Bool
      # One piece of the file at a time: the only image a sender holds is the
      # run it is writing right now, whatever the file's size. A compressed
      # transfer writes through an encoder, which sees the same runs and names
      # the same blocks. The buffer is the sender's own, reused for every file.
      buffer = literal_buffer
      writer = compressed_writer

      begin
        if appending
          # An append has no blocks to match: the destination's prefix is
          # trusted, and everything past it goes as literals. rsync does the
          # same thing by clearing the block count and starting its literal walk
          # at the prefix (`match_sums()` in `match.c`), which is also what keeps
          # the prefix out of the token stream and out of the digest unless the
          # run verifies it.
          prefix = Math.min(blocks.append_prefix, reader.size)
          @stats.unmatched += reader.size - prefix
          write_literals(reader, prefix, reader.size - prefix, buffer, writer, digest)
          end_stream(writer)
          return true
        end

        if blocks.blksz.zero?
          # Nothing to match against: the whole file goes as one literal run.
          @stats.unmatched += reader.size
          write_literals(reader, 0_i64, reader.size, buffer, writer, digest)
          end_stream(writer)
          return true
        end

        matcher = BlkMatcher.new(blocks, BlkSource::FromFile.new(reader, blocks.len),
          @session.block_seed, path, checksum_algorithm, @session.block_seed_first?,
          overwritten_basis)
        loop do
          step = matcher.next_step
          write_literals(reader, step.literal_offset, step.literal_size, buffer, writer, digest)
          break if step.terminator?

          # The step's token is `-(index + 1)`, and the terminator, whose token
          # is zero, has already left the loop. The codec that keeps matched
          # data and the digest both take the bytes the matcher's own window
          # held when it found the match: the file's own at that position, and
          # still there while this step is worked through.
          index = -(step.token + 1)
          matched = step.matched
          digest.try(&.update(matched)) if matched
          token(index, matched, writer)
        end

        @stats.matched += matcher.matched
        @stats.matches += matcher.blocks_matched
        @stats.hash_hits += matcher.hash_hits
        @stats.false_alarms += matcher.false_alarms
        @stats.unmatched += matcher.dirty
        end_stream(writer)
        true
      rescue SourceShrank
        # The peer is waiting for the token that ends this file's stream before
        # the digest; sending it keeps the answer readable, and the digest that
        # follows is what tells the peer the file did not arrive.
        end_stream(writer)
        false
      end
    end

    # The encoder a compressed transfer writes through, or nil for a plain one.
    # Every compressing session has settled on a method, so the zlibx branch is
    # what remains after the ones with a codec of their own. One writer serves
    # the whole transfer and the run releases it: the writer's own `start_file`
    # resets the codec between files, which is what its reuse path is for.
    private def compressed_writer : TokenSink?
      @token_sink ||=
        case @session.compression
        when .zstd?
          ZstdTokenWriter.new(@session.zstd_encoder)
        when .lz4?
          Lz4TokenWriter.new(@session.wire)
        when .zlib?
          {% if flag?(:no_zlib) %}
            raise ProtocolError.new("#{NO_ZLIB_MESSAGE}, so it cannot write the zlib compression method")
          {% else %}
            TokenWriter.new(@session.wire, @session.compression_level,
              protocol: @session.protocol, legacy: true)
          {% end %}
        when .zlibx?
          {% if flag?(:no_zlib) %}
            raise ProtocolError.new("#{NO_ZLIB_MESSAGE}, so it cannot write the zlibx compression method")
          {% else %}
            TokenWriter.new(@session.wire, @session.compression_level,
              protocol: @session.protocol)
          {% end %}
        end
    end

    # Ends a file's token stream: a zero token on the plain wire, the end flag
    # on a compressed one.
    private def end_stream(writer : TokenSink?) : Nil
      if writer
        writer.end_file
      else
        @session.wire.write_int(0)
      end
    end

    # Names one matched block, either as the plain token or through the
    # encoder, which also takes the block's bytes when its codec keeps them.
    private def token(index : Int32, matched : Bytes?, writer : TokenSink?) : Nil
      if writer
        writer.token(index, matched)
      else
        @session.wire.write_int(-(index + 1))
      end
    end

    # Sends `size` bytes of the file from `offset` as literal runs, none
    # longer than a sender's chunk size, which is the shape the reference's
    # token stream has. A run is read out of the file, so a literal may be
    # longer than memory; the buffer is the caller's and is reused for every
    # run. A file that ends before the run does stops the stream here, with
    # nothing half-written: the read comes before the token that describes it.
    #
    # A compressed transfer hands the same runs to the encoder, which frames
    # them itself, so nothing about the chunking changes.
    private def write_literals(reader : Chunks::Reader, offset : Int64, size : Int64,
                               buffer : Bytes, writer : TokenSink?,
                               digest : Checksum::Stream? = nil) : Nil
      written = 0_i64
      while written < size
        count = Math.min(buffer.size.to_i64, size - written).to_i32
        read = reader.read(offset + written, buffer[0, count])
        if read < count
          raise SourceShrank.new("#{reader.path}: file ended before its data was sent")
        end

        digest.try(&.update(buffer[0, count]))
        if writer
          writer.literal(buffer[0, count])
        else
          @session.wire.write_int(count)
          @session.wire.write_bytes(buffer[0, count])
        end
        written += count
      end
    end
  end
end
