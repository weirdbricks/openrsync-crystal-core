# Crystal's own bindings declare `getuid` but not the effective id, which is
# the one that decides whether a device node may be made here.
lib LibC
  fun geteuid : UidT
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
    # Largest strong checksum the protocol carries.
    DIGEST_SIZE = FileEntry::DIGEST_SIZE

    # The "leave this owner as it is" id, `(uid_t)-1` in the reference.
    NO_ID = UInt32::MAX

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

    # The bits that make an answer longer than its flag word. They name the
    # basis a delta came from; this side offers its own copy and never asks
    # for one, so they are read and dropped.
    ITEM_BASIS_TYPE_FOLLOWS = 0x0800_u16
    ITEM_XNAME_FOLLOWS      = 0x1000_u16

    # The rules that shape what the peer offers us. They go out before the
    # file list, so the sending peer never even lists what we protect.
    getter rules : Rules

    # The names a `--files-from` list asked for, which a pull hands to the
    # remote sender before the file list arrives.
    getter names : Array(FilesFrom::Name)?

    # What this role moved, for a caller that wants to report on it.
    getter stats : TransferStats

    # Where `--progress` lines go, or nil for no progress reporting.
    property progress : Progress?

    # Where `-i` lines go, or nil to itemize nothing.
    property itemize_io : IO?

    # How many entries this side could not do anything with: openrsync counts
    # a failed `pre_xxx()` in `sess->total_errors` and warns about the ones it
    # skips on purpose, and this is where both land. The transfer carries on
    # past every one of them.
    getter errors : Int64

    # The sink as `realpath` resolves it, filled on first use. The prefix test
    # that keeps a write inside the sink runs per entry and per component, so
    # resolving the root every time paid a syscall for each one.
    @sink_root : String?

    # Whether a phase's answer loop already read the marker that closes it.
    # A sender that skipped every file it still had to send ends the phase
    # where an answer would have been, so the marker arrives inside the loop
    # and the step that expects it afterwards must not wait for a second one.
    @marker_seen : Bool

    def initialize(@session : Session, @options : Options, @sink : String,
                   @rules : Rules = Rules.new, @names : Array(FilesFrom::Name)? = nil)
      @stats = TransferStats.new
      @progress = nil
      @itemize_io = nil
      @errors = 0_i64
      @marker_seen = false
      # Every path this side builds joins the sink to a received name, and the
      # prefix tests that keep a write inside it spell that prefix with one
      # slash, so a sink handed over with a trailing one is folded once here.
      @sink = sink.rstrip('/')
      @sink = "/" if @sink.empty? && !sink.empty?
    end

    # Reads the file list and writes everything the sender offers.
    def run : Nil
      @session.wire.bwlimit = @options.bwlimit

      # The receiver always sends its filter rules first; an empty list is a
      # single zero, and stock rsync desyncs without it.
      @rules.write(@session.wire, Side::Receiver, @session.protocol,
        @options.del_excl)

      # A pull with --files-from sends the names while the list comes back,
      # so neither side can fill its pipe and block the other.
      forwarding = forward_names

      before = @session.wire.total_read
      list = FileList.read(@session.wire, flist_options)
      @stats.file_list_size = @session.wire.total_read - before
      @stats.count_list(list.entries)
      wait_for(forwarding)
      # The count arrives in the word that closed the list from protocol 30
      # (when the safe marker was negotiated) and as a separate word after the
      # id lists below it.
      errors = @session.protocol >= 30 ? list.io_error : @session.wire.read_int
      raise ProtocolError.new("peer reported #{errors} I/O errors") unless errors.zero?

      # The peer indexes files by their sorted position, so the order has to
      # match the sender's before any request goes out.
      list.sort_by_name!(@session.protocol)
      list.assign_idents(@options.flist_options(@session.protocol,
        @session.safe_flist?, @session.varint_flist_flags?))

      # With -H the list says which names are one file: neither copy of the
      # bytes crosses the wire, and the rest of the group is linked to the
      # first name afterwards.
      links = @options.hard_links ? HardLinks.build(list) : nil

      create_implied_dirs(list)
      report_items(list, links)
      prepare_directories(list)
      prepare_links(list)
      prepare_specials(list)

      # The scan runs up front whatever the timing: it needs the file list and
      # nothing else, so only the deletions themselves move. openrsync walks
      # each directory as it transfers it under --delete-during, which needs
      # the uploader's state machine; here that mode deletes afterwards, which
      # reaches the same entries and so the same result.
      #
      # --delete-excluded asks for the scan on its own. The peer reads the pair
      # as a delete transfer and removes what the rules hide, so this side has
      # to reach the same names or the two ends disagree about what the sink
      # holds, one deleting and the other keeping.
      deletions = deleting? ? Delete.scan(@sink, list, @rules, @options) : nil
      if deletions && @options.del.deletes_first?
        @stats.count_deletions(Delete.apply(deletions, @options, @itemize_io))
      end

      requested = request_files(list, links)
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)

      failed = collect_files(list, requested)

      if deletions && !@options.del.deletes_first?
        @stats.count_deletions(Delete.apply(deletions, @options, @itemize_io))
      end

      # The sender closes the first phase with its own marker. A file whose
      # bytes did not match its digest is asked for again in the second phase,
      # which has nothing else to do; the hard links are made once nothing
      # else is going to rewrite a leader.
      expect_marker("the first phase")
      redo_files(list, failed)
      link_followers(links) if links
      apply_directory_metadata(list)
      apply_symlink_times(list)
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
      expect_marker("the second phase")
      close_transfer
      @stats.count_wire(@session.wire)
    end

    # The rounds that follow the redo, each one closed by a marker the sender
    # answers, and then the goodbye. Protocol 29 adds the delay-updates round
    # and 31 the deletion round; the marker after the last of them is the
    # goodbye, which the sender reads and leaves unanswered.
    private def close_transfer : Nil
      delay_phase if @session.protocol >= 29
      read_peer_stats
      deletion_phase if @session.delete_phase?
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
    # was removed travels in front of the marker that ends it.
    private def deletion_phase : Nil
      @stats.write_delete_stats(@session.wire, @session.protocol) if deleting?
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
      expect_marker("the deletion phase")
    end

    # Reports what this side read and, from protocol 33, how many 4 KiB blocks
    # it touched: the two messages stock rsync's receiver child sends its
    # sender once the bytes are in place (`main.c`). Nothing on the sending
    # side acts on either, but the peer's own bookkeeping reads them, and a
    # protocol-33 sender knows to expect the pair.
    private def report_stats_messages : Nil
      return unless @session.block_stats?

      read = Bytes.new(4)
      IO::ByteFormat::LittleEndian.encode(@session.wire.total_read.to_i32, read)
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

    # The sending side closes with how much it wrote, how much it read and the
    # size of the whole transfer, ported from `sess_stats_send()`. Only a
    # server sends them, which at this protocol means the sender of a pull.
    # Protocol 29 adds the two file-list times to the same message.
    private def read_peer_stats : Nil
      @stats.peer_sent = @session.wire.read_varlong30(3, @session.protocol)
      @stats.peer_received = @session.wire.read_varlong30(3, @session.protocol)
      @session.wire.read_varlong30(3, @session.protocol) # the sender's own total size
      return if @session.protocol < 29

      @session.wire.read_varlong30(3, @session.protocol) # how long the peer spent building its list
      @session.wire.read_varlong30(3, @session.protocol) # and how long that list took to cross
    end

    # Reads the answers to the requests that were sent, and reports the indexes
    # whose bytes did not survive their checksum.
    #
    # An answer is only good for a file this side really asked for: the index
    # has to be a position in the list, it has to name a regular file, and it
    # has to be one of the requests still waiting for its bytes. Crystal reads
    # a negative index from the end of an array, so a peer answering `-2`
    # would otherwise be handed a file nobody named and overwrite one that
    # `--ignore-existing` or `--update` promised to leave alone; a directory
    # index would reach the rename and the symlink calls.
    private def collect_files(list : FileList, requested : Array(Int32)) : Array(Int32)
      failed = [] of Int32
      pending = requested.to_set
      reports = 0

      until pending.empty?
        index = read_answer_index
        if index == Wire::NDX_DONE
          # A sender that cannot read a file leaves it unanswered and counts
          # an error instead of ending the transfer, so the end of the phase
          # turns up where an answer would have been. Whatever is still
          # pending at that point is what it gave up on.
          @errors += pending.size
          @marker_seen = true
          break
        end
        # An answer for something this side is not receiving data for is the
        # peer's report of it, and carries its change flags alone. The index
        # after it is the next answer, so both have to come off the wire in
        # order. Each one is a frame a hostile peer could stream forever
        # without ever answering, so they are counted: the peer can have one
        # report per entry it holds.
        if @session.protocol >= 29 && (read_answer_attrs & ITEM_TRANSFER).zero?
          reports += 1
          if reports > list.entries.size + 1
            raise ProtocolError.new("peer sent #{reports} reports without the files they answer")
          end
          next
        end

        unless index >= 0 && index < list.entries.size
          raise ProtocolError.new("peer answered unknown file index #{index}")
        end

        entry = list.entries[index]
        unless entry.regular?
          raise ProtocolError.new("peer answered #{entry.name}, which is not a regular file")
        end
        unless pending.delete(index)
          raise ProtocolError.new("peer answered #{entry.name}, which was not asked for")
        end

        failed << index unless receive_file(entry)
      end

      failed
    end

    # The change flags an answer carries at protocol 29, plus the two fields
    # they can promise: a byte naming the basis the delta came from and a
    # short string naming it. Neither changes what this side does with the
    # answer, but both have to be read or the next index is read out of their
    # middle.
    private def read_answer_attrs : UInt16
      flags = @session.wire.read_short
      @session.wire.read_byte unless (flags & ITEM_BASIS_TYPE_FOLLOWS).zero?
      @session.wire.read_vstring unless (flags & ITEM_XNAME_FOLLOWS).zero?
      flags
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
    private def read_answer_index : Int32
      loop do
        index = @session.wire.read_ndx(@session.protocol)
        return index unless index == Wire::NDX_DEL_STATS

        @stats.read_delete_stats(@session.wire)
      end
    rescue IO::EOFError
      raise ProtocolError.new("peer stopped answering before every requested file was sent")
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
    private def redo_files(list : FileList, failed : Array(Int32)) : Nil
      return if failed.empty?

      failed.each { |index| request(index, list.entries[index], FULL_CSUM_SIZE) }
      @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)

      remaining = failed.dup
      reports = 0
      until remaining.empty?
        answer = read_answer_index
        if answer == Wire::NDX_DONE
          @errors += remaining.size
          @marker_seen = true
          break
        end
        # The change flags a 29 answer carries, and the report-only answers
        # that are not this side's file: a redo asks for data, so anything
        # without the transfer bit here is still a frame that has to be read,
        # and counted, since it never shortens the queue.
        if @session.protocol >= 29 && (read_answer_attrs & ITEM_TRANSFER).zero?
          reports += 1
          raise ProtocolError.new("peer sent #{reports} reports without the redo they answer") if reports > failed.size + 1
          next
        end

        position = remaining.index(answer)
        unless position
          raise ProtocolError.new(
            "peer answered #{answer} where the redo of #{remaining.first} was asked for")
        end
        @errors += position
        remaining = remaining[(position + 1)..]

        entry = list.entries[answer]
        next if receive_file(entry)

        raise ProtocolError.new("#{entry.name}: received data does not match the sender's checksum")
      end
    end

    # Starts writing the name list to the peer and returns the channel that
    # reports how it went, or nil when there is no list to forward.
    #
    # Below protocol 31 the peer turns multiplexing off to read the names as
    # bare text, so this side turns it off too for the length of the forward
    # (`start_filesfrom_forwarding()` in rsync's `io.c`). From 31 the list
    # travels inside a data frame like everything else.
    private def forward_names : Channel(Exception?)?
      names = @names
      return unless names

      data = names_bytes(names)
      written = Channel(Exception?).new(1)
      @session.wire.multiplex_writes = false if forwarded_raw?
      spawn do
        exception = nil
        begin
          @session.wire.write_bytes(data)
        rescue error
          exception = error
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
      @session.wire.multiplex_writes = true if forwarded_raw? && @session.protocol >= 30
    end

    # The list as the remote sender reads it: one name per NUL, a directory's
    # contents asked for by a trailing slash, and an empty entry that ends it.
    # rsync always separates a list that arrives over the wire with NULs,
    # whatever --from0 says.
    private def names_bytes(names : Array(FilesFrom::Name)) : Bytes
      io = IO::Memory.new
      names.each do |name|
        io << (name.path.empty? ? "." : name.path)
        io << '/' if name.contents? && !name.path.empty?
        io.write_byte(0_u8)
      end
      io.write_byte(0_u8)
      io.to_slice
    end

    # Reads the marker that closes a phase, unless the answer loop above it
    # already met one: a phase with skipped files ends early, and the marker
    # it ends with is the same word this would otherwise wait for.
    private def expect_marker(what : String) : Nil
      if @marker_seen
        @marker_seen = false
        return
      end

      marker = read_answer_index
      return if marker == Wire::NDX_DONE

      raise ProtocolError.new("expected #{what} to end, got #{marker}")
    end

    # Makes every directory the sender offered, in list order so a parent
    # comes before its children. Something else in the way, a symlink to a
    # directory included, is removed rather than followed, as openrsync's
    # `pre_dir()` does: keeping it would write the transfer through a path
    # the sender never described, which can lead out of the sink.
    private def prepare_directories(list : FileList) : Nil
      return unless @options.dry_run.disabled?

      list.entries.each do |entry|
        next unless entry.directory?
        # The sink itself is the caller's, not something a list creates.
        next if entry.name == "."

        path = path_for(entry)
        next if keep_dirlink?(path)
        guard_parents!(entry.name)

        info = File.info?(path, follow_symlinks: false)
        File.delete(path) if info && !info.directory?
        Dir.mkdir_p(path)
      end
    end

    # `--relative --no-implied-dirs` leaves the directories a name hangs off
    # out of the list, so the receiver makes them itself with default
    # permissions, ported from `createdirs()`. Without the pair the list
    # already carries them and `prepare_directories()` makes them.
    private def create_implied_dirs(list : FileList) : Nil
      return unless @options.dry_run.disabled?
      return unless @options.relative && @options.noimpdirs

      list.entries.each do |entry|
        next if entry.name == "."

        guard_parents!(entry.name)
        parent = File.dirname(path_for(entry))
        next if parent == @sink || parent == "."
        # Nothing outside the sink is ours to create.
        next unless parent.starts_with?("#{@sink}/")

        Dir.mkdir_p(parent, 0o755)
      end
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

      target = File.info?(path)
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
    private def guard_parents!(name : String) : Nil
      current = @sink
      components = name.split('/')
      # The entry itself is the thing being created or replaced; only what it
      # hangs off decides where that lands.
      components.pop

      components.each do |component|
        next if component.empty? || component == "."

        current = File.join(current, component)
        info = File.info?(current, follow_symlinks: false)
        return unless info
        next if info.directory? || keep_dirlink?(current)

        raise ProtocolError.new("#{name}: #{component} is not a directory inside the sink")
      end
    end

    private def prepare_links(list : FileList) : Nil
      return unless @options.dry_run.disabled?
      return unless @options.preserve_links

      list.entries.each do |entry|
        next unless entry.symlink?
        target = entry.link
        raise ProtocolError.new("#{entry.name}: symlink without a target") unless target

        # --safe-links drops a link whose target could leave the tree, and
        # drops it silently: the reference creates nothing and reports
        # nothing, since the peer is the one that offered the target.
        next if @options.safe_links && LinkTarget.unsafe?(target, entry.name)

        path = path_for(entry)
        # A link is made before any data arrives, so a link below a link the
        # peer already made is the first half of an escape on its own.
        guard_parents!(entry.name)
        File.delete(path) if File.symlink?(path) || File.file?(path)
        File.symlink(target, path)
      end
    end

    # Makes the fifos, sockets and device nodes the list carries. They have no
    # data behind them, so openrsync makes each one in `pre_fifo()`,
    # `pre_sock()` and `pre_dev()` while it walks the list; here they are made
    # with the rest of the tree, before anything is asked for.
    private def prepare_specials(list : FileList) : Nil
      return unless @options.dry_run.disabled?

      list.entries.each do |entry|
        next unless special?(entry)

        # The reference warns "skipping non-regular file" and goes on when the
        # transfer does not carry the kind, or when a node needs a privilege
        # this side does not have. Nothing is made, so the count is where that
        # shows, and nothing claimed it in the itemized report either.
        if skipped_special?(entry)
          @errors += 1
          next
        end

        make_special(entry)
      end
    end

    # Whether the entry is one of the things with no data behind it.
    private def special?(entry : FileEntry) : Bool
      entry.fifo? || entry.socket? || entry.char_device? || entry.block_device?
    end

    # Whether this side will not make a special entry at all. A fifo only
    # needs the option that carries specials; a socket and a device node are
    # `mknod()` calls that only a superuser may make, which is the test
    # openrsync's `pre_dev()` makes before it tries.
    private def skipped_special?(entry : FileEntry) : Bool
      return false unless special?(entry)
      return !@options.specials if entry.fifo?
      return !@options.specials || !LibC.geteuid.zero? if entry.socket?
      return true unless @options.devices

      !LibC.geteuid.zero?
    end

    # One special entry made where it belongs, with the attributes the sender
    # described. Whatever is in the way goes first, the way openrsync's
    # `pre_fifo()` unlinks a name that is not the thing being made. A name
    # that cannot be made is one error, and the transfer carries on.
    private def make_special(entry : FileEntry) : Nil
      guard_parents!(entry.name)
      path = path_for(entry)
      info = File.info?(path, follow_symlinks: false)

      if info && !same_special?(entry, info)
        unless clear_for_special(path, info)
          @errors += 1
          return
        end
        info = nil
      end

      unless info || create_special(entry, path)
        @errors += 1
        return
      end

      apply_metadata(entry, path)
    rescue File::Error
      @errors += 1
    end

    # Whether what is already at the path is the thing the list describes. The
    # device number is not compared: `File::Info` does not carry one, so a
    # node of the right kind is left as it is.
    private def same_special?(entry : FileEntry, info : File::Info) : Bool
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
    # unlinked, a directory only when it is empty, which is the `unlinkat()`
    # pair `pre_fifo()` makes. A directory still holding something is left
    # alone, and the entry fails instead of the transfer.
    private def clear_for_special(path : String, info : File::Info) : Bool
      if info.directory?
        return false unless Dir.empty?(path)

        Dir.delete(path)
      else
        File.delete(path)
      end
      true
    rescue File::Error
      false
    end

    # Makes one fifo or node. The mode is set by `apply_metadata()` once the
    # entry exists, because `mkfifo()` answers to the umask. A device number
    # the peer sent as a negative int is taken as the bits it carries rather
    # than raising where a node is what was asked for.
    private def create_special(entry : FileEntry, path : String) : Bool
      return LibC.mkfifo(path, (entry.mode & 0o7777).to_u).zero? if entry.fifo?

      kind = LibC::ModeT.new(entry.mode & FileEntry::FORMAT_MASK)
      device = LibC::DevT.new(entry.rdev.unsafe_as(UInt32))
      LibC.mknod(path, kind | (entry.mode & 0o7777).to_u, device).zero?
    end

    # Asks for every regular file that is missing or differs, and returns the
    # indexes of the requests that went out, in the order they were sent, so
    # the answers can be matched against them.
    #
    # A copy that already matches is left as it is but still gets the
    # attributes the transfer asked for, which is what the reference does
    # with its "up to date" outcome; a file one of the skip options rules out
    # is left completely alone.
    private def request_files(list : FileList, links : HardLinks?) : Array(Int32)
      requested = [] of Int32
      list.entries.each_with_index do |entry, index|
        next unless entry.regular?
        next if links.try(&.follows?(entry.name))
        guard_parents!(entry.name)

        stat = File.info?(path_for(entry), follow_symlinks: false)
        case verdict(entry, stat)
        when Verdict::Skip
          next
        when Verdict::Same
          apply_metadata(entry, path_for(entry))
          next
        when Verdict::Transfer
          # A dry run still works out what it would do, but asks for nothing:
          # there is no file to write, and the sender is told -n too.
          next if @options.dry_run.full?

          request(index, entry)
          requested << index
        end
      end
      requested
    end

    private def request(index : Int32, entry : FileEntry, csum : Int32 = PHASE_CSUM_SIZE) : Nil
      @session.wire.write_ndx(index, @session.protocol)
      # A protocol-29 generator says what it wants in a change-flag word after
      # every index; without it the peer reads the flags as part of the block
      # prologue below and neither side can make sense of the other.
      @session.wire.write_short(ITEM_TRANSFER) if @session.protocol >= 29

      basis = basis_blocks(entry, csum)
      @session.wire.write_bytes(basis.ack_bytes)
      basis.blks.each do |block|
        @session.wire.write_int(block.chksum_short.unsafe_as(Int32))
        @session.wire.write_bytes(block.chksum_long)
      end
    end

    # Strong-checksum bytes the first phase keeps, `CSUM_LENGTH_PHASE1`.
    PHASE_CSUM_SIZE = 2

    # Strong-checksum bytes the redo phase keeps, rsync's `SUM_LENGTH`. A
    # file that failed is checked against the whole thing, not a prefix.
    FULL_CSUM_SIZE = DIGEST_SIZE

    # The blocks of the copy already at the destination, or an empty set when
    # there is nothing to build on.
    #
    # The set is built straight from the file, one block at a time: the basis
    # may be far larger than the `Bytes` an image could hold, and the sender
    # only ever compares against the checksums, so nothing else is needed.
    # A basis with no blocks at all - an empty file - keeps the zeroed
    # prologue that means "nothing to offer", which is what an empty image
    # produced.
    private def basis_blocks(entry : FileEntry, csum : Int32) : BlkSet
      path = path_for(entry)
      return empty_blocks unless File.file?(path)
      # A link is not a copy to offer either: the token that copied it back
      # would refuse it (see Basis), and offering its checksums would describe
      # a file outside the transfer, and carry its contents out as checksums.
      return empty_blocks if File.symlink?(path)

      blocks = BlkSet.build_file(path, @session.block_seed,
        block_size: @options.block_size.to_i32, csum: csum,
        algorithm: checksum_algorithm, protocol: @session.protocol,
        seed_first: @session.block_seed_first?)
      blocks.blksz.zero? ? empty_blocks : blocks
    end

    private def empty_blocks : BlkSet
      BlkSet.new(0, 0, 0, 0)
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
    private def verdict(entry : FileEntry, stat : File::Info?,
                        readable : Bool = true) : Verdict
      if stat.nil?
        return @options.ignore_non_existing ? Verdict::Skip : Verdict::Transfer
      end
      return Verdict::Skip if @options.update && newer?(stat, entry)
      return Verdict::Skip if @options.ignore_existing
      return Verdict::Transfer unless stat.file?

      quick_check(entry, stat, readable) ? Verdict::Same : Verdict::Transfer
    end

    # Whether the destination file matches what the sender described: the
    # size comes first, then `--size-only`, then the digest that `--checksum`
    # put in the list, then the timestamp. A digest or size-only match is
    # final, even under `--ignore-times`, and under `--checksum` a size that
    # differs settles it without hashing anything.
    #
    # `--checksum` decides by content, so a copy this pass may not read is no
    # copy at all: there is nothing to compare it against, and the entry is a
    # transfer. The timestamp is not consulted instead, which would let a file
    # that merely shares a size and a time count as present.
    private def quick_check(entry : FileEntry, stat : File::Info, readable : Bool) : Bool
      return false if stat.size != entry.size
      return true if @options.size_only
      if @options.checksum
        return readable && digest_matches?(entry)
      end
      return false if @options.ignore_times

      mtime_of(stat) == entry.mtime
    end

    # The sink's modification time in the 32 bits the file list carries.
    # Crystal's own conversion raises for a file stamped before 1970 or after
    # 2106, which would end a transfer over a file whose timestamp merely sits
    # outside that window; the reference truncates to the same 32 bits and
    # carries on, so the mask is what keeps a valid file from killing the run.
    private def mtime_of(stat : File::Info) : UInt32
      (stat.modification_time.to_unix & 0xffff_ffff_i64).to_u32
    end

    # Whether the destination copy is newer than the sender's: `--update`
    # keeps it.
    private def newer?(stat : File::Info, entry : FileEntry) : Bool
      stat.modification_time.to_unix > entry.mtime.to_i64
    end

    # Whether the copy at the destination holds the digest the sender listed.
    # That digest is seedless, unlike the digest that follows every received
    # file, and its algorithm follows the session: MD4 below protocol 30, MD5
    # from it.
    private def digest_matches?(entry : FileEntry) : Bool
      digest = Checksum.file_stream(nil, checksum_algorithm)
      Chunks.each(path_for(entry)) { |piece| digest.update(piece) }
      digest.final == entry.digest
    end

    # The strong checksum this session speaks.
    private def checksum_algorithm : Checksum::Algorithm
      @session.checksum_algorithm
    end

    # What shapes the list this side reads: the negotiated protocol plus the
    # `f` capability for the closing marker and the varint flag word when it
    # was negotiated.
    private def flist_options : FileList::Options
      @options.flist_options(@session.protocol, @session.safe_flist?,
        @session.varint_flist_flags?)
    end

    # Rebuilds one file from the sender's token stream and reports whether it
    # arrived intact. A file that fails its checksum is dropped rather than
    # written: the redo phase asks for it again.
    private def receive_file(entry : FileEntry) : Bool
      # The temporary file and the rename into place both open the name
      # again, so the parent path is checked once more here rather than
      # trusted from the request that asked for the file.
      guard_parents!(entry.name)

      # The sender echoes the 16-byte prologue it was sent; the checksums are
      # not repeated, only the geometry the tokens refer to.
      blocks = BlkSet.from_ack(@session.wire.read_bytes(BlkSet::ACK_SIZE))
      path = path_for(entry)
      digest = Checksum.file_stream(@session.checksum_seed, checksum_algorithm)

      # The copy the tokens copy from is read a block at a time and closed with
      # the answer, however the answer ends.
      basis = Basis.new(path, blocks)
      begin
        # A dry run reads the data so the stream stays in step and then drops
        # it: nothing on disk changes.
        unless @options.dry_run.disabled?
          write_tokens(Discard.new, blocks, basis, digest, entry.name)
          return matches_digest?(finished_digest(digest))
        end

        temp, file = open_temp(path)

        begin
          writer = SparseWriter.new(file, @options.sparse ? hole_size(file) : 0_i64)
          write_tokens(writer, blocks, basis, digest, entry.name)
          writer.finish(entry.size)
          file.close
          intact = matches_digest?(finished_digest(digest))

          if intact
            File.delete(path) if File.symlink?(path)
            File.rename(temp, path)
          end
        ensure
          file.close unless file.closed?
          File.delete(temp) if File.file?(temp)
        end

        if intact
          @stats.files_transferred += 1
          @stats.transferred_size += entry.size
          apply_metadata(entry, path)
          left = @stats.total_files - @stats.files_transferred
          @progress.try(&.update(entry.size, entry.size, true, left))
        end
        intact
      ensure
        basis.close
      end
    end

    # Creates the file the received bytes are built in, beside the target so
    # that the rename into place stays atomic. The name is random and the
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
    private def open_temp(path : String) : {String, IO::FileDescriptor}
      loop do
        name = "#{path}.openrsync.#{Random::Secure.hex(8)}"
        fd = LibC.open(name, LibC::O_WRONLY | LibC::O_CREAT | LibC::O_EXCL, 0o600)
        if fd < 0
          next if Errno.value == Errno::EEXIST

          raise File::Error.new("Cannot create #{name} (errno #{Errno.value})",
            file: name)
        end

        return {name, IO::FileDescriptor.new(fd)}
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
      actual == @session.wire.read_bytes(DIGEST_SIZE)
    end

    # The digest of the bytes that just arrived. The seed context was chosen
    # when the digest was created (`Session#file_digest_seed`).
    private def finished_digest(digest : Checksum::Stream) : Bytes
      digest.final
    end

    private def apply_metadata(entry : FileEntry, path : String) : Nil
      return unless @options.dry_run.disabled?

      apply_owner(entry, path)
      File.chmod(path, (entry.mode & 0o7777).to_i) if @options.preserve_perms
      return unless @options.preserve_times

      stamp = stamp_of(entry)
      File.utime(stamp, stamp, path)
    end

    # The modification time an entry describes. From protocol 31 the field
    # carries nanoseconds as well, which `Time.unix` takes directly; below it
    # the count is zero and the stamp is the whole second the wire had.
    private def stamp_of(entry : FileEntry) : Time
      Time.unix_ns(entry.mtime.to_i64 * 1_000_000_000 + entry.mtime_nsec)
    end

    # Hands the file to the owner the sender named, ported from the
    # `fchownat()` block of `receive_apply()`. Only a superuser may give a
    # file away, so a non-root run never sets the uid; the group is set
    # whenever `-g` asked for it. A permission failure is not fatal: it means
    # this host cannot express the id, which the reference only warns about.
    private def apply_owner(entry : FileEntry, path : String) : Nil
      uid = if @options.preserve_uids && LibC.getuid.zero?
              entry.uid
            else
              NO_ID
            end
      gid = @options.preserve_gids ? entry.gid : NO_ID
      return if uid == NO_ID && gid == NO_ID

      status = LibC.lchown(path, uid, gid)
      return if status.zero?
      # A permission failure means this host cannot express the id, which the
      # reference only warns about.
      return if Errno.value == Errno::EPERM

      raise File::Error.new("Cannot change owner (errno #{Errno.value})", file: path)
    end

    # Sets the attributes the sender described on the directories of the
    # transfer, ported from `post_dir()`. They go last, once nothing is left
    # to write inside them, or a child would put the mtime back. A name that
    # is a symlink is the caller's business, not this: under `-K` it is a link
    # into the sink that the transfer does not own.
    private def apply_directory_metadata(list : FileList) : Nil
      return unless @options.dry_run.disabled?

      list.entries.each do |entry|
        next unless entry.directory?
        next if entry.name == "."
        # From protocol 30 a sender marks the directories it carries no content
        # for (`--no-implied-dirs`). They exist only so a name can reach
        # through them, so they keep the sink's own attributes.
        next if entry.implied_dir?

        path = path_for(entry)
        guard_parents!(entry.name)
        next unless File.directory?(path)
        next if File.symlink?(path)

        File.chmod(path, (entry.mode & 0o7777).to_i) if @options.preserve_perms
        next unless @options.preserve_times
        next if @options.omit_dir_times

        stamp = stamp_of(entry)
        File.utime(stamp, stamp, path)
      end
    end

    # Stamps the symlinks the sender described, which `File.utime` cannot do:
    # it follows the link and would set the target's time instead. rsync does
    # this whenever the receiving side can (`receiver_symlink_times`, which a
    # client receiver always is), and from protocol 31 the stamp carries the
    # sender's nanoseconds too.
    #
    # Only a name whose parents are all real directories below the sink is
    # stamped: the same walk `guard_parents!` does before a link is created. A
    # path reached through a link the sender planted could otherwise put a
    # timestamp outside the sink, which is the write this port refuses
    # everywhere else.
    private def apply_symlink_times(list : FileList) : Nil
      return unless @options.preserve_times
      return unless @options.dry_run.disabled?

      list.entries.each do |entry|
        next unless entry.symlink?

        path = path_for(entry)
        next unless File.symlink?(path)
        next unless parents_are_real?(entry.name)

        stamp = stamp_of(entry)
        times = uninitialized LibC::Timespec[2]
        times[0] = LibC::Timespec.new(tv_sec: stamp.to_unix, tv_nsec: stamp.nanosecond)
        times[1] = times[0]
        LibC.utimensat(LibC::AT_FDCWD, path, times, LibC::AT_SYMLINK_NOFOLLOW)
      end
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

    # Turns every follower of a hard-link group into a link to its leader.
    # openrsync does this once the transfer is done, so a leader that only
    # arrives during this run is already in place.
    #
    # Nothing is cleared before the leader is known to be there and to be a
    # regular file. A leader the transfer never wrote (`--ignore-non-existing`
    # skips one, and a group whose leader was skipped needs no link) would
    # otherwise leave the follower's own path unlinked and the link failing,
    # which lets a peer with `-H` erase any name it cares to call a follower.
    private def link_followers(links : HardLinks) : Nil
      return unless @options.dry_run.disabled?

      links.followers.each do |follower, leader|
        # A name cannot lead a group and follow it at once: linking it would
        # clear the leader's own path first and then fail on the link.
        next if follower == leader

        guard_parents!(follower)
        guard_parents!(leader)

        follower_path = path_for_name(follower)
        leader_path = path_for_name(leader)

        # The leader has to be a real file, not a link: this is `lstat()`, so a
        # link the peer made instead is not something to link to.
        leader_info = File.info?(leader_path, follow_symlinks: false)
        next unless leader_info && leader_info.file?

        follower_info = File.info?(follower_path, follow_symlinks: false)
        next if follower_info && follower_info.same_file?(leader_info)

        clear_for_link(follower_path)
        link_to_leader(leader_path, follower_path, follower, leader)
      end
    end

    # Links a follower to its leader, reporting a link that cannot be made as
    # the protocol error it is rather than letting a file error out of a
    # transfer the peer steered.
    private def link_to_leader(leader_path : String, follower_path : String,
                               follower : String, leader : String) : Nil
      File.link(leader_path, follower_path)
    rescue error : File::Error
      raise ProtocolError.new("#{follower}: cannot be linked to #{leader} (#{error.message})")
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

    private def path_for(entry : FileEntry) : String
      path_for_name(entry.name)
    end

    private def path_for_name(name : String) : String
      name == "." ? @sink : File.join(@sink, name)
    end
  end
end
