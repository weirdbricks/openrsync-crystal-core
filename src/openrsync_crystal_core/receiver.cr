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

    def initialize(@session : Session, @options : Options, @sink : String,
                   @rules : Rules = Rules.new, @names : Array(FilesFrom::Name)? = nil)
      @stats = TransferStats.new
      @progress = nil
      @itemize_io = nil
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
      list = FileList.read(@session.wire, @options.flist_options)
      @stats.file_list_size = @session.wire.total_read - before
      @stats.count_list(list.entries)
      wait_for(forwarding)
      errors = @session.wire.read_int
      raise ProtocolError.new("peer reported #{errors} I/O errors") unless errors.zero?

      # The peer indexes files by their sorted position, so the order has to
      # match the sender's before any request goes out.
      list.sort_by_name!
      list.assign_idents(@options.flist_options)

      # With -H the list says which names are one file: neither copy of the
      # bytes crosses the wire, and the rest of the group is linked to the
      # first name afterwards.
      links = @options.hard_links ? HardLinks.build(list) : nil

      create_implied_dirs(list)
      report_items(list, links)
      prepare_directories(list)
      prepare_links(list)

      # The scan runs up front whatever the timing: it needs the file list and
      # nothing else, so only the deletions themselves move. openrsync walks
      # each directory as it transfers it under --delete-during, which needs
      # the uploader's state machine; here that mode deletes afterwards, which
      # reaches the same entries and so the same result.
      deletions = @options.del.none? ? nil : Delete.scan(@sink, list, @rules, @options)
      Delete.apply(deletions, @options, @itemize_io) if deletions && @options.del.deletes_first?

      requested = request_files(list, links)
      @session.wire.write_int(-1)

      failed = collect_files(list, requested)

      Delete.apply(deletions, @options, @itemize_io) if deletions && !@options.del.deletes_first?

      # The sender closes the first phase with its own marker. A file whose
      # bytes did not match its digest is asked for again in the second phase,
      # which has nothing else to do; the hard links are made once nothing
      # else is going to rewrite a leader.
      expect_marker("the first phase")
      redo_files(list, failed)
      link_followers(links) if links
      apply_directory_metadata(list)
      @session.wire.write_int(-1)
      expect_marker("the second phase")
      read_peer_stats
      @session.wire.write_int(-1)
      @stats.count_wire(@session.wire)
    end

    # The sending side closes with how much it wrote, how much it read and the
    # size of the whole transfer, ported from `sess_stats_send()`. Only a
    # server sends them, which at this protocol means the sender of a pull.
    private def read_peer_stats : Nil
      @stats.peer_sent = @session.wire.read_long
      @stats.peer_received = @session.wire.read_long
      @session.wire.read_long # the sender's own total size
    end

    # Reads one answer per request the sender was sent, and reports the
    # indexes whose bytes did not survive their checksum.
    private def collect_files(list : FileList, count : Int32) : Array(Int32)
      failed = [] of Int32
      count.times do
        index = @session.wire.read_int
        entry = list.entries[index]?
        raise ProtocolError.new("peer answered unknown file index #{index}") unless entry

        failed << index unless receive_file(entry)
      end
      failed
    end

    # Asks for the files that failed their checksum a second time, ported
    # from the redo phase of openrsync's `receiver.c`. The second request
    # carries the full-length strong checksums, since the short ones the first
    # pass traded for speed already let a bad file through.
    private def redo_files(list : FileList, failed : Array(Int32)) : Nil
      return if failed.empty?

      failed.each { |index| request(index, list.entries[index], FULL_CSUM_SIZE) }
      @session.wire.write_int(-1)

      failed.each do |index|
        answer = @session.wire.read_int
        unless answer == index
          raise ProtocolError.new("peer answered #{answer} where the redo of #{index} was asked for")
        end

        entry = list.entries[index]
        next if receive_file(entry)

        raise ProtocolError.new("#{entry.name}: received data does not match the sender's checksum")
      end
    end

    # Starts writing the name list to the peer and returns the channel that
    # reports how it went, or nil when there is no list to forward.
    private def forward_names : Channel(Exception?)?
      names = @names
      return unless names

      data = names_bytes(names)
      written = Channel(Exception?).new(1)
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

    private def wait_for(written : Channel(Exception?)?) : Nil
      return unless written

      if exception = written.receive
        raise exception
      end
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

    private def expect_marker(what : String) : Nil
      marker = @session.wire.read_int
      return if marker == -1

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

        parent = File.dirname(path_for(entry))
        next if parent == @sink || parent == "."
        # Nothing outside the sink is ours to create.
        next unless parent.starts_with?("#{@sink}/")

        Dir.mkdir_p(parent, 0o755)
      end
    end

    # Prints the `-i` line for every entry the sink does not already hold as
    # the sender described it, comparing the state before anything is written.
    # The sending side of a push has no such state to compare, so it has
    # nothing to itemize.
    private def report_items(list : FileList, links : HardLinks?) : Nil
      io = @itemize_io
      return unless io

      list.entries.each do |entry|
        next if entry.directory? && entry.name == "."

        path = path_for(entry)
        stat = File.info?(path, follow_symlinks: false)
        # A follower of a hard-link group has no data of its own to move: the
        # name is linked to its leader at the end, which is what `h` says.
        follower = links.try(&.follows?(entry.name)) || false
        moved = entry.regular? && !follower && verdict(entry, stat).transfer?
        flags = item_flags(entry, stat, moved, path, follower)
        next unless flags.changed?(entry.mode)

        io.puts "#{flags.render(entry.mode)} #{entry.name}#{entry.directory? ? "/" : ""}"
      end
    end

    # What changed about one entry, from the sink's current state against what
    # the sender described, ported from `itemize()` in rsync's `generator.c`.
    private def item_flags(entry : FileEntry, stat : File::Info?, moved : Bool,
                           path : String, follower : Bool) : Itemized
      times = @options.preserve_times
      if stat.nil?
        # A new file came from the peer, so it is a transfer; a new directory
        # or link was made here, so it is a local change.
        return Itemized.new(new_file: true, transfer: moved, local_change: !moved,
          hard_link: follower, preserving_times: times)
      end

      Itemized.new(
        hard_link: follower,
        local_change: !follower && entry.symlink? && link_moved?(path, entry),
        transfer: moved,
        checksum: moved && @options.checksum,
        size: entry.regular? && stat.size != entry.size,
        time: times && stat.modification_time.to_unix.to_u32 != entry.mtime,
        perms: @options.preserve_perms &&
               (entry.mode & 0o7777).to_i != stat.permissions.value.to_i,
        owner: @options.preserve_uids && stat.owner_id.to_u32 != entry.uid,
        group: @options.preserve_gids && stat.group_id.to_u32 != entry.gid,
        preserving_times: times,
      )
    end

    # Whether the link at `path` has to be replaced to name the sender's
    # target.
    private def link_moved?(path : String, entry : FileEntry) : Bool
      return true unless File.symlink?(path)

      File.readlink(path) != entry.link
    rescue File::Error
      true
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

      inside_sink?(path)
    end

    # Whether `path` resolves to the sink or below it. The sink is resolved
    # too, since a relative one is perfectly normal.
    private def inside_sink?(path : String) : Bool
      resolved = File.realpath(path)
      root = File.realpath(@sink)
      resolved == root || resolved.starts_with?("#{root}/")
    rescue File::Error
      false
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
        File.delete(path) if File.symlink?(path) || File.file?(path)
        File.symlink(target, path)
      end
    end

    # Asks for every regular file that is missing or differs, and returns how
    # many requests were sent so the answers can be collected.
    #
    # A copy that already matches is left as it is but still gets the
    # attributes the transfer asked for, which is what the reference does
    # with its "up to date" outcome; a file one of the skip options rules out
    # is left completely alone.
    private def request_files(list : FileList, links : HardLinks?) : Int32
      count = 0
      list.entries.each_with_index do |entry, index|
        next unless entry.regular?
        next if links.try(&.follows?(entry.name))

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
          count += 1
        end
      end
      count
    end

    private def request(index : Int32, entry : FileEntry, csum : Int32 = PHASE_CSUM_SIZE) : Nil
      @session.wire.write_int(index)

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
    private def basis_blocks(entry : FileEntry, csum : Int32) : BlkSet
      path = path_for(entry)
      return empty_blocks unless File.file?(path)

      data = Chunks.read(path)
      return empty_blocks if data.empty?

      BlockBuilder.build(data, @session.seed, block_size: @options.block_size.to_i32,
        csum: csum)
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
    # quick check.
    private def verdict(entry : FileEntry, stat : File::Info?) : Verdict
      if stat.nil?
        return @options.ignore_non_existing ? Verdict::Skip : Verdict::Transfer
      end
      return Verdict::Skip if @options.update && newer?(stat, entry)
      return Verdict::Skip if @options.ignore_existing
      return Verdict::Transfer unless stat.file?

      quick_check(entry, stat) ? Verdict::Same : Verdict::Transfer
    end

    # Whether the destination file matches what the sender described: the
    # size comes first, then `--size-only`, then the digest that `--checksum`
    # put in the list, then the timestamp. A digest or size-only match is
    # final, even under `--ignore-times`, and under `--checksum` a size that
    # differs settles it without hashing anything.
    private def quick_check(entry : FileEntry, stat : File::Info) : Bool
      return false if stat.size != entry.size
      return true if @options.size_only
      return digest_matches?(entry) if @options.checksum
      return false if @options.ignore_times

      stat.modification_time.to_unix.to_u32 == entry.mtime
    end

    # Whether the destination copy is newer than the sender's: `--update`
    # keeps it.
    private def newer?(stat : File::Info, entry : FileEntry) : Bool
      stat.modification_time.to_unix > entry.mtime.to_i64
    end

    # Whether the copy at the destination holds the digest the sender listed.
    # That digest is the seedless whole-file MD4, unlike the seeded digest
    # that follows every received file.
    private def digest_matches?(entry : FileEntry) : Bool
      digest = Checksum.file_stream(nil)
      Chunks.each(path_for(entry)) { |piece| digest.update(piece) }
      digest.final == entry.digest
    end

    # Rebuilds one file from the sender's token stream and reports whether it
    # arrived intact. A file that fails its checksum is dropped rather than
    # written: the redo phase asks for it again.
    private def receive_file(entry : FileEntry) : Bool
      # The sender echoes the 16-byte prologue it was sent; the checksums are
      # not repeated, only the geometry the tokens refer to.
      blocks = BlkSet.from_ack(@session.wire.read_bytes(BlkSet::ACK_SIZE))
      path = path_for(entry)
      basis = basis_bytes(path)
      digest = Checksum.file_stream(@session.seed)

      # A dry run reads the data so the stream stays in step and then drops
      # it: nothing on disk changes.
      unless @options.dry_run.disabled?
        write_tokens(Discard.new, blocks, basis, digest, entry.name)
        return matches_digest?(digest.final)
      end

      temp, file = open_temp(path)

      begin
        writer = SparseWriter.new(file, @options.sparse ? hole_size(file) : 0_i64)
        write_tokens(writer, blocks, basis, digest, entry.name)
        writer.finish(entry.size)
        file.close
        intact = matches_digest?(digest.final)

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
    end

    # The sink a dry run's bytes go to: they are counted and thrown away.
    private class Discard
      def write(chunk : Bytes) : Nil
      end

      def finish(size : Int64) : Nil
      end
    end

    # Creates the file the received bytes are built in, beside the target so
    # that the rename into place stays atomic. The name is random and the
    # create is exclusive, so a peer that pre-created a file or a link there
    # cannot make this write somewhere else; that is what openrsync's
    # `mkstempat()` guards against.
    private def open_temp(path : String) : {String, File}
      loop do
        name = "#{path}.openrsync.#{Random::Secure.hex(8)}"
        fd = LibC.open(name, LibC::O_WRONLY | LibC::O_CREAT | LibC::O_EXCL, 0o600)
        if fd < 0
          next if Errno.value == Errno::EEXIST

          raise File::Error.new("Cannot create #{name} (errno #{Errno.value})",
            file: name)
        end

        LibC.close(fd)
        return {name, File.open(name, "w", 0o600)}
      end
    end

    # The filesystem's preferred block size, which is the shortest run of
    # zeros worth leaving as a hole. openrsync takes it from `fstat()` and
    # then from `fpathconf()`; on Linux the second has nothing to say.
    private def hole_size(file : File) : Int64
      stat = LibC::Stat.new
      return 0_i64 unless LibC.fstat(file.fd, pointerof(stat)).zero?

      stat.st_blksize.to_i64
    end

    # Reads the token stream into `writer`, capitalising on the blocks the
    # receiver already has. A token above zero is a literal run, below zero it
    # points at one of the blocks just echoed.
    private def write_tokens(writer : SparseWriter | Discard, blocks : BlkSet, basis : Bytes,
                             digest : MD4, name : String) : Nil
      loop do
        token = @session.wire.read_int
        break if token.zero?

        chunk = token > 0 ? @session.wire.read_bytes(token) : block_bytes(blocks, basis, -token - 1, name)
        if token > 0
          @stats.unmatched += chunk.size
        else
          @stats.matched += chunk.size
        end
        digest.update(chunk)
        Chunks.each_piece(chunk) { |piece| writer.write(piece) }
      end
    end

    private def block_bytes(blocks : BlkSet, basis : Bytes, index : Int32,
                            name : String) : Bytes
      unless index >= 0 && index < blocks.blksz
        raise ProtocolError.new("#{name}: token refers to a block that was never offered")
      end

      length = index == blocks.blksz - 1 && blocks.rem > 0 ? blocks.rem : blocks.len
      offset = index.to_i64 * blocks.len
      if offset + length > basis.size
        raise ProtocolError.new("#{name}: block #{index} lies outside the local copy")
      end

      basis[offset.to_i, length]
    end

    # The destination's current contents, which delta tokens copy from.
    private def basis_bytes(path : String) : Bytes
      return Bytes.empty unless File.file?(path)
      return Bytes.empty if File.symlink?(path)

      Chunks.read(path)
    end

    private def matches_digest?(actual : Bytes) : Bool
      actual == @session.wire.read_bytes(DIGEST_SIZE)
    end

    private def apply_metadata(entry : FileEntry, path : String) : Nil
      return unless @options.dry_run.disabled?

      apply_owner(entry, path)
      File.chmod(path, (entry.mode & 0o7777).to_i) if @options.preserve_perms
      return unless @options.preserve_times

      stamp = Time.unix(entry.mtime.to_i64)
      File.utime(stamp, stamp, path)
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

        path = path_for(entry)
        next unless File.directory?(path)
        next if File.symlink?(path)

        File.chmod(path, (entry.mode & 0o7777).to_i) if @options.preserve_perms
        next unless @options.preserve_times
        next if @options.omit_dir_times

        stamp = Time.unix(entry.mtime.to_i64)
        File.utime(stamp, stamp, path)
      end
    end

    # Turns every follower of a hard-link group into a link to its leader.
    # openrsync does this once the transfer is done, so a leader that only
    # arrives during this run is already in place.
    private def link_followers(links : HardLinks) : Nil
      return unless @options.dry_run.disabled?

      links.followers.each do |follower, leader|
        follower_path = path_for_name(follower)
        leader_path = path_for_name(leader)

        leader_info = File.info?(leader_path)
        follower_info = File.info?(follower_path, follow_symlinks: false)
        next if leader_info && follower_info && follower_info.same_file?(leader_info)

        clear_for_link(follower_path)
        File.link(leader_path, follower_path)
      end
    end

    # Empties the follower's name so the link can take it: openrsync unlinks
    # the path first, and removes a directory only when it is empty.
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
