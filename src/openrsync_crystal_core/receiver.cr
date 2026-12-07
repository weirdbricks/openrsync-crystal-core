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

    # The rules that shape what the peer offers us. They go out before the
    # file list, so the sending peer never even lists what we protect.
    getter rules : Rules

    # The names a `--files-from` list asked for, which a pull hands to the
    # remote sender before the file list arrives.
    getter names : Array(FilesFrom::Name)?

    def initialize(@session : Session, @options : Options, @sink : String,
                   @rules : Rules = Rules.new, @names : Array(FilesFrom::Name)? = nil)
    end

    # Reads the file list and writes everything the sender offers.
    def run : Nil
      # The receiver always sends its filter rules first; an empty list is a
      # single zero, and stock rsync desyncs without it.
      @rules.write(@session.wire, Side::Receiver, @session.protocol,
        @options.del_excl)

      # A pull with --files-from sends the names while the list comes back,
      # so neither side can fill its pipe and block the other.
      forwarding = forward_names

      list = FileList.read(@session.wire, @options.flist_options)
      wait_for(forwarding)
      errors = @session.wire.read_int
      raise ProtocolError.new("peer reported #{errors} I/O errors") unless errors.zero?

      # The peer indexes files by their sorted position, so the order has to
      # match the sender's before any request goes out.
      list.sort_by_name!
      prepare_directories(list)
      prepare_links(list)

      # With -H the list says which names are one file: neither copy of the
      # bytes crosses the wire, and the rest of the group is linked to the
      # first name afterwards.
      links = @options.hard_links ? HardLinks.build(list) : nil

      # The scan runs up front whatever the timing: it needs the file list and
      # nothing else, so only the deletions themselves move. openrsync walks
      # each directory as it transfers it under --delete-during, which needs
      # the uploader's state machine; here that mode deletes afterwards, which
      # reaches the same entries and so the same result.
      deletions = @options.del.none? ? nil : Delete.scan(@sink, list, @rules, @options)
      Delete.apply(deletions, @options) if deletions && @options.del.deletes_first?

      requested = request_files(list, links)
      @session.wire.write_int(-1)

      requested.times do
        index = @session.wire.read_int
        entry = list.entries[index]?
        raise ProtocolError.new("peer answered unknown file index #{index}") unless entry

        receive_file(entry)
      end

      link_followers(links) if links
      Delete.apply(deletions, @options) if deletions && !@options.del.deletes_first?

      # The sender closes the first phase with its own marker, then waits for
      # ours; the second phase only redoes files that failed their check, so
      # there is nothing to ask for and it closes that phase immediately.
      expect_marker("the first phase")
      @session.wire.write_int(-1)
      expect_marker("the second phase")
      3.times { @session.wire.read_long } # sent, received, and total size
      @session.wire.write_int(-1)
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

        case verdict(entry)
        when Verdict::Skip
          next
        when Verdict::Same
          apply_metadata(entry, path_for(entry))
          next
        when Verdict::Transfer
          request(index, entry)
          count += 1
        end
      end
      count
    end

    private def request(index : Int32, entry : FileEntry) : Nil
      @session.wire.write_int(index)

      basis = basis_blocks(entry)
      @session.wire.write_bytes(basis.ack_bytes)
      basis.blks.each do |block|
        @session.wire.write_int(block.chksum_short.unsafe_as(Int32))
        @session.wire.write_bytes(block.chksum_long)
      end
    end

    # Strong-checksum bytes the first phase keeps, `CSUM_LENGTH_PHASE1`.
    PHASE_CSUM_SIZE = 2

    # The blocks of the copy already at the destination, or an empty set when
    # there is nothing to build on.
    private def basis_blocks(entry : FileEntry) : BlkSet
      path = path_for(entry)
      return empty_blocks unless File.file?(path)

      data = File.read(path).to_slice
      return empty_blocks if data.empty?

      BlockBuilder.build(data, @session.seed, block_size: @options.block_size.to_i32,
        csum: PHASE_CSUM_SIZE)
    end

    private def empty_blocks : BlkSet
      BlkSet.new(0, 0, 0, 0)
    end

    # What the receiver decides about one regular file, standing in for the
    # return codes `check_file()` hands back.
    private enum Verdict
      # The destination already matches; its attributes still follow.
      Same

      # The file is left alone completely: `--update`,
      # `--ignore-existing` or `--ignore-non-existing` ruled it out.
      Skip

      # Ask the sender for the file.
      Transfer
    end

    # The decision for one regular file, ported from `check_file()`: the
    # missing case first, then the options that rule a file out, then the
    # quick check.
    private def verdict(entry : FileEntry) : Verdict
      stat = File.info?(path_for(entry), follow_symlinks: false)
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
      Checksum.file(File.read(path_for(entry)).to_slice, nil) == entry.digest
    end

    private def receive_file(entry : FileEntry) : Nil
      # The sender echoes the 16-byte prologue it was sent; the checksums are
      # not repeated, only the geometry the tokens refer to.
      blocks = BlkSet.from_ack(@session.wire.read_bytes(BlkSet::ACK_SIZE))
      path = path_for(entry)
      basis = basis_bytes(path)
      temp = "#{path}.openrsync-#{::Process.pid}"

      begin
        digest = Checksum.file_stream(@session.seed)
        File.open(temp, "w") { |file| write_tokens(file, blocks, basis, digest, entry.name) }
        verify_digest(entry.name, digest.final)
        File.delete(path) if File.symlink?(path)
        File.rename(temp, path)
      ensure
        File.delete(temp) if File.file?(temp)
      end

      apply_metadata(entry, path)
    end

    # Reads the token stream into `file`, capitalising on the blocks the
    # receiver already has. A token above zero is a literal run, below zero it
    # points at one of the blocks just echoed.
    private def write_tokens(file : IO, blocks : BlkSet, basis : Bytes,
                             digest : MD4, name : String) : Nil
      loop do
        token = @session.wire.read_int
        break if token.zero?

        chunk = token > 0 ? @session.wire.read_bytes(token) : block_bytes(blocks, basis, -token - 1, name)
        digest.update(chunk)
        file.write(chunk)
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

      File.read(path).to_slice
    end

    private def verify_digest(name : String, actual : Bytes) : Nil
      expected = @session.wire.read_bytes(DIGEST_SIZE)
      return if actual == expected

      raise ProtocolError.new("#{name}: received data does not match the sender's checksum")
    end

    private def apply_metadata(entry : FileEntry, path : String) : Nil
      File.chmod(path, (entry.mode & 0o7777).to_i) if @options.preserve_perms
      return unless @options.preserve_times

      stamp = Time.unix(entry.mtime.to_i64)
      File.utime(stamp, stamp, path)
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
