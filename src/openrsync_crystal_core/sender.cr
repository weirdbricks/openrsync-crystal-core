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

    # Number of end-of-phase markers that close the transfer.
    MARKERS = 2

    # The rules that shape the file list. A client sender only has to forward
    # them when the peer will delete, because otherwise it never sees them.
    getter rules : Rules

    # The names a `--files-from` list asked for, relative to the single
    # source directory, or nil to send everything the sources hold.
    getter names : Array(FilesFrom::Name)?

    # What this role moved, for a caller that wants to report on it.
    getter stats : TransferStats

    # Where `--progress` lines go, or nil for no progress reporting.
    property progress : Progress?

    def initialize(@session : Session, @options : Options, @sources : Array(String),
                   @rules : Rules = Rules.new, @names : Array(FilesFrom::Name)? = nil)
      @stats = TransferStats.new
      @progress = nil
    end

    # Sends the file list and serves requests until the peer is done.
    def run : Nil
      # The peer throttles what it sends itself (the flag is on its command
      # line); this keeps our own writes under the same cap.
      @session.wire.bwlimit = @options.bwlimit
      send_rules
      nodes = local_nodes
      fill_identities(nodes)
      fill_digests(nodes)
      nodes.sort! { |a, b| FileList.compare_names(a.entry.name, b.entry.name) }

      @stats.count_list(nodes.map(&.entry))
      send_file_list(nodes)
      serve_requests(nodes)
      @stats.count_wire(@session.wire)
    end

    # What this side has to offer: an explicit name list is resolved against
    # the source directory, otherwise the sources are walked.
    private def local_nodes : Array(LocalTree::Node)
      names = @names
      follow = @options.link_following
      unless names
        return LocalTree.scan(@sources, @options.recursive, @rules, follow,
          @options.one_file_system > 0, relative: @options.relative,
          no_implied_dirs: @options.noimpdirs)
      end

      unless @sources.size == 1
        raise ArgumentError.new(
          "--files-from takes one source directory, got #{@sources.size}")
      end

      LocalTree.from_list(@sources.first, names, @options.recursive, @rules, follow,
        @options.one_file_system > 0)
    end

    # Hands the peer our rules so it can delete what they exclude, ported from
    # the preamble of openrsync `sender.c`: without --delete the list is only
    # needed locally, and --delete-excluded removes even the excluded files,
    # so the list is not sent either.
    private def send_rules : Nil
      return if @options.del == DeleteMode::None
      return if @options.del_excl

      @rules.write(@session.wire, Side::Sender, @session.protocol, @options.del_excl)
    end

    # `-H` carries each regular file's device and inode so the peer can group
    # the names that share one. Every regular file needs a real pair: the
    # reference groups by inode, and zero is a key it refuses.
    private def fill_identities(nodes : Array(LocalTree::Node)) : Nil
      return unless @options.hard_links

      follow = @options.link_following.enabled?
      nodes.each do |node|
        next unless node.entry.regular?

        # A followed link is known by its target's identity, which is what the
        # entry describes.
        device, inode = FileIdentity.of(node.path, follow: follow)
        node.entry.device = device
        node.entry.inode = inode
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

        digest = Checksum.file_stream(nil)
        Chunks.each(node.path) { |piece| digest.update(piece) }
        node.entry.digest = digest.final
      end
    end

    private def send_file_list(nodes : Array(LocalTree::Node)) : Nil
      list = FileList.new(nodes.map(&.entry))
      list.resolve_idents(@options.flist_options)

      before = @session.wire.total_write
      list.write(@session.wire, @options.flist_options)
      @stats.file_list_size = @session.wire.total_write - before

      # A count of I/O errors the receiver should know about; zero for now.
      @session.wire.write_int(0)
    end

    private def serve_requests(nodes : Array(LocalTree::Node)) : Nil
      markers = 0
      while markers < MARKERS
        index = @session.wire.read_int
        if index == -1
          markers += 1
          @session.wire.write_int(-1)
          next
        end

        # An index is a position in the list that was announced, and Crystal
        # would read a negative one from the end of the array: a peer could
        # ask for `-2` and be answered with a file it never named.
        unless index >= 0 && index < nodes.size
          raise ProtocolError.new("peer requested unknown file index #{index}")
        end

        answer(index, nodes[index])
      end

      tail = @session.wire.read_int
      raise ProtocolError.new("expected the end of the transfer, got #{tail}") unless tail == -1
    end

    private def answer(index : Int32, node : LocalTree::Node) : Nil
      unless node.entry.regular?
        raise ProtocolError.new("peer asked for #{node.entry.name}, which is not a regular file")
      end

      @stats.files_transferred += 1
      @stats.transferred_size += node.entry.size

      # The request is a block prologue followed by one checksum per block;
      # the echo must be byte-identical, so it is rebuilt from what was read.
      blocks = BlkSetReader.new(@session.wire, node.path).read
      data = Chunks.read(node.path)

      @session.wire.write_int(index)
      @session.wire.write_bytes(blocks.ack_bytes)
      send_tokens(blocks, data, node.path)
      @session.wire.write_bytes(Checksum.file(data, @session.seed))

      left = @stats.total_files - @stats.files_transferred
      @progress.try(&.update(node.entry.size, node.entry.size, true, left))
    end

    private def send_tokens(blocks : BlkSet, data : Bytes, path : String) : Nil
      if blocks.blksz.zero?
        # Nothing to match against: the whole file goes as one literal run.
        @stats.unmatched += data.size
        write_literals(data)
        @session.wire.write_int(0)
        return
      end

      matcher = BlkMatcher.new(blocks, data, @session.seed, path)
      loop do
        step = matcher.next_step
        write_literals(step.literal)
        @session.wire.write_int(step.token)
        break if step.terminator?
      end

      @stats.matched += matcher.matched
      @stats.unmatched += matcher.dirty
    end

    private def write_literals(data : Bytes) : Nil
      offset = 0
      while offset < data.size
        count = Math.min(MAX_LITERAL, data.size - offset)
        @session.wire.write_int(count)
        @session.wire.write_bytes(data[offset, count])
        offset += count
        Fiber.yield
      end
    end
  end
end
