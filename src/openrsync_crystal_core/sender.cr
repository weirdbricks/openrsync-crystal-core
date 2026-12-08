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

    # The digest that closes an answer whose source could not be read to the
    # end it was listed with. No received file can match it, so the peer asks
    # for that file again in the redo phase instead of writing a short copy.
    # openrsync's `sender_terminate_file()` sends the same zero word with its
    # first byte bumped to one for the same reason.
    MISMATCH_DIGEST = Bytes[1_u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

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
    getter errors : Int64

    # Where `--progress` lines go, or nil for no progress reporting.
    property progress : Progress?

    def initialize(@session : Session, @options : Options, @sources : Array(String),
                   @rules : Rules = Rules.new, @names : Array(FilesFrom::Name)? = nil)
      @stats = TransferStats.new
      @errors = 0_i64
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
      # The peer asks for files by position in the list it sorted, so this
      # side has to sort the same way or an index names the wrong file.
      nodes.sort! { |a, b| FileList.compare_entries(a.entry, b.entry, @session.protocol) }

      @stats.count_list(nodes.map(&.entry))
      send_file_list(nodes)
      serve_requests(nodes)
      @stats.count_wire(@session.wire)
    end

    # What this side has to offer: an explicit name list is resolved against
    # the source directory, otherwise the sources are walked. A source that
    # cannot be examined is left out of the list with an error counted, which
    # is what the reference records in `flist_gen()` and reports to the peer
    # as the io-error word below.
    private def local_nodes : Array(LocalTree::Node)
      names = @names
      follow = @options.link_following
      skipped = [] of String

      nodes =
        if names
          unless @sources.size == 1
            raise ArgumentError.new(
              "--files-from takes one source directory, got #{@sources.size}")
          end

          LocalTree.from_list(@sources.first, names, @options.recursive, @rules,
            follow, @options.one_file_system > 0, errors: skipped)
        else
          LocalTree.scan(@sources, @options.recursive, @rules, follow,
            @options.one_file_system > 0, relative: @options.relative,
            no_implied_dirs: @options.noimpdirs, errors: skipped)
        end

      @errors += skipped.size
      nodes
    end

    # Hands the peer our rules so it can delete what they exclude, ported from
    # the preamble of openrsync `sender.c`: without --delete the list is only
    # needed locally, and --delete-excluded removes even the excluded files,
    # so the list is not sent either. A protocol-29 peer is the exception:
    # rsync's `receiver_wants_list` counts a delete transfer there whether or
    # not anything is excluded, so both ends still exchange the empty list and
    # agree on where the file list starts.
    private def send_rules : Nil
      return if @options.del == DeleteMode::None
      return if @options.del_excl && @session.protocol < 29

      @rules.write(@session.wire, Side::Sender, @session.protocol, @options.del_excl)
    end

    # `-H` carries each regular file's device and inode so the peer can group
    # the names that share one. Every regular file needs a real pair: the
    # reference groups by inode, and zero is a key it refuses. The link count
    # is what says the name is one of a group at all, which the encoder reads
    # when the protocol has room for the flag; a name of a group of one is
    # left exactly as the walk described it.
    private def fill_identities(nodes : Array(LocalTree::Node)) : Nil
      return unless @options.hard_links

      follow = @options.link_following.enabled?
      nodes.each do |node|
        next unless node.entry.regular?

        # A followed link is known by its target's identity, which is what the
        # entry describes.
        device, inode, nlink = FileIdentity.group(node.path, follow: follow)
        node.entry.device = device
        node.entry.inode = inode
        node.entry.nlink = nlink
        node.entry.hard_linked = nlink > 1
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

        digest = Checksum.file_stream(nil, checksum_algorithm)
        Chunks.each(node.path) { |piece| digest.update(piece) }
        node.entry.digest = digest.final
      end
    end

    # Sends the list, the word that closes it and the id lists, then the error
    # report. The list is missing every entry the walk could not read, and the
    # report is where the peer is told so: the reference sets it from
    # `total_errors` right here, before the first request is served. It is a
    # flag rather than the count, `IOERR_GENERAL`, because stock rsync reads
    # the word as a bitmask of its own `IOERR_*` bits, where 2 means "files
    # vanished" and settles its exit code. Below protocol 30 the word follows
    # the id lists; from 30 it rides in the closing marker when the peer
    # announced the `f` capability. Errors met while answering come too late to
    # travel and stay in `#errors` for the caller.
    private def send_file_list(nodes : Array(LocalTree::Node)) : Nil
      list = FileList.new(nodes.map(&.entry))
      list.resolve_idents(flist_options)

      before = @session.wire.total_write
      error_flag = @errors.zero? ? 0 : 1
      list.write(@session.wire, flist_options, error_flag)
      # Below protocol 30 the count is a word of its own after the id lists.
      @session.wire.write_int(error_flag) if @session.protocol < 30
      @stats.file_list_size = @session.wire.total_write - before
    end

    # What shapes the list: the negotiated protocol plus the `f` capability
    # for the closing marker and the varint flag word when it was negotiated.
    private def flist_options : FileList::Options
      @options.flist_options(@session.protocol, @session.safe_flist?,
        @session.varint_flist_flags?)
    end

    private def serve_requests(nodes : Array(LocalTree::Node)) : Nil
      markers = 0
      needed = markers_needed
      while markers < needed
        index = read_request_index
        if index == Wire::NDX_DONE
          markers += 1
          @session.wire.write_ndx(Wire::NDX_DONE, @session.protocol)
          next
        end

        # Below 29 a request says nothing but the index: every one of them is
        # a file to send, and no flags travel either way.
        flags = ITEM_TRANSFER
        if @session.protocol >= 29
          flags = read_request_attrs
          # A protocol-29 peer keeps the pipe alive by naming the index just
          # past the list with nothing but the new-file bit set. It is not a
          # request and has no answer.
          next if index == nodes.size && flags == ITEM_IS_NEW
        end

        # An index is a position in the list that was announced, and Crystal
        # would read a negative one from the end of the array: a peer could
        # ask for `-2` and be answered with a file it never named.
        unless index >= 0 && index < nodes.size
          raise ProtocolError.new("peer requested unknown file index #{index}")
        end

        if (flags & ITEM_TRANSFER).zero?
          # Every item the peer names is answered, even the ones it is not
          # sending data for: its report reads what happened to a directory or
          # a link from this side's answer (`write_ndx_and_attrs`).
          write_answer_attrs(index, flags) if @session.protocol >= 29
          next
        end

        answer(index, nodes[index], flags)
      end

      # The receiver's goodbye: the marker that follows the last round is read
      # and left unanswered, and from protocol 31 it is a second one (the round
      # added above was the first of the pair).
      tail = read_request_index
      unless tail == Wire::NDX_DONE
        raise ProtocolError.new("expected the end of the transfer, got #{tail}")
      end
      read_block_stats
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
    # generator removed before the marker that closes its round.
    private def read_request_index : Int32
      loop do
        index = @session.wire.read_ndx(@session.protocol)
        return index unless index == Wire::NDX_DEL_STATS

        @stats.read_delete_stats(@session.wire)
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
    # naming it, neither of which changes what this side sends, since the
    # block checksums arrived with the request.
    private def read_request_attrs : UInt16
      flags = @session.wire.read_short
      @session.wire.read_byte unless (flags & ITEM_BASIS_TYPE_FOLLOWS).zero?
      @session.wire.read_vstring unless (flags & ITEM_XNAME_FOLLOWS).zero?
      flags
    rescue IO::EOFError
      raise ProtocolError.new("peer stopped asking in the middle of a request")
    end

    # The change flags an answer carries at protocol 29. The two fields they
    # can promise are cleared, because this side sends whole files: a basis it
    # never used must not be named.
    private def write_answer_attrs(index : Int32, flags : UInt16) : Nil
      @session.wire.write_ndx(index, @session.protocol)
      @session.wire.write_short(flags & ~(ITEM_BASIS_TYPE_FOLLOWS | ITEM_XNAME_FOLLOWS))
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
    private def answer(index : Int32, node : LocalTree::Node, flags : UInt16 = 0_u16) : Nil
      unless node.entry.regular?
        raise ProtocolError.new("peer asked for #{node.entry.name}, which is not a regular file")
      end

      # The request is a block prologue followed by one checksum per block;
      # the echo must be byte-identical, so it is rebuilt from what was read.
      blocks = BlkSetReader.new(@session.wire, node.path).read

      # Opened before the answer begins, so a source this side cannot read is
      # still a skip rather than half an answer on the wire.
      reader = open_source(node)
      unless reader
        @errors += 1
        return
      end

      begin
        @stats.files_transferred += 1
        @stats.transferred_size += node.entry.size

        if @session.protocol >= 29
          write_answer_attrs(index, flags)
        else
          @session.wire.write_ndx(index, @session.protocol)
        end
        @session.wire.write_bytes(blocks.ack_bytes)

        # The file is walked through a window rather than read into an image,
        # so a source at or above 2 GiB goes out like any other. The reader
        # was opened above and outlives this block, which is why the digest
        # pass below opens the file a second time.
        @session.wire.write_bytes(answered_digest(blocks, reader, node.path))
      ensure
        reader.close
      end

      left = @stats.total_files - @stats.files_transferred
      @progress.try(&.update(node.entry.size, node.entry.size, true, left))
    end

    # The source opened for the answer, or nil when it is no longer the file
    # the list described and so cannot be sent as it was described.
    #
    # A source that changed size since the walk is refused rather than sent:
    # the peer asked on the strength of the listed size, its receiver's length
    # check is exact, and the window this side reads through is bounded by the
    # size the file has now. openrsync re-maps whatever it finds and streams
    # that, which describes an entry the peer was never offered; here the
    # entry is counted instead.
    private def open_source(node : LocalTree::Node) : Chunks::Reader?
      reader = Chunks::Reader.new(node.path)
      return reader if reader.size == node.entry.size

      reader.close
      nil
    rescue File::Error
      nil
    end

    # The whole-file digest that closes an answer, over the file the tokens
    # came from.
    #
    # openrsync hashes the mmap it just matched against, so the digest costs
    # it nothing beyond the walk. Here the walk reads a window, which leaves
    # the digest its own pass over the file: computing it inside the walk
    # would put the hash of a literal run into a scan that has not found the
    # run yet. The pass streams, so the second read is the same bounded cost
    # as the first.
    private def file_digest(path : String) : Bytes
      digest = Checksum.file_stream(@session.checksum_seed, checksum_algorithm)
      Chunks.each(path) { |piece| digest.update(piece) }
      digest.final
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
                                path : String) : Bytes
      if send_tokens(blocks, reader, path)
        begin
          return file_digest(path)
        rescue File::Error
          # The file vanished for the digest pass, after its data had gone.
        end
      end

      @errors += 1
      MISMATCH_DIGEST
    end

    # Writes the token stream that rebuilds the file, and reports whether the
    # source was read to the end it was listed with.
    private def send_tokens(blocks : BlkSet, reader : Chunks::Reader, path : String) : Bool
      # One piece of the file at a time: the only image a sender holds is the
      # run it is writing right now, whatever the file's size. A compressed
      # transfer writes through an encoder, which sees the same runs and names
      # the same blocks.
      buffer = Bytes.new(MAX_LITERAL)
      writer = compressed_writer
      # Only a codec that keeps matched data in its dictionary asks for the
      # block bytes, so the read and its buffer exist only for those methods.
      matched_buffer = if writer.try(&.wants_matched_bytes?)
                         Bytes.new(Math.max(blocks.len, 1))
                       end

      begin
        if blocks.blksz.zero?
          # Nothing to match against: the whole file goes as one literal run.
          @stats.unmatched += reader.size
          write_literals(reader, 0_i64, reader.size, buffer, writer)
          end_stream(writer)
          return true
        end

        matcher = BlkMatcher.new(blocks, BlkSource::FromFile.new(reader, blocks.len),
          @session.block_seed, path, checksum_algorithm, @session.block_seed_first?)
        loop do
          step = matcher.next_step
          write_literals(reader, step.literal_offset, step.literal_size, buffer, writer)
          break if step.terminator?

          # The step's token is `-(index + 1)`, and the terminator, whose token
          # is zero, has already left the loop. A codec that wants the matched
          # bytes reads them where the matcher found them, which is the end of
          # the literal run rather than the block's own position in the source:
          # a delta match is found wherever the data sits.
          index = -(step.token + 1)
          matched = if target = matched_buffer
                      length = block_length(blocks, index)
                      read = reader.read(step.literal_offset + step.literal_size,
                        target[0, length])
                      if read < length
                        raise SourceShrank.new(
                          "#{path}: matched block ended before its data was read")
                      end

                      target[0, length]
                    end
          token(index, matched, writer)
        end

        @stats.matched += matcher.matched
        @stats.unmatched += matcher.dirty
        end_stream(writer)
        true
      rescue SourceShrank
        # The peer is waiting for the token that ends this file's stream before
        # the digest; sending it keeps the answer readable, and the digest that
        # follows is what tells the peer the file did not arrive.
        end_stream(writer)
        false
      ensure
        writer.try(&.close)
      end
    end

    # The encoder a compressed transfer writes through, or nil for a plain one.
    # Every compressing session has settled on a method, so the zlibx branch is
    # what remains after the ones with a codec of their own.
    private def compressed_writer : TokenSink?
      case @session.compression
      when .zstd?
        ZstdTokenWriter.new(@session.zstd_encoder)
      when .lz4?
        Lz4TokenWriter.new(@session.wire)
      when .zlib?
        TokenWriter.new(@session.wire, @session.compression_level,
          protocol: @session.protocol, legacy: true)
      when .zlibx?
        TokenWriter.new(@session.wire, @session.compression_level,
          protocol: @session.protocol)
      end
    end

    # The length of block `index`, which is the last block's remainder when it
    # has one.
    private def block_length(blocks : BlkSet, index : Int32) : Int32
      index == blocks.blksz - 1 && blocks.rem > 0 ? blocks.rem : blocks.len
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
                               buffer : Bytes, writer : TokenSink?) : Nil
      written = 0_i64
      while written < size
        count = Math.min(buffer.size.to_i64, size - written).to_i32
        read = reader.read(offset + written, buffer[0, count])
        if read < count
          raise SourceShrank.new("#{reader.path}: file ended before its data was sent")
        end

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
