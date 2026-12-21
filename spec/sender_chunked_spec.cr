require "./spec_helper"
require "file_utils"

# The sending side of a chunked transfer, driven by a receiver written by hand.
#
# The subject here is the loop rather than the bytes: how many rounds a chunked
# transfer costs, when the sender's phase counter moves on, whether the walk
# pauses at its lookahead, and how a request names an entry in a list that is
# still being written. A failure in this file says which of those broke,
# without a stock peer and without a network.
class SenderChunkedTest < Minitest::Test
  SEED = 0x1234_5678

  # How long a hermetic transfer may take before the spec calls it wedged.
  PATIENCE = 20.seconds

  # The rounds a single list costs: two below protocol 29, and the
  # delay-updates round of 29 plus the deletion round of 31 above it. A chunked
  # transfer costs one more per chunk it holds, less one, because the round
  # that retires the last chunk is the first of these.
  MARKERS_31 = 4
  MARKERS_30 = 3

  # The options a pushing sender is built with: recursive with times, modes and
  # owners kept, which is what makes a chunked list eligible at all.
  private def sender_options(del : OpenRsyncCrystalCore::DeleteMode = OpenRsyncCrystalCore::DeleteMode::None,
                             dry_run : OpenRsyncCrystalCore::DryRun = OpenRsyncCrystalCore::DryRun::Disabled) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, preserve_uids: true, preserve_gids: true, del: del,
      dry_run: dry_run)
  end

  # A source tree of `dirs` directories of `files` files each, each file
  # holding its own name so a mis-sent one is visible.
  private def with_tree(dirs : Int32 = 3, files : Int32 = 2, &)
    root = File.join(Dir.tempdir, "openrsync-sender-chunks-#{Random::Secure.hex(4)}")
    source = File.join(root, "source")
    Dir.mkdir_p(source)
    begin
      dirs.times do |dir|
        path = File.join(source, "d#{dir}")
        Dir.mkdir_p(path)
        files.times { |file| File.write(File.join(path, "f#{file}.txt"), "content #{dir} #{file}\n") }
      end
      yield source
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # One transfer: the sender runs in a fiber while this one plays its peer. The
  # handshake is settled here rather than by `Handshake`, because a hermetic
  # peer has no versions to exchange: what matters is the state the two sides
  # would have agreed on.
  private def with_transfer(source : String, protocol : Int32 = 31,
                            options : OpenRsyncCrystalCore::Options? = nil,
                            slash : Bool = true, server : Bool = false,
                            sources : Array(String)? = nil,
                            names : Array(OpenRsyncCrystalCore::FilesFrom::Name)? = nil,
                            listing : IO? = nil, chunked : Bool = true, &)
    transfer = options || sender_options
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      Wire.new(SpecDuplex.new(ours_in, ours_out)),
      local_version: protocol, inc_recurse_requested: chunked)
    session.negotiate(protocol, SEED)
    # A protocol-27 peer has no flag word to announce: the layout below 30 is
    # one list with nothing to settle about it.
    if protocol >= 30
      flags = OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST
      flags |= OpenRsyncCrystalCore::CompatFlags::INC_RECURSE if chunked
      session.negotiate_flags(flags)
    end
    session.seed = SEED

    named = sources || [slash ? "#{source}/" : source]
    sender = OpenRsyncCrystalCore::Sender.new(session, transfer, named,
      names: names, server: server)
    sender.listing_io = listing if listing
    done = Channel(Exception?).new(1)
    spawn do
      sender.run
      done.send(nil)
    rescue error
      done.send(error)
    end

    peer = Wire.new(SpecDuplex.new(peer_in, peer_out))
    begin
      yield sender, transfer, peer, done
    ensure
      peer_in.close rescue nil
      peer_out.close rescue nil
      ours_in.close rescue nil
      ours_out.close rescue nil
    end
  end

  # The receiving side's reader for the stream, built from the same options the
  # sender wrote it under: the two sides have to agree on every field, which is
  # what `Options#flist_options` is for.
  private def chunks_reader(transfer : OpenRsyncCrystalCore::Options,
                            protocol : Int32 = 31) : OpenRsyncCrystalCore::FileChunks
    OpenRsyncCrystalCore::FileChunks.new(
      transfer.flist_options(protocol, protocol >= 31, false),
      OpenRsyncCrystalCore::FileChunks::MAX_ENTRIES,
      OpenRsyncCrystalCore::FileChunks::MAX_NAME_BYTES)
  end

  # One index of the stream, doing what a receiving side does with it, and
  # reporting whether it was the marker that ends a round.
  private def read_one(peer : OpenRsyncCrystalCore::Wire,
                       chunks : OpenRsyncCrystalCore::FileChunks,
                       protocol : Int32 = 31) : Bool
    index = peer.read_ndx(protocol)
    case index
    when Wire::NDX_DONE
      return true
    when Wire::NDX_FLIST_EOF
      chunks.eof!
    else
      unless Wire.flist_chunk?(index)
        raise "unexpected index #{index} in a round"
      end

      chunks.read_marked_chunk(peer, index)
    end
    false
  end

  # Everything the sender wrote before it started reading: the rest of the
  # chunks and the end of the walk.
  private def drain_chunks(peer : OpenRsyncCrystalCore::Wire,
                           chunks : OpenRsyncCrystalCore::FileChunks,
                           protocol : Int32 = 31) : Nil
    until chunks.eof?
      read_one(peer, chunks, protocol)
    end
  end

  # Answers every round the transfer costs and reads whatever chunks arrive in
  # between, then sends the goodbye and waits for the sender to finish.
  #
  # How many rounds that is is the claim under test, so it is written down
  # rather than discovered: `(chunks - 1) + MARKERS`, because the round that
  # retires the last chunk *is* the first phase's.
  private def answer_all(peer : OpenRsyncCrystalCore::Wire,
                         chunks : OpenRsyncCrystalCore::FileChunks,
                         done : Channel(Exception?), needed : Int32,
                         protocol : Int32 = 31, answered : Int32 = 0) : Int32
    rounds = answered
    until chunks.eof? && rounds >= (chunks.chunks.size - 1) + needed
      peer.write_ndx(Wire::NDX_DONE, protocol)
      peer.flush
      loop do
        break if read_one(peer, chunks, protocol)
      end
      rounds += 1
    end

    # The goodbye: one more marker, which the sender reads and leaves alone.
    peer.write_ndx(Wire::NDX_DONE, protocol)
    peer.flush
    error = select
    when value = done.receive
      value
    when timeout(PATIENCE)
      raise "the sender never finished"
    end
    raise error if error

    rounds
  end

  # A chunked transfer costs one round per chunk it holds and then its phases.
  # A sender that counted a phase round per chunk would answer more, and one
  # that counted a chunk per phase would hang here.
  def test_one_round_per_chunk_and_then_the_phases
    with_tree do |source|
      with_transfer(source) do |sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)

        rounds = answer_all(peer, chunks, done, MARKERS_31)
        # Chunk one plus one per directory of the tree, and `(4 - 1) + 4`
        # rounds: three retirements that leave the phase alone, the one that
        # moves it on, and the three phases left.
        assert_equal 4, chunks.chunks.size
        assert_equal 4, sender.chunks_written
        assert_equal 7, rounds
      end
    end
  end

  # The same count at protocol 30, where a single list costs three markers
  # rather than four.
  def test_one_round_per_chunk_at_protocol_30
    with_tree do |source|
      with_transfer(source, protocol: 30) do |_sender, transfer, peer, done|
        chunks = chunks_reader(transfer, 30)
        chunks.read_chunk(peer)

        assert_equal 6, answer_all(peer, chunks, done, MARKERS_30, 30)
      end
    end
  end

  # A request names an entry by its wire index in the one space every chunk
  # shares, so a file in the last chunk is served from the same stream the
  # earlier chunks came from.
  def test_a_request_names_an_entry_of_a_later_chunk
    with_tree(dirs: 2, files: 1) do |source|
      with_transfer(source) do |_sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)
        drain_chunks(peer, chunks)

        target = chunks.entries.find! { |entry| entry.name == "d1/f0.txt" }
        # A whole-file request: the index, the transfer bit, and a block
        # prologue of no blocks, which is what a receiver with no basis sends.
        peer.write_ndx(target.wire_index, 31)
        peer.write_short(OpenRsyncCrystalCore::Sender::ITEM_TRANSFER)
        4.times { peer.write_int(0) }
        peer.flush

        assert_equal target.wire_index, peer.read_ndx(31)
        peer.read_short
        4.times { peer.read_int }
        assert_equal "content 1 0\n", String.new(read_literal(peer))
        16.times { peer.read_byte }

        # Three chunks — the root and its two directories — and four markers.
        assert_equal 6, answer_all(peer, chunks, done, MARKERS_31)
      end
    end
  end

  # The index one below a chunk's first names the directory whose contents the
  # chunk carries, which is the one entry a chunk does not hold itself. A
  # request for it is answered like any other item.
  def test_a_request_for_a_chunk_s_parent_directory_is_answered
    with_tree(dirs: 2, files: 1) do |source|
      with_transfer(source) do |_sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)
        drain_chunks(peer, chunks)

        chunk = chunks.chunks.find! { |read| read.parent == 1 }
        assert_equal "d0", chunks.directories[1].name
        parent = chunk.ndx_start - 1

        peer.write_ndx(parent, 31)
        peer.write_short(0_u16)
        peer.flush

        assert_equal parent, peer.read_ndx(31)
        peer.read_short

        answer_all(peer, chunks, done, MARKERS_31)
      end
    end
  end

  # A file asked for a second time is answered as a whole copy, even under an
  # append, and the request that asks for it carries a block list.
  #
  # That is how a redo reaches a chunked sender: the receiving side asks for it
  # inside the round of the chunk the file belongs to, before the marker that
  # retires the chunk, so no phase marker has gone by to say "this is the redo
  # round". rsync's sender decides it per entry instead (`send_files()` flips
  # `append_mode` when `FLAG_FILE_SENT` is set), which is the same question this
  # side asks with `@sent`: the first request is read as an append's prologue —
  # with no checksums behind it — and the second as an ordinary prologue with a
  # block list, whose answer starts at the file's first byte.
  def test_a_second_request_for_one_file_is_answered_with_the_whole_copy
    with_tree(dirs: 1, files: 1) do |source|
      [OpenRsyncCrystalCore::AppendMode::Append,
       OpenRsyncCrystalCore::AppendMode::Verify].each do |mode|
        transfer = OpenRsyncCrystalCore::Options.new(recursive: true,
          preserve_times: true, preserve_perms: true, append: mode)
        with_transfer(source, options: transfer) do |_sender, _transfer, peer, done|
          chunks = chunks_reader(transfer)
          chunks.read_chunk(peer)
          drain_chunks(peer, chunks)

          content = File.read(File.join(source, "d0", "f0.txt"))
          target = chunks.entries.find! { |entry| entry.name == "d0/f0.txt" }
          # The sink is four bytes along, so an append starts there.
          prefix = 4_i32

          peer.write_ndx(target.wire_index, 31)
          peer.write_short(OpenRsyncCrystalCore::Sender::ITEM_TRANSFER)
          peer.write_bytes(OpenRsyncCrystalCore::BlkSet.append_head(prefix,
            protocol: 31).ack_bytes)
          peer.flush

          assert_equal target.wire_index, peer.read_ndx(31)
          peer.read_short
          4.times { peer.read_int }
          assert_equal content[prefix..], String.new(read_literal(peer)),
            "#{mode}: the first answer is the part past the sink"
          16.times { peer.read_byte }

          # The redo: one index, one block describing the copy the sink now
          # holds, and nothing that says which round it is.
          peer.write_ndx(target.wire_index, 31)
          peer.write_short(OpenRsyncCrystalCore::Sender::ITEM_TRANSFER)
          peer.write_int(1)
          peer.write_int(700)
          peer.write_int(16)
          peer.write_int(prefix)
          peer.write_int(0)
          peer.write_bytes(Bytes.new(16))
          peer.flush

          assert_equal target.wire_index, peer.read_ndx(31)
          peer.read_short
          4.times { peer.read_int }
          assert_equal content, String.new(read_literal(peer)),
            "#{mode}: the second answer is the whole file"
          16.times { peer.read_byte }

          answer_all(peer, chunks, done, MARKERS_31)
        end
      end
    end
  end

  # An index past the last chunk is a peer asking for an entry it was never
  # offered, and it is refused rather than looked up in a list that will grow.
  def test_an_index_past_the_list_is_refused
    with_tree(dirs: 1, files: 1) do |source|
      with_transfer(source) do |_sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)
        drain_chunks(peer, chunks)

        peer.write_ndx(chunks.last_index + 5, 31)
        peer.write_short(0_u16)
        peer.flush

        error = select
        when value = done.receive
          value
        when timeout(PATIENCE)
          nil
        end
        raise "the sender answered an index it never offered" unless error
        assert_match(/unknown file index/, error.message)
      end
    end
  end

  # The point of the feature: with a tree bigger than
  # `MIN_FILECNT_LOOKAHEAD`, the sender stops writing chunks and waits for the
  # receiver. A sender that walked the whole tree before reading anything would
  # have written all of it, and this would count more than the lookahead.
  def test_the_walk_stops_at_the_lookahead
    with_tree(dirs: 40, files: 30) do |source|
      with_transfer(source) do |_sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)
        assert_equal 41, chunks.entries.size, "chunk one is the root and its directories"

        # One round, answered after everything the sender wrote before it read
        # the marker arrived: this is the lookahead, measured.
        peer.write_ndx(Wire::NDX_DONE, 31)
        peer.flush
        seen = 0
        loop do
          break if read_one(peer, chunks)
          seen = chunks.entries.size
        end
        written = seen - 41

        lookahead = OpenRsyncCrystalCore::FlistWriter::MIN_FILECNT_LOOKAHEAD
        assert written >= lookahead, "the sender wrote only #{written} entries before the round"
        assert written < 1200, "the sender walked the whole tree before the round"

        # The transfer then finishes like any other: the rounds that retire the
        # chunks still owed, then the phases.
        # Forty-one chunks — the root and its forty directories — and four
        # markers, of which the first chunk's round is already answered.
        assert_equal 44, answer_all(peer, chunks, done, MARKERS_31, answered: 1)
        assert_equal 1241, chunks.entries.size
      end
    end
  end

  # The round count is the same whichever side writes the list: a *server*
  # sender's phase counter also moves only when its last chunk is retired, so
  # the transfer costs `(chunks - 1) + MARKERS` rounds and its closing totals
  # ride between the last round and the goodbye.
  def test_a_server_sender_costs_one_round_per_chunk_and_then_its_phases
    with_tree do |source|
      with_transfer(source, server: true) do |sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)

        rounds = answer_all(peer, chunks, done, MARKERS_31)
        assert_equal 4, chunks.chunks.size
        assert_equal 4, sender.chunks_written
        # Three retirements that leave the phase alone, the one that moves it
        # on, and the three phases left.
        assert_equal 7, rounds
      end
    end
  end

  # A full dry run is a transfer the peer takes no byte of, and the round count
  # is the whole of what makes it safe to answer: `-n` is on the sending side's
  # own command line, so its peer asks for a file by name and puts no block
  # prologue behind the name, and the answer is the entry's index and flags
  # with nothing behind them. An answer that reads a prologue nobody wrote
  # walks into the next request and parks; one that writes tokens nobody reads
  # desynchronises the same way. Neither happens without a round moving, so the
  # markers are counted here rather than left to a stock peer to discover.
  def test_a_dry_run_request_is_answered_without_a_prologue_and_costs_the_same_rounds
    [{31, MARKERS_31}, {30, MARKERS_30}].each do |(protocol, markers)|
      with_tree(dirs: 2, files: 1) do |source|
        dry = sender_options(dry_run: OpenRsyncCrystalCore::DryRun::Full)
        with_transfer(source, protocol: protocol, options: dry, server: true) do |sender, transfer, peer, done|
          chunks = chunks_reader(transfer, protocol)
          chunks.read_chunk(peer)
          drain_chunks(peer, chunks)
          assert_equal 3, chunks.chunks.size

          target = chunks.entries.find! { |entry| entry.name == "d1/f0.txt" }
          # What a peer told `-n` writes: the index, the change flags, and no
          # block prologue behind them.
          peer.write_ndx(target.wire_index, protocol)
          peer.write_short(OpenRsyncCrystalCore::Sender::ITEM_TRANSFER)
          peer.flush

          # The answer names the entry back and stops, so the marker written
          # next is answered straight away: a sum head, a token stream or a
          # digest left behind would be read as that answer instead.
          assert_equal target.wire_index, peer.read_ndx(protocol)
          answered = peer.read_short
          assert_equal OpenRsyncCrystalCore::Sender::ITEM_TRANSFER,
            answered & OpenRsyncCrystalCore::Sender::ITEM_TRANSFER
          peer.write_ndx(Wire::NDX_DONE, protocol)
          peer.flush
          assert_equal Wire::NDX_DONE, peer.read_ndx(protocol)

          # Counted, because the report says what a real run would have moved,
          # and moved nowhere: the answer carried no byte of the file.
          assert_equal 1, sender.stats.files_transferred
          assert_equal target.size, sender.stats.transferred_size

          # Two retirements left at this protocol, so `(3 - 1) + markers`
          # rounds in all — the same count a run that sends every byte costs.
          rounds = answer_all(peer, chunks, done, markers, protocol, 1)
          assert_equal 2 + markers, rounds
        end
      end
    end
  end

  # The same answer in the one-piece list, which is the shape every protocol
  # below 30 has and the one a client that asked for no chunks is answered
  # with: the peer names the file, closes the two rounds a protocol-27 transfer
  # costs, and reads a bare index for each. The closing totals a server sender
  # reports sit after the second round, so a sender that counted a round too
  # many would be read as having written an index where the totals begin, and
  # one that counted too few would park on the goodbye it never reads.
  def test_a_dry_run_request_in_one_list_is_answered_with_its_index_alone
    with_tree(dirs: 1, files: 1) do |source|
      dry = sender_options(dry_run: OpenRsyncCrystalCore::DryRun::Full)
      with_transfer(source, protocol: 27, options: dry, server: true,
        chunked: false) do |sender, transfer, peer, done|
        list = OpenRsyncCrystalCore::FileList.read(peer, transfer.flist_options(27))
        # Below protocol 30 the list's I/O-error count is a word of its own
        # after the id lists.
        assert_equal 0, peer.read_int
        list.sort_by_name!(27)
        target = list.entries.index! { |entry| entry.name == "d0/f0.txt" }

        # A protocol-27 request is the index alone, with no prologue behind it
        # and no flags in front: what a peer told `-n` writes.
        peer.write_int(target)
        peer.flush
        assert_equal target, peer.read_int
        assert_equal 1, sender.stats.files_transferred

        2.times do
          peer.write_ndx(Wire::NDX_DONE, 27)
          peer.flush
          assert_equal Wire::NDX_DONE, peer.read_int
        end
        # The totals: three 32-bit values for the sizes this transfer moved.
        3.times { assert peer.read_int >= 0 }

        peer.write_ndx(Wire::NDX_DONE, 27)
        peer.flush
        error = select
        when value = done.receive
          value
        when timeout(PATIENCE)
          raise "the sender never finished"
        end
        raise error if error
        assert_equal 0, sender.errors
      end
    end
  end

  # A single file is one chunk of one entry, and the walk is over with it: the
  # receiving side reads one more message to learn that, and this side says so
  # before it asks for anything.
  def test_one_file_is_one_chunk_and_the_walk_is_over
    root = File.join(Dir.tempdir, "openrsync-sender-one-#{Random::Secure.hex(4)}")
    begin
      Dir.mkdir_p(root)
      source = File.join(root, "hello.txt")
      File.write(source, "hello\n")

      with_transfer(source, slash: false) do |_sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)
        assert_equal 1, chunks.entries.size
        assert_equal "hello.txt", chunks.entries.first.name

        drain_chunks(peer, chunks)
        assert_equal 1, chunks.chunks.size
        assert_equal 4, answer_all(peer, chunks, done, MARKERS_31)
      end
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A directory with nothing in it is a chunk of one entry and a walk that ends
  # at once, which is the other shape of the one-entry case.
  def test_one_empty_directory_is_one_chunk_and_the_walk_is_over
    root = File.join(Dir.tempdir, "openrsync-sender-empty-#{Random::Secure.hex(4)}")
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(source)

      with_transfer(source) do |_sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)
        assert_equal 1, chunks.entries.size
        assert_equal ".", chunks.entries.first.name

        drain_chunks(peer, chunks)
        assert_equal 1, chunks.chunks.size
        assert_equal 4, answer_all(peer, chunks, done, MARKERS_31)
      end
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A server sender reports the closing totals, and those are where a
  # receiving side reads the file-list generation and transfer times that
  # `--stats` prints. They are measurements, not the zeros a port that never
  # timed its own walk would send: a receiver reading a zero there prints no
  # file-list time at all.
  def test_the_closing_totals_carry_a_real_file_list_time
    with_tree do |source|
      with_transfer(source, server: true) do |_sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)

        rounds = 0
        totals = nil
        until chunks.eof? && rounds >= (chunks.chunks.size - 1) + MARKERS_31
          peer.write_ndx(Wire::NDX_DONE, 31)
          peer.flush
          loop do
            break if read_one(peer, chunks)
          end
          rounds += 1
          # The totals sit between the round that ends the transfer and the
          # answer to the goodbye, which at this protocol is one marker later
          # than the rounds below it.
          if totals.nil? && rounds == (chunks.chunks.size - 1) + MARKERS_31 - 1
            totals = {peer.read_varlong30(3, 31), peer.read_varlong30(3, 31),
                      peer.read_varlong30(3, 31), peer.read_varlong30(3, 31),
                      peer.read_varlong30(3, 31)}
          end
        end

        peer.write_ndx(Wire::NDX_DONE, 31)
        peer.flush
        select
        when value = done.receive
          raise value if value
        when timeout(PATIENCE)
          raise "the sender never finished"
        end

        raise "the sender reported no closing totals" unless totals
        sent, received, total, build, xfer = totals
        assert sent.positive?, "the sender reported no bytes sent"
        assert received.positive?, "the sender reported no bytes read"
        assert total.positive?, "the sender reported an empty transfer"
        assert build >= 1, "a file-list build time of zero is not a measurement"
        assert build < 60_000, "the build time reads as garbage: #{build}ms"
        assert xfer >= 0, "the transfer time cannot be negative: #{xfer}ms"
      end
    end
  end

  # --- a chunked `--relative` push ----------------------------------------

  # The options a `--relative` push is built with.
  private def relative_options : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, relative: true)
  end

  # Every chunk of a small transfer, read back: the directory each one belongs
  # to (`nil` for the first, which belongs to none) and the names it carries.
  private def chunk_names(peer : OpenRsyncCrystalCore::Wire,
                          chunks : OpenRsyncCrystalCore::FileChunks,
                          done : Channel(Exception?),
                          protocol : Int32 = 31) : Array({String?, Array(String)})
    chunks.read_chunk(peer)
    drain_chunks(peer, chunks, protocol)
    answer_all(peer, chunks, done, MARKERS_31, protocol)

    chunks.chunks.map do |chunk|
      parent = chunk.parent.try { |ndx| chunks.directories[ndx].name }
      {parent, chunks.entries[chunk.first, chunk.count].map(&.name).sort!}
    end
  end

  # Every entry of a chunk sits in the directory that chunk belongs to. That is
  # the one thing a receiving side checks about a chunked list, and a stock
  # rsync aborts the whole run over a single name that breaks it (`flist.c`,
  # "ABORTING due to invalid path from sender").
  private def assert_entries_sit_in_their_directory(
    read : Array({String?, Array(String)}),
  ) : Nil
    read.each do |parent, names|
      directory = parent || ""
      names.each do |name|
        sits = name.includes?('/') ? name.rpartition('/').first : ""
        assert_equal directory, sits, "#{name} does not sit in #{directory.inspect}"
      end
    end
  end

  # `--relative` keeps the whole named path, so the directories above an
  # argument are implied rather than walked: the first chunk holds the
  # outermost of them and each one below it gets a chunk of its own, carrying
  # the next name down. A single chunk holding the argument's own entry would
  # name a path that sits two directories below the chunk it is in.
  def test_a_relative_push_puts_each_name_in_the_chunk_of_its_directory
    with_tree(dirs: 1, files: 1) do |source|
      root = File.dirname(source)
      Dir.cd(root) do
        transfer = relative_options
        with_transfer(source, options: transfer,
          sources: ["source/d0/f0.txt"]) do |sender, _transfer, peer, done|
          read = chunk_names(peer, chunks_reader(transfer), done)

          assert_equal [{nil, ["source"]},
                        {"source", ["source/d0"]},
                        {"source/d0", ["source/d0/f0.txt"]}], read
          assert_entries_sit_in_their_directory(read)
          assert_equal 3, sender.chunks_written
        end
      end
    end
  end

  # The directories `--relative` implies carry no content of their own, and the
  # mark that says so is what `--no-implied-dirs` travels as: the chunk holding
  # one names the next name down and nothing else.
  def test_the_implied_parents_are_marked_as_carrying_no_content
    with_tree(dirs: 1, files: 1) do |source|
      root = File.dirname(source)
      Dir.cd(root) do
        transfer = relative_options
        with_transfer(source, options: transfer,
          sources: ["source/d0/f0.txt"]) do |_sender, _transfer, peer, done|
          chunks = chunks_reader(transfer)
          read = chunk_names(peer, chunks, done)

          implied = chunks.entries.find! { |entry| entry.name == "source/d0" }
          assert implied.implied_dir?, "an implied parent lost its mark"
          refute chunks.entries.find! { |entry| entry.name == "source/d0/f0.txt" }.implied_dir?
          assert_equal 3, read.size
        end
      end
    end
  end

  # A directory named by the command line holds its contents in its own chunk,
  # even with a trailing slash: the slash asks for the contents, and the chunk
  # they travel in is the directory's, not the first one.
  def test_a_named_relative_directory_keeps_its_contents_for_its_own_chunk
    with_tree(dirs: 1, files: 2) do |source|
      root = File.dirname(source)
      Dir.cd(root) do
        transfer = relative_options
        with_transfer(source, options: transfer,
          sources: ["source/d0/"]) do |sender, _transfer, peer, done|
          read = chunk_names(peer, chunks_reader(transfer), done)

          assert_equal [{nil, ["source"]},
                        {"source", ["source/d0"]},
                        {"source/d0", ["source/d0/f0.txt", "source/d0/f1.txt"]}], read
          assert_entries_sit_in_their_directory(read)
          assert_equal 3, sender.chunks_written
        end
      end
    end
  end

  # A named source this side does not have is a typeless entry, and it travels
  # in the chunk of the directory it would have sat in, below the parents
  # `--relative` implies for it.
  def test_a_missing_relative_argument_travels_under_its_implied_parents
    with_tree(dirs: 1, files: 1) do |source|
      root = File.dirname(source)
      Dir.cd(root) do
        transfer = OpenRsyncCrystalCore::Options.new(recursive: true,
          preserve_times: true, preserve_perms: true, relative: true,
          delete_missing_args: true)
        with_transfer(source, options: transfer,
          sources: ["source/d0/ghost.txt"]) do |_sender, _transfer, peer, done|
          chunks = chunks_reader(transfer)
          read = chunk_names(peer, chunks, done)

          assert_equal [{nil, ["source"]},
                        {"source", ["source/d0"]},
                        {"source/d0", ["source/d0/ghost.txt"]}], read
          assert_entries_sit_in_their_directory(read)
          ghost = chunks.entries.find! { |entry| entry.name == "source/d0/ghost.txt" }
          assert ghost.mode_less?,
            "the deletion request lost the shape that says so"
        end
      end
    end
  end

  # An absent argument that folds to the transfer root (`gone/.`) is stock's
  # failed change_dir, not a typeless entry for the root: the chunked walk has
  # to drop it as the single-list walk does, or the receiver refuses it as a
  # non-directory root.
  def test_a_missing_argument_that_folds_to_the_transfer_root_is_not_sent
    with_tree(dirs: 1, files: 2) do |source|
      root = File.dirname(source)
      Dir.cd(root) do
        transfer = OpenRsyncCrystalCore::Options.new(recursive: true,
          preserve_times: true, preserve_perms: true,
          delete_missing_args: true)
        with_transfer(source, options: transfer,
          sources: ["gone/.", "source/d0/f0.txt", "source/d0/f1.txt"]) do |sender, _transfer, peer, done|
          chunks = chunks_reader(transfer)
          read = chunk_names(peer, chunks, done)

          assert_equal [{nil, ["f0.txt", "f1.txt"]}], read
          assert_entries_sit_in_their_directory(read)
          assert chunks.entries.none?(&.mode_less?)
          assert_equal 1_i64, sender.errors
        end
      end
    end
  end

  # Two arguments below one implied parent share it, and share its chunk: a
  # receiving side refuses a second chunk for a directory it has already read
  # one for ("refusing malicious duplicate flist").
  def test_two_relative_arguments_below_one_parent_share_every_chunk
    with_tree(dirs: 2, files: 1) do |source|
      root = File.dirname(source)
      Dir.cd(root) do
        transfer = relative_options
        with_transfer(source, options: transfer,
          sources: ["source/d0/f0.txt", "source/d1/f0.txt"]) do |sender, _transfer, peer, done|
          read = chunk_names(peer, chunks_reader(transfer), done)

          assert_equal [{nil, ["source"]},
                        {"source", ["source/d0", "source/d1"]},
                        {"source/d0", ["source/d0/f0.txt"]},
                        {"source/d1", ["source/d1/f0.txt"]}], read
          assert_entries_sit_in_their_directory(read)
          assert_equal 4, sender.chunks_written
        end
      end
    end
  end

  # A directory one argument names outright and another implies is one entry and
  # one chunk, whichever order the two are given in.
  def test_a_directory_named_and_implied_at_once_is_one_chunk
    with_tree(dirs: 1, files: 2) do |source|
      root = File.dirname(source)
      Dir.cd(root) do
        [["source/d0/", "source/d0/f0.txt"],
         ["source/d0/f0.txt", "source/d0/"]].each do |arguments|
          transfer = relative_options
          with_transfer(source, options: transfer, sources: arguments) do |sender, _transfer, peer, done|
            read = chunk_names(peer, chunks_reader(transfer), done)

            assert_equal [{nil, ["source"]},
                          {"source", ["source/d0"]},
                          {"source/d0", ["source/d0/f0.txt", "source/d0/f1.txt"]}], read,
              "for #{arguments.inspect}"
            assert_entries_sit_in_their_directory(read)
            assert_equal 3, sender.chunks_written
          end
        end
      end
    end
  end

  # A `--list-only` listing of a chunked push is printed locally, a directory
  # at a time, and in the order a receiving peer prints it: a directory's
  # contents where that directory stands, so two sibling directories do not
  # both come before either directory's contents.
  #
  # The order is the tree's rather than the order the chunks went out in.
  # Measured against stock rsync 3.5.0 at 30 and 31, where `-r --list-only` over
  # this shape prints `root.txt`, `aaa`, `aaa/x.txt`, `bbb`, `bbb/y.txt` — the
  # same order `Receiver#write_listed_tree` produces. Every entry prints
  # exactly once.
  def test_a_chunked_push_prints_its_listing_in_the_walks_order
    listing = IO::Memory.new
    with_tree(dirs: 2, files: 1) do |source|
      with_transfer(source, listing: listing) do |sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)
        answer_all(peer, chunks, done, MARKERS_31)

        # One chunk for the arguments and one per directory, so a listing that
        # printed the chunks as they were written would have both directories
        # ahead of both directories' contents.
        assert_equal 3, sender.chunks_written
      end
    end

    assert_equal [".", "d0", "d0/f0.txt", "d1", "d1/f0.txt"], listed_names(listing)
  end

  # A list already in hand — a `--files-from` list — chunks one directory per
  # chunk like a walk does, and its listing prints in that same order, because
  # the plan's chunks are the ones a walk of the same tree would have written.
  def test_a_chunked_push_of_a_list_in_hand_prints_its_listing_in_order
    listing = IO::Memory.new
    with_tree(dirs: 2, files: 1) do |source|
      names = OpenRsyncCrystalCore::FilesFrom.parse_all("d0/\nd1/f0.txt\n")
      with_transfer(source, names: names, listing: listing) do |sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)
        answer_all(peer, chunks, done, MARKERS_31)

        assert_equal 3, sender.chunks_written
      end
    end

    # No "." entry: a list in hand names no transfer root, which is the
    # difference between this shape and a walk of the same tree.
    assert_equal ["d0", "d0/f0.txt", "d1", "d1/f0.txt"], listed_names(listing)
  end

  # The lines do not wait for the transfer. The end of the walk settles the last
  # question a listing asks — a directory the walk never enters gets no chunk of
  # its own — so every line is out by the time the walk is on the wire, with the
  # first request still to come.
  def test_a_chunked_listing_is_complete_before_the_first_request
    listing = IO::Memory.new
    with_tree(dirs: 2, files: 1) do |source|
      with_transfer(source, listing: listing) do |sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)
        drain_chunks(peer, chunks)

        assert_equal [".", "d0", "d0/f0.txt", "d1", "d1/f0.txt"], listed_names(listing)

        answer_all(peer, chunks, done, MARKERS_31)
        assert_equal 3, sender.chunks_written
      end
    end
  end

  # A sending *server* whose first chunk holds nothing stops right there, which
  # is the branch `do_server_sender()` takes on an empty list: stock rsync 3.5.0
  # writes the empty list, writes the end-of-walk marker and exits 0 without
  # serving a round. Its client knows the same rule from the other end — a list
  # with nothing in it never reaches `do_recv()` — so no marker is owed and a
  # server that waited for one would leave both ends parked. Here the peer
  # writes nothing at all and the sender has to finish anyway.
  def test_a_sending_server_stops_after_an_empty_list
    with_tree(dirs: 1, files: 1) do |source|
      with_transfer(source, server: true,
        names: [] of OpenRsyncCrystalCore::FilesFrom::Name) do |sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)
        drain_chunks(peer, chunks)

        assert chunks.eof?, "the walk did not end after an empty first chunk"
        assert_equal 1, sender.chunks_written
        assert_equal 0, sender.stats.total_files
        error = select
        when value = done.receive
          value
        when timeout(PATIENCE)
          raise "a sending server with an empty list waited for a round nobody owes"
        end
        raise error if error
      end
    end
  end

  # A *client* sender is the other half of that rule: its peer is a receiving
  # server, which walks through the rounds whatever the list holds, so an empty
  # list is served like any other and answers every marker it is sent.
  def test_a_client_sender_serves_the_rounds_of_an_empty_list
    with_tree(dirs: 1, files: 1) do |source|
      with_transfer(source, names: [] of OpenRsyncCrystalCore::FilesFrom::Name) do |sender, transfer, peer, done|
        chunks = chunks_reader(transfer)
        chunks.read_chunk(peer)
        drain_chunks(peer, chunks)

        assert_equal 1, sender.chunks_written
        # One chunk, so the rounds are the phases' own: `(1 - 1) + MARKERS_31`.
        assert_equal 4, answer_all(peer, chunks, done, MARKERS_31)
      end
    end
  end

  # A list already in hand breaks into one chunk per directory by cursor:
  # every planned chunk arrives exactly once, in plan order, and the chunk
  # count the sender reports is the plan's length plus the first chunk.
  def test_a_chunked_push_of_a_list_in_hand_walks_the_whole_plan
    with_tree(dirs: 3, files: 1) do |source|
      names = OpenRsyncCrystalCore::FilesFrom.parse_all(
        "d0/\nd0/f0.txt\nd1/\nd1/f0.txt\nd2/\nd2/f0.txt\n")
      with_transfer(source, names: names) do |sender, transfer, peer, done|
        read = chunk_names(peer, chunks_reader(transfer), done)

        assert_equal [{nil, ["d0", "d1", "d2"]},
                      {"d0", ["d0/f0.txt", "d0/f0.txt"]},
                      {"d1", ["d1/f0.txt", "d1/f0.txt"]},
                      {"d2", ["d2/f0.txt", "d2/f0.txt"]}], read
        assert_entries_sit_in_their_directory(read)
        assert_equal 4, sender.chunks_written
      end
    end
  end

  # The plan's cursor, not its remaining length, decides whether the walk is
  # unfinished: a list whose first chunk is its only chunk has no planned
  # chunk behind it, so the sender goes straight to requests.
  def test_a_list_in_hand_with_one_chunk_has_nothing_planned_behind_it
    with_tree(dirs: 1, files: 2) do |source|
      File.write(File.join(source, "f0.txt"), "zero\n")
      File.write(File.join(source, "f1.txt"), "one\n")
      names = OpenRsyncCrystalCore::FilesFrom.parse_all("f0.txt\nf1.txt\n")
      with_transfer(source, names: names) do |sender, transfer, peer, done|
        read = chunk_names(peer, chunks_reader(transfer), done)

        assert_equal [{nil, ["f0.txt", "f1.txt"]}], read
        assert_equal 1, sender.chunks_written
      end
    end
  end

  # A `--files-from` list naming the root (`.`) has the root's own contents in
  # the first chunk, so planning a chunk for `.` sent an empty chunk and an
  # extra round stock rsync never writes. Measured against stock rsync 3.5.0:
  # a root-level list over one directory is the root chunk and that directory's
  # chunk, two in all.
  def test_a_list_in_hand_naming_the_root_plans_no_empty_root_chunk
    with_tree(dirs: 1, files: 1) do |source|
      names = OpenRsyncCrystalCore::FilesFrom.parse_all(".\n")
      with_transfer(source, names: names) do |sender, transfer, peer, done|
        read = chunk_names(peer, chunks_reader(transfer), done)

        assert_equal [{nil, [".", "d0"]},
                      {"d0", ["d0/f0.txt"]}], read
        assert_entries_sit_in_their_directory(read)
        assert_equal 2, sender.chunks_written
      end
    end
  end

  # A planned chunk below a planned chunk arrives after its parent's chunk,
  # so the directory list the markers name is built in the order a walk
  # would have built it.
  def test_a_list_in_hand_plans_a_directory_before_its_children
    with_tree(dirs: 1, files: 1) do |source|
      Dir.mkdir_p(File.join(source, "d0", "deep"))
      File.write(File.join(source, "d0", "deep", "g0.txt"), "deep\n")
      names = OpenRsyncCrystalCore::FilesFrom.parse_all("d0/deep/\nd0/deep/g0.txt\nd0/f0.txt\n")
      with_transfer(source, names: names) do |sender, transfer, peer, done|
        read = chunk_names(peer, chunks_reader(transfer), done)

        assert_equal [{nil, ["d0"]},
                      {"d0", ["d0/deep", "d0/f0.txt"]},
                      {"d0/deep", ["d0/deep/g0.txt", "d0/deep/g0.txt"]}], read
        assert_entries_sit_in_their_directory(read)
        assert_equal 3, sender.chunks_written
      end
    end
  end

  # The names a listing printed, in the order they went out: everything after
  # the timestamp column, which is the entry's own name.
  private def listed_names(io : IO) : Array(String)
    io.to_s.lines.map(&.split(' ').last)
  end

  # Literal runs until the zero token, which is how a whole file arrives.
  private def read_literal(peer : OpenRsyncCrystalCore::Wire) : Bytes
    text = IO::Memory.new
    loop do
      count = peer.read_int
      break if count.zero?

      text.write(peer.read_bytes(count))
    end
    text.to_slice
  end
end
