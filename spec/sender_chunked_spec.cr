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
  private def sender_options(del : OpenRsyncCrystalCore::DeleteMode = OpenRsyncCrystalCore::DeleteMode::None) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, preserve_uids: true, preserve_gids: true, del: del)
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
                            slash : Bool = true, server : Bool = false, &)
    transfer = options || sender_options
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      Wire.new(SpecDuplex.new(ours_in, ours_out)),
      local_version: protocol, inc_recurse_requested: true)
    session.negotiate(protocol, SEED)
    session.negotiate_flags(OpenRsyncCrystalCore::CompatFlags::INC_RECURSE |
                            OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST)
    session.seed = SEED

    sources = [slash ? "#{source}/" : source]
    sender = OpenRsyncCrystalCore::Sender.new(session, transfer, sources,
      server: server)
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
