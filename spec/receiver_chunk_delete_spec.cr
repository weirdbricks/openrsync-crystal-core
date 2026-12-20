require "./spec_helper"
require "file_utils"

# A receiving side's deletions during a *push*: the deletions follow the
# chunks, one directory at a time, which is what the reference's generator does
# (`delete_in_dir()`) rather than the single scan a pull's chunked path makes at
# the end.
#
# A peer that a chunked push can happen against is a stock client's sender, and
# this port's server role is the receiving side of it. The sender here is a
# scripted stream instead: the chunks are written by the sending side's own
# writer, and the rounds are driven a step at a time so the moment of each
# deletion is what the spec sees.
class ReceiverChunkDeleteTest < Minitest::Test
  PROTOCOL =          31
  SEED     = 0x0bad_c0de

  PATIENCE = 20.seconds

  # The options a receiving server runs with: recursive, keeping what it can,
  # and deleting when *del* says.
  private def receiver_options(del : OpenRsyncCrystalCore::DeleteMode) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, del: del)
  end

  private def node(name : String, mode : UInt32) : OpenRsyncCrystalCore::LocalTree::Node
    OpenRsyncCrystalCore::LocalTree::Node.new(
      OpenRsyncCrystalCore::FileEntry.new(name, size: 40_i64,
        mtime: 1_500_000_000_u32, mode: mode), "/nowhere/#{name}")
  end

  private def directory(name : String) : OpenRsyncCrystalCore::LocalTree::Node
    node(name, 0o040755_u32)
  end

  # The bytes of the chunks the sender writes, one string per chunk, plus the
  # marker that ends the walk. The sending side's own writer produces them, so
  # what this file drives is the real framing.
  private def chunk_bytes(transfer : OpenRsyncCrystalCore::Options) : {Array(Bytes), Bytes}
    io = IO::Memory.new
    options = transfer.flist_options(PROTOCOL, true, false)
    writer = OpenRsyncCrystalCore::FlistWriter.new(Wire.new(io), options, PROTOCOL)
    dot = directory(".")
    # The transfer root is the one directory a whole-list scan walks from, and
    # the wire says so with a flag.
    dot.entry.top_level = true
    writer.write([dot, directory("d0")], dot)
    pieces = [io.to_slice.dup]
    io.clear

    writer.write([] of OpenRsyncCrystalCore::LocalTree::Node, writer.directories[1])
    pieces << io.to_slice.dup
    io.clear

    writer.eof!
    {pieces, io.to_slice.dup}
  end

  # One chunked push, driven a round at a time: the sink holds an extraneous
  # name in the transfer root and one in "d0", the scripted sender writes the
  # root's chunk, then "d0"'s, and the block decides what each round should
  # have done by the time it reads the marker.
  private def with_chunked_push(del : OpenRsyncCrystalCore::DeleteMode,
                                & : OpenRsyncCrystalCore::Wire, Channel(Exception?), OpenRsyncCrystalCore::Receiver, String, Array(Bytes), Bytes ->)
    root = File.join(Dir.tempdir, "openrsync-chunk-delete-#{Random::Secure.hex(4)}")
    dest = File.join(root, "dest")
    Dir.mkdir_p(File.join(dest, "d0"))
    File.write(File.join(dest, "root-stale.txt"), "old\n")
    File.write(File.join(dest, "d0", "d0-stale.txt"), "old\n")

    transfer = receiver_options(del)
    chunks, ending = chunk_bytes(transfer)

    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      Wire.new(SpecDuplex.new(ours_in, ours_out)),
      local_version: PROTOCOL, inc_recurse_requested: true)
    session.negotiate(PROTOCOL, SEED)
    session.negotiate_flags(OpenRsyncCrystalCore::CompatFlags::INC_RECURSE |
                            OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST)
    session.seed = SEED

    receiver = OpenRsyncCrystalCore::Receiver.new(session, transfer, dest,
      OpenRsyncCrystalCore::Rules.new, server: true, dest: dest, sources: nil)
    done = Channel(Exception?).new(1)
    spawn do
      receiver.run
      done.send(nil)
    rescue error
      done.send(error)
    end

    peer = Wire.new(SpecDuplex.new(peer_in, peer_out))
    begin
      # A receiving server reads the sender's rule list before the first chunk;
      # an empty one is what a run with no rules travels as.
      OpenRsyncCrystalCore::Rules.new.write(peer, OpenRsyncCrystalCore::Side::Sender,
        PROTOCOL, false)
      peer.write_bytes(chunks[0])
      peer.flush

      yield peer, done, receiver, dest, chunks, ending
    ensure
      peer_in.close rescue nil
      peer_out.close rescue nil
      ours_in.close rescue nil
      ours_out.close rescue nil
      FileUtils.rm_rf(root)
    end
  end

  # The chunks and the walk's ending, plus the rounds that follow it: the redo,
  # the delay-updates phase of 29 and the deletion round of 31.
  private def finish_walk(peer : OpenRsyncCrystalCore::Wire, ending : Bytes) : Nil
    peer.write_bytes(ending)
    4.times { peer.write_ndx(Wire::NDX_DONE, PROTOCOL) }
    peer.flush
  end

  private def await(done : Channel(Exception?)) : Nil
    error = select
    when value = done.receive
      value
    when timeout(PATIENCE)
      raise "the receiver never finished"
    end
    raise error if error
  end

  # `--delete-during` is the timing that cleans a directory as its chunk
  # retires, and nothing a chunk that has not arrived describes is touched.
  def test_a_chunked_push_deletes_a_directory_when_its_chunk_retires
    with_chunked_push(OpenRsyncCrystalCore::DeleteMode::During) do |peer, done, receiver, dest, chunks, ending|
      # The first round retires the chunk the transfer opened with, whose
      # parent is the transfer root: the root's extraneous name goes, and the
      # directory whose chunk has not arrived keeps everything it holds.
      expect_marker(peer)
      refute File.exists?(File.join(dest, "root-stale.txt")),
        "the root's extraneous name survived the first chunk"
      assert File.exists?(File.join(dest, "d0", "d0-stale.txt")),
        "a directory was cleaned before its chunk arrived"

      peer.write_bytes(chunks[1])
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush

      # The second round retires "d0"s chunk, and its own extraneous names go
      # with it.
      expect_marker(peer)
      refute File.exists?(File.join(dest, "d0", "d0-stale.txt")),
        "a directory's chunk retired without cleaning it"

      finish_walk(peer, ending)
      await(done)

      assert_equal 2, receiver.stats.deleted_files
      assert File.directory?(File.join(dest, "d0"))
    end
  end

  # An untimed `--delete` is settled by the protocol, and at 31 that is a
  # during-run (`compat.c:683`, `DeleteMode#settled`) — so it cleans a directory
  # as that directory's chunk retires, exactly as `--delete-during` does, and
  # not one entry earlier.
  def test_an_untimed_delete_cleans_a_directory_as_its_chunk_retires
    with_chunked_push(OpenRsyncCrystalCore::DeleteMode::Unspecified) do |peer, done, receiver, dest, chunks, ending|
      expect_marker(peer)
      refute File.exists?(File.join(dest, "root-stale.txt")),
        "the root's extraneous name survived the first chunk"
      assert File.exists?(File.join(dest, "d0", "d0-stale.txt")),
        "a directory was cleaned before its chunk arrived"

      peer.write_bytes(chunks[1])
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush

      expect_marker(peer)
      refute File.exists?(File.join(dest, "d0", "d0-stale.txt")),
        "the settled during-run left a directory's chunk uncleaned"

      finish_walk(peer, ending)
      await(done)

      assert_equal 2, receiver.stats.deleted_files
    end
  end

  # The other side of the same settlement: a before-run is not a during-run, so
  # a chunked push that arrives anyway — a scripted peer can send one; a stock
  # client's before-run push is narrowed and sends one list — cleans nothing
  # until the whole list is in hand. Both entries then go, which is what makes
  # the end-of-list scan reach them.
  def test_a_before_run_cleans_nothing_until_the_walk_is_over
    with_chunked_push(OpenRsyncCrystalCore::DeleteMode::Before) do |peer, done, receiver, dest, chunks, ending|
      expect_marker(peer)
      assert File.exists?(File.join(dest, "root-stale.txt")),
        "a before-run cleaned a directory before the whole list was in"

      peer.write_bytes(chunks[1])
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush

      expect_marker(peer)
      assert File.exists?(File.join(dest, "d0", "d0-stale.txt")),
        "a before-run cleaned a directory before the whole list was in"

      finish_walk(peer, ending)
      await(done)

      refute File.exists?(File.join(dest, "root-stale.txt")),
        "the whole-list scan missed the root's extraneous name"
      refute File.exists?(File.join(dest, "d0", "d0-stale.txt")),
        "the whole-list scan missed a directory's extraneous name"
      assert_equal 2, receiver.stats.deleted_files
    end
  end

  private def expect_marker(peer : OpenRsyncCrystalCore::Wire) : Nil
    # A receiving server also asks for the names that need no data, with the
    # change flags its client prints (an index and a flags word), ahead of the
    # marker that ends the round.
    loop do
      marker = peer.read_ndx(PROTOCOL)
      return if marker == Wire::NDX_DONE
      raise "expected a round to end, got #{marker}" if marker < 0

      peer.read_short
    end
  end
end
