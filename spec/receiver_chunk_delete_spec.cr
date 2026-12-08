require "./spec_helper"
require "file_utils"

# `--delete-during` on the receiving side of a *push*: the deletions follow the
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
  # and deleting during the transfer.
  private def receiver_options : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, del: OpenRsyncCrystalCore::DeleteMode::During)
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
    writer.write([dot, directory("d0")], dot)
    pieces = [io.to_slice.dup]
    io.clear

    writer.write([] of OpenRsyncCrystalCore::LocalTree::Node, writer.directories[1])
    pieces << io.to_slice.dup
    io.clear

    writer.eof!
    {pieces, io.to_slice.dup}
  end

  # One transfer, driven a round at a time: the receiver runs in a fiber, and
  # this side writes a chunk and reads the round's marker before writing the
  # next one.
  def test_a_chunked_push_deletes_a_directory_when_its_chunk_retires
    root = File.join(Dir.tempdir, "openrsync-chunk-delete-#{Random::Secure.hex(4)}")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(File.join(dest, "d0"))
      File.write(File.join(dest, "root-stale.txt"), "old\n")
      File.write(File.join(dest, "d0", "d0-stale.txt"), "old\n")

      transfer = receiver_options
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
        OpenRsyncCrystalCore::Rules.new, server: true, dest: dest)
      done = Channel(Exception?).new(1)
      spawn do
        receiver.run
        done.send(nil)
      rescue error
        done.send(error)
      end

      peer = Wire.new(SpecDuplex.new(peer_in, peer_out))
      begin
        # A receiving server reads the sender's rule list before the first
        # chunk; an empty one is what a run with no rules travels as.
        OpenRsyncCrystalCore::Rules.new.write(peer, OpenRsyncCrystalCore::Side::Sender,
          PROTOCOL, false)
        peer.write_bytes(chunks[0])
        peer.flush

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

        # The walk ends, and the rounds that follow close the transfer: the
        # redo, the delay-updates phase of 29 and the deletion round of 31.
        peer.write_bytes(ending)
        4.times { peer.write_ndx(Wire::NDX_DONE, PROTOCOL) }
        peer.flush

        error = select
        when value = done.receive
          value
        when timeout(PATIENCE)
          raise "the receiver never finished"
        end
        raise error if error

        assert_equal 2, receiver.stats.deleted_files
        assert File.directory?(File.join(dest, "d0"))
      ensure
        peer_in.close rescue nil
        peer_out.close rescue nil
        ours_in.close rescue nil
        ours_out.close rescue nil
      end
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def expect_marker(peer : OpenRsyncCrystalCore::Wire) : Nil
    marker = peer.read_ndx(PROTOCOL)
    return if marker == Wire::NDX_DONE

    raise "expected a round to end, got #{marker}"
  end
end
