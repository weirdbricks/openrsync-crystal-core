require "./spec_helper"
require "file_utils"

# The receiving half of a transfer against a peer that is not stock rsync: the
# redo phase, and the refusals a cooperative sender never provokes. The happy
# paths are in interop_spec.
class ReceiverTest < Minitest::Test
  # How the fake sender behaves.
  enum Behaviour
    # The first answer carries the wrong bytes, the second the file asked for.
    CorruptOnce

    # Every answer carries the wrong bytes.
    CorruptAlways

    # The answer refers to a block that was never offered.
    StrayBlock

    # The answer is labelled with an index nobody asked for.
    WrongIndex
  end

  # The sending half of protocol 27, cut down to one file.
  class FakeSender
    # The indexes the receiver asked for, in order.
    getter requests : Array(Int32)

    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entry : OpenRsyncCrystalCore::FileEntry,
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @seed : Int32, @right : Bytes, @behaviour : Behaviour)
      @requests = [] of Int32
      @attempts = 0
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new([@entry]).write(@wire, @options)
      @wire.write_int(0)

      markers = 0
      while markers < 2
        index = @wire.read_int
        if index == -1
          markers += 1
          @wire.write_int(-1)
          next
        end

        @requests << index
        answer(index)
      end

      # The statistics stock rsync's sender reports before the transfer ends.
      3.times { @wire.write_long(0_i64) }
      raise "expected the end of the transfer" unless @wire.read_int == -1
    end

    private def answer(index : Int32) : Nil
      ack = OpenRsyncCrystalCore::BlkSet.from_ack(
        @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE))
      raise "the receiver offered a basis it does not have" unless ack.blksz.zero?

      @attempts += 1
      @wire.write_int(@behaviour.wrong_index? ? index + 1 : index)
      @wire.write_bytes(ack.ack_bytes)

      if @behaviour.stray_block?
        # A token pointing at a block of a set that has none.
        @wire.write_int(OpenRsyncCrystalCore::BlkMatcher::Step.token_for(3))
        @wire.write_int(0)
      else
        data = wrong? ? "badd!".to_slice : @right
        @wire.write_int(data.size)
        @wire.write_bytes(data)
        @wire.write_int(0)
      end

      @wire.write_bytes(OpenRsyncCrystalCore::Checksum.file(@right, @seed))
    end

    private def wrong? : Bool
      @behaviour.corrupt_always? || (@behaviour.corrupt_once? && @attempts == 1)
    end
  end

  def test_a_file_that_fails_its_checksum_is_asked_for_again
    with_dest do |dest|
      owner, peer = pair(Behaviour::CorruptOnce, dest)

      run_pair(owner, peer)

      assert_equal "hello", File.read(File.join(dest, "hello.txt"))
      assert_equal [0, 0], peer.requests, "the file was not asked for twice"
    end
  end

  def test_a_file_that_fails_twice_ends_the_transfer
    with_dest do |dest|
      owner, peer = pair(Behaviour::CorruptAlways, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/does not match the sender's checksum/, error.message)
      refute File.exists?(File.join(dest, "hello.txt"))
    end
  end

  def test_a_token_for_a_block_that_was_never_offered_is_refused
    with_dest do |dest|
      owner, peer = pair(Behaviour::StrayBlock, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/block that was never offered/, error.message)
    end
  end

  def test_an_answer_for_an_index_nobody_asked_for_is_refused
    with_dest do |dest|
      owner, peer = pair(Behaviour::WrongIndex, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/unknown file index 1/, error.message)
    end
  end

  # A non-root run cannot give a file away, and the reference treats that as a
  # warning rather than a failure: the bytes still land.
  def test_an_owner_that_cannot_be_set_is_not_fatal
    skip "root can set any owner" if LibC.getuid.zero?

    with_dest do |dest|
      owner, peer = pair(Behaviour::CorruptOnce, dest, gid: 4242_u32)
      run_pair(owner, peer)

      target = File.join(dest, "hello.txt")
      assert_equal "hello", File.read(target)
      assert_equal File.info(dest).group_id, File.info(target).group_id
    end
  end

  private def with_dest(&)
    dest = File.join(Dir.tempdir, "openrsync-receiver-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dest)
    begin
      yield dest
    ensure
      FileUtils.rm_rf(dest)
    end
  end

  private def run_pair(owner : OpenRsyncCrystalCore::Receiver,
                       peer : FakeSender) : Nil
    done = spawn_peer(peer)
    owner.run
    if error = done.receive
      raise error
    end
  end

  # Runs the fake peer in a fiber and hands back the channel its exception
  # arrives on. The refusing tests never wait on it: their peer is left
  # blocked on a request the receiver is not going to send.
  private def spawn_peer(peer : FakeSender) : Channel(Exception?)
    done = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        peer.run
      rescue error
        exception = error
      end
      done.send(exception)
    end
    done
  end

  private def pair(behaviour : Behaviour, dest : String,
                   gid : UInt32 = 0_u32) : {OpenRsyncCrystalCore::Receiver, FakeSender}
    options = OpenRsyncCrystalCore::Options.new(
      recursive: true, preserve_times: true, preserve_perms: true,
      preserve_uids: false, preserve_gids: !gid.zero?, preserve_links: false)
    entry = OpenRsyncCrystalCore::FileEntry.new("hello.txt", size: 5_i64,
      mtime: 1_700_000_000_u32, mode: 0o100644_u32, gid: gid)
    seed = 0x1234_5678

    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)))
    session.negotiate(OpenRsyncCrystalCore::Session::PROTOCOL, seed)

    peer = FakeSender.new(OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer_in, peer_out)),
      entry, options.flist_options, seed, "hello".to_slice, behaviour)
    {OpenRsyncCrystalCore::Receiver.new(session, options, dest), peer}
  end
end
