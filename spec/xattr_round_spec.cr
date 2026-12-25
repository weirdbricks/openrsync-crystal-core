require "./spec_helper"
require "digest/md5"
require "file_utils"

# The attribute round from the receiving side, driven by a peer that is not
# stock rsync: what the receiver puts on the wire when it asks for a value the
# list could only describe by digest, what it does with the answer, and the one
# answer it refuses. The stock-rsync half of the same round is in interop_spec.
class XattrRoundPeerTest < Minitest::Test
  # A value long enough that the file list carries its digest rather than the
  # value itself.
  BIG = "A" * 40

  # What the peer answers with.
  enum Behaviour
    # The value the request named.
    Answers

    # A value the request named, on a file whose data the sink already holds:
    # the receiver must take it from the copy the file replaces instead.
    AnswersNothingAsked

    # The attribute bit, although the request never carried it.
    ClaimsReport

    # A position the set does not hold.
    StrayPosition
  end

  # The sending half of a protocol-31 transfer, cut down to one file: the list,
  # the request that follows it, and the answer to that request.
  class ScriptedPeer
    # The change flags the receiver put after its index.
    getter flags : UInt16

    # The positions the receiver asked for, in the order they arrived.
    getter positions : Array(Int32)

    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entry : OpenRsyncCrystalCore::FileEntry,
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @session : OpenRsyncCrystalCore::Session,
                   @behaviour : Behaviour)
      @flags = 0_u16
      @positions = [] of Int32
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new([@entry]).write(@wire, @options)

      index = @wire.read_ndx(31)
      raise "the file was not asked for" unless index == 0

      @flags = @wire.read_short
      # The request message: one position per value wanted, each relative to
      # the one before it, ended by a zero.
      current = 0
      loop do
        step = @wire.read_varint
        break if step.zero?

        current += step
        @positions << current
      end
      ack = @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE)

      @wire.write_ndx(0, 31)
      @wire.write_short(answered_flags)
      write_answer
      @wire.write_bytes(ack)
      body
      phases
    end

    # A peer that claims a report nothing asked for sets the attribute bit even
    # though the request it answers did not carry it. The one behaviour that
    # answers a request asking for nothing carries the transfer bit alone.
    private def answered_flags : UInt16
      return OpenRsyncCrystalCore::Receiver::ITEM_TRANSFER if @behaviour.answers_nothing_asked?

      OpenRsyncCrystalCore::Receiver::ITEM_TRANSFER |
        OpenRsyncCrystalCore::Receiver::ITEM_REPORT_XATTR
    end

    private def write_answer : Nil
      return if @behaviour.answers_nothing_asked?

      # The stray answer names the second position of a set that holds one.
      step = @behaviour.stray_position? ? 2 : 1
      @wire.write_varint(step)
      @wire.write_varint(BIG.bytesize)
      @wire.write_bytes(BIG.to_slice)
      @wire.write_byte(0_u8)
    end

    private def body : Nil
      @wire.write_int(5)
      @wire.write_bytes("hello".to_slice)
      @wire.write_int(0)
      # The digest that closes the answer is the session's own: the algorithm
      # the two ends settled on, seeded only where the session seeds one.
      @wire.write_bytes(OpenRsyncCrystalCore::Checksum.file("hello".to_slice,
        @session.checksum_seed, @session.checksum_algorithm))
    end

    # The rounds a protocol-31 transfer closes with: a marker answered for each
    # one the receiver sends, the totals a client receiver reads after its
    # delay round, the round 31 gives the generator's deletions, and the
    # goodbye.
    private def phases : Nil
      @wire.write_ndx(-1, 31)
      raise "expected the redo round" unless @wire.read_ndx(31) == -1

      @wire.write_ndx(-1, 31)
      raise "expected the delay round" unless @wire.read_ndx(31) == -1

      @wire.write_ndx(-1, 31)
      5.times { @wire.write_varlong30(0_i64, 3, 31) }
      raise "expected the deletion round" unless @wire.read_ndx(31) == -1

      @wire.write_ndx(-1, 31)
      raise "expected the goodbye" unless @wire.read_ndx(31) == -1
    end
  end

  # A receiver whose one file is missing, so it is asked for, and whose list
  # entry names one value by digest: the request that follows names the
  # position of that value before the block prologue, and the answer lands on
  # the file.
  def test_a_long_value_is_asked_for_and_applied
    with_dest do |dest|
      receiver, peer = pair(Behaviour::Answers, dest)
      run_pair(receiver, peer)

      assert_equal OpenRsyncCrystalCore::Receiver::ITEM_TRANSFER |
                   OpenRsyncCrystalCore::Receiver::ITEM_REPORT_XATTR, peer.flags
      assert_equal [1], peer.positions, "the request should name the one value by digest"
      assert_equal 1, receiver.xattr_values_received
      assert_equal BIG, spec_xattr_text(File.join(dest, "hello.txt"), "user.big")
      assert_equal "hello", File.read(File.join(dest, "hello.txt"))
    end
  end

  # A value the copy in the sink already answers for is not asked for at all,
  # and the file that replaces that copy still lands with it: what the delta
  # costs in attribute bytes is nothing.
  def test_a_value_the_sink_already_holds_is_taken_from_its_copy
    with_dest do |dest|
      target = File.join(dest, "hello.txt")
      # A zero-length copy, so the receiver offers an empty basis and the peer
      # has no block checksums to read, while the attribute it already holds is
      # still the one the entry names.
      File.write(target, "")
      spec_set_xattr(target, "user.big", BIG)

      receiver, peer = pair(Behaviour::AnswersNothingAsked, dest)
      run_pair(receiver, peer)

      assert_equal OpenRsyncCrystalCore::Receiver::ITEM_TRANSFER, peer.flags
      assert_empty peer.positions, "a value the sink already holds should not be asked for"
      assert_equal 0, receiver.xattr_values_received
      assert_equal BIG, spec_xattr_text(target, "user.big"),
        "the file landed without the value its predecessor held"
      assert_equal "hello", File.read(target)
    end
  end

  # The flag is the peer's claim, and an answer to a report this side never
  # sent would have this side write an attribute the sender never described.
  def test_an_answer_for_an_entry_that_never_reported_is_refused
    with_dest do |dest|
      target = File.join(dest, "hello.txt")
      File.write(target, "hello")
      spec_set_xattr(target, "user.big", BIG)

      receiver, peer = pair(Behaviour::ClaimsReport, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { receiver.run }
      assert_includes error.message.to_s, "which this side never reported"
      assert_equal BIG, spec_xattr_text(target, "user.big"),
        "the sink's own attributes should have been left alone"
    end
  end

  # A position the set does not hold is refused rather than clamped onto a
  # value that was never asked for.
  def test_an_answer_for_a_position_outside_the_set_is_refused
    with_dest do |dest|
      receiver, peer = pair(Behaviour::StrayPosition, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { receiver.run }
      assert_includes error.message.to_s, "outside the 1-name set"
      refute File.exists?(File.join(dest, "hello.txt"))
    end
  end

  private def with_dest(&)
    dest = File.join(Dir.tempdir, "openrsync-xattr-round-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dest)
    begin
      yield dest
    ensure
      FileUtils.rm_rf(dest)
    end
  end

  # The receiver, and a peer whose own failures surface through `run_pair`.
  private def pair(behaviour : Behaviour, dest : String)
    seed = 0x1234_5678
    options = OpenRsyncCrystalCore::Options.new(recursive: true,
      preserve_times: true, preserve_perms: true, xattrs: true)
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)),
      local_version: 31)
    session.negotiate(31, seed)

    entry = OpenRsyncCrystalCore::FileEntry.new("hello.txt", size: 5_i64,
      mtime: 1_700_000_000_u32, mode: 0o100644_u32)
    entry.xattrs = [OpenRsyncCrystalCore::Xattr.described("user.big", BIG.bytesize,
      Digest::MD5.digest(BIG))]

    peer = ScriptedPeer.new(OpenRsyncCrystalCore::Wire.new(
      SpecDuplex.new(peer_in, peer_out)), entry, options.flist_options(31), session,
      behaviour)
    {OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: nil), peer}
  end

  private def run_pair(receiver : OpenRsyncCrystalCore::Receiver,
                       peer : ScriptedPeer) : Nil
    done = spawn_peer(peer)
    receiver.run
    if error = done.receive
      raise error
    end
  end

  private def spawn_peer(peer : ScriptedPeer) : Channel(Exception?)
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
end
