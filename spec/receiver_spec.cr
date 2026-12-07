require "./spec_helper"
require "file_utils"

# The receiving half of a transfer against a peer that is not stock rsync: the
# redo phase, and the refusals a cooperative sender never provokes. The happy
# paths are in interop_spec.
class ReceiverTest < Minitest::Test
  # How the fake sender behaves.
  enum Behaviour
    # Answers the way a well-behaved sender does.
    Honest

    # The first answer carries the wrong bytes, the second the file asked for.
    CorruptOnce

    # Every answer carries the wrong bytes.
    CorruptAlways

    # The answer refers to a block that was never offered.
    StrayBlock

    # The answer is labelled with an index nobody asked for.
    WrongIndex

    # The redo is labelled with an index nobody asked for, while the first
    # answer keeps its own.
    RedoWrongIndex

    # The count after the file list says the peer hit an I/O error.
    ReportsErrors

    # The first phase closes with something other than the end marker.
    StrayMarker

    # The answer opens with a literal run longer than a sender may write.
    HugeLiteral

    # The answer opens with the one token that has no positive counterpart.
    MinToken
  end

  # The sending half of protocol 27, cut down to a single file.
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
      @wire.write_int(@behaviour.reports_errors? ? 1 : 0)

      markers = 0
      while markers < 2
        index = @wire.read_int
        if index == -1
          markers += 1
          # A marker that is not the end of the phase is what a peer that
          # miscounted its phases sends.
          @wire.write_int(@behaviour.stray_marker? && markers == 1 ? 5 : -1)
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
      @wire.write_int(echo(index))
      @wire.write_bytes(ack.ack_bytes)
      body
      @wire.write_int(0)
      @wire.write_bytes(OpenRsyncCrystalCore::Checksum.file(@right, @seed))
    end

    # The index the answer is labelled with. A peer that lies about it names
    # a file the receiver is not waiting for.
    private def echo(index : Int32) : Int32
      return index + 1 if @behaviour.wrong_index?
      if @behaviour.redo_wrong_index?
        return @attempts == 1 ? index : index + 1
      end

      index
    end

    # The token stream of one answer, up to its terminator.
    private def body : Nil
      if @behaviour.stray_block?
        # A token pointing at a block of a set that has none.
        @wire.write_int(OpenRsyncCrystalCore::BlkMatcher::Step.token_for(3))
      elsif @behaviour.huge_literal?
        # A well-formed answer whose only fault is a literal run no sender
        # writes, with the bytes behind it so the stream stays readable.
        @wire.write_int(OpenRsyncCrystalCore::Sender::MAX_LITERAL + 1)
        @wire.write_bytes(Bytes.new(OpenRsyncCrystalCore::Sender::MAX_LITERAL + 1) { 0x78_u8 })
      elsif @behaviour.min_token?
        @wire.write_int(Int32::MIN)
      else
        data = wrong? ? "badd!".to_slice : @right
        @wire.write_int(data.size)
        @wire.write_bytes(data)
      end
    end

    private def wrong? : Bool
      @behaviour.corrupt_always? || (@behaviour.corrupt_once? && @attempts == 1) ||
        (@behaviour.redo_wrong_index? && @attempts == 1)
    end
  end

  # A peer that sends a list of its own and then answers each request with an
  # index it was told to use, so the receiving side can be shown the answers a
  # real sender never gives. The list is the argument rather than a tree on
  # disk: these transfers are about the request and answer bookkeeping, not
  # about the bytes.
  class ScriptedSender
    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entries : Array(OpenRsyncCrystalCore::FileEntry),
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @seed : Int32, @answers : Array(Int32),
                   @output : IO? = nil, @hang_up : Bool = false)
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new(@entries).write(@wire, @options)
      # No I/O errors to report: this peer's lies are about the answers.
      @wire.write_int(0)

      if @hang_up
        # A peer that stops talking: the receiver's next read is an end of
        # stream, not an answer.
        @output.try(&.close)
        return
      end

      @answers.each do |answer|
        # Anything but a request means the receiver has stopped asking, so
        # there is nothing left to answer.
        break if @wire.read_int == -1
        OpenRsyncCrystalCore::BlkSet.from_ack(
          @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE))
        send_answer(answer)
      end

      # The two phase markers and the statistics a transfer ends with.
      @wire.write_int(-1)
      @wire.write_int(-1)
      3.times { @wire.write_long(0_i64) }
    end

    private def send_answer(index : Int32) : Nil
      @wire.write_int(index)
      @wire.write_bytes(OpenRsyncCrystalCore::BlkSet.new(0, 0, 0, 0).ack_bytes)
      @wire.write_int(4)
      @wire.write_bytes("data".to_slice)
      @wire.write_int(0)
      @wire.write_bytes(OpenRsyncCrystalCore::Checksum.file("data".to_slice, @seed))
    end
  end

  def test_a_file_the_peer_sends_intact_lands
    with_dest do |dest|
      owner, peer = pair(Behaviour::Honest, dest)

      run_pair(owner, peer)

      assert_equal "hello", File.read(File.join(dest, "hello.txt"))
      assert_equal [0], peer.requests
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

  # A literal run is a length the peer picks. The ceiling is the chunk size a
  # sender reads a file in, so anything above it is a peer trying to make this
  # side allocate a buffer the transfer could never need.
  def test_a_literal_longer_than_a_sender_writes_is_refused
    with_dest do |dest|
      owner, peer = pair(Behaviour::HugeLiteral, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/literal run of #{OpenRsyncCrystalCore::Sender::MAX_LITERAL + 1} bytes/,
        error.message)
      refute File.exists?(File.join(dest, "hello.txt"))
    end
  end

  # The two ends share one ceiling, so neither can be raised without the other.
  def test_the_literal_ceiling_is_the_sender_chunk_size
    assert_equal OpenRsyncCrystalCore::Sender::MAX_LITERAL,
      OpenRsyncCrystalCore::Receiver::MAX_LITERAL
  end

  # Int32::MIN has no positive counterpart, so working the block index out of
  # it used to raise an overflow where the token deserves a refusal.
  def test_the_smallest_token_is_refused
    with_dest do |dest|
      owner, peer = pair(Behaviour::MinToken, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/names no block/, error.message)
    end
  end

  # A sending peer says nothing here, but a peer that does is telling this side
  # the list it just read is incomplete.
  def test_a_peer_that_reports_io_errors_stops_the_transfer
    with_dest do |dest|
      owner, peer = pair(Behaviour::ReportsErrors, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/peer reported 1 I\/O errors/, error.message)
      assert_empty Dir.children(dest)
    end
  end

  def test_a_phase_marker_that_is_not_the_end_is_refused
    with_dest do |dest|
      owner, peer = pair(Behaviour::StrayMarker, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/expected the first phase to end, got 5/, error.message)
    end
  end

  # The redo phase asks for the files that failed in list order, so an answer
  # that names another index is answering a question nobody asked.
  def test_a_redo_echo_that_names_another_file_is_refused
    with_dest do |dest|
      owner, peer = pair(Behaviour::RedoWrongIndex, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/peer answered 1 where the redo of 0 was asked for/, error.message)
      refute File.exists?(File.join(dest, "hello.txt"))
    end
  end

  # Crystal reads a negative index from the end of an array, so an answer of
  # -2 used to name the second-to-last file of a list nobody indexed that way.
  def test_an_answer_for_a_negative_index_is_refused
    with_dest do |dest|
      owner, peer = scripted_pair(receiver_options, dest, three_files, [-2])
      spawn_scripted(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/unknown file index -2/, error.message)
    end
  end

  # --ignore-existing promises to leave a file alone, so an answer naming its
  # index must not overwrite it.
  def test_an_answer_for_a_file_the_receiver_skipped_is_refused
    with_dest do |dest|
      kept = File.join(dest, "b.txt")
      File.write(kept, "kept")

      # b.txt is skipped, so index one is never asked for; a peer that answers
      # it anyway is rewriting a file the option promised to leave.
      owner, peer = scripted_pair(receiver_options(ignore_existing: true), dest,
        three_files, [1])
      spawn_scripted(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/b\.txt, which was not asked for/, error.message)
      assert_equal "kept", File.read(kept)
    end
  end

  # A directory has no data to send, and the file that follows an answer is
  # built by renaming over the name.
  def test_an_answer_for_a_directory_is_refused
    with_dest do |dest|
      entries = [file_entry("a.txt"), directory_entry("sub"), file_entry("z.txt")]
      owner, peer = scripted_pair(receiver_options, dest, entries, [1])
      spawn_scripted(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/sub, which is not a regular file/, error.message)
    end
  end

  # A peer that falls silent leaves the receiver waiting for a file it asked
  # for; that is the peer's doing, not a broken transport.
  def test_a_peer_that_stops_answering_ends_the_transfer
    with_dest do |dest|
      owner, peer = scripted_pair(receiver_options, dest, three_files, [] of Int32,
        hang_up: true)
      spawn_scripted(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/stopped answering before every requested file was sent/, error.message)
      assert_empty Dir.children(dest)
    end
  end

  # A link the peer lists is made before any data arrives, so one list can
  # carry `a -> outside` and `a/passwd` together and use the first to steer the
  # second out of the sink.
  def test_a_file_below_a_link_the_peer_supplied_is_refused
    with_outside do |outside|
      with_dest do |dest|
        entries = [
          OpenRsyncCrystalCore::FileEntry.new("a", mode: 0o120777_u32, link: outside),
          file_entry("a/passwd", size: 5_i64),
        ]
        owner, peer = scripted_pair(receiver_options(preserve_links: true), dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{a/passwd: a is not a directory inside the sink}, error.message)
        # The link itself is the sink's business; nothing was written through
        # it, which is where the escape would have landed.
        assert File.symlink?(File.join(dest, "a"))
        assert_empty Dir.children(outside)
      end
    end
  end

  # The same escape with a link as the thing written: the second link would be
  # made inside the first one's target.
  def test_a_link_below_a_link_the_peer_supplied_is_refused
    with_outside do |outside|
      with_dest do |dest|
        entries = [
          OpenRsyncCrystalCore::FileEntry.new("a", mode: 0o120777_u32, link: outside),
          OpenRsyncCrystalCore::FileEntry.new("a/b", mode: 0o120777_u32, link: "passwd"),
        ]
        owner, peer = scripted_pair(receiver_options(preserve_links: true), dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{a/b: a is not a directory inside the sink}, error.message)
        assert_empty Dir.children(outside)
      end
    end
  end

  # A directory named below a link already in the sink is the same escape by
  # another route: making it with mkdir_p would walk through the link.
  def test_a_directory_below_a_link_in_the_sink_is_refused
    with_outside do |outside|
      with_dest do |dest|
        File.symlink(outside, File.join(dest, "a"))
        entries = [directory_entry("a/sub"), file_entry("a/sub/x")]
        owner, peer = scripted_pair(receiver_options, dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{a/sub: a is not a directory inside the sink}, error.message)
        assert_empty Dir.children(outside)
      end
    end
  end

  # A follower whose leader never arrived must not have its own path removed:
  # the link cannot be made, so the name stays as the sink had it. A peer with
  # -H could otherwise erase any path it cared to call a follower, since the
  # follower's data is never asked for.
  def test_a_follower_whose_leader_never_arrived_is_left_alone
    with_dest do |dest|
      victim = File.join(dest, "zzz.txt")
      File.write(victim, "kept")

      entries = [linked_entry("aaa.txt"), linked_entry("zzz.txt")]
      # --ignore-non-existing leaves the missing leader alone, so nothing
      # writes it and the group has no leader to link to.
      owner, peer = scripted_pair(receiver_options(hard_links: true,
        ignore_non_existing: true), dest, entries)
      run_scripted(owner, peer)

      assert_equal "kept", File.read(victim)
      refute File.symlink?(victim)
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

  # A directory outside the sink that a hostile list tries to write into.
  private def with_outside(&)
    outside = File.join(Dir.tempdir, "openrsync-outside-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(outside)
    begin
      yield outside
    ensure
      FileUtils.rm_rf(outside)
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

  private def run_scripted(owner : OpenRsyncCrystalCore::Receiver,
                           peer : ScriptedSender) : Nil
    done = spawn_scripted(peer)
    owner.run
    if error = done.receive
      raise error
    end
  end

  # Runs the fake peer in a fiber and hands back the channel its exception
  # arrives on. The refusing tests never wait on it: their peer is left
  # blocked on a request the receiver is not going to send.
  private def spawn_peer(peer : FakeSender) : Channel(Exception?)
    spawn_watching { peer.run }
  end

  private def spawn_scripted(peer : ScriptedSender) : Channel(Exception?)
    spawn_watching { peer.run }
  end

  private def spawn_watching(&block : ->) : Channel(Exception?)
    done = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        block.call
      rescue error
        exception = error
      end
      done.send(exception)
    end
    done
  end

  private def pair(behaviour : Behaviour, dest : String,
                   gid : UInt32 = 0_u32) : {OpenRsyncCrystalCore::Receiver, FakeSender}
    seed = 0x1234_5678
    options = receiver_options(preserve_gids: !gid.zero?)
    entry = OpenRsyncCrystalCore::FileEntry.new("hello.txt", size: 5_i64,
      mtime: 1_700_000_000_u32, mode: 0o100644_u32, gid: gid)

    receiver, peer_wire, _ = ends_of(options, dest, seed)
    peer = FakeSender.new(peer_wire, entry, options.flist_options, seed,
      "hello".to_slice, behaviour)
    {receiver, peer}
  end

  # A receiver and a peer that answers with whatever it is told to.
  private def scripted_pair(options : OpenRsyncCrystalCore::Options, dest : String,
                            entries : Array(OpenRsyncCrystalCore::FileEntry),
                            answers : Array(Int32) = [] of Int32,
                            hang_up : Bool = false) : {OpenRsyncCrystalCore::Receiver, ScriptedSender}
    seed = 0x1234_5678
    receiver, peer_wire, peer_out = ends_of(options, dest, seed)
    peer = ScriptedSender.new(peer_wire, entries, options.flist_options, seed,
      answers, peer_out, hang_up)
    {receiver, peer}
  end

  # Both ends of one transfer over a pair of pipes: the receiver, the wire the
  # peer writes to, and the peer's output, which a test closes to end the
  # stream under the receiver.
  private def ends_of(options : OpenRsyncCrystalCore::Options, dest : String,
                      seed : Int32) : {OpenRsyncCrystalCore::Receiver, OpenRsyncCrystalCore::Wire, IO}
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)))
    session.negotiate(OpenRsyncCrystalCore::Session::PROTOCOL, seed)

    {OpenRsyncCrystalCore::Receiver.new(session, options, dest),
     OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer_in, peer_out)), peer_out}
  end

  # The options a receiving test runs with: everything a plain recursive
  # transfer preserves, and nothing that skips work.
  private def receiver_options(preserve_gids : Bool = false, preserve_links : Bool = false,
                               ignore_existing : Bool = false,
                               ignore_non_existing : Bool = false,
                               hard_links : Bool = false) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, preserve_uids: false, preserve_gids: preserve_gids,
      preserve_links: preserve_links, ignore_existing: ignore_existing,
      ignore_non_existing: ignore_non_existing, hard_links: hard_links)
  end

  # Three regular files, the shortest list that makes a negative or a skipped
  # index ambiguous.
  private def three_files : Array(OpenRsyncCrystalCore::FileEntry)
    [file_entry("a.txt"), file_entry("b.txt"), file_entry("c.txt")]
  end

  private def file_entry(name : String, size : Int64 = 4_i64) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(name, size: size, mtime: 1_700_000_000_u32,
      mode: 0o100644_u32)
  end

  # A regular file that shares a device and inode with its neighbour, so the
  # two are one hard-link group.
  private def linked_entry(name : String) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(name, size: 4_i64, mtime: 1_700_000_000_u32,
      mode: 0o100644_u32, device: 7_i64, inode: 11_i64)
  end

  private def directory_entry(name : String) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(name, mtime: 1_700_000_000_u32,
      mode: 0o040755_u32)
  end
end
