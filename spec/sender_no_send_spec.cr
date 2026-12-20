require "./spec_helper"
require "file_utils"

# What a sending side does with a file it was asked for and cannot send: it
# counts an error and says so with `MSG_NO_SEND`, so a receiver that is waiting
# for the answer stops waiting. Stock rsync 3.5.0 sends the message from
# protocol 30 and not at 27 or 29 (measured by capturing its writes); it is a
# frame of its own, four bytes of index, written the moment the file is skipped.
#
# The peer is scripted. A skipped file's message is read back from the frames
# the peer's wire set aside, and what came after it proves the order.
class SenderNoSendTest < Minitest::Test
  SEED     = 0x1234_5678
  PATIENCE = 20.seconds

  NO_SEND = OpenRsyncCrystalCore::IOTag::NoSend

  # A tree of `bad` (the file that will not be sent) and `good`, both with
  # their own text. With no directory the list is one chunk and the end of the
  # walk.
  private def with_tree(&)
    root = File.join(Dir.tempdir, "openrsync-sender-no-send-#{Random::Secure.hex(4)}")
    source = File.join(root, "source")
    Dir.mkdir_p(source)
    begin
      File.write(File.join(source, "bad"), "will not go\n")
      File.write(File.join(source, "good"), "goes\n")
      yield source
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def sender_options : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, preserve_uids: true, preserve_gids: true)
  end

  # One chunked transfer at *protocol* with the sender's writes framed or not,
  # as a side that has agreed to multiplex would have them. Yields the peer's
  # reader of the chunks and the entry numbers.
  private def with_transfer(source : String, protocol : Int32 = 31, framed : Bool = true,
                            &script : Wire, Hash(String, Int32) -> Nil) : Nil
    transfer = sender_options
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    wire = Wire.new(SpecDuplex.new(ours_in, ours_out))
    wire.multiplex_writes = framed
    session = OpenRsyncCrystalCore::Session.new(wire, local_version: protocol,
      inc_recurse_requested: protocol >= 30)
    session.negotiate(protocol, SEED)
    # A list below protocol 30 is one piece and has no flag word to announce.
    if protocol >= 30
      session.negotiate_flags(OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST |
                              OpenRsyncCrystalCore::CompatFlags::INC_RECURSE)
    end
    session.seed = SEED

    sender = OpenRsyncCrystalCore::Sender.new(session, transfer, ["#{source}/"])
    done = Channel(Exception?).new(1)
    spawn do
      sender.run
      done.send(nil)
    rescue error
      done.send(error)
    end

    peer = Wire.new(SpecDuplex.new(peer_in, peer_out))
    peer.multiplex_reads = framed
    options = transfer.flist_options(protocol, protocol >= 31, false)
    begin
      indexes = Hash(String, Int32).new
      if protocol >= 30
        chunks = OpenRsyncCrystalCore::FileChunks.new(options,
          OpenRsyncCrystalCore::FileChunks::MAX_ENTRIES,
          OpenRsyncCrystalCore::FileChunks::MAX_NAME_BYTES)
        chunks.read_chunk(peer)
        chunks.entries.each { |entry| indexes[entry.name] = entry.wire_index }
      else
        list = OpenRsyncCrystalCore::FileList.read(peer, options)
        peer.read_int
        list.entries.each_with_index { |entry, index| indexes[entry.name] = index }
      end
      played = Channel(Exception?).new(1)
      spawn do
        script.call(peer, indexes)
        played.send(nil)
      rescue error
        played.send(error)
      end
      select
      when failure = played.receive
        raise failure if failure
      when timeout(PATIENCE)
        raise "the sender stopped answering the script"
      end
    ensure
      peer_in.close rescue nil
      peer_out.close rescue nil
      ours_in.close rescue nil
      ours_out.close rescue nil
    end
  end

  # An ordinary request for a whole file: no basis, so no blocks.
  private def request(peer : Wire, index : Int32, protocol : Int32 = 31) : Nil
    peer.write_ndx(index, protocol)
    peer.write_short(OpenRsyncCrystalCore::Sender::ITEM_TRANSFER)
    4.times { peer.write_int(0) }
    peer.flush
  end

  # Takes one whole-file answer off the wire, and returns the text it carried.
  private def read_answer(peer : Wire, index : Int32, protocol : Int32 = 31) : String
    first = peer.read_ndx(protocol)
    # The end of the walk is written ahead of the first answer.
    first = peer.read_ndx(protocol) if first == Wire::NDX_FLIST_EOF
    assert_equal index, first
    peer.read_short
    4.times { peer.read_int }
    text = IO::Memory.new
    loop do
      count = peer.read_int
      break if count.zero?

      text.write(peer.read_bytes(count))
    end
    16.times { peer.read_byte }
    text.to_s
  end

  # The indexes of the no-send messages the peer's wire has seen.
  private def no_sends(peer : Wire) : Array(Int32)
    peer.peer_messages.select { |frame| frame.tag == NO_SEND }.map do |frame|
      assert_equal 4, frame.payload.size
      IO::ByteFormat::LittleEndian.decode(Int32, frame.payload)
    end
  end

  private def readable?(path : String) : Bool
    File.open(path, &.close)
    true
  rescue File::Error
    false
  end

  # A file mode of zero stops nobody who is root, so the spec that relies on it
  # has nothing to prove there.
  private def skip_when_root(source : String, &) : Nil
    File.chmod(File.join(source, "bad"), 0o000)
    # Root reads anything, and then there is nothing to prove.
    return if readable?(File.join(source, "bad"))

    yield
  end

  # A file the sender cannot open is announced, ahead of the next answer.
  def test_an_unreadable_file_is_announced_before_the_next_answer
    with_tree do |source|
      skip_when_root(source) do
        with_transfer(source) do |peer, slots|
          bad = slots["bad"]
          good = slots["good"]
          request(peer, bad)
          request(peer, good)

          assert_equal "goes\n", read_answer(peer, good)
          assert_equal [bad], no_sends(peer)
        end
      end
    end
  end

  # The same at protocol 30, the first one that has the message.
  def test_a_file_that_vanished_is_announced_at_protocol_30
    with_tree do |source|
      with_transfer(source, protocol: 30) do |peer, slots|
        bad = slots["bad"]
        good = slots["good"]
        File.delete(File.join(source, "bad"))
        request(peer, bad, 30)
        request(peer, good, 30)

        assert_equal "goes\n", read_answer(peer, good, 30)
        assert_equal [bad], no_sends(peer)
      end
    end
  end

  # The file is sent as it is now, the way stock rsync sends what its `fstat`
  # at open finds: a log somebody is appending to is not the size the list
  # said, and the receiver takes it for what it is.
  def test_a_file_that_grew_is_sent_as_it_is_now
    with_tree do |source|
      with_transfer(source) do |peer, slots|
        bad = slots["bad"]
        good = slots["good"]
        File.open(File.join(source, "bad"), "a") { |io| io << "more\n" }
        request(peer, bad)
        request(peer, good)

        assert_equal "will not go\nmore\n", read_answer(peer, bad)
        assert_equal "goes\n", read_answer(peer, good)
        assert_empty no_sends(peer)
        assert_equal 0, peer.peer_io_error
      end
    end
  end

  def test_a_file_that_shrank_is_sent_as_it_is_now
    with_tree do |source|
      with_transfer(source) do |peer, slots|
        bad = slots["bad"]
        good = slots["good"]
        File.write(File.join(source, "bad"), "ab")
        request(peer, bad)
        request(peer, good)

        assert_equal "ab", read_answer(peer, bad)
        assert_equal "goes\n", read_answer(peer, good)
        assert_empty no_sends(peer)
      end
    end
  end

  # A name that is gone says why it was skipped: the vanished bit, which a
  # receiver settles on exit 24 and still deletes after (stock rsync does the
  # same), where a file that cannot be read says the general one.
  def test_a_vanished_file_is_reported_as_vanished_and_not_as_an_error
    with_tree do |source|
      with_transfer(source) do |peer, slots|
        bad = slots["bad"]
        good = slots["good"]
        File.delete(File.join(source, "bad"))
        request(peer, bad)
        request(peer, good)

        assert_equal "goes\n", read_answer(peer, good)
        assert_equal [bad], no_sends(peer)
        assert_equal OpenRsyncCrystalCore::FileList::IOERR_VANISHED, peer.peer_io_error
      end
    end
  end

  def test_an_unreadable_file_is_reported_with_the_general_bit
    with_tree do |source|
      skip_when_root(source) do
        with_transfer(source) do |peer, slots|
          bad = slots["bad"]
          good = slots["good"]
          request(peer, bad)
          request(peer, good)

          assert_equal "goes\n", read_answer(peer, good)
          assert_equal OpenRsyncCrystalCore::FileList::IOERR_GENERAL, peer.peer_io_error
        end
      end
    end
  end

  # A name that is a device now cannot be read as the bytes the list described,
  # even when its size agrees (a device reads as empty here).
  def test_a_file_that_is_no_longer_a_regular_file_is_announced
    with_tree do |source|
      File.write(File.join(source, "bad"), "")
      with_transfer(source) do |peer, slots|
        bad = slots["bad"]
        good = slots["good"]
        File.delete(File.join(source, "bad"))
        File.symlink("/dev/null", File.join(source, "bad"))
        request(peer, bad)
        request(peer, good)

        assert_equal "goes\n", read_answer(peer, good)
        assert_equal [bad], no_sends(peer)
      end
    end
  end

  # Every skipped file has its own message, and a file that can be sent is not
  # announced.
  def test_one_message_per_skipped_file_and_none_for_a_file_that_is_sent
    with_tree do |source|
      with_transfer(source) do |peer, slots|
        bad = slots["bad"]
        good = slots["good"]
        File.delete(File.join(source, "bad"))
        request(peer, bad)
        request(peer, good)
        request(peer, bad)
        request(peer, good)

        assert_equal "goes\n", read_answer(peer, good)
        assert_equal "goes\n", read_answer(peer, good)
        assert_equal [bad, bad], no_sends(peer)
      end
    end
  end

  # Below protocol 30 the message does not exist. Stock rsync sends nothing at
  # 29 even over a framed stream, and a peer there counts the missing answer
  # when the round's marker arrives.
  def test_nothing_is_announced_below_protocol_30
    with_tree do |source|
      with_transfer(source, protocol: 29) do |peer, slots|
        # The stream is framed here on purpose: the only thing left to say no
        # at this version is the protocol rule.
        bad = slots["bad"]
        good = slots["good"]
        File.delete(File.join(source, "bad"))
        request(peer, bad, 29)
        request(peer, good, 29)

        assert_equal "goes\n", read_answer(peer, good, 29)
        assert_empty no_sends(peer)
      end
    end
  end

  # A file cut short while it is being read is closed out with a digest that
  # cannot match, and the read error is said from protocol 30 only.
  def test_a_source_cut_while_it_is_read_is_reported_from_protocol_30
    {29 => 0, 31 => OpenRsyncCrystalCore::FileList::IOERR_GENERAL}.each do |protocol, bits|
      with_tree do |source|
        path = File.join(source, "bad")
        # More than the pipe holds, so the sender is still reading at the cut.
        File.write(path, Bytes.new(2_000_000))
        with_transfer(source, protocol: protocol) do |peer, slots|
          request(peer, slots["bad"], protocol)
          sleep 50.milliseconds
          File.open(path, "r+", &.truncate(10))
          request(peer, slots["good"], protocol)

          assert read_answer(peer, slots["bad"], protocol).bytesize < 2_000_000
          assert_equal "goes\n", read_answer(peer, slots["good"], protocol)
          assert_equal bits, peer.peer_io_error, "at protocol #{protocol}"
        end
      end
    end
  end

  # A side whose writes are not framed has nowhere to put a tag: nothing is
  # written, and the next answer is read as raw bytes, intact.
  def test_a_sender_that_writes_raw_announces_nothing_and_stays_in_step
    with_tree do |source|
      with_transfer(source, framed: false) do |peer, slots|
        bad = slots["bad"]
        good = slots["good"]
        File.delete(File.join(source, "bad"))
        request(peer, bad)
        request(peer, good)

        assert_equal "goes\n", read_answer(peer, good)
        assert_empty no_sends(peer)
      end
    end
  end
end
