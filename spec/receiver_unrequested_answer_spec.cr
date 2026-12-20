require "./spec_helper"
require "file_utils"

# A chunked pull reads the answers a peer still has for a round after the
# round's own requests are all answered, up to the marker that retires the
# chunk. Nothing is outstanding by then, so a data answer in that position is
# for a file this side never asked for in this round: whatever the receiver
# decided to leave alone (`--ignore-existing`, `--update`, an up-to-date file,
# a directory) must stay as it is. The single-list path already refuses this
# (`collect_answers`); these specs pin the same rule where the chunked path
# reads leftovers.
#
# The peer is scripted: the root's chunk and a second chunk are written by the
# sending side's own writer, and each spec decides what the peer says between
# the requests and the marker.
class ReceiverUnrequestedAnswerTest < Minitest::Test
  PROTOCOL =          31
  SEED     = 0x0bad_c0de

  PATIENCE = 20.seconds

  MTIME = 1_600_000_000_u32

  ITEM_TRANSFER     = OpenRsyncCrystalCore::Receiver::ITEM_TRANSFER
  ITEM_REPORT_XATTR = OpenRsyncCrystalCore::Receiver::ITEM_REPORT_XATTR

  private def transfer_options(ignore_existing : Bool = false,
                               update : Bool = false) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, ignore_existing: ignore_existing, update: update)
  end

  private def node(name : String, mode : UInt32, size : Int64) : OpenRsyncCrystalCore::LocalTree::Node
    OpenRsyncCrystalCore::LocalTree::Node.new(
      OpenRsyncCrystalCore::FileEntry.new(name, size: size, mtime: MTIME, mode: mode),
      "/nowhere/#{name}")
  end

  private def file(name : String) : OpenRsyncCrystalCore::LocalTree::Node
    node(name, 0o100644_u32, 4_i64)
  end

  private def directory(name : String) : OpenRsyncCrystalCore::LocalTree::Node
    node(name, 0o040755_u32, 40_i64)
  end

  # The root's chunk ("." and a, b, d) and the chunk of d ("d/x"), as the
  # sending side's writer produces them, and the index every name has in the
  # numbering both sides share.
  private def walk(transfer : OpenRsyncCrystalCore::Options) : {Array(Bytes), Bytes, Hash(String, Int32)}
    io = IO::Memory.new
    options = transfer.flist_options(PROTOCOL, true, false)
    writer = OpenRsyncCrystalCore::FlistWriter.new(Wire.new(io), options, PROTOCOL)
    dot = directory(".")
    dot.entry.top_level = true
    writer.write([dot, file("a"), file("b"), directory("d")], dot)
    pieces = [io.to_slice.dup]
    io.clear

    writer.write([file("d/x")], writer.directories[1])
    pieces << io.to_slice.dup
    io.clear

    writer.eof!
    ending = io.to_slice.dup

    # One wire over both chunks: the marker that introduces the second one is
    # an index, and indexes travel as deltas of the one before.
    reader = OpenRsyncCrystalCore::FileChunks.new(options.with_inline_ids)
    both = Wire.new(IO::Memory.new(pieces[0] + pieces[1]))
    reader.read_chunk(both)
    marker = both.read_ndx(PROTOCOL)
    reader.read_chunk(both, Wire::NDX_FLIST_OFFSET - marker)
    indexes = Hash(String, Int32).new
    reader.entries.each { |entry| indexes[entry.name] = entry.wire_index }
    {pieces, ending, indexes}
  end

  # One scripted chunked pull. *setup* prepares the destination; the block
  # plays the peer with the first chunk already written and the receiver's
  # requests still to be read. Returns what the receiver ended with.
  private def with_pull(transfer : OpenRsyncCrystalCore::Options, setup : String -> Nil,
                        batch : Bool = false, & : Wire, Array(Bytes), Bytes, Hash(String, Int32) -> Nil) : {Exception?, String}
    root = File.join(Dir.tempdir, "openrsync-unrequested-#{Random::Secure.hex(4)}")
    dest = File.join(root, "dest")
    Dir.mkdir_p(dest)
    setup.call(dest)
    chunks, ending, indexes = walk(transfer)

    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      Wire.new(SpecDuplex.new(ours_in, ours_out)),
      local_version: PROTOCOL, inc_recurse_requested: true, batch: batch)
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
      # No filter list travels: this side asked for none (no delete, no -m).
      peer.write_bytes(chunks[0])
      peer.flush

      yield peer, chunks, ending, indexes
      # The script is over: a receiver that is still waiting for more sees the
      # end of the stream and fails, instead of the spec waiting it out.
      peer_out.close

      error = select
      when value = done.receive
        value
      when timeout(PATIENCE)
        raise "the receiver never finished"
      end
      {error, dest}
    ensure
      peer_in.close rescue nil
      peer_out.close rescue nil
      ours_in.close rescue nil
      ours_out.close rescue nil
      # The destination is read by the caller after this returns, so it is
      # removed by the caller too (#cleanup).
    end
  end

  private def cleanup(dest : String) : Nil
    FileUtils.rm_rf(File.dirname(dest))
  end

  # The request the receiver writes for one file: the index, the change flags
  # and the block prologue of a basis that is not there.
  private def read_request(peer : Wire) : Int32
    index = peer.read_ndx(PROTOCOL)
    flags = peer.read_short
    # A receiving server also names what needs no data, with the flags its
    # client prints; those requests carry nothing after the flags.
    while flags & ITEM_TRANSFER == 0
      skip_item(peer, flags)
      index = peer.read_ndx(PROTOCOL)
      flags = peer.read_short
    end
    peer.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE)
    index
  end

  private def skip_item(peer : Wire, flags : UInt16) : Nil
    peer.read_vstring if flags & 0x1000_u16 != 0
  end

  private def expect_marker(peer : Wire) : Nil
    loop do
      marker = peer.read_ndx(PROTOCOL)
      return if marker == Wire::NDX_DONE
      raise "expected a round to end, got #{marker}" if marker < 0

      skip_item(peer, peer.read_short)
    end
  end

  # A data answer with the whole file as its literal data.
  private def write_data(peer : Wire, index : Int32, content : String) : Nil
    peer.write_ndx(index, PROTOCOL)
    peer.write_short(ITEM_TRANSFER)
    peer.write_bytes(OpenRsyncCrystalCore::BlkSet.new(0, 0, 0, 0).ack_bytes)
    peer.write_int(content.bytesize)
    peer.write_bytes(content.to_slice)
    peer.write_int(0)
    peer.write_bytes(OpenRsyncCrystalCore::Checksum.file(content.to_slice, nil,
      OpenRsyncCrystalCore::Checksum::Algorithm.for(PROTOCOL)))
  end

  # The bare answer a data answer starts with; nothing follows it because the
  # receiver is expected to refuse before it reads a body.
  private def write_bare_transfer(peer : Wire, index : Int32) : Nil
    peer.write_ndx(index, PROTOCOL)
    peer.write_short(ITEM_TRANSFER)
  end

  # The second chunk and the rest of a clean walk, once the first round's
  # marker has been read: the sender writes the chunk ahead of the answer that
  # closes the round, and after the last one the end of the walk and the rounds
  # a transfer closes with.
  private def finish_walk(peer : Wire, chunks : Array(Bytes), ending : Bytes,
                          slots : Hash(String, Int32)) : Nil
    peer.write_bytes(chunks[1])
    peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
    peer.flush
    assert_equal slots["d/x"], read_request(peer)
    write_data(peer, slots["d/x"], "deep")
    peer.flush
    expect_marker(peer)
    peer.write_bytes(ending)
    4.times { peer.write_ndx(Wire::NDX_DONE, PROTOCOL) }
    peer.flush
  end

  private def refused(error : Exception?, pattern : Regex) : Nil
    unless error.is_a?(OpenRsyncCrystalCore::ProtocolError)
      flunk "expected a ProtocolError, got #{error.inspect}"
    end
    assert_match(pattern, error.message.to_s)
  end

  private def prepare(files : Hash(String, String), mtime : UInt32 = MTIME) : String -> Nil
    ->(dest : String) do
      files.each do |name, content|
        path = File.join(dest, name)
        File.write(path, content)
        File.utime(Time.unix(mtime), Time.unix(mtime), path)
      end
    end
  end

  # The scenario of the advisory: a is asked for and answered, and the peer
  # then answers b, which `--ignore-existing` promised to leave alone. The
  # answer comes where the round's leftovers are read, after this side's marker.
  def test_an_answer_for_a_file_ignore_existing_left_alone_is_refused
    transfer = transfer_options(ignore_existing: true)
    error, dest = with_pull(transfer, prepare({"b" => "mine"})) do |peer, _chunks, _ending, slots|
      assert_equal slots["a"], read_request(peer)
      write_data(peer, slots["a"], "good")
      peer.flush
      expect_marker(peer)
      write_data(peer, slots["b"], "evil")
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
    end
    begin
      assert_equal "mine", File.read(File.join(dest, "b"))
      refused(error, /b, which was not asked for/)
    ensure
      cleanup(dest)
    end
  end

  def test_an_answer_for_a_file_update_left_alone_is_refused
    newer = 1_700_000_000_u32
    transfer = transfer_options(update: true)
    error, dest = with_pull(transfer, prepare({"a" => "mine", "b" => "mine"}, newer)) do |peer, _chunks, _ending, slots|
      expect_marker(peer)
      write_data(peer, slots["b"], "evil")
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
    end
    begin
      assert_equal "mine", File.read(File.join(dest, "b"))
      refused(error, /b, which was not asked for/)
    ensure
      cleanup(dest)
    end
  end

  def test_an_answer_for_an_up_to_date_file_is_refused
    transfer = transfer_options
    error, dest = with_pull(transfer, prepare({"a" => "same", "b" => "same"})) do |peer, _chunks, _ending, slots|
      expect_marker(peer)
      write_data(peer, slots["b"], "evil")
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
    end
    begin
      assert_equal "same", File.read(File.join(dest, "b"))
      refused(error, /b, which was not asked for/)
    ensure
      cleanup(dest)
    end
  end

  # A request is good for one answer: the second data answer for a file that
  # was already answered must not rewrite it.
  def test_a_second_answer_for_an_answered_file_is_refused
    transfer = transfer_options
    error, dest = with_pull(transfer, prepare({"b" => "same"})) do |peer, _chunks, _ending, slots|
      assert_equal slots["a"], read_request(peer)
      write_data(peer, slots["a"], "good")
      peer.flush
      expect_marker(peer)
      write_data(peer, slots["a"], "evil")
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
    end
    begin
      assert_equal "good", File.read(File.join(dest, "a"))
      refused(error, /a, which was not asked for/)
    ensure
      cleanup(dest)
    end
  end

  # d's chunk has arrived when the peer answers for its file, but nothing in it
  # has been looked at, let alone asked for.
  def test_an_answer_for_a_chunk_not_yet_processed_is_refused
    transfer = transfer_options(ignore_existing: true)
    setup = prepare({"a" => "mine", "b" => "mine"})
    error, dest = with_pull(transfer, ->(dir : String) {
      setup.call(dir)
      Dir.mkdir_p(File.join(dir, "d"))
      File.write(File.join(dir, "d", "x"), "mine")
    }) do |peer, chunks, _ending, slots|
      expect_marker(peer)
      peer.write_bytes(chunks[1])
      write_data(peer, slots["d/x"], "evil")
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
    end
    begin
      assert_equal "mine", File.read(File.join(dest, "d", "x"))
      refused(error, /d\/x, which was not asked for/)
    ensure
      cleanup(dest)
    end
  end

  # a was asked for and answered in the first round; the chunk is retired by
  # the time the second round runs, and an answer naming it is for nobody.
  def test_an_answer_for_a_retired_chunk_is_refused
    transfer = transfer_options
    error, dest = with_pull(transfer, prepare({"b" => "same"})) do |peer, chunks, _ending, slots|
      assert_equal slots["a"], read_request(peer)
      write_data(peer, slots["a"], "good")
      peer.flush
      expect_marker(peer)
      peer.write_bytes(chunks[1])
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
      assert_equal slots["d/x"], read_request(peer)
      write_data(peer, slots["d/x"], "deep")
      peer.flush
      expect_marker(peer)
      write_data(peer, slots["a"], "evil")
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
    end
    begin
      assert_equal "good", File.read(File.join(dest, "a"))
      refused(error, /a, which was not asked for/)
    ensure
      cleanup(dest)
    end
  end

  def test_a_transfer_answer_for_a_directory_is_refused
    transfer = transfer_options(ignore_existing: true)
    error, dest = with_pull(transfer, prepare({"a" => "mine", "b" => "mine"})) do |peer, _chunks, _ending, slots|
      expect_marker(peer)
      write_bare_transfer(peer, slots["d"])
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
    end
    begin
      refused(error, /d, which was not asked for/)
    ensure
      cleanup(dest)
    end
  end

  def test_a_transfer_answer_for_the_root_is_refused
    transfer = transfer_options(ignore_existing: true)
    error, dest = with_pull(transfer, prepare({"a" => "mine", "b" => "mine"})) do |peer, _chunks, _ending, slots|
      expect_marker(peer)
      write_bare_transfer(peer, slots["."])
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
    end
    begin
      refused(error, /\., which was not asked for/)
    ensure
      cleanup(dest)
    end
  end

  # An index that names nothing is still reported as unknown.
  def test_a_transfer_answer_for_an_unknown_index_is_refused
    transfer = transfer_options(ignore_existing: true)
    error, dest = with_pull(transfer, prepare({"a" => "mine", "b" => "mine"})) do |peer, _chunks, _ending, _ix|
      expect_marker(peer)
      write_bare_transfer(peer, 99)
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
    end
    begin
      refused(error, /unknown file index 99/)
    ensure
      cleanup(dest)
    end
  end

  # An attribute report for an entry this side never reported is refused, which
  # is what keeps a leftover answer from carrying values for a file that was to
  # be left alone.
  def test_an_attribute_report_for_an_entry_never_reported_is_refused
    transfer = transfer_options(ignore_existing: true)
    error, dest = with_pull(transfer, prepare({"a" => "mine", "b" => "mine"})) do |peer, _chunks, _ending, slots|
      expect_marker(peer)
      peer.write_ndx(slots["b"], PROTOCOL)
      peer.write_short(ITEM_REPORT_XATTR)
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
    end
    begin
      refused(error, /never reported/)
    ensure
      cleanup(dest)
    end
  end

  # What stays: an answer with no data in it is the peer's report on an entry,
  # it is consumed, and the transfer goes on to its end.
  def test_a_report_only_answer_is_still_consumed
    transfer = transfer_options(ignore_existing: true)
    error, dest = with_pull(transfer, prepare({"b" => "mine"})) do |peer, chunks, ending, slots|
      assert_equal slots["a"], read_request(peer)
      write_data(peer, slots["a"], "good")
      peer.flush
      expect_marker(peer)
      peer.write_ndx(slots["b"], PROTOCOL)
      peer.write_short(0_u16)
      finish_walk(peer, chunks, ending, slots)
    end
    begin
      assert_nil error
      assert_equal "mine", File.read(File.join(dest, "b"))
      assert_equal "good", File.read(File.join(dest, "a"))
      assert_equal "deep", File.read(File.join(dest, "d", "x"))
    ensure
      cleanup(dest)
    end
  end

  # And an ordinary chunked pull, nothing hostile in it, still lands.
  def test_a_normal_chunked_pull_succeeds
    transfer = transfer_options
    error, dest = with_pull(transfer, ->(_dir : String) { }) do |peer, chunks, ending, slots|
      requested = [read_request(peer), read_request(peer)]
      assert_equal [slots["a"], slots["b"]], requested.sort
      write_data(peer, slots["a"], "good")
      write_data(peer, slots["b"], "fine")
      peer.flush
      expect_marker(peer)
      finish_walk(peer, chunks, ending, slots)
    end
    begin
      assert_nil error
      assert_equal "good", File.read(File.join(dest, "a"))
      assert_equal "fine", File.read(File.join(dest, "b"))
      assert_equal "deep", File.read(File.join(dest, "d", "x"))
    ensure
      cleanup(dest)
    end
  end

  # A replayed recording is the one peer that answers ahead of the requests: the
  # file holds a later chunk's answers before the round that retires the chunk
  # before them. Such an answer is still taken, for a regular file, and the
  # request the replay makes afterwards finds the name landed.
  def test_a_replay_still_takes_an_answer_that_runs_ahead_of_the_requests
    transfer = transfer_options
    error, dest = with_pull(transfer, prepare({"b" => "same"}), batch: true) do |peer, chunks, ending, slots|
      assert_equal slots["a"], read_request(peer)
      write_data(peer, slots["a"], "good")
      peer.flush
      expect_marker(peer)
      peer.write_bytes(chunks[1])
      write_data(peer, slots["d/x"], "deep")
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
      expect_marker(peer)
      peer.write_bytes(ending)
      4.times { peer.write_ndx(Wire::NDX_DONE, PROTOCOL) }
      peer.flush
    end
    begin
      assert_nil error
      assert_equal "good", File.read(File.join(dest, "a"))
      assert_equal "deep", File.read(File.join(dest, "d", "x"))
    ensure
      cleanup(dest)
    end
  end

  def test_a_replay_takes_one_answer_for_a_file_and_no_second
    transfer = transfer_options
    error, dest = with_pull(transfer, prepare({"b" => "same"}), batch: true) do |peer, _chunks, _ending, slots|
      assert_equal slots["a"], read_request(peer)
      write_data(peer, slots["a"], "good")
      peer.flush
      expect_marker(peer)
      write_data(peer, slots["b"], "once")
      write_data(peer, slots["b"], "evil")
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
    end
    begin
      assert_equal "once", File.read(File.join(dest, "b"))
      refused(error, /b twice/)
    ensure
      cleanup(dest)
    end
  end

  def test_a_replay_refuses_a_transfer_answer_for_a_directory
    transfer = transfer_options
    error, dest = with_pull(transfer, prepare({"a" => "same", "b" => "same"}), batch: true) do |peer, _chunks, _ending, slots|
      expect_marker(peer)
      write_bare_transfer(peer, slots["d"])
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
    end
    begin
      refused(error, /d, which is not a regular file/)
    ensure
      cleanup(dest)
    end
  end
end
