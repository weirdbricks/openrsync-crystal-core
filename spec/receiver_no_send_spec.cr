require "./spec_helper"
require "file_utils"

# What a receiving side does with the message that says a file will not be sent
# (`MSG_NO_SEND`, protocol 30 and later).
#
# A sender that cannot read a file it was asked for answers nothing, and a
# receiver that went on waiting for the answer never finished. The message is
# the sender saying so: the receiver counts the file as an error, stops
# waiting for it, and lets its chunk retire. The peer is scripted, and its
# connection is framed both ways because the message is a frame of its own.
#
# The wire facts the specs rest on were measured against stock rsync 3.5.0 by
# capturing a sender's writes: a frame tagged 102 with a four byte payload, the
# index the request named, written at the moment the file is skipped.
class ReceiverNoSendTest < Minitest::Test
  PROTOCOL =          31
  SEED     = 0x0bad_c0de

  PATIENCE = 20.seconds

  MTIME = 1_600_000_000_u32

  ITEM_TRANSFER = OpenRsyncCrystalCore::Receiver::ITEM_TRANSFER

  private def transfer_options(hard_links : Bool = false,
                               ignore_existing : Bool = false,
                               delay_updates : Bool = false,
                               del : OpenRsyncCrystalCore::DeleteMode = OpenRsyncCrystalCore::DeleteMode::None) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, hard_links: hard_links, ignore_existing: ignore_existing,
      delay_updates: delay_updates, del: del)
  end

  private def node(name : String, mode : UInt32, size : Int64,
                   linked : Bool = false) : OpenRsyncCrystalCore::LocalTree::Node
    entry = OpenRsyncCrystalCore::FileEntry.new(name, size: size, mtime: MTIME, mode: mode)
    if linked
      entry.device = 7_i64
      entry.inode = 99_i64
      entry.nlink = 2
      entry.hard_linked = true
    end
    OpenRsyncCrystalCore::LocalTree::Node.new(entry, "/nowhere/#{name}")
  end

  private def file(name : String, linked : Bool = false) : OpenRsyncCrystalCore::LocalTree::Node
    node(name, 0o100644_u32, 4_i64, linked)
  end

  private def directory(name : String) : OpenRsyncCrystalCore::LocalTree::Node
    node(name, 0o040755_u32, 40_i64)
  end

  # The root's chunk (".", a, b, d), the chunk of d ("d/x"), and the numbering
  # both sides share. With `linked`, a and b are one file, and b leads: a group the
  # sink holds nowhere is led by its last name, as stock does.
  private def walk(transfer : OpenRsyncCrystalCore::Options,
                   linked : Bool = false,
                   io_error : Int32 = 0) : {Array(Bytes), Bytes, Hash(String, Int32)}
    io = IO::Memory.new
    options = transfer.flist_options(PROTOCOL, true, false)
    writer = OpenRsyncCrystalCore::FlistWriter.new(Wire.new(io), options, PROTOCOL)
    dot = directory(".")
    dot.entry.top_level = true
    writer.write([dot, file("a", linked), file("b", linked), directory("d")], dot,
      io_error)
    pieces = [io.to_slice.dup]
    io.clear

    writer.write([file("d/x")], writer.directories[1])
    pieces << io.to_slice.dup
    io.clear

    writer.eof!
    ending = io.to_slice.dup

    reader = OpenRsyncCrystalCore::FileChunks.new(options.with_inline_ids)
    both = Wire.new(IO::Memory.new(pieces[0] + pieces[1]))
    reader.read_chunk(both)
    marker = both.read_ndx(PROTOCOL)
    reader.read_chunk(both, Wire::NDX_FLIST_OFFSET - marker)
    indexes = Hash(String, Int32).new
    reader.entries.each { |entry| indexes[entry.name] = entry.wire_index }
    {pieces, ending, indexes}
  end

  # One scripted chunked pull over framed streams. *setup* prepares the
  # destination; the block plays the peer with the first chunk already written.
  # Returns how the receiver ended, how many errors it counted, and the
  # destination.
  private def with_pull(transfer : OpenRsyncCrystalCore::Options, setup : String -> Nil = ->(_dest : String) { },
                        linked : Bool = false, io_error : Int32 = 0,
                        &script : Wire, Array(Bytes), Bytes, Hash(String, Int32) -> Nil) : {Exception?, Int64, String}
    root = File.join(Dir.tempdir, "openrsync-no-send-#{Random::Secure.hex(4)}")
    dest = File.join(root, "dest")
    Dir.mkdir_p(dest)
    setup.call(dest)
    chunks, ending, indexes = walk(transfer, linked, io_error)

    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      Wire.new(SpecDuplex.new(ours_in, ours_out), true),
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

    peer = Wire.new(SpecDuplex.new(peer_in, peer_out), true)
    begin
      open_walk(peer, transfer, chunks[0])
      chunks, ending = write_burst(peer, transfer, chunks, ending)

      # The script runs on a fiber of its own with a deadline, because a
      # receiver that never answers leaves it reading for ever: a regression
      # has to fail here and not hang the suite.
      played = Channel(Exception?).new(1)
      spawn do
        script.call(peer, chunks, ending, indexes)
        played.send(nil)
      rescue error
        played.send(error)
      end
      select
      when failure = played.receive
        raise "the script failed (#{failure.class}: #{failure.message}); #{receiver_outcome(done)}" if failure
      when timeout(PATIENCE)
        raise "the receiver stopped answering the script"
      end
      # The script is over: a receiver that is still waiting for more sees the
      # end of the stream and fails, instead of the spec waiting it out.
      peer_out.close

      error = select
      when value = done.receive
        value
      when timeout(PATIENCE)
        raise "the receiver never finished"
      end
      {error, receiver.errors, dest}
    ensure
      peer_in.close rescue nil
      peer_out.close rescue nil
      ours_in.close rescue nil
      ours_out.close rescue nil
    end
  end

  # How the receiver ended, for a script that failed: the script reading the
  # end of the stream says only that the receiver stopped, and why it stopped
  # is what a failure has to show.
  private def receiver_outcome(done : Channel(Exception?)) : String
    select
    when value = done.receive
      value ? "the receiver raised #{value.class}: #{value.message}" : "the receiver ended without an error"
    when timeout(5.seconds)
      "the receiver was still running"
    end
  end

  # What the peer says before any request: to a server that deletes, the
  # client's filter rules (none here), and then the first chunk.
  private def open_walk(peer : Wire, transfer : OpenRsyncCrystalCore::Options, chunk : Bytes) : Nil
    peer.write_int(0) unless transfer.del.none?
    peer.write_bytes(chunk)
    peer.flush
  end

  # Under `-H` the receiver reads the first burst before it answers (issue 278),
  # and a stock sender writes a list this short whole, its end included. Returns
  # what is left for the script to write: nothing then, and all of it without `-H`.
  private def write_burst(peer : Wire, transfer : OpenRsyncCrystalCore::Options,
                          chunks : Array(Bytes), ending : Bytes) : {Array(Bytes), Bytes}
    return {chunks, ending} unless transfer.hard_links

    peer.write_bytes(chunks[1])
    peer.write_bytes(ending)
    peer.flush
    {[chunks[0], Bytes.empty], Bytes.empty}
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
    # A destination that already holds the file offers its block sums too.
    ack = OpenRsyncCrystalCore::BlkSet.from_ack(
      peer.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE))
    peer.read_bytes(ack.blksz * (4 + ack.csum)) if ack.blksz.positive?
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

  # The message itself: the index and nothing else, in a frame of its own.
  private def write_no_send(peer : Wire, index : Int32) : Nil
    peer.write_int(index, OpenRsyncCrystalCore::IOTag::NoSend)
    peer.flush
  end

  # A data answer with the whole file as its literal data, whose digest is
  # right unless `valid` says otherwise.
  private def write_data(peer : Wire, index : Int32, content : String, valid : Bool = true) : Nil
    peer.write_ndx(index, PROTOCOL)
    peer.write_short(ITEM_TRANSFER)
    peer.write_bytes(OpenRsyncCrystalCore::BlkSet.new(0, 0, 0, 0).ack_bytes)
    peer.write_int(content.bytesize)
    peer.write_bytes(content.to_slice)
    peer.write_int(0)
    digest = OpenRsyncCrystalCore::Checksum.file((valid ? content : "#{content}!").to_slice, nil,
      OpenRsyncCrystalCore::Checksum::Algorithm.for(PROTOCOL))
    peer.write_bytes(digest)
  end

  # The second chunk and the rest of a clean walk, once the first round's
  # marker has been read.
  private def finish_walk(peer : Wire, chunks : Array(Bytes), ending : Bytes,
                          slots : Hash(String, Int32), late_bits : Int32 = 0) : Nil
    peer.write_bytes(chunks[1])
    peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
    peer.flush
    assert_equal slots["d/x"], read_request(peer)
    write_data(peer, slots["d/x"], "deep")
    peer.flush
    expect_marker(peer)
    peer.write_bytes(ending)
    3.times { peer.write_ndx(Wire::NDX_DONE, PROTOCOL) }
    # Stock's error message can be as late as this, behind the phase markers.
    peer.write_int(late_bits, OpenRsyncCrystalCore::IOTag::IOError) unless late_bits.zero?
    peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
    peer.flush
  end

  private def refused(error : Exception?, pattern : Regex) : Nil
    unless error.is_a?(OpenRsyncCrystalCore::ProtocolError)
      flunk "expected a ProtocolError, got #{error.inspect}"
    end
    assert_match(pattern, error.message.to_s)
  end

  # The file whose answer never comes is counted and the transfer carries on:
  # the other file lands, the chunk retires, and the second chunk is served.
  def test_a_file_the_peer_will_not_send_is_counted_and_the_transfer_finishes
    error, errors, dest = with_pull(transfer_options) do |peer, chunks, ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_no_send(peer, slots["a"])
      write_data(peer, slots["b"], "good")
      expect_marker(peer)
      finish_walk(peer, chunks, ending, slots)
    end
    begin
      assert_nil error
      assert_equal 1, errors
      refute File.exists?(File.join(dest, "a"))
      assert_equal "good", File.read(File.join(dest, "b"))
      assert_equal "deep", File.read(File.join(dest, "d", "x"))
    ensure
      cleanup(dest)
    end
  end

  # A skipped file the sender says was gone is the vanished bit and not an
  # error (stock settles exit 24 on it, and still deletes); the same skip with
  # the general bit, or with no bit at all, is the error it always was.
  def test_a_vanished_skip_is_not_an_error_and_the_others_are
    {OpenRsyncCrystalCore::FileList::IOERR_VANISHED => 0_i64,
     OpenRsyncCrystalCore::FileList::IOERR_GENERAL  => 1_i64,
                                                  0 => 1_i64}.each do |bits, expected|
      error, errors, dest = with_pull(transfer_options) do |peer, chunks, ending, slots|
        assert_equal slots["a"], read_request(peer)
        assert_equal slots["b"], read_request(peer)
        write_no_send(peer, slots["a"])
        unless bits.zero?
          peer.write_int(bits, OpenRsyncCrystalCore::IOTag::IOError)
          peer.flush
        end
        write_data(peer, slots["b"], "good")
        expect_marker(peer)
        finish_walk(peer, chunks, ending, slots)
      end
      begin
        assert_nil error
        assert_equal expected, errors, "with bits #{bits}"
        assert_equal "good", File.read(File.join(dest, "b"))
      ensure
        cleanup(dest)
      end
    end
  end

  # The `IOERR_*` bits are one word for the whole run, so the vanished bit of one
  # skipped file says nothing about another whose general bit is still on its
  # way: a `--delete-after` run waits for the goodbye before it trusts it.
  def test_a_late_general_bit_holds_deletions_back_after_a_vanished_file
    vanished = OpenRsyncCrystalCore::FileList::IOERR_VANISHED
    general = OpenRsyncCrystalCore::FileList::IOERR_GENERAL
    setup = ->(dest : String) { File.write(File.join(dest, "stale"), "old") }
    {0 => false, general => true}.each do |late_bits, kept|
      options = transfer_options(del: OpenRsyncCrystalCore::DeleteMode::After)
      error, errors, dest = with_pull(options, setup) do |peer, chunks, ending, slots|
        assert_equal slots["a"], read_request(peer)
        assert_equal slots["b"], read_request(peer)
        write_no_send(peer, slots["a"])
        peer.write_int(vanished, OpenRsyncCrystalCore::IOTag::IOError)
        write_no_send(peer, slots["b"])
        expect_marker(peer)
        finish_walk(peer, chunks, ending, slots, late_bits)
      end
      begin
        assert_nil error
        assert_equal kept, errors > 0, "errors with late bits #{late_bits}"
        assert_equal kept, File.exists?(File.join(dest, "stale")), "stale with late bits #{late_bits}"
      ensure
        cleanup(dest)
      end
    end
  end

  # One general error bit announced by the first chunk stays one error when the
  # second chunk closes with no new bit: the chunk list keeps the cumulative OR
  # of every closing word, so counting each word counted the same bit again.
  def test_a_general_chunk_error_bit_is_counted_once
    error, errors, dest = with_pull(transfer_options,
      io_error: OpenRsyncCrystalCore::FileList::IOERR_GENERAL) do |peer, chunks, ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_data(peer, slots["a"], "good")
      write_data(peer, slots["b"], "fine")
      peer.flush
      expect_marker(peer)
      finish_walk(peer, chunks, ending, slots)
    end
    begin
      assert_nil error
      assert_equal 1, errors
      assert_equal "good", File.read(File.join(dest, "a"))
      assert_equal "fine", File.read(File.join(dest, "b"))
      assert_equal "deep", File.read(File.join(dest, "d", "x"))
    ensure
      cleanup(dest)
    end
  end

  # The last answer a window waits for is the one that never comes: this is the
  # case that hung, because the receiver sat in a read with nothing left to
  # read until the peer's next message, which only its own requests could earn.
  def test_the_last_file_of_a_window_being_skipped_does_not_wedge_the_read
    error, errors, dest = with_pull(transfer_options) do |peer, chunks, ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_data(peer, slots["a"], "good")
      write_no_send(peer, slots["b"])
      expect_marker(peer)
      finish_walk(peer, chunks, ending, slots)
    end
    begin
      assert_nil error
      assert_equal 1, errors
      assert_equal "good", File.read(File.join(dest, "a"))
      refute File.exists?(File.join(dest, "b"))
    ensure
      cleanup(dest)
    end
  end

  def test_every_file_of_a_window_being_skipped_is_counted_once_each
    error, errors, dest = with_pull(transfer_options) do |peer, chunks, ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_no_send(peer, slots["a"])
      write_no_send(peer, slots["b"])
      expect_marker(peer)
      finish_walk(peer, chunks, ending, slots)
    end
    begin
      assert_nil error
      assert_equal 2, errors
    ensure
      cleanup(dest)
    end
  end

  # A file whose digest failed is asked for again in the same round, and the
  # peer can be unable to send it the second time as well. That is a no-send in
  # the redo, which ends the wait for the redo's answer.
  def test_a_file_skipped_in_the_redo_is_counted_and_the_round_ends
    error, errors, dest = with_pull(transfer_options) do |peer, chunks, ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_data(peer, slots["a"], "good", valid: false)
      write_data(peer, slots["b"], "fine")
      peer.flush
      # The redo asks for a again with a marker behind it.
      assert_equal slots["a"], read_request(peer)
      expect_marker(peer)
      write_no_send(peer, slots["a"])
      finish_walk(peer, chunks, ending, slots)
    end
    begin
      assert_nil error
      assert_equal 1, errors
      refute File.exists?(File.join(dest, "a"))
      assert_equal "fine", File.read(File.join(dest, "b"))
      assert_equal "deep", File.read(File.join(dest, "d", "x"))
    ensure
      cleanup(dest)
    end
  end

  # Under `--delay-updates` a chunked transfer stages its files and renames them
  # once every chunk is in. A file redone inside its chunk's round is staged by
  # its second answer, so it lands with the rest; a redo the peer will not send
  # leaves the old copy where it was.
  def test_a_redone_file_is_renamed_into_place_under_delay_updates
    setup = ->(dest : String) { File.write(File.join(dest, "a"), "stale a") }
    error, errors, dest = with_pull(transfer_options(delay_updates: true), setup) do |peer, chunks, ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_data(peer, slots["a"], "good", valid: false)
      write_data(peer, slots["b"], "fine")
      peer.flush
      assert_equal slots["a"], read_request(peer)
      write_data(peer, slots["a"], "good")
      peer.flush
      expect_marker(peer)
      finish_walk(peer, chunks, ending, slots)
    end
    begin
      assert_nil error
      assert_equal 0, errors
      assert_equal "good", File.read(File.join(dest, "a"))
      assert_equal "fine", File.read(File.join(dest, "b"))
      assert_empty Dir.glob(File.join(dest, "**", ".~tmp~"), match: :dot_files)
    ensure
      cleanup(dest)
    end
  end

  def test_a_redo_the_peer_will_not_send_keeps_the_old_file_under_delay_updates
    setup = ->(dest : String) { File.write(File.join(dest, "a"), "stale a") }
    error, errors, dest = with_pull(transfer_options(delay_updates: true), setup) do |peer, chunks, ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_data(peer, slots["a"], "good", valid: false)
      write_data(peer, slots["b"], "fine")
      peer.flush
      assert_equal slots["a"], read_request(peer)
      expect_marker(peer)
      write_no_send(peer, slots["a"])
      finish_walk(peer, chunks, ending, slots)
    end
    begin
      assert_nil error
      assert_equal 1, errors
      assert_equal "stale a", File.read(File.join(dest, "a"))
      assert_equal "fine", File.read(File.join(dest, "b"))
    ensure
      cleanup(dest)
    end
  end

  # The same with a name that follows the skipped file: a is a hard link of b
  # (the last name leads) and is made from it once the transfer is over, so nothing is waiting for b
  # itself. A leader that never arrives leaves the follower out, and neither
  # the redo nor the end of the transfer wait for it.
  def test_a_redo_skipped_leader_with_a_waiting_follower_does_not_hang
    error, errors, dest = with_pull(transfer_options(hard_links: true), linked: true) do |peer, chunks, ending, slots|
      assert_equal slots["b"], read_request(peer)
      write_data(peer, slots["b"], "good", valid: false)
      peer.flush
      assert_equal slots["b"], read_request(peer)
      expect_marker(peer)
      write_no_send(peer, slots["b"])
      finish_walk(peer, chunks, ending, slots)
    end
    begin
      assert_nil error
      assert_equal 1, errors
      refute File.exists?(File.join(dest, "a"))
      refute File.exists?(File.join(dest, "b"))
    ensure
      cleanup(dest)
    end
  end

  def test_a_skipped_leader_with_a_follower_in_the_first_round_does_not_hang
    error, errors, dest = with_pull(transfer_options(hard_links: true), linked: true) do |peer, chunks, ending, slots|
      assert_equal slots["b"], read_request(peer)
      write_no_send(peer, slots["b"])
      expect_marker(peer)
      finish_walk(peer, chunks, ending, slots)
    end
    begin
      assert_nil error
      assert_equal 1, errors
      refute File.exists?(File.join(dest, "b"))
    ensure
      cleanup(dest)
    end
  end

  # A leader the peer says it will not send must not leave its follower linked
  # to the old bytes the sink already held under the leader's name (issue 85):
  # the follower's own previous contents stay untouched.
  def test_a_skipped_leader_keeps_the_followers_old_destination_bytes
    setup = ->(dest : String) do
      File.write(File.join(dest, "a"), "oldA")
      File.write(File.join(dest, "b"), "oldB")
    end
    error, errors, dest = with_pull(transfer_options(hard_links: true), setup, linked: true) do |peer, chunks, ending, slots|
      assert_equal slots["a"], read_request(peer)
      write_no_send(peer, slots["a"])
      expect_marker(peer)
      finish_walk(peer, chunks, ending, slots)
    end
    begin
      assert_nil error
      assert_equal 1, errors
      assert_equal "oldA", File.read(File.join(dest, "a"))
      assert_equal "oldB", File.read(File.join(dest, "b")),
        "the follower was linked to stale bytes the sender did not supply"
      refute_equal File.info(File.join(dest, "a")).@stat.st_ino,
        File.info(File.join(dest, "b")).@stat.st_ino
    ensure
      cleanup(dest)
    end
  end

  # The same when the leader's first answer fails its checksum and the redo is
  # answered by a no-send: the follower still keeps its old copy (issue 85).
  def test_a_skipped_redo_leader_keeps_the_followers_old_destination_bytes
    setup = ->(dest : String) do
      File.write(File.join(dest, "a"), "oldA")
      File.write(File.join(dest, "b"), "oldB")
    end
    error, errors, dest = with_pull(transfer_options(hard_links: true), setup, linked: true) do |peer, chunks, ending, slots|
      assert_equal slots["a"], read_request(peer)
      write_data(peer, slots["a"], "good", valid: false)
      peer.flush
      assert_equal slots["a"], read_request(peer)
      expect_marker(peer)
      write_no_send(peer, slots["a"])
      finish_walk(peer, chunks, ending, slots)
    end
    begin
      assert_nil error
      assert_equal 1, errors
      assert_equal "oldA", File.read(File.join(dest, "a"))
      assert_equal "oldB", File.read(File.join(dest, "b")),
        "the follower was linked to stale bytes the sender did not supply"
    ensure
      cleanup(dest)
    end
  end

  # === a hostile peer ===

  # A message of any other length is not a no-send of this protocol, and what it
  # holds is not an index to act on.
  def test_a_no_send_with_a_payload_of_the_wrong_length_is_refused
    [Bytes.new(2), Bytes.new(8)].each do |payload|
      error, _errors, dest = with_pull(transfer_options) do |peer, _chunks, _ending, slots|
        assert_equal slots["a"], read_request(peer)
        assert_equal slots["b"], read_request(peer)
        peer.write_bytes(payload, OpenRsyncCrystalCore::IOTag::NoSend)
        peer.flush
      end
      begin
        refused(error, /no-send message of #{payload.size} bytes/)
      ensure
        cleanup(dest)
      end
    end
  end

  def test_a_no_send_for_an_index_outside_the_list_is_refused
    [999, -2, Int32::MAX, Int32::MIN].each do |index|
      error, _errors, dest = with_pull(transfer_options) do |peer, _chunks, _ending, slots|
        assert_equal slots["a"], read_request(peer)
        assert_equal slots["b"], read_request(peer)
        write_no_send(peer, index)
      end
      begin
        refused(error, /unknown file index #{index} as not sent/)
      ensure
        cleanup(dest)
      end
    end
  end

  # A directory is no file to send, and the one the list holds is not a request
  # this side made either.
  def test_a_no_send_for_a_directory_is_refused
    error, _errors, dest = with_pull(transfer_options) do |peer, _chunks, _ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_no_send(peer, slots["d"])
    end
    begin
      refused(error, /d, which is not a regular file, as not sent/)
    ensure
      cleanup(dest)
    end
  end

  # b is on disk and `--ignore-existing` leaves it alone, so it is never asked
  # for and nothing is waiting for it.
  def test_a_no_send_for_a_file_that_was_never_requested_is_refused
    setup = ->(dest : String) do
      path = File.join(dest, "b")
      File.write(path, "mine")
      File.utime(Time.unix(MTIME), Time.unix(MTIME), path)
    end
    error, _errors, dest = with_pull(transfer_options(ignore_existing: true), setup) do |peer, _chunks, _ending, slots|
      assert_equal slots["a"], read_request(peer)
      write_no_send(peer, slots["b"])
    end
    begin
      refused(error, /b as not sent, which was not asked for/)
      assert_equal "mine", File.read(File.join(dest, "b"))
    ensure
      cleanup(dest)
    end
  end

  def test_a_no_send_for_a_file_already_answered_is_refused
    error, _errors, dest = with_pull(transfer_options) do |peer, _chunks, _ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_data(peer, slots["a"], "good")
      write_no_send(peer, slots["a"])
    end
    begin
      refused(error, /a as not sent, which was not asked for/)
    ensure
      cleanup(dest)
    end
  end

  def test_a_second_no_send_for_one_file_is_refused
    error, errors, dest = with_pull(transfer_options) do |peer, _chunks, _ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_no_send(peer, slots["a"])
      write_no_send(peer, slots["a"])
    end
    begin
      refused(error, /a as not sent, which was not asked for/)
      assert_equal 1, errors
    ensure
      cleanup(dest)
    end
  end

  # a belongs to the chunk that retired when the first marker went by; the
  # window now being answered holds d/x only.
  def test_a_no_send_for_a_file_of_a_retired_chunk_is_refused
    error, _errors, dest = with_pull(transfer_options) do |peer, chunks, _ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_data(peer, slots["a"], "good")
      write_data(peer, slots["b"], "fine")
      peer.flush
      expect_marker(peer)
      peer.write_bytes(chunks[1])
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
      assert_equal slots["d/x"], read_request(peer)
      write_no_send(peer, slots["a"])
    end
    begin
      refused(error, /a as not sent, which was not asked for/)
    ensure
      cleanup(dest)
    end
  end

  # With nothing waiting for bytes any more, whatever the peer says before the
  # round's marker can only be a report. A no-send there names nothing.
  def test_a_no_send_after_the_window_is_settled_is_refused
    error, _errors, dest = with_pull(transfer_options) do |peer, _chunks, _ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_data(peer, slots["a"], "good")
      write_data(peer, slots["b"], "fine")
      expect_marker(peer)
      write_no_send(peer, slots["a"])
    end
    begin
      refused(error, /not sent, which nothing is waiting for/)
    ensure
      cleanup(dest)
    end
  end

  # In the redo the index has to be one the redo asked for, and once for every
  # time it asked.
  def test_a_no_send_in_the_redo_for_a_file_it_did_not_ask_for_is_refused
    error, _errors, dest = with_pull(transfer_options) do |peer, _chunks, _ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_data(peer, slots["a"], "good", valid: false)
      write_data(peer, slots["b"], "fine")
      peer.flush
      assert_equal slots["a"], read_request(peer)
      expect_marker(peer)
      write_no_send(peer, slots["b"])
    end
    begin
      refused(error, /b as not sent, which the redo did not ask for again/)
    ensure
      cleanup(dest)
    end
  end

  def test_a_second_no_send_in_the_redo_is_refused
    error, errors, dest = with_pull(transfer_options) do |peer, _chunks, _ending, slots|
      assert_equal slots["a"], read_request(peer)
      assert_equal slots["b"], read_request(peer)
      write_data(peer, slots["a"], "good", valid: false)
      write_data(peer, slots["b"], "fine")
      peer.flush
      assert_equal slots["a"], read_request(peer)
      expect_marker(peer)
      write_no_send(peer, slots["a"])
      write_no_send(peer, slots["a"])
    end
    begin
      # Whether the second one is read while the redo is still being collected
      # or after it, it names a file nothing is waiting for.
      refused(error, /a as not sent, which the redo did not ask for again|not sent, which nothing is waiting for/)
      assert_equal 1, errors
    ensure
      cleanup(dest)
    end
  end
end

# The wire's half of the same message: the queue it keeps for a receiving side
# is bounded, because a peer can write frames for as long as it likes while
# this side is busy reading something else.
class WireNoSendTest < Minitest::Test
  private def frames(count : Int32, tag : OpenRsyncCrystalCore::IOTag, payload : Bytes) : IO::Memory
    io = IO::Memory.new
    count.times { OpenRsyncCrystalCore::Mplex.write(io, tag, payload) }
    OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::Data, Bytes.new(4))
    io.rewind
    io
  end

  def test_the_queue_a_data_read_leaves_behind_is_bounded
    payload = Bytes.new(4)
    wire = Wire.new(frames(Wire::MAX_NO_SENDS + 1, OpenRsyncCrystalCore::IOTag::NoSend, payload), true)
    wire.collect_no_sends = true

    assert_raises(OpenRsyncCrystalCore::ProtocolError) { wire.read_int }
  end

  def test_a_wire_that_nobody_drains_keeps_them_as_messages_instead
    wire = Wire.new(frames(3, OpenRsyncCrystalCore::IOTag::NoSend, Bytes.new(4)), true)

    assert_equal 0, wire.read_int
    assert_empty wire.no_sends
    assert_equal 3, wire.peer_messages.size
  end

  def test_a_no_send_ends_the_wait_for_data
    io = IO::Memory.new
    OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::NoSend,
      Bytes[7, 0, 0, 0])
    io.rewind
    wire = Wire.new(io, true)
    wire.collect_no_sends = true

    refute wire.data_or_no_send?
    assert_equal [7], wire.no_sends
  end
end
