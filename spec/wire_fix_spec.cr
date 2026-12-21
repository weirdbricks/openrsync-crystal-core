require "./spec_helper"

# An IO whose reads always fail with a plain stream error, never an end of
# file, so the reader fiber's treatment of a broken stream can be told apart
# from a peer that hung up.
private class BrokenIO < IO
  def read(slice : Bytes) : Int32
    raise IO::Error.new("descriptor went away")
  end

  def write(slice : Bytes) : Nil
  end
end

# An IO whose flush fails, so `Wire#close` can be seen to close the stream
# anyway instead of leaking the descriptor behind the error.
private class FlushRaiseIO < IO
  def read(slice : Bytes) : Int32
    0
  end

  def write(slice : Bytes) : Nil
  end

  def flush : Nil
    raise IO::Error.new("flush failed")
  end

  def close : Nil
    @closed = true
  end

  def closed? : Bool
    @closed ||= false
  end
end

class WireFixTest < Minitest::Test
  # Whether a stashed payload carries the truncation marker at its end.
  private def marked?(payload : Bytes) : Bool
    marker = OpenRsyncCrystalCore::Wire::TRUNCATED_MARKER.to_slice
    payload.size >= marker.size &&
      payload[payload.size - marker.size, marker.size] == marker
  end

  # Runs one framed read under a deadline, so a regression that blocks a
  # reader forever fails the test instead of hanging the suite.
  private def guarded_read(wire : OpenRsyncCrystalCore::Wire, count : Int32) : Bytes
    done = Channel(Bytes).new(1)
    failure = Channel(Exception).new(1)
    spawn do
      done.send(wire.read_bytes(count))
    rescue ex
      failure.send(ex)
    end

    result = select
    when ex = failure.receive
      raise ex
    when bytes = done.receive
      bytes
    when timeout(5.seconds)
      raise "read_bytes hung instead of raising"
    end
    result.as(Bytes)
  end

  # The reader fiber hands out one sentinel on end of stream. A caller that
  # reads again after that must fail the same way, not block on a frame that
  # will never come.
  def test_a_second_read_after_the_stream_ends_raises_again
    reader, writer = IO.pipe
    wire = OpenRsyncCrystalCore::Wire.new(reader, multiplexed: true)
    wire.start_reader
    writer.close

    assert_raises(IO::EOFError) { guarded_read(wire, 4) }
    assert_raises(IO::EOFError) { guarded_read(wire, 4) }
  ensure
    writer.try(&.close)
    reader.try(&.close)
  end

  # The same holds after a reader failure: the remembered error is raised on
  # every later read, not only the first.
  def test_a_second_read_after_a_reader_failure_raises_the_same_error
    wire = OpenRsyncCrystalCore::Wire.new(BrokenIO.new, multiplexed: true)
    wire.start_reader

    error = assert_raises(OpenRsyncCrystalCore::Error) { guarded_read(wire, 4) }
    assert error.message.to_s.includes?("descriptor went away"), error.message.to_s

    again = assert_raises(OpenRsyncCrystalCore::Error) { guarded_read(wire, 4) }
    assert again.message.to_s.includes?("descriptor went away"), again.message.to_s
  end

  # A stream error that is neither an end of file nor a deadline must reach
  # the caller as itself, not dressed up as "peer closed the stream".
  def test_a_stream_error_is_not_reported_as_the_end_of_the_stream
    wire = OpenRsyncCrystalCore::Wire.new(BrokenIO.new, multiplexed: true)
    wire.start_reader

    error = assert_raises(OpenRsyncCrystalCore::Error) { guarded_read(wire, 4) }
    assert error.message.to_s.includes?("descriptor went away"), error.message.to_s
    refute error.message.to_s.includes?("peer closed the stream"), error.message.to_s
  end

  # A hostile peer can send enormous log frames. Whatever it sends, what is
  # retained is a truncated copy: bounded per frame, in total, and in count,
  # with a marker showing where the payload was cut.
  def test_hostile_non_data_frames_are_truncated_and_bounded
    reader, writer = IO.pipe
    wire = OpenRsyncCrystalCore::Wire.new(reader, multiplexed: true)
    wire.start_reader

    payload = Bytes.new(16 * 1024, 0x78_u8)
    spawn do
      100.times do
        OpenRsyncCrystalCore::Mplex.write(writer, OpenRsyncCrystalCore::IOTag::Info, payload)
      end
      OpenRsyncCrystalCore::Mplex.write(writer, OpenRsyncCrystalCore::IOTag::Data, "done".to_slice)
      writer.close
    end

    assert_equal "done", String.new(guarded_read(wire, 4))
    assert wire.peer_messages.size > 0
    assert wire.peer_messages.size <= OpenRsyncCrystalCore::Wire::PEER_MESSAGES
    assert wire.peer_messages.sum(&.payload.size) <= OpenRsyncCrystalCore::Wire::PEER_MESSAGE_BUDGET
    wire.peer_messages.each do |frame|
      expected = OpenRsyncCrystalCore::Wire::PEER_MESSAGE_MAX +
                 OpenRsyncCrystalCore::Wire::TRUNCATED_MARKER.bytesize
      assert_equal expected, frame.payload.size
      assert marked?(frame.payload)
    end
  ensure
    writer.try(&.close)
    reader.try(&.close)
  end

  # The truncation and the budget also apply when frames are stashed without
  # the reader fiber, straight off the stream.
  def test_a_large_non_data_payload_is_truncated_on_the_raw_path
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    oversize = "x" * (OpenRsyncCrystalCore::Wire::PEER_MESSAGE_MAX + 1000)
    writer.write_bytes(oversize.to_slice, OpenRsyncCrystalCore::IOTag::Info)
    writer.write_int(42)

    io.rewind
    reader = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    assert_equal 42, reader.read_int

    frame = reader.peer_messages[0]
    expected = OpenRsyncCrystalCore::Wire::PEER_MESSAGE_MAX +
               OpenRsyncCrystalCore::Wire::TRUNCATED_MARKER.bytesize
    assert_equal expected, frame.payload.size
    assert marked?(frame.payload)
  end

  # A cap that arrives mid-stream charges only the bytes written under it. The
  # pacer used to average everything already sent, so a limit introduced after
  # a burst owed for that burst and stalled the writer.
  def test_a_limit_set_mid_stream_does_not_charge_earlier_bytes
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_bytes(Bytes.new(20_000))
    wire.bwlimit = 10_000_i64

    started = Time.instant
    wire.write_bytes(Bytes.new(100))
    elapsed = (Time.instant - started).total_seconds

    assert elapsed < 0.5, "a 10kB/s cap set after 20kB waited #{elapsed}s for 100 bytes"
  end

  # A small non-data payload is stashed whole: the truncation only touches
  # frames too large for the stash.
  def test_small_non_data_payloads_are_kept_whole
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    writer.write_bytes("warning".to_slice, OpenRsyncCrystalCore::IOTag::Warning)
    writer.write_int(42)

    io.rewind
    reader = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    assert_equal 42, reader.read_int
    assert_equal "warning", String.new(reader.peer_messages[0].payload)
  end

  # A flush that fails must not skip the close underneath it, or the stream's
  # descriptor leaks on the error path. The failure itself still surfaces.
  def test_close_closes_the_stream_even_when_flush_fails
    io = FlushRaiseIO.new
    wire = OpenRsyncCrystalCore::Wire.new(io)

    error = assert_raises(IO::Error) { wire.close }
    assert error.message.to_s.includes?("flush failed"), error.message.to_s
    assert io.closed?
  end

  def test_the_ceiling_applies_to_a_transient_read_without_a_frame
    io = IO::Memory.new
    io.write("hello".to_slice)
    io.rewind
    wire = OpenRsyncCrystalCore::Wire.new(io, true)
    wire.max_alloc = 4_i64

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { wire.read_transient(5) }
    assert_includes error.message.to_s, "allocation ceiling"
  end

  def test_turning_the_limit_off_again_lets_a_burst_through
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.bwlimit = 10_000_i64
    wire.bwlimit = 0_i64

    started = Time.instant
    wire.write_bytes(Bytes.new(100_000))
    elapsed = (Time.instant - started).total_seconds

    assert elapsed < 0.5, "a cleared limit still paced #{elapsed}s"
  end

  # Closing reaps the peer, so a wait afterwards must return the status that
  # was seen rather than reaping again and failing with "no such process".
  # Repeat waits, bounded or not, keep returning it.
  def test_wait_after_close_returns_the_cached_status
    child = OpenRsyncCrystalCore::Transport::Child.new(["cat"])
    child.close_write
    child.close

    assert_equal 0, child.wait(5.seconds)
    assert_equal 0, child.wait(5.seconds)
    assert_equal 0, child.wait
  ensure
    child.try(&.close)
  end

  # A wait that reaps the child itself leaves the same cached status behind
  # for any later wait.
  def test_repeated_waits_return_the_same_status
    child = OpenRsyncCrystalCore::Transport::Child.new(["sh", "-c", "exit 3"])
    child.close_write

    assert_equal 3, child.wait(5.seconds)
    assert_equal 3, child.wait(5.seconds)
    assert_equal 3, child.wait
  ensure
    child.try(&.close)
  end

  # A malformed `MSG_IO_ERROR` is not a diagnostic frame: stock rsync requires
  # exactly four bytes and aborts otherwise, so another length is refused
  # instead of being kept in #peer_messages.
  def test_a_malformed_io_error_message_is_refused
    [1, 3, 5, 8].each do |size|
      io = IO::Memory.new
      OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::IOError,
        Bytes.new(size))
      OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::Data,
        Bytes.new(4))
      io.rewind
      wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { wire.read_int }
      assert_includes error.message.to_s, "I/O error"
      assert_empty wire.peer_messages
    end
  end

  # Every `MSG_SUCCESS` frame is decoded into #confirmed, so a peer that sends
  # more of them than this side has entries on the wire must not be able to
  # grow that queue without bound.
  def test_success_confirmations_are_bounded
    io = IO::Memory.new
    payload = Bytes.new(OpenRsyncCrystalCore::Wire::CONFIRMATION_SIZE)
    (8 + 1).times do |index|
      IO::ByteFormat::LittleEndian.encode(index, payload)
      OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::Success, payload)
    end
    OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::Data,
      Bytes.new(4))
    io.rewind
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    wire.confirmable = 8

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { wire.read_int }
    assert_includes error.message.to_s, "success reports"
  end

  # A peer that holds every file of a 1025-entry list reports them all before
  # it asks for one, which is an honest run: the sending side has put 1025
  # entries on the wire, so 1025 reports are owed and none is refused.
  def test_success_confirmations_up_to_the_entries_sent_are_kept
    io = IO::Memory.new
    payload = Bytes.new(OpenRsyncCrystalCore::Wire::CONFIRMATION_SIZE)
    1025.times do |index|
      IO::ByteFormat::LittleEndian.encode(index, payload)
      OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::Success, payload)
    end
    OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::Data,
      Bytes.new(4))
    io.rewind
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    wire.confirmable = 1025

    assert_equal 0, wire.read_int
    assert_equal 1025, wire.confirmed.size
  end

  # A stop is noticed before a buffered payload is handed out, not only when
  # the next frame has to be read off the stream.
  def test_a_stopped_wire_does_not_serve_a_buffered_payload
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    writer.coalesced_writes do
      writer.write_int(7)
      writer.write_int(8)
    end
    io.rewind
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)

    assert_equal 7, wire.read_int
    wire.stop(close_io: false)
    assert_raises(OpenRsyncCrystalCore::Stopped) { wire.read_int }
  end

  # The same holds for frames the reader fiber already pulled into its queue.
  def test_a_stopped_wire_does_not_serve_a_queued_frame
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    writer.write_int(1)
    writer.write_int(2)
    io.rewind
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    wire.start_reader

    assert_equal 1, wire.read_int
    wire.stop(close_io: false)
    assert_raises(OpenRsyncCrystalCore::Stopped) { wire.read_int }
  end

  # A coalesced write is refused at the write itself, not only when the block
  # or a flush finally pushes the gathered bytes out.
  def test_a_stopped_wire_refuses_a_coalesced_write_at_once
    wire = OpenRsyncCrystalCore::Wire.new(IO::Memory.new, multiplexed: true)
    wire.stop(close_io: false)
    write = -> do
      wire.write_int(1)
      false
  rescue OpenRsyncCrystalCore::Stopped
    true
    end
    refused = false
    begin
      wire.coalesced_writes { refused = write.call }
    rescue OpenRsyncCrystalCore::Stopped
      # The gathered bytes cannot be flushed once the wire is stopped.
    end

    assert refused, "the stop was not noticed until the gathered bytes flushed"
  end
end
