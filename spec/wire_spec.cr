require "./spec_helper"
require "socket"

class WireTest < Minitest::Test
  # Captured from openrsync's `io.c` writing the same values with multiplexing
  # off: int 5, int -1, uint 0xdeadbeef, ulong 5, ulong 0x7fffffff,
  # ulong 0x80000000, long -5, byte 0x41.
  GOLDEN = "05000000ffffffffefbeadde05000000ffffff7f" \
           "ffffffff0000008000000000fffffffffbffffffffffffff41"

  def test_numbers_match_openrsync_on_the_wire
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_int(5)
    wire.write_int(-1)
    wire.write_uint(0xdeadbeef_u32)
    wire.write_ulong(5_u64)
    wire.write_ulong(0x7fffffff_u64)
    wire.write_ulong(0x80000000_u64)
    wire.write_long(-5_i64)
    wire.write_byte(0x41_u8)
    assert_equal GOLDEN, io.to_slice.hexstring
    assert_equal 45, wire.total_write
  end

  def test_numbers_round_trip
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_int(5)
    wire.write_int(-1)
    wire.write_uint(0xdeadbeef_u32)
    wire.write_ulong(5_u64)
    wire.write_ulong(0x7fffffff_u64)
    wire.write_ulong(0x80000000_u64)
    wire.write_long(-5_i64)
    wire.write_byte(0x41_u8)

    io.rewind
    reader = OpenRsyncCrystalCore::Wire.new(io)
    assert_equal 5, reader.read_int
    assert_equal(-1, reader.read_int)
    assert_equal 0xdeadbeef_u32, reader.read_uint
    assert_equal 5_u64, reader.read_ulong
    assert_equal 0x7fffffff_u64, reader.read_ulong
    assert_equal 0x80000000_u64, reader.read_ulong
    assert_equal 0xffffffff_fffffffb_u64, reader.read_ulong
    assert_equal 0x41_u8, reader.read_byte
    assert_equal 45, reader.total_read
  end

  def test_negative_values_go_through_the_marker_form
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_long(-1_i64)
    assert_equal 12, io.size
    io.rewind
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { OpenRsyncCrystalCore::Wire.new(io).read_long }
  end

  def test_negative_sizes_are_rejected
    io = IO::Memory.new
    OpenRsyncCrystalCore::Wire.new(io).write_int(-2)
    io.rewind
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { OpenRsyncCrystalCore::Wire.new(io).read_size }
  end

  def test_handshake_writes_are_untagged
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_int(27)
    assert_equal "1b000000", io.to_slice.hexstring
    assert_raises(OpenRsyncCrystalCore::Error) { wire.write_bytes("hi".to_slice, OpenRsyncCrystalCore::IOTag::Info) }
  end

  def test_framing_carries_the_tag_and_stashes_peer_messages
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    writer.write_bytes("warning".to_slice, OpenRsyncCrystalCore::IOTag::Warning)
    writer.write_int(42)
    writer.write_int(43)

    io.rewind
    reader = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    assert_equal 42, reader.read_int
    assert_equal 43, reader.read_int
    assert_equal 1, reader.peer_messages.size
    assert_equal OpenRsyncCrystalCore::IOTag::Warning, reader.peer_messages[0].tag
    assert_equal "warning", String.new(reader.peer_messages[0].payload)
  end

  def test_reads_span_frames
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    writer.write_int(1)
    writer.write_int(2)

    io.rewind
    reader = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    assert_equal 1, reader.read_int
    reader.peer_messages.each { |frame| assert_equal OpenRsyncCrystalCore::IOTag::Data, frame.tag }
    assert_equal 2, reader.read_int
  end

  # --bwlimit holds the writer to an average, so a burst of bytes is paid for
  # by a wait rather than a shorter transfer.
  def test_the_write_limit_paces_a_burst
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io)
    writer.bwlimit = 20_000_i64

    started = Time.instant
    10.times { writer.write_bytes(Bytes.new(100)) }
    elapsed = (Time.instant - started).total_seconds

    assert elapsed >= 0.03, "wrote 1000 bytes under a 20kB/s cap in #{elapsed}s"
  end

  def test_without_a_limit_nothing_waits
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io)

    started = Time.instant
    writer.write_bytes(Bytes.new(1_000_000))
    elapsed = (Time.instant - started).total_seconds

    assert elapsed < 0.5, "an unlimited write waited #{elapsed}s"
  end

  # A peer that talks while we are busy must not stall: the reader fiber takes
  # every frame off the wire and the typed reads consume them in order.
  def test_the_reader_fiber_drains_frames_nobody_asked_for
    reader, writer = IO.pipe
    wire = OpenRsyncCrystalCore::Wire.new(reader, multiplexed: true)
    wire.start_reader

    spawn do
      OpenRsyncCrystalCore::Mplex.write(writer, OpenRsyncCrystalCore::IOTag::Info, "first".to_slice)
      OpenRsyncCrystalCore::Mplex.write(writer, OpenRsyncCrystalCore::IOTag::Info, "second".to_slice)
      OpenRsyncCrystalCore::Mplex.write(writer, OpenRsyncCrystalCore::IOTag::Data, "payload".to_slice)
      writer.close
    end

    assert_equal "payload", String.new(wire.read_bytes(7))
    assert_equal ["first", "second"], wire.peer_messages.map { |frame| String.new(frame.payload) }
  end

  def test_more_frames_than_the_buffer_still_reach_the_data
    reader, writer = IO.pipe
    wire = OpenRsyncCrystalCore::Wire.new(reader, multiplexed: true)
    wire.start_reader

    spawn do
      50.times do |index|
        OpenRsyncCrystalCore::Mplex.write(writer, OpenRsyncCrystalCore::IOTag::Info, "m#{index}".to_slice)
      end
      OpenRsyncCrystalCore::Mplex.write(writer, OpenRsyncCrystalCore::IOTag::Data, "done".to_slice)
      writer.close
    end

    assert_equal "done", String.new(wire.read_bytes(4))
    assert_equal 50, wire.peer_messages.size
  end

  # A peer that hangs up while the reader fiber is running reaches the caller
  # as an end of file, not as a hang.
  def test_the_reader_fiber_reports_the_end_of_the_stream
    reader, writer = IO.pipe
    wire = OpenRsyncCrystalCore::Wire.new(reader, multiplexed: true)
    wire.start_reader
    writer.close

    assert_raises(IO::EOFError) { wire.read_bytes(4) }
  end

  def test_a_negative_long_is_refused
    io = IO::Memory.new
    OpenRsyncCrystalCore::Wire.new(io).write_int(-5)
    io.rewind

    assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Wire.new(io).read_long
    end
  end

  # Stock rsync emits MSG_REDO and MSG_IO_ERROR in normal operation. They are
  # not data, so they belong in #peer_messages instead of killing the read.
  def test_redo_and_io_error_frames_reach_peer_messages
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    writer.write_bytes("redo".to_slice, OpenRsyncCrystalCore::IOTag::Redo)
    writer.write_bytes("disk".to_slice, OpenRsyncCrystalCore::IOTag::IOError)
    writer.write_int(7)

    io.rewind
    reader = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    assert_equal 7, reader.read_int
    assert_equal [OpenRsyncCrystalCore::IOTag::Redo, OpenRsyncCrystalCore::IOTag::IOError],
      reader.peer_messages.map(&.tag)
  end

  # Nothing reads #peer_messages, so a peer that chatters while we write must
  # not be able to grow it without bound.
  def test_peer_messages_are_bounded_to_the_most_recent
    reader, writer = IO.pipe
    wire = OpenRsyncCrystalCore::Wire.new(reader, multiplexed: true)
    wire.start_reader

    total = OpenRsyncCrystalCore::Wire::PEER_MESSAGES + 20
    spawn do
      total.times do |index|
        OpenRsyncCrystalCore::Mplex.write(writer, OpenRsyncCrystalCore::IOTag::Info, "m#{index}".to_slice)
      end
      OpenRsyncCrystalCore::Mplex.write(writer, OpenRsyncCrystalCore::IOTag::Data, "done".to_slice)
      writer.close
    end

    assert_equal "done", String.new(wire.read_bytes(4))
    assert_equal OpenRsyncCrystalCore::Wire::PEER_MESSAGES, wire.peer_messages.size
    assert_equal "m#{total - 1}", String.new(wire.peer_messages.last.payload)
  end

  # An undefined tag is a protocol failure, not the end of the stream. The
  # reader fiber must not turn it into the EOF sentinel: the caller should see
  # `ProtocolError` just as it would on the raw path.
  def test_a_protocol_error_in_the_reader_fiber_surfaces
    reader, writer = IO.pipe
    wire = OpenRsyncCrystalCore::Wire.new(reader, multiplexed: true)
    wire.start_reader

    # Header byte 0x0c is tag 12 - OFFSET = 5, which rsync does not define.
    writer.write_bytes(0x0c000001_u32, IO::ByteFormat::LittleEndian)
    writer.write(Bytes[0x00_u8])
    writer.flush

    assert_raises(OpenRsyncCrystalCore::ProtocolError) { wire.read_bytes(1) }
  ensure
    writer.try(&.close)
    reader.try(&.close)
  end

  # A peer that sends one header byte and then stalls must not wedge the
  # transfer. The deadline is the caller's policy, and it surfaces as a clear
  # error rather than a silent end of stream.
  def test_a_stalled_framed_read_times_out
    reader, writer = IO.pipe
    wire = OpenRsyncCrystalCore::Wire.new(reader, multiplexed: true)
    wire.timeout = 200.milliseconds
    wire.start_reader

    writer.write(Bytes[0x07_u8]) # one byte of a four-byte header
    writer.flush

    started = Time.instant
    error = assert_raises(OpenRsyncCrystalCore::StreamError) { wire.read_bytes(1) }
    assert error.message.to_s.includes?("timed out"), error.message.to_s
    assert error.cause.is_a?(IO::TimeoutError), "the stream deadline must stay the cause"
    assert (Time.instant - started) < 5.seconds
  ensure
    writer.try(&.close)
    reader.try(&.close)
  end

  # The raw (unframed) path has the same deadline and the same clear failure.
  def test_a_stalled_raw_read_times_out
    reader, writer = IO.pipe
    wire = OpenRsyncCrystalCore::Wire.new(reader)
    wire.timeout = 150.milliseconds

    writer.write(Bytes[0x01_u8])
    writer.flush

    error = assert_raises(OpenRsyncCrystalCore::StreamError) { wire.read_bytes(4) }
    assert error.message.to_s.includes?("timed out"), error.message.to_s
    assert error.cause.is_a?(IO::TimeoutError), "the stream deadline must stay the cause"
  ensure
    writer.try(&.close)
    reader.try(&.close)
  end

  # A buffered stream holds a request until something flushes it. `Wire` must
  # flush before waiting for the answer, or a caller that hands it a buffered
  # `IO::Buffered` (a socket, say) deadlocks with a peer that never saw the
  # request.
  def test_a_buffered_stream_is_flushed_before_the_first_read
    us, peer = UNIXSocket.pair
    us.read_timeout = 3.seconds

    wire = OpenRsyncCrystalCore::Wire.new(us)
    wire.write_int(42)

    spawn do
      request = peer.read_bytes(Int32, IO::ByteFormat::LittleEndian)
      peer.write_bytes(request, IO::ByteFormat::LittleEndian)
      peer.flush
    end

    # The peer echoes the request; if it never arrives this waits until the
    # read deadline and fails instead of hanging the suite.
    assert_equal 42, wire.read_int
  ensure
    us.try(&.close)
    peer.try(&.close)
  end

  def test_transient_read_falls_back_without_losing_pending_bytes
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, true)
    writer.write_bytes("abcdef".to_slice)
    writer.flush
    reader = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice), true)
    assert_equal "abc".bytes, reader.read_transient(3).try(&.to_a)
    assert_nil reader.read_transient(4)
    assert_equal "def".bytes, reader.read_bytes(3).to_a
  end

  def test_transient_read_serves_a_whole_frame_without_copying
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, true)
    writer.write_bytes("hello".to_slice)
    writer.flush
    reader = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice), true)
    assert_equal "hello".bytes, reader.read_transient(5).try(&.to_a)
  end

  # A payload handed to a caller as a view is retired, not recycled: the
  # frames that follow are read into other buffers, so a view taken earlier
  # reads the same bytes forever. Were the payload recycled, the last frame
  # below would be read into the view's own buffer.
  def test_a_transient_view_is_never_reused_under_the_caller
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, true)
    writer.write_bytes("aaaa".to_slice)
    writer.write_bytes("bbbb".to_slice)
    writer.write_bytes("cccc".to_slice)
    writer.flush
    reader = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice), true)

    view = reader.read_transient(4)
    assert_equal "aaaa".bytes, view.try(&.to_a)
    assert_equal "bbbb".bytes, reader.read_bytes(4).to_a
    assert_equal "cccc".bytes, reader.read_bytes(4).to_a
    assert_equal "aaaa".bytes, view.try(&.to_a)
  end
end
