require "./spec_helper"
require "socket"

# An IO whose writes are held back until it is flushed, and whose flush
# is counted: a read-side flush, or the lack of one, is then visible as
# a count, and the held bytes land only when it is flushed.
private class PendingFlushIO < IO
  include IO::Buffered

  getter flushes : Int32 = 0

  def initialize(@input : IO)
    @output = IO::Memory.new
  end

  def written : Bytes
    @output.to_slice
  end

  protected def unbuffered_read(slice : Bytes) : Int32
    @input.read(slice)
  end

  protected def unbuffered_write(slice : Bytes) : Nil
    @output.write(slice)
  end

  protected def unbuffered_flush : Nil
    @flushes += 1
  end

  protected def unbuffered_close : Nil
  end

  protected def unbuffered_rewind : Nil
  end
end

class WireTest < Minitest::Test
  # Captured from openrsync's `io.c` writing the same values with multiplexing
  # off: int 5, int -1, uint 0xdeadbeef, ulong 5, ulong 0x7fffffff,
  # ulong 0x80000000, long -5, byte 0x41.
  GOLDEN = "05000000ffffffffefbeadde05000000ffffff7f" \
           "ffffffff0000008000000000fffffffffbffffffffffffff41"

  # A quiet side sends an empty data frame once half its deadline has passed
  # with nothing written: the frame stock's client sends, and a stock peer reads
  # it as a sign of life. Nothing is sent before that, or below protocol 30.
  def test_keep_alive_sends_an_empty_frame_after_half_the_deadline
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    wire.timeout = 200.milliseconds

    wire.keep_alive
    assert_equal 0, io.bytesize

    sleep 120.milliseconds
    wire.keep_alive
    assert_equal "00000007", io.to_slice.hexstring
    wire.keep_alive
    assert_equal 4, io.bytesize
  end

  def test_keep_alive_is_silent_on_a_raw_stream_or_without_a_deadline
    io = IO::Memory.new
    raw = OpenRsyncCrystalCore::Wire.new(io)
    raw.timeout = 10.milliseconds
    sleep 30.milliseconds
    raw.keep_alive
    assert_equal 0, io.bytesize

    framed = OpenRsyncCrystalCore::Wire.new(IO::Memory.new, multiplexed: true)
    sleep 30.milliseconds
    framed.keep_alive
    assert_equal 0, framed.total_write
  end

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
  # not data, so a redo stays in #peer_messages and a well-formed I/O error is
  # folded into #peer_io_error instead of killing the read.
  def test_redo_and_io_error_frames_are_read_out_of_band
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    writer.write_bytes("redo".to_slice, OpenRsyncCrystalCore::IOTag::Redo)
    writer.write_int(1, OpenRsyncCrystalCore::IOTag::IOError)
    writer.write_int(7)

    io.rewind
    reader = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    assert_equal 7, reader.read_int
    assert_equal [OpenRsyncCrystalCore::IOTag::Redo], reader.peer_messages.map(&.tag)
    assert_equal 1, reader.peer_io_error
  end

  # A well-formed `MSG_IO_ERROR` is a four-byte mask and is folded into
  # #peer_io_error; the bits of several messages add up, and a message of any
  # other length is refused.
  def test_an_io_error_message_sets_the_peer_io_error_bits
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    writer.write_int(1, OpenRsyncCrystalCore::IOTag::IOError)
    writer.write_int(2, OpenRsyncCrystalCore::IOTag::IOError)
    writer.write_int(7)

    io.rewind
    reader = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    assert_equal 7, reader.read_int
    assert_equal 3, reader.peer_io_error
    assert_empty reader.peer_messages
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

  # The same contract on a framed stream the peer answers from a second
  # frame: the request is a whole message of its own, so it must reach the
  # peer before the read waits through the info frame for the answer.
  def test_a_buffered_stream_is_flushed_before_a_framed_read_waits
    us, peer = UNIXSocket.pair
    us.read_timeout = 3.seconds
    peer.read_timeout = 3.seconds

    wire = OpenRsyncCrystalCore::Wire.new(us, multiplexed: true)
    wire.write_int(42)

    spawn do
      request = OpenRsyncCrystalCore::Wire.new(peer, multiplexed: true).read_int
      answer = Bytes.new(4)
      IO::ByteFormat::LittleEndian.encode(request, answer)
      OpenRsyncCrystalCore::Mplex.write(peer, OpenRsyncCrystalCore::IOTag::Info, "noted".to_slice)
      OpenRsyncCrystalCore::Mplex.write(peer, OpenRsyncCrystalCore::IOTag::Data, answer)
      peer.flush
    end

    assert_equal 42, wire.read_int
    assert_equal 1, wire.peer_messages.size
    assert_equal "noted", String.new(wire.peer_messages[0].payload)
  ensure
    us.try(&.close)
    peer.try(&.close)
  end

  # When a fiber of its own owns the writes, a read that must wait leaves
  # the shared buffer alone: the owning fiber flushes when its message is
  # done. The buffered bytes below therefore stay put across a read served
  # from a frame already in hand, and one that must wait fails by timeout
  # instead of flushing them out.
  def test_a_read_leaves_the_buffer_alone_while_writes_are_owned
    peer_io = IO::Memory.new("ping".to_slice)
    stream = PendingFlushIO.new(peer_io)
    wire = OpenRsyncCrystalCore::Wire.new(stream)
    wire.writes_owned = true
    wire.write_bytes("held".to_slice)

    assert_equal "ping", String.new(wire.read_bytes(4))
    assert_equal 0, stream.flushes
    stream.flush
    assert_equal "held", String.new(stream.written)
  ensure
    stream.try(&.close)
  end

  def test_a_waiting_read_leaves_the_buffer_alone_while_writes_are_owned
    reader, writer_end = IO.pipe
    reader.read_timeout = 200.milliseconds
    stream = PendingFlushIO.new(reader)
    wire = OpenRsyncCrystalCore::Wire.new(stream)
    wire.writes_owned = true
    wire.write_bytes("held".to_slice)

    assert_raises(OpenRsyncCrystalCore::StreamError) { wire.read_bytes(4) }
    assert_equal 0, stream.flushes
    stream.flush
    assert_equal "held", String.new(stream.written)
  ensure
    stream.try(&.close)
    writer_end.try(&.close)
  end

  # Fields already gathered in a frame are served without waiting, so a
  # pending write stays pending across them: only a read that must pull the
  # next frame pushes it out (see the framed buffered-stream test above).
  def test_fields_in_hand_are_served_without_flushing_pending_writes
    io = IO::Memory.new
    OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::Data, "abcdefgh".to_slice)
    stream = PendingFlushIO.new(IO::Memory.new(io.to_slice))
    wire = OpenRsyncCrystalCore::Wire.new(stream, multiplexed: true)

    # The first read pulls the frame in; only what follows is served from
    # the payload in hand.
    assert_equal "abc", String.new(wire.read_bytes(3))
    wire.write_bytes("held".to_slice)

    assert_equal "defgh", String.new(wire.read_bytes(5))
    assert_equal 0, stream.flushes
  ensure
    stream.try(&.close)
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

  def test_vstring_boundaries
    [0, 1, 127, 128, 255, 32767].each do |size|
      io = IO::Memory.new
      OpenRsyncCrystalCore::Wire.new(io).write_vstring("x" * size)
      wire_bytes = io.to_slice
      expected = size <= 0x7f ? 1 + size : 2 + size
      assert_equal expected, wire_bytes.size, "#{size} bytes on the wire"
      if size > 0x7f
        assert_equal 0x80 | (size >> 8), wire_bytes[0].to_i32, "#{size} lead byte"
        assert_equal size & 0xff, wire_bytes[1].to_i32, "#{size} second byte"
      else
        assert_equal size, wire_bytes[0].to_i32, "#{size} lead byte"
      end
      io.rewind
      assert_equal size, OpenRsyncCrystalCore::Wire.new(io).read_vstring.size, "#{size} bytes back"
    end
  end

  def test_a_vstring_longer_than_the_format_is_refused
    wire = OpenRsyncCrystalCore::Wire.new(IO::Memory.new)
    error = assert_raises(OpenRsyncCrystalCore::Error) { wire.write_vstring("x" * 0x8000) }
    assert_includes error.message.to_s, "longer than the format carries"
  end

  def test_a_varint_wider_than_the_form_is_refused
    [0xf8_u8, 0xfc_u8].each do |lead|
      bytes = Bytes[lead, 1_u8, 2, 3, 4, 5, 6, 7]
      wire = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(bytes))
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { wire.read_varint }
      assert_includes error.message.to_s, "more bytes than the form allows"
    end
  end

  def test_a_varlong_minimum_width_out_of_range_is_refused
    [0, 9, -1].each do |min_bytes|
      write_wire = OpenRsyncCrystalCore::Wire.new(IO::Memory.new)
      assert_raises(ArgumentError) { write_wire.write_varlong(5_i64, min_bytes) }
      read_wire = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(Bytes[5_u8]))
      assert_raises(ArgumentError) { read_wire.read_varlong(min_bytes) }
    end
  end

  # A negative value has all eight bytes in use, so it travels in the nine-byte
  # form, which a lead byte reaches from a minimum of three bytes. A narrower
  # minimum cannot name it and is refused.
  def test_a_negative_varlong_needs_the_nine_byte_form
    wire = OpenRsyncCrystalCore::Wire.new(IO::Memory.new)
    assert_raises(OpenRsyncCrystalCore::Error) { wire.write_varlong(-1_i64, 2) }

    io = IO::Memory.new
    OpenRsyncCrystalCore::Wire.new(io).write_varlong(-1_i64, 3)
    assert_equal "fcffffffffffffffff", io.to_slice.hexstring
    assert_equal -1_i64, OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice)).read_varlong(3)
  end

  def test_short_round_trips_and_a_tagged_short_is_refused_raw
    io = IO::Memory.new
    OpenRsyncCrystalCore::Wire.new(io).write_short(0xbeef_u16)
    assert_equal "efbe", io.to_slice.hexstring
    io.rewind
    assert_equal 0xbeef_u16, OpenRsyncCrystalCore::Wire.new(io).read_short

    raw = OpenRsyncCrystalCore::Wire.new(IO::Memory.new)
    assert_raises(OpenRsyncCrystalCore::Error) do
      raw.write_short(1_u16, OpenRsyncCrystalCore::IOTag::Info)
    end
  end

  def test_flist_chunk_markers_and_their_directory
    refute OpenRsyncCrystalCore::Wire.flist_chunk?(-100)
    refute OpenRsyncCrystalCore::Wire.flist_chunk?(OpenRsyncCrystalCore::Wire::NDX_DONE)
    refute OpenRsyncCrystalCore::Wire.flist_chunk?(OpenRsyncCrystalCore::Wire::NDX_FLIST_EOF)
    refute OpenRsyncCrystalCore::Wire.flist_chunk?(OpenRsyncCrystalCore::Wire::NDX_DEL_STATS)
    assert OpenRsyncCrystalCore::Wire.flist_chunk?(OpenRsyncCrystalCore::Wire::NDX_FLIST_OFFSET)
    assert OpenRsyncCrystalCore::Wire.flist_chunk?(OpenRsyncCrystalCore::Wire::NDX_FLIST_OFFSET - 7)
    assert_equal 0, OpenRsyncCrystalCore::Wire.flist_dir(OpenRsyncCrystalCore::Wire::NDX_FLIST_OFFSET)
    assert_equal 7, OpenRsyncCrystalCore::Wire.flist_dir(OpenRsyncCrystalCore::Wire::NDX_FLIST_OFFSET - 7)
  end

  def test_transient_reads_refuse_unframed_and_past_the_ceiling
    raw = IO::Memory.new
    raw.write("hello".to_slice)
    raw.rewind
    assert_nil OpenRsyncCrystalCore::Wire.new(raw).read_transient(5)

    io = IO::Memory.new
    io.write("hello".to_slice)
    io.rewind
    capped = OpenRsyncCrystalCore::Wire.new(io, true)
    capped.max_alloc = 4_i64
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { capped.read_transient(5) }
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { capped.read_bytes_into(Bytes.new(5)) }
  end

  def test_raw_reads_restores_framing_after_an_error
    wire = OpenRsyncCrystalCore::Wire.new(IO::Memory.new, true)
    assert_raises(Exception) { wire.raw_reads { raise Exception.new("boom") } }
    assert wire.multiplex_reads?
  end

  def test_batch_sink_copies_only_data_unframed
    io = IO::Memory.new
    sink = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, true)
    writer.batch_sink = sink
    writer.write_bytes("log".to_slice, OpenRsyncCrystalCore::IOTag::Info)
    writer.write_bytes("data".to_slice)
    writer.write_int(7)
    assert_equal "data".to_slice + Bytes[7_u8, 0, 0, 0], sink.to_slice
  end

  def test_batch_record_copies_what_was_read_unframed
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io, true)
    writer.write_bytes("log".to_slice, OpenRsyncCrystalCore::IOTag::Info)
    writer.write_bytes("data".to_slice)
    writer.write_int(7)
    writer.flush

    record = IO::Memory.new
    reader = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice), true)
    reader.batch_record = record
    reader.read_bytes(4)
    reader.read_bytes(4)
    assert_equal "data".to_slice + Bytes[7_u8, 0, 0, 0], record.to_slice
    assert_equal 1, reader.peer_messages.size
  end

  def test_read_bytes_into_serves_and_counts
    io = IO::Memory.new
    io.write("hello".to_slice)
    io.rewind
    reader = OpenRsyncCrystalCore::Wire.new(io)
    dest = Bytes.new(5)
    assert_equal dest.to_unsafe, reader.read_bytes_into(dest).to_unsafe
    assert_equal "hello", String.new(dest)
    assert_equal 5, reader.total_read
  end
end
