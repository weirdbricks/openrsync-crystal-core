require "./spec_helper"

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
end
