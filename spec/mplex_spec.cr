require "./spec_helper"

class MplexTest < Minitest::Test
  # Captured from openrsync's `io.c` writing into a file descriptor with write
  # multiplexing on. Columns: tag, payload length, header bytes on the wire,
  # total bytes written.
  GOLDEN = <<-TABLE
    Data      5         05000007 9
    Info      5         05000009 9
    ErrorXfer 2         02000008 6
    Success   5         0500006b 9
    NoSend    1         0100006d 5
    Deleted   9         0900006c 13
    Data      0         none     0
    Data      16777215  ffffff07 16777219
    TABLE

  def test_headers_and_sizes_match_openrsync
    GOLDEN.each_line do |line|
      tag_name, length, header, total = line.split
      tag = OpenRsyncCrystalCore::IOTag.parse(tag_name)
      payload = pattern(length.to_i)

      io = IO::Memory.new
      OpenRsyncCrystalCore::Mplex.write(io, tag, payload)
      assert_equal total.to_i, io.size, "#{tag_name} #{length}"

      next if header == "none"

      wire = io.to_slice[0, 4]
      assert_equal header, wire.hexstring, "#{tag_name} #{length}"
      assert_equal({tag, length.to_i}, OpenRsyncCrystalCore::Mplex.decode_header(OpenRsyncCrystalCore::Mplex.header(tag, length.to_i)))
    end
  end

  def test_oversized_payload_is_split_at_the_frame_limit
    size = OpenRsyncCrystalCore::Mplex::MAX_PAYLOAD_SIZE + 3
    payload = pattern(size)
    io = IO::Memory.new
    OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::Data, payload)
    assert_equal size + 8, io.size

    io.rewind
    first = OpenRsyncCrystalCore::Mplex.read(io)
    assert_equal OpenRsyncCrystalCore::IOTag::Data, first.tag
    assert_equal OpenRsyncCrystalCore::Mplex::MAX_PAYLOAD_SIZE, first.payload.size
    assert_equal payload[0, OpenRsyncCrystalCore::Mplex::MAX_PAYLOAD_SIZE], first.payload

    second = OpenRsyncCrystalCore::Mplex.read(io)
    assert_equal OpenRsyncCrystalCore::IOTag::Data, second.tag
    assert_equal 3, second.payload.size
    assert_equal payload[OpenRsyncCrystalCore::Mplex::MAX_PAYLOAD_SIZE, 3], second.payload
  end

  def test_round_trip_of_every_tag
    OpenRsyncCrystalCore::IOTag.each do |tag|
      payload = pattern(37)
      io = IO::Memory.new
      OpenRsyncCrystalCore::Mplex.write(io, tag, payload)
      io.rewind
      frame = OpenRsyncCrystalCore::Mplex.read(io)
      assert_equal tag, frame.tag
      assert_equal payload, frame.payload
    end
  end

  def test_decode_uses_the_low_three_bytes_for_the_length
    assert_equal({OpenRsyncCrystalCore::IOTag::Data, 5}, OpenRsyncCrystalCore::Mplex.decode_header(0x07000005_u32))
    assert_equal({OpenRsyncCrystalCore::IOTag::ErrorXfer, 0xFFFFFF}, OpenRsyncCrystalCore::Mplex.decode_header(0x08ffffff_u32))
    assert_equal({OpenRsyncCrystalCore::IOTag::Success, 1}, OpenRsyncCrystalCore::Mplex.decode_header(0x6b000001_u32))
    assert_equal({OpenRsyncCrystalCore::IOTag::NoSend, 0}, OpenRsyncCrystalCore::Mplex.decode_header(0x6d000000_u32))
  end

  # MSG_REDO (9) and MSG_IO_ERROR (22) are ordinary rsync messages; the wire
  # byte is the tag plus OFFSET, so 0x10 and 0x1d.
  def test_decode_understands_redo_and_io_error
    assert_equal({OpenRsyncCrystalCore::IOTag::Redo, 5}, OpenRsyncCrystalCore::Mplex.decode_header(0x10000005_u32))
    assert_equal({OpenRsyncCrystalCore::IOTag::IOError, 0}, OpenRsyncCrystalCore::Mplex.decode_header(0x1d000000_u32))
  end

  def test_decode_rejects_undefined_tags
    # 12 - 7 = 5 is not an rsync tag; nor is a tag byte below the offset.
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { OpenRsyncCrystalCore::Mplex.decode_header(0x0c000005_u32) }
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { OpenRsyncCrystalCore::Mplex.decode_header(0x00000005_u32) }
  end

  def test_header_rejects_unrepresentable_lengths
    assert_raises(OpenRsyncCrystalCore::Error) { OpenRsyncCrystalCore::Mplex.header(OpenRsyncCrystalCore::IOTag::Data, OpenRsyncCrystalCore::Mplex::MAX_PAYLOAD_SIZE + 1) }
    assert_raises(OpenRsyncCrystalCore::Error) { OpenRsyncCrystalCore::Mplex.header(OpenRsyncCrystalCore::IOTag::Data, -1) }
  end

  def test_a_drained_payload_is_reused_for_a_frame_of_the_same_length
    pool = OpenRsyncCrystalCore::Mplex::Pool.new
    io = IO::Memory.new
    OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::Data, "aaaa".to_slice)
    OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::Data, "bbbb".to_slice)
    io.rewind

    first = OpenRsyncCrystalCore::Mplex.read(io, 0_i64, pool)
    pool.give(first.payload)
    second = OpenRsyncCrystalCore::Mplex.read(io, 0_i64, pool)
    assert_equal "bbbb", String.new(second.payload)
    assert_equal first.payload.to_unsafe, second.payload.to_unsafe
  end

  def test_the_pool_keeps_only_bounded_buffers_and_evicts_the_oldest
    pool = OpenRsyncCrystalCore::Mplex::Pool.new
    first = Bytes.new(8, &.to_u8)
    pool.give(first)
    pool.give(Bytes.empty)
    pool.give(Bytes.new(OpenRsyncCrystalCore::Mplex::Pool::MAX_KEPT_SIZE + 1))

    assert_equal first.to_unsafe, pool.take(8).to_unsafe
    refute_equal first.to_unsafe, pool.take(8).to_unsafe

    kept = Array(Bytes).new
    (OpenRsyncCrystalCore::Mplex::Pool::MAX_KEPT + 2).times do
      buffer = Bytes.new(4)
      pool.give(buffer)
      kept << buffer
    end
    taken = pool.take(4)
    surviving = kept.select { |buffer| buffer.to_unsafe == taken.to_unsafe }
    assert_equal 1, surviving.size
    refute_equal kept[0].to_unsafe, taken.to_unsafe
    refute_equal kept[1].to_unsafe, taken.to_unsafe
  end

  # A message payload can be kept as long as the transfer runs, so it must
  # never be a buffer the pool hands out again.
  def test_a_message_payload_never_comes_out_of_the_pool
    pool = OpenRsyncCrystalCore::Mplex::Pool.new
    io = IO::Memory.new
    OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::Info, "hello".to_slice)
    OpenRsyncCrystalCore::Mplex.write(io, OpenRsyncCrystalCore::IOTag::Data, "world".to_slice)
    io.rewind

    pooled = Bytes.new(5)
    pool.give(pooled)
    message = OpenRsyncCrystalCore::Mplex.read(io, 0_i64, pool)
    data = OpenRsyncCrystalCore::Mplex.read(io, 0_i64, pool)
    assert pooled.to_unsafe != message.payload.to_unsafe
    assert_equal pooled.to_unsafe, data.payload.to_unsafe
  end

  private def pattern(size : Int32) : Bytes
    Bytes.new(size) { |i| (i & 0x7f).to_u8 }
  end
end
