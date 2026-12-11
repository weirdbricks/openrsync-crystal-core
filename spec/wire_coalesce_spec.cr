require "./spec_helper"

# Gathering fields into fewer frames (`Wire#coalesced_writes`): the bytes on
# the wire must not change, only how many frames they arrive in.
class WireCoalesceTest < Minitest::Test
  def test_fields_gathered_leave_as_one_frame
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    wire.coalesced_writes do
      20.times { |i| wire.write_int(i) }
    end

    seen = frames(io)
    assert_equal 1, seen.size
    assert_equal OpenRsyncCrystalCore::IOTag::Data, seen[0].tag
    assert_equal 80, seen[0].payload.size
    assert_equal 80, wire.total_write
  end

  def test_fields_outside_a_block_are_one_frame_each
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    20.times { |i| wire.write_int(i) }

    assert_equal 20, frames(io).size
  end

  def test_gathered_bytes_are_the_same_stream
    plain = IO::Memory.new
    plain_wire = OpenRsyncCrystalCore::Wire.new(plain, multiplexed: true)
    gathered_io = IO::Memory.new
    gathered_wire = OpenRsyncCrystalCore::Wire.new(gathered_io, multiplexed: true)
    20.times do |i|
      plain_wire.write_int(i)
      gathered_wire.coalesced_writes { gathered_wire.write_int(i) }
    end

    assert_equal payload_stream(plain), payload_stream(gathered_io)
  end

  def test_a_message_pushes_what_was_gathered_ahead_of_it
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    wire.coalesced_writes do
      wire.write_int(1)
      wire.write_bytes("log".to_slice, OpenRsyncCrystalCore::IOTag::Info)
      wire.write_int(2)
    end

    seen = frames(io)
    assert_equal 3, seen.size
    assert_equal OpenRsyncCrystalCore::IOTag::Data, seen[0].tag
    assert_equal 4, seen[0].payload.size
    assert_equal OpenRsyncCrystalCore::IOTag::Info, seen[1].tag
    assert_equal "log", String.new(seen[1].payload)
    assert_equal OpenRsyncCrystalCore::IOTag::Data, seen[2].tag
    assert_equal 4, seen[2].payload.size
  end

  def test_a_gathered_frame_stops_at_the_cap
    cap = OpenRsyncCrystalCore::Wire::COALESCE_MAX
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    wire.coalesced_writes do
      wire.write_int(1)
      wire.write_bytes(Bytes.new(cap - 4, 0xab_u8))
      wire.write_int(2)
    end

    seen = frames(io)
    assert_equal 2, seen.size
    assert_equal cap, seen[0].payload.size
    assert_equal 4, seen[1].payload.size
  end

  def test_a_field_at_the_cap_is_written_through
    cap = OpenRsyncCrystalCore::Wire::COALESCE_MAX
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    wire.coalesced_writes do
      wire.write_int(1)
      wire.write_bytes(Bytes.new(cap, 0xcd_u8))
      wire.write_int(2)
    end

    seen = frames(io)
    assert_equal 3, seen.size
    assert_equal 4, seen[0].payload.size
    assert_equal cap, seen[1].payload.size
    assert_equal 4, seen[2].payload.size
  end

  def test_nested_blocks_write_out_once
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    wire.coalesced_writes do
      wire.write_int(1)
      wire.coalesced_writes { wire.write_int(2) }
      wire.write_int(3)
    end

    seen = frames(io)
    assert_equal 1, seen.size
    assert_equal 12, seen[0].payload.size
  end

  def test_flush_pushes_what_was_gathered
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    wire.coalesced_writes do
      wire.write_int(1)
      wire.flush
      wire.write_int(2)
    end

    seen = frames(io)
    assert_equal 2, seen.size
    assert_equal 4, seen[0].payload.size
    assert_equal 4, seen[1].payload.size
  end

  def test_raw_writes_are_gathered_without_frames
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.coalesced_writes do
      wire.write_int(5)
      wire.write_int(-1)
    end

    assert_equal "05000000ffffffff", io.to_slice.hexstring
  end

  def test_turning_framing_on_pushes_a_raw_preamble_first
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_int(27)
    wire.multiplex_writes = true
    wire.write_bytes("x".to_slice)

    # The version goes out raw, then one data frame: a peer reads the two in
    # that order or the handshake desynchronises.
    assert_equal "1b0000000100000778", io.to_slice.hexstring
  end

  def test_two_fibers_writing_one_stream_is_refused
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    staged = Channel(Nil).new(1)
    release = Channel(Nil).new(1)
    finished = Channel(OpenRsyncCrystalCore::Error?).new(1)
    spawn do
      error = nil
      begin
        wire.coalesced_writes do
          wire.write_int(1)
          staged.send(nil)
          release.receive
          wire.write_int(2)
        end
      rescue ex : OpenRsyncCrystalCore::Error
        error = ex
      end
      finished.send(error)
    end

    staged.receive
    assert_raises(OpenRsyncCrystalCore::Error) { wire.write_int(3) }
    release.send(nil)
    assert_nil finished.receive
    seen = frames(io)
    assert_equal 1, seen.size
    assert_equal 8, seen[0].payload.size
  end

  def test_a_file_list_leaves_as_one_frame
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    list = OpenRsyncCrystalCore::FileList.new([
      OpenRsyncCrystalCore::FileEntry.new("a.txt", size: 3_i64, mtime: 1_u32,
        mode: 0o100644_u32, device: 1_i64, inode: 101_i64),
      OpenRsyncCrystalCore::FileEntry.new("b.txt", size: 4_i64, mtime: 2_u32,
        mode: 0o100644_u32, device: 1_i64, inode: 102_i64),
    ])
    list.write(wire)

    seen = frames(io)
    assert_equal 1, seen.size

    io.rewind
    reader = OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
    read = OpenRsyncCrystalCore::FileList.read(reader)
    assert_equal ["a.txt", "b.txt"], read.entries.map(&.name)
  end

  # Every frame of the stream, taken one at a time.
  private def frames(io : IO::Memory) : Array(OpenRsyncCrystalCore::Mplex::Frame)
    io.rewind
    seen = [] of OpenRsyncCrystalCore::Mplex::Frame
    begin
      loop { seen << OpenRsyncCrystalCore::Mplex.read(io) }
    rescue IO::EOFError
    end
    seen
  end

  # The payload bytes of the stream, which are what framing must not change.
  private def payload_stream(io : IO::Memory) : Bytes
    io.rewind
    buffer = IO::Memory.new
    begin
      loop { buffer.write(OpenRsyncCrystalCore::Mplex.read(io).payload) }
    rescue IO::EOFError
    end
    buffer.to_slice
  end
end
