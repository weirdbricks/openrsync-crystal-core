require "./spec_helper"

class GapsListTest < Minitest::Test
  private def options(protocol : Int32 = 31) : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(
      preserve_uids: false,
      preserve_gids: false,
      preserve_links: true,
      hard_links: false,
      protocol: protocol,
      safe_flist: protocol >= 31,
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Full,
    )
  end

  private def chunks_new : OpenRsyncCrystalCore::FileChunks
    OpenRsyncCrystalCore::FileChunks.new(
      options,
      OpenRsyncCrystalCore::FileChunks::MAX_ENTRIES,
      OpenRsyncCrystalCore::FileChunks::MAX_NAME_BYTES)
  end

  private def write_file_entry(wire : OpenRsyncCrystalCore::Wire, name : String) : Nil
    wire.write_byte(OpenRsyncCrystalCore::FileList::NAME_LONG.to_u8)
    wire.write_varint(name.bytesize)
    wire.write_bytes(name.to_slice)
    wire.write_varlong(4_i64, 3)
    wire.write_varlong(1_600_000_000_i64, 4)
    wire.write_uint(0o100644_u32)
  end

  private def rewind(io : IO::Memory) : OpenRsyncCrystalCore::Wire
    io.rewind
    OpenRsyncCrystalCore::Wire.new(io)
  end

  def test_read_extra_refuses_a_done_where_a_chunk_was_owed
    io = IO::Memory.new
    peer = OpenRsyncCrystalCore::Wire.new(io)
    write_file_entry(peer, "hello.txt")
    peer.write_byte(0_u8)
    peer.write_ndx(OpenRsyncCrystalCore::Wire::NDX_DONE, 31)

    wire = rewind(io)
    chunks = chunks_new
    chunks.read_chunk(wire)

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { chunks.read_extra(wire) }
    assert_includes error.message.to_s, "stopped before its first chunk"
  end

  def test_read_extra_after_eof_reads_nothing
    io = IO::Memory.new
    peer = OpenRsyncCrystalCore::Wire.new(io)
    write_file_entry(peer, "hello.txt")
    peer.write_byte(0_u8)

    wire = rewind(io)
    chunks = chunks_new
    chunks.read_chunk(wire)
    chunks.eof!

    assert_nil chunks.read_extra(wire)
    assert chunks.eof?
  end

  def test_wire_base_is_the_next_ndx_once_no_chunk_is_open
    io = IO::Memory.new
    peer = OpenRsyncCrystalCore::Wire.new(io)
    write_file_entry(peer, "hello.txt")
    peer.write_byte(0_u8)

    wire = rewind(io)
    chunks = chunks_new

    assert_equal 1, chunks.wire_base
    chunks.read_chunk(wire)
    assert_equal 3, chunks.wire_base
    assert_equal 1, chunks.last_index
  end

  def test_an_empty_chunk_advances_the_index_space_by_its_gap
    io = IO::Memory.new
    peer = OpenRsyncCrystalCore::Wire.new(io)
    peer.write_byte(0_u8)
    write_file_entry(peer, "a.txt")
    peer.write_byte(0_u8)

    wire = rewind(io)
    chunks = chunks_new
    first = chunks.read_chunk(wire)
    second = chunks.read_chunk(wire)

    assert_equal 0, first.count
    assert_equal 0, first.last_index
    assert_equal 2, second.ndx_start
    assert_equal "a.txt", chunks.entry_at(2).try(&.name)
    assert_nil chunks.entry_at(1)
  end

  def test_entry_and_leader_lookup_before_any_chunk
    chunks = chunks_new

    assert_nil chunks.entry_at(0)
    assert_nil chunks.entry_at(-1)
    assert_nil chunks.leader_at(0)
    assert_equal(-1, chunks.last_index)
    assert_equal(-1, chunks.list.last_index)
  end
end
