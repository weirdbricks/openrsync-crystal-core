require "./spec_helper"
require "../src/openrsync_crystal_core/blocks"

# Regressions for the block prologue and block-list bounds: the shared
# prologue validator behind both wire parsers, the count bound the builders
# apply, and the degenerate set the constructor refuses.
class BlocksFixTest < Minitest::Test
  # A 16-byte prologue as both parsers read it: block count, block length,
  # checksum length, remainder, each a little-endian 32-bit integer.
  private def prologue(blksz : Int32, len : Int32, csum : Int32,
                       rem : Int32) : Bytes
    io = IO::Memory.new
    {blksz, len, csum, rem}.each do |value|
      io.write_bytes(value, IO::ByteFormat::LittleEndian)
    end
    io.to_slice
  end

  private def read_list(stream : Bytes) : OpenRsyncCrystalCore::BlkSet
    OpenRsyncCrystalCore::BlkSetReader.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(stream)), "file").read
  end

  # The zero block length skips every check that involves it, which the
  # goldens captured from `blk_send_ack()` pin, so the ack keeps accepting a
  # remainder on zero-length blocks while the block-list reader refuses one.
  def test_a_remainder_on_zero_length_blocks_splits_the_two_parsers
    set = OpenRsyncCrystalCore::BlkSet.from_ack(prologue(1, 0, 16, 5))
    assert_equal 5, set.rem

    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /remainder/) do
      read_list(prologue(1, 0, 16, 5))
    end
  end

  # Phase one's checksums are never shorter than two bytes, so a list of
  # blocks with a shorter one describes no real list, on either wire path.
  def test_both_parsers_reject_a_short_checksum_on_a_real_list
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /checksum length/) do
      OpenRsyncCrystalCore::BlkSet.from_ack(prologue(1, 700, 1, 0))
    end
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /checksum length/) do
      read_list(prologue(1, 700, 1, 0))
    end
  end

  # An empty list is the one shape a zero checksum belongs to.
  def test_an_empty_list_keeps_its_zero_checksum
    set = OpenRsyncCrystalCore::BlkSet.from_ack(prologue(0, 0, 0, 0))
    assert_equal 0, set.blksz
    assert_equal 0, set.csum
    assert_equal 0, read_list(prologue(0, 0, 0, 0)).csum
  end

  # The count bound refuses whatever a huge file would compute, without the
  # conversion to the Int32 the set stores ever overflowing.
  def test_the_count_bound_refuses_a_huge_count_without_overflowing
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /more than/) do
      OpenRsyncCrystalCore::BlkSet.check_bounds(
        OpenRsyncCrystalCore::BlkSet::MAX_BLOCK_COUNT + 1, 700)
    end
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /more than/) do
      OpenRsyncCrystalCore::BlkSet.check_bounds(Int64::MAX, 700)
    end
    OpenRsyncCrystalCore::BlkSet.check_bounds(
      OpenRsyncCrystalCore::BlkSet::MAX_BLOCK_COUNT, 700)
  end

  # The wire block cap is the negotiated protocol's: a 2 MiB block that stock
  # rsync below protocol 30 allows is accepted there, and refused at 30 where
  # the cap is 128 KiB. The sender reads the receiver's offer through this
  # parser, so the protocol has to reach it.
  def test_the_wire_block_length_cap_follows_the_protocol
    stream = IO::Memory.new
    stream.write(prologue(1, 2_097_152, 2, 0))
    stream.write_bytes(0_u32, IO::ByteFormat::LittleEndian)
    stream.write(Bytes[0_u8, 0_u8])
    bytes = stream.to_slice

    set = OpenRsyncCrystalCore::BlkSetReader.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(bytes)), "file",
      16, false, 27).read
    assert_equal 2_097_152, set.len
    assert_equal 1, set.blksz

    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /block length/) do
      OpenRsyncCrystalCore::BlkSetReader.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new(bytes)), "file",
        16, false, 30).read
    end
  end

  # A set that declares blocks of zero length cannot be matched against: the
  # matcher would read zero-length windows. The prologue-only set .from_ack
  # produces is empty by design and stays constructible.
  def test_a_degenerate_block_set_is_refused
    blk = OpenRsyncCrystalCore::Blk.new(0_i64, 0, 8, 0_u32,
      Bytes.new(OpenRsyncCrystalCore::BlkSet::MAX_CSUM))
    assert_raises_message(ArgumentError, /zero length/) do
      OpenRsyncCrystalCore::BlkSet.new(1, 0, 16, 0, [blk])
    end
    assert_raises_message(ArgumentError, /zero length/) do
      OpenRsyncCrystalCore::BlkSet.new(2, 0, 16, 0, [blk, blk])
    end

    set = OpenRsyncCrystalCore::BlkSet.new(3, 0, 4, 0)
    assert_equal 3, set.blksz
    assert_empty set.blks
  end
end
