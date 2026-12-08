require "./spec_helper"

# The wire forms protocol 31 adds: nanoseconds on a modification time, a fifo
# or socket with no device number, an end-of-list marker that no longer needs
# the `f` capability, the deletion report and the round it closes, and (at 33)
# the block statistics the receiver reports. The goldens in `Protocol31ListTest`
# were read off a stock rsync 3.5.0 sender at 31, byte for byte.
class Protocol31ListTest < Minitest::Test
  # One entry, `b.txt`, as a stock rsync sender wrote it at 31: size 6, the
  # stamp 1_700_000_000.123456789, mode 0o100644, and no ids carried. The flag
  # word is the two-byte form, so `MOD_NSEC` (0x2000) rides in the high byte.
  NSEC_ENTRY = "1c2005622e7478740006006500f153e715cd5ba4810000"

  private def options(protocol : Int32, preserve_ids : Bool = false) : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(protocol: protocol,
      preserve_uids: preserve_ids, preserve_gids: preserve_ids)
  end

  private def wire_for(hex : String) : OpenRsyncCrystalCore::Wire
    bytes = Bytes.new(hex.size // 2) { |index| hex[index * 2, 2].to_u8(16) }
    OpenRsyncCrystalCore::Wire.new(IO::Memory.new(bytes))
  end

  def test_a_stock_rsync_31_list_carries_the_nanoseconds
    list = OpenRsyncCrystalCore::FileList.read(wire_for("#{NSEC_ENTRY}00"), options(31))

    entry = list.entries.first
    assert_equal "b.txt", entry.name
    assert_equal 6_i64, entry.size
    assert_equal 1_700_000_000_u32, entry.mtime
    assert_equal 123_456_789_u32, entry.mtime_nsec
    assert_equal 0o100644_u32, entry.mode
  end

  # The same entry written by this side, which spends the one bit that says the
  # nanoseconds follow. Every byte matches what the stock sender above wrote,
  # except the long-name bit this encoder always sets.
  def test_our_31_encoding_of_the_same_entry_matches_the_stock_bytes
    entry = OpenRsyncCrystalCore::FileEntry.new("b.txt", size: 6_i64,
      mtime: 1_700_000_000_u32, mtime_nsec: 123_456_789_u32,
      mode: 0o100644_u32)
    io = IO::Memory.new
    OpenRsyncCrystalCore::FileList.new([entry]).write(
      OpenRsyncCrystalCore::Wire.new(io), options(31))

    # 0x2044 is the stock 0x1c20 flag word plus `NAME_LONG` (0x40), which this
    # writer always sets and stock rsync leaves to the length byte.
    assert_equal "442005622e7478740006006500f153e715cd5ba481000000",
      io.to_slice.hexstring
  end

  def test_a_zero_nanosecond_stamp_leaves_the_field_off_the_wire
    entry = OpenRsyncCrystalCore::FileEntry.new("b.txt", size: 6_i64,
      mtime: 1_700_000_000_u32, mode: 0o100644_u32)
    io = IO::Memory.new
    OpenRsyncCrystalCore::FileList.new([entry]).write(
      OpenRsyncCrystalCore::Wire.new(io), options(31))

    # The same entry without the nanoseconds is four bytes shorter and carries
    # no `MOD_NSEC` bit in its flag word.
    decoded = OpenRsyncCrystalCore::FileList.read(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice)), options(31))
    assert_equal 0_u32, decoded.entries.first.mtime_nsec
    assert_equal "4005622e7478740006006500f153a481000000", io.to_slice.hexstring
  end

  def test_nanoseconds_do_not_travel_below_protocol_31
    entry = OpenRsyncCrystalCore::FileEntry.new("b.txt", size: 6_i64,
      mtime: 1_700_000_000_u32, mtime_nsec: 123_456_789_u32,
      mode: 0o100644_u32)
    io = IO::Memory.new
    OpenRsyncCrystalCore::FileList.new([entry]).write(
      OpenRsyncCrystalCore::Wire.new(io), options(30))

    decoded = OpenRsyncCrystalCore::FileList.read(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice)), options(30))
    assert_equal 0_u32, decoded.entries.first.mtime_nsec
    assert_equal 1_700_000_000_u32, decoded.entries.first.mtime
  end

  def test_a_nanosecond_count_outside_a_clock_is_refused
    # The entry above with its nanoseconds replaced by 1_000_000_000, one past
    # the last value a clock holds.
    hex = "1c2005622e7478740006006500f153f0055b6ba481000000"
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.read(wire_for(hex), options(31))
    end
    assert_includes error.message.to_s, "nanoseconds"
  end

  # A fifo has no device number the peer could use. Below 31 rsync still spends
  # the two fields on the historical zero; from 31 the entry stops after its
  # name, size, time and mode.
  def test_a_fifo_carries_no_device_number_at_protocol_31
    fifo = OpenRsyncCrystalCore::FileEntry.new("a.fifo", mtime: 1_700_000_000_u32,
      mode: 0o010644_u32)

    below = IO::Memory.new
    OpenRsyncCrystalCore::FileList.new([fifo]).write(
      OpenRsyncCrystalCore::Wire.new(below), options(30, preserve_ids: true))

    at_31 = IO::Memory.new
    OpenRsyncCrystalCore::FileList.new([fifo]).write(
      OpenRsyncCrystalCore::Wire.new(at_31), options(31, preserve_ids: true))

    # The 30 form carries the shared major and the zero minor, so its entry is
    # two bytes longer.
    assert_equal below.to_slice.size, at_31.to_slice.size + 2
    decoded = OpenRsyncCrystalCore::FileList.read(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(at_31.to_slice)),
      options(31, preserve_ids: true))
    assert decoded.entries.first.fifo?
    assert_equal 0, decoded.entries.first.rdev
  end

  def test_the_closing_marker_carries_an_error_count_at_protocol_31
    # `safe_flist` is a rule from 31 on rather than a negotiated capability, so
    # a list with errors closes with the marker whether or not the caller asked
    # for it.
    list = OpenRsyncCrystalCore::FileList.new([] of OpenRsyncCrystalCore::FileEntry)
    io = IO::Memory.new
    list.write(OpenRsyncCrystalCore::Wire.new(io), options(31), io_error: 1)

    decoded = OpenRsyncCrystalCore::FileList.read(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice)), options(31))
    assert_equal 1, decoded.io_error
  end
end

class Protocol31SessionTest < Minitest::Test
  private def session(protocol : Int32) : OpenRsyncCrystalCore::Session
    OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(IO::Memory.new, IO::Memory.new)),
      local_version: protocol)
  end

  def test_the_round_and_the_fields_31_adds_are_gated_on_the_version
    at_30 = session(30)
    refute at_30.delete_phase?
    refute at_30.nanosecond_times?
    refute at_30.block_stats?

    at_31 = session(31)
    assert at_31.delete_phase?
    assert at_31.nanosecond_times?
    refute at_31.block_stats?

    assert session(33).block_stats?
  end

  def test_the_safe_end_of_list_marker_needs_no_capability_from_31
    # Below 31 both sides have to agree on the marker; from 31 rsync writes it
    # whether or not the capability was exchanged.
    refute session(30).safe_flist?
    assert session(31).safe_flist?
    assert session(33).safe_flist?
  end

  def test_a_33_client_meets_a_32_peer_without_the_block_statistics
    at_33 = session(33)
    at_33.negotiate(32)
    assert_equal 32, at_33.protocol
    refute at_33.block_stats?
  end
end

class Protocol31IndexTest < Minitest::Test
  def test_the_deletion_report_index_round_trips
    io = IO::Memory.new
    OpenRsyncCrystalCore::Wire.new(io).write_ndx(
      OpenRsyncCrystalCore::Wire::NDX_DEL_STATS, 31)
    # `NDX_DEL_STATS` is -3, sent as the leading 0xff that marks a negative
    # index followed by its distance from the last one.
    assert_equal "ff02", io.to_slice.hexstring

    reader = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice))
    assert_equal OpenRsyncCrystalCore::Wire::NDX_DEL_STATS, reader.read_ndx(31)
  end

  def test_the_deletion_counts_round_trip
    writer = OpenRsyncCrystalCore::TransferStats.new
    writer.count_deletions(OpenRsyncCrystalCore::Delete::Counts.new(3, 1, 2, 0, 4))

    io = IO::Memory.new
    writer.write_delete_stats(OpenRsyncCrystalCore::Wire.new(io), 31)

    reader = OpenRsyncCrystalCore::TransferStats.new
    wire = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice))
    assert_equal OpenRsyncCrystalCore::Wire::NDX_DEL_STATS, wire.read_ndx(31)
    reader.read_delete_stats(wire)

    assert_equal 10_i64, reader.deleted_files
    assert_equal 1_i64, reader.deleted_dirs
    assert_equal 2_i64, reader.deleted_symlinks
    assert_equal 0_i64, reader.deleted_devices
    assert_equal 4_i64, reader.deleted_specials
  end

  def test_a_deletion_count_beyond_the_form_is_refused
    # Five varints, the first one past the per-category ceiling a peer may
    # report, so the total cannot be made to wrap.
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    [OpenRsyncCrystalCore::TransferStats::MAX_WIRE_DEL_STAT + 1, 0_i64, 0_i64, 0_i64, 0_i64]
      .each { |count| wire.write_varint(count.to_i32) }

    reader = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice))
    stats = OpenRsyncCrystalCore::TransferStats.new
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { stats.read_delete_stats(reader) }
  end

  def test_the_block_statistics_message_has_its_own_tag
    # Protocol 33's one addition: an 8-byte block count, sent with a tag of its
    # own so a peer can tell it from the byte count beside it.
    assert_equal 11, OpenRsyncCrystalCore::IOTag::BlockStats.value
    assert_equal 10, OpenRsyncCrystalCore::IOTag::Stats.value
    assert_equal 42, OpenRsyncCrystalCore::IOTag::Noop.value
    assert_equal 86, OpenRsyncCrystalCore::IOTag::ErrorExit.value
  end
end
