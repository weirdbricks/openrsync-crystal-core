require "./spec_helper"
require "file_utils"

# The number ranges the wire allows and this port once narrowed: a time is a
# signed 64-bit count from protocol 30 (and an access time at every protocol
# that carries one), a file's length is never negative, a name or link length
# is never negative, a byte counter outgrows 32 bits, and an ACL names an id
# of up to 2^32-1.
#
# Every figure that says "stock" was measured off rsync 3.5.0: a 1965 time goes
# out at protocol 30 and above as `f8 00 ad 98 f6 ff ff ff ff`, below 30 it is
# narrowed to its low 32 bits and read back as unsigned (a 1965 file lands in
# 2101, a 2110 file in 1973), and a listing prints `(time out of range)` for a
# time the C library cannot break into a date.
class NumberRangesTest < Minitest::Test
  include OpenRsyncCrystalCore

  YEAR_1965 =  -157_766_400_i64
  YEAR_2110 = 4_417_977_600_i64

  # Every value a time can take that used to break something: a pre-1970 and
  # a post-2106 time, the largest and smallest 64-bit counts, and zero.
  EXTREMES = [YEAR_1965, YEAR_2110, Int64::MAX, Int64::MIN, 0_i64, -1_i64]

  # What stock rsync 3.5.0 lands below protocol 30 for each of `EXTREMES`, which
  # is the low 32 bits taken as unsigned (measured, both ends stock).
  NARROWED = {
    YEAR_1965  => 4_137_200_896_i64,
    YEAR_2110  => 123_010_304_i64,
    Int64::MAX => 4_294_967_295_i64,
    Int64::MIN => 0_i64,
         0_i64 => 0_i64,
        -1_i64 => 4_294_967_295_i64,
  }

  def test_a_file_entry_still_takes_an_unsigned_time
    entry = FileEntry.new("a", mtime: 1_700_000_000_u32, atime: 1_600_000_000_u32)
    assert_equal 1_700_000_000_i64, entry.mtime
    assert_equal 1_600_000_000_i64, entry.atime
    assert_equal Int64, typeof(entry.mtime)

    entry.mtime = 4_000_000_000_u32
    entry.atime = YEAR_1965
    assert_equal 4_000_000_000_i64, entry.mtime
    assert_equal YEAR_1965, entry.atime
  end

  # The nine-byte form: a negative time uses all eight value bytes, and the
  # lead byte of the form is what stock writes.
  def test_a_varlong_with_every_byte_in_use_matches_the_bytes_stock_writes
    io = IO::Memory.new
    Wire.new(io).write_varlong(YEAR_1965, 4)
    assert_equal "f800ad98f6ffffffff", io.to_slice.hexstring

    EXTREMES.each do |value|
      [3, 4, 8].each do |minimum|
        io = IO::Memory.new
        Wire.new(io).write_varlong(value, minimum)
        read = Wire.new(IO::Memory.new(io.to_slice.dup)).read_varlong(minimum)
        assert_equal value, read, "#{value} with a minimum of #{minimum} bytes"
      end
    end
  end

  # A minimum below three bytes names a lead byte that reaches only seven
  # bytes, so the nine-byte form would travel corrupt: refused, not written.
  def test_a_varlong_that_cannot_fit_a_narrow_minimum_is_refused
    assert_raises(Error) { Wire.new(IO::Memory.new).write_varlong(-1_i64, 2) }
    assert_raises(Error) { Wire.new(IO::Memory.new).write_varlong(Int64::MIN, 1) }
  end

  def test_times_from_protocol_30_round_trip_whatever_they_hold
    [30, 31].each do |protocol|
      entries = EXTREMES.map_with_index do |value, index|
        FileEntry.new("f#{index}", size: 7_i64, mtime: value, mode: 0o100644_u32,
          mtime_nsec: protocol >= 31 ? 123_456_789_u32 : 0_u32)
      end
      list = round_trip(entries, list_options(protocol))

      assert_equal EXTREMES, list.entries.sort_by(&.name).map(&.mtime), "protocol #{protocol}"
      expected = protocol >= 31 ? 123_456_789_u32 : 0_u32
      assert list.entries.all? { |entry| entry.mtime_nsec == expected }
    end
  end

  # Below 30 four bytes cannot hold the time: stock keeps the low 32 and reads
  # them as unsigned, and so does this side, on both ends.
  def test_times_below_protocol_30_are_narrowed_the_way_stock_narrows_them
    [27, 28, 29].each do |protocol|
      entries = EXTREMES.map_with_index do |value, index|
        FileEntry.new("f#{index}", size: 7_i64, mtime: value, mode: 0o100644_u32)
      end
      list = round_trip(entries, list_options(protocol))

      expected = EXTREMES.map { |value| NARROWED[value] }
      assert_equal expected, list.entries.sort_by(&.name).map(&.mtime), "protocol #{protocol}"
    end
  end

  # An access time is the same signed count at every protocol that has one
  # (measured: stock round-trips 1965 and 2110 at 28, 29 and 31).
  def test_access_times_round_trip_at_every_protocol_that_carries_them
    [28, 29, 30, 31].each do |protocol|
      entries = EXTREMES.map_with_index do |value, index|
        FileEntry.new("f#{index}", size: 7_i64, mtime: 1_700_000_000_i64, atime: value,
          mode: 0o100644_u32)
      end
      list = round_trip(entries, list_options(protocol, atimes: true))

      assert_equal EXTREMES, list.entries.sort_by(&.name).map(&.atime), "protocol #{protocol}"
    end
  end

  # #40: a length below zero is no file. Protocol 27 refused it already.
  def test_a_negative_size_is_refused_at_every_protocol
    [27, 29, 30, 31].each do |protocol|
      [-1_i64, Int64::MIN].each do |size|
        entries = [FileEntry.new("a", size: size, mtime: 1_i64, mode: 0o100644_u32)]
        error = assert_raises(ProtocolError) do
          round_trip(entries, list_options(protocol))
        end
        assert_match(/negative/, error.message.to_s, "protocol #{protocol}, size #{size}")
      end
    end
  end

  def test_the_largest_size_is_accepted
    entries = [FileEntry.new("a", size: Int64::MAX, mtime: 1_i64, mode: 0o100644_u32)]
    [27, 31].each do |protocol|
      assert_equal Int64::MAX, round_trip(entries, list_options(protocol)).entries.first.size
    end
  end

  # A name length that is a negative varint used to reach `Bytes.new` and raise
  # `ArgumentError` out of the reader.
  def test_a_negative_name_length_is_a_protocol_error
    bytes = encode([FileEntry.new("a", size: 7_i64, mtime: 1_i64, mode: 0o100644_u32)],
      list_options(31))
    hostile = patch(bytes, Bytes[0x01, 'a'.ord.to_u8], varint(-5))

    assert_raises(ProtocolError) { decode(hostile, list_options(31)) }
  end

  def test_a_negative_link_length_is_a_protocol_error
    bytes = encode([FileEntry.new("a", mode: 0o120777_u32, mtime: 1_i64, link: "t")],
      list_options(31))
    hostile = patch(bytes, Bytes[0x01, 't'.ord.to_u8], varint(-5))

    assert_raises(ProtocolError) { decode(hostile, list_options(31)) }
  end

  # Nothing a hostile list claims about sizes may raise outside the library's
  # own errors: the totals stop at the largest count instead of overflowing.
  def test_the_totals_of_a_list_of_huge_files_do_not_overflow
    stats = TransferStats.new
    entries = Array.new(4) { |index| FileEntry.new("f#{index}", size: Int64::MAX, mode: 0o100644_u32) }
    stats.count_list(entries)
    assert_equal Int64::MAX, stats.total_size

    entries.each { |entry| stats.add_transferred(entry.size) }
    assert_equal Int64::MAX, stats.transferred_size
  end

  def test_the_modify_window_does_not_overflow_at_the_extremes
    refute Timestamps.same?(Int64::MIN, 0_u32, Int64::MAX, 0_u32, 5)
    refute Timestamps.same?(Int64::MAX, 0_u32, Int64::MIN, 0_u32, Int32::MAX)
    refute Timestamps.same?(Int64::MIN, 0_u32, Int64::MAX, 0_u32, -1)
    assert Timestamps.same?(Int64::MAX, 7_u32, Int64::MAX - 3, 9_u32, 5)
    assert Timestamps.same?(Int64::MIN, 0_u32, Int64::MIN + 5, 0_u32, 5)
  end

  def test_a_time_prints_as_the_c_library_prints_it
    assert_equal "(time out of range)", Timestamps.render(Int64::MAX)
    assert_equal "(time out of range)", Timestamps.render(Int64::MIN)
    assert_equal Time.unix(YEAR_1965).to_local.to_s("%Y/%m/%d %H:%M:%S"),
      Timestamps.render(YEAR_1965)
    assert_equal Time.unix(1_700_000_000).to_local.to_s("%Y/%m/%d %H:%M:%S"),
      Timestamps.render(1_700_000_000_i64)
    # A year past 9999 is more than `Time` holds, and the listing still has a
    # line for it, cut where stock's buffer cuts it.
    assert Timestamps.render(YEAR_2110 * 100).size <= 19
  end

  def test_a_listing_and_a_log_line_survive_any_time
    EXTREMES.each do |value|
      entry = FileEntry.new("a", size: 1_i64, mtime: value, mtime_nsec: 999_999_999_u32,
        mode: 0o100644_u32)
      assert_equal Timestamps.render(value), Listing.stamp(entry)

      line = LogFile::Line.new(name: "a", mode: 0o100644_u32, length: 1_i64, mtime: value,
        link: nil, hard: false, itemized: Itemized.new, operation: "recv")
      rendered = LogFile::Format.parse("%M", "--log-file-format").render(line)
      assert_equal Timestamps.render(value).gsub(' ', '-'), rendered
    end
  end

  def test_file_times_are_read_whole_from_the_file_system
    with_probe do |path|
      EXTREMES.each do |value|
        set_times(path, value, value)
        assert_equal value, Timestamps.atime(path)
        assert_equal value, FileStat.of(path).mtime_sec
      end
    end
  end

  # #35: an id of 2^31 or more arrives as a negative varint, the same bits stock
  # writes. Measured off stock rsync 3.5.0 with `setfacl -m u:3000000000:r,
  # g:3000000001:r`: `00 10 02 f0005ed0b2 12 f0015ed0b2 10`.
  STOCK_BIG_IDS = "001002f0005ed0b212f0015ed0b210"

  def test_an_acl_naming_an_id_past_2_pow_31_is_read
    acl = Acls.read(Wire.new(IO::Memory.new(STOCK_BIG_IDS.hexbytes)), Acls::Cache.new)

    assert_equal [{3_000_000_000_u32, true}, {3_000_000_001_u32, false}],
      acl.names.map { |named| {named.id, named.user?} }
  end

  def test_an_acl_naming_the_largest_id_that_can_exist_round_trips
    [3_000_000_000_u32, 0xFFFF_FFFE_u32, 0x8000_0000_u32].each do |id|
      acl = Acl.new(names: [Acl::Named.new(id, 4_u8, true), Acl::Named.new(id, 5_u8, false)])
      io = IO::Memory.new
      Acls.write(Wire.new(io), acl, Acls::Cache.new)
      read = Acls.read(Wire.new(IO::Memory.new(io.to_slice.dup)), Acls::Cache.new)

      assert_equal [id, id], read.names.map(&.id)
    end
  end

  # What is really malformed is still refused: a permission count below zero
  # and an entry count past the bound.
  def test_a_negative_acl_permission_is_still_refused
    # one named entry, id 1, permissions varint -1
    bytes = "00" + "10" + "01" + "01" + "f0ffffffff"
    assert_raises(ProtocolError) do
      Acls.read(Wire.new(IO::Memory.new(bytes.hexbytes)), Acls::Cache.new)
    end
  end

  # The `--fake-super` blob holds ids as plain unsigned words, so one past 2^31
  # was never in doubt; the spec pins that the whole path keeps it.
  def test_a_stored_acl_keeps_a_big_id
    acl = Acl.new(user_obj: 6_u8, group_obj: 4_u8, other_obj: 4_u8, mask_obj: 6_u8,
      names: [Acl::Named.new(3_000_000_000_u32, 4_u8, true),
              Acl::Named.new(3_000_000_001_u32, 4_u8, false)])
    stored = Acls.stored_bytes(acl, 0o100644_u32, false)

    read = Acls.parse_stored(stored)
    assert_equal [3_000_000_000_u32, 3_000_000_001_u32], read.names.map(&.id)
  end

  private def list_options(protocol : Int32, atimes : Bool = false) : FileList::Options
    FileList::Options.new(preserve_uids: false, preserve_gids: false, preserve_links: true,
      devices: false, specials: false, numeric_ids: NidsMode::Full, protocol: protocol,
      safe_flist: protocol >= 30, preserve_atimes: atimes)
  end

  private def encode(entries : Array(FileEntry), options : FileList::Options) : Bytes
    io = IO::Memory.new
    FileList.new(entries).write(Wire.new(io), options)
    io.to_slice.dup
  end

  private def decode(bytes : Bytes, options : FileList::Options) : FileList
    FileList.read(Wire.new(IO::Memory.new(bytes)), options)
  end

  private def round_trip(entries : Array(FileEntry), options : FileList::Options) : FileList
    decode(encode(entries, options), options)
  end

  private def varint(value : Int32) : Bytes
    io = IO::Memory.new
    Wire.new(io).write_varint(value)
    io.to_slice.dup
  end

  # `bytes` with the first occurrence of `needle` replaced by `replacement`.
  private def patch(bytes : Bytes, needle : Bytes, replacement : Bytes) : Bytes
    at = (0..bytes.size - needle.size).find { |index| bytes[index, needle.size] == needle }
    raise "the pattern is not in the encoded list" unless at

    out = IO::Memory.new
    out.write(bytes[0, at])
    out.write(replacement)
    out.write(bytes[at + needle.size..])
    out.to_slice.dup
  end

  # A scratch file on a file system that holds any 64-bit time. Some do not
  # (ext4 clamps), and a spec about what the file system keeps would only
  # measure the clamp there.
  private def with_probe(&)
    root = File.join(Dir.tempdir, "openrsync-ranges-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      path = File.join(root, "probe")
      File.write(path, "x")
      [Int64::MAX, Int64::MIN].each do |value|
        set_times(path, value, value)
        if FileStat.of(path).mtime_sec != value
          skip "this file system does not hold a 64-bit time"
        end
      end
      yield path
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def set_times(path : String, atime : Int64, mtime : Int64) : Nil
    times = uninitialized LibC::Timespec[2]
    times[0] = LibC::Timespec.new(tv_sec: atime, tv_nsec: 0)
    times[1] = LibC::Timespec.new(tv_sec: mtime, tv_nsec: 0)
    LibC.utimensat(LibC::AT_FDCWD, path, times, 0)
  end
end
