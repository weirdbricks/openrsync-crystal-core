require "./spec_helper"

class FileListTest < Minitest::Test
  FIXTURES = "#{__DIR__}/fixtures/flist"

  # Captured from openrsync's `flist_send()` over the entries below. The four
  # variants differ only in which fields the options keep.
  def test_wire_bytes_match_openrsync
    assert_equal golden("preserved"), encode(options_numeric)
    assert_equal golden("hardlinks-checksum"), encode(options_with_hardlinks_and_checksum)
    assert_equal golden("minimal"), encode(options_minimal)
    assert_equal golden("numeric-ids"), encode(options_numeric_ids)
  end

  def test_received_entries_decode
    list = decode(golden("preserved"), options_numeric)

    assert_equal %w[sub sub/file.txt sub/link sub/dev sub/fifo], list.entries.map(&.name)
    dir = list.entries[0]
    assert dir.directory?
    assert dir.top_level?
    assert_equal 4096_i64, dir.size
    assert_equal 1700000000_u32, dir.mtime
    assert_equal 1000_u32, dir.uid
    assert_equal 1000_u32, dir.gid

    file = list.entries[1]
    assert file.regular?
    refute file.top_level?
    assert_equal 12345_i64, file.size
    assert_equal 0o100644_u32, file.mode

    link = list.entries[2]
    assert link.symlink?
    assert_equal "file.txt", link.link

    device = list.entries[3]
    assert device.char_device?
    assert_equal 0x103, device.rdev

    assert list.entries[4].fifo?
  end

  def test_hardlinks_and_checksums_survive_a_round_trip
    bytes = golden("hardlinks-checksum")
    list = decode(bytes, options_with_hardlinks_and_checksum)

    file = list.entries[1]
    assert_equal 2049_i64, file.device
    assert_equal 123456_i64, file.inode
    assert_equal Bytes.new(16) { |i| (i + 1).to_u8 }, file.digest
    refute list.entries[0].symlink?
    assert_equal encode(options_with_hardlinks_and_checksum), bytes
  end

  def test_reencoding_every_variant_is_byte_identical
    {
      "preserved"          => options_numeric,
      "hardlinks-checksum" => options_with_hardlinks_and_checksum,
      "minimal"            => options_minimal,
      "numeric-ids"        => options_numeric_ids,
    }.each do |name, options|
      bytes = golden(name)
      assert_equal bytes, encode(options, decode(bytes, options)), name
    end
  end

  def test_minimal_list_omits_owner_and_link_fields
    list = decode(golden("minimal"), options_minimal)
    assert_equal 5, list.entries.size
    assert_nil list.entries[2].link
    assert_equal 0o120777_u32, list.entries[2].mode
  end

  def test_numeric_ids_variant_carries_empty_id_lists
    list = decode(golden("numeric-ids"), options_numeric_ids)
    assert_empty list.uids
    assert_empty list.gids
  end

  def test_identical_fields_are_inherited
    # One plain entry, then one that repeats its name prefix, time, mode and
    # ids, which is how stock rsync shrinks a list.
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_byte(0x40_u8)
    wire.write_int(5)
    wire.write_bytes("dir/f".to_slice)
    wire.write_long(7_i64)
    wire.write_uint(1700000000_u32)
    wire.write_uint(0o100644_u32)
    wire.write_uint(1234_u32)
    wire.write_uint(5678_u32)

    flag = OpenRsyncCrystalCore::FileList::NAME_LONG |
           OpenRsyncCrystalCore::FileList::NAME_SAME |
           OpenRsyncCrystalCore::FileList::TIME_SAME |
           OpenRsyncCrystalCore::FileList::MODE_SAME |
           OpenRsyncCrystalCore::FileList::UID_SAME |
           OpenRsyncCrystalCore::FileList::GID_SAME
    wire.write_byte(flag.to_u8)
    wire.write_byte(4_u8)
    wire.write_int(1)
    wire.write_bytes("g".to_slice)
    wire.write_long(9_i64)
    wire.write_byte(0_u8)
    wire.write_int(0)
    wire.write_int(0)
    io.rewind

    list = OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io), options_numeric)
    assert_equal %w[dir/f dir/g], list.entries.map(&.name)
    second = list.entries[1]
    assert_equal 1700000000_u32, second.mtime
    assert_equal 0o100644_u32, second.mode
    assert_equal 1234_u32, second.uid
    assert_equal 5678_u32, second.gid
  end

  def test_absolute_pathnames_are_rejected
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { decode(entry_stream("/etc/passwd"), options_numeric) }
  end

  def test_backtracking_pathnames_are_rejected
    ["..", "../x", "a/../b", "a/.."].each do |name|
      assert_raises(OpenRsyncCrystalCore::ProtocolError) { decode(entry_stream(name), options_numeric) }
    end
  end

  def test_empty_pathnames_are_rejected
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { decode(entry_stream(""), options_numeric) }
  end

  def test_relative_mode_strips_the_leading_slash
    options = options_numeric(relative: true)
    list = decode(entry_stream("/etc/passwd"), options)
    assert_equal "etc/passwd", list.entries[0].name
  end

  def test_empty_link_names_are_rejected
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_byte(0x40_u8)
    wire.write_int(3)
    wire.write_bytes("lnk".to_slice)
    wire.write_long(0_i64)
    wire.write_uint(0_u32)
    wire.write_uint(0o120777_u32)
    wire.write_uint(0_u32)
    wire.write_uint(0_u32)
    wire.write_int(0)
    wire.write_byte(0_u8)
    wire.write_int(0)
    wire.write_int(0)
    io.rewind

    assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io), options_numeric)
    end
  end

  def test_symlink_without_a_target_cannot_be_written
    list = OpenRsyncCrystalCore::FileList.new([
      OpenRsyncCrystalCore::FileEntry.new("lnk", mode: 0o120777_u32),
    ])
    io = IO::Memory.new
    assert_raises(OpenRsyncCrystalCore::Error) do
      list.write(OpenRsyncCrystalCore::Wire.new(io), options_numeric)
    end
  end

  private def options_numeric(relative : Bool = false) : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(relative: relative, numeric_ids: OpenRsyncCrystalCore::NidsMode::Full)
  end

  private def options_with_hardlinks_and_checksum : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(
      hard_links: true,
      checksum: true,
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Full,
    )
  end

  private def options_minimal : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(
      preserve_uids: false,
      preserve_gids: false,
      preserve_links: false,
      devices: false,
      specials: false,
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Full,
    )
  end

  private def options_numeric_ids : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(
      preserve_links: false,
      devices: false,
      specials: false,
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Stealth,
    )
  end

  private def encode(
    options : OpenRsyncCrystalCore::FileList::Options,
    list : OpenRsyncCrystalCore::FileList = entries,
  ) : Bytes
    io = IO::Memory.new
    list.write(OpenRsyncCrystalCore::Wire.new(io), options)
    io.to_slice.dup
  end

  private def decode(bytes : Bytes, options : OpenRsyncCrystalCore::FileList::Options) : OpenRsyncCrystalCore::FileList
    OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(IO::Memory.new(bytes)), options)
  end

  private def golden(name : String) : Bytes
    File.read("#{FIXTURES}/#{name}.hex").strip.hexbytes
  end

  private def entry_stream(name : String) : Bytes
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_byte(0x40_u8)
    wire.write_int(name.bytesize)
    wire.write_bytes(name.to_slice)
    wire.write_long(1_i64)
    wire.write_uint(0_u32)
    wire.write_uint(0o100644_u32)
    wire.write_uint(0_u32)
    wire.write_uint(0_u32)
    wire.write_byte(0_u8)
    wire.write_int(0)
    wire.write_int(0)
    io.to_slice.dup
  end

  private def entries : OpenRsyncCrystalCore::FileList
    OpenRsyncCrystalCore::FileList.new([
      entry("sub", 0o040755_u32, 4096_i64, 1700000000_u32, 1000_u32, 1000_u32, top_level: true),
      entry("sub/file.txt", 0o100644_u32, 12345_i64, 1700000001_u32, 1000_u32, 1001_u32),
      entry("sub/link", 0o120777_u32, 8_i64, 1700000002_u32, 1000_u32, 1001_u32, link: "file.txt"),
      entry("sub/dev", 0o020644_u32, 0_i64, 1700000003_u32, 1000_u32, 1001_u32, rdev: 0x103),
      entry("sub/fifo", 0o010644_u32, 0_i64, 1700000004_u32, 1000_u32, 1001_u32),
    ])
  end

  private def entry(
    name : String,
    mode : UInt32,
    size : Int64,
    mtime : UInt32,
    uid : UInt32,
    gid : UInt32,
    rdev : Int32 = 0,
    link : String? = nil,
    top_level : Bool = false,
  ) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(
      name,
      size: size,
      mtime: mtime,
      mode: mode,
      uid: uid,
      gid: gid,
      rdev: rdev,
      link: link,
      device: 2049_i64,
      inode: 123456_i64,
      top_level: top_level,
      digest: Bytes.new(16) { |i| (i + 1).to_u8 },
    )
  end
end
