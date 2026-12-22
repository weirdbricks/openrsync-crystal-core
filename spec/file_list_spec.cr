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
    # ids, which is how stock rsync shrinks a list. Below 30 the parent `dir`
    # is listed first (issue 209).
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    write_plain_entry(wire, "dir", 0o040755_u32)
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
    assert_equal %w[dir dir/f dir/g], list.entries.map(&.name)
    second = list.entries[2]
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

  # A trailing slash is the marker of a directory's contents, so a directory
  # may carry one, but on anything else it names a path no sink can open: the
  # failure would arrive later as a raw `File::Error` from `File.open`
  # instead of a refusal here.
  def test_a_trailing_slash_is_refused_on_a_non_directory
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      decode(entry_stream("a/"), options_numeric)
    end
    assert error.message.to_s.includes?("slash"), error.message.to_s

    list = decode(entry_stream("a/", 0o040755_u32), options_numeric)
    assert_equal "a/", list.entries[0].name
    assert list.entries[0].directory?
  end

  # A name that ends in a "." component is the directory it hangs off, and a
  # lone "." is the transfer root, so a peer that gives one to anything but a
  # directory could replace what the sink holds there. Every spelling the
  # name checks let through is refused, whatever kind of file it claims to be.
  def test_a_non_directory_that_names_a_directory_itself_is_refused
    modes = [0o100644_u32, 0o120777_u32, 0o020644_u32, 0o060644_u32,
             0o010644_u32, 0o140755_u32, 0_u32]
    [".", "./.", "././.", "a/.", "a/./.", "./a/."].each do |name|
      modes.each do |mode|
        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
          decode(entry_stream(name, mode), options_numeric)
        end
        assert error.message.to_s.includes?("not a directory"), "#{name} #{mode}: #{error.message}"
      end
    end

    # "./" is caught by the trailing slash, and with --relative the leading
    # slash is stripped before the check.
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { decode(entry_stream("./"), options_numeric) }
    ["/.", "//."].each do |name|
      assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        decode(entry_stream(name), options_numeric(relative: true))
      end
    end
  end

  def test_a_directory_may_name_a_directory_itself
    [".", "./", "./.", "a/."].each do |name|
      list = decode(listed_stream(name, 0o040755_u32), options_numeric)
      assert list.entries.last.directory?, name
    end
  end

  def test_names_that_merely_contain_a_dot_are_accepted
    [".x", "./x", "a/.x", "...", "a/...", "x.", "a/b.", ".a/b"].each do |name|
      list = decode(listed_stream(name), options_numeric)
      assert_equal name, list.entries.last.name
    end
  end

  # A doubled slash names no component a sink can create, whatever the entry's
  # type, so it is refused while the name is being read.
  def test_a_doubled_slash_is_refused
    ["a//b", "a//", "a///b"].each do |name|
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        decode(entry_stream(name), options_numeric)
      end
      assert error.message.to_s.includes?("doubled slash"), "#{name}: #{error.message}"
    end
  end

  def test_relative_mode_strips_the_leading_slash
    options = options_numeric(relative: true)
    list = decode(listed_stream("/etc/passwd"), options)
    assert_equal "etc/passwd", list.entries.last.name
  end

  # Stock rsync counts the leading slash in the shared-prefix byte: the first
  # entry `/tmp` strips to `tmp`, and the second shares all four wire bytes
  # (`/tmp`) plus its suffix. The reader has to measure the share against the
  # wire name, not the stripped one, or an absolute `-R` pull dies on the
  # second entry with "name shares more than the last one".
  def test_relative_shared_prefix_counts_the_stripped_slash
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    # Entry 1: `/tmp`, a directory — the shape `write_plain` writes.
    wire.write_byte(0x40_u8)
    wire.write_int(4)
    wire.write_bytes("/tmp".to_slice)
    wire.write_long(1_i64)
    wire.write_uint(0_u32)
    wire.write_uint(0o040755_u32)
    wire.write_uint(0_u32)
    wire.write_uint(0_u32)
    # Entry 2: shares `/tmp` (4), suffix `/oar_src` (8).
    flag = OpenRsyncCrystalCore::FileList::NAME_LONG |
           OpenRsyncCrystalCore::FileList::NAME_SAME |
           OpenRsyncCrystalCore::FileList::TIME_SAME |
           OpenRsyncCrystalCore::FileList::MODE_SAME |
           OpenRsyncCrystalCore::FileList::UID_SAME |
           OpenRsyncCrystalCore::FileList::GID_SAME
    wire.write_byte(flag.to_u8)
    wire.write_byte(4_u8)
    wire.write_int(8)
    wire.write_bytes("/oar_src".to_slice)
    wire.write_long(1_i64)
    wire.write_byte(0_u8)
    wire.write_int(0)
    wire.write_int(0)
    wire.write_int(0)
    io.rewind

    options = options_numeric(relative: true)
    list = OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io), options)
    assert_equal ["tmp", "tmp/oar_src"], list.entries.map(&.name)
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

  # A hostile peer can claim a name of up to `Int32::MAX` bytes. The suffix
  # length is bounded before the `shared + length` sum and before a `Bytes` is
  # allocated, so the refusal is a protocol error rather than an overflow or a
  # multi-gigabyte allocation. A one-byte shared prefix makes the sum itself
  # overflow a checked `Int32`, which is the shape the old code took.
  def test_an_oversized_name_length_is_refused
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    write_plain(wire, "a")

    flag = OpenRsyncCrystalCore::FileList::NAME_SAME |
           OpenRsyncCrystalCore::FileList::NAME_LONG
    wire.write_byte(flag.to_u8)
    wire.write_byte(1_u8)      # a valid one-byte shared prefix
    wire.write_int(Int32::MAX) # shared + length would overflow an Int32 sum
    io.rewind

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io), options_numeric)
    end
    assert error.message.to_s.includes?("too long"), error.message.to_s
  end

  # A shared prefix has to fit the name that went before it. This is the
  # CVE-shaped branch: the C's unchecked `memcpy` would read past the previous
  # name, so the check sits before the copy.
  def test_a_name_cannot_share_more_than_the_previous_name
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    write_plain(wire, "ab")

    flag = OpenRsyncCrystalCore::FileList::NAME_SAME |
           OpenRsyncCrystalCore::FileList::NAME_LONG
    wire.write_byte(flag.to_u8)
    wire.write_byte(3_u8) # a 3-byte prefix, longer than "ab"
    wire.write_int(1)
    wire.write_bytes("c".to_slice)
    io.rewind

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io), options_numeric)
    end
    assert error.message.to_s.includes?("shares more"), error.message.to_s
  end

  # A valid prefix and a valid suffix can still add up past the path limit.
  # The combined bound is checked without overflowing either operand.
  def test_a_shared_prefix_cannot_push_the_name_over_the_limit
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    write_plain(wire, "a" * 200)

    flag = OpenRsyncCrystalCore::FileList::NAME_SAME |
           OpenRsyncCrystalCore::FileList::NAME_LONG
    wire.write_byte(flag.to_u8)
    wire.write_byte(200_u8) # the whole previous name
    wire.write_int(OpenRsyncCrystalCore::FileList::MAX_PATH - 200)
    io.rewind

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io), options_numeric)
    end
    assert error.message.to_s.includes?("too long"), error.message.to_s
  end

  # A NUL is not a path byte. `String.new` would keep it, and the failure
  # would only appear later inside `File.open`, as a filesystem error instead
  # of a protocol refusal.
  def test_a_name_with_a_nul_byte_is_refused
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_byte(OpenRsyncCrystalCore::FileList::NAME_LONG.to_u8)
    wire.write_int(4)
    wire.write_bytes(Bytes[0x61_u8, 0x00_u8, 0x62_u8, 0x63_u8])
    io.rewind

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io), options_numeric)
    end
    assert error.message.to_s.includes?("NUL"), error.message.to_s
  end

  # The same for a link target, which is created just as readily.
  def test_a_link_target_with_a_nul_byte_is_refused
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    write_plain(wire, "lnk", mode: 0o120777_u32)
    # `write_plain` ends after the two ids; append the link length and bytes.
    wire.write_int(3)
    wire.write_bytes(Bytes[0x61_u8, 0x00_u8, 0x62_u8])
    io.rewind

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io), options_numeric)
    end
    assert error.message.to_s.includes?("NUL"), error.message.to_s
  end

  # Stealth `--numeric-ids` keeps the numbers and stays silent about the
  # names. Populating the id lists must not change a single byte, and reading
  # the result back leaves the lists empty.
  def test_stealth_mode_carries_no_identifier_names
    options = OpenRsyncCrystalCore::FileList::Options.new(
      preserve_links: false,
      devices: false,
      specials: false,
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Stealth)
    plain = encode(options, entries)

    named = entries
    named.uids << OpenRsyncCrystalCore::FileList::Ident.new(7_u32, "someone")
    named.gids << OpenRsyncCrystalCore::FileList::Ident.new(8_u32, "agroup")
    assert_equal plain, encode(options, named)

    # Reading the same stream with Stealth has to consume exactly what was
    # written: the empty-list framing is read, but no name bytes are left
    # behind (or asked for) either.
    io = IO::Memory.new(plain)
    wire = OpenRsyncCrystalCore::Wire.new(io)
    decoded = OpenRsyncCrystalCore::FileList.read(wire, options)
    assert_empty decoded.uids
    assert_empty decoded.gids
    assert_equal plain.size, wire.total_read
  end

  # The default mode still sends the names, so the stealth rule does not
  # silently disable the normal remapping path.
  def test_the_default_mode_still_carries_identifier_names
    options = OpenRsyncCrystalCore::FileList::Options.new(
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Off)
    list = entries
    list.uids << OpenRsyncCrystalCore::FileList::Ident.new(7_u32, "someone")

    decoded = decode(encode(options, list), options)
    assert_equal [OpenRsyncCrystalCore::FileList::Ident.new(7_u32, "someone")], decoded.uids
  end

  def test_a_truncated_identifier_list_is_a_protocol_error
    options = OpenRsyncCrystalCore::FileList::Options.new(
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Off)
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_byte(0_u8)  # no entries
    wire.write_uint(7_u32) # a uid with no name length behind it
    io.rewind

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io), options)
    end
    assert error.message.to_s.includes?("identifier list"), error.message.to_s
  end

  def test_an_identifier_without_a_name_is_a_protocol_error
    options = OpenRsyncCrystalCore::FileList::Options.new(
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Off)
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_byte(0_u8)  # no entries
    wire.write_uint(7_u32) # a uid...
    wire.write_byte(0_u8)  # ...whose name length is zero
    io.rewind

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io), options)
    end
    assert error.message.to_s.includes?("empty name"), error.message.to_s
  end

  # From protocol 28 a device number travels in halves: the major once for the
  # list, then a one-byte minor when it fits. The expected bytes are spelled
  # out here so the layout, not just the round trip, is pinned.
  def test_a_device_sends_its_major_once_per_list
    options = options_numeric(protocol: 28)
    list = OpenRsyncCrystalCore::FileList.new([
      char_device("c0", 0x103),
      char_device("c1", 0x104),
      char_device("c2", 0x205),
    ])

    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    # The major 1 travels with the first entry and is shared by the second; the
    # third has a new one. Every minor fits a byte.
    {0x103, 0x104, 0x205}.each_with_index do |rdev, index|
      shared = index > 0 && (rdev >> 8) == 1
      high = OpenRsyncCrystalCore::FileList::RDEV_MINOR_8
      high |= OpenRsyncCrystalCore::FileList::RDEV_MAJOR_SAME if shared
      flag = OpenRsyncCrystalCore::FileList::NAME_LONG |
             OpenRsyncCrystalCore::FileList::EXTENDED_FLAGS | high
      wire.write_short(flag.to_u16!)
      wire.write_int(2)
      wire.write_bytes("c#{index}".to_slice)
      wire.write_long(0_i64)
      wire.write_uint(0_u32)
      wire.write_uint(0o020644_u32)
      wire.write_uint(0_u32)
      wire.write_uint(0_u32)
      wire.write_int(rdev >> 8) unless shared
      wire.write_byte((rdev & 0xFF).to_u8)
    end
    wire.write_byte(0_u8)

    assert_equal io.to_slice, encode(options, list)
    assert_equal [0x103, 0x104, 0x205], decode(io.to_slice.dup, options).entries.map(&.rdev)
  end

  # A minor above 255 does not fit the one-byte form, so it travels as a full
  # int and the two halves are rebuilt with the extended encoding a Linux
  # `dev_t` uses. Keeping the low byte alone would name a different device, and
  # so would recombine the halves as `major << 8 | minor`.
  def test_a_device_minor_above_a_byte_survives_the_wire
    # Major 8, minor 300, in `makedev`'s encoding.
    rdev = 0x10082C
    list = OpenRsyncCrystalCore::FileList.new([char_device("c0", rdev)])

    from_29 = options_numeric(protocol: 29)
    assert_equal [rdev], decode(encode(from_29, list), from_29).entries.map(&.rdev)

    from_27 = options_numeric(protocol: 27)
    assert_equal [rdev], decode(encode(from_27, list), from_27).entries.map(&.rdev)
  end

  # A special file has no device number the peer can use, so the one its entry
  # carries never travels: the peer keeps the last major it saw and the minor
  # it is told is zero. Capture B is stock rsync's own fifo entry.
  def test_a_special_file_shares_the_last_major_and_a_zero_minor
    assert_equal [0], decode(capture_b, options_numeric(protocol: 29)).entries.map(&.rdev)

    list = OpenRsyncCrystalCore::FileList.new([
      char_device("dev", 0x103),
      OpenRsyncCrystalCore::FileEntry.new("pipe", mode: 0o010644_u32),
    ])
    options = options_numeric(protocol: 29)
    decoded = decode(encode(options, list), options)
    assert decoded.entries[1].fifo?
    assert_equal 0x100, decoded.entries[1].rdev
  end

  # From protocol 28 only a flagged regular file carries its identity, and the
  # device goes out 1-incremented so that a zero never travels. A second name
  # on the same device shares it.
  def test_a_hard_link_carries_the_identity_behind_its_flag
    options = options_hard_links(28)
    list = OpenRsyncCrystalCore::FileList.new([
      hard_linked_file("a.txt", 47_i64, 7_i64),
      hard_linked_file("b.txt", 47_i64, 7_i64),
    ])

    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_short(0x0244_u16) # NAME_LONG, EXTENDED_FLAGS, HARDLINKED
    wire.write_int(5)
    wire.write_bytes("a.txt".to_slice)
    wire.write_long(0_i64)
    wire.write_uint(0_u32)
    wire.write_uint(0o100644_u32)
    wire.write_uint(0_u32)
    wire.write_uint(0_u32)
    wire.write_long(48_i64) # device 47, 1-incremented
    wire.write_long(7_i64)
    wire.write_short(0x0644_u16) # NAME_LONG, EXTENDED_FLAGS, HARDLINKED, DEV_SAME
    wire.write_int(5)
    wire.write_bytes("b.txt".to_slice)
    wire.write_long(0_i64)
    wire.write_uint(0_u32)
    wire.write_uint(0o100644_u32)
    wire.write_uint(0_u32)
    wire.write_uint(0_u32)
    wire.write_long(7_i64) # the inode alone: the device is shared
    wire.write_byte(0_u8)

    assert_equal io.to_slice, encode(options, list)
    decoded = decode(io.to_slice.dup, options)
    assert decoded.entries.all?(&.hard_linked?)
    assert_equal [48_i64, 48_i64], decoded.entries.map(&.device)
    assert_equal [7_i64, 7_i64], decoded.entries.map(&.inode)
  end

  # An entry the sending walk did not call hard-linked spends nothing on an
  # identity at 28, where a peer at 27 needs one for every regular file.
  def test_an_unflagged_regular_file_carries_no_identity_at_28
    list = OpenRsyncCrystalCore::FileList.new([
      OpenRsyncCrystalCore::FileEntry.new("a.txt", mode: 0o100644_u32,
        device: 47_i64, inode: 7_i64),
    ])

    older = decode(encode(options_hard_links(27), list), options_hard_links(27))
    assert_equal 47_i64, older.entries[0].device
    assert_equal 7_i64, older.entries[0].inode

    newer = decode(encode(options_hard_links(28), list), options_hard_links(28))
    assert_equal 0_i64, newer.entries[0].device
    assert_equal 0_i64, newer.entries[0].inode
    refute newer.entries[0].hard_linked?
  end

  def test_capture_b_is_rsyncs_own_fifo_entry
    list = decode(capture_b, options_numeric(protocol: 29))
    assert_equal %w[pipe], list.entries.map(&.name)
    pipe = list.entries[0]
    assert pipe.fifo?
    assert_equal 0o010664_u32, pipe.mode
    assert_equal 0_i64, pipe.size
    assert_equal 0, pipe.rdev
  end

  # A directory, a hard-linked file, a plain file, a symlink and a fifo, each
  # through our own writer and reader at every version this port speaks.
  def test_a_mixed_list_survives_a_round_trip_at_every_protocol
    [27, 28, 29, 30].each do |protocol|
      options = options_mixed(protocol)
      decoded = decode(encode(options, mixed_entries), options)

      assert_equal %w[. hard.txt plain.txt link pipe], decoded.entries.map(&.name), "protocol #{protocol}"
      assert_equal [0o040755_u32, 0o100644_u32, 0o100640_u32, 0o120777_u32, 0o010644_u32],
        decoded.entries.map(&.mode), "protocol #{protocol}"
      assert_equal [4096_i64, 6_i64, 3_i64, 5_i64, 0_i64], decoded.entries.map(&.size), "protocol #{protocol}"
      assert_equal [1700000000_u32, 1700000001_u32, 1700000002_u32, 1700000003_u32, 1700000004_u32],
        decoded.entries.map(&.mtime), "protocol #{protocol}"
      assert_equal [1000_u32, 1000_u32, 1000_u32, 1000_u32, 1000_u32],
        decoded.entries.map(&.uid), "protocol #{protocol}"
      assert_equal [true, false, false, false, false], decoded.entries.map(&.top_level?), "protocol #{protocol}"
      assert_equal "a.txt", decoded.entries[3].link, "protocol #{protocol}"
      assert decoded.entries[4].fifo?, "protocol #{protocol}"

      # Below 28 every entry carries the field, zeros for anything but a
      # regular file, so the digest of a directory round trips too. From 28
      # only a regular file carries one at all.
      digests = protocol < 28 ? (1..5).map { |index| digest_of(index) } : [
        Bytes.new(16), digest_of(2), digest_of(3), Bytes.new(16), Bytes.new(16),
      ]
      assert_equal digests, decoded.entries.map(&.digest), "protocol #{protocol}"

      if protocol < 28
        # The identity travels for every regular file, raw and unshared.
        assert_equal [0_i64, 47_i64, 99_i64, 0_i64, 0_i64], decoded.entries.map(&.device), "protocol #{protocol}"
        assert_equal [0_i64, 7_i64, 8_i64, 0_i64, 0_i64], decoded.entries.map(&.inode), "protocol #{protocol}"
        assert_equal [false, false, false, false, false],
          decoded.entries.map(&.hard_linked?), "protocol #{protocol}"
      elsif protocol >= 30
        # From 30 a hard-link group is named by index, so no identity travels
        # at all: the flagged entry is the first of its group.
        assert_equal [0_i64, 0_i64, 0_i64, 0_i64, 0_i64], decoded.entries.map(&.device), "protocol #{protocol}"
        assert_equal [0_i64, 0_i64, 0_i64, 0_i64, 0_i64], decoded.entries.map(&.inode), "protocol #{protocol}"
        assert_equal [false, true, false, false, false],
          decoded.entries.map(&.hard_linked?), "protocol #{protocol}"
        assert_nil decoded.entries[1].hard_link_leader, "protocol #{protocol}"
      else
        # Only the flagged entry carries one, the device arrives
        # 1-incremented and is then shared, and nothing else has an identity.
        assert_equal [0_i64, 48_i64, 0_i64, 0_i64, 0_i64], decoded.entries.map(&.device), "protocol #{protocol}"
        assert_equal [0_i64, 7_i64, 0_i64, 0_i64, 0_i64], decoded.entries.map(&.inode), "protocol #{protocol}"
        assert_equal [false, true, false, false, false],
          decoded.entries.map(&.hard_linked?), "protocol #{protocol}"
      end
    end
  end

  # The protocol 27 stream of that same list, byte for byte, so the version
  # this port was written for cannot drift while the newer ones grow.
  def test_the_mixed_list_at_protocol_27_is_unchanged
    expected = <<-HEX.delete(" \n").hexbytes
      41 01 00 00 00 2e 00 10 00 00 00 f1 53 65 ed 41 00 00 e8 03 00 00
      e8 03 00 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10
      40 08 00 00 00 68 61 72 64 2e 74 78 74 06 00 00 00 01 f1 53 65
      a4 81 00 00 e8 03 00 00 e8 03 00 00 2f 00 00 00 07 00 00 00
      02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11
      40 09 00 00 00 70 6c 61 69 6e 2e 74 78 74 03 00 00 00 02 f1 53 65
      a0 81 00 00 e8 03 00 00 e8 03 00 00 63 00 00 00 08 00 00 00
      03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12
      40 04 00 00 00 6c 69 6e 6b 05 00 00 00 03 f1 53 65 ff a1 00 00
      e8 03 00 00 e8 03 00 00 05 00 00 00 61 2e 74 78 74
      04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13
      40 04 00 00 00 70 69 70 65 00 00 00 00 04 f1 53 65 a4 11 00 00
      e8 03 00 00 e8 03 00 00 00 00 00 00
      05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14
      00
      HEX

    assert_equal expected, encode(options_mixed(27), mixed_entries)
  end

  # Stock rsync 3.5's own file list, captured with the multiplex header
  # stripped, for a tree of `hard.txt` (hard-linked to `a.txt`), `link`,
  # `a.txt`, `sub` and `sub/b.txt` under `-c -g -l -o -p -r -t -H`.
  def test_capture_a_decodes_at_protocol_29
    bytes = capture_a
    wire = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(bytes))
    list = OpenRsyncCrystalCore::FileList.read(wire,
      options_mixed(29, OpenRsyncCrystalCore::NidsMode::Off))

    assert_equal %w[. hard.txt link a.txt sub sub/b.txt], list.entries.map(&.name)
    assert_equal [0o040775_u32, 0o100644_u32, 0o120777_u32, 0o100644_u32, 0o040775_u32, 0o100644_u32],
      list.entries.map(&.mode)
    assert_equal [120_i64, 6_i64, 5_i64, 6_i64, 60_i64, 2_i64], list.entries.map(&.size)
    assert list.entries[0].top_level?
    assert_equal "a.txt", list.entries[2].link

    # The two names of the hard-link group: same device (as transmitted, so
    # 1-incremented) and same inode, flagged on both.
    [1, 3].each do |index|
      entry = list.entries[index]
      assert entry.hard_linked?, entry.name
      assert_equal 48_i64, entry.device, entry.name
      assert_equal 2438215_i64, entry.inode, entry.name
    end
    [0, 2, 4, 5].each { |index| refute list.entries[index].hard_linked?, list.entries[index].name }

    # Only the regular entries carry a digest, and the two linked names share
    # one because they are one file.
    assert_equal Bytes.new(16), list.entries[0].digest
    assert_equal "63481c78ae04c201fa01ea9d2b1db56d".hexbytes, list.entries[1].digest
    assert_equal Bytes.new(16), list.entries[2].digest
    assert_equal "63481c78ae04c201fa01ea9d2b1db56d".hexbytes, list.entries[3].digest
    assert_equal Bytes.new(16), list.entries[4].digest
    assert_equal "31eb83de8c830404769b546ebe798288".hexbytes, list.entries[5].digest

    assert_equal [OpenRsyncCrystalCore::FileList::Ident.new(1000_u32, "labros")], list.uids
    assert_equal [OpenRsyncCrystalCore::FileList::Ident.new(1000_u32, "labros")], list.gids
    assert_equal bytes.size, wire.total_read
  end

  # Writes one complete, boring entry: a long name, no link, no device.
  private def write_plain(wire : OpenRsyncCrystalCore::Wire, name : String,
                          mode : UInt32 = 0o100644_u32) : Nil
    wire.write_byte(OpenRsyncCrystalCore::FileList::NAME_LONG.to_u8)
    wire.write_int(name.bytesize)
    wire.write_bytes(name.to_slice)
    wire.write_long(0_i64)
    wire.write_uint(0_u32) # mtime
    wire.write_uint(mode)
    wire.write_uint(0_u32) # uid
    wire.write_uint(0_u32) # gid
  end

  private def options_numeric(
    relative : Bool = false,
    protocol : Int32 = OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL,
  ) : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(
      relative: relative,
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Full,
      protocol: protocol,
    )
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

  # From protocol 28 the flag byte is a flag word: the low byte's extended
  # marker says a second byte belongs to it. Reading only one byte would leave
  # that byte where the name length is, so the entry that comes back says
  # which happened.
  def test_a_high_flag_bit_travels_in_a_second_byte
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    flag = OpenRsyncCrystalCore::FileList::NAME_LONG |
           OpenRsyncCrystalCore::FileList::EXTENDED_FLAGS |
           (1_u32 << 8) # a high bit this entry has nothing to read for
    wire.write_short(flag.to_u16!)
    wire.write_int(1)
    wire.write_bytes("a".to_slice)
    wire.write_long(0_i64)
    wire.write_uint(1700000000_u32)
    wire.write_uint(0o040755_u32)
    wire.write_uint(1000_u32)
    wire.write_uint(1000_u32)
    wire.write_byte(0_u8)
    io.rewind

    reader = OpenRsyncCrystalCore::Wire.new(io)
    list = OpenRsyncCrystalCore::FileList.read(reader, options_numeric(protocol: 28))
    assert_equal %w[a], list.entries.map(&.name)
    assert list.entries[0].directory?
    assert_equal 0o040755_u32, list.entries[0].mode
    assert_equal io.size, reader.total_read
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

  # Stock rsync 3.5's own fifo entry, captured with the multiplex header
  # stripped: flags 0x099c (the shared major and a one-byte minor), the name,
  # a zero size, the mode, and the single zero minor byte.
  private def capture_b : Bytes
    "9c 09 04 70 69 70 65 00 00 00 00 b4 11 00 00 00 00".delete(' ').hexbytes
  end

  private def options_hard_links(protocol : Int32) : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(
      hard_links: true,
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Full,
      protocol: protocol,
    )
  end

  private def hard_linked_file(name : String, device : Int64, inode : Int64) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(name, mode: 0o100644_u32, device: device,
      inode: inode, hard_linked: true)
  end

  private def options_mixed(
    protocol : Int32,
    numeric_ids : OpenRsyncCrystalCore::NidsMode = OpenRsyncCrystalCore::NidsMode::Full,
  ) : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(
      hard_links: true,
      checksum: true,
      numeric_ids: numeric_ids,
      protocol: protocol,
    )
  end

  private def mixed_entries : OpenRsyncCrystalCore::FileList
    OpenRsyncCrystalCore::FileList.new([
      OpenRsyncCrystalCore::FileEntry.new(".", size: 4096_i64, mtime: 1700000000_u32,
        mode: 0o040755_u32, uid: 1000_u32, gid: 1000_u32, top_level: true,
        digest: digest_of(1)),
      OpenRsyncCrystalCore::FileEntry.new("hard.txt", size: 6_i64, mtime: 1700000001_u32,
        mode: 0o100644_u32, uid: 1000_u32, gid: 1000_u32, device: 47_i64,
        inode: 7_i64, hard_linked: true, nlink: 2, digest: digest_of(2)),
      OpenRsyncCrystalCore::FileEntry.new("plain.txt", size: 3_i64, mtime: 1700000002_u32,
        mode: 0o100640_u32, uid: 1000_u32, gid: 1000_u32, device: 99_i64,
        inode: 8_i64, digest: digest_of(3)),
      OpenRsyncCrystalCore::FileEntry.new("link", size: 5_i64, mtime: 1700000003_u32,
        mode: 0o120777_u32, uid: 1000_u32, gid: 1000_u32, link: "a.txt",
        digest: digest_of(4)),
      OpenRsyncCrystalCore::FileEntry.new("pipe", size: 0_i64, mtime: 1700000004_u32,
        mode: 0o010644_u32, uid: 1000_u32, gid: 1000_u32, digest: digest_of(5)),
    ])
  end

  private def digest_of(n : Int32) : Bytes
    Bytes.new(16) { |i| (i + n).to_u8 }
  end

  # Stock rsync 3.5's own bytes for the capture in the report: entries, the
  # terminating zero byte, and the two identifier lists.
  private def capture_a : Bytes
    <<-HEX.delete(" \n").hexbytes
      01 01 2e 78 00 00 00 23 6e 17 6b fd 41 00 00 e8 03 00 00 e8 03 00 00
      1c 02 08 68 61 72 64 2e 74 78 74 06 00 00 00 03 6e 17 6b a4 81 00 00 30 00 00 00 47 34 25 00 63 48 1c 78 ae 04 c2 01 fa 01 ea 9d 2b 1d b5 6d
      98 04 6c 69 6e 6b 05 00 00 00 ff a1 00 00 05 00 00 00 61 2e 74 78 74
      9c 06 05 61 2e 74 78 74 06 00 00 00 a4 81 00 00 47 34 25 00 63 48 1c 78 ae 04 c2 01 fa 01 ea 9d 2b 1d b5 6d
      98 03 73 75 62 3c 00 00 00 fd 41 00 00
      b8 03 06 2f 62 2e 74 78 74 02 00 00 00 a4 81 00 00 31 eb 83 de 8c 83 04 04 76 9b 54 6e be 79 82 88
      00
      e8 03 00 00 06 6c 61 62 72 6f 73 00 00 00 00 e8 03 00 00 06 6c 61 62 72 6f 73 00 00 00 00
      HEX
  end

  private def char_device(name : String, rdev : Int32) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(name, mode: 0o020644_u32, rdev: rdev)
  end

  # From protocol 29 the list is sorted as paths: a file sorts before its
  # sibling directory, a directory before its own children, and the transfer
  # root first. The order is what turns a position into an index on the wire,
  # so a side that sorted plainly would ask the peer for the wrong entries.
  def test_the_protocol_29_order_puts_files_before_their_sibling_directories
    list = OpenRsyncCrystalCore::FileList.new([
      OpenRsyncCrystalCore::FileEntry.new("."),
      OpenRsyncCrystalCore::FileEntry.new("empty.txt"),
      OpenRsyncCrystalCore::FileEntry.new("hello.link"),
      OpenRsyncCrystalCore::FileEntry.new("hello.txt"),
      OpenRsyncCrystalCore::FileEntry.new("sub", mode: OpenRsyncCrystalCore::FileEntry::FORMAT_DIR),
      OpenRsyncCrystalCore::FileEntry.new("sub/deep", mode: OpenRsyncCrystalCore::FileEntry::FORMAT_DIR),
      OpenRsyncCrystalCore::FileEntry.new("sub/deep/more.txt"),
      OpenRsyncCrystalCore::FileEntry.new("sub/nested.txt"),
    ])

    list.sort_by_name!(29)

    assert_equal [".", "empty.txt", "hello.link", "hello.txt", "sub",
                  "sub/nested.txt", "sub/deep", "sub/deep/more.txt"],
      list.entries.map(&.name)
  end

  # The slash a directory carries is part of the comparison, which is why a
  # directory named "a b" sorts before one named "a": a space is below a
  # slash. A comparison of bare component names would get this backwards, and
  # every index it handed the peer would then name the wrong entry.
  def test_the_protocol_29_order_compares_the_slash_a_directory_carries
    list = OpenRsyncCrystalCore::FileList.new([
      OpenRsyncCrystalCore::FileEntry.new("."),
      OpenRsyncCrystalCore::FileEntry.new("a b", mode: OpenRsyncCrystalCore::FileEntry::FORMAT_DIR),
      OpenRsyncCrystalCore::FileEntry.new("a b/f"),
      OpenRsyncCrystalCore::FileEntry.new("a b/x y"),
      OpenRsyncCrystalCore::FileEntry.new("a", mode: OpenRsyncCrystalCore::FileEntry::FORMAT_DIR),
      OpenRsyncCrystalCore::FileEntry.new("a/g"),
    ])

    list.sort_by_name!(29)

    assert_equal [".", "a b", "a b/f", "a b/x y", "a", "a/g"], list.entries.map(&.name)
  end

  # Below 29 nothing is compared as a path, so the same list keeps plain byte
  # order and the sibling directory stays with its name.
  def test_the_protocol_27_order_is_plain_byte_order
    list = OpenRsyncCrystalCore::FileList.new([
      OpenRsyncCrystalCore::FileEntry.new("sub", mode: OpenRsyncCrystalCore::FileEntry::FORMAT_DIR),
      OpenRsyncCrystalCore::FileEntry.new("sub/deep", mode: OpenRsyncCrystalCore::FileEntry::FORMAT_DIR),
      OpenRsyncCrystalCore::FileEntry.new("sub/nested.txt"),
    ])

    list.sort_by_name!(27)

    assert_equal ["sub", "sub/deep", "sub/nested.txt"], list.entries.map(&.name)
  end

  # The shapes a comparison of bare component names would get backwards: a
  # name that is a prefix of another, a space against the slash a directory's
  # position carries, and a file's own name against its sibling directory's,
  # where the item sorts first whatever its bytes say.
  def test_the_protocol_29_order_over_prefixes_and_sibling_kinds
    dir = OpenRsyncCrystalCore::FileEntry::FORMAT_DIR
    list = OpenRsyncCrystalCore::FileList.new([
      OpenRsyncCrystalCore::FileEntry.new("sub/deep", mode: dir),
      OpenRsyncCrystalCore::FileEntry.new("ab"),
      OpenRsyncCrystalCore::FileEntry.new("a/g"),
      OpenRsyncCrystalCore::FileEntry.new("a b", mode: dir),
      OpenRsyncCrystalCore::FileEntry.new("."),
      OpenRsyncCrystalCore::FileEntry.new("sub.txt"),
      OpenRsyncCrystalCore::FileEntry.new("a", mode: dir),
      OpenRsyncCrystalCore::FileEntry.new("a.txt"),
      OpenRsyncCrystalCore::FileEntry.new("sub", mode: dir),
      OpenRsyncCrystalCore::FileEntry.new("a b/c"),
    ])

    list.sort_by_name!(29)

    assert_equal [".", "a.txt", "ab", "sub.txt", "a b", "a b/c", "a", "a/g",
                  "sub", "sub/deep"],
      list.entries.map(&.name)
  end

  # === a pathname the peer writes twice ===

  # A stock sender names one path twice when one `--relative` argument implies a
  # directory another one names (`rsync -aR dir/ dir/file`), and the receiving
  # side folds the repeat away (`flist.c`, `flist_sort_and_clean()`): the copy
  # that arrived first keeps the name and the other is emptied, so everything
  # downstream is told about one entry and not two. The emptied copy keeps its
  # own fields; nothing reads them again.
  def test_a_repeated_name_is_folded_into_the_copy_that_arrived_first
    list = repeated_name_list

    assert_equal ["a.txt", "a.txt", "b.txt"], list.entries.map(&.name)
    refute list.entries[0].folded?
    assert list.entries[1].folded?
    assert_equal 4_i64, list.entries[0].size
    assert_equal 9_i64, list.entries[1].size
  end

  # The emptied copy keeps its place in the list, because a wire index is a
  # position in the list the peer numbered and its own list keeps the slot: its
  # stats count both copies, and the first slot of the run is the one it answers
  # a request from. `FileEntry#folded?` is what the receiving side skips it by.
  def test_a_folded_copy_keeps_its_place_in_the_index_space
    list = repeated_name_list

    assert_equal 2, list.last_index
    assert_equal ["a.txt", "a.txt", "b.txt"],
      (0..2).map { |index| list.entry_at(index).try(&.name) }
    refute list.entries[0].folded?
    assert list.entries[1].folded?
  end

  # A request names a position, so the copy that kept the name has to sit in the
  # slot the peer answers from: the first one of the run the copies sort into
  # (measured: stock rsync 3.5.0's own receiving side asks for that slot, at
  # protocols 27, 30 and 31, in both argument orders). The two copies compare
  # equal, so the sort on its own may leave the emptied one there.
  def test_a_sort_puts_the_survivor_of_a_repeat_in_the_first_slot
    survivor = OpenRsyncCrystalCore::FileEntry.new("a.txt", size: 4_i64,
      mode: 0o100644_u32)
    emptied = OpenRsyncCrystalCore::FileEntry.new("a.txt", size: 9_i64,
      mode: 0o100644_u32, folded: true)
    list = OpenRsyncCrystalCore::FileList.new([emptied, survivor])

    list.sort_by_name!(27)

    assert_same survivor, list.entries[0]
    assert_same emptied, list.entries[1]
  end

  # Two copies of one directory fold with the marks of both, which is what
  # `--relative` needs: a name the command line gave is one the transfer has
  # content for, whichever order the two arguments were given in. Measured
  # against stock rsync 3.5.0, the sink's directory takes the source's own mode
  # and stamp in either order.
  def test_a_folded_directory_keeps_the_marks_of_both_copies
    named = OpenRsyncCrystalCore::FileEntry.new("sub",
      mode: OpenRsyncCrystalCore::FileEntry::FORMAT_DIR | 0o755_u32, top_level: true)
    implied = OpenRsyncCrystalCore::FileEntry.new("sub",
      mode: OpenRsyncCrystalCore::FileEntry::FORMAT_DIR | 0o755_u32,
      top_level: true, implied_dir: true)

    [[named, implied], [implied, named]].each do |copies|
      list = round_trip(OpenRsyncCrystalCore::FileList.new(copies), protocol: 30)
      survivor = list.entries.find! { |entry| !entry.folded? }

      assert_equal 1, list.entries.count(&.folded?)
      assert survivor.top_level?, copies[1].implied_dir?.to_s
      refute survivor.implied_dir?, "a name the command line gave carries content"
    end
  end

  # The implied pair `XMIT_TOP_DIR|XMIT_NO_CONTENT_DIR` is a protocol-30 form:
  # below it the reference writes no flag bit at all for a directory it has no
  # content for. Measured, stock rsync 3.5.0's `-R ./a/b/c.txt` writes the
  # implied `.` with a lone `NAME_LONG` flag byte at protocol 27 (its own
  # receiver reports flags 0) and with both bits at 30 and 31 (its receiver
  # reports `FLAG_IMPLIED_DIR`). A top dir that is not implied keeps its bit at
  # every protocol, which is what `-d src/` and `-R .` rely on.
  def test_an_implied_directory_carries_no_flag_bit_below_protocol_30
    implied = implied_root
    plain = OpenRsyncCrystalCore::FileEntry.new(".", size: 4096_i64,
      mode: OpenRsyncCrystalCore::FileEntry::FORMAT_DIR | 0o755_u32, top_level: true)

    low = encode(options_numeric(protocol: 27), OpenRsyncCrystalCore::FileList.new([implied]))
    assert_equal OpenRsyncCrystalCore::FileList::NAME_LONG, low[0].to_u32,
      "the implied pair does not exist below protocol 30"
    named = encode(options_numeric(protocol: 27), OpenRsyncCrystalCore::FileList.new([plain]))
    assert_equal OpenRsyncCrystalCore::FileList::NAME_LONG |
                 OpenRsyncCrystalCore::FileList::TOP_LEVEL, named[0].to_u32,
      "a top dir that is not implied keeps its bit"

    [30, 31].each do |protocol|
      list = round_trip(OpenRsyncCrystalCore::FileList.new([implied]), protocol: protocol)
      root = list.entries.first
      assert root.top_level?, "the pair travels from 30, at #{protocol}"
      assert root.implied_dir?, "the pair travels from 30, at #{protocol}"
    end
  end

  # The writer marks a directory it has no content for with `NO_CONTENT_DIR`,
  # and without `TOP_DIR` that is a directory the list names (`-d`, or a
  # `--files-from` name), not an implied parent: stock reads only the pair as
  # `FLAG_IMPLIED_DIR`. Under `--no-implied-dirs` only an implied parent keeps the
  # sink's attributes, so a named one must not read as implied (issue 179).
  def test_a_named_directory_without_content_is_not_implied
    named = OpenRsyncCrystalCore::FileEntry.new("p/n", size: 4096_i64,
      mode: OpenRsyncCrystalCore::FileEntry::FORMAT_DIR | 0o700_u32, implied_dir: true)

    [30, 31].each do |protocol|
      sub = round_trip(OpenRsyncCrystalCore::FileList.new([named]), protocol: protocol).entries.first
      refute sub.top_level?, "no top dir bit was written, at #{protocol}"
      refute sub.implied_dir?, "a named directory read as implied at #{protocol}"
    end
  end

  # A directory the sender lists without its content carries `NO_CONTENT_DIR`
  # alone (a mount point under `-x`). From protocol 30 it reads back with no
  # content, and it is not an implied parent; below 30 there is no mark to read.
  def test_a_directory_without_content_reads_back_without_content
    mount = OpenRsyncCrystalCore::FileEntry.new("m", size: 4096_i64,
      mode: OpenRsyncCrystalCore::FileEntry::FORMAT_DIR | 0o777_u32)
    mount.no_content = true

    [30, 31].each do |protocol|
      read = round_trip(OpenRsyncCrystalCore::FileList.new([mount]), protocol: protocol).entries.first
      assert read.no_content?, "the mark travels from 30, at #{protocol}"
      refute read.implied_dir?, "a mount point read as an implied parent at #{protocol}"
      refute read.top_level?, "no top dir bit was written, at #{protocol}"
    end

    low = round_trip(OpenRsyncCrystalCore::FileList.new([mount]), protocol: 29).entries.first
    refute low.no_content?, "there is no no-content mark below protocol 30"
  end

  # Below protocol 30 a single list must name the parent of each entry, and
  # stock's receiver refuses `a/b/c/f` alone with "invalid path from sender"
  # (`-R --no-implied-dirs` leaves the parents out, issue 209). From 30 the
  # parents travel marked, so the same list is read whole.
  def test_below_30_a_name_whose_parent_is_not_listed_is_refused
    file = entry("a/b/c/f", 0o100644_u32, 3_i64, 1700000000_u32, 1000_u32, 1000_u32)

    [27, 28, 29].each do |protocol|
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        round_trip(OpenRsyncCrystalCore::FileList.new([file]), protocol: protocol)
      end
      assert_includes error.message.to_s, "invalid path from sender: a/b/c/f",
        "at protocol #{protocol}"
    end
    [30, 31].each do |protocol|
      list = round_trip(OpenRsyncCrystalCore::FileList.new([file]), protocol: protocol)
      assert_equal "a/b/c/f", list.entries.first.name, "at protocol #{protocol}"
    end
  end

  # A typeless name (a missing argument under --delete-missing-args) is exempt:
  # stock takes one whose parent is absent, with a warning, at every protocol.
  def test_below_30_a_typeless_name_under_a_missing_parent_is_read
    ghost = entry("a/ghost", 0_u32, 0_i64, 0_u32, 0_u32, 0_u32)

    [27, 28, 29, 30].each do |protocol|
      list = round_trip(OpenRsyncCrystalCore::FileList.new([ghost]), protocol: protocol)
      assert_equal "a/ghost", list.entries.first.name, "at protocol #{protocol}"
      assert list.entries.first.mode_less?, "at protocol #{protocol}"
    end
  end

  # Every parent has to be a directory of the list. A first parent alone is not
  # enough, a file does not stand for a directory, and the root `.` and a name
  # that only the root holds need no entry of their own. Order does not matter:
  # a parent counts wherever it sits in the list.
  def test_below_30_each_parent_must_be_a_listed_directory
    dir = ->(name : String) { entry(name, 0o040755_u32, 4096_i64, 1700000000_u32, 1000_u32, 1000_u32) }
    file = ->(name : String) { entry(name, 0o100644_u32, 3_i64, 1700000000_u32, 1000_u32, 1000_u32) }
    leaf = file.call("a/b/c/f")

    [27, 29].each do |protocol|
      whole = [dir.call("a"), dir.call("a/b"), dir.call("a/b/c"), leaf]
      assert_equal 4, round_trip(OpenRsyncCrystalCore::FileList.new(whole), protocol: protocol).entries.size,
        "the whole chain of parents at #{protocol}"
      reversed = whole.reverse
      assert_equal 4, round_trip(OpenRsyncCrystalCore::FileList.new(reversed), protocol: protocol).entries.size,
        "the parents named after their child at #{protocol}"

      assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        round_trip(OpenRsyncCrystalCore::FileList.new([dir.call("a"), leaf]), protocol: protocol)
      end
      # A file named as the parent of a name is no directory to stand for it.
      assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        round_trip(OpenRsyncCrystalCore::FileList.new([file.call("a"), file.call("a/b")]), protocol: protocol)
      end
      assert_equal 2, round_trip(OpenRsyncCrystalCore::FileList.new([dir.call("."), file.call("a")]),
        protocol: protocol).entries.size, "a name under the root needs no parent at #{protocol}"
    end
  end

  private def implied_root : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(".", size: 4096_i64,
      mode: OpenRsyncCrystalCore::FileEntry::FORMAT_DIR | 0o755_u32,
      top_level: true, implied_dir: true)
  end

  # A directory and something else of one name are one name, and the directory
  # keeps it whichever copy came first: stock keeps the directory there and makes
  # it (measured: `rsync -a p q/` with a file `p` and a directory `q/p` leaves
  # the directory, in both orders, and a fifo in the file's place does the same).
  # The other copy is emptied and never created, so nothing can be written
  # through a name a peer gave as something else.
  def test_a_directory_keeps_its_name_against_a_file_of_the_same_name
    [0o100644_u32].each do |other|
      [[other, 0o040755_u32], [0o040755_u32, other]].each do |pair|
        first, second = pair
        io = IO::Memory.new
        wire = OpenRsyncCrystalCore::Wire.new(io)
        write_plain(wire, "node", first)
        write_plain(wire, "node", second)
        wire.write_byte(0_u8)
        io.rewind

        list = OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io),
          options_numeric)
        kept = list.entries.reject(&.folded?)
        assert_equal 1, kept.size, "one name is one entry, at #{first.to_s(8)} then #{second.to_s(8)}"
        assert kept.first.directory?, "the directory keeps the name, at #{first.to_s(8)} then #{second.to_s(8)}"
        assert_same kept.first, list.entries.find!(&.directory?)
        assert_equal 2, list.entries.size, "the emptied copy keeps its place in the list"
      end
    end
  end

  private def repeated_name_list : OpenRsyncCrystalCore::FileList
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    write_plain_size(wire, "a.txt", 4_i64)
    write_plain_size(wire, "a.txt", 9_i64)
    write_plain_size(wire, "b.txt", 3_i64)
    wire.write_byte(0_u8)
    io.rewind
    OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io), options_numeric)
  end

  # Every kind bit of the mode answers its own predicate, and a mode with no
  # kind bits is mode-less: that is the shape a missing argument travels in.
  def test_every_kind_answers_its_own_predicate
    kinds = {
      OpenRsyncCrystalCore::FileEntry::FORMAT_FILE   => :regular?,
      OpenRsyncCrystalCore::FileEntry::FORMAT_DIR    => :directory?,
      OpenRsyncCrystalCore::FileEntry::FORMAT_LINK   => :symlink?,
      OpenRsyncCrystalCore::FileEntry::FORMAT_BLOCK  => :block_device?,
      OpenRsyncCrystalCore::FileEntry::FORMAT_CHAR   => :char_device?,
      OpenRsyncCrystalCore::FileEntry::FORMAT_FIFO   => :fifo?,
      OpenRsyncCrystalCore::FileEntry::FORMAT_SOCKET => :socket?,
    }

    kinds.each do |bits, predicate|
      entry = OpenRsyncCrystalCore::FileEntry.new("x", mode: bits | 0o777_u32)
      assert(
        case predicate
        when :regular?      then entry.regular?
        when :directory?    then entry.directory?
        when :symlink?      then entry.symlink?
        when :block_device? then entry.block_device?
        when :char_device?  then entry.char_device?
        when :fifo?         then entry.fifo?
        else                     entry.socket?
        end,
        "#{predicate} refused #{bits.to_s(8)}")
      refute entry.mode_less?
    end

    plain = OpenRsyncCrystalCore::FileEntry.new("x", mode: 0o777_u32)
    refute plain.regular?
    assert plain.mode_less?
  end

  # A single list's index space has no gaps and starts at zero, so the entry
  # an index names is the entry at that position, and nothing past the end or
  # below zero.
  def test_a_single_list_names_its_entries_by_position
    list = OpenRsyncCrystalCore::FileList.new([
      OpenRsyncCrystalCore::FileEntry.new("a.txt"),
      OpenRsyncCrystalCore::FileEntry.new("b.txt"),
    ])

    assert_equal "a.txt", list.entry_at(0).try(&.name)
    assert_equal "b.txt", list.entry_at(1).try(&.name)
    assert_equal "b.txt", list.leader_at(1).try(&.name)
    assert_nil list.entry_at(2)
    assert_nil list.entry_at(-1)
    assert_nil list.leader_at(-1)
    assert_equal 1, list.last_index
    assert_equal 0, list.wire_base
    assert_equal(-1, OpenRsyncCrystalCore::FileList.new.last_index)
  end

  # makedev and its halves are inverses across the values the wire splits by
  # the byte and by the word, and a major past the twelve bits the layout
  # holds is masked rather than spilling into the minor.
  def test_a_device_number_round_trips_through_its_halves
    [{0, 0}, {1, 1}, {7, 255}, {7, 256}, {0xFFF, 0}, {0x123, 0x1_0000},
     {0xFFF, 0xFFFF}].each do |major, minor|
      rdev = OpenRsyncCrystalCore::FileList.makedev(major, minor)
      assert_equal({major, minor}, OpenRsyncCrystalCore::FileList.rdev_halves(rdev),
        "makedev(#{major}, #{minor})")
    end

    overflow = OpenRsyncCrystalCore::FileList.makedev(0x1_234, 5)
    assert_equal({0x234, 5}, OpenRsyncCrystalCore::FileList.rdev_halves(overflow))
  end

  # A hard-link device or inode is an identity, not a signed length: a value
  # whose high bit is set must round-trip rather than be refused as negative.
  def test_a_hard_link_identity_with_the_high_bit_set_round_trips
    [27, 28, 29].each do |protocol|
      options = options_hard_links(protocol)
      device = Int64::MIN + 5_i64
      inode = -42_i64
      list = OpenRsyncCrystalCore::FileList.new([
        hard_linked_file("a.txt", device, inode),
        hard_linked_file("b.txt", device, inode),
      ])

      decoded = decode(encode(options, list), options)
      expected = protocol < 28 ? device : device + 1
      assert_equal [expected, expected], decoded.entries.map(&.device), "protocol #{protocol}"
      assert_equal [inode, inode], decoded.entries.map(&.inode), "protocol #{protocol}"
    end
  end

  # A negative byte-reduced flag word is malformed, not an OverflowError from
  # converting it to UInt32.
  def test_a_negative_varint_file_list_flag_is_refused
    options = OpenRsyncCrystalCore::FileList::Options.new(
      protocol: 30, varint_flags: true,
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Full)
    io = IO::Memory.new
    OpenRsyncCrystalCore::Wire.new(io).write_varint(-1)
    io.rewind

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.read_flag(
        OpenRsyncCrystalCore::Wire.new(io), options)
    end
    assert_includes error.message.to_s, "negative"
  end

  # One entry whose size is the argument, so a fold can be seen to keep the copy
  # that arrived first rather than the last one read.
  private def write_plain_size(wire : OpenRsyncCrystalCore::Wire, name : String,
                               size : Int64) : Nil
    wire.write_byte(OpenRsyncCrystalCore::FileList::NAME_LONG.to_u8)
    wire.write_int(name.bytesize)
    wire.write_bytes(name.to_slice)
    wire.write_long(size)
    wire.write_uint(0_u32) # mtime
    wire.write_uint(0o100644_u32)
    wire.write_uint(0_u32) # uid
    wire.write_uint(0_u32) # gid
  end

  # A list written the way the peer writes it and read back, which is the only
  # way a protocol-30 entry carries the mark of a directory it has no content
  # for.
  private def round_trip(list : OpenRsyncCrystalCore::FileList,
                         protocol : Int32) : OpenRsyncCrystalCore::FileList
    options = options_numeric(protocol: protocol)
    io = IO::Memory.new
    list.write(OpenRsyncCrystalCore::Wire.new(io), options)
    io.rewind
    OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io), options)
  end

  # `entry_stream` for a name with a parent: below 30 the parent has to be in
  # the list, so it is written first, as a directory (issue 209).
  private def listed_stream(name : String, mode : UInt32 = 0o100644_u32) : Bytes
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    parent = name.rpartition('/')[0]
    write_plain_entry(wire, parent, 0o040755_u32) unless parent.empty?
    write_plain_entry(wire, name, mode)
    wire.write_byte(0_u8)
    wire.write_int(0)
    wire.write_int(0)
    io.to_slice.dup
  end

  # One entry with no shared prefix, as `entry_stream` writes it, without the
  # end of the list.
  private def write_plain_entry(wire : OpenRsyncCrystalCore::Wire, name : String, mode : UInt32) : Nil
    wire.write_byte(0x40_u8)
    wire.write_int(name.bytesize)
    wire.write_bytes(name.to_slice)
    wire.write_long(1_i64)
    wire.write_uint(0_u32)
    wire.write_uint(mode)
    wire.write_uint(0_u32)
    wire.write_uint(0_u32)
  end

  private def entry_stream(name : String, mode : UInt32 = 0o100644_u32) : Bytes
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_byte(0x40_u8)
    wire.write_int(name.bytesize)
    wire.write_bytes(name.to_slice)
    wire.write_long(1_i64)
    wire.write_uint(0_u32)
    wire.write_uint(mode)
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
