require "./spec_helper"

# The wire forms protocol 30 adds, one per test: the byte-reduced integer, its
# 64-bit minimum-width sibling, and the byte-reduced file-list index. The
# goldens were read off rsync's own encoders, which is why they are checked as
# bytes rather than only round-tripped.
class Protocol30WireTest < Minitest::Test
  private def encoded(& : OpenRsyncCrystalCore::Wire -> Nil) : String
    io = IO::Memory.new
    yield OpenRsyncCrystalCore::Wire.new(io)
    io.to_slice.hexstring
  end

  private def wire_for(hex : String) : OpenRsyncCrystalCore::Wire
    bytes = Bytes.new(hex.size // 2) { |index| hex[index * 2, 2].to_u8(16) }
    OpenRsyncCrystalCore::Wire.new(IO::Memory.new(bytes))
  end

  def test_varint_matches_the_reference_encoding
    {
                  0 => "00",
                  1 => "01",
                127 => "7f",
                128 => "8080",
              16384 => "c00040",
              65535 => "c0ffff",
         16_777_215 => "e0ffffff",
         16_777_216 => "e1000000",
      2_147_483_647 => "f0ffffff7f",
                 -1 => "f0ffffffff",
    }.each do |value, expected|
      actual = encoded(&.write_varint(value))
      assert_equal expected, actual, "varint #{value}"
    end
  end

  def test_varint_round_trips_its_own_encoding
    values = [0, 1, 127, 128, 129, 255, 256, 16383, 16384, 65_535, 16_777_215,
              16_777_216, 1_000_000_000, Int32::MAX, -1, -128, -129, Int32::MIN]
    values.each do |value|
      hex = encoded(&.write_varint(value))
      assert_equal value, wire_for(hex).read_varint, "varint #{value}"
    end
  end

  def test_varlong_matches_the_reference_encoding
    {
                  0_i64 => "000000",
                  5_i64 => "000500",
                255_i64 => "00ff00",
      1_700_000_000_i64 => "c000f15365",
    }.each do |value, expected|
      actual = encoded(&.write_varlong(value, 3))
      assert_equal expected, actual, "varlong #{value}"
    end
  end

  def test_varlong_round_trips_its_own_encoding
    values = [0_i64, 1_i64, 255_i64, 256_i64, 65_535_i64, 16_777_215_i64,
              16_777_216_i64, 1_700_000_000_i64, 8_589_934_592_i64,
              1_099_511_627_776_i64, (1_i64 << 57) - 1]
    values.each do |value|
      hex = encoded(&.write_varlong(value, 3))
      assert_equal value, wire_for(hex).read_varlong(3), "varlong #{value}"
    end
  end

  # A value with all eight bytes in use takes the nine-byte form, which a lead
  # byte names from a minimum of three bytes; a narrower minimum could not read
  # it back, so it is refused rather than written corrupt.
  def test_varlong_carries_the_widest_form_only_where_its_lead_byte_can_name_it
    value = 1_i64 << 62
    assert_equal value, wire_for(encoded(&.write_varlong(value, 3))).read_varlong(3)
    assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new).write_varlong(value, 2)
    end
  end

  def test_a_varlong_longer_than_the_form_is_a_protocol_error
    # First byte 0xf0 opens a form four bytes wider than its lead, which an
    # eight-byte minimum pushes past the nine bytes the reference assembles.
    bytes = Bytes.new(8) { |index| index.zero? ? 0xf0_u8 : 0_u8 }
    wire = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(bytes))
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { wire.read_varlong(8) }
  end

  def test_the_twenty_six_thirty_split_keeps_a_plain_integer
    assert_equal "05000000", encoded(&.write_varint30(5, 29))
    assert_equal "05000000", encoded(&.write_varlong30(5_i64, 3, 29))
    assert_equal "05000000", encoded(&.write_ndx(5, 29))

    assert_equal 5, wire_for("05000000").read_varint30(29)
    assert_equal 5_i64, wire_for("05000000").read_varlong30(3, 29)
    assert_equal 5, wire_for("05000000").read_ndx(29)
  end

  def test_indexes_are_written_as_distances_and_read_back
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    [0, 1, 5, OpenRsyncCrystalCore::Wire::NDX_DONE, -2, -2, 3].each do |index|
      wire.write_ndx(index, 30)
    end

    assert_equal "01010400ff01fffe0000fe80030000", io.to_slice.hexstring

    io.rewind
    reader = OpenRsyncCrystalCore::Wire.new(io)
    [0, 1, 5, OpenRsyncCrystalCore::Wire::NDX_DONE, -2, -2, 3].each do |index|
      assert_equal index, reader.read_ndx(30), "index #{index}"
    end
  end

  def test_the_end_of_phase_marker_does_not_move_the_index_base
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_ndx(7, 30)
    wire.write_ndx(OpenRsyncCrystalCore::Wire::NDX_DONE, 30)
    wire.write_ndx(8, 30)
    # One byte for the index, the lone zero for NDX_DONE, and one more for the
    # distance from 7 to 8.
    assert_equal "080001", io.to_slice.hexstring
  end

  def test_an_index_too_large_for_a_signed_int_is_a_protocol_error
    # The largest index a peer may name, then a distance past it: the sum is
    # one past a signed 32-bit int, and an index that does not fit would be
    # read as an array position.
    wire = wire_for("fefffffffffe7fff")
    assert_equal Int32::MAX, wire.read_ndx(30)
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { wire.read_ndx(30) }
  end
end

# The protocol-30 preamble: the version, then the server's compatibility flags
# as a byte-reduced integer, then the seed, and framing in both directions.
class Protocol30SessionTest < Minitest::Test
  # What a protocol-30 server sends before framing starts.
  private def banner(version : Int32, flags : UInt32, seed : Int32) : IO::Memory
    io = IO::Memory.new
    io.write_bytes(version, IO::ByteFormat::LittleEndian)
    OpenRsyncCrystalCore::Wire.new(io).write_varint(flags.to_i32)
    io.write_bytes(seed, IO::ByteFormat::LittleEndian)
    io.rewind
    io
  end

  private def expected_compression(peer_menu : String) : OpenRsyncCrystalCore::Compression
    names = ["zstd", "lz4", "zlibx", "zlib"].reject do |name|
      (name == "zstd" && !OpenRsyncCrystalCore::Zstd.available?) ||
        (name == "lz4" && !OpenRsyncCrystalCore::Lz4.available?)
    end
    name = names.find { |candidate| peer_menu.split.includes?(candidate) }
    case name
    when "zstd"  then OpenRsyncCrystalCore::Compression::Zstd
    when "lz4"   then OpenRsyncCrystalCore::Compression::Lz4
    when "zlibx" then OpenRsyncCrystalCore::Compression::Zlibx
    when "zlib"  then OpenRsyncCrystalCore::Compression::Zlib
    else              raise "no shared compression method"
    end
  end

  private def session_for(peer : IO::Memory, output : IO::Memory,
                          local_version : Int32 = 30,
                          wants_compression : Bool = false,
                          checksum_choice : OpenRsyncCrystalCore::Checksum::Algorithm? = nil,
                          compression_choice : OpenRsyncCrystalCore::Compression? = nil) : OpenRsyncCrystalCore::Session
    OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)),
      local_version: local_version, wants_compression: wants_compression,
      checksum_choice: checksum_choice, compression_choice: compression_choice)
  end

  def test_a_protocol_30_client_handshake_learns_the_flags_and_the_seed
    flags = OpenRsyncCrystalCore::CompatFlags::SYMLINK_TIMES |
            OpenRsyncCrystalCore::CompatFlags::SYMLINK_ICONV |
            OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST |
            OpenRsyncCrystalCore::CompatFlags::AVOID_XATTR_OPTIM |
            OpenRsyncCrystalCore::CompatFlags::CHKSUM_SEED_FIX
    output = IO::Memory.new
    session = session_for(banner(32, flags, 0x01020304), output)
    OpenRsyncCrystalCore::Handshake.client(session)

    assert_equal 30, session.protocol
    assert_equal flags, session.compat_flags
    assert session.proper_seed_order?
    assert session.safe_flist?
    refute session.varint_flist_flags?
    assert_equal 0x01020304, session.seed
    # Both directions frame from 30 on, and the client said only its version
    # before the flags arrived.
    assert session.wire.multiplex_reads?
    assert session.wire.multiplex_writes?
    assert_equal "1e000000", output.to_slice.hexstring
  end

  def test_a_protocol_30_server_answers_with_its_flags_before_the_seed
    output = IO::Memory.new
    peer = IO::Memory.new
    peer.write_bytes(32, IO::ByteFormat::LittleEndian)
    peer.rewind

    session = session_for(peer, output)
    OpenRsyncCrystalCore::Handshake.server(session, 0x0a0b0c0d)

    assert_equal 30, session.protocol
    assert session.proper_seed_order?
    assert session.safe_flist?
    # The two symlink flags are announced whether or not the client asked, as
    # rsync's own server does; the seed order and the safe end-of-list marker
    # follow the `f` and `C` letters of the capability string this port sends.
    assert_equal "1e000000" + "3e" + "0d0c0b0a", output.to_slice.hexstring
    assert session.wire.multiplex_reads?
    assert session.wire.multiplex_writes?
  end

  # What the client's letters ask for is what the server announces, and no
  # more: the flags this port cannot honour stay off even when the peer named
  # them, which is how a stock client is told to leave those formats out. The
  # `v` letter is honoured (issue 296), so the name lists follow the flags
  # word and the peer's own lists are read before the seed.
  def test_a_protocol_30_server_announces_only_the_flags_the_client_asked_for
    output = IO::Memory.new
    peer = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(peer)
    wire.write_int(32)
    wire.write_vstring("xxh128 md5")
    wire.write_vstring("zstd lz4 zlibx zlib")
    peer.rewind

    session = session_for(peer, output, wants_compression: true)
    OpenRsyncCrystalCore::Handshake.server(session, 1, ".ifxLCvIu")

    assert_equal 0xbe_u32, session.compat_flags
    assert session.safe_flist?
    assert session.proper_seed_order?
    assert session.varint_flist_flags?
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::XXH128,
      session.checksum_algorithm
    assert_equal expected_compression("zstd lz4 zlibx zlib"), session.compression
  end

  # Without `v` no list crosses in either direction: the seed follows the
  # flags word at once, which is what a stock server does.
  def test_a_protocol_30_server_without_v_exchanges_no_name_lists
    output = IO::Memory.new
    peer = IO::Memory.new
    peer.write_bytes(32, IO::ByteFormat::LittleEndian)
    peer.rewind

    session = session_for(peer, output)
    OpenRsyncCrystalCore::Handshake.server(session, 1, ".ifxLC")

    assert_equal 0x3e_u32, session.compat_flags
    refute session.varint_flist_flags?
    assert_equal "1e000000" + "3e" + "01000000", output.to_slice.hexstring
  end

  # A named checksum choice skips its list on both ends, so the client's
  # compression list is the first string read (and the first written).
  def test_a_protocol_30_server_with_a_named_checksum_writes_no_checksum_list
    output = IO::Memory.new
    peer = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(peer)
    wire.write_int(32)
    wire.write_vstring("zstd lz4 zlibx zlib")
    peer.rewind

    session = session_for(peer, output, wants_compression: true,
      checksum_choice: OpenRsyncCrystalCore::Checksum::Algorithm::MD5)
    OpenRsyncCrystalCore::Handshake.server(session, 1, ".ifxCv")

    assert session.varint_flist_flags?
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::MD5,
      session.checksum_algorithm
    assert_equal expected_compression("zstd lz4 zlibx zlib"), session.compression
  end

  # Neither the safe marker nor the seed order was asked for, so neither is
  # announced; the two symlink flags are the ones rsync's server sets whatever
  # the client said.
  def test_a_protocol_30_server_announces_no_flags_a_client_did_not_ask_for
    output = IO::Memory.new
    peer = IO::Memory.new
    peer.write_bytes(32, IO::ByteFormat::LittleEndian)
    peer.rewind

    session = session_for(peer, output)
    OpenRsyncCrystalCore::Handshake.server(session, 1, ".")

    assert_equal OpenRsyncCrystalCore::CompatFlags::SYMLINK_TIMES |
                 OpenRsyncCrystalCore::CompatFlags::SYMLINK_ICONV,
      session.compat_flags
    refute session.proper_seed_order?
    refute session.safe_flist?
  end

  # Below protocol 30 there is no flag word and no name list, but a
  # method the command line named outright is still the stream both
  # ends write: the server handshake applies it there too, or a stock
  # client's named choice would be read as plain tokens (issue 296).
  def test_a_below_30_server_applies_a_named_compression_choice
    [27, 29].each do |version|
      output = IO::Memory.new
      peer = IO::Memory.new
      peer.write_bytes(version, IO::ByteFormat::LittleEndian)
      peer.rewind

      session = session_for(peer, output, local_version: version,
        compression_choice: OpenRsyncCrystalCore::Compression::Zstd)
      OpenRsyncCrystalCore::Handshake.server(session, 1, ".")

      assert_equal version, session.protocol
      assert_equal OpenRsyncCrystalCore::Compression::Zstd, session.compression,
        "at #{version}: the named choice was not applied"
      assert session.compress?
    end
  end

  # Without a named choice the below-30 server settles nothing in the
  # handshake; `Server#apply_compression` then reads the bare `-z` off
  # the command line as the legacy stream.
  def test_a_below_30_server_without_a_choice_settles_nothing
    output = IO::Memory.new
    peer = IO::Memory.new
    peer.write_bytes(29, IO::ByteFormat::LittleEndian)
    peer.rewind

    session = session_for(peer, output, local_version: 29)
    OpenRsyncCrystalCore::Handshake.server(session, 1, ".")

    refute session.compress?
    assert_equal OpenRsyncCrystalCore::Compression::None, session.compression
  end

  def test_a_30_client_meets_a_29_peer_without_flags
    output = IO::Memory.new
    peer = IO::Memory.new
    peer.write_bytes(29, IO::ByteFormat::LittleEndian)
    peer.write_bytes(77, IO::ByteFormat::LittleEndian)
    peer.rewind

    session = session_for(peer, output)
    OpenRsyncCrystalCore::Handshake.client(session)

    assert_equal 29, session.protocol
    assert_equal 0_u32, session.compat_flags
    assert_equal 77, session.seed
    refute session.wire.multiplex_writes?
  end

  def test_flags_this_port_cannot_honour_are_refused
    [
      OpenRsyncCrystalCore::CompatFlags::INC_RECURSE,
      OpenRsyncCrystalCore::CompatFlags::ID0_NAMES,
      OpenRsyncCrystalCore::CompatFlags::INPLACE_PARTIAL_DIR,
    ].each do |flag|
      session = session_for(banner(32, flag, 1), IO::Memory.new)
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        OpenRsyncCrystalCore::Handshake.client(session)
      end
      assert_includes error.message.to_s, "cannot honour"
      refute session.wire.multiplex_reads?
    end
  end

  # A compatibility-flags word with the high bit set is malformed rather than a
  # conversion overflow.
  def test_a_negative_compatibility_flags_word_is_refused
    peer = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(peer)
    wire.write_int(30)
    wire.write_bytes(Bytes[0xf0_u8, 0xff, 0xff, 0xff, 0xff])
    wire.write_int(0)
    peer.rewind

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, IO::Memory.new)),
      local_version: 30)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Handshake.client(session)
    end
    assert_includes error.message.to_s, "negative compatibility"
    refute session.wire.multiplex_reads?
  end

  def test_the_capability_string_appears_only_from_protocol_30
    assert_equal "e.fxC", OpenRsyncCrystalCore::Session.capability_string(30)
    assert_nil OpenRsyncCrystalCore::Session.capability_string(29)
  end

  # `v` is what opens the checksum and compression name lists, so it only
  # travels when this side has a method to negotiate.
  def test_the_capability_string_asks_for_the_name_lists_when_compressing
    assert_equal "e.fxCv", OpenRsyncCrystalCore::Session.capability_string(30, negotiate: true)
    assert_nil OpenRsyncCrystalCore::Session.capability_string(29, negotiate: true)
  end
end

# The lists stock rsync 3.5 sends at protocol 30, captured from its own
# `send_file_list()` with rsync 3.5 over a three-entry tree: the byte-reduced
# numbers and the id lists that arrived are this file's goldens.
class Protocol30ListTest < Minitest::Test
  # ".", a symlink, a file, a directory and a child: `-r -o -g -l`.
  PLAIN = "01012e0064006bad7f17fd41000083e883e898046c696e6b000500ffa10000" \
          "05612e7478749805612e747874000600a48100009803737562003c00fd4100" \
          "00b803062f622e747874000500a48100000083e8066c6162726f730083e806" \
          "6c6162726f7300"

  # The same tree with `-H -c`: the leader of a hard-link pair carries the first
  # bit, its follower only the index, and every regular file carries an MD5.
  HARD_LINKS = "01012e008c006bc57f17fd41000083e883e89c120663322e747874000600a4" \
               "810000303febb9068384eca46b5b6516843b35be0201042e7478740118046c" \
               "696e6b0005006bad7f17ffa1000005612e7478749805612e747874000600a481" \
               "00009f9f90dbe3e5ee1218c86b8839db19959803737562003c00fd410000b803" \
               "062f622e747874000500a4810000f0cf2a92516045024a0c99147b28f05b0083" \
               "e8066c6162726f730083e8066c6162726f7300"

  # A directory the walk could not read: the closing word is the end-of-list
  # marker carrying `IOERR_GENERAL`.
  IO_ERROR = "19012e003c006b5c8117fd41000098066c6f636b6564003c0000400000041001"

  private def read(hex : String, hard_links : Bool = false, checksum : Bool = false,
                   preserve_ids : Bool = true, safe_flist : Bool = true) : OpenRsyncCrystalCore::FileList
    options = OpenRsyncCrystalCore::FileList::Options.new(protocol: 30,
      hard_links: hard_links, checksum: checksum,
      preserve_uids: preserve_ids, preserve_gids: preserve_ids,
      safe_flist: safe_flist)
    bytes = Bytes.new(hex.size // 2) { |index| hex[index * 2, 2].to_u8(16) }
    OpenRsyncCrystalCore::FileList.read(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(bytes)), options)
  end

  def test_a_stock_rsync_30_list_decodes
    list = read(PLAIN)

    assert_equal %w[. link a.txt sub sub/b.txt], list.entries.map(&.name)
    assert_equal [100_i64, 5_i64, 6_i64, 60_i64, 5_i64], list.entries.map(&.size)
    assert_equal [0o040775_u32, 0o120777_u32, 0o100644_u32, 0o040775_u32, 0o100644_u32],
      list.entries.map(&.mode)
    assert_equal [1000_u32, 1000_u32, 1000_u32, 1000_u32, 1000_u32],
      list.entries.map(&.uid)
    assert list.entries[0].top_level?
    assert_equal "a.txt", list.entries[1].link
    assert_equal 0_i64, list.io_error
    # The names ride in the id lists, in the byte-reduced form.
    assert_equal [{1000_u32, "labros"}], list.uids.map { |ident| {ident.id, ident.name} }
    assert_equal [{1000_u32, "labros"}], list.gids.map { |ident| {ident.id, ident.name} }
  end

  def test_a_stock_rsync_30_list_names_hard_links_by_index
    list = read(HARD_LINKS, hard_links: true, checksum: true)

    leader = list.entries[1]
    assert_equal "c2.txt", leader.name
    assert leader.hard_linked?
    assert_nil leader.hard_link_leader

    follower = list.entries[2]
    assert_equal "c.txt", follower.name
    assert follower.hard_linked?
    assert_equal "c2.txt", follower.hard_link_leader
    # A follower carries no fields of its own, so everything is the leader's.
    assert_equal leader.size, follower.size
    assert_equal leader.mtime, follower.mtime
    assert_equal leader.mode, follower.mode

    # The digest rsync puts in the list at 30 is the seedless MD5.
    assert_equal "303febb9068384eca46b5b6516843b35", leader.digest.hexstring
    assert_equal follower.digest, Bytes.new(16)
  end

  def test_a_stock_rsync_30_list_reports_an_io_error
    # Captured without -o/-g, so the stream ends at the marker: no id lists.
    list = read(IO_ERROR, preserve_ids: false)

    assert_equal %w[. locked], list.entries.map(&.name)
    assert list.entries[1].directory?
    assert_equal 1, list.io_error
  end

  # The safe end-of-list marker is a negotiated capability below protocol 31.
  # Without it, those two bytes are an entry flag word, not the end of the
  # list: the next byte is read as a one-byte name length and the entry that
  # follows is decoded instead of the list closing with an error count.
  def test_a_safe_end_of_list_marker_is_not_accepted_without_the_capability
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_short((OpenRsyncCrystalCore::FileList::EXTENDED_FLAGS |
                      OpenRsyncCrystalCore::FileList::IO_ERROR_ENDLIST).to_u16!)
    wire.write_varint(1)
    wire.write_byte('x'.ord.to_u8)
    wire.write_varlong(0_i64, 3)
    wire.write_varlong(0_i64, 4)
    wire.write_uint(0o100644_u32)
    wire.write_byte(0_u8)

    options = OpenRsyncCrystalCore::FileList::Options.new(protocol: 30,
      preserve_uids: false, preserve_gids: false,
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Full)
    list = OpenRsyncCrystalCore::FileList.read(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice)), options)
    assert_equal %w[x], list.entries.map(&.name)
    assert_equal 0, list.io_error
  end
end

# Our own writer's protocol-30 hard-link encoding, which the captures above
# only cover from the reading side: the first entry of a group names itself,
# and the next name stops at the reference.
class Protocol30HardLinkTest < Minitest::Test
  private def options : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(protocol: 30, hard_links: true,
      checksum: false)
  end

  private def group : OpenRsyncCrystalCore::FileList
    OpenRsyncCrystalCore::FileList.new([
      OpenRsyncCrystalCore::FileEntry.new("a.txt", size: 6_i64, mtime: 1_700_000_000_u32,
        mode: 0o100644_u32, uid: 1000_u32, gid: 1000_u32, device: 5_i64,
        inode: 9_i64, hard_linked: true, nlink: 2),
      OpenRsyncCrystalCore::FileEntry.new("b.txt", size: 6_i64, mtime: 1_700_000_000_u32,
        mode: 0o100644_u32, uid: 1000_u32, gid: 1000_u32, device: 5_i64,
        inode: 9_i64, hard_linked: true, nlink: 2),
    ])
  end

  def test_a_follower_is_a_name_and_an_index
    io = IO::Memory.new
    group.write(OpenRsyncCrystalCore::Wire.new(io), options)

    decoded = OpenRsyncCrystalCore::FileList.read(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice)), options)

    assert_equal %w[a.txt b.txt], decoded.entries.map(&.name)
    leader = decoded.entries[0]
    follower = decoded.entries[1]
    assert_nil leader.hard_link_leader
    assert leader.hard_linked?
    assert_equal "a.txt", follower.hard_link_leader
    assert follower.hard_linked?
    # Nothing but the name and the reference crossed for the follower, so
    # everything else is the leader's.
    assert_equal leader.size, follower.size
    assert_equal leader.mtime, follower.mtime
    assert_equal leader.mode, follower.mode
    # No device or inode travels at 30, so the two sides of a group are told
    # apart by the reference alone.
    assert_equal 0_i64, leader.device
    assert_equal 0_i64, follower.inode

    links = OpenRsyncCrystalCore::HardLinks.build(decoded)
    assert links.follows?("b.txt")
    refute links.follows?("a.txt")
  end
end
