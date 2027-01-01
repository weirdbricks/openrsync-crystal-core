require "./spec_helper"

class SessionTest < Minitest::Test
  def test_client_handshake_against_stock_rsync
    process = Process.new("rsync",
      ["--server", "--sender", "-r", ".", __DIR__],
      input: Process::Redirect::Pipe,
      output: Process::Redirect::Pipe,
      error: Process::Redirect::Close)

    begin
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(process.output, process.input)))
      OpenRsyncCrystalCore::Handshake.client(session)

      assert_equal 27, session.local_version
      assert session.remote_version >= 27
      assert_equal 27, session.protocol
      assert session.wire.multiplex_reads?
      refute session.wire.multiplex_writes?
      assert_equal 4, session.wire.total_write
    ensure
      process.input.close
      process.terminate
      process.wait
    end
  end

  def test_client_after_handshake_reads_framed_messages
    peer = IO::Memory.new
    peer.write_bytes(31_i32, IO::ByteFormat::LittleEndian)
    peer.write_bytes(0x01020304_i32, IO::ByteFormat::LittleEndian)
    OpenRsyncCrystalCore::Mplex.write(peer, OpenRsyncCrystalCore::IOTag::Info, "hello peer".to_slice)
    OpenRsyncCrystalCore::Mplex.write(peer, OpenRsyncCrystalCore::IOTag::Data, "x".to_slice)
    peer.rewind

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, IO::Memory.new)))
    OpenRsyncCrystalCore::Handshake.client(session)

    assert_equal 31, session.remote_version
    assert_equal 0x01020304, session.seed
    assert_equal 0x78_u8, session.wire.read_byte
    assert_equal "hello peer", String.new(session.wire.peer_messages[0].payload)
  end

  def test_client_rejects_an_older_peer
    peer = IO::Memory.new
    peer.write_bytes(26_i32, IO::ByteFormat::LittleEndian)
    peer.write_bytes(0_i32, IO::ByteFormat::LittleEndian)
    peer.rewind

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, IO::Memory.new)))
    assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Handshake.client(session)
    end
    refute session.wire.multiplex_reads?
  end

  def test_server_handshake_answers_with_version_and_seed
    peer = IO::Memory.new
    peer.write_bytes(29_i32, IO::ByteFormat::LittleEndian)
    peer.rewind
    output = IO::Memory.new

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)))
    OpenRsyncCrystalCore::Handshake.server(session, 0x1234)

    assert_equal 29, session.remote_version
    assert_equal 0x1234, session.seed
    assert_equal 27, session.protocol
    assert_equal "1b000000" + "34120000", output.to_slice.hexstring
    assert session.wire.multiplex_writes?
    refute session.wire.multiplex_reads?
  end

  def test_server_rejects_an_older_client
    peer = IO::Memory.new
    peer.write_bytes(20_i32, IO::ByteFormat::LittleEndian)
    peer.rewind

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, IO::Memory.new)))
    assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Handshake.server(session, 1)
    end
  end

  def test_client_rejects_a_version_below_the_rsync_floor
    peer = IO::Memory.new
    peer.write_bytes(19_i32, IO::ByteFormat::LittleEndian)
    peer.write_bytes(0_i32, IO::ByteFormat::LittleEndian)
    peer.rewind

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, IO::Memory.new)))
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Handshake.client(session)
    end
    refute session.wire.multiplex_reads?
    assert_includes error.message.to_s, "not an rsync protocol"
  end

  def test_a_newer_peer_loses_nothing_above_our_own_version
    peer = IO::Memory.new
    peer.write_bytes(32_i32, IO::ByteFormat::LittleEndian)
    peer.write_bytes(0_i32, IO::ByteFormat::LittleEndian)
    peer.rewind

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, IO::Memory.new)),
      local_version: 29)
    OpenRsyncCrystalCore::Handshake.client(session)

    assert_equal 32, session.remote_version
    assert_equal 29, session.protocol
    assert_equal 29, session.local_version
  end

  def test_a_peer_below_our_own_version_is_met_where_it_speaks
    peer = IO::Memory.new
    peer.write_bytes(27_i32, IO::ByteFormat::LittleEndian)
    peer.write_bytes(0_i32, IO::ByteFormat::LittleEndian)
    peer.rewind

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, IO::Memory.new)),
      local_version: 29)
    OpenRsyncCrystalCore::Handshake.client(session)

    assert_equal 27, session.remote_version
    assert_equal 27, session.protocol
  end

  def test_a_peer_below_the_oldest_protocol_we_speak_is_refused
    peer = IO::Memory.new
    peer.write_bytes(26_i32, IO::ByteFormat::LittleEndian)
    peer.write_bytes(0_i32, IO::ByteFormat::LittleEndian)
    peer.rewind

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, IO::Memory.new)),
      local_version: 29)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Handshake.client(session)
    end
    refute session.wire.multiplex_reads?
    assert_includes error.message.to_s, "older than the oldest"
  end

  def test_a_local_version_outside_the_supported_range_is_refused
    # Asking for a protocol the encoder does not implement would put a layout
    # on the wire that nothing here can produce, so it fails at construction.
    assert_raises(ArgumentError) do
      OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(IO::Memory.new, IO::Memory.new)),
        local_version: 34)
    end
    assert_raises(ArgumentError) do
      OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(IO::Memory.new, IO::Memory.new)),
        local_version: 26)
    end
  end

  # The exchange belongs to the flag word, not to compression: a peer that
  # announced it gets the checksum list and nothing else when this side did not
  # ask to compress, which is what rsync does for a plain `v` client.
  def test_a_peer_that_announced_the_flag_word_without_compression_gets_one_list
    peer = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(peer)
    wire.write_int(31)
    wire.write_varint((OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST |
                       OpenRsyncCrystalCore::CompatFlags::VARINT_FLIST_FLAGS).to_i32)
    wire.write_vstring("md5 md4")
    wire.write_int(7)
    peer.rewind

    output = IO::Memory.new
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)), local_version: 31)
    OpenRsyncCrystalCore::Handshake.client(session)

    refute session.wants_compression?
    assert_equal OpenRsyncCrystalCore::Compression::None, session.compression
    assert session.varint_flist_flags?
    # The version, then the checksum list alone: every name this port has a
    # digest for, strongest first, so the two ends converge on the best mutual
    # one.
    menu = "xxh128 xxh3 xxh64 md5 md4"
    assert_equal 4 + 1 + menu.bytesize, output.to_slice.size
    assert_equal menu, String.new(output.to_slice[5, menu.bytesize])
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::MD5, session.checksum_algorithm
    peer.close
  end

  # A peer that announced the varint flag word expects the name lists, and a
  # client that asked for compression sends its own before reading the peer's.
  # What travels is a short string per list, most preferred name first.
  def test_a_compressing_client_negotiates_the_name_lists
    peer, session, output = compression_handshake("xxh128 md5 md4", "zstd lz4 zlibx zlib")
    OpenRsyncCrystalCore::Handshake.client(session)

    assert_equal expected_compression("zstd lz4 zlibx zlib"), session.compression
    assert session.wants_compression?
    assert session.varint_flist_flags?
    assert_equal 0x1234, session.seed

    # The client announced its version and then both lists, and nothing else
    # has been written yet.
    bytes = output.to_slice
    assert_equal 31, IO::ByteFormat::LittleEndian.decode(Int32, bytes[0, 4])
    menu = available_compression_menu
    checksums = "xxh128 xxh3 xxh64 md5 md4"
    assert_equal checksums.bytesize, bytes[4]
    assert_equal checksums, String.new(bytes[5, checksums.bytesize])
    assert_equal menu.bytesize, bytes[5 + checksums.bytesize]
    assert_equal menu, String.new(bytes[6 + checksums.bytesize, menu.bytesize])
    assert_equal 6 + checksums.bytesize + menu.bytesize, bytes.size
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::XXH128, session.checksum_algorithm
    assert session.wire.peer_messages.empty?
    peer.close
  end

  # The pick is the first name in this port's list that the peer also offered,
  # so a peer without zstd or lz4 gets zlibx.
  def test_a_peer_without_zstd_negotiates_zlibx
    peer, session, _output = compression_handshake("md5 md4", "zlibx zlib")
    OpenRsyncCrystalCore::Handshake.client(session)

    assert_equal OpenRsyncCrystalCore::Compression::Zlibx, session.compression
    peer.close
  end

  # The legacy deflate stream is one this port now writes, so a peer that only
  # has it is served rather than refused.
  def test_a_peer_with_only_the_legacy_zlib_negotiates_it
    peer, session, _output = compression_handshake("md5 md4", "zlib")
    OpenRsyncCrystalCore::Handshake.client(session)

    assert_equal OpenRsyncCrystalCore::Compression::Zlib, session.compression
    peer.close
  end

  # A peer that shares none of the names this port writes is a transfer that
  # cannot be compressed, and the refusal has to name what it offered.
  def test_a_peer_without_a_method_this_port_writes_is_refused
    _peer, session, _output = compression_handshake("md5 md4", "none")
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Handshake.client(session)
    end

    assert_includes error.message.to_s, "none"
  end

  # An explicit `--compress-choice` travels to the peer on its command line, so
  # both sides use it without exchanging a compression list.
  def test_an_explicit_compression_choice_skips_the_compression_list
    peer = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(peer)
    wire.write_int(31)
    wire.write_varint((OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST |
                       OpenRsyncCrystalCore::CompatFlags::VARINT_FLIST_FLAGS).to_i32)
    wire.write_vstring("md5 md4")
    wire.write_int(0x1234)
    peer.rewind

    output = IO::Memory.new
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)),
      local_version: 31, compression_choice: OpenRsyncCrystalCore::Compression::Zstd)
    OpenRsyncCrystalCore::Handshake.client(session)

    assert_equal OpenRsyncCrystalCore::Compression::Zstd, session.compression
    assert session.wants_compression?
    # The version and the checksum list alone: no compression list was sent.
    menu = "xxh128 xxh3 xxh64 md5 md4"
    assert_equal menu, String.new(output.to_slice[5, menu.bytesize])
    assert_equal 5 + menu.bytesize, output.to_slice.size
    peer.close
  end

  # An explicit compression choice travels on the peer's command line and needs
  # no name list, so it settles even when the peer announces no varint flag
  # word: this port's server never does.
  def test_an_explicit_compression_choice_applies_without_the_varint_flag
    peer = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(peer)
    wire.write_int(31)
    wire.write_varint(OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST.to_i32)
    wire.write_int(0x1234)
    peer.rewind

    output = IO::Memory.new
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)),
      local_version: 31, compression_choice: OpenRsyncCrystalCore::Compression::Zlib)
    OpenRsyncCrystalCore::Handshake.client(session)

    assert_equal OpenRsyncCrystalCore::Compression::Zlib, session.compression
    assert session.compress?
    # The version alone: the peer announced no flag word, so no name list was
    # written or read.
    assert_equal 4, output.to_slice.size
    peer.close
  end

  # Below protocol 30 nothing is negotiated: no flag word and no name list. A
  # bare `-z` settles on the legacy `zlib` stream, and a named method is the
  # one the command line gave, which is what a stock peer at 27, 28 and 29
  # reads too (measured: `--compress-choice=zstd` at 27 is zstd on the wire).
  def test_a_compression_request_below_protocol_30_settles_without_a_list
    [{27, nil}, {28, nil}, {29, nil}, {27, OpenRsyncCrystalCore::Compression::Zlibx}].each do |version, choice|
      peer = IO::Memory.new
      peer.write_bytes(version, IO::ByteFormat::LittleEndian)
      peer.write_bytes(0x1234_i32, IO::ByteFormat::LittleEndian)
      peer.rewind

      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, IO::Memory.new)),
        local_version: 31, wants_compression: choice.nil?,
        compression_choice: choice)
      OpenRsyncCrystalCore::Handshake.client(session)

      assert_equal version, session.protocol
      assert session.compress?
      assert_equal choice || OpenRsyncCrystalCore::Compression::Zlib, session.compression
      assert_equal 0x1234, session.seed
    end
  end

  # An explicit `--compress-choice=none` turns compression off even beside a
  # `-z` request or a level, and is not refused as compression below protocol
  # 30 because it asks for a plain stream.
  def test_an_explicit_no_compression_choice_overrides_a_compression_request
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 31,
      wants_compression: true,
      compression_choice: OpenRsyncCrystalCore::Compression::None,
      compression_level_request: 5)
    refute session.wants_compression?
    assert_equal OpenRsyncCrystalCore::Compression::None, session.compression

    older = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 29,
      wants_compression: true,
      compression_choice: OpenRsyncCrystalCore::Compression::None)
    refute older.wants_compression?
    assert_equal OpenRsyncCrystalCore::Compression::None, older.compression

    settled = settled_session(OpenRsyncCrystalCore::Compression::Zlib, 9)
    settled.settle_compression(OpenRsyncCrystalCore::Compression::None, 5)
    refute settled.wants_compression?
    assert_equal OpenRsyncCrystalCore::Compression::None, settled.compression
  end

  # A peer that does not announce `v` (this port's own server, or an older
  # rsync) exchanges no name lists, so an unnamed compression settles on the
  # legacy `zlib` stream the way a stock client's `-z` does, and only the
  # version is written before the transfer.
  def test_a_peer_that_announces_no_v_settles_on_legacy_zlib
    _peer, session, output = compression_handshake(nil, nil)
    OpenRsyncCrystalCore::Handshake.client(session)

    assert_equal OpenRsyncCrystalCore::Compression::Zlib, session.compression
    assert session.compress?
    assert_equal 4, output.to_slice.size
  end

  # The server role settles its compression off its own command line, with no
  # name list anywhere: the method is the one the peer named, and the level the
  # one it asked for.
  def test_a_command_line_settles_the_method_and_the_level
    session = settled_session(OpenRsyncCrystalCore::Compression::Zlib, 9)

    assert_equal OpenRsyncCrystalCore::Compression::Zlib, session.compression
    assert session.compress?
    assert_equal 9, session.compression_level
    assert_equal 9, session.compression_level_request
  end

  # A zlib level of zero is rsync's way of asking for no compression at all, so
  # the method survives the level only when the level leaves something to
  # write. Both ends read the same number, which is why this is settled on the
  # method rather than at the option.
  def test_a_zlib_level_of_zero_leaves_a_plain_session
    session = settled_session(OpenRsyncCrystalCore::Compression::Zlib, 0)

    assert_equal OpenRsyncCrystalCore::Compression::None, session.compression
    refute session.compress?
  end

  # The other methods count zero differently: zstd's zero is its "unspecified"
  # and becomes its default, and lz4 has a single level no number can turn off.
  def test_a_level_of_zero_means_what_the_method_says_it_means
    assert_equal OpenRsyncCrystalCore::Compressed::ZSTD_DEFAULT_LEVEL,
      settled_session(OpenRsyncCrystalCore::Compression::Zstd, 0).compression_level
    assert_equal OpenRsyncCrystalCore::Compression::Lz4,
      settled_session(OpenRsyncCrystalCore::Compression::Lz4, 0).compression
    assert_equal OpenRsyncCrystalCore::Compressed::DEFAULT_LEVEL,
      settled_session(OpenRsyncCrystalCore::Compression::Zlibx, nil).compression_level
  end

  # A session where nothing was asked for stays plain, level and all.
  def test_a_session_with_no_method_stays_plain
    session = settled_session(OpenRsyncCrystalCore::Compression::None, 9)

    assert_equal OpenRsyncCrystalCore::Compression::None, session.compression
    refute session.compress?
  end

  # A session over a pipe that is going nowhere, settled the way the server
  # role settles one from its argv.
  def test_compression_workers_default_to_one_and_can_be_set
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 31)
    assert_equal 1, session.compression_workers

    session.settle_compression(OpenRsyncCrystalCore::Compression::Zstd, nil, 3)
    assert_equal 3, session.compression_workers

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 31,
      compression_workers: 2)
    assert_equal 2, session.compression_workers
  end

  def test_invalid_compression_workers_are_rejected
    assert_raises(ArgumentError) do
      OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 31,
        compression_workers: 0)
    end

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 31)
    assert_raises(ArgumentError) do
      session.settle_compression(OpenRsyncCrystalCore::Compression::Zstd, nil, 0)
    end
  end

  private def available_compression_names : Array(String)
    ["zstd", "lz4", "zlibx", "zlib"].reject do |name|
      name == "lz4" && !OpenRsyncCrystalCore::Lz4.available?
    end
  end

  private def available_compression_menu : String
    available_compression_names.join(' ')
  end

  private def expected_compression(peer_menu : String) : OpenRsyncCrystalCore::Compression
    name = available_compression_names.find { |candidate| peer_menu.split.includes?(candidate) }
    case name
    when "zstd"  then OpenRsyncCrystalCore::Compression::Zstd
    when "lz4"   then OpenRsyncCrystalCore::Compression::Lz4
    when "zlibx" then OpenRsyncCrystalCore::Compression::Zlibx
    when "zlib"  then OpenRsyncCrystalCore::Compression::Zlib
    else              raise "no shared compression method"
    end
  end

  private def settled_session(method : OpenRsyncCrystalCore::Compression,
                              level : Int32?) : OpenRsyncCrystalCore::Session
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 31)
    session.settle_compression(method, level)
    session
  end

  # A handshake where the peer is a scripted protocol-30 server. Passing nil
  # name lists writes none, which is what a server without `v` does.
  private def compression_handshake(checksums : String?, compressions : String?)
    peer = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(peer)
    wire.write_int(31)
    flags = OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST
    flags |= OpenRsyncCrystalCore::CompatFlags::VARINT_FLIST_FLAGS unless checksums.nil?
    wire.write_varint(flags.to_i32)
    if checksums && compressions
      wire.write_vstring(checksums)
      wire.write_vstring(compressions)
    end
    wire.write_int(0x1234)
    peer.rewind

    output = IO::Memory.new
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)),
      local_version: 31, wants_compression: true)
    {peer, session, output}
  end

  # Below protocol 30 a compression request is built like any other: the method
  # is settled after the version is known, from the command line.
  def test_compression_below_protocol_30_is_built_and_settled_later
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new),
      local_version: 27, wants_compression: true)
    assert session.wants_compression?
    refute session.compress?

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new),
      local_version: 29, compression_level_request: 5)
    assert session.wants_compression?
  end

  def test_compatibility_flags_below_protocol_30_are_refused
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 27)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      session.negotiate_flags(0_u32)
    end
    assert_includes error.message.to_s, "announced compatibility flags"
  end

  def test_unlisted_compatibility_bits_are_refused_at_protocol_30
    [1_u32 << 9, 1_u32 << 31].each do |flags|
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 30)
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        session.negotiate_flags(flags)
      end
      assert_includes error.message.to_s, "cannot honour"
      assert_equal 0_u32, session.compat_flags
    end
  end

  def test_the_id0_flag_is_honoured_only_for_a_batch_session
    plain = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 30)
    assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      plain.negotiate_flags(OpenRsyncCrystalCore::CompatFlags::ID0_NAMES)
    end

    batch = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new),
      local_version: 30, batch: true)
    batch.negotiate_flags(OpenRsyncCrystalCore::CompatFlags::ID0_NAMES)
    assert batch.id0_names?
    assert batch.batch?
  end

  def test_negotiation_bounds_the_remote_version
    [19, 0, -1, 65].each do |version|
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 30)
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        session.negotiate(version)
      end
      assert_includes error.message.to_s, "not an rsync protocol"
    end
    [20, 26].each do |version|
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 30)
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        session.negotiate(version)
      end
      assert_includes error.message.to_s, "older than the oldest"
    end

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 30)
    session.negotiate(64)
    assert_equal 64, session.remote_version
    assert_equal 30, session.protocol
  end

  # Below protocol 30 a session that has to report per-file success frames
  # both ways, which is the one exception to the raw write side.
  def test_generator_messages_frame_both_ways_below_protocol_30
    peer = IO::Memory.new
    peer.write_bytes(27_i32, IO::ByteFormat::LittleEndian)
    peer.write_bytes(9_i32, IO::ByteFormat::LittleEndian)
    peer.rewind
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, IO::Memory.new)),
      local_version: 27, generator_messages: true)
    OpenRsyncCrystalCore::Handshake.client(session)

    assert session.wire.multiplex_reads?
    assert session.wire.multiplex_writes?
    assert_equal 9, session.seed
  end

  def test_a_server_with_generator_messages_reads_frames_below_protocol_30
    peer = IO::Memory.new
    peer.write_bytes(27_i32, IO::ByteFormat::LittleEndian)
    peer.rewind
    output = IO::Memory.new
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)),
      local_version: 27, generator_messages: true)
    OpenRsyncCrystalCore::Handshake.server(session, 5)

    assert session.wire.multiplex_reads?
    assert session.wire.multiplex_writes?
    assert_equal "1b00000005000000", output.to_slice.hexstring
  end

  def test_a_secluded_argument_with_a_control_byte_is_refused
    ["", "a\x01b", "a\x7fb", "a\tb"].each do |word|
      peer = IO::Memory.new
      peer.write_bytes(27_i32, IO::ByteFormat::LittleEndian)
      peer.write_bytes(0_i32, IO::ByteFormat::LittleEndian)
      peer.rewind
      output = IO::Memory.new
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)))
      assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::Handshake.client(session, arguments: [word])
      end
      assert_equal 0, output.size, "#{word.inspect} wrote bytes before it was refused"
    end
  end

  def test_an_empty_name_list_from_the_peer_is_refused
    peer = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(peer)
    wire.write_int(31)
    wire.write_varint(OpenRsyncCrystalCore::CompatFlags::VARINT_FLIST_FLAGS.to_i32)
    wire.write_vstring("")
    wire.write_int(1)
    peer.rewind

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, IO::Memory.new)),
      local_version: 31)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Handshake.client(session)
    end
    assert_includes error.message.to_s, "empty checksum list"
  end

  def test_a_recording_settles_on_the_pinned_methods
    peer = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(peer)
    wire.write_int(31)
    wire.write_varint((OpenRsyncCrystalCore::CompatFlags::VARINT_FLIST_FLAGS |
                       OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST).to_i32)
    wire.write_vstring("xxh128 md5")
    wire.write_vstring("zstd zlib")
    wire.write_int(77)
    peer.rewind

    output = IO::Memory.new
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)),
      local_version: 31, wants_compression: true, recording: true)
    OpenRsyncCrystalCore::Handshake.client(session)

    assert session.recording?
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::MD5, session.checksum_algorithm
    assert_equal OpenRsyncCrystalCore::Compression::Zlib, session.compression
    assert_equal 77, session.seed
    assert_equal "md5", session.recorded_checksum_menu
    assert_equal "zlib", OpenRsyncCrystalCore::Session::RECORDED_COMPRESSION_MENU
    # The version, then the one-name lists a recording offers.
    assert_equal "1f000000036d6435047a6c6962", output.to_slice.hexstring
  end

  def test_the_checksum_seed_matrix
    implied = seeded_session(27)
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::MD4, implied.checksum_algorithm
    assert_equal 4242, implied.checksum_seed
    assert_equal 4242, implied.block_seed
    refute implied.block_seed_first?

    named = seeded_session(27, OpenRsyncCrystalCore::Checksum::Algorithm::MD4)
    assert_nil named.checksum_seed

    settled = seeded_session(27)
    settled.settle_checksum(OpenRsyncCrystalCore::Checksum::Algorithm::MD4)
    assert_nil settled.checksum_seed

    fix = OpenRsyncCrystalCore::CompatFlags::CHKSUM_SEED_FIX
    md5 = seeded_session(30, nil, fix)
    assert md5.proper_seed_order?
    assert_nil md5.checksum_seed
    assert md5.block_seed_first?
    refute seeded_session(30).block_seed_first?

    md4 = seeded_session(30, nil, fix)
    md4.settle_checksum(OpenRsyncCrystalCore::Checksum::Algorithm::MD4)
    assert_nil md4.checksum_seed
    refute md4.block_seed_first?

    xxh = seeded_session(30, nil, fix)
    xxh.settle_checksum(OpenRsyncCrystalCore::Checksum::Algorithm::XXH64)
    assert_nil xxh.checksum_seed
    refute xxh.block_seed_first?
    assert_equal 4242, xxh.block_seed
  end

  def test_the_incremental_letter_is_read_off_the_capability_string
    assert OpenRsyncCrystalCore::CompatFlags.asks_inc_recurse?("e.ifxC")
    assert OpenRsyncCrystalCore::CompatFlags.asks_inc_recurse?(".iLsfxCIvu")
    refute OpenRsyncCrystalCore::CompatFlags.asks_inc_recurse?("e.fxC")
    refute OpenRsyncCrystalCore::CompatFlags.asks_inc_recurse?("")
  end

  private def seeded_session(protocol : Int32,
                             choice : OpenRsyncCrystalCore::Checksum::Algorithm? = nil,
                             flags : UInt32 = 0_u32) : OpenRsyncCrystalCore::Session
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new),
      local_version: protocol, checksum_choice: choice)
    session.seed = 4242
    session.negotiate_flags(flags) if protocol >= 30 && !flags.zero?
    session
  end

  def test_a_non_rsync_banner_is_refused_at_negotiation
    # An ASCII banner decodes as a huge little-endian int; a negotiation that
    # only checked the floor would let it through and fail later in framing.
    peer = IO::Memory.new
    peer.write("HTTP/1.1 500".to_slice)
    peer.rewind

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, IO::Memory.new)))
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Handshake.client(session)
    end
    refute session.wire.multiplex_reads?
    assert_includes error.message.to_s, "not an rsync protocol"
  end
end
