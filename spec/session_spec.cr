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
