require "./spec_helper"
require "file_utils"

# The server role over an IO pair: what it refuses before a byte is exchanged,
# how it answers a peer outside the protocol versions this port speaks, and one
# transfer driven end to end by this shard's own client over pipes rather than
# a subprocess.
class ServerTest < Minitest::Test
  # A command line that asks for a compression method this port does not
  # write.
  REFUSED = %w[--server -r --compress-choice=brotli . dest/]

  def test_a_command_line_this_port_cannot_act_on_is_refused_before_the_handshake
    diagnostics = IO::Memory.new
    status = OpenRsyncCrystalCore::Server.run(REFUSED, IO::Memory.new,
      IO::Memory.new, diagnostics)

    assert_equal OpenRsyncCrystalCore::Server::EXIT_SYNTAX, status
    assert_includes diagnostics.to_s, "compression"
    assert_includes diagnostics.to_s, "openrsync-crystal-core:"
  end

  def test_a_command_line_without_the_server_word_is_refused
    diagnostics = IO::Memory.new
    status = OpenRsyncCrystalCore::Server.run(%w[-r . dest/], IO::Memory.new,
      IO::Memory.new, diagnostics)

    assert_equal OpenRsyncCrystalCore::Server::EXIT_SYNTAX, status
    assert_includes diagnostics.to_s, "--server"
  end

  # A peer below the oldest version this port speaks is refused the way the
  # client refuses one, and nothing is written back: the handshake cannot
  # settle on a version, so there is no transfer to frame.
  def test_a_peer_below_the_oldest_version_is_refused
    status, diagnostics = handshake_with_version(20)

    assert_equal OpenRsyncCrystalCore::Server::EXIT_PROTOCOL, status
    assert_includes diagnostics, "older than the oldest this port speaks"
  end

  # Compression only exists over the protocol-30 forms, so a peer that settled
  # below it is refused with the version it settled on rather than handed a
  # stream it never asked to read.
  def test_a_compressed_command_line_below_protocol_30_is_refused
    peer = IO::Memory.new
    peer.write_bytes(27, IO::ByteFormat::LittleEndian)
    peer.rewind
    diagnostics = IO::Memory.new

    status = OpenRsyncCrystalCore::Server.run(%w[--server -zr . dest/], peer,
      IO::Memory.new, diagnostics)

    assert_equal OpenRsyncCrystalCore::Server::EXIT_SYNTAX, status
    assert_includes diagnostics.to_s, "protocol 30"
    assert_includes diagnostics.to_s, "27"
  end

  # `-X` and `-A` are protocol-30 file-list blocks, so a peer that settles below
  # 30 is refused with the version it settled on in both server roles rather
  # than reaching a list layout this side cannot carry.
  def test_attributes_and_acls_below_protocol_30_are_refused
    ["-rX", "--xattrs", "-rA", "--acls"].each do |flag|
      [%w[--server], %w[--server --sender]].each do |prefix|
        peer = IO::Memory.new
        peer.write_bytes(27, IO::ByteFormat::LittleEndian)
        peer.rewind
        diagnostics = IO::Memory.new
        words = [*prefix, flag, "-r", ".", prefix.includes?("--sender") ? "src/" : "dest/"]

        status = OpenRsyncCrystalCore::Server.run(words, peer, IO::Memory.new, diagnostics)

        assert_equal OpenRsyncCrystalCore::Server::EXIT_SYNTAX, status, words.inspect
        assert_includes diagnostics.to_s, "protocol 30", words.inspect
        assert_includes diagnostics.to_s, "27", words.inspect
        refute_includes diagnostics.to_s, "End of file", words.inspect
      end
    end
  end

  # An unknown option name from the peer cannot put a raw control byte or a
  # newline into the server's diagnostics.
  def test_unknown_option_diagnostics_escape_control_bytes
    {"--frob\u0007nicate" => "\\#007", "--frob\nnicate" => "\\#012"}.each do |word, escaped|
      diagnostics = IO::Memory.new
      status = OpenRsyncCrystalCore::Server.run(["--server", "-r", word, ".", "dest/"],
        IO::Memory.new, IO::Memory.new, diagnostics)

      assert_equal OpenRsyncCrystalCore::Server::EXIT_SYNTAX, status, word.inspect
      assert_includes diagnostics.to_s, "unknown option", word.inspect
      assert_includes diagnostics.to_s, escaped, word.inspect
      refute_includes diagnostics.to_s, "\u0007", word.inspect
      assert_equal 1, diagnostics.to_s.count('\n'), word.inspect
    end
  end

  # The compression the command line names is the stream this side writes, with
  # nothing negotiated in between: the handshake announced no `v` capability, so
  # the method on the argv is the one the peer chose for itself. This is the
  # role pair over pipes, which is where the argv reaches the session without
  # rsync standing in the middle.
  def test_a_compressed_push_over_an_io_pair_reads_the_method_from_the_argv
    root = File.join(Dir.tempdir, "openrsync-server-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "hello.txt"), "hello\n" * 400)

      to_server_r, to_server_w = IO.pipe
      to_client_r, to_client_w = IO.pipe
      diagnostics = IO::Memory.new
      words = ["--server", "-ltr", "--old-compress", "--compress-level=9", ".", dest]
      server = Channel(Int32).new(1)
      spawn do
        server.send(OpenRsyncCrystalCore::Server.run(words, to_server_r,
          to_client_w, diagnostics))
      end
      Fiber.yield

      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(to_client_r, to_server_w)),
        local_version: 31)
      OpenRsyncCrystalCore::Handshake.client(session)
      # What a client's own negotiation settles on, stood in for here: the
      # legacy stream the server's `-z` names.
      session.settle_compression(OpenRsyncCrystalCore::Compression::Zlib, 9)
      options = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_times: true, preserve_perms: true, preserve_links: true)
      OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run

      status = receive(server)
      assert_equal OpenRsyncCrystalCore::Server::EXIT_OK, status, diagnostics.to_s
      assert_equal "", diagnostics.to_s
      assert_equal "hello\n" * 400, File.read(File.join(dest, "hello.txt"))
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A peer above the newest version rsync has is not an rsync peer at all: a
  # non-protocol banner decodes as a huge number, which has to be refused
  # rather than negotiated down.
  def test_a_peer_above_every_rsync_version_is_refused
    status, diagnostics = handshake_with_version(70)

    assert_equal OpenRsyncCrystalCore::Server::EXIT_PROTOCOL, status
    assert_includes diagnostics, "not an rsync protocol"
  end

  # A peer that vanishes mid-transfer is told so on the connection from
  # protocol 31, which is what settles the client's own exit status instead of
  # leaving it to read a truncated stream as a broken pipe.
  def test_a_failure_is_announced_to_a_protocol_31_peer
    peer = IO::Memory.new
    peer.write_bytes(31, IO::ByteFormat::LittleEndian)
    peer.rewind
    output = IO::Memory.new
    diagnostics = IO::Memory.new

    status = OpenRsyncCrystalCore::Server.run(%w[--server -r . dest/], peer,
      output, diagnostics)

    assert_equal OpenRsyncCrystalCore::Server::EXIT_STREAMIO, status
    refute_empty diagnostics.to_s

    # The last frame on the wire is the announcement, after the version, the
    # compatibility flags and the seed the handshake wrote.
    tail = output.to_slice[-8..]
    header = Bytes.new(4)
    IO::ByteFormat::LittleEndian.encode(OpenRsyncCrystalCore::Mplex.header(
      OpenRsyncCrystalCore::IOTag::ErrorExit, 4), header)
    assert_equal header.hexstring, tail[0, 4].hexstring
    assert_equal status, IO::ByteFormat::LittleEndian.decode(Int32, tail[4, 4])
  end

  # One transfer, driven by this port's own client over two pipes: the same
  # entry point a subprocess uses, with the streams handed in.
  def test_a_push_over_an_io_pair_reaches_the_sink
    root = File.join(Dir.tempdir, "openrsync-server-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "hello.txt"), "hello\n")

      to_server_r, to_server_w = IO.pipe
      to_client_r, to_client_w = IO.pipe
      diagnostics = IO::Memory.new
      words = ["--server", "-ltr", ".", dest]
      # The version this test announces, so the handshake settles on a
      # protocol whose file list and closing rounds both ends agree on.
      server = Channel(Int32).new(1)
      spawn do
        server.send(OpenRsyncCrystalCore::Server.run(words, to_server_r,
          to_client_w, diagnostics))
      end
      Fiber.yield

      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(to_client_r, to_server_w)),
        local_version: 27)
      OpenRsyncCrystalCore::Handshake.client(session)
      options = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_times: true, preserve_perms: true, preserve_links: true)
      OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run

      status = receive(server)
      assert_equal OpenRsyncCrystalCore::Server::EXIT_OK, status, diagnostics.to_s
      assert_equal "", diagnostics.to_s
      assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A seed the client did not name comes from the clock and the process, so a
  # replayed transfer's checksums do not match anything else. Two picks in one
  # process agree, since neither input moves between them.
  def test_the_seed_a_server_picks_is_the_clock_and_the_process
    assert_equal OpenRsyncCrystalCore::Server.pick_seed,
      OpenRsyncCrystalCore::Server.pick_seed
  end

  # Runs the server against a peer that says nothing but its version, which is
  # as far as the handshake gets before the version is refused.
  private def handshake_with_version(version : Int32) : {Int32, String}
    peer = IO::Memory.new
    peer.write_bytes(version, IO::ByteFormat::LittleEndian)
    peer.rewind
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    status = OpenRsyncCrystalCore::Server.run(%w[--server -r . dest/], peer,
      output, diagnostics)

    {status, diagnostics.to_s}
  end

  # Waits for the server's own fiber, with a deadline so a regression in the
  # closing rounds fails the spec instead of wedging the suite.
  private def receive(channel : Channel(Int32)) : Int32
    select
    when status = channel.receive
      status
    when timeout(30.seconds)
      raise "the server role did not finish"
    end
  end
end
