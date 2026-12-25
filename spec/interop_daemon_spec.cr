require "./spec_helper"
require "socket"
require "file_utils"

# Push and pull against a real stock rsync 3.5.0 daemon, plain and `-z`, at
# protocols 31 and 27. The daemon is started on an ephemeral port with a
# one-module config in a temp dir and killed when the spec ends; when no
# stock `rsync` is on PATH the specs skip themselves.
class InteropDaemonTest < Minitest::Test
  MODULE_NAME = "testmod"

  def test_pull_from_a_stock_daemon_at_protocol_31
    with_daemon do |port, mod_root, _|
      dest = File.join(mod_root, "dest-pull31")
      Dir.mkdir_p(dest)
      pull(port, dest, protocol: 31, compress: false)
      assert_daemon_file(File.join(dest, "file.txt"))
    end
  end

  def test_pull_from_a_stock_daemon_at_protocol_27
    with_daemon do |port, mod_root, _|
      dest = File.join(mod_root, "dest-pull27")
      Dir.mkdir_p(dest)
      pull(port, dest, protocol: 27, compress: false)
      assert_daemon_file(File.join(dest, "file.txt"))
    end
  end

  def test_pull_from_a_stock_daemon_with_compression_at_protocol_31
    with_daemon do |port, mod_root, _|
      dest = File.join(mod_root, "dest-pull31z")
      Dir.mkdir_p(dest)
      pull(port, dest, protocol: 31, compress: true)
      assert_daemon_file(File.join(dest, "file.txt"))
    end
  end

  def test_pull_from_a_stock_daemon_with_compression_at_protocol_27
    with_daemon do |port, mod_root, _|
      dest = File.join(mod_root, "dest-pull27z")
      Dir.mkdir_p(dest)
      pull(port, dest, protocol: 27, compress: true)
      assert_daemon_file(File.join(dest, "file.txt"))
    end
  end

  def test_push_to_a_stock_daemon_at_protocol_31
    with_daemon do |port, mod_root, src|
      push(port, src, protocol: 31, compress: false)
      assert_equal "pushed by port\n", File.read(File.join(mod_root, "src", "up.txt"))
    end
  end

  def test_push_to_a_stock_daemon_at_protocol_27
    with_daemon do |port, mod_root, src|
      push(port, src, protocol: 27, compress: false)
      assert_equal "pushed by port\n", File.read(File.join(mod_root, "src", "up.txt"))
    end
  end

  def test_push_to_a_stock_daemon_with_compression_at_protocol_31
    with_daemon do |port, mod_root, src|
      push(port, src, protocol: 31, compress: true)
      assert_equal "pushed by port\n", File.read(File.join(mod_root, "src", "up.txt"))
    end
  end

  def test_an_unknown_module_is_a_protocol_error_naming_the_daemons_text
    with_daemon do |port, _, _|
      io = TCPSocket.new("127.0.0.1", port)
      io.read_timeout = 5.seconds
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(io), local_version: 31)
      options = OpenRsyncCrystalCore::Options.new(recursive: true)
      words = OpenRsyncCrystalCore::ServerArgs.daemon_words(options, :receiver,
        module_name: "nope", sources: ["file.txt"], protocol: 31)
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        OpenRsyncCrystalCore::Handshake.daemon_client(session, module: "nope", words: words)
      end
      assert_includes error.message.to_s, "Unknown module 'nope'"
      io.close
    end
  end

  private def options(compress : Bool) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, preserve_links: true, compress: compress)
  end

  private def assert_daemon_file(path : String) : Nil
    assert File.file?(path), "expected #{path} to have landed"
    assert_equal "hello daemon\n", File.read(path)
  end

  private def pull(port : Int32, dest : String, *, protocol : Int32, compress : Bool) : Nil
    opts = options(compress)
    io = TCPSocket.new("127.0.0.1", port)
    io.read_timeout = 30.seconds
    inc = OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(opts, protocol,
      OpenRsyncCrystalCore::TransferRole::Receiver)
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(io), local_version: protocol,
      wants_compression: compress, inc_recurse_requested: inc)
    words = OpenRsyncCrystalCore::ServerArgs.daemon_words(opts, :receiver,
      module_name: MODULE_NAME, sources: ["file.txt"], protocol: protocol,
      inc_recurse: inc)
    OpenRsyncCrystalCore::Handshake.daemon_client(session, module: MODULE_NAME, words: words)
    OpenRsyncCrystalCore::Receiver.new(session, opts, dest,
      sources: ["file.txt"]).run
    io.close
  end

  private def push(port : Int32, src : String, *, protocol : Int32, compress : Bool) : Nil
    opts = options(compress)
    io = TCPSocket.new("127.0.0.1", port)
    io.read_timeout = 30.seconds
    inc = OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(opts, protocol,
      OpenRsyncCrystalCore::TransferRole::Sender)
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(io), local_version: protocol,
      wants_compression: compress, inc_recurse_requested: inc)
    words = OpenRsyncCrystalCore::ServerArgs.daemon_words(opts, :sender,
      module_name: MODULE_NAME, sink: "up.txt", protocol: protocol,
      inc_recurse: inc)
    OpenRsyncCrystalCore::Handshake.daemon_client(session, module: MODULE_NAME, words: words)
    OpenRsyncCrystalCore::Sender.new(session, opts, ["#{src}/up.txt"]).run
    io.close
  end

  private def with_daemon(&)
    skip "stock rsync is not on PATH" unless system("which rsync >/dev/null 2>&1")
    root = File.join(Dir.tempdir, "openrsync-daemon-#{Random::Secure.hex(6)}")
    mod_root = File.join(root, "mod")
    src_dir = File.join(mod_root, "src")
    Dir.mkdir_p(src_dir)
    File.write(File.join(src_dir, "file.txt"), "hello daemon\n")
    File.write(File.join(src_dir, "up.txt"), "placeholder\n")
    local_src = File.join(root, "localsrc")
    Dir.mkdir_p(local_src)
    File.write(File.join(local_src, "up.txt"), "pushed by port\n")
    config = File.join(root, "rsyncd.conf")
    File.write(config, "[#{MODULE_NAME}]\n path = #{src_dir}\n read only = no\n")
    port = free_port
    daemon = Process.new("rsync", ["--daemon", "--config=#{config}", "--port=#{port}"],
      input: Process::Redirect::Close, output: Process::Redirect::Close,
      error: Process::Redirect::Pipe)
    begin
      wait_for_port(port)
      yield port, mod_root, local_src
    ensure
      daemon.terminate rescue nil
      daemon.wait rescue nil
      FileUtils.rm_rf(root)
    end
  end

  private def free_port : Int32
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.port
    server.close
    port
  end

  private def wait_for_port(port : Int32) : Nil
    deadline = Time.utc + 10.seconds
    loop do
      begin
        probe = TCPSocket.new("127.0.0.1", port)
        probe.read_timeout = 2.seconds
        probe.gets
        probe.close
        return
      rescue IO::Error
        raise "stock daemon never listened on #{port}" if Time.utc > deadline
        sleep 100.milliseconds
      end
    end
  end
end
