require "./spec_helper"
require "file_utils"

# `-X` over a chunked file list, against stock rsync 3.5.0 in both roles.
#
# A value longer than 32 bytes does not travel in the list: the list carries its
# digest and the receiver asks for the value. When only the attributes changed,
# the file's data is not sent, so the value comes back in a report-only answer
# and is applied once the round is over. That bookkeeping is keyed by the file's
# wire index. A chunked list numbers its entries from 1 and leaves a gap
# between chunks, so an index and a position in the list are different numbers
# once the list has more than one chunk; the receiver used to compare them and
# applied the values to the wrong files (or none).
#
# The tree has three directories of two files each, so the list is three chunks
# at protocol 30 and 31.
class InteropXattrChunkedTest < Minitest::Test
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # Past the 32 bytes a list carries inline.
  OLD = "O" * 40
  NEW = "N" * 41

  STAMP = 1_500_000_000_i64

  FILES = %w[a/one a/two b/one b/two c/one c/two]

  def test_a_chunked_pull_applies_changed_values_over_32_bytes
    [30, 31].each do |protocol|
      with_trees do |source, dest, _|
        attach(source, OLD)
        pull(source, dest, protocol)
        assert_values dest, OLD, protocol

        attach(source, NEW)
        receiver = pull(source, dest, protocol)

        assert receiver.chunks_received > 1, "the list was not chunked at protocol #{protocol}"
        assert_values dest, NEW, protocol
        assert_equal 0, receiver.errors
      end
    end
  end

  def test_a_chunked_push_to_our_server_applies_changed_values_over_32_bytes
    [30, 31].each do |protocol|
      with_trees do |source, dest, program|
        attach(source, OLD)
        push(source, dest, program, protocol)
        assert_values dest, OLD, protocol

        attach(source, NEW)
        push(source, dest, program, protocol)

        assert_values dest, NEW, protocol
      end
    end
  end

  # One file's data changes in the same run: its value arrives with the data,
  # and the others' arrive in report-only answers.
  def test_a_chunked_pull_with_changed_data_and_values_still_lands
    with_trees do |source, dest, _|
      attach(source, OLD)
      pull(source, dest, 31)
      File.write(File.join(source, "b/two"), "changed data\n")
      attach(source, NEW)

      pull(source, dest, 31)

      assert_values dest, NEW, 31
      assert_equal "changed data\n", File.read(File.join(dest, "b/two"))
    end
  end

  private def attach(source : String, value : String) : Nil
    FILES.each do |name|
      spec_set_xattr(File.join(source, name), "user.long", "#{value}#{name}")
      spec_set_xattr(File.join(source, name), "user.short", "s")
    end
  end

  private def assert_values(dest : String, value : String, protocol : Int32) : Nil
    FILES.each do |name|
      assert_equal "#{value}#{name}", spec_xattr_text(File.join(dest, name), "user.long"),
        "#{name} kept the wrong value at protocol #{protocol}"
    end
  end

  private def options : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, xattrs: true)
  end

  # Our client pulling from stock rsync with the chunked list asked for.
  private def pull(source : String, dest : String, protocol : Int32) : OpenRsyncCrystalCore::Receiver
    transfer = options
    asks = OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(transfer, protocol,
      OpenRsyncCrystalCore::TransferRole::Receiver)
    sources = ["#{source}/"]
    argv = OpenRsyncCrystalCore::ServerArgs.build(transfer, :receiver,
      sources: sources, protocol: protocol, inc_recurse: asks)
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol, inc_recurse_requested: asks)
    OpenRsyncCrystalCore::Handshake.client(session)
    receiver = OpenRsyncCrystalCore::Receiver.new(session, transfer, dest, sources: sources)
    begin
      receiver.run
    ensure
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(60.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      assert_equal "", stderr
    end
    receiver
  end

  # Stock rsync pushing to our server role.
  private def push(source : String, dest : String, program : String, protocol : Int32) : Nil
    argv = ["-aX", "--protocol=#{protocol}", "-e", program,
            "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"]
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("timeout", ["120", "rsync"] + argv, output: output,
      error: diagnostics, env: {"OPENRSYNC_SERVER_STATS" => File.join(Dir.tempdir, "openrsync-xattr-chunked-stats")})
    status = process.wait
    assert status.success?, "rsync exited #{status.exit_code}: #{output}\n#{diagnostics}"
  end

  @@server : String?

  private def server_binary : String
    @@server ||= build_server
  end

  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-xattr-chunked-bin-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    binary = File.join(root, "rsync-server")
    source = File.expand_path("support/rsync_server.cr", __DIR__)
    output = IO::Memory.new
    status = Process.run("crystal", ["build", "--no-debug", source, "-o", binary],
      output: output, error: output, chdir: File.expand_path("..", __DIR__))
    raise "could not build #{source}:\n#{output}" unless status.success?

    at_exit { FileUtils.rm_rf(root) }
    binary
  end

  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-xattr-chunked-#{Random::Secure.hex(4)}")
    begin
      source = File.join(root, "source")
      FILES.each do |name|
        path = File.join(source, name)
        Dir.mkdir_p(File.dirname(path))
        File.write(path, "#{name}\n")
        File.utime(Time.unix(STAMP), Time.unix(STAMP), path)
      end
      Dir.glob("#{source}/**/").each { |dir| File.utime(Time.unix(STAMP), Time.unix(STAMP), dir) }
      probe = File.join(root, "probe")
      File.write(probe, "")
      begin
        spec_set_xattr(probe, "user.probe", "1")
      rescue
        skip "this file system takes no user.* attributes"
      end
      dest = File.join(root, "dest")
      Dir.mkdir_p(dest)
      program = File.join(root, "stand-in")
      File.write(program, STAND_IN)
      File.chmod(program, 0o755)
      yield source, dest, program
    ensure
      FileUtils.rm_rf(root)
    end
  end
end
