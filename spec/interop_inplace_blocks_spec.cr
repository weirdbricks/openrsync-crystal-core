require "./spec_helper"
require "file_utils"

# `--inplace` and the blocks the sender may name, against *stock rsync 3.5.0*.
#
# An in-place receiver builds the file over its own old bytes, so a block it
# has already written over is gone. Stock's sender does not offer one: a block
# is matched only if its old position is at or past the point the receiver has
# reached. Each fixture is sent three ways (stock to stock, this side's sender
# against a stock receiver, and a stock client pulling from this side's server)
# and the matched and literal byte counts of all three are compared, with and
# without the option, at protocols 27, 30 and 31. The whole transfer must also
# take one pass: a block named after it was overwritten fails the checksum and
# the file is asked for again, which is the second answer counted here.
class InteropInplaceBlocksTest < Minitest::Test
  include OpenRsyncCrystalCore

  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  OLD = Time.unix(1_600_000_000)

  PROTOCOLS = [27, 30, 31]

  TRANSFER_TIMEOUT = 2.minutes

  @@server : String?
  @@stand_in : String?
  @stats_path : String?

  # name => {the sink's copy, the source's copy}
  private def fixtures : Hash(String, {Bytes, Bytes})
    rng = Random.new(39)
    first = rng.random_bytes(700_000)
    second = rng.random_bytes(700_000)
    pad = rng.random_bytes(5_000)
    line = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345\n".to_slice
    periodic = ->(size : Int32) { Bytes.new(size) { |i| line[i % line.size] } }
    {
      "swapped halves"     => {cat(first, second), cat(second, first)},
      "insertion at start" => {cat(first, second), cat(pad, first, second)},
      "deletion at start"  => {cat(pad, first, second), cat(first, second)},
      "repeated blocks"    => {periodic.call(1_400_000),
                            cat(first[0, 300_000], periodic.call(1_100_000))},
    }
  end

  def test_the_blocks_named_match_stock_and_the_transfer_takes_one_pass
    fixtures.each do |name, (sink, source)|
      PROTOCOLS.each do |protocol|
        [false, true].each do |inplace|
          label = "#{name}, protocol #{protocol}, inplace=#{inplace}"
          expected = stock_counts(sink, source, protocol, inplace)

          push = push_counts(sink, source, protocol, inplace)
          assert_equal expected, push[:counts], "push: #{label}"
          assert_equal 1, push[:files], "push took more than one pass: #{label}"

          pull = pull_counts(sink, source, protocol, inplace)
          assert_equal expected, pull[:counts], "pull from this side's server: #{label}"
          assert_equal 1, pull[:files], "server took more than one pass: #{label}"
        end
      end
    end
  end

  # A backup keeps the old file aside, so nothing the receiver writes can
  # spoil a block and the delta is the one a plain run would send.
  def test_a_backup_beside_inplace_offers_every_block
    fixtures.each do |name, (sink, source)|
      [27, 31].each do |protocol|
        label = "#{name}, protocol #{protocol}"
        expected = stock_counts(sink, source, protocol, true, ["--backup"])
        plain = stock_counts(sink, source, protocol, false)
        assert_equal plain, expected, "stock keeps no restriction with a backup: #{label}"

        assert_equal expected, push_counts(sink, source, protocol, true, true)[:counts],
          "push: #{label}"
        assert_equal expected, pull_counts(sink, source, protocol, true, ["--backup"])[:counts],
          "pull from this side's server: #{label}"
      end
    end
  end

  # A basis that is not the destination (`--copy-dest`, from protocol 29) is
  # not overwritten either.
  def test_a_separate_basis_directory_offers_every_block
    sink, source = fixtures["swapped halves"]
    [30, 31].each do |protocol|
      with_dirs(Bytes.empty, source) do |root, src, dst|
        basis = File.join(root, "basis")
        Dir.mkdir_p(basis)
        File.write(File.join(basis, "f"), sink)
        File.utime(OLD, OLD, File.join(basis, "f"))
        expected = stats_of(run_rsync(["-a", "--no-whole-file", "--inplace",
                                       "--protocol=#{protocol}", "--copy-dest=#{basis}",
                                       "#{src}/", "#{dst}/"], "--stats"))
        assert expected[0] > 1_000_000, "stock sent only literals"
        FileUtils.rm_rf(dst)
        Dir.mkdir_p(dst)
        pulled = server_stats(["-a", "--no-whole-file", "--inplace", "--protocol=#{protocol}",
                               "--copy-dest=#{basis}", "-e", stand_in,
                               "--rsync-path=#{server_binary}", "host:#{src}/", "#{dst}/"])
        assert_equal expected, pulled[:counts], "protocol #{protocol}"
        assert_equal source, File.read(File.join(dst, "f")).to_slice
      end
    end
  end

  # Matched and literal bytes of a stock-to-stock local run.
  private def stock_counts(sink : Bytes, source : Bytes, protocol : Int32, inplace : Bool,
                           extra : Array(String) = [] of String) : {Int64, Int64}
    with_dirs(sink, source) do |_root, src, dst|
      args = ["-a", "--no-whole-file", "--protocol=#{protocol}"] + extra
      args << "--inplace" if inplace
      output = run_rsync(args + ["#{src}/", "#{dst}/"], "--stats")
      assert_equal source, File.read(File.join(dst, "f")).to_slice
      stats_of(output)
    end
  end

  # This side's sender against a stock rsync receiving server.
  private def push_counts(sink : Bytes, source : Bytes, protocol : Int32, inplace : Bool,
                          backup : Bool = false)
    with_dirs(sink, source) do |_root, src, dst|
      options = Options.new(recursive: true, preserve_times: true, preserve_perms: true,
        inplace: inplace, backup: backup)
      argv = ServerArgs.build(options, :sender, sink: "#{dst}/", protocol: protocol,
        inc_recurse: protocol >= 30)
      child = Transport::Child.new(argv)
      begin
        session = Session.new(Wire.new(child), local_version: protocol,
          inc_recurse_requested: protocol >= 30)
        Handshake.client(session)
        sender = Sender.new(session, options, ["#{src}/"])
        finished = Channel(Exception?).new(1)
        spawn do
          error = nil
          begin
            sender.run
          rescue ex
            error = ex
          end
          finished.send(error)
        end
        error = select
        when result = finished.receive
          result
        when timeout(TRANSFER_TIMEOUT)
          child.terminate
          raise Error.new("the push did not finish")
        end
        raise error if error
        child.close_write
        stderr = child.stderr.gets_to_end
        status = child.wait(30.seconds)
        assert_equal 0, status, "rsync exited #{status}: #{stderr}"
        assert_equal source, File.read(File.join(dst, "f")).to_slice
        {counts: {sender.stats.matched, sender.stats.unmatched},
         files:  sender.stats.files_transferred}
      ensure
        child.close
      end
    end
  end

  # A stock client pulling from this side's server.
  private def pull_counts(sink : Bytes, source : Bytes, protocol : Int32, inplace : Bool,
                          extra : Array(String) = [] of String)
    with_dirs(sink, source) do |_root, src, dst|
      args = ["-a", "--no-whole-file", "--protocol=#{protocol}"] + extra
      args << "--inplace" if inplace
      result = server_stats(args + ["-e", stand_in, "--rsync-path=#{server_binary}",
                                    "host:#{src}/", "#{dst}/"])
      assert_equal source, File.read(File.join(dst, "f")).to_slice
      result
    end
  end

  private def server_stats(argv : Array(String))
    run_rsync(argv)
    values = {} of String => String
    File.read_lines((@stats_path || raise("no server ran"))).each do |line|
      key, _, value = line.partition('=')
      values[key] = value
    end
    {counts: {values["matched"].to_i64, values["unmatched"].to_i64},
     files:  values["files"].to_i}
  end

  private def stats_of(output : String) : {Int64, Int64}
    matched = output.match!(/Matched data: ([\d,]+) bytes/)[1].delete(',').to_i64
    literal = output.match!(/Literal data: ([\d,]+) bytes/)[1].delete(',').to_i64
    {matched, literal}
  end

  private def run_rsync(argv : Array(String), stats : String? = nil) : String
    argv = [stats] + argv if stats
    path = File.join(Dir.tempdir, "openrsync-inplace-blocks-stats-#{Random::Secure.hex(6)}")
    @stats_path = path
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("timeout", ["110", "rsync"] + argv, output: output, error: diagnostics,
      env: {"OPENRSYNC_SERVER_STATS" => path})
    status = process.wait
    raise Error.new("rsync exited #{status.exit_code}: #{output}\n#{diagnostics}") unless status.success?

    output.to_s
  end

  private def cat(*parts : Bytes) : Bytes
    io = IO::Memory.new
    parts.each { |part| io.write(part) }
    io.to_slice
  end

  private def with_dirs(sink : Bytes, source : Bytes, &)
    root = File.join(Dir.tempdir, "openrsync-inplace-blocks-#{Random::Secure.hex(6)}")
    src = File.join(root, "src")
    dst = File.join(root, "dst")
    begin
      Dir.mkdir_p(src)
      Dir.mkdir_p(dst)
      File.write(File.join(src, "f"), source)
      unless sink.empty?
        File.write(File.join(dst, "f"), sink)
        File.utime(OLD, OLD, File.join(dst, "f"))
      end
      yield root, src, dst
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-inplace-blocks-prog-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      path = File.join(root, "stand-in")
      File.write(path, STAND_IN)
      File.chmod(path, 0o755)
      at_exit { FileUtils.rm_rf(root) }
      path
    end
  end

  private def server_binary : String
    @@server ||= build_server
  end

  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-inplace-blocks-server-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    binary = File.join(root, "rsync-server")
    source = File.expand_path("support/rsync_server.cr", __DIR__)
    command = ["crystal", "build", "--no-debug", source, "-o", binary]
    lock = File.join(ENV["HOME"]? || Dir.tempdir, ".cache", "agent-compile.lock")
    if File.directory?(File.dirname(lock)) && Process.run("flock", ["-n", lock, "true"]).success?
      command = ["flock", lock] + command
    end
    output = IO::Memory.new
    status = Process.run(command.first, command[1..], output: output, error: output,
      chdir: File.expand_path("..", __DIR__))
    raise "could not build #{source}:\n#{output}" unless status.success?

    at_exit { FileUtils.rm_rf(root) }
    binary
  end
end
