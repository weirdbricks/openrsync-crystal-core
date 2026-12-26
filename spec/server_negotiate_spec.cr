require "./spec_helper"
require "file_utils"

# Issue 296 in the server role: a stock client's `v` capability, the name
# lists it asks for, and the methods the two ends settle on, measured
# against stock rsync 3.5.0 driving this port's server.
#
# The handshake bytes are pinned by `protocol30_spec`; what only a real
# peer shows is which stream a bare `-z` (or a named choice, or `auto`)
# settles on in each direction, and that the settled checksum is the
# negotiated one rather than the protocol default. The stock client's own
# `--stats` byte totals are the tell, and they are compared against each
# method's own total rather than for equality: the choice spellings ride
# on the command line and cost a few bytes of their own, so a bare run
# and its settled method's run differ by that much, while the methods
# themselves are hundreds of bytes apart over this payload.
class ServerNegotiateTest < Minitest::Test
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  PAYLOAD_SIZE = 150_000

  @@server : String?
  @@payload : Bytes?

  # How far apart two methods' totals must be for the comparison to mean
  # anything: more than the choice spellings on a command line cost.
  CLEARLY_APART = 40_i64

  # A bare `-z` against this port's server negotiates: its byte total
  # sits with the first available codec's named total and clearly apart
  # from the legacy zlib choice's, in both directions (issue 296).
  def test_a_bare_z_negotiates_the_first_available_codec_in_both_directions
    method = if OpenRsyncCrystalCore::Zstd.available?
               "zstd"
             elsif OpenRsyncCrystalCore::Lz4.available?
               "lz4"
             else
               "zlibx"
             end
    bare = push_total(%w[-a -z --protocol=31])
    method_total = push_total(["-a", "--compress-choice=#{method}", "--protocol=31"])
    zlib = push_total(%w[-a --compress-choice=zlib --protocol=31])
    assert (bare - method_total).abs < CLEARLY_APART,
      "push: bare -z (#{bare}) did not settle as #{method} (#{method_total})"
    assert (zlib - method_total).abs > CLEARLY_APART,
      "push: the methods do not separate (zlib #{zlib}, #{method} #{method_total})"

    bare = pull_total(%w[-a -z --protocol=31])
    method_total = pull_total(["-a", "--compress-choice=#{method}", "--protocol=31"])
    zlib = pull_total(%w[-a --compress-choice=zlib --protocol=31])
    assert (bare - method_total).abs < CLEARLY_APART,
      "pull: bare -z (#{bare}) did not settle as #{method} (#{method_total})"
    assert (zlib - method_total).abs > CLEARLY_APART,
      "pull: the methods do not separate (zlib #{zlib}, #{method} #{method_total})"
  end

  # Below protocol 30 there is no flag word and no list: a bare `-z` is
  # the legacy stream on both ends, as it is against a stock server.
  def test_a_bare_z_below_30_settles_on_the_legacy_stream
    %w[27 29].each do |protocol|
      bare = push_total(["-a", "-z", "--protocol=#{protocol}"])
      zlib = push_total(["-a", "--compress-choice=zlib", "--protocol=#{protocol}"])
      assert (bare - zlib).abs < CLEARLY_APART,
        "push at #{protocol}: bare -z (#{bare}) was not legacy zlib (#{zlib})"

      with_trees do |source, dest|
        make_stale(dest)
        run_rsync(pull_args(["-a", "-z", "--protocol=#{protocol}"],
          source: source, dest: dest))
        assert_same_tree source, dest, "pull at #{protocol}"
      end
    end
  end

  # `--compress-choice=auto` names no method: beside `-z` it negotiates
  # exactly as a bare `-z` does, and alone it compresses nothing, as
  # stock rsync does (measured against its own server: the plain run's
  # total, hundreds of bytes apart from either compressed total).
  def test_compress_choice_auto_negotiates_beside_z_and_is_plain_alone
    bare = push_total(%w[-a -z --protocol=31])
    auto = push_total(%w[-a -z --compress-choice=auto --protocol=31])
    assert (bare - auto).abs < CLEARLY_APART,
      "push: -z with auto (#{auto}) did not negotiate as bare -z (#{bare})"

    plain = push_total(%w[-a --protocol=31])
    alone = push_total(%w[-a --compress-choice=auto --protocol=31])
    assert (plain - alone).abs < CLEARLY_APART,
      "push: auto alone (#{alone}) was not the plain run (#{plain})"
    assert (plain - bare).abs > CLEARLY_APART,
      "push: the plain and compressed totals do not separate"
  end

  # A zlib level of zero is rsync's off switch for the zlib methods
  # only: beside a named `--compress-choice=zlib` it leaves both ends
  # plain (measured against stock's server, push at 31: the plain run's
  # total), while a negotiated bare `-z` settles on zstd, whose level
  # zero is its own default and compresses as a bare `-z` does.
  def test_a_zlib_level_zero_turns_only_the_zlib_methods_off
    plain = push_total(%w[-a --protocol=31])
    off = push_total(%w[-a --compress-choice=zlib --compress-level=0 --protocol=31])
    assert (plain - off).abs < CLEARLY_APART,
      "push: zlib with level 0 (#{off}) was not plain (#{plain})"

    bare = push_total(%w[-a -z --protocol=31])
    level0 = push_total(%w[-a -z --compress-level=0 --protocol=31])
    if OpenRsyncCrystalCore::Zstd.available? || OpenRsyncCrystalCore::Lz4.available?
      assert (bare - level0).abs < CLEARLY_APART,
        "push: -z with level 0 (#{level0}) did not negotiate as bare -z (#{bare})"
    end
  end

  # No checksum named: the client's `v` asks this server for its list and
  # the ends settle on xxh128, so a `-c` run over an agreeing sink
  # transfers nothing — the digests were computed and read at that width
  # in both directions, small files included. (Against the protocol
  # default md5 this is the same transfer-nothing outcome; the width is
  # what `protocol30_spec` pins, and this keeps the end-to-end run.)
  def test_an_unnamed_checksum_settles_and_transfers_nothing
    %w[30 31].each do |protocol|
      with_trees do |source, dest|
        copy_tree(source, dest)
        output = run_rsync(push_args(
          ["-a", "-c", "--stats", "--protocol=#{protocol}"],
          source: source, dest: dest))
        assert_equal 0_i64, transferred_of(output),
          "push at #{protocol}: -c transferred over agreeing digests"
        assert_same_tree source, dest, "push at #{protocol}"
      end

      with_trees do |source, dest|
        copy_tree(source, dest)
        output = run_rsync(pull_args(
          ["-a", "-c", "--stats", "--protocol=#{protocol}"],
          source: source, dest: dest))
        assert_equal 0_i64, transferred_of(output),
          "pull at #{protocol}: -c transferred over agreeing digests"
        assert_same_tree source, dest, "pull at #{protocol}"
      end
    end
  end

  # Each named compression method is honoured in both directions: the
  # tree lands byte for byte. Below protocol 30 there is no name list,
  # but the named method still travels on the command line and both
  # ends write it (issue 296's remainder: the server applied no choice
  # there and read plain bytes as compressed tokens).
  def test_each_named_compression_choice_lands_in_both_directions
    %w[zlib zlibx zstd lz4].each do |choice|
      skip "zstd library absent" if choice == "zstd" &&
                                    !OpenRsyncCrystalCore::Zstd.available?
      skip "lz4 codec absent" if choice == "lz4" &&
                                 !OpenRsyncCrystalCore::Lz4.available?

      [31, 27].each do |protocol|
        with_trees do |source, dest|
          make_stale(dest)
          run_rsync(push_args(
            ["-a", "--compress-choice=#{choice}", "--protocol=#{protocol}"],
            source: source, dest: dest))
          assert_same_tree source, dest, "push #{choice} at #{protocol}"
        end

        with_trees do |source, dest|
          make_stale(dest)
          run_rsync(pull_args(
            ["-a", "--compress-choice=#{choice}", "--protocol=#{protocol}"],
            source: source, dest: dest))
          assert_same_tree source, dest, "pull #{choice} at #{protocol}"
        end
      end
    end
  end

  # The two refused names stay refused by name on this side's command
  # line: a digest with no implementation, and a compression method this
  # port cannot write.
  def test_unknown_names_are_refused_by_name
    with_trees do |source, dest|
      status, diagnostics = run_rsync_status(
        push_args(%w[-a --checksum-choice=sha1 --protocol=31],
          source: source, dest: dest))
      refute_equal 0, status, "sha1 was not refused"
      assert_includes diagnostics, "sha1"
      assert_empty Dir.children(dest), "a refused run wrote into the sink"
    end

    with_trees do |source, dest|
      status, diagnostics = run_rsync_status(
        push_args(%w[-a --compress-choice=brotli --protocol=31],
          source: source, dest: dest))
      refute_equal 0, status, "brotli was not refused"
      assert_includes diagnostics, "brotli"
      assert_empty Dir.children(dest), "a refused run wrote into the sink"
    end
  end

  private def payload : Bytes
    @@payload ||= Bytes.new(PAYLOAD_SIZE) { |i| ((i * 37 + 11) & 0xff).to_u8 }
  end

  private def with_trees(& : String, String -> Nil) : Nil
    root = File.join(Dir.tempdir, "openrsync-negotiate-#{Random::Secure.hex(6)}")
    source = File.join(root, "src")
    dest = File.join(root, "dst")
    Dir.mkdir_p(source)
    Dir.mkdir_p(dest)
    File.write(File.join(source, "small.txt"), "hi\n")
    File.open(File.join(source, "big.bin"), "wb") { |io| io.write(payload) }
    begin
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A destination holding a stale, shorter copy of the big file, so the
  # run is a real delta in whichever direction compresses.
  private def make_stale(dest : String) : Nil
    File.open(File.join(dest, "big.bin"), "wb") do |io|
      io.write(payload[0, PAYLOAD_SIZE - 1000])
      io.write("stale".to_slice)
    end
  end

  private def copy_tree(source : String, dest : String) : Nil
    FileUtils.cp(File.join(source, "small.txt"), File.join(dest, "small.txt"))
    FileUtils.cp(File.join(source, "big.bin"), File.join(dest, "big.bin"))
    stamp = Time.unix(1_600_000_000)
    File.utime(stamp, stamp, File.join(dest, "small.txt"))
    File.utime(stamp, stamp, File.join(dest, "big.bin"))
    File.utime(stamp, stamp, File.join(source, "small.txt"))
    File.utime(stamp, stamp, File.join(source, "big.bin"))
  end

  private def assert_same_tree(source : String, dest : String, what : String) : Nil
    assert_equal File.read(File.join(source, "small.txt")),
      File.read(File.join(dest, "small.txt")), "#{what}: small.txt"
    assert_equal File.read(File.join(source, "big.bin")),
      File.read(File.join(dest, "big.bin")), "#{what}: big.bin"
  end

  private def push_args(extra : Array(String),
                        source : String = "", dest : String = "") : Array(String)
    src = source.empty? ? fresh_source : source
    dst = dest.empty? ? fresh_dest(src) : dest
    extra + ["-e", stand_in, "--rsync-path=#{server_binary}", "#{src}/", "host:#{dst}/"]
  end

  private def pull_args(extra : Array(String),
                        source : String = "", dest : String = "") : Array(String)
    src = source.empty? ? fresh_source : source
    dst = dest.empty? ? fresh_dest(src) : dest
    extra + ["-e", stand_in, "--rsync-path=#{server_binary}", "host:#{src}/", "#{dst}/"]
  end

  # A throwaway source/dest pair for the byte-total comparisons, made
  # stale the same way each time so the totals are comparable.
  private def fresh_source : String
    root = File.join(Dir.tempdir, "openrsync-negotiate-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(File.join(root, "src"))
    File.write(File.join(root, "src", "small.txt"), "hi\n")
    File.open(File.join(root, "src", "big.bin"), "wb") { |io| io.write(payload) }
    at_exit { FileUtils.rm_rf(root) }
    File.join(root, "src")
  end

  private def fresh_dest(source : String) : String
    dest = File.join(File.dirname(source), "dst")
    Dir.mkdir_p(dest)
    make_stale(dest)
    dest
  end

  private def push_total(extra : Array(String)) : Int64
    sent_of(run_rsync(push_args(extra + ["--stats"])))
  end

  private def pull_total(extra : Array(String)) : Int64
    received_of(run_rsync(pull_args(extra + ["--stats"])))
  end

  private def sent_of(output : String) : Int64
    found = output.match(/^sent ([\d,]+) bytes/m)
    raise OpenRsyncCrystalCore::Error.new("no sent total in #{output}") unless found

    found[1].gsub(",", "").to_i64
  end

  private def received_of(output : String) : Int64
    found = output.match(/received ([\d,]+) bytes/)
    raise OpenRsyncCrystalCore::Error.new("no received total in #{output}") unless found

    found[1].gsub(",", "").to_i64
  end

  private def transferred_of(output : String) : Int64
    found = output.match(/Number of regular files transferred: ([\d,]+)/)
    raise OpenRsyncCrystalCore::Error.new("no transfer count in #{output}") unless found

    found[1].gsub(",", "").to_i64
  end

  private def run_rsync(args : Array(String)) : String
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("rsync", args, output: output, error: diagnostics)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    status = select
    when result = finished.receive
      result
    when timeout(60.seconds)
      process.terminate(graceful: false)
      process.wait
      raise OpenRsyncCrystalCore::Error.new("rsync did not finish: #{args}")
    end

    unless status.success?
      raise OpenRsyncCrystalCore::Error.new(
        "rsync exited #{status.exit_code}: #{output}\n#{diagnostics}")
    end
    assert_equal "", diagnostics.to_s, "the client complained on stderr"
    output.to_s
  end

  private def run_rsync_status(args : Array(String)) : {Int32, String}
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("rsync", args, output: output, error: diagnostics)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    status = select
    when result = finished.receive
      result
    when timeout(60.seconds)
      process.terminate(graceful: false)
      process.wait
      raise OpenRsyncCrystalCore::Error.new("rsync did not finish: #{args}")
    end

    {status.exit_code, diagnostics.to_s}
  end

  private def stand_in : String
    root = File.join(Dir.tempdir, "openrsync-negotiate-standin-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    program = File.join(root, "stand-in")
    File.write(program, STAND_IN)
    File.chmod(program, 0o755)
    at_exit { FileUtils.rm_rf(root) }
    program
  end

  private def server_binary : String
    @@server ||= build_server
  end

  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-negotiate-server-#{Random::Secure.hex(6)}")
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
end
