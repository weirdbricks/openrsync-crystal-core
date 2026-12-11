require "./spec_helper"
require "file_utils"

# `--max-alloc`: rsync's ceiling on one allocation, which this port reads as a
# cap on any single allocation it makes from a length the peer named.
#
# The grammar and the refusals are stock rsync 3.5.0's, measured on its own
# command line: `--max-alloc=1` is "too small (min: 1.00M or 0 for unlimited)",
# `--max-alloc=abc` is "invalid", `--max-alloc=-5` and a value past the word
# size are "too large", and `0` is "the largest limit this build supports".
class MaxAllocTest < Minitest::Test
  def test_the_value_is_read_as_a_size
    parse = OpenRsyncCrystalCore::ServerArgv.parse(
      %w[--server -ltr --max-alloc=100M . dest/])

    assert_equal 100 * 1024 * 1024, parse.options.max_alloc
    assert_equal "100M", parse.options.max_alloc_arg,
      "the spelling the caller used is what the peer's command line carries"
  end

  def test_a_value_below_rsyncs_minimum_is_refused_with_its_own_message
    %w[1 100 1000000 1K].each do |value|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse_value(value)
      end
      assert_equal "--max-alloc=#{value} is too small " \
                   "(min: 1.00M or 0 for unlimited)", error.message
    end
  end

  def test_a_value_that_is_not_a_size_is_refused_with_rsyncs_message
    %w[abc 1x 3x].each do |value|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse_value(value)
      end
      assert_equal "--max-alloc=#{value} is invalid", error.message
    end
  end

  def test_a_value_that_does_not_fit_is_refused_as_too_large
    %w[-5 999999999999999999999].each do |value|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse_value(value)
      end
      assert_equal "--max-alloc=#{value} is too large", error.message
    end
  end

  # rsync's own suffixes: a bare byte count, a binary suffix, a decimal one,
  # a fraction and the `+1`/`-1` adjustment.
  def test_every_spelling_rsync_accepts_resolves_to_the_same_bytes
    {
      "1M"      => 1_048_576_i64,
      "1m"      => 1_048_576_i64,
      "1MiB"    => 1_048_576_i64,
      "2mb"     => 2_000_000_i64,
      "1048576" => 1_048_576_i64,
      "1.5M"    => 1_572_864_i64,
      "2g+1"    => 2_147_483_649_i64,
    }.each do |value, bytes|
      assert_equal bytes, parse_value(value)
    end
  end

  # Zero is rsync's "the largest limit this build supports", which for a ceiling
  # is the same thing as none, and it is what the value is kept as.
  def test_zero_means_no_limit
    assert_equal 0_i64, parse_value("0")
    refute_includes build(OpenRsyncCrystalCore::Options.new(
      max_alloc: 0_i64, max_alloc_arg: "0"), :sender), "--max-alloc",
      "a ceiling of zero names no limit and is not worth a word"
  end

  # The option travels on the peer's command line in the spelling it was given,
  # and rsync leaves it off when it names its own default, so a peer that does
  # not know the option never hears about it.
  def test_the_option_travels_in_its_own_spelling_unless_it_names_the_default
    options = OpenRsyncCrystalCore::Options.new(max_alloc: 100 * 1024 * 1024,
      max_alloc_arg: "100M")

    args = build(options, :sender)
    assert_includes args, "--max-alloc=100M"
    assert_equal ["--max-alloc=100M"], args.select(&.starts_with?("--max-alloc"))

    assert_includes build(options, :receiver), "--max-alloc=100M",
      "a pull carries it too: both ends make allocations from the peer's lengths"

    default = OpenRsyncCrystalCore::Options.new(
      max_alloc: OpenRsyncCrystalCore::Session::DEFAULT_MAX_ALLOC,
      max_alloc_arg: "1g")
    refute_includes build(default, :sender), "--max-alloc=1g",
      "rsync leaves an explicit default off the peer's command line"
  end

  # The ceiling really is one: a read larger than it is refused before a buffer
  # exists, which is the whole point of the option.
  def test_a_read_past_the_ceiling_is_refused
    wire = OpenRsyncCrystalCore::Wire.new(IO::Memory.new)
    wire.max_alloc = 1024_i64

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      wire.read_bytes(2048)
    end
    assert_includes error.message.to_s, "allocation ceiling"
  end

  # And a read under it is served, so the ceiling is a bound rather than a
  # refusal of everything.
  def test_a_read_under_the_ceiling_is_served
    source = IO::Memory.new
    source.write(Bytes.new(64, &.to_u8))
    source.rewind
    wire = OpenRsyncCrystalCore::Wire.new(source)
    wire.max_alloc = 1024_i64

    assert_equal 64, wire.read_bytes(64).size
  end

  # A multiplexed frame carries its payload length in the header the peer wrote,
  # so the same ceiling applies to it: a frame past the cap is refused before it
  # is allocated.
  def test_a_frame_past_the_ceiling_is_refused
    stream = IO::Memory.new
    stream.write_bytes(OpenRsyncCrystalCore::Mplex.header(
      OpenRsyncCrystalCore::IOTag::Info, 2048), IO::ByteFormat::LittleEndian)
    stream.write(Bytes.new(2048))
    stream.rewind

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Mplex.read(stream, 1024_i64)
    end
    assert_includes error.message.to_s, "allocation ceiling"
  end

  # The ceiling is checked before a frame's buffer exists, so a refused frame
  # never takes one out of the pool either.
  def test_the_ceiling_is_refused_before_a_pooled_buffer_is_taken
    stream = IO::Memory.new
    stream.write_bytes(OpenRsyncCrystalCore::Mplex.header(
      OpenRsyncCrystalCore::IOTag::Data, 2048), IO::ByteFormat::LittleEndian)
    stream.write(Bytes.new(2048))
    stream.rewind

    pool = OpenRsyncCrystalCore::Mplex::Pool.new
    pooled = Bytes.new(2048)
    pool.give(pooled)

    assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Mplex.read(stream, 1024_i64, pool)
    end
    assert_equal pooled.to_unsafe, pool.take(2048).to_unsafe
  end

  # Without a ceiling named, a frame is bounded by its header alone, which is
  # what every other transfer relies on.
  def test_a_frame_is_read_when_no_ceiling_was_named
    stream = IO::Memory.new
    stream.write_bytes(OpenRsyncCrystalCore::Mplex.header(
      OpenRsyncCrystalCore::IOTag::Info, 2048), IO::ByteFormat::LittleEndian)
    stream.write(Bytes.new(2048))
    stream.rewind

    assert_equal 2048, OpenRsyncCrystalCore::Mplex.read(stream, 0_i64).payload.size
  end

  # A transfer with a ceiling that the file list and the file both fit under
  # still runs: the option bounds allocations, and nothing else.
  def test_a_push_over_an_io_pair_still_runs_under_a_ceiling
    root = File.join(Dir.tempdir, "openrsync-maxalloc-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      content = "hello\n" * 4000
      File.write(File.join(source, "file.txt"), content)

      to_server_r, to_server_w = IO.pipe
      to_client_r, to_client_w = IO.pipe
      diagnostics = IO::Memory.new
      words = ["--server", "-ltr", "--max-alloc=1M", ".", dest]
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
      options = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_times: true, preserve_perms: true)
      OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run

      status = select
      when result = server.receive
        result
      when timeout(2.minutes)
        raise "the run did not finish"
      end

      assert_equal OpenRsyncCrystalCore::Server::EXIT_OK, status, diagnostics.to_s
      assert_equal content, File.read(File.join(dest, "file.txt"))
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def parse_value(value : String) : Int64
    OpenRsyncCrystalCore::ServerArgv.parse(
      ["--server", "-ltr", "--max-alloc=#{value}", ".", "dest/"]).options.max_alloc
  end

  private def build(options : OpenRsyncCrystalCore::Options, mode : Symbol) : Array(String)
    OpenRsyncCrystalCore::ServerArgs.build(options, mode,
      sources: ["src/"], sink: "dest/", host: "host")
  end
end
