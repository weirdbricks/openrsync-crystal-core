require "./spec_helper"
require "file_utils"

# Batch files against a *stock rsync 3.5.0*, in both directions.
#
# The format is measured, not ported: openrsync has no batch mode, so what a
# batch file holds came from files stock rsync 3.5.0 wrote and from the stream
# captures in `spec/fixtures`. These specs close the loop: a batch this side
# writes is replayed by stock rsync, a batch stock rsync writes is replayed by
# this side, and both directions of the recording are exercised — a push, where
# this side is the sender whose own output is recorded, and a pull, where the
# peer's stream is.
class InteropBatchTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The stand-in runs as `<program> <host> <remote words...>`, so the host is
  # `$1` and the rest is the command a remote login shell would run.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # The stamp every fixture and every seeded sink file carries, so a transfer
  # always sees a difference and the two runs are comparable.
  OLD = Time.unix(1_600_000_000)

  # The protocols a batch is written and replayed at. Protocol 27 is deliberately
  # absent and refused by name: its answers carry no change-flag word, so a report
  # the recording's own generator asked for cannot be told from a file this side
  # asked for (measured — such a batch replays to nothing).
  PROTOCOLS = [30, 31]

  @@server : String?
  @@stand_in : String?

  # A batch recorded by this side's sender and replayed by stock rsync: the
  # push that writes it and the replay into a second sink leave the tree the
  # original transfer left, which is the whole promise of the format.
  def test_a_batch_this_side_writes_on_a_push_replays_with_stock_rsync
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference, root|
        batch = File.join(root, "pushed")
        seeded = seed_of(dest)

        push(options(write_batch: batch), source, dest, protocol)
        stock(source, reference, [] of String)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert File.exists?(batch), "no batch file was written at protocol #{protocol}"
        assert_equal tree(reference), replay_with_stock(batch, seeded),
          "the batch does not replay into the tree the transfer left " \
          "at protocol #{protocol}"
      end
    end
  end

  # The same recording written from the receiving side: a pull records the
  # stream the sending peer wrote, and stock rsync can replay that too.
  def test_a_batch_this_side_writes_on_a_pull_replays_with_stock_rsync
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference, root|
        batch = File.join(root, "pulled")
        seeded = seed_of(dest)

        pull(options(write_batch: batch), source, dest, protocol)
        stock(source, reference, [] of String)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert File.exists?(batch), "no batch file was written at protocol #{protocol}"
        assert_equal tree(reference), replay_with_stock(batch, seeded),
          "the recorded stream does not replay into the tree the transfer left " \
          "at protocol #{protocol}"
      end
    end
  end

  # And the other direction: stock rsync writes the batch, this side replays it
  # into a sink of its own, and the tree it leaves is the one the reference
  # transfer left.
  def test_a_batch_stock_rsync_writes_replays_here
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference, root|
        batch = File.join(root, "stock")
        seeded = seed_of(dest)

        output = IO::Memory.new
        status = Process.run("rsync", ["-a", "--no-whole-file", "--write-batch=#{batch}",
                                       "--protocol=#{protocol}", "#{source}/", "#{dest}/"],
          output: output, error: output)
        assert status.success?, "stock rsync exited #{status.exit_code}: #{output}"

        replay = File.join(root, "replayed")
        seed_sink(replay, seeded)
        receiver = Batch.replay(batch, options, "#{replay}/")
        stock(source, reference, [] of String)

        assert_equal tree(reference), tree(replay), "at protocol #{protocol}"
        assert_equal tree(reference), tree(dest), "the reference tree moved"
        assert_equal 0, receiver.errors, "the replay counted an error at protocol #{protocol}"
      end
    end
  end

  # A recording this side writes and this side replays is the round trip the
  # format has to survive on its own: same tree, same file times.
  def test_a_batch_this_side_writes_replays_here
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, _reference, root|
        batch = File.join(root, "roundtrip")
        seeded = seed_of(dest)

        push(options(write_batch: batch), source, dest, protocol)

        replay = File.join(root, "again")
        seed_sink(replay, seeded)
        Batch.replay(batch, options, "#{replay}/")

        assert_equal tree(dest), tree(replay), "at protocol #{protocol}"
        assert_equal File.read(File.join(source, "changed.txt")),
          File.read(File.join(replay, "changed.txt"))
      end
    end
  end

  # A batch recorded with `--only-write-batch` on a pull leaves the destination
  # alone and still replays: the recording is the same stream, only the write
  # this side would have done is dropped.
  def test_only_write_batch_records_without_updating_the_destination
    with_pair do |source, dest, _reference, root|
      batch = File.join(root, "only")
      before = tree(dest)
      seeded = seed_of(dest)

      pull(options(only_write_batch: batch), source, dest, 31)

      assert_equal before, tree(dest), "the destination was updated anyway"
      assert File.exists?(batch), "no batch file was written"
      assert_equal transfer_with_stock(source, seeded), replay_with_stock(batch, seeded),
        "the batch does not replay into the tree the transfer would have left"
    end
  end

  # A batch recorded below protocol 30 is refused by name rather than replayed:
  # its answers carry no change-flag word, so a report the recording's generator
  # asked for cannot be told from a file this side asked for.
  def test_a_batch_recorded_below_protocol_30_is_refused
    root = File.join(Dir.tempdir, "openrsync-batch-old-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      path = File.join(root, "old")
      write_batch_header(path, flags: Batch.bit(Batch::StreamFlag::Recurse),
        protocol: 27, seed: 0)
      error = assert_raises(Error) { Batch::Reader.open(path) }
      assert_includes error.message.to_s, "a batch recorded below protocol 30 does not replay here"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The combinations that cannot mean anything are refused by name, before
  # anything is written. Stock rsync refuses the first two from its own parser.
  def test_the_batch_combinations_that_cannot_work_are_refused
    error = assert_raises(Error) do
      options(write_batch: "a", read_batch: "b").refuse_batch_conflicts!
    end
    assert_includes error.message.to_s, "--write-batch and --read-batch cannot be used together"

    error = assert_raises(Error) do
      Options.new(recursive: true, read_batch: "b", files_from: true).refuse_batch_conflicts!
    end
    assert_includes error.message.to_s, "--read-batch cannot be used with --files-from"

    error = assert_raises(Error) do
      Options.new(recursive: true, write_batch: "a",
        compress: true, compress_choice: Compression::Zstd).refuse_batch_conflicts!
    end
    assert_includes error.message.to_s, "--write-batch records the legacy zlib stream"

    # The legacy method is the one a batch records, and it is not refused.
    Options.new(recursive: true, write_batch: "a", compress: true,
      compress_choice: Compression::Zlib).refuse_batch_conflicts!
  end

  # A sending side cannot honour a recording that must not reach the
  # destination: the bytes it holds back are the peer's to read.
  def test_only_write_batch_is_refused_by_a_sending_side
    with_pair do |source, _dest, _reference, root|
      sender = Sender.new(peer_session, options(only_write_batch: File.join(root, "x")),
        ["#{source}/"])

      error = assert_raises(Error) { sender.run }
      assert_includes error.message.to_s, "--only-write-batch cannot be used by a sending side"
    end
  end

  # A batch file is a recorded peer stream, so it gets the same treatment a wire
  # does: it has to be a regular file, its header has to be one this port
  # speaks, and its flags have to be ones a recorded stream can be read with.
  def test_a_batch_file_that_cannot_be_replayed_is_refused_by_name
    root = File.join(Dir.tempdir, "openrsync-batch-bad-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      empty = File.join(root, "empty")
      File.write(empty, "")
      error = assert_raises(Error) { Batch::Reader.open(empty) }
      assert_includes error.message.to_s, "at least"

      future = File.join(root, "future")
      write_batch_header(future, flags: 0, protocol: 99, seed: 0)
      error = assert_raises(Error) { Batch::Reader.open(future) }
      assert_includes error.message.to_s, "protocol 99 is not one this port speaks"

      directory = File.join(root, "dir")
      Dir.mkdir_p(directory)
      error = assert_raises(Error) { Batch::Reader.open(directory) }
      assert_includes error.message.to_s, "not a regular file"

      error = assert_raises(Error) { Batch::Reader.open(File.join(root, "absent")) }
      assert_includes error.message.to_s, "no such batch file"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The header is what a replay reads before it reads a byte of the stream, so
  # its shape is worth pinning on its own: the flags word, the protocol, the
  # compatibility flags (from 30) and the seed.
  def test_a_batch_header_is_read_the_way_it_is_written
    root = File.join(Dir.tempdir, "openrsync-batch-head-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      path = File.join(root, "head")
      write_batch_header(path, flags: 0x9f, protocol: 31, seed: 0x6ed37300,
        compat: 0x1ff_u32)

      reader = Batch::Reader.open(path)
      assert_equal 31, reader.protocol
      assert_equal 0x1ff_u32, reader.compat_flags
      assert_equal 0x6ed37300, reader.seed
      assert_equal 0x9f, reader.stream_flags
      assert reader.flag?(Batch::StreamFlag::Recurse)
      assert reader.flag?(Batch::StreamFlag::Dirs)
      refute reader.flag?(Batch::StreamFlag::HardLinks)
      assert reader.chunked?
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A recorded stream that says it was chunked is replayed chunked, and one that
  # does not is not: the flag is the only thing that says which layout the bytes
  # have.
  def test_the_recorded_flags_decide_the_layout_and_the_shape
    root = File.join(Dir.tempdir, "openrsync-batch-flags-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      path = File.join(root, "shaped")
      write_batch_header(path, flags: Batch.bit(Batch::StreamFlag::Recurse) |
                                      Batch.bit(Batch::StreamFlag::Owner) |
                                      Batch.bit(Batch::StreamFlag::AppendVerify),
        protocol: 31, seed: 0, compat: 0x1ff_u32)

      reader = Batch::Reader.open(path)
      replayed = reader.options(Options.new)
      assert replayed.recursive
      assert replayed.preserve_uids
      refute replayed.preserve_links
      assert_equal AppendMode::Verify, replayed.append
      assert_nil replayed.write_batch
      assert_nil replayed.only_write_batch
      # The id-0 name form is a recorded stream's own, and it is read for a batch
      # because a stock recorder always asks for it.
      assert_equal 0x1ff_u32 & ~Batch::IGNORED_FLAGS, reader.session_flags
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # No batch word travels to a peer: the recording is this side's own, and a
  # batch word on this side's command line is ignored the way rsync's server
  # ignores one. A sending side that may not update the destination is refused
  # where the role is known.
  def test_the_remote_command_line_carries_no_batch_word
    error = assert_raises(Error) do
      ServerArgs.build(options(only_write_batch: "bat"), :sender,
        sink: "dst/", host: "host", protocol: 31)
    end
    assert_includes error.message.to_s, "--only-write-batch cannot be used by a sending side"

    pulled = ServerArgs.build(options(write_batch: "bat"), :receiver,
      sources: ["src/"], host: "host", protocol: 31)
    refute_includes pulled, "--write-batch=bat"
    refute pulled.any?(&.starts_with?("--only-write-batch"))

    invocation = OpenRsyncCrystalCore::ServerArgv.parse(
      %w[--server -logDtpre.iLsfxCIvu --write-batch=x --read-batch=y . /tmp/dst/])
    assert_nil invocation.options.write_batch
    assert_nil invocation.options.read_batch
  end

  # What a stock client's `--only-write-batch` asks of this side's server is
  # something this side cannot do without leaving the sender's data unread.
  def test_a_server_command_line_naming_only_write_batch_is_refused
    child = Transport::Child.new([server_binary, "--server", "--only-write-batch=x",
                                  ".", "/tmp/openrsync-batch/"])
    begin
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)

      assert_equal 1, status, "the server exited #{status}: #{stderr}"
      assert_includes stderr, "--only-write-batch"
    ensure
      child.close
    end
  end

  private def options(write_batch : String? = nil, only_write_batch : String? = nil,
                      read_batch : String? = nil) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, write_batch: write_batch,
      only_write_batch: only_write_batch, read_batch: read_batch)
  end

  # The tree a stock transfer leaves when it starts from the same sink the batch
  # recording started from, which is what a replay has to reproduce.
  private def transfer_with_stock(source : String, seeded : Hash(String, String)) : Hash(String, String)
    root = File.join(Dir.tempdir, "openrsync-batch-ref-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      seed_sink(root, seeded)
      stock(source, root, [] of String)
      tree(root)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # Replays a batch with stock rsync into a sink seeded the way the original
  # destination was, and returns that sink's tree.
  private def replay_with_stock(batch : String, seeded : Hash(String, String)) : Hash(String, String)
    root = File.join(Dir.tempdir, "openrsync-batch-replay-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      seed_sink(root, seeded)
      output = IO::Memory.new
      status = Process.run("rsync", ["-a", "--read-batch=#{batch}", "#{root}/"],
        output: output, error: output)
      raise Error.new("stock rsync exited #{status.exit_code}: #{output}") unless status.success?

      tree(root)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # What one destination held, so a replay can be given the same starting point.
  # Both sinks are seeded identically, which is what makes the recording's
  # deltas valid for either of them.
  private def seed_of(_dest : String) : Hash(String, String)
    sink_content
  end

  # The older copy each sink starts from.
  def sink_content : Hash(String, String)
    {"changed.txt"    => "the changed file, older\n" * 3,
     "sub/nested.txt" => "nested, old\n",
     "stale.txt"      => "not in the source\n"}
  end

  private def seed_sink(root : String, seeded : Hash(String, String)) : Nil
    Dir.mkdir_p(root)
    seeded.each do |name, content|
      path = File.join(root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
      File.utime(OLD, OLD, path)
    end
  end

  # A source tree and two identical sinks: one this side writes, one the stock
  # reference writes. The sink holds older copies of three names, so a transfer
  # and a replay both have deltas to move.
  private def with_pair(&)
    root = File.join(Dir.tempdir, "openrsync-batch-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(File.join(source, "sub"))
      File.write(File.join(source, "changed.txt"), "the changed file\n")
      File.write(File.join(source, "added.txt"), "a name the sink does not hold\n")
      File.write(File.join(source, "sub", "nested.txt"), "nested, new\n" * 40)
      File.symlink("changed.txt", File.join(source, "link"))
      {"changed.txt"    => "the changed file\n",
       "added.txt"      => "a name the sink does not hold\n",
       "sub/nested.txt" => "nested, new\n" * 40}.each do |name, _|
        File.utime(OLD, OLD, File.join(source, name))
      end
      ["", "sub"].each { |dir| File.utime(OLD, OLD, File.join(source, dir)) }

      [dest, reference].each do |sink|
        seed_sink(sink, sink_content)
        ["", "sub"].each { |dir| File.utime(OLD, OLD, File.join(sink, dir)) }
      end
      yield source, dest, reference, root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A session with a peer that says nothing: enough to build a `Sender` that
  # refuses before it writes, which is all the refusal spec needs.
  private def peer_session : Session
    Session.new(Wire.new(IO::Memory.new), local_version: 31)
  end

  # Writes a batch header by hand, so a spec can state one shape without a
  # transfer: the flags word, the protocol, the compatibility flags and the
  # seed.
  private def write_batch_header(path : String, flags : Int32, protocol : Int32,
                                 seed : Int32, compat : UInt32 = 0_u32) : Nil
    File.open(path, "wb") do |io|
      wire = Wire.new(io)
      wire.write_int(flags)
      wire.write_int(protocol)
      wire.write_varint(compat.to_i32) if protocol >= 30
      wire.write_int(seed)
    end
  end

  # Paths, contents, link targets and permission bits.
  private def tree(root : String) : Hash(String, String)
    entries = {} of String => String
    return entries unless Dir.exists?(root)

    prefix = root.ends_with?("/") ? root : "#{root}/"
    Dir.glob("#{prefix}**/*").sort!.each do |path|
      name = path[prefix.size..]
      entries[name] =
        if File.symlink?(path)
          "link:#{File.readlink(path)}"
        elsif File.directory?(path)
          "dir"
        else
          "file:#{perms(path)}:#{File.read(path)}"
        end
    end
    entries
  end

  private def perms(path : String) : String
    (File.info(path).permissions.value & 0o777).to_s(8)
  end

  TRANSFER_TIMEOUT = 2.minutes

  private def pull(options : Options, source : String, dest : String,
                   protocol : Int32) : Receiver
    argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"],
      protocol: protocol)
    child = Transport::Child.new(argv)
    begin
      # A recording pins the two methods a batch file cannot carry, so the
      # session has to know it is one before the handshake trades any names.
      session = Session.new(Wire.new(child), local_version: protocol,
        recording: options.recording?)
      Handshake.client(session)
      receiver = Receiver.new(session, options, dest, sources: ["#{source}/"])
      perform { receiver.run }
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      receiver
    ensure
      child.close
    end
  end

  # A push: this side's sender against a stock receiving peer, which is the
  # direction whose recording is this side's own output.
  private def push(options : Options, source : String, dest : String,
                   protocol : Int32) : Sender
    argv = ServerArgs.build(options, :sender, sink: "#{dest}/", protocol: protocol)
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol,
        recording: options.recording?)
      Handshake.client(session)
      sender = Sender.new(session, options, ["#{source}/"])
      perform { sender.run }
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      sender
    ensure
      child.close
    end
  end

  private def perform(&block : -> Nil) : Nil
    finished = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        block.call
      rescue error
        exception = error
      end
      finished.send(exception)
    end

    exception = select
    when result = finished.receive
      result
    when timeout(TRANSFER_TIMEOUT)
      raise Error.new("the transfer did not finish within #{TRANSFER_TIMEOUT}")
    end

    raise exception if exception
  end

  private def stock(source : String, dest : String, args : Array(String)) : Nil
    output = IO::Memory.new
    status = Process.run("rsync", ["-a", "--no-whole-file"] + args +
                                  ["#{source}/", "#{dest}/"],
      output: output, error: output)
    return if status.success?

    raise Error.new("the reference run exited #{status.exit_code}: #{output}")
  end

  private def run_rsync(argv : Array(String)) : String
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("rsync", argv, output: output, error: diagnostics)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    status = select
    when result = finished.receive
      result
    when timeout(2.minutes)
      process.terminate(graceful: false)
      raise Error.new("rsync did not finish: #{argv}")
    end

    unless status.success?
      raise Error.new("rsync exited #{status.exit_code}: #{output}\n#{diagnostics}")
    end
    output.to_s
  end

  private def push_argv(source : String, dest : String,
                        words : Array(String)) : Array(String)
    ["-a", "--no-whole-file"] + words +
      ["-e", stand_in, "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"]
  end

  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-batch-prog-#{Random::Secure.hex(6)}")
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
    root = File.join(Dir.tempdir, "openrsync-batch-server-#{Random::Secure.hex(6)}")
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
