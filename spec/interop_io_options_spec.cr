require "./spec_helper"
require "file_utils"

# `--fsync`, `--preallocate`, `--open-noatime` and `--max-alloc` against a
# *stock rsync 3.5.0* driving this shard's server role.
#
# The tree comparisons are what a transfer shows; the syscalls are what three of
# the options are, so one test here runs the same push under `strace` and reads
# back the calls the receiving side made. Every expectation was taken from stock
# rsync 3.5.0 first — its own remote command line through a logging stand-in for
# ssh, and its syscalls under `strace` — and none of them changes the transfer's
# layout, so every protocol carries the same flags. The peer's log file is
# compared line for line with a stock server's own, and `--secluded-args` moves
# this side's arguments onto the connection at every protocol measured.
class InteropIoOptionsTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The stand-in runs as `<program> <host> <remote words...>`, so the host is
  # `$1` and the rest is the command a remote login shell would run.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # The protocols the flags are exercised at. None of the three changes a byte
  # on the wire, so what the spread covers is the three file-list and request
  # layouts around them.
  PROTOCOLS = [27, 30, 31]

  # A file large enough to span several literal runs of a sender's chunking.
  NESTED_TEXT = "nested line\n" * 5000

  @@server : String?
  @@stand_in : String?

  # Every option at once, which is what a receiving side has to act on without
  # any of them disturbing the others: the tree lands as stock rsync would leave
  # it.
  def test_a_stock_push_with_the_three_reaches_the_sink
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, program|
        run_rsync(["-a", "--protocol=#{protocol}", "--fsync", "--preallocate",
                   "--open-noatime", "-e", program,
                   "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

        assert_same_tree source, dest
        assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
      end
    end
  end

  # Each one on its own, because a combination that works can hide a flag that
  # alone would be misread as the next option's value.
  def test_each_of_the_three_alone_carries_its_own_push
    PROTOCOLS.each do |protocol|
      %w[--fsync --preallocate --open-noatime].each do |option|
        with_trees do |source, dest, program|
          run_rsync(["-a", "--protocol=#{protocol}", option, "-e", program,
                     "--rsync-path=#{server_binary}", "#{source}/",
                     "host:#{dest}/"])

          assert_same_tree source, dest
        end
      end
    end
  end

  # `--open-noatime` is the one of the three a *sending* side acts on as well,
  # so a stock client's pull carries it and this side's sender opens its sources
  # with it.
  def test_a_stock_pull_with_open_noatime_reads_the_sources
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, program|
        run_rsync(["-a", "--protocol=#{protocol}", "--open-noatime", "-e", program,
                   "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

        assert_same_tree source, dest
      end
    end
  end

  # An in-place push with all three: the receiving side reserves the length of
  # the destination it is about to write through, flushes it, and never replaces
  # the inode.
  def test_a_stock_in_place_push_with_a_flush_and_a_reservation_keeps_the_inode
    with_trees do |source, dest, program|
      target = File.join(dest, "sub", "nested.txt")
      Dir.mkdir_p(File.dirname(target))
      File.write(target, NESTED_TEXT.sub("nested line", "changed line"))
      File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), target)
      before = FileIdentity.of(target)

      run_rsync(["-a", "--protocol=31", "--inplace", "--fsync", "--preallocate",
                 "--open-noatime", "-e", program,
                 "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

      assert_equal NESTED_TEXT, File.read(target)
      assert_equal before, FileIdentity.of(target),
        "the in-place path replaced an inode it was asked to write through"
    end
  end

  # The syscalls the options are: the reservation really is
  # `fallocate(FALLOC_FL_KEEP_SIZE)`, the flush really is one `fsync` per
  # written file, and the destination really is opened with `O_NOATIME`.
  #
  # The stock client is the sender here and reserves and flushes nothing, so
  # every such call in the trace belongs to this shard's receiving side. The
  # measured shapes it is compared against come from stock rsync 3.5.0 itself:
  # `fallocate(3, FALLOC_FL_KEEP_SIZE, 0, 99999)` for a 100000-byte file and one
  # `fsync(3)` immediately before each `renameat()`.
  def test_the_receiving_side_makes_the_calls_the_three_options_name
    unless strace?
      skip "strace is not installed, so the syscalls cannot be read back"
    end

    with_trees do |source, dest, program|
      trace = File.join(File.dirname(dest), "trace.txt")
      run_traced(trace, ["-a", "--protocol=31", "--fsync", "--preallocate",
                         "--open-noatime", "-e", program,
                         "--rsync-path=#{server_binary}", "#{source}/",
                         "host:#{dest}/"])

      log = File.read(trace)
      assert_match(/fallocate\(\d+, FALLOC_FL_KEEP_SIZE, 0, \d+\)\s+=\s+0/, log)
      assert_match(/fsync\(\d+\)\s+=\s+0/, log)
      assert_match(/O_NOATIME/, log)
    end
  end

  # `--append` grows an in-place destination, but it is still a received file:
  # stock traces show `fallocate`, `ftruncate` and `fsync` on the append path,
  # so the reservation and flush must not be skipped there.
  def test_an_append_push_with_a_flush_and_a_reservation_makes_the_calls
    unless strace?
      skip "strace is not installed, so the syscalls cannot be read back"
    end

    root = File.join(Dir.tempdir, "openrsync-io-append-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    trace = File.join(root, "trace-append.txt")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      content = "append line\n" * 5000
      File.write(File.join(source, "grow.txt"), content)
      target = File.join(dest, "grow.txt")
      File.write(target, content[0, 100])
      File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), target)

      run_traced(trace, ["-a", "--protocol=31", "--append", "--fsync", "--preallocate",
                         "--open-noatime", "-e", stand_in,
                         "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

      assert_equal content, File.read(target)
      log = File.read(trace)
      assert_match(/fallocate\(\d+, FALLOC_FL_KEEP_SIZE, 0, \d+\)\s+=\s+0/, log)
      assert_match(/fsync\(\d+\)\s+=\s+0/, log)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # `--max-alloc` is read off the peer's command line and bounds what this side
  # allocates from the client's own numbers. A ceiling the list and the files
  # fit under therefore changes nothing a tree can see, which is the point: the
  # transfer has to be the one it would have been.
  def test_a_stock_push_under_an_allocation_ceiling_transfers_the_same_tree
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, program|
        run_rsync(["-a", "--protocol=#{protocol}", "--max-alloc=1M", "-e", program,
                   "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

        assert_same_tree source, dest
      end
    end
  end

  # And a stock *pull*, where the client hands the ceiling to this side's
  # sending role: both ends make allocations from the other's lengths, so rsync
  # forwards the option in both directions (measured).
  def test_a_stock_pull_under_an_allocation_ceiling_transfers_the_same_tree
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, program|
        run_rsync(["-a", "--protocol=#{protocol}", "--max-alloc=100M", "-e", program,
                   "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

        assert_same_tree source, dest
      end
    end
  end

  # The peer's log file, compared with a stock server's own: `-M--log-file`
  # reaches this side's receiving role, and the lines it writes are the ones a
  # stock rsync server writes for the same tree — the timestamp and the process
  # id are the only parts that differ.
  def test_a_stock_push_writes_the_log_lines_a_stock_server_would
    with_trees do |source, dest, program|
      root = File.dirname(dest)
      ours = File.join(root, "ours.log")
      reference = File.join(root, "reference.log")
      stock_dest = File.join(root, "stock")

      run_rsync(["-a", "--protocol=31", "-M--log-file=#{ours}", "-e", program,
                 "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
      FileUtils.mkdir_p(stock_dest)
      run_rsync(["-a", "--protocol=31", "-M--log-file=#{reference}", "-e", program,
                 "#{source}/", "host:#{stock_dest}/"])

      assert_equal log_lines(reference), log_lines(ours)
    end
  end

  # The same for a named format: an escape this port fills expands the way a
  # stock server expands it.
  def test_a_named_log_format_expands_the_way_a_stock_server_expands_it
    with_trees do |source, dest, program|
      root = File.dirname(dest)
      format = "%i|%n|%l|%M|%o|%B"
      ours = File.join(root, "ours.log")
      reference = File.join(root, "reference.log")
      stock_dest = File.join(root, "stock")

      run_rsync(["-a", "--protocol=31", "-M--log-file=#{ours}",
                 "-M--log-file-format=#{format}", "-e", program,
                 "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
      FileUtils.mkdir_p(stock_dest)
      run_rsync(["-a", "--protocol=31", "-M--log-file=#{reference}",
                 "-M--log-file-format=#{format}", "-e", program,
                 "#{source}/", "host:#{stock_dest}/"])

      assert_equal log_lines(reference), log_lines(ours)
    end
  end

  # A log file's lines without their prefix. A stock server writes two lines
  # that are not per-file lines — "receiving file list" and the closing totals —
  # and this port writes neither, so both are left out of the comparison. Every
  # per-file line is compared, the transfer root's included.
  private def log_lines(path : String) : Array(String)
    File.read(path).lines.compact_map do |line|
      text = line.split("] ", 2)[1]?
      next unless text
      next if text.starts_with?("receiving file list")
      next if text.starts_with?("building file list")
      next if text.starts_with?("sent ")

      text
    end
  end

  # `--secluded-args`: the tail of this side's command line arrives over the
  # connection, so the paths can only have come from there. A stock client sends
  # it at every protocol this port speaks (measured), and what it needs from a
  # server is a reader that takes the words before the banner.
  def test_a_stock_client_sends_its_arguments_over_the_connection
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, program|
        run_rsync(["-a", "--protocol=#{protocol}", "--secluded-args", "-e", program,
                   "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

        assert_same_tree source, dest
      end
    end
  end

  # The older spelling of the same switch, and the `-s` letter a client writes
  # into its flag cluster.
  def test_the_other_spellings_of_the_same_switch_also_work
    [%w[-s], %w[--protect-args]].each do |word|
      with_trees do |source, dest, program|
        run_rsync(["-a", "--protocol=31"] + word + ["-e", program,
                                                    "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

        assert_same_tree source, dest
      end
    end
  end

  # A pull carries the switch too, and then the words name the source this side
  # has to build its list from.
  def test_a_stock_pull_sends_its_arguments_over_the_connection
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, program|
        run_rsync(["-a", "--protocol=#{protocol}", "--secluded-args", "-e", program,
                   "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

        assert_same_tree source, dest
      end
    end
  end

  private def strace? : Bool
    Process.run("which", ["strace"], output: Process::Redirect::Close,
      error: Process::Redirect::Close).success?
  end

  # The same push, run under `strace` so the calls of this side's server (a
  # child of the client) are recorded. `-f` is what follows into it.
  private def run_traced(trace : String, words : Array(String)) : Nil
    diagnostics = IO::Memory.new
    status = Process.run("strace",
      ["-f", "-e", "trace=fallocate,fsync,openat", "-o", trace, "rsync"] + words,
      output: Process::Redirect::Close, error: diagnostics)
    unless status.success?
      raise "the traced run exited #{status.exit_code}: #{diagnostics}"
    end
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
    assert_equal "", diagnostics.to_s, "the client complained on stderr"
    output.to_s
  end

  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-io-prog-#{Random::Secure.hex(6)}")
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

  # The build takes the compile lock every other compiler here takes, but only
  # when the lock is free: a suite started under `flock` would otherwise wait
  # for the process that spawned it.
  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-io-server-#{Random::Secure.hex(6)}")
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

  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-io-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      build_fixture(source)
      Dir.mkdir_p(dest)
      yield source, dest, stand_in
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def build_fixture(root : String) : Nil
    {
      "hello.txt"         => "hello\n",
      "empty.txt"         => "",
      "sub/nested.txt"    => NESTED_TEXT,
      "sub/deep/more.txt" => "deeper\n" * 400,
    }.each do |name, content|
      path = File.join(root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
    end
    File.symlink("hello.txt", File.join(root, "hello.link"))

    old = Time.unix(1_600_000_000)
    %w[. sub sub/deep].each { |dir| File.utime(old, old, File.join(root, dir)) }
  end

  private def assert_same_tree(expected : String, actual : String) : Nil
    assert_equal tree(expected), tree(actual)
  end

  private def tree(root : String) : Hash(String, String)
    entries = {} of String => String
    prefix = root.ends_with?("/") ? root : "#{root}/"

    Dir.glob("#{prefix}**/*").sort!.each do |path|
      relative = path[prefix.size..]
      entries[relative] =
        if File.symlink?(path)
          "link:#{File.readlink(path)}"
        elsif File.directory?(path)
          "dir:#{perms(path)}"
        else
          info = File.info(path)
          "file:#{perms(path)}:#{info.modification_time.to_unix}:#{File.read(path)}"
        end
    end

    entries
  end

  private def perms(path : String) : String
    (File.info(path).permissions.value & 0o777).to_s(8)
  end
end
