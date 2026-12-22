require "./spec_helper"
require "file_utils"

# The `--stats` block a transfer prints, against stock rsync 3.5.0 run live.
# A transfer with this port on one side is compared line for line with the
# same transfer run by stock rsync alone: the same lines in the same order,
# with the same counts by kind, created names and deletions. The file-list
# times, the wire byte counts and the list size differ from stock's and are
# not compared, so each of those lines is reduced to its name.
class StatsStockTest < Minitest::Test
  # The protocol the comparisons run at: the newest that stock rsync 3.5.0
  # speaks, where every line of the block is printed.
  PROTOCOL = 31

  # Fixed file times on both sides, so no count depends on the clock.
  FIXED = Time.unix(1_600_000_000)

  # The lines of the block a transfer printed, from `Number of files` to the
  # blank line that ends it, with the values that legitimately differ reduced.
  def block_of(text : String) : Array(String)
    lines = text.lines
    start = lines.index(&.starts_with?("Number of files:"))
    raise "no --stats block in #{text.inspect}" unless start

    lines[start..].take_while { |line| !line.empty? }.map { |line| reduce(line) }
  end

  def reduce(line : String) : String
    case line
    when .starts_with?("File list size:")            then "File list size: N"
    when .starts_with?("File list generation time:") then "File list generation time: T"
    when .starts_with?("File list transfer time:")   then "File list transfer time: T"
    when .starts_with?("Total bytes sent:")          then "Total bytes sent: N"
    when .starts_with?("Total bytes received:")      then "Total bytes received: N"
    else                                                  line
    end
  end

  # A tree with every kind of entry the block counts, with fixed times: two
  # directories, four regular files, a hard link, two symbolic links and a fifo.
  def build_tree(root : String) : Nil
    Dir.mkdir_p(File.join(root, "sub", "deep"))
    File.write(File.join(root, "hello.txt"), "hello\n")
    File.write(File.join(root, "sub", "nested.txt"), "n" * 2000)
    File.write(File.join(root, "sub", "deep", "more.txt"), "m" * 3000)
    File.write(File.join(root, "empty.txt"), "")
    File.link(File.join(root, "hello.txt"), File.join(root, "hard.txt"))
    File.symlink("hello.txt", File.join(root, "hello.link"))
    File.symlink("../hello.txt", File.join(root, "sub", "up.link"))
    Process.run("mkfifo", [File.join(root, "pipe")]).success? || raise "mkfifo failed"

    [
      File.join(root, "hello.txt"), File.join(root, "sub", "nested.txt"),
      File.join(root, "sub", "deep", "more.txt"), File.join(root, "empty.txt"),
      File.join(root, "hard.txt"), File.join(root, "pipe"),
    ].each { |path| File.utime(FIXED, FIXED, path) }
    [File.join(root, "sub", "deep"), File.join(root, "sub"), root].each do |dir|
      File.utime(FIXED, FIXED, dir)
    end
  end

  # What a destination held before the run: names to delete, and a copy of a
  # file with another time, which the delta algorithm matches whole.
  def populate_dest(dest : String) : Nil
    Dir.mkdir_p(File.join(dest, "old", "dir"))
    File.write(File.join(dest, "old", "dir", "x"), "x")
    File.write(File.join(dest, "extra.txt"), "extra")
    File.write(File.join(dest, "hello.txt"), "hello\n")
    File.utime(FIXED - 1.day, FIXED - 1.day, File.join(dest, "hello.txt"))
    File.symlink("nowhere", File.join(dest, "stale.link"))
  end

  def stock(args : Array(String)) : String
    output = IO::Memory.new
    status = Process.run("rsync", args, output: output, error: STDERR)
    assert status.success?, "stock rsync #{args.inspect} exited #{status.exit_code}"
    output.to_s
  end

  def options(del : OpenRsyncCrystalCore::DeleteMode = OpenRsyncCrystalCore::DeleteMode::None,
              dry_run : OpenRsyncCrystalCore::DryRun = OpenRsyncCrystalCore::DryRun::Disabled)
    OpenRsyncCrystalCore::Options.new(
      recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, specials: true, devices: true, del: del,
      dry_run: dry_run)
  end

  # Runs this port as the client receiver of a stock sender, and returns the
  # counters the receiver kept.
  def port_pull(source : String, dest : String,
                opts : OpenRsyncCrystalCore::Options,
                progress : IO? = nil, chunked : Bool = false) : OpenRsyncCrystalCore::TransferStats
    captured = [] of OpenRsyncCrystalCore::TransferStats
    argv = OpenRsyncCrystalCore::ServerArgs.build(opts, :receiver,
      sources: ["#{source}/"], protocol: PROTOCOL, inc_recurse: chunked)
    run_client(argv, PROTOCOL, chunked) do |session|
      receiver = OpenRsyncCrystalCore::Receiver.new(session, opts, dest, sources: ["#{source}/"])
      receiver.progress = OpenRsyncCrystalCore::Progress.new(progress) if progress
      receiver.run
      captured << receiver.stats
    end
    captured.first
  end

  # Runs this port as the client sender of a stock receiver.
  def port_push(source : String, dest : String,
                opts : OpenRsyncCrystalCore::Options,
                progress : IO? = nil, chunked : Bool = false) : OpenRsyncCrystalCore::TransferStats
    captured = [] of OpenRsyncCrystalCore::TransferStats
    argv = OpenRsyncCrystalCore::ServerArgs.build(opts, :sender,
      sink: dest, protocol: PROTOCOL, inc_recurse: chunked)
    run_client(argv, PROTOCOL, chunked) do |session|
      sender = OpenRsyncCrystalCore::Sender.new(session, opts, ["#{source}/"])
      sender.progress = OpenRsyncCrystalCore::Progress.new(progress) if progress
      sender.run
      captured << sender.stats
    end
    captured.first
  end

  private def run_client(argv : Array(String), protocol : Int32, chunked : Bool, &) : Nil
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol, inc_recurse_requested: chunked)
    OpenRsyncCrystalCore::Handshake.client(session)
    yield session
    child.close_write
    stderr = child.stderr.gets_to_end
    status = child.wait(30.seconds)
    assert_equal 0, status, "rsync exited #{status}: #{stderr}"
    assert_equal "", stderr
  end

  def with_dirs(&)
    root = File.join(Dir.tempdir, "openrsync-stats-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    build_tree(source)
    begin
      yield root, source
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The stock block of `rsync -a --stats OPTS SOURCE/ DEST/` run locally,
  # with the delta algorithm a local copy leaves out by default.
  def stock_block(source : String, dest : String, extra : Array(String)) : Array(String)
    block_of(stock(["-a", "--no-whole-file", "--stats", *extra, "#{source}/", "#{dest}/"]))
  end

  def test_a_pull_into_an_empty_directory_prints_the_stock_block
    with_dirs do |root, source|
      dest = File.join(root, "pull")
      Dir.mkdir(dest)
      stats = port_pull(source, dest, options)
      report = IO::Memory.new
      stats.report(report)

      stock_dest = File.join(root, "stock")
      Dir.mkdir(stock_dest)
      assert_equal stock_block(source, stock_dest, [] of String), block_of(report.to_s)
    end
  end

  def test_a_push_into_an_empty_directory_prints_the_stock_block
    with_dirs do |root, source|
      dest = File.join(root, "push")
      Dir.mkdir(dest)
      stats = port_push(source, dest, options)
      report = IO::Memory.new
      stats.report(report)

      stock_dest = File.join(root, "stock")
      Dir.mkdir(stock_dest)
      assert_equal stock_block(source, stock_dest, [] of String), block_of(report.to_s)
    end
  end

  def test_a_pull_with_delete_counts_each_kind_it_removed
    with_dirs do |root, source|
      dest = File.join(root, "pull")
      populate_dest(dest)
      stats = port_pull(source, dest,
        options(del: OpenRsyncCrystalCore::DeleteMode::During))
      report = IO::Memory.new
      stats.report(report)

      stock_dest = File.join(root, "stock")
      populate_dest(stock_dest)
      expected = stock_block(source, stock_dest, ["--delete"])
      assert_equal expected, block_of(report.to_s)
      assert expected.includes?("Number of deleted files: 5 (reg: 2, dir: 2, link: 1)")
    end
  end

  def test_a_push_with_delete_counts_each_kind_it_removed
    with_dirs do |root, source|
      dest = File.join(root, "push")
      populate_dest(dest)
      stats = port_push(source, dest,
        options(del: OpenRsyncCrystalCore::DeleteMode::During))
      report = IO::Memory.new
      stats.report(report)

      stock_dest = File.join(root, "stock")
      populate_dest(stock_dest)
      assert_equal stock_block(source, stock_dest, ["--delete"]), block_of(report.to_s)
    end
  end

  def test_a_dry_run_prints_what_a_real_run_would_have_moved
    with_dirs do |root, source|
      pull = File.join(root, "pull")
      Dir.mkdir(pull)
      populate_dest(pull)
      stats = port_pull(source, pull,
        options(del: OpenRsyncCrystalCore::DeleteMode::During,
          dry_run: OpenRsyncCrystalCore::DryRun::Full))
      report = IO::Memory.new
      stats.report(report)
      assert File.file?(File.join(pull, "extra.txt")), "a dry run removed a file"
      assert File.file?(File.join(pull, "old", "dir", "x")), "a dry run removed a file"

      stock_dest = File.join(root, "stock")
      populate_dest(stock_dest)
      assert_equal stock_block(source, stock_dest, ["--delete", "-n"]), block_of(report.to_s)
    end
  end

  # The library's own server entry point as a program, for `--rsync-path`.
  private def build_server(root : String) : String
    binary = File.join(root, "rsync-server")
    output = IO::Memory.new
    status = Process.run("crystal",
      ["build", File.expand_path("support/rsync_server.cr", __DIR__), "-o", binary],
      output: output, error: output, chdir: File.expand_path("..", __DIR__))
    raise "cannot build the server: #{output}" unless status.success?

    binary
  end

  # A stock client prints the deletion count its server echoes.
  def test_a_stock_client_learns_its_deletions_from_this_server
    with_dirs do |root, source|
      server_binary = build_server(root)
      stand_in = File.join(root, "stand-in-ssh")
      File.write(stand_in, "#!/bin/sh\nshift\nexec sh -c \"$*\"\n")
      File.chmod(stand_in, 0o755)
      ["--delete-before", "--delete-during", "--delete-delay", "--delete-after"].each do |timing|
        blocks = [nil, server_binary].map do |server|
          dest = File.join(root, "pull#{timing}#{server ? "-port" : "-stock"}")
          populate_dest(dest)
          extra = server ? ["--rsync-path=#{server}"] : [] of String
          block_of(stock(["-a", "--stats", "--protocol=31", timing, "-e", stand_in, *extra,
                          "h:#{source}/", "#{dest}/"]))
        end
        assert_equal blocks[0], blocks[1], timing
        assert_includes blocks[1], "Number of deleted files: 5 (reg: 2, dir: 2, link: 1)"
      end
    end
  end

  def remaining_in(text : String) : Array(String)
    text.scan(/(?:to|ir)-chk=[0-9\-]+\/[0-9]+/).map(&.[0])
  end

  # What is left to check is counted by position in the list. A chunked list's
  # wire indexes have a gap at every chunk, so several directories tell the two
  # apart.
  def test_the_entries_left_match_stock_over_several_directories
    root = File.join(Dir.tempdir, "openrsync-progress-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    4.times do |dir|
      Dir.mkdir_p(File.join(source, "d#{dir}"))
      3.times { |file| File.write(File.join(source, "d#{dir}", "f#{file}"), "x#{dir}#{file}\n") }
    end
    begin
      [true, false].each do |chunked|
        flag = chunked ? "--inc-recursive" : "--no-inc-recursive"
        expected = remaining_in(stock(["-a", "--progress", flag, "#{source}/",
                                       "#{File.join(root, "stock#{flag}")}/"]))
        assert_equal 12, expected.size
        [true, false].each do |push|
          dest = File.join(root, "port#{flag}#{push}")
          Dir.mkdir(dest)
          lines = IO::Memory.new
          push ? port_push(source, dest, options, lines, chunked) : port_pull(source, dest, options, lines, chunked)
          assert_equal expected, remaining_in(lines.to_s), "#{flag} push=#{push}"
        end
      end
    ensure
      FileUtils.rm_rf(root)
    end
  end
end
