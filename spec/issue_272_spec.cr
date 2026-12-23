require "./spec_helper"
require "file_utils"

# Issue 272: under `-W` the receiver sends no block sums, so the sender sends
# the whole file (stock 3.5.0 totals read `matches=0`, `Matched data: 0`). The
# push is against stock's own client with this side's server, and the pull is
# this side's receiver against a stock sender. The other lines of the issue
# are measured in AGENTS.md; this spec holds the transfer to stock's counts.
class Issue272WholeFileTest < Minitest::Test
  include OpenRsyncCrystalCore

  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  OLD = Time.unix(1_600_000_000)

  # The sink's copy is stamped apart from the source, or the run calls it up to date.
  STALE = Time.unix(1_600_003_600)

  TRANSFER_TIMEOUT = 2.minutes

  @@server : String?
  @@stand_in : String?

  # The file the sink holds is the source with ten bytes changed, so a delta
  # would match nearly every block and a whole-file offer matches none.
  private def fixtures : {Bytes, Bytes}
    source = Random.new(272).random_bytes(40_000)
    sink = source.dup
    "XXXXXXXXXX".to_slice.copy_to(sink[1_000, 10])
    {sink, source}
  end

  # A stock client pushes into this side's server. Stock's own totals say
  # what the sender sent: nothing matched, and the file as literal bytes.
  def test_a_whole_file_push_sends_the_whole_file
    sink, source = fixtures
    [27, 31].each do |protocol|
      [[] of String, ["--inplace"], ["--partial"]].each do |extra|
        label = "protocol #{protocol}, #{extra.join(" ")}"
        with_dirs(sink, source) do |_root, src, dst|
          output = run_stock(["-a", "-W", "--stats", "--protocol=#{protocol}"] + extra +
                             ["-e", stand_in, "--rsync-path=#{server_binary}",
                              "#{src}/", "host:#{dst}/"])
          matched, literal = stats_of(output)
          assert_equal 0_i64, matched, "matched bytes: #{label}"
          assert_equal source.size.to_i64, literal, "literal bytes: #{label}"
          assert_equal source, File.read(File.join(dst, "f")).to_slice, "tree: #{label}"
        end
      end
    end
  end

  # Without `-W` the same push matches most blocks, which shows the basis is
  # really there for the whole-file run to ignore.
  def test_the_same_push_without_whole_file_matches_blocks
    sink, source = fixtures
    with_dirs(sink, source) do |_root, src, dst|
      output = run_stock(["-a", "--no-whole-file", "--stats", "--protocol=31",
                          "-e", stand_in, "--rsync-path=#{server_binary}",
                          "#{src}/", "host:#{dst}/"])
      matched, _literal = stats_of(output)
      assert matched > 30_000, "a delta should match most of the file (matched #{matched})"
      assert_equal source, File.read(File.join(dst, "f")).to_slice
    end
  end

  # At -vv the receiving server names what its deletion protects, as stock's
  # generator does, and keeps the name; a removal it does not protect goes.
  def test_a_protected_name_is_told_at_verbose_two_on_a_push
    sink, source = fixtures
    [27, 31].each do |protocol|
      with_dirs(sink, source) do |_root, src, dst|
        File.write(File.join(dst, "keep"), "kept\n")
        File.write(File.join(dst, "stale"), "stale\n")
        output = run_stock(["-avv", "--delete", "--filter=P keep", "--protocol=#{protocol}",
                            "-e", stand_in, "--rsync-path=#{server_binary}",
                            "#{src}/", "host:#{dst}/"])
        assert_includes output, "[generator] protecting file keep because of pattern keep",
          "protecting line at protocol #{protocol}"
        assert File.exists?(File.join(dst, "keep")), "keep is kept at protocol #{protocol}"
        refute File.exists?(File.join(dst, "stale")), "stale goes at protocol #{protocol}"
      end
    end
  end

  # A name the sink's own rule file protects and the delivered one does not stays
  # under `--delete-after`, whatever the verbosity: telling a protected name must
  # not make it one the scan at the start would have removed.
  def test_verbosity_does_not_change_what_a_late_removal_takes
    sink, source = fixtures
    ["-a", "-av", "-avv"].each do |flags|
      with_dirs(sink, source) do |_root, src, dst|
        File.write(File.join(src, ".rf"), "- other\n")
        File.write(File.join(dst, ".rf"), "P precious\n")
        File.touch(File.join(dst, ".rf"), STALE)
        File.write(File.join(dst, "precious"), "kept\n")
        File.write(File.join(dst, "stale"), "stale\n")
        run_stock([flags, "--delete-after", "--filter=dir-merge .rf", "--protocol=31",
                   "-e", stand_in, "--rsync-path=#{server_binary}", "#{src}/", "host:#{dst}/"])
        assert File.exists?(File.join(dst, "precious")), "precious is kept with #{flags}"
        refute File.exists?(File.join(dst, "stale")), "stale goes with #{flags}"
      end
    end
  end

  # Under -b a removal leaves a backed-up copy behind, so the directories above
  # it stay: stock names a directory below the top that holds a directory it
  # left a second time, and the top once (measured with rsync 3.5.0).
  def test_a_backed_up_tree_names_its_kept_directories_as_stock_does
    sink, source = fixtures
    with_dirs(sink, source) do |_root, src, dst|
      Dir.mkdir_p(File.join(dst, "top", "keepd", "q"))
      File.write(File.join(dst, "top", "keepd", "q", "f"), "stale\n")
      output = run_stock(["-avv", "--delete", "-b", "--filter=P keep", "--protocol=31",
                          "-e", stand_in, "--rsync-path=#{server_binary}",
                          "#{src}/", "host:#{dst}/"])
      assert_equal 2, output.scan("cannot delete non-empty directory: top/keepd\n").size,
        "top/keepd is named twice"
      assert_equal 1, output.scan("cannot delete non-empty directory: top\n").size,
        "top is named once"
    end
  end

  # Stock tells the protected names of a directory before anything under it is
  # deleted, so those lines come first and the deletions keep their order.
  def test_a_protected_name_is_told_before_its_directory_is_deleted_from
    sink, source = fixtures
    with_dirs(sink, source) do |_root, src, dst|
      Dir.mkdir_p(File.join(dst, "d"))
      File.write(File.join(dst, "d", "keep"), "kept\n")
      File.write(File.join(dst, "d", "z"), "gone\n")
      File.write(File.join(dst, "d", "a"), "gone\n")
      output = run_stock(["-avv", "--delete", "--filter=P keep", "--protocol=31",
                          "-e", stand_in, "--rsync-path=#{server_binary}",
                          "#{src}/", "host:#{dst}/"])
      protecting = output.index("[generator] protecting file d/keep because of pattern keep") || -1
      deleting = output.index("deleting d/z") || -1
      assert(0 <= protecting && protecting < deleting, "the protecting line comes before d's deletions")
      assert_includes output, "deleting d/a\n"
    end
  end

  # Below protocol 29 a receiver names a hard link it made as `NAME => LEADER`
  # under -i too, after the item lines (measured with rsync 3.5.0 at 27).
  def test_a_made_hard_link_is_named_under_itemize_at_protocol_27
    sink, source = fixtures
    with_dirs(sink, source) do |_root, src, dst|
      File.write(File.join(src, "ha"), "shared\n")
      File.link(File.join(src, "ha"), File.join(src, "hb"))
      output = run_stock(["-aHvvi", "--protocol=27",
                          "-e", stand_in, "--rsync-path=#{server_binary}",
                          "#{src}/", "host:#{dst}/"])
      assert_includes output.lines, "ha => hb"
      leader = OpenRsyncCrystalCore::FileIdentity.of(File.join(dst, "ha"))
      follower = OpenRsyncCrystalCore::FileIdentity.of(File.join(dst, "hb"))
      assert_equal leader, follower, "the follower is linked to its leader"
    end
  end

  # Stock says an absolute --relative source as given, its leading slash kept,
  # where the name it matches has none (measured with rsync 3.5.0).
  def test_a_hidden_name_under_an_absolute_relative_source_keeps_its_slash
    sink, source = fixtures
    with_dirs(sink, source) do |_root, src, dst|
      Dir.mkdir_p(File.join(src, "a"))
      File.write(File.join(src, "a", "f.o"), "object\n")
      output = run_stock(["-avvR", "--exclude=*.o", "--protocol=31",
                          "-e", stand_in, "--rsync-path=#{server_binary}",
                          "host:#{File.join(src, "a")}", "#{dst}/."])
      assert_includes output, "[sender] hiding file #{File.join(src, "a", "f.o")} because of pattern *.o",
        "the path is said with its leading slash"
      refute File.exists?(File.join(dst, "a", "f.o")), "f.o is hidden"
    end
  end

  # A --files-from list that reaches a directory twice tells the names it hides
  # once, as stock does under incremental recursion (measured with rsync 3.5.0).
  def test_a_files_from_list_reaching_a_directory_twice_tells_its_hidden_names_once
    sink, source = fixtures
    with_dirs(sink, source) do |root, src, dst|
      Dir.mkdir_p(File.join(src, "a"))
      File.write(File.join(src, "a", "f.o"), "object\n")
      list = File.join(root, "list")
      File.write(list, ".\na/\n")
      output = run_stock(["-avv", "-r", "--exclude=*.o", "--files-from=#{list}", "--protocol=31",
                          "-e", stand_in, "--rsync-path=#{server_binary}",
                          "host:#{src}/", "#{dst}/."])
      assert_equal 1, output.scan("hiding file a/f.o because of pattern *.o").size,
        "a/f.o is told once"
    end
  end

  # Under -b a receiving server says each copy it makes at -vv, before the
  # removal's own line, as stock does (measured with rsync 3.5.0 at 27 to 31).
  def test_a_backup_copy_is_said_before_its_removal
    sink, source = fixtures
    with_dirs(sink, source) do |_root, src, dst|
      Dir.mkdir_p(File.join(dst, "d"))
      File.write(File.join(dst, "d", "g"), "old\n")
      output = run_stock(["-avv", "--delete", "-b", "--protocol=31",
                          "-e", stand_in, "--rsync-path=#{server_binary}",
                          "#{src}/", "host:#{dst}/"])
      copied = output.index("backed up d/g to d/g~\n") || -1
      removed = output.index("deleting d/g\n") || -1
      assert(0 <= copied && copied < removed, "the copy is said before the removal")
      assert File.exists?(File.join(dst, "d", "g~")), "the copy is made"
    end
  end

  # `-vv` names the pass of each listed directory of a before- or after-run by
  # the directory's own name, in the list's order, and tells its removals after
  # that name (stock with rsync 3.5.0 as a push at 31: `deleting in d`, then
  # `deleting in e`), not `deleting in .` for the whole run.
  def test_a_listed_directory_is_named_in_its_deleting_line
    sink, source = fixtures
    with_dirs(sink, source) do |_root, src, dst|
      Dir.mkdir_p(File.join(src, "d"))
      Dir.mkdir_p(File.join(src, "e"))
      File.write(File.join(src, "d", "a"), "a\n")
      File.write(File.join(src, "e", "c"), "c\n")
      Dir.mkdir_p(File.join(dst, "d"))
      Dir.mkdir_p(File.join(dst, "e"))
      File.write(File.join(dst, "d", "z"), "z\n")
      File.write(File.join(dst, "e", "k"), "k\n")
      output = run_stock(["-avv", "--delete-after", "--protocol=31",
                          "-e", stand_in, "--rsync-path=#{server_binary}",
                          "#{src}/d", "#{src}/e", "host:#{dst}/"])
      first = output.index("deleting in d\n") || -1
      removed_d = output.index("deleting d/z\n") || -1
      second = output.index("deleting in e\n") || -1
      removed_e = output.index("deleting e/k\n") || -1
      assert(0 <= first && first < removed_d && removed_d < second && second < removed_e,
        "each listed directory's line comes before its own removals")
      refute_includes output, "deleting in .\n", "the run names no `.` pass"
    end
  end

  # At `-vv` a receiving server names the `--backup-dir` it uses before any file
  # line: `(new) backup_dir is NAME` when the directory is not there yet, and
  # without `(new)` when it is, with the trailing slash dropped (stock with
  # rsync 3.5.0, push at 27 and 31). `-v` names none of it.
  def test_a_backup_dir_is_named_before_the_file_lines
    sink, source = fixtures
    [27, 31].each do |protocol|
      with_dirs(sink, source) do |_root, src, dst|
        File.write(File.join(src, "keep"), "new\n")
        File.write(File.join(dst, "keep"), "old\n")
        output = run_stock(["-avv", "--backup-dir=bk/", "--protocol=#{protocol}",
                            "-e", stand_in, "--rsync-path=#{server_binary}",
                            "#{src}/", "host:#{dst}/"])
        named = output.index("(new) backup_dir is bk\n") || -1
        file = output.index("keep") || -1
        assert(0 <= named && named < file, "the directory is named first at protocol #{protocol}")
      end
      with_dirs(sink, source) do |_root, src, dst|
        Dir.mkdir_p(File.join(dst, "bk"))
        File.write(File.join(src, "keep"), "new\n")
        File.write(File.join(dst, "keep"), "old\n")
        output = run_stock(["-avv", "--backup-dir=bk", "--protocol=#{protocol}",
                            "-e", stand_in, "--rsync-path=#{server_binary}",
                            "#{src}/", "host:#{dst}/"])
        assert_includes output, "backup_dir is bk\n", "an existing directory is named"
        refute_includes output, "(new) backup_dir", "an existing directory is not new"
      end
      with_dirs(sink, source) do |_root, src, dst|
        File.write(File.join(src, "keep"), "new\n")
        output = run_stock(["-av", "--backup-dir=bk", "--protocol=#{protocol}",
                            "-e", stand_in, "--rsync-path=#{server_binary}",
                            "#{src}/", "host:#{dst}/"])
        refute_includes output, "backup_dir", "-v names no backup directory"
      end
    end
  end

  # A directory that takes a file's place is told at `-vv` with the copy the
  # receiving server makes of the file, `backed up x to x~` under `-b`, before
  # the directory's own line (stock with rsync 3.5.0, push at 31).
  def test_a_directory_over_a_file_says_its_copy_first
    sink, source = fixtures
    with_dirs(sink, source) do |_root, src, dst|
      Dir.mkdir_p(File.join(src, "x"))
      File.write(File.join(src, "x", "k"), "k\n")
      File.write(File.join(dst, "x"), "old\n")
      output = run_stock(["-avv", "-b", "--protocol=31",
                          "-e", stand_in, "--rsync-path=#{server_binary}",
                          "#{src}/", "host:#{dst}/"])
      copied = output.index("backed up x to x~\n") || -1
      named = output.index("x/\n") || -1
      assert(0 <= copied && copied < named, "the copy is said before the directory's line")
      assert File.exists?(File.join(dst, "x~")), "the copy is made"
    end
  end

  # A dry run says the copy a real run would make of each name it replaces, as
  # stock does, and makes none: a directory over a file, a file over a link and
  # a link over a file, under `-b` at 27 and 31 (measured with rsync 3.5.0).
  def test_a_dry_run_says_the_copy_a_real_run_would_make
    sink, source = fixtures
    [27, 31].each do |protocol|
      with_dirs(sink, source) do |_root, src, dst|
        Dir.mkdir_p(File.join(src, "x"))
        File.write(File.join(src, "x", "k"), "k\n")
        File.write(File.join(src, "y"), "new\n")
        File.symlink("t", File.join(src, "z"))
        File.write(File.join(dst, "x"), "old\n")
        File.write(File.join(dst, "z"), "old\n")
        File.symlink("nowhere", File.join(dst, "y"))
        output = run_stock(["-avvn", "-b", "--protocol=#{protocol}",
                            "-e", stand_in, "--rsync-path=#{server_binary}",
                            "#{src}/", "host:#{dst}/"])
        copied = output.index("backed up x to x~\n") || -1
        named = output.index("x/\n") || -1
        assert(0 <= copied && copied < named, "a dry run says the copy first at #{protocol}")
        assert_includes output, "backed up y to y~\n", "a file over a link at #{protocol}"
        assert_includes output, "backed up z to z~\n", "a link over a file at #{protocol}"
        assert_equal "old\n", File.read(File.join(dst, "x")), "nothing is copied at #{protocol}"
        refute File.exists?(File.join(dst, "x~")), "no copy is made at #{protocol}"
        refute File.symlink?(File.join(dst, "y~")), "no copy is made at #{protocol}"
      end
    end
  end

  # A dry run of a directory over a file under `--backup-dir` says the copy
  # twice when the session uses incremental recursion (stock 3.5.0, push at 31),
  # and once with `--no-inc-recursive`. The `(new) backup_dir` line comes before
  # the delta line in both.
  def test_a_dry_run_copy_count_follows_incremental_recursion
    sink, source = fixtures
    {[] of String => 2, ["--no-inc-recursive"] => 1}.each do |extra, copies|
      with_dirs(sink, source) do |_root, src, dst|
        Dir.mkdir_p(File.join(src, "x"))
        File.write(File.join(src, "x", "k"), "k\n")
        File.write(File.join(dst, "x"), "old\n")
        output = run_stock(["-avvn", "--backup-dir=bk", "--protocol=31"] + extra +
                           ["-e", stand_in, "--rsync-path=#{server_binary}",
                            "#{src}/", "host:#{dst}/"])
        assert_equal copies, output.scan("backed up x to bk/x\n").size,
          "copies said with #{extra.join(" ")}"
        named = output.index("backup_dir is bk\n") || -1
        delta = output.index("delta-transmission enabled\n") || -1
        assert(0 <= named && named < delta, "backup_dir is named before the delta line")
        assert File.exists?(File.join(dst, "x")), "a dry run keeps the name"
      end
    end
  end

  # A directory over a symlink that leads to itself: the names below it cannot
  # be looked at, which is no failure of a dry run (stock exits 0; issue 279).
  def test_a_dry_run_over_a_looping_link_is_no_failure
    sink, source = fixtures
    [["-ain"], ["-avvn", "-b"], ["-avvn", "--backup-dir=bk"], ["-avvn", "-b", "-K"]].each do |options|
      [27, 29, 31].each do |protocol|
        with_dirs(sink, source) do |_root, src, dst|
          Dir.mkdir_p(File.join(src, "x", "in"))
          File.write(File.join(src, "x", "k"), "k\n")
          File.write(File.join(src, "x", "in", "m"), "m\n")
          File.symlink("x", File.join(dst, "x"))
          output = run_stock(options + ["--protocol=#{protocol}", "-e", stand_in,
                                        "--rsync-path=#{server_binary}", "#{src}/", "host:#{dst}/"])
          refute_includes output, "failed to stat", "#{options} at #{protocol}"
          assert File.symlink?(File.join(dst, "x")), "a dry run keeps the link"
        end
      end
    end
  end

  # At -vv a sending server tells what its rules hide from a pull, as stock's
  # sender does, and the name is not sent.
  def test_a_hidden_name_is_told_at_verbose_two_on_a_pull
    sink, source = fixtures
    [27, 31].each do |protocol|
      with_dirs(sink, source) do |_root, src, dst|
        File.write(File.join(src, "keep"), "kept\n")
        output = run_stock(["-avv", "--exclude=keep", "--protocol=#{protocol}",
                            "-e", stand_in, "--rsync-path=#{server_binary}",
                            "host:#{src}/", "#{dst}/"])
        assert_includes output, "[sender] hiding file keep because of pattern keep",
          "hiding line at protocol #{protocol}"
        refute File.exists?(File.join(dst, "keep")), "keep is hidden at protocol #{protocol}"
      end
    end
  end

  # This side's receiver under `-W` takes the whole file from a stock sender
  # and leaves the sink's copy with the source's bytes.
  def test_a_whole_file_pull_lands_the_source
    sink, source = fixtures
    [27, 31].each do |protocol|
      with_dirs(sink, source) do |_root, src, dst|
        options = Options.new(recursive: true, preserve_times: true, preserve_perms: true,
          whole_file: true)
        pull(options, src, dst, protocol)
        assert_equal source, File.read(File.join(dst, "f")).to_slice, "protocol #{protocol}"
      end
    end
  end

  # Matched and literal bytes from stock's client `--stats`.
  private def stats_of(output : String) : {Int64, Int64}
    matched = output.match!(/Matched data: ([\d,]+) bytes/)[1].delete(',').to_i64
    literal = output.match!(/Literal data: ([\d,]+) bytes/)[1].delete(',').to_i64
    {matched, literal}
  end

  private def run_stock(argv : Array(String)) : String
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("timeout", ["110", "rsync"] + argv, output: output, error: diagnostics)
    status = process.wait
    raise Error.new("rsync exited #{status.exit_code}: #{output}\n#{diagnostics}") unless status.success?

    output.to_s
  end

  # This side's receiving role against a stock sender.
  private def pull(options : Options, source : String, dest : String, protocol : Int32) : Nil
    argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"], protocol: protocol)
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol)
      Handshake.client(session)
      receiver = Receiver.new(session, options, dest, sources: ["#{source}/"])
      finished = Channel(Exception?).new(1)
      spawn do
        error = nil
        begin
          receiver.run
        rescue ex
          error = ex
        end
        finished.send(error)
      end
      select
      when result = finished.receive
        raise result if result
      when timeout(TRANSFER_TIMEOUT)
        child.terminate
        raise Error.new("the pull did not finish")
      end
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
    ensure
      child.close
    end
  end

  private def with_dirs(sink : Bytes, source : Bytes, &)
    root = File.join(Dir.tempdir, "openrsync-issue272-#{Random::Secure.hex(6)}")
    src = File.join(root, "src")
    dst = File.join(root, "dst")
    begin
      Dir.mkdir_p(src)
      Dir.mkdir_p(dst)
      File.write(File.join(src, "f"), source)
      File.utime(OLD, OLD, File.join(src, "f"))
      File.write(File.join(dst, "f"), sink)
      File.utime(STALE, STALE, File.join(dst, "f"))
      yield root, src, dst
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-issue272-prog-#{Random::Secure.hex(6)}")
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
    root = File.join(Dir.tempdir, "openrsync-issue272-server-#{Random::Secure.hex(6)}")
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
