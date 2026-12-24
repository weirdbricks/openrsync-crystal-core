require "./spec_helper"
require "file_utils"
require "./support/shape_runner"

# One local failure about one entry, against a *stock rsync 3.5.0*: the failing
# shapes have to leave the same tree and the same verdict (the exit status 23,
# or 0 where stock sees nothing wrong) as stock-to-stock, with this port as the
# pulling client and as the receiving server, with one list and with a chunked
# one, at protocols 27, 30 and 31.

# What the shape specs share: the three-way run and the tree comparison.
class InteropLocalErrorsTest < Minitest::Test
  include ShapeRunner

  def test_a_local_failure_is_counted_and_the_run_carries_on
    run_shapes(local_error_shapes)
  end

  # A delayed-update rename that failed leaves the hard-link follower alone
  # instead of linking it to the stale leader bytes (issue 85).
  def test_a_failed_delay_update_leader_rename_leaves_the_follower_alone
    run_shapes(delay_leader_shapes)
  end

  # More than one entry into an existing file is refused before any data is
  # asked for, with stock's status 3 (RERR_FILESELECT), and the file is left as
  # it was. Measured with stock 3.5.0: two files, or a directory, into a plain
  # file both give `ERROR: destination must be a directory when copying more
  # than 1 file` and exit 3.
  def test_several_sources_into_an_existing_file_are_refused_with_status_3
    root = File.join(Dir.tempdir, "openrsync-plain-dest-#{Random::Secure.hex(5)}")
    begin
      put(File.join(root, "source", "a.txt"), "a\n")
      put(File.join(root, "source", "b.txt"), "b\n")
      put(File.join(root, "dest"), "old\n")

      error = assert_raises(DestinationNotDirectory) do
        pull(Options.new, ["#{root}/source/a.txt", "#{root}/source/b.txt"],
          File.join(root, "dest"), 31, false)
      end

      assert_equal 3, error.exit_status
      assert_equal "old\n", File.read(File.join(root, "dest"))
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A failed --compare-dest removal is never confirmed as landed (issue 86).
  def test_a_failed_compare_dest_removal_keeps_the_source
    run_shapes(compare_removal_shapes)
  end

  # Stock keeps the mode of a link or a fifo for a file that lands on it
  # through a `--copy-dest` copy (a link's is 0777, so the file ends up
  # world-writable). This port gives that file the sender's mode under the umask
  # as it does everywhere else, which is a deliberate difference.
  def test_a_file_replacing_a_link_or_a_fifo_under_copy_dest_is_new
    previous = LibC.umask(0o022)
    REPLACED.each do |kind, make|
      next if kind == "an empty directory"

      root = File.join(Dir.tempdir, "openrsync-replaced-mode-#{Random::Secure.hex(5)}")
      begin
        Dir.mkdir_p(File.join(root, "source"))
        Dir.mkdir_p(File.join(root, "dest"))
        Dir.mkdir_p(File.join(root, "aux"))
        put(File.join(root, "source", "x"), "same\n", old: true)
        File.chmod(File.join(root, "source", "x"), 0o600)
        put(File.join(root, "aux", "x"), "same\n", old: true)
        File.chmod(File.join(root, "aux", "x"), 0o666)
        make.call(File.join(root, "dest", "x"))
        options = Options.new(recursive: true, preserve_times: true,
          basedir: [File.join(root, "aux")], alt_base_mode: BaseMode::Copy)
        assert_equal 0, pull(options, ["#{root}/source/"], "#{root}/dest/", 31, false), kind
        info = File.info(File.join(root, "dest", "x"), follow_symlinks: false)
        assert info.file?, kind
        assert_equal 0o600, info.permissions.value & 0o7777, kind
      ensure
        FileUtils.rm_rf(root)
      end
    end
  ensure
    LibC.umask(previous) if previous
  end

  # A directory this user may write into and does not own (the sticky socket
  # directories of a shared `/tmp`) cannot be given the sender's time: stock
  # counts that as one failed entry and ends in 23, and so must this port. The
  # sink is `/tmp` itself and the source holds only that directory, empty, so
  # nothing is written into it.
  def test_a_directory_whose_times_cannot_be_set_is_counted
    shared = "/tmp"
    name = [".font-unix", ".X11-unix", ".ICE-unix", ".XIM-unix"].find do |candidate|
      info = File.info?(File.join(shared, candidate), follow_symlinks: false)
      info && info.directory? && info.owner_id != LibC.getuid.to_s &&
        File::Info.writable?(File.join(shared, candidate))
    end
    return unless name

    PROTOCOLS.each do |protocol|
      {"control", "pull", "push"}.each do |mode|
        root = File.join(Dir.tempdir, "openrsync-utime-#{Random::Secure.hex(5)}")
        source = File.join(root, "source")
        program = File.join(root, "stand-in")
        begin
          Dir.mkdir_p(File.join(source, name))
          File.write(program, STAND_IN)
          File.chmod(program, 0o755)
          File.utime(Time.unix(1_000_000_000), Time.unix(1_000_000_000), File.join(source, name))
          status = case mode
                   when "control"
                     stock(["--protocol=#{protocol}", "-rt", "#{source}/", "#{shared}/"])
                   when "push"
                     stock(["--protocol=#{protocol}", "-rt", "-e", program,
                            "--rsync-path=#{server_binary}", "#{source}/", "host:#{shared}/"])
                   else
                     pull(Options.new(recursive: true, preserve_times: true),
                       ["#{source}/"], "#{shared}/", protocol, false)
                   end
          assert_equal PARTIAL, status, "#{mode} at protocol #{protocol}"
        ensure
          FileUtils.rm_rf(root)
        end
      end
    end
  end

  # --- what the receiver says -------------------------------------------------
  #
  # The receiver's own lines are what a stock client prints from its server: a
  # line stock sends as info goes to the client's stdout, one it sends as an
  # error to its stderr, and each is worded as stock words it, with no prefix
  # this port adds. Each push is a stock client to a stock server (the control)
  # and to this port's receiving server, and what each stream holds is compared,
  # with the exit status. Both run with --no-inc-recursive.

  # A tree with a symlink and a fifo where non-empty directories stand, and a
  # symlink and a fifo the options may not carry.
  private def build_make_way_tree(base : String) : Nil
    source = File.join(base, "s")
    dest = File.join(base, "d")
    Dir.mkdir_p(source)
    Dir.mkdir_p(dest)
    File.write(File.join(source, "a"), "a\n")
    File.symlink("target", File.join(source, "cs"))
    make_fifo(File.join(source, "cp"))
    make_fifo(File.join(source, "fskip"))
    Dir.mkdir_p(File.join(dest, "cs"))
    File.write(File.join(dest, "cs", "k"), "k\n")
    Dir.mkdir_p(File.join(dest, "cp"))
    File.write(File.join(dest, "cp", "k"), "k\n")
  end

  # A read-only directory the list does not carry, so nothing makes it writable,
  # with a directory, a file, a link and a fifo under it that cannot be made:
  # `mkdir`, `mkstemp`, `symlink` and `mknod` each fail once. Returns the list.
  private def build_read_only_tree(base : String) : String
    source = File.join(base, "s")
    dest = File.join(base, "d")
    Dir.mkdir_p(File.join(source, "ro", "sub"))
    File.write(File.join(source, "ro", "sub", "x"), "x\n")
    File.write(File.join(source, "ro", "f"), "f\n")
    File.symlink("t", File.join(source, "ro", "l"))
    make_fifo(File.join(source, "ro", "p"))
    Dir.mkdir_p(File.join(dest, "ro"))
    File.chmod(File.join(dest, "ro"), 0o555)
    list = File.join(base, "list")
    File.write(list, "ro/f\nro/sub\nro/sub/x\nro/l\nro/p\n")
    list
  end

  # `count` files under a read-only directory the list does not carry: each one's
  # temporary copy fails, so each is one line. Returns the list.
  private def build_many_failures_tree(base : String, count : Int32) : String
    source = File.join(base, "s")
    dest = File.join(base, "d")
    Dir.mkdir_p(File.join(source, "ro"))
    Dir.mkdir_p(File.join(dest, "ro"))
    File.chmod(File.join(dest, "ro"), 0o555)
    names = String.build do |io|
      count.times do |index|
        File.write(File.join(source, "ro", "f#{index + 1}"), "x\n")
        io << "ro/f" << (index + 1) << '\n'
      end
    end
    list = File.join(base, "list")
    File.write(list, names)
    list
  end

  private def make_fifo(path : String) : Nil
    raise "mkfifo #{path} failed" unless Process.run("mkfifo", [path]).success?
  end

  # A fresh tree for one run, kept in *trees* so the test can remove it.
  private def fresh_tree(trees : Array(String)) : String
    base = File.join(Dir.tempdir, "openrsync-says-#{Random::Secure.hex(5)}")
    Dir.mkdir_p(base)
    trees << base
    base
  end

  # One push of the tree under *base* by a stock client: its exit status, and the
  # lines it printed on stdout and on stderr (its own and its server's).
  private def pushed(base : String, options : Array(String), list : String?,
                     server : Bool) : {Int32, Array(String), Array(String)}
    argv = [*options, "--no-inc-recursive", "-e", stand_in]
    argv << "--rsync-path=#{server_binary}" if server
    argv << "--files-from=#{list}" if list
    argv.concat(["#{File.join(base, "s")}/", "host:#{File.join(base, "d")}/"])
    stdout_text = IO::Memory.new
    stderr_text = IO::Memory.new
    status = Process.new("timeout", ["60", "rsync", *argv], output: stdout_text,
      error: stderr_text).wait.exit_code
    {status, said_lines(stdout_text.to_s, base), said_lines(stderr_text.to_s, base)}
  end

  # The lines a run printed, sorted (the order a stock client's two processes
  # interleave them is not compared, as the itemized lines are not), with the
  # tree's root named ROOT and a temporary file's name taken out: stock's and
  # this port's temporary names differ.
  private def said_lines(text : String, base : String) : Array(String)
    text.lines.map(&.chomp).reject(&.empty?).map do |line|
      line = line.gsub(base, "ROOT")
      if found = line.match(/mkstemp "([^"]*)\/[^"\/]*" failed/)
        line = line.sub(found[0], %(mkstemp "#{found[1]}/TEMP" failed))
      end
      line
    end.sort!
  end

  # The lines of a make-way push, at each protocol and with each set of options
  # that changes which of the receiver's lines appear.
  def test_the_receivers_lines_match_stock_words_and_streams
    trees = [] of String
    begin
      [27, 29, 31].each do |protocol|
        [["-r", "-l"], ["-r", "-l", "-D"], ["-r"]].each do |flags|
          options = [*flags, "--protocol=#{protocol}"]
          control = fresh_tree(trees)
          port = fresh_tree(trees)
          build_make_way_tree(control)
          build_make_way_tree(port)

          expected = pushed(control, options, nil, server: false)
          actual = pushed(port, options, nil, server: true)
          assert_equal expected, actual, "#{flags.join(" ")} at protocol #{protocol}"
        end
      end
    ensure
      trees.each do |tree|
        unlock(tree)
        FileUtils.rm_rf(tree)
      end
    end
  end

  # Each failed entry is one line in stock's words, on stderr, and the names it
  # names are the sink's full paths.
  def test_a_failed_entry_is_said_in_stock_words_on_stderr
    trees = [] of String
    begin
      options = ["-r", "-l", "-D", "--protocol=31", "--no-implied-dirs"]
      control = fresh_tree(trees)
      port = fresh_tree(trees)
      list = build_read_only_tree(control)
      build_read_only_tree(port)

      expected = pushed(control, options, list, server: false)
      actual = pushed(port, options, list, server: true)
      assert_equal expected, actual

      lines = actual[2]
      assert_includes lines, %(rsync: [generator] symlink "ROOT/d/ro/l" -> "t" failed: Permission denied (13))
      assert_includes lines, %(rsync: [generator] mknod "ROOT/d/ro/p" failed: Permission denied (13))
      assert_includes lines, %(rsync: [generator] recv_generator: mkdir "ROOT/d/ro/sub" failed: Permission denied (13))
      assert_includes lines, %(rsync: [receiver] mkstemp "ROOT/d/ro/TEMP" failed: Permission denied (13))
      assert_includes lines, "*** Skipping any contents from this failed directory ***"
      assert_equal 23, actual[0]
    ensure
      trees.each do |tree|
        unlock(tree)
        FileUtils.rm_rf(tree)
      end
    end
  end

  # Stock describes every failure it has, not the first thousand: a run with more
  # than MAX_PROBLEMS of them says each one, the same as stock does.
  def test_every_failure_is_described_past_the_first_thousand
    trees = [] of String
    begin
      options = ["-r", "--protocol=31", "--no-implied-dirs"]
      control = fresh_tree(trees)
      port = fresh_tree(trees)
      list = build_many_failures_tree(control, 1100)
      build_many_failures_tree(port, 1100)

      expected = pushed(control, options, list, server: false)
      actual = pushed(port, options, list, server: true)
      assert_equal expected, actual
      assert_equal 1100, actual[2].count(&.includes?("mkstemp"))
    ensure
      trees.each do |tree|
        unlock(tree)
        FileUtils.rm_rf(tree)
      end
    end
  end
end
