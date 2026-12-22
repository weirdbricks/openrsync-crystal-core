require "./spec_helper"
require "file_utils"

# Deleting from a sink must stop when the sending side could not read all it was
# meant to send, and `--max-delete` must mean what stock rsync 3.5.0 means by it
# (issues 25 and 26). Both are data loss when wrong: a source directory that
# cannot be opened is listed as empty, and `--max-delete=0` was "no limit".
#
# Stock rsync is the reference. The same tree is transferred stock-to-stock to
# get the exit code and the tree a correct run leaves, and this shard's side
# (its server in either role, and its client in either role) is held to both.
# Every run has a deadline, so a hang fails the spec that caused it.
#
# The unreadable directory is a mode-zero directory, so these specs have nothing
# to prove when they run as root.
class InteropDeleteSafetyTest < Minitest::Test
  DEADLINE = 60.seconds

  # The delete timings a run is given, spelled as the command line spells them.
  TIMINGS = %w[--delete-before --delete-during --delete-after --delete-delay]

  # === a stock client, this shard's server ===

  # Below protocol 29 the port's sender has to put the root "." first on the
  # wire: a name sorting below "." (`*s`) sent ahead of it made the stock
  # receiver keep `*s/x/core/ex2` and `*s/z~/-dash/q` under `--delete`
  # (measured against stock 3.5.0 at protocols 27 and 28, seed 2220204's shape).
  def test_a_sending_server_puts_the_root_first_below_29_so_names_below_it_are_deleted
    [27, 28].each do |protocol|
      assert_matches_stock(:pull, ["-r", "-x", "--delete"], protocol, :below_root)
    end
  end

  # A stock client pulls from this server and a source directory is unreadable:
  # the sink keeps its copy of it, at every protocol and every delete timing.
  def test_a_stock_client_pull_keeps_the_copy_of_an_unreadable_directory
    return if root?

    [27, 29, 30, 31].each do |protocol|
      TIMINGS.each do |timing|
        assert_matches_stock(:pull, [timing], protocol, :unreadable)
      end
      assert_matches_stock(:pull, ["--delete", "--no-inc-recursive"], protocol, :unreadable)
    end
  end

  # A stock client pushes and its sender could not read a directory: this
  # server is the receiving side that has to honour the flag in the list.
  def test_a_stock_client_push_keeps_the_copy_of_an_unreadable_directory
    return if root?

    [27, 29, 30, 31].each do |protocol|
      TIMINGS.each do |timing|
        assert_matches_stock(:push, [timing], protocol, :unreadable)
      end
      assert_matches_stock(:push, ["--delete", "--no-inc-recursive"], protocol, :unreadable)
    end
  end

  # A destination directory this side cannot read, which the list does not
  # name, is an I/O error of the delete pass: stock skips the removals in the
  # directories it reaches after it, and keeps what they hold (issue 221). The
  # receiving side of a push (this server) and this side's client pulling must
  # do the same at every timing but --delete-delay, which is not held back.
  def test_an_unreadable_sink_directory_stops_the_later_removals
    return if root?

    [27, 29, 30, 31].each do |protocol|
      TIMINGS.each do |timing|
        reference = stock_run(:push, [timing], protocol, :unreadable_sink, ours: false)
        ours = stock_run(:push, [timing], protocol, :unreadable_sink, ours: true)
        what = "push #{timing} at #{protocol}"
        assert_equal reference.exit_code, ours.exit_code, what
        assert_equal reference.dest, ours.dest, what
        assert_equal timing != "--delete-delay", reference.dest.has_key?("z/old"), what
        next unless protocol == 27 || protocol == 31

        pull_reference = stock_run(:pull, [timing], protocol, :unreadable_sink, ours: false)
        with_tree(:unreadable_sink) do |source, dest|
          outcome = run_client(:pull, source, dest, protocol, delete_mode(timing), peer: :stock)

          assert outcome.errors > 0, "client pull #{timing} at #{protocol}"
          open_up(dest)
          assert_equal pull_reference.dest, tree(dest), "client pull #{timing} at #{protocol}"
        end
      end
    end
  end

  # `--ignore-errors` is the way to say "delete anyway".
  def test_ignore_errors_deletes_anyway
    return if root?

    [27, 31].each do |protocol|
      [:pull, :push].each do |direction|
        assert_matches_stock(direction, ["--delete", "--ignore-errors", "--no-inc-recursive"],
          protocol, :unreadable)
      end
    end
  end

  # A missing source argument is counted (exit 23) but does not stop deletions,
  # which stock rsync measured to do the same.
  def test_a_missing_source_argument_does_not_stop_deletions
    [27, 31].each do |protocol|
      assert_matches_stock(:pull, ["--delete", "--no-inc-recursive"], protocol, :missing_arg)
      assert_matches_stock(:push, ["--delete", "--no-inc-recursive"], protocol, :missing_arg)
    end
  end

  # An argument below a directory the sender may not enter is not a missing one:
  # it may hold names the sink has, so nothing is deleted.
  def test_an_argument_that_cannot_be_reached_stops_deletions
    return if root?

    [27, 31].each do |protocol|
      [[] of String, ["--no-inc-recursive"], ["--ignore-missing-args"]].each do |extra|
        assert_matches_stock(:pull, ["--delete"] + extra, protocol, :barred_arg)
        assert_matches_stock(:push, ["--delete"] + extra, protocol, :barred_arg)
      end
    end
  end

  # With `--delete-after`, a file the sender could not read keeps the sink's
  # other files from being deleted, from protocol 30 where the sender says so.
  def test_delete_after_skips_deletions_when_a_file_fails_to_send
    return if root?

    [27, 29, 30, 31].each do |protocol|
      [:pull, :push].each do |direction|
        TIMINGS.each do |timing|
          assert_matches_stock(direction, [timing], protocol, :unreadable_file)
        end
      end
    end
  end

  # Stock says "IO error encountered -- skipping file deletion" once per run,
  # at the point where it holds a removal back for the sender's I/O error, and
  # the line reaches the client from a receiving server too (a stock client
  # shows what our server says). Measured with the unreadable trees at 27 to 31.
  def test_a_removal_held_back_by_an_io_error_is_announced_once
    return if root?

    [27, 29, 30, 31].each do |protocol|
      %w[--delete-before --delete-after].each do |timing|
        [:unreadable, :unreadable_both].each do |shape|
          reference = stock_run(:push, [timing], protocol, shape, ours: false)
          ours = stock_run(:push, [timing], protocol, shape, ours: true)
          what = "push #{timing} at #{protocol} (#{shape})"

          assert_equal 1, skip_count(reference.output), "stock's line: #{what}"
          assert_equal reference.exit_code, ours.exit_code, what
          assert_equal 1, skip_count(ours.output), "our line: #{what}: #{ours.output}"
        end
      end
    end
  end

  # With an incremental list, stock decides each directory when its chunk
  # comes: a directory the sender's I/O error comes after is cleaned, and the
  # ones from the error on are kept (issue 233). Our server (a stock client
  # pushing) and our receiver (pulling from a stock sender) must leave the tree
  # stock leaves, which is measured at 31 for both timings and at 30 for
  # --delete-delay, which stock treats as --delete-during.
  def test_an_incremental_list_removes_by_the_directory_the_error_came_in
    return if root?

    [{30, "--delete-delay"}, {30, "--delete-during"},
     {31, "--delete-delay"}, {31, "--delete-during"}].each do |protocol, timing|
      what = "#{timing} at #{protocol}"
      reference = stock_run(:push, [timing, "--inc-recursive"], protocol, :unreadable, ours: false)
      ours = stock_run(:push, [timing, "--inc-recursive"], protocol, :unreadable, ours: true)
      assert_equal reference.dest, ours.dest, "push #{what}"
      assert_equal reference.exit_code, ours.exit_code, "push #{what}"

      pull_reference = stock_run(:pull, [timing, "--inc-recursive"], protocol, :unreadable, ours: false)
      with_tree(:unreadable) do |source, dest|
        run_client(:pull, source, dest, protocol, delete_mode(timing), peer: :stock,
          inc_recurse: true)
        open_up(dest)
        assert_equal pull_reference.dest, tree(dest), "pull #{what}"
      end
    end
  end

  # `--max-delete=0` deletes nothing and ends with exit 25, and a positive cap
  # deletes up to it. The count of what was removed is the one thing the order
  # stock walks in could change, so the caps here are 0 and "more than there is".
  def test_max_delete_matches_stock
    [27, 30, 31].each do |protocol|
      [:pull, :push].each do |direction|
        %w[0 -1 100].each do |limit|
          assert_matches_stock(direction, ["--delete", "--max-delete=#{limit}"], protocol, :stale)
        end
      end
    end
  end

  # A cap that bites part of the way: how many names stay depends on the order
  # the sink is walked in, so the run is held to the exit code and the count.
  def test_a_cap_that_bites_exits_25_and_deletes_that_many
    [27, 30, 31].each do |protocol|
      [:pull, :push].each do |direction|
        reference = stock_run(direction, ["--delete", "--max-delete=2"], protocol, :stale, ours: false)
        ours = stock_run(direction, ["--delete", "--max-delete=2"], protocol, :stale, ours: true)

        assert_equal 25, reference.exit_code, "stock #{direction} at #{protocol}"
        assert_equal 25, ours.exit_code, "#{direction} at #{protocol}: #{ours.diagnostics}"
        assert_equal reference.dest.size, ours.dest.size, "#{direction} at #{protocol}"
      end
    end
  end

  # A run stopped by `--max-delete` says what stock says: the "Deletions
  # stopped" line once on stderr with stock's count, and "cannot delete
  # non-empty directory" for each directory the cap left holding a name, and
  # only those (measured at 27, 29, 30 and 31, every timing). At 27 a stock
  # receiver sends no such line, so this one sends none either.
  def test_a_run_stopped_by_max_delete_says_what_stock_says
    [31, 30, 29, 27].each do |protocol|
      (TIMINGS + ["--delete"]).each do |timing|
        [0, 2, 6, 100].each do |limit|
          words = [timing, "--max-delete=#{limit}"]
          what = "push #{words.join(' ')} at #{protocol}"
          reference = stock_run(:push, words, protocol, :nested, ours: false)
          ours = stock_run(:push, words, protocol, :nested, ours: true)

          assert_equal reference.exit_code, ours.exit_code, what
          assert_equal reference.dest, ours.dest, what
          assert_equal limit_lines(reference.diagnostics), limit_lines(ours.diagnostics), what
          assert_equal limit_lines(reference.output), limit_lines(ours.output), "stdout, #{what}"
          assert_equal directory_lines(reference.output), directory_lines(ours.output), what
        end
      end
    end
  end

  # The single list (`--no-inc-recursive`) counts the same way, with the cap
  # spent in one list rather than per chunk.
  def test_a_single_list_run_stopped_by_max_delete_says_what_stock_says
    [31, 29].each do |protocol|
      TIMINGS.each do |timing|
        [0, 2, 6].each do |limit|
          words = [timing, "--no-inc-recursive", "--max-delete=#{limit}"]
          what = "push #{words.join(' ')} at #{protocol}"
          reference = stock_run(:push, words, protocol, :nested, ours: false)
          ours = stock_run(:push, words, protocol, :nested, ours: true)

          assert_equal reference.exit_code, ours.exit_code, what
          assert_equal reference.dest, ours.dest, what
          assert_equal limit_lines(reference.diagnostics), limit_lines(ours.diagnostics), what
          assert_equal limit_lines(reference.output), limit_lines(ours.output), "stdout, #{what}"
          assert_equal directory_lines(reference.output), directory_lines(ours.output), what
        end
      end
    end
  end

  # The same count on a dry run, which removes nothing and names what it would.
  def test_a_dry_run_stopped_by_max_delete_says_what_stock_says
    [31, 30, 29, 27].each do |protocol|
      [["-n", "--delete", "--max-delete=1"], ["-n", "--delete-after", "--max-delete=3"]].each do |words|
        what = "push #{words.join(' ')} at #{protocol}"
        reference = stock_run(:push, words, protocol, :nested, ours: false)
        ours = stock_run(:push, words, protocol, :nested, ours: true)

        assert_equal reference.exit_code, ours.exit_code, what
        assert_equal reference.dest, ours.dest, what
        assert_equal limit_lines(reference.diagnostics), limit_lines(ours.diagnostics), what
        assert_equal limit_lines(reference.output), limit_lines(ours.output), "stdout, #{what}"
        assert_equal directory_lines(reference.output), directory_lines(ours.output), what
      end
    end
  end

  # === this shard's client ===

  # This shard's client pulls from a stock sender: the unreadable directory is
  # reported by the peer and nothing is deleted.
  def test_our_pull_honours_the_flag_of_a_stock_sender
    return if root?

    [27, 30, 31].each do |protocol|
      TIMINGS.each do |timing|
        mode = delete_mode(timing)
        with_tree(:unreadable) do |source, dest|
          outcome = run_client(:pull, source, dest, protocol, mode, peer: :stock)

          assert_equal 1, outcome.errors.clamp(0, 1), "#{timing} at #{protocol}"
          open_up(dest)
          assert_equal "precious\n", File.read(File.join(dest, "locked", "precious")),
            "#{timing} at #{protocol}"
          assert File.exists?(File.join(dest, "z", "old")), "#{timing} at #{protocol}"
        end
      end
    end
  end

  # This shard's client pushes a tree with an unreadable directory: it counts
  # the error and the stock receiver keeps what it holds.
  def test_our_push_flags_an_unreadable_directory_to_a_stock_receiver
    return if root?

    [27, 30, 31].each do |protocol|
      TIMINGS.each do |timing|
        mode = delete_mode(timing)
        with_tree(:unreadable) do |source, dest|
          outcome = run_client(:push, source, dest, protocol, mode, peer: :stock)

          assert outcome.errors > 0, "#{timing} at #{protocol}"
          open_up(dest)
          assert_equal "precious\n", File.read(File.join(dest, "locked", "precious")),
            "#{timing} at #{protocol}"
        end
      end
    end
  end

  # Both halves ours, both roles, both list shapes.
  def test_our_client_and_our_server_keep_the_copy
    return if root?

    [27, 31].each do |protocol|
      [:pull, :push].each do |direction|
        TIMINGS.each do |timing|
          with_tree(:unreadable) do |source, dest|
            outcome = run_client(direction, source, dest, protocol, delete_mode(timing), peer: :ours)

            assert outcome.errors > 0, "#{direction} #{timing} at #{protocol}"
            open_up(dest)
            assert_equal "precious\n", File.read(File.join(dest, "locked", "precious")),
              "#{direction} #{timing} at #{protocol}"
          end
        end
      end
    end
  end

  # `--max-delete=0` through this shard's client, against a stock peer: nothing
  # is deleted and the run is the one a caller maps to exit 25.
  def test_our_client_max_delete_zero_deletes_nothing
    [27, 30, 31].each do |protocol|
      [:pull, :push].each do |direction|
        [:stock, :ours].each do |peer|
          with_tree(:stale) do |source, dest|
            outcome = run_client(direction, source, dest, protocol,
              OpenRsyncCrystalCore::DeleteMode::During, peer: peer, max_delete: 0_i64)

            assert_equal %w[x1 x2], Dir.children(dest).select(&.starts_with?("x")).sort!,
              "#{direction} at #{protocol} against #{peer}"
            assert(outcome.limit_reached || outcome.peer_status == 25,
              "#{direction} at #{protocol} against #{peer}")
          end
        end
      end
    end
  end

  # Our client pulling says what stock says when the cap stops it: the line goes
  # to its diagnostics, the directories to its output (the lines a `-i` run
  # prints), and the tree and the cap's exit agree with stock's.
  def test_our_client_says_what_stock_says_when_max_delete_stops_it
    [31, 30, 29, 27].each do |protocol|
      (TIMINGS + ["--delete"]).each do |timing|
        [0, 2, 6].each do |limit|
          words = [timing, "--max-delete=#{limit}"]
          what = "pull #{words.join(' ')} at #{protocol}"
          reference = stock_run(:pull, words, protocol, :nested, ours: false)
          with_tree(:nested) do |source, dest|
            diagnostics = IO::Memory.new
            output = IO::Memory.new
            outcome = run_client(:pull, source, dest, protocol, delete_mode(timing), peer: :stock,
              max_delete: limit.to_i64, diagnostics: diagnostics, output: output)

            assert_equal reference.dest, tree(dest), what
            assert_equal !limit_lines(reference.diagnostics).empty?, outcome.limit_reached, what
            assert_equal limit_lines(reference.diagnostics), limit_lines(diagnostics.to_s), what
            assert_equal directory_lines(reference.output), directory_lines(output.to_s), what
          end
        end
      end
    end
  end

  # The cap in argv: "not given" is nothing, 0 is stock's -1.
  def test_the_peers_command_line_spells_zero_as_stock_does
    [{nil, nil}, {0_i64, "--max-delete=-1"}, {-3_i64, "--max-delete=-1"},
     {7_i64, "--max-delete=7"}].each do |limit, word|
      options = OpenRsyncCrystalCore::Options.new(recursive: true, max_delete: limit)
      argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: "x/")
      found = argv.find(&.starts_with?("--max-delete"))
      assert_equal word, found, "for #{limit.inspect}"
    end
  end

  # === what a run is held to ===

  private record Outcome, exit_code : Int32, dest : Hash(String, String),
    diagnostics : String, output : String

  # The line stock prints for a removal an I/O error holds back.
  SKIP_LINE = "IO error encountered -- skipping file deletion"

  private def skip_count(output : String) : Int32
    output.lines.count(SKIP_LINE)
  end

  # The line a run stopped by `--max-delete` ends with, and the lines naming
  # each directory the cap left holding a name (stock's own words).
  private def limit_lines(diagnostics : String) : Array(String)
    diagnostics.lines.select(&.starts_with?("Deletions stopped due to --max-delete limit"))
  end

  private def directory_lines(output : String) : Array(String)
    output.lines.select(&.starts_with?("cannot delete non-empty directory"))
  end

  private def assert_matches_stock(direction : Symbol, words : Array(String),
                                   protocol : Int32, shape : Symbol) : Nil
    what = "#{direction} #{words.join(' ')} at #{protocol} (#{shape})"
    reference = stock_run(direction, words, protocol, shape, ours: false)
    ours = stock_run(direction, words, protocol, shape, ours: true)

    assert_equal reference.exit_code, ours.exit_code, "#{what}: #{ours.diagnostics}"
    if racy?(words, protocol, shape)
      # A chunked during-run deletes a directory as its chunk arrives, so which
      # directories were cleaned before the chunk that carries the error came in
      # depends on timing, in stock rsync too (measured: the same run keeps or
      # deletes the top directory's strays from one transport to the next).
      # What must hold is that nothing at or after the unreadable directory is
      # touched.
      assert ours.dest.has_key?("locked/precious"), "#{what}: the unreadable directory's copy went"
      assert ours.dest.has_key?("z/old"), "#{what}: a directory after the error was cleaned"
    else
      assert_equal reference.dest, ours.dest, "#{what}: the destination differs"
    end
  end

  # Whether the run deletes per chunk from a chunked list, where stock's own
  # result depends on how far the walk had got when the error was known.
  private def racy?(words : Array(String), protocol : Int32, shape : Symbol) : Bool
    shape == :unreadable && protocol >= 30 && !words.includes?("--no-inc-recursive") &&
      !words.includes?("--ignore-errors") &&
      words.any? { |word| %w[--delete --delete-during --delete-delay].includes?(word) }
  end

  private def stock_run(direction : Symbol, words : Array(String), protocol : Int32,
                        shape : Symbol, ours : Bool) : Outcome
    with_tree(shape) do |source, dest|
      peer = ours ? ["--rsync-path=#{server_binary}"] : [] of String
      argv = ["-a", "--protocol=#{protocol}"] + words + ["-e", stand_in] + peer
      sources = ["#{source}/"]
      sources << "#{source}-gone" if shape == :missing_arg
      sources << "#{source}-barred/in/" if shape == :barred_arg
      if direction == :pull
        argv.concat(sources.map { |name| "host:#{name}" })
        argv << "#{dest}/"
      else
        argv.concat(sources)
        argv << "host:#{dest}/"
      end
      outcome = run_stock(argv)
      open_up(dest)
      Outcome.new(outcome.exit_code, tree(dest), outcome.diagnostics, outcome.output)
    end
  end

  # === trees and the harness ===

  # The tree every run starts from. The source holds `a/new`, `z/new` and `top`;
  # the sink holds those names' old copies besides `a/old`, `z/old`, `topold`
  # and `locked/precious`, which the source no longer has (or cannot show).
  #
  # * `:unreadable`: `source/locked` has mode 0.
  # * `:unreadable_file`: `source/a/f` has mode 0 (a file that cannot be sent).
  # * `:missing_arg`: as `:stale`, with a second source argument that is not there.
  # * `:unreadable_sink`: the source has no `locked` and `a/locked/precious` is
  #   in the sink, unreadable: an extraneous directory inside the listed `a`.
  # * `:unreadable_both`: `:unreadable`, and `a/locked` in the sink is
  #   unreadable as well (an I/O error on each side of the same run).
  # * `:stale`: nothing is unreadable; the sink holds `x1` and `x2` too.
  # * `:nested`: nothing is unreadable; the sink holds `z/deep/inner/b`, an
  #   empty `z/deep/empty` and an empty `e1`, so a cap stops inside a directory,
  #   between two of them and before one.
  private def with_tree(shape : Symbol, &)
    root = File.join(Dir.tempdir, "openrsync-delete-safety-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      %w[a z locked].each do |name|
        Dir.mkdir_p(File.join(source, name))
        Dir.mkdir_p(File.join(dest, name))
      end
      File.write(File.join(source, "a", "new"), "new\n")
      File.write(File.join(source, "z", "new"), "new\n")
      File.write(File.join(source, "top"), "top\n")
      File.write(File.join(source, "locked", "precious"), "precious\n")
      File.write(File.join(dest, "locked", "precious"), "precious\n")
      File.write(File.join(dest, "a", "old"), "old\n")
      File.write(File.join(dest, "z", "old"), "old\n")
      File.write(File.join(dest, "topold"), "old\n")
      seed_shape(shape, source, dest)
      stamp(source)
      stamp(dest)
      case shape
      when :unreadable then File.chmod(File.join(source, "locked"), 0o000)
      when :unreadable_both
        File.chmod(File.join(source, "locked"), 0o000)
        File.chmod(File.join(dest, "a", "locked"), 0o000)
      when :unreadable_file then File.chmod(File.join(source, "a", "f"), 0o000)
      when :unreadable_sink then File.chmod(File.join(dest, "a", "locked"), 0o000)
      when :barred_arg
        Dir.mkdir_p("#{source}-barred/in")
        File.write("#{source}-barred/in/kept", "kept\n")
        File.write(File.join(dest, "kept"), "kept\n")
        File.chmod("#{source}-barred", 0o000)
      when :stale
        File.write(File.join(dest, "x1"), "x\n")
        File.write(File.join(dest, "x2"), "x\n")
      when :below_root
        [File.join(source, "*s", "q"), File.join(source, "*s", "z", "r"),
         File.join(dest, "*s", "x", "core", "ex2"), File.join(dest, "*s", "z~", "-dash", "q")].each do |path|
          Dir.mkdir_p(File.dirname(path))
          File.write(path, "x\n")
        end
      end
      yield source, dest
    ensure
      open_up(root)
      FileUtils.rm_rf(root)
    end
  end

  # What a shape adds to the trees before they are stamped.
  private def seed_shape(shape : Symbol, source : String, dest : String) : Nil
    File.write(File.join(source, "a", "f"), "f\n") if shape == :unreadable_file
    if shape == :unreadable_sink
      FileUtils.rm_rf(File.join(source, "locked"))
      FileUtils.rm_rf(File.join(dest, "locked"))
    end
    if shape == :unreadable_sink || shape == :unreadable_both
      Dir.mkdir_p(File.join(dest, "a", "locked"))
      File.write(File.join(dest, "a", "locked", "precious"), "precious\n")
    end
    return unless shape == :nested

    Dir.mkdir_p(File.join(dest, "z", "deep", "inner"))
    Dir.mkdir_p(File.join(dest, "z", "deep", "empty"))
    Dir.mkdir_p(File.join(dest, "e1"))
    File.write(File.join(dest, "z", "deep", "inner", "b"), "b\n")
  end

  # Gives the owner back access to everything below a path, so a tree can be
  # read, compared and removed.
  private def open_up(root : String) : Nil
    return unless File.exists?(root)

    stack = [root]
    until stack.empty?
      path = stack.pop
      info = File.info?(path, follow_symlinks: false)
      next unless info
      next if info.symlink?

      File.chmod(path, info.permissions.value | 0o700) rescue nil
      next unless info.directory?

      Dir.children(path).each { |child| stack << File.join(path, child) } rescue nil
    end
  end

  private def stamp(root : String) : Nil
    old = Time.unix(1_500_000_000)
    Dir.glob("#{root}/**/*").each { |path| File.utime(old, old, path) }
    File.utime(old, old, root)
  end

  # Names and contents under a directory; modes are left out because a
  # directory made from an unreadable one carries its mode 0, which is the same
  # in both runs and would only make the comparison depend on it.
  private def tree(root : String) : Hash(String, String)
    entries = {} of String => String
    prefix = "#{root}/"
    Dir.glob("#{prefix}**/*", match: File::MatchOptions::DotFiles).sort!.each do |path|
      relative = path[prefix.size..]
      info = File.info(path, follow_symlinks: false)
      entries[relative] = info.directory? ? "dir" : "file:#{File.read(path)}"
    end
    entries
  end

  private def delete_mode(timing : String) : OpenRsyncCrystalCore::DeleteMode
    case timing
    when "--delete-before" then OpenRsyncCrystalCore::DeleteMode::Before
    when "--delete-after"  then OpenRsyncCrystalCore::DeleteMode::After
    when "--delete-delay"  then OpenRsyncCrystalCore::DeleteMode::Delay
    else                        OpenRsyncCrystalCore::DeleteMode::During
    end
  end

  private def root? : Bool
    LibC.geteuid.zero?
  end

  # === a stock client's run ===

  private record Run, exit_code : Int32, diagnostics : String, output : String

  private def run_stock(argv : Array(String)) : Run
    diagnostics = IO::Memory.new
    output = IO::Memory.new
    process = Process.new("rsync", argv, output: output,
      error: diagnostics, env: {} of String => String)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    select
    when status = finished.receive
      Run.new(status.exit_code, diagnostics.to_s, output.to_s)
    when timeout(DEADLINE)
      process.terminate(graceful: false)
      flunk "rsync did not finish: #{argv}"
    end
  end

  # === this shard's client ===

  private record ClientRun, errors : Int64, limit_reached : Bool, peer_status : Int32

  # One run of this shard's client against the peer: it pulls (receives) or
  # pushes (sends) `source/` into `dest`, deleting under `mode`. *inc_recurse*
  # asks for an incremental list where the options allow one (the default is
  # a single list).
  private def run_client(direction : Symbol, source : String, dest : String,
                         protocol : Int32, mode : OpenRsyncCrystalCore::DeleteMode,
                         peer : Symbol, max_delete : Int64? = nil,
                         inc_recurse : Bool = false,
                         diagnostics : IO? = nil, output : IO? = nil) : ClientRun
    transfer = OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, del: mode, max_delete: max_delete)
    role = if direction == :pull
             OpenRsyncCrystalCore::TransferRole::Receiver
           else
             OpenRsyncCrystalCore::TransferRole::Sender
           end
    asks = inc_recurse && OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(transfer, protocol, role)
    argv = if direction == :pull
             OpenRsyncCrystalCore::ServerArgs.build(transfer, :receiver,
               sources: ["#{source}/"], protocol: protocol, inc_recurse: asks)
           else
             OpenRsyncCrystalCore::ServerArgs.build(transfer, :sender,
               sources: ["#{source}/"], sink: dest, protocol: protocol, inc_recurse: asks)
           end
    argv = [server_binary] + argv[1..] if peer == :ours

    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol, inc_recurse_requested: asks)
    done = Channel({Int64, Bool} | Exception).new(1)
    spawn do
      OpenRsyncCrystalCore::Handshake.client(session)
      if direction == :pull
        receiver = OpenRsyncCrystalCore::Receiver.new(session, transfer, dest, sources: ["#{source}/"])
        receiver.diagnostics = diagnostics
        receiver.itemize_io = output
        receiver.run
        done.send({receiver.errors, receiver.delete_limit_reached?})
      else
        sender = OpenRsyncCrystalCore::Sender.new(session, transfer, ["#{source}/"])
        sender.run
        done.send({sender.errors, false})
      end
    rescue error
      done.send(error)
    end

    result = select
    when value = done.receive
      value
    when timeout(DEADLINE)
      child.terminate
      flunk "the #{direction} at #{protocol} against #{peer} did not finish"
    end
    raise result if result.is_a?(Exception)

    child.close_write
    status = child.wait(DEADLINE)
    ClientRun.new(result[0], result[1], status)
  end

  private def stand_in : String
    @@stand_in ||= begin
      path = File.join(Dir.tempdir, "openrsync-delete-safety-stand-in-#{Random::Secure.hex(6)}")
      File.write(path, "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n")
      File.chmod(path, 0o755)
      at_exit { File.delete(path) rescue nil }
      path
    end
  end

  @@stand_in : String?
  @@server : String?

  private def server_binary : String
    @@server ||= build_server
  end

  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-delete-safety-bin-#{Random::Secure.hex(6)}")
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
