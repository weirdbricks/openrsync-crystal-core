require "./spec_helper"
require "file_utils"

# The file-list-shape options against stock rsync 3.5.0: `--dirs` (`-d`),
# `--prune-empty-dirs` (`-m`), `--cvs-exclude` (`-C`), `--force`,
# `--list-only`, and the two options that turn a named source that does not
# exist into silence or into a deletion.
#
# Both roles are exercised. The client role drives this side's `Sender` and
# `Receiver` against stock rsync as the peer; the server role puts a stock
# *client* in front of this side's server through the stand-in for ssh the other
# interop suites use. Trees are compared whole, exit codes are compared where an
# option changes one, and the `--list-only` listing is compared line by line
# with the one stock rsync prints for the same tree.
class WalkShapeInteropTest < Minitest::Test
  include OpenRsyncCrystalCore

  PROTOCOLS = [27, 30, 31]

  # The protocols a chunked list exists at: incremental recursion is a
  # protocol-30 feature, and a list below it is always one piece.
  CHUNKED = [30, 31]

  # How long a peer is given before its silence is a failure.
  PEER_DEADLINE = 60.seconds

  # A stock client reaches this shard through `--rsync-path` and a stand-in for
  # ssh that joins the remote words and hands them to a shell.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  @@server : String?

  # --- `--dirs` -----------------------------------------------------------

  # A push with `-d` sends one level: the destination gets the root's files and
  # bare subdirectories, and nothing below them.
  def test_dirs_pushes_one_level_to_stock_rsync
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        push(options(dirs: true), ["#{source}/"], dest, protocol)

        assert_equal %w[. CVS a.txt backup~ compiled.o empty filled gone kept.txt other sub],
          names(dest).reject(&.includes?("/"))
        refute File.exists?(File.join(dest, "sub", "b.txt")),
          "a push with -d walked below the first level"
        assert File.directory?(File.join(dest, "sub"))
        # The directories a `-d` list carries do take their attributes: stock
        # rsync 3.5.0 leaves them with the sender's mode and stamp, not with a
        # fresh mkdir's.
        assert_equal File.info(File.join(source, "sub")).permissions.value & 0o777,
          File.info(File.join(dest, "sub")).permissions.value & 0o777
        assert_equal File.info(File.join(source, "sub")).modification_time.to_unix,
          File.info(File.join(dest, "sub")).modification_time.to_unix
      end
    end
  end

  # The same list travels back the other way: this side writes `-d` onto the
  # sending peer's command line, and the destination ends up the same.
  def test_dirs_pulls_one_level_from_stock_rsync
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        pull(options(dirs: true), source, dest, protocol)

        assert_empty names(dest).select(&.includes?("/")),
          "a pull with -d brought a name from below the first level"
        assert File.directory?(File.join(dest, "sub"))
      end
    end
  end

  # What the mark costs a receiving side: nothing, for the attributes. A `-d`
  # directory the list marks `NO_CONTENT_DIR` from protocol 30 is still an
  # ordinary directory whose subdirectories did not travel, so the sender's mode
  # and stamp land on the sink's own copy of it. Measured on stock rsync 3.5.0,
  # `rsync -dpt src/ dst/` over a destination whose `sub` held 0700 and a 1999
  # stamp left it at the source's 0775 and its 2020 stamp, at 27, 30 and 31.
  def test_dirs_directories_take_the_senders_attributes_over_the_sinks
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        old_sink(File.join(dest, "sub"))

        pull(options(dirs: true), source, dest, protocol)

        assert_directory_matches(File.join(source, "sub"), File.join(dest, "sub"),
          "a -d pull at #{protocol}")
      end
    end
  end

  # The same outcome with this side as the receiving server: a stock client's
  # `-d` list marks its directories exactly as this side's does, and the
  # attributes still land.
  def test_a_stock_client_pushing_with_dirs_takes_the_senders_attributes
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        old_sink(File.join(dest, "sub"))

        outcome = stock_push(source, dest, protocol, ["-d", "-tlp"])

        assert outcome.status.success?, outcome.diagnostics
        assert_directory_matches(File.join(source, "sub"), File.join(dest, "sub"),
          "a stock client's -d push at #{protocol}")
      end
    end
  end

  # `-d --delete` keeps what a directory the list names holds — its contents are
  # none of this run's business — and removes a directory the list does not
  # name, contents and all. Measured on stock rsync 3.5.0 first: `sub/extra.txt`
  # survives and an unlisted `stale/` with a file inside does not.
  def test_dirs_deletes_only_what_it_knows_about
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        Dir.mkdir_p(File.join(dest, "sub"))
        File.write(File.join(dest, "sub", "extra.txt"), "inner\n")
        Dir.mkdir_p(File.join(dest, "stale", "deeper"))
        File.write(File.join(dest, "stale", "deeper", "old.txt"), "old\n")

        push(options(dirs: true, del: DeleteMode::Before), ["#{source}/"], dest,
          protocol)

        assert_equal "inner\n", File.read(File.join(dest, "sub", "extra.txt")),
          "the contents of a listed directory were deleted"
        refute File.exists?(File.join(dest, "stale")),
          "a directory the list never named was kept"
      end
    end
  end

  # The `-i` report names the directories a `-d` run makes, which is where "made
  # and left empty" shows when the tree alone could not tell it apart from a
  # directory that arrived with its contents.
  def test_dirs_itemizes_the_directories_it_makes
    with_trees do |source, dest|
      report = pull_report(options(dirs: true), source, dest, 30)

      assert_includes report, "cd+++++++++ sub/"
      assert_includes report, "cd+++++++++ filled/"
      refute report.includes?("sub/b.txt"), "a -d run reported a name below the first level"
    end
  end

  # `source/.` under --relative is a request for the directory's contents, as
  # `source/` is: the name travels as `source`, so the `/.` is the only sign of
  # it. Measured: stock rsync 3.5.0 receives `-dR source/.` as `source`,
  # `source/a.txt` and `source/sub`, and gives `source` and `source/sub` the
  # sender's attributes, with or without --no-implied-dirs, since neither is a
  # directory the list holds no content for.
  def test_dirs_relative_dot_suffix_pushes_the_named_directory_contents
    PROTOCOLS.each do |protocol|
      [false, true].each do |no_implied|
        with_trees do |source, dest|
          File.chmod(source, 0o750)
          File.chmod(File.join(source, "sub"), 0o700)
          base = File.basename(source)
          Dir.cd(File.dirname(source)) do
            push(options(dirs: true, relative: true, no_implied_dirs: no_implied),
              ["#{base}/."], dest, protocol)
          end

          assert_includes names(dest), "#{base}/a.txt",
            "#{base}/. at #{protocol} (no-implied #{no_implied}) sent no contents"
          refute_includes names(dest), "#{base}/sub/b.txt",
            "#{base}/. at #{protocol} walked below the first level"
          assert_equal 0o750, File.info(File.join(dest, base)).permissions.value & 0o777,
            "#{base} did not take the sender's mode at #{protocol} (no-implied #{no_implied})"
          assert_equal 0o700, File.info(File.join(dest, base, "sub")).permissions.value & 0o777,
            "#{base}/sub did not take the sender's mode at #{protocol} (no-implied #{no_implied})"
        end
      end
    end
  end

  # --- `--prune-empty-dirs` ----------------------------------------------

  # A push with `-m` leaves every directory that has nothing below it out of the
  # list, chains included, and the peer builds exactly that tree.
  def test_prune_empty_dirs_pushes_without_the_empty_chains
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        push(options(prune_empty: true), ["#{source}/"], dest, protocol)

        held = names(dest)
        refute_includes held, "gone"
        refute_includes held, "empty"
        refute_includes held, "empty/nested"
        assert_includes held, "sub/deep/c.txt"
      end
    end
  end

  # A pull cannot ask its sender for the pruning — stock rsync writes `-m` onto
  # a *receiving* peer's command line and never onto a sending one's (measured:
  # a pull asks for `-ne…`) — so the side that reads the list prunes it. The
  # stock sender sends every entry; this side must not create the empties.
  def test_prune_empty_dirs_pulls_without_creating_the_empty_chains
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        pull(options(prune_empty: true), source, dest, protocol)

        held = names(dest)
        refute_includes held, "gone"
        refute_includes held, "empty"
        assert_includes held, "sub/deep/c.txt"
      end
    end
  end

  # The rules a test gives a run, read as the command line would read them.
  private def protected_rules(*lines : String) : Rules
    rules = Rules.new
    lines.each { |line| rules.add(line) }
    rules
  end

  # A pruned top-level directory earns no delete scan root either: under every
  # delete timing that reaches the scan, nested content the sink holds below it
  # is left alone (issue 89).
  def test_prune_empty_dirs_with_delete_keeps_a_pruned_top_level_directory
    timings = [DeleteMode::Before, DeleteMode::During, DeleteMode::Delay,
               DeleteMode::After, DeleteMode::Unspecified]
    PROTOCOLS.each do |protocol|
      timings.each do |timing|
        with_trees do |source, dest|
          Dir.mkdir_p(File.join(dest, "empty", "sub"))
          valuable = File.join(dest, "empty", "sub", "valuable")
          File.write(valuable, "valuable\n")

          pull(options(prune_empty: true, del: timing), source, dest, protocol, nil,
            sources: ["#{source}/empty"])

          assert_equal "valuable\n", File.read(valuable),
            "timing #{timing} at #{protocol} removed content below the pruned directory"
        end
      end
    end
  end

  # A protect rule keeps the empty directory it names, as stock rsync 3.5.0 does
  # (issue 226). `P empty/` keeps `empty`, and `empty/nested`, which nothing
  # protects, is still pruned; `gone` is pruned as before. Stock measured.
  def test_prune_empty_dirs_keeps_a_directory_a_protect_rule_names_when_pushing
    [29, 30, 31].each do |protocol|
      with_trees do |source, dest|
        push(options(prune_empty: true), ["#{source}/"], dest, protocol,
          rules: protected_rules("P empty/"))

        held = names(dest)
        assert_includes held, "empty"
        refute_includes held, "empty/nested"
        refute_includes held, "gone"
      end
    end
  end

  def test_prune_empty_dirs_keeps_a_directory_a_protect_rule_names_when_pulling
    [29, 30, 31].each do |protocol|
      with_trees do |source, dest|
        pull(options(prune_empty: true), source, dest, protocol,
          rules: protected_rules("P empty/"))

        held = names(dest)
        assert_includes held, "empty"
        refute_includes held, "empty/nested"
        refute_includes held, "gone"
      end
    end
  end

  # A protected directory keeps its parents with it, as a directory holding a
  # file does: `P empty/nested/` keeps `empty` too, pushed and pulled.
  def test_prune_empty_dirs_keeps_the_parents_of_a_protected_directory
    [29, 30, 31].each do |protocol|
      with_trees do |source, dest|
        push(options(prune_empty: true), ["#{source}/"], dest, protocol,
          rules: protected_rules("P empty/nested/"))
        assert_includes names(dest), "empty"
        assert_includes names(dest), "empty/nested"
        refute_includes names(dest), "gone"
      end
      with_trees do |source, dest|
        pull(options(prune_empty: true), source, dest, protocol,
          rules: protected_rules("P empty/nested/"))
        assert_includes names(dest), "empty"
        assert_includes names(dest), "empty/nested"
        refute_includes names(dest), "gone"
      end
    end
  end

  # Only a protect rule or a receiving-side exclude keeps an empty directory:
  # `R` and a receiver-side include ask for the opposite, so they prune it.
  def test_prune_empty_dirs_does_not_keep_a_directory_a_risk_or_include_names
    ["R empty/", "+r empty/"].each do |rule|
      [29, 31].each do |protocol|
        with_trees do |source, dest|
          push(options(prune_empty: true), ["#{source}/"], dest, protocol,
            rules: protected_rules(rule))
          refute_includes names(dest), "empty", "#{rule} at #{protocol} kept the empty directory"
        end
      end
    end
  end

  # A protected directory is not pruned, and what stock does with the nested
  # directory under it is what it does without `-m`: under `--delete` the
  # unprotected empty `empty/nested` the sink holds is removed.
  def test_prune_empty_dirs_with_delete_removes_an_unprotected_directory_under_a_protected_one
    [29, 30, 31].each do |protocol|
      with_trees do |source, dest|
        Dir.mkdir_p(File.join(dest, "empty", "nested"))
        pull(options(prune_empty: true, del: DeleteMode::Unspecified), source, dest, protocol,
          rules: protected_rules("P empty/"))

        held = names(dest)
        assert_includes held, "empty"
        refute_includes held, "empty/nested"
      end
    end
  end

  # A pruned directory earns no itemized line, which is the same decision in the
  # report the transfer prints.
  def test_prune_empty_dirs_shows_in_the_itemized_report
    with_trees do |source, dest|
      report = pull_report(options(prune_empty: true), source, dest, 30)

      assert_includes report, "sub/deep/c.txt"
      refute report.includes?("gone"), "a pruned directory was reported"
      refute report.includes?("empty"), "a pruned chain was reported"
    end
  end

  # --- `--cvs-exclude` ----------------------------------------------------

  # `-C` travels as a letter on the peer's command line, and the rules it
  # expands to are the sending side's: a push sends neither the object files,
  # the backup names, the `CVS` directory, nor whatever a directory's own
  # `.cvsignore` names — while the same name in another directory still travels.
  def test_cvs_exclude_pushes_without_the_ignored_names
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        push(options(cvs_exclude: true), ["#{source}/"], dest, protocol)

        held = names(dest)
        assert_includes held, "kept.txt"
        assert_includes held, "other/local.txt",
          "a name only one directory ignores must still travel from another"
        refute_includes held, "compiled.o"
        refute_includes held, "backup~"
        refute_includes held, "CVS"
        refute_includes held, "sub/local.txt"
      end
    end
  end

  # The same option on a pull is the `C` letter, and the stock sender is the
  # side that expands it: the ignored names never appear in its list.
  def test_cvs_exclude_pulls_without_the_ignored_names
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        pull(options(cvs_exclude: true), source, dest, protocol)

        held = names(dest)
        assert_includes held, "kept.txt"
        refute_includes held, "compiled.o"
        refute_includes held, "sub/local.txt"
      end
    end
  end

  # --- `--force` ----------------------------------------------------------

  # A file arriving where the sink holds a non-empty directory: with `--force`
  # the tree goes and the file lands (measured on the stock-to-stock pair
  # first, which prints `*deleting x/keep.txt` and then the new file).
  def test_force_replaces_a_non_empty_directory
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        File.write(File.join(source, "clash"), "file\n")
        Dir.mkdir_p(File.join(dest, "clash"))
        File.write(File.join(dest, "clash", "kept.txt"), "old\n")

        assert_equal 0, push_status(options(force_delete: true), source, dest, protocol)
        assert_equal "file\n", File.read(File.join(dest, "clash"))
      end
    end
  end

  # The same transfer without the option is rsync's refusal: a non-zero status,
  # and the directory is still there.
  def test_without_force_a_non_empty_directory_is_a_refusal
    with_trees do |source, dest|
      File.write(File.join(source, "clash"), "file\n")
      Dir.mkdir_p(File.join(dest, "clash"))
      File.write(File.join(dest, "clash", "kept.txt"), "old\n")

      refute_equal 0, push_status(options, source, dest, 30),
        "the replacement should have been refused"
      assert File.directory?(File.join(dest, "clash"))
    end
  end

  # An empty directory is replaced without being asked, which is rsync's own
  # answer and the reason `--force` is about the non-empty case alone.
  def test_an_empty_directory_is_replaced_without_force
    with_trees do |source, dest|
      File.write(File.join(source, "clash"), "file\n")
      Dir.mkdir_p(File.join(dest, "clash"))

      push(options, ["#{source}/"], dest, 30)

      assert_equal "file\n", File.read(File.join(dest, "clash"))
    end
  end

  # --- `--list-only` ------------------------------------------------------

  # A listing changes nothing on disk, and the lines it prints are the ones
  # stock rsync prints for the same tree — compared line for line, so a column
  # or a format that drifted shows up here.
  def test_list_only_prints_the_reference_listing_and_creates_nothing
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        io = IO::Memory.new
        pull(options(list_only: true), source, dest, protocol, io)

        assert_equal ["."], names(dest), "a listing created something at the destination"
        assert_equal reference_listing(source).sort!, io.to_s.lines.map(&.chomp).sort!,
          "the listing differs from the reference's"
      end
    end
  end

  # The same listing with the walk asked for in pieces, which is what
  # `--list-only` asks for now that this side reads a listing as it arrives. A
  # tree this size is one chunk, so what the run proves is that the chunked
  # reader prints a whole walk and closes it; a tree past the sender's lookahead
  # is the shape that arrives in several chunks (`spec/interop_inc_spec.cr`).
  def test_a_chunked_list_only_pull_prints_the_same_listing
    # A chunked list is protocol 30's, so 27 is not one of these runs.
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        io = IO::Memory.new
        pull(options(list_only: true), source, dest, protocol, io, chunked: true)

        assert_equal ["."], names(dest), "a listing created something at the destination"
        assert_equal reference_listing(source).sort!, io.to_s.lines.map(&.chomp).sort!,
          "the chunked listing differs from the reference's at #{protocol}"
      end
    end
  end

  # A push lists too and its peer writes nothing: the option crosses the command
  # line in both directions, and the receiving end is told to create nothing.
  #
  # The lines a *chunked* push prints are the receiving peer's, relayed over the
  # message channel, so `Sender#listing_io` is the one-list shape's sink: this
  # asserts the shape a run whose peer reads one list takes, and
  # `spec/interop_inc_spec.cr` the chunked one.
  def test_list_only_on_a_push_leaves_the_destination_alone
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        io = IO::Memory.new
        push(options(list_only: true), ["#{source}/"], dest, protocol, io)

        assert_equal ["."], names(dest)
        assert_equal reference_listing(source).sort!, io.to_s.lines.map(&.chomp).sort!
      end
    end
  end

  # A nonrecursive listing still lists one level: `--list-only` implies `-d`
  # for the peer and for this side's own sender, so a named directory supplies
  # its immediate contents rather than being skipped. Measured against stock
  # rsync 3.5.0, which prints the root's files and bare subdirectories.
  def test_a_nonrecursive_list_only_lists_one_level
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        io = IO::Memory.new
        transfer = Options.new(list_only: true, preserve_times: true,
          preserve_perms: true, preserve_links: true)
        push(transfer, ["#{source}/"], dest, protocol, io)

        listed = io.to_s.lines.map(&.chomp)
        assert_equal reference_listing(source, recursive: false).sort!, listed.sort!,
          "a nonrecursive listing differs from the reference's at #{protocol}"
        assert_empty io.to_s.lines.select(&.ends_with?("sub/b.txt")),
          "a nonrecursive listing walked below the first level"
      end
    end
  end

  # `--list-only -m` prunes empty directories the way a transfer does, in both
  # listing shapes. Stock rsync 3.5.0 omits the empty chains and still lists
  # the filled ones.
  def test_list_only_with_prune_empty_dirs_omits_empty_chains
    PROTOCOLS.each do |protocol|
      [false, true].each do |chunked|
        next if chunked && protocol < 30

        with_trees do |source, dest|
          io = IO::Memory.new
          pull(options(list_only: true, prune_empty: true), source, dest,
            protocol, io, chunked: chunked)

          names = io.to_s.lines.map(&.split(' ').last)
          refute_includes names, "empty"
          refute_includes names, "empty/nested"
          refute_includes names, "gone"
          assert_includes names, "sub/b.txt"
          assert_includes names, "filled/keep.txt"
        end
      end
    end
  end

  # A link's target is part of the line only when the run preserves links:
  # stock rsync 3.5.0 prints `hello.link -> f.txt` under `-l` and the name alone
  # without it, and this side printed the name alone either way (measured at 27,
  # 30 and 31).
  def test_list_only_names_a_link_target_when_it_preserves_links
    PROTOCOLS.each do |protocol|
      with_link_tree do |source, dest|
        io = IO::Memory.new
        pull(options(list_only: true), source, dest, protocol, io)

        assert_includes io.to_s.lines.map(&.chomp),
          reference_link_line(source, "-rl"), "at #{protocol}"

        plain = IO::Memory.new
        pull(linkless_options(list_only: true), source, dest, protocol, plain)
        assert_includes plain.to_s.lines.map(&.chomp),
          reference_link_line(source, "-r"), "without -l at #{protocol}"
        refute_includes plain.to_s, "-> f.txt"
      end
    end
  end

  # The line stock rsync prints for the link in that tree, under the switches
  # the run asked for.
  private def reference_link_line(source : String, switches : String) : String
    outcome = run_rsync(["--list-only", switches, "#{source}/"])
    unless outcome.status.success?
      raise Error.new("rsync --list-only failed: #{outcome.diagnostics}")
    end

    outcome.stdout.lines.map(&.chomp).find(&.includes?("hello.link")) ||
      raise Error.new("the reference listed no link: #{outcome.stdout}")
  end

  # A tree holding exactly one link and its target.
  private def with_link_tree(&)
    root = File.join(Dir.tempdir, "openrsync-link-list-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      File.write(File.join(source, "f.txt"), "hi\n")
      File.symlink("f.txt", File.join(source, "hello.link"))
      Dir.mkdir_p(dest)
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The same options with links left alone, which is the shape a run has when
  # `-l` is not on the command line.
  private def linkless_options(list_only : Bool) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      list_only: list_only)
  end

  # --- a named source that does not exist --------------------------------

  # The same option on a pull: the *sender* is the side without the name, so it
  # reports the entry and this side carries the deletion out.
  def test_delete_missing_args_deletes_on_a_pull
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        File.write(File.join(dest, "vanished.txt"), "old\n")

        pull(options(delete_missing_args: true), source, dest, protocol, nil,
          ["#{source}/vanished.txt"])

        refute File.exists?(File.join(dest, "vanished.txt")),
          "the pull did not delete the name the sender does not have"
      end
    end
  end

  # The writing half: *this* side is the sender, and the entry it writes for a
  # name it does not have has to be one stock rsync's receiving server accepts.
  # The entry carries no file type at all, and the stock receiver only reads one
  # as a deletion request when its own command line was given
  # `--delete-missing-args` (`flist.c`: `mode != 0 || missing_args != 2`, which
  # without the word is "invalid file mode 00" and exit 2), so this asserts the
  # argv half and the wire half together.
  def test_delete_missing_args_deletes_on_a_push
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        File.write(File.join(dest, "vanished.txt"), "old\n")

        push(options(delete_missing_args: true),
          ["#{source}/vanished.txt", "#{source}/a.txt"], dest, protocol)

        refute File.exists?(File.join(dest, "vanished.txt")),
          "the push did not delete the name this side does not have"
        assert_equal "a\n", File.read(File.join(dest, "a.txt")),
          "the list that carried the typeless entry lost the file beside it"
      end
    end
  end

  # The same push with a chunked list, which is where the entry had been missing
  # altogether: the typeless entry belongs to the *first* chunk, the one the
  # command-line arguments make up, and a walk that never described it left the
  # receiving side with a list that named no deletion and a peer that settled on
  # exit 23.
  def test_delete_missing_args_deletes_on_a_chunked_push
    CHUNKED.each do |protocol|
      with_trees do |source, dest|
        File.write(File.join(dest, "vanished.txt"), "old\n")

        push(options(delete_missing_args: true),
          ["#{source}/vanished.txt", "#{source}/a.txt"], dest, protocol,
          chunked: true)

        refute File.exists?(File.join(dest, "vanished.txt")),
          "the chunked push did not delete the name this side does not have"
        assert_equal "a\n", File.read(File.join(dest, "a.txt")),
          "the chunk that carried the typeless entry lost the file beside it"
      end
    end
  end

  # What a receiving side is allowed to remove. A non-empty directory is not a
  # name a deletion request may take whole without `--force` — measured on stock
  # rsync 3.5.0's own receiving server, which leaves the tree and exits 0 — and
  # `--force` is a word a push sends its receiver.
  def test_delete_missing_args_honours_force_on_a_push
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        Dir.mkdir_p(File.join(dest, "stale", "inner"))
        File.write(File.join(dest, "stale", "inner", "kept.txt"), "kept\n")

        push(options(delete_missing_args: true), ["#{source}/stale"], dest, protocol)
        assert File.exists?(File.join(dest, "stale", "inner", "kept.txt")),
          "a non-empty directory went without --force at #{protocol}"

        push(options(delete_missing_args: true, force_delete: true),
          ["#{source}/stale"], dest, protocol)
        refute File.exists?(File.join(dest, "stale")),
          "--force left the non-empty directory behind at #{protocol}"
      end
    end
  end

  # A delete timing is the other thing that lets a whole tree go, and both of
  # the timings a push can ask for do it: rsync's generator hands its own
  # deletion the recurse bit when the run deletes at all.
  def test_delete_missing_args_honours_the_delete_timing_on_a_push
    {DeleteMode::Before, DeleteMode::During}.each do |timing|
      PROTOCOLS.each do |protocol|
        with_trees do |source, dest|
          Dir.mkdir_p(File.join(dest, "stale", "inner"))
          File.write(File.join(dest, "stale", "inner", "kept.txt"), "kept\n")

          push(options(delete_missing_args: true, del: timing), ["#{source}/stale"],
            dest, protocol)

          refute File.exists?(File.join(dest, "stale")),
            "#{timing} left the non-empty directory behind at #{protocol}"
        end
      end
    end
  end

  # A dry run removes nothing, and a deletion request is no exception.
  def test_delete_missing_args_removes_nothing_on_a_dry_run_push
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        File.write(File.join(dest, "vanished.txt"), "old\n")
        Dir.mkdir_p(File.join(dest, "stale", "inner"))
        File.write(File.join(dest, "stale", "inner", "kept.txt"), "kept\n")

        push(options(delete_missing_args: true, dry_run: DryRun::Full),
          ["#{source}/vanished.txt", "#{source}/stale"], dest, protocol)

        assert File.exists?(File.join(dest, "vanished.txt")),
          "a dry run deleted a name at #{protocol}"
        assert File.exists?(File.join(dest, "stale", "inner", "kept.txt")),
          "a dry run took a directory apart at #{protocol}"
      end
    end
  end

  # A missing name under a parent that is not there either is the one sender
  # error stock rsync calls vanished: it sets `IOERR_VANISHED` in its list's
  # closing word, and its receiving side exits 24 where every other walk error
  # exits 23 (measured at 27, 30 and 31, in both directions;
  # `--ignore-missing-args` alone stays silent at 0, and a general error beside
  # the vanished one settles 23). A chunked list sends nothing of the argument;
  # a single list sends its typeless entry, see the tests below. On a pull this
  # side is that receiving side, so the bit is recorded and the rest of the list
  # still lands.
  def test_a_missing_name_below_a_missing_parent_vanishes_on_a_pull
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        receiver = pull_receiver(options(delete_missing_args: true,
          relative: true), source, dest, protocol,
          ["a/ghost.txt", "a.txt"])

        assert receiver.vanished?, "no vanished bit at #{protocol}"
        assert_equal 0_i64, receiver.errors, "at #{protocol}"
        assert_equal "a\n", File.read(File.join(dest, "a.txt")),
          "the list beside the vanished name did not land at #{protocol}"
      end
    end
  end

  # The sending half: this side is the sender, and the word it closes its list
  # with has to carry the vanished bit stock rsync's receiver settles 24 on —
  # measured here through the peer's own exit status, and on this side's
  # counter besides.
  def test_a_missing_name_below_a_missing_parent_vanishes_on_a_push
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        sender = push_sender(options(delete_missing_args: true,
          relative: true), source, ["a/ghost.txt", "a.txt"], dest, protocol)

        assert_equal 1_i64, sender.vanished, "at #{protocol}"
        assert_equal 0_i64, sender.errors, "at #{protocol}"
        assert_equal "a\n", File.read(File.join(dest, "a.txt")),
          "the list beside the vanished name did not land at #{protocol}"
      end
    end
  end

  # The chunked form of the same push: the vanished name is the walk's to
  # place, and its chunk's closing word carries the bit.
  def test_a_missing_name_below_a_missing_parent_vanishes_on_a_chunked_push
    CHUNKED.each do |protocol|
      with_trees do |source, dest|
        sender = push_sender(options(delete_missing_args: true,
          relative: true), source, ["a/ghost.txt", "a.txt"], dest, protocol,
          chunked: true)

        assert_equal 1_i64, sender.vanished, "at #{protocol}"
        assert_equal 0_i64, sender.errors, "at #{protocol}"
      end
    end
  end

  # A single list under `--relative`, with no `a` on the sending side: stock
  # rsync sends the typeless entry alone, without the absent parent, sets
  # `IOERR_VANISHED` (exit 24) and its receiving side deletes the sink's copy
  # under the parent it has, after a warning that the parent is absent from the
  # list. Measured at 27, 29, 30 and 31 with `-r -R --delete-missing-args`. The
  # entry used to be dropped here, so the sink's copy stayed.
  def test_a_missing_name_below_an_absent_parent_is_sent_alone_in_a_single_list
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        Dir.mkdir_p(File.join(dest, "a"))
        File.write(File.join(dest, "a", "ghost.txt"), "old\n")

        sender = push_sender(options(delete_missing_args: true, relative: true),
          source, ["a/ghost.txt", "a.txt"], dest, protocol)

        assert_equal 1_i64, sender.vanished, "at #{protocol}"
        assert_equal 0_i64, sender.errors, "at #{protocol}"
        refute File.exists?(File.join(dest, "a", "ghost.txt")),
          "the sink's copy was kept at #{protocol}"
        assert_equal "a\n", File.read(File.join(dest, "a.txt")),
          "the list beside the missing name did not land at #{protocol}"
      end
    end
  end

  # The same name chunked keeps stock's incremental behaviour: the walk drops
  # an entry whose parent is absent, so the sink's copy stays and the bit is
  # still set (measured at 30 and 31 with `-r -R --delete-missing-args`).
  def test_a_missing_name_below_an_absent_parent_is_dropped_chunked
    CHUNKED.each do |protocol|
      with_trees do |source, dest|
        Dir.mkdir_p(File.join(dest, "a"))
        File.write(File.join(dest, "a", "ghost.txt"), "old\n")

        sender = push_sender(options(delete_missing_args: true, relative: true),
          source, ["a/ghost.txt", "a.txt"], dest, protocol, chunked: true)

        assert File.exists?(File.join(dest, "a", "ghost.txt")),
          "the chunked list deleted its entry at #{protocol}"
        assert_equal 1_i64, sender.vanished, "at #{protocol}"
      end
    end
  end

  # Without `--relative` the name's parent is the directory stock's sender
  # changes into first. When that directory is not there the change fails: the
  # name is an error (exit 23) and nothing of it travels, with
  # `--delete-missing-args` or `--ignore-missing-args`, and the sender sets
  # `IOERR_GENERAL`, which stops the receiving side deleting anything. So the
  # sink's copy stays and so does a name the listed directory holds beside it
  # (measured at 27 to 31, single and chunked lists).
  def test_a_missing_name_under_an_absent_directory_is_an_error
    [{PROTOCOLS, false}, {CHUNKED, true}].each do |protocols, chunked|
      protocols.each do |protocol|
        [options(delete_missing_args: true, del: DeleteMode::Before),
         options(ignore_missing_args: true, del: DeleteMode::Before)].each do |opts|
          with_trees do |source, dest|
            Dir.mkdir_p(File.join(dest, "nosub"))
            File.write(File.join(dest, "nosub", "gone"), "old\n")
            File.write(File.join(dest, "extra.txt"), "old\n")

            # `sub/` sends its contents to the root of the sink, which the
            # list covers, so a deletion there would take `extra.txt`.
            sender = push_sender(opts, source, ["nosub/gone", "sub/"], dest,
              protocol, chunked: chunked, statuses: [23])

            assert_equal 1_i64, sender.errors, "at #{protocol}"
            assert_equal 0_i64, sender.vanished, "at #{protocol}"
            assert File.exists?(File.join(dest, "nosub", "gone")),
              "the sink's copy was deleted at #{protocol}"
            assert File.exists?(File.join(dest, "extra.txt")),
              "a deletion went ahead after IOERR_GENERAL at #{protocol}"
            assert_equal "b\n", File.read(File.join(dest, "b.txt")),
              "the list beside the missing name did not land at #{protocol}"
          end
        end
      end
    end
  end

  # `--ignore-missing-args` on its own is the *sender's* option: the name is
  # dropped in silence and nothing about it travels, so the peer is never told
  # the option and the sink's copy stays. This is the one shape where an
  # over-eager sending side is refused outright by stock rsync — a typeless
  # entry from a peer that was not given `--delete-missing-args` is exit 2 with
  # "invalid file mode 00" — which is why it is worth a spec of its own.
  def test_ignore_missing_args_pushes_no_entry_for_a_missing_source
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        File.write(File.join(dest, "vanished.txt"), "old\n")

        push(options(ignore_missing_args: true),
          ["#{source}/vanished.txt", "#{source}/a.txt"], dest, protocol)

        assert File.exists?(File.join(dest, "vanished.txt")),
          "an ignored name was deleted at #{protocol}"
        assert_equal "a\n", File.read(File.join(dest, "a.txt")),
          "the rest of the list did not travel at #{protocol}"
      end
    end
  end

  # The same shape chunked, where an ignored name leaves the first chunk with
  # nothing of its own to carry.
  def test_ignore_missing_args_pushes_no_entry_for_a_missing_source_chunked
    CHUNKED.each do |protocol|
      with_trees do |source, dest|
        File.write(File.join(dest, "vanished.txt"), "old\n")

        push(options(ignore_missing_args: true),
          ["#{source}/vanished.txt", "#{source}/a.txt"], dest, protocol,
          chunked: true)

        assert File.exists?(File.join(dest, "vanished.txt")),
          "an ignored name was deleted at #{protocol}"
        assert_equal "a\n", File.read(File.join(dest, "a.txt")),
          "the rest of the list did not travel at #{protocol}"
      end
    end
  end

  # --- `--use-qsort` -------------------------------------------------------

  # The option is not one stock rsync 3.5.0 has: this build compiles it out, so
  # a client that passed it would be refused by the reference peer. Nothing of
  # it can reach the wire, which is why this port reads it as the local choice
  # it is and writes no word for it.
  def test_use_qsort_is_not_an_option_the_reference_peer_has
    outcome = run_rsync(["--use-qsort", Dir.tempdir, Dir.tempdir])

    refute outcome.status.success?, "--use-qsort was accepted by stock rsync"
    assert_includes outcome.diagnostics, "unknown option"
  end

  # --- the server role ----------------------------------------------------

  # A stock client that pushes with `-d` gets one level, and the directories it
  # lists are made with the attributes the sender described rather than left as
  # a fresh mkdir would.
  def test_a_stock_client_pushing_with_dirs_gets_one_level
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        outcome = stock_push(source, dest, protocol, ["-d", "-tlp"])

        assert outcome.status.success?, outcome.diagnostics
        assert_empty names(dest).select { |name| name.count('/') > 0 }
        assert_equal File.info(File.join(source, "sub")).permissions.value & 0o777,
          File.info(File.join(dest, "sub")).permissions.value & 0o777
        assert_equal File.info(File.join(source, "sub")).modification_time.to_unix,
          File.info(File.join(dest, "sub")).modification_time.to_unix,
          "a -d directory kept a fresh mkdir's stamp instead of the sender's"
      end
    end
  end

  # A stock client that pushes with `--list-only` is told to create nothing, and
  # this side's server receiver honours it: the run succeeds and the destination
  # is untouched.
  def test_a_stock_client_pushing_with_list_only_creates_nothing
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        outcome = stock_push(source, dest, protocol, ["-a", "--list-only"])

        assert outcome.status.success?, outcome.diagnostics
        assert_equal ["."], names(dest), "the server created something under --list-only"
      end
    end
  end

  # A stock client that pushes `-m` sends the whole list; the pruning is the
  # receiving side's, and this side's server must not create the empty chains.
  def test_a_stock_client_pushing_with_prune_empty_dirs_gets_no_empty_chains
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        outcome = stock_push(source, dest, protocol, ["-a", "-m"])

        assert outcome.status.success?, outcome.diagnostics
        held = names(dest)
        refute_includes held, "gone"
        refute_includes held, "empty"
        assert_includes held, "sub/deep/c.txt"
      end
    end
  end

  # A stock client that pushes `--delete-missing-args` for a name it does not
  # have: the entry arrives with no file type, and this side deletes the copy at
  # the sink.
  def test_a_stock_client_pushing_delete_missing_args_deletes_the_copy
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        File.write(File.join(dest, "vanished.txt"), "old\n")

        outcome = stock_push(source, dest, protocol,
          ["-a", "--delete-missing-args", "#{source}/vanished.txt"])

        assert outcome.status.success?, outcome.diagnostics
        refute File.exists?(File.join(dest, "vanished.txt"))
      end
    end
  end

  # A stock client that pushes `-C` asks this side's server for the same ignore
  # list. The rules travel in the client's filter list, and the deletion side of
  # the pair is where a receiving server needs them too: a name the rules hide
  # is not deleted from the sink under a plain `--delete`.
  def test_a_stock_client_pushing_with_cvs_exclude_keeps_the_ignored_names
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        outcome = stock_push(source, dest, protocol, ["-a", "-C"])

        assert outcome.status.success?, outcome.diagnostics
        refute File.exists?(File.join(dest, "compiled.o")),
          "an ignored name was transferred"
        assert File.file?(File.join(dest, "kept.txt"))
      end
    end
  end

  # `--filter=-C` is not the `C` letter: a stock client sends the rule `-C` to
  # its sender (below 29 it sends the names instead), so a server sender has to
  # expand the rule itself. Pulled from this port's server, a stock client gets
  # the tree a stock server gives: the built-in names are gone, and the
  # `.cvsignore` names are not, because a rule `-C` has no per-directory half
  # (#200).
  def test_a_stock_client_pulling_a_cvs_rule_from_this_ports_server
    [29, 30, 31].each do |protocol|
      with_trees do |source, dest|
        reference = sibling_of(dest, "reference")
        ours = stock_run(source, dest, protocol, ["-a", "--filter=-C"], served: true, push: false)
        theirs = stock_run(source, reference, protocol, ["-a", "--filter=-C"], served: false, push: false)

        assert ours.status.success?, "protocol #{protocol}: #{ours.diagnostics}"
        assert theirs.status.success?, "protocol #{protocol}: #{theirs.diagnostics}"
        assert_equal names(reference), names(dest), "protocol #{protocol}"
        refute File.exists?(File.join(dest, "compiled.o")),
          "protocol #{protocol}: an ignored name was sent"
        assert File.file?(File.join(dest, "sub", "local.txt")),
          "protocol #{protocol}: a rule -C has no .cvsignore half"
      end
    end
  end

  # --- a relative transfer and its deletions (issue 181) -------------------

  # A `-R` run below protocol 30 deletes what the named directory holds and
  # nothing beside it. Below 30 under `--relative` the sender's list says whether
  # a directory below the named one has content of its own only through the
  # name-prefix bit (stock's receiver reads it that way), so a list without it
  # left the names under that directory out of the sink's delete scan. Every
  # run here has `h/e` and its extraneous names under the named `h`, and the two
  # names outside the transfer root that must survive: `keep` beside `h` and
  # `k/keep` in another directory.
  RELATIVE_DELETE_PROTOCOLS = [27, 29, 30, 31]

  # Our client sends `-R src/./h` (and with a trailing slash) to a stock receiver.
  def test_a_relative_push_deletes_under_the_named_directory
    timings = [DeleteMode::Before, DeleteMode::During, DeleteMode::After, DeleteMode::Delay]
    RELATIVE_DELETE_PROTOCOLS.each do |protocol|
      ["", "/"].each do |slash|
        timings.each do |timing|
          with_relative_trees do |source, dest|
            push(options(relative: true, del: timing), ["#{source}/./h#{slash}"], dest, protocol)

            assert_relative_deletes(dest, "our push at #{protocol} (#{timing}, slash #{slash.inspect})")
          end
        end
      end
    end
  end

  # A stock client pushes `-R src/./h` to this side's server, the receiving side.
  def test_a_stock_client_relative_push_deletes_under_the_named_directory
    RELATIVE_DELETE_PROTOCOLS.each do |protocol|
      ["--delete-before", "--delete-during", "--delete-after", "--delete-delay"].each do |timing|
        with_relative_trees do |source, dest|
          outcome = stock_run("#{source}/./h", dest, protocol, ["-aR", timing],
            served: true, push: true)

          assert outcome.status.success?, outcome.diagnostics
          assert_relative_deletes(dest, "a stock push at #{protocol} (#{timing})")
        end
      end
    end
  end

  # Our client pulls `-R src/./h` from a stock sender.
  def test_a_relative_pull_by_our_client_deletes_under_the_named_directory
    timings = [DeleteMode::Before, DeleteMode::During, DeleteMode::After, DeleteMode::Delay]
    RELATIVE_DELETE_PROTOCOLS.each do |protocol|
      timings.each do |timing|
        with_relative_trees do |source, dest|
          pull(options(relative: true, del: timing), source, dest, protocol, nil,
            sources: ["#{source}/./h"])

          assert_relative_deletes(dest, "our pull at #{protocol} (#{timing})")
        end
      end
    end
  end

  # A stock client pulls `-R src/./h` from this side's server, the sending side
  # whose list is the one that lost the names.
  def test_a_stock_client_relative_pull_from_our_server_deletes_under_the_named_directory
    RELATIVE_DELETE_PROTOCOLS.each do |protocol|
      ["--delete-before", "--delete-during", "--delete-after", "--delete-delay"].each do |timing|
        with_relative_trees do |source, dest|
          outcome = stock_run("#{source}/./h", dest, protocol, ["-aR", timing],
            served: true, push: false)

          assert outcome.status.success?, outcome.diagnostics
          assert_relative_deletes(dest, "a stock pull at #{protocol} (#{timing})")
        end
      end
    end
  end

  # A source with an empty `h/e`, and a destination holding `h/e/g` and
  # `h/e/c/f` (the names the delete must remove, `h/e/c` included), plus two
  # names outside the transfer root: `keep` beside `h`, and `k/keep` in another
  # directory of the destination.
  private def with_relative_trees(&)
    root = File.join(Dir.tempdir, "openrsync-relative-delete-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(File.join(source, "h", "e"))
      Dir.mkdir_p(File.join(dest, "h", "e", "c"))
      File.write(File.join(dest, "h", "e", "g"), "old\n")
      File.write(File.join(dest, "h", "e", "c", "f"), "old\n")
      Dir.mkdir_p(File.join(dest, "k"))
      File.write(File.join(dest, "keep"), "keep\n")
      File.write(File.join(dest, "k", "keep"), "keep\n")
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # What a `-R src/./h` run must leave: `h/e` still there, the names under it
  # gone, and both names outside the transfer root untouched.
  private def assert_relative_deletes(dest : String, context : String) : Nil
    assert File.directory?(File.join(dest, "h", "e")), "#{context}: h/e was removed"
    refute File.exists?(File.join(dest, "h", "e", "g")), "#{context}: h/e/g was kept"
    refute File.exists?(File.join(dest, "h", "e", "c")), "#{context}: h/e/c was kept"
    assert File.exists?(File.join(dest, "keep")), "#{context}: keep beside h was deleted"
    assert File.exists?(File.join(dest, "k", "keep")), "#{context}: k/keep was deleted"
  end

  # --- a --files-from name that is a directory (issue 205) -----------------

  # A list that names a directory without its content (no `-r`, no trailing
  # slash) sends it as a bare entry, `NO_CONTENT_DIR` alone from protocol 30, so
  # a `--delete` on the receiving side does not take what that directory holds
  # and the list does not name. Here this port's server is the sender: a stock
  # client pulls the list and keeps `p/n/extra` as stock does.
  def test_a_listed_directory_keeps_its_extra_names_when_this_ports_server_sends
    PROTOCOLS.each do |protocol|
      with_listed_trees do |source, dest, reference, list|
        ours = stock_run(source, dest, protocol, listed_delete_flags(list),
          served: true, push: false)
        theirs = stock_run(source, reference, protocol, listed_delete_flags(list),
          served: false, push: false)

        assert ours.status.success?, "protocol #{protocol}: #{ours.diagnostics}"
        assert theirs.status.success?, "protocol #{protocol}: #{theirs.diagnostics}"
        assert File.file?(File.join(dest, "p", "n", "extra")),
          "protocol #{protocol}: a name the listed directory holds was deleted"
        assert_equal names(reference), names(dest), "protocol #{protocol}"
      end
    end
  end

  # The same list pushed by this side's sender to a stock receiver, the other
  # way the sender's flags reach a peer.
  def test_a_listed_directory_keeps_its_extra_names_when_this_port_pushes
    PROTOCOLS.each do |protocol|
      with_listed_trees do |source, dest, reference, list|
        push_names(options(dirs: true, relative: true, del: DeleteMode::Before),
          source, FilesFrom.parse_all("p/n\n"), dest, protocol)
        theirs = stock_run(source, reference, protocol, listed_delete_flags(list),
          served: false, push: true)

        assert theirs.status.success?, "protocol #{protocol}: #{theirs.diagnostics}"
        assert File.file?(File.join(dest, "p", "n", "extra")),
          "protocol #{protocol}: a name the listed directory holds was deleted"
        assert_equal names(reference), names(dest), "protocol #{protocol}"
      end
    end
  end

  # --- the contents of a listed directory without -R (issue 271) ----------

  # `p/n/` without --relative sends the contents of `p/n` at the top, and the top
  # is the transfer root: stock sends it as `.`, so `--delete` clears the
  # destination root and the root takes `p/n`'s stamp. Here this port's server
  # is the sender, which a stock client pulls from.
  def test_a_listed_contents_name_clears_and_stamps_the_root_when_this_ports_server_sends
    [27, 29, 30, 31].each do |protocol|
      with_contents_trees do |source, dest, reference, list|
        flags = ["-t", "--no-relative", "--delete", "--files-from=#{list}"]
        ours = stock_run(source, dest, protocol, flags, served: true, push: false)
        theirs = stock_run(source, reference, protocol, flags, served: false, push: false)

        assert ours.status.success?, "protocol #{protocol}: #{ours.diagnostics}"
        assert theirs.status.success?, "protocol #{protocol}: #{theirs.diagnostics}"
        refute File.exists?(File.join(dest, "old")),
          "protocol #{protocol}: a name at the root was kept"
        assert_equal names(reference), names(dest), "protocol #{protocol}"
        assert_equal File.info(reference).modification_time.to_unix,
          File.info(dest).modification_time.to_unix, "protocol #{protocol}: the root's stamp"
      end
    end
  end

  # The same list pushed by this side's sender to a stock receiver.
  def test_a_listed_contents_name_clears_the_root_when_this_port_pushes
    [27, 29, 30, 31].each do |protocol|
      with_contents_trees do |source, dest, reference, list|
        push_names(options(dirs: true, del: DeleteMode::Before, files_from: true),
          source, FilesFrom.parse_all("p/n/\n"), dest, protocol)
        theirs = stock_run(source, reference, protocol,
          ["-t", "--no-relative", "--delete", "--files-from=#{list}"], served: false, push: true)

        assert theirs.status.success?, "protocol #{protocol}: #{theirs.diagnostics}"
        refute File.exists?(File.join(dest, "old")),
          "protocol #{protocol}: a name at the root was kept"
        assert_equal names(reference), names(dest), "protocol #{protocol}"
        assert_equal File.info(reference).modification_time.to_unix,
          File.info(dest).modification_time.to_unix, "protocol #{protocol}: the root's stamp"
      end
    end
  end

  # A source whose `p/n` has a file and a stamp of its own, and destinations (this
  # side's and the stock reference) holding extra names at the root and in `p/n`.
  # *list* names `p/n/`.
  private def with_contents_trees(&)
    root = File.join(Dir.tempdir, "openrsync-contents-interop-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    list = File.join(root, "list")
    begin
      Dir.mkdir_p(File.join(source, "p", "n"))
      File.write(File.join(source, "p", "n", "f"), "f\n")
      File.utime(Time.utc(2020, 1, 1), Time.utc(2020, 1, 1), File.join(source, "p", "n"))
      File.utime(Time.utc(2023, 1, 1), Time.utc(2023, 1, 1), source)
      [dest, reference].each do |tree|
        Dir.mkdir_p(File.join(tree, "p", "n"))
        File.write(File.join(tree, "old"), "old\n")
        File.write(File.join(tree, "p", "n", "extra"), "extra\n")
      end
      File.write(list, "p/n/\n")
      yield source, dest, reference, list
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # --- a directory named bare and a file in it (issue 208) ----------------

  # The two orders a list can name a directory and a file in it. The directory
  # is named bare, and the implied parent of the file names it again: one name
  # written twice on the wire, which the receiving side folds into one entry.
  BARE_LISTS = ["p/n\np/n/f\n", "p/n/f\np/n\n"]

  # A stock client pushes the list to this side's server with the flags that
  # keep the directory bare: no `-r`, so the names beside it and outside the
  # transfer root must survive, at each protocol, with one list and with
  # incremental recursion, under each delete timing.
  def test_a_stock_client_push_keeps_the_names_beside_a_bare_directory_and_its_file
    BARE_LISTS.each do |text|
      PROTOCOLS.each do |protocol|
        inc_modes(protocol).each do |inc|
          ["--delete", "--delete-before", "--delete-after", "--delete-delay"].each do |timing|
            context = "list #{text.inspect}, protocol #{protocol}, #{inc}, #{timing}"
            bare_push(text, protocol, ["-tpR", timing, inc]) do |dest, reference, outside|
              assert_bare_names_kept(dest, reference, outside, context)
            end
          end
        end
      end
    end
  end

  # The same names under `-d`, which marks every listed directory bare.
  def test_a_stock_client_push_keeps_the_names_beside_a_bare_directory_under_dirs
    BARE_LISTS.each do |text|
      PROTOCOLS.each do |protocol|
        bare_push(text, protocol, ["-tpRd", "--delete"]) do |dest, reference, outside|
          assert_bare_names_kept(dest, reference, outside,
            "list #{text.inspect}, protocol #{protocol}, -d")
        end
      end
    end
  end

  # `--delete-excluded` scans only what the list does not keep bare: a name the
  # exclusion covers beside the bare directory stays, as stock keeps it.
  def test_a_stock_client_push_keeps_an_excluded_name_beside_a_bare_directory
    BARE_LISTS.each do |text|
      PROTOCOLS.each do |protocol|
        bare_push(text, protocol, ["-tpR", "--delete", "--delete-excluded", "--exclude=extra"]) do |dest, reference, outside|
          assert_bare_names_kept(dest, reference, outside,
            "list #{text.inspect}, protocol #{protocol}, --delete-excluded")
        end
      end
    end
  end

  # `--no-implied-dirs` names the parent of a file from protocol 30, marked as
  # the bare pair is. Below 30 stock's own receiver refuses such a list, so only
  # 30 and 31 are compared here.
  def test_a_stock_client_push_keeps_the_names_beside_a_bare_directory_without_implied_dirs
    BARE_LISTS.each do |text|
      [30, 31].each do |protocol|
        bare_push(text, protocol, ["-tpR", "--delete", "--no-implied-dirs"]) do |dest, reference, outside|
          assert_bare_names_kept(dest, reference, outside,
            "list #{text.inspect}, protocol #{protocol}, --no-implied-dirs")
        end
      end
    end
  end

  # A dry run reports the deletions a run would make: none beside the bare
  # directory, the same lines stock prints.
  def test_a_dry_run_of_a_bare_directory_reports_what_stock_reports
    BARE_LISTS.each do |text|
      PROTOCOLS.each do |protocol|
        bare_push(text, protocol, ["-tpRd", "--delete", "-n", "-v"]) do |dest, reference, outside, ours, theirs|
          context = "list #{text.inspect}, protocol #{protocol}, -n"
          assert_bare_names_kept(dest, reference, outside, context)
          assert_equal deletions(theirs), deletions(ours), context
        end
      end
    end
  end

  # This side's own sender pushing the same names to this side's server: the
  # list it writes holds the directory once, so the names stay, as stock keeps them.
  def test_a_push_from_this_port_keeps_the_names_beside_a_bare_directory
    BARE_LISTS.each do |text|
      PROTOCOLS.each do |protocol|
        inc_modes(protocol).each do |inc|
          with_bare_trees(text) do |source, dest, reference, list, outside|
            push_to_our_receiver(options(dirs: true, relative: true,
              del: DeleteMode::Before), source, FilesFrom.parse_all(text), dest,
              protocol, chunked: inc == "--inc-recursive")
            theirs = stock_run(source, reference, protocol,
              ["-tpRd", "--delete", inc, "--files-from=#{list}"], served: false, push: true)

            assert theirs.status.success?, "protocol #{protocol}: #{theirs.diagnostics}"
            assert_bare_names_kept(dest, reference, outside,
              "list #{text.inspect}, protocol #{protocol}, #{inc}, this port pushes")
          end
        end
      end
    end
  end

  # The modes a run is tried in: one list always, and incremental recursion
  # from protocol 30, which is where stock's client asks for it.
  private def inc_modes(protocol : Int32) : Array(String)
    protocol >= 30 ? ["--no-inc-recursive", "--inc-recursive"] : ["--no-inc-recursive"]
  end

  # One stock client push of the bare trees with *flags* and the list, once to
  # this side's server and once to stock rsync. Both must succeed, and the block
  # gets the two destinations, the name outside the transfer root and the two
  # outcomes.
  private def bare_push(text : String, protocol : Int32, flags : Array(String), &)
    with_bare_trees(text) do |source, dest, reference, list, outside|
      full = flags + ["--files-from=#{list}"]
      ours = stock_run(source, dest, protocol, full, served: true, push: true)
      theirs = stock_run(source, reference, protocol, full, served: false, push: true)

      assert ours.status.success?, "protocol #{protocol}: #{ours.diagnostics}"
      assert theirs.status.success?, "protocol #{protocol}: #{theirs.diagnostics}"
      yield dest, reference, outside, ours, theirs
    end
  end

  # The trees for a bare list: a source with a file under the listed directory
  # and a name beside it, and destinations (this side's and the stock reference)
  # holding extra names under the directory, beside it and in another directory,
  # plus a name outside the transfer root.
  private def with_bare_trees(text : String, &)
    root = File.join(Dir.tempdir, "openrsync-bare-interop-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    list = File.join(root, "list")
    outside = File.join(root, "outside")
    begin
      {"p/n/f" => "f\n", "p/other/g" => "g\n"}.each do |name, body|
        Dir.mkdir_p(File.dirname(File.join(source, name)))
        File.write(File.join(source, name), body)
      end
      [dest, reference].each do |tree|
        {"p/n/extra" => "extra\n", "p/other/keep" => "keep\n", "z/keep" => "keep\n"}.each do |name, body|
          Dir.mkdir_p(File.dirname(File.join(tree, name)))
          File.write(File.join(tree, name), body)
        end
      end
      File.write(outside, "outside\n")
      File.write(list, text)
      yield source, dest, reference, list, outside
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The deletions a dry run announces, the `deleting` lines of its output.
  private def deletions(outcome : RunOutcome) : Array(String)
    outcome.stdout.lines.select(&.starts_with?("deleting"))
  end

  # What a bare-listed push must leave: the names under the directory, beside it,
  # in another directory and outside the transfer root survive, and the tree is
  # the one stock leaves.
  private def assert_bare_names_kept(dest : String, reference : String,
                                     outside : String, context : String) : Nil
    assert File.file?(File.join(dest, "p", "n", "extra")),
      "#{context}: a name the listed directory holds was deleted"
    assert File.file?(File.join(dest, "p", "other", "keep")),
      "#{context}: a name beside the listed directory was deleted"
    assert File.file?(File.join(dest, "z", "keep")),
      "#{context}: a name in another directory was deleted"
    assert File.file?(outside), "#{context}: a name outside the transfer root was deleted"
    assert_equal names(reference), names(dest), context
  end

  # This side's client pushing to this side's own server role: the argv the
  # client would hand a stock server, with this port's server in place of `rsync`.
  private def push_to_our_receiver(options : Options, source : String,
                                   names : Array(FilesFrom::Name), dest : String,
                                   protocol : Int32, chunked : Bool) : Nil
    argv = ServerArgs.build(options, :sender, sink: dest, protocol: protocol,
      inc_recurse: chunked)
    argv[0] = server_binary
    run_client(argv, protocol, chunked) do |session|
      Sender.new(session, options, ["#{source}/"], names: names).run
    end
  end

  # The flags a stock run takes the list with: `--delete` and the list itself,
  # which the client reads and forwards.
  private def listed_delete_flags(list : String) : Array(String)
    ["-tpR", "--delete", "--files-from=#{list}"]
  end

  # A source with a file in a listed directory and one beside it, and the
  # destinations (this side's and the stock reference) holding extra names in
  # both. *list* names `p/n` only.
  private def with_listed_trees(&)
    root = File.join(Dir.tempdir, "openrsync-listed-interop-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    list = File.join(root, "list")
    begin
      {"p/n/f" => "f\n", "p/other/g" => "g\n"}.each do |name, text|
        Dir.mkdir_p(File.dirname(File.join(source, name)))
        File.write(File.join(source, name), text)
      end
      [dest, reference].each do |tree|
        {"p/n/extra" => "extra\n", "p/other/keep" => "keep\n"}.each do |name, text|
          Dir.mkdir_p(File.dirname(File.join(tree, name)))
          File.write(File.join(tree, name), text)
        end
      end
      File.write(list, "p/n\n")
      yield source, dest, reference, list
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # --- the harness ---------------------------------------------------------

  # The options of a run in the client role. `-r` is what every run carries
  # except the `-d` ones, which are the shape under test.
  private def options(dirs : Bool = false, prune_empty : Bool = false,
                      cvs_exclude : Bool = false, force_delete : Bool = false,
                      list_only : Bool = false, ignore_missing_args : Bool = false,
                      delete_missing_args : Bool = false, relative : Bool = false,
                      no_implied_dirs : Bool = false,
                      del : DeleteMode = DeleteMode::None,
                      dry_run : DryRun = DryRun::Disabled,
                      files_from : Bool = false) : Options
    Options.new(recursive: !dirs, preserve_times: true, preserve_perms: true,
      preserve_links: true, dirs: dirs, prune_empty: prune_empty,
      cvs_exclude: cvs_exclude, force_delete: force_delete,
      list_only: list_only, ignore_missing_args: ignore_missing_args,
      delete_missing_args: delete_missing_args, relative: relative,
      noimpdirs: no_implied_dirs, del: del, dry_run: dry_run,
      files_from: files_from)
  end

  # A push this side sends with stock rsync receiving.
  #
  # *chunked* asks for incremental recursion, which is this side's own decision
  # (the `i` capability letter) and is the shape a walk sends one directory at a
  # time; a caller that does not ask for it sends one list.
  private def push(options : Options, sources : Array(String), dest : String,
                   protocol : Int32, io : IO? = nil, chunked : Bool = false,
                   rules : Rules = Rules.new) : Nil
    argv = ServerArgs.build(options, :sender, sink: dest, protocol: protocol,
      inc_recurse: chunked)
    run_client(argv, protocol, chunked) do |session|
      sender = Sender.new(session, options, sources, rules)
      sender.listing_io = io if io
      sender.run
    end
  end

  # One push this side sends, built from a `--files-from` list it has already
  # read (*names*), to a stock receiver.
  private def push_names(options : Options, source : String,
                         names : Array(FilesFrom::Name), dest : String,
                         protocol : Int32) : Nil
    argv = ServerArgs.build(options, :sender, sink: dest, protocol: protocol)
    run_client(argv, protocol) do |session|
      Sender.new(session, options, ["#{source}/"], names: names).run
    end
  end

  # One pull this side receives, from a stock sender.
  private def pull(options : Options, source : String, dest : String,
                   protocol : Int32, io : IO? = nil,
                   sources : Array(String)? = nil,
                   chunked : Bool = false, rules : Rules = Rules.new) : Nil
    argv = ServerArgs.build(options, :receiver,
      sources: sources || ["#{source}/"], protocol: protocol,
      inc_recurse: chunked)
    run_client(argv, protocol, chunked) do |session|
      receiver = Receiver.new(session, options, dest, rules, sources: sources || ["#{source}/"])
      receiver.listing_io = io if io
      receiver.run
    end
  end

  # A pull whose receiver is the point: what it recorded about the list. The
  # stock sender says the name vanished on its own stderr and settles on 24,
  # so this runner insists only that this side did not raise and that the peer
  # settled on one of its own codes.
  private def pull_receiver(options : Options, source : String, dest : String,
                            protocol : Int32,
                            sources : Array(String)) : Receiver
    argv = ServerArgs.build(options, :receiver, sources: sources,
      protocol: protocol)
    receiver : Receiver? = nil
    Dir.cd(source) do
      child = Transport::Child.new(argv)
      session = Session.new(Wire.new(child), local_version: protocol)
      session.wire.timeout = PEER_DEADLINE
      begin
        Handshake.client(session)
        receiver = Receiver.new(session, options, dest, sources: sources)
        receiver.run
      ensure
        child.close_write rescue nil
      end
      status = child.wait(PEER_DEADLINE)
      assert_includes [0, 24], status,
        "the stock sender settled on #{status}: #{(child.stderr.gets_to_end rescue "")}"
    end
    receiver || raise "the pull never built a receiver"
  end

  # A push whose sender is the point: what it counted while walking. The stock
  # receiver settles on 24 for a vanished-only list, so the same tolerance as
  # the pull helper applies.
  private def push_sender(options : Options, source : String,
                          sources : Array(String), dest : String,
                          protocol : Int32, chunked : Bool = false,
                          statuses : Array(Int32) = [0, 24]) : Sender
    argv = ServerArgs.build(options, :sender, sink: dest, protocol: protocol,
      inc_recurse: chunked)
    sender : Sender? = nil
    Dir.cd(source) do
      child = Transport::Child.new(argv)
      session = Session.new(Wire.new(child), local_version: protocol,
        inc_recurse_requested: chunked)
      session.wire.timeout = PEER_DEADLINE
      begin
        Handshake.client(session)
        sender = Sender.new(session, options, sources)
        sender.run
      ensure
        child.close_write rescue nil
      end
      status = child.wait(PEER_DEADLINE)
      assert_includes statuses, status,
        "the stock receiver settled on #{status}: #{(child.stderr.gets_to_end rescue "")}"
    end
    sender || raise "the push never built a sender"
  end

  # The `-i` report of a pull, which is where a transfer whose tree is the same
  # either way shows what it decided.
  private def pull_report(options : Options, source : String, dest : String,
                          protocol : Int32) : String
    io = IO::Memory.new
    argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"],
      protocol: protocol)
    run_client(argv, protocol) do |session|
      receiver = Receiver.new(session, options, dest, sources: ["#{source}/"])
      receiver.itemize_io = io
      receiver.run
    end
    io.to_s
  end

  # A push whose exit status is the point: what stock rsync settled on, read
  # from the peer's own status. A source the walk could not read is rsync's 23,
  # which is the number the option under test is being asked to change.
  private def push_status(options : Options, source : String, dest : String,
                          protocol : Int32, sources : Array(String)? = nil) : Int32
    argv = ServerArgs.build(options, :sender, sink: dest, protocol: protocol)
    child = Transport::Child.new(argv)
    session = Session.new(Wire.new(child), local_version: protocol)
    session.wire.timeout = PEER_DEADLINE
    failed = false
    failure : Exception? = nil
    begin
      Handshake.client(session)
      Sender.new(session, options, sources || ["#{source}/"]).run
    rescue error
      failed = true
      failure = error
    ensure
      child.close_write rescue nil
    end

    status = child.wait(PEER_DEADLINE)
    diagnostics = (child.stderr.gets_to_end rescue "")
    if failure.is_a?(IO::Error) || failure.is_a?(OpenRsyncCrystalCore::ProtocolError)
      raise Error.new("this side raised #{failure.message}; rsync exited #{status}: #{diagnostics}")
    end
    return 23 if status.zero? && failed

    status
  end

  private def run_client(argv : Array(String), protocol : Int32,
                         chunked : Bool = false, &) : Nil
    child = Transport::Child.new(argv)
    session = Session.new(Wire.new(child), local_version: protocol,
      inc_recurse_requested: chunked)
    session.wire.timeout = PEER_DEADLINE
    failure : Exception? = nil
    begin
      Handshake.client(session)
      yield session
    rescue error
      failure = error
    ensure
      child.close_write rescue nil
      stderr = (child.stderr.gets_to_end rescue "")
      status = (child.wait(PEER_DEADLINE) rescue -1)
      raise Error.new("this side raised #{failure.message}; rsync exited " \
                      "#{status}: #{stderr}") if failure
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      assert_equal "", stderr
    end
  end

  # A stock client pushing at this side's server role, through the stand-in for
  # ssh and the server entry point this library ships. *flags* is the whole flag
  # set, so the shape under test is never overridden by `-a`'s `-r`.
  private def stock_push(source : String, dest : String, protocol : Int32,
                         flags : Array(String)) : RunOutcome
    argv = flags + ["--protocol=#{protocol}", "-e", stand_in,
                    "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"]
    run_rsync(argv)
  end

  # A stock client's transfer through the stand-in for ssh, with this port's
  # server as the far end when *served* is set and stock rsync otherwise. A pull
  # takes the source from the far end and writes *dest*; a push does the reverse.
  #
  # `--protocol` comes before the flags: stock rsync 3.5.0 refuses a push whose
  # `--filter=-C` is read before the protocol, at 27 and 29 ("filter rules are
  # too modern for remote rsync"), and accepts it the other way round (#200).
  private def stock_run(source : String, dest : String, protocol : Int32,
                        flags : Array(String), served : Bool, push : Bool) : RunOutcome
    argv = ["--protocol=#{protocol}"] + flags + ["-e", stand_in]
    argv << "--rsync-path=#{server_binary}" if served
    if push
      argv += ["#{source}/", "host:#{dest}/"]
    else
      argv += ["host:#{source}/", "#{dest}/"]
    end
    run_rsync(argv)
  end

  # A directory beside *path*, made empty, for the stock run to compare with.
  private def sibling_of(path : String, name : String) : String
    sibling = File.join(File.dirname(path), name)
    Dir.mkdir_p(sibling)
    sibling
  end

  private record RunOutcome, status : Process::Status, stdout : String, diagnostics : String

  private def run_rsync(argv : Array(String)) : RunOutcome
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

    RunOutcome.new(status, output.to_s, diagnostics.to_s)
  end

  # What stock rsync prints for the tree when it lists it itself: the same lines
  # a pull from a stock sender produces, in the same order, because both are the
  # sending walk's order.
  private def reference_listing(source : String,
                                recursive : Bool = true) : Array(String)
    argv = ["--list-only"]
    argv << "-r" if recursive
    argv << "#{source}/"
    outcome = run_rsync(argv)
    raise Error.new("rsync --list-only failed: #{outcome.diagnostics}") unless outcome.status.success?

    outcome.stdout.lines.map(&.chomp)
  end

  # Every name under a tree, transfer relative and sorted, with "." for the
  # root itself.
  private def names(root : String) : Array(String)
    prefix = root.ends_with?("/") ? root : "#{root}/"
    entries = Dir.glob("#{prefix}**/*", match: File::MatchOptions.glob_default |
                                               File::MatchOptions::DotFiles)
      .map { |path| path[prefix.size..] }
    entries << "."
    entries.sort!
  end

  # A sink's copy of a directory a `-d` list will carry, with a mode and a stamp
  # that are neither a fresh mkdir's nor the sender's, so a run that left it
  # alone is visible in both fields.
  private def old_sink(path : String) : Nil
    Dir.mkdir_p(path)
    File.chmod(path, 0o700)
    old = Time.unix(1_500_000_000)
    File.utime(old, old, path)
  end

  # The sender's mode and stamp on the sink's copy of one directory.
  private def assert_directory_matches(source : String, dest : String,
                                       what : String) : Nil
    assert_equal File.info(source).permissions.value & 0o777,
      File.info(dest).permissions.value & 0o777, "#{what} kept the sink's mode"
    assert_equal File.info(source).modification_time.to_unix,
      File.info(dest).modification_time.to_unix, "#{what} kept the sink's stamp"
  end

  # A source tree with one of everything these options have an opinion about.
  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-walkshape-interop-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      build_source(source)
      Dir.mkdir_p(dest)
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def build_source(root : String) : Nil
    {
      "a.txt"           => "a\n",
      "kept.txt"        => "kept\n",
      "compiled.o"      => "obj\n",
      "backup~"         => "tilde\n",
      "sub/b.txt"       => "b\n",
      "sub/deep/c.txt"  => "c\n",
      "filled/keep.txt" => "keep\n",
      # A name one directory ignores through its own `.cvsignore` and another
      # keeps, which is what makes the per-directory half of `-C` visible.
      "sub/.cvsignore"  => "local.txt\n",
      "sub/local.txt"   => "local\n",
      "other/local.txt" => "kept\n",
    }.each do |name, content|
      path = File.join(root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
    end
    Dir.mkdir_p(File.join(root, "CVS"))
    File.write(File.join(root, "CVS", "Entries"), "")
    Dir.mkdir_p(File.join(root, "gone"))
    Dir.mkdir_p(File.join(root, "empty", "nested"))

    # An old stamp on every directory, so a run that leaves a fresh mkdir's
    # time behind is visible even when both runs land in the same second.
    old = Time.unix(1_600_000_000)
    Dir.glob("#{root}/**/").each { |dir| File.utime(old, old, dir) }
    File.utime(old, old, root)
  end

  private def stand_in : String
    build_script("stand-in", STAND_IN)
  end

  # This library's own server entry point, built once for the whole class.
  private def server_binary : String
    @@server ||= begin
      root = File.join(Dir.tempdir, "openrsync-walkshape-bin-#{Random::Secure.hex(6)}")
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

  private def build_script(name : String, body : String) : String
    root = File.join(Dir.tempdir, "openrsync-walkshape-#{name}-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    program = File.join(root, name)
    File.write(program, body)
    File.chmod(program, 0o755)
    at_exit { FileUtils.rm_rf(root) }
    program
  end
end
