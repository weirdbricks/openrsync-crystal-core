require "./spec_helper"
require "file_utils"

class DeleteTest < Minitest::Test
  include OpenRsyncCrystalCore

  @root : String = ""
  @sink : String = ""

  def setup
    root = File.join(Dir.tempdir, "openrsync-delete-#{Random::Secure.hex(6)}")
    @root = root
    @sink = File.join(root, "sink")
    Dir.mkdir_p(@sink)
  end

  def teardown
    FileUtils.rm_rf(@root)
  end

  def test_files_the_list_does_not_hold_go
    File.write(File.join(@sink, "keep.txt"), "keep\n")
    File.write(File.join(@sink, "stale.txt"), "stale\n")

    apply(list("keep.txt"))

    assert_equal ["keep.txt"], Dir.children(@sink)
  end

  def test_an_empty_directory_gnaws_away_at_its_parents
    Dir.mkdir_p(File.join(@sink, "gone", "deeper"))
    File.write(File.join(@sink, "gone", "deeper", "old.txt"), "old\n")

    apply(list("keep.txt"))

    assert_empty Dir.children(@sink)
  end

  def test_a_directory_holding_a_wanted_file_stays
    Dir.mkdir_p(File.join(@sink, "sub"))
    File.write(File.join(@sink, "sub", "keep.txt"), "keep\n")
    File.write(File.join(@sink, "sub", "stale.txt"), "stale\n")

    apply(list("sub", "sub/keep.txt"))

    assert_equal ["keep.txt"], Dir.children(File.join(@sink, "sub"))
  end

  # A pruned top-level directory is not in `wanted`, and must not seed a
  # recursive scan either: its contents are the sink's, not the transfer's, so
  # `-m --delete` leaves them alone (issue 89).
  def test_a_pruned_top_level_directory_is_not_scanned_for_deletion
    Dir.mkdir_p(File.join(@sink, "empty", "nested"))
    File.write(File.join(@sink, "empty", "nested", "valuable"), "keep\n")
    entries = [
      FileEntry.new("empty", mode: FileEntry::FORMAT_DIR, top_level: true, pruned: true),
    ]

    [DeleteMode::Before, DeleteMode::During, DeleteMode::Delay,
     DeleteMode::After, DeleteMode::Unspecified].each do |mode|
      options = Options.new(recursive: true, del: mode, prune_empty: true)
      candidates = Delete.scan(@sink, FileList.new(entries), Rules.new, options,
        protocol: 31)

      assert_empty candidates, "mode #{mode} scheduled the pruned tree"
      assert_equal "keep\n", File.read(File.join(@sink, "empty", "nested", "valuable")),
        "mode #{mode} removed content below the pruned directory"
    end
  end

  # A directory a missing argument names is left to `Receiver#delete_missing`:
  # neither it nor what it holds is a candidate of the scan, which would spend
  # `--max-delete` on it out of turn (issue 253). What is beside it goes.
  def test_a_directory_a_missing_argument_names_is_not_searched
    Dir.mkdir_p(File.join(@sink, "sub", "gone"))
    File.write(File.join(@sink, "sub", "gone", "inner"), "x\n")
    File.write(File.join(@sink, "sub", "stale"), "x\n")
    missing = FileEntry.new("sub/gone", mode: 0_u32)
    missing.missing = true
    entries = [
      FileEntry.new("sub", mode: FileEntry::FORMAT_DIR, top_level: true),
      missing,
    ]

    options = Options.new(recursive: true, del: DeleteMode::Before, delete_missing_args: true)
    candidates = Delete.scan(@sink, FileList.new(entries), Rules.new, options, protocol: 31)

    assert_equal ["sub/stale"], candidates.map(&.name)
  end

  # The same for a top-level entry a fold emptied: it names nothing the list
  # describes, so it is no scan root either.
  def test_a_folded_top_level_directory_is_not_scanned_for_deletion
    Dir.mkdir_p(File.join(@sink, "dup", "sub"))
    File.write(File.join(@sink, "dup", "sub", "valuable"), "keep\n")
    entries = [
      FileEntry.new("dup", mode: FileEntry::FORMAT_DIR, top_level: true, folded: true),
    ]

    candidates = Delete.scan(@sink, FileList.new(entries), Rules.new, scan_options)

    assert_empty candidates
    assert File.exists?(File.join(@sink, "dup", "sub", "valuable"))
  end

  def test_a_protected_file_keeps_its_directory
    Dir.mkdir_p(File.join(@sink, "sub"))
    File.write(File.join(@sink, "sub", "protected.txt"), "kept\n")

    rules = Rules.new
    rules.add("- protected.txt")

    apply(list("keep.txt"), rules: rules)

    assert_equal ["protected.txt"], Dir.children(File.join(@sink, "sub"))
  end

  def test_delete_excluded_sweeps_the_excluded_files_too
    Dir.mkdir_p(File.join(@sink, "sub"))
    File.write(File.join(@sink, "sub", "protected.txt"), "kept\n")

    rules = Rules.new
    rules.add("- protected.txt")

    apply(list("keep.txt"), rules: rules, del_excl: true)

    assert_empty Dir.children(@sink)
  end

  def test_a_symlink_goes_without_its_target
    target = File.join(@root, "target.txt")
    File.write(target, "target\n")
    File.symlink(target, File.join(@sink, "link.txt"))

    apply(list("keep.txt"))

    refute File.exists?(File.join(@sink, "link.txt"))
    assert File.exists?(target)
  end

  def test_max_delete_stops_the_run
    %w[one.txt two.txt three.txt].each do |name|
      File.write(File.join(@sink, name), "stale\n")
    end

    apply(list("keep.txt"), max_delete: 2_i64)

    assert_equal 1, Dir.children(@sink).size
  end

  def test_a_max_delete_of_zero_removes_nothing_and_counts_the_skips
    File.write(File.join(@sink, "one.txt"), "stale\n")
    File.write(File.join(@sink, "two.txt"), "stale\n")
    options = Options.new(recursive: true, del: DeleteMode::Before, max_delete: 0_i64)

    counts = Delete.apply(Delete.scan(@sink, list("keep.txt"), Rules.new, options), options)

    assert_equal %w[one.txt two.txt], Dir.children(@sink).sort!
    assert_equal 0, counts.total
    assert_equal 2, counts.skipped
  end

  # Not given is no cap, which is what 0 used to mean.
  def test_no_max_delete_removes_everything
    File.write(File.join(@sink, "one.txt"), "stale\n")

    apply(list("keep.txt"), max_delete: nil)

    assert_empty Dir.children(@sink)
  end

  # A directory the cap kept from emptying is not one more skip: stock counts
  # the names it could not remove, and the directory was never going to go.
  def test_a_directory_held_by_the_cap_is_not_counted_again
    Dir.mkdir_p(File.join(@sink, "dd"))
    File.write(File.join(@sink, "dd", "y"), "stale\n")
    File.write(File.join(@sink, "x"), "stale\n")
    options = Options.new(recursive: true, del: DeleteMode::Before, max_delete: 0_i64)

    counts = Delete.apply(Delete.scan(@sink, list("keep.txt"), Rules.new, options), options)

    assert_equal 2, counts.skipped
    assert File.exists?(File.join(@sink, "dd", "y"))
  end

  # A dry run honours the cap and counts the skips the way a real run does
  # (measured: stock says "(6 skipped)" for both with a cap of 0).
  def test_a_dry_run_counts_the_cap_like_a_real_run
    Dir.mkdir_p(File.join(@sink, "dd"))
    File.write(File.join(@sink, "dd", "y"), "stale\n")
    %w[x1 x2 x3 x4 x5].each { |name| File.write(File.join(@sink, name), "stale\n") }
    options = Options.new(recursive: true, del: DeleteMode::Before, max_delete: 0_i64,
      dry_run: DryRun::TransferOnly)

    counts = Delete.apply(Delete.scan(@sink, list("keep.txt"), Rules.new, options), options)

    assert_equal 0, counts.total
    assert_equal 6, counts.skipped
    assert_equal 6, Dir.children(@sink).size
  end

  def test_a_negative_max_delete_removes_nothing
    File.write(File.join(@sink, "stale.txt"), "stale\n")

    apply(list("keep.txt"), max_delete: -1_i64)

    assert_equal ["stale.txt"], Dir.children(@sink)
  end

  def test_a_dry_run_removes_nothing
    File.write(File.join(@sink, "stale.txt"), "stale\n")

    apply(list("keep.txt"), dry_run: DryRun::TransferOnly)

    assert_equal ["stale.txt"], Dir.children(@sink)
  end

  def test_a_non_recursive_transfer_deletes_nothing
    File.write(File.join(@sink, "stale.txt"), "stale\n")

    apply(list("keep.txt"), recursive: false)

    assert_equal ["stale.txt"], Dir.children(@sink)
  end

  def test_a_sink_without_a_top_level_directory_is_left_alone
    File.write(File.join(@sink, "stale.txt"), "stale\n")
    apply(FileList.new([FileEntry.new("stale.txt")]))

    assert_equal ["stale.txt"], Dir.children(@sink)
  end

  # The sender's list: the whole sink as the top-level directory, plus one
  # entry per name it still offers.
  # openrsync turns an unqualified --delete into a before-run, and the modes
  # that come after the transfer say so themselves.
  def test_only_the_before_modes_delete_up_front
    assert DeleteMode::Unspecified.deletes_first?
    assert DeleteMode::Before.deletes_first?
    refute DeleteMode::During.deletes_first?
    refute DeleteMode::Delay.deletes_first?
    refute DeleteMode::After.deletes_first?
    refute DeleteMode::None.deletes_first?
  end

  # An untimed `--delete` names no timing, so the protocol settles it, which is
  # what rsync does with the same word (`compat.c:683`): a before-run below 30
  # and a during-run from 30. A named timing is itself at every protocol, and
  # no mode but the untimed one needs the protocol at all.
  def test_an_untimed_delete_is_settled_by_the_protocol
    assert_equal DeleteMode::Before, DeleteMode::Unspecified.settled(27)
    assert_equal DeleteMode::Before, DeleteMode::Unspecified.settled(29)
    assert_equal DeleteMode::During, DeleteMode::Unspecified.settled(30)
    assert_equal DeleteMode::During, DeleteMode::Unspecified.settled(31)
    assert_equal DeleteMode::During, DeleteMode::Unspecified.settled(33)

    [DeleteMode::Before, DeleteMode::During, DeleteMode::Delay,
     DeleteMode::After, DeleteMode::None].each do |mode|
      [27, 29, 30, 31, 33].each do |protocol|
        assert_equal mode, mode.settled(protocol),
          "#{mode} is its own answer at #{protocol}"
      end
    end
  end

  # `--delete-excluded` on its own is a delete transfer too, and the timing it
  # names is the untimed one: stock rsync sets its delete mode from the flag
  # alone, and then settles it by the protocol like any bare `--delete`.
  def test_delete_excluded_alone_names_the_untimed_timing
    excluded = Options.new(recursive: true, del_excl: true)

    assert_equal DeleteMode::Unspecified, excluded.delete_timing
    assert_equal DeleteMode::Before, excluded.delete_timing.settled(27)
    assert_equal DeleteMode::During, excluded.delete_timing.settled(31)
    assert_equal DeleteMode::Unspecified, Options.new(recursive: true,
      del: DeleteMode::Unspecified).delete_timing
    assert_equal DeleteMode::None, Options.new(recursive: true).delete_timing
  end

  # -x leaves another filesystem whole. A device other than the sink's stands
  # in for a mount boundary that a test cannot create.
  def test_one_file_system_keeps_the_other_device_whole
    Dir.mkdir_p(File.join(@sink, "mnt"))
    File.write(File.join(@sink, "mnt", "old.txt"), "old\n")
    File.write(File.join(@sink, "stale.txt"), "stale\n")

    options = Options.new(recursive: true, del: DeleteMode::Before, one_file_system: 1)
    candidates = Delete.scan(@sink, list("keep.txt"), Rules.new, options,
      walk_device: FileIdentity.of(@sink).first + 1)

    assert_equal ["stale.txt"], candidates.map(&.name)
    assert_equal ["mnt"], Dir.children(@sink) - ["stale.txt"]
    Delete.apply(candidates, options)
    refute File.exists?(File.join(@sink, "stale.txt"))
    assert File.exists?(File.join(@sink, "mnt", "old.txt"))
  end

  # A directory the list holds without its content (a mount point the sender
  # marks `NO_CONTENT_DIR`) is kept whole, wherever it is in the list: what it
  # holds is not the transfer's to delete, as stock keeps it.
  def test_a_directory_listed_without_content_keeps_its_contents
    Dir.mkdir_p(File.join(@sink, "mnt"))
    File.write(File.join(@sink, "mnt", "old.txt"), "old\n")
    File.write(File.join(@sink, "stale.txt"), "stale\n")
    mnt = FileEntry.new("mnt", mode: FileEntry::FORMAT_DIR)
    mnt.no_content = true
    entries = [FileEntry.new(".", mode: FileEntry::FORMAT_DIR, top_level: true), mnt]

    candidates = Delete.scan(@sink, FileList.new(entries), Rules.new, scan_options)

    assert_equal ["stale.txt"], candidates.map(&.name)
  end

  # A sink deeper than the scan's ceiling raises instead of exhausting the
  # fiber stack; the small cap stands in for the real bound, which no tree
  # that fits PATH_MAX can reach.
  def test_a_sink_deeper_than_the_ceiling_raises
    Dir.mkdir_p(File.join(@sink, "d1", "d2", "d3"))
    File.write(File.join(@sink, "d1", "d2", "d3", "stale.txt"), "stale\n")

    error = assert_raises(Error) do
      Delete.scan(@sink, list("keep.txt"), Rules.new, scan_options, max_depth: 1)
    end

    assert_includes error.message, "deeper than"
  end

  # A candidate that is already gone is not an error: something else may have
  # removed it between the scan and the delete.
  def test_a_candidate_that_vanished_is_not_an_error
    missing = File.join(@sink, "gone.txt")
    candidate = Delete::Candidate.new("gone.txt", missing, false)

    Delete.apply([candidate], Options.new(del: DeleteMode::Before))
    refute File.exists?(missing)
  end

  # `validate_path!` lets `./` and a doubled slash through on an entry it is
  # handed, and a trailing slash on a directory, so a sender can name a file
  # that way. The scan has to fold the list side into the same form as the
  # names it meets on disk, or it deletes a file the sender did name (often
  # the one just transferred).
  def test_a_wire_name_with_path_noise_still_matches_the_sink
    ["./a//b", "a/b/", "a/./b"].each do |wire|
      reset_sink
      Dir.mkdir_p(File.join(@sink, "a"))
      File.write(File.join(@sink, "a", "b"), "b\n")
      File.write(File.join(@sink, "a", "stale"), "stale\n")

      # A `keeps` candidate names a directory that stays (issue 270); the
      # removals are what this checks, and issue_270_spec checks the kept ones.
      candidates = scan(list(wire)).reject(&.keeps?)

      assert_equal ["a/stale"], candidates.map(&.name), "wire name #{wire.inspect}"
    end
  end

  # A top directory named with a trailing slash must not leak the empty part
  # into the names below it: a doubled slash there would fail every match and
  # the `-i` line would report a path the sink does not have. The wire refuses
  # a doubled slash and a trailing slash on anything but a directory, but the
  # scan folds whatever an entry in hand carries.
  def test_a_top_directory_name_is_normalised_for_the_walk
    Dir.mkdir_p(File.join(@sink, "a"))
    File.write(File.join(@sink, "a", "b"), "b\n")
    File.write(File.join(@sink, "a", "stale"), "stale\n")

    entries = [
      FileEntry.new("a/", mode: FileEntry::FORMAT_DIR, top_level: true),
      FileEntry.new("a/b"),
    ]
    candidates = Delete.scan(@sink, FileList.new(entries), Rules.new, scan_options)

    assert_equal ["a/stale"], candidates.map(&.name)
  end

  # Under -x a directory the sender *named* is searched, but the search stops
  # at a mount boundary just as an unnamed one does: what is mounted there is
  # not the sink's to clean out.
  def test_one_file_system_keeps_a_named_subdirectory_whole
    Dir.mkdir_p(File.join(@sink, "mnt"))
    File.write(File.join(@sink, "mnt", "old.txt"), "old\n")
    File.write(File.join(@sink, "stale.txt"), "stale\n")

    entries = [
      FileEntry.new(".", mode: FileEntry::FORMAT_DIR, top_level: true),
      FileEntry.new("mnt", mode: FileEntry::FORMAT_DIR),
    ]
    options = Options.new(recursive: true, del: DeleteMode::Before, one_file_system: 1)
    candidates = Delete.scan(@sink, FileList.new(entries), Rules.new, options,
      walk_device: FileIdentity.of(@sink).first + 1)

    assert_equal ["stale.txt"], candidates.map(&.name)
    assert File.exists?(File.join(@sink, "mnt", "old.txt"))
  end

  # The sender may name the mount itself as a top directory; entering it
  # would delete the unnamed contents below the boundary.
  def test_one_file_system_leaves_a_named_top_directory_whole
    Dir.mkdir_p(File.join(@sink, "mnt"))
    File.write(File.join(@sink, "mnt", "old.txt"), "old\n")

    entries = [
      FileEntry.new("mnt", mode: FileEntry::FORMAT_DIR, top_level: true),
      FileEntry.new("mnt/keep.txt"),
    ]
    options = Options.new(recursive: true, del: DeleteMode::Before, one_file_system: 1)
    candidates = Delete.scan(@sink, FileList.new(entries), Rules.new, options,
      walk_device: FileIdentity.of(@sink).first + 1)

    assert_empty candidates
    assert File.exists?(File.join(@sink, "mnt", "old.txt"))
  end

  # -K keeps a destination dirlink, and the sender describes it as a
  # directory. Following that link in the delete scan would treat the target's
  # contents as unmatched names and delete them; a link is a leaf here.
  def test_a_named_directory_that_is_a_symlink_is_not_walked
    target = File.join(@sink, "real")
    Dir.mkdir_p(target)
    File.write(File.join(target, "keep.txt"), "keep\n")
    File.write(File.join(target, "other.txt"), "other\n")
    File.symlink("real", File.join(@sink, "sub"))

    entries = [
      FileEntry.new("sub", mode: FileEntry::FORMAT_DIR, top_level: true),
      FileEntry.new("sub/keep.txt"),
    ]
    candidates = Delete.scan(@sink, FileList.new(entries), Rules.new, scan_options)

    assert_empty candidates
    assert File.exists?(File.join(target, "other.txt"))
    assert File.symlink?(File.join(@sink, "sub"))
  end

  # A directory that cannot be read may hide something a rule protects, so it
  # is left whole instead of being scheduled; the scan continues elsewhere.
  def test_an_unreadable_directory_is_left_whole
    skip "root sees through directory permissions" if LibC.getuid == 0

    locked = File.join(@sink, "locked")
    Dir.mkdir_p(locked)
    File.write(File.join(locked, "inside.txt"), "inside\n")
    File.write(File.join(@sink, "stale.txt"), "stale\n")
    File.chmod(locked, 0o000)

    begin
      candidates = scan(list("keep.txt"))

      assert_equal ["stale.txt"], candidates.map(&.name)
      assert File.directory?(locked)
    ensure
      File.chmod(locked, 0o755)
    end
  end

  # -i names what actually went, with the trailing slash a directory carries,
  # and says nothing about a candidate that was already gone.
  def test_the_report_names_what_was_removed
    file = File.join(@sink, "stale.txt")
    File.write(file, "stale\n")
    empty = File.join(@sink, "empty")
    Dir.mkdir_p(empty)

    report = IO::Memory.new
    candidates = [
      Delete::Candidate.new("gone.txt", File.join(@sink, "gone.txt"), false),
      Delete::Candidate.new("stale.txt", file, false),
      Delete::Candidate.new("empty", empty, true),
    ]
    Delete.apply(candidates, Options.new(del: DeleteMode::Before), report)

    assert_equal "*deleting   stale.txt\n*deleting   empty/\n", report.to_s
  end

  # The line for a removed name follows the caller's `--out-format` the way
  # rsync fills it (measured): `%i` is `*deleting  `, `%o` is `del.`, and a
  # format with neither is not used, the line being `deleting NAME`. A name with
  # a control byte in it is escaped, as every line is.
  def test_the_report_follows_the_out_format
    {
      nil        => "*deleting   stale\\#001.txt\n*deleting   empty/\n",
      "%n"       => "deleting stale\\#001.txt\ndeleting empty/\n",
      "%i|%n|%L" => "*deleting  |stale\\#001.txt|\n*deleting  |empty/|\n",
      "%o %n"    => "del. stale\\#001.txt\ndel. empty/\n",
    }.each do |format, wanted|
      file = File.join(@sink, "stale\u0001.txt")
      File.write(file, "stale\n")
      empty = File.join(@sink, "empty")
      Dir.mkdir_p(empty)
      report = IO::Memory.new
      candidates = [
        Delete::Candidate.new("stale\u0001.txt", file, false),
        Delete::Candidate.new("empty", empty, true),
      ]
      Delete.apply(candidates, Options.new(del: DeleteMode::Before, out_format: format), report)

      assert_equal wanted, report.to_s, "format #{format.inspect}"
    end
  end

  # The counts an apply reports are per kind, and a name that left the sink
  # between the scan and the removal is in none of them.
  def test_the_counts_tally_each_kind_and_skip_what_is_gone
    Dir.mkdir_p(File.join(@sink, "empty"))
    File.write(File.join(@sink, "stale.txt"), "stale\n")
    File.symlink(File.join(@sink, "stale.txt"), File.join(@sink, "link"))

    counts = Delete.apply(scan(list("keep.txt")), Options.new(del: DeleteMode::Before))

    assert_equal 1, counts.regular
    assert_equal 1, counts.dirs
    assert_equal 1, counts.symlinks
    assert_equal 0, counts.devices
    assert_equal 0, counts.specials
    assert_equal 3, counts.total

    gone = [Delete::Candidate.new("gone.txt", File.join(@sink, "gone.txt"), false)]
    assert_equal 0, Delete.apply(gone, Options.new(del: DeleteMode::Before)).total
  end

  # `scan_one` judges one directory against the chunk that describes it: the
  # root chunk knows the root's own children only, and a subdirectory's chunk
  # removes that directory's stale children and nothing above or below it.
  def test_scan_one_judges_a_directory_against_its_own_chunk
    Dir.mkdir_p(File.join(@sink, "sub"))
    File.write(File.join(@sink, "sub", "keep.txt"), "keep\n")
    File.write(File.join(@sink, "sub", "stale.txt"), "stale\n")
    File.write(File.join(@sink, "outside.txt"), "outside\n")
    options = Options.new(recursive: true, del: DeleteMode::Before)

    from_root = Delete.scan_one(@sink, ".",
      FileList.new([
        FileEntry.new(".", mode: FileEntry::FORMAT_DIR, top_level: true),
        FileEntry.new("sub", mode: FileEntry::FORMAT_DIR),
      ]),
      Rules.new, options)
    from_sub = Delete.scan_one(@sink, "sub",
      FileList.new([
        FileEntry.new("sub", mode: FileEntry::FORMAT_DIR, top_level: true),
        FileEntry.new("sub/keep.txt"),
      ]),
      Rules.new, options)

    assert_equal ["outside.txt"], from_root.map(&.name)
    assert_equal ["sub/stale.txt"], from_sub.map(&.name)
  end

  # A non-recursive transfer has no one-directory scan to judge by: `scan_one`
  # answers nothing and leaves the directory whole.
  def test_scan_one_answers_nothing_without_recursion
    File.write(File.join(@sink, "stale.txt"), "stale\n")
    options = Options.new(del: DeleteMode::Before)

    assert_empty Delete.scan_one(@sink, ".", list("keep.txt"), Rules.new, options)
    assert File.exists?(File.join(@sink, "stale.txt"))
  end

  # --- per-directory rule files in the sink (#49) --------------------------------

  def test_a_rule_file_in_the_sink_protects_what_it_names_and_what_is_below
    put("keep.txt", "k\n")
    put(".f", "- *.o\n")
    put("y.o", "x\n")
    put("a/x.o", "x\n")
    put("a/b/c.o", "x\n")
    put("a/b/d.txt", "x\n")
    put("gone/z.o", "x\n")
    put("gone/w.txt", "x\n")

    candidates = Delete.scan(@sink, list("keep.txt", "a", "a/b"), dir_rules(": .f"), scan_options)

    # Only the root's file exists, and it reaches every level, `gone/` included
    # (which stays because something inside it is protected).
    # `candidates.reject(&.keeps?)`: `gone` stays and is named, not removed (issue 270).
    assert_equal ["a/b/d.txt", "gone/w.txt", ".f"].sort!, candidates.reject(&.keeps?).map(&.name).sort!
  end

  def test_a_no_inherit_rule_file_reaches_its_own_directory_only
    put(".f", "- *.o\n")
    put("y.o", "x\n")
    put("a/x.o", "x\n")

    candidates = Delete.scan(@sink, list("a"), dir_rules(":n .f"), scan_options)

    assert_equal ["a/x.o", ".f"].sort!, candidates.map(&.name).sort!
  end

  def test_a_rule_file_of_an_extraneous_directory_protects_inside_it
    put("gone/.f", "- keep.me\n")
    put("gone/keep.me", "x\n")
    put("gone/other", "x\n")

    candidates = Delete.scan(@sink, list("keep.txt"), dir_rules(": .f"), scan_options)

    # `gone` stays and is named as kept (issue 270), so only the removals are compared.
    assert_equal ["gone/.f", "gone/other"], candidates.reject(&.keeps?).map(&.name).sort!
  end

  def test_the_rules_are_popped_again_when_the_scan_raises
    put("gone/z.o", "x\n")
    rules = dir_rules(": .f")
    put(".f", "- *.o\n")

    assert_raises(Error) do
      Delete.scan(@sink, list("keep.txt"), rules, scan_options, max_depth: 0)
    end
    # Nothing is left in force: a second walk sees only the file it loads.
    rules.dir_push(@sink)
    rules.dir_pop(@sink)
    assert_equal 0, rules.match("z.o", false, Side::Receiver)
  end

  def test_a_rule_file_that_cannot_be_used_keeps_its_directory_whole
    ["- *.o\nbogus line\n", nil].each do |text|
      reset_sink
      put("gone/z.o", "x\n")
      put("gone/w.txt", "x\n")
      if text
        put("gone/.f", text)
      else
        Process.run("mkfifo", [File.join(@sink, "gone", ".f")])
      end
      told = [] of String

      candidates = Delete.scan(@sink, list("keep.txt"), dir_rules(": .f"), scan_options,
        trouble: ->(_what : String, name : String, _error : Exception) { told << name; nil })

      assert_empty candidates
      assert_equal ["gone"], told
    end
  end

  def test_an_unreadable_or_oversized_rule_file_keeps_its_directory
    skip "root reads any file" if LibC.getuid == 0
    put("gone/z.o", "x\n")
    put("gone/.f", "- *.o\n")
    File.chmod(File.join(@sink, "gone", ".f"), 0o000)
    told = [] of String

    candidates = Delete.scan(@sink, list("keep.txt"), dir_rules(": .f"), scan_options,
      trouble: ->(_what : String, name : String, _error : Exception) { told << name; nil })

    assert_empty candidates
    assert_equal ["gone"], told
  end

  def test_scan_one_loads_the_rule_files_of_the_parents_up_to_the_root
    put(".f", "- *.o\n")
    put("a/b/x.o", "x\n")
    put("a/b/y.txt", "x\n")
    view = FileList.new([FileEntry.new("a/b/keep", mode: FileEntry::FORMAT_FILE)])

    candidates = Delete.scan_one(@sink, "a/b", view, dir_rules(": .f"), scan_options)

    assert_equal ["a/b/y.txt"], candidates.map(&.name)
  end

  def test_a_snapshot_keeps_the_rule_file_as_it_was_when_the_directory_arrived
    put(".f", "- *.o\n")
    put("a/x.o", "x\n")
    put("b/gone.o", "x\n")
    rules = dir_rules(": .f")
    rules.snapshot!
    list = list("a", "b")
    Delete.capture(@sink, ".", rules, list)

    # The run replaces the file, removes one directory's and puts a file where
    # there was none.
    File.write(File.join(@sink, ".f"), "- *.txx\n")
    put("b/.f", "- *.o\n")
    kept = Delete.scan_one(@sink, "a", FileList.new([FileEntry.new("a/m")]), rules, scan_options, known: list)
    assert_empty kept

    # A directory first seen after the replacement is read as it is then, and a
    # `--delete-after` rescan reads the files as they are now.
    assert_equal ["a/x.o"], rules.fresh { Delete.scan_one(@sink, "a", FileList.new([FileEntry.new("a/m")]), rules, scan_options, known: list) }.map(&.name)
  end

  # A `-d` transfer that names the sink and a directory below it (issue 275):
  # the sink's scan looks at its own children alone, so the named directory
  # still gets its one-level search. Its stray file goes, and the sink's
  # stray goes too; the directory the list names is kept.
  def test_a_non_recursive_scan_searches_a_named_directory_below_the_sink
    Dir.mkdir_p(File.join(@sink, "a", "b"))
    File.write(File.join(@sink, "a", "b", "old.txt"), "old\n")
    File.write(File.join(@sink, "stale.txt"), "stale\n")

    entries = [
      FileEntry.new(".", mode: FileEntry::FORMAT_DIR, top_level: true),
      FileEntry.new("a", mode: FileEntry::FORMAT_DIR),
      FileEntry.new("a/b", mode: FileEntry::FORMAT_DIR, top_level: true),
    ]
    options = Options.new(recursive: false, dirs: true, del: DeleteMode::Before)
    candidates = Delete.scan(@sink, FileList.new(entries), Rules.new, options)

    names = candidates.map(&.name)
    names.sort!
    assert_equal ["a/b/old.txt", "stale.txt"], names
  end

  private def put(name : String, text : String) : Nil
    path = File.join(@sink, name)
    Dir.mkdir_p(File.dirname(path))
    File.write(path, text)
  end

  private def dir_rules(line : String) : Rules
    rules = Rules.new
    rules.add(line)
    rules
  end

  # A directory a cap keeps that holds a name the rule keeps is one skip, as
  # stock counts it: `inner` and `a` are the directories above `keep` and `junk`
  # (measured with rsync 3.5.0 at 31 with `--filter='P keep'`, a cap of 0).
  def test_a_nested_kept_directory_is_one_skip_under_the_cap
    Dir.mkdir_p(File.join(@sink, "outer", "a", "inner"))
    File.write(File.join(@sink, "outer", "a", "inner", "keep"), "kept\n")
    File.write(File.join(@sink, "outer", "a", "inner", "junk"), "stale\n")
    rules = Rules.new
    rules.add("P keep")
    options = Options.new(recursive: true, del: DeleteMode::Before, max_delete: 0_i64)

    counts = Delete.apply(Delete.scan(@sink, list("keep.txt"), rules, options), options)

    assert_equal 0, counts.total
    assert_equal 3, counts.skipped
    assert_equal %w[junk keep], Dir.children(File.join(@sink, "outer", "a", "inner")).sort!
  end

  # A dry run takes a nested kept directory for a removal while the cap has room
  # at its turn, and says it as deleted, counted against the cap (measured with
  # rsync 3.5.0 at 31, `-n`, a cap of 1: `deleting outer/a/inner/`, then one skip).
  def test_a_dry_run_says_a_nested_kept_directory_deleted_while_the_cap_has_room
    Dir.mkdir_p(File.join(@sink, "outer", "a", "inner"))
    File.write(File.join(@sink, "outer", "a", "inner", "keep"), "kept\n")
    rules = Rules.new
    rules.add("P keep")
    options = Options.new(recursive: true, del: DeleteMode::Before, max_delete: 1_i64,
      dry_run: DryRun::TransferOnly)
    named = [] of String
    announce = ->(candidate : Delete::Candidate) { named << candidate.name; nil }

    counts = Delete.apply(Delete.scan(@sink, list("keep.txt"), rules, options), options,
      announce: announce)

    assert_equal %w[outer/a/inner], named
    assert_equal 1, counts.total
    assert_equal 1, counts.skipped
  end

  # At -vv a protected name is told as the receiver's generator says it, and is
  # neither removed nor counted: the verdict and the deletions are the same as at
  # -v (measured: stock prints `protecting file keep because of pattern keep`).
  def test_a_protected_name_is_told_at_verbose_two_and_neither_removed_nor_counted
    File.write(File.join(@sink, "keep"), "kept\n")
    File.write(File.join(@sink, "stale"), "stale\n")
    rules = Rules.new
    rules.add("P keep")
    options = Options.new(recursive: true, del: DeleteMode::Before, verbose: 2)
    told = [] of String
    protecting = ->(candidate : Delete::Candidate) { told << "#{candidate.name} #{candidate.protects}"; nil }

    counts = Delete.apply(Delete.scan(@sink, list("x.txt"), rules, options), options,
      protecting: protecting)

    assert_equal ["keep keep"], told
    assert_equal 1, counts.regular
    assert_equal 0, counts.skipped
    assert_equal %w[keep], Dir.children(@sink)
  end

  private def list(*names : String) : FileList
    entries = [FileEntry.new(".", mode: FileEntry::FORMAT_DIR, top_level: true)]
    names.each { |name| entries << FileEntry.new(name) }
    FileList.new(entries)
  end

  private def scan_options : Options
    Options.new(recursive: true, del: DeleteMode::Before)
  end

  # The destination the caller named is the one link the scan follows (issue
  # 55): a link to a directory is cleaned out, and a link below it is not
  # entered. A link that leads nowhere is no directory and holds nothing.
  def test_a_destination_that_is_a_link_to_a_directory_is_scanned
    real = File.join(@root, "real")
    Dir.mkdir_p(File.join(real, "x"))
    File.write(File.join(real, "x", "q"), "q\n")
    File.write(File.join(real, "keep.txt"), "keep\n")
    outside = File.join(@root, "outside")
    Dir.mkdir_p(outside)
    File.write(File.join(outside, "precious"), "p\n")
    File.symlink(outside, File.join(real, "lnk"))
    FileUtils.rm_rf(@sink)
    File.symlink("real", @sink)

    options = Options.new(recursive: true, del: DeleteMode::Before)
    Delete.apply(Delete.scan(@sink, list("keep.txt"), Rules.new, options), options)

    assert_equal ["keep.txt"], Dir.children(real)
    assert_equal ["precious"], Dir.children(outside)
  end

  def test_a_dangling_destination_link_is_scanned_as_nothing
    FileUtils.rm_rf(@sink)
    File.symlink("nowhere", @sink)

    assert_empty scan(list("keep.txt"))
    assert_empty Delete.scan_one(@sink, ".", list("keep.txt"), Rules.new, scan_options)
  end

  private def scan(list : FileList) : Array(Delete::Candidate)
    Delete.scan(@sink, list, Rules.new, scan_options)
  end

  # Empties the sink between scenarios inside one test.
  private def reset_sink : Nil
    Dir.children(@sink).each { |child| FileUtils.rm_rf(File.join(@sink, child)) }
  end

  private def apply(list : FileList, recursive : Bool = true, rules : Rules = Rules.new,
                    del_excl : Bool = false, max_delete : Int64? = nil,
                    dry_run : DryRun = DryRun::Disabled) : Nil
    options = Options.new(recursive: recursive, del: DeleteMode::Before,
      del_excl: del_excl, max_delete: max_delete, dry_run: dry_run)

    Delete.apply(Delete.scan(@sink, list, rules, options), options)
  end
end
