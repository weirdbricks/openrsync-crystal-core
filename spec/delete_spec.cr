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

  # A candidate that is already gone is not an error: something else may have
  # removed it between the scan and the delete.
  def test_a_candidate_that_vanished_is_not_an_error
    missing = File.join(@sink, "gone.txt")
    candidate = Delete::Candidate.new("gone.txt", missing, false)

    Delete.apply([candidate], Options.new(del: DeleteMode::Before))
    refute File.exists?(missing)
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

    assert_equal "*deleting stale.txt\n*deleting empty/\n", report.to_s
  end

  private def list(*names : String) : FileList
    entries = [FileEntry.new(".", mode: FileEntry::FORMAT_DIR, top_level: true)]
    names.each { |name| entries << FileEntry.new(name) }
    FileList.new(entries)
  end

  private def apply(list : FileList, recursive : Bool = true, rules : Rules = Rules.new,
                    del_excl : Bool = false, max_delete : Int64 = 0_i64,
                    dry_run : DryRun = DryRun::Disabled) : Nil
    options = Options.new(recursive: recursive, del: DeleteMode::Before,
      del_excl: del_excl, max_delete: max_delete, dry_run: dry_run)

    Delete.apply(Delete.scan(@sink, list, rules, options), options)
  end
end
