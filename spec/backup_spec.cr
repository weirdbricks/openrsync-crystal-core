require "./spec_helper"
require "file_utils"

# `--backup`, `--backup-dir` and `--suffix` on the receiving side: where a copy
# lands, what it is called, when it is made, and which names a delete scan keeps
# out of its way. The rules these pin were measured from stock rsync 3.5.0; the
# measurements themselves are in `spec/interop_backup_spec.cr`, which runs the
# same trees through both implementations.
class BackupTest < Minitest::Test
  include OpenRsyncCrystalCore

  @root : String = ""
  @sink : String = ""

  def setup
    root = File.join(Dir.tempdir, "openrsync-backup-#{Random::Secure.hex(6)}")
    @root = root
    @sink = File.join(root, "sink")
    Dir.mkdir_p(@sink)
  end

  def teardown
    FileUtils.rm_rf(@root)
  end

  # No option means no scheme at all, so nothing in the receiving path has to
  # ask twice whether it keeps copies.
  def test_a_run_without_the_option_keeps_no_copies
    refute Options.new.backups?
    assert_nil Backup.for(Options.new, @sink)

    assert Options.new(backup: true).backups?
    # Naming only the directory is enough: rsync's own parser implies the
    # flag, and its `--backup-dir` alone backs a file up.
    assert Options.new(backup_dir: "/tmp/bak").backups?
  end

  def test_the_suffix_defaults_to_the_form_the_run_uses
    assert_equal "~", Options.new(backup: true).backup_suffix_effective
    assert_equal "~", Options.new(backup: true, backup_suffix: "~").backup_suffix_effective
    assert_equal ".old", Options.new(backup: true, backup_suffix: ".old").backup_suffix_effective
    # A copy that goes into a directory keeps the name it had, unless a suffix
    # was named as well.
    assert_equal "", Options.new(backup_dir: "/tmp/bak").backup_suffix_effective
    assert_equal ".old", Options.new(backup_dir: "/tmp/bak", backup_suffix: ".old").backup_suffix_effective
  end

  def test_a_copy_stays_beside_the_original
    backup = Backup.new(@sink, nil, "~")

    assert_equal File.join(@sink, "a.txt~"), backup.path_for("a.txt")
    assert_equal File.join(@sink, "sub", "a.txt~"), backup.path_for("sub/a.txt")
  end

  def test_a_named_suffix_is_appended_to_the_name
    backup = Backup.new(@sink, nil, ".old")

    assert_equal File.join(@sink, "sub", "a.txt.old"), backup.path_for("sub/a.txt")
  end

  def test_a_copy_goes_under_the_backup_directory_at_the_same_path
    backup = Backup.new(@sink, File.join(@root, "bak"), "")

    assert_equal File.join(@root, "bak", "a.txt"), backup.path_for("a.txt")
    assert_equal File.join(@root, "bak", "sub", "a.txt"), backup.path_for("sub/a.txt")
  end

  # rsync hangs a relative `--backup-dir` off the destination, which is what
  # makes `--backup-dir=../bak` name the sink's sibling.
  def test_a_relative_backup_directory_hangs_off_the_sink
    backup = Backup.new(@sink, "../bak", "")

    assert_equal File.join(@root, "bak", "a.txt"), backup.path_for("a.txt")
    assert_equal File.join(@sink, "inside", "a.txt"), Backup.new(@sink, "inside", "").path_for("a.txt")
  end

  def test_a_suffix_is_appended_inside_the_backup_directory_too
    backup = Backup.new(@sink, File.join(@root, "bak"), ".old")

    assert_equal File.join(@root, "bak", "sub", "a.txt.old"), backup.path_for("sub/a.txt")
  end

  # Two spellings of one name are one name, or a wire name the list folded once
  # would make a second copy of the same file.
  def test_the_wire_spellings_of_a_name_fold_to_one_copy_name
    backup = Backup.new(@sink, nil, "~")

    assert_equal backup.path_for("sub/a.txt"), backup.path_for("./sub//a.txt")
    assert_equal File.join(@sink, "a.txt~"), backup.path_for(".//a.txt")
  end

  # The name comes from the peer, so it is checked before it is joined: the
  # only thing a copy must not do is leave the directory it lands in.
  def test_a_name_that_climbs_out_is_refused
    backup = Backup.new(@sink, File.join(@root, "bak"), "")

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      backup.path_for("../../etc/passwd")
    end
    assert_includes error.message.to_s, "climb out"

    assert_raises(OpenRsyncCrystalCore::ProtocolError) { backup.path_for("sub/../../x") }
    # A name with no component in it names the transfer root, which is a
    # directory and never something a copy is made of.
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { backup.path_for(".") }
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { backup.path_for("./") }
  end

  def test_a_scheme_this_side_cannot_run_is_refused_before_it_writes
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      Backup.new(@sink, nil, ".bad/suffix")
    end
    assert_includes error.message.to_s, "slash"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      Backup.new(@sink, nil, "")
    end
    assert_includes error.message.to_s, "cannot be empty"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      Backup.new(@sink, "", "")
    end
    assert_includes error.message.to_s, "cannot be empty"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      Backup.new(@sink, nil, "x" * (Backup::MAX_SUFFIX + 1))
    end
    assert_includes error.message.to_s, "too long"

    # An empty suffix is legal once a directory was named: the copy keeps the
    # name it had, which is the ordinary `--backup-dir` form.
    assert_equal File.join(@root, "bak", "a.txt"), Backup.new(@sink, "../bak", "").path_for("a.txt")
  end

  def test_a_name_this_scheme_already_copied_is_recognised
    in_place = Backup.new(@sink, nil, "~")

    assert in_place.copy_of_backup?("a.txt~")
    assert in_place.copy_of_backup?("sub/a.txt~")
    # The suffix on its own is a name, not a copy of one.
    refute in_place.copy_of_backup?("~")
    refute in_place.copy_of_backup?("a.txt")
    refute in_place.copy_of_backup?("a.txt.old")

    assert Backup.new(@sink, nil, ".old").copy_of_backup?("a.txt.old")
    # Under a backup directory nothing in the sink carries the suffix, so no
    # name there is a copy of one.
    refute Backup.new(@sink, "../bak", "").copy_of_backup?("a.txt~")
    refute Backup.new(@sink, "../bak", ".old").copy_of_backup?("a.txt.old")
  end

  # rsync's auto-added `P *<suffix>` rule is a glob, so it protects the bare
  # suffix as well as a longer name ending in it. A delete scan that reused the
  # "already a copy" test moved `~` aside to `~~` where stock kept it (issue 126).
  def test_a_suffix_only_name_is_protected_by_the_delete_scan
    backup = Backup.new(@sink, nil, "~")
    assert backup.delete_protected?("~")
    assert backup.delete_protected?("sub/~")
    # The removal path still uses the longer-than-suffix test for a copy.
    refute backup.copy_of_backup?("~")

    File.write(path("~"), "earlier copy\n")
    File.write(path("stale.txt"), "stale\n")

    found = candidates(backup: backup)
    assert_equal ["stale.txt"], found.map(&.name)
    Delete.apply(found, scan_options, nil, backup)
    assert_equal "earlier copy\n", File.read(path("~"))
    refute File.exists?(path("~~"))
  end

  # A suffix with wildcard characters is a glob in stock's `P *<suffix>` rule, so
  # the scan keeps the names the glob matches, not only the names that end in the
  # suffix's own spelling (issue 169).
  def test_a_suffix_with_wildcards_protects_what_its_glob_matches
    backup = Backup.new(@sink, nil, "*.b")
    assert backup.delete_protected?("keep.b")
    assert backup.delete_protected?("sub/keep.b")
    refute backup.delete_protected?("keep.bak")
    refute Backup.new(@sink, nil, "~").delete_protected?("keep.b")
  end

  # The rule a client sender adds to its list for the copies it keeps, in the
  # spelling the port sends: `-r` from protocol 29, which is stock's protect
  # spelling, and a plain exclude below it, since the protect letter needs 29
  # (issue 169). Nothing is added when no copy is asked for.
  def test_a_client_sender_adds_the_copy_rule_to_its_list
    {31 => "-r *~", 30 => "-r *~", 29 => "-r *~", 28 => "- *~", 27 => "- *~"}.each do |protocol, spelled|
      bytes = IO::Memory.new
      Rules.new.write(Wire.new(bytes), Side::Sender, protocol, false, "~")
      assert_equal spelled, bytes.to_s.gsub(/[^ -~]+/, "|").strip('|'), "at protocol #{protocol}"
    end

    bytes = IO::Memory.new
    Rules.new.write(Wire.new(bytes), Side::Sender, 31)
    assert_equal "", bytes.to_s.gsub(/[^ -~]+/, "|").strip('|')
  end

  # A backup leaf the sink already holds may be a symlink a peer planted. The
  # copy replaces that name without following it, and neither item leaves the
  # victim's bytes, mode or stamp changed (issue 84).
  def test_an_in_place_copy_replaces_a_planted_link_without_following_it
    victim = File.join(@root, "victim")
    File.write(victim, "victim\n")
    File.chmod(victim, 0o600)
    stamp = Time.unix(1_400_000_000)
    File.utime(stamp, stamp, victim)

    source = path("a.txt")
    File.write(source, "old bytes\n")
    File.chmod(source, 0o640)
    old = Time.unix(1_500_000_000)
    File.utime(old, old, source)
    File.symlink(victim, path("a.txt~"))

    assert Backup.new(@sink, nil, "~").keep("a.txt", source, in_place: true)

    copy = path("a.txt~")
    refute File.symlink?(copy)
    assert_equal "old bytes\n", File.read(copy)
    assert_equal 0o640, File.info(copy).permissions.value & 0o777
    assert_equal 1_500_000_000, File.info(copy).modification_time.to_unix

    assert_equal "victim\n", File.read(victim)
    assert_equal 0o600, File.info(victim).permissions.value & 0o777
    assert_equal 1_400_000_000, File.info(victim).modification_time.to_unix
  end

  # The cross-filesystem form reaches the same copy through the exclusive,
  # no-follow path, so a planted link at the backup name is replaced rather than
  # written through.
  def test_a_copy_across_filesystems_replaces_a_planted_link_without_following_it
    other = other_filesystem
    return unless other

    victim = File.join(@root, "victim")
    File.write(victim, "victim\n")
    source = path("a.txt")
    File.write(source, "across\n" * 100)
    dir = File.join(other, "openrsync-backup-#{Random::Secure.hex(6)}")
    begin
      Dir.mkdir_p(dir)
      File.symlink(victim, File.join(dir, "a.txt"))

      assert Backup.new(@sink, dir, "").keep("a.txt", source)

      copy = File.join(dir, "a.txt")
      refute File.symlink?(copy)
      assert_equal "across\n" * 100, File.read(copy)
      assert_equal "victim\n", File.read(victim)
      refute File.exists?(source)
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  # The two shapes rsync's own server command line uses, and the letters it
  # puts in the option cluster.
  def test_the_server_command_line_is_read_back
    invocation = parse("-blogDtpre.iLsfxCIvu . dest/")
    assert invocation.options.backup
    assert_nil invocation.options.backup_dir

    invocation = parse("--backup-dir /tmp/bak . dest/")
    assert invocation.options.backups?
    assert_equal "/tmp/bak", invocation.options.backup_dir
    assert_equal "", invocation.options.backup_suffix_effective

    # A stock client attaches the suffix with `=` while it spells the directory
    # as a word of its own; the other spelling of either is read too, because
    # rsync's own parser accepts both.
    invocation = parse("--backup-dir /tmp/bak --suffix=.old . dest/")
    assert_equal ".old", invocation.options.backup_suffix
    assert invocation.options.backup_suffix_given
    assert_equal "/tmp/bak", invocation.options.backup_dir

    invocation = parse("--backup-dir=/tmp/bak --suffix .old . dest/")
    assert_equal "/tmp/bak", invocation.options.backup_dir
    assert_equal ".old", invocation.options.backup_suffix

    invocation = parse("--backup . dest/")
    assert invocation.options.backup
  end

  # A value that is not there is not a path either. `--backup-dir` reads the
  # next word as its value however it looks, so the only spelling without one is
  # an option that ends the command line — which is exactly the case a parser
  # that ignored the missing value would turn into a destination this side never
  # had.
  def test_a_backup_option_without_its_value_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse("--backup-dir")
    end
    assert_includes error.message.to_s, "needs a value"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse("--suffix")
    end
    assert_includes error.message.to_s, "needs a value"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse("--backup=yes . dest/")
    end
    assert_includes error.message.to_s, "takes no value"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse("--backup-dir= . dest/")
    end
    assert_includes error.message.to_s, "needs a value"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse("--backup-dir \u0001 . dest/")
    end
    assert_includes error.message.to_s, "control byte"
  end

  # The sending side of a transfer gets the same words, where they change
  # nothing: a stock client sends them to its sender too.
  def test_the_sending_side_reads_the_same_words
    invocation = parse("--sender -blogDtpre.iLsfxCIvu --backup-dir /tmp/bak . src/",
      sender: true)

    assert invocation.sender?
    assert invocation.options.backup
    assert_equal "/tmp/bak", invocation.options.backup_dir
  end

  def test_a_file_that_is_removed_is_copied_aside
    File.write(path("a.txt"), "old\n")

    apply(Backup.new(@sink, nil, "~"))

    refute File.exists?(path("a.txt"))
    assert_equal "old\n", File.read(path("a.txt~"))
  end

  def test_a_file_that_is_removed_goes_under_the_backup_directory
    Dir.mkdir_p(path("sub"))
    File.write(path("sub/a.txt"), "old\n")
    backup = Backup.new(@sink, "../bak", "")

    apply(backup, Options.new(recursive: true, del: DeleteMode::Before, backup_dir: "../bak"))
    assert_equal "old\n", File.read(File.join(@root, "bak", "sub", "a.txt"))
    refute File.exists?(path("sub/a.txt"))
    # The directory the copy left is empty, so it goes too.
    refute File.exists?(path("sub"))
  end

  # A copy is never copied again: the second removal would leave `a.txt~~`,
  # which is not what a second run is for.
  def test_a_copy_already_made_is_not_copied_again
    File.write(path("a.txt~"), "first copy\n")

    apply(Backup.new(@sink, nil, "~"))

    refute File.exists?(path("a.txt~"))
    refute File.exists?(path("a.txt~~"))
  end

  # What a directory takes the place of, when it is a copy, is removed rather
  # than copied again (issue 195); a file over a file keeps its copy as before.
  def test_a_copy_that_a_directory_takes_is_removed_not_copied
    File.write(path("a.txt~"), "first copy\n")
    File.write(path("b.txt~"), "a file over a file\n")
    backup = Backup.new(@sink, nil, "~")

    assert backup.keep("a.txt~", path("a.txt~"), deleting: true)
    refute File.exists?(path("a.txt~"))
    refute File.exists?(path("a.txt~~"))

    assert backup.keep("b.txt~", path("b.txt~"))
    assert_equal "a file over a file\n", File.read(path("b.txt~~"))
  end

  # A directory is never copied: rsync removes an empty one and leaves one that
  # still holds something where it is, which is also what keeps the copy it
  # holds alive.
  def test_a_directory_is_never_copied_and_a_kept_copy_keeps_it
    Dir.mkdir_p(path("empty"))
    Dir.mkdir_p(path("full"))
    File.write(path("full/old.txt"), "old\n")

    apply(Backup.new(@sink, nil, "~"))

    refute File.exists?(path("empty"))
    refute File.exists?(path("empty~"))
    assert_equal "old\n", File.read(path("full/old.txt~"))
    assert Dir.exists?(path("full")), "the directory holding a copy is still there"
  end

  def test_a_dry_run_copies_nothing
    File.write(path("a.txt"), "old\n")
    options = Options.new(recursive: true, del: DeleteMode::Before, backup: true,
      dry_run: DryRun::Full)

    apply(Backup.new(@sink, nil, "~"), options)

    assert_equal ["a.txt"], Dir.children(@sink).sort
  end

  # Under `--delete` an in-place scheme keeps its own copies out of the scan,
  # which is rsync's auto-added `P *<suffix>` rule. `--delete-excluded` adds no
  # rule, and a backup directory has none to add.
  def test_the_scan_keeps_copies_out_of_its_way
    File.write(path("a.txt~"), "earlier copy\n")
    File.write(path("stale.txt"), "stale\n")

    assert_equal ["stale.txt"],
      candidates(backup: Backup.new(@sink, nil, "~")).map(&.name)

    excluded = Options.new(recursive: true, del: DeleteMode::Before, del_excl: true)
    assert_equal ["a.txt~", "stale.txt"], candidates(excluded).map(&.name).sort!

    # A backup directory writes no suffix into the sink, so no name there is a
    # copy of one and nothing is protected.
    moved = Options.new(recursive: true, del: DeleteMode::Before, backup_dir: "../bak")
    assert_equal ["a.txt~", "stale.txt"], candidates(moved).map(&.name).sort!
  end

  # The counts are the same whether a name was unlinked or copied: rsync
  # reports a backed-up name as a deleted file too.
  def test_a_copied_removal_counts_as_a_deletion
    File.write(path("a.txt"), "old\n")
    File.write(path("b.txt"), "old\n")

    counts = apply(Backup.new(@sink, nil, "~"))

    assert_equal 2, counts.regular
    assert_equal 2, counts.total
  end

  # A backup directory may sit on another filesystem, where `rename` answers
  # EXDEV; the copy then goes through the same bounded reader the transfer
  # paths use, and the original only leaves once the copy is in place.
  def test_a_copy_across_filesystems_still_lands
    other = other_filesystem
    return unless other

    source = path("a.txt")
    File.write(source, "across\n" * 5000)
    File.chmod(source, 0o640)
    stamp = Time.unix(1_500_000_000)
    File.utime(stamp, stamp, source)

    dir = File.join(other, "openrsync-backup-#{Random::Secure.hex(6)}")
    begin
      backup = Backup.new(@sink, dir, "")
      assert backup.keep("a.txt", source)

      copy = File.join(dir, "a.txt")
      assert_equal "across\n" * 5000, File.read(copy)
      assert_equal 0o640, File.info(copy).permissions.value & 0o777
      assert_equal 1_500_000_000, File.info(copy).modification_time.to_unix
      refute File.exists?(source)
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  # Without `-t` a copy made across filesystems takes the time of the run, as a
  # copy does (issue 204). A same-filesystem rename keeps the old stamp, which
  # is why only the copy is checked here.
  def test_a_copy_across_filesystems_without_times_takes_the_time_of_the_run
    other = other_filesystem
    return unless other

    source = path("a.txt")
    File.write(source, "across\n" * 5000)
    stamp = Time.unix(1_500_000_000)
    File.utime(stamp, stamp, source)

    dir = File.join(other, "openrsync-backup-#{Random::Secure.hex(6)}")
    begin
      started = Time.utc.to_unix
      backup = Backup.new(@sink, dir, "", preserve_times: false)
      assert backup.keep("a.txt", source)

      copy = File.join(dir, "a.txt")
      assert File.info(copy).modification_time.to_unix >= started
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  # The copy takes the group the owner proc gives, which is the old file's under
  # `-g` (issue 204). The check needs a group this process belongs to besides
  # its own, and passes without one.
  def test_a_copy_across_filesystems_takes_the_group_it_is_given
    other = other_filesystem
    return unless other

    other_gid = `id -G`.split.map(&.to_u32).find { |gid| gid != LibC.getegid }
    return unless other_gid

    source = path("a.txt")
    File.write(source, "across\n" * 5000)
    assert_equal 0, LibC.chown(source, Backup::NO_ID, other_gid)

    dir = File.join(other, "openrsync-backup-#{Random::Secure.hex(6)}")
    begin
      backup = Backup.new(@sink, dir, "")
      backup.owner = ->(held : FileStat::Info) { {Backup::NO_ID, held.gid} }
      assert backup.keep("a.txt", source)

      assert_equal other_gid, FileStat.of(File.join(dir, "a.txt")).gid
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  # A fifo cannot be read, since opening it waits for its other end, and a
  # socket cannot be copied at all: across filesystems each is made again under
  # the backup name as a node of its kind, with its mode and, under `-t`, its
  # stamp (issue 217; stock's `robust_rename()` does the same).
  def test_a_fifo_across_filesystems_is_made_again_as_a_fifo
    other = other_filesystem
    return unless other

    source = path("p")
    assert_equal 0, LibC.mkfifo(source, 0o640)
    stamp = Time.unix(1_500_000_000)
    File.utime(stamp, stamp, source)

    dir = File.join(other, "openrsync-backup-#{Random::Secure.hex(6)}")
    begin
      backup = Backup.new(@sink, dir, "")
      assert backup.keep("p", source)

      copy = File.join(dir, "p")
      assert_equal File::Type::Pipe, File.info(copy, follow_symlinks: false).type
      assert_equal 0o640, File.info(copy).permissions.value & 0o777
      assert_equal 1_500_000_000, File.info(copy).modification_time.to_unix
      refute File.exists?(source)
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  def test_a_socket_across_filesystems_is_made_again_as_a_socket
    other = other_filesystem
    return unless other

    source = path("s")
    assert_equal 0, LibC.mknod(source, LibC::ModeT.new(0o140640), LibC::DevT.new(0))

    dir = File.join(other, "openrsync-backup-#{Random::Secure.hex(6)}")
    begin
      backup = Backup.new(@sink, dir, "")
      assert backup.keep("s", source)

      copy = File.join(dir, "s")
      assert_equal File::Type::Socket, File.info(copy, follow_symlinks: false).type
      assert_equal 0o640, File.info(copy).permissions.value & 0o777
      refute File.exists?(source)
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  # An in-place write keeps the destination's inode, so the old fifo stays where
  # it is and a node is made beside it for the copy.
  def test_an_in_place_fifo_across_filesystems_is_copied_and_stays_in_place
    other = other_filesystem
    return unless other

    source = path("p")
    assert_equal 0, LibC.mkfifo(source, 0o640)

    dir = File.join(other, "openrsync-backup-#{Random::Secure.hex(6)}")
    begin
      backup = Backup.new(@sink, dir, "")
      assert backup.keep("p", source, in_place: true)

      assert_equal File::Type::Pipe, File.info(File.join(dir, "p"), follow_symlinks: false).type
      assert_equal File::Type::Pipe, File.info(source, follow_symlinks: false).type
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  private def path(name : String) : String
    File.join(@sink, name)
  end

  private def scan_options : Options
    Options.new(recursive: true, del: DeleteMode::Before, backup: true)
  end

  # A list whose only top is the sink itself and whose one name is kept, which
  # is the shape a delete scan needs to schedule everything else.
  # The names a delete scan of the sink schedules with the options in hand.
  private def candidates(options : Options = scan_options,
                         backup : Backup? = nil) : Array(Delete::Candidate)
    Delete.scan(@sink, scan_list("keep.txt"), Rules.new, options, backup: backup)
  end

  # A backup directory that is not a directory is refused before a run writes
  # anything (issue 262), with stock's line. A name that is missing, or a
  # dangling link, is not refused: its copies are made or fail later, as stock's
  # do. The refusal is checked here; the server's status and stock's own line
  # are in `spec/interop_backup_spec.cr`.
  def test_a_backup_directory_that_is_a_file_is_refused_with_stocks_line
    file = File.join(@root, "bk")
    File.write(file, "a file\n")
    error = assert_raises(Error) { Backup.new(@sink, file, "").check_directory! }
    assert_equal "The backup-dir is not a directory: #{file}", error.message

    # A link to a regular file is followed, and refused for what it points at.
    File.delete(file)
    target = File.join(@root, "target")
    File.write(target, "a file\n")
    File.symlink(target, file)
    link = assert_raises(Error) { Backup.new(@sink, file, "").check_directory! }
    assert_equal "The backup-dir is not a directory: #{file}", link.message
  end

  def test_a_backup_directory_named_relative_is_refused_as_it_was_given
    File.write(File.join(@sink, "bk"), "a file\n")
    error = assert_raises(Error) { Backup.new(@sink, "bk", "").check_directory! }
    assert_equal "The backup-dir is not a directory: bk", error.message
  end

  def test_a_backup_directory_that_is_missing_or_dangling_is_not_refused_here
    Backup.new(@sink, File.join(@root, "absent"), "").check_directory!
    File.symlink(File.join(@root, "nowhere"), File.join(@root, "dangling"))
    Backup.new(@sink, File.join(@root, "dangling"), "").check_directory!
    Dir.mkdir(File.join(@root, "dir"))
    Backup.new(@sink, File.join(@root, "dir"), "").check_directory!
  end

  def test_a_backup_directory_under_a_file_is_refused_with_the_stat_error
    File.write(File.join(@root, "pf"), "a file\n")
    under = File.join(@root, "pf", "bk")
    error = assert_raises(Error) { Backup.new(@sink, under, "").check_directory! }
    assert_equal "Failed to stat #{under}: Not a directory", error.message
  end

  # One delete round over the sink, with the copies the scheme takes.
  private def apply(backup : Backup?, options : Options = scan_options) : Delete::Counts
    Delete.apply(candidates(options), options, nil, backup)
  end

  private def scan_list(*keep : String) : FileList
    entries = [FileEntry.new(".", mode: FileEntry::FORMAT_DIR, top_level: true)]
    keep.each { |name| entries << FileEntry.new(name) }
    FileList.new(entries)
  end

  private def parse(words : String, sender : Bool = false) : ServerArgv::Invocation
    args = ["--server"]
    args << "--sender" if sender
    args.concat(words.split(' '))
    ServerArgv.parse(args)
  end

  # A directory on a filesystem the sink is not on, or nil when the host has
  # only one to offer.
  private def other_filesystem : String?
    candidate = "/dev/shm"
    info = File.info?(candidate)
    return unless info && info.directory? && (info.permissions.value & 0o200) != 0

    mine = FileIdentity.of(@sink).first
    theirs = FileIdentity.of(candidate).first
    mine == theirs ? nil : candidate
  end
end
