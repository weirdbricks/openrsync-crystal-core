require "./spec_helper"
require "file_utils"

# The receiving side's backups against a *stock rsync 3.5.0*: the same source
# tree and the same seeded sink are run through both implementations, and the
# two sinks are compared name by name, byte by byte. Running the reference peer
# on an identical copy is what makes "matches stock rsync" a measurement rather
# than a reading of its documentation.
#
# Both roles are covered. A pull drives this shard's `Receiver` against a stock
# sender through `Transport::Child`; a push drives this shard's server (built
# from `spec/support/rsync_server.cr` and named to the client through
# `--rsync-path`) with a stock client and its own `-b`.
class InteropBackupTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The stand-in runs as `<program> <host> <remote words...>`, so the host is
  # `$1` and the rest is the command a remote login shell would run.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # A file big enough to span several literal runs of a sender's chunking, so a
  # delta meets the framing more than once per file.
  NESTED_TEXT = "nested line\n" * 5000

  # The stamp every fixture and every seeded sink file carries: old enough that
  # a transfer always sees a difference, and the same on both sides so a kept
  # copy carries the same bytes *and* the same time.
  OLD = Time.unix(1_600_000_000)

  PROTOCOLS = [30, 31]

  @@server : String?
  @@stand_in : String?

  # A pull that overwrites and deletes: every name the sink held and the sender
  # does not is copied aside under the suffix, and every name that changed is
  # replaced with its old bytes kept beside it.
  def test_a_pull_with_backup_matches_stock_rsync
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        pull(options(backup: true, del: DeleteMode::Before), source, dest, protocol)
        stock(source, reference, ["-b", "--delete-before"])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_equal "seeded hello\n", File.read(File.join(dest, "hello.txt~"))
        assert_equal "seeded nested\n", File.read(File.join(dest, "sub", "nested.txt~"))
        assert_equal "seeded stale\n", File.read(File.join(dest, "sub", "stale.txt~"))
        assert_equal "seeded top-level stale\n", File.read(File.join(dest, "stale.txt~"))
        assert_equal "not in the source\n", File.read(File.join(dest, "was-not-here.txt~"))
        # The arriving link took the place of a regular file: the copy is the
        # file and the name itself is now the link.
        assert_equal "seeded link\n", File.read(File.join(dest, "hello.link~"))
        refute File.symlink?(File.join(dest, "hello.link~"))
        assert_equal "link:hello.txt", tree(dest)["hello.link"]
      end
    end
  end

  # The same transfer with the copies moved into a directory of their own: the
  # path under the sink is kept, and a directory the deletions emptied goes with
  # them because nothing is left inside it.
  def test_a_pull_with_a_backup_directory_matches_stock_rsync
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference, root|
        bak = File.join(root, "bak")
        refbak = File.join(root, "refbak")

        pull(options(backup_dir: bak, del: DeleteMode::Before), source, dest, protocol)
        stock(source, reference, ["-b", "--backup-dir", refbak, "--delete-before"])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_equal tree(refbak), tree(bak), "the copies, at protocol #{protocol}"
        # No suffix in this form by default: the copy keeps the name it had.
        assert_equal "seeded hello\n", File.read(File.join(bak, "hello.txt"))
        assert_equal "seeded top-level stale\n", File.read(File.join(bak, "stale.txt"))
        assert_equal "gone from the sink\n", File.read(File.join(bak, "gone", "x.txt"))
        refute File.exists?(File.join(dest, "gone")), "an emptied directory goes"
        refute File.exists?(File.join(dest, "stale.txt"))
      end
    end
  end

  # `--suffix` inside the backup directory is appended there too, which is the
  # one thing about the pair that is easy to get wrong: the suffix belongs to
  # the copy whether or not a directory holds it.
  def test_a_pull_with_a_suffix_in_the_backup_directory_matches_stock_rsync
    with_pair do |source, dest, reference, root|
      bak = File.join(root, "bak")
      refbak = File.join(root, "refbak")

      pull(options(backup_dir: bak, backup_suffix: ".old", del: DeleteMode::Before),
        source, dest, 31)
      stock(source, reference, ["-b", "--backup-dir", refbak, "--suffix", ".old",
                                "--delete-before"])

      assert_equal tree(reference), tree(dest)
      assert_equal tree(refbak), tree(bak)
      assert_equal "seeded hello\n", File.read(File.join(bak, "hello.txt.old"))
      assert_equal "seeded stale\n", File.read(File.join(bak, "sub", "stale.txt.old"))
    end
  end

  # And an in-place scheme with a suffix of its own.
  def test_a_pull_with_a_named_suffix_matches_stock_rsync
    with_pair do |source, dest, reference|
      pull(options(backup: true, backup_suffix: ".old", del: DeleteMode::Before),
        source, dest, 31)
      stock(source, reference, ["-b", "--suffix", ".old", "--delete-before"])

      assert_equal tree(reference), tree(dest)
      assert_equal "seeded hello\n", File.read(File.join(dest, "hello.txt.old"))
      assert_equal "seeded top-level stale\n", File.read(File.join(dest, "stale.txt.old"))
      refute File.exists?(File.join(dest, "hello.txt~"))
    end
  end

  # An in-place copy is written by the receiver, so its stamp is the time of the
  # copy unless `-t` keeps the old one: stock rsync 3.5.0 does exactly that
  # (measured with `-b --inplace`, with the port as the receiver and as the
  # server, at protocols 27 to 31). A rename keeps the old stamp either way,
  # which is why only this form is spelled out here.
  def test_an_in_place_copy_is_stamped_with_the_copy_unless_times_are_kept
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, _reference|
        started = Time.utc.to_unix
        pull(options(backup: true, inplace: true, preserve_times: false), source, dest, protocol)

        assert_equal "seeded hello\n", File.read(File.join(dest, "hello.txt~"))
        assert_stamped_after(File.join(dest, "hello.txt~"), started,
          "a pull without -t, at protocol #{protocol}")
      end

      with_pair do |source, dest, _reference|
        started = Time.utc.to_unix
        run_rsync(["-r", "--inplace", "-b", "--protocol=#{protocol}", "-e", stand_in,
                   "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

        assert_equal "seeded hello\n", File.read(File.join(dest, "hello.txt~"))
        assert_stamped_after(File.join(dest, "hello.txt~"), started,
          "a push without -t, at protocol #{protocol}")
      end

      with_pair do |source, dest, _reference|
        pull(options(backup: true, inplace: true), source, dest, protocol)

        assert_equal OLD.to_unix, stamp_of(File.join(dest, "hello.txt~")),
          "with -t the copy keeps the old stamp, at protocol #{protocol}"
      end
    end
  end

  # A backup directory on another filesystem takes a copy, not a rename, and the
  # copy is stamped as stock stamps one: with the time of the run unless `-t`
  # keeps the old stamp (issue 204; measured with stock rsync 3.5.0 at protocol
  # 31, the port as the receiver of a pull and of a push). Skipped when /dev/shm
  # is not on another filesystem than the temporary directory.
  def test_a_backup_directory_on_another_filesystem_is_stamped_like_a_copy
    other = other_filesystem
    return unless other

    with_pair do |source, dest, _reference|
      outside = File.join(other, "openrsync-bak-#{Random::Secure.hex(6)}")
      begin
        started = Time.utc.to_unix
        pull(options(backup: true, backup_dir: outside, preserve_times: false), source, dest, 31)

        assert_equal "seeded hello\n", File.read(File.join(outside, "hello.txt"))
        assert_stamped_after(File.join(outside, "hello.txt"), started,
          "a pull without -t, backup directory on another filesystem")
      ensure
        FileUtils.rm_rf(outside)
      end
    end

    with_pair do |source, dest, _reference|
      outside = File.join(other, "openrsync-bak-#{Random::Secure.hex(6)}")
      begin
        started = Time.utc.to_unix
        run_rsync(["-r", "-b", "--backup-dir=#{outside}", "--protocol=31", "-e", stand_in,
                   "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

        assert_equal "seeded hello\n", File.read(File.join(outside, "hello.txt"))
        assert_stamped_after(File.join(outside, "hello.txt"), started,
          "a push without -t, backup directory on another filesystem")
      ensure
        FileUtils.rm_rf(outside)
      end
    end

    with_pair do |source, dest, _reference|
      outside = File.join(other, "openrsync-bak-#{Random::Secure.hex(6)}")
      begin
        pull(options(backup: true, backup_dir: outside), source, dest, 31)

        assert_equal OLD.to_unix, stamp_of(File.join(outside, "hello.txt")),
          "with -t the copy keeps the old stamp, on another filesystem"
      ensure
        FileUtils.rm_rf(outside)
      end
    end
  end

  # A fifo that a regular file replaces, with the backup directory on another
  # filesystem: stock makes the fifo again under the backup name and finishes,
  # and this side must do the same instead of ending the run on the rename's
  # EXDEV (issue 217). Both roles, at two protocols.
  def test_a_fifo_replaced_with_a_backup_directory_on_another_filesystem_matches_stock
    other = other_filesystem
    return unless other

    [27, 31].each do |protocol|
      with_pair do |source, dest, reference|
        outside = File.join(other, "openrsync-bak-#{Random::Secure.hex(6)}")
        outside_ref = File.join(other, "openrsync-bak-#{Random::Secure.hex(6)}")
        begin
          [dest, reference].each { |sink| replace_with_fifo(File.join(sink, "hello.txt")) }

          pull(options(backup: true, backup_dir: outside), source, dest, protocol)
          stock(source, reference, ["-b", "--backup-dir=#{outside_ref}", "--protocol=#{protocol}"])

          assert_equal tree(reference), tree(dest), "pull at protocol #{protocol}"
          assert_equal tree(outside_ref), tree(outside), "pull backups at protocol #{protocol}"
          assert_equal File::Type::Pipe, File.info(File.join(outside, "hello.txt"), follow_symlinks: false).type
        ensure
          FileUtils.rm_rf(outside)
          FileUtils.rm_rf(outside_ref)
        end
      end

      with_pair do |source, dest, reference|
        outside = File.join(other, "openrsync-bak-#{Random::Secure.hex(6)}")
        outside_ref = File.join(other, "openrsync-bak-#{Random::Secure.hex(6)}")
        begin
          [dest, reference].each { |sink| replace_with_fifo(File.join(sink, "hello.txt")) }

          run_rsync(["-a", "-b", "--backup-dir=#{outside}", "--protocol=#{protocol}", "-e", stand_in,
                     "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
          stock(source, reference, ["-b", "--backup-dir=#{outside_ref}", "--protocol=#{protocol}"])

          assert_equal tree(reference), tree(dest), "push at protocol #{protocol}"
          assert_equal tree(outside_ref), tree(outside), "push backups at protocol #{protocol}"
        ensure
          FileUtils.rm_rf(outside)
          FileUtils.rm_rf(outside_ref)
        end
      end
    end
  end

  # An in-place copy makes a directory's stamp unknowable — the copy is written
  # inside it — so rsync forces `--omit-dir-times` on for this form. A backup
  # directory writes elsewhere and leaves the stamp alone.
  def test_an_in_place_copy_drops_directory_stamps_and_a_backup_directory_keeps_them
    with_pair do |source, dest, reference, root|
      pull(options(backup: true), source, dest, 31)
      stock(source, reference, ["-b"])

      assert_equal tree(reference), tree(dest)
      refute_equal OLD.to_unix, stamp_of(File.join(dest, "sub")),
        "an in-place copy cannot promise the sender's directory stamp"

      bak = File.join(root, "bak")
      refbak = File.join(root, "refbak")
      second = File.join(root, "second")
      refsecond = File.join(root, "refsecond")
      seed(second)
      seed(refsecond)

      pull(options(backup_dir: bak), source, second, 31)
      stock(source, refsecond, ["-b", "--backup-dir", refbak])

      assert_equal tree(refsecond), tree(second)
      assert_equal OLD.to_unix, stamp_of(File.join(second, "sub")),
        "a backup directory leaves the sender's directory stamp alone"
    end
  end

  # A type change: a directory arriving where the sink holds a file, and a file
  # arriving where it holds a link. What the sink had is kept under the suffix
  # either way, and the copy of a link is the link itself.
  def test_a_type_change_keeps_what_it_replaces
    with_pair do |source, dest, reference|
      Dir.mkdir_p(File.join(source, "thing"))
      File.write(File.join(source, "thing", "inner.txt"), "inner\n")
      File.utime(OLD, OLD, File.join(source, "thing", "inner.txt"))
      File.utime(OLD, OLD, File.join(source, "thing"))

      [dest, reference].each do |sink|
        File.write(File.join(sink, "thing"), "was a file\n")
        File.utime(OLD, OLD, File.join(sink, "thing"))
        File.delete(File.join(sink, "hello.link"))
        File.symlink("/etc/hostname", File.join(sink, "hello.link"))
      end

      pull(options(backup: true, del: DeleteMode::Before), source, dest, 31)
      stock(source, reference, ["-b", "--delete-before"])

      assert_equal tree(reference), tree(dest)
      assert_equal "was a file\n", File.read(File.join(dest, "thing~"))
      assert File.directory?(File.join(dest, "thing"))
      assert_equal "link:/etc/hostname", tree(dest)["hello.link~"]
      assert_equal "hello.txt", File.readlink(File.join(dest, "hello.link"))
    end
  end

  # A name that already ends in the suffix is not copied twice when a directory
  # takes its place, nor when a regular file takes a symlink's place: stock
  # removes it and makes no `name~~` (issue 195). A link over a file, and a file
  # over a file, still keep a copy of what they replace, as stock does.
  def test_a_copy_of_a_copy_is_removed_when_a_directory_takes_its_name
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        Dir.mkdir_p(File.join(source, "dir~"))
        File.write(File.join(source, "dir~", "inner.txt"), "inner\n")
        Dir.mkdir_p(File.join(source, "dirlink~"))
        File.write(File.join(source, "dirlink~", "inner.txt"), "inner\n")
        File.write(File.join(source, "file~"), "arriving file\n")
        File.write(File.join(source, "over~"), "new bytes\n")
        File.symlink("hello.txt", File.join(source, "link~"))

        [dest, reference].each { |sink| seed_copies_of_copies(sink) }
        pull(options(backup: true, del: DeleteMode::Before), source, dest, protocol)
        stock(source, reference, ["-b", "--delete-before"])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert File.directory?(File.join(dest, "dir~"))
        assert File.directory?(File.join(dest, "dirlink~"))
        assert_equal "arriving file\n", File.read(File.join(dest, "file~"))
        assert_equal "link:hello.txt", tree(dest)["link~"]
        assert_equal "old bytes, longer than the new\n", File.read(File.join(dest, "over~~"))
        refute File.exists?(File.join(dest, "dir~~"))
        refute File.exists?(File.join(dest, "dirlink~~"))
        refute File.exists?(File.join(dest, "file~~"))
      end
    end
  end

  # The same names on the server role: a stock client pushes them with `-b`.
  def test_a_stock_push_removes_a_copy_of_a_copy_a_directory_takes
    [30, 31].each do |protocol|
      with_pair do |source, dest, reference|
        Dir.mkdir_p(File.join(source, "dir~"))
        File.write(File.join(source, "dir~", "inner.txt"), "inner\n")
        File.write(File.join(source, "file~"), "arriving file\n")
        File.symlink("hello.txt", File.join(source, "link~"))

        [dest, reference].each { |sink| seed_copies_of_copies(sink) }
        run_rsync(push_argv(source, dest, ["-b", "--delete", "--protocol=#{protocol}"]))
        stock(source, reference, ["-b", "--delete-before"])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert File.directory?(File.join(dest, "dir~"))
        refute File.exists?(File.join(dest, "dir~~"))
        assert_equal "link:hello.txt", tree(dest)["link~"]
      end
    end
  end

  # The sink both runs of the copies-of-copies tests start from.
  private def seed_copies_of_copies(sink : String) : Nil
    File.write(File.join(sink, "dir~"), "was a file\n")
    File.symlink("hello.txt", File.join(sink, "dirlink~"))
    File.symlink("hello.txt", File.join(sink, "file~"))
    File.write(File.join(sink, "link~"), "was a file, longer\n")
    File.write(File.join(sink, "over~"), "old bytes, longer than the new\n")
  end

  # A dry run changes nothing at all, in either form: no copy, no directory, no
  # removal, no attribute. The full form does not even ask the peer for the
  # bytes; the transfer-only form reads them and drops them.
  def test_a_dry_run_with_backup_changes_nothing
    [DryRun::Full, DryRun::TransferOnly].each do |dry|
      (PROTOCOLS + [27]).each do |protocol|
        with_pair do |source, dest, _, root|
          before = tree(dest)
          bak = File.join(root, "bak")

          pull(options(backup_dir: bak, del: DeleteMode::Before, dry_run: dry),
            source, dest, protocol)

          assert_equal before, tree(dest), "#{dry} at protocol #{protocol}"
          refute Dir.exists?(bak), "a dry run made the backup directory"
        end
      end
    end
  end

  # `--delete-excluded` asks for what the rules hide to go too, and rsync adds
  # no protect rule for it: a name that is already a copy is removed rather than
  # copied again, which is why the earlier copy goes and no doubled one appears.
  def test_a_pull_with_delete_excluded_matches_stock_rsync
    with_pair do |source, dest, reference|
      {"dest" => dest, "ref" => reference}.each_value do |sink|
        path = File.join(sink, "earlier.txt~")
        File.write(path, "an earlier copy\n")
        File.utime(OLD, OLD, path)
      end

      pull(options(backup: true, del_excl: true), source, dest, 31)
      stock(source, reference, ["-b", "--delete-before", "--delete-excluded"])

      assert_equal tree(reference), tree(dest)
      refute File.exists?(File.join(dest, "earlier.txt~"))
      refute File.exists?(File.join(dest, "earlier.txt~~"))
    end
  end

  # Under `--delete` an in-place scheme keeps the copies an earlier run made,
  # which is rsync's auto-added `P *<suffix>` rule. A backup directory adds no
  # such rule — there is no suffix in the sink to protect — so the same name is
  # moved into the directory like any other stale one.
  def test_a_delete_keeps_earlier_copies_in_place_and_moves_them_under_a_directory
    with_pair do |source, dest, reference, root|
      [dest, reference].each do |sink|
        path = File.join(sink, "earlier.txt~")
        File.write(path, "an earlier copy\n")
        File.utime(OLD, OLD, path)
      end

      pull(options(backup: true, del: DeleteMode::Before), source, dest, 30)
      stock(source, reference, ["-b", "--delete-before"])

      assert_equal tree(reference), tree(dest)
      assert_equal "an earlier copy\n", File.read(File.join(dest, "earlier.txt~"))

      bak = File.join(root, "bak")
      refbak = File.join(root, "refbak")
      second = File.join(root, "second")
      refsecond = File.join(root, "refsecond")
      seed(second)
      seed(refsecond)
      [second, refsecond].each do |sink|
        path = File.join(sink, "earlier.txt~")
        File.write(path, "an earlier copy\n")
        File.utime(OLD, OLD, path)
      end

      pull(options(backup_dir: bak, del: DeleteMode::Before), source, second, 30)
      stock(source, refsecond, ["-b", "--backup-dir", refbak, "--delete-before"])

      assert_equal tree(refsecond), tree(second)
      assert_equal tree(refbak), tree(bak)
      assert_equal "an earlier copy\n", File.read(File.join(bak, "earlier.txt~"))
    end
  end

  # A backup directory may be anywhere the caller names, including outside the
  # sink: it is the caller's own path and not the peer's to choose.
  def test_a_backup_directory_outside_the_sink_matches_stock_rsync
    with_pair do |source, dest, reference|
      outside = File.join(Dir.tempdir, "openrsync-bak-#{Random::Secure.hex(6)}")
      beside = File.join(Dir.tempdir, "openrsync-refbak-#{Random::Secure.hex(6)}")
      begin
        pull(options(backup_dir: outside, del: DeleteMode::Before), source, dest, 31)
        stock(source, reference, ["-b", "--backup-dir", beside, "--delete-before"])

        assert_equal tree(reference), tree(dest)
        assert_equal tree(beside), tree(outside)
        assert_equal "seeded hello\n", File.read(File.join(outside, "hello.txt"))
      ensure
        FileUtils.rm_rf(outside)
        FileUtils.rm_rf(beside)
      end
    end
  end

  # The server role with a stock client's `-b`: the client names the option on
  # the remote command line and this side has to keep the copies. The reference
  # is the same command run by stock rsync on both ends.
  def test_a_stock_push_with_backup_keeps_the_copies_this_side_would
    with_pair do |source, dest, reference|
      run_rsync(push_argv(source, dest, ["-b", "--delete", "--protocol=31"]))
      stock(source, reference, ["-b", "--delete-before"])

      assert_equal tree(reference), tree(dest)
      assert_equal "seeded hello\n", File.read(File.join(dest, "hello.txt~"))
      assert_equal "seeded top-level stale\n", File.read(File.join(dest, "stale.txt~"))
    end
  end

  def test_a_stock_push_with_a_backup_directory_keeps_the_copies_this_side_would
    with_pair do |source, dest, reference, root|
      bak = File.join(root, "bak")
      refbak = File.join(root, "refbak")

      run_rsync(push_argv(source, dest, ["-b", "--backup-dir", bak, "--delete",
                                         "--protocol=30"]))
      stock(source, reference, ["-b", "--backup-dir", refbak, "--delete-before"])

      assert_equal tree(reference), tree(dest)
      assert_equal tree(refbak), tree(bak)
      assert_equal "seeded hello\n", File.read(File.join(bak, "hello.txt"))
      assert_equal "gone from the sink\n", File.read(File.join(bak, "gone", "x.txt"))
    end
  end

  # `--delete-missing-args` removes the destination's copy of a name the sender
  # does not have, and `-b` keeps a copy of it first, as stock does (issue 224).
  # Measured against stock rsync 3.5.0 at protocols 27 to 31: the copy is `name~`
  # beside the original, a link's copy is the link, and a copy under a backup
  # directory sits at the same relative path there.
  def test_a_pull_keeps_a_backup_of_a_missing_argument
    [27, 29, 30, 31].each do |protocol|
      with_pair do |source, dest|
        File.write(File.join(dest, "vanished.txt"), "old\n")

        pull(options(backup: true, delete_missing_args: true), source, dest, protocol,
          sources: ["#{source}/vanished.txt"])

        refute File.exists?(File.join(dest, "vanished.txt")),
          "the pull left the missing argument at #{protocol}"
        assert_equal "old\n", File.read(File.join(dest, "vanished.txt~")),
          "the pull removed the missing argument without its backup at #{protocol}"
      end
    end
  end

  # A missing directory argument under `--force` keeps a copy of each file in
  # it; the directory stays, since the copies are in it, and stock reports it
  # with exit 0 rather than as a failure.
  def test_a_pull_keeps_the_backups_of_a_missing_directory_under_force
    [27, 29, 30, 31].each do |protocol|
      with_pair do |source, dest|
        Dir.mkdir_p(File.join(dest, "dd"))
        File.write(File.join(dest, "dd", "in"), "old\n")

        pull(options(backup: true, delete_missing_args: true, force_delete: true),
          source, dest, protocol, sources: ["#{source}/dd"])

        refute File.exists?(File.join(dest, "dd", "in")),
          "the pull left a file of the missing directory at #{protocol}"
        assert_equal "old\n", File.read(File.join(dest, "dd", "in~")),
          "the file of the missing directory went without its backup at #{protocol}"
        assert File.directory?(File.join(dest, "dd")),
          "the directory holding the backup was removed at #{protocol}"
      end
    end
  end

  # A backup directory takes the copy of a missing argument at the same
  # relative path under it, the way it takes any other copy.
  def test_a_pull_keeps_a_missing_argument_under_a_backup_directory
    with_pair do |source, dest|
      File.write(File.join(dest, "vanished.txt"), "old\n")

      pull(options(backup: true, backup_dir: "bak", delete_missing_args: true),
        source, dest, 31, sources: ["#{source}/vanished.txt"])

      refute File.exists?(File.join(dest, "vanished.txt"))
      assert_equal "old\n", File.read(File.join(dest, "bak", "vanished.txt"))
    end
  end

  # A protect rule on the pulling side keeps a missing argument it names, and
  # the copy `-b` would make is not made either: stock's client judges its own
  # rules for this option (issue 232).
  def test_a_pull_keeps_a_missing_argument_a_protect_rule_protects
    [27, 29, 30, 31].each do |protocol|
      with_pair do |source, dest|
        File.write(File.join(dest, "vanished.txt"), "old\n")
        rules = Rules.new
        rules.add("P vanished.txt")

        pull(options(backup: true, delete_missing_args: true), source, dest, protocol,
          rules: rules, sources: ["#{source}/vanished.txt"])

        assert File.exists?(File.join(dest, "vanished.txt")),
          "the pull removed a missing argument a protect rule keeps at #{protocol}"
        assert_equal "old\n", File.read(File.join(dest, "vanished.txt"))
        refute File.exists?(File.join(dest, "vanished.txt~")),
          "the pull backed up a missing argument a protect rule keeps at #{protocol}"
      end
    end
  end

  # A receiver-side exclude (`-r`) protects the same way on a pull.
  def test_a_pull_keeps_a_missing_argument_a_receiver_exclude_protects
    with_pair do |source, dest|
      File.write(File.join(dest, "vanished.txt"), "old\n")
      rules = Rules.new
      rules.add("-r vanished.txt")

      pull(options(backup: true, delete_missing_args: true), source, dest, 31,
        rules: rules, sources: ["#{source}/vanished.txt"])

      assert File.exists?(File.join(dest, "vanished.txt")), "the pull removed a receiver-side exclude's name"
      assert_equal "old\n", File.read(File.join(dest, "vanished.txt"))
    end
  end

  # Under `--force` a protected file in a missing directory keeps the file and
  # the directory above it; the other file is backed up as before.
  def test_a_pull_keeps_a_protected_file_in_a_missing_directory_under_force
    [27, 29, 30, 31].each do |protocol|
      with_pair do |source, dest|
        Dir.mkdir_p(File.join(dest, "dd"))
        File.write(File.join(dest, "dd", "keep"), "kept\n")
        File.write(File.join(dest, "dd", "in"), "old\n")
        rules = Rules.new
        rules.add("P keep")

        pull(options(backup: true, delete_missing_args: true, force_delete: true),
          source, dest, protocol, rules: rules, sources: ["#{source}/dd"])

        assert File.exists?(File.join(dest, "dd", "keep")),
          "the pull removed a protected file of a missing directory at #{protocol}"
        assert_equal "kept\n", File.read(File.join(dest, "dd", "keep")),
          "the pull removed a protected file of a missing directory at #{protocol}"
        refute File.exists?(File.join(dest, "dd", "in")),
          "the pull left an unprotected file of a missing directory at #{protocol}"
        assert_equal "old\n", File.read(File.join(dest, "dd", "in~")),
          "the unprotected file went without its backup at #{protocol}"
        assert File.directory?(File.join(dest, "dd")),
          "the directory holding a protected file was removed at #{protocol}"
      end
    end
  end

  # A dry run reports what it would remove and not a directory that a protected
  # file keeps: stock's `-i` names the file and then says the directory is not
  # empty (issue 232).
  def test_a_dry_run_reports_no_directory_a_protected_file_keeps
    with_pair do |source, dest|
      Dir.mkdir_p(File.join(dest, "dd"))
      File.write(File.join(dest, "dd", "keep"), "kept\n")
      File.write(File.join(dest, "dd", "in"), "old\n")
      rules = Rules.new
      rules.add("P keep")
      report = IO::Memory.new

      pull(options(backup: true, delete_missing_args: true, force_delete: true,
        dry_run: DryRun::Full), source, dest, 31, rules: rules,
        sources: ["#{source}/dd"], itemize: report)

      assert_equal "*deleting   dd/in\ncannot delete non-empty directory: dd\n", report.to_s
    end
  end

  # A dry run keeps nothing and removes nothing, backups included.
  def test_a_dry_run_keeps_nothing_for_a_missing_argument
    with_pair do |source, dest|
      File.write(File.join(dest, "vanished.txt"), "old\n")

      pull(options(backup: true, delete_missing_args: true, dry_run: DryRun::Full),
        source, dest, 31, sources: ["#{source}/vanished.txt"])

      assert_equal "old\n", File.read(File.join(dest, "vanished.txt"))
      refute File.exists?(File.join(dest, "vanished.txt~"))
    end
  end

  # A copy this side made is not copied again when a missing argument names it:
  # `name~` goes without a `name~~`, as stock removes it.
  def test_a_missing_argument_that_is_a_copy_is_removed_without_another_copy
    with_pair do |source, dest|
      File.write(File.join(dest, "vanished.txt~"), "older\n")

      pull(options(backup: true, delete_missing_args: true), source, dest, 31,
        sources: ["#{source}/vanished.txt~"])

      refute File.exists?(File.join(dest, "vanished.txt~"))
      refute File.exists?(File.join(dest, "vanished.txt~~"))
    end
  end

  # The server role: a stock client's `--delete-missing-args` with `-b`, against
  # this side's server, keeps the copy the same way.
  def test_a_stock_push_keeps_a_backup_of_a_missing_argument_on_our_server
    with_pair do |source, dest|
      File.write(File.join(dest, "vanished.txt"), "old\n")

      run_rsync(["-a", "-b", "--delete-missing-args", "--protocol=31", "-e", stand_in,
                 "--rsync-path=#{server_binary}", "#{source}/vanished.txt",
                 "#{source}/hello.txt", "host:#{dest}/"])

      refute File.exists?(File.join(dest, "vanished.txt"))
      assert_equal "old\n", File.read(File.join(dest, "vanished.txt~"))
    end
  end

  # The server role: a stock client sends its protect rules when it asks for a
  # delete, and this side's server then keeps the protected missing argument.
  # Without `--delete` the client sends none, and the copy is made and removed
  # as before (stock's receiver does the same, measured; issue 232).
  def test_a_stock_push_with_delete_keeps_a_protected_missing_argument_on_our_server
    with_pair do |source, dest|
      File.write(File.join(dest, "vanished.txt"), "old\n")

      run_rsync(["-a", "-b", "--delete", "--delete-missing-args", "--filter=P vanished.txt",
                 "--protocol=31", "-e", stand_in, "--rsync-path=#{server_binary}",
                 "#{source}/vanished.txt", "#{source}/hello.txt", "host:#{dest}/"])

      assert File.exists?(File.join(dest, "vanished.txt")),
        "the server removed a missing argument a client's protect rule keeps"
      assert_equal "old\n", File.read(File.join(dest, "vanished.txt"))
      refute File.exists?(File.join(dest, "vanished.txt~"))
    end
  end

  def test_a_stock_push_without_delete_removes_a_protected_missing_argument_on_our_server
    with_pair do |source, dest|
      File.write(File.join(dest, "vanished.txt"), "old\n")

      run_rsync(["-a", "-b", "--delete-missing-args", "--filter=P vanished.txt",
                 "--protocol=31", "-e", stand_in, "--rsync-path=#{server_binary}",
                 "#{source}/vanished.txt", "#{source}/hello.txt", "host:#{dest}/"])

      refute File.exists?(File.join(dest, "vanished.txt"))
      assert_equal "old\n", File.read(File.join(dest, "vanished.txt~"))
    end
  end

  # A stock client's `--suffix`, in its own spelling on the remote command line.
  def test_a_stock_push_with_a_suffix_keeps_the_copies_this_side_would
    with_pair do |source, dest, reference|
      run_rsync(push_argv(source, dest, ["-b", "--suffix=.old", "--protocol=31"]))
      stock(source, reference, ["-b", "--suffix", ".old"])

      assert_equal tree(reference), tree(dest)
      assert_equal "seeded hello\n", File.read(File.join(dest, "hello.txt.old"))
      refute File.exists?(File.join(dest, "hello.txt~"))
    end
  end

  # The other direction: a pull from this side's server, where the client
  # receiver does the copying. The words still arrive here, and a server that
  # refused them would break the run before a byte moved.
  def test_a_stock_pull_with_backup_keeps_the_copies_the_client_would
    with_pair do |source, dest, reference|
      run_rsync(["-a", "-b", "--delete", "--protocol=31", "-e", stand_in,
                 "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])
      stock(source, reference, ["-b", "--delete-before"])

      assert_equal tree(reference), tree(dest)
      assert_equal "seeded hello\n", File.read(File.join(dest, "hello.txt~"))
    end
  end

  # This side as the sending client, against a stock receiver. The receiver
  # deletes by the list this side sends, and stock's sender puts `P *<suffix>`
  # on that list for an in-place `-b --delete`, so the copy an earlier run kept
  # survives here as it does with a stock sender (issue 169). Every protocol the
  # rule can travel at, with the plain suffix and with a wildcard one.
  def test_a_push_from_this_side_keeps_the_copies_a_stock_receiver_would
    {"~" => "earlier.txt~", "*.b" => "earlier.b"}.each do |suffix, earlier|
      [27, 29, 30, 31].each do |protocol|
        with_pair do |source, dest, reference|
          [dest, reference].each { |root| File.write(File.join(root, earlier), "earlier copy\n") }

          push_from_here(options(backup: true, backup_suffix: suffix, del: DeleteMode::Before),
            source, dest, protocol)
          stock(source, reference, ["-b", "--suffix=#{suffix}", "--delete-before"])

          assert_equal tree(reference), tree(dest), "#{suffix} at protocol #{protocol}"
          assert_equal "earlier copy\n", File.read(File.join(dest, earlier))
        end
      end
    end
  end

  # The same push with the copies under a backup directory: stock's sender puts
  # no copy rule on its list there, so nothing in the sink is protected and the
  # earlier copy moves away with the rest.
  def test_a_push_from_this_side_with_a_backup_directory_protects_nothing
    [27, 31].each do |protocol|
      with_pair do |source, dest, reference, root|
        bak = File.join(root, "bak")
        refbak = File.join(root, "refbak")
        [dest, reference].each { |tree_root| File.write(File.join(tree_root, "earlier.txt~"), "earlier copy\n") }

        push_from_here(options(backup_dir: bak, del: DeleteMode::Before), source, dest, protocol)
        stock(source, reference, ["-b", "--backup-dir", refbak, "--delete-before"])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_equal tree(refbak), tree(bak), "the copies, at protocol #{protocol}"
        refute File.exists?(File.join(dest, "earlier.txt~"))
      end
    end
  end

  # A pull with a wildcard suffix: stock's `P *.b` is a glob, so `kept.b` in the
  # sink survives the run, and this side's receiver has to keep it too.
  def test_a_pull_with_a_wildcard_suffix_keeps_the_copies_stock_keeps
    [27, 31].each do |protocol|
      with_pair do |source, dest, reference|
        [dest, reference].each { |root| File.write(File.join(root, "kept.b"), "kept\n") }

        pull(options(backup: true, backup_suffix: "*.b", del: DeleteMode::Before),
          source, dest, protocol)
        stock(source, reference, ["-b", "--suffix=*.b", "--delete-before"])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_equal "kept\n", File.read(File.join(dest, "kept.b"))
      end
    end
  end

  # A user rule ahead of the copy rule decides (issue 197). `R k~` lifts the
  # protection of the copy `k~`, as stock does, and `j~`, which no rule names,
  # keeps the copy rule's protection. Checked as a pull (this side's receiver
  # against a stock sender, which gets the rule from this side) and as a push
  # to this side's server (a stock client, whose list carries the rule), at
  # protocols 27 and 31.
  def test_a_risk_rule_ahead_of_the_copy_rule_lifts_its_protection
    [27, 31].each do |protocol|
      with_pair do |source, dest, reference|
        [dest, reference].each do |root|
          File.write(File.join(root, "k~"), "old copy\n")
          File.write(File.join(root, "j~"), "kept copy\n")
        end
        stock(source, reference, ["-b", "--delete-before", "--filter=R k~"])

        rules = Rules.new
        rules.base = source
        rules.add("R k~")
        pull(options(backup: true, del: DeleteMode::Before), source, dest, protocol, rules)

        assert_equal tree(reference), tree(dest), "a pull at protocol #{protocol}"
        refute File.exists?(File.join(dest, "k~"))
        assert_equal "kept copy\n", File.read(File.join(dest, "j~"))
      end

      with_pair do |source, dest, reference|
        [dest, reference].each do |root|
          File.write(File.join(root, "k~"), "old copy\n")
          File.write(File.join(root, "j~"), "kept copy\n")
        end
        stock(source, reference, ["-b", "--delete-before", "--filter=R k~"])

        run_rsync(push_argv(source, dest, ["-b", "--delete-before", "--filter=R k~",
                                           "--protocol=#{protocol}"]))

        assert_equal tree(reference), tree(dest), "a push at protocol #{protocol}"
        refute File.exists?(File.join(dest, "k~"))
        assert_equal "kept copy\n", File.read(File.join(dest, "j~"))
      end
    end
  end

  # A copy this run makes is removed again by a `--delete-after` run once a rule
  # lifts the copy rule's protection (`R *~`): stock's last scan sees the copy
  # of the file it replaced and removes it, where a `--delete-before` run, whose
  # scan ran first, never sees it (issue 210). Checked as a pull and as a push
  # to this side's server, at protocols 27 and 31.
  def test_a_delete_after_removes_a_copy_this_run_made_under_a_lifting_rule
    [27, 31].each do |protocol|
      with_pair do |source, dest, reference|
        [dest, reference].each { |root| File.write(File.join(root, "k~"), "old copy\n") }
        stock(source, reference, ["-b", "--delete-after", "--filter=R *~"])

        rules = Rules.new
        rules.base = source
        rules.add("R *~")
        pull(options(backup: true, del: DeleteMode::After), source, dest, protocol, rules)

        assert_equal tree(reference), tree(dest), "a pull at protocol #{protocol}"
        refute File.exists?(File.join(dest, "hello.txt~"))
        refute File.exists?(File.join(dest, "k~"))
      end

      with_pair do |source, dest, reference|
        [dest, reference].each { |root| File.write(File.join(root, "k~"), "old copy\n") }
        stock(source, reference, ["-b", "--delete-after", "--filter=R *~"])

        run_rsync(push_argv(source, dest, ["-b", "--delete-after", "--filter=R *~",
                                           "--protocol=#{protocol}"]))

        assert_equal tree(reference), tree(dest), "a push at protocol #{protocol}"
        refute File.exists?(File.join(dest, "hello.txt~"))
        refute File.exists?(File.join(dest, "k~"))
      end
    end
  end

  # A `--delete-after` run with the backup directory inside the destination. The
  # copy of `y/core` (a link the source replaces with a file) goes to `.bk/y/`,
  # so the run makes `.bk` and `.bk/y`; the end scan removes the copy and then
  # `.bk/y`, and stock cannot remove `.bk`, which holds the copy of `.bk` itself,
  # and says so (issue 227). Checked as a pull and as a push to this side's
  # server, at protocols 30 and 31.
  def test_a_delete_after_removes_the_directories_its_backups_left_behind
    [30, 31].each do |protocol|
      with_pair do |source, dest, reference|
        Dir.mkdir_p(File.join(source, "y"))
        File.write(File.join(source, "y", "core"), "core\n")
        [dest, reference].each do |root|
          Dir.mkdir_p(File.join(root, "y"))
          File.symlink("a", File.join(root, "y", "core"))
        end
        stock(source, reference, ["-b", "--backup-dir=.bk", "--delete-after", "--protocol=#{protocol}"])

        pull(options(backup: true, backup_dir: ".bk", del: DeleteMode::After), source, dest, protocol)

        assert_equal tree(reference), tree(dest), "a pull at protocol #{protocol}"
        refute Dir.exists?(File.join(dest, ".bk", "y")), "a pull at protocol #{protocol}"
      end

      with_pair do |source, dest, reference|
        Dir.mkdir_p(File.join(source, "y"))
        File.write(File.join(source, "y", "core"), "core\n")
        [dest, reference].each do |root|
          Dir.mkdir_p(File.join(root, "y"))
          File.symlink("a", File.join(root, "y", "core"))
        end
        stock(source, reference, ["-b", "--backup-dir=.bk", "--delete-after", "--protocol=#{protocol}"])

        output = run_rsync(push_argv(source, dest, ["-b", "--backup-dir=.bk", "--delete-after",
                                                    "--protocol=#{protocol}"]))

        assert_equal tree(reference), tree(dest), "a push at protocol #{protocol}"
        assert_includes output, "cannot delete non-empty directory: .bk", "a push at protocol #{protocol}"
      end
    end
  end

  # A directory that a run empties and then finds full again, because a copy the
  # run made went into it, is not removed, and stock says so: "cannot delete
  # non-empty directory" (issue 227). `gone/x.txt` is moved to `gone/x.txt~`
  # under `-b`, so `gone` holds the copy when its removal is tried. Checked as a
  # push to this side's server.
  def test_a_delete_reports_a_directory_its_own_copy_refills
    [30, 31].each do |protocol|
      with_pair do |source, dest, reference|
        stock(source, reference, ["-b", "--delete", "--protocol=#{protocol}"])

        output = run_rsync(push_argv(source, dest, ["-b", "--delete", "--protocol=#{protocol}"]))

        assert_equal tree(reference), tree(dest), "a push at protocol #{protocol}"
        assert_includes output, "cannot delete non-empty directory: gone", "a push at protocol #{protocol}"
      end
    end
  end

  # A `--backup-dir` that cannot take the copies (issue 262). Stock refuses it
  # once the destination is settled and the list is in, before any name is
  # written: a name that is not a directory with `The backup-dir is not a
  # directory` and status 1, and a name that cannot be looked at with `Failed to
  # stat` and status 11. Each refusal is compared with stock run live, and the
  # destination must be left as it was.
  REFUSAL_PROTOCOLS = [27, 29, 30, 31]

  def test_a_pull_refuses_a_backup_directory_that_is_not_a_directory_as_stock_does
    REFUSAL_PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference, root|
        name = File.join(root, "bk")
        File.write(name, "not a directory\n")
        assert_refused_pull(name, source, dest, reference, protocol, 1,
          "The backup-dir is not a directory: #{name}")
        File.delete(name)

        fifo = File.join(root, "bk")
        assert_equal 0, Process.run("mkfifo", [fifo]).exit_code
        assert_refused_pull(fifo, source, dest, reference, protocol, 1,
          "The backup-dir is not a directory: #{fifo}")
        File.delete(fifo)

        target = File.join(root, "target")
        File.write(target, "a file\n")
        File.symlink(target, name)
        assert_refused_pull(name, source, dest, reference, protocol, 1,
          "The backup-dir is not a directory: #{name}")
      end
    end
  end

  def test_a_pull_refuses_a_backup_directory_that_cannot_be_looked_at_as_stock_does
    skip "root looks at any directory" if LibC.geteuid.zero?

    REFUSAL_PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference, root|
        File.write(File.join(root, "pf"), "a file\n")
        under_file = File.join(root, "pf", "bk")
        assert_refused_pull(under_file, source, dest, reference, protocol, 11,
          "Failed to stat #{under_file}: Not a directory")

        locked = File.join(root, "locked")
        Dir.mkdir(locked)
        File.chmod(locked, 0o000)
        begin
          behind = File.join(locked, "bk")
          assert_refused_pull(behind, source, dest, reference, protocol, 11,
            "Failed to stat #{behind}: Permission denied")
        ensure
          File.chmod(locked, 0o755)
        end
      end
    end
  end

  # A dry run and a `--list-only` listing are refused the same way: stock checks
  # the name before it prints anything or creates anything.
  def test_a_dry_run_or_listing_pull_refuses_a_backup_directory_as_stock_does
    REFUSAL_PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference, root|
        name = File.join(root, "bk")
        File.write(name, "not a directory\n")
        message = "The backup-dir is not a directory: #{name}"

        before = tree(dest)
        code, output = stock_refusal(source, reference, ["-b", "--backup-dir=#{name}", "-n"])
        assert_equal 1, code
        assert_includes output, message
        assert_equal message, refused_pull(options(backup_dir: name, dry_run: DryRun::Full),
          source, dest, protocol), "a dry run at protocol #{protocol}"
        assert_equal before, tree(dest), "a dry run at protocol #{protocol} changed the sink"

        code, output = stock_refusal(source, reference, ["-b", "--backup-dir=#{name}", "--list-only"])
        assert_equal 1, code
        assert_includes output, message
        assert_equal message, refused_pull(options(backup_dir: name, list_only: true),
          source, dest, protocol), "a listing at protocol #{protocol}"
        assert_equal before, tree(dest), "a listing at protocol #{protocol} changed the sink"
      end
    end
  end

  # A stock client pushing to this side's server is refused with the same line
  # and the same status as stock's own server gives the same client.
  def test_a_push_refuses_a_backup_directory_as_stock_does
    REFUSAL_PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference, root|
        name = File.join(root, "bk")
        File.write(name, "not a directory\n")
        words = ["-b", "--backup-dir=#{name}", "--protocol=#{protocol}"]
        before = tree(dest)

        ours = IO::Memory.new
        ours_error = IO::Memory.new
        ours_status = Process.run("rsync", push_argv(source, dest, words),
          output: ours, error: ours_error).exit_code
        theirs = IO::Memory.new
        theirs_status = Process.run("rsync",
          ["-a"] + words + ["-e", stand_in, "#{source}/", "host:#{reference}/"],
          output: theirs, error: theirs).exit_code

        assert_equal theirs_status, ours_status, "a push at protocol #{protocol}"
        assert_includes ours_error.to_s, "The backup-dir is not a directory: #{name}",
          "a push at protocol #{protocol}"
        assert_equal before, tree(dest), "a push at protocol #{protocol} changed the sink"
        assert_equal tree(dest), tree(reference)
      end
    end
  end

  # A copy a run makes for `--backup` is kept by that run. The sink's `n` is a
  # directory with `n/i` in it, and the source's `n` and `o` are one file. Stock
  # 3.5.0 empties `n` into `n/i~`, refuses to remove the directory, and at the link
  # deletes the copy it has just made, so the old bytes of `n/i` are gone (issue
  # 264, measured at 27 to 31). This side keeps the copy in place, refuses the
  # link and exits 23; the assertions are on this side's tree, because stock's
  # differs on purpose (AGENTS.md, "A copy this run makes for --backup is kept").
  def test_a_pull_keeps_the_copy_a_run_makes_where_a_link_cannot_replace_its_directory
    [27, 29, 30, 31].each do |protocol|
      {"--force -b"  => options(backup: true, force_delete: true),
       "--delete -b" => options(backup: true, del: DeleteMode::Before)}.each do |flags, opts|
        with_link_over_directory do |source, dest|
          pull(opts.copy_with(hard_links: true), source, dest, protocol)

          assert_link_refused_copy_kept(dest, "a pull with #{flags} at protocol #{protocol}")
        end
      end
    end
  end

  # The same shape pushed by a stock client to this side's server, which is
  # the other receiver this side has. Stock's client reports the refusal with
  # exit 23 as its own server does.
  def test_a_push_keeps_the_copy_a_run_makes_where_a_link_cannot_replace_its_directory
    [27, 29, 30, 31].each do |protocol|
      with_link_over_directory do |source, dest|
        output = IO::Memory.new
        status = Process.run("rsync",
          push_argv(source, dest, ["-H", "--force", "-b", "--protocol=#{protocol}"]),
          output: output, error: output).exit_code

        assert_equal 23, status, "a push at protocol #{protocol}: #{output}"
        assert_link_refused_copy_kept(dest, "a push at protocol #{protocol}")
      end
    end
  end

  # An in-place run keeps a fifo it replaces, also when an earlier run left a copy
  # under that name: the copy is replaced (issue 265). The expected tree is what
  # stock 3.5.0 leaves at 31; stock is not run here, since its own server never
  # ends this run at 27 (measured).
  def test_an_in_place_copy_of_a_fifo_replaces_an_earlier_copy
    [27, 29, 30, 31].each do |protocol|
      ["file", "fifo", "link"].each do |held|
        with_pair do |source, dest, _reference|
          File.write(File.join(source, "piped"), "new\n")
          assert_equal 0, LibC.mkfifo(File.join(dest, "piped"), 0o640)
          copy = File.join(dest, "piped~")
          case held
          when "file" then File.write(copy, "earlier\n")
          when "fifo" then assert_equal 0, LibC.mkfifo(copy, 0o600)
          else             File.symlink("earlier", copy)
          end
          output = IO::Memory.new
          status = Process.run("rsync",
            push_argv(source, dest, ["--inplace", "-b", "--protocol=#{protocol}"]),
            output: output, error: output).exit_code
          kept = File.info(copy, follow_symlinks: false)
          message = "an earlier #{held} at protocol #{protocol}: #{output}"

          assert_equal 0, status, message
          assert File.file?(File.join(dest, "piped")), message
          assert_equal "new\n", File.read(File.join(dest, "piped")), message
          assert_equal({File::Type::Pipe, 0o640}, {kept.type, kept.permissions.value}, message)
        end
      end
    end
  end

  # A source with `n` and `o` as one file, and a sink whose `n` is a directory
  # holding `i`. The yielded paths are the source and the sink.
  private def with_link_over_directory(&)
    root = File.join(Dir.tempdir, "openrsync-bak-link-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      File.write(File.join(source, "n"), "n\n")
      File.link(File.join(source, "n"), File.join(source, "o"))
      Dir.mkdir_p(File.join(dest, "n"))
      File.write(File.join(dest, "n", "i"), "i\n")
      File.utime(OLD, OLD, File.join(dest, "n", "i"))
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def assert_link_refused_copy_kept(dest : String, message : String) : Nil
    assert File.directory?(File.join(dest, "n")), "#{message}: n stays a directory"
    assert_equal "i\n", File.read(File.join(dest, "n", "i~")), "#{message}: the copy n/i~ is kept"
    refute File.exists?(File.join(dest, "n", "i")), "#{message}: n/i was moved, not kept"
    assert_equal "n\n", File.read(File.join(dest, "o")), "#{message}: o is the source's file"
  end

  # What stock says and how it exits for a run that refuses its backup
  # directory, with the output both streams gave.
  private def stock_refusal(source : String, dest : String, args : Array(String)) : {Int32, String}
    output = IO::Memory.new
    status = Process.run("rsync", ["-a"] + args + ["#{source}/", "#{dest}/"],
      output: output, error: output)
    {status.exit_code, output.to_s}
  end

  # Runs a refused pull against stock's own refusal for the same name: stock's
  # line and status, this side's message, and an untouched sink on both sides.
  private def assert_refused_pull(name : String, source : String, dest : String,
                                  reference : String, protocol : Int32, status : Int32,
                                  message : String) : Nil
    flag = ["-b", "--backup-dir=#{name}"]
    before_reference = tree(reference)
    code, output = stock_refusal(source, reference, flag)
    assert_equal status, code, "stock's status for #{message}"
    assert_includes output, message
    assert_equal before_reference, tree(reference), "stock changed its sink"

    before = tree(dest)
    assert_equal message, refused_pull(options(backup_dir: name), source, dest, protocol),
      "a pull at protocol #{protocol}"
    assert_equal before, tree(dest), "a pull at protocol #{protocol} changed the sink"
  end

  # A pull this side's receiver refuses: the message it raised. The sender
  # ends when its stream closes, as it does after any refusal, and nothing is
  # asserted about its status here.
  private def refused_pull(options : Options, source : String, dest : String,
                           protocol : Int32) : String
    sources = ["#{source}/"]
    argv = ServerArgs.build(options, :receiver, sources: sources, protocol: protocol)
    child = Transport::Child.new(argv)
    session = Session.new(Wire.new(child), local_version: protocol)
    Handshake.client(session)
    begin
      Receiver.new(session, options, dest, Rules.new, sources: sources).run
      raise "the pull was not refused"
    rescue error : Error
      error.message.to_s
    ensure
      child.close_write
      child.stderr.gets_to_end
      child.wait(30.seconds)
    end
  end

  # A client sender's run against a stock `rsync --server` receiver, over the
  # seam a transport shard uses: this side's sender writes the list.
  private def push_from_here(options : Options, source : String, dest : String,
                             protocol : Int32) : Nil
    argv = ServerArgs.build(options, :sender, sources: ["#{source}/"], sink: dest,
      protocol: protocol)
    child = Transport::Child.new(argv)
    session = Session.new(Wire.new(child), local_version: protocol)
    Handshake.client(session)
    Sender.new(session, options, ["#{source}/"]).run
    child.close_write
    stderr = child.stderr.gets_to_end
    status = child.wait(30.seconds)
    assert [0, 23].includes?(status), "rsync exited #{status}: #{stderr}"
  end

  private def options(backup : Bool = false, backup_dir : String? = nil,
                      backup_suffix : String? = nil,
                      del : DeleteMode = DeleteMode::None,
                      del_excl : Bool = false,
                      dry_run : DryRun = DryRun::Disabled,
                      preserve_times : Bool = true,
                      inplace : Bool = false,
                      delete_missing_args : Bool = false,
                      force_delete : Bool = false,
                      list_only : Bool = false) : Options
    Options.new(
      recursive: true,
      preserve_times: preserve_times,
      inplace: inplace,
      preserve_perms: true,
      preserve_links: true,
      del: del,
      del_excl: del_excl,
      dry_run: dry_run,
      backup: backup,
      backup_dir: backup_dir,
      backup_suffix: backup_suffix,
      backup_suffix_given: !backup_suffix.nil?,
      delete_missing_args: delete_missing_args,
      force_delete: force_delete,
      list_only: list_only,
    )
  end

  # A pull: this side's receiver against a stock rsync sender, over the same
  # seam a transport shard uses. *sources* names what the sender is asked for,
  # which is the whole source tree unless a test names a missing argument.
  private def pull(options : Options, source : String, dest : String,
                   protocol : Int32 = Session::DEFAULT_PROTOCOL,
                   rules : Rules = Rules.new,
                   sources : Array(String)? = nil,
                   itemize : IO? = nil) : Nil
    sources ||= ["#{source}/"]
    argv = ServerArgs.build(options, :receiver, sources: sources,
      protocol: protocol)
    child = Transport::Child.new(argv)
    session = Session.new(Wire.new(child), local_version: protocol)
    Handshake.client(session)
    receiver = Receiver.new(session, options, dest, rules, sources: sources)
    receiver.itemize_io = itemize
    receiver.run
    child.close_write
    stderr = child.stderr.gets_to_end
    status = child.wait(30.seconds)
    assert_equal 0, status, "rsync exited #{status}: #{stderr}"
    assert_equal "", stderr
  end

  # The reference run: stock rsync on both ends, the same tree, the same flags.
  # rsync's own receiver reports an emptied-but-surviving directory on stderr
  # under an in-place `-b --delete`, so exit 23 with that warning is a
  # legitimate outcome here and the tree comparison is what this spec is about.
  private def stock(source : String, dest : String, args : Array(String)) : Nil
    output = IO::Memory.new
    status = Process.run("rsync", ["-a"] + args + ["#{source}/", "#{dest}/"],
      output: output, error: output)
    if status.exit_code != 0 && status.exit_code != 23
      raise Error.new("the reference run exited #{status.exit_code}: #{output}")
    end
  end

  # A stock client talking to this shard's server role.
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
      raise Error.new(
        "rsync exited #{status.exit_code}: #{output}\n#{diagnostics}")
    end
    output.to_s
  end

  private def push_argv(source : String, dest : String, words : Array(String)) : Array(String)
    ["-a"] + words + ["-e", stand_in, "--rsync-path=#{server_binary}",
                      "#{source}/", "host:#{dest}/"]
  end

  # The stand-in for ssh: it hands the remote words to a shell the way ssh
  # does, so the client's command line reaches the server as one string.
  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-bak-prog-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      path = File.join(root, "stand-in")
      File.write(path, STAND_IN)
      File.chmod(path, 0o755)
      at_exit { FileUtils.rm_rf(root) }
      path
    end
  end

  # The program a stock client runs as its peer, built once per suite from this
  # shard's own source, so what it exercises is the server role and not a second
  # implementation of one.
  private def server_binary : String
    @@server ||= build_server
  end

  # The build takes the compile lock every other compiler here takes, but only
  # when the lock is free: a suite that was itself started under `flock` would
  # otherwise wait for the process that spawned it, which is the deadlock this
  # check exists to avoid.
  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-bak-server-#{Random::Secure.hex(6)}")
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

  # A source tree and two identical sinks: one this side writes, one the
  # reference run writes.
  # A directory on /dev/shm when that is a filesystem other than the temporary
  # directory's, or nil.
  private def other_filesystem : String?
    candidate = "/dev/shm"
    info = File.info?(candidate)
    return unless info && info.directory? && (info.permissions.value & 0o200) != 0

    mine = FileIdentity.of(Dir.tempdir).first
    theirs = FileIdentity.of(candidate).first
    mine == theirs ? nil : candidate
  end

  private def with_pair(&)
    root = File.join(Dir.tempdir, "openrsync-bak-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      build_source(source)
      seed(dest)
      seed(reference)
      yield source, dest, reference, root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def build_source(root : String) : Nil
    {
      "hello.txt"         => "hello\n",
      "empty.txt"         => "",
      "sub/nested.txt"    => NESTED_TEXT,
      "sub/deep/more.txt" => "deeper\n" * 400,
    }.each do |name, content|
      path = File.join(root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
      File.utime(OLD, OLD, path)
    end
    File.symlink("hello.txt", File.join(root, "hello.link"))

    # An old stamp on the directories, so a transfer that fails to restore them
    # is visible even when both runs land in the same second.
    ["", "sub", "sub/deep"].each { |dir| File.utime(OLD, OLD, File.join(root, dir)) }
  end

  # The sink both runs start from: names the source changes, names only the sink
  # holds, a file where the source has a link, and a directory whose whole
  # content is gone from the source.
  private def seed(root : String) : Nil
    {
      "hello.txt"        => "seeded hello\n",
      "sub/nested.txt"   => "seeded nested\n",
      "sub/stale.txt"    => "seeded stale\n",
      "stale.txt"        => "seeded top-level stale\n",
      "hello.link"       => "seeded link\n",
      "gone/x.txt"       => "gone from the sink\n",
      "was-not-here.txt" => "not in the source\n",
    }.each do |name, content|
      path = File.join(root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
      File.utime(OLD, OLD, path)
    end
    ["", "sub", "gone"].each do |dir|
      File.utime(OLD, OLD, dir.empty? ? root : File.join(root, dir))
    end
  end

  # Paths, contents, symlink targets and permission bits, plus file times, which
  # only match when both sides kept them. A directory's stamp is left out on
  # purpose: the two runs are seconds apart, and the rule about it has its own
  # spec.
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
          "dir:#{perms(path)}"
        else
          info = File.info(path)
          # A fifo or socket is named and stamped, never read: a read waits for
          # the other end of the fifo.
          if info.type == File::Type::Pipe || info.type == File::Type::Socket
            "node:#{info.type}:#{perms(path)}:#{info.modification_time.to_unix}"
          else
            "file:#{perms(path)}:#{info.modification_time.to_unix}:#{File.read(path)}"
          end
        end
    end
    entries
  end

  # The sink's fifo for a name: a fixed stamp, so both runs' copies agree.
  private def replace_with_fifo(path : String) : Nil
    File.delete(path)
    assert_equal 0, LibC.mkfifo(path, 0o644)
    File.utime(OLD, OLD, path)
  end

  private def stamp_of(path : String) : Int64
    File.info(path).modification_time.to_unix
  end

  # A copy made during the run carries a stamp from the run, not the fixture's.
  private def assert_stamped_after(path : String, started : Int64, message : String) : Nil
    stamp = stamp_of(path)
    assert stamp >= started, "#{message}: #{path} is stamped #{stamp}, before #{started}"
  end

  private def perms(path : String) : String
    (File.info(path).permissions.value & 0o777).to_s(8)
  end
end
