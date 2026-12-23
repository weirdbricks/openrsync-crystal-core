require "./spec_helper"
require "file_utils"

# `--usermap`, `--groupmap` and `--super` against a *stock rsync 3.5.0*, in both
# roles.
#
# The maps are the largest of the metadata options because they change what the
# *receiving* side applies: an entry's owner is rewritten before it is used, so
# what lands is not what the sender described. A group is the measurable half of
# that — a non-root process may set a group it belongs to — and the owner half is
# measurable through `--super`, where a mapping to an id this process cannot set
# makes the chown fail, the file keeps the mode it was built with, and the run
# ends at 23. Every case here is run through this side and through stock rsync
# and compared.
class InteropIdMapTest < Minitest::Test
  include OpenRsyncCrystalCore

  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  PROTOCOLS = [27, 30, 31]

  # The sink's `sub` before a run, by its mode (`nil`: not there), and the modes
  # the sender gives its `sub`. The sender can read and search each of them, so
  # what fails is the sink's own (issue 252).
  SUPER_SINK_MODES   = [nil, 0o755, 0o555, 0o600, 0o500]
  SUPER_SENDER_MODES = [0o755, 0o555, 0o500]

  # The sender's stamp for the trees the time tests build (issue 241).
  OLD_TIME = 1_600_000_000_i64

  @@server : String?
  @@stand_in : String?

  # A pull applies its own map, because a pull's receiving side is this one.
  # Measured against stock: the sink's group becomes the mapped one.
  def test_a_pull_applies_its_own_group_map
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        pull(options(groupmap: "*:#{settable_group}"), source, dest, protocol)
        stock(reference, ["--groupmap=*:#{settable_group}"])

        assert_equal groups(reference), groups(dest), "at protocol #{protocol}"
        assert_equal settable_group, group_of(File.join(dest, "hello.txt")),
          "the group map did not reach the sink at protocol #{protocol}"
      end
    end
  end

  # A numeric `FROM` value matches the sender's id, and a range matches any id
  # inside it. Both are measured with the same visible group.
  def test_a_numeric_rule_and_a_range_both_match
    with_pair do |source, dest, reference|
      own = "#{LibC.getuid}:#{settable_group}"
      pull(options(groupmap: own), source, dest, 30)
      stock(reference, ["--groupmap=#{own}"])

      assert_equal groups(reference), groups(dest)
      assert_equal settable_group, group_of(File.join(dest, "hello.txt"))
    end

    with_pair do |source, dest, reference|
      range = "0-#{LibC.getuid + 100}:#{settable_group}"
      pull(options(groupmap: range), source, dest, 30)
      stock(reference, ["--groupmap=#{range}"])

      assert_equal groups(reference), groups(dest)
      assert_equal settable_group, group_of(File.join(dest, "hello.txt"))
    end
  end

  # A rule that matches nothing leaves the sink exactly as it was, and so does a
  # mapping to a group this process may not set: the reference *skips* that one
  # rather than attempting it, which is why the run is still clean.
  def test_an_unmatched_or_unsettable_group_is_left_alone
    with_pair do |source, dest, reference|
      pull(options(groupmap: "2000-3000:#{settable_group}"), source, dest, 30)
      stock(reference, ["--groupmap=2000-3000:#{settable_group}"])
      assert_equal groups(reference), groups(dest)
      assert_equal original_group, group_of(File.join(dest, "hello.txt"))
    end

    with_pair do |source, dest, reference|
      pull(options(groupmap: "*:0"), source, dest, 30)
      stock(reference, ["--groupmap=*:0"])

      assert_equal groups(reference), groups(dest)
      assert_equal original_group, group_of(File.join(dest, "hello.txt")),
        "a group this process may not set was applied anyway"
    end
  end

  # Under `--numeric-ids` no names travel, so only a numeric `FROM` value (or a
  # bare `*`) can match — which is what the reference documents and what this
  # pins.
  def test_a_numeric_rule_works_under_numeric_ids
    with_pair do |source, dest, _reference|
      pull(options(groupmap: "#{LibC.getuid}:#{settable_group}",
        numeric_ids: NumericIds::Full), source, dest, 30)

      assert_equal settable_group, group_of(File.join(dest, "hello.txt"))
    end

    with_pair do |source, dest, _reference|
      # An empty `FROM` matches every id, because under `--numeric-ids` every id
      # is nameless.
      pull(options(groupmap: ":#{settable_group}",
        numeric_ids: NumericIds::Full), source, dest, 30)

      assert_equal settable_group, group_of(File.join(dest, "hello.txt"))
    end
  end

  # The same map through this side's *server* role, which is where a stock
  # client's push forwards it.
  def test_a_push_into_this_sides_server_applies_the_map
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        push_into_server(source, dest, protocol,
          "--groupmap=*:#{settable_group}")
        stock(reference, ["--groupmap=*:#{settable_group}"])

        assert_equal groups(reference), groups(dest), "at protocol #{protocol}"
        assert_equal settable_group, group_of(File.join(dest, "hello.txt"))
      end
    end
  end

  # A chunked push carries an ACL's ids by name inline, and the maps must reach
  # that form too (issue 87): a stock client's `--usermap` and `--groupmap`
  # rewrite the named entries of the ACL exactly as they rewrite owners.
  def test_a_push_into_this_sides_server_maps_acl_ids_in_a_chunked_list
    with_pair do |source, dest, _reference|
      file = File.join(source, "hello.txt")
      spec_set_acl(file, [
        {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_USER, 7_u8, 1_u32},
        {ACL_TAG_GROUP_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_GROUP, 7_u8, 4_u32},
        {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
      ])

      push_into_server(source, dest, 31, "-A",
        "--usermap=*:1234", "--groupmap=*:2345")

      ids = acl_named_ids(File.join(dest, "hello.txt"))
      assert_equal [1234_u32], ids[ACL_TAG_USER]?,
        "the ACL's named user was not mapped in the chunked list"
      assert_equal [2345_u32], ids[ACL_TAG_GROUP]?,
        "the ACL's named group kept the sender's id instead of the mapped one"
    end
  end

  # `--super`: with a map that names an id this process cannot set, the chown is
  # *attempted* — that is what the option is for — and its refusal is the run's
  # failure. Measured against stock: exit 23, the file keeps the temporary mode
  # and its own owner.
  def test_super_attempts_a_chown_it_cannot_make
    with_pair do |source, dest, reference|
      status = push_into_server_status(source, dest, 30,
        "--super", "--usermap=*:root")
      stock_status = stock_status(reference, ["--super", "--usermap=*:root"])

      assert_equal stock_status, status, "the exit status differs from stock"
      assert_equal 23, status, "a refused chown is not a clean run"
      assert_equal original_owner, owner_of(File.join(dest, "hello.txt")),
        "the sink's owner moved without the privilege to move it"
      assert_equal 0o600, mode_of(File.join(dest, "hello.txt")),
        "the mode was applied after the chown was refused"
    end
  end

  # A directory whose owner cannot be set keeps its own mode too: the
  # transfer root already skips the rest of its metadata on a failed chown,
  # and a nested directory must follow the same rule instead of applying the
  # sender's 0700 after the refused chown (issue 110).
  def test_super_leaves_a_nested_directory_mode_alone_after_a_failed_chown
    with_pair do |source, dest, reference|
      File.chmod(source, 0o700)
      File.chmod(File.join(source, "sub"), 0o700)
      File.chmod(dest, 0o755)
      Dir.mkdir(File.join(dest, "sub"))
      File.chmod(File.join(dest, "sub"), 0o755)
      File.chmod(reference, 0o755)
      Dir.mkdir(File.join(reference, "sub"))
      File.chmod(File.join(reference, "sub"), 0o755)

      status = push_into_server_status(source, dest, 30,
        "--super", "--usermap=*:root")
      stock_status = stock_status(reference, ["--super", "--usermap=*:root"])

      assert_equal stock_status, status, "the exit status differs from stock"
      assert_equal 23, status, "a refused chown is not a clean run"
      assert_equal 0o755, mode_of(File.join(dest, "sub")),
        "the sender's mode was applied after the directory chown was refused"
      assert_equal mode_of(File.join(reference, "sub")),
        mode_of(File.join(dest, "sub")), "the nested directory mode differs from stock"
      assert_equal mode_of(reference), mode_of(dest),
        "the transfer root mode differs from stock"
    end
  end

  # A directory the run widened to write inside it is put back as it was
  # when the chown fails, rather than keeping the widened mode.
  def test_super_restores_a_widened_directory_mode_after_a_failed_chown
    with_pair do |source, dest, reference|
      File.chmod(File.join(source, "sub"), 0o700)
      Dir.mkdir(File.join(dest, "sub"))
      Dir.mkdir(File.join(reference, "sub"))
      File.chmod(File.join(dest, "sub"), 0o500)
      File.chmod(File.join(reference, "sub"), 0o500)

      begin
        status = push_into_server_status(source, dest, 30,
          "--super", "--usermap=*:root")
        stock_status = stock_status(reference, ["--super", "--usermap=*:root"])
        ours = mode_of(File.join(dest, "sub"))
        stock_mode = mode_of(File.join(reference, "sub"))

        assert_equal stock_status, status, "the exit status differs from stock"
        assert_equal 23, status, "a refused chown is not a clean run"
        assert_equal 0o500, ours,
          "the widened directory mode was not restored after the chown failed"
        assert_equal stock_mode, ours, "the nested directory mode differs from stock"
      ensure
        File.chmod(File.join(dest, "sub"), 0o700)
        File.chmod(File.join(reference, "sub"), 0o700)
      end
    end
  end

  # A directory this run makes is given the mode stock gives it when its owner
  # cannot be set (issue 237). Stock makes it with the sender's mode before the
  # chown (`mkdirat` then `fchownat`), and a refused chown does not take it
  # back. The one exception is `-t` under incremental recursion without `-O`,
  # at protocols 30 and 31: the directory is made `mode & 0700` and the rest is
  # set last by a chmod the refused owner skips (measured in the cases below).
  # A directory that already held its name keeps its own mode (issue 110).
  def test_super_gives_a_new_directory_the_senders_mode_after_a_failed_chown
    [[] of String, ["--chmod=D751"], ["--no-inc-recursive"], ["--omit-dir-times"],
     ["--omit-dir-times", "--chmod=D751"], ["--no-inc-recursive", "--chmod=D751"],
     ["--no-times"], ["--no-times", "--chmod=D751"],
     ["--no-times", "--no-perms"], ["--no-times", "--no-perms", "--chmod=D751"]].each do |extra|
      [27, 29, 30, 31].each do |protocol|
        with_pair do |source, dest, reference|
          shape_new_directories(source)
          shape_new_directories(File.join(File.dirname(dest), "twin"))
          args = ["--super", "--usermap=*:root"] + extra
          label = "#{extra.join(" ")} at protocol #{protocol}"

          status = run_rsync_status(["-rltpg"] + args + ["--protocol=#{protocol}",
                                                         "-e", stand_in,
                                                         "--rsync-path=#{server_binary}",
                                                         "#{source}/", "host:#{dest}/"])
          stock_status, _ = stock_push_output(reference, args, protocol)

          assert_equal stock_status, status, "the exit status differs from stock (#{label})"
          assert_equal 23, status, "a refused chown is not a clean run (#{label})"
          assert_equal mode_of(reference), mode_of(dest),
            "the transfer root mode differs from stock (#{label})"
          masked = protocol >= 30 && !extra.includes?("--no-times") &&
                   !extra.includes?("--no-inc-recursive") &&
                   !extra.includes?("--omit-dir-times")
          chmod = extra.any?(&.starts_with?("--chmod"))
          {"sub" => 0o755, "sub/inner" => 0o750, "ro" => 0o555}.each do |name, sent|
            base = chmod ? 0o751 : sent
            expected = masked ? base & 0o700 : base
            assert_equal mode_of(File.join(reference, name)), mode_of(File.join(dest, name)),
              "#{name} differs from stock (#{label})"
            assert_equal expected, mode_of(File.join(dest, name)),
              "#{name} is not the mode stock gives it (#{label})"
          end
        end
      end
    end
  end

  # A refused owner ends a directory's mode but not its time: with `-t` stock
  # stamps the transfer root, the directories it makes and an existing one with
  # the sender's time, where a file keeps the time the run gave it. `-O` and
  # `--no-times` stamp none (issue 241).
  def test_super_stamps_directories_after_a_failed_chown
    [["-t"], ["-t", "--omit-link-times"], ["-t", "-O"], ["--no-times"]].each do |times|
      [27, 29, 30, 31].each do |protocol|
        with_pair do |source, dest, reference|
          shape_new_directories(source)
          shape_new_directories(File.join(File.dirname(dest), "twin"))
          [source, File.join(File.dirname(dest), "twin")].each do |tree|
            Dir.mkdir(File.join(tree, "ex"))
            date_directories(tree)
          end
          Dir.mkdir(File.join(dest, "ex"))
          Dir.mkdir(File.join(reference, "ex"))
          args = ["--super", "--usermap=*:root"] + times
          label = "#{times.join(" ")} at protocol #{protocol}"

          status = run_rsync_status(["-rltpg"] + args + ["--protocol=#{protocol}",
                                                         "-e", stand_in,
                                                         "--rsync-path=#{server_binary}",
                                                         "#{source}/", "host:#{dest}/"])
          stock_status, _ = stock_push_output(reference, args, protocol)

          assert_equal stock_status, status, "the exit status differs from stock (#{label})"
          assert_equal 23, status, "a refused chown is not a clean run (#{label})"
          stamped = !times.includes?("--no-times") && !times.includes?("-O")
          %w[. sub sub/inner ro ex].each do |name|
            assert_equal stamped, mtime_of(File.join(reference, name)) == OLD_TIME,
              "stock's time for #{name} is not the stamp this case expects (#{label})"
            assert_equal stamped, mtime_of(File.join(dest, name)) == OLD_TIME,
              "#{name} is not stamped as stock stamps it (#{label})"
          end
          assert_equal mtime_of(File.join(reference, "hello.txt")) == OLD_TIME,
            mtime_of(File.join(dest, "hello.txt")) == OLD_TIME,
            "a file's time after a refused owner differs from stock (#{label})"
          refute mtime_of(File.join(dest, "hello.txt")) == OLD_TIME,
            "a file kept the sender's time after its owner was refused (#{label})"
        end
      end
    end
  end

  # A directory this run makes whose owner cannot be set takes its mode as it
  # is made, so what goes inside it is made under that mode (issue 242). Stock
  # makes the directory with the sender's mode before the chown, so a read-only
  # one holds no new child: a file's temporary name is refused (`mkstemp`), a
  # directory's `mkdir` is refused and everything below it skipped, and a child
  # of a directory without owner execute (`--chmod=D600`) is not even statted.
  # The run goes on with its siblings and ends in 23.
  def test_super_makes_nothing_inside_a_new_read_only_directory_after_a_failed_chown
    [[] of String, ["-t"], ["-t", "--omit-dir-times"], ["--no-inc-recursive"],
     ["--chmod=D600"], ["-t", "--chmod=D600"]].each do |extra|
      [27, 29, 30, 31].each do |protocol|
        with_pair do |source, dest, reference|
          twin = File.join(File.dirname(dest), "twin")
          shape_read_only_children(source)
          shape_read_only_children(twin)
          begin
            args = ["--super", "--usermap=*:root"] + extra
            label = "#{extra.join(" ")} at protocol #{protocol}"

            status = run_rsync_status(["-rltpg"] + args + ["--protocol=#{protocol}",
                                                           "-e", stand_in,
                                                           "--rsync-path=#{server_binary}",
                                                           "#{source}/", "host:#{dest}/"])
            stock_status, _ = stock_push_output(reference, args, protocol)

            assert_equal stock_status, status, "the exit status differs from stock (#{label})"
            assert_equal 23, status, "a refused chown is not a clean run (#{label})"
            assert_equal mode_of(File.join(reference, "ro")), mode_of(File.join(dest, "ro")),
              "the read-only directory's mode differs from stock (#{label})"
            refute File.exists?(File.join(dest, "ro", "child.txt")),
              "a file was made inside a read-only directory whose owner was refused (#{label})"
            refute File.exists?(File.join(dest, "ro", "deep")),
              "a directory was made inside a read-only directory whose owner was refused (#{label})"
            assert File.exists?(File.join(dest, "hello.txt")),
              "a sibling of the read-only directory did not transfer (#{label})"
            hut_child = File.join(dest, "hut", "child.txt")
            assert_equal File.exists?(File.join(reference, "hut", "child.txt")),
              File.exists?(hut_child), "a child of hut differs from stock (#{label})"
            assert_equal !extra.any?(&.starts_with?("--chmod")), File.exists?(hut_child),
              "a child of hut is made under the wrong mode (#{label})"
            assert_equal mode_of(File.join(reference, "hut")), mode_of(File.join(dest, "hut")),
              "hut's mode differs from stock (#{label})"
          ensure
            [source, twin, dest, reference].each { |root| reopen_read_only(root) }
          end
        end
      end
    end
  end

  # Stock's `mkdir` applies the umask to the mode a new directory is made with,
  # so under `-p` a refused owner leaves the sender's 0777 as 0755 at umask 022
  # (measured, issue 242). The port used to keep the sender's bits there.
  def test_super_applies_the_umask_to_a_new_directory_after_a_failed_chown
    with_pair do |source, dest, reference|
      twin = File.join(File.dirname(dest), "twin")
      [source, twin].each do |tree|
        wide = File.join(tree, "wide")
        Dir.mkdir(wide)
        File.chmod(wide, 0o777)
      end
      # `--no-times`: under `-t` with incremental recursion stock keeps only the
      # owner's bits of a new directory (issue 237), which is not the umask.
      args = ["--super", "--usermap=*:root", "--no-times"]

      previous = LibC.umask(0o022)
      begin
        status = run_rsync_status(["-rltpg"] + args + ["--protocol=30",
                                                       "-e", stand_in,
                                                       "--rsync-path=#{server_binary}",
                                                       "#{source}/", "host:#{dest}/"])
        stock_status, _ = stock_push_output(reference, args, 30)
      ensure
        LibC.umask(previous)
      end

      assert_equal stock_status, status, "the exit status differs from stock"
      assert_equal 23, status, "a refused chown is not a clean run"
      assert_equal 0o755, mode_of(File.join(reference, "wide")),
        "stock did not apply the umask to the new directory (the premise of this test)"
      assert_equal mode_of(File.join(reference, "wide")), mode_of(File.join(dest, "wide")),
        "a new directory's mode under -p and a refused owner ignores the umask"
    end
  end

  # `--backup` without `--backup-dir` leaves directory times alone, as `-O`
  # does, so under `-t` with incremental recursion stock does not keep only the
  # owner's bits of a new directory whose owner was refused: the sent mode
  # stands. `--backup-dir` puts the copies elsewhere, so the masking stays
  # (issue 249). Measured against stock at umask 002, protocols 29, 30 and 31.
  def test_super_keeps_the_sent_mode_of_a_new_directory_under_backup_beside_the_names
    [["-t", "--backup"], ["-t", "--backup", "--suffix=.x"],
     ["-t", "--backup", "--no-inc-recursive"],
     ["-t", "--backup", "--backup-dir=bk"]].each do |extra|
      [29, 30, 31].each do |protocol|
        with_pair do |source, dest, reference|
          twin = File.join(File.dirname(dest), "twin")
          [source, twin].each { |tree| shape_wide_directory(tree) }
          args = ["--super", "--usermap=*:root"] + extra
          label = "#{extra.join(" ")} at protocol #{protocol}"

          previous = LibC.umask(0o002)
          begin
            status = run_rsync_status(["-rltpg"] + args + ["--protocol=#{protocol}",
                                                           "-e", stand_in,
                                                           "--rsync-path=#{server_binary}",
                                                           "#{source}/", "host:#{dest}/"])
            stock_status, _ = stock_push_output(reference, args, protocol)
          ensure
            LibC.umask(previous)
          end

          expected = extra.includes?("--backup-dir=bk") && protocol > 29 ? 0o700 : 0o775
          assert_equal stock_status, status, "the exit status differs from stock (#{label})"
          assert_equal 23, status, "a refused chown is not a clean run (#{label})"
          assert_equal expected, mode_of(File.join(reference, "wide")),
            "stock's mode for the new directory is not the premise of this test (#{label})"
          assert_equal mode_of(File.join(reference, "wide")), mode_of(File.join(dest, "wide")),
            "a new directory's mode after a refused owner differs from stock (#{label})"
        end
      end
    end
  end

  # The pull side of the test above: this side receives, so its own options
  # decide the rule, and stock's pull is the reference (issue 249).
  def test_a_pull_keeps_the_sent_mode_of_a_new_directory_under_backup_beside_the_names
    [["--backup"], ["--backup", "--suffix=.x"], ["--backup", "--backup-dir=bk"]].each do |words|
      backup_dir = words.find(&.starts_with?("--backup-dir=")).try(&.lchop("--backup-dir="))
      [29, 30, 31].each do |protocol|
        with_pair do |source, dest, reference|
          twin = File.join(File.dirname(dest), "twin")
          [source, twin].each { |tree| shape_wide_directory(tree) }
          options = Options.new(recursive: true, preserve_times: true,
            preserve_perms: true, preserve_links: true, usermap: "*:root",
            super_user: true, backup: true, backup_dir: backup_dir)
          label = "#{words.join(" ")} at protocol #{protocol}"

          previous = LibC.umask(0o002)
          begin
            problems = pull_problems(options, source, dest, protocol,
              inc_recurse: protocol >= 30)
            stock_status, _ = run_rsync_output(["-rltpg", "-t", "--super", "--usermap=*:root"] +
                                               words + ["--protocol=#{protocol}", "-e", stand_in,
                                                        "host:#{twin}/", "#{reference}/"])
          ensure
            LibC.umask(previous)
          end

          expected = backup_dir && protocol > 29 ? 0o700 : 0o775
          assert_equal 23, stock_status, "stock's pull is not a refused-chown run (#{label})"
          refute_empty problems, "a refused owner was not said on the pull (#{label})"
          assert_equal expected, mode_of(File.join(reference, "wide")),
            "stock's mode for the new directory is not the premise of this test (#{label})"
          assert_equal mode_of(File.join(reference, "wide")), mode_of(File.join(dest, "wide")),
            "a pulled new directory's mode after a refused owner differs from stock (#{label})"
        end
      end
    end
  end

  # A copy below a directory goes under the backup directory in a directory made
  # like the one it stands for, and that one takes the mode the sink's directory
  # holds when the copy is made. A refused owner leaves the sink's mode alone, so
  # a sender's `750` over a sink's `755` gives `755` under the backup directory;
  # an accepted owner, or none asked for, gives the sender's mode (issue 255).
  # Measured against stock at protocols 29, 30 and 31.
  def test_super_backup_dir_takes_the_mode_the_sink_holds_when_the_owner_is_refused
    [true, false].each do |refused|
      [0o755, 0o750].each do |sub_mode|
        [0o755, 0o750, 0o700].each do |held|
          [29, 30, 31].each do |protocol|
            with_pair(->(root : String) { build_super_tree(root, sub_mode) }) do |source, dest, reference|
              prepare_super_sink(dest, held)
              prepare_super_sink(reference, held)
              args = refused ? ["--super", "--usermap=*:root"] : ["--super"]
              backup = File.join(File.dirname(dest), "bk-port")
              reference_backup = File.join(File.dirname(reference), "bk-stock")
              label = "#{refused ? "refused" : "accepted"} owner, sink #{held.to_s(8)}, " \
                      "sender #{sub_mode.to_s(8)} at protocol #{protocol}"

              copies = ["--backup"]
              port_argv = ["-rltpg"] + args + copies + ["--backup-dir=#{backup}"]
              port_argv += ["--protocol=#{protocol}", "-e", stand_in]
              port_argv += ["--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"]
              status, _ = run_rsync_output(port_argv)
              stock_argv = args + copies + ["--backup-dir=#{reference_backup}"]
              stock_status, _ = stock_push_output(reference, stock_argv, protocol)

              assert_equal stock_status, status, "the exit status differs from stock (#{label})"
              assert_equal refused ? 23 : 0, status, "the owner's refusal is not the premise (#{label})"
              expected = refused ? held : sub_mode
              assert_equal expected, mode_of(File.join(reference_backup, "sub")),
                "stock's backup directory mode is not the premise of this test (#{label})"
              assert_equal mode_of(File.join(reference_backup, "sub")), mode_of(File.join(backup, "sub")),
                "the backup directory's mode differs from stock (#{label})"
            end
          end
        end
      end
    end
  end

  # The pull side of the test above: this side receives, its own options decide
  # the mode, and stock's pull is the reference (issue 255).

  # Under `--super` stock never adds the owner's `rwx` to a directory it makes
  # below the backup directory (issue 259), so a sender's directory without
  # owner write (`555`, `500`, `300`, `600`) gives a copy directory that takes
  # no copy. The answer is refused with stock's line for the step, the sink keeps
  # its bytes, and the run goes on with exit 23 (`--inplace`, which copies the
  # old bytes in place). Measured against stock at protocols 29, 30 and 31, with
  # an accepted owner and a refused one.
  def test_super_backup_dir_takes_no_owner_write_when_the_copy_is_in_place
    [true, false].each do |refused|
      [0o555, 0o500, 0o300, 0o600].each do |sub_mode|
        [29, 30, 31].each do |protocol|
          with_pair(->(root : String) { build_super_tree(root, sub_mode) }) do |source, dest, reference|
            prepare_super_sink(dest, 0o755)
            prepare_super_sink(reference, 0o755)
            [dest, reference].each { |root| File.write(File.join(root, "sub", "b"), "old\n") }
            backup = File.join(File.dirname(dest), "bk-port")
            reference_backup = File.join(File.dirname(reference), "bk-stock")
            label = "#{refused ? "refused" : "accepted"} owner, sender #{sub_mode.to_s(8)} " \
                    "at protocol #{protocol}"

            args = refused ? ["--super", "--usermap=*:root"] : ["--super"]
            port_argv = ["-rltpg"] + args + ["--backup", "--inplace", "--backup-dir=#{backup}"]
            port_argv += ["--protocol=#{protocol}", "-e", stand_in]
            port_argv += ["--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"]
            status, _ = run_rsync_output(port_argv)
            stock_status, _ = stock_push_output(reference,
              args + ["--backup", "--inplace", "--backup-dir=#{reference_backup}"], protocol)

            assert_equal stock_status, status, "the exit status differs from stock (#{label})"
            if sub_mode == 0o555
              assert_equal refused ? 0o755 : 0o555, mode_if_made(File.join(reference_backup, "sub")),
                "stock's copy directory is not the premise of this test (#{label})"
            end
            assert_equal mode_if_made(File.join(reference_backup, "sub")),
              mode_if_made(File.join(backup, "sub")), "the backup directory's mode differs (#{label})"
            assert_equal File.exists?(File.join(reference_backup, "sub", "b")),
              File.exists?(File.join(backup, "sub", "b")), "a copy differs from stock (#{label})"
            assert_same_sink_bytes(reference, dest, label)
          ensure
            reopen_tree(File.dirname(dest))
          end
        end
      end
    end
  end

  # A copy of an in-place name that the backup directory cannot take is refused,
  # not a reason to end the run (issue 259). Stock says `open "<bk>/f"` from its
  # generator, leaves the file as it was, and goes on with exit 23 (measured at
  # protocols 29, 30 and 31, push). The port ended the run with exit 11.
  def test_an_in_place_copy_the_backup_dir_refuses_leaves_the_file_and_the_run_goes_on
    [29, 30, 31].each do |protocol|
      with_pair do |source, dest, reference|
        File.write(File.join(dest, "hello.txt"), "old\n")
        File.write(File.join(reference, "hello.txt"), "old\n")
        backup = File.join(File.dirname(dest), "bk-port")
        reference_backup = File.join(File.dirname(reference), "bk-stock")
        [backup, reference_backup].each do |dir|
          Dir.mkdir(dir)
          File.chmod(dir, 0o555)
        end
        label = "at protocol #{protocol}"

        status, _ = run_rsync_output(["-rlt", "--backup", "--inplace", "--backup-dir=#{backup}",
                                      "--protocol=#{protocol}", "-e", stand_in,
                                      "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
        stock_status, _ = stock_push_output(reference,
          ["--backup", "--inplace", "--backup-dir=#{reference_backup}"], protocol)

        assert_equal 23, stock_status, "stock's run is not the premise of this test (#{label})"
        assert_equal stock_status, status, "the exit status differs from stock (#{label})"
        assert_equal "old\n", File.read(File.join(dest, "hello.txt")),
          "the destination's bytes were lost (#{label})"
        assert_equal File.read(File.join(reference, "hello.txt")),
          File.read(File.join(dest, "hello.txt")), "the destination differs from stock (#{label})"
        assert_equal Dir.children(reference_backup).sort, Dir.children(backup).sort,
          "the backup directory differs from stock (#{label})"
      ensure
        reopen_tree(File.dirname(dest))
      end
    end
  end

  # The pull side of the push test above: this side receives, so its own options
  # decide the copy directory's mode, and stock's pull is the reference (issue
  # 259). Measured at protocols 29, 30 and 31 with an accepted and a refused owner.
  def test_a_pull_backup_dir_takes_no_owner_write_when_the_copy_is_in_place
    [true, false].each do |refused|
      [0o555, 0o500, 0o300, 0o600].each do |sub_mode|
        [29, 30, 31].each do |protocol|
          with_pair(->(root : String) { build_super_tree(root, sub_mode) }) do |source, dest, reference|
            prepare_super_sink(dest, 0o755)
            prepare_super_sink(reference, 0o755)
            [dest, reference].each { |root| File.write(File.join(root, "sub", "b"), "old\n") }
            twin = twin_of(dest)
            backup = File.join(File.dirname(dest), "bk-port")
            reference_backup = File.join(File.dirname(reference), "bk-stock")
            label = "#{refused ? "refused" : "accepted"} owner, sender #{sub_mode.to_s(8)} " \
                    "at protocol #{protocol}"
            options = Options.new(recursive: true, preserve_times: true,
              preserve_perms: true, preserve_links: true, super_user: true,
              usermap: refused ? "*:root" : nil, backup: true, inplace: true, backup_dir: backup)

            pull_problems(options, source, dest, protocol, inc_recurse: protocol >= 30)
            stock_args = ["-rltpg", "-t", "--super"]
            stock_args += ["--usermap=*:root"] if refused
            stock_argv = stock_args + ["--backup", "--inplace", "--backup-dir=#{reference_backup}"]
            stock_argv += ["--protocol=#{protocol}", "-e", stand_in, "host:#{twin}/", "#{reference}/"]
            run_rsync_output(stock_argv)
            if sub_mode == 0o555
              assert_equal refused ? 0o755 : 0o555, mode_if_made(File.join(reference_backup, "sub")),
                "stock's copy directory is not the premise of this test (#{label})"
            end

            assert_equal mode_if_made(File.join(reference_backup, "sub")),
              mode_if_made(File.join(backup, "sub")), "the pulled backup directory's mode differs (#{label})"
            assert_equal File.exists?(File.join(reference_backup, "sub", "b")),
              File.exists?(File.join(backup, "sub", "b")), "a pulled copy differs from stock (#{label})"
            assert_same_sink_bytes(reference, dest, label)
          ensure
            reopen_tree(File.dirname(dest))
          end
        end
      end
    end
  end

  # A group this process may set is accepted, though the closing pass sets it
  # after the copies are made: the sender's mode is the backup directory's
  # (issue 255). Skipped where the process has one group.
  def test_a_backup_dir_takes_the_senders_mode_when_the_group_is_accepted
    return unless gid = second_group

    [[] of String, ["--super"]].each do |extra|
      [0o755, 0o700].each do |held|
        [29, 31].each do |protocol|
          with_pair(->(root : String) { build_super_tree(root, 0o750) }) do |source, dest, reference|
            prepare_super_sink(dest, held)
            prepare_super_sink(reference, held)
            backup = File.join(File.dirname(dest), "bk-port")
            reference_backup = File.join(File.dirname(reference), "bk-stock")
            args = ["--groupmap=*:#{gid}", "--backup"] + extra
            label = "#{extra.join(' ')} sink #{held.to_s(8)} at protocol #{protocol}"

            status, _ = run_rsync_output(["-rltpg"] + args + ["--backup-dir=#{backup}",
                                                              "--protocol=#{protocol}", "-e", stand_in,
                                                              "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
            stock_status, _ = stock_push_output(reference, args + ["--backup-dir=#{reference_backup}"], protocol)

            assert_equal [0, 0], [stock_status, status], "a group that is ours was refused (#{label})"
            assert_equal 0o750, mode_of(File.join(reference_backup, "sub")), "stock's mode is not the premise (#{label})"
            assert_equal 0o750, mode_of(File.join(backup, "sub")), "the backup directory's mode differs (#{label})"
            assert_equal gid, File.info(File.join(dest, "sub")).group_id.to_u32, "the group was not set (#{label})"
          end
        end
      end
    end
  end

  def test_a_pull_backup_dir_takes_the_mode_the_sink_holds_when_the_owner_is_refused
    [true, false].each do |refused|
      [0o755, 0o750].each do |sub_mode|
        [0o755, 0o750, 0o700].each do |held|
          [29, 30, 31].each do |protocol|
            with_pair(->(root : String) { build_super_tree(root, sub_mode) }) do |source, dest, reference|
              prepare_super_sink(dest, held)
              prepare_super_sink(reference, held)
              twin = twin_of(dest)
              backup = File.join(File.dirname(dest), "bk-port")
              reference_backup = File.join(File.dirname(reference), "bk-stock")
              label = "#{refused ? "refused" : "accepted"} owner, sink #{held.to_s(8)}, " \
                      "sender #{sub_mode.to_s(8)} at protocol #{protocol}"
              options = Options.new(recursive: true, preserve_times: true,
                preserve_perms: true, preserve_links: true, super_user: true,
                usermap: refused ? "*:root" : nil, backup: true, backup_dir: backup)
              problems = pull_problems(options, source, dest, protocol,
                inc_recurse: protocol >= 30)
              stock_args = ["-rltpg", "-t", "--super"]
              stock_args += ["--usermap=*:root"] if refused
              stock_argv = stock_args + ["--backup", "--backup-dir=#{reference_backup}"]
              stock_argv += ["--protocol=#{protocol}", "-e", stand_in, "host:#{twin}/", "#{reference}/"]
              stock_status, _ = run_rsync_output(stock_argv)

              assert_equal refused, !problems.empty?, "a refused owner was not said (#{label})"
              assert_equal refused ? 23 : 0, stock_status, "stock's pull is not the premise (#{label})"
              expected = refused ? held : sub_mode
              assert_equal expected, mode_of(File.join(reference_backup, "sub")),
                "stock's backup directory mode is not the premise of this test (#{label})"
              assert_equal mode_of(File.join(reference_backup, "sub")), mode_of(File.join(backup, "sub")),
                "the pulled backup directory's mode differs from stock (#{label})"
            end
          end
        end
      end
    end
  end

  # An existing directory the sink holds without its owner's `rwx` is not made
  # usable when its owner is refused (issue 250): stock leaves it as it is, so
  # nothing new is made in it and its files are not written. A nested one below
  # another is the same, and the run says each refused owner once and ends in 23.
  # Measured with stock at protocols 27, 29, 30 and 31, with and without `-p` and
  # incremental recursion.
  def test_super_leaves_an_existing_read_only_directory_alone_after_a_refused_owner
    [[] of String, ["--no-perms"], ["--no-inc-recursive"]].each do |extra|
      [27, 29, 30, 31].each do |protocol|
        [false, true].each do |nested|
          with_pair(->shape_deep_source(String)) do |source, dest, reference|
            read_only_sink(dest, nested)
            read_only_sink(reference, nested)
            args = ["--super", "--usermap=*:root"] + extra
            label = "#{extra.join(" ")}#{nested ? " nested" : ""} at protocol #{protocol}"
            begin
              status, output = run_rsync_output(["-rltpg"] + args + ["--protocol=#{protocol}",
                                                                     "-e", stand_in,
                                                                     "--rsync-path=#{server_binary}",
                                                                     "#{source}/", "host:#{dest}/"])
              stock_status, stock_output = stock_push_output(reference, args, protocol)

              assert_equal stock_status, status, "the exit status differs from stock (#{label})"
              assert_equal 23, status, "a refused chown is not a clean run (#{label})"
              assert_equal shape_of(reference), shape_of(dest),
                "the tree after a refused owner differs from stock (#{label})"
              # As a set: a receiver's line may come before a generator's, as it
              # does in stock's own runs (issue 244).
              assert_equal refused_owner_lines(stock_output, reference).sort,
                refused_owner_lines(output, dest).sort,
                "the refused owners are described differently from stock (#{label})"
            ensure
              [dest, reference].each { |root| reopen_sink(root) }
            end
          end
        end
      end
    end
  end

  # The same for a pull, where this side receives and its own options decide
  # (issue 250). Stock's pull is the reference.
  def test_a_pull_leaves_an_existing_read_only_directory_alone_after_a_refused_owner
    [27, 29, 30, 31].each do |protocol|
      with_pair(->shape_deep_source(String)) do |source, dest, reference|
        read_only_sink(dest, true)
        read_only_sink(reference, true)
        twin = File.join(File.dirname(dest), "twin")
        begin
          problems = pull_problems(options(usermap: "*:root", super_user: true),
            source, dest, protocol, inc_recurse: protocol >= 30)
          stock_status, _ = run_rsync_output(["-rlptg", "--super", "--usermap=*:root",
                                              "--protocol=#{protocol}", "-e", stand_in,
                                              "host:#{twin}/", "#{reference}/"])

          assert_equal 23, stock_status, "stock's pull is not a refused-chown run at protocol #{protocol}"
          refute_empty problems, "a refused owner was not said on the pull at protocol #{protocol}"
          assert_equal shape_of(reference), shape_of(dest),
            "the pulled tree after a refused owner differs from stock at protocol #{protocol}"
        ensure
          [dest, reference].each { |root| reopen_sink(root) }
        end
      end
    end
  end

  # The transfer root itself, read-only and with its owner refused: stock makes
  # nothing inside it (issue 250).
  def test_super_leaves_a_read_only_transfer_root_alone_after_a_refused_owner
    [27, 30, 31].each do |protocol|
      with_pair do |source, dest, reference|
        File.chmod(dest, 0o555)
        File.chmod(reference, 0o555)
        args = ["--super", "--usermap=*:root"]
        begin
          status, _ = push_into_server_output(source, dest, protocol, "--super", "--usermap=*:root")
          stock_status, _ = stock_push_output(reference, args, protocol)

          assert_equal stock_status, status, "the exit status differs from stock at protocol #{protocol}"
          assert_equal 23, status, "a refused chown is not a clean run at protocol #{protocol}"
          assert_equal shape_of(reference), shape_of(dest),
            "a read-only root's tree after a refused owner differs from stock at protocol #{protocol}"
        ensure
          [dest, reference].each { |root| File.chmod(root, 0o755) }
        end
      end
    end
  end

  # `--super` never adds the owner's write or search bit to a directory (issue
  # 252). A directory takes its final attributes first, the owner and under `-p`
  # the sender's mode, and the run then works in whatever mode it has. Measured
  # with stock 3.5.0 as a non-root user, push and pull, protocols 27 to 31: a
  # directory that cannot be written or searched in that state is left empty and
  # the run ends in 23. The expectations below are the stock outcome, checked
  # against stock as well.
  def test_super_push_works_in_a_directory_as_stock_does
    [27, 29, 30, 31].each do |protocol|
      [["-rlpt"], ["-rlt"]].each do |flags|
        SUPER_SINK_MODES.each do |held|
          SUPER_SENDER_MODES.each do |sub_mode|
            with_pair(->(root : String) { build_super_tree(root, sub_mode) }) do |source, dest, reference|
              prepare_super_sink(dest, held)
              prepare_super_sink(reference, held)
              label = "#{flags.join(" ")} sink #{held.try(&.to_s(8)) || "new"} sub #{sub_mode.to_s(8)} at protocol #{protocol}"
              begin
                args = flags + ["--super"]
                status, output = push_flags(args, source, dest, protocol)
                stock_status, stock_output = stock_push_flags(args, twin_of(dest), reference, protocol)

                assert_equal stock_status, status, "the exit status differs from stock (#{label})"
                assert_equal super_expected_status(held, sub_mode, flags), status,
                  "stock's outcome is not the premise of this test (#{label})"
                assert_equal full_shape_of(reference), full_shape_of(dest),
                  "the tree differs from stock (#{label})"
                assert_equal said_lines(stock_output, reference).sort, said_lines(output, dest).sort,
                  "the lines said differ from stock (#{label})"
              ensure
                [source, twin_of(dest), dest, reference].each { |root| reopen_sink(root) }
              end
            end
          end
        end
      end
    end
  end

  # The update and deletion options in a read-only directory: `--delete` at each
  # timing, `--delay-updates`, `--inplace`, `--backup` with and without a
  # directory of its own, `-O`, and a dry run. Each is compared with stock.
  def test_super_update_and_delete_options_work_in_a_directory_as_stock_does
    [27, 29, 30, 31].each do |protocol|
      option_sets = [["--delete-before"], ["--delete-during"], ["--delete-after"],
                     ["--delay-updates"], ["--inplace"], ["--backup", "--suffix=.x"],
                     ["--backup", "--backup-dir=bk"], ["-n"]]
      option_sets << ["--delete-delay"] if protocol >= 30
      option_sets.each do |extra|
        flags = ["-rlpt"]
        [0o755, 0o555].each do |sub_mode|
          # A sink that cannot be searched (`600`) makes the deletion scan fail
          # with lines stock words differently (`readlink_stat`, and no skip
          # line); the push test covers that mode without a deletion.
          [nil, 0o755, 0o555, 0o500].each do |held|
            with_pair(->(root : String) { build_super_tree(root, sub_mode) }) do |source, dest, reference|
              prepare_super_sink(dest, held)
              prepare_super_sink(reference, held)
              label = "#{extra.join(" ")} sink #{held.try(&.to_s(8)) || "new"} sub #{sub_mode.to_s(8)} at protocol #{protocol}"
              begin
                args = flags + extra + ["--super"]
                status, output = push_flags(args, source, dest, protocol)
                stock_status, stock_output = stock_push_flags(args, twin_of(dest), reference, protocol)

                assert_equal stock_status, status, "the exit status differs from stock (#{label})"
                backup_dir = extra.any?(&.starts_with?("--backup-dir"))
                assert_equal full_shape_of(reference, !backup_dir), full_shape_of(dest, !backup_dir),
                  "the tree differs from stock (#{label})"
                # Sorted, as the test above is: where a removal's line falls against the
                # transfer's differs at 27 and 29 with `--delete-during` (AGENTS.md, the
                # removals of a failed entry); the lines themselves are compared.
                assert_equal said_lines(stock_output, reference).sort, said_lines(output, dest).sort,
                  "the lines said differ from stock (#{label})"
              ensure
                [source, twin_of(dest), dest, reference].each { |root| reopen_sink(root) }
              end
            end
          end
        end
      end
    end
  end

  # A pull is the same rule with this side as the receiver: its own options
  # decide it, and stock's sender is the reference (issue 252).
  def test_super_pull_works_in_a_directory_as_stock_does
    [27, 29, 30, 31].each do |protocol|
      [true, false].each do |perms|
        SUPER_SINK_MODES.each do |held|
          SUPER_SENDER_MODES.each do |sub_mode|
            with_pair(->(root : String) { build_super_tree(root, sub_mode) }) do |source, dest, reference|
              prepare_super_sink(dest, held)
              prepare_super_sink(reference, held)
              flags = perms ? ["-rlpt"] : ["-rlt"]
              label = "#{flags.join(" ")} sink #{held.try(&.to_s(8)) || "new"} sub #{sub_mode.to_s(8)} at protocol #{protocol}"
              begin
                options = Options.new(recursive: true, preserve_times: true,
                  preserve_perms: perms, preserve_links: true, super_user: true)
                errors, problems = pull_outcome(options, source, dest, protocol,
                  inc_recurse: protocol >= 30)
                stock_args = flags + ["--super", "--protocol=#{protocol}", "-e", stand_in]
                stock_status, stock_output = run_rsync_output(stock_args + ["host:#{source}/", "#{reference}/"])

                assert_equal stock_status, errors.zero? ? 0 : 23,
                  "the exit status differs from stock (#{label})"
                assert_equal full_shape_of(reference), full_shape_of(dest),
                  "the pulled tree differs from stock (#{label})"
                assert_equal said_lines(stock_output, reference).sort,
                  problems.map { |line| normalize_said(line.lchop("rsync: "), dest) }.sort!,
                  "the lines said differ from stock (#{label})"
              ensure
                [source, twin_of(dest), dest, reference].each { |root| reopen_sink(root) }
              end
            end
          end
        end
      end
    end
  end

  # The transfer root takes its own mode before anything inside it is made, as
  # a directory does (issue 252): a read-only root that the sender gives `755`
  # under `-p` is filled, and one that keeps its mode is not.
  def test_super_transfer_root_works_in_its_mode_as_stock_does
    [27, 31].each do |protocol|
      [["-rlpt"], ["-rlt"]].each do |flags|
        [0o755, 0o555].each do |root_mode|
          [0o755, 0o555].each do |sink_mode|
            with_pair(->(root : String) { build_super_tree(root, 0o755) }) do |source, dest, reference|
              File.chmod(source, root_mode)
              File.chmod(twin_of(dest), root_mode)
              File.chmod(dest, sink_mode)
              File.chmod(reference, sink_mode)
              label = "#{flags.join(" ")} root #{root_mode.to_s(8)} sink #{sink_mode.to_s(8)} at protocol #{protocol}"
              begin
                args = flags + ["--super"]
                status, output = push_flags(args, source, dest, protocol)
                stock_status, stock_output = stock_push_flags(args, twin_of(dest), reference, protocol)

                assert_equal stock_status, status, "the exit status differs from stock (#{label})"
                assert_equal full_shape_of(reference), full_shape_of(dest),
                  "the tree differs from stock (#{label})"
                assert_equal said_lines(stock_output, reference).sort, said_lines(output, dest).sort,
                  "the lines said differ from stock (#{label})"
              ensure
                [source, twin_of(dest), dest, reference].each do |root|
                  File.chmod(root, 0o755)
                  reopen_sink(root)
                end
              end
            end
          end
        end
      end
    end
  end

  # Without `--super` nothing changes: a read-only directory the run owns is
  # opened as before, so stock's outcome (filled, exit 0) is the one it gets.
  def test_without_super_a_read_only_directory_is_still_opened
    [27, 31].each do |protocol|
      with_pair(->(root : String) { build_super_tree(root, 0o755) }) do |source, dest, reference|
        prepare_super_sink(dest, 0o555)
        prepare_super_sink(reference, 0o555)
        begin
          status, output = push_flags(["-rlpt"], source, dest, protocol)
          stock_status, stock_output = stock_push_flags(["-rlpt"], twin_of(dest), reference, protocol)

          assert_equal 0, stock_status, "stock does not fill a read-only directory without --super"
          assert_equal stock_status, status, "the exit status differs from stock at protocol #{protocol}"
          assert_equal full_shape_of(reference), full_shape_of(dest),
            "the tree differs from stock at protocol #{protocol}"
          assert_equal said_lines(stock_output, reference), said_lines(output, dest),
            "the lines said differ from stock at protocol #{protocol}"
        ensure
          [source, twin_of(dest), dest, reference].each { |root| reopen_sink(root) }
        end
      end
    end
  end

  # Stock's exit status for a `--super` push of the family above. A directory is
  # worked in with the mode it has while it is filled: the sender's mode for a
  # new one and, under `-p`, for an existing one; the sink's own otherwise.
  # Anything inside needs owner write and search (`0300`).
  private def super_expected_status(held : Int32?, sub_mode : Int32, flags : Array(String)) : Int32
    working = held.nil? || flags.includes?("-rlpt") ? sub_mode : held
    (working & 0o300) == 0o300 ? 0 : 23
  end

  # The source of the `--super` family: `sub` with the mode `sub_mode`, a file
  # and a nested directory with a file, all with fixed times, built the same way
  # in the source and in the stock twin (issue 252).
  private def build_super_tree(root : String, sub_mode : Int32) : Nil
    sub = File.join(root, "sub")
    deep = File.join(sub, "deep")
    Dir.mkdir_p(deep)
    File.write(File.join(sub, "b"), "b\n")
    File.write(File.join(deep, "h"), "h\n")
    old = Time.unix(OLD_TIME)
    [File.join(sub, "b"), File.join(deep, "h"), deep, sub, root].each do |path|
      File.utime(old, old, path)
    end
    File.chmod(sub, sub_mode)
  end

  # The destination's `sub` as a run finds it: not there (`nil`), or there with
  # the mode `held`. When it is there it holds an old `b` that needs an update
  # and an extra `x` for `--delete`.
  private def prepare_super_sink(root : String, held : Int32?) : Nil
    return unless held

    sub = File.join(root, "sub")
    Dir.mkdir(sub)
    old = Time.unix(OLD_TIME - 100_000)
    %w[b x].each do |name|
      path = File.join(sub, name)
      File.write(path, "#{name}\n")
      File.utime(old, old, path)
    end
    File.chmod(sub, held)
  end

  # The stock twin of a destination: the same tree built for the reference run.
  private def twin_of(dest : String) : String
    File.join(File.dirname(dest), "twin")
  end

  # A push of `source` into this side's server with the given options (no `-p`
  # or `-g` is added here: the flags are the whole of the command).
  private def push_flags(flags : Array(String), source : String, dest : String,
                         protocol : Int32) : {Int32, String}
    run_rsync_output(flags + ["--protocol=#{protocol}", "-e", stand_in,
                              "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
  end

  # The same push by stock rsync, the reference.
  private def stock_push_flags(flags : Array(String), source : String, dest : String,
                               protocol : Int32) : {Int32, String}
    run_rsync_output(flags + ["--protocol=#{protocol}", "-e", stand_in,
                              "#{source}/", "host:#{dest}/"])
  end

  # A pull into this side's receiver from stock's sender: the error count and the
  # lines the receiver kept, in the order it said them.
  private def pull_outcome(options : Options, source : String, dest : String,
                           protocol : Int32, inc_recurse : Bool = false) : {Int64, Array(String)}
    argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"],
      protocol: protocol, inc_recurse: inc_recurse)
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol,
        inc_recurse_requested: inc_recurse)
      Handshake.client(session)
      receiver = Receiver.new(session, options, dest, sources: ["#{source}/"])
      perform { receiver.run }
      child.close_write
      child.stderr.gets_to_end
      child.wait(30.seconds)
      {receiver.errors, receiver.problems}
    ensure
      child.close
    end
  end

  # Every entry under `root` as its kind, mode, group, size and time: a time is
  # the sender's or another one, since the run's own time is not reproducible.
  # The root itself is included.
  #
  # `root_time` is off where a backup directory is made in the root: stock keeps
  # the time that creation gives the root and this side keeps the sender's, with
  # or without `--super` (a divergence of its own, not this family's).
  private def full_shape_of(root : String, root_time : Bool = true) : Array(String)
    paths = [root] + Dir.glob(File.join(root, "**", "*")).sort!
    paths.map do |path|
      name = path == root ? "." : path[(root.size + 1)..]
      begin
        info = File.info(path, follow_symlinks: false)
        size = info.directory? ? "-" : info.size.to_s
        stamp = path == root && !root_time ? "-" : (mtime_of(path) == OLD_TIME ? "sender" : "other")
        "#{name} #{info.type} #{mode_of(path).to_s(8)} #{group_of(path)} #{size} #{stamp}"
      rescue File::Error
        # Inside a directory that cannot be searched a name is listed but not
        # statted; both trees show that the same way.
        "#{name} unreadable"
      end
    end
  end

  # The lines stock says about a run that could not make something: its
  # `rsync: ` prefix is taken off, and the rest goes through #normalize_said.
  # The summary line is left out, since the receiver keeps it apart.
  private def said_lines(text : String, root : String) : Array(String)
    text.lines.reject { |line| line.starts_with?("rsync error:") || line.empty? }
      .map { |line| normalize_said(line.lchop("rsync: "), root) }
  end

  # One line with the tree's own path as ROOT, and a temporary file's name as
  # TMP (stock's random `.NAME.XXXXXX`, this side's `NAME.openrsync.HEX`).
  private def normalize_said(line : String, root : String) : String
    line.gsub(root, "ROOT")
      .gsub(/\/\.([^\/"]+)\.[A-Za-z0-9]{6}"/, "/\\1.TMP\"")
      .gsub(/\/([^\/"]+)\.openrsync\.[0-9a-f]+"/, "/\\1.TMP\"")
  end

  # The sink as stock leaves it before a run: `sub` is a directory the owner may
  # not write or search (555) and, nested, so is `sub/deep` below it.
  private def read_only_sink(root : String, nested : Bool) : Nil
    sub = File.join(root, "sub")
    Dir.mkdir(sub)
    if nested
      deep = File.join(sub, "deep")
      Dir.mkdir(deep)
      File.chmod(deep, 0o555)
    end
    File.chmod(sub, 0o555)
  end

  # Makes the read-only directories of #read_only_sink writable again, so the
  # fixture can be removed.
  private def reopen_sink(root : String) : Nil
    %w[sub sub/deep].each do |name|
      path = File.join(root, name)
      File.chmod(path, 0o755) if File.directory?(path)
    end
  end

  # The source of the read-only cases: `build_source`, and a `sub/deep` with a
  # file in it, all with fixed times.
  private def shape_deep_source(root : String) : Nil
    build_source(root)
    deep = File.join(root, "sub", "deep")
    Dir.mkdir(deep)
    File.write(File.join(deep, "h"), "h\n")
    old = Time.unix(1_600_000_000)
    File.utime(old, old, File.join(deep, "h"))
    File.utime(old, old, deep)
    File.utime(old, old, File.join(root, "sub"))
  end

  # What a run left under `root`: every entry's kind and mode, a file's size and
  # a directory's stamp (a refused owner keeps the stamp stock gives it, issue 241).
  private def shape_of(root : String) : Array(String)
    paths = [root] + Dir.glob(File.join(root, "**", "*")).sort!
    paths.map do |path|
      info = File.info(path, follow_symlinks: false)
      name = path == root ? "." : path[(root.size + 1)..]
      size = info.directory? ? "-" : info.size.to_s
      stamp = info.directory? ? mtime_of(path).to_s : "-"
      "#{name} #{info.type} #{mode_of(path).to_s(8)} #{size} #{stamp}"
    end
  end

  # A new directory the sender describes as `0775`, with a file in it and a
  # fixed time, built the same way in the source and in the stock twin.
  private def shape_wide_directory(root : String) : Nil
    wide = File.join(root, "wide")
    Dir.mkdir(wide)
    File.write(File.join(wide, "child.txt"), "child\n")
    File.chmod(wide, 0o775)
    old = Time.unix(1_600_000_000)
    File.utime(old, old, File.join(wide, "child.txt"))
    File.utime(old, old, wide)
  end

  # The read-only directory the fixture makes cannot be emptied by a non-root
  # process, so it is opened again before the fixture is removed.
  # The permission bits of *path*, or nil when nothing is there. A `600` or
  # `500` sender directory may leave the copy directory missing, which stock
  # also does.
  private def mode_if_made(path : String) : Int32?
    File.info?(path, follow_symlinks: false).try { |info| (info.permissions.value & 0o777).to_i32 }
  end

  # The bytes of the sink's file after a run. A directory the run left without
  # search permission is opened for the read, which is what the test is about:
  # the bytes, not the mode.
  private def assert_same_sink_bytes(reference : String, dest : String, label : String) : Nil
    [reference, dest].each do |root|
      sub = File.join(root, "sub")
      File.chmod(sub, 0o755) if File.directory?(sub)
    end
    assert_equal File.read(File.join(reference, "sub", "b")), File.read(File.join(dest, "sub", "b")),
      "the sink's bytes differ from stock (#{label})"
  end

  # Opens every directory under *root* again, the ones a case leaves without
  # owner write (`--super` gives a sender's `555` to the sink's and the copy
  # directories), so the fixture can be removed by a process that is not root.
  private def reopen_tree(root : String) : Nil
    Process.run("chmod", ["-R", "u+rwX", root])
  end

  private def reopen_read_only(root : String) : Nil
    ro = File.join(root, "ro")
    File.chmod(ro, 0o755) if File.directory?(ro)
  end

  private def date_directories(root : String) : Nil
    old = Time.unix(OLD_TIME)
    %w[. sub sub/inner ro ex].each do |name|
      File.utime(old, old, File.join(root, name))
    end
  end

  private def mtime_of(path : String) : Int64
    File.info(path, follow_symlinks: false).modification_time.to_unix
  end

  # Without `--super` the same map is applied to the *description* but never
  # attempted, so the run is clean and the sink keeps its owner: that is the
  # pair of behaviours the option turns on.
  def test_without_super_a_chown_is_not_attempted
    with_pair do |source, dest, reference|
      status = push_into_server_status(source, dest, 30, "--usermap=*:root")
      stock_status = stock_status(reference, ["--usermap=*:root"])

      assert_equal 0, stock_status, "stock reported the same case as a failure"
      assert_equal stock_status, status
      assert_equal original_owner, owner_of(File.join(dest, "hello.txt"))
      assert_equal 0o644, mode_of(File.join(dest, "hello.txt")),
        "the run was not clean, so the mode should have been applied"
    end
  end

  # A refused chown is described as stock describes it (issue 231): one
  # `chown "PATH" failed: ... (1)` line for each name it refused, the transfer
  # root as `PATH/.`, and the run still ends on 23. The lines are compared
  # with stock's as a set, since the two sides name the entries in different
  # orders.
  def test_a_refused_chown_is_described_as_stock_describes_it
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        status, output = push_into_server_output(source, dest, protocol,
          "--super", "--usermap=*:root")
        stock_status, stock_output = stock_push_output(reference,
          ["--super", "--usermap=*:root"], protocol)
        ours = refused_owner_lines(output, dest)
        theirs = refused_owner_lines(stock_output, reference)

        assert_equal stock_status, status, "the exit status differs from stock at protocol #{protocol}"
        assert_equal 23, status, "a refused chown is not a clean run"
        refute_empty theirs, "stock described no refused chown at protocol #{protocol}"
        assert_equal theirs.sort, ours.sort,
          "the refused chowns are described differently from stock at protocol #{protocol}"
      end
    end
  end

  # With only a group asked for, stock names the refusal `chgrp`, not `chown`.
  def test_a_refused_group_change_is_described_as_chgrp
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        status, output = push_into_server_output(source, dest, protocol,
          "--super", "--groupmap=*:root")
        stock_status, stock_output = stock_push_output(reference,
          ["--super", "--groupmap=*:root"], protocol)
        ours = refused_owner_lines(output, dest)
        theirs = refused_owner_lines(stock_output, reference)

        assert_equal stock_status, status, "the exit status differs from stock at protocol #{protocol}"
        refute_empty theirs, "stock described no refused chgrp at protocol #{protocol}"
        assert theirs.all?(&.includes?(" chgrp \"")), "stock did not say chgrp"
        assert_equal theirs.sort, ours.sort,
          "the refused group changes are described differently from stock at protocol #{protocol}"
      end
    end
  end

  # An owner the name already holds is not asked for again, so a refused group
  # change next to it is still a `chgrp` (stock's `change_uid` test).
  def test_a_refused_group_change_beside_an_owner_already_held_is_chgrp
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        status, output = push_into_server_output(source, dest, protocol,
          "-o", "--super", "--groupmap=*:root")
        stock_status, stock_output = stock_push_output(reference,
          ["-o", "--super", "--groupmap=*:root"], protocol)
        ours = refused_owner_lines(output, dest)
        theirs = refused_owner_lines(stock_output, reference)

        assert_equal stock_status, status, "the exit status differs from stock at protocol #{protocol}"
        refute_empty theirs, "stock described no refused chgrp at protocol #{protocol}"
        assert theirs.all?(&.includes?(" chgrp \"")), "stock did not say chgrp"
        assert_equal theirs.sort, ours.sort,
          "the refused group changes are described differently from stock at protocol #{protocol}"
      end
    end
  end

  # The refused owners are said in stock's order, not only as a set (issue 244):
  # the generator's lines, the transfer root before anything, then each
  # directory in the walk; then the receiver's, each file in the walk. The walk
  # puts a directory's files before its subdirectories, and sorts a directory
  # as its name with a `/` after it (`sib-x` before `sib`). At protocol 27 the
  # walk is the whole name, so `sib/sub3/z` comes before `sib/x`. Measured with
  # stock at 27, 29, 30 and 31, with and without incremental recursion.
  def test_refused_owners_are_said_in_stocks_order
    [27, 29, 30, 31].each do |protocol|
      [false, true].each do |no_inc|
        with_pair(->build_walk(String)) do |source, dest, reference|
          status, output = if no_inc
                             push_into_server_output(source, dest, protocol,
                               "--super", "--usermap=*:root", "--no-inc-recursive")
                           else
                             push_into_server_output(source, dest, protocol,
                               "--super", "--usermap=*:root")
                           end
          stock_status, stock_output = if no_inc
                                         stock_push_output(reference,
                                           ["--super", "--usermap=*:root", "--no-inc-recursive"], protocol)
                                       else
                                         stock_push_output(reference,
                                           ["--super", "--usermap=*:root"], protocol)
                                       end
          ours = refused_owner_lines(output, dest)
          theirs = refused_owner_lines(stock_output, reference)
          label = "at protocol #{protocol}#{no_inc ? " without incremental recursion" : ""}"

          assert_equal stock_status, status, "the exit status differs from stock #{label}"
          assert_equal 23, status, "a refused chown is not a clean run #{label}"
          refute_empty theirs, "stock described no refused chown #{label}"
          # Stock's generator and receiver are two processes, and under load its
          # receiver's lines come among its generator's (measured at 30 and 31).
          # Only the order within each is stock's to keep.
          ["[generator]", "[receiver]"].each do |role|
            assert_equal theirs.select(&.includes?(role)), ours.select(&.includes?(role)),
              "the refused chowns of the #{role} are said in another order than stock's #{label}"
          end
          assert_equal theirs.sort, ours.sort, "the refused chowns differ from stock's #{label}"
          assert_equal walk_state(reference), walk_state(dest), "the tree differs from stock's #{label}"
        end
      end
    end
  end

  # The port as the receiving client refuses the same owners, and says them in
  # stock's order too (issue 244), compared with a stock pull of the same tree
  # as a single list. Under incremental recursion stock's client writes its
  # receiver's lines among its generator's at random (measured), so there is no
  # order to match there.
  def test_a_pull_says_refused_owners_in_stocks_order
    [27, 29, 30, 31].each do |protocol|
      with_pair(->build_walk(String)) do |source, dest, reference|
        ours = refused_owner_lines(
          pull_problems(options(super_user: true, usermap: "*:root"), source, dest, protocol).join("\n"),
          dest)
        stock_status, stock_output = run_rsync_output(["-rltpg", "--super", "--usermap=*:root",
                                                       "--no-inc-recursive",
                                                       "--protocol=#{protocol}", "-e", stand_in,
                                                       "host:#{source}/", "#{reference}/"])
        theirs = refused_owner_lines(stock_output, reference)

        assert_equal 23, stock_status, "stock did not refuse the owners at protocol #{protocol}"
        refute_empty theirs, "stock described no refused chown at protocol #{protocol}"
        assert_equal theirs, ours, "the pull's refused chowns are said in another order than stock's at protocol #{protocol}"
        assert_equal walk_state(reference), walk_state(dest), "the pull's tree differs from stock's at protocol #{protocol}"
      end
    end
  end

  # More refused owners than the run holds for its lines at once (MAX_OWNER_LINES)
  # are all said, each once, and the transfer root is still the first (issue 244).
  # The order of a run this large is not stock's to match: stock's receiving
  # lines interleave with its generator's, so only the root's place and the
  # count are compared, and the set of lines.
  def test_a_run_past_the_owner_line_cap_says_each_refusal_once_and_the_root_first
    with_pair(->build_many(String)) do |source, dest, reference|
      status, output = push_into_server_output(source, dest, 31, "--super", "--usermap=*:root")
      stock_status, stock_output = stock_push_output(reference, ["--super", "--usermap=*:root"], 31)
      ours = refused_owner_lines(output, dest)
      theirs = refused_owner_lines(stock_output, reference)

      assert_equal stock_status, status, "the exit status differs from stock"
      assert_equal 23, status
      assert_equal theirs.size, ours.size, "a refusal was said more or fewer times than stock says it"
      assert_equal theirs.sort, ours.sort, "the refused chowns differ from stock's"
      assert_equal theirs.first, ours.first, "the transfer root is not said first"
    end
  end

  private def options(groupmap : String? = nil, numeric_ids : NumericIds = NumericIds::Off,
                      usermap : String? = nil, super_user : Bool = false) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, groupmap: groupmap, usermap: usermap,
      numeric_ids: numeric_ids, super_user: super_user)
  end

  # A pull whose receiving side is this one, for a run that refuses owners: it
  # is not expected to finish clean, so its status is not asserted. The lines it
  # kept are returned in the order it said them (issue 244).
  private def pull_problems(options : Options, source : String, dest : String,
                            protocol : Int32, inc_recurse : Bool = false) : Array(String)
    argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"],
      protocol: protocol, inc_recurse: inc_recurse)
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol,
        inc_recurse_requested: inc_recurse)
      Handshake.client(session)
      receiver = Receiver.new(session, options, dest, sources: ["#{source}/"])
      perform { receiver.run }
      child.close_write
      child.stderr.gets_to_end
      child.wait(30.seconds)
      receiver.problems
    ensure
      child.close
    end
  end

  private def pull(options : Options, source : String, dest : String,
                   protocol : Int32) : Receiver
    argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"],
      protocol: protocol)
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol)
      Handshake.client(session)
      receiver = Receiver.new(session, options, dest, sources: ["#{source}/"])
      perform { receiver.run }
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      assert_equal "", stderr
      receiver
    ensure
      child.close
    end
  end

  private def push_into_server(source : String, dest : String, protocol : Int32,
                               *args : String) : Nil
    status = push_into_server_status(source, dest, protocol, *args)
    assert_equal 0, status, "the push exited #{status}"
  end

  private def push_into_server_status(source : String, dest : String,
                                      protocol : Int32, *args : String) : Int32
    push_into_server_output(source, dest, protocol, *args)[0]
  end

  private def push_into_server_output(source : String, dest : String,
                                      protocol : Int32, *args : String) : {Int32, String}
    run_rsync_output(["-rltpg"] + args.to_a + ["--protocol=#{protocol}",
                                               "-e", stand_in,
                                               "--rsync-path=#{server_binary}",
                                               "#{source}/", "host:#{dest}/"])
  end

  # The lines a run printed about a chown or chgrp it could not make, whole,
  # with the prefix and the role's tag as stock prints them. Only the tree's
  # own path (as `ROOT`) is taken out, and a temporary file's name is written as
  # `NAME.TMP`: stock's random `.NAME.XXXXXX` and this side's `NAME.openrsync.HEX`
  # alike (issue 244). A final name stays as it is, so a line that names the
  # file where it is written in place still shows.
  private def refused_owner_lines(text : String, root : String) : Array(String)
    text.lines.select { |line| line.includes?("chown \"") || line.includes?("chgrp \"") }
      .map do |line|
        line.gsub(root, "ROOT")
          .gsub(/\/\.([^\/"]+)\.[A-Za-z0-9]{6}"/, "/\\1.TMP\"")
          .gsub(/\/([^\/"]+)\.openrsync\.[0-9a-f]+"/, "/\\1.TMP\"")
      end
  end

  private def perform(&block : -> Nil) : Nil
    finished = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        block.call
      rescue error
        exception = error
      end
      finished.send(exception)
    end

    exception = select
    when result = finished.receive
      result
    when timeout(45.seconds)
      raise Error.new("the transfer did not finish within 45 seconds")
    end

    raise exception if exception
  end

  # The reference run: stock rsync on both ends, over a second copy of the same
  # source tree.
  private def stock(dest : String, args : Array(String)) : Nil
    status = stock_status(dest, args)
    return if status.zero?

    raise Error.new("the reference run exited #{status}")
  end

  private def stock_status(dest : String, args : Array(String)) : Int32
    stock_output(dest, args)[0]
  end

  private def stock_output(dest : String, args : Array(String)) : {Int32, String}
    source = File.join(File.dirname(dest), "twin")
    run_rsync_output(["-rltpg"] + args + ["#{source}/", "#{dest}/"])
  end

  # The same tree pushed between two stock rsync processes, so that the lines
  # stock prints are the ones a remote run prints (a local copy words them
  # differently).
  private def stock_push_output(dest : String, args : Array(String),
                                protocol : Int32) : {Int32, String}
    source = File.join(File.dirname(dest), "twin")
    run_rsync_output(["-rltpg"] + args + ["--protocol=#{protocol}",
                                          "-e", stand_in,
                                          "#{source}/", "host:#{dest}/"])
  end

  private def run_rsync_status(argv : Array(String)) : Int32
    run_rsync_output(argv)[0]
  end

  # The exit status and everything the run printed, stderr included.
  private def run_rsync_output(argv : Array(String)) : {Int32, String}
    output = IO::Memory.new
    process = Process.new("rsync", argv, output: output, error: output)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    select
    when result = finished.receive
      {result.exit_code, output.to_s}
    when timeout(2.minutes)
      process.terminate(graceful: false)
      raise Error.new("rsync did not finish: #{argv}")
    end
  end

  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-idmap-prog-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      path = File.join(root, "stand-in")
      File.write(path, STAND_IN)
      File.chmod(path, 0o755)
      at_exit { FileUtils.rm_rf(root) }
      path
    end
  end

  private def server_binary : String
    @@server ||= begin
      root = File.join(Dir.tempdir, "openrsync-idmap-server-#{Random::Secure.hex(6)}")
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

  private def with_pair(shape : Proc(String, Nil)? = nil, &)
    root = File.join(Dir.tempdir, "openrsync-idmap-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    twin = File.join(root, "twin")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      build = shape || ->build_source(String)
      build.call(source)
      build.call(twin)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(reference)
      yield source, dest, reference
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # Thirty directories of forty files, each file a refusal: more than the run
  # holds at once (issue 244).
  private def build_many(root : String) : Nil
    old = Time.unix(1_600_000_000)
    30.times do |dir|
      name = File.join(root, "g#{dir + 1}")
      Dir.mkdir_p(name)
      40.times do |file|
        path = File.join(name, "f#{file + 1}")
        File.write(path, "x\n")
        File.utime(old, old, path)
      end
      File.utime(old, old, name)
    end
    File.utime(old, old, root)
  end

  WALK_DIRS  = %w[sub sub/deep sib sib/sub3 sib2 sib-x sib-x/q aa]
  WALK_FILES = %w[a zz sub/b sub/deep/c sib/x sib/w2 sib/sub3/z sib2/y sib-x/q/f aa/t]

  # A tree several levels deep, with siblings whose names sort between one
  # another's (`sib`, `sib-x`, `sib2`) and a file that sorts after a directory,
  # so the walk the lines follow shows. Every entry has the same fixed time
  # (issue 244).
  private def build_walk(root : String) : Nil
    WALK_DIRS.each { |dir| Dir.mkdir_p(File.join(root, dir)) }
    WALK_FILES.each { |name| File.write(File.join(root, name), "#{name[0]}\n") }
    old = Time.unix(1_600_000_000)
    (WALK_DIRS + WALK_FILES).each { |name| File.utime(old, old, File.join(root, name)) }
    File.utime(old, old, root)
  end

  # What a refused-owner run leaves of the walk: the type and mode of every
  # entry, and the stamp of each directory (a directory is stamped whatever its
  # owner, issue 241). A refused file keeps the stamp it was created with, in
  # stock and here alike, so files are compared without theirs.
  private def walk_state(root : String) : Array(String)
    (["."] + WALK_DIRS + WALK_FILES).map do |name|
      path = File.join(root, name)
      info = File.info(path, follow_symlinks: false)
      stamp = info.directory? ? mtime_of(path).to_s : "-"
      "#{name} #{info.type} #{mode_of(path).to_s(8)} #{stamp}"
    end
  end

  private def build_source(root : String) : Nil
    Dir.mkdir_p(File.join(root, "sub"))
    File.write(File.join(root, "hello.txt"), "hello\n")
    File.write(File.join(root, "sub", "nested.txt"), "nested\n")
    old = Time.unix(1_600_000_000)
    %w[. sub].each { |dir| File.utime(old, old, File.join(root, dir)) }
  end

  # The modes of the directories a refused-chown run makes: a nested one, and an
  # empty one the owner cannot write. Built the same way in the source and in
  # the stock twin, so the reference is the same tree.
  private def shape_new_directories(root : String) : Nil
    sub = File.join(root, "sub")
    inner = File.join(sub, "inner")
    ro = File.join(root, "ro")
    Dir.mkdir(inner)
    Dir.mkdir(ro)
    File.chmod(sub, 0o755)
    File.chmod(inner, 0o750)
    File.chmod(ro, 0o555)
  end

  # A read-only directory with a file and a directory inside it, written before
  # its mode is set, and a directory of mode 700 with a file in it. Built the
  # same way in the source and in the stock twin (issue 242).
  private def shape_read_only_children(root : String) : Nil
    ro = File.join(root, "ro")
    Dir.mkdir(ro)
    File.write(File.join(ro, "child.txt"), "child\n")
    Dir.mkdir(File.join(ro, "deep"))
    File.chmod(ro, 0o555)

    hut = File.join(root, "hut")
    Dir.mkdir(hut)
    File.write(File.join(hut, "child.txt"), "child\n")
    File.chmod(hut, 0o700)
  end

  # A group this process is a member of and that its files do not already carry,
  # so a mapping to it is visible: a non-root process may give a file to a group
  # it belongs to, which is what makes the map measurable at all. The
  # process's own group is where every fixture file starts.
  private def settable_group : UInt32
    others = `id -G`.split.map(&.to_u32).reject { |gid| gid == original_group }
    others.first? || original_group
  end

  # The group the fixture's files were created with, which is the process's own:
  # `id -G` names the primary group first.
  private def original_group : UInt32
    `id -G`.split.first.to_u32
  end

  private def original_owner : UInt32
    LibC.getuid.to_u32
  end

  private def groups(root : String) : Hash(String, UInt32)
    entries = {} of String => UInt32
    return entries unless Dir.exists?(root)

    prefix = root.ends_with?("/") ? root : "#{root}/"
    Dir.glob("#{prefix}**/*").sort!.each do |path|
      next if File.directory?(path) && !File.symlink?(path)

      entries[path[prefix.size..]] = group_of(path)
    end
    entries
  end

  private def group_of(path : String) : UInt32
    stat = LibC::Stat.new
    LibC.lstat(path, pointerof(stat))
    stat.st_gid.to_u32
  end

  private def owner_of(path : String) : UInt32
    stat = LibC::Stat.new
    LibC.lstat(path, pointerof(stat))
    stat.st_uid.to_u32
  end

  private def mode_of(path : String) : Int32
    (File.info(path, follow_symlinks: false).permissions.value & 0o777).to_i32
  end

  # The ids a file's access ACL names, by tag: the kernel's little-endian
  # `system.posix_acl_access` blob, read without going through the port's own
  # decoder.
  private def acl_named_ids(path : String) : Hash(UInt16, Array(UInt32))
    bytes = spec_xattr(path, "system.posix_acl_access") ||
            raise "no access ACL landed on #{path}"
    ids = Hash(UInt16, Array(UInt32)).new
    offset = 4
    while offset + 8 <= bytes.size
      tag = IO::ByteFormat::LittleEndian.decode(UInt16, bytes[offset, 2])
      id = IO::ByteFormat::LittleEndian.decode(UInt32, bytes[offset + 4, 4])
      (ids[tag] ||= [] of UInt32) << id
      offset += 8
    end
    ids
  end

  # A group of this process other than its own.
  private def second_group : UInt32?
    count = LibC.getgroups(0, nil)
    return if count <= 0

    groups = Array(LibC::GidT).new(count, LibC::GidT.new(0))
    LibC.getgroups(count, groups.to_unsafe)
    groups.map(&.to_u32).find { |gid| gid != LibC.getegid.to_u32 }
  end
end
