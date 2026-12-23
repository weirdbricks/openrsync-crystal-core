require "./spec_helper"
require "file_utils"

# Focused regressions for issues 151, 153, 154, 162, 164, 172 and 173 against stock
# rsync 3.5.0, in both roles this port plays: the sending/receiving client and the
# sending/receiving server.
class InteropIssueFixesTest < Minitest::Test
  include OpenRsyncCrystalCore

  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"
  DEADLINE = 60.seconds

  record Outcome, status : Process::Status, stdout : String, stderr : String

  # --- issue 151 ---------------------------------------------------------------

  # `-c` over an unreadable source: stock leaves the file in the list with no
  # digest, transfers the rest and counts the failed open, exiting 23.
  def test_checksum_unreadable_source_is_skipped_and_counted
    return if root?

    [["-ac"], ["-ac", "--no-inc-recursive"]].each do |words|
      with_unreadable_tree do |source, dest|
        outcome = stock_pull(source, dest, words, 31)
        assert_equal 23, outcome.status.exit_code, outcome.stderr
        assert_equal %w[ok/f zz], files_under(dest)
      end
    end

    # The sending server of a pull and the sending client of a push are both
    # senders, and neither may abort on the digest pass.
    [27, 30, 31].each do |protocol|
      with_unreadable_tree do |source, dest|
        outcome = stock_pull(source, dest,
          ["-ac", "--rsync-path=#{server_binary}"], protocol)
        assert_equal 23, outcome.status.exit_code,
          "stock client pull from our server at #{protocol}: #{outcome.stderr}"
        assert_equal %w[ok/f zz], files_under(dest), "at #{protocol}"
      end

      with_unreadable_tree do |source, dest|
        options = base_options(checksum: true)
        sender, _status, stderr = port_push(options, ["#{source}/"], dest, protocol)
        assert_equal 1, sender.errors, "our client push at #{protocol}: #{stderr}"
        assert_equal %w[ok/f zz], files_under(dest), "at #{protocol}"
      end
    end
  end

  # A listing with `-c` does not open the file for transfer, so stock exits 0
  # and lists it even when its checksum cannot be read.
  def test_checksum_unreadable_source_still_lists
    return if root?

    with_unreadable_tree do |source, dest|
      outcome = stock_pull(source, dest,
        ["-ac", "--list-only", "--rsync-path=#{server_binary}"], 31)
      assert_equal 0, outcome.status.exit_code, outcome.stderr
      lines = outcome.stdout.lines.map(&.chomp)
      assert lines.any?(&.ends_with?(" no")), "the unreadable name was omitted"
      assert lines.any?(&.ends_with?(" ok/f"))
      assert lines.any?(&.ends_with?(" zz"))
    end
  end

  # --- issue 153 ---------------------------------------------------------------

  # A directory this run creates with a final mode that lacks owner write must
  # not have that mode applied before the hard links inside it are made.
  def test_hard_links_in_a_new_read_only_directory_survive_chunked
    [30, 31].each do |protocol|
      with_hardlink_tree do |source, dest|
        options = base_options(hard_links: true)
        receiver, _status, stderr = port_pull(options, ["#{source}/"], dest,
          protocol, chunked: true)
        assert_equal 0, receiver.errors, "pull at #{protocol}: #{stderr}"
        assert_linked(dest, "ro/a", "ro/b")
        assert_equal 0o555, File.info(File.join(dest, "ro")).permissions.value & 0o777
      end

      with_hardlink_tree do |source, dest|
        options = base_options(hard_links: true)
        sender, _status, stderr = port_push(options, ["#{source}/"], dest,
          protocol, chunked: true)
        assert_equal 0, sender.errors, "push at #{protocol}: #{stderr}"
        assert_linked(dest, "ro/a", "ro/b")
        assert_equal 0o555, File.info(File.join(dest, "ro")).permissions.value & 0o777
      end

      with_hardlink_tree do |source, dest|
        outcome = stock_push(source, dest,
          ["-aH", "--rsync-path=#{server_binary}"], protocol)
        assert_equal 0, outcome.status.exit_code,
          "stock push to our server at #{protocol}: #{outcome.stderr}"
        assert_linked(dest, "ro/a", "ro/b")
        assert_equal 0o555, File.info(File.join(dest, "ro")).permissions.value & 0o777
      end
    end
  end

  # --- issue 172 ---------------------------------------------------------------

  # A directory the destination already holds, with owner write, which the
  # source makes read-only: a hard link into it is made after its chunk retires,
  # so the directory keeps owner write until the closing pass (issue 172).
  def test_links_into_an_existing_read_only_directory_survive_chunked
    [30, 31].each do |protocol|
      with_held_hardlink_tree do |source, dest|
        receiver, _status, stderr = port_pull(base_options(hard_links: true),
          ["#{source}/"], dest, protocol, chunked: true)
        assert_equal 0, receiver.errors, "pull at #{protocol}: #{stderr}"
        assert_linked(dest, "ro/a", "ro/b")
        assert_equal 0o555, File.info(File.join(dest, "ro")).permissions.value & 0o777
      end

      with_held_hardlink_tree do |source, dest|
        sender, _status, stderr = port_push(base_options(hard_links: true),
          ["#{source}/"], dest, protocol, chunked: true)
        assert_equal 0, sender.errors, "push at #{protocol}: #{stderr}"
        assert_linked(dest, "ro/a", "ro/b")
        assert_equal 0o555, File.info(File.join(dest, "ro")).permissions.value & 0o777
      end

      with_held_hardlink_tree do |source, dest|
        outcome = stock_push(source, dest,
          ["-aH", "--rsync-path=#{server_binary}"], protocol)
        assert_equal 0, outcome.status.exit_code,
          "stock push to our server at #{protocol}: #{outcome.stderr}"
        assert_linked(dest, "ro/a", "ro/b")
        assert_equal 0o555, File.info(File.join(dest, "ro")).permissions.value & 0o777
      end
    end
  end

  # The removals of a run come after the last chunk for `--delete-delay` and
  # `--delete-after`, and after the whole list for a pull under `--delete`, so
  # an existing read-only directory with a name the source lacks keeps owner
  # write until they are done (issue 172).
  def test_deletions_in_an_existing_read_only_directory_survive_chunked
    [30, 31].each do |protocol|
      [DeleteMode::During, DeleteMode::Delay, DeleteMode::After].each do |del|
        with_extra_name_tree do |source, dest|
          receiver, _status, stderr = port_pull(base_options(del: del),
            ["#{source}/"], dest, protocol, chunked: true)
          assert_equal 0, receiver.errors, "pull at #{protocol} #{del}: #{stderr}"
          assert_equal %w[ro/a], files_under(dest), "pull at #{protocol} #{del}"
          assert_equal 0o555, File.info(File.join(dest, "ro")).permissions.value & 0o777
        end

        with_extra_name_tree do |source, dest|
          flag = {DeleteMode::During => "--delete", DeleteMode::Delay => "--delete-delay",
                  DeleteMode::After => "--delete-after"}[del]
          outcome = stock_push(source, dest, ["-a", flag, "--rsync-path=#{server_binary}"],
            protocol)
          assert_equal 0, outcome.status.exit_code,
            "stock push #{flag} to our server at #{protocol}: #{outcome.stderr}"
          assert_equal %w[ro/a], files_under(dest), "push at #{protocol} #{flag}"
          assert_equal 0o555, File.info(File.join(dest, "ro")).permissions.value & 0o777
        end
      end
    end
  end

  # The source holds `ro/a` and `ro/b` as one file, and the destination already
  # has the directory `ro` with owner write.
  private def with_held_hardlink_tree(&)
    with_hardlink_tree do |source, dest|
      Dir.mkdir_p(File.join(dest, "ro"))
      File.chmod(File.join(dest, "ro"), 0o775)
      yield source, dest
    end
  end

  # The source holds `ro/a` read-only, and the destination's `ro` holds an extra
  # name `x` the source does not have.
  private def with_extra_name_tree(&)
    with_root("extra name in a read-only directory") do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      put(File.join(source, "ro", "a"))
      File.chmod(File.join(source, "ro"), 0o555)
      put(File.join(dest, "ro", "x"))
      File.chmod(File.join(dest, "ro"), 0o775)
      yield source, dest
    end
  end

  # --- issue 173 ---------------------------------------------------------------

  # The destination holds `ro/k/x`, with `ro` and `ro/k` read-only, and the
  # source is empty, so both directories are extraneous. Stock gives each owner
  # write before it empties it and removes the lot (issue 173).
  def test_extraneous_read_only_directories_are_emptied_and_removed
    [27, 29, 30, 31].each do |protocol|
      with_extraneous_tree do |source, dest|
        receiver, _status, stderr = port_pull(base_options(del: DeleteMode::During),
          ["#{source}/"], dest, protocol, chunked: true)
        assert_equal 0, receiver.errors, "pull at #{protocol}: #{stderr}"
        assert_empty files_under(dest), "pull at #{protocol}"
        assert_nil File.info?(File.join(dest, "ro"), follow_symlinks: false)
      end

      with_extraneous_tree do |source, dest|
        outcome = stock_push(source, dest, ["-a", "--delete", "--rsync-path=#{server_binary}"],
          protocol)
        assert_equal 0, outcome.status.exit_code,
          "stock push to our server at #{protocol}: #{outcome.stderr}"
        assert_empty files_under(dest), "push at #{protocol}"
        assert_nil File.info?(File.join(dest, "ro"), follow_symlinks: false)
      end
    end
  end

  # A read-only directory the destination holds without owner write or search,
  # with an entry in it. Stock gives it the owner write bit it lacks (`0100`
  # becomes `0300`, `0000` becomes `0200`), cannot read or search it, keeps it
  # and exits 23. This port does the same and counts the failure (issue 173).
  def test_unreadable_extraneous_directory_is_kept_and_counted
    return if root?

    {0o100 => 0o300, 0o000 => 0o200}.each do |held, left|
      [30, 31].each do |protocol|
        with_extra_entry_tree(held) do |source, dest|
          receiver, _status, stderr = port_pull(base_options(del: DeleteMode::During),
            ["#{source}/"], dest, protocol, chunked: true)
          assert receiver.errors > 0, "pull at #{protocol} from #{held.to_s(8)}: #{stderr}"
          assert_equal left, File.info(File.join(dest, "ro")).permissions.value & 0o777,
            "pull at #{protocol} from #{held.to_s(8)}"
        end

        with_extra_entry_tree(held) do |source, dest|
          outcome = stock_push(source, dest, ["-a", "--delete", "--rsync-path=#{server_binary}"],
            protocol)
          assert_equal 23, outcome.status.exit_code,
            "stock push to our server at #{protocol}: #{outcome.stderr}"
          assert_equal left, File.info(File.join(dest, "ro")).permissions.value & 0o777,
            "push at #{protocol} from #{held.to_s(8)}"
        end
      end
    end
  end

  # The source holds a file where the destination holds the read-only directory
  # `ro`, with an entry in it. Stock gives the directory owner write, empties it
  # and puts the file in its place (issue 173).
  def test_a_read_only_directory_is_emptied_to_make_way_for_a_file
    [30, 31].each do |protocol|
      with_root("replaced read-only directory") do |root|
        source = File.join(root, "source")
        dest = File.join(root, "dest")
        put(File.join(source, "ro"))
        put(File.join(dest, "ro", "x"))
        File.chmod(File.join(dest, "ro"), 0o555)
        receiver, _status, stderr = port_pull(base_options(del: DeleteMode::During),
          ["#{source}/"], dest, protocol, chunked: true)
        assert_equal 0, receiver.errors, "pull at #{protocol}: #{stderr}"
        assert_equal ["ro"], files_under(dest), "pull at #{protocol}"
        assert File.file?(File.join(dest, "ro")), "pull at #{protocol}"
      end
    end
  end

  # A dry run names what it would remove and changes nothing, the mode of a
  # read-only directory included (stock does the same).
  def test_a_dry_run_leaves_an_extraneous_read_only_directory_alone
    with_extra_entry_tree(0o555) do |source, dest|
      receiver, _status, stderr = port_pull(
        base_options(del: DeleteMode::During, dry_run: DryRun::Full),
        ["#{source}/"], dest, 31, chunked: true)
      assert_equal 0, receiver.errors, stderr
      assert_equal ["ro/x"], files_under(dest)
      assert_equal 0o555, File.info(File.join(dest, "ro")).permissions.value & 0o777
    end
  end

  # --- issue 260 ---------------------------------------------------------------

  # The source holds `keep` as a symlink, or as a fifo, where the destination
  # holds the directory `keep` read-only with `keep/w` in it. Stock keeps the
  # directory, its mode and its contents, and exits 23, at every delete timing
  # (measured as a normal user at 27, 29, 30 and 31). A link or a special gets
  # no owner write bit, unlike a regular file (see the next test).
  def test_a_link_or_special_replacing_a_read_only_directory_keeps_what_is_inside
    return if root?

    {"symlink", "fifo"}.each do |kind|
      [DeleteMode::During, DeleteMode::Before, DeleteMode::Delay, DeleteMode::After].each do |del|
        [27, 29, 30, 31].each do |protocol|
          next if kind == "fifo" && protocol != 31

          with_replaced_directory(kind, 0o555) do |source, dest|
            outcome = stock_push(source, dest, ["-a", delete_flag(del), "--rsync-path=#{server_binary}"],
              protocol)
            assert_equal 23, outcome.status.exit_code, "push #{kind} #{del} at #{protocol}: #{outcome.stderr}"
            assert_equal %w[keep/w other], files_under(dest), "push #{kind} #{del} at #{protocol}"
            assert_equal 0o555, mode_of(dest, "keep"), "push #{kind} #{del} at #{protocol}"
          end

          next if kind == "fifo"

          with_replaced_directory(kind, 0o555) do |source, dest|
            receiver, _status, stderr = port_pull(base_options(del: del),
              ["#{source}/"], dest, protocol, chunked: protocol >= 30)
            assert receiver.errors > 0, "pull #{kind} #{del} at #{protocol}: #{stderr}"
            assert_equal %w[keep/w other], files_under(dest), "pull #{kind} #{del} at #{protocol}"
            assert_equal 0o555, mode_of(dest, "keep"), "pull #{kind} #{del} at #{protocol}"
          end
        end
      end
    end
  end

  # A regular file replacing a read-only directory gets the owner write bit
  # whatever the options: stock gives `0555` `0755` and `0500` `0700`, empties
  # nothing without a delete, and exits 23 (measured at 31; both directions).
  def test_a_file_replacing_a_read_only_directory_gets_owner_write_without_delete
    return if root?

    {0o555 => 0o755, 0o500 => 0o700}.each do |held, left|
      [30, 31].each do |protocol|
        with_replaced_directory("file", held) do |source, dest|
          outcome = stock_push(source, dest, ["-a", "--rsync-path=#{server_binary}"], protocol)
          assert_equal 23, outcome.status.exit_code, "push at #{protocol}: #{outcome.stderr}"
          assert_equal %w[keep/w other], files_under(dest), "push at #{protocol} from #{held.to_s(8)}"
          assert_equal left, mode_of(dest, "keep"), "push at #{protocol} from #{held.to_s(8)}"
        end

        with_replaced_directory("file", held) do |source, dest|
          receiver, _status, stderr = port_pull(base_options(del: DeleteMode::None),
            ["#{source}/"], dest, protocol, chunked: true)
          assert receiver.errors > 0, "pull at #{protocol}: #{stderr}"
          assert_equal %w[keep/w other], files_under(dest), "pull at #{protocol} from #{held.to_s(8)}"
          assert_equal left, mode_of(dest, "keep"), "pull at #{protocol} from #{held.to_s(8)}"
        end
      end
    end
  end

  # A link replacing the read-only `keep` with `keep/sub` read-only under it:
  # stock keeps `keep` at `0555` and removes what is inside `keep/sub`, which
  # it gives the owner write bit (`0555` becomes `0755`), since a delete pass
  # enters a nested directory it reads.
  def test_a_link_replacing_a_read_only_directory_empties_a_nested_one
    return if root?

    [30, 31].each do |protocol|
      with_replaced_directory("symlink", 0o555, nested: true) do |source, dest|
        outcome = stock_push(source, dest, ["-a", "--delete", "--rsync-path=#{server_binary}"], protocol)
        assert_equal 23, outcome.status.exit_code, "push at #{protocol}: #{outcome.stderr}"
        assert_equal %w[keep/w other], files_under(dest), "push at #{protocol}"
        assert_equal 0o555, mode_of(dest, "keep"), "push at #{protocol}"
        assert_equal 0o755, mode_of(dest, "keep/sub"), "push at #{protocol}"
      end

      with_replaced_directory("symlink", 0o555, nested: true) do |source, dest|
        receiver, _status, stderr = port_pull(base_options(del: DeleteMode::During),
          ["#{source}/"], dest, protocol, chunked: true)
        assert receiver.errors > 0, "pull at #{protocol}: #{stderr}"
        assert_equal %w[keep/w other], files_under(dest), "pull at #{protocol}"
        assert_equal 0o555, mode_of(dest, "keep"), "pull at #{protocol}"
        assert_equal 0o755, mode_of(dest, "keep/sub"), "pull at #{protocol}"
      end
    end
  end

  # `--super` gives a read-only directory no owner write bit, whatever replaces
  # it (measured: stock keeps `keep` at `0555` for a file and for a link).
  def test_super_keeps_a_read_only_directory_a_link_or_file_replaces
    return if root?

    ["symlink", "file"].each do |kind|
      with_replaced_directory(kind, 0o555) do |source, dest|
        outcome = stock_push(source, dest, ["-a", "--delete", "--super", "--rsync-path=#{server_binary}"], 31)
        assert_equal 23, outcome.status.exit_code, "push #{kind}: #{outcome.stderr}"
        assert_equal %w[keep/w other], files_under(dest), "push #{kind}"
        assert_equal 0o555, mode_of(dest, "keep"), "push #{kind}"
      end

      with_replaced_directory(kind, 0o555) do |source, dest|
        receiver, _status, stderr = port_pull(base_options(del: DeleteMode::During, super_user: true),
          ["#{source}/"], dest, 31, chunked: true)
        assert receiver.errors > 0, "pull #{kind}: #{stderr}"
        assert_equal %w[keep/w other], files_under(dest), "pull #{kind}"
        assert_equal 0o555, mode_of(dest, "keep"), "pull #{kind}"
      end
    end
  end

  # A dry run changes nothing: a file over a read-only directory leaves its mode
  # alone (stock does the same, with or without `--delete`).
  def test_a_dry_run_leaves_a_read_only_directory_a_file_replaces_alone
    return if root?

    with_replaced_directory("file", 0o555) do |source, dest|
      receiver, _status, stderr = port_pull(
        base_options(del: DeleteMode::During, dry_run: DryRun::Full),
        ["#{source}/"], dest, 31, chunked: true)
      assert_equal 0, receiver.errors, stderr
      assert_equal 0o555, mode_of(dest, "keep")
      assert_equal ["keep/w"], files_under(dest)
    end
  end

  # `--delete-after` reaches the directory a link replaced only once, when the
  # removal of what is inside it was refused in the make-way: the line says so
  # once, as stock does (measured at 31, one line, exit 23).
  def test_delete_after_says_once_that_a_read_only_directory_keeps_its_contents
    return if root?

    with_replaced_directory("symlink", 0o555) do |source, dest|
      outcome = stock_push(source, dest, ["-a", "--delete-after", "--rsync-path=#{server_binary}"], 31)
      assert_equal 23, outcome.status.exit_code, outcome.stderr
      assert_equal 1, outcome.stderr.lines.count(&.includes?("unlink(keep/w) failed")), outcome.stderr
    end

    with_replaced_directory("symlink", 0o555) do |source, dest|
      receiver, _status, stderr = port_pull(base_options(del: DeleteMode::After),
        ["#{source}/"], dest, 31, chunked: true)
      assert receiver.errors > 0, stderr
      assert_equal 1, receiver.problems.count(&.includes?("unlink(keep/w) failed")), receiver.problems.inspect
    end
  end

  # A directory in the way that cannot be read is an I/O error of the generator:
  # the names of every directory reached after it stay, and a `--delete-after`
  # run removes nothing. `--ignore-errors` removes them anyway. Compared with
  # stock, run beside it.
  def test_an_unreadable_directory_in_the_way_stops_the_later_removals
    return if root?

    timings = ["--delete-before", "--delete-during", "--delete-delay", "--delete-after"]
    lines = ["opendir", "IO error encountered", "could not make way"]
    [31, 30, 29].each do |protocol|
      (timings.map { |timing| [timing] } + [["--delete-after", "--ignore-errors"]]).each do |words|
        runs = [[] of String, ["--rsync-path=#{server_binary}"]].map do |peer|
          with_replaced_directory("symlink", 0o000) do |source, dest|
            Dir.mkdir_p(File.join(source, "zsub"))
            put(File.join(dest, "zsub", "extra"))
            put(File.join(dest, "extra"))
            outcome = stock_push(source, dest, ["-a"] + words + peer, protocol)
            File.chmod(File.join(dest, "keep"), 0o755)
            said = lines.map { |line| outcome.stderr.lines.count(&.includes?(line)) }
            {outcome.status.exit_code, files_under(dest), said}
          end
        end
        assert_equal runs[0], runs[1], "#{words.join(' ')} at #{protocol}"
        assert_includes runs[1][1], "zsub/extra" if words == ["--delete-after"]
      end
    end
  end

  # The source holds `keep` as `kind` (a symlink, a fifo or a regular file) and
  # `other`. The destination holds `keep/w`, and `keep` at *mode*, with `keep/sub`
  # read-only under it when *nested* is set.
  private def with_replaced_directory(kind : String, mode : Int32, nested : Bool = false, &)
    with_root("replaced read-only #{kind}") do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      Dir.mkdir_p(source)
      put(File.join(source, "other"), "o\n")
      path = File.join(source, "keep")
      case kind
      when "symlink" then File.symlink("q", path)
      when "fifo"    then assert_equal 0, LibC.mkfifo(path, 0o640)
      else                put(path, "k\n")
      end
      put(File.join(dest, "keep", "w"))
      if nested
        put(File.join(dest, "keep", "sub", "x"))
        File.chmod(File.join(dest, "keep", "sub"), mode)
      end
      File.chmod(File.join(dest, "keep"), mode)
      yield source, dest
    end
  end

  private def mode_of(dest : String, name : String) : Int32
    (File.info(File.join(dest, name)).permissions.value & 0o777).to_i32
  end

  private def delete_flag(del : DeleteMode) : String
    case del
    when DeleteMode::Before then "--delete-before"
    when DeleteMode::Delay  then "--delete-delay"
    when DeleteMode::After  then "--delete-after"
    else                         "--delete"
    end
  end

  # `--delete-before` removes before the directories the list names are opened,
  # so a read-only one keeps what it holds and the run exits 23 (stock does the
  # same at 30 and 31).
  def test_delete_before_keeps_the_contents_of_a_listed_read_only_directory
    [30, 31].each do |protocol|
      with_listed_extra_tree do |source, dest|
        receiver, _status, stderr = port_pull(base_options(del: DeleteMode::Before),
          ["#{source}/"], dest, protocol, chunked: true)
        assert receiver.errors > 0, "pull at #{protocol}: #{stderr}"
        assert_equal ["ro/a", "ro/x"], files_under(dest), "pull at #{protocol}"
        assert_equal 0o555, File.info(File.join(dest, "ro")).permissions.value & 0o777
      end
    end
  end

  # The destination root is named by the list, read-only and unreadable, and
  # holds an extraneous `x`. The run opens the root before its removals, so the
  # scan reads it and `x` goes, as stock's does (issue 173).
  def test_a_listed_unreadable_root_is_opened_before_its_removals
    return if root?

    [27, 29, 30, 31].each do |protocol|
      with_root("unreadable listed root") do |root|
        source = File.join(root, "source")
        dest = File.join(root, "dest")
        put(File.join(source, "a"))
        put(File.join(dest, "x"))
        File.chmod(dest, 0o100)
        receiver, _status, stderr = port_pull(base_options(del: DeleteMode::During),
          ["#{source}/"], dest, protocol, chunked: true)
        assert_equal 0, receiver.errors, "pull at #{protocol}: #{stderr}"
        assert_equal ["a"], files_under(dest), "pull at #{protocol}"
      end
    end
  end

  # The destination holds `ro/x` with `ro` at *mode*, and the source is empty.
  private def with_extra_entry_tree(mode : Int32, &)
    with_root("extra entry in a read-only directory") do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      Dir.mkdir_p(source)
      put(File.join(dest, "ro", "x"))
      File.chmod(File.join(dest, "ro"), mode)
      yield source, dest
    end
  end

  # The destination holds `ro/k/x`, with `ro` and `ro/k` at 0555, and the source
  # is empty.
  private def with_extraneous_tree(&)
    with_root("extraneous read-only directories") do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      Dir.mkdir_p(source)
      put(File.join(dest, "ro", "k", "x"))
      File.chmod(File.join(dest, "ro", "k"), 0o555)
      File.chmod(File.join(dest, "ro"), 0o555)
      yield source, dest
    end
  end

  # The source and the destination both hold `ro/a` with `ro` read-only, and the
  # destination's `ro` also holds `x`, which the source does not have.
  private def with_listed_extra_tree(&)
    with_root("removal in a listed read-only directory") do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      put(File.join(source, "ro", "a"))
      File.chmod(File.join(source, "ro"), 0o555)
      put(File.join(dest, "ro", "a"))
      put(File.join(dest, "ro", "x"))
      File.chmod(File.join(dest, "ro"), 0o555)
      yield source, dest
    end
  end

  # --- issue 154 ---------------------------------------------------------------

  # One 300,000-byte file hard-linked in two directories, transferred in a
  # chunked list with `-b`: the second name is a follower, never a second
  # transfer, and no backup of the first copy is left behind.
  def test_chunked_hard_links_transfer_once_and_leave_no_backup
    [30, 31].each do |protocol|
      with_split_hardlink_tree do |source, dest|
        options = base_options(hard_links: true, backup: true)
        receiver, _status, stderr = port_pull(options, ["#{source}/"], dest,
          protocol, chunked: true)
        assert_equal 0, receiver.errors, "pull at #{protocol}: #{stderr}"
        assert_equal 1_i64, receiver.stats.files_transferred,
          "the linked file crossed more than once at #{protocol}"
        assert_equal 300_000_i64, receiver.stats.transferred_size
        assert_linked(dest, "a/f", "b/f")
        assert_equal %w[a b], Dir.children(dest).sort
        refute File.exists?(File.join(dest, "a", "f~"))
        refute File.exists?(File.join(dest, "b", "f~"))
      end

      with_split_hardlink_tree do |source, dest|
        options = base_options(hard_links: true, backup: true, backup_dir: "bk")
        receiver, _status, stderr = port_pull(options, ["#{source}/"], dest,
          protocol, chunked: true)
        assert_equal 0, receiver.errors, "pull with --backup-dir at #{protocol}: #{stderr}"
        assert_equal 1_i64, receiver.stats.files_transferred
        assert_linked(dest, "a/f", "b/f")
        assert_equal %w[a b], Dir.children(dest).sort
      end

      with_split_hardlink_tree do |source, dest|
        stats_path = File.join(Dir.tempdir, "openrsync-154-stats-#{Random::Secure.hex(5)}")
        outcome = stock_push(source, dest,
          ["-aH", "-b", "--rsync-path=#{server_binary}"], protocol,
          env: {"OPENRSYNC_SERVER_STATS" => stats_path})
        assert_equal 0, outcome.status.exit_code,
          "stock push to our server at #{protocol}: #{outcome.stderr}"
        stats = File.read(stats_path)
        assert_includes stats, "files=1\n", "at #{protocol}"
        assert_linked(dest, "a/f", "b/f")
        refute File.exists?(File.join(dest, "a", "f~"))
        refute File.exists?(File.join(dest, "b", "f~"))
      ensure
        File.delete?(stats_path) if stats_path
      end
    end
  end

  # --- issue 162 ---------------------------------------------------------------

  # Each itemize case stock prints no line for, or prints with the time slot it
  # really earned. The pull's lines must be byte for byte what a stock client
  # prints for the same tree.
  def test_itemized_lines_match_stock_for_the_quiet_cases
    protocol = 31

    compare_pull_itemize("unchanged 0555 directory", protocol, ["-ai"],
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "ro", "f"), "x\n", old: true)
        put(File.join(d, "ro", "f"), "x\n", old: true)
        File.chmod(File.join(s, "ro"), 0o555)
        File.chmod(File.join(d, "ro"), 0o555)
        stamp(File.join(s, "ro"), 1_600_000_000)
        stamp(File.join(d, "ro"), 1_600_000_000)
      }) { |lines| assert_empty lines }

    compare_pull_itemize("a link without -l", protocol, ["-rti"],
      ->(s : String, d : String, _x : String) {
        File.symlink("tgt", File.join(s, "l"))
        File.symlink("tgt", File.join(d, "l"))
        set_link_time(File.join(s, "l"), 1_600_000_000)
        set_link_time(File.join(d, "l"), 1_600_000_000)
        stamp(s, 1_600_000_000)
        stamp(d, 1_600_000_000)
      }) { |lines| assert_empty lines }

    compare_pull_itemize("a link dropped by --safe-links", protocol,
      ["-ali", "--safe-links"],
      ->(s : String, d : String, _x : String) {
        File.symlink("../outside", File.join(s, "bad"))
        put(File.join(s, "ok"), "x\n", old: true)
        stamp(s, 1_600_000_000)
        stamp(d, 1_600_000_000)
      }) { |lines| assert_equal [">f+++++++++ ok"], lines }

    compare_pull_itemize("unchanged names with a different time", protocol, ["-ri"],
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "sub", "f"), "x\n", old: true)
        put(File.join(d, "sub", "f"), "x\n", old: true)
        stamp(File.join(s, "sub", "f"), 1_600_000_000)
        stamp(File.join(d, "sub", "f"), 1_600_000_000)
        stamp(File.join(s, "sub"), 1_600_000_000)
        stamp(File.join(d, "sub"), 1_500_000_000)
        stamp(s, 1_600_000_000)
        stamp(d, 1_600_000_000)
      }) { |lines| assert_empty lines }

    compare_pull_itemize("a file whose time differs under --checksum -ri", protocol,
      ["-ri", "-c"],
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "f"), "x\n", old: true)
        put(File.join(d, "f"), "x\n", old: true)
        stamp(File.join(s, "f"), 1_600_000_000)
        stamp(File.join(d, "f"), 1_500_000_000)
        stamp(s, 1_600_000_000)
        stamp(d, 1_600_000_000)
      }) { |lines| assert_empty lines }

    ["-aiO", "-aib"].each do |flag|
      compare_pull_itemize("a directory time omitted by #{flag}", protocol, [flag],
        ->(s : String, d : String, _x : String) {
          put(File.join(s, "sub", "f"), "x\n", old: true)
          put(File.join(d, "sub", "f"), "x\n", old: true)
          stamp(File.join(s, "sub"), 1_600_000_000)
          stamp(File.join(d, "sub"), 1_500_000_000)
          stamp(s, 1_600_000_000)
          stamp(d, 1_600_000_000)
        }) { |lines| assert_empty lines }
    end

    {"--compare-dest", "--copy-dest", "--link-dest"}.each do |option|
      compare_pull_itemize("#{option} holding the directory", protocol,
        ["-ali", "#{option}=@AUX@"],
        ->(s : String, d : String, x : String) {
          put(File.join(s, "sub", "f"), "x\n", old: true)
          Dir.mkdir_p(File.join(x, "sub"))
          stamp(File.join(s, "sub"), 1_600_000_000)
          stamp(File.join(x, "sub"), 1_600_000_000)
          stamp(s, 1_600_000_000)
          stamp(d, 1_600_000_000)
        }) { |lines| assert_equal [">f+++++++++ sub/f"], lines }
    end

    compare_pull_itemize("a link given a new target", protocol, ["-ali"],
      ->(s : String, d : String, _x : String) {
        File.symlink("new", File.join(s, "l"))
        File.symlink("old", File.join(d, "l"))
        set_link_time(File.join(s, "l"), 1_600_000_000)
        set_link_time(File.join(d, "l"), 1_500_000_000)
        stamp(s, 1_600_000_000)
        stamp(d, 1_600_000_000)
      }) { |lines| assert_equal ["cLc.t...... l -> new"], lines }
  end

  # --- issue 164 ---------------------------------------------------------------

  # A stock client pushing with `--list-only` prints the receiving server's
  # listing. A stock server sends those lines as info messages; this port's
  # receiving server must do the same.
  def test_a_stock_client_push_list_only_prints_the_servers_listing
    [27, 30, 31].each do |protocol|
      with_listing_tree do |source|
        reference_dest = File.join(File.dirname(source), "ref-dest-#{protocol}")
        our_dest = File.join(File.dirname(source), "our-dest-#{protocol}")
        [reference_dest, our_dest].each do |dest|
          Dir.mkdir_p(dest)
          File.write(File.join(dest, "stale"), "keep me\n")
        end

        reference = stock_push(source, reference_dest,
          ["-r", "--list-only"], protocol)
        ours = stock_push(source, our_dest,
          ["-r", "--list-only", "--rsync-path=#{server_binary}"], protocol)

        assert_equal 0, reference.status.exit_code, reference.stderr
        assert_equal 0, ours.status.exit_code, ours.stderr
        assert_equal reference.stdout, ours.stdout,
          "the push listing differs at #{protocol}"
        refute_empty ours.stdout
        assert_equal ["stale"], Dir.children(our_dest),
          "a listing created or removed something at #{protocol}"
        assert_equal "keep me\n", File.read(File.join(our_dest, "stale"))
      end
    end
  end

  # --- issue 235 ---------------------------------------------------------------

  # A name near NAME_MAX has a temporary name that would be longer than the
  # limit, so the receiver shortens that name, as stock does, and copies the
  # file. A stock client's push to this port's receiving server and this port's
  # own receiver pulling from a stock sender must both leave every file and
  # exit 0.
  def test_a_name_near_name_max_is_copied_by_the_receiver
    names = ["#{"a" * 229}Z", "#{"b" * 254}Z", "é" * 120]
    [31, 29].each do |protocol|
      with_root("long-names") do |root|
        source = File.join(root, "source")
        names.each { |name| put(File.join(source, name), "long\n") }

        dest = File.join(root, "dest")
        Dir.mkdir_p(dest)
        outcome = stock_push(source, dest, ["-a", "--rsync-path=#{server_binary}"],
          protocol)
        assert_equal 0, outcome.status.exit_code,
          "push at #{protocol}: #{outcome.stderr}"
        assert_equal names.sort, files_under(dest), "push at #{protocol}"

        fresh = File.join(root, "fresh")
        Dir.mkdir_p(fresh)
        receiver, _status, stderr = port_pull(base_options, ["#{source}/"], fresh,
          protocol, chunked: false)
        assert_equal 0, receiver.errors, "pull at #{protocol}: #{stderr}"
        assert_equal names.sort, files_under(fresh), "pull at #{protocol}"
      end
    end
  end

  # --- helpers -----------------------------------------------------------------

  private def base_options(**extra) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true).copy_with(**extra)
  end

  # The options stock's own command line parser settles for *words*, expanded
  # the way the shape specs expand an archive flag and with `@AUX@` filled in.
  private def parsed_options(words : Array(String), aux : String = "") : Options
    expanded = words.map do |word|
      word = word.gsub("@AUX@", aux)
      word.starts_with?("--") ? word : word.sub(/\A-a/, "-rlptgoD").delete('i')
    end
    ServerArgv.parse(["--server", *expanded, ".", "dest"]).options
  end

  private def put(path : String, text : String = "x\n", old : Bool = false) : Nil
    Dir.mkdir_p(File.dirname(path))
    File.write(path, text)
    stamp(path, 1_600_000_000) if old
  end

  private def stamp(path : String, seconds : Int64) : Nil
    time = Time.unix(seconds)
    File.utime(time, time, path)
  end

  private def set_link_time(path : String, seconds : Int64) : Nil
    times = uninitialized LibC::Timespec[2]
    times[0] = LibC::Timespec.new(tv_sec: seconds, tv_nsec: 0_i64)
    times[1] = LibC::Timespec.new(tv_sec: seconds, tv_nsec: 0_i64)
    LibC.utimensat(LibC::AT_FDCWD, path, times, LibC::AT_SYMLINK_NOFOLLOW)
  end

  private def with_root(name : String, &)
    root = File.join(Dir.tempdir,
      "openrsync-issue-#{name.gsub(' ', '-')}-#{Random::Secure.hex(5)}")
    begin
      Dir.mkdir_p(root)
      yield root
    ensure
      unlock(root)
      FileUtils.rm_rf(root)
    end
  end

  private def unlock(root : String) : Nil
    Dir.glob("#{root}/**/*", match: :dot_files).each do |path|
      info = File.info?(path, follow_symlinks: false)
      File.chmod(path, 0o755) if info && info.directory?
    end
    File.chmod(root, 0o755)
  rescue File::Error
  end

  private def with_unreadable_tree(&)
    with_root("unreadable checksum") do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      put(File.join(source, "ok", "f"), "f\n", old: true)
      put(File.join(source, "zz"), "z\n", old: true)
      put(File.join(source, "no"), "n\n", old: true)
      File.chmod(File.join(source, "no"), 0o000)
      Dir.mkdir_p(dest)
      yield source, dest
    end
  end

  private def with_hardlink_tree(&)
    with_root("hard link read-only") do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      put(File.join(source, "ro", "a"), "linked\n", old: true)
      File.link(File.join(source, "ro", "a"), File.join(source, "ro", "b"))
      File.chmod(File.join(source, "ro"), 0o555)
      stamp(source, 1_600_000_000)
      Dir.mkdir_p(dest)
      yield source, dest
    end
  end

  private def with_split_hardlink_tree(&)
    with_root("split hard link") do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      content = "x" * 300_000
      Dir.mkdir_p(File.join(source, "a"))
      Dir.mkdir_p(File.join(source, "b"))
      File.write(File.join(source, "a", "f"), content)
      File.link(File.join(source, "a", "f"), File.join(source, "b", "f"))
      stamp(File.join(source, "a", "f"), 1_600_000_000)
      stamp(File.join(source, "a"), 1_600_000_000)
      stamp(File.join(source, "b"), 1_600_000_000)
      stamp(source, 1_600_000_000)
      Dir.mkdir_p(dest)
      yield source, dest
    end
  end

  private def with_listing_tree(&)
    with_root("push listing") do |root|
      source = File.join(root, "source")
      Dir.mkdir_p(File.join(source, "sub"))
      put(File.join(source, "a"), "a\n", old: true)
      put(File.join(source, "sub", "b"), "b\n", old: true)
      File.symlink("a", File.join(source, "l"))
      stamp(File.join(source, "sub"), 1_600_000_000)
      stamp(source, 1_600_000_000)
      yield source
    end
  end

  private def files_under(root : String) : Array(String)
    entries = [] of String
    Dir.glob("#{root}/**/*", match: :dot_files).each do |path|
      next if File.directory?(path)

      entries << path[(root.size + 1)..]
    end
    entries.sort!
  end

  private def inode(path : String) : UInt64
    stat = LibC::Stat.new
    LibC.stat(path, pointerof(stat))
    stat.st_ino
  end

  private def assert_linked(dest : String, first : String, second : String) : Nil
    assert_equal inode(File.join(dest, first)), inode(File.join(dest, second)),
      "#{first} and #{second} should name one inode"
  end

  # Runs one pull setup through a stock client and through this port, and holds
  # the itemized lines to stock's stdout.
  private def compare_pull_itemize(label : String, protocol : Int32,
                                   words : Array(String),
                                   setup : Proc(String, String, String, Nil),
                                   & : Array(String) ->) : Nil
    reference = with_root("itemize stock") do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      aux = File.join(root, "aux")
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(aux)
      setup.call(source, dest, aux)
      stock_words = words.map(&.gsub("@AUX@", aux))
      outcome = stock_pull(source, dest, stock_words, protocol)
      assert_equal 0, outcome.status.exit_code, "#{label}: #{outcome.stderr}"
      outcome.stdout.lines.map(&.chomp)
        .reject { |line| line.empty? || line.starts_with?("skipping non-regular file") }
        .sort!
    end

    lines = with_root("itemize port") do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      aux = File.join(root, "aux")
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(aux)
      setup.call(source, dest, aux)
      port_words = words.map(&.gsub("@AUX@", aux))
      options = parsed_options(port_words, aux)
      io = IO::Memory.new
      receiver, _status, stderr = port_pull(options, ["#{source}/"], dest,
        protocol, chunked: protocol >= 30, itemize: io)
      assert_equal 0, receiver.errors, "#{label}: #{stderr}"
      io.to_s.lines.map(&.chomp).reject(&.empty?).sort!
    end

    assert_equal reference, lines, "#{label}: itemized output differs from stock"
    yield lines
  end

  # --- running stock rsync -----------------------------------------------------

  private def stand_in : String
    @@stand_in ||= begin
      path = File.join(Dir.tempdir, "openrsync-issue-ssh-#{Random::Secure.hex(5)}")
      File.write(path, STAND_IN)
      File.chmod(path, 0o755)
      at_exit { File.delete?(path) }
      path
    end
  end

  @@stand_in : String?

  private def run_stock(argv : Array(String),
                        env : Hash(String, String)? = nil) : Outcome
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("rsync", argv, output: output, error: diagnostics,
      env: env || {} of String => String)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    status = select
    when result = finished.receive
      result
    when timeout(DEADLINE)
      process.terminate(graceful: false)
      flunk "rsync did not finish: #{argv}"
    end
    Outcome.new(status, output.to_s, diagnostics.to_s)
  end

  private def stock_pull(source : String, dest : String, words : Array(String),
                         protocol : Int32,
                         env : Hash(String, String)? = nil) : Outcome
    run_stock([*words, "--protocol=#{protocol}", "-e", stand_in,
               "host:#{source}/", "#{dest}/"], env)
  end

  private def stock_push(source : String, dest : String, words : Array(String),
                         protocol : Int32,
                         env : Hash(String, String)? = nil) : Outcome
    run_stock([*words, "--protocol=#{protocol}", "-e", stand_in,
               "#{source}/", "host:#{dest}/"], env)
  end

  # --- this port's client roles ------------------------------------------------

  private def port_pull(options : Options, sources : Array(String), dest : String,
                        protocol : Int32, chunked : Bool,
                        itemize : IO? = nil, listing : IO? = nil) : {Receiver, Int32, String}
    asks = chunked && ServerArgs.asks_for_inc_recurse?(options, protocol,
      TransferRole::Receiver)
    options = options.copy_with(ssh_prog: stand_in)
    argv = ServerArgs.build(options, :receiver, sources: sources,
      protocol: protocol, inc_recurse: asks, host: "host")
    child = Transport::Child.new(argv)
    session = Session.new(Wire.new(child), local_version: protocol,
      inc_recurse_requested: asks)
    session.wire.timeout = DEADLINE
    receiver = begin
      Handshake.client(session)
      r = Receiver.new(session, options, dest, sources: sources)
      r.itemize_io = itemize if itemize
      r.listing_io = listing if listing
      r.run
      r
    ensure
      child.close_write rescue nil
    end
    stderr = child.stderr.gets_to_end
    status = child.wait(DEADLINE)
    {receiver, status, stderr}
  end

  private def port_push(options : Options, sources : Array(String), dest : String,
                        protocol : Int32, chunked : Bool = true) : {Sender, Int32, String}
    asks = chunked && ServerArgs.asks_for_inc_recurse?(options, protocol,
      TransferRole::Sender)
    argv = ServerArgs.build(options, :sender, sources: sources, sink: dest,
      protocol: protocol, inc_recurse: asks)
    child = Transport::Child.new(argv)
    session = Session.new(Wire.new(child), local_version: protocol,
      inc_recurse_requested: asks)
    session.wire.timeout = DEADLINE
    sender = begin
      Handshake.client(session)
      s = Sender.new(session, options, sources)
      s.run
      s
    ensure
      child.close_write rescue nil
    end
    stderr = child.stderr.gets_to_end
    status = child.wait(DEADLINE)
    {sender, status, stderr}
  end

  # The receiving-server half of this port, built once from the support entry
  # point and handed to stock rsync via `--rsync-path`.
  private def server_binary : String
    @@server_binary ||= begin
      root = File.join(Dir.tempdir, "openrsync-issue-bin-#{Random::Secure.hex(5)}")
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

  @@server_binary : String?

  private def root? : Bool
    LibC.geteuid.zero?
  end
end
