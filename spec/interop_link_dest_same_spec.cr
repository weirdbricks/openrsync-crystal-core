require "./spec_helper"
require "./interop_local_errors_spec"

# `--link-dest` and the destination file that is already up to date (issue 61),
# against a stock rsync 3.5.0. Stock replaces such a file by a link to the basis
# copy when that copy is the same file in every attribute the run preserves, and
# `--compare-dest` takes it away; `--copy-dest` leaves it. The tree (with how
# many names each file has, which is what shows a link to the basis directory),
# the status and the pulling client's `-i` lines have to be stock's, with this
# port as the pulling client and as the receiving server, with one list and with
# a chunked one, at protocols 27 to 31.
class InteropLinkDestSameTest < Minitest::Test
  include ShapeRunner

  ALL   = [27, 29, 30, 31]
  STAMP = 1_000_000_000

  def test_a_basis_copy_that_is_the_same_file_replaces_the_destination_copy
    run_shapes([
      held("the same file", NONE, ""),
      held("a basis copy of another mode", NONE, "chmod 0600 @L@/a"),
      held("a basis copy of another time", NONE, "touch -d @1100000000 @L@/a"),
      held("a destination copy of another mode", NONE, "chmod 0600 @T@/a"),
      held("a destination copy of another time", NONE, "touch -d @1100000000 @T@/a"),
      held("a destination copy of another size", NONE, "echo xx > @T@/a"),
      held("a basis copy of other bytes", NONE, "echo 1ne > @L@/a; touch -d @1000000000 @L@/a"),
      held("a second directory whose copy is of another mode", NONE,
        "mkdir @L@/../l2; cp -p @T@/a @L@/../l2/a; chmod 0600 @L@/../l2/a", second: true),
      held("a second directory that is right, after a wrong first", NONE,
        "mkdir @L@/../l2; cp -p @T@/a @L@/../l2/a; chmod 0600 @L@/a", second: true),
      held("the destination already linked", NONE, "ln -f @L@/a @T@/a"),
      held("another name of the destination copy", NONE, "ln @T@/a @T@/other"),
      held("a symlink in the destination", NONE, "rm @T@/a; ln -s ../aux/a @T@/a"),
      held("a symlink in the basis", NONE, "rm @L@/a; ln -s ../source/a @L@/a"),
    ])
  end

  def test_the_options_that_decide_whether_the_copy_is_touched
    run_shapes([
      held("--checksum", ["-c"], "", ->(o : Options) { o.copy_with(checksum: true) }),
      held("--checksum, a basis copy of another time", ["-c"], "touch -d @1100000000 @L@/a",
        ->(o : Options) { o.copy_with(checksum: true) }),
      held("--size-only and a destination copy of another time", ["--size-only"],
        "touch -d @1100000000 @T@/a", ->(o : Options) { o.copy_with(size_only: true) }),
      held("--size-only and a basis copy of another time", ["--size-only"],
        "touch -d @1100000000 @L@/a", ->(o : Options) { o.copy_with(size_only: true) }),
      held("--ignore-times", ["-I"], "", ->(o : Options) { o.copy_with(ignore_times: true) }),
      held("--checksum and --ignore-times", ["-c", "-I"], "",
        ->(o : Options) { o.copy_with(checksum: true, ignore_times: true) }),
      held("--checksum and --ignore-times, a basis copy of another time", ["-c", "-I"],
        "touch -d @1100000000 @L@/a", ->(o : Options) { o.copy_with(checksum: true, ignore_times: true) }),
      held("--checksum and --ignore-times, a basis copy of other bytes", ["-c", "-I"],
        "echo 1ne > @L@/a; touch -d @1000000000 @L@/a",
        ->(o : Options) { o.copy_with(checksum: true, ignore_times: true) }),
      held("--update", ["-u"], "", ->(o : Options) { o.copy_with(update: true) }),
      held("--update and a newer destination copy", ["-u"], "touch -d @1300000000 @T@/a",
        ->(o : Options) { o.copy_with(update: true) }),
      held("--ignore-existing", ["--ignore-existing"], "",
        ->(o : Options) { o.copy_with(ignore_existing: true) }),
      held("--existing", ["--existing"], "", ->(o : Options) { o.copy_with(ignore_non_existing: true) }),
      held("--existing and no destination copy", ["--existing"], "rm @T@/a",
        ->(o : Options) { o.copy_with(ignore_non_existing: true) }),
      held("--backup", ["--backup"], "", ->(o : Options) { o.copy_with(backup: true) }),
      held("--inplace", ["--inplace"], "", ->(o : Options) { o.copy_with(inplace: true) }),
      held("--backup and a stale destination copy", ["--backup"], "echo xx > @T@/a",
        ->(o : Options) { o.copy_with(backup: true) }),
      held("--delay-updates", ["--delay-updates"], "",
        ->(o : Options) { o.copy_with(delay_updates: true) }),
      held("--dry-run", ["-n"], "", ->(o : Options) { o.copy_with(dry_run: DryRun::Full) }),
      held("-H and a name outside the transfer", ["-H"],
        "ln @S@/a @S@/b; ln @T@/a @T@/other; cp -p @S@/a @T@/b",
        ->(o : Options) { o.copy_with(hard_links: true) }),
    ])
  end

  def test_copy_dest_and_compare_dest_beside_a_copy_that_is_up_to_date
    run_shapes([
      held("--copy-dest", NONE, "", mode: BaseMode::Copy),
      held("--copy-dest and a basis copy of another mode", NONE, "chmod 0600 @L@/a",
        mode: BaseMode::Copy),
      held("--compare-dest", NONE, "", mode: BaseMode::Compare),
      held("--compare-dest and a destination copy of another mode", NONE, "chmod 0600 @T@/a",
        mode: BaseMode::Compare),
      held("--compare-dest and a basis copy of another mode", NONE, "chmod 0600 @L@/a",
        mode: BaseMode::Compare),
      held("--compare-dest and a basis copy of another mode, no destination copy", NONE,
        "chmod 0600 @L@/a; rm @T@/a", mode: BaseMode::Compare, lines: false),
      held("--compare-dest and --checksum", ["-c"], "", ->(o : Options) { o.copy_with(checksum: true) },
        mode: BaseMode::Compare),
      held("--compare-dest, --checksum and --ignore-times", ["-c", "-I"], "",
        ->(o : Options) { o.copy_with(checksum: true, ignore_times: true) }, mode: BaseMode::Compare),
      held("--compare-dest and --backup", ["--backup"], "", ->(o : Options) { o.copy_with(backup: true) },
        mode: BaseMode::Compare),
      held("--compare-dest, --backup and a stale destination copy", ["--backup"], "echo xx > @T@/a",
        ->(o : Options) { o.copy_with(backup: true) }, mode: BaseMode::Compare),
      held("--compare-dest and --dry-run", ["-n"], "", ->(o : Options) { o.copy_with(dry_run: DryRun::Full) },
        mode: BaseMode::Compare),
    ])
  end

  # A symlink at the destination name is replaced by the link and nothing it
  # points at is touched, and a basis that is not on the destination's file
  # system leaves the destination's copy where it was.
  def test_a_destination_symlink_is_never_followed_and_a_failed_link_loses_nothing
    root = File.join(Dir.tempdir, "openrsync-link-dest-#{Random::Secure.hex(5)}")
    other = File.join("/dev/shm", "openrsync-link-dest-#{Random::Secure.hex(5)}")
    begin
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      outside = File.join(root, "outside")
      basis = File.join(root, "basis")
      far = File.join(other, "basis")
      [source, dest, basis, far].each { |dir| Dir.mkdir_p(dir) }
      stamp = Time.unix(STAMP)
      [File.join(source, "a"), File.join(basis, "a"), File.join(far, "a"), outside].each do |path|
        File.write(path, "one\n")
        File.utime(stamp, stamp, path)
      end
      File.symlink(outside, File.join(dest, "a"))

      pull_link(source, dest, basis)
      assert_equal "one\n", File.read(outside)
      assert_equal 1, FileIdentity.links(outside)
      assert File.info(File.join(basis, "a")).same_file?(File.info(File.join(dest, "a")))
      refute File.symlink?(File.join(dest, "a"))

      File.delete(File.join(dest, "a"))
      File.write(File.join(dest, "a"), "one\n")
      File.utime(stamp, stamp, File.join(dest, "a"))
      pull_link(source, dest, far)
      assert_equal "one\n", File.read(File.join(dest, "a"))
      assert_equal 1, FileIdentity.links(File.join(dest, "a"))
      assert_equal ["a"], Dir.children(dest)
    ensure
      FileUtils.rm_rf(root)
      FileUtils.rm_rf(other)
    end
  end

  # Stock removes the file when `--compare-dest` names the destination itself,
  # and with it the only copy there is. This port keeps it, however the
  # directory is spelled; a copy that is another name is still taken away.
  def test_a_compare_dest_that_is_the_destination_loses_nothing
    root = File.join(Dir.tempdir, "openrsync-compare-self-#{Random::Secure.hex(6)}")
    begin
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      basis = File.join(root, "basis")
      [source, dest, basis].each do |dir|
        Dir.mkdir_p(dir)
        File.write(File.join(dir, "a"), "one\n")
        File.utime(Time.unix(STAMP), Time.unix(STAMP), File.join(dir, "a"))
      end
      File.symlink("dest", File.join(root, "alias"))

      [dest, "../dest", File.join(root, "alias")].each do |same|
        pull_link(source, dest, same, BaseMode::Compare)
        assert File.exists?(File.join(dest, "a")), "lost with #{same}"
      end
      pull_link(source, dest, basis, BaseMode::Compare)
      refute File.exists?(File.join(dest, "a"))
      assert File.exists?(File.join(basis, "a"))
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A hard-link group whose last name, the one that would lead it, is held by
  # the `--compare-dest` directory: the other has to arrive all the same (issue
  # 64; stock loses it). With every name held there, none is in the destination.
  def test_a_group_led_by_a_name_compare_dest_holds_is_not_lost
    root = File.join(Dir.tempdir, "openrsync-compare-group-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    Dir.mkdir_p(source)
    File.write(File.join(source, "a"), "one\n")
    File.link(File.join(source, "a"), File.join(source, "b"))
    File.utime(Time.unix(STAMP), Time.unix(STAMP), File.join(source, "a"))
    {["a"] => ["a", "b"], ["b"] => ["a", "b"], ["a", "b"] => NONE}.each do |held, wanted|
      ALL.each do |protocol|
        [false, true].each do |checksum|
          dest = File.join(root, "dest")
          basis = File.join(root, "basis")
          [dest, basis].each { |dir| FileUtils.rm_rf(dir); Dir.mkdir_p(dir) }
          held.each do |name|
            File.write(File.join(basis, name), "one\n")
            File.utime(Time.unix(STAMP), Time.unix(STAMP), File.join(basis, name))
          end
          options = Options.new(recursive: true, preserve_times: true, preserve_perms: true,
            hard_links: true, checksum: checksum, basedir: [basis], alt_base_mode: BaseMode::Compare)
          assert_equal 0, pull(options, ["#{source}/"], dest, protocol, false)
          assert_equal wanted, Dir.children(dest).sort!, "held #{held} at #{protocol}, -c #{checksum}"
        end
      end
    end
  ensure
    FileUtils.rm_rf(root) if root
  end

  NONE = [] of String

  private def pull_link(source : String, dest : String, basis : String,
                        mode : BaseMode = BaseMode::Link) : Nil
    options = Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, basedir: [basis], alt_base_mode: mode)
    status = pull(options, ["#{source}/"], dest, 31, false)
    assert_equal 0, status
  end

  # One file `a` held by the source, the destination and the basis directory,
  # with `change` applied to them (`@S@`, `@T@`, `@L@` name the three).
  private def held(label : String, words : Array(String), change : String,
                   tweak : Proc(Options, Options)? = nil, mode : BaseMode = BaseMode::Link,
                   second : Bool = false, lines : Bool = true) : Shape
    # Stock refuses a second `--link-dest` and `--link-dest` with `--inplace`
    # below protocol 29.
    protocols = second || words.includes?("--inplace") ? [29, 30, 31] : ALL
    option = {BaseMode::Link => "--link-dest", BaseMode::Copy => "--copy-dest",
              BaseMode::Compare => "--compare-dest"}[mode]
    all = ["-a", "-i", "#{option}=@AUX@", *(second ? ["#{option}=@AUX@/../l2"] : NONE), *words]
    setup = ->(s : String, d : String, x : String) {
      stamp = Time.unix(STAMP)
      [File.join(s, "a"), File.join(d, "a"), File.join(x, "a")].each do |path|
        Dir.mkdir_p(File.dirname(path))
        File.write(path, "one\n")
        File.utime(stamp, stamp, path)
      end
      command = change.gsub("@S@", s).gsub("@T@", d).gsub("@L@", x)
      unless command.empty?
        assert Process.run("sh", ["-c", command], output: Process::Redirect::Close,
          error: Process::Redirect::Close).success?, "#{label}: #{command}"
      end
      # The two roots get one stamp, so whether the root has a line does not
      # depend on the setup crossing a second.
      [s, d].each { |root| File.utime(stamp, stamp, root) }
    }
    chosen = ->(x : String) {
      options = Options.new(recursive: true, preserve_times: true, preserve_perms: true,
        preserve_links: true, basedir: second ? [x, File.join(x, "..", "l2")] : [x],
        alt_base_mode: mode)
      options = tweak.call(options) if tweak
      options
    }
    Shape.new(label, setup, all, ["@SRC@/"], chosen, status: 0, links: true, counts: true,
      itemized: lines, protocols: protocols, chunked: mode != BaseMode::Compare || !words.includes?("-H"))
  end
end
