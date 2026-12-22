require "socket"
require "./spec_helper"
require "./interop_local_errors_spec"

# `--existing` and `--ignore-existing`, and a symlink's group under `-g`,
# against a *stock rsync 3.5.0*, with this port as the pulling client and as
# the receiving server, with one list and a chunked one, at protocols 27, 30
# and 31. It reuses the machinery of the local-errors spec: every shape is run
# stock-to-stock first, and the status, the tree (kinds, modes, contents, and
# the groups where a shape asks) and the itemized lines have to agree.
class InteropExistingTest < Minitest::Test
  include ShapeRunner

  def test_existing_names_and_symlink_groups_follow_stock
    run_shapes(existing_shapes)
  end

  # A name `--existing` leaves out, a directory `-m` prunes or `-d` names
  # without its content creates nothing, and the directories above it are not
  # made either under `--relative --no-implied-dirs` (issue 182).
  def test_names_left_out_make_no_parents_under_no_implied_dirs
    run_shapes(parent_shapes)
  end

  # Every kind of name, new and already in the sink, plus hard-link groups
  # whose members are new, existing, or mixed.
  private def existing_fixture : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      put(File.join(s, "d1", "f"), "a\n")
      put(File.join(s, "d2", "f"), "b\n")
      put(File.join(s, "d2", "inner", "g"), "c\n")
      File.symlink("tgt2", File.join(s, "d2", "l_in"))
      LibC.mkfifo(File.join(s, "d2", "p_in"), 0o644)
      File.symlink("newtarget", File.join(s, "l_exist"))
      File.symlink("tgt", File.join(s, "l_new"))
      LibC.mkfifo(File.join(s, "p_exist"), 0o640)
      LibC.mkfifo(File.join(s, "p_new"), 0o640)
      put(File.join(s, "f_new"), "f\n")
      put(File.join(s, "f_exist"), "e\n")
      {"h1" => "h\n", "k1" => "k\n", "m1" => "m\n", "n1" => "n\n"}.each do |first, text|
        put(File.join(s, first), text)
        File.link(File.join(s, first), File.join(s, first.sub('1', '2')))
      end
      File.chmod(File.join(s, "d1"), 0o750)
      File.chmod(File.join(s, "d2"), 0o711)
      [s, File.join(s, "d1"), File.join(s, "d2"), File.join(s, "d2", "inner"),
       File.join(s, "f_exist")].each do |path|
        File.utime(Time.unix(1_000_000_000), Time.unix(1_000_000_000), path)
      end

      Dir.mkdir_p(File.join(d, "d1"))
      File.chmod(File.join(d, "d1"), 0o700)
      File.symlink("oldtarget", File.join(d, "l_exist"))
      LibC.mkfifo(File.join(d, "p_exist"), 0o600)
      put(File.join(d, "f_exist"), "old\n", old: true)
      put(File.join(d, "h1"), "oldh\n", old: true)
      put(File.join(d, "k1"), "oldk\n", old: true)
      put(File.join(d, "k2"), "oldk2\n", old: true)
      put(File.join(d, "m2"), "oldm2\n", old: true)
      # The existing link and fifo get fixed, different times on each side:
      # left with the time they were made, both sides usually share a second
      # and nothing reports a `t`, but a second boundary between them made
      # stock's run report one and this port's not, at random.
      {File.join(s, "l_exist") => SOURCE_TIME, File.join(s, "p_exist") => SOURCE_TIME,
       File.join(d, "l_exist") => SINK_TIME, File.join(d, "p_exist") => SINK_TIME}.each do |path, time|
        stamp_own(path, time)
      end
    }
  end

  SOURCE_TIME = Time.unix(1_000_000_000)
  SINK_TIME   = Time.unix(900_000_000)

  # Stamps a name's own times, a link's rather than its target's.
  private def stamp_own(path : String, at : Time) : Nil
    times = uninitialized LibC::Timespec[2]
    times[0] = LibC::Timespec.new(tv_sec: at.to_unix, tv_nsec: 0)
    times[1] = times[0]
    LibC.utimensat(LibC::AT_FDCWD, path, times, LibC::AT_SYMLINK_NOFOLLOW)
  end

  private def full(**extra) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, specials: true, hard_links: true).copy_with(**extra)
  end

  private def existing_shapes : Array(Shape)
    list = [] of Shape
    fixture = existing_fixture
    {
      "--existing"        => {"--existing", ->(o : Options) { o.copy_with(ignore_non_existing: true) }},
      "--ignore-existing" => {"--ignore-existing", ->(o : Options) { o.copy_with(ignore_existing: true) }},
    }.each do |label, (word, tweak)|
      # The lines are compared without `-H`: which member of a group stock
      # reports as the leader is not what this port picks (see AGENTS.md), and
      # the groups' trees are compared in the shape below. Protocol 27 prints
      # no local lines in stock at all.
      list << Shape.new("#{label} with every kind of name, itemized", fixture,
        ["-a", "-i", word], ["@SRC@/"],
        ->(_x : String) { tweak.call(full.copy_with(hard_links: false)) }, status: 0,
        itemized: true, times: true, protocols: [30, 31])
      list << Shape.new("#{label} with every kind of name and no itemizing", fixture,
        ["-aH", word], ["@SRC@/"],
        ->(_x : String) { tweak.call(full) }, status: 0, times: true)
    end
    list.concat(group_shapes)
    list.concat(left_alone_shapes)
    list
  end

  # The source holds `a/b/c/f` and an empty `a/x`; the sink is empty, or holds
  # `a/b/extra` (so `a/b` exists, `a/b/c` does not), or holds an old `a/b/c/f`.
  private def parent_fixture(held : String?) : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      put(File.join(s, "a", "b", "c", "f"), "fff\n")
      Dir.mkdir_p(File.join(s, "a", "x"))
      case held
      when "extra" then put(File.join(d, "a", "b", "extra"), "old\n", old: true)
      when "file"  then put(File.join(d, "a", "b", "c", "f"), "o\n", old: true)
      end
    }
  end

  private def parent_shapes : Array(Shape)
    src = ["@SRC@/./a/b/c/f"]
    named = ["@SRC@/./a/b/c"]
    empty = parent_fixture(nil)
    extra = parent_fixture("extra")
    file = parent_fixture("file")
    [
      Shape.new("--existing -m -R --no-implied-dirs into an empty destination", empty,
        ["-rt", "-m", "--existing", "-R", "--no-implied-dirs"], src,
        ->(_x : String) { base(relative: true, noimpdirs: true, prune_empty: true, ignore_non_existing: true) },
        status: 0, protocols: [30, 31]),
      Shape.new("--existing -R --no-implied-dirs into an empty destination", empty,
        ["-rt", "--existing", "-R", "--no-implied-dirs"], src,
        ->(_x : String) { base(relative: true, noimpdirs: true, ignore_non_existing: true) },
        status: 0, protocols: [30, 31]),
      Shape.new("--existing -m -R --no-implied-dirs -n into an empty destination", empty,
        ["-n", "-rt", "-m", "--existing", "-R", "--no-implied-dirs"], src,
        ->(_x : String) { base(relative: true, noimpdirs: true, prune_empty: true, ignore_non_existing: true,
          dry_run: DryRun::Full) },
        status: 0, protocols: [30, 31]),
      Shape.new("--existing -d -R --no-implied-dirs into an empty destination", empty,
        ["-dt", "--existing", "-R", "--no-implied-dirs"], named,
        ->(_x : String) { base(recursive: false, dirs: true, relative: true, noimpdirs: true,
          ignore_non_existing: true) },
        status: 0, protocols: [30, 31]),
      Shape.new("--existing and --ignore-existing -m -R --no-implied-dirs", empty,
        ["-rt", "--existing", "--ignore-existing", "-m", "-R", "--no-implied-dirs"], src,
        ->(_x : String) { base(relative: true, noimpdirs: true, prune_empty: true,
          ignore_non_existing: true, ignore_existing: true) },
        status: 0, protocols: [30, 31]),
      Shape.new("--existing -m -R --no-implied-dirs with a sibling already there", extra,
        ["-rt", "-m", "--existing", "-R", "--no-implied-dirs"], src,
        ->(_x : String) { base(relative: true, noimpdirs: true, prune_empty: true, ignore_non_existing: true) },
        status: 0, protocols: [30, 31]),
      Shape.new("--existing --delete -m -R --no-implied-dirs with a sibling already there", extra,
        ["-rt", "--delete", "-m", "--existing", "-R", "--no-implied-dirs"], src,
        ->(_x : String) { base(relative: true, noimpdirs: true, prune_empty: true, ignore_non_existing: true,
          del: DeleteMode::Unspecified) },
        status: 0, protocols: [30, 31]),
      Shape.new("--existing -i -m -R --no-implied-dirs with the file already there", file,
        ["-rti", "-m", "--existing", "-R", "--no-implied-dirs"], src,
        ->(_x : String) { base(relative: true, noimpdirs: true, prune_empty: true, ignore_non_existing: true) },
        status: 0, itemized: true, protocols: [30, 31]),
    ]
  end

  # Names the options leave out of the run, which is no error and must not
  # touch what the sink holds under them.
  private def left_alone_shapes : Array(Shape)
    plain = Options.new(recursive: true, preserve_times: true)
    socket = ->(s : String, _d : String, _x : String) {
      Dir.cd(s) { UNIXServer.new("k").close(delete: false) }
      File.chmod(File.join(s, "k"), 0o640)
    }
    [
      Shape.new("a socket an ordinary user receives", socket,
        ["-a"], ["@SRC@/"], ->(_x : String) { full }, status: 0),
      Shape.new("a fifo and links a run without -l and -D passes over", existing_fixture,
        ["-rt"], ["@SRC@/"], ->(_x : String) { plain }, status: 0, times: true),
      Shape.new("a hard-link group over --max-size", existing_fixture,
        ["-aH", "--max-size=1"], ["@SRC@/"], ->(_x : String) { full(max_size: 1_i64) },
        status: 0, times: true),
    ]
  end

  # A group of the current user that is not the primary one, which is the only
  # kind a non-root process may give a name away to.
  private def supplementary_group : UInt32?
    count = LibC.getgroups(0, nil)
    return if count <= 0

    groups = Array(UInt32).new(count, 0_u32)
    LibC.getgroups(count, groups.to_unsafe)
    primary = File.info("/proc/self").group_id.to_u32
    groups.find { |gid| gid != primary }
  end

  private def group_shapes : Array(Shape)
    gid = supplementary_group
    return [] of Shape unless gid

    setup = ->(s : String, _d : String, _x : String) {
      put(File.join(s, "f"), "eff\n")
      put(File.join(s, "dir", "g"), "gee\n")
      File.symlink("f", File.join(s, "ln"))
      File.symlink("dir", File.join(s, "dln"))
      LibC.mkfifo(File.join(s, "pp"), 0o644)
      ["f", "dir", "dir/g", "ln", "dln", "pp"].each { |name| chgrp(File.join(s, name), gid) }
      chgrp(s, gid)
    }
    old = ->(s : String, d : String, x : String) {
      setup.call(s, d, x)
      Dir.mkdir_p(File.join(d, "dir"))
      File.symlink("other", File.join(d, "ln"))
      File.symlink("other", File.join(d, "dln"))
      LibC.mkfifo(File.join(d, "pp"), 0o644)
      put(File.join(d, "f"), "old\n", old: true)
    }
    options = ->(_x : String) { full.copy_with(preserve_gids: true) }
    [
      Shape.new("a symlink's group under -g, new names", setup, ["-aH"], ["@SRC@/"], options,
        status: 0, groups: true),
      Shape.new("a symlink's group under -g, names already there", old, ["-aH"], ["@SRC@/"], options,
        status: 0, groups: true),
      Shape.new("a symlink's group under -g with itemized output", setup, ["-ai"], ["@SRC@/"],
        ->(_x : String) { full.copy_with(preserve_gids: true, hard_links: false) },
        status: 0, groups: true, itemized: true, protocols: [30, 31]),
    ]
  end

  private def chgrp(path : String, gid : UInt32) : Nil
    raise File::Error.from_errno("chgrp", file: path) unless LibC.lchown(path, UInt32::MAX, gid).zero?
  end
end
