require "./spec_helper"
require "file_utils"

# One local failure about one entry, against a *stock rsync 3.5.0*: the failing
# shapes have to leave the same tree and the same verdict (the exit status 23,
# or 0 where stock sees nothing wrong) as stock-to-stock, with this port as the
# pulling client and as the receiving server, with one list and with a chunked
# one, at protocols 27, 30 and 31.
#
# The shapes are made with real permission errors, so the specs do not run as
# root: a directory this side does not list but cannot write into (`-R
# --no-implied-dirs` keeps it out of the list, so nothing makes it writable), a
# temporary directory nobody may write, a symlink where a non-empty directory
# is, a basis file nobody may read.
module ShapeRunner
  include OpenRsyncCrystalCore

  # The words a stock sender is told, in the order `--secluded-args` and the
  # plain command line both give them.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  PROTOCOLS = [27, 30, 31]

  # The verdict a stock run settles on for a transfer that carried on past a
  # failed entry.
  PARTIAL = 23

  # A run that ends in a file-I/O error. Stock's own client reports 11, or 12
  # when the other half of the pipe notices first, so either is the same verdict.
  FATAL = -1

  # A shape whose verdict is only that both agree, because stock's own differs
  # with the protocol (it cannot delete inside a read-only directory below 30).
  AGREE = -2

  # A shape whose tree is the whole verdict: a deletion that fails inside a
  # directory stock could not open yet is counted by stock and not by this port
  # (`Delete.apply` drops it), which is a separate matter.
  TREE_ONLY = -3

  # One failing transfer. `setup` makes the source, the destination and the
  # side directory (`@AUX@` in the words below) before the run; `words` are
  # stock's options and `options` the same for this port's client. With `root`,
  # the destination's own mode, stamp and group are part of the tree compared.
  record Shape, label : String, setup : Proc(String, String, String, Nil),
    words : Array(String), sources : Array(String), options : Proc(String, Options),
    status : Int32 = PARTIAL, single : Bool = true, protocols : Array(Int32) = PROTOCOLS,
    itemized : Bool = false, times : Bool = false, umask : Int32 = -1,
    groups : Bool = false, root : Bool = false, bare : Bool = false,
    tail : String = "", ordered : Bool = false,
    filters : Array(String) = [] of String, links : Bool = false,
    chunked : Bool = true, lines_chunked : Bool = true, push_lines : Bool = false,
    counts : Bool = false, messages : Bool = false

  # A fixture file with an old stamp, so a rewrite shows in the tree.
  private def put(path : String, text : String = "x\n", old : Bool = false) : Nil
    Dir.mkdir_p(File.dirname(path))
    File.write(path, text)
    File.utime(Time.unix(1_600_000_000), Time.unix(1_600_000_000), path) if old
  end

  private def base(**extra) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true).copy_with(**extra)
  end

  private def local_error_shapes : Array(Shape)
    list = [] of Shape

    list << Shape.new("a symlink where a non-empty directory is",
      ->(s : String, d : String, _x : String) {
        File.symlink("target", File.join(s, "a_link"))
        put(File.join(s, "z"), "zed\n")
        put(File.join(d, "a_link", "inner"))
      },
      ["-a"], ["@SRC@/"], ->(_x : String) { base })

    list << Shape.new("a fifo where a non-empty directory is",
      ->(s : String, d : String, _x : String) {
        LibC.mkfifo(File.join(s, "ff"), 0o644)
        put(File.join(s, "z"), "zed\n")
        put(File.join(d, "ff", "inner"))
      },
      ["-a"], ["@SRC@/"], ->(_x : String) { base(specials: true) })

    # Issue 228: a refused name is neither itemized nor a reason to touch the
    # directory it sits in (the link used to be made beside the name first).
    # The destination root is stamped old and compared, without `-t` (a run
    # that keeps times sets the root's from the source's, which hides a touch).
    # Stock hangs in a local copy of a refused hard link under incremental
    # recursion, so that shape runs without it.
    [false, true].each do |pushing|
      list << Shape.new("a symlink where a non-empty directory is, itemized",
        ->(s : String, d : String, _x : String) {
          File.symlink("target", File.join(s, "a_link"))
          put(File.join(d, "a_link", "inner"))
          File.utime(Time.unix(1_600_000_000), Time.unix(1_600_000_000), d)
        },
        ["-rli"], ["@SRC@/"], ->(_x : String) { base(preserve_times: false) },
        itemized: true, root: true, push_lines: pushing, messages: true)

      list << Shape.new("a regular file where a non-empty directory is, itemized",
        ->(s : String, d : String, _x : String) {
          put(File.join(s, "a_file"), "new\n")
          put(File.join(d, "a_file", "inner"))
          File.utime(Time.unix(1_600_000_000), Time.unix(1_600_000_000), d)
        },
        ["-rli"], ["@SRC@/"], ->(_x : String) { base(preserve_times: false) },
        itemized: true, root: true, push_lines: pushing, messages: true)

      list << Shape.new("a hard link whose name is a non-empty directory, itemized",
        ->(s : String, d : String, _x : String) {
          put(File.join(s, "a"), "aaa\n")
          File.link(File.join(s, "a"), File.join(s, "b"))
          put(File.join(d, "b", "inner"))
        },
        ["-aiH"], ["@SRC@/"], ->(_x : String) { base(hard_links: true) },
        itemized: true, links: true, chunked: false, push_lines: pushing, messages: true)
    end

    list << Shape.new("a temporary directory nobody can write",
      ->(s : String, _d : String, x : String) {
        put(File.join(s, "a"), "aaa\n")
        put(File.join(s, "sub", "b"), "bbb\n")
        Dir.mkdir_p(x)
        File.chmod(x, 0o555)
      },
      ["-a", "--temp-dir=@AUX@"], ["@SRC@/"], ->(x : String) { base(temp_dir: x) })

    list << Shape.new("a directory that was not listed and is read-only",
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "ro", "f"), "new\n")
        put(File.join(s, "zz", "f"), "zed\n")
        put(File.join(d, "ro", "f"), "old\n", old: true)
        Dir.mkdir_p(File.join(d, "zz"))
        File.chmod(File.join(d, "ro"), 0o555)
      },
      ["-aR", "--no-implied-dirs"], ["@SRC@/./ro/f", "@SRC@/./zz/f"],
      ->(_x : String) { base(relative: true, noimpdirs: true) }, single: false)

    list << Shape.new("a directory made inside a read-only one",
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "ro", "sub", "f"), "new\n")
        put(File.join(s, "ro", "sub", "g"), "gee\n")
        put(File.join(s, "zz", "f"), "zed\n")
        Dir.mkdir_p(File.join(d, "ro"))
        File.chmod(File.join(d, "ro"), 0o555)
      },
      ["-aR", "--no-implied-dirs"], ["@SRC@/./ro/sub", "@SRC@/./zz"],
      ->(_x : String) { base(relative: true, noimpdirs: true) }, single: false)

    list << Shape.new("the destination root is read-only",
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "sub", "f"), "eff\n")
        put(File.join(s, "sub", "g"), "gee\n")
        put(File.join(s, "up", "h"), "hash\n")
        put(File.join(s, "z"), "zed\n")
        Dir.mkdir_p(File.join(d, "up"))
        File.chmod(d, 0o555)
      },
      ["-ar"], ["@SRC@/sub", "@SRC@/up", "@SRC@/z"], ->(_x : String) { base })

    list << Shape.new("a basis file nobody can read under --copy-dest",
      ->(s : String, _d : String, x : String) {
        put(File.join(s, "a"), "new\n", old: true)
        put(File.join(s, "z"), "zed\n")
        put(File.join(x, "a"), "new\n", old: true)
        File.chmod(File.join(x, "a"), 0o000)
      },
      ["-a", "--copy-dest=@AUX@"], ["@SRC@/"],
      ->(x : String) { base(basedir: [x], alt_base_mode: BaseMode::Copy) })

    list << Shape.new("a basis file nobody can read under --link-dest",
      ->(s : String, _d : String, x : String) {
        put(File.join(s, "a"), "new\n", old: true)
        put(File.join(s, "z"), "zed\n")
        put(File.join(x, "a"), "new\n", old: true)
        File.chmod(File.join(x, "a"), 0o000)
      },
      ["-a", "--link-dest=@AUX@"], ["@SRC@/"],
      ->(x : String) { base(basedir: [x], alt_base_mode: BaseMode::Link) })

    list << Shape.new("followers of a leader that could not be written",
      ->(s : String, _d : String, x : String) {
        put(File.join(s, "a"), "aaa\n")
        File.link(File.join(s, "a"), File.join(s, "b"))
        put(File.join(s, "c"), "ccc\n")
        Dir.mkdir_p(x)
        File.chmod(x, 0o555)
      },
      ["-aH", "--temp-dir=@AUX@"], ["@SRC@/"],
      ->(x : String) { base(hard_links: true, temp_dir: x) })

    list << Shape.new("followers of a leader that was not updated",
      ->(s : String, d : String, x : String) {
        put(File.join(s, "a"), "new\n")
        File.link(File.join(s, "a"), File.join(s, "b"))
        put(File.join(s, "z"), "zed\n")
        put(File.join(d, "a"), "old1\n", old: true)
        put(File.join(d, "b"), "old2\n", old: true)
        Dir.mkdir_p(x)
        File.chmod(x, 0o555)
      },
      ["-aH", "--temp-dir=@AUX@"], ["@SRC@/"],
      ->(x : String) { base(hard_links: true, temp_dir: x) }, protocols: [27])

    list << Shape.new("a destination file nobody can read",
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "a"), "newer\n")
        put(File.join(s, "z"), "zed\n")
        put(File.join(d, "a"), "old\n", old: true)
        File.chmod(File.join(d, "a"), 0o000)
      },
      ["-a"], ["@SRC@/"], ->(_x : String) { base }, status: 0)

    list << Shape.new("--remove-source-files beside a failed file",
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "ro", "f"), "new\n")
        put(File.join(s, "zz", "f"), "zed\n")
        put(File.join(d, "ro", "f"), "old\n", old: true)
        Dir.mkdir_p(File.join(d, "zz"))
        File.chmod(File.join(d, "ro"), 0o555)
      },
      ["-aR", "--no-implied-dirs", "--remove-source-files"], ["@SRC@/./ro/f", "@SRC@/./zz/f"],
      ->(_x : String) { base.copy_with(relative: true, noimpdirs: true, remove_source_files: 1) },
      single: false)

    list << Shape.new("--remove-source-files with --delay-updates beside a failed file",
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "ro", "f"), "new\n")
        put(File.join(s, "zz", "f"), "zed\n")
        put(File.join(d, "ro", "f"), "old\n", old: true)
        Dir.mkdir_p(File.join(d, "zz"))
        File.chmod(File.join(d, "ro"), 0o555)
      },
      ["-aR", "--no-implied-dirs", "--remove-source-files", "--delay-updates"],
      ["@SRC@/./ro/f", "@SRC@/./zz/f"],
      ->(_x : String) {
        base.copy_with(relative: true, noimpdirs: true, remove_source_files: 1, delay_updates: true)
      }, single: false)

    list << Shape.new("--delete beside a failed file",
      ->(s : String, d : String, x : String) {
        put(File.join(s, "a"), "aaa\n")
        put(File.join(d, "gone", "x"))
        put(File.join(d, "y"))
        Dir.mkdir_p(x)
        File.chmod(x, 0o555)
      },
      ["-a", "--delete", "--temp-dir=@AUX@"], ["@SRC@/"],
      ->(x : String) { base(temp_dir: x, del: DeleteMode::Unspecified) })

    # The same read-only directory, with every way a file can land.
    {
      "--inplace"       => {["--inplace"], ->(o : Options) { o.copy_with(inplace: true) }, 0},
      "--append"        => {["--append"], ->(o : Options) { o.copy_with(inplace: true) }, 0},
      "--partial"       => {["--partial"], ->(o : Options) { o.copy_with(partial: true) }, PARTIAL},
      "--delay-updates" => {["--delay-updates"], ->(o : Options) { o.copy_with(delay_updates: true) }, PARTIAL},
      "--backup"        => {["--backup"], ->(o : Options) { o.copy_with(backup: true) }, PARTIAL},
      "--checksum"      => {["-c"], ->(o : Options) { o.copy_with(checksum: true) }, PARTIAL},
      "--partial-dir"   => {["--partial-dir=.p"], ->(o : Options) { o.copy_with(partial_dir: ".p") }, PARTIAL},
    }.each do |label, (words, tweak, status)|
      list << Shape.new("#{label} into a read-only directory",
        ->(s : String, d : String, _x : String) {
          put(File.join(s, "ro", "f"), "old\nmore\n")
          put(File.join(s, "zz", "f"), "zed\n")
          put(File.join(d, "ro", "f"), "old\n", old: true)
          Dir.mkdir_p(File.join(d, "zz"))
          File.chmod(File.join(d, "ro"), 0o555)
        },
        ["-aR", "--no-implied-dirs", *words], ["@SRC@/./ro/f", "@SRC@/./zz/f"],
        ->(_x : String) { tweak.call(base.copy_with(relative: true, noimpdirs: true)) }, status, false)
    end

    list.concat(read_only_shapes)
    list.concat(kept_mode_shapes)
    list.concat(replaced_mode_shapes)
    list.concat(unwritable_file_shapes)
    list.concat(backup_directory_shapes)
    list.concat(skipped_entry_shapes)
    list.concat(loop_link_shapes)
    list
  end

  # A directory the sink holds where the list has a non-directory this run
  # skips keeps its content under every `--delete` timing: the scan does not go
  # in, whatever the protocol (below 30 it scans the whole list at once).
  private def skipped_entry_shapes : Array(Shape)
    list = [] of Shape
    {
      "an existing name under --ignore-existing" => {"file", "--ignore-existing", ->(o : Options) { o.copy_with(ignore_existing: true) }},
      "a file over --max-size"                   => {"big", "--max-size=5", ->(o : Options) { o.copy_with(max_size: 5_i64) }},
      "an unsafe link under --safe-links"        => {"unsafe", "--safe-links", ->(o : Options) { o.copy_with(safe_links: true) }},
      "a link under --no-l"                      => {"link", "--no-l", ->(o : Options) { o.copy_with(preserve_links: false) }},
    }.each do |label, (kind, word, tweak)|
      {"--delete-before" => DeleteMode::Before, "--delete-during" => DeleteMode::During,
       "--delete-delay" => DeleteMode::Delay, "--delete-after" => DeleteMode::After}.each do |timing, mode|
        list << Shape.new("a directory kept for #{label} under #{timing}",
          ->(s : String, d : String, _x : String) {
            case kind
            when "file"   then put(File.join(s, "x"), "1\n")
            when "big"    then put(File.join(s, "x"), "123456789\n")
            when "unsafe" then File.symlink("../../etc", File.join(s, "x"))
            else               File.symlink("foo", File.join(s, "x"))
            end
            put(File.join(d, "x", "y"), "precious\n")
          },
          ["-a", word, timing], ["@SRC@/"], ->(_x : String) { tweak.call(base.copy_with(del: mode)) },
          status: 0, protocols: [27, 29, 31])
      end
    end
    list
  end

  # A link in the destination that cannot be followed where the list has a name
  # below it (issue 191): a loop, a dangling link, a link to a file, a link into
  # a directory nobody may search. Under --ignore-existing the name below it is
  # looked at before anything is written there, so that one entry fails and is
  # counted once while the rest of the list arrives. Stock 3.5.0 gives the same
  # tree and exit 23 at every protocol, with either list.
  private def loop_link_shapes : Array(Shape)
    list = [] of Shape
    ignore = ->(_x : String) { base(ignore_existing: true) }
    during = ->(_x : String) { base(ignore_existing: true, del: DeleteMode::During) }
    list << Shape.new("a link that loops at a directory's name",
      ->(s : String, d : String, _x : String) {
        loop_fixtures(s)
        File.symlink("b", File.join(d, "b"))
      },
      ["-a", "--ignore-existing"], ["@SRC@/"], ignore)
    list << Shape.new("a two-link loop at a directory's name",
      ->(s : String, d : String, _x : String) {
        loop_fixtures(s)
        File.symlink("c", File.join(d, "b"))
        File.symlink("b", File.join(d, "c"))
      },
      ["-a", "--ignore-existing"], ["@SRC@/"], ignore)
    list << Shape.new("a link that loops under --delete-during",
      ->(s : String, d : String, _x : String) {
        loop_fixtures(s)
        File.symlink("b", File.join(d, "b"))
      },
      ["-a", "--ignore-existing", "--delete-during"], ["@SRC@/"], during)
    list << Shape.new("a dangling link at a directory's name",
      ->(s : String, d : String, _x : String) {
        loop_fixtures(s)
        File.symlink("nowhere", File.join(d, "b"))
      },
      ["-a", "--ignore-existing"], ["@SRC@/"], ignore)
    list << Shape.new("a link to a file at a directory's name",
      ->(s : String, d : String, _x : String) {
        loop_fixtures(s)
        put(File.join(d, "fileX"))
        File.symlink("fileX", File.join(d, "b"))
      },
      ["-a", "--ignore-existing"], ["@SRC@/"], ignore)
    list << Shape.new("a link into a directory nobody may search",
      ->(s : String, d : String, _x : String) {
        loop_fixtures(s)
        Dir.mkdir_p(File.join(d, "locked"))
        File.symlink("locked", File.join(d, "b"))
        File.chmod(File.join(d, "locked"), 0o000)
      },
      ["-a", "--ignore-existing"], ["@SRC@/"], ignore)
    list << Shape.new("a link that loops at a directory's parent",
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "a", "f"))
        put(File.join(s, "z", "f"))
        put(File.join(s, "p", "b", "f"))
        File.symlink("p", File.join(d, "p"))
      },
      ["-a", "--ignore-existing"], ["@SRC@/"], ignore)
    list << Shape.new("a link that loops under a directory the sink holds",
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "a", "f"))
        put(File.join(s, "z", "f"))
        put(File.join(s, "p", "b", "f"))
        put(File.join(d, "p", "keep"))
        File.symlink("b", File.join(d, "p", "b"))
      },
      ["-a", "--ignore-existing"], ["@SRC@/"], ignore)
    list
  end

  # The source of the loop shapes: a directory with a file under it, and the
  # names on either side of it, so the entries after the failing one are checked.
  private def loop_fixtures(source : String) : Nil
    put(File.join(source, "a", "f"))
    put(File.join(source, "b", "f"))
    put(File.join(source, "z", "f"))
  end

  private def supplementary_group : UInt32?
    count = LibC.getgroups(0, nil)
    return if count <= 0

    groups = Array(UInt32).new(count, 0_u32)
    LibC.getgroups(count, groups.to_unsafe)
    primary = File.info("/proc/self").group_id.to_u32
    groups.find { |gid| gid != primary }
  end

  # The directories a `--backup-dir` has to make for its copies stand for the
  # directories of the sink: the mode the sink holds (the sender's under `-p`)
  # with `rwx` for the owner, and the group under `-g` (the sink's own for a
  # directory the list does not hold), nothing else. A directory the backup
  # directory already holds is left as it is, and the umask is not what decides.
  # The backup directory sits inside the sink so the tree comparison sees it.
  private def backup_directory_shapes : Array(Shape)
    list = [] of Shape
    other = supplementary_group
    setup = ->(s : String, d : String, _x : String) {
      {"d/x" => "d", "d/e/x" => "e", "d/e2/z" => "z", "d/e3/q/w" => "w"}.each do |name, text|
        put(File.join(s, name), "new #{text}\nmore\n")
        put(File.join(d, name), "old #{text}\n", old: true)
      end
      {"d" => {0o751, 0o700}, "d/e" => {0o705, 0o750}, "d/e2" => {0o777, 0o711},
       "d/e3" => {0o750, 0o555}, "d/e3/q" => {0o755, 0o500}}.each do |name, (source_mode, dest_mode)|
        File.chmod(File.join(s, name), source_mode)
        File.chmod(File.join(d, name), dest_mode)
        if other
          LibC.lchown(File.join(s, name), UInt32::MAX, other)
        end
      end
      # A directory that is not in the list at all, and goes under --delete.
      put(File.join(d, "gone", "sub", "f"), "gone\n")
      File.chmod(File.join(d, "gone", "sub"), 0o750)
      File.chmod(File.join(d, "gone"), 0o711)
      LibC.lchown(File.join(d, "gone"), UInt32::MAX, other) if other
    }
    base = Options.new(recursive: true, backup: true, backup_dir: "bk")
    {
      "-r"            => {["-r"], base, -1},
      "-rp"           => {["-rp"], base.copy_with(preserve_perms: true), -1},
      "-rg"           => {["-rg"], base.copy_with(preserve_gids: true), -1},
      "-rpg"          => {["-rpg"], base.copy_with(preserve_perms: true, preserve_gids: true), -1},
      "-rp umask 077" => {["-rp"], base.copy_with(preserve_perms: true), 0o077},
      "-r umask 077"  => {["-r"], base, 0o077},
      "-r umask 002"  => {["-r"], base, 0o002},
      "-rg --delete"  => {["-rg", "--delete"], base.copy_with(preserve_gids: true, del: DeleteMode::Unspecified), -1},
      "-r --delete"   => {["-r", "--delete"], base.copy_with(del: DeleteMode::Unspecified), -1},
    }.each do |label, (words, options, umask)|
      list << Shape.new("directories made in --backup-dir under #{label}",
        setup, [*words, "--backup-dir=bk"], ["@SRC@/"], ->(_x : String) { options },
        status: AGREE, umask: umask, groups: true, protocols: [31],
        chunked: !words.includes?("--delete"))
    end
    list
  end

  # A file its owner may not write is still updated in place, as it is by stock
  # (the mode is opened up for the open and put back at once), and ends with the
  # mode the run's own rules give it: the sender's under `-p`, the one it held
  # otherwise. A file its owner may not read is no basis, so it is a new file to
  # the mode rules.
  private def unwritable_file_shapes : Array(Shape)
    list = [] of Shape
    modes = {"r1" => 0o444, "r2" => 0o400, "r3" => 0o555, "r4" => 0o440, "r5" => 0o004,
             "r6" => 0o200, "r7" => 0o000, "r8" => 0o640}
    setup = ->(s : String, d : String, _x : String) {
      modes.each do |name, mode|
        put(File.join(s, name), "old #{name}\nmore\n")
        File.chmod(File.join(s, name), 0o664)
        put(File.join(d, name), "old #{name}\n", old: true)
        File.chmod(File.join(d, name), mode)
      end
    }
    plain = ->(_x : String) { Options.new(recursive: true, preserve_times: true) }
    {
      "-rt --inplace"       => {["-rt", "--inplace"], plain.call("").copy_with(inplace: true)},
      "-a --inplace"        => {["-a", "--inplace"], base.copy_with(inplace: true)},
      "-rt --append"        => {["-rt", "--append"], plain.call("").copy_with(inplace: true, append: AppendMode::Append)},
      "-a --append"         => {["-a", "--append"], base.copy_with(inplace: true, append: AppendMode::Append)},
      "-a --append-verify"  => {["-a", "--append-verify"], base.copy_with(inplace: true, append: AppendMode::Verify)},
      "-rt"                 => {["-rt"], plain.call("")},
      "-rt --delay-updates" => {["-rt", "--delay-updates"], plain.call("").copy_with(delay_updates: true)},
    }.each do |label, (words, options)|
      list << Shape.new("read-only and unreadable files under #{label}",
        setup, words, ["@SRC@/"], ->(_x : String) { options }, status: 0, protocols: [31])
    end
    list << Shape.new("a read-only file in a read-only directory under --inplace",
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "ro", "f"), "old\nmore\n")
        put(File.join(d, "ro", "f"), "old\n", old: true)
        File.chmod(File.join(d, "ro", "f"), 0o444)
        File.chmod(File.join(d, "ro"), 0o555)
      },
      ["-a", "--inplace"], ["@SRC@/"], ->(_x : String) { base.copy_with(inplace: true) },
      status: 0, protocols: [31])
    list
  end

  # What stood at a name when a file arrives. A link, a directory or a fifo is
  # replaced, so the file is new and takes the sender's mode under the umask;
  # only a regular file lends its own mode (a link's is 0777).
  REPLACED = {
    "a symlink"          => ->(path : String) { File.symlink("nowhere", path) },
    "an empty directory" => ->(path : String) { Dir.mkdir(path) },
    "a fifo"             => ->(path : String) { LibC.mkfifo(path, 0o666) },
  }

  private def replaced_mode_shapes : Array(Shape)
    list = [] of Shape
    plain = ->(_x : String) { Options.new(recursive: true, preserve_times: true) }
    {
      "-rt"                 => {["-rt"], plain},
      "-rtE"                => {["-rtE"], ->(x : String) { plain.call(x).copy_with(executability: true) }},
      "-rt --inplace"       => {["-rt", "--inplace"], ->(x : String) { plain.call(x).copy_with(inplace: true) }},
      "-rt --delay-updates" => {["-rt", "--delay-updates"], ->(x : String) { plain.call(x).copy_with(delay_updates: true) }},
      "-rt --backup"        => {["-rt", "--backup"], ->(x : String) { plain.call(x).copy_with(backup: true) }},
    }.each do |label, (words, options)|
      REPLACED.each do |kind, make|
        {-1, 0o077}.each do |umask|
          next if umask >= 0 && label != "-rt"

          list << Shape.new("a file replacing #{kind} under #{label}#{umask >= 0 ? " with umask 077" : ""}",
            ->(s : String, d : String, _x : String) {
              {"n1" => 0o664, "n2" => 0o4755, "n3" => 0o600, "n4" => 0o755}.each do |name, mode|
                put(File.join(s, name), "new #{name}\nmore\n")
                File.chmod(File.join(s, name), mode)
                make.call(File.join(d, name))
              end
            },
            words, ["@SRC@/"], options, status: 0, umask: umask, protocols: [31])
        end
      end
    end
    # A basis that is only a copy source does not lend a mode either, and an
    # empty directory is the one kind stock agrees on there (see the spec for
    # a link and a fifo under --copy-dest).
    list << Shape.new("a file replacing an empty directory under --copy-dest",
      ->(s : String, d : String, x : String) {
        put(File.join(s, "n1"), "new n1\n", old: true)
        File.chmod(File.join(s, "n1"), 0o600)
        put(File.join(x, "n1"), "new n1\n", old: true)
        File.chmod(File.join(x, "n1"), 0o666)
        Dir.mkdir(File.join(d, "n1"))
      },
      ["-rt", "--copy-dest=@AUX@"], ["@SRC@/"],
      ->(x : String) { Options.new(recursive: true, preserve_times: true, basedir: [x], alt_base_mode: BaseMode::Copy) },
      status: 0, umask: 0o002, protocols: [31])
    list
  end

  # A file that is rewritten keeps the mode it had when `-p` is off, special
  # bits included; a new one takes the sender's mode less the umask, without
  # its special bits; `-E` lets only the execute bits follow the sender.
  private def kept_mode_shapes : Array(Shape)
    list = [] of Shape
    setup = ->(s : String, d : String, _x : String) {
      {"f1" => 0o644, "f2" => 0o755, "f3" => 0o644, "f4" => 0o600, "f5" => 0o644,
       "n1" => 0o664, "n2" => 0o4755, "n3" => 0o600, "n4" => 0o755}.each do |name, mode|
        put(File.join(s, name), "new #{name}\nmore\n")
        File.chmod(File.join(s, name), mode)
      end
      {"f1" => 0o640, "f2" => 0o4755, "f3" => 0o2755, "f4" => 0o1755, "f5" => 0o755}.each do |name, mode|
        put(File.join(d, name), "old #{name}\n", old: true)
        File.chmod(File.join(d, name), mode)
      end
    }
    plain = ->(_x : String) { Options.new(recursive: true, preserve_times: true) }
    {
      "-rt"                 => {["-rt"], plain, -1},
      "-rt with umask 077"  => {["-rt"], plain, 0o077},
      "-rt with umask 027"  => {["-rt"], plain, 0o027},
      "-rt with umask 002"  => {["-rt"], plain, 0o002},
      "-rtE"                => {["-rtE"], ->(x : String) { plain.call(x).copy_with(executability: true) }, -1},
      "-rt --inplace"       => {["-rt", "--inplace"], ->(x : String) { plain.call(x).copy_with(inplace: true) }, -1},
      "-rt --delay-updates" => {["-rt", "--delay-updates"], ->(x : String) { plain.call(x).copy_with(delay_updates: true) }, -1},
      "-rt --backup"        => {["-rt", "--backup"], ->(x : String) { plain.call(x).copy_with(backup: true) }, -1},
      "-rt --partial"       => {["-rt", "--partial"], ->(x : String) { plain.call(x).copy_with(partial: true) }, -1},
      "-rtE --inplace"      => {["-rtE", "--inplace"], ->(x : String) { plain.call(x).copy_with(executability: true, inplace: true) }, -1},
    }.each do |label, (words, options, umask)|
      list << Shape.new("a rewritten file under #{label} keeps its mode",
        setup, words, ["@SRC@/"], options, status: 0, umask: umask)
    end
    list
  end

  # A directory this side owns that has no owner write or search permission is
  # made usable while its contents change, and ends with the mode stock leaves:
  # the sender's under `-p`, its own otherwise.
  private def read_only_shapes : Array(Shape)
    list = [] of Shape
    update = ->(mode : Int32) {
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "ro", "f"), "newer\n")
        put(File.join(s, "ro", "added"), "added\n")
        put(File.join(s, "ro", "sub", "g"), "gee two\n")
        put(File.join(s, "ro", "sub", "added2"), "added too\n")
        File.chmod(File.join(s, "ro", "sub"), 0o555)
        File.chmod(File.join(s, "ro"), 0o555)
        put(File.join(d, "ro", "f"), "old\n", old: true)
        put(File.join(d, "ro", "sub", "g"), "gee\n", old: true)
        # A file updated without `-p` should keep the mode it had, which is the
        # sink's own; 0600 is what a rewritten file would otherwise be left with.
        File.chmod(File.join(d, "ro", "f"), 0o600)
        File.chmod(File.join(d, "ro", "sub", "g"), 0o600)
        File.chmod(File.join(d, "ro", "sub"), mode)
        File.chmod(File.join(d, "ro"), mode)
      }
    }

    list << Shape.new("a read-only directory updated under -a, nested too",
      update.call(0o555), ["-a"], ["@SRC@/"], ->(_x : String) { base }, status: 0)
    stale = ->(s : String, d : String, x : String) {
      update.call(0o700).call(s, d, x)
      put(File.join(d, "ro", "gone"), "gone\n")
      put(File.join(d, "ro", "sub", "gone2"), "gone\n")
      File.chmod(File.join(d, "ro", "sub"), 0o555)
      File.chmod(File.join(d, "ro"), 0o555)
    }
    # Stock cannot delete inside the directory before it has opened it, which
    # is a different moment at protocol 27 (or without a timing) than later.
    list << Shape.new("a read-only directory deleted from",
      stale, ["-a", "--delete"], ["@SRC@/"],
      ->(_x : String) { base.copy_with(del: DeleteMode::Unspecified) }, status: AGREE, times: true)
    {
      "--delete-before"                => {["--delete-before"], DeleteMode::Before, PARTIAL},
      "--delete-before --max-delete=1" => {["--delete-before", "--max-delete=1"], DeleteMode::Before, PARTIAL},
      "--delete-after"                 => {["--delete-after"], DeleteMode::After, 0},
      "--delete-delay"                 => {["--delete-delay"], DeleteMode::Delay, 0},
    }.each do |label, (words, timing, status)|
      list << Shape.new("a read-only directory deleted from under #{label}",
        stale, ["-a", *words], ["@SRC@/"],
        ->(_x : String) {
          options = base.copy_with(del: timing)
          words.includes?("--max-delete=1") ? options.copy_with(max_delete: 1_i64) : options
        }, status: status, times: true)
    end
    {0o000, 0o100, 0o200, 0o300, 0o400, 0o500, 0o600, 0o700}.each do |mode|
      # Without `-p` and with no search permission to come back to, stock
      # leaves the nested directory at 0700 (it puts the parent back first and
      # can no longer reach the child). With search and no read permission it
      # depends on the build: Debian's 3.5.0 puts the child back and one built
      # on Ubuntu 24.04 does not. Those modes are checked under `-a` alone.
      unless mode.in?(0o000, 0o100, 0o400)
        list << Shape.new("a directory of mode #{mode.to_s(8)} updated under -rt",
          update.call(mode), ["-rt"], ["@SRC@/"],
          ->(_x : String) { Options.new(recursive: true, preserve_times: true) }, status: 0)
      end
      list << Shape.new("a directory of mode #{mode.to_s(8)} updated under -a",
        update.call(mode), ["-a"], ["@SRC@/"], ->(_x : String) { base }, status: 0)
    end
    list << Shape.new("a read-only implied directory under -R",
      ->(s : String, d : String, x : String) {
        update.call(0o555).call(s, d, x)
      },
      ["-aR"], ["@SRC@/./ro/f", "@SRC@/./ro/added"],
      ->(_x : String) { base.copy_with(relative: true) }, status: 0)
    list << Shape.new("a read-only directory under --dry-run",
      update.call(0o555), ["-an"], ["@SRC@/"],
      ->(_x : String) { base.copy_with(dry_run: DryRun::Full) }, status: 0)
    list << Shape.new("a read-only directory beside a failed entry",
      ->(s : String, d : String, x : String) {
        update.call(0o555).call(s, d, x)
        File.symlink("target", File.join(s, "a_link"))
        put(File.join(d, "a_link", "inner"))
      },
      ["-a"], ["@SRC@/"], ->(_x : String) { base })
    list << Shape.new("a read-only directory when the run cannot go on",
      ->(s : String, d : String, x : String) {
        update.call(0o555).call(s, d, x)
        Dir.mkdir_p(x)
        File.chmod(x, 0o555)
      },
      ["-a", "-b", "--backup-dir=@AUX@"], ["@SRC@/"],
      ->(x : String) { base.copy_with(backup: true, backup_dir: x) }, status: FATAL)
    list
  end

  # A delayed update whose leader rename fails (its destination directory is
  # read-only and kept out of the list by --no-implied-dirs, so the receiver
  # does not open it for writing) must not link the follower to the old bytes
  # already at the leader's name (issue 85). The staged and temporary copies
  # live in the writable auxiliary directory, so only the final rename fails.
  private def delay_leader_shapes : Array(Shape)
    list = [] of Shape
    list << Shape.new("followers of a leader whose delay-update rename failed",
      ->(s : String, d : String, x : String) {
        put(File.join(s, "ro", "f"), "new\n")
        Dir.mkdir_p(File.join(s, "zz"))
        File.link(File.join(s, "ro", "f"), File.join(s, "zz", "f"))
        put(File.join(d, "ro", "f"), "oldA\n", old: true)
        put(File.join(d, "zz", "f"), "oldB\n", old: true)
        Dir.mkdir_p(x)
        File.chmod(File.join(d, "ro"), 0o555)
      },
      ["-aRH", "--no-implied-dirs", "--delay-updates",
       "--partial-dir=@AUX@", "--temp-dir=@AUX@"],
      ["@SRC@/./ro/f", "@SRC@/./zz/f"],
      ->(x : String) {
        base.copy_with(relative: true, noimpdirs: true, hard_links: true,
          delay_updates: true, partial_dir: x, temp_dir: x)
      }, single: false)
    list
  end

  # A --compare-dest removal the sink refuses (read-only directory kept out of
  # the list by --relative --no-implied-dirs) must not be treated as settled:
  # no success is reported, so --remove-source-files keeps the source and the
  # ordinary transfer path is tried instead (issue 86).
  private def compare_removal_shapes : Array(Shape)
    list = [] of Shape
    list << Shape.new("--compare-dest removal fails beside --remove-source-files",
      ->(s : String, d : String, x : String) {
        put(File.join(s, "ro", "f"), "new\n", old: true)
        put(File.join(d, "ro", "f"), "old longer\n")
        put(File.join(x, "ro", "f"), "new\n", old: true)
        File.chmod(File.join(d, "ro"), 0o555)
      },
      ["-aR", "--no-implied-dirs", "--remove-source-files", "--compare-dest=@AUX@"],
      ["@SRC@/./ro/f"],
      ->(x : String) {
        base.copy_with(relative: true, noimpdirs: true, remove_source_files: 1,
          basedir: [x], alt_base_mode: BaseMode::Compare)
      }, single: false)
    list
  end

  private def run_shapes(shapes : Array(Shape)) : Nil
    problems = [] of String
    shapes.each do |shape|
      shape.protocols.each do |protocol|
        [false, true].each do |chunked|
          next if chunked && (protocol < 30 || !shape.chunked)
          next if !chunked && !shape.single

          check(shape, protocol, chunked, problems)
        end
      end
    end
    assert_empty problems, problems.join("\n")
  end

  # One shape at one protocol and list shape: stock to stock, then this port as
  # the pulling client and as the receiving server, and what differs.
  private def check(shape : Shape, protocol : Int32, chunked : Bool,
                    problems : Array(String)) : Nil
    verdicts = {} of String => Tuple(Int32, Hash(String, String), Hash(String, String), Array(String))
    raised = {} of String => String
    @tree_times = shape.times
    @tree_groups = shape.groups
    @tree_root = shape.root
    @tree_links = shape.links
    @tree_counts = shape.counts
    previous = shape.umask >= 0 ? LibC.umask(shape.umask) : nil
    {"control", "pull", "push"}.each do |mode|
      with_roots(shape) do |source, dest, aux, program|
        @report = IO::Memory.new
        status = begin
          run(mode, shape, source, dest, aux, program, protocol, chunked)
        rescue File::Error
          11
        rescue error
          raised[mode] = " (raised #{error.class}: #{error.message})"
          -1
        end
        verdicts[mode] = {status, tree_of(dest), tree(source), report_lines(shape)}
      end
    end

    LibC.umask(previous) if previous
    where = "#{shape.label} at protocol #{protocol} chunked=#{chunked}"
    control = verdicts["control"]
    unless same_status?(shape.status, control[0])
      problems << "stock itself exited #{control[0]}, expected #{shape.status}: #{where}"
    end
    {"pull", "push"}.each do |mode|
      unless same_status?(shape.status, verdicts[mode][0], control[0])
        problems << "#{mode} status #{verdicts[mode][0]}, stock #{control[0]}: #{where}#{raised[mode]?}"
      end
      unless control[2] == verdicts[mode][2]
        problems << "#{mode} source differs: #{where}\n  stock #{control[2]}\n  ours  #{verdicts[mode][2]}"
      end
      unless control[1] == verdicts[mode][1]
        problems << "#{mode} tree differs: #{where}\n  stock #{control[1]}\n  ours  #{verdicts[mode][1]}"
      end
      # A receiving server's lines travel back through the peer, which this
      # spec does not read; only the pulling client's own are compared.
      # Stock prints the lines of a hard link only from protocol 29.
      # A receiving server's lines are the stock client's own output.
      if lines_compared?(shape, mode, protocol, chunked) && control[3] != verdicts[mode][3]
        problems << "#{mode} itemized output differs: #{where}\n  stock #{control[3]}\n  ours  #{verdicts[mode][3]}"
      end
    end
  end

  # Whether this run's printed lines are compared: the pulling client's own, or
  # a pushing client's for a shape about a receiving server's; the lines of a
  # hard link only from protocol 29, and in a chunked list only when the shape
  # says the lines agree there.
  private def lines_compared?(shape : Shape, mode : String, protocol : Int32,
                              chunked : Bool) : Bool
    return false unless shape.push_lines ? mode == "push" : mode == "pull"
    return true unless shape.links

    protocol >= 29 && !(chunked && !shape.lines_chunked)
  end

  # The itemized lines a run printed, sorted (the order a stock sender and
  # receiver interleave them is not what is being compared), or none for a
  # shape that does not look at them. The messages stock prints about errors
  # are its own words. The banners of a run (the command it opens, its
  # `--mkpath` and `-vv` notes) are left out: they name the programs run, and
  # the port does not print the `-vv` notes (issue 203 left them as they are).
  private def report_lines(shape : Shape) : Array(String)
    # A shape about the order of the deletions reads the `*deleting` lines in
    # the order they came.
    if shape.ordered
      return @report.to_s.lines.map(&.chomp).select(&.includes?("*deleting"))
    end
    return [] of String unless shape.itemized

    lines = @report.to_s.lines.map(&.chomp)
    # A shape about refusals compares the messages too: the port's own carry the
    # `rsync: ` prefix that stock's client prints on a server's, and stock's local
    # run prints none, so both are compared bare.
    lines = lines.map(&.sub(/\Arsync: /, "")) if shape.messages
    lines
      .reject { |line| line.empty? || line.starts_with?("rsync") || line.matches?(/\A(sent |total size|sending |created (1 )?director|opening connection|delta-transmission enabled|building file list|done\z)/) }
      .sort!
  end

  private def same_status?(wanted : Int32, got : Int32, stock : Int32? = nil) : Bool
    case wanted
    when FATAL     then got == 11 || got == 12
    when TREE_ONLY then true
    when AGREE     then stock.nil? || got == stock
    else                got == wanted
    end
  end

  # --- one run --------------------------------------------------------------------

  private def run(mode : String, shape : Shape, source : String, dest : String,
                  aux : String, program : String, protocol : Int32, chunked : Bool) : Int32
    words = shape.words.map(&.gsub("@AUX@", aux))
    sources = shape.sources.map(&.gsub("@SRC@", source))
    # A shape that names the destination without its slash is about the name
    # itself (a link to a directory), so the pulling client gets that spelling
    # too, which the others never needed; `tail` is a path below it that
    # `--mkpath` has to make.
    target = shape.bare ? dest : "#{dest}/#{shape.tail}"
    case mode
    when "control"
      # What a stock client prints over the wire is what a server is compared
      # by, so a shape about those lines runs its control through a stock server.
      stock(["--protocol=#{protocol}", *words, *(chunked ? [] of String : ["--no-inc-recursive"]),
             *(shape.push_lines ? ["-e", program] : [] of String),
             *sources, shape.push_lines ? "host:#{target}" : target])
    when "push"
      stock(["--protocol=#{protocol}", *words, *(chunked ? [] of String : ["--no-inc-recursive"]),
             "-e", program, "--rsync-path=#{server_binary}", *sources, "host:#{target}"])
    else
      pull(shape.options.call(aux), sources, shape.bare ? dest : target, protocol, chunked,
        shape.filters)
    end
  end

  private def stock(argv : Array(String)) : Int32
    output = IO::Memory.new
    process = Process.new("timeout", ["60", "rsync", *argv], output: output, error: output)
    status = process.wait.exit_code
    @report.write(output.to_slice)
    status
  end

  # This port's client: the exit status its caller would map the run to.
  private def pull(options : Options, sources : Array(String), dest : String,
                   protocol : Int32, chunked : Bool, filters : Array(String) = [] of String) : Int32
    asks = chunked && ServerArgs.asks_for_inc_recurse?(options, protocol, TransferRole::Receiver)
    options = options.copy_with(ssh_prog: stand_in)
    argv = ServerArgs.build(options, :receiver, sources: sources, protocol: protocol,
      inc_recurse: asks, host: "host")
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol,
        inc_recurse_requested: asks)
      session.wire.timeout = 60.seconds
      Handshake.client(session)
      rules = Rules.new
      filters.each { |line| rules.add(line) }
      receiver = Receiver.new(session, options, dest, rules, nil, sources: sources)
      receiver.itemize_io = @report
      receiver.diagnostics = @report
      receiver.run
      receiver.errors.zero? ? 0 : PARTIAL
    ensure
      child.close_write rescue nil
      child.wait(60.seconds) rescue nil
    end
  end

  # --- fixtures -------------------------------------------------------------------

  # The tree under a root: kind, permission bits and content, no stamps. A
  # directory nobody can search is opened for the walk and put back, so its own
  # mode is what the tree records.
  private def tree(root : String, prefix : String = "",
                   entries : Hash(String, String) = {} of String => String) : Hash(String, String)
    @inode_ranks = nil if prefix.empty?
    names = begin
      Dir.children(root)
    rescue File::Error
      mode = File.info(root).permissions.value
      File.chmod(root, 0o700)
      begin
        Dir.children(root)
      ensure
        File.chmod(root, mode)
      end
    end
    names.sort!.each do |name|
      path = File.join(root, name)
      relative = "#{prefix}#{name}"
      info = File.info(path, follow_symlinks: false)
      mode = (info.permissions.value & 0o7777).to_s(8)
      mode += " t=#{stamp_text(info)}" if @tree_times && info.directory?
      mode += " g=#{info.group_id}" if @tree_groups
      if info.symlink?
        entries[relative] = "link #{File.readlink(path)}"
      elsif info.directory?
        entries[relative] = "dir #{mode}"
        original = info.permissions.value
        File.chmod(path, 0o700) unless (original & 0o700) == 0o700
        begin
          tree(path, "#{relative}/", entries)
        ensure
          File.chmod(path, original) unless (original & 0o700) == 0o700
        end
      elsif info.file?
        entries[relative] = file_line(path, mode)
      else
        entries[relative] = "other #{mode}"
      end
    end
    entries
  end

  # The names that share a file share a rank, numbered in the order the walk
  # meets them, so two runs agree on which names are linked and not on the
  # inode numbers themselves.
  private def file_line(path : String, mode : String) : String
    line = "file #{mode} #{File::Info.readable?(path) ? File.read(path) : "(unreadable)"}"
    line += " ino=#{inode_rank(path)}" if @tree_links
    line += " n=#{FileIdentity.links(path)}" if @tree_counts
    line
  end

  private def inode_rank(path : String) : Int32
    inode = FileIdentity.of(path).last
    ranks = (@inode_ranks ||= {} of UInt64 => Int32)
    ranks[inode.to_u64] ||= ranks.size
  end

  # The tree under the destination, and the destination's own mode, stamp and
  # group when the shape compares them.
  private def tree_of(root : String) : Hash(String, String)
    # A destination that a dry run, or a run that failed, never made is an empty tree.
    return {} of String => String unless File.info?(root, follow_symlinks: false)

    entries = tree(root)
    if @tree_root
      info = File.info(root)
      entries["."] = "root #{(info.permissions.value & 0o7777).to_s(8)} " \
                     "t=#{stamp_text(info)} g=#{info.group_id}"
    end
    entries
  end

  # A stamp the fixture chose, or `now` for one the run made: the second a
  # directory was written in is not part of what the runs are compared on.
  private def stamp_text(info : File::Info) : String
    seconds = info.modification_time.to_unix
    seconds > 1_700_000_000 ? "now" : seconds.to_s
  end

  private def with_roots(shape : Shape, &)
    root = File.join(Dir.tempdir, "openrsync-local-errors-#{Random::Secure.hex(5)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    aux = File.join(root, "aux")
    program = File.join(root, "stand-in")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(program, STAND_IN)
      File.chmod(program, 0o755)
      shape.setup.call(source, dest, aux)
      stamp_directories(source) if shape.times
      yield source, dest, aux, program
    ensure
      unlock(root)
      FileUtils.rm_rf(root)
    end
  end

  # The directories of a source get one fixed stamp, so the second a fixture
  # happened to be made in is not part of what the runs are compared on.
  private def stamp_directories(source : String) : Nil
    stamp = Time.unix(1_000_000_000)
    paths = Dir.glob("#{source}/**/*", match: :dot_files).select { |path| File.directory?(path) }
    paths << source
    paths.each { |path| File.utime(stamp, stamp, path) }
  end

  # A directory the shape made read-only has to be writable again before the
  # tree can be removed.
  private def unlock(root : String) : Nil
    Dir.glob("#{root}/**/*", match: :dot_files).each do |path|
      info = File.info?(path, follow_symlinks: false)
      File.chmod(path, 0o755) if info && info.directory?
    end
    File.chmod(root, 0o755)
  rescue File::Error
  end

  @@server : String?
  @stand_in : String?
  @report = IO::Memory.new
  @tree_times = false
  @tree_groups = false
  @tree_root = false
  @tree_links = false
  @tree_counts = false
  @inode_ranks : Hash(UInt64, Int32)?

  private def stand_in : String
    @stand_in ||= begin
      path = File.join(Dir.tempdir, "openrsync-local-errors-ssh-#{Random::Secure.hex(4)}")
      File.write(path, STAND_IN)
      File.chmod(path, 0o755)
      at_exit { File.delete?(path) }
      path
    end
  end

  private def server_binary : String
    @@server ||= begin
      root = File.join(Dir.tempdir, "openrsync-local-errors-bin-#{Random::Secure.hex(6)}")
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
end

# What the shape specs share: the three-way run and the tree comparison.
class InteropLocalErrorsTest < Minitest::Test
  include ShapeRunner

  def test_a_local_failure_is_counted_and_the_run_carries_on
    run_shapes(local_error_shapes)
  end

  # A delayed-update rename that failed leaves the hard-link follower alone
  # instead of linking it to the stale leader bytes (issue 85).
  def test_a_failed_delay_update_leader_rename_leaves_the_follower_alone
    run_shapes(delay_leader_shapes)
  end

  # A failed --compare-dest removal is never confirmed as landed (issue 86).
  def test_a_failed_compare_dest_removal_keeps_the_source
    run_shapes(compare_removal_shapes)
  end

  # Stock keeps the mode of a link or a fifo for a file that lands on it
  # through a `--copy-dest` copy (a link's is 0777, so the file ends up
  # world-writable). This port gives that file the sender's mode under the umask
  # as it does everywhere else, which is a deliberate difference.
  def test_a_file_replacing_a_link_or_a_fifo_under_copy_dest_is_new
    previous = LibC.umask(0o022)
    REPLACED.each do |kind, make|
      next if kind == "an empty directory"

      root = File.join(Dir.tempdir, "openrsync-replaced-mode-#{Random::Secure.hex(5)}")
      begin
        Dir.mkdir_p(File.join(root, "source"))
        Dir.mkdir_p(File.join(root, "dest"))
        Dir.mkdir_p(File.join(root, "aux"))
        put(File.join(root, "source", "x"), "same\n", old: true)
        File.chmod(File.join(root, "source", "x"), 0o600)
        put(File.join(root, "aux", "x"), "same\n", old: true)
        File.chmod(File.join(root, "aux", "x"), 0o666)
        make.call(File.join(root, "dest", "x"))
        options = Options.new(recursive: true, preserve_times: true,
          basedir: [File.join(root, "aux")], alt_base_mode: BaseMode::Copy)
        assert_equal 0, pull(options, ["#{root}/source/"], "#{root}/dest/", 31, false), kind
        info = File.info(File.join(root, "dest", "x"), follow_symlinks: false)
        assert info.file?, kind
        assert_equal 0o600, info.permissions.value & 0o7777, kind
      ensure
        FileUtils.rm_rf(root)
      end
    end
  ensure
    LibC.umask(previous) if previous
  end

  # A directory this user may write into and does not own (the sticky socket
  # directories of a shared `/tmp`) cannot be given the sender's time: stock
  # counts that as one failed entry and ends in 23, and so must this port. The
  # sink is `/tmp` itself and the source holds only that directory, empty, so
  # nothing is written into it.
  def test_a_directory_whose_times_cannot_be_set_is_counted
    shared = "/tmp"
    name = [".font-unix", ".X11-unix", ".ICE-unix", ".XIM-unix"].find do |candidate|
      info = File.info?(File.join(shared, candidate), follow_symlinks: false)
      info && info.directory? && info.owner_id != LibC.getuid.to_s &&
        File::Info.writable?(File.join(shared, candidate))
    end
    return unless name

    PROTOCOLS.each do |protocol|
      {"control", "pull", "push"}.each do |mode|
        root = File.join(Dir.tempdir, "openrsync-utime-#{Random::Secure.hex(5)}")
        source = File.join(root, "source")
        program = File.join(root, "stand-in")
        begin
          Dir.mkdir_p(File.join(source, name))
          File.write(program, STAND_IN)
          File.chmod(program, 0o755)
          File.utime(Time.unix(1_000_000_000), Time.unix(1_000_000_000), File.join(source, name))
          status = case mode
                   when "control"
                     stock(["--protocol=#{protocol}", "-rt", "#{source}/", "#{shared}/"])
                   when "push"
                     stock(["--protocol=#{protocol}", "-rt", "-e", program,
                            "--rsync-path=#{server_binary}", "#{source}/", "host:#{shared}/"])
                   else
                     pull(Options.new(recursive: true, preserve_times: true),
                       ["#{source}/"], "#{shared}/", protocol, false)
                   end
          assert_equal PARTIAL, status, "#{mode} at protocol #{protocol}"
        ensure
          FileUtils.rm_rf(root)
        end
      end
    end
  end

  # --- what the receiver says -------------------------------------------------
  #
  # The receiver's own lines are what a stock client prints from its server: a
  # line stock sends as info goes to the client's stdout, one it sends as an
  # error to its stderr, and each is worded as stock words it, with no prefix
  # this port adds. Each push is a stock client to a stock server (the control)
  # and to this port's receiving server, and what each stream holds is compared,
  # with the exit status. Both run with --no-inc-recursive.

  # A tree with a symlink and a fifo where non-empty directories stand, and a
  # symlink and a fifo the options may not carry.
  private def build_make_way_tree(base : String) : Nil
    source = File.join(base, "s")
    dest = File.join(base, "d")
    Dir.mkdir_p(source)
    Dir.mkdir_p(dest)
    File.write(File.join(source, "a"), "a\n")
    File.symlink("target", File.join(source, "cs"))
    make_fifo(File.join(source, "cp"))
    make_fifo(File.join(source, "fskip"))
    Dir.mkdir_p(File.join(dest, "cs"))
    File.write(File.join(dest, "cs", "k"), "k\n")
    Dir.mkdir_p(File.join(dest, "cp"))
    File.write(File.join(dest, "cp", "k"), "k\n")
  end

  # A read-only directory the list does not carry, so nothing makes it writable,
  # with a directory, a file, a link and a fifo under it that cannot be made:
  # `mkdir`, `mkstemp`, `symlink` and `mknod` each fail once. Returns the list.
  private def build_read_only_tree(base : String) : String
    source = File.join(base, "s")
    dest = File.join(base, "d")
    Dir.mkdir_p(File.join(source, "ro", "sub"))
    File.write(File.join(source, "ro", "sub", "x"), "x\n")
    File.write(File.join(source, "ro", "f"), "f\n")
    File.symlink("t", File.join(source, "ro", "l"))
    make_fifo(File.join(source, "ro", "p"))
    Dir.mkdir_p(File.join(dest, "ro"))
    File.chmod(File.join(dest, "ro"), 0o555)
    list = File.join(base, "list")
    File.write(list, "ro/f\nro/sub\nro/sub/x\nro/l\nro/p\n")
    list
  end

  # `count` files under a read-only directory the list does not carry: each one's
  # temporary copy fails, so each is one line. Returns the list.
  private def build_many_failures_tree(base : String, count : Int32) : String
    source = File.join(base, "s")
    dest = File.join(base, "d")
    Dir.mkdir_p(File.join(source, "ro"))
    Dir.mkdir_p(File.join(dest, "ro"))
    File.chmod(File.join(dest, "ro"), 0o555)
    names = String.build do |io|
      count.times do |index|
        File.write(File.join(source, "ro", "f#{index + 1}"), "x\n")
        io << "ro/f" << (index + 1) << '\n'
      end
    end
    list = File.join(base, "list")
    File.write(list, names)
    list
  end

  private def make_fifo(path : String) : Nil
    raise "mkfifo #{path} failed" unless Process.run("mkfifo", [path]).success?
  end

  # A fresh tree for one run, kept in *trees* so the test can remove it.
  private def fresh_tree(trees : Array(String)) : String
    base = File.join(Dir.tempdir, "openrsync-says-#{Random::Secure.hex(5)}")
    Dir.mkdir_p(base)
    trees << base
    base
  end

  # One push of the tree under *base* by a stock client: its exit status, and the
  # lines it printed on stdout and on stderr (its own and its server's).
  private def pushed(base : String, options : Array(String), list : String?,
                     server : Bool) : {Int32, Array(String), Array(String)}
    argv = [*options, "--no-inc-recursive", "-e", stand_in]
    argv << "--rsync-path=#{server_binary}" if server
    argv << "--files-from=#{list}" if list
    argv.concat(["#{File.join(base, "s")}/", "host:#{File.join(base, "d")}/"])
    stdout_text = IO::Memory.new
    stderr_text = IO::Memory.new
    status = Process.new("timeout", ["60", "rsync", *argv], output: stdout_text,
      error: stderr_text).wait.exit_code
    {status, said_lines(stdout_text.to_s, base), said_lines(stderr_text.to_s, base)}
  end

  # The lines a run printed, sorted (the order a stock client's two processes
  # interleave them is not compared, as the itemized lines are not), with the
  # tree's root named ROOT and a temporary file's name taken out: stock's and
  # this port's temporary names differ.
  private def said_lines(text : String, base : String) : Array(String)
    text.lines.map(&.chomp).reject(&.empty?).map do |line|
      line = line.gsub(base, "ROOT")
      if found = line.match(/mkstemp "([^"]*)\/[^"\/]*" failed/)
        line = line.sub(found[0], %(mkstemp "#{found[1]}/TEMP" failed))
      end
      line
    end.sort!
  end

  # The lines of a make-way push, at each protocol and with each set of options
  # that changes which of the receiver's lines appear.
  def test_the_receivers_lines_match_stock_words_and_streams
    trees = [] of String
    begin
      [27, 29, 31].each do |protocol|
        [["-r", "-l"], ["-r", "-l", "-D"], ["-r"]].each do |flags|
          options = [*flags, "--protocol=#{protocol}"]
          control = fresh_tree(trees)
          port = fresh_tree(trees)
          build_make_way_tree(control)
          build_make_way_tree(port)

          expected = pushed(control, options, nil, server: false)
          actual = pushed(port, options, nil, server: true)
          assert_equal expected, actual, "#{flags.join(" ")} at protocol #{protocol}"
        end
      end
    ensure
      trees.each do |tree|
        unlock(tree)
        FileUtils.rm_rf(tree)
      end
    end
  end

  # Each failed entry is one line in stock's words, on stderr, and the names it
  # names are the sink's full paths.
  def test_a_failed_entry_is_said_in_stock_words_on_stderr
    trees = [] of String
    begin
      options = ["-r", "-l", "-D", "--protocol=31", "--no-implied-dirs"]
      control = fresh_tree(trees)
      port = fresh_tree(trees)
      list = build_read_only_tree(control)
      build_read_only_tree(port)

      expected = pushed(control, options, list, server: false)
      actual = pushed(port, options, list, server: true)
      assert_equal expected, actual

      lines = actual[2]
      assert_includes lines, %(rsync: [generator] symlink "ROOT/d/ro/l" -> "t" failed: Permission denied (13))
      assert_includes lines, %(rsync: [generator] mknod "ROOT/d/ro/p" failed: Permission denied (13))
      assert_includes lines, %(rsync: [generator] recv_generator: mkdir "ROOT/d/ro/sub" failed: Permission denied (13))
      assert_includes lines, %(rsync: [receiver] mkstemp "ROOT/d/ro/TEMP" failed: Permission denied (13))
      assert_includes lines, "*** Skipping any contents from this failed directory ***"
      assert_equal 23, actual[0]
    ensure
      trees.each do |tree|
        unlock(tree)
        FileUtils.rm_rf(tree)
      end
    end
  end

  # Stock describes every failure it has, not the first thousand: a run with more
  # than MAX_PROBLEMS of them says each one, the same as stock does.
  def test_every_failure_is_described_past_the_first_thousand
    trees = [] of String
    begin
      options = ["-r", "--protocol=31", "--no-implied-dirs"]
      control = fresh_tree(trees)
      port = fresh_tree(trees)
      list = build_many_failures_tree(control, 1100)
      build_many_failures_tree(port, 1100)

      expected = pushed(control, options, list, server: false)
      actual = pushed(port, options, list, server: true)
      assert_equal expected, actual
      assert_equal 1100, actual[2].count(&.includes?("mkstemp"))
    ensure
      trees.each do |tree|
        unlock(tree)
        FileUtils.rm_rf(tree)
      end
    end
  end
end
