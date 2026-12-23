require "./spec_helper"
require "./support/shape_runner"

# What a receiving server tells a stock client that pushes with `-i` (issue 56),
# against a stock rsync 3.5.0 server: the change flags that ride after each
# request from protocol 29 (so the client prints `<f+++++++++`, `cd+++++++++`,
# `.d..t......`), a name that needs no data named with its flags alone, a hard
# link's leader, the names of `--delete` as messages, and with `-ii` the
# unchanged names too. The client's own output is what is compared, with the
# tree, for `-i`, `-ii`, `-n` and without `-i` (where the client prints nothing
# and the tree is unchanged).
class InteropServerItemizeTest < Minitest::Test
  include ShapeRunner

  STAMP = Time.unix(1_000_000_000)

  def test_a_client_prints_what_a_stock_server_would_make_it_print
    list = [] of Shape
    {"-ai", "-aii", "-ain", "-a", "-aiH", "-aiHn", "-aiu", "-aic"}.each do |flags|
      list << shape(flags, [flags])
    end
    ["--delete", "--delete-before", "--delete-after", "--delete-delay", "--delete-during"].each do |timing|
      list << shape("-ai #{timing}", ["-ai", timing])
      list << shape("-aiH #{timing} -n", ["-aiH", timing, "-n"])
    end
    run_shapes(list)
  end

  private def shape(label : String, words : Array(String), status : Int32 = 0) : Shape
    Shape.new("#{label} to a receiving server", setup, words, ["@SRC@/"],
      ->(_x : String) {
        expanded = words.map { |word| word.starts_with?("--") ? word : word.sub(/\A-a/, "-rlptgoD").delete("iv") }
        ServerArgv.parse(["--server", *expanded, ".", "dest"]).options
      }, status: status, itemized: true, push_lines: true, links: false, times: true)
  end

  # Below protocol 29 a receiving server prints its deletions for its client
  # only when the client asked for them: `-v`, a log format (`-i`, or
  # `--out-format`, which the client sends as `--log-format`), or a deletion
  # `--info` level. Stock prints nothing for `--delete` or `-n` alone, and
  # the lines of each case below are the client's own output, compared.
  def test_deletion_lines_below_29_follow_what_the_client_asked_for
    list = [] of Shape
    ["--delete", "--delete-before", "--delete-after", "--delete-delay"].each do |timing|
      list << deletion_shape("-a #{timing}", ["-a", timing], ["-rlogDtpr", timing], [27, 28, 29, 30, 31])
    end
    list << deletion_shape("-an --delete", ["-an", "--delete"], ["-nlogDtpr", "--delete"], [27, 28, 29, 30, 31])
    list << deletion_shape("-a --delete --info=nonreg", ["-a", "--delete", "--info=nonreg"],
      ["-rlogDtpr", "--delete", "--info=NONREG"], [27, 28, 29, 30, 31])
    list << deletion_shape("-av --delete", ["-av", "--delete"], ["-vrlogDtpr", "--delete"], [27, 28, 29])
    list << deletion_shape("-a --delete --info=del", ["-a", "--delete", "--info=del"],
      ["-rlogDtpr", "--delete", "--info=DEL"], [27, 28, 29])
    list << deletion_shape("-a --delete --out-format=%n", ["-a", "--delete", "--out-format=%n"],
      ["-rlogDtpr", "--log-format=X", "--delete"], [27, 28, 29])
    run_shapes(list)
  end

  private def deletion_shape(label : String, words : Array(String), server : Array(String),
                             protocols : Array(Int32)) : Shape
    Shape.new("#{label} to a receiving server", deletion_setup, words, ["@SRC@/"],
      ->(_x : String) { ServerArgv.parse(["--server", *server, ".", "dest"]).options },
      protocols: protocols, status: 0, itemized: true, push_lines: true, links: false)
  end

  private def deletion_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      put(File.join(s, "keep"), "new\n")
      File.utime(STAMP, STAMP, File.join(s, "keep"))
      put(File.join(d, "keep"), "old\n", old: true)
      put(File.join(s, "sub", "f"), "same\n")
      put(File.join(d, "sub", "f"), "same\n")
      File.utime(STAMP, STAMP, File.join(s, "sub", "f"))
      File.utime(STAMP, STAMP, File.join(d, "sub", "f"))
      put(File.join(d, "old", "o1"))
      put(File.join(d, "gone"))
      put(File.join(d, "sub", "stale"))
      # The directories carry one stamp on both sides: a run whose setup
      # crossed a second would otherwise give stock a time to report for
      # `./` and `sub/` under -v that the same run in the same second does not.
      {s, File.join(s, "sub"), d, File.join(d, "sub")}.each { |dir| File.utime(STAMP, STAMP, dir) }
    }
  end

  # Below protocol 29 a receiving server also names, for a `-v` client, the
  # directories a dry run would create (and `./` for a transfer root it would
  # create), the symlinks a run creates or replaces, `deleting in .` under `-vv`
  # for a before or after run, and the removals a missing argument asks for
  # (issue 203). Measured with rsync 3.5.0: an existing directory and an
  # unchanged symlink are not named, a real run names no directory, and `-i`
  # names none of the first three. The client's own lines are compared, sorted.
  def test_names_below_29_follow_what_a_stock_server_prints
    list = [] of Shape
    list << names_shape("-avn --mkpath into an absent destination", ["-avn", "--mkpath"],
      ["-vnlogDtpr", "--mkpath"], [27, 28, 29, 30], absent_setup)
    list << names_shape("-avn into an occupied destination", ["-avn"], ["-vnlogDtpr"],
      [27, 28, 29, 30], occupied_setup)
    list << names_shape("-av into an occupied destination", ["-av"], ["-vlogDtpr"],
      [27, 28, 29, 30], occupied_setup)
    list << names_shape("-av --delete into an occupied destination", ["-av", "--delete"],
      ["-vlogDtpr", "--delete"], [27, 28, 29, 30], deleting_setup)
    list << names_shape("-avv --delete", ["-avv", "--delete"], ["-vvlogDtpr", "--delete"],
      [27, 28, 29, 30], deleting_setup)
    list << names_shape("-avv --delete-after", ["-avv", "--delete-after"],
      ["-vvlogDtpr", "--delete-after"], [27, 28, 29, 30], deleting_setup)
    list << names_shape("-avv --delete-during", ["-avv", "--delete-during"],
      ["-vvlogDtpr", "--delete-during"], [27, 28, 29, 30], deleting_setup)
    # Directory times decide these: the source's are fixed at 2020, the
    # destination's at 2021, so a directory whose time a run sets is named and
    # nothing depends on the second the run falls in. No `--omit-dir-times`.
    list << names_shape("-av with fixed directory times", ["-av"], ["-vlogDtpr"],
      [27, 28], dated_setup, omit: false)
    list << names_shape("-avn --delete with fixed directory times", ["-avn", "--delete"],
      ["-vnlogDtpr", "--delete"], [27, 28], dated_setup, omit: false)
    list << names_shape("-a -v --delete-missing-args --force", ["-a", "-v", "--delete-missing-args", "--force"],
      ["-vrlogDtpr", "--delete-missing-args", "--force"], [27, 28, 29, 30], missing_setup,
      ["@SRC@/", "@SRC@/gone/inner/keep", "@SRC@/gone"], status: 23)
    list << names_shape("-ai --delete-missing-args --force", ["-ai", "--delete-missing-args", "--force"],
      ["-rlogDtpr", "--log-format=%i", "--delete-missing-args", "--force"], [27, 28, 29, 30], missing_setup,
      ["@SRC@/", "@SRC@/gone/inner/keep", "@SRC@/gone"], status: 23)
    run_shapes(list)
  end

  # Under `-vv` a name nothing changes for is `NAME is uptodate`, and one whose
  # mode or time alone is set is its bare name, for a file, a link and a fifo
  # alike, with `-c` too; below 29 with `-i` as well (issue 270).
  def test_names_under_vv_follow_what_a_stock_server_prints
    list = [] of Shape
    list << names_shape("-avv over settled names", ["-avv"], ["-vvlogDtpr"], [27, 29, 30, 31], settled_setup)
    list << names_shape("-avvc over settled names", ["-avvc"], ["-vvlogDtprc"], [27, 29, 30, 31], settled_setup)
    list << names_shape("-avvn over settled names", ["-avvn"], ["-vvnlogDtpr"], [27, 29, 30, 31], settled_setup)
    list << names_shape("-avvi over settled names", ["-avvi"], ["-vvlogDtpr", "--log-format=%i"], [27], settled_setup)
    list << names_shape("-av over settled names", ["-av"], ["-vlogDtpr"], [27, 29, 30, 31], settled_setup)
    run_shapes(list)
  end

  # Under `-vv` a name `--ignore-existing` or `--existing` leaves out is said
  # (`NAME exists`, `not creating new file "NAME"`), and with `-i` a name nothing
  # changes for is itemized with its flags alone from protocol 29 (issue 272).
  # Below 29 a special this run makes is named (`-av`).
  def test_names_left_out_and_unchanged_items_follow_what_a_stock_server_prints
    list = [] of Shape
    list << names_shape("-avv --ignore-existing over settled names", ["-avv", "--ignore-existing"],
      ["-vvlogDtpr", "--ignore-existing"], [27, 29, 30, 31], settled_setup)
    list << names_shape("-avv --existing over settled names", ["-avv", "--existing"],
      ["-vvlogDtpr", "--existing"], [27, 29, 30, 31], settled_setup)
    list << names_shape("-avvi over settled names from 29", ["-avvi"],
      ["-vvlogDtpr", "--log-format=%i"], [29, 30, 31], settled_setup)
    list << names_shape("-av with a new fifo", ["-av"], ["-vlogDtpr"], [27, 28], new_fifo_setup)
    run_shapes(list)
  end

  # `-aHvv` at 27: a hard-link follower is named `NAME => LEADER` after the
  # transfer, as stock names it (measured with `-H`; from 31 the order differs).
  def test_a_hard_link_is_named_with_its_leader_at_27
    list = [] of Shape
    list << names_shape("-aHvv with a hard link at 27", ["-avvH"], ["-vvlogDtpHr"], [27],
      hard_link_setup)
    run_shapes(list)
  end

  # Two names hard-linked in the source (the second follows the first), and a
  # destination holding an older third one.
  private def hard_link_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      put(File.join(s, "ha"), "hello\n", old: true)
      File.link(File.join(s, "ha"), File.join(s, "hb"))
      put(File.join(s, "hc"), "other\n", old: true)
      put(File.join(d, "hc"), "old\n", old: true)
    }
  end

  # A fifo the source holds and the destination does not.
  private def new_fifo_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      LibC.mkfifo(File.join(s, "newf"), 0o644)
      put(File.join(s, "z"), "zed\n", old: true)
      put(File.join(d, "z"), "zed\n", old: true)
    }
  end

  # Names the destination holds already: some alike in everything, some with
  # another mode or time, and one file to send.
  private def settled_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      {s, d}.each do |side|
        {"same", "mode", "time"}.each { |name| put(File.join(side, name), "#{name}\n", old: true) }
        {"link", "link-time"}.each { |name| File.symlink("same", File.join(side, name)) }
        {"fifo", "fifo-time"}.each { |name| LibC.mkfifo(File.join(side, name), 0o644) }
        Process.run("touch", ["-h", "-d", "2020-01-01"] + {"link", "link-time", "fifo", "fifo-time"}.map { |name| File.join(side, name) }.to_a)
      end
      put(File.join(s, "sent"), old: true)
      File.chmod(File.join(d, "mode"), 0o600)
      Process.run("touch", ["-h", "-d", "2011-01-01"] + {"time", "link-time", "fifo-time"}.map { |name| File.join(d, name) }.to_a)
    }
  end

  # `--omit-dir-times` is on every shape here: without it stock names a
  # directory whose time a removal or a transfer moved (its `./` and `keep/`
  # lines), at a moment that depends on the second the run falls in (measured
  # at 27 and 29), which is a different matter from the names this spec is about.
  private def names_shape(label : String, words : Array(String), server : Array(String),
                          protocols : Array(Int32), setup : Proc(String, String, String, Nil),
                          sources : Array(String) = ["@SRC@/"], status : Int32 = 0,
                          omit : Bool = true) : Shape
    words = [*words, "--omit-dir-times"] if omit
    server = [*server, "-O"] if omit
    Shape.new("#{label} to a receiving server", setup, words, sources,
      ->(_x : String) { ServerArgv.parse(["--server", *server, ".", "dest"]).options },
      protocols: protocols, status: status, itemized: true, push_lines: true, links: false)
  end

  # The source tree the names come from: a file at the top and a symlink to it,
  # and, when `nested`, two directories with files in them. The destination is
  # made by each setup below.
  private def names_source(s : String, nested : Bool = true) : Nil
    if nested
      put(File.join(s, "f", "a"))
      put(File.join(s, "f", "g", "b"))
      put(File.join(s, "l1", "c"))
    end
    put(File.join(s, "top"))
    File.symlink("top", File.join(s, "sl"))
  end

  # The source's directories are dated 2020 and the destination's 2021, and the
  # destination holds `old/x` and `z`, which `--delete` removes.
  private def dated_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      names_source(s, nested: true)
      put(File.join(d, "old", "x"))
      put(File.join(d, "z"))
      source_dirs = [s, File.join(s, "f"), File.join(s, "f", "g"), File.join(s, "l1")]
      source_dirs.each { |dir| File.utime(Time.unix(1_577_836_800), Time.unix(1_577_836_800), dir) }
      [d, File.join(d, "old")].each { |dir| File.utime(Time.unix(1_609_459_200), Time.unix(1_609_459_200), dir) }
    }
  end

  private def absent_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      names_source(s)
      Dir.delete(d)
    }
  end

  # A destination that holds `f` already, and a `sl` that points elsewhere, so
  # `f/` is not named and `sl` is replaced.
  private def occupied_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      names_source(s)
      put(File.join(d, "f", "keep"), "old\n")
      File.symlink("elsewhere", File.join(d, "sl"))
    }
  end

  # A flat source, so that no directory of the source is also in the
  # destination: a removal inside a directory the source also holds changes
  # that directory's time, and stock's own `f/` and `./` lines then come and go
  # from run to run (measured at 29 and at 27 with a missing argument).
  private def deleting_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      names_source(s, nested: false)
      put(File.join(d, "zz", "z"))
      put(File.join(d, "rootgone"))
    }
  end

  # Missing arguments `gone/inner/keep` and `gone` name a file and a directory
  # the destination holds, so the removals are `gone/inner/keep`, `gone/inner/`
  # and `gone/`.
  private def missing_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      names_source(s, nested: false)
      put(File.join(d, "gone", "inner", "keep"), "k\n")
    }
  end

  private def setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      stamp = STAMP
      put(File.join(s, "fnew"), "new\n")
      put(File.join(s, "fsame"), "same\n")
      put(File.join(d, "fsame"), "same\n")
      put(File.join(s, "ftime"), "time\n")
      put(File.join(d, "ftime"), "time\n")
      File.utime(stamp, stamp, File.join(s, "fsame"))
      File.utime(stamp, stamp, File.join(d, "fsame"))
      File.utime(stamp, stamp, File.join(s, "ftime"))
      File.utime(stamp + 100.seconds, stamp + 100.seconds, File.join(d, "ftime"))
      put(File.join(s, "fsize"), "longer\n")
      put(File.join(d, "fsize"), "short\n")
      # One stamp on both sides: written at "now", the pair differs in time
      # whenever the clock ticks over between them.
      File.utime(stamp, stamp, File.join(s, "fsize"))
      File.utime(stamp, stamp, File.join(d, "fsize"))
      put(File.join(s, "fperm"), "perm\n")
      put(File.join(d, "fperm"), "perm\n")
      File.chmod(File.join(s, "fperm"), 0o755)
      File.utime(stamp, stamp, File.join(s, "fperm"))
      File.utime(stamp, stamp, File.join(d, "fperm"))
      File.symlink("tgt", File.join(s, "lnew"))
      File.symlink("tgt", File.join(s, "lsame"))
      File.symlink("tgt", File.join(d, "lsame"))
      File.symlink("tgt2", File.join(s, "lchg"))
      File.symlink("tgt", File.join(d, "lchg"))
      LibC.mkfifo(File.join(s, "ffo"), 0o644)
      Dir.mkdir_p(File.join(s, "dnew", "in"))
      put(File.join(s, "dnew", "in", "f"), "in\n")
      Dir.mkdir_p(File.join(s, "dsame"))
      Dir.mkdir_p(File.join(d, "dsame"))
      Dir.mkdir_p(File.join(s, "dperm"))
      Dir.mkdir_p(File.join(d, "dperm"))
      File.chmod(File.join(s, "dperm"), 0o700)
      File.chmod(File.join(d, "dperm"), 0o755)
      put(File.join(s, "ha"), "linked\n")
      File.link(File.join(s, "ha"), File.join(s, "hb"))
      File.link(File.join(s, "ha"), File.join(s, "hc"))
      put(File.join(d, "stale"), "stale\n")
      put(File.join(d, "gone", "deeper", "f"), "gone\n")
      put(File.join(d, "gone2", "f"), "gone\n")
    }
  end
end
