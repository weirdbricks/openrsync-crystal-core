require "./spec_helper"
require "./interop_local_errors_spec"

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
    # `-av --delete` belongs here too, but below 30 stock's -v also names the
    # directories (`./`, `sub/`), which this port's server leaves out (#203):
    # it joins this list with that fix.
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
