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
