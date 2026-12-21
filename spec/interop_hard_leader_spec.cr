require "./spec_helper"
require "./interop_local_errors_spec"

# Which name of a hard-link group is transferred (issue 58), against a stock
# rsync 3.5.0. Stock links a group to the first name the destination already
# holds, in list order, and transfers the group's last name when it holds none,
# whatever the sender called the leader. The tree (which names share a file),
# the status and, for a pulling client, the `-i` lines have to be stock's.
class InteropHardLeaderTest < Minitest::Test
  include ShapeRunner

  NONE = [] of String

  def test_a_group_is_linked_to_the_name_the_sink_holds
    run_shapes(held_shapes)
  end

  def test_the_options_that_change_what_is_held
    run_shapes(option_shapes)
  end

  # A directory standing at a follower's name is made way for as an ordinary
  # file at that name is (issue 171): it goes with what is in it when the run
  # deletes or forces, and the group is linked to its leader. Stock finishes
  # these runs only when they delete, and hangs on a run that keeps the
  # directory, so only the deleting ones are compared with it here.
  def test_a_directory_at_a_follower_is_made_way_for
    run_shapes(directory_shapes)
  end

  # A name whose group arrives in a later chunk is no follower when it is left
  # alone, and the links made at the end must still leave it alone.
  def test_a_name_an_option_keeps_is_not_linked_over_later
    run_shapes([
      apart("-u, a newer name", ["-u"], "newer\n", 1_900_000_000),
      apart("--ignore-existing, a held name", ["--ignore-existing"], "other\n", 1_000_000_000),
      apart("--existing, a name not held", ["--existing"], nil, 0),
    ])
  end

  # An append leaves a file that is long enough as it is, and such a file is no
  # copy of its group: nothing is linked to it and it is linked to nothing
  # (issue 75).
  def test_a_file_an_append_leaves_alone_is_not_in_its_group
    list = [] of Shape
    [["--append"], ["--append-verify"], ["--append", "-c"]].each do |words|
      {"h0", "h2", "z/h3"}.each do |name|
        {"longer" => "other text\n", "as long" => "other\n"}.each do |what, text|
          list << shape("#{words.join(' ')} with #{name} held, #{what}", words, NONE,
            ->(_s : String, d : String, _x : String) { put(File.join(d, name), text) },
            lines_chunked: false)
        end
      end
      list << shape("#{words.join(' ')} with h1 held as it is", words, ["h1"])
    end
    run_shapes(list)
  end

  # One file as `c`, `d/a` and `d/x`: `c` alone is in the first chunk.
  private def apart(label : String, words : Array(String), held : String?, stamp : Int32) : Shape
    shape(label, words, NONE, ->(s : String, d : String, _x : String) {
      FileUtils.rm_rf(s)
      Dir.mkdir_p(File.join(s, "d"))
      put(File.join(s, "c"), "hello\n", old: true)
      File.link(File.join(s, "c"), File.join(s, "d", "a"))
      File.link(File.join(s, "c"), File.join(s, "d", "x"))
      Dir.mkdir_p(File.join(d, "d"))
      if held
        put(File.join(d, "c"), held)
        File.utime(Time.unix(stamp), Time.unix(stamp), File.join(d, "c"))
      else
        put(File.join(d, "d", "a"), "stale\n", old: true)
      end
      # The two sides are made one after the other, and stock's pair and ours at
      # another moment, so a directory's time is only the same when it is set.
      {s, File.join(s, "d"), d, File.join(d, "d")}.each do |dir|
        File.utime(Time.unix(1_600_000_000), Time.unix(1_600_000_000), dir)
      end
    })
  end

  private def parsed(words : Array(String), aux : String) : Options
    expanded = words.map do |word|
      word.starts_with?("--") ? word.gsub("@AUX@", aux) : word.sub(/\A-a/, "-rlptgoD").delete('i')
    end
    ServerArgv.parse(["--server", *expanded, ".", "dest"]).options
  end

  # The source: one file under h0, h1, h2 and z/h3.
  private def source(s : String) : Nil
    put(File.join(s, "h0"), "hello\n", old: true)
    File.link(File.join(s, "h0"), File.join(s, "h1"))
    File.link(File.join(s, "h0"), File.join(s, "h2"))
    Dir.mkdir_p(File.join(s, "z"))
    File.link(File.join(s, "h0"), File.join(s, "z", "h3"))
  end

  private def shape(label : String, words : Array(String), held : Array(String) = NONE,
                    more : Proc(String, String, String, Nil)? = nil, **extra) : Shape
    setup = ->(s : String, d : String, x : String) {
      source(s)
      held.each { |name| put(File.join(d, name), "hello\n", old: true) }
      more.try(&.call(s, d, x))
      # The two sides are made one after the other, and stock's pair and ours at
      # another moment, so a directory's time is only the same when it is set:
      # otherwise `./` or a directory shows up as a time change whenever the
      # clock ticked over in between.
      [s, d].each do |root|
        (Dir.glob("#{root}/**/*").select { |path| File.directory?(path) } << root).each do |dir|
          File.utime(Time.unix(1_600_000_000), Time.unix(1_600_000_000), dir)
        end
      end
    }
    all = ["-aHi", *words]
    # A chunked list only knows the names that have arrived: a group the sink
    # holds nothing of in the first chunk (or only its last name) is led by the
    # last name known there, where stock, which has the next chunk already, takes
    # the last name of all. The trees agree and the lines do not.
    lines = held.empty? ? !more.nil? : held.any? { |name| name != "z/h3" }
    Shape.new(label, setup, all, ["@SRC@/"], ->(x : String) { parsed(all, x) },
      **{status: 0, links: true, itemized: true, lines_chunked: lines}.merge(extra))
  end

  private def held_shapes : Array(Shape)
    list = [] of Shape
    list << shape("nothing held", NONE)
    ["h0", "h1", "h2", "z/h3"].each do |name|
      list << shape("only #{name} held", NONE, [name])
    end
    list << shape("h0 and h2 held, not linked", NONE, ["h0", "h2"])
    list << shape("h1, h2 and z/h3 held", NONE, ["h1", "h2", "z/h3"])
    list << shape("h0 and h1 held and linked", NONE, NONE,
      ->(_s : String, d : String, _x : String) {
        put(File.join(d, "h0"), "hello\n", old: true)
        File.link(File.join(d, "h0"), File.join(d, "h1"))
      })
    list << shape("all held and linked", NONE, NONE,
      ->(_s : String, d : String, _x : String) {
        put(File.join(d, "h0"), "hello\n", old: true)
        {"h1", "h2"}.each { |name| File.link(File.join(d, "h0"), File.join(d, name)) }
        Dir.mkdir_p(File.join(d, "z"))
        File.link(File.join(d, "h0"), File.join(d, "z", "h3"))
      })
    list << shape("a held name that differs", NONE, NONE,
      ->(_s : String, d : String, _x : String) {
        put(File.join(d, "h1"), "stale\n", old: true)
        File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), File.join(d, "h1"))
      })
    list << shape("a held name that differs, another that is right", NONE, ["h2"],
      ->(_s : String, d : String, _x : String) {
        put(File.join(d, "h0"), "other content\n", old: true)
      })
    list << shape("a symlink and a directory in the way", NONE, ["h2"],
      ->(_s : String, d : String, _x : String) {
        File.symlink("nowhere", File.join(d, "h0"))
        Dir.mkdir_p(File.join(d, "h1"))
      })
    spanning = ->(s : String, _d : String, _x : String) {
      FileUtils.rm_rf(s)
      Dir.mkdir_p(File.join(s, "a"))
      Dir.mkdir_p(File.join(s, "b"))
      put(File.join(s, "b", "y"), "hello\n", old: true)
      File.link(File.join(s, "b", "y"), File.join(s, "a", "x"))
      File.link(File.join(s, "b", "y"), File.join(s, "top"))
      File.link(File.join(s, "b", "y"), File.join(s, "b", "w"))
    }
    {NONE, ["a/x"], ["a/x", "top"], ["b/y"], ["top"]}.each do |held|
      list << shape("a group over directories, held #{held.inspect}", NONE, held, spanning,
        lines_chunked: false)
    end
    list
  end

  private def directory_shapes : Array(Shape)
    list = [] of Shape
    dir_at_h1 = ->(_s : String, d : String, _x : String) { put(File.join(d, "h1", "x"), "x\n") }
    dirs_at_h1_h2 = ->(_s : String, d : String, _x : String) {
      put(File.join(d, "h1", "x"), "x\n")
      put(File.join(d, "h2", "y"), "y\n")
    }
    {
      ["--delete"], ["--force"], ["--delete-before"], ["--delete-during"],
      ["--delete-delay"], ["--delete-after"],
    }.each do |words|
      list << shape("#{words.join(' ')} with a directory at h1", words, NONE, dir_at_h1,
        lines_chunked: false)
    end
    # A dry run's lines differ from stock's in how it names the deletion and the
    # link over the directory (stock names the deletion twice and prints `hf.stp`),
    # so only the tree and the status of this run are compared.
    list << shape("-n --delete with a directory at h1", ["-n", "--delete"], NONE, dir_at_h1,
      lines_chunked: false, itemized: false)
    list << shape("--delete with directories at h1 and h2", ["--delete"], NONE, dirs_at_h1_h2,
      lines_chunked: false)
    list << shape("--delete with a directory at h1 and z/h3 held", ["--delete"], ["z/h3"], dir_at_h1,
      lines_chunked: false)
    list
  end

  private def option_shapes : Array(Shape)
    list = [] of Shape
    {
      "--existing"        => {["--existing"], ["h1"]},
      "--ignore-existing" => {["--ignore-existing"], ["h1"]},
      "--inplace"         => {["--inplace"], ["h1"]},
      "--delay-updates"   => {["--delay-updates"], ["h1"]},
      "--backup"          => {["--backup"], ["h1"]},
      "-c"                => {["-c"], ["h1"]},
      "-n"                => {["-n"], ["h1"]},
      "-u"                => {["-u"], ["h1"]},
    }.each do |label, (words, held)|
      list << shape("#{label} with #{held.first} held", words, held,
        lines_chunked: !label.in?("--ignore-existing", "-u"))
      list << shape("#{label} with nothing held", words)
    end
    list << shape("-c with a held name of another time", ["-c"], NONE, ->(_s : String, d : String, _x : String) {
      put(File.join(d, "h1"), "hello\n")
    })
    list << shape("--update with a newer held name", ["-u"], NONE, ->(_s : String, d : String, _x : String) {
      put(File.join(d, "h1"), "newer\n")
    }, lines_chunked: false)
    list << shape("--backup with a stale first name", ["--backup"], ["h1"], ->(_s : String, d : String, _x : String) {
      put(File.join(d, "h0"), "xx\n")
    })
    # Stock itself hangs on a chunked `--compare-dest -H`.
    {"--link-dest", "--copy-dest", "--compare-dest"}.each do |option|
      chunked = option != "--compare-dest"
      list << shape("#{option} holding h1", ["#{option}=@AUX@"], NONE,
        ->(_s : String, _d : String, x : String) { put(File.join(x, "h1"), "hello\n", old: true) },
        chunked: chunked)
      list << shape("#{option} holding h0 and h2", ["#{option}=@AUX@"], NONE,
        ->(_s : String, _d : String, x : String) {
          put(File.join(x, "h0"), "hello\n", old: true)
          put(File.join(x, "h2"), "hello\n", old: true)
        }, chunked: chunked,
        # Stock calls a name only a `--copy-dest` holds an existing one in the line
        # of a link over it (`hf          h2 => h0`), which this port does not.
        itemized: option != "--copy-dest")
    end
    list
  end
end
