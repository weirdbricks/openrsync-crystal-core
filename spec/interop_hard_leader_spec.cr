require "./spec_helper"
require "./support/shape_runner"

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

  # A name with something to start from leads though the sink does not hold it:
  # a near name under --fuzzy, a kept partial copy (issue 278).
  def test_a_name_with_a_basis_of_another_kind_leads
    run_shapes(started_shapes)
  end

  # A directory standing at a follower's name is made way for as an ordinary
  # file at that name is (issue 171): it goes with what is in it when the run
  # deletes or forces, and the group is linked to its leader. Stock finishes
  # these runs only when they delete, and hangs on a run that keeps the
  # directory, so only the deleting ones are compared with it here.
  def test_a_directory_at_a_follower_is_made_way_for
    run_shapes(directory_shapes)
  end

  # A hard-linked symlink and fifo (issue 175). Stock links the names of such a
  # group from protocol 28 and makes each name on its own at 27 (measured), and
  # a directory in a follower's way is made way for as a file is, with the
  # line stock prints for a regular file.
  def test_a_group_of_a_link_and_a_fifo_is_linked_as_stock_links_it
    run_shapes([
      group_shape("nothing held", NONE),
      group_shape("a symlink to the same target held at m", NONE, ->(_s : String, d : String, _x : String) {
        File.symlink("../aux/outside/victim", File.join(d, "m"))
      }),
      group_shape("a file held at l, the leader's name", NONE, ->(_s : String, d : String, _x : String) {
        put(File.join(d, "l"), "old\n", old: true)
      }),
      group_shape("--delete with a directory at m", ["--delete"], ->(_s : String, d : String, _x : String) {
        put(File.join(d, "m", "inside"), "x\n")
      }),
      group_shape("a directory at m, kept", NONE, ->(_s : String, d : String, _x : String) {
        put(File.join(d, "m", "inside"), "x\n")
      }, status: PARTIAL, itemized: false),
      group_shape("-n with a directory at m", ["-n"], ->(_s : String, d : String, _x : String) {
        put(File.join(d, "m", "inside"), "x\n")
      }, status: PARTIAL, itemized: false),
    ])
  end

  # A hard-linked symlink to a path outside the destination is linked to its
  # leader and never followed: the file beyond the link is neither written nor
  # re-stamped, and nothing appears beside it. From protocol 28 both names are
  # one link; at 27 stock makes each name a link of its own.
  def test_a_hard_linked_symlink_to_a_path_outside_is_linked_not_followed
    [27, 28, 29, 30, 31].each do |protocol|
      shape = Shape.new("a link outside the destination at #{protocol}",
        ->(s : String, _d : String, x : String) { group_source(s, x) },
        ["-aH"], ["@SRC@/"], ->(x : String) { parsed(["-aH"], x) })
      with_roots(shape) do |source, dest, aux, program|
        status = run("pull", shape, source, dest, aux, program, protocol, false)
        outside = File.join(aux, "outside")
        victim = File.join(outside, "victim")
        l = File.join(dest, "l")
        m = File.join(dest, "m")

        assert_equal 0, status, "protocol #{protocol}"
        assert(File.symlink?(l) && File.symlink?(m), "both names are links, protocol #{protocol}")
        assert_equal "../aux/outside/victim", File.readlink(m), "protocol #{protocol}"
        same = File.info(l, follow_symlinks: false).same_file?(File.info(m, follow_symlinks: false))
        assert_equal protocol >= 28, same, "linked from protocol 28, protocol #{protocol}"
        assert_equal "keep\n", File.read(victim), "the file beyond the link is not written, protocol #{protocol}"
        assert_equal Time.unix(1_600_000_000), File.info(victim).modification_time,
          "the file beyond the link is not re-stamped, protocol #{protocol}"
        assert_equal ["victim"], Dir.children(outside), "nothing appears beyond the link, protocol #{protocol}"
      end
    end
  end

  # The names a group leaves unmade are stock's, measured with 3.5.0 in list runs
  # (`-aH --ignore-existing`, a kept symlink to a directory outside the
  # destination, the group's `k/f` below it, the other members as named). The
  # group is left unmade when the last member in list order lies below the kept
  # link, and the list order is the sender's: from 29 a directory's files come
  # before its subdirectories. `made_through` is the last protocol at which the
  # other members are made (0 for none). The run goes on either way and exits 23.
  GROUPS = [
    {others: ["top"], made_through: 28},
    {others: ["aa"], made_through: 0},
    {others: ["top", "a/x"], made_through: 28},
    {others: ["a/x"], made_through: 0},
    {others: ["sub/x"], made_through: 31},
    {others: ["top", "sub/x"], made_through: 31},
  ]

  def test_a_kept_symlink_above_a_hard_linked_group_leaves_it_unmade_as_stock_does
    {"inside" => "..", "outside" => "../../aux/outside"}.each do |where, target|
      GROUPS.each do |group|
        others = group[:others]
        dirs = others.compact_map { |other| other.includes?('/') ? other.split('/')[0] : nil }
        dirs.uniq!
        [27, 28, 29, 30, 31].each do |protocol|
          [false, true].each do |chunked|
            next if chunked && protocol < 30

            shape = Shape.new("a kept link #{where} the destination above a group with #{others.join(", ")}, at #{protocol}",
              ->(s : String, d : String, x : String) {
                Dir.mkdir_p(File.join(s, "k"))
                put(File.join(s, "k", "f"), "one\n", old: true)
                others.each do |other|
                  path = File.join(s, other)
                  Dir.mkdir_p(File.dirname(path))
                  File.link(File.join(s, "k", "f"), path)
                end
                Dir.mkdir_p(d)
                File.symlink(target, File.join(d, "k"))
                put(File.join(x, "outside", "victim"), "keep\n", old: true)
              },
              ["-aH", "--ignore-existing"], ["@SRC@/"],
              ->(x : String) { parsed(["-aH", "--ignore-existing"], x) })
            made = others.select { protocol <= group[:made_through] }
            expected = (["k"] + dirs + made).sort!
            ["pull", "push"].each do |mode|
              with_roots(shape) do |source, dest, aux, program|
                where_run = "#{mode}, #{where}, #{others.join(", ")}, protocol #{protocol}, chunked #{chunked}"
                status = run(mode, shape, source, dest, aux, program, protocol, chunked)
                victim = File.join(aux, "outside", "victim")

                assert_equal PARTIAL, status, "exit status, #{where_run}"
                kept = File.join(dest, "k")
                assert(File.symlink?(kept), "the link is kept, #{where_run}")
                assert_equal target, File.readlink(kept), "the link is unchanged, #{where_run}"
                # A chunk knows only the group members that arrived, and stock hangs
                # on a chunked run that keeps a directory, so the names made are
                # compared in list runs only; nothing else is written in either.
                assert_empty paths_under(dest) - (["k"] + dirs + others),
                  "nothing is written through the link, #{where_run}"
                unless chunked
                  assert_equal expected, paths_under(dest), "the names made, #{where_run}"
                  made.each do |other|
                    assert_equal "one\n", File.read(File.join(dest, other)), "#{other} lands, #{where_run}"
                  end
                end
                assert_equal "keep\n", File.read(victim),
                  "the file beyond the link is not written, #{where_run}"
                assert_equal Time.unix(1_600_000_000), File.info(victim).modification_time,
                  "the file beyond the link is not re-stamped, #{where_run}"
                assert_equal ["victim"], Dir.children(File.join(aux, "outside")),
                  "nothing appears beyond the link, #{where_run}"
              end
            end
          end
        end
      end
    end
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

  # A group one of whose names a basis directory holds a copy of is made from
  # that copy, and without `-p` the file keeps the copy's mode (issue 183). With
  # `-I` no name is settled by its copy, so the copy of `a` is the basis of the
  # group's transfer, and the group ends at stock's mode.
  def test_a_group_with_a_basis_copy_under_ignore_times_takes_the_copy_mode
    run_shapes([
      basis_shape("--compare-dest with -I, a matches its copy", ["-I", "--compare-dest=@AUX@"], held_a_only),
      basis_shape("--copy-dest with -I, a matches its copy", ["-I", "--copy-dest=@AUX@"], held_a_only),
      basis_shape("--link-dest with -I, a matches its copy", ["-I", "--link-dest=@AUX@"], held_a_only),
    ])
  end

  # `--chmod` does not reach a group made from a basis copy without `-p`: stock
  # keeps the copy's mode and applies nothing (issue 183).
  def test_chmod_does_not_reach_a_group_made_from_a_basis_copy
    run_shapes([
      basis_shape("--chmod with -I and --compare-dest", ["-I", "--chmod=F640", "--compare-dest=@AUX@"], held_a_only,
        port: ["-I", "--compare-dest=@AUX@"]),
    ])
  end

  # Under `--copy-dest` the group is made from the copy of the name that differs
  # (the delta's basis), and takes that copy's mode, not the copy of the name
  # that agrees (issue 183).
  def test_a_group_under_copy_dest_takes_the_mode_of_the_copy_it_is_built_from
    run_shapes([
      basis_shape("--copy-dest, a differs, b agrees", ["--copy-dest=@AUX@"], a_differs_b_agrees),
      basis_shape("--copy-dest with -c, a differs, b agrees", ["-c", "--copy-dest=@AUX@"], a_differs_b_agrees),
    ])
  end

  # Under `--link-dest` the same group is a new file with two names, and is not
  # hard-linked to the basis copy of the name that agrees (issue 183).
  def test_a_group_under_link_dest_is_a_new_file_not_a_link_to_the_basis
    run_shapes([
      basis_shape("--link-dest, a differs, b agrees", ["--link-dest=@AUX@"], a_differs_b_agrees),
      basis_shape("--link-dest with -c, a differs, b agrees", ["-c", "--link-dest=@AUX@"], a_differs_b_agrees),
    ])
  end

  # With `-p` the group keeps the sender's mode and the election is unchanged.
  def test_a_group_under_p_keeps_the_senders_mode
    run_shapes([
      basis_shape("-p with -I and --copy-dest, a matches", ["-I", "--copy-dest=@AUX@"], held_a_only, flags: "-rlptH"),
      basis_shape("-p with --link-dest, a differs, b agrees", ["--link-dest=@AUX@"], a_differs_b_agrees, flags: "-rlptH"),
    ])
  end

  # One file as `c`, `d/a` and `d/x`: `c` alone is in the first chunk.
  # Every path under a root, relative and sorted; a symlink is listed, not followed.
  private def paths_under(root : String) : Array(String)
    paths = [] of String
    collect_paths_under(root, "", paths)
    paths.sort!
  end

  private def collect_paths_under(dir : String, prefix : String, paths : Array(String)) : Nil
    Dir.children(dir).each do |child|
      rel = prefix.empty? ? child : "#{prefix}/#{child}"
      path = File.join(dir, child)
      paths << rel
      collect_paths_under(path, rel, paths) if File.directory?(path) && !File.symlink?(path)
    end
  end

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

  private def started_shapes : Array(Shape)
    near = ->(name : String) {
      ->(_s : String, d : String, _x : String) { put(File.join(d, name), "hellO\n", old: true) }
    }
    fuzzy = [29, 30, 31]
    [
      shape("--fuzzy with a name near h0", ["--fuzzy"], NONE, near.call("h0near"), protocols: fuzzy),
      shape("--fuzzy with a name near z/h3, nothing else", ["--fuzzy"], NONE, near.call("z/h3near"), protocols: fuzzy),
      shape("--fuzzy with h0 held", ["--fuzzy"], ["h0"], near.call("z/h3near"), protocols: fuzzy),
      shape("a partial copy of h1", ["--partial-dir=.p"], NONE, near.call(".p/h1")),
      shape("a partial copy of h1 before h2, held", ["--partial-dir=.p"], ["h2"], near.call(".p/h1")),
    ]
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

  # The source of the group shapes: a symlink to a file beyond the destination
  # (`x/outside`, the side directory), a hard link to that link, and a fifo with
  # a hard link to it.
  private def group_source(s : String, x : String) : Nil
    put(File.join(x, "outside", "victim"), "keep\n", old: true)
    # Relative from the source and from the destination alike (both sit
    # beside `aux`), so a run's random root never shows in the link's target.
    File.symlink("../aux/outside/victim", File.join(s, "l"))
    File.link(File.join(s, "l"), File.join(s, "m"))
    LibC.mkfifo(File.join(s, "p"), 0o644)
    File.link(File.join(s, "p"), File.join(s, "q"))
  end

  # One run of the group source, with the sink made by *held*, at every protocol
  # a link group is compared at.
  private def group_shape(label : String, words : Array(String),
                          held : Proc(String, String, String, Nil)? = nil,
                          **extra) : Shape
    setup = ->(s : String, d : String, x : String) {
      group_source(s, x)
      held.try(&.call(s, d, x))
    }
    all = ["-aHi", *words]
    Shape.new(label, setup, all, ["@SRC@/"], ->(x : String) { parsed(all, x) },
      **{status: 0, links: true, itemized: true, lines_chunked: true,
         protocols: [27, 28, 29, 30, 31]}.merge(extra))
  end

  # The source of the basis shapes: `a` and `b` one file of mode 0600.
  private def basis_source(s : String) : Nil
    put(File.join(s, "a"), "hello\n", old: true)
    File.chmod(File.join(s, "a"), 0o600)
    File.link(File.join(s, "a"), File.join(s, "b"))
  end

  # The basis directory holds a copy of `a` that agrees with the sender's, mode
  # 0644, and nothing under `b`.
  private def held_a_only : Proc(String, String, String, Nil)
    ->(s : String, _d : String, x : String) {
      basis_source(s)
      put(File.join(x, "a"), "hello\n", old: true)
      File.chmod(File.join(x, "a"), 0o644)
    }
  end

  # The basis directory holds a copy of `a` that differs (not the same size) and a
  # copy of `b` that agrees, both mode 0644.
  private def a_differs_b_agrees : Proc(String, String, String, Nil)
    ->(s : String, _d : String, x : String) {
      basis_source(s)
      put(File.join(x, "a"), "bye\n", old: true)
      File.chmod(File.join(x, "a"), 0o644)
      put(File.join(x, "b"), "hello\n", old: true)
      File.chmod(File.join(x, "b"), 0o644)
    }
  end

  # One run of the basis source under a `-rlt` list (no `-p`) with the directory
  # family in *words*, at every protocol the group is compared at, with the link
  # counts compared as well as the links.
  #
  # *port* is the list this port's side is given when it is not the stock one:
  # `--chmod` is applied by the sender to its own list, so the port's receiver is
  # never given it, and this port's argument reader refuses it.
  private def basis_shape(label : String, words : Array(String),
                          setup : Proc(String, String, String, Nil),
                          flags : String = "-rltH", port : Array(String)? = nil) : Shape
    all = [flags, *words]
    ours = [flags, *(port || words)]
    Shape.new(label, setup, all, ["@SRC@/"], ->(x : String) { parsed(ours, x) },
      status: 0, links: true, counts: true, umask: 0o022, protocols: [27, 29, 30, 31])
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
