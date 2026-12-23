require "./spec_helper"
require "./support/shape_runner"

# The transfer root, the directory the caller named as the destination, is a
# directory like the others: `rsync -a src/ dest/` gives `dest` the source's
# mode, time and (with `-g`) group, and counts a root it may not change as one
# failed entry. The `-i` report has a line for it (`.d..t...... ./`) and says
# what a link points at. Every shape is run stock-to-stock first, then with this
# port as the pulling client and as the receiving server, one list and a chunked
# one, at protocols 27, 30 and 31, and the destination's own mode, stamp and
# group (`root: true`), the tree under it and the status have to agree; a shape
# marked `itemized` compares the pulling client's lines with stock's as well.
class InteropTransferRootTest < Minitest::Test
  include ShapeRunner

  OLD         = Time.unix(1_500_000_000)
  SOURCE_TIME = Time.unix(1_000_000_000)

  def test_the_root_follows_stock
    run_shapes(root_shapes)
  end

  def test_the_report_follows_stock
    run_shapes(report_shapes)
  end

  # The options this port runs with are read from the same words stock is given,
  # as a receiving server would read them, so the two cannot drift apart.
  private def parsed(words : Array(String)) : Options
    # `-i` is the caller's `itemize_io` here, not an option of the run.
    expanded = words.map do |word|
      word.starts_with?("--") ? word : word.sub(/\A-a/, "-rlptgoD").delete('i')
    end
    ServerArgv.parse(["--server", *expanded, ".", "dest"]).options
  end

  private def shape(label : String, setup : Proc(String, String, String, Nil),
                    words : Array(String), sources : Array(String) = ["@SRC@/"],
                    **extra) : Shape
    Shape.new(label, setup, words, sources, ->(_x : String) { parsed(words) },
      **{status: 0, times: true, root: true}.merge(extra))
  end

  private def stamp(path : String, time : Time = OLD) : Nil
    File.utime(time, time, path)
  end

  # A source holding a file, a directory and a file in it, with a mode and a
  # stamp of its own; a destination with the old kind of both.
  private def tree_setup(source_mode : Int32 = 0o750, dest_mode : Int32 = 0o700,
                         more : Proc(String, String, String, Nil)? = nil) : Proc(String, String, String, Nil)
    ->(s : String, d : String, x : String) {
      put(File.join(s, "a"), "aaa\n")
      put(File.join(s, "sub", "b"), "bbb\n")
      File.chmod(s, source_mode)
      File.chmod(d, dest_mode)
      stamp(d)
      more.try(&.call(s, d, x))
    }
  end

  private def root_shapes : Array(Shape)
    list = [] of Shape
    plain = tree_setup

    list << shape("-a gives the root the source's mode and time", plain, ["-a"])
    list << shape("-rt gives the root the time and leaves the mode", plain, ["-rt"])
    list << shape("-rp gives the root the mode and leaves the time", plain, ["-rp"])
    list << shape("-a -O leaves the root's time", plain, ["-a", "-O"])
    list << shape("-a -n leaves the root alone", plain, ["-a", "-n"])
    list << shape("-rtE leaves the root's mode", plain, ["-rtE"])
    list << shape("--existing with the root there", plain, ["-a", "--existing"])
    list << shape("--ignore-existing with the root there", plain, ["-a", "--ignore-existing"])
    list << shape("an empty source", tree_setup(more: ->(s : String, _d : String, _x : String) {
      FileUtils.rm_rf(File.join(s, "a"))
      FileUtils.rm_rf(File.join(s, "sub"))
    }), ["-a"])
    list << shape("a source named without its slash leaves the root alone", plain, ["-a"],
      ["@SRC@"])
    list << shape("a single file leaves the root alone", plain, ["-a"], ["@SRC@/a"])
    list << shape("-d takes the root and what is directly in it", plain, ["-dpt"])
    list << shape("the first of two sources with a slash", two_sources, ["-a"],
      ["@SRC@/", "@SRC@2/"], single: false)
    list << shape("the second of two sources with a slash", two_sources, ["-a"],
      ["@SRC@2/", "@SRC@/"], single: false)
    list << shape("-R with the root named as ./", plain, ["-aR"], ["@SRC@/./"])
    list << shape("-R --no-implied-dirs with the root named as ./", plain,
      ["-aR", "--no-implied-dirs"], ["@SRC@/./"])
    list << shape("-R --no-implied-dirs leaves the implied parents and the root",
      plain, ["-aR", "--no-implied-dirs"], ["@SRC@/./sub/b"], single: false,
      protocols: [30, 31])
    list.concat(order_shapes)
    list.concat(link_root_shapes)
    list.concat(attribute_shapes)
    list
  end

  private def two_sources : Proc(String, String, String, Nil)
    tree_setup(more: ->(s : String, _d : String, _x : String) {
      second = "#{s}2"
      put(File.join(second, "q"), "qqq\n")
      File.chmod(second, 0o711)
      stamp(second, Time.unix(1_200_000_000))
    })
  end

  # The root's time is set after everything below it is created, renamed or
  # deleted, in every timing, and a read-only root is written into and left
  # with the mode it was sent.
  private def order_shapes : Array(Shape)
    setup = ->(s : String, d : String, _x : String) {
      put(File.join(s, "a"), "new\n")
      put(File.join(s, "sub", "b"), "bbb\n")
      File.chmod(s, 0o555)
      put(File.join(d, "a"), "old\n", old: true)
      put(File.join(d, "gone", "z"), "zzz\n", old: true)
      put(File.join(d, "stale"), "stale\n", old: true)
      stamp(d)
      File.chmod(d, 0o555)
    }
    list = [] of Shape
    ["", "--delete", "--delete-before", "--delete-during", "--delete-after",
     "--delete-delay", "--delay-updates", "--delete --delay-updates"].each do |extra|
      words = ["-a", *extra.split(' ').reject(&.empty?)]
      # Stock cannot delete inside a read-only directory below protocol 30, so
      # the deleting shapes only have to agree with it.
      list << shape("a read-only root with #{extra.empty? ? "no option" : extra}", setup, words,
        status: extra.empty? ? 0 : AGREE)
    end
    list
  end

  # A root that is a link to a directory is written through, because the
  # destination is the caller's to name.
  private def link_root_shapes : Array(Shape)
    through = ->(s : String, d : String, x : String) {
      tree_setup.call(s, d, x)
      Dir.delete(d)
      Dir.mkdir_p(x)
      File.chmod(x, 0o700)
      stamp(x)
      File.symlink(x, d)
    }
    # The shape's destination is the link; what it names is what is compared.
    [
      shape("a root that is a link to a directory", through, ["-a"]),
      shape("a root that is a link to a directory reports as a directory",
        through, ["-ai"], itemized: true, protocols: [30, 31]),
    ]
  end

  # The root's group, and its extended attributes, which `-X` replaces.
  private def attribute_shapes : Array(Shape)
    list = [] of Shape
    if gid = supplementary_group
      setup = tree_setup(more: ->(s : String, _d : String, _x : String) {
        chgrp(s, gid)
      })
      list << shape("-a gives the root the source's group", setup, ["-a"])
      list << shape("-rtg gives the root the source's group", setup, ["-rtg"])
      list << shape("without -g the root keeps its group", setup, ["-rtp"])
    end
    list
  end

  private def supplementary_group : UInt32?
    count = LibC.getgroups(0, nil)
    return if count <= 0

    groups = Array(UInt32).new(count, 0_u32)
    LibC.getgroups(count, groups.to_unsafe)
    primary = File.info("/proc/self").group_id.to_u32
    groups.find { |gid| gid != primary }
  end

  private def chgrp(path : String, gid : UInt32) : Nil
    raise File::Error.from_errno("chgrp", file: path) unless LibC.lchown(path, UInt32::MAX, gid).zero?
  end

  # What `-i` prints, which has to be stock's line for line (sorted): the root,
  # a link and where it points, a link that changed its target, one that
  # replaces a file, a directory made over, a special, a name with a control
  # byte, deletions and a dry run.
  private def report_shapes : Array(Shape)
    items = ->(s : String, d : String, x : String) {
      tree_setup.call(s, d, x)
      File.symlink("n", File.join(s, "l2"))
      File.symlink("/abs/target", File.join(s, "labs"))
      File.symlink("new", File.join(s, "l"))
      File.symlink("same", File.join(s, "ls"))
      File.symlink("old", File.join(d, "l"))
      File.symlink("same", File.join(d, "ls"))
      # One time for the links both sides hold, or a second that passes between
      # them puts a `t` in the line.
      Process.run("touch", ["-h", "-d", "2020-01-01"] + [s, d].flat_map { |side| [File.join(side, "l"), File.join(side, "ls")] })
      File.symlink("tgt", File.join(s, "lf"))
      put(File.join(d, "lf"), "was a file\n")
      put(File.join(s, "ld"), "was a directory\n")
      Dir.mkdir_p(File.join(d, "ld"))
      LibC.mkfifo(File.join(s, "ff"), 0o644)
      put(File.join(s, "ctl\u0001x"), "control\n")
      put(File.join(s, "nl\nx"), "newline\n")
      File.symlink("t\u0001\nu", File.join(s, "lctl"))
      File.symlink("v\xffw", File.join(s, "lraw"))
      put(File.join(d, "stale"), "stale\n")
      put(File.join(d, "gone", "z"), "zzz\n")
    }
    list = [] of Shape
    {
      ["-ai"]                                     => "-ai",
      ["-ai", "-n"]                               => "-ai with -n",
      ["-ai", "--delete"]                         => "-ai --delete",
      ["-ai", "--delete-after"]                   => "-ai --delete-after",
      ["-ai", "--delete", "-n"]                   => "-ai --delete -n",
      ["-a", "--out-format=%n"]                   => "--out-format=%n",
      ["-a", "--delete", "--out-format=%n"]       => "--delete with --out-format=%n",
      ["-a", "--delete", "--out-format=%i|%n|%L"] => "--delete with --out-format=%i|%n|%L",
    }.each do |words, label|
      list << shape("the lines of #{label}", items, words, itemized: true,
        protocols: [30, 31])
    end
    list << shape("the lines of -aD, specials", items, ["-aiD"], itemized: true,
      protocols: [30, 31])
    list
  end

  # A destination the user may write into and does not own cannot be given the
  # source's time: stock counts that as one failed entry (exit 23) and so does
  # this port, as the pulling client and as the receiving server. Nothing is
  # written to the directory, which is the sticky socket directory of a shared
  # `/tmp`, so the spec leaves it as it found it.
  def test_a_root_the_user_does_not_own_is_counted
    name = [".font-unix", ".X11-unix", ".ICE-unix", ".XIM-unix"].find do |candidate|
      path = File.join("/tmp", candidate)
      info = File.info?(path, follow_symlinks: false)
      info && info.directory? && info.owner_id != LibC.getuid.to_s &&
        File::Info.writable?(path)
    end
    return unless name

    shared = File.join("/tmp", name)
    before = File.info(shared).modification_time
    PROTOCOLS.each do |protocol|
      {"control", "pull", "push"}.each do |mode|
        root = File.join(Dir.tempdir, "openrsync-root-#{Random::Secure.hex(5)}")
        source = File.join(root, "source")
        program = File.join(root, "stand-in")
        begin
          Dir.mkdir_p(source)
          File.write(program, STAND_IN)
          File.chmod(program, 0o755)
          stamp(source, SOURCE_TIME)
          status = case mode
                   when "control"
                     stock(["--protocol=#{protocol}", "-rt", "#{source}/", "#{shared}/"])
                   when "push"
                     stock(["--protocol=#{protocol}", "-rt", "-e", program,
                            "--rsync-path=#{server_binary}", "#{source}/", "host:#{shared}/"])
                   else
                     pull(Options.new(recursive: true, preserve_times: true),
                       ["#{source}/"], shared, protocol, false)
                   end
          assert_equal PARTIAL, status, "#{mode} at protocol #{protocol}"
        ensure
          FileUtils.rm_rf(root)
        end
      end
    end
    assert_equal before, File.info(shared).modification_time
  end

  # A peer cannot have the transfer follow a link it planted: only the
  # destination the caller named is written through. A directory the sink holds
  # as a link to somewhere else is replaced by the real one, and what the link
  # pointed at is left as it was.
  def test_a_link_the_peer_could_have_made_is_not_followed
    PROTOCOLS.each do |protocol|
      root = File.join(Dir.tempdir, "openrsync-root-link-#{Random::Secure.hex(5)}")
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      outside = File.join(root, "outside")
      begin
        put(File.join(source, "sub", "f"), "f\n")
        File.chmod(File.join(source, "sub"), 0o750)
        stamp(File.join(source, "sub"), SOURCE_TIME)
        Dir.mkdir_p(dest)
        Dir.mkdir_p(outside)
        File.chmod(outside, 0o700)
        stamp(outside)
        File.symlink(outside, File.join(dest, "sub"))
        pull(parsed(["-a"]), ["#{source}/"], dest, protocol, false)

        info = File.info(outside)
        assert_equal 0o700, info.permissions.value & 0o7777, "protocol #{protocol}"
        assert_equal OLD.to_unix, info.modification_time.to_unix, "protocol #{protocol}"
        refute File.symlink?(File.join(dest, "sub")), "protocol #{protocol}"
        assert_equal 0o750, File.info(File.join(dest, "sub")).permissions.value & 0o7777
      ensure
        FileUtils.rm_rf(root)
      end
    end
  end

  # A hard-link follower's line names the leader it was linked to. Which member
  # of a group is the leader is not stock's choice (see AGENTS.md), so only the
  # shape of the lines is compared: every other name of the group follows the
  # one that was transferred.
  def test_a_hard_link_follower_names_its_leader
    root = File.join(Dir.tempdir, "openrsync-root-hl-#{Random::Secure.hex(5)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      put(File.join(source, "h2"), "h\n")
      File.link(File.join(source, "h2"), File.join(source, "h1"))
      File.link(File.join(source, "h2"), File.join(source, "h0"))
      Dir.mkdir_p(dest)
      @report = IO::Memory.new
      pull(parsed(["-aH"]), ["#{source}/"], dest, 31, false)

      lines = @report.to_s.lines.map(&.chomp)
      leader = lines.find!(&.starts_with?(">f+++++++++ h")).split(' ').last
      followers = lines.select(&.starts_with?("hf+++++++++ "))
      assert_equal 2, followers.size, lines.inspect
      followers.each { |line| assert line.ends_with?(" => #{leader}"), lines.inspect }
    ensure
      FileUtils.rm_rf(root)
    end
  end
end
