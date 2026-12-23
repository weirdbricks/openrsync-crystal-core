require "./spec_helper"
require "./support/shape_runner"

# A basis copy that agrees with the source in size and stamp but not in
# content or mode (issue 280), against a stock rsync 3.5.0. What the destination
# ends up with depends on what it already holds at the name. Stock copies the
# basis copy (and says `cf...p.....` for it) when the destination holds nothing
# there, a symlink, a fifo or an empty directory; it transfers the source when
# the destination holds a regular file the quick check refuses; and it keeps a
# destination copy the quick check accepts. `--link-dest` links a basis copy that
# agrees in every attribute, whatever the destination holds. The tree, the
# status and the pulling client's `-i` lines have to be stock's, with this port
# as the pulling client and as the receiving server.
#
# `--compare-dest` with a basis copy of another mode is not here: stock copies
# that copy into an absent name where this port transfers the source, which is
# stock's own fault (see AGENTS.md, "An alternate basis directory is read").
class InteropBasisQuickTest < Minitest::Test
  include ShapeRunner

  ALL   = [27, 29, 30, 31]
  STAMP = 1_000_000_000
  NONE  = [] of String

  # The basis copy holds other bytes of the same size and stamp, with another mode.
  OTHER_BASIS = "echo 1ne > @L@/a; touch -d @1000000000 @L@/a; chmod 0600 @L@/a"

  def test_the_destination_holds_nothing_or_a_non_file
    run_shapes([
      quick("nothing held, --link-dest", BaseMode::Link, "rm @T@/a; " + OTHER_BASIS),
      quick("nothing held, --copy-dest", BaseMode::Copy, "rm @T@/a; " + OTHER_BASIS),
      quick("a symlink held, --link-dest", BaseMode::Link, "rm @T@/a; ln -s ../aux/a @T@/a; " + OTHER_BASIS),
      quick("a symlink held, --copy-dest", BaseMode::Copy, "rm @T@/a; ln -s ../aux/a @T@/a; " + OTHER_BASIS),
      quick("a fifo held, --copy-dest", BaseMode::Copy, "rm @T@/a; mkfifo @T@/a; " + OTHER_BASIS),
      quick("an empty directory held, --link-dest", BaseMode::Link, "rm @T@/a; mkdir @T@/a; " + OTHER_BASIS),
    ])
  end

  def test_the_destination_holds_a_regular_file_the_quick_check_refuses
    run_shapes([
      quick("another size held, --link-dest", BaseMode::Link, OTHER_BASIS + "; echo xx > @T@/a"),
      quick("another size held, --copy-dest", BaseMode::Copy, OTHER_BASIS + "; echo xx > @T@/a"),
      quick("another stamp held, --link-dest", BaseMode::Link,
        OTHER_BASIS + "; echo 2ne > @T@/a; touch -d @1100000000 @T@/a"),
      quick("another stamp held, --copy-dest", BaseMode::Copy,
        OTHER_BASIS + "; echo 2ne > @T@/a; touch -d @1100000000 @T@/a"),
      quick("the same size and stamp held, --copy-dest", BaseMode::Copy,
        OTHER_BASIS + "; echo 2ne > @T@/a"),
      quick("the same size and stamp held, --compare-dest", BaseMode::Compare,
        OTHER_BASIS + "; echo 2ne > @T@/a"),
    ])
  end

  def test_a_second_directory_whose_copy_is_the_same_file_wins
    run_shapes([
      quick("a second directory is the same file, --link-dest", BaseMode::Link,
        OTHER_BASIS + "; mkdir -p @L@/../l2; echo one > @L@/../l2/a; touch -d @1000000000 @L@/../l2/a",
        second: true),
      quick("a second directory is the same file, --copy-dest", BaseMode::Copy,
        OTHER_BASIS + "; mkdir -p @L@/../l2; echo one > @L@/../l2/a; touch -d @1000000000 @L@/../l2/a",
        second: true),
    ])
  end

  private def quick(label : String, mode : BaseMode, change : String,
                    second : Bool = false) : Shape
    option = {BaseMode::Link => "--link-dest", BaseMode::Copy => "--copy-dest",
              BaseMode::Compare => "--compare-dest"}[mode]
    all = ["-a", "-i", "#{option}=@AUX@", *(second ? ["#{option}=@AUX@/../l2"] : NONE)]
    # A second directory is a second `--link-dest`, which stock refuses below
    # protocol 29.
    protocols = second ? [29, 30, 31] : ALL
    setup = ->(s : String, d : String, x : String) {
      stamp = Time.unix(STAMP)
      [File.join(s, "a"), File.join(d, "a"), File.join(x, "a")].each do |path|
        Dir.mkdir_p(File.dirname(path))
        File.write(path, "one\n")
        File.utime(stamp, stamp, path)
      end
      command = change.gsub("@S@", s).gsub("@T@", d).gsub("@L@", x)
      assert Process.run("sh", ["-c", command], output: Process::Redirect::Close,
        error: Process::Redirect::Close).success?, "#{label}: #{command}"
      [s, d].each { |root| File.utime(stamp, stamp, root) }
    }
    chosen = ->(x : String) {
      Options.new(recursive: true, preserve_times: true, preserve_perms: true,
        preserve_links: true, basedir: second ? [x, File.join(x, "..", "l2")] : [x],
        alt_base_mode: mode)
    }
    Shape.new(label, setup, all, ["@SRC@/"], chosen, status: 0, links: true, counts: true,
      itemized: true, protocols: protocols, chunked: false)
  end
end
