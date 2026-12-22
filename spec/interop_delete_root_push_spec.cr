require "./spec_helper"
require "./support/shape_runner"

# The receiving side of a push with incremental recursion, and with one list,
# against a stock rsync 3.5.0 client (issue 245). A directory's own line
# compares its time, and a removal in it moves that time, so the line has to
# be taken before the removal and printed after it, where stock prints it: the
# root's line comes after its `*deleting` lines, and before its files. A
# `--delete-delay` push holds its removals until the transfer's data is in,
# and sets each directory's time and mode after them.
#
# The root's own lines are compared in the order they came. A subdirectory's
# lines are compared sorted: stock's order between a subdirectory's removal and
# the root's files is a race between its generator and the sender (measured: the
# removal comes first in four or five runs of six), so only the set of lines and
# the trees are the same.
class InteropDeleteRootPushTest < Minitest::Test
  include ShapeRunner

  # The stamp the source's directories get (see ShapeRunner#stamp_directories).
  SOURCE_STAMP = Time.unix(1_000_000_000)

  # A stamp for a destination directory that the run has to set.
  OTHER_STAMP = Time.unix(1_200_000_000)

  TIMINGS = ["--delete", "--delete-before", "--delete-during", "--delete-delay", "--delete-after"]

  # Stock removes a directory's names as it reaches the directory, so with one
  # list a `--delete-during` removal comes first, and the port's comes last (the
  # pull divergence in AGENTS.md, which a push with one list shares). Those
  # shapes compare the lines sorted; the others compare them in order.
  def test_the_root_is_compared_before_its_names_are_removed
    list = [] of Shape
    %w[--delete-before --delete-after --delete-delay].each do |timing|
      list << shape("root time differs with #{timing}", timing, root_differs_setup, in_order: true)
      list << shape("root time matches with #{timing}", timing, root_matches_setup, in_order: true)
    end
    %w[--delete --delete-during].each do |timing|
      list << shape("root time differs with #{timing}", timing, root_differs_setup, in_order: true, single: false)
      list << shape("root time matches with #{timing}", timing, root_matches_setup, in_order: true, single: false)
      list << shape("root time differs with #{timing}, one list", timing, root_differs_setup)
      list << shape("root time matches with #{timing}, one list", timing, root_matches_setup)
    end
    run_shapes(list)
  end

  def test_a_subdirectory_with_its_own_names_keeps_its_lines_and_removals
    list = [] of Shape
    TIMINGS.each do |timing|
      list << shape("subdirectory time differs with #{timing}", timing, sub_differs_setup)
      list << shape("subdirectory time matches with #{timing}", timing, sub_matches_setup)
    end
    run_shapes(list)
  end

  def test_read_only_directories_are_removed_from_and_stamped_after
    list = [] of Shape
    %w[--delete-delay --delete-during].each do |timing|
      list << shape("read-only directories with #{timing}", timing, read_only_setup)
    end
    run_shapes(list)
  end

  private def shape(label : String, timing : String, setup : Proc(String, String, String, Nil),
                    in_order : Bool = false, single : Bool = true) : Shape
    Shape.new("#{label} removes as stock does", setup, ["-a", "-i", timing], ["@SRC@/"],
      ->(_x : String) { ServerArgv.parse(["--server", "-rlptgoD", timing, ".", "dest"]).options },
      status: 0, itemized: true, push_lines: true, times: true, root: true,
      in_order: in_order, single: single)
  end

  # The root holds one extraneous name and its time differs from the source's.
  private def root_differs_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      put(File.join(s, "f"), "new\n")
      put(File.join(s, "sub", "g"), "gee\n")
      put(File.join(d, "z"), "zed\n")
      File.utime(OTHER_STAMP, OTHER_STAMP, d)
    }
  end

  # The same, with the root's time already the source's.
  private def root_matches_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      put(File.join(s, "f"), "new\n")
      put(File.join(s, "sub", "g"), "gee\n")
      put(File.join(d, "z"), "zed\n")
      File.utime(SOURCE_STAMP, SOURCE_STAMP, d)
    }
  end

  # A subdirectory with the same file and an extraneous name in it. Its time
  # differs (the first shape) or matches (the second), and the root's matches,
  # so the subdirectory's own line is the one that moves.
  private def sub_differs_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      sub_fixture(s, d)
      File.utime(OTHER_STAMP, OTHER_STAMP, File.join(d, "sub"))
    }
  end

  private def sub_matches_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      sub_fixture(s, d)
      File.utime(SOURCE_STAMP, SOURCE_STAMP, File.join(d, "sub"))
    }
  end

  private def sub_fixture(s : String, d : String) : Nil
    put(File.join(s, "f"), "new\n")
    put(File.join(s, "sub", "g"), "gee\n")
    put(File.join(d, "sub", "g"), "gee\n")
    put(File.join(d, "sub", "z2"), "zed\n")
    put(File.join(d, "z"), "zed\n")
    File.utime(SOURCE_STAMP, SOURCE_STAMP, File.join(s, "sub", "g"))
    File.utime(SOURCE_STAMP, SOURCE_STAMP, File.join(d, "sub", "g"))
    File.utime(SOURCE_STAMP, SOURCE_STAMP, d)
  end

  # Read-only directories that hold a name to remove: the source's root and
  # subdirectory are read-only, so the destination's final modes are too, and
  # the removals have to happen while they are still writable.
  private def read_only_setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      put(File.join(s, "f"), "new\n")
      put(File.join(s, "sub", "g"), "gee\n")
      put(File.join(d, "sub", "g"), "gee\n")
      put(File.join(d, "sub", "z2"), "zed\n")
      put(File.join(d, "z"), "zed\n")
      File.utime(SOURCE_STAMP, SOURCE_STAMP, File.join(s, "sub", "g"))
      File.utime(SOURCE_STAMP, SOURCE_STAMP, File.join(d, "sub", "g"))
      File.utime(OTHER_STAMP, OTHER_STAMP, File.join(d, "sub"))
      File.utime(OTHER_STAMP, OTHER_STAMP, d)
      File.chmod(File.join(d, "sub"), 0o555)
      File.chmod(File.join(s, "sub"), 0o555)
      File.chmod(s, 0o555)
    }
  end
end
