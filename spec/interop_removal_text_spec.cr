require "./spec_helper"
require "file_utils"
require "./support/shape_runner"

# The text of a failed removal and of a failed scan, against a *stock rsync
# 3.5.0*: a name a removal could not make goes as stock writes it, relative to
# the destination and unquoted (`delete_file: unlink(gone/y) failed`), and a
# name in a directory the scan cannot search is `readlink_stat("PATH")`. The
# lines are compared as stock-to-stock and this port's pulling client and
# receiving server, at protocols 27, 29, 30 and 31 (issue 256).
#
# The lines are sorted before they are compared (the order of a removal's line
# against the transfer's is a separate matter, see AGENTS.md), and a path below
# the run's root is written as ROOT on both sides.
class InteropRemovalTextTest < Minitest::Test
  include ShapeRunner

  PROTOCOLS_WITH_29 = [27, 29, 30, 31]

  def test_a_failed_removal_is_named_as_stock_names_it
    run_shapes(removal_shapes)
  end

  def test_a_name_the_scan_cannot_look_at_is_reported_as_stock_reports_it
    run_shapes(scan_shapes)
  end

  private def removal_shapes : Array(Shape)
    list = [] of Shape
    [false, true].each do |pushing|
      list << Shape.new("a file in a read-only directory the source does not have, deleted, itemized",
        ->(s : String, d : String, _x : String) {
          put(File.join(s, "keep"), "keep\n", old: true)
          put(File.join(d, "keep"), "keep\n", old: true)
          put(File.join(d, "gone", "y"))
          File.chmod(File.join(d, "gone"), 0o555)
        },
        ["-rli", "--delete", "--super"], ["@SRC@/"],
        ->(_x : String) { base(preserve_times: false, del: DeleteMode::Unspecified, super_user: true) },
        protocols: PROTOCOLS_WITH_29, itemized: true, messages: true, push_lines: pushing)

      list << Shape.new("names of every kind in a read-only directory, deleted, itemized",
        ->(s : String, d : String, _x : String) {
          put(File.join(s, "keep"), "keep\n", old: true)
          put(File.join(d, "keep"), "keep\n", old: true)
          put(File.join(d, "gone", "sp ace"))
          put(File.join(d, "gone", "q\"x"))
          put(File.join(d, "gone", "back\\slash"))
          put(File.join(d, "gone", "nl\nx"))
          put(File.join(d, "gone", "bad\xffbyte"))
          put(File.join(d, "gone", "tab\tx"))
          put(File.join(d, "gone", "ctl\x01x"))
          File.symlink("target", File.join(d, "gone", "ln"))
          LibC.mkfifo(File.join(d, "gone", "ff"), 0o644)
          Dir.mkdir_p(File.join(d, "gone", "sub"))
          File.chmod(File.join(d, "gone"), 0o555)
        },
        ["-rlDi", "--delete", "--super"], ["@SRC@/"],
        ->(_x : String) { base(preserve_times: false, specials: true, del: DeleteMode::Unspecified, super_user: true) },
        protocols: PROTOCOLS_WITH_29, itemized: true, messages: true, push_lines: pushing)

      # A named argument the source does not have is removed as a deletion of
      # the sink's own name (`--delete-missing-args`), and its removal is
      # refused like any other.
      list << Shape.new("a missing argument that is a file in a read-only directory, deleted, itemized",
        ->(s : String, d : String, _x : String) {
          put(File.join(s, "keep"), "keep\n", old: true)
          put(File.join(d, "keep"), "keep\n", old: true)
          put(File.join(d, "miss"))
          File.chmod(d, 0o555)
        },
        ["-rli", "--delete-missing-args", "--super"], ["@SRC@/keep", "@SRC@/miss"],
        ->(_x : String) { base(preserve_times: false, preserve_perms: false, delete_missing_args: true, super_user: true) },
        protocols: PROTOCOLS_WITH_29, itemized: true, messages: true, push_lines: pushing)

      list << Shape.new("a regular file in a read-only directory, deleted with a backup, itemized",
        ->(s : String, d : String, _x : String) {
          put(File.join(s, "keep"), "keep\n", old: true)
          put(File.join(d, "keep"), "keep\n", old: true)
          put(File.join(d, "gone", "y"))
          File.chmod(File.join(d, "gone"), 0o555)
        },
        ["-rli", "--delete", "-b", "--super"], ["@SRC@/"],
        ->(_x : String) { base(preserve_times: false, del: DeleteMode::Unspecified, backup: true, super_user: true) },
        protocols: PROTOCOLS_WITH_29, itemized: true, messages: true, push_lines: pushing)
    end
    list
  end

  private def scan_shapes : Array(Shape)
    list = [] of Shape
    [false, true].each do |pushing|
      # `d/a` is in the source, so its line is the one `recv_generator` says;
      # `d/x` is not, so its line is the `readlink_stat` one.
      list << Shape.new("a directory that cannot be searched, with a name the source does not have, deleted, itemized",
        ->(s : String, d : String, _x : String) {
          put(File.join(s, "d", "a"), "a\n")
          put(File.join(d, "d", "a"), "a\n")
          put(File.join(d, "d", "x"))
          File.chmod(File.join(d, "d"), 0o600)
        },
        ["-rli", "--delete"], ["@SRC@/"],
        ->(_x : String) { base(preserve_times: false, preserve_perms: false, del: DeleteMode::Unspecified) },
        status: AGREE, protocols: PROTOCOLS_WITH_29, itemized: true, messages: true, push_lines: pushing)
    end
    list
  end
end
