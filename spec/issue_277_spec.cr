require "./spec_helper"
require "./support/shape_runner"

# Issue 277: what a receiving server says for a name a non-empty directory holds,
# and for a name a list gives twice, against a stock rsync 3.5.0.
#
# A regular file, a symlink or a fifo whose name a non-empty directory holds is
# refused without `--delete` or `--force`. Under `-vv` it says "could not make
# way" and "cannot delete non-empty directory" (their order is measured by hand,
# see AGENTS.md; the lines here are compared as a set), and never "is uptodate". A name a list gives twice is said removed by the list's sort at
# `-vv`, with its position in the sorted list. The lines are compared as pushes
# to this port as the receiving server (the stock client prints them); a pulling
# client's `-vv` lines are not compared here, as this spec's client prints them
# in the itemized form.
class Issue277Test < Minitest::Test
  include ShapeRunner

  def test_a_refused_name_is_not_said_uptodate_and_is_said_as_stock_says_it
    run_shapes(refused_shapes)
  end

  def test_a_name_given_twice_is_said_removed_at_vv
    run_shapes(repeat_shapes)
  end

  # The lines are compared as a set: the root's `./` line falls in a different
  # place against stock (AGENTS.md, issue 272), and this shape is about the two
  # refusal lines and the absence of "is uptodate". Their order is measured by
  # hand (see AGENTS.md). Only the receiving server's lines are compared: a
  # pulling client's `-vv` lines carry the itemized form in this spec's client.
  private def refused_shapes : Array(Shape)
    list = [] of Shape
    list << Shape.new("a regular file where a non-empty directory is, -vv",
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "x"), "new\n")
        put(File.join(d, "x", "in", "y"))
      },
      ["-avv"], ["@SRC@/"], ->(_x : String) { base(verbose: 2) },
      protocols: [27, 29, 30, 31], itemized: true, push_lines: true, messages: true)

    list << Shape.new("a symlink where a non-empty directory is, -vv",
      ->(s : String, d : String, _x : String) {
        File.symlink("target", File.join(s, "x"))
        put(File.join(d, "x", "in", "y"))
      },
      ["-avv"], ["@SRC@/"], ->(_x : String) { base(verbose: 2) },
      protocols: [27, 29, 30, 31], itemized: true, push_lines: true, messages: true)

    list << Shape.new("a fifo where a non-empty directory is, -vv",
      ->(s : String, d : String, _x : String) {
        LibC.mkfifo(File.join(s, "x"), 0o644)
        put(File.join(d, "x", "in", "y"))
      },
      ["-avv"], ["@SRC@/"], ->(_x : String) { base(specials: true, verbose: 2) },
      protocols: [27, 29, 30, 31], itemized: true, push_lines: true, messages: true)

    list << Shape.new("a regular file where a non-empty directory is, with --delete and -vv",
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "x"), "new\n")
        put(File.join(d, "x", "in", "y"))
      },
      ["-avv", "--delete"], ["@SRC@/"], ->(_x : String) { base(verbose: 2, del: DeleteMode::Unspecified) },
      status: 0, protocols: [27, 31], itemized: true, push_lines: true, messages: true)
    list
  end

  # Stock's lines for a name given twice, in the order it prints them.
  private def repeat_shapes : Array(Shape)
    list = [] of Shape
    list << Shape.new("a directory given twice, -vv",
      ->(s : String, _d : String, _x : String) {
        put(File.join(s, "d", "f"))
        put(File.join(s, "d", "in", "g"))
      },
      ["-avv"], ["@SRC@/d", "@SRC@/d"], ->(_x : String) { base(verbose: 2) },
      status: 0, protocols: [27, 29, 30, 31], itemized: true, push_lines: true, messages: true, in_order: true)

    list << Shape.new("a file given twice, -vv",
      ->(s : String, _d : String, _x : String) { put(File.join(s, "f")) },
      ["-avv"], ["@SRC@/f", "@SRC@/f"], ->(_x : String) { base(verbose: 2) },
      status: 0, protocols: [27, 29, 30, 31], itemized: true, push_lines: true, messages: true, in_order: true)

    list << Shape.new("a directory given three times, -vv, below protocol 30",
      ->(s : String, _d : String, _x : String) {
        put(File.join(s, "d", "f"))
        put(File.join(s, "d", "in", "g"))
      },
      ["-avv"], ["@SRC@/d", "@SRC@/d", "@SRC@/d"], ->(_x : String) { base(verbose: 2) },
      status: 0, protocols: [27, 29], itemized: true, push_lines: true, messages: true, in_order: true)
    list
  end
end
