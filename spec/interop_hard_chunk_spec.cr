require "./spec_helper"
require "./support/shape_runner"

# The receiving side of a chunked list under `-H` (issue 278), against a stock
# rsync 3.5.0. Stock reads the first part of the list before it acts on any of
# it: a removal in an early directory waits for an I/O error that a later one
# reports, and a hard-link group is elected over the names the list brought in
# together, so a name the sink holds in a later directory leads its group. The
# tree, the status and the removals have to be stock's, in both directions.
class InteropHardChunkTest < Minitest::Test
  include ShapeRunner

  def test_a_removal_waits_for_an_io_error_in_a_later_directory
    run_shapes(dangling_shapes)
  end

  def test_a_group_is_led_by_the_name_the_sink_holds_in_a_later_directory
    run_shapes(group_shapes)
  end

  # The sender goes quiet in the middle of the list for a second: the receiver
  # must not take that silence for the end of the burst.
  def test_a_paused_sender_does_not_end_the_burst
    run_shapes([
      dangling_shape("a dangling link in the last directory, -H --delete, the sender paused mid-list",
        ["-aLHi", "--delete"], "z", paused: 120),
    ])
  end

  # A list of up to 500 sent entries is judged by all of its I/O error bits, so
  # the error in its last directory keeps the early directories' names (stock);
  # one entry more is judged by the bits through each directory's position, and
  # stock removes the early directories' names before the error chunk arrives.
  # A long list (here 997 files) takes the second rule too.
  def test_the_short_list_limit_for_removals
    run_shapes([
      limit_shape(496, "500 sent entries"),
      limit_shape(497, "501 sent entries"),
      limit_shape(997, "a long list"),
    ])
  end

  private def dangling_shapes : Array(Shape)
    [
      dangling_shape("a dangling link in the last directory, -H --delete", ["-aLHi", "--delete"], "z"),
      dangling_shape("a dangling link in the first directory, -H --delete", ["-aLHi", "--delete"], "b"),
      dangling_shape("a dangling link in the last directory, -H --delete-delay", ["-aLHi", "--delete-delay"], "z"),
      dangling_shape("a dangling link in the last directory, -H --delete-after", ["-aLHi", "--delete-after"], "z"),
      dangling_shape("a dangling link in the last directory, -H --delete-excluded --force", ["-aLHi", "--delete-excluded", "--force"], "z"),
      dangling_shape("a dangling link in the last directory, -H --delete --max-delete=1", ["-aLHi", "--delete", "--max-delete=1"], "z"),
      dangling_shape("a dangling link in the last directory, -H -n --delete", ["-aLHi", "-n", "--delete"], "z"),
    ]
  end

  # The source: `k` in every directory, and a dangling link in `dangling`.
  # The destination holds an extra `x1` in each directory, so each removal
  # has something to lose.
  private def dangling_shape(label : String, words : Array(String), dangling : String,
                             paused : Int32? = nil) : Shape
    setup = ->(s : String, d : String, _x : String) {
      ["", "a", "b", "b/c", "z"].each do |dir|
        put(File.join(s, dir, "k"), "k\n")
        put(File.join(d, dir, "x1"), "x\n")
      end
      File.symlink("nowhere", File.join(s, dangling, "dang"))
      nil
    }
    shape_for(label, setup, words, status: PARTIAL, paused: paused)
  end

  # `big` files in `a`, then `z` holding a file and a dangling link (which is
  # not sent): the list sends `big` + 4 entries.
  private def limit_shape(big : Int32, note : String) : Shape
    setup = ->(s : String, d : String, _x : String) {
      big.times { |i| put(File.join(s, "a", "f%04d" % i)) }
      put(File.join(s, "z", "k"), "k\n")
      File.symlink("nowhere", File.join(s, "z", "dang"))
      ["", "a", "z"].each { |dir| put(File.join(d, dir, "x1"), "x\n") }
      nil
    }
    shape_for("#{note}: a dangling link in the last directory, -H --delete",
      setup, ["-aLHi", "--delete"], PARTIAL, [30, 31])
  end

  private def group_shapes : Array(Shape)
    [
      group_shape("the sink holds the last name of the group", ->(d : String) {
        held_copy(File.join(d, "zz", "r"))
      }),
      group_shape("the sink holds the middle name of the group", ->(d : String) {
        held_copy(File.join(d, "mm", "q"))
      }),
      group_shape("the sink holds the first name of the group", ->(d : String) {
        held_copy(File.join(d, "aa", "p"))
      }),
      group_shape("the sink holds none of the group", ->(_d : String) { }),
      group_shape("--delete, the sink holds the last name", ->(d : String) {
        held_copy(File.join(d, "zz", "r"))
      }, ["--delete"]),
    ]
  end

  # One group of three names, one in each of `aa`, `mm` and `zz`, plus a
  # directory of files between them so the group is not in one chunk. `held`
  # puts the sink's copy in place before the run.
  private def group_shape(label : String, held : Proc(String, Nil),
                          words : Array(String) = [] of String) : Shape
    setup = ->(s : String, d : String, _x : String) {
      ["aa", "mm", "zz", "n1", "n2"].each { |dir| put(File.join(s, dir, "f"), "f #{dir}\n", old: true) }
      put(File.join(s, "aa", "p"), "new\n", old: true)
      File.link(File.join(s, "aa", "p"), File.join(s, "mm", "q"))
      File.link(File.join(s, "aa", "p"), File.join(s, "zz", "r"))
      held.call(d)
      nil
    }
    shape_for(label, setup, ["-aHi", *words], 0, [30, 31], itemized: true)
  end

  # The sink's copy of a name of the group: the same bytes, but mode 0600 and
  # an older stamp than the source, so a copy that is linked instead of sent
  # shows in the tree.
  private def held_copy(path : String) : Nil
    put(path, "new\n")
    File.chmod(path, 0o600)
    File.utime(Time.unix(1_200_000_000), Time.unix(1_200_000_000), path)
  end

  # `-i` is compared where the lines are stock's own: a group's linked names
  # print `hf` lines from protocol 30, which is what tells a copy that was
  # sent from one that was linked (the tree alone cannot: both end the same).
  private def shape_for(label : String, setup : Proc(String, String, String, Nil),
                        words : Array(String), status : Int32,
                        protocols : Array(Int32) = [27, 30, 31], itemized : Bool = false,
                        paused : Int32? = nil) : Shape
    Shape.new(label, setup, words, ["@SRC@/"], ->(x : String) { parsed(words, x) },
      status: status, protocols: protocols, links: true, times: true,
      itemized: itemized, lines_chunked: true, paused: paused)
  end

  # The port's options for stock's words: `-a` is read as its letters and `i`
  # is left to the runner, as in the hard-link spec.
  private def parsed(words : Array(String), aux : String) : Options
    expanded = words.map do |word|
      word.starts_with?("--") ? word.gsub("@AUX@", aux) : word.sub(/\A-a/, "-rlptgoD").delete('i')
    end
    ServerArgv.parse(["--server", *expanded, ".", "dest"]).options
  end
end
