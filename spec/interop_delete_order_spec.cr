require "./spec_helper"
require "./interop_local_errors_spec"

# The order a directory's extraneous names are removed in (issue 59), against a
# stock rsync 3.5.0. Stock goes through a directory's names in reverse sorted
# order: below protocol 29 by name, from 29 the files first (last, reversed)
# and the directories before them. A directory the sender offered is searched
# after the names of its parent. The order decides which names `--max-delete`
# keeps and the order of the `*deleting` lines, so both are compared, with the
# destination made in a scrambled order so the filesystem's own does not
# stand in for the sort.
class InteropDeleteOrderTest < Minitest::Test
  include ShapeRunner

  TIMINGS = ["--delete", "--delete-before", "--delete-during", "--delete-delay", "--delete-after"]

  def test_names_are_deleted_in_stock_order
    run_shapes(TIMINGS.map { |timing| shape(timing, [timing]) })
  end

  def test_max_delete_keeps_the_names_stock_keeps
    list = [] of Shape
    TIMINGS.each do |timing|
      {1, 3, 5, 9, 14}.each do |cap|
        list << shape("#{timing} --max-delete=#{cap}", [timing, "--max-delete=#{cap}"], TREE_ONLY)
      end
    end
    run_shapes(list)
  end

  private def shape(label : String, words : Array(String), status : Int32 = 0) : Shape
    all = ["-a", "-i", *words]
    Shape.new("#{label} removes in stock's order", setup, all, ["@SRC@/"],
      ->(_x : String) {
        ServerArgv.parse(["--server", "-rlptgoD", *words, ".", "dest"]).options
      }, status: status, ordered: true)
  end

  private def setup : Proc(String, String, String, Nil)
    ->(s : String, d : String, _x : String) {
      put(File.join(s, "keep"), "keep\n")
      {"k1/in", "k2", "k10"}.each { |name| Dir.mkdir_p(File.join(s, name)) }
      put(File.join(d, "keep"), "old\n", old: true)
      # Made in no particular order.
      %w[z d .f c Ab b a].each { |name| put(File.join(d, name)) }
      %w[sub2/q sub/z sub/q Z/q sub/r k10/y k2/x k1/y k1/in/x k2/y k1/x k10/x k1/in/y].each do |name|
        put(File.join(d, name))
      end
    }
  end
end
