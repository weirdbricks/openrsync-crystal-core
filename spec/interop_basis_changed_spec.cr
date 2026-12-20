require "./spec_helper"
require "./interop_local_errors_spec"

# A destination file whose bytes change between the block sums that describe it
# and the answer that is built on them (issue 60), against a stock rsync 3.5.0.
#
# `--inplace` over two names of one inode does it: the first name's update
# rewrites the inode, and the second name's sums, already on the wire, describe
# a file that is gone. Stock finds the copied blocks wrong, says the file failed
# verification, asks for it again and exits 0. The tree (including which names
# share an inode), the status and the files after the run have to be stock's,
# with this port as the pulling client and as the receiving server, with one
# list and with a chunked one, at protocols 27 to 31.
class InteropBasisChangedTest < Minitest::Test
  include ShapeRunner

  ALL = [27, 29, 30, 31]

  def test_a_basis_that_shrinks_under_the_answer_is_redone
    run_shapes([
      shrinking("two names of one file", ["-a", "--inplace", "--no-W"], false),
      shrinking("two names of one file, -H", ["-aH", "--inplace", "--no-W"], false),
      shrinking("the shrunk name in a later chunk", ["-a", "--inplace", "--no-W"], true),
      shrinking("with --checksum", ["-a", "--inplace", "--no-W", "-c"], false),
    ])
  end

  def test_a_basis_with_matching_blocks_that_shrinks_is_redone
    run_shapes([
      blocks("blocks that match", ["-a", "--inplace", "--no-W"], false),
      blocks("blocks that match, chunked", ["-a", "--inplace", "--no-W"], true),
    ])
  end

  def test_a_basis_that_grows_under_the_answer_is_redone
    run_shapes([
      growing("a longer first name", ["-a", "--inplace", "--no-W"]),
    ])
  end

  private def options(words : Array(String)) : Proc(String, Options)
    ->(_x : String) {
      Options.new(recursive: true, preserve_times: true, preserve_perms: true,
        preserve_links: true, inplace: true, hard_links: words.includes?("-aH"),
        backup: words.includes?("--backup"), checksum: words.includes?("-c"))
    }
  end

  private def put(path : String, text : String, old : Bool = false) : Nil
    Dir.mkdir_p(File.dirname(path))
    File.write(path, text)
    File.utime(Time.unix(1_600_000_000), Time.unix(1_600_000_000), path) if old
  end

  # `c` is rewritten to something shorter, and `z`, its other name, was
  # described at the old length.
  private def shrinking(label : String, words : Array(String), chunked : Bool) : Shape
    deep = chunked ? "d/z" : "z"
    Shape.new(label, ->(s : String, d : String, _x : String) {
      put(File.join(s, "c"), "two")
      put(File.join(s, deep), "longer text", old: true)
      put(File.join(s, "zz"), "later\n")
      put(File.join(d, "c"), "longer text")
      Dir.mkdir_p(File.dirname(File.join(d, deep)))
      File.link(File.join(d, "c"), File.join(d, deep))
    }, words, ["@SRC@/"], options(words), status: 0, links: true, protocols: ALL)
  end

  # Several blocks, of which the first still match the source once `z` has been
  # cut down to the other name's bytes.
  private def blocks(label : String, words : Array(String), chunked : Bool) : Shape
    deep = chunked ? "d/z" : "z"
    big_text = Random.new(60).hex(2_000)
    Shape.new(label, ->(s : String, d : String, _x : String) {
      put(File.join(s, "c"), "tiny")
      put(File.join(s, deep), big_text[0, 3000] + "tail", old: true)
      put(File.join(s, "zz"), "later\n")
      put(File.join(d, "c"), big_text)
      Dir.mkdir_p(File.dirname(File.join(d, deep)))
      File.link(File.join(d, "c"), File.join(d, deep))
    }, words, ["@SRC@/"], options(words), status: 0, links: true, protocols: ALL)
  end

  private def growing(label : String, words : Array(String)) : Shape
    Shape.new(label, ->(s : String, d : String, _x : String) {
      put(File.join(s, "c"), "a much longer text than before")
      put(File.join(s, "z"), "zed text", old: true)
      put(File.join(s, "zz"), "later\n")
      put(File.join(d, "c"), "short")
      File.link(File.join(d, "c"), File.join(d, "z"))
    }, words, ["@SRC@/"], options(words), status: 0, links: true, protocols: ALL)
  end
end
