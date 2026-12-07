require "./spec_helper"
require "file_utils"

class SparseWriterTest < Minitest::Test
  BLOCK = 4096

  @root : String = ""

  def setup
    @root = File.join(Dir.tempdir, "openrsync-sparse-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(@root)
  end

  def teardown
    FileUtils.rm_rf(@root)
  end

  # A run of zeros at least a block long is left as a hole, so the file holds
  # the same bytes while occupying fewer blocks than its length.
  def test_a_long_run_of_zeros_becomes_a_hole
    hole = BLOCK * 4
    path = File.join(@root, "hole.bin")
    File.open(path, "w") do |file|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file, BLOCK)
      writer.write(Bytes.new(hole))
      writer.write("data".to_slice)
      writer.finish(4 + hole)
    end

    assert_equal 4 + hole, File.size(path)
    assert_equal Bytes.new(hole) + "data".to_slice, File.read(path).to_slice
    assert allocated(path) < hole, "the zero block was written out"
  end

  # A hole that runs to the end of the file still has to set the length, which
  # a seek alone does not do.
  def test_a_trailing_hole_still_ends_the_file_at_the_right_size
    hole = BLOCK * 4
    path = File.join(@root, "tail.bin")
    File.open(path, "w") do |file|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file, BLOCK)
      writer.write("head".to_slice)
      writer.write(Bytes.new(hole))
      writer.finish(4 + hole)
    end

    assert_equal 4 + hole, File.size(path)
    assert allocated(path) < hole, "the trailing zeros were written out"
    assert_equal Bytes.new(hole), File.read(path).to_slice[4..]
  end

  # Anything shorter than a block is not worth a hole, so the zeros are
  # written.
  def test_a_short_run_of_zeros_is_written
    path = File.join(@root, "short.bin")
    File.open(path, "w") do |file|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file, BLOCK)
      writer.write("a".to_slice)
      writer.write(Bytes.new(10))
      writer.write("b".to_slice)
      writer.finish(12)
    end

    assert_equal "a#{String.new(Bytes.new(10))}b", File.read(path)
  end

  # A short run at the very end is not a hole either: it has to be written
  # before the file is closed.
  def test_a_short_run_at_the_end_is_written
    path = File.join(@root, "tail-short.bin")
    File.open(path, "w") do |file|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file, BLOCK)
      writer.write("a".to_slice)
      writer.write(Bytes.new(10))
      writer.finish(11)
    end

    assert_equal 11, File.size(path)
    assert_equal "a#{String.new(Bytes.new(10))}", File.read(path)
  end

  def test_no_hole_size_writes_every_byte
    path = File.join(@root, "plain.bin")
    File.open(path, "w") do |file|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file, 0)
      writer.write(Bytes.new(BLOCK * 2))
      writer.finish(BLOCK * 2)
    end

    assert_equal BLOCK * 2, File.size(path)
    assert allocated(path) >= BLOCK * 2, "a hole was left without -S"
  end

  # Blocks the file actually occupies, in bytes.
  private def allocated(path : String) : Int64
    stat = LibC::Stat.new
    LibC.stat(path, pointerof(stat))
    stat.st_blocks.to_i64 * 512
  end
end
