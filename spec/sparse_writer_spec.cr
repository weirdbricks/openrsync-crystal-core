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

  # A long run is released in bounded pieces rather than as one `Bytes`, so
  # the memory it needs stays constant however long it grows. The run here is
  # large enough that a whole-buffer allocation used to be hundreds of
  # megabytes; the file still has to come out the exact length.
  def test_a_large_zero_run_is_written_in_pieces
    run = 128_i64 * 1024 * 1024
    path = File.join(@root, "big.bin")
    zeros = Bytes.new(OpenRsyncCrystalCore::SparseWriter::ZERO_PIECE)

    # The release path holds one fixed piece, never a buffer the size of the
    # run, so the memory it needs is the same for a short run and a huge one.
    assert_equal 64 * 1024, OpenRsyncCrystalCore::SparseWriter::ZERO_PIECE_BYTES.size

    File.open(path, "w") do |file|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file, 0)
      remaining = run
      while remaining > 0
        piece = Math.min(remaining, zeros.size.to_i64).to_i32
        writer.write(zeros[0, piece])
        remaining -= piece
      end
      writer.finish(run)
    end

    assert_equal run, File.size(path)
    assert allocated(path) >= run, "a hole was left without -S"
  end

  # A trailing hole sets the length from the `Int64` `size` argument, so a
  # file past `Int32::MAX` is spelled correctly even though it stays sparse
  # and costs nothing to create.
  def test_a_trailing_hole_past_int32_keeps_the_int64_size
    limit = Int32::MAX.to_i64 + 1
    path = File.join(@root, "tail-huge.bin")

    File.open(path, "w") do |file|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file, BLOCK)
      writer.write(Bytes.new(BLOCK))
      writer.finish(limit)
    end

    assert_equal limit, File.size(path)
    assert allocated(path) < BLOCK * 8, "the huge trailing hole was written out"
  end

  # The receiver hands the writer the descriptor its exclusive create
  # returned, not a `File` reopened by name, so the writer has to work from a
  # bare `IO::FileDescriptor` opened for writing. Content, length and
  # sparseness come out the same as through a `File`.
  def test_a_writer_over_a_bare_descriptor_writes_the_created_file
    hole = BLOCK * 4
    path = File.join(@root, "fd.bin")
    fd = LibC.open(path, LibC::O_WRONLY | LibC::O_CREAT | LibC::O_EXCL, 0o600)
    refute fd.negative?, "the exclusive create failed"

    io = IO::FileDescriptor.new(fd)
    writer = OpenRsyncCrystalCore::SparseWriter.new(io, BLOCK)
    writer.write("head".to_slice)
    writer.write(Bytes.new(hole))
    writer.finish(4 + hole)
    io.close

    assert_equal 4 + hole, File.size(path)
    assert_equal Bytes.new(hole), File.read(path).to_slice[4..]
    assert allocated(path) < hole, "the trailing zeros were written out"
  end

  # A stream that ran on past the size the sender described is refused on the
  # exact path, where every byte of the file went through the writer.
  def test_an_over_run_is_refused_without_a_hole
    path = File.join(@root, "over.bin")
    File.open(path, "w") do |file|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file, 0)
      writer.write("abc".to_slice)

      error = assert_raises(OpenRsyncCrystalCore::Error) { writer.finish(2) }
      assert_match(/bytes arrived where the sender described/, error.message)
    end
  end

  # The same refusal on the trailing-hole path, where the length comes from
  # `size`: the hole branch stays lenient on the short side, never on the
  # long one.
  def test_an_over_run_is_refused_before_a_trailing_hole
    hole = BLOCK * 4
    path = File.join(@root, "over-hole.bin")
    File.open(path, "w") do |file|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file, BLOCK)
      writer.write("head".to_slice)
      writer.write(Bytes.new(hole))

      error = assert_raises(OpenRsyncCrystalCore::Error) { writer.finish(4 + hole - 1) }
      assert_match(/bytes arrived where the sender described/, error.message)
    end
  end

  # A stream that stopped short is refused on the exact path too, where no
  # hole can hide the difference.
  def test_an_under_run_is_refused_without_a_hole
    path = File.join(@root, "under.bin")
    File.open(path, "w") do |file|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file, BLOCK)
      writer.write("abc".to_slice)

      error = assert_raises(OpenRsyncCrystalCore::Error) { writer.finish(5) }
      assert_match(/bytes arrived where the sender described/, error.message)
    end
  end

  # The trailing-hole path is lenient only on the short side and only because
  # the length comes from `size`; a stream longer than that length is still
  # refused there.
  def test_an_over_run_before_a_trailing_hole_is_refused
    hole = BLOCK * 4
    path = File.join(@root, "over-tail.bin")
    File.open(path, "w") do |file|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file, BLOCK)
      writer.write(Bytes.new(hole))
      writer.write("tail".to_slice)

      error = assert_raises(OpenRsyncCrystalCore::Error) { writer.finish(hole) }
      assert_match(/bytes arrived where the sender described/, error.message)
    end
  end

  # Blocks the file actually occupies, in bytes.
  private def allocated(path : String) : Int64
    stat = LibC::Stat.new
    LibC.stat(path, pointerof(stat))
    stat.st_blocks.to_i64 * 512
  end
end
