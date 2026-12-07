require "./spec_helper"
require "file_utils"

class ChunksTest < Minitest::Test
  @root : String = ""

  def setup
    @root = File.join(Dir.tempdir, "openrsync-chunks-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(@root)
  end

  def teardown
    FileUtils.rm_rf(@root)
  end

  def test_a_file_comes_back_in_bounded_pieces
    path = File.join(@root, "file.bin")
    File.write(path, "0123456789")

    pieces = [] of String
    OpenRsyncCrystalCore::Chunks.each(path, 3) { |piece| pieces << String.new(piece) }

    assert_equal ["012", "345", "678", "9"], pieces
    assert_equal "0123456789", String.new(OpenRsyncCrystalCore::Chunks.read(path, 3))
  end

  def test_an_empty_file_has_no_pieces
    path = File.join(@root, "empty.bin")
    File.write(path, "")

    pieces = 0
    OpenRsyncCrystalCore::Chunks.each(path) { pieces += 1 }

    assert_equal 0, pieces
    assert_empty OpenRsyncCrystalCore::Chunks.read(path)
  end

  def test_a_write_is_split_without_changing_the_bytes
    io = IO::Memory.new
    OpenRsyncCrystalCore::Chunks.write(io, "abcdefgh".to_slice, 3)

    assert_equal "abcdefgh", io.to_s
  end

  def test_writing_nothing_writes_nothing
    io = IO::Memory.new
    OpenRsyncCrystalCore::Chunks.write(io, Bytes.empty, 4)

    assert_empty io.to_s
  end

  def test_a_piece_fits_the_limit_and_keeps_the_whole
    pieces = [] of Int32
    OpenRsyncCrystalCore::Chunks.each_piece(Bytes.new(10), 4) { |piece| pieces << piece.size }

    assert_equal [4, 4, 2], pieces
  end

  # The whole-file image is an `Int32`-sized `Bytes`, so a file at or above
  # 2 GiB cannot be returned. The guard has to fail up front with a clear
  # error rather than inside the buffer's growth during a transfer.
  def test_a_file_at_the_whole_file_limit_is_refused
    path = File.join(@root, "huge.bin")
    begin
      # A sparse file costs no disk; the filesystem only has to allow the
      # length.
      File.open(path, "w", &.truncate(Int32::MAX.to_i64 + 1))
    rescue ex
      skip "cannot create a sparse 2 GiB file: #{ex.message}"
    end

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::Chunks.read(path)
    end
    assert error.message.to_s.includes?("whole-file limit"), error.message.to_s
  end
end
