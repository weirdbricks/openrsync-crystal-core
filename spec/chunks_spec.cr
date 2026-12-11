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

  def test_each_piece_at_the_limit_is_one_piece_and_empty_is_one_empty_piece
    pieces = [] of Int32
    OpenRsyncCrystalCore::Chunks.each_piece(Bytes.new(4), 4) { |piece| pieces << piece.size }
    assert_equal [4], pieces

    pieces.clear
    OpenRsyncCrystalCore::Chunks.each_piece(Bytes.empty, 4) { |piece| pieces << piece.size }
    assert_equal [0], pieces
  end

  def test_a_reader_refuses_a_missing_file_as_a_file_error
    error = assert_raises(File::Error) do
      OpenRsyncCrystalCore::Chunks::Reader.new(File.join(@root, "missing.bin"))
    end
    assert_includes error.message.to_s, "Cannot open"
  end

  def test_a_reader_reads_nothing_from_an_empty_buffer_or_past_the_end
    path = File.join(@root, "four.bin")
    File.write(path, "abcd")

    OpenRsyncCrystalCore::Chunks::Reader.open(path) do |reader|
      assert_equal 4_i64, reader.size
      assert_equal path, reader.path
      assert_equal 0, reader.read(0_i64, Bytes.empty)
      assert_equal 0, reader.read(99_i64, Bytes.new(4))
      assert_equal 0, reader.read(4_i64, Bytes.new(4))

      buffer = Bytes.new(4)
      assert_equal 2, reader.read(2_i64, buffer)
    end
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

  # A delta still has to read such a file, and it does so by offset: the
  # sender's window and the receiver's basis ask Chunks::Reader for the one
  # piece they need, so the file's length only has to fit in an `Int64`. A
  # sparse file keeps that check cheap.
  def test_a_file_past_the_whole_file_limit_is_read_by_offset
    path = File.join(@root, "sparse.bin")
    far = 3_i64 * 1024 * 1024 * 1024 - 8
    begin
      File.open(path, "w") do |file|
        file.truncate(far)
        file.seek(far)
        file.write("far away".to_slice)
      end
    rescue ex
      skip "cannot create a sparse 3 GiB file: #{ex.message}"
    end

    OpenRsyncCrystalCore::Chunks::Reader.open(path) do |reader|
      assert_equal far + 8, reader.size

      buffer = Bytes.new(16)
      assert_equal 8, reader.read(far, buffer)
      assert_equal "far away", String.new(buffer[0, 8])

      # The hole reads as zeroes, and an offset at the end of the file has
      # nothing to give.
      assert_equal 16, reader.read(far - 16, buffer)
      assert_equal Bytes.new(16), buffer
      assert_equal 0, reader.read(reader.size, buffer)
    end
  end
end
