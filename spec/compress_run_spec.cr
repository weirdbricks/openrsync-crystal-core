require "./spec_helper"

class CompressRunTest < Minitest::Test
  alias Item = String | Int32 | Symbol

  private def encode_run(start : Int32, tokens : Int32, legacy : Bool = false) : IO::Memory
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::TokenWriter.new(OpenRsyncCrystalCore::Wire.new(io), legacy: legacy)
    begin
      tokens.times { |offset| writer.token(start + offset) }
      writer.end_file
    ensure
      writer.close
    end
    io
  end

  private def decode(io : IO, encoding : OpenRsyncCrystalCore::TokenReader::Encoding) : Array(Item)
    io.rewind
    reader = OpenRsyncCrystalCore::TokenReader.new(OpenRsyncCrystalCore::Wire.new(io), encoding)
    items = [] of Item
    begin
      loop do
        item = reader.read
        if item.end?
          items << :end
          break
        end

        if item.literal?
          text = String.new(item.bytes)
          if !items.empty? && items.last.is_a?(String)
            items[items.size - 1] = items.last.as(String) + text
          else
            items << text
          end
        else
          items << item.index
        end
      end
    ensure
      reader.close
    end
    items
  end

  private def decode_zlibx(io : IO) : Array(Item)
    decode(io, OpenRsyncCrystalCore::TokenReader::Encoding::Zlibx)
  end

  private def expected_run(start : Int32, tokens : Int32) : Array(Item)
    items = [] of Item
    tokens.times { |offset| items << start + offset }
    items << :end
    items
  end

  def test_a_255_token_relative_run_round_trips
    io = encode_run(0, 255)

    assert_equal "c0fe0000", io.to_slice.hexstring
    assert_equal expected_run(0, 255), decode_zlibx(io)
  end

  def test_a_256_token_relative_run_round_trips
    io = encode_run(0, 256)

    assert_equal "c0ff0000", io.to_slice.hexstring
    assert_equal expected_run(0, 256), decode_zlibx(io)
  end

  def test_a_257_token_relative_run_round_trips
    io = encode_run(0, 257)

    assert_equal "c0000100", io.to_slice.hexstring
    assert_equal expected_run(0, 257), decode_zlibx(io)
  end

  def test_a_258_token_relative_run_round_trips
    io = encode_run(0, 258)

    assert_equal "c0010100", io.to_slice.hexstring
    assert_equal expected_run(0, 258), decode_zlibx(io)
  end

  def test_a_255_token_absolute_run_round_trips
    io = encode_run(100, 255)

    assert_equal "2164000000fe0000", io.to_slice.hexstring
    assert_equal expected_run(100, 255), decode_zlibx(io)
  end

  def test_a_256_token_absolute_run_round_trips
    io = encode_run(100, 256)

    assert_equal "2164000000ff0000", io.to_slice.hexstring
    assert_equal expected_run(100, 256), decode_zlibx(io)
  end

  def test_a_257_token_absolute_run_round_trips
    io = encode_run(100, 257)

    assert_equal "2164000000000100", io.to_slice.hexstring
    assert_equal expected_run(100, 257), decode_zlibx(io)
  end

  def test_a_257_token_legacy_run_round_trips
    io = encode_run(0, 257, legacy: true)

    assert_equal "c0000100", io.to_slice.hexstring
    assert_equal expected_run(0, 257),
      decode(io, OpenRsyncCrystalCore::TokenReader::Encoding::Zlib)
  end

  def test_a_run_at_max_run_round_trips
    limit = OpenRsyncCrystalCore::Compressed::MAX_RUN
    io = encode_run(0, limit)

    assert_equal "c0ffff00", io.to_slice.hexstring
    assert_equal expected_run(0, limit), decode_zlibx(io)
  end

  def test_a_run_longer_than_max_run_splits
    limit = OpenRsyncCrystalCore::Compressed::MAX_RUN
    io = encode_run(0, limit + 1)

    assert_equal "c0ffff8100", io.to_slice.hexstring
    assert_equal expected_run(0, limit + 1), decode_zlibx(io)
  end

  def test_a_run_well_longer_than_max_run_splits_and_round_trips
    io = encode_run(0, 70_000)

    assert_equal "c0ffffc16f1100", io.to_slice.hexstring
    assert_equal expected_run(0, 70_000), decode_zlibx(io)
  end

  def test_an_absolute_run_longer_than_max_run_splits_and_round_trips
    limit = OpenRsyncCrystalCore::Compressed::MAX_RUN
    io = encode_run(100, limit + 1)

    assert_equal "2164000000ffff8100", io.to_slice.hexstring
    assert_equal expected_run(100, limit + 1), decode_zlibx(io)
  end

  def test_a_257_token_zstd_run_round_trips
    skip "libzstd is not installed" unless OpenRsyncCrystalCore::Zstd.available?

    io = IO::Memory.new
    encoder = OpenRsyncCrystalCore::ZstdEncoder.new(OpenRsyncCrystalCore::Wire.new(io))
    writer = OpenRsyncCrystalCore::ZstdTokenWriter.new(encoder)
    begin
      257.times { |index| writer.token(index) }
      writer.end_file
    ensure
      encoder.close
    end

    assert_equal expected_run(0, 257),
      decode(io, OpenRsyncCrystalCore::TokenReader::Encoding::Zstd)
  end
end
