require "./spec_helper"

# The compressed token stream in both directions, on its own: what the encoder
# writes, the decoder has to read back as the same sequence of literal bytes
# and block references. The interop suite is what proves stock rsync reads it;
# these specs are what localise a failure when it does not.
class CompressTest < Minitest::Test
  # One item as the decoder returned it, in a shape a spec can compare: a
  # literal's bytes, a block index, or the end.
  alias Item = String | Int32 | Symbol

  private def decode(io : IO, files : Int32 = 1) : Array(Item)
    io.rewind
    reader = OpenRsyncCrystalCore::TokenReader.new(
      OpenRsyncCrystalCore::Wire.new(io),
      OpenRsyncCrystalCore::TokenReader::Encoding::Zlibx)
    items = [] of Item
    ends = 0
    loop do
      item = reader.read
      if item.end?
        items << :end
        ends += 1
        break if ends == files
        next
      end

      if item.literal?
        # A literal run may arrive in more than one read, so consecutive
        # literals are joined: the encoder's frame size is not the caller's
        # business.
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
    reader.close
    items
  end

  private def encode(&) : IO::Memory
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::TokenWriter.new(OpenRsyncCrystalCore::Wire.new(io))
    yield writer
    writer.close
    io
  end

  def test_literal_data_and_references_round_trip_in_order
    io = encode do |writer|
      writer.literal("hello ".to_slice)
      writer.token(0)
      writer.literal("world".to_slice)
      writer.token(3)
      writer.token(4)
      writer.end_file
    end

    assert_equal ["hello ", 0, "world", 3, 4, :end], decode(io)
  end

  # A file with nothing in it is the end flag alone, which is what an empty
  # source file travels as.
  def test_an_empty_file_is_just_the_end_flag
    io = encode(&.end_file)

    assert_equal "00", io.to_slice.hexstring
    assert_equal [:end], decode(io)
  end

  # Every file starts its own deflate stream, so a file that begins with
  # references and one that begins with data both decode from a fresh state.
  def test_each_file_starts_a_fresh_stream
    io = encode do |writer|
      writer.literal(("a" * 100).to_slice)
      writer.token(2)
      writer.end_file
      writer.token(7)
      writer.end_file
      writer.literal("second".to_slice)
      writer.end_file
    end

    assert_equal ["a" * 100, 2, :end, 7, :end, "second", :end], decode(io, files: 3)
  end

  # A literal longer than one frame is split by the encoder and rejoined by
  # the decoder, which the frame size makes unavoidable above 16383 bytes.
  def test_a_literal_larger_than_a_frame_round_trips
    text = "0123456789abcdef" * 4096
    io = encode do |writer|
      writer.literal(text.to_slice)
      writer.end_file
    end

    assert_equal [text, :end], decode(io)
  end

  # Consecutive references travel as one run, and a run is decoded as the
  # increasing indexes the encoder named.
  def test_a_run_of_references_decodes_one_by_one
    io = encode do |writer|
      writer.token(5)
      6.upto(9) { |index| writer.token(index) }
      writer.end_file
    end

    assert_equal [5, 6, 7, 8, 9, :end], decode(io)
  end

  # A reference too far from the last run to be described relatively travels
  # in the absolute form, whose flag byte is a different value and whose run
  # bit sits in a different place. Both forms decode to the same indexes.
  def test_an_absolute_reference_travels_in_the_long_form
    io = encode do |writer|
      writer.token(100)
      writer.end_file
    end

    assert_equal [100, :end], decode(io)
    assert_equal 0x20, io.to_slice[0]
  end

  def test_an_absolute_run_travels_in_the_long_form
    io = encode do |writer|
      writer.token(100)
      writer.token(101)
      writer.token(102)
      writer.end_file
    end

    assert_equal [100, 101, 102, :end], decode(io)
    assert_equal 0x21, io.to_slice[0]
    # The flag, the absolute start, the 16-bit run count and the end flag.
    assert_equal 8, io.to_slice.size
  end

  # Random data does not compress, so the frames are as long as the format
  # allows: 16383 bytes, whose length needs both flag bytes. A regression here
  # writes a truncated length and the peer loses the stream.
  def test_incompressible_data_fills_whole_frames
    buffer = Bytes.new(40000)
    Random::Secure.random_bytes(buffer)
    random = buffer
    io = encode do |writer|
      writer.literal(random)
      writer.end_file
    end

    assert_equal String.new(random), decode(io).first.as(String)
  end

  # Compressed data that does not decode is a protocol error rather than a
  # crash: the stream is bounded by what the flag bytes promised.
  def test_a_frame_that_does_not_inflate_is_a_protocol_error
    io = IO::Memory.new
    io.write_byte(OpenRsyncCrystalCore::Compressed::DEFLATED_DATA | 0_u8)
    io.write_byte(4_u8)
    io.write(Bytes[0xff, 0xff, 0xff, 0xff])
    io.rewind

    reader = OpenRsyncCrystalCore::TokenReader.new(
      OpenRsyncCrystalCore::Wire.new(io),
      OpenRsyncCrystalCore::TokenReader::Encoding::Zlibx)
    assert_raises(OpenRsyncCrystalCore::Error) { reader.read }
  end

  # A single reference with no literals: nothing is flushed, so the bytes are
  # the run flag and the end flag.
  def test_a_reference_only_file_is_two_flag_bytes
    io = encode do |writer|
      writer.token(0)
      writer.end_file
    end

    assert_equal "8000", io.to_slice.hexstring
    assert_equal [0, :end], decode(io)
  end
end

# The same stream over the zstd method. The framing is the zlibx one, so these
# specs are about the parts that differ: the payload is raw zstd output, nothing
# is trimmed, and one frame spans every file of a transfer.
class ZstdCompressTest < Minitest::Test
  alias Item = String | Int32 | Symbol

  # One encoder for the whole test transfer, the way a session owns one, and a
  # writer per file that only carries the run bookkeeping.
  private def encode(&) : IO::Memory
    io = IO::Memory.new
    encoder = OpenRsyncCrystalCore::ZstdEncoder.new(OpenRsyncCrystalCore::Wire.new(io))
    writer = OpenRsyncCrystalCore::ZstdTokenWriter.new(encoder)
    begin
      yield writer
    ensure
      encoder.close
    end
    io
  end

  private def decode(io : IO, files : Int32 = 1) : Array(Item)
    io.rewind
    reader = OpenRsyncCrystalCore::TokenReader.new(
      OpenRsyncCrystalCore::Wire.new(io),
      OpenRsyncCrystalCore::TokenReader::Encoding::Zstd)
    items = [] of Item
    ends = 0
    begin
      loop do
        item = reader.read
        if item.end?
          items << :end
          ends += 1
          break if ends == files
          next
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

  def test_literal_data_and_references_round_trip_in_order
    io = encode do |writer|
      writer.literal("hello ".to_slice)
      writer.token(0)
      writer.literal("world".to_slice)
      writer.token(3)
      writer.token(4)
      writer.end_file
    end

    assert_equal ["hello ", 0, "world", 3, 4, :end], decode(io)
  end

  # An empty file is the end flag alone, exactly as the zlibx method writes it.
  def test_an_empty_file_is_just_the_end_flag
    io = encode(&.end_file)

    assert_equal "00", io.to_slice.hexstring
    assert_equal [:end], decode(io)
  end

  # A literal larger than one frame arrives in as many reads as the codec
  # produced; the concatenation is the original bytes.
  def test_a_literal_larger_than_a_frame_round_trips
    text = ("abc123" * 20000)
    io = encode do |writer|
      writer.literal(text.to_slice)
      writer.end_file
    end

    assert_equal [text, :end], decode(io)
  end

  # Incompressible data still travels: the codec frames it in MAX_DATA_COUNT
  # pieces, which is where a wrong length would show.
  def test_incompressible_data_round_trips
    random = Random.new(1234).random_bytes(64 * 1024)
    io = encode do |writer|
      writer.literal(random)
      writer.end_file
    end

    assert_equal [String.new(random), :end], decode(io)
  end

  # One frame spans the whole transfer, so the second file reuses the first
  # one's decoder state and the compressed bytes are not a new frame.
  def test_files_share_one_frame
    first = ("line one\n" * 500)
    second = ("line two\n" * 500)
    io = IO::Memory.new
    encoder = OpenRsyncCrystalCore::ZstdEncoder.new(OpenRsyncCrystalCore::Wire.new(io))
    begin
      2.times do |index|
        writer = OpenRsyncCrystalCore::ZstdTokenWriter.new(encoder)
        writer.literal(index.zero? ? first.to_slice : second.to_slice)
        writer.end_file
      end
    ensure
      encoder.close
    end

    assert_equal [first, :end, second, :end], decode(io, files: 2)
  end

  # A reference-only file is two flag bytes, the same shape as zlibx.
  def test_a_reference_only_file_is_two_flag_bytes
    io = encode do |writer|
      writer.token(0)
      writer.end_file
    end

    assert_equal "8000", io.to_slice.hexstring
    assert_equal [0, :end], decode(io)
  end
end
