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

  def test_the_zstd_encoder_defaults_to_one_worker
    encoder = OpenRsyncCrystalCore::ZstdEncoder.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new))
    assert_equal 1, encoder.workers
    encoder.close
  end

  def test_multiple_zstd_workers_are_accepted_and_round_trip
    text = ("parallel zstd " * 50_000)
    io = IO::Memory.new
    encoder = OpenRsyncCrystalCore::ZstdEncoder.new(
      OpenRsyncCrystalCore::Wire.new(io), workers: 4)
    assert_equal 4, encoder.workers
    writer = OpenRsyncCrystalCore::ZstdTokenWriter.new(encoder)
    begin
      writer.literal(text.to_slice)
      writer.end_file
    ensure
      encoder.close
    end

    assert_equal [text, :end], decode(io)
  end

  def test_zero_or_negative_zstd_workers_are_rejected
    assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ZstdEncoder.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new), workers: 0)
    end
    assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ZstdEncoder.make_encoder(3, -1)
    end
  end
end

# What `--compress-level` means for each method, ported from rsync's
# `init_compression_level()`. The rules are per method because each library
# counts differently, and one of them can turn compression off entirely.
class CompressionLevelTest < Minitest::Test
  private def resolve(method : OpenRsyncCrystalCore::Compression, level : Int32?)
    OpenRsyncCrystalCore::CompressionLevel.resolve(method, level)
  end

  # A zlib stream has no level 0: rsync reads it as "do not compress" and
  # settles the transfer on no method at all.
  def test_a_zero_zlib_level_turns_compression_off
    assert_nil resolve(OpenRsyncCrystalCore::Compression::Zlibx, 0)
    assert_nil resolve(OpenRsyncCrystalCore::Compression::Zlib, 0)
  end

  # An absent level and zlib's own default marker both mean the default six.
  def test_an_absent_zlib_level_is_the_default
    assert_equal 6, resolve(OpenRsyncCrystalCore::Compression::Zlibx, nil)
    assert_equal 6, resolve(OpenRsyncCrystalCore::Compression::Zlibx, -1)
  end

  # A number the library cannot take is clamped, not refused: rsync passes
  # whatever it parsed straight through to zlib's range.
  def test_a_zlib_level_is_clamped_into_the_library_range
    assert_equal 9, resolve(OpenRsyncCrystalCore::Compression::Zlibx, 42)
    assert_equal 1, resolve(OpenRsyncCrystalCore::Compression::Zlibx, -5)
    assert_equal 4, resolve(OpenRsyncCrystalCore::Compression::Zlibx, 4)
  end

  # zstd counts differently: level 0 is its "unspecified", and its range runs
  # below zero, so no number turns the method off.
  def test_zstd_reads_zero_as_unspecified
    assert_equal 3, resolve(OpenRsyncCrystalCore::Compression::Zstd, 0)
    assert_equal 3, resolve(OpenRsyncCrystalCore::Compression::Zstd, nil)
  end

  def test_a_zstd_level_is_clamped_into_the_library_range
    assert_equal OpenRsyncCrystalCore::Zstd.max_clevel,
      resolve(OpenRsyncCrystalCore::Compression::Zstd, 100_000)
    assert_equal 19, resolve(OpenRsyncCrystalCore::Compression::Zstd, 19)
  end

  # lz4 has one level, and no number means "off" for it.
  def test_lz4_always_uses_its_only_level
    assert_equal 0, (resolve(OpenRsyncCrystalCore::Compression::Lz4, nil) || -1)
    assert_equal 0, (resolve(OpenRsyncCrystalCore::Compression::Lz4, 7) || -1)
    assert_equal 0, (resolve(OpenRsyncCrystalCore::Compression::Lz4, 0) || -1)
  end

  def test_the_unspecified_sentinel_is_the_default_for_every_method
    unspecified = OpenRsyncCrystalCore::CompressionLevel::NOT_SPECIFIED
    assert_equal Int32::MIN, unspecified
    assert_equal 6, resolve(OpenRsyncCrystalCore::Compression::Zlib, unspecified)
    assert_equal 6, resolve(OpenRsyncCrystalCore::Compression::Zlibx, unspecified)
    assert_equal 3, resolve(OpenRsyncCrystalCore::Compression::Zstd, unspecified)
  end

  def test_no_method_resolves_to_no_level
    assert_nil resolve(OpenRsyncCrystalCore::Compression::None, nil)
    assert_nil resolve(OpenRsyncCrystalCore::Compression::None, 5)
  end

  def test_a_negative_zstd_level_is_inside_its_range
    assert_equal(-5, resolve(OpenRsyncCrystalCore::Compression::Zstd, -5))
    assert_equal(-1, resolve(OpenRsyncCrystalCore::Compression::Zstd, -1))
    assert_equal OpenRsyncCrystalCore::Zstd.min_clevel,
      resolve(OpenRsyncCrystalCore::Compression::Zstd, -200_000)
  end
end

# The plain (uncompressed) token stream and the compressed stream's refusals
# of token numbers a peer made up: an index that names no block, a negative
# absolute index, and a run that announces no blocks.
class PlainTokenTest < Minitest::Test
  private def int_bytes(value : Int32) : Bytes
    bytes = Bytes.new(4)
    IO::ByteFormat::LittleEndian.encode(value, bytes)
    bytes
  end

  private def plain_reader(bytes : Bytes) : OpenRsyncCrystalCore::TokenReader
    OpenRsyncCrystalCore::TokenReader.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(bytes)),
      OpenRsyncCrystalCore::TokenReader::Encoding::Plain)
  end

  def test_plain_tokens
    reader = plain_reader(int_bytes(-1) + int_bytes(3) + "abc".to_slice + int_bytes(0))
    block = reader.read
    assert block.block?
    assert_equal 0, block.index

    literal = reader.read
    assert literal.literal?
    assert_equal "abc", String.new(literal.bytes)
    assert reader.read.end?
    reader.close
  end

  def test_a_plain_token_naming_no_block_is_refused
    reader = plain_reader(int_bytes(Int32::MIN))
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { reader.read }
    assert_includes error.message.to_s, "names no block"
    reader.close
  end

  def test_a_plain_literal_longer_than_a_sender_writes_is_refused
    reader = plain_reader(int_bytes(OpenRsyncCrystalCore::Sender::MAX_LITERAL + 1))
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { reader.read }
    assert_includes error.message.to_s, "a sender writes"
    reader.close
  end

  def test_a_negative_compressed_token_is_refused_by_the_writer
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::TokenWriter.new(OpenRsyncCrystalCore::Wire.new(io))
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { writer.token(-1) }
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { writer.token(-100) }
    writer.close
  end

  def test_an_absolute_negative_token_is_refused_on_the_wire
    reader = OpenRsyncCrystalCore::TokenReader.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(Bytes[0x20_u8] + int_bytes(-1))),
      OpenRsyncCrystalCore::TokenReader::Encoding::Zlibx)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { reader.read }
    assert_includes error.message.to_s, "invalid token number"
    reader.close
  end

  def test_a_run_of_no_blocks_is_refused_on_the_wire
    [Bytes[0x21_u8] + int_bytes(5) + Bytes[0_u8, 0_u8],
     Bytes[0xc0_u8] + Bytes[0_u8, 0_u8]].each do |bytes|
      reader = OpenRsyncCrystalCore::TokenReader.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new(bytes)),
        OpenRsyncCrystalCore::TokenReader::Encoding::Zlibx)
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { reader.read }
      assert_includes error.message.to_s, "invalid token run"
      reader.close
    end
  end

  def test_a_session_builds_the_reader_its_method_settles_on
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 31)
    plain = OpenRsyncCrystalCore::TokenReader.build(
      session, OpenRsyncCrystalCore::Wire.new(IO::Memory.new(int_bytes(0))))
    assert plain.read.end?
    plain.close

    session.settle_compression(OpenRsyncCrystalCore::Compression::Zlibx)
    zlibx = OpenRsyncCrystalCore::TokenReader.build(
      session, OpenRsyncCrystalCore::Wire.new(IO::Memory.new(Bytes[0_u8])))
    assert zlibx.read.end?
    zlibx.close
  end

  def test_matched_bytes_are_ignored_outside_the_legacy_stream
    reader = OpenRsyncCrystalCore::TokenReader.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(Bytes[0_u8])),
      OpenRsyncCrystalCore::TokenReader::Encoding::Zlibx)
    reader.see_token("matched".to_slice)
    reader.see_token(Bytes.empty)
    assert reader.read.end?
    reader.close
  end

  def test_a_zstd_decoder_closes_twice
    decoder = OpenRsyncCrystalCore::ZstdDecoder.new
    decoder.close
    decoder.close
  end
end

# The same stream over the lz4 method: the framing is the zlibx one and each
# frame is an independent LZ4 block, so a spec only has to prove the payload
# makes the round trip. The method is skipped when the shared library is not
# installed, which is also when the negotiation leaves it out.
class Lz4CompressTest < Minitest::Test
  alias Item = String | Int32 | Symbol

  def setup
    skip "lz4 codec is not available" unless OpenRsyncCrystalCore::Lz4.available?
  end

  private def encode(&) : IO::Memory
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Lz4TokenWriter.new(OpenRsyncCrystalCore::Wire.new(io))
    begin
      yield writer
    ensure
      writer.close
    end
    io
  end

  private def decode(io : IO, files : Int32 = 1) : Array(Item)
    io.rewind
    reader = OpenRsyncCrystalCore::TokenReader.new(
      OpenRsyncCrystalCore::Wire.new(io),
      OpenRsyncCrystalCore::TokenReader::Encoding::Lz4)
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

  def test_an_empty_file_is_just_the_end_flag
    io = encode(&.end_file)

    assert_equal "00", io.to_slice.hexstring
    assert_equal [:end], decode(io)
  end

  def test_a_literal_larger_than_a_frame_round_trips
    text = ("abc123" * 20000)
    io = encode do |writer|
      writer.literal(text.to_slice)
      writer.end_file
    end

    assert_equal [text, :end], decode(io)
  end

  # Incompressible data does not fit one frame, so the encoder halves the chunk
  # until it does; the bytes still arrive whole and in order.
  def test_incompressible_data_round_trips
    random = Random.new(99).random_bytes(64 * 1024)
    io = encode do |writer|
      writer.literal(random)
      writer.end_file
    end

    assert_equal [String.new(random), :end], decode(io)
  end

  # Nothing is carried between files, so a second file is a fresh sequence of
  # frames and the reader only restarts its token run.
  def test_each_file_is_independent
    io = encode do |writer|
      writer.literal(("first\n" * 300).to_slice)
      writer.end_file
    end
    io2 = encode do |writer|
      writer.literal(("second\n" * 300).to_slice)
      writer.end_file
    end

    assert_equal [("first\n" * 300), :end], decode(io)
    assert_equal [("second\n" * 300), :end], decode(io2)
  end

  # A frame a peer wrote cannot make this side expand past the buffer it sized
  # from the flag bytes; a frame that does is a protocol error.
  def test_a_frame_that_does_not_decompress_is_a_protocol_error
    io = IO::Memory.new
    io.write_byte(OpenRsyncCrystalCore::Compressed::DEFLATED_DATA | 0_u8)
    io.write_byte(4_u8)
    io.write(Bytes[0xff, 0xff, 0xff, 0xff])
    io.rewind

    reader = OpenRsyncCrystalCore::TokenReader.new(
      OpenRsyncCrystalCore::Wire.new(io),
      OpenRsyncCrystalCore::TokenReader::Encoding::Lz4)
    assert_raises(OpenRsyncCrystalCore::ProtocolError) { reader.read }
  end
end

# The legacy `zlib` stream: the framing and the literal encoding are the zlibx
# ones, and the difference is that a matched block also enters the
# compressor's dictionary. The sender's insert is thrown away and the receiver
# rebuilds it from the basis copy, so the specs drive both halves from the same
# block bytes -- exactly what the two roles do.
class LegacyZlibCompressTest < Minitest::Test
  alias Item = String | Int32 | Symbol

  # Three blocks, the last one short, as a block set would describe them.
  BLOCKS = [
    "block one " * 40,
    "block two " * 40,
    "the short tail block",
  ]

  private def encode(protocol : Int32 = 31, &) : IO::Memory
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::TokenWriter.new(
      OpenRsyncCrystalCore::Wire.new(io),
      protocol: protocol, legacy: true)
    begin
      yield writer
    ensure
      writer.close
    end
    io
  end

  # One matched block, the way the sender names it: the block's index and the
  # bytes the matcher found, which is what the dictionary takes.
  private def match(writer : OpenRsyncCrystalCore::TokenWriter, index : Int32) : Nil
    writer.token(index, BLOCKS[index].to_slice)
  end

  private def decode(io : IO, protocol : Int32 = 31) : Array(Item)
    io.rewind
    reader = OpenRsyncCrystalCore::TokenReader.new(
      OpenRsyncCrystalCore::Wire.new(io),
      OpenRsyncCrystalCore::TokenReader::Encoding::Zlib,
      protocol: protocol)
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
          # The receiver copies the block it matched out of its basis, and
          # that copy is also what the decompressor is told about.
          reader.see_token(BLOCKS[item.index].to_slice)
          items << item.index
        end
      end
    ensure
      reader.close
    end
    items
  end

  # A literal that follows a matched block is compressed against the block, so
  # the two dictionaries have to agree for it to decode.
  def test_literals_after_matched_blocks_round_trip
    io = encode do |writer|
      writer.literal("before ".to_slice)
      match(writer, 0)
      writer.literal("middle ".to_slice)
      match(writer, 1)
      match(writer, 2)
      writer.literal("after".to_slice)
      writer.end_file
    end

    assert_equal ["before ", 0, "middle ", 1, 2, "after", :end], decode(io)
  end

  # Every file resets the compressor, so the second file's dictionary starts
  # empty even though the first file held the blocks.
  def test_each_file_starts_a_fresh_dictionary
    io = IO::Memory.new
    first = OpenRsyncCrystalCore::TokenWriter.new(
      OpenRsyncCrystalCore::Wire.new(io), protocol: 31, legacy: true)
    second = OpenRsyncCrystalCore::TokenWriter.new(
      OpenRsyncCrystalCore::Wire.new(io), protocol: 31, legacy: true)
    begin
      first.literal(("one\n" * 200).to_slice)
      first.token(0, BLOCKS[0].to_slice)
      first.end_file
      second.literal(("two\n" * 200).to_slice)
      second.token(1, BLOCKS[1].to_slice)
      second.end_file
    ensure
      first.close
      second.close
    end

    io.rewind
    reader = OpenRsyncCrystalCore::TokenReader.new(
      OpenRsyncCrystalCore::Wire.new(io),
      OpenRsyncCrystalCore::TokenReader::Encoding::Zlib, protocol: 31)
    texts = [] of String
    begin
      2.times do
        text = String::Builder.new
        loop do
          item = reader.read
          break if item.end?

          if item.literal?
            text << String.new(item.bytes)
          else
            reader.see_token(BLOCKS[item.index].to_slice)
            text << BLOCKS[item.index]
          end
        end
        texts << text.to_s
      end
    ensure
      reader.close
    end

    assert_equal [("one\n" * 200) + BLOCKS[0], ("two\n" * 200) + BLOCKS[1]], texts
  end

  # A block longer than one insert chunk is fed in 0xffff pieces, and from
  # protocol 31 each piece is the next one.
  def test_a_long_block_is_fed_in_pieces
    long = "z" * 100_000
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::TokenWriter.new(
      OpenRsyncCrystalCore::Wire.new(io), protocol: 31, legacy: true)
    begin
      writer.literal(("head " * 200).to_slice)
      writer.token(0, long.to_slice)
      writer.literal(("tail " * 200).to_slice)
      writer.end_file
    ensure
      writer.close
    end

    io.rewind
    reader = OpenRsyncCrystalCore::TokenReader.new(
      OpenRsyncCrystalCore::Wire.new(io),
      OpenRsyncCrystalCore::TokenReader::Encoding::Zlib, protocol: 31)
    text = String::Builder.new
    begin
      loop do
        item = reader.read
        break if item.end?

        if item.literal?
          text << String.new(item.bytes)
        else
          reader.see_token(long.to_slice)
          text << long
        end
      end
    ensure
      reader.close
    end

    assert_equal ("head " * 200) + long + ("tail " * 200), text.to_s
  end

  # Below protocol 31 upstream repeats the first chunk of a long token in the
  # dictionary, so both sides repeat it: a transfer that agrees on the bug
  # still decodes.
  def test_a_long_block_at_protocol_30_keeps_the_upstream_bug
    long = "q" * 100_000
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::TokenWriter.new(
      OpenRsyncCrystalCore::Wire.new(io), protocol: 30, legacy: true)
    begin
      writer.literal(("head " * 200).to_slice)
      writer.token(0, long.to_slice)
      writer.literal(("tail " * 200).to_slice)
      writer.end_file
    ensure
      writer.close
    end

    io.rewind
    reader = OpenRsyncCrystalCore::TokenReader.new(
      OpenRsyncCrystalCore::Wire.new(io),
      OpenRsyncCrystalCore::TokenReader::Encoding::Zlib, protocol: 30)
    text = String::Builder.new
    begin
      loop do
        item = reader.read
        break if item.end?

        if item.literal?
          text << String.new(item.bytes)
        else
          reader.see_token(long.to_slice)
          text << long
        end
      end
    ensure
      reader.close
    end

    assert_equal ("head " * 200) + long + ("tail " * 200), text.to_s
  end
end
