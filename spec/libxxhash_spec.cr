require "./spec_helper"

# The streaming digests a transfer runs, whichever backend a stream got: the
# `LibXxhash` binding where a host carries the shared library, the pure-Crystal
# `XXHash` states where it does not. The digest is a wire value, so it may not
# move with the backend or with the pieces the transfer happens to read a file
# in. The pure one-shot forms are pinned to the reference vectors in
# `checksum_choice_spec.cr`, so a stream agreeing with them here holds the
# reference value whichever backend its constructor resolved, and the same
# file run against a build with `-Dlib_xxhash_absent` exercises the fallback
# on a host that has the library.
class LibXxhashTest < Minitest::Test
  # Lengths that cross every XXH3 path: 1-3, 4-8 and 9-16 bytes, then 17-128,
  # 129-240, and the accumulator loop above 240 with its blocks and stripes.
  SIZES = [0, 1, 3, 8, 15, 16, 33, 64, 240, 241, 1024, 5000]

  SEEDS = [0_u64, 1_u64, 0x9747B28C_u64, 0xffff_ffff_ffff_ffff_u64]

  # A seed in the shape rsync's own handshake seed has, for the paths that
  # take an `Int32` and sign-extend it the way C's `int`-to-`uint64` does.
  INT_SEED = 0x1234_5678_i32

  def test_a_streamed_xxh64_agrees_with_the_one_shot_whatever_backend
    SIZES.each do |size|
      data = pattern(size)
      SEEDS.each do |seed|
        stream = OpenRsyncCrystalCore::LibXxhash.xxh64_stream(seed)
        stream.update(data)
        assert_equal OpenRsyncCrystalCore::XXHash::XXH64.digest(data, seed), stream.final,
          "xxh64, #{size} bytes, seed #{seed}"
      end
    end
  end

  def test_a_streamed_xxh3_and_xxh128_agree_with_the_one_shot_whatever_backend
    SIZES.each do |size|
      data = pattern(size)
      SEEDS.each do |seed|
        stream = OpenRsyncCrystalCore::LibXxhash.xxh3_stream(seed, 64)
        stream.update(data)
        assert_equal OpenRsyncCrystalCore::XXHash::XXH3.digest64(data, seed), stream.digest64,
          "xxh3, #{size} bytes, seed #{seed}"
        free(stream)

        stream = OpenRsyncCrystalCore::LibXxhash.xxh3_stream(seed, 128)
        stream.update(data)
        assert_equal OpenRsyncCrystalCore::XXHash::XXH3.digest128(data, seed), stream.digest128,
          "xxh128, #{size} bytes, seed #{seed}"
        free(stream)
      end
    end
  end

  # A transfer hashes in whatever pieces it reads the file in, and the pieces
  # move the internal buffer, the stripe boundary and the last stripe alike.
  def test_the_pieces_a_stream_is_fed_do_not_move_the_digest
    data = pattern(5000)
    [1, 7, 64, 65, 241, 1024].each do |step|
      xxh64 = OpenRsyncCrystalCore::LibXxhash.xxh64_stream(SEEDS.first)
      xxh3 = OpenRsyncCrystalCore::LibXxhash.xxh3_stream(SEEDS.first, 64)
      xxh128 = OpenRsyncCrystalCore::LibXxhash.xxh3_stream(SEEDS.first, 128)
      offset = 0
      while offset < data.size
        count = Math.min(step, data.size - offset)
        xxh64.update(data[offset, count])
        xxh3.update(data[offset, count])
        xxh128.update(data[offset, count])
        offset += count
      end
      assert_equal OpenRsyncCrystalCore::XXHash::XXH64.digest(data, SEEDS.first), xxh64.final,
        "xxh64 in #{step}-byte pieces"
      assert_equal OpenRsyncCrystalCore::XXHash::XXH3.digest64(data, SEEDS.first), xxh3.digest64,
        "xxh3 in #{step}-byte pieces"
      assert_equal OpenRsyncCrystalCore::XXHash::XXH3.digest128(data, SEEDS.first), xxh128.digest128,
        "xxh128 in #{step}-byte pieces"
      free(xxh3)
      free(xxh128)
    end
  end

  def test_empty_updates_are_ignored
    data = pattern(300)
    SEEDS.each do |seed|
      stream = OpenRsyncCrystalCore::LibXxhash.xxh64_stream(seed)
      stream.update(Bytes.empty)
      stream.update(data[0, 100])
      stream.update(Bytes.empty)
      stream.update(data[100, 200])
      stream.update(Bytes.empty)
      assert_equal OpenRsyncCrystalCore::XXHash::XXH64.digest(data, seed), stream.final,
        "xxh64 with empty updates, seed #{seed}"
    end
  end

  # The wire takes a digest as little-endian bytes, and that is what a
  # `Checksum.stream` hands back. The MD4 and MD5 halves pin the seed's own
  # hashing (`MessageDigest` carries it in a `StaticArray` now) in both seed
  # orders against the one-shot form the captured goldens hold.
  def test_the_wire_form_agrees_with_the_one_shot_at_every_chunk_size
    data = pattern(500)
    [1, 7, 64, 241].each do |step|
      seeded = Checksum.hash_seed(INT_SEED)
      [
        {Checksum::Algorithm::XXH64, le64(OpenRsyncCrystalCore::XXHash::XXH64.digest(data, seeded))},
        {Checksum::Algorithm::XXH3, le64(OpenRsyncCrystalCore::XXHash::XXH3.digest64(data, seeded))},
        {Checksum::Algorithm::XXH128, le128(OpenRsyncCrystalCore::XXHash::XXH3.digest128(data, seeded))},
      ].each do |algorithm, expected|
        stream = Checksum.stream(algorithm, INT_SEED)
        feed(stream, data, step)
        assert_equal expected, stream.final,
          "#{algorithm.name} in #{step}-byte pieces"
      end

      [Checksum::Algorithm::MD4, Checksum::Algorithm::MD5].each do |algorithm|
        [true, false].each do |seed_first|
          [nil, INT_SEED].each do |seed|
            expected = Checksum.block(data, seed, algorithm, seed_first)
            stream = Checksum.stream(algorithm, seed, seed_first)
            feed(stream, data, step)
            assert_equal expected, stream.final,
              "#{algorithm.name} in #{step}-byte pieces, seed_first #{seed_first}"
          end
        end
      end
    end
  end

  def test_seed_array_is_little_endian_on_the_stack
    # The four little-endian bytes of each seed, pinned directly on the stack
    # array: `seed_array` is the only encoding, so no heap copy to compare to.
    {0 => "00000000", 1 => "01000000", INT_SEED => "78563412",
     -1 => "ffffffff", Int32::MIN => "00000080"}.each do |seed, hex|
      array = Checksum.seed_array(seed)
      assert_equal 4, array.to_slice.size, "seed #{seed}"
      assert_equal hex, array.to_slice.hexstring, "seed #{seed}"
    end
  end

  def test_freeing_a_native_stream_twice_is_safe
    stream = OpenRsyncCrystalCore::LibXxhash.xxh64_stream(0_u64)
    return unless stream.is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH64)

    stream.free
    stream.free
  end

  # A finalized native XXH64 state has already released its storage, so a
  # reset must be refused rather than dereference the null pointer.
  def test_resetting_a_finalized_native_xxh64_is_refused
    stream = OpenRsyncCrystalCore::LibXxhash.xxh64_stream(0_u64)
    return unless stream.is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH64)

    stream.update(pattern(64))
    stream.final
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.reset(0_u64) }
  end

  # The XXH3 state is freed separately from taking a digest; after it is gone
  # a reset must be refused, not silently leave the next update to fail.
  def test_resetting_a_freed_native_xxh3_is_refused
    [64, 128].each do |bits|
      stream = OpenRsyncCrystalCore::LibXxhash.xxh3_stream(0_u64, bits)
      return unless stream.is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH3)

      stream.update(pattern(64))
      stream.free
      assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.reset(0_u64) }
    end
  end

  # A reset before finalization still reseeds the native state in place.
  def test_resetting_an_active_native_stream_reseeds_it
    data = pattern(300)
    xxh64 = OpenRsyncCrystalCore::LibXxhash.xxh64_stream(0_u64)
    if xxh64.is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH64)
      xxh64.update(pattern(100))
      xxh64.reset(0_u64)
      xxh64.update(data)
      assert_equal OpenRsyncCrystalCore::XXHash::XXH64.digest(data, 0_u64), xxh64.final
    end

    {64, 128}.each do |bits|
      xxh3 = OpenRsyncCrystalCore::LibXxhash.xxh3_stream(0_u64, bits)
      next unless xxh3.is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH3)

      xxh3.update(pattern(100))
      xxh3.reset(0_u64)
      xxh3.update(data)
      expected = if bits == 64
                   OpenRsyncCrystalCore::XXHash::XXH3.digest64(data, 0_u64)
                 else
                   OpenRsyncCrystalCore::XXHash::XXH3.digest128(data, 0_u64)
                 end
      actual = bits == 64 ? xxh3.digest64 : xxh3.digest128
      assert_equal expected, actual
      xxh3.free
    end
  end

  # Both native wrappers and the higher-level streams release a state that is
  # dropped without a final digest when collected.
  def test_native_and_stream_wrappers_release_their_state_early
    xxh64 = OpenRsyncCrystalCore::LibXxhash.xxh64_stream(0_u64)
    if xxh64.is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH64)
      xxh64.update(pattern(64))
      xxh64.finalize
      assert xxh64.finalized?
      xxh64.finalize
    end

    {64, 128}.each do |bits|
      xxh3 = OpenRsyncCrystalCore::LibXxhash.xxh3_stream(0_u64, bits)
      next unless xxh3.is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH3)

      xxh3.update(pattern(64))
      xxh3.finalize
      assert xxh3.finalized?
      xxh3.finalize
    end

    [Checksum::Algorithm::XXH64, Checksum::Algorithm::XXH3,
     Checksum::Algorithm::XXH128].each do |algorithm|
      stream = Checksum.stream(algorithm, 0, true)
      stream.update(pattern(64))
      case stream
      when Checksum::XXH64Stream, Checksum::XXH3Stream
        stream.finalize
      end
    end
  end

  private def pattern(size : Int32) : Bytes
    Bytes.new(size) { |i| ((i * 37 + 11) & 0xff).to_u8 }
  end

  private def feed(stream : Checksum::Stream, data : Bytes, step : Int32) : Nil
    offset = 0
    while offset < data.size
      count = Math.min(step, data.size - offset)
      stream.update(data[offset, count])
      offset += count
    end
  end

  private def free(stream : OpenRsyncCrystalCore::LibXxhash::NativeXXH3 |
                            OpenRsyncCrystalCore::XXHash::XXH3) : Nil
    stream.free if stream.is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH3)
  end

  private def le64(value : UInt64) : Bytes
    bytes = Bytes.new(8)
    IO::ByteFormat::LittleEndian.encode(value, bytes)
    bytes
  end

  private def le128(value : {UInt64, UInt64}) : Bytes
    bytes = Bytes.new(16)
    IO::ByteFormat::LittleEndian.encode(value[0], bytes[0, 8])
    IO::ByteFormat::LittleEndian.encode(value[1], bytes[8, 8])
    bytes
  end
end
