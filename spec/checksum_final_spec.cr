require "./spec_helper"

class ChecksumFinalTest < Minitest::Test
  SEED = 0x01020304

  def test_a_second_final_is_refused_for_every_algorithm_whichever_backend
    data = pattern(300)
    [nil, SEED].each do |seed|
      all_algorithms.each do |algorithm|
        stream = Checksum.stream(algorithm, seed, true)
        stream.update(data)
        assert_equal Checksum.block(data, seed, algorithm, true), stream.final, algorithm.name
        assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.final }
        assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.update(data) }
      end
    end
  end

  def test_an_unfed_stream_finalizes_once_and_is_then_refused
    all_algorithms.each do |algorithm|
      stream = Checksum.stream(algorithm, SEED, true)
      assert_equal Checksum.block(Bytes.empty, SEED, algorithm, true), stream.final, algorithm.name
      assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.final }
    end
  end

  def test_a_native_xxh64_refuses_a_second_final_and_more_data
    stream = OpenRsyncCrystalCore::LibXxhash.xxh64_stream(0_u64)
    return unless stream.is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH64)

    data = pattern(300)
    stream.update(data)
    assert_equal OpenRsyncCrystalCore::XXHash::XXH64.digest(data, 0_u64), stream.final
    assert stream.finalized?
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.final }
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.update(data) }
  end

  def test_a_freed_native_xxh64_refuses_update_and_final
    stream = OpenRsyncCrystalCore::LibXxhash.xxh64_stream(0_u64)
    return unless stream.is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH64)

    data = pattern(300)
    stream.update(data)
    stream.free
    assert stream.finalized?
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.final }
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.update(data) }
  end

  def test_a_native_xxh3_digest_is_repeatable_until_the_state_is_freed
    stream = OpenRsyncCrystalCore::LibXxhash.xxh3_stream(0_u64, 64)
    return unless stream.is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH3)

    data = pattern(300)
    stream.update(data)
    expected = OpenRsyncCrystalCore::XXHash::XXH3.digest64(data, 0_u64)
    assert_equal expected, stream.digest64
    assert_equal expected, stream.digest64
    refute stream.finalized?
    stream.free
    assert stream.finalized?
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.digest64 }
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.digest128 }
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.update(data) }
    stream.free
  end

  def test_a_native_xxh128_digest_is_repeatable_until_the_state_is_freed
    stream = OpenRsyncCrystalCore::LibXxhash.xxh3_stream(0_u64, 128)
    return unless stream.is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH3)

    data = pattern(300)
    stream.update(data)
    expected = OpenRsyncCrystalCore::XXHash::XXH3.digest128(data, 0_u64)
    assert_equal expected, stream.digest128
    assert_equal expected, stream.digest128
    refute stream.finalized?
    stream.free
    assert stream.finalized?
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.digest128 }
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.digest64 }
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.update(data) }
    stream.free
  end

  private def all_algorithms : Array(Checksum::Algorithm)
    [
      Checksum::Algorithm::MD4,
      Checksum::Algorithm::MD5,
      Checksum::Algorithm::XXH64,
      Checksum::Algorithm::XXH3,
      Checksum::Algorithm::XXH128,
    ]
  end

  private def pattern(size : Int32) : Bytes
    Bytes.new(size) { |i| ((i * 37 + 11) & 0xff).to_u8 }
  end
end
