require "./spec_helper"
require "digest/md5"

class ChecksumTest < Minitest::Test
  # Captured from openrsync's own `hash.c` over the same buffers: byte i of
  # every message is `(i * 37 + 11) & 0xff`, and the seeded digests use seed
  # 0x01020304. Columns: length, fast hash, block digest with seed 0, block
  # digest with the seed, whole-file digest with the seed.
  GOLDEN = <<-TABLE
       0 00000000 1b06b0037d44bcc91f0b2653e4e5ccd5 0b4dbbd65743aeab4dce150273014dd4 0b4dbbd65743aeab4dce150273014dd4
       1 000b000b e47901be564fbbebc2cc2b34a793ce1c 147d74d717891853fc10b32d1ddd9bb6 d2efe65200983d52dd370a0950872135
       3 00d60090 9c3eab63a8ba8c2cd8ab44c9b96b3b1c bf71afed520e6e0a734b44174a5d6550 2293f5624d1ac5a2160c8a019049f3d2
       4 01e0010a e5e168e6b22b8e9acb57893aa90748ed 46c62f553eb40bd59aab6fac78737f0c ff68e3fc073a0ae6355f8b359c1af7b9
       5 028900a9 59d78922664a3e7c46422ea46f3660bc c09817870dbb835224e95b293430a016 3f7fd42574c37f9f6ef75003fd3a787b
       6 02f6006d 2386009a0d19e02c4d32678310fc3e34 f135a3c5c0bf36cb5a97d131e4d9e479 826367e4c5ecce877f416fcd6f0a6ec3
       7 034c0056 3f683ab9abb41e6b5f284806e963729e 5bbb00d4b8ab260466f910f6273bfdad 9ccf4ccb803f0d3e1c658f8ce9661908
       8 03b00064 badcd8eb00f77dae48e44ea9b187df39 e837971ef39d1ed2e20bfa89f7713ebc 4cf40defbdce2efccfc2a75712233a7d
       9 04470097 6ad4bf7a9a931c2f6d656d729e70486d b72bdaca6ef6464b7735b83d49076f32 a9330b7be79fd2d9206b14d6dc787ce5
      15 0a1800d2 bc75b859e05cf1c91847839893385712 e6ef98911989ccee4b786dabd809ba4a 35d0d4d5a18c9eb74ea10de154b3c5e4
      16 0b200108 8af21cd31135ce3c2925615ca047ac68 7eb7624426e9a7eb3e71214579ef59bf db19fdf642a3c2d2379a2605669900e7
      63 ff60fefa a194431fbfa6aaab28dee30c8822db63 1f82aedc07d30fde1d8436f4adcdd02a 8fab383db48d7b49b8572f3e8755d432
      64 fe80ff20 59db5148ce8b747f524b047f02d9728b b67fd33502217829228c5b86e9a0655c faa37def9b47115cefc8613301a36157
      65 fdebff6b 67948832165423a94469ac587a7def5f c8cd1d8714c31eda37b1d110fece2a32 15b02a37301392b8e154ad847c131817
     100 f62000ba d4cdcc855f9979734e5b2bc6508b242e 6104b1b2615ad9cbc26ca0b1cd26bd84 c3dccc32323b5475170661d93296dd1e
     255 da80ff9a c7d983f74d0fcbbcae0e360d75b01074 e65ed832870ffd2e2218ee2b07eff5f4 9a6863c82bf2d01ea06fb4578c547bb7
     256 da00ff80 a046e384e0b12c4b2657509c9134616e 0527a40a59a9af6aa8bfc1a716ed9e11 311d7083d0010b1cca0daf70d3423ecb
    1000 9970fe54 91fea8ab792ad323294c84f9409901fb d988ab976c5a74926667fdc07b004b3b 6442526dc36011139c5dbdbfa83cb065
    TABLE

  SEED = 0x01020304

  def test_golden_from_openrsync_hash_c
    GOLDEN.each_line do |line|
      size, fast, block0, block_seeded, file = line.split
      data = pattern(size.to_i)
      assert_equal fast, Checksum.fast(data).to_s(16).rjust(8, '0'), "fast, #{size} bytes"
      assert_equal block0, Checksum.block(data, 0).hexstring, "block, #{size} bytes, seed 0"
      assert_equal block_seeded, Checksum.block(data, SEED).hexstring, "block, #{size} bytes"
      assert_equal file, Checksum.file(data, SEED).hexstring, "file, #{size} bytes"
    end
  end

  def test_fast_of_empty_buffer_is_zero
    assert_equal 0, Checksum.fast(Bytes.empty)
  end

  def test_fast_reads_bytes_as_signed
    # 0xff reads as -1, so the sums go negative and wrap into the high half.
    assert_equal 0xffffffff_u32, Checksum.fast(Bytes[0xff])
    assert_equal 0xffff0000_u32, Checksum.fast(Bytes[0xff, 0x01])
  end

  def test_fast_low_half_is_the_byte_sum
    data = pattern(37)
    value = Checksum.fast(data)
    sum = data.sum(&.unsafe_as(Int8).to_i64) & 0xffff
    assert_equal sum.to_u32, value & 0xffff
  end

  def test_seed_array_is_little_endian
    assert_equal "04030201", Checksum.seed_array(SEED).to_slice.hexstring
    assert_equal "00000000", Checksum.seed_array(0).to_slice.hexstring
    assert_equal "ffffffff", Checksum.seed_array(-1).to_slice.hexstring
  end

  def test_file_stream_matches_one_shot
    data = pattern(500)
    stream = Checksum.file_stream(SEED)
    offset = 0
    while offset < data.size
      count = Math.min(37, data.size - offset)
      stream.update(data[offset, count])
      offset += count
    end
    assert_equal Checksum.file(data, SEED), stream.final
  end

  def test_seedless_file_digest_is_plain_md4
    data = pattern(64)
    assert_equal MD4.digest(data), Checksum.file(data, nil)
  end

  # The C accumulates the fast checksum in `uint32`, wrapping each step. The
  # unrolled port masks back to 32 bits, so it must agree with the plain
  # wrapping recurrence on buffers whose bytes exercise the high half.
  def test_fast_wraps_like_a_uint32_accumulator
    [0, 1, 2, 3, 4, 5, 8, 63, 64, 65, 1000, 100_000].each do |size|
      data = Bytes.new(size) { |i| ((i * 131 + 97) & 0xff).to_u8 }
      assert_equal reference_fast(data), Checksum.fast(data), "#{size} bytes"
    end
  end

  # Every byte is 0x7f (127), which drives the weighted sum hardest: the C
  # wraps its uint32 there, while a checked Int64 would raise somewhere near
  # 381 MB. A megabyte exercises many wraps without the allocation the real
  # threshold would need.
  def test_a_large_high_bit_buffer_does_not_overflow
    data = Bytes.new(1 << 20, 0x7f_u8)
    assert_equal reference_fast(data), Checksum.fast(data)
  end

  def test_the_algorithm_predicates_split_by_family
    md4 = Checksum::Algorithm::MD4
    md5 = Checksum::Algorithm::MD5
    {
      Checksum::Algorithm::XXH64,
      Checksum::Algorithm::XXH3,
      Checksum::Algorithm::XXH128,
    }.each do |algorithm|
      assert algorithm.hash_seeded?, algorithm.name
      refute algorithm.seed_order_matters?, algorithm.name
    end
    refute md4.hash_seeded?
    refute md5.hash_seeded?
    assert md5.seed_order_matters?
    refute md4.seed_order_matters?
  end

  def test_md4_stream_refuses_a_second_final_and_more_data
    stream = Checksum.stream(Checksum::Algorithm::MD4)
    stream.update("x".to_slice)
    stream.final

    assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.final }
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { stream.update("y".to_slice) }
  end

  # The test suite of RFC 1321, appendix A.5.
  MD5_VECTORS = {
    ""                                                               => "d41d8cd98f00b204e9800998ecf8427e",
    "a"                                                              => "0cc175b9c0f1b6a831c399e269772661",
    "abc"                                                            => "900150983cd24fb0d6963f7d28e17f72",
    "message digest"                                                 => "f96b697d7cb7938d525a2f31aaf161d0",
    "abcdefghijklmnopqrstuvwxyz"                                     => "c3fcd3d76192e4007dfb496cca67e13b",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" => "d174ab98d277d9f5a5611c2c9f419d9f",
    "1234567890" * 8                                                 => "57edf4a22be3c955ac49da2e2107b67a",
  }

  def test_md5_matches_the_rfc_1321_vectors
    MD5_VECTORS.each do |text, expected|
      stream = Checksum.stream(Checksum::Algorithm::MD5)
      stream.update(text.to_slice)
      assert_equal expected, stream.final.hexstring, text.inspect
    end
  end

  # The core's MD5 is beryl's, and the standard library's is OpenSSL's, so the
  # two are independent. Every length over two blocks covers each padding case,
  # and the split feeds the stream a part of a block first.
  def test_md5_agrees_with_openssl_at_every_length_around_a_block
    (0..200).each do |size|
      data = pattern(size)
      stream = Checksum.stream(Checksum::Algorithm::MD5)
      stream.update(data[0, size // 3])
      stream.update(data[size // 3, size - size // 3])
      assert_equal Digest::MD5.hexdigest(data), stream.final.hexstring, "#{size} bytes"
    end
  end

  def test_an_empty_update_changes_no_digest
    data = pattern(64)
    [Checksum::Algorithm::MD4, Checksum::Algorithm::MD5].each do |algorithm|
      stream = Checksum.stream(algorithm, SEED, true)
      stream.update(Bytes.empty)
      stream.update(data)
      stream.update(Bytes.empty)
      assert_equal Checksum.block(data, SEED, algorithm, true), stream.final, algorithm.name
    end
  end

  # The matcher's candidate windows all hash through one stream, reset
  # between them: a reset stream -- after a final, and mid-message alike --
  # must digest exactly what a fresh stream with the same seed would, seed
  # placement included, for every algorithm and both seed orders.
  def test_a_reset_stream_redigests_like_a_fresh_one
    data = pattern(4_096)
    [Checksum::Algorithm::MD4, Checksum::Algorithm::MD5,
     Checksum::Algorithm::XXH64, Checksum::Algorithm::XXH3,
     Checksum::Algorithm::XXH128].each do |algorithm|
      [true, false].each do |seed_first|
        expected = Checksum.block(data, SEED, algorithm, seed_first)
        stream = Checksum.stream(algorithm, SEED, seed_first)

        stream.update(pattern(37))
        stream.reset
        stream.update(data)
        assert_equal expected, stream.final, "#{algorithm.name} seed_first=#{seed_first}"

        stream.reset
        stream.update(data[0, 100])
        stream.update(data[100, data.size - 100])
        assert_equal expected, stream.final, "#{algorithm.name} split seed_first=#{seed_first}"
      end
    end
  end

  # The plain uint32 recurrence the C's fast checksum computes. `&+` is the
  # wrapping add that models the C's unsigned overflow.
  private def reference_fast(data : Bytes) : UInt32
    s1 = 0_u32
    s2 = 0_u32
    data.each do |byte|
      s1 &+= (byte.unsafe_as(Int8).to_i64 & 0xffffffff_i64).to_u32
      s2 &+= s1
    end
    ((s2 & 0xffff) << 16) | (s1 & 0xffff)
  end

  private def pattern(size : Int32) : Bytes
    Bytes.new(size) { |i| ((i * 37 + 11) & 0xff).to_u8 }
  end
end
