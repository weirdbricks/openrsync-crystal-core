require "./spec_helper"

class MD4Test < Minitest::Test
  # The test vectors from RFC 1320 appendix A.5.
  RFC1320_VECTORS = {
    ""                                                                                 => "31d6cfe0d16ae931b73c59d7e0c089c0",
    "a"                                                                                => "bde52cb31de33e46245e05fbdbd6fb24",
    "abc"                                                                              => "a448017aaf21d8525fc10ae87aa6729d",
    "message digest"                                                                   => "d9130a8164549fe818874806e1c7014b",
    "abcdefghijklmnopqrstuvwxyz"                                                       => "d79e1c308aa5bbcdeea8ed63df412da9",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"                   => "043f8582f241db351ce627e153e7f0e4",
    "12345678901234567890123456789012345678901234567890123456789012345678901234567890" => "e33b4ddc9c38f2199c3e7b164fcc0536",
  }

  def test_rfc1320_vectors
    RFC1320_VECTORS.each do |message, expected|
      assert_equal expected, OpenRsyncCrystalCore::MD4.hexdigest(message.to_slice), message
    end
  end

  def test_digest_is_sixteen_bytes
    assert_equal 16, OpenRsyncCrystalCore::MD4.digest(Bytes.empty).size
  end

  # rsync hashes file contents, so every message length modulo 64 has to be
  # handled: 55 and 56 are where the padding plus length field spill into a
  # second block, and 64 is the first whole block.
  def test_byte_at_a_time_matches_one_shot
    (0..200).each do |size|
      data = Bytes.new(size) { |i| (i & 0xff).to_u8 }
      md4 = OpenRsyncCrystalCore::MD4.new
      data.each { |byte| md4.update(Bytes[byte]) }
      assert_equal OpenRsyncCrystalCore::MD4.digest(data).hexstring, md4.hexdigest,
        "size #{size}"
    end
  end

  def test_chunked_updates_match_one_shot
    data = Bytes.new(1024) { |i| (i * 7 & 0xff).to_u8 }
    expected = OpenRsyncCrystalCore::MD4.digest(data).hexstring

    [1, 2, 3, 17, 63, 64, 65, 127, 128, 129, 511].each do |chunk|
      md4 = OpenRsyncCrystalCore::MD4.new
      offset = 0
      while offset < data.size
        count = Math.min(chunk, data.size - offset)
        md4.update(data[offset, count])
        offset += count
      end
      assert_equal expected, md4.hexdigest, "chunk size #{chunk}"
    end
  end

  # Captured from kristapsdz/openrsync `md4.c` over the same byte patterns.
  # The accumulator digests every message length 0..200 in turn, so a single
  # wrong padding boundary shows up in one comparison.
  def test_golden_across_block_boundaries
    accumulator = OpenRsyncCrystalCore::MD4.new
    (0..200).each do |size|
      data = Bytes.new(size) { |i| (i * 7 & 0xff).to_u8 }
      accumulator.update(OpenRsyncCrystalCore::MD4.digest(data))
    end
    assert_equal "849cff3664ea0aad5ae776af94c7e31a", accumulator.hexdigest
  end

  def test_golden_one_mebibyte
    data = Bytes.new(1_048_576) { |i| (i * 31 & 0xff).to_u8 }
    md4 = OpenRsyncCrystalCore::MD4.new
    offset = 0
    while offset < data.size
      count = Math.min(4096, data.size - offset)
      md4.update(data[offset, count])
      offset += count
    end
    assert_equal "eb7efca5b3702d9b11b0291f742e6f0d", md4.hexdigest
  end

  def test_update_after_final_raises
    md4 = OpenRsyncCrystalCore::MD4.new
    md4.update("abc".to_slice)
    md4.final
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { md4.update("def".to_slice) }
  end

  def test_final_twice_raises
    md4 = OpenRsyncCrystalCore::MD4.new
    md4.final
    assert_raises(OpenRsyncCrystalCore::FinalizedError) { md4.final }
  end
end
