require "./spec_helper"

class RollingChecksumTest < Minitest::Test
  def test_window_value_equals_fast_checksum
    (0..80).each do |size|
      data = pattern(size)
      assert_equal Checksum.fast(data), RollingChecksum.of(data).value, "#{size} bytes"
    end
  end

  def test_sliding_equals_rehashing_the_new_window
    data = pattern(400)
    [1, 2, 3, 4, 64, 65, 100, 256].each do |window|
      rolling = RollingChecksum.of(data[0, window])
      offset = 0
      while offset + window < data.size
        rolling.slide(data[offset], data[offset + window], window)
        expected = RollingChecksum.of(data[offset + 1, window])
        assert_equal expected.value, rolling.value, "window #{window} at #{offset}"
        assert_equal expected.s1, rolling.s1, "window #{window} at #{offset}"
        assert_equal expected.s2, rolling.s2, "window #{window} at #{offset}"
        offset += 1
      end
    end
  end

  def test_sliding_without_a_following_byte_shrinks_the_window
    data = pattern(10)
    rolling = RollingChecksum.of(data[0, 4])
    rolling.slide(data[0], data[4], 4)
    assert_equal RollingChecksum.of(data[1, 4]).value, rolling.value
    # At the end of the data nothing is appended, so the window shrinks.
    rolling.slide(data[1], nil, 4)
    assert_equal RollingChecksum.of(data[2, 3]).value, rolling.value
  end

  def test_heavy_overflow_wraps_like_the_c
    data = Bytes.new(200) { 0xff_u8 }
    rolling = RollingChecksum.of(data[0, 100])
    rolling.slide(data[0], data[100], 100)
    assert_equal Checksum.fast(data[1, 100]), rolling.value
  end

  # A whole window of high-bit bytes wraps both sums modulo 2^32 at every
  # byte. Accumulating in a checked Int64 instead would raise once the
  # weighted sum approached the Int64 ceiling; a large window proves the
  # masking keeps the two forms identical.
  def test_a_large_high_bit_window_matches_the_fast_checksum
    data = Bytes.new(1 << 20, 0x7f_u8)
    assert_equal Checksum.fast(data), RollingChecksum.of(data).value
  end

  private def pattern(size : Int32) : Bytes
    Bytes.new(size) { |i| ((i * 37 + 11) & 0xff).to_u8 }
  end
end
