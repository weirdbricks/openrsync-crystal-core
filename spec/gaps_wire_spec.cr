require "./spec_helper"

class GapsWireTest < Minitest::Test
  def test_every_library_error_is_the_base_error
    assert OpenRsyncCrystalCore::ProtocolError.new("x").is_a?(OpenRsyncCrystalCore::Error)
    assert OpenRsyncCrystalCore::StreamError.new("x").is_a?(OpenRsyncCrystalCore::Error)
    assert OpenRsyncCrystalCore::FilterError.new("x").is_a?(OpenRsyncCrystalCore::Error)
    assert OpenRsyncCrystalCore::SourceShrank.new("x").is_a?(OpenRsyncCrystalCore::Error)
    assert OpenRsyncCrystalCore::FinalizedError.new("x").is_a?(OpenRsyncCrystalCore::Error)
  end

  def test_a_stream_error_keeps_its_cause
    cause = IO::TimeoutError.new("deadline")
    error = OpenRsyncCrystalCore::StreamError.new("timed out", cause: cause)
    assert_equal cause, error.cause
  end

  def test_a_size_argument_refusals_name_the_option_and_the_value
    {
      "abc"                   => "invalid",
      "1.5.2M"                => "invalid",
      "1e3"                   => "invalid",
      "1Mi"                   => "invalid",
      "1MM"                   => "invalid",
      "1M+2"                  => "invalid",
      "1M-"                   => "invalid",
      "1M-1x"                 => "invalid",
      " 1M"                   => "invalid",
      "1M "                   => "invalid",
      ""                      => "invalid",
      "M"                     => "invalid",
      "8E"                    => "invalid",
      "-5"                    => "too large",
      "-1M"                   => "too large",
      "999999999999999999999" => "too large",
    }.each do |value, wording|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::SizeArg.parse_max_alloc(value)
      end
      assert_equal "--max-alloc=#{value} is #{wording}", error.message
    end

    assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::SizeArg.parse_max_alloc("+1M")
    end
  end

  def test_a_size_argument_scales_and_adjusts
    {
      "1048576" => 1_048_576_i64,
      "1M"      => 1_048_576_i64,
      "1mIb"    => 1_048_576_i64,
      "1.5M"    => 1_572_864_i64,
      "2G-1"    => 2_147_483_647_i64,
      "1M+1"    => 1_048_577_i64,
      "1T"      => 1_099_511_627_776_i64,
      "0"       => 0_i64,
      "0M"      => 0_i64,
    }.each do |value, bytes|
      assert_equal bytes, OpenRsyncCrystalCore::SizeArg.parse_max_alloc(value), value
    end

    assert_equal 2_000_000_i64, OpenRsyncCrystalCore::SizeArg.parse_size("2mb", "bwlimit", 0_i64)
    assert_equal 1_048_576_i64, OpenRsyncCrystalCore::SizeArg.parse_size("1048576", "bwlimit", 0_i64)
    assert_equal 0_i64, OpenRsyncCrystalCore::SizeArg.parse_size("0", "bwlimit", 10_i64)

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::SizeArg.parse_size("5", "bwlimit", 10_i64)
    end
    assert_includes error.message.to_s, "--bwlimit=5 is too small"
  end

  # A size option names its own minimum, the way stock's `do_big_num` does:
  # `--bwlimit` says 512 (its rate floor in bytes), not `--max-alloc`'s 1.00M.
  def test_a_minimum_is_named_by_its_own_value
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::SizeArg.parse_size("1b", "bwlimit", 512_i64, 'K')
    end
    assert_equal "--bwlimit=1b is too small (min: 512 or 0 for unlimited)", error.message
    assert_equal 512_i64, OpenRsyncCrystalCore::SizeArg.parse_size("0.5K", "bwlimit", 512_i64, 'K')
  end

  def test_a_size_adjustment_below_the_minimum_is_too_small
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::SizeArg.parse_max_alloc("1M-1")
    end
    assert_equal "--max-alloc=1M-1 is too small (min: 1.00M or 0 for unlimited)", error.message
    assert_equal OpenRsyncCrystalCore::SizeArg::MIN_MAX_ALLOC,
      OpenRsyncCrystalCore::SizeArg.parse_max_alloc("1M")
    assert_equal "1.00M", OpenRsyncCrystalCore::SizeArg::MIN_MAX_ALLOC_TEXT
  end

  def test_md4_empty_and_instance_hexdigest
    assert_equal OpenRsyncCrystalCore::MD4.hexdigest(Bytes.empty),
      OpenRsyncCrystalCore::MD4.digest(Bytes.empty).hexstring
    md4 = OpenRsyncCrystalCore::MD4.new
    md4.update(Bytes.empty)
    assert_equal OpenRsyncCrystalCore::MD4.hexdigest(Bytes.empty), md4.hexdigest
    assert_equal 16, OpenRsyncCrystalCore::MD4::DIGEST_SIZE
    assert_equal 64, OpenRsyncCrystalCore::MD4::BLOCK_SIZE
  end

  def test_a_native_xxh3_stream_frees_twice
    stream = OpenRsyncCrystalCore::LibXxhash.xxh3_stream(0_u64, 64)
    return unless stream.is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH3)

    stream.free
    stream.free
  end
end
