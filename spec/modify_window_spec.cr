require "./spec_helper"

# `--modify-window` / `-@`: the comparison itself, the two spellings it travels
# in, and the refusals.
#
# The rule is rsync's `same_time()`: no window means equal seconds and nothing
# said about the nanoseconds, a positive window means the two seconds may differ
# by that much, and a *negative* window is the opposite extreme — the
# nanoseconds have to agree as well.
class ModifyWindowTest < Minitest::Test
  include OpenRsyncCrystalCore

  def test_no_window_wants_equal_seconds
    assert Timestamps.same?(1_640_000_000, 0_u32, 1_640_000_000, 0_u32, 0)
    refute Timestamps.same?(1_640_000_000, 0_u32, 1_640_000_001, 0_u32, 0)
    assert Timestamps.same?(1_640_000_000, 0_u32, 1_640_000_000, 1_u32, 0),
      "a window of zero says nothing about the nanoseconds"
  end

  def test_a_window_accepts_a_difference_of_at_most_that_many_seconds
    assert Timestamps.same?(1_640_000_000, 0_u32, 1_640_000_005, 0_u32, 5)
    assert Timestamps.same?(1_640_000_005, 0_u32, 1_640_000_000, 0_u32, 5),
      "the window is a distance, not a direction"
    assert Timestamps.same?(1_640_000_000, 0_u32, 1_640_000_002, 7_u32, 2),
      "a positive window does not look at the nanoseconds"
    refute Timestamps.same?(1_640_000_000, 0_u32, 1_640_000_006, 0_u32, 5)
  end

  def test_a_negative_window_wants_the_nanoseconds_too
    assert Timestamps.same?(1_640_000_000, 5_u32, 1_640_000_000, 5_u32, -1)
    refute Timestamps.same?(1_640_000_000, 5_u32, 1_640_000_000, 6_u32, -1)
    refute Timestamps.same?(1_640_000_000, 0_u32, 1_640_000_001, 0_u32, -1)
  end

  # The two spellings rsync's own `server_options()` writes, in its own
  # direction: a receiving peer is the side that compares stamps, so a push
  # carries the number and a pull keeps it.
  def test_the_number_travels_to_a_receiving_peer_in_rsyncs_two_spellings
    push = ServerArgs.build(Options.new(recursive: true, modify_window: 5),
      :sender, sink: "dst")
    assert_includes push, "--modify-window=5"

    negative = ServerArgs.build(Options.new(recursive: true, modify_window: -3),
      :sender, sink: "dst")
    assert_includes negative, "-@-3"

    named_zero = ServerArgs.build(Options.new(recursive: true, modify_window: 0),
      :sender, sink: "dst")
    assert_includes named_zero, "--modify-window=0",
      "a named zero is an answer, and the peer's default is not"

    unset = ServerArgs.build(Options.new(recursive: true), :sender, sink: "dst")
    refute unset.any? { |word| word.starts_with?("-@") || word.starts_with?("--modify-window") }

    pull = ServerArgs.build(Options.new(recursive: true, modify_window: 5),
      :receiver, sources: ["src/"])
    refute_includes pull, "--modify-window=5"
  end

  # Both spellings are read back, with the sign that gives them their meaning.
  def test_both_spellings_are_read
    assert_equal 5, parse("-r --modify-window=5").options.stamp_window
    assert_equal(-3, parse("-r --modify-window=-3").options.stamp_window)
    assert_equal 5, parse("-r@5").options.stamp_window
    assert_equal(-3, parse("-r@-3").options.stamp_window)
    assert_equal 0, parse("-r@0").options.stamp_window
    assert_equal 0, parse("-r").options.stamp_window
    assert_nil parse("-r").options.modify_window,
      "an unset window is not the same as a named zero"
  end

  # A value that is not a number, or one that does not fit the 32 bits the
  # reference keeps it in, is refused by name rather than clamped into a window
  # nobody asked for.
  def test_a_value_that_is_not_a_number_is_refused
    ["-@x", "-r --modify-window=x", "-@", "-r --modify-window=4294967296"].each do |word|
      error = assert_raises(Error) { parse(word) }
      assert_match(/modify-window|-@/, error.message, word)
    end
  end

  private def parse(words : String) : ServerArgv::Invocation
    ServerArgv.parse(["--server"] + words.split(' ') + [".", "dst/"])
  end
end
