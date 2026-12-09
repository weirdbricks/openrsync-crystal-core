require "./spec_helper"

# The options this port still refuses, and the reason each carries.
#
# A refusal that names the option and says why is a diagnosis; a flag dropped
# without a word is a transfer that did something other than what was asked for.
# The two "not implemented" reasons this file was written for were replaced with
# what stock rsync 3.5.0 actually does, measured before the refusal was kept.
class RefusedOptionsTest < Minitest::Test
  # `--delay-symlinks` and `--update-links` are not options rsync has: measured,
  # stock rsync 3.5.0 answers "unknown option" and exits 1 for both, so a
  # command line carrying one was not written by a stock client. They stay
  # refused — by name, with the measurement — rather than silently ignored.
  def test_the_two_symlink_options_rsync_does_not_have_say_so
    %w[--delay-symlinks --update-links].each do |word|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::ServerArgv.parse(["--server", "-r", word, ".", "dest/"])
      end
      assert_includes error.message.to_s, word
      assert_includes error.message.to_s, "rsync 3.5.0 has no such option"
      assert_includes error.message.to_s, "unknown option"
    end
  end

  # The two device modes stay refused, each with the reason it is not safe here:
  # one would read a device node the peer named, the other would write a peer's
  # bytes through one.
  def test_the_two_device_modes_are_refused_with_their_reasons
    {
      "--copy-devices"  => "device's contents",
      "--write-devices" => "device node",
    }.each do |word, expected|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::ServerArgv.parse(["--server", "-r", word, ".", "dest/"])
      end
      assert_includes error.message.to_s, word, "for #{word}"
      assert_includes error.message.to_s, expected, "for #{word}"
    end
  end

  # `--debug` is the one this port refuses on principle rather than for lack of
  # an implementation: diagnostics are the caller's, not the peer's.
  def test_debug_stays_refused_on_principle
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(%w[--server -r --debug=ALL4 . dest/])
    end
    assert_includes error.message.to_s, "--debug"
    assert_includes error.message.to_s, "caller's"
  end
end
