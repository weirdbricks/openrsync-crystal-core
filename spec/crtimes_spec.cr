require "./spec_helper"

# `--crtimes` / `-N`: a refusal, measured.
#
# Linux keeps a creation time in no `stat` field it publishes, and stock rsync
# 3.5.0 is built without creation-time support there (`SUPPORT_CRTIMES` is a
# Darwin and Cygwin feature): `rsync --crtimes` refuses on its own command line
# with "This rsync does not support --crtimes (-N)" and exit 1, and
# `rsync --server … -N` refuses with "The server does not support --crtimes
# (-N)", also exit 1, before a byte moves. This port has no field to put one in
# either, so the contract is the refusal — spelled the same way, with the same
# exit code — and nothing on the wire.
class CrtimesTest < Minitest::Test
  include OpenRsyncCrystalCore

  # Both spellings, in the short cluster and as the long name, are refused by
  # name and with the measured reason.
  def test_both_spellings_are_refused
    ["-N", "-rltN", "--crtimes"].each do |word|
      error = assert_raises(Error) { parse([word]) }
      assert_match(/crtimes/, error.message, word)
      assert_match(/stock rsync 3\.5\.0 on Linux has no creation times either/,
        error.message, word)
    end
  end

  # The refusal is the server's own, and its exit status is rsync's syntax
  # error: 1, which is what a stock server answers for the same word.
  def test_the_server_refuses_with_rsyncs_own_status
    status = Server.run(["--server", "-rltN", ".", "/tmp"], IO::Memory.new,
      IO::Memory.new, IO::Memory.new)

    assert_equal 1, status
  end

  # The long spelling carries no value, so a value on it is a second reason to
  # refuse — and the option is refused before that question is even asked, which
  # is the answer that names the real problem.
  def test_a_value_is_not_read_either
    error = assert_raises(Error) { parse(["--crtimes=now"]) }
    assert_match(/crtimes/, error.message)
  end

  # A peer's `--no-crtimes` is not a word this port knows at all, which is the
  # same answer every unknown option gets: a command line this side cannot act
  # on is refused rather than half-honoured.
  def test_the_negative_spelling_is_an_unknown_option
    error = assert_raises(Error) { parse(["--no-crtimes"]) }
    assert_match(/unknown option --no-crtimes/, error.message)
  end

  private def parse(words : Array(String)) : ServerArgv::Invocation
    ServerArgv.parse(["--server"] + words + [".", "/tmp"])
  end
end
