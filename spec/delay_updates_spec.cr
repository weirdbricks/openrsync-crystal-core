require "./spec_helper"

# `--delay-updates`: where the files wait, what it refuses, and how it is
# spelled on a remote command line.
#
# The transfer itself — a file staged in a holding directory and renamed into
# place at the end — is pinned by `spec/interop_delay_updates_spec.cr`, which
# watches a real run against stock rsync 3.5.0. What is pinned here is the rule
# behind it, which a spec can state without a peer.
class DelayUpdatesSpecTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The holding directory is the caller's `--partial-dir` when one was named and
  # rsync's own `.~tmp~` otherwise (`options.c`: `if (delay_updates &&
  # !partial_dir) partial_dir = tmp_partialdir;`).
  def test_the_holding_directory_is_the_partial_directory_or_the_default
    assert_nil Options.new.delay_holding_dir
    assert_equal Receiver::DELAY_DIR, Options.new(delay_updates: true).delay_holding_dir
    assert_equal "/tmp/held",
      Options.new(delay_updates: true, partial_dir: "/tmp/held").delay_holding_dir
  end

  # Where one file is staged: rsync's `partial_dir_fname()`, which keeps a
  # relative directory beside the destination and uses an absolute one as it
  # stands.
  def test_a_staged_name_is_the_destinations_last_component
    assert_equal "sub/.~tmp~/nested.txt",
      Receiver.partial_name(Receiver::DELAY_DIR, "sub/nested.txt", "sub/nested.txt")
    assert_equal "/tmp/held/nested.txt",
      Receiver.partial_name("/tmp/held", "sub/nested.txt", "sub/nested.txt")
  end

  # Two options that write a file in place cannot be paired with it: neither
  # keeps a copy to hold back. Stock rsync refuses both pairs from its own
  # parser.
  def test_the_combinations_a_delayed_update_cannot_be_given_are_refused
    error = assert_raises(Error) do
      Options.new(recursive: true, inplace: true,
        delay_updates: true).refuse_inplace_conflicts!
    end
    assert_includes error.message.to_s, "--inplace cannot be used with --delay-updates"

    error = assert_raises(Error) do
      Options.new(recursive: true, append: AppendMode::Append,
        delay_updates: true).refuse_inplace_conflicts!
    end
    assert_includes error.message.to_s, "--append cannot be used with --delay-updates"
  end

  # A delayed update needs the whole list in hand before it can rename anything,
  # which is rsync's own reason for narrowing a *receiving* side here
  # (`set_allow_inc_recurse()` reads `!am_sender` with `delay_updates`). A push
  # keeps the letter and reads the peer's answer instead: the receiving peer is
  # the one that stages and renames, so it is the one that cannot chunk.
  def test_a_delayed_update_does_not_chunk_a_pull
    refute Options.new(recursive: true, delay_updates: true).inc_recurse?(31, TransferRole::Receiver)
    assert Options.new(recursive: true, delay_updates: true).inc_recurse?(31, TransferRole::Sender)
    assert Options.new(recursive: true).inc_recurse?(31, TransferRole::Receiver)
  end

  # The flag travels to a receiving peer and never to a sending one: the staging
  # is the side that writes the destination's work.
  def test_the_flag_is_written_for_a_receiving_peer_only
    options = Options.new(recursive: true, delay_updates: true)

    push = ServerArgs.build(options, :sender, sink: "dst/", host: "host", protocol: 31)
    pull_argv = ServerArgs.build(options, :receiver, sources: ["src/"], host: "host",
      protocol: 31)

    assert_includes push, "--delay-updates"
    refute_includes pull_argv, "--delay-updates"
  end

  # And a stock client's word is read back, in either role.
  def test_a_server_command_line_carries_the_flag
    push = OpenRsyncCrystalCore::ServerArgv.parse(
      %w[--server -logDtpre.iLsfxCIvu --delay-updates . /tmp/dst/])
    cleared = OpenRsyncCrystalCore::ServerArgv.parse(
      %w[--server -logDtpre.iLsfxCIvu --delay-updates --no-delay-updates . /tmp/dst/])

    assert push.options.delay_updates
    refute cleared.options.delay_updates
  end

  # A value on the switch is not a command line this side can read.
  def test_a_value_on_the_flag_is_refused
    error = assert_raises(Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(
        %w[--server -logDtpre.iLsfxCIvu --delay-updates=yes . /tmp/dst/])
    end

    assert_includes error.message.to_s, "--delay-updates takes no value"
  end
end
