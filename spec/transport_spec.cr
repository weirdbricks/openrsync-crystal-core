require "./spec_helper"

class TransportTest < Minitest::Test
  def test_round_trips_bytes_through_a_child
    child = OpenRsyncCrystalCore::Transport::Child.new(["cat"])
    child.write("hello".to_slice)
    child.close_write

    buffer = Bytes.new(16)
    read = child.read(buffer)
    assert_equal "hello", String.new(buffer[0, read])
    assert_equal 0, child.wait(5.seconds)
  end

  def test_exposes_the_childs_status_and_stderr
    child = OpenRsyncCrystalCore::Transport::Child.new(["sh", "-c", "echo boom >&2; exit 3"])
    child.close_write

    assert_equal "boom\n", child.stderr.gets(chomp: false)
    assert_equal 3, child.wait(5.seconds)
  end

  def test_wait_with_a_deadline_kills_a_wedged_child
    child = OpenRsyncCrystalCore::Transport::Child.new(["sleep", "30"])
    started = Time.instant
    status = child.wait(100.milliseconds)
    elapsed = Time.instant - started

    assert_equal(-1, status)
    assert elapsed < 5.seconds
  end

  def test_rejects_an_empty_command
    assert_raises(ArgumentError) { OpenRsyncCrystalCore::Transport::Child.new([] of String) }
  end

  # Closing has to reap the child, not just close the pipes, and a second
  # close has to be harmless. `cat` exits as soon as its stdin closes, so the
  # bounded wait in `close` sees it go without waiting out the deadline.
  def test_close_reaps_the_child_and_is_idempotent
    child = OpenRsyncCrystalCore::Transport::Child.new(["cat"])
    pid = child.pid

    started = Time.instant
    child.close
    elapsed = Time.instant - started

    assert child.closed?
    refute ::Process.exists?(pid), "the child was not reaped"
    assert elapsed < OpenRsyncCrystalCore::Transport::Child::CLOSE_TIMEOUT

    child.close
    assert child.closed?
  end

  # A child that already exited through #wait has nothing left to collect, so
  # a later close must not hang or raise.
  def test_close_after_wait_is_harmless
    child = OpenRsyncCrystalCore::Transport::Child.new(["sh", "-c", "exit 3"])
    child.close_write
    assert_equal 3, child.wait(5.seconds)

    child.close
    assert child.closed?
  end
end
