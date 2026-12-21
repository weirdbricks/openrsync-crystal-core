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

  # `sleep` ignores its closed stdin, so the deadline is what ends the child and
  # the kill is this side's. A bare -1 would read as a crash, which is why the
  # class has to remember that it sent the signal itself.
  def test_a_child_killed_on_the_deadline_is_not_reported_as_a_crash
    child = OpenRsyncCrystalCore::Transport::Child.new(["sleep", "30"])

    assert_equal(-1, child.wait(100.milliseconds))
    assert child.exit_code == -1
    refute child.signaled?, "the deadline kill reads as the peer's own crash"
  end

  # A peer that dies from a signal of its own is what #signaled? is for: the
  # status is -1 like a kill, and only the remembered signal tells them apart.
  def test_a_child_that_dies_on_its_own_signal_is_reported_as_signaled
    child = OpenRsyncCrystalCore::Transport::Child.new(["sh", "-c", "kill -TERM $$"])
    child.close_write

    assert_equal(-1, child.wait(5.seconds))
    assert child.signaled?, "a peer killed by its own signal was read as a clean exit"
  end

  # No deadline and no signal: an ordinary exit is neither a crash nor a kill.
  def test_a_child_that_exits_normally_is_not_signaled
    child = OpenRsyncCrystalCore::Transport::Child.new(["sh", "-c", "exit 3"])
    child.close_write

    assert_equal(3, child.wait(5.seconds))
    refute child.signaled?
  end

  # A terminate this side sends is a controlled teardown, so the SIGTERM death
  # it causes must not come back as the peer having crashed.
  def test_a_terminated_child_is_not_reported_as_a_crash
    child = OpenRsyncCrystalCore::Transport::Child.new(["sleep", "30"])
    child.terminate

    assert_equal(-1, child.wait(5.seconds))
    refute child.signaled?, "our own term read as the peer's crash"
  end

  # A peer that already exited has nothing left to signal, and asking for a
  # terminate after that must not raise.
  def test_terminate_after_the_child_exited_is_harmless
    child = OpenRsyncCrystalCore::Transport::Child.new(["sh", "-c", "exit 0"])
    child.close_write
    assert_equal 0, child.wait(5.seconds)

    child.terminate
    assert_equal 0, child.wait(5.seconds)
    refute child.signaled?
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

  # A child that fills its stderr pipe must not stop writing stdout: stderr is
  # drained as it arrives, so a caller blocked reading stdout still gets the
  # rest and can read everything the peer wrote afterwards.
  def test_a_child_that_fills_stderr_does_not_deadlock_stdout
    child = OpenRsyncCrystalCore::Transport::Child.new(
      ["sh", "-c", "head -c 200000 /dev/zero >&2; printf done"])
    begin
      child.read_timeout = 5.seconds
      output = IO::Memory.new
      buffer = Bytes.new(64)
      while (read = child.read(buffer)) > 0
        output.write(buffer[0, read])
      end

      assert_equal "done", output.to_s
      stderr = child.stderr.gets_to_end
      assert_equal 200_000, stderr.bytesize
      assert_equal 0, child.wait(5.seconds)
    ensure
      child.close
    end
  end

  # A peer that stopped reading its input cannot hold #close in the buffered
  # flush before the reap deadline starts: the buffered write gets the same
  # budget and the peer is killed at about CLOSE_TIMEOUT rather than when it
  # finally exits.
  def test_close_kills_a_non_reading_child_within_its_timeout
    child = OpenRsyncCrystalCore::Transport::Child.new(["sleep", "7"])
    pid = child.pid
    # More than the pipe holds, and small enough to sit in the write buffer
    # until #close flushes it.
    child.write(Bytes.new(250_000, 1_u8))

    started = Time.instant
    child.close
    elapsed = Time.instant - started

    assert child.closed?
    refute ::Process.exists?(pid), "the child was not reaped"
    assert elapsed < OpenRsyncCrystalCore::Transport::Child::CLOSE_TIMEOUT + 1.second,
      "close waited #{elapsed} for a child that never read its input"
  end
end
