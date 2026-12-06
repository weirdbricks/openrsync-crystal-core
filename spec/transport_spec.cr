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
end
