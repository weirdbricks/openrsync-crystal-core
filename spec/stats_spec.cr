require "./spec_helper"

class StatsTest < Minitest::Test
  # A clock the test moves by hand, so a rate and a duration are exact.
  class FakeClock
    getter now : Time::Instant

    def initialize
      @now = Time.instant
    end

    def advance(span : Time::Span) : Nil
      @now += span
    end
  end

  def test_the_report_names_every_counter_in_openrsync_order
    stats = OpenRsyncCrystalCore::TransferStats.new
    stats.total_files = 3_i64
    stats.files_transferred = 2_i64
    stats.total_size = 4096_i64
    stats.transferred_size = 2048_i64
    stats.unmatched = 100_i64
    stats.matched = 900_i64
    stats.file_list_size = 42_i64
    stats.sent = 7_i64
    stats.received = 11_i64

    io = IO::Memory.new
    stats.report(io)

    expected = [
      "Number of files: 3",
      "Number of files transferred: 2",
      "Total file size: 4096 bytes",
      "Total transferred file size: 2048 bytes",
      "Unmatched data: 100 bytes",
      "Matched data: 900 bytes",
      "File list size: 42 bytes",
      "Total sent: 7 bytes",
      "Total received: 11 bytes",
    ].join('\n') + "\n"

    assert_equal expected, io.to_s
  end

  def test_the_summary_reports_the_rate_and_the_speedup
    stats = OpenRsyncCrystalCore::TransferStats.new
    stats.total_size = 3000_i64
    stats.sent = 100_i64
    stats.received = 200_i64

    io = IO::Memory.new
    stats.summary(io, 1.second)

    assert_equal "sent 100 bytes  received 200 bytes  300 bytes/sec\n" \
                 "total size is 3000  speedup is 10.00\n", io.to_s
  end

  def test_counting_a_list_and_the_wire
    stats = OpenRsyncCrystalCore::TransferStats.new
    stats.count_list([
      OpenRsyncCrystalCore::FileEntry.new("a", size: 10_i64),
      OpenRsyncCrystalCore::FileEntry.new("b", size: 20_i64),
    ])
    assert_equal 2_i64, stats.total_files
    assert_equal 30_i64, stats.total_size

    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.write_int(7)
    stats.count_wire(wire)
    assert_equal 4_i64, stats.sent
    assert_equal 0_i64, stats.received
  end

  # The first update only starts the clock, and a line is written no more
  # often than the interval allows.
  def test_progress_waits_for_the_interval
    io = IO::Memory.new
    clock = FakeClock.new
    progress = OpenRsyncCrystalCore::Progress.new(io, 0.5.seconds, -> { clock.now })

    progress.update(0_i64, 1000_i64, false, 3_i64)
    assert_equal "", io.to_s

    progress.update(100_i64, 1000_i64, false, 3_i64)
    assert_equal "", io.to_s

    clock.advance(1.second)
    progress.update(500_i64, 1000_i64, false, 3_i64)
    assert_equal "500 50% 500B/s 00:01 (xfer#0, to-check=3)\n", io.to_s
  end

  def test_a_finished_file_reports_the_whole_run
    io = IO::Memory.new
    clock = FakeClock.new
    progress = OpenRsyncCrystalCore::Progress.new(io, 0.5.seconds, -> { clock.now })

    progress.update(0_i64, 2000_i64, false, 2_i64)
    clock.advance(2.seconds)
    progress.update(2000_i64, 2000_i64, true, 1_i64)

    assert_equal "2000 100% 1000B/s 00:02 (xfer#1, to-check=1)\n", io.to_s
  end

  # Each file starts from zero: its rate is its own bytes over its own time,
  # not a difference against the file before it. Two files therefore produce
  # two independent first lines and two independent last lines.
  def test_each_file_gets_its_own_clock_and_byte_counter
    io = IO::Memory.new
    clock = FakeClock.new
    progress = OpenRsyncCrystalCore::Progress.new(io, 0.5.seconds, -> { clock.now })

    progress.update(0_i64, 1000_i64, false, 1_i64)
    clock.advance(1.second)
    progress.update(500_i64, 1000_i64, false, 1_i64)
    clock.advance(1.second)
    progress.update(1000_i64, 1000_i64, true, 1_i64)

    progress.update(0_i64, 2000_i64, false, 0_i64)
    clock.advance(1.second)
    progress.update(1000_i64, 2000_i64, false, 0_i64)
    clock.advance(1.second)
    progress.update(2000_i64, 2000_i64, true, 0_i64)

    lines = io.to_s.lines
    assert_equal "500 50% 500B/s 00:01 (xfer#0, to-check=1)", lines[0]
    assert_equal "1000 100% 500B/s 00:02 (xfer#1, to-check=1)", lines[1]
    assert_equal "1000 50% 1000B/s 00:01 (xfer#1, to-check=0)", lines[2]
    assert_equal "2000 100% 1000B/s 00:02 (xfer#2, to-check=0)", lines[3]
  end
end
