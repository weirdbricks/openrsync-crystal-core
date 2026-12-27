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

  REG  = 0o100644_u32
  DIR  = 0o040755_u32
  LINK = 0o120777_u32
  CHAR = 0o020666_u32
  FIFO = 0o010644_u32
  SOCK = 0o140755_u32

  def entry(name : String, mode : UInt32, size : Int64 = 0_i64) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(name, size: size, mode: mode)
  end

  # The block as stock prints it at protocol 31 for a receiver: the blank line
  # first, the counters in stock's order, and the file-list times the peer sent.
  def test_the_report_names_every_counter_in_stock_order
    stats = OpenRsyncCrystalCore::TransferStats.new
    stats.protocol = 31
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
      "",
      "Number of files: 3",
      "Number of created files: 0",
      "Number of deleted files: 0",
      "Number of regular files transferred: 2",
      "Total file size: 4,096 bytes",
      "Total transferred file size: 2,048 bytes",
      "Literal data: 100 bytes",
      "Matched data: 900 bytes",
      "File list size: 42",
      "File list generation time: 0.000 seconds",
      "File list transfer time: 0.000 seconds",
      "Total bytes sent: 7",
      "Total bytes received: 11",
    ].join('\n') + "\n"

    assert_equal expected, io.to_s
  end

  # Stock prints a created line from 29 and a deleted line only from 31, and
  # the file-list times of a receiver only from 29 (a sender prints its own at
  # every protocol).
  def test_the_lines_a_protocol_does_not_know_are_left_out
    stats = OpenRsyncCrystalCore::TransferStats.new
    stats.protocol = 27
    io = IO::Memory.new
    stats.report(io)
    lines = io.to_s.lines
    refute lines.any?(&.starts_with?("Number of created files"))
    refute lines.any?(&.starts_with?("Number of deleted files"))
    refute lines.any?(&.starts_with?("File list generation time"))

    stats.sending = true
    io = IO::Memory.new
    stats.report(io)
    assert io.to_s.includes?("File list generation time: 0.000 seconds\n")
    refute io.to_s.includes?("Number of created files")
  end

  def test_a_count_of_zero_leaves_its_breakdown_out
    stats = OpenRsyncCrystalCore::TransferStats.new
    stats.protocol = 31
    io = IO::Memory.new
    stats.report(io)
    assert io.to_s.includes?("\nNumber of files: 0\nNumber of created files: 0\n" \
                             "Number of deleted files: 0\n")
  end

  def test_the_breakdown_names_each_kind_that_has_an_entry
    stats = OpenRsyncCrystalCore::TransferStats.new
    stats.protocol = 31
    stats.count_list([
      entry(".", DIR), entry("a", DIR), entry("f", REG, 1000_i64),
      entry("l", LINK, 2_i64), entry("p", FIFO), entry("s", SOCK),
    ])
    stats.count_created(entry("f", REG))
    stats.count_created(entry("p", FIFO))

    io = IO::Memory.new
    stats.report(io)
    lines = io.to_s.lines
    assert_equal "Number of files: 6 (reg: 1, dir: 2, link: 1, special: 2)", lines[1]
    assert_equal "Number of created files: 2 (reg: 1, special: 1)", lines[2]
    assert_equal "Number of deleted files: 0", lines[3]
  end

  # The total is every entry's length but a directory's: stock counts a link's
  # target length and each name of a hard link, and nothing for a directory.
  def test_the_total_size_leaves_directories_out
    stats = OpenRsyncCrystalCore::TransferStats.new
    stats.count_list([
      entry(".", DIR, 4096_i64), entry("f", REG, 1000_i64),
      entry("h", REG, 1000_i64), entry("l", LINK, 33_i64),
      entry("p", FIFO, 0_i64), entry("c", CHAR, 0_i64),
    ])
    assert_equal 6_i64, stats.total_files
    assert_equal 2033_i64, stats.total_size
  end

  def test_the_total_size_saturates_and_the_count_is_grouped_without_overflow
    stats = OpenRsyncCrystalCore::TransferStats.new
    stats.protocol = 31
    stats.count_list([
      entry("a", REG, Int64::MAX), entry("b", REG, Int64::MAX),
    ])
    assert_equal Int64::MAX, stats.total_size

    io = IO::Memory.new
    stats.report(io)
    assert io.to_s.includes?("Total file size: 9,223,372,036,854,775,807 bytes\n")
  end

  def test_counts_are_grouped_by_threes
    assert_equal "0", OpenRsyncCrystalCore::TransferStats.grouped(0_i64)
    assert_equal "999", OpenRsyncCrystalCore::TransferStats.grouped(999_i64)
    assert_equal "1,000", OpenRsyncCrystalCore::TransferStats.grouped(1000_i64)
    assert_equal "12,345,678", OpenRsyncCrystalCore::TransferStats.grouped(12_345_678_i64)
    assert_equal "-1,234", OpenRsyncCrystalCore::TransferStats.grouped(-1234_i64)
    assert_equal "1,234.50", OpenRsyncCrystalCore::TransferStats.grouped_fixed(1234.5)
    assert_equal "0.00", OpenRsyncCrystalCore::TransferStats.grouped_fixed(0.0)
  end

  def test_the_summary_reports_the_rate_and_the_speedup
    stats = OpenRsyncCrystalCore::TransferStats.new
    stats.total_size = 3000_i64
    stats.sent = 100_i64
    stats.received = 200_i64

    io = IO::Memory.new
    stats.summary(io, 1.second)

    assert_equal "\nsent 100 bytes  received 200 bytes  300.00 bytes/sec\n" \
                 "total size is 3,000  speedup is 10.00\n", io.to_s
  end

  def test_a_dry_run_says_so_after_the_speedup
    stats = OpenRsyncCrystalCore::TransferStats.new
    stats.total_size = 3000_i64
    stats.sent = 100_i64
    stats.received = 200_i64
    stats.summary_note = " (DRY RUN)"

    io = IO::Memory.new
    stats.summary(io, 1.second)
    assert io.to_s.ends_with?("total size is 3,000  speedup is 10.00 (DRY RUN)\n")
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
  # often than the interval allows. Within a file a line ends with two spaces
  # and a carriage return at its start, so the next one overwrites it.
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
    assert_equal "\r            500  50%    0.49kB/s    0:00:01  ", io.to_s
  end

  def test_a_finished_file_reports_the_whole_run
    io = IO::Memory.new
    clock = FakeClock.new
    progress = OpenRsyncCrystalCore::Progress.new(io, 0.5.seconds, -> { clock.now })

    progress.update(0_i64, 2000_i64, false, 2_i64)
    clock.advance(2.seconds)
    progress.update(2000_i64, 2000_i64, true, 1_i64, 2_i64)

    assert_equal "\r          2,000 100%    0.98kB/s    0:00:02 (xfr#1, to-chk=1/2)\n",
      io.to_s
  end

  # Each file starts from zero: its rate is its own bytes over its own time,
  # not a difference against the file before it. Two files therefore produce
  # two independent first lines and two independent last lines.
  # `-h` and `-hh` as stock 3.5.0 prints them (measured): sizes below 1000
  # (1024) stay digits, larger ones scale with two decimals, and the rate
  # scales the same way; the speedup keeps its commas at every level but Plain.
  def test_the_size_levels_scale_as_stock_does
    {
      {999_i64, OpenRsyncCrystalCore::HumanLevel::Decimal}        => "999",
      {1000_i64, OpenRsyncCrystalCore::HumanLevel::Decimal}       => "1.00K",
      {1248_i64, OpenRsyncCrystalCore::HumanLevel::Decimal}       => "1.25K",
      {999999_i64, OpenRsyncCrystalCore::HumanLevel::Decimal}     => "1000.00K",
      {1234567_i64, OpenRsyncCrystalCore::HumanLevel::Decimal}    => "1.23M",
      {1073741824_i64, OpenRsyncCrystalCore::HumanLevel::Decimal} => "1.07G",
      {1000_i64, OpenRsyncCrystalCore::HumanLevel::Binary}        => "1,000",
      {1024_i64, OpenRsyncCrystalCore::HumanLevel::Binary}        => "1.00K",
      {1248_i64, OpenRsyncCrystalCore::HumanLevel::Binary}        => "1.22K",
      {999999_i64, OpenRsyncCrystalCore::HumanLevel::Binary}      => "976.56K",
      {1234567_i64, OpenRsyncCrystalCore::HumanLevel::Binary}     => "1.18M",
      {1234567_i64, OpenRsyncCrystalCore::HumanLevel::Grouped}    => "1,234,567",
      {1234567_i64, OpenRsyncCrystalCore::HumanLevel::Plain}      => "1234567",
    }.each do |(value, level), expected|
      assert_equal expected, OpenRsyncCrystalCore::TransferStats.size_text(value, level), "#{value} at #{level}"
    end

    assert_equal "2.47M", OpenRsyncCrystalCore::TransferStats.rate_text(2469992.0, OpenRsyncCrystalCore::HumanLevel::Decimal)
    assert_equal "2.36M", OpenRsyncCrystalCore::TransferStats.rate_text(2469992.0, OpenRsyncCrystalCore::HumanLevel::Binary)
    assert_equal "180.00", OpenRsyncCrystalCore::TransferStats.rate_text(180.0, OpenRsyncCrystalCore::HumanLevel::Decimal)
    assert_equal "2469992.00", OpenRsyncCrystalCore::TransferStats.rate_text(2469992.0, OpenRsyncCrystalCore::HumanLevel::Plain)
    assert_equal "2,469,992.00", OpenRsyncCrystalCore::TransferStats.rate_text(2469992.0, OpenRsyncCrystalCore::HumanLevel::Grouped)

    assert_equal "166666.67", OpenRsyncCrystalCore::TransferStats.ratio_text(166666.67, OpenRsyncCrystalCore::HumanLevel::Plain)
    assert_equal "166,666.67", OpenRsyncCrystalCore::TransferStats.ratio_text(166666.67, OpenRsyncCrystalCore::HumanLevel::Decimal)
    assert_equal "1,501", OpenRsyncCrystalCore::TransferStats.count_text(1501_i64, OpenRsyncCrystalCore::HumanLevel::Binary)
    assert_equal "1501", OpenRsyncCrystalCore::TransferStats.count_text(1501_i64, OpenRsyncCrystalCore::HumanLevel::Plain)
  end

  # The report and the summary take the level; the default is today's output.
  def test_the_report_and_summary_take_the_level
    stats = OpenRsyncCrystalCore::TransferStats.new
    stats.protocol = 31
    stats.total_files = 1501_i64
    stats.files_transferred = 1500_i64
    stats.total_size = 1234567_i64
    stats.unmatched = 1234567_i64
    stats.sent = 1234961_i64
    stats.received = 35_i64

    plain = IO::Memory.new
    stats.report(plain, OpenRsyncCrystalCore::HumanLevel::Plain)
    assert plain.to_s.includes?("Number of files: 1501\n")
    assert plain.to_s.includes?("Total file size: 1234567 bytes\n")

    decimal = IO::Memory.new
    stats.report(decimal, OpenRsyncCrystalCore::HumanLevel::Decimal)
    assert decimal.to_s.includes?("Number of files: 1,501\n")
    assert decimal.to_s.includes?("Total file size: 1.23M bytes\n")
    assert decimal.to_s.includes?("Total bytes sent: 1.23M\n")
    assert decimal.to_s.includes?("Total bytes received: 35\n")

    default = IO::Memory.new
    stats.report(default)
    assert default.to_s.includes?("Total file size: 1,234,567 bytes\n")

    summary = IO::Memory.new
    stats.summary(summary, 0.5.seconds, OpenRsyncCrystalCore::HumanLevel::Decimal)
    assert summary.to_s.includes?("sent 1.23M bytes  received 35 bytes  2.47M bytes/sec\n")
    assert summary.to_s.includes?("total size is 1.23M  speedup is 1.00\n")
  end

  # The progress line's bytes-so-far column takes the level, and its file
  # counters stay plain (stock prints `to-chk=1/1501` at every level).
  def test_the_progress_line_takes_the_level
    io = IO::Memory.new
    clock = FakeClock.new
    progress = OpenRsyncCrystalCore::Progress.new(io, 0.5.seconds, -> { clock.now }, OpenRsyncCrystalCore::HumanLevel::Decimal)

    progress.update(0_i64, 1234567_i64, false, 3_i64)
    clock.advance(1.second)
    progress.update(32768_i64, 1234567_i64, false, 3_i64)
    assert io.to_s.starts_with?("\r" + "32.77K".rjust(15) + "   2%")

    io = IO::Memory.new
    clock = FakeClock.new
    progress = OpenRsyncCrystalCore::Progress.new(io, 0.5.seconds, -> { clock.now }, OpenRsyncCrystalCore::HumanLevel::Decimal)
    progress.update(0_i64, 2000_i64, false, 2_i64)
    clock.advance(2.seconds)
    progress.update(2000_i64, 2000_i64, true, 1_i64, 1501_i64)
    assert io.to_s.ends_with?("(xfr#1, to-chk=1/1501)\n")
  end

  def test_each_file_gets_its_own_clock_and_byte_counter
    io = IO::Memory.new
    clock = FakeClock.new
    progress = OpenRsyncCrystalCore::Progress.new(io, 0.5.seconds, -> { clock.now })

    progress.update(0_i64, 1000_i64, false, 1_i64)
    clock.advance(1.second)
    progress.update(500_i64, 1000_i64, false, 1_i64)
    clock.advance(1.second)
    progress.update(1000_i64, 1000_i64, true, 1_i64, 2_i64)

    progress.update(0_i64, 2000_i64, false, 0_i64)
    clock.advance(1.second)
    progress.update(1000_i64, 2000_i64, false, 0_i64)
    clock.advance(1.second)
    progress.update(2000_i64, 2000_i64, true, 0_i64, 2_i64)

    chunks = io.to_s.split('\r').reject(&.empty?)
    assert_equal "            500  50%    0.49kB/s    0:00:01  ", chunks[0]
    assert_equal "          1,000 100%    0.49kB/s    0:00:02 (xfr#1, to-chk=1/2)\n", chunks[1]
    assert_equal "          1,000  50%    0.98kB/s    0:00:01  ", chunks[2]
    assert_equal "          2,000 100%    0.98kB/s    0:00:02 (xfr#2, to-chk=0/2)\n", chunks[3]
  end

  # Incremental recursion prints `ir-chk` while the list is still arriving.
  def test_a_list_still_arriving_is_marked_ir_chk
    io = IO::Memory.new
    clock = FakeClock.new
    progress = OpenRsyncCrystalCore::Progress.new(io, 0.5.seconds, -> { clock.now })

    progress.update(10_i64, 10_i64, true, 4_i64, 5_i64, incremental: true)
    assert io.to_s.ends_with?(" (xfr#1, ir-chk=4/5)\n")
  end
end
