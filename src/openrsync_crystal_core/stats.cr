# Copyright (c) 2019 Kristaps Dzonsons <kristaps@bsd.lv>
# Copyright (c) 2024, Klara, Inc.
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

module OpenRsyncCrystalCore
  # What one transfer did, the counters openrsync keeps in `struct sess` and
  # prints through `stats_output()` and `stats_log()` (`session.c`).
  #
  # Nothing here prints on its own: this layer has no terminal, so a caller
  # asks for the numbers and decides where they go. `Sender` and `Receiver`
  # fill their own copy as they work.
  class TransferStats
    # Entries in the file list.
    property total_files : Int64

    # Regular files whose bytes moved.
    property files_transferred : Int64

    # Sum of every entry's size.
    property total_size : Int64

    # Sum of the sizes of the files that moved.
    property transferred_size : Int64

    # Bytes sent as literals rather than as a reference to a block the peer
    # already had, openrsync's `total_unmatched`.
    property unmatched : Int64

    # Bytes taken from blocks the peer already had, `total_matched`.
    property matched : Int64

    # Bytes the file list took on the wire.
    property file_list_size : Int64

    # Bytes written to the peer.
    property sent : Int64

    # Bytes read from the peer.
    property received : Int64

    # What the peer said it sent and received, when it said anything: at this
    # protocol only the sending side of a transfer reports them.
    property peer_sent : Int64
    property peer_received : Int64

    def initialize
      @total_files = 0_i64
      @files_transferred = 0_i64
      @total_size = 0_i64
      @transferred_size = 0_i64
      @unmatched = 0_i64
      @matched = 0_i64
      @file_list_size = 0_i64
      @sent = 0_i64
      @received = 0_i64
      @peer_sent = 0_i64
      @peer_received = 0_i64
    end

    # Counts the entries of a file list, which is where `total_files` and
    # `total_size` come from.
    def count_list(entries : Enumerable(FileEntry)) : Nil
      entries.each do |entry|
        @total_files += 1
        @total_size += entry.size
      end
    end

    # Takes the bytes this side wrote and read off the wire.
    def count_wire(wire : Wire) : Nil
      @sent = wire.total_write
      @received = wire.total_read
    end

    # The `--stats` block, one line per counter, in openrsync's order.
    def report(io : IO) : Nil
      io.puts "Number of files: #{@total_files}"
      io.puts "Number of files transferred: #{@files_transferred}"
      io.puts "Total file size: #{@total_size} bytes"
      io.puts "Total transferred file size: #{@transferred_size} bytes"
      io.puts "Unmatched data: #{@unmatched} bytes"
      io.puts "Matched data: #{@matched} bytes"
      io.puts "File list size: #{@file_list_size} bytes"
      io.puts "Total sent: #{@sent} bytes"
      io.puts "Total received: #{@received} bytes"
    end

    # The two lines every verbose run ends with, `stats_log()`.
    def summary(io : IO, elapsed : Time::Span) : Nil
      seconds = elapsed.total_seconds
      rate = seconds > 0 ? ((@sent + @received) / seconds).to_i64 : 0_i64
      io.puts "sent #{@sent} bytes  received #{@received} bytes  #{rate} bytes/sec"

      total = @sent + @received
      speedup = total > 0 ? @total_size.to_f / total : 0.0
      io.puts "total size is #{@total_size}  speedup is #{"%.2f" % speedup}"
    end
  end

  # The `--progress` line, ported from `rsync_progress()` in openrsync
  # `client.c`: bytes so far, the percentage of the file, the rate, the time
  # taken and how many files are left. A line is written at most once per
  # interval, so a fast transfer does not drown the terminal.
  class Progress
    # Least time between two lines.
    DEFAULT_INTERVAL = 0.5.seconds

    def initialize(@io : IO, @interval : Time::Span = DEFAULT_INTERVAL,
                   @clock : Proc(Time::Instant) = -> { Time.instant })
      @started = nil.as(Time::Instant?)
      @last_time = nil.as(Time::Instant?)
      @last_bytes = 0_i64
      @count = 0_i64
    end

    # Reports `so_far` of `total` bytes of the current file. `finished` is the
    # end of that file, and `remaining` how many files are still to come.
    #
    # The clock and the byte counter are per file: finishing one starts the
    # next from zero, so its rate is its own bytes over its own time instead
    # of a difference against the file before it. A line is still written at
    # most once per interval within a file. Both roles report a file once,
    # at its end, so an update can be the first and the last of its file;
    # such a line prints at once instead of arming a clock nobody reads.
    def update(so_far : Int64, total : Int64, finished : Bool,
               remaining : Int64) : Nil
      now = @clock.call
      started = @started
      if started.nil?
        @started = now
        started = now
        return unless finished
      end

      last = @last_time || started
      return if !finished && now - last < @interval

      elapsed = finished ? now - started : now - last
      rate = rate_of(finished ? so_far : so_far - @last_bytes, elapsed)
      owed = finished ? elapsed : remaining_time(rate, total - so_far)
      @count += 1 if finished

      percent = total > 0 ? (so_far * 100.0 / total).to_i64 : 0_i64
      @io.puts "#{so_far} #{percent}% #{rate}B/s #{clock_text(owed)} " \
               "(xfer##{@count}, to-check=#{remaining})"

      if finished
        @started = nil
        @last_time = nil
        @last_bytes = 0_i64
      else
        @last_time = now
        @last_bytes = so_far
      end
    end

    # Seconds left at `rate`, or zero when there is no rate to go on.
    private def remaining_time(rate : Int64, left : Int64) : Time::Span
      return Time::Span.zero unless rate > 0 && left > 0

      (left / rate).seconds
    end

    # A rate as bytes per second. openrsync switches to KB/s and MB/s past a
    # thousand; a raw count is the same information without a rounding that a
    # caller cannot undo.
    private def rate_of(bytes : Int64, elapsed : Time::Span) : Int64
      seconds = elapsed.total_seconds
      return 0_i64 unless seconds > 0

      (bytes / seconds).to_i64
    end

    # A duration as `mm:ss`, or `hh:mm:ss` once it runs past an hour.
    private def clock_text(span : Time::Span) : String
      total = span.total_seconds.to_i64.abs
      hours = total // 3600
      minutes = ((total % 3600) // 60).to_s.rjust(2, '0')
      seconds = (total % 60).to_s.rjust(2, '0')
      hours.zero? ? "#{minutes}:#{seconds}" : "#{hours}:#{minutes}:#{seconds}"
    end
  end
end
