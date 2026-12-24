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
  # How stock's `-h` (`human_readable`) writes a number in the statistics and
  # the progress line, measured with stock rsync 3.5.0. `--no-h` is Plain, the
  # default is Grouped (commas), `-h` is Decimal (base 1000, K/M/G/T with two
  # decimals) and `-hh` is Binary (base 1024); a third `h` changes nothing.
  #
  # Counts (`Number of files`, the breakdowns, the speedup) take commas at
  # every level but Plain. Byte counts and rates are the ones Decimal and
  # Binary scale, below 1000 (1024) as plain digits. The progress line's file
  # counters (`to-chk=`, `xfr#`) are plain at every level.
  enum HumanLevel
    Plain   = 0
    Grouped = 1
    Decimal = 2
    Binary  = 3
  end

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

    # The delta counts `-vv` reports as `total:` (`match_report()`): blocks the
    # peer already had, windows whose weak checksum named a block (hash hits),
    # and the hits whose strong checksum did not match (false alarms).
    property matches : Int64
    property hash_hits : Int64
    property false_alarms : Int64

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

    # How many names the receiving side removed, broken down the way the
    # deletion report of a protocol-31 peer is (`write_del_stats()`): a total
    # and then one count per kind, the kinds adding up to it.
    property deleted_files : Int64
    property deleted_dirs : Int64
    property deleted_symlinks : Int64
    property deleted_devices : Int64
    property deleted_specials : Int64

    # 4 KiB logical blocks the receiver touched, which protocol 33 reports to
    # the sender (`MSG_BLOCK_STATS`). Zero until one says so.
    property touched_blocks_4k : Int64

    # How long the sending side took to build its file list, in milliseconds,
    # and how long that list took to cross. A receiving peer reads both in the
    # closing statistics from protocol 29 and prints them as the file-list
    # generation and transfer times (rsync's `stats.flist_buildtime` and
    # `stats.flist_xfertime`). rsync never reports a build time of zero, so
    # neither does this port.
    property file_list_build_ms : Int64

    # The same measurement for the list's own crossing.
    property file_list_xfer_ms : Int64

    # The entries of the list by kind, for the breakdown `--stats` prints after
    # the count, and the entries this side made (or, in a dry run, would have
    # made) by kind, which is what the created line counts.
    property listed : Kinds
    property created : Kinds

    # The protocol the peers settled on. Which lines the report has depends on
    # it: created names from 29, deletions from 31 (stock prints neither before).
    property protocol : Int32

    # Whether this side sent the transfer. A sender prints the file-list times
    # it measured at every protocol; a receiver prints the ones its peer sent,
    # which exist from 29.
    property? sending : Bool

    # What the summary says after its speedup: ` (DRY RUN)` or ` (BATCH ONLY)`,
    # or nothing.
    property summary_note : String

    def initialize
      @listed = Kinds.new
      @created = Kinds.new
      @protocol = DEFAULT_PROTOCOL
      @sending = false
      @summary_note = ""
      @total_files = 0_i64
      @files_transferred = 0_i64
      @total_size = 0_i64
      @transferred_size = 0_i64
      @unmatched = 0_i64
      @matched = 0_i64
      @matches = 0_i64
      @hash_hits = 0_i64
      @false_alarms = 0_i64
      @file_list_size = 0_i64
      @sent = 0_i64
      @received = 0_i64
      @peer_sent = 0_i64
      @peer_received = 0_i64
      @deleted_files = 0_i64
      @deleted_dirs = 0_i64
      @deleted_symlinks = 0_i64
      @deleted_devices = 0_i64
      @deleted_specials = 0_i64
      @touched_blocks_4k = 0_i64
      @file_list_build_ms = 0_i64
      @file_list_xfer_ms = 0_i64
    end

    # The protocol a report assumes until the run settles one. It is the newest
    # this port speaks, so a report built without a run has every line.
    DEFAULT_PROTOCOL = 32

    # Entry counts by kind, in the order stock prints them: regular files, then
    # directories, symbolic links, devices (character and block) and specials
    # (fifos and sockets). `breakdown` is what follows a count on the line.
    class Kinds
      property regular : Int64
      property directories : Int64
      property links : Int64
      property devices : Int64
      property specials : Int64

      def initialize(@regular = 0_i64, @directories = 0_i64, @links = 0_i64,
                     @devices = 0_i64, @specials = 0_i64)
      end

      # Counts one entry, by the file type bits of its `mode`. A mode with no
      # type bits is a regular file, as the file list reads it.
      def add(mode : UInt32) : Nil
        case mode & FileEntry::FORMAT_MASK
        when FileEntry::FORMAT_DIR                            then @directories += 1
        when FileEntry::FORMAT_LINK                           then @links += 1
        when FileEntry::FORMAT_CHAR, FileEntry::FORMAT_BLOCK  then @devices += 1
        when FileEntry::FORMAT_FIFO, FileEntry::FORMAT_SOCKET then @specials += 1
        else                                                       @regular += 1
        end
      end

      def total : Int64
        @regular + @directories + @links + @devices + @specials
      end

      # ` (reg: 3, dir: 2)`, naming only the kinds that have an entry, or an
      # empty string when there is none, as stock leaves the breakdown out.
      def breakdown(level : HumanLevel = HumanLevel::Grouped) : String
        return "" if total.zero?

        parts = [] of String
        parts << "reg: #{TransferStats.count_text(@regular, level)}" unless @regular.zero?
        parts << "dir: #{TransferStats.count_text(@directories, level)}" unless @directories.zero?
        parts << "link: #{TransferStats.count_text(@links, level)}" unless @links.zero?
        parts << "dev: #{TransferStats.count_text(@devices, level)}" unless @devices.zero?
        parts << "special: #{TransferStats.count_text(@specials, level)}" unless @specials.zero?
        " (#{parts.join(", ")})"
      end
    end

    # A count with a comma between every three digits, as stock's `comma_num()`
    # prints it. It works on the decimal text, so `Int64::MAX` needs no wider
    # type.
    def self.grouped(value : Int64) : String
      group_digits(value.to_s)
    end

    # The same grouping for the decimal text of a whole number, with an
    # optional leading minus.
    def self.group_digits(text : String) : String
      sign = text.starts_with?('-') ? "-" : ""
      digits = sign.empty? ? text : text[1..]
      head = digits.size % 3
      String.build do |io|
        io << sign
        digits.each_char.with_index do |char, index|
          io << ',' if index > 0 && index >= head && (index - head) % 3 == 0
          io << char
        end
      end
    end

    # A value with two decimals and its whole part grouped, as stock's
    # `comma_dnum(value, 2)` prints a rate or a speedup. A float this large is
    # formatted as text, so no integer width is passed.
    def self.grouped_fixed(value : Float64) : String
      whole, fraction = ("%.2f" % value).split('.')
      "#{group_digits(whole)}.#{fraction}"
    end

    # A count at `level`: plain digits, or grouped with commas.
    def self.count_text(value : Int64, level : HumanLevel) : String
      level.plain? ? value.to_s : grouped(value)
    end

    # A byte count at `level`. Decimal and Binary print a count below 1000
    # (1024) as it is, and a larger one in K, M, G or T with two decimals.
    def self.size_text(value : Int64, level : HumanLevel) : String
      case level
      in .plain?   then value.to_s
      in .grouped? then grouped(value)
      in .decimal? then value < 1000 ? value.to_s : scaled(value.to_f, 1000.0)
      in .binary?  then value < 1024 ? grouped(value) : scaled(value.to_f, 1024.0)
      end
    end

    # A rate in bytes a second at `level`: two decimals, scaled the way
    # #size_text scales a count.
    def self.rate_text(value : Float64, level : HumanLevel) : String
      case level
      in .plain?   then "%.2f" % value
      in .grouped? then grouped_fixed(value)
      in .decimal? then value < 1000 ? "%.2f" % value : scaled(value, 1000.0)
      in .binary?  then value < 1024 ? grouped_fixed(value) : scaled(value, 1024.0)
      end
    end

    # The ratio the speedup prints: two decimals, commas at every level but
    # Plain (it is never scaled).
    def self.ratio_text(value : Float64, level : HumanLevel) : String
      level.plain? ? "%.2f" % value : grouped_fixed(value)
    end

    # A value in the units `base` makes, K, M, G or T with two decimals (`1.25K`).
    # The unit is the last one a value needs, so 999999 at base 1000 is
    # `1000.00K`, as stock prints it.
    private def self.scaled(value : Float64, base : Float64) : String
      unit = 0
      while value >= base && unit < 4
        value /= base
        unit += 1
      end
      "%.2f%s" % {value, unit.zero? ? "" : "KMGT"[unit - 1].to_s}
    end

    # Per-category ceiling for a deletion count a peer reports, rsync's
    # `MAX_WIRE_DEL_STAT`. The five counts are summed into `deleted_files`, so
    # an unbounded one could wrap that accumulator instead of failing.
    MAX_WIRE_DEL_STAT = 1_i64 << 28

    # Records what a deletion round removed.
    def count_deletions(counts : Delete::Counts) : Nil
      @deleted_files += counts.total
      @deleted_dirs += counts.dirs
      @deleted_symlinks += counts.symlinks
      @deleted_devices += counts.devices
      @deleted_specials += counts.specials
    end

    # Reports the deletion counts to the peer, ported from `write_del_stats()`
    # in rsync's `main.c`: the index that names the message, then one varint
    # per kind with the regular files first, because the total is what the
    # other four add up to once the peer has them.
    def write_delete_stats(wire : Wire, protocol : Int32) : Nil
      wire.write_ndx(Wire::NDX_DEL_STATS, protocol)
      regular = @deleted_files - @deleted_dirs - @deleted_symlinks -
                @deleted_devices - @deleted_specials
      [regular, @deleted_dirs, @deleted_symlinks, @deleted_devices, @deleted_specials]
        .each { |count| wire.write_varint(count.to_i32) }
    end

    # Reads the same message, ported from `read_del_stats()`. Each count is
    # bounded before it is added, so a hostile peer cannot wrap the total.
    def read_delete_stats(wire : Wire) : Nil
      regular = read_delete_count(wire)
      @deleted_files = regular
      @deleted_dirs = read_delete_count(wire)
      @deleted_symlinks = read_delete_count(wire)
      @deleted_devices = read_delete_count(wire)
      @deleted_specials = read_delete_count(wire)
      @deleted_files += @deleted_dirs + @deleted_symlinks +
                        @deleted_devices + @deleted_specials
    end

    # The deletions by kind, for the breakdown of the deleted line. The
    # regular files are what the total holds beyond the other four kinds.
    def deleted_kinds : Kinds
      Kinds.new(
        regular: @deleted_files - @deleted_dirs - @deleted_symlinks -
                 @deleted_devices - @deleted_specials,
        directories: @deleted_dirs, links: @deleted_symlinks,
        devices: @deleted_devices, specials: @deleted_specials)
    end

    private def read_delete_count(wire : Wire) : Int64
      value = wire.read_varint.to_i64
      if value < 0 || value > MAX_WIRE_DEL_STAT
        raise ProtocolError.new("deletion count #{value} is out of range")
      end

      value
    end

    # Counts the entries of a file list, which is where `total_files`, the
    # breakdown by kind and `total_size` come from. The total is every entry's
    # length except a directory's: stock leaves a directory's own size out, and
    # counts a symbolic link's length (the target's) and a hard link's name each
    # time (measured with rsync 3.5.0, `--stats` on a tree of 3 files, 3
    # directories, 2 links and 2 specials: 4,043 bytes).
    def count_list(entries : Enumerable(FileEntry)) : Nil
      entries.each do |entry|
        @total_files += 1
        @listed.add(entry.mode)
        next if entry.directory?

        @total_size = TransferStats.saturate(@total_size, entry.size)
      end
    end

    # Counts one entry this side made, or would have made in a dry run.
    def count_created(entry : FileEntry) : Nil
      @created.add(entry.mode)
    end

    # Adds a transferred file's length to the running total. A hostile list can
    # claim sizes that add past `Int64::MAX`, and a checked sum would raise
    # `OverflowError` outside the library's own errors, so the total stops at
    # the largest value instead.
    def add_transferred(size : Int64) : Nil
      @transferred_size = TransferStats.saturate(@transferred_size, size)
    end

    # `total + size`, held at `Int64::MAX`. Both are non-negative here: a file
    # list refuses a negative length.
    def self.saturate(total : Int64, size : Int64) : Int64
      sum = total &+ size
      sum < total ? Int64::MAX : sum
    end

    # Takes the bytes this side wrote and read off the wire.
    def count_wire(wire : Wire) : Nil
      @sent = wire.total_write
      @received = wire.total_read
    end

    # The line a log file ends a run with, as stock's client writes it at no
    # `-v`: the bytes moved each way and the total size.
    def log_closing : String
      "sent #{TransferStats.grouped(@sent)} bytes  received " \
      "#{TransferStats.grouped(@received)} bytes  total size #{TransferStats.grouped(@total_size)}"
    end

    # The `--stats` block, as stock rsync 3.5.0 prints it: a blank line, then
    # one line per counter in stock's order and wording, with the counts
    # grouped by commas. A line stock does not print at this protocol is left
    # out: created names below 29, deletions below 31. A breakdown is left out
    # when its count is zero, and the file-list times when neither this side
    # sent the list nor the peer sent its times (below 29).
    #
    # `level` is stock's `-h` (see HumanLevel): the default is the counts and
    # bytes with commas, as stock prints them without the option.
    def report(io : IO, level : HumanLevel = HumanLevel::Grouped) : Nil
      count = ->(value : Int64) { TransferStats.count_text(value, level) }
      size = ->(value : Int64) { TransferStats.size_text(value, level) }
      io.puts
      io.puts "Number of files: #{count.call(@total_files)}#{@listed.breakdown(level)}"
      if @protocol >= 29
        io.puts "Number of created files: #{count.call(@created.total)}#{@created.breakdown(level)}"
      end
      if @protocol >= 31
        deleted = deleted_kinds
        io.puts "Number of deleted files: #{count.call(@deleted_files)}#{deleted.breakdown(level)}"
      end
      io.puts "Number of regular files transferred: #{count.call(@files_transferred)}"
      io.puts "Total file size: #{size.call(@total_size)} bytes"
      io.puts "Total transferred file size: #{size.call(@transferred_size)} bytes"
      io.puts "Literal data: #{size.call(@unmatched)} bytes"
      io.puts "Matched data: #{size.call(@matched)} bytes"
      # A sender prints no list size: stock counts the list it receives, so its
      # own list is 0 here whatever the bytes were (measured at 27 to 31).
      list_size = @sending ? 0_i64 : @file_list_size
      io.puts "File list size: #{size.call(list_size)}"
      if @sending || @protocol >= 29
        io.puts "File list generation time: #{seconds_text(@file_list_build_ms)} seconds"
        io.puts "File list transfer time: #{seconds_text(@file_list_xfer_ms)} seconds"
      end
      io.puts "Total bytes sent: #{size.call(@sent)}"
      io.puts "Total bytes received: #{size.call(@received)}"
    end

    # The two lines every verbose run ends with, `stats_log()`: a blank line,
    # the bytes moved and the rate, then the size and the speedup, which gets
    # the summary note (` (DRY RUN)`) after it. Sums are taken as floats so a
    # peer's large counts cannot overflow.
    def summary(io : IO, elapsed : Time::Span,
                level : HumanLevel = HumanLevel::Grouped) : Nil
      io.puts
      seconds = elapsed.total_seconds
      moved = @sent.to_f + @received.to_f
      rate = seconds > 0 ? moved / seconds : 0.0
      io.puts "sent #{TransferStats.size_text(@sent, level)} bytes  received " \
              "#{TransferStats.size_text(@received, level)} bytes  " \
              "#{TransferStats.rate_text(rate, level)} bytes/sec"

      speedup = moved > 0 ? @total_size.to_f / moved : 0.0
      io.puts "total size is #{TransferStats.size_text(@total_size, level)}  " \
              "speedup is #{TransferStats.ratio_text(speedup, level)}#{@summary_note}"
    end

    # A time in milliseconds as stock prints a file-list time: seconds to three
    # places.
    private def seconds_text(milliseconds : Int64) : String
      "%.3f" % (milliseconds / 1000.0)
    end
  end

  # The `--progress` line, as stock rsync 3.5.0 prints it: bytes so far, the
  # percentage of the file, the rate, the time and, when a file ends, its
  # number and how many entries are left (`(xfr#1, to-chk=3/5)`). Every line
  # starts with a carriage return and an update within a file ends with two
  # spaces, so the next one overwrites it; the last line of a file ends the
  # line. A line is written at most once per interval, so a fast transfer does
  # not drown the terminal. Stock writes the same bytes to a pipe and a
  # terminal.
  class Progress
    # The longest time left the progress line works with, in seconds.
    MAX_SPAN_SECONDS = 9.0e18

    # Least time between two lines.
    DEFAULT_INTERVAL = 0.5.seconds

    # *level* is stock's `-h` for the bytes-so-far column (see HumanLevel).
    def initialize(@io : IO, @interval : Time::Span = DEFAULT_INTERVAL,
                   @clock : Proc(Time::Instant) = -> { Time.instant },
                   @level : HumanLevel = HumanLevel::Grouped)
      @started = nil.as(Time::Instant?)
      @last_time = nil.as(Time::Instant?)
      @last_bytes = 0_i64
      @count = 0_i64
    end

    # Starts the clock of the file about to move, so its line measures its own
    # rate and time (stock starts them when the file's data begins to move).
    def start : Nil
      @started = @clock.call
      @last_time = nil
      @last_bytes = 0_i64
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
    #
    # `remaining` is how many entries of the list come after this one, and
    # `entries` how many the list holds so far: stock prints them as
    # `to-chk=REMAINING/ENTRIES` at the end of a file. `incremental` says the
    # list is still arriving (incremental recursion), which stock prints as
    # `ir-chk`.
    def update(so_far : Int64, total : Int64, finished : Bool,
               remaining : Int64, entries : Int64 = remaining,
               incremental : Bool = false) : Nil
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
      bytes = finished ? so_far : so_far - @last_bytes
      owed = finished ? elapsed : remaining_time(bytes_per_second(bytes, elapsed), total - so_far)
      @count += 1 if finished

      percent = total > 0 ? (so_far * 100.0 / total).to_i64 : 0_i64
      # One write per line, so a caller that reacts to a write sees a whole line.
      tail = finished ? finish_text(remaining, entries, incremental) : "  "
      @io << progress_text(so_far, percent, bytes, elapsed, owed) << tail
      remember(now, so_far, finished)
    end

    # The part of a progress line before the file's end: the count, the
    # percentage, the rate and the clock.
    private def progress_text(so_far : Int64, percent : Int64, bytes : Int64,
                              elapsed : Time::Span, owed : Time::Span) : String
      String.build do |io|
        io << '\r' << TransferStats.size_text(so_far, @level).rjust(15)
        io << ' ' << ("%3d%%" % percent) << ' ' << rate_text(bytes, elapsed)
        io << ' ' << clock_text(owed)
      end
    end

    # What a finished file's line ends with: the file's number and what is left
    # to check, `to-chk` or `ir-chk` while the list is still arriving.
    private def finish_text(remaining : Int64, entries : Int64, incremental : Bool) : String
      check = incremental ? "ir" : "to"
      " (xfr##{@count}, #{check}-chk=#{remaining}/#{entries})\n"
    end

    # Starts the next file's clock when this file is finished, otherwise notes
    # where this file's clock and byte counter stand.
    private def remember(now : Time::Instant, so_far : Int64, finished : Bool) : Nil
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
    private def remaining_time(rate : Float64, left : Int64) : Time::Span
      return Time::Span.zero unless rate > 0 && left > 0

      # A peer's length of 2^63-1 at one byte a second is a span `Time::Span`
      # cannot hold and would raise `OverflowError`; the clock text shows hours
      # at most, so a ceiling well below the limit costs nothing.
      Math.min(left / rate, MAX_SPAN_SECONDS).seconds
    end

    # A rate in stock's units: bytes a second in kB/s (1024 bytes), switching to
    # MB/s above 1 MiB a second and to GB/s above 1 GiB, with two decimals in a
    # field of seven. Measured with `--bwlimit`: 1000.98kB/s stays in kB and
    # 1.01MB/s is past the switch.
    private def rate_text(bytes : Int64, elapsed : Time::Span) : String
      rate = bytes_per_second(bytes, elapsed)
      if rate > 1024.0 * 1024 * 1024
        "%7.2fGB/s" % (rate / (1024.0 * 1024 * 1024))
      elsif rate > 1024.0 * 1024
        "%7.2fMB/s" % (rate / (1024.0 * 1024))
      else
        "%7.2fkB/s" % (rate / 1024.0)
      end
    end

    # Bytes a second over `elapsed`, or zero when no time has passed.
    private def bytes_per_second(bytes : Int64, elapsed : Time::Span) : Float64
      seconds = elapsed.total_seconds
      seconds > 0 ? bytes.to_f / seconds : 0.0
    end

    # A duration as stock prints it: `h:mm:ss` with the hours in a field of four,
    # so `   0:00:03`.
    private def clock_text(span : Time::Span) : String
      total = span.total_seconds.to_i64.abs
      hours = (total // 3600).to_s.rjust(4)
      minutes = ((total % 3600) // 60).to_s.rjust(2, '0')
      seconds = (total % 60).to_s.rjust(2, '0')
      "#{hours}:#{minutes}:#{seconds}"
    end
  end
end
