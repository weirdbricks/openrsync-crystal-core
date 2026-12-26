module OpenRsyncCrystalCore
  # The one timestamp the standard library does not publish.
  #
  # `File::Info` carries a path's modification time and nothing else, so an
  # access time has to come from the kernel: the sending walk reads it out of
  # the one `stat()` that describes a name (`FileStat`), and this answers the
  # same question for the receiving side's `-i` `u` slot. Both read the file's
  # own stat through `lstat()`, so a symlink is described by its own stamp and
  # never by its target's unless the caller asked for the follow.
  module Timestamps
    extend self

    # What a time prints as when the C library cannot break it into a date,
    # which is the text stock rsync puts in its place.
    OUT_OF_RANGE = "(time out of range)"

    # Access time of `path`, in seconds since the epoch, as the signed 64-bit
    # count the kernel keeps and the wire carries (`-U` writes it at every
    # protocol that has it). Nothing is narrowed: a stamp before 1970 or after
    # 2106 is an ordinary value.
    def atime(path : String, follow : Bool = false) : Int64
      seconds(path, follow)
    end

    # Seconds since the epoch as the local date and time a listing and a log
    # line print, `YYYY/MM/DD HH:MM:SS`. The C library does the conversion, as
    # it does for stock rsync, because `Time` stops at the year 9999 and a
    # peer may send any 64-bit value: one the library cannot convert prints
    # `(time out of range)`, and a year that is not four digits is cut at the
    # 19 characters stock's buffer holds. Measured, stock rsync 3.5.0 lists
    # `Int64::MAX` as `(time out of range)` and a time in the year 2^31 as
    # `-2147481749/12/31 1`.
    def render(seconds : Int64) : String
      moment = seconds
      parts = LibC::Tm.new
      return OUT_OF_RANGE if LibC.localtime_r(pointerof(moment), pointerof(parts)).null?

      text = sprintf("%4d/%02d/%02d %02d:%02d:%02d", parts.tm_year &+ 1900,
        parts.tm_mon &+ 1, parts.tm_mday, parts.tm_hour, parts.tm_min, parts.tm_sec)
      text.size > 19 ? text[0, 19] : text
    end

    # Whether two stamps are the same as far as a transfer is concerned, which
    # is rsync's `same_time()` and the whole of `--modify-window`.
    #
    # With no window the seconds must be equal, and the nanoseconds are not
    # consulted — that is the default, and it is why a file that a whole-second
    # comparison cannot tell apart is left alone. A *positive* window accepts
    # any two stamps that differ by no more than that many seconds, still
    # without looking at the nanoseconds: a time window says nothing about them.
    # A *negative* window is the opposite extreme and asks for both halves to be
    # equal, so a file system that keeps sub-second stamps is compared at that
    # accuracy (rsync's own `-@-1`). No option means the seconds alone.
    def same?(one_sec : Int64, one_nsec : UInt32, other_sec : Int64,
              other_nsec : UInt32, window : Int32) : Bool
      return one_sec == other_sec if window.zero?
      return one_sec == other_sec && one_nsec == other_nsec if window.negative?

      # Widened first: two times a peer chose can be a full 64 bits apart, and
      # the difference of those does not fit the type they come in.
      (other_sec.to_i128 - one_sec.to_i128).abs <= window
    end

    private def seconds(path : String, follow : Bool) : Int64
      stat = LibC::Stat.new
      status = follow ? LibC.stat(path, pointerof(stat)) : LibC.lstat(path, pointerof(stat))
      raise File::Error.new("Cannot stat (errno #{Errno.value})", file: path) unless status.zero?

      FileStat.atime_of(stat).tv_sec
    end
  end
end
