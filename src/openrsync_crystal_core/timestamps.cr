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

    # Access time of `path`, in seconds since the epoch, in the 32 bits the file
    # list carries. A stamp from before 1970 or after 2106 does not fit, and
    # `to_u32` would raise on the first such file and lose the whole transfer,
    # so the value wraps: that is what the reference's `time_t` narrowing does,
    # and it is the same rule `LocalTree`'s modification time follows.
    def atime(path : String, follow : Bool = false) : UInt32
      (seconds(path, follow) & 0xffff_ffff_i64).to_u32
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

      (other_sec - one_sec).abs <= window
    end

    private def seconds(path : String, follow : Bool) : Int64
      stat = LibC::Stat.new
      status = follow ? LibC.stat(path, pointerof(stat)) : LibC.lstat(path, pointerof(stat))
      raise File::Error.new("Cannot stat (errno #{Errno.value})", file: path) unless status.zero?

      stat.st_atim.tv_sec
    end
  end
end
