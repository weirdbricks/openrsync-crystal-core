module OpenRsyncCrystalCore
  # The one timestamp the standard library does not publish.
  #
  # `File::Info` carries a path's modification time and nothing else, and
  # `-U` has to describe an access time, so this asks the kernel directly — the
  # same way `FileIdentity` asks it for a device and inode. Both walk the file's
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

    private def seconds(path : String, follow : Bool) : Int64
      stat = LibC::Stat.new
      status = follow ? LibC.stat(path, pointerof(stat)) : LibC.lstat(path, pointerof(stat))
      raise File::Error.new("Cannot stat (errno #{Errno.value})", file: path) unless status.zero?

      stat.st_atim.tv_sec
    end
  end
end
