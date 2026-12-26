module OpenRsyncCrystalCore
  # One `stat(2)` of a name: everything the sending walk describes an entry
  # from, out of a single read.
  #
  # `File::Info` keeps a file's device, inode and link count private and
  # publishes no access time, so a walk built on it asks the kernel again for
  # each of them — once through `FileIdentity` for a hard-link identity, once
  # more per entered directory, once per subdirectory under `-x`, and once per
  # name under `-U` (`Timestamps`). The reference has no such split: its
  # `link_stat()` fills one `struct stat` and every field an entry carries
  # comes out of it. This is that read, so a name is stated once.
  module FileStat
    extend self

    # What one read says about a name.
    #
    # `permissions` is the `0o7777` mode: the three behaviour-changing bits
    # included, which `File::Permissions` keeps apart and which the wire,
    # `chmod(2)` and a `--fake-super` sink all spell in one number. The file
    # type travels separately, the way `File::Info` reports it. The stamps are
    # seconds since the epoch with the modification time's nanoseconds beside
    # them, and an access time has no nanosecond half because nothing on the
    # wire carries one.
    record Info,
      type : File::Type,
      permissions : UInt32,
      size : Int64,
      mtime_sec : Int64,
      mtime_nsec : UInt32,
      atime_sec : Int64,
      uid : UInt32,
      gid : UInt32,
      device : Int64,
      inode : Int64,
      links : Int32,
      rdev : Int32 do
      def directory? : Bool
        @type == File::Type::Directory
      end

      def symlink? : Bool
        @type == File::Type::Symlink
      end
    end

    # The stat of `path`, seen through the link itself rather than through a
    # symlink it may be. `follow` asks for the stat of what the path leads to
    # instead, which is what a walk that follows links describes. A name that
    # cannot be examined raises `File::Error`, the same as `File.info` does.
    def of(path : String, follow : Bool = false) : Info
      stat = LibC::Stat.new
      status = follow ? LibC.stat(path, pointerof(stat)) : LibC.lstat(path, pointerof(stat))
      raise File::Error.from_errno("Cannot stat", file: path) unless status.zero?

      mtime = mtime_of(stat)
      atime = atime_of(stat)

      Info.new(
        type(stat.st_mode),
        stat.st_mode.to_u32! & 0o7777_u32,
        stat.st_size.to_i64,
        mtime.tv_sec,
        mtime.tv_nsec.to_u32!,
        atime.tv_sec,
        stat.st_uid.to_u32!,
        stat.st_gid.to_u32!,
        stat.st_dev.to_i64,
        stat.st_ino.to_i64,
        stat.st_nlink.to_i32!,
        # The device number of a device node, in the layout the list writer
        # takes it apart from (the receiver's `mknod` puts it back the same way).
        stat.st_rdev.to_u32!.to_i32!,
      )
    end

    # The two stamps, which macOS's `struct stat` names differently.
    def mtime_of(stat : LibC::Stat) : LibC::Timespec
      {% if flag?(:darwin) %}
        stat.st_mtimespec
      {% else %}
        stat.st_mtim
      {% end %}
    end

    def atime_of(stat : LibC::Stat) : LibC::Timespec
      {% if flag?(:darwin) %}
        stat.st_atimespec
      {% else %}
        stat.st_atim
      {% end %}
    end

    # The same, or nil for a name that is not there or cannot be examined.
    def of?(path : String, follow : Bool = false) : Info?
      of(path, follow)
    rescue File::Error
      nil
    end

    # The file type a mode names, in the vocabulary `File::Info` speaks.
    private def type(mode : LibC::ModeT) : File::Type
      case mode.to_u32! & FileEntry::FORMAT_MASK
      when FileEntry::FORMAT_FILE   then File::Type::File
      when FileEntry::FORMAT_DIR    then File::Type::Directory
      when FileEntry::FORMAT_LINK   then File::Type::Symlink
      when FileEntry::FORMAT_CHAR   then File::Type::CharacterDevice
      when FileEntry::FORMAT_BLOCK  then File::Type::BlockDevice
      when FileEntry::FORMAT_FIFO   then File::Type::Pipe
      when FileEntry::FORMAT_SOCKET then File::Type::Socket
      else                               File::Type::Unknown
      end
    end
  end
end
