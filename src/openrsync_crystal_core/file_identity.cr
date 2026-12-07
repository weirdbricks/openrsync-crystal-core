module OpenRsyncCrystalCore
  # The device and inode a file lives on: the pair a hard-link group shares.
  #
  # openrsync reads them with `fstatat()` and puts them in every regular
  # file's entry, so the peer can tell which names are one file (see
  # `flist_append()` in `flist.c`). Crystal's `File::Info` keeps the two
  # numbers private, so this asks the kernel directly, the way the plan says
  # syscalls the stdlib lacks are reached.
  module FileIdentity
    extend self

    # Device and inode of `path`, seen through the link itself rather than
    # through a symlink it may be. `follow` asks for the identity of what the
    # path leads to instead, which is what a walk that follows links reports.
    def of(path : String, follow : Bool = false) : {Int64, Int64}
      stat = LibC::Stat.new
      status = follow ? LibC.stat(path, pointerof(stat)) : LibC.lstat(path, pointerof(stat))
      raise File::Error.new("Cannot stat (errno #{Errno.value})", file: path) unless status.zero?

      {stat.st_dev.to_i64, stat.st_ino.to_i64}
    end
  end
end
