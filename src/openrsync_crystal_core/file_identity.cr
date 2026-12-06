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
    # through a symlink it may be.
    def of(path : String) : {Int64, Int64}
      unless LibC.lstat(path, out stat).zero?
        raise File::Error.new("Cannot lstat (errno #{Errno.value})", file: path)
      end

      {stat.st_dev.to_i64, stat.st_ino.to_i64}
    end
  end
end
