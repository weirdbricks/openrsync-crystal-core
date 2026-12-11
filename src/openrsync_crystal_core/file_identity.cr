module OpenRsyncCrystalCore
  # The device and inode a file lives on: the pair a hard-link group shares.
  #
  # openrsync reads them with `fstatat()` and puts them in every regular
  # file's entry, so the peer can tell which names are one file (see
  # `flist_append()` in `flist.c`). Crystal's `File::Info` keeps the two
  # numbers private, so this asks the kernel directly, the way the plan says
  # syscalls the stdlib lacks are reached. The link count rides along on the
  # same call: it says whether a name is one of a group at all, and a second
  # `lstat()` per regular file would be a syscall nobody needs. The sending
  # walk takes all three out of the one stat that describes a name
  # (`FileStat`); this is for the callers that want the pair on its own.
  module FileIdentity
    extend self

    # Device and inode of `path`, seen through the link itself rather than
    # through a symlink it may be. `follow` asks for the identity of what the
    # path leads to instead, which is what a walk that follows links reports.
    def of(path : String, follow : Bool = false) : {Int64, Int64}
      device, inode, _nlink = group(path, follow)
      {device, inode}
    end

    # How many names share the inode of `path`, with the same view of a link
    # as `of` and the same `File::Error` when the path cannot be examined.
    def links(path : String, follow : Bool = false) : Int32
      _, _, nlink = group(path, follow)
      nlink
    end

    # The whole group `path` belongs to: its device, its inode and how many
    # names share them, from the one `stat()` all three come out of. A walk
    # that fills an entry needs every one of them, so asking through this is
    # one syscall per regular file rather than two.
    def group(path : String, follow : Bool = false) : {Int64, Int64, Int32}
      stat = LibC::Stat.new
      status = follow ? LibC.stat(path, pointerof(stat)) : LibC.lstat(path, pointerof(stat))
      raise File::Error.new("Cannot stat (errno #{Errno.value})", file: path) unless status.zero?

      {stat.st_dev.to_i64, stat.st_ino.to_i64, stat.st_nlink.to_i32}
    end
  end
end
