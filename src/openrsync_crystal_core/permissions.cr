# Crystal's own bindings declare no `getgroups` or `getegid`, which are what say
# whether a group is one this process may give a file to.
lib LibC
  fun getgroups(size : Int, list : GidT*) : Int
  fun getegid : GidT

  # Changes a mode without following a symlink at the last component. glibc
  # answers `AT_SYMLINK_NOFOLLOW` by opening the name with `O_PATH` and
  # refusing a link, which is the whole point of using it here.
  fun fchmodat(dirfd : Int, path : Char*, mode : ModeT, flags : Int) : Int
end

module OpenRsyncCrystalCore
  # What a landed entry's mode becomes when `-p` is off, ported from rsync's
  # `dest_mode()` (`rsync.c`), and the two questions that go with it.
  #
  # With `-p` off a file's permissions are the *sink's*, not the sender's, which
  # is what `cp` does too: an existing name keeps the mode it had and a new one
  # takes the sender's masked by the receiving process's default permissions.
  # `--executability` is the one thing that moves in between: it lets the
  # execute bits of a regular file follow the sender while every other bit stays
  # the sink's.
  #
  # The rules were measured against stock rsync 3.5.0 with a umask of 022 and a
  # tree of modes 0700, 0640, 0777 and 04755 (see `spec/executability_spec.cr`
  # and `spec/interop_executability_spec.cr`).
  module Permissions
    extend self

    # Mask of the bits `chmod` and the wire call a mode's permissions, the
    # reference's `CHMOD_BITS`. The four-digit form, so the setuid, setgid and
    # sticky bits are part of it.
    CHMOD_BITS = 0o7777_u32

    # One `chmod` of a directory, never through a symlink. A system whose
    # `fchmodat` cannot refuse a link (no `/proc` for glibc to go through)
    # falls back to a plain `chmod` of a name just seen to be a real directory.
    def chmod_directory(path : String, mode : UInt32) : Nil
      return if LibC.fchmodat(LibC::AT_FDCWD, path, mode, LibC::AT_SYMLINK_NOFOLLOW).zero?

      unsupported = Errno.value.in?(Errno::EOPNOTSUPP, Errno::ENOSYS)
      error = File::Error.from_errno("Unable to change permissions", file: path)
      raise error unless unsupported

      info = File.info?(path, follow_symlinks: false)
      raise error unless info && info.directory?

      File.chmod(path, mode.to_i)
    end

    # The three execute bits.
    EXECUTE_BITS = 0o111_u32

    # The bits a reader of the file also gets to execute, which is what
    # rsync grants when it has to make a file executable.
    READ_BITS = 0o444_u32

    # The receiving process's default permissions: `0777` without its umask,
    # which is rsync's `dflt_perms`. Read without changing anything — the umask
    # is set to zero and put straight back — so a caller that never asked about
    # modes does not disturb the process it runs in.
    def default_perms : UInt32
      default_perms_for(current_umask)
    end

    # The same rule for a umask a caller already has, so a spec can pin the
    # arithmetic without disturbing the process it runs in.
    def default_perms_for(umask : UInt32) : UInt32
      0o777_u32 & ~umask
    end

    # The umask this process was started with.
    def current_umask : UInt32
      mask = LibC.umask(0)
      LibC.umask(mask)
      mask.to_u32
    end

    # Whether a mode says its file is executable: at least one `x` bit is on.
    def executable?(mode : UInt32) : Bool
      !(mode & EXECUTE_BITS).zero?
    end

    # Whether two modes agree about executability, which is the whole of what
    # `-E` preserves and therefore the only permission comparison a `--link-dest`
    # basis has to pass when `-p` is off.
    def same_executability?(one : UInt32, other : UInt32) : Bool
      executable?(one) == executable?(other)
    end

    # The mode a landed entry gets when `-p` is off.
    #
    # *sink* is the mode the name held before this run touched it, or nil when
    # the sink held nothing of that name. With no copy there, the sender's mode
    # is masked by *default_perms*, which keeps its access bits and drops every
    # special bit: measured, a new file of mode `4755` lands as `0755`.
    #
    # With a copy there, the sink's own `CHMOD_BITS` stand and the sender
    # contributes nothing but the file's kind — so an existing `0755` stays
    # `0755` whatever the sender says. That is where `-E` comes in: with
    # *executability* set and a regular file, the execute bits follow the
    # sender — all of them off when the sender's file is not executable, and
    # granted to everyone who may read it when it is and the sink's copy was
    # not.
    def dest_mode(source : UInt32, sink : UInt32?, executability : Bool,
                  default_perms : UInt32) : UInt32
      mode = if sink
               (source & ~CHMOD_BITS) | (sink & CHMOD_BITS)
             else
               source & (~CHMOD_BITS | default_perms)
             end
      return mode unless sink && executability
      return mode unless (source & FileEntry::FORMAT_MASK) == FileEntry::FORMAT_FILE

      if !executable?(source)
        mode & ~EXECUTE_BITS
      elsif !executable?(sink)
        mode | ((mode & READ_BITS) >> 2)
      else
        mode
      end
    end

    # Whether this process may set a file's group to `gid`, which is rsync's
    # `is_in_group()`: the receiving side of a transfer only attempts a `chgrp`
    # when it is root, when `--super` says it should try, or when the group is
    # already one of its own. Without the test a non-root receiver would attempt
    # a change it cannot make and report a failure the reference does not.
    #
    # A run's group membership cannot change under it, so the list is read once
    # and every entry asks the cached copy: rsync reads its groups at startup
    # for the same reason, and 5000 landed files would otherwise cost 10000
    # `getgroups` calls.
    #
    # The process's own effective group counts whether or not `getgroups` lists
    # it: a process started with its supplementary groups cleared still owns
    # files of its primary group.
    def in_group?(gid : UInt32) : Bool
      gid == LibC.getegid || groups.includes?(gid.to_u64)
    end

    # The same question for a uid: only root may give a file away.
    def may_set_owner? : Bool
      root?
    end

    # Whether this process runs as the super-user. The uid is read once: a
    # run's privilege cannot change under it, and every landed file asks.
    def root? : Bool
      uid.zero?
    end

    @@uid : UInt32 = LibC.getuid.to_u32

    # This process's user id, read once.
    def uid : UInt32
      @@uid
    end

    @@groups : Slice(LibC::GidT)?

    # The groups this process belongs to, read once. A `getgroups` that fails
    # caches the empty answer rather than asking again for every file.
    private def groups : Slice(LibC::GidT)
      if cached = @@groups
        return cached
      end

      found = fetch_groups
      @@groups = found
      found
    end

    private def fetch_groups : Slice(LibC::GidT)
      count = LibC.getgroups(0, nil)
      return Slice(LibC::GidT).empty if count <= 0

      list = Slice(LibC::GidT).new(count)
      return Slice(LibC::GidT).empty unless LibC.getgroups(count, list.to_unsafe) == count

      list
    end

    # A landed file's whole mode — its kind and its permission bits — from the
    # stat Crystal publishes. `File::Info#permissions` carries only the `0777`
    # bits, with setuid, setgid and sticky kept apart in `#flags`, and the wire,
    # `chmod(2)` and the `-i` report all speak the four-digit mode.
    def mode_of(info : File::Info) : UInt32
      mode = info.permissions.value.to_u32
      flags = info.flags
      mode |= 0o4000_u32 if flags.set_user?
      mode |= 0o2000_u32 if flags.set_group?
      mode |= 0o1000_u32 if flags.sticky?
      mode |= type_of(info)
      mode
    end

    private def type_of(info : File::Info) : UInt32
      case info.type
      when File::Type::File            then FileEntry::FORMAT_FILE
      when File::Type::Directory       then FileEntry::FORMAT_DIR
      when File::Type::Symlink         then FileEntry::FORMAT_LINK
      when File::Type::Pipe            then FileEntry::FORMAT_FIFO
      when File::Type::Socket          then FileEntry::FORMAT_SOCKET
      when File::Type::CharacterDevice then FileEntry::FORMAT_CHAR
      when File::Type::BlockDevice     then FileEntry::FORMAT_BLOCK
      else                                  0_u32
      end
    end
  end
end
