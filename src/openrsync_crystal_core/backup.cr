module OpenRsyncCrystalCore
  # The receiving side's copies of what it replaces or removes: `--backup`,
  # `--backup-dir` and `--suffix`.
  #
  # openrsync has no backup support at all — `fargs.c` has no such option and
  # its parser refuses the three names — so nothing here is ported. Every rule
  # below was measured from stock rsync 3.5.0, on the command lines the specs
  # run, and is written down with the observation it came from:
  #
  # * a destination name about to be replaced or removed is moved aside first.
  #   The move is a rename, so the copy keeps its mode, its stamp and, when it
  #   is a link, its target;
  # * with no backup directory the copy stays beside the original as
  #   `name<suffix>`, and the suffix is `~` unless `--suffix` named another;
  # * with a backup directory the copy goes under it at the same relative path,
  #   and the suffix is empty unless `--suffix` named one. A directory that is
  #   not absolute is relative to the destination, and the directories it needs
  #   are made;
  # * a directory is never copied: rsync removes an empty one outright and
  #   leaves a directory that still holds something where it is;
  # * the directories a backup directory has to make for a copy are made like the
  #   ones they stand for, not with the umask's mode: the mode the original
  #   holds (or will hold, under `-p` once its owner is set; issue 255), with
  #   `rwx` for the owner added unless `--super` is in force (issue 259), and its
  #   group and owner where this side may set them. Nothing else is copied (not
  #   the stamp), and a directory the backup directory already holds is left as
  #   it is (measured against stock rsync 3.5.0, issue 70);
  # * an in-place scheme never copies a copy. A removed name that already ends
  #   in the suffix is simply removed, and under `--delete` such a name is
  #   protected from the scan before that. A directory that takes such a name,
  #   or a regular file that takes a symlink's name, removes it the same way
  #   (issue 195); a link or a file over a file copies it. Both answers apply
  #   only to the in-place form: with a backup directory rsync moves `x.old`
  #   into it as `x.old.old`, and a name already there is copied like any other;
  # * an in-place scheme also drops directory stamps: rsync forces
  #   `--omit-dir-times` on, because a copy written into a directory puts that
  #   directory's stamp back. `--backup-dir` writes elsewhere and leaves the
  #   option as it was;
  # * the backup directory may sit on another filesystem, where the rename
  #   cannot reach and rsync's `robust_rename()` copies the bytes instead, or
  #   makes a fifo, socket or device node again (#copy_special).
  #
  # A backup name is derived from a name the peer sent, so it is built the way
  # every other received name is: component by component, refusing anything
  # that could climb out of the directory the copy lands in.
  class Backup
    # The suffix an in-place copy carries when `--suffix` named none, which is
    # also the default `ServerArgs` writes onto a remote command line.
    DEFAULT_SUFFIX = "~"

    # Longest suffix accepted. rsync checks a suffix for slashes and nothing
    # else; the ceiling is here because a peer picks the value and every name
    # this side builds carries it, so an unbounded one is an unbounded name.
    MAX_SUFFIX = 255

    # Where a copy lands: the sink itself for an in-place scheme.
    getter sink : String

    # The directory copies are moved under, resolved, or nil for the in-place
    # form.
    getter dir : String?

    # The suffix every copy carries, empty when a backup directory was given
    # and no suffix was.
    getter suffix : String

    # Whether an in-place copy keeps the stamp of the file it copies, which is
    # `-t`. Without it stock stamps the copy with the time of the run; a rename
    # keeps the old stamp either way (see #keep).
    @preserve_times : Bool

    # What a directory made for a copy is dressed with: its mode, which is set
    # exactly, and the owner and group to give it (`NO_ID` for one that is not
    # to be set). The owner's `rwx` is the receiver's to add or not.
    alias Dress = Tuple(UInt32, UInt32, UInt32)

    # Not an id to set.
    NO_ID = UInt32::MAX

    # A `--backup-dir` refused before the run writes anything (issue 262). The
    # message is stock's line, and `exit_status` is the status stock exits with:
    # 1 when the name is not a directory, 11 when it cannot be looked at.
    class Refused < Error
      getter exit_status : Int32

      def initialize(message : String, @exit_status : Int32)
        super(message)
      end
    end

    # A copy that could not be made. `what` is the line stock says for the step
    # that failed ("open ...", "link ... -> ...", "mknod ... failed" or "backup
    # mkdir ... failed"), and `reason` is the error it raised (issue 259).
    # `stat_error` is the error of the lstat stock makes of the copy's name
    # after a link or a node could not be made, nil when that name is there
    # (issue 261).
    class CopyFailed < Exception
      getter what : String
      getter reason : File::Error
      getter target : String
      getter stat_error : File::Error?

      def initialize(@what : String, @reason : File::Error, @target : String,
                     @stat_error : File::Error? = nil)
        super(@reason.message)
      end

      # Whether stock also says `keep_backup failed` for this step: it does when
      # the copy itself failed, and not when a directory the copy needed could
      # not be made, which is said alone.
      def keep_backup_named? : Bool
        @what.starts_with?("open ")
      end
    end

    # The copies this run made inside the sink as new names, as sink-relative
    # names: a name a copy took over was in the sink before the run, so it is
    # not here. A `--delete-after` run looks for these again at its end, because
    # stock does and a copy this run made can be a removal candidate there (a
    # `R *~` rule lifts the protection the copy rule gives it). A copy outside
    # the sink is not in it, and neither is one a removal makes, since removals
    # come after those looks.
    getter made = Set(String).new

    # Says how the directory a copy needs, named relative to the backup
    # directory, is dressed, or nil for the umask's own mode. The receiver knows
    # what the directory is in the list and in the sink; this class does not.
    property dress : Proc(String, Dress?)?

    # The owner and group a copy of a regular file is given, from the stat of
    # the file it copies: `NO_ID` for an id not to set. Only a copy that is
    # written rather than renamed takes one (see #copy_across). The receiver
    # knows `-o`, `-g` and the rules for a non-root run; this class does not.
    property owner : Proc(FileStat::Info, Tuple(UInt32, UInt32))?

    # The scheme `options` describes for a transfer whose destination is
    # `sink`, or nil when the caller asked for no copies. `--backup-dir` alone
    # is enough: it implies `--backup`, which is what rsync's own parser
    # settles on when only the directory is named.
    def self.for(options : Options, sink : String) : Backup?
      return unless options.backups?

      new(sink, options.backup_dir, options.backup_suffix_effective, options.preserve_times)
    end

    def initialize(@sink : String, backup_dir : String?, @suffix : String,
                   @preserve_times : Bool = true)
      if @suffix.includes?('/')
        raise Error.new("a backup suffix cannot contain a slash: #{@suffix.inspect}")
      end
      if @suffix.bytesize > MAX_SUFFIX
        raise Error.new("a backup suffix of #{@suffix.bytesize} bytes is too long")
      end

      @dir_given = backup_dir
      @dir = backup_dir.try { |name| resolve(name) }
      if @dir.nil? && @suffix.empty?
        raise Error.new("a backup suffix cannot be empty without a backup directory")
      end
    end

    # Refuses a backup directory that is there but is not a directory, or that
    # cannot be looked at, before the run writes anything (issue 262). Stock does
    # this once the destination is settled, after the list: a name that is not a
    # directory is `The backup-dir is not a directory: <name>` (exit 1), and a
    # name whose stat fails is `Failed to stat <name>: <reason>` (exit 11). The
    # name is said as it was given, as stock says it. A name that does not exist,
    # or a dangling link, is not refused here: its copies fail later, as stock's
    # do (measured, `open "<copy>"`).
    def check_directory! : Nil
      dir = @dir
      return unless dir

      return if File.info(dir).directory?

      raise Refused.new("The backup-dir is not a directory: #{@dir_given}", 1)
    rescue error : File::Error
      # `File.info?` would hide a name under a file (its ENOTDIR counts as not
      # found), so only ENOENT is "not there yet".
      return if error.os_error == Errno::ENOENT

      reason = error.os_error.try(&.message) || error.message
      raise Refused.new("Failed to stat #{@dir_given}: #{reason}", 11)
    end

    # The line a receiving server tells at `-vv` for a `--backup-dir`: `backup_dir
    # is NAME`, with `(new) ` before it when the directory is not there yet
    # (measured with rsync 3.5.0, push at 27 to 31, with and without `-n`). The
    # name is as given, without its trailing slashes. Nil without a directory.
    def named_line : String?
      given = @dir_given
      dir = @dir
      return unless given && dir

      name = given.rstrip('/')
      name = "/" if name.empty?
      prefix = File.info?(dir) ? "" : "(new) "
      "#{prefix}backup_dir is #{name}"
    end

    # The name a copy of *name* takes, with *name* as the file list spells it.
    #
    # The name is only as trustworthy as the peer that sent it, so every
    # component is folded and checked before it is joined: a name that could
    # climb out of the directory the copy lands in is refused here rather than
    # followed. The suffix cannot carry a slash (checked when the scheme was
    # built), so a copy always lands in the directory the validated name
    # describes.
    def path_for(name : String) : String
      relative = relative(name)
      dir = @dir
      return "#{File.join(@sink, relative)}#{@suffix}" unless dir

      "#{File.join(dir, relative)}#{@suffix}"
    end

    # The copy's name as stock writes it in its messages: the backup directory
    # as it was given, then the name, or the name with the suffix when there is
    # no directory (`bk/sub/x` and `sub/x~`).
    def copy_name(name : String) : String
      given = @dir_given
      return "#{relative(name)}#{@suffix}" unless given

      File.join(given, relative(name))
    end

    # Whether *name* is a copy this scheme already made, which is what keeps a
    # removal from copying a copy: `x~` goes rather than becoming `x~~`.
    #
    # A basename that is nothing but the suffix is not one of these, which is
    # rsync's own "longer than the suffix" test, and neither is anything under
    # a backup directory: that form writes no suffix into the sink at all.
    # The delete scan's automatic `P *<suffix>` protection is a glob and does
    # match the bare suffix; see #delete_protected?.
    def copy_of_backup?(name : String) : Bool
      suffix = @suffix
      return false if @dir || suffix.empty?

      base = name.rpartition('/')[2]
      base.bytesize > suffix.bytesize && base.ends_with?(suffix)
    end

    # Whether a delete scan must keep *name* because it is covered by rsync's
    # auto-added `P *<suffix>` protection, unless a rule of the user's that
    # matches first lifts it (`Delete#protected?`, issue 197). The rule is a
    # glob ending in the suffix, so unlike #copy_of_backup? it covers a name
    # equal to the suffix as well as one longer than it (issue 126), and a
    # suffix with wildcard characters (`--suffix='*.b'`) is matched as a
    # wildcard, as rsync matches the rule it sends. The literal test stays
    # beside it: for a suffix with no wildcard the two agree, and it is what
    # the scan answered before. Nothing under a backup directory is protected
    # this way, since that form writes no suffix into the sink.
    def delete_protected?(name : String) : Bool
      suffix = @suffix
      return false if @dir || suffix.empty?

      base = name.rpartition('/')[2]
      return true if base.bytesize >= suffix.bytesize && base.ends_with?(suffix)

      RMatch.matches?("*#{suffix}", base)
    end

    # Moves the sink's copy of *name*, which lives at *path*, aside, and
    # reports whether a copy was made.
    #
    # A directory is not copied, and neither is a name that has already left
    # the sink: `--delete` races with whatever else writes there, and a name
    # that is not there is nothing to keep. Anything the filesystem refuses
    # raises, which is what keeps the caller from removing the original it
    # could not copy.
    #
    # *in_place* is `--inplace`'s form of the same request, and it is a copy
    # rather than a move: an in-place write keeps the destination's own inode,
    # so a copy renamed away from it would leave the transfer writing a file
    # nobody asked about (measured against stock rsync 3.5.0: `-b --inplace`
    # leaves the destination's inode in place and `name<suffix>` holding the
    # bytes it had, with its mode, and with its stamp only under `-t`). The
    # copy is also what the delta is read out of afterwards, which is rsync's
    # own reason for taking it before the first byte is written.
    #
    # *deleting* says the name is taken away to make way for a directory, or for
    # a regular file over a symlink, rather than renamed or linked over. Stock
    # removes a copy of a copy in those two cases without copying it (measured,
    # issue 195: `z~` is gone after a directory takes its place, and `z~~` is
    # not made), while a link or a regular file over a regular file still copies
    # it. The in-place form always copies: its delta is read from that copy.
    #
    # *named* makes a failed copy raise `CopyFailed`, which names the step that
    # failed as stock does. It is the in-place form's by default; the other
    # callers that name a failure (a delayed rename) ask for it.
    def keep(name : String, path : String, in_place : Bool = false, deleting : Bool = false,
             named : Bool = in_place) : Bool
      info = File.info?(path, follow_symlinks: false)
      return false unless info
      return false if info.directory?

      if deleting && !in_place && copy_of_backup?(name)
        File.delete(path)
        return true
      end

      target = path_for(name)
      # The copy needs its directories before the move, and the check that they
      # are directories belongs before the move too.
      parent = File.dirname(target)
      guard_directories(parent)
      existed = copy_to(path, target, info, in_place, named)
      record(target) unless existed
      true
    end

    # Whether `keep` would make a copy of *name* at *path*: something is there
    # and it is not a directory, and a copy of a copy a removal takes away is
    # removed without one. A dry run asks this, since it makes nothing.
    def would_copy?(name : String, path : String, deleting : Bool = false) : Bool
      info = File.info?(path, follow_symlinks: false)
      return false if info.nil? || info.directory?

      !(deleting && copy_of_backup?(name))
    end

    # Makes the copy at *target* of the file at *path*, with its directories, and
    # returns whether *target* was there already. A copy that fails is named the
    # way stock names the step that failed, so the caller can refuse the answer,
    # or warn, with that line (issue 259); without *named* the error is raised as
    # it is.
    #
    # The step depends on the kind of name copied: a symlink is made again as a
    # link (`link "<copy>" -> "<target>"`), a fifo, socket or device as a node
    # (`mknod "<copy>" failed`), and a regular file is opened (`open "<copy>"`),
    # which is what stock says (issue 261), for an in-place copy too (issue 265).
    private def copy_to(path : String, target : String, info : File::Info,
                        in_place : Bool, named : Bool) : Bool
      begin
        make_directories(File.dirname(target))
      rescue error : File::Error
        raise error unless named

        raise CopyFailed.new("backup mkdir #{given_name(error.target || File.dirname(target))} failed", error, target)
      end
      existed = !File.info?(target, follow_symlinks: false).nil?
      begin
        if in_place
          duplicate(path, target, info)
        else
          move(path, target, info)
        end
      rescue error : File::Error
        raise error unless named

        if info.file? || info.directory?
          raise CopyFailed.new(%(open "#{target}"), error, target)
        end
        if info.symlink?
          raise CopyFailed.new(%(link "#{target}" -> "#{File.readlink(path)}"), error, target, lstat_error(target))
        end
        raise CopyFailed.new(%(mknod "#{target}" failed), error, target, lstat_error(target))
      end
      existed
    end

    # *path* as the backup directory was given, when it is that directory or below
    # it: stock names a directory it could not make the way the user named it
    # (`backup mkdir bk/sub failed`), while the copy's own `open` line gives the
    # full path (issue 265). Any other path is returned as it is.
    private def given_name(path : String) : String
      root = @dir
      given = @dir_given
      return path unless root && given

      base = root.rstrip('/')
      return given if path == base
      return path unless path.starts_with?("#{base}/")

      File.join(given, path[(base.size + 1)..])
    end

    # The error of the lstat of *target*, or nil when it is there.
    private def lstat_error(target : String) : File::Error?
      File.info(target, follow_symlinks: false)
      nil
    rescue error : File::Error
      error
    end

    # Notes a copy or a directory this run made, when it is inside the sink.
    private def record(target : String) : Nil
      prefix = "#{File.expand_path(@sink).rstrip('/')}/"
      path = File.expand_path(target)
      @made << path[prefix.size..] if path.starts_with?(prefix)
    end

    # Makes the directories a copy lands in. The ones below the backup directory
    # are dressed like the directories they stand for (see #dress); the backup
    # directory itself, and what lies above it, are the caller's own.
    private def make_directories(parent : String) : Nil
      root = @dir
      return make_noted(parent) unless root && parent.starts_with?("#{root.rstrip('/')}/")

      base = root.rstrip('/')
      make_noted(base)
      current = base
      names = [] of String
      parent[(base.size + 1)..].split('/').each do |component|
        next if component.empty?

        current = File.join(current, component)
        names << component
        next if File.info?(current, follow_symlinks: false)

        Dir.mkdir(current, 0o700)
        record(current)
        dress_directory(current, names.join('/'))
      end
    end

    # `mkdir -p` for *path*, which notes each directory it made inside the sink.
    # A `--delete-after` run looks for those at its end (see #made), since stock's
    # end scan finds the directories a backup left behind as well as the copies.
    private def make_noted(path : String) : Nil
      missing = [] of String
      current = File.expand_path(path)
      until File.info?(current, follow_symlinks: false)
        missing << current
        current = File.dirname(current)
      end
      # A name that is there, a dangling link included, is not made: mkdir would
      # answer EEXIST for it, and stock leaves it for the copy to fail at (issue 265).
      Dir.mkdir_p(path) unless File.info?(path, follow_symlinks: false)
      missing.reverse_each { |dir| record(dir) }
    end

    # Gives a directory this side just made the mode, group and owner of the one
    # it stands for. The mode goes on exactly, which the umask would have
    # narrowed. The ids are only tried: stock leaves a refusal unreported, since
    # a copy is this side's bookkeeping.
    private def dress_directory(path : String, name : String) : Nil
      dress = @dress.try(&.call(name))
      return unless dress

      mode, uid, gid = dress
      LibC.fchmodat(LibC::AT_FDCWD, path, mode & 0o7777_u32, LibC::AT_SYMLINK_NOFOLLOW)
      LibC.lchown(path, uid, gid) unless uid == NO_ID && gid == NO_ID
    end

    # The directory copies are moved under. A name that is not absolute hangs
    # off the destination, which is what rsync does with the same command line
    # and what makes `--backup-dir=../bak` name the sink's sibling. An empty
    # name is refused: rsync reads it as the destination itself, where a copy
    # would land on the name it copies.
    private def resolve(name : String) : String
      raise Error.new("a backup directory name cannot be empty") if name.empty?

      File.expand_path(name, @sink)
    end

    # The transfer-relative form of a name: no empty or `.` component and no
    # `..` anywhere. `FileList` has already refused a leading slash and a
    # backtracking name, but the wire also accepts `./` and a doubled slash, so
    # the fold is what keeps two spellings of one name from making two copies.
    #
    # The third of three near-twins: unlike `Delete.normalise` it refuses a
    # `..` instead of keeping it, and unlike `FilesFrom.parse` it refuses a
    # name that folds away to nothing, because a copy of the transfer root is
    # not a thing any of these can name.
    private def relative(name : String) : String
      parts = [] of String
      name.split('/').each do |part|
        next if part.empty? || part == "."

        if part == ".."
          raise ProtocolError.new("#{name}: a backup name cannot climb out of the sink")
        end
        parts << part
      end
      raise ProtocolError.new("#{name}: a backup name has no component in it") if parts.empty?

      parts.join('/')
    end

    # Refuses a backup path whose parents are not made of real directories
    # inside the backup tree, which is `Receiver#guard_parents!`'s rule moved to
    # the one tree the peer does not describe.
    #
    # The directory a copy lands under is the caller's own choice, so where it
    # points is its business. What the peer can reach is what happens *below*
    # it: a link planted there — by an earlier run, or by a sink that is also
    # the backup directory — would take a name this side validated out of the
    # tree it was validated against. A component that is not there yet ends the
    # walk, since nothing below it exists to be escaped through and the
    # `mkdir_p` that follows makes it a real directory.
    private def guard_directories(parent : String) : Nil
      root = (@dir || @sink).rstrip('/')
      return unless parent == root || parent.starts_with?("#{root}/")
      return if parent == root

      current = root
      parent[(root.size + 1)..].split('/').each do |component|
        next if component.empty?

        current = File.join(current, component)
        info = File.info?(current, follow_symlinks: false)
        return unless info
        next if info.directory?

        # A link that points nowhere is not followed, so nothing below it can be
        # reached through it: the copy fails at its own open, as stock's does
        # (issue 265). A link that does lead somewhere is still refused.
        return if info.symlink? && !File.exists?(current)

        raise Error.new("#{current}: a backup directory component is not a directory")
      end
    end

    # The move itself. A rename is the whole of it whenever both names are on
    # one filesystem, which keeps every attribute of the copy without this side
    # describing any of them.
    #
    # A backup directory may be on another filesystem — nothing about the
    # option says it is not — and there `rename` answers EXDEV, so the copy is
    # made instead. That is the fallback in rsync's `robust_rename()`: a link is
    # recreated rather than copied, a regular file is read in bounded pieces
    # (the file I/O decision: the reader fiber keeps draining the peer while
    # this runs), and a fifo, socket or device is made again as a node of its
    # kind (#copy_special).
    private def move(from : String, to : String, info : File::Info) : Nil
      File.rename(from, to)
    rescue error : File::Error
      raise error unless error.os_error == Errno::EXDEV

      if info.symlink?
        replace_with_symlink(File.readlink(from), to)
      elsif info.file?
        # The copy keeps the old file's stamp only under `-t`: without it stock
        # stamps a copy with the time of the run, as it does for `--inplace`
        # (issue 204; the rename above keeps the old stamp for free).
        copy_across(from, to, info, stamp: @preserve_times)
      else
        copy_special(from, to, info)
      end
      File.delete(from)
    end

    # The same copy without the removal, for `--inplace`: the name stays where
    # it is because the transfer is about to write it, and only its old bytes
    # have to be kept. A link is recreated — a link is not a file to copy, and
    # the transfer replaces the one in the way with a regular file — and a
    # regular file is copied byte for byte, since the inode it lives in is the
    # one the transfer keeps writing.
    #
    # A name that is neither (a fifo, a socket, a device) is hard-linked
    # instead: nothing on an in-place path writes those, so the two names
    # sharing one inode is a copy as good as rsync's own. Where the link cannot
    # reach (another filesystem), or a copy is there already, the node is made
    # again and renamed over the copy, as in #move.
    private def duplicate(from : String, to : String, info : File::Info) : Nil
      if info.symlink?
        replace_with_symlink(File.readlink(from), to)
      elsif info.file?
        copy_across(from, to, info, stamp: @preserve_times)
      else
        begin
          File.link(from, to)
        rescue error : File::Error
          # A copy an earlier run left is replaced, as stock replaces it (issue 265).
          raise error unless {Errno::EXDEV, Errno::EEXIST}.includes?(error.os_error)
          copy_special(from, to, info)
        end
      end
    end

    # A fifo, socket or device node cannot be copied by reading it: opening a
    # fifo waits for its other end. So the node is made again under the backup
    # name, with its kind, device number and mode, and under `-t` its stamp, as
    # stock's `robust_rename()` does (measured against stock rsync 3.5.0 with a
    # backup directory on another filesystem: a fifo comes back as a fifo, a
    # socket as a socket, both with the old mode).
    #
    # The node is created exclusively beside `to`, given its owner, mode and
    # stamp by path with no link followed, and renamed over `to`, as
    # #copy_across does for a regular file. A device node needs the privilege
    # `mknod` asks for, and a refusal of it raises like any other.
    private def copy_special(from : String, to : String, info : File::Info) : Nil
      held = FileStat.of(from)
      format = special_format(from, info)
      device = LibC::DevT.new!(held.rdev.unsafe_as(UInt32))
      dir = File.dirname(to)
      tries = 0
      loop do
        temp = File.join(dir, ".rsync-bak-#{Random::Secure.hex(6)}")
        unless LibC.mknod(temp, LibC::ModeT.new(format | 0o600_u32), device).zero?
          raise File::Error.from_errno("Cannot create the backup file", file: temp) unless Errno.value == Errno::EEXIST
          raise File::Error.from_errno("Cannot create the backup file", file: temp) if (tries += 1) >= 8
          next
        end

        begin
          dress_node(temp, held)
          File.rename(temp, to)
          return
        rescue error
          File.delete?(temp) rescue nil
          raise error
        end
      end
    end

    # The file-type bits of a fifo, socket or device node, which #copy_special
    # makes again. Anything else is not a node this side copies.
    private def special_format(from : String, info : File::Info) : UInt32
      case info.type
      when File::Type::Pipe            then FileEntry::FORMAT_FIFO
      when File::Type::Socket          then FileEntry::FORMAT_SOCKET
      when File::Type::CharacterDevice then FileEntry::FORMAT_CHAR
      when File::Type::BlockDevice     then FileEntry::FORMAT_BLOCK
      else
        raise File::Error.new("Cannot back up a file of this kind", file: from)
      end
    end

    # Gives a node made for a copy the owner and group the receiver gives, its
    # mode and, under `-t`, its stamp, all by path with no link followed: the
    # node is this side's own, made exclusively a moment ago, and the same
    # order as #copy_across keeps (the owner first, since a chown clears the
    # set-id bits).
    private def dress_node(path : String, held : FileStat::Info) : Nil
      if owner = @owner
        uid, gid = owner.call(held)
        LibC.lchown(path, uid, gid) unless uid == NO_ID && gid == NO_ID
      end
      unless LibC.fchmodat(LibC::AT_FDCWD, path, (held.permissions & 0o7777_u32).to_u32, LibC::AT_SYMLINK_NOFOLLOW).zero?
        raise File::Error.from_errno("Unable to set permissions on", file: path)
      end
      return unless @preserve_times

      times = uninitialized LibC::Timespec[2]
      times[0] = LibC::Timespec.new(tv_sec: held.mtime_sec, tv_nsec: held.mtime_nsec.to_i64)
      times[1] = times[0]
      unless LibC.utimensat(LibC::AT_FDCWD, path, times, LibC::AT_SYMLINK_NOFOLLOW).zero?
        raise File::Error.from_errno("Unable to set times on", file: path)
      end
    end

    # A backup leaf, a copy or a link, is replaced rather than opened through:
    # a name the sink already holds at `to` is the peer's to plant, and opening
    # or creating through a symlink there would write the copy, its mode and
    # its stamp outside the backup tree (issue 84). A fresh name is therefore
    # made exclusively beside it and renamed over it, which replaces whatever
    # leaf is there without following it.
    private def replace_with_symlink(target : String, to : String) : Nil
      dir = File.dirname(to)
      tries = 0
      loop do
        temp = File.join(dir, ".rsync-bak-#{Random::Secure.hex(6)}")
        begin
          File.symlink(target, temp)
        rescue error : File::AlreadyExistsError
          raise error if (tries += 1) >= 8
          next
        end
        begin
          File.rename(temp, to)
          return
        rescue error
          File.delete?(temp) rescue nil
          raise error
        end
      end
    end

    # The owner and group the receiver gives a copy (#owner), set before the
    # mode, since a chown clears the set-id bits. As for the directories
    # (#dress_directory), a refused chown is not reported.
    private def give_owner(fd : Int32, held : FileStat::Info) : Nil
      return unless owner = @owner

      uid, gid = owner.call(held)
      LibC.fchown(fd, uid, gid) unless uid == NO_ID && gid == NO_ID
    end

    # A regular file's bytes and what a copy has to keep beyond them, which
    # `File.rename` would have kept for free: the owner and group the receiver
    # gives (`#owner`), the mode and, under `-t`, the stamp. A user may set only
    # the group it belongs to, so the owner is set only as the receiver decides.
    #
    # The copy is built under an exclusive, no-follow name beside `to` and then
    # renamed over it: opening `to` itself would follow a symlink planted at the
    # backup leaf, writing the old file's bytes, mode and stamp through it
    # outside the backup tree (issue 84). The metadata goes on the descriptor
    # the bytes were written through, before the rename, so there is no window
    # in which the new copy could be swapped for a link before it is stamped.
    #
    # *stamp* gives the copy the source's stamp. Without it the copy keeps the
    # time it was made, which is what stock writes for a copy when `-t` is off
    # (measured, issues 184 and 204).
    private def copy_across(from : String, to : String, info : File::Info, stamp : Bool) : Nil
      # The raw stat is read before the copy: a `Time` holds only the years 1 to
      # 9999, and the source may carry any 64-bit count.
      held = FileStat.of(from)
      dir = File.dirname(to)
      tries = 0
      loop do
        temp = File.join(dir, ".rsync-bak-#{Random::Secure.hex(6)}")
        fd = LibC.open(temp,
          LibC::O_WRONLY | LibC::O_CREAT | LibC::O_EXCL | LibC::O_NOFOLLOW, 0o600)
        if fd < 0
          raise File::Error.from_errno("Cannot create the backup file", file: temp) unless Errno.value == Errno::EEXIST
          raise File::Error.from_errno("Cannot create the backup file", file: temp) if (tries += 1) >= 8
          next
        end

        begin
          file = IO::FileDescriptor.new(fd)
          begin
            Chunks.each(from) { |piece| file.write(piece) }
            file.flush
            give_owner(fd, held)
            # The mode goes on with `fchmod` rather than with the open, which
            # the umask would narrow: a rename keeps the bits exactly, so a
            # copy has to as well or the two forms of one option would differ.
            unless LibC.fchmod(fd, (Permissions.mode_of(info) & 0o7777_u32).to_i).zero?
              raise File::Error.from_errno("Unable to set permissions on", file: temp)
            end
            if stamp
              times = uninitialized LibC::Timespec[2]
              times[0] = LibC::Timespec.new(tv_sec: held.mtime_sec,
                tv_nsec: held.mtime_nsec.to_i64)
              times[1] = times[0]
              unless LibC.futimens(fd, times).zero?
                raise File::Error.from_errno("Unable to set times on", file: temp)
              end
            end
          ensure
            file.close unless file.closed?
          end
          File.rename(temp, to)
          return
        rescue error
          File.delete?(temp) rescue nil
          raise error
        end
      end
    end
  end
end
