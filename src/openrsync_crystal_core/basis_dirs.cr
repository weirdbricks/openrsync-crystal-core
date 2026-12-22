module OpenRsyncCrystalCore
  # The alternate basis directories a receiving side looks in before it asks
  # its peer for a file: `--compare-dest`, `--copy-dest` and `--link-dest`,
  # repeatable and searched in the order they were given.
  #
  # openrsync carries the options only as far as its command-line builder
  # (`fargs.c` writes them, `receiver.c` never reads them), so nothing here is
  # ported. Every rule below was measured against stock rsync 3.5.0, on the
  # command lines `spec/interop_basis_dest_spec.cr` runs:
  #
  # * the destination is looked at first. A file the sink already holds as the
  #   sender describes it is left alone, and a copy in a basis directory is
  #   never used in its place;
  # * otherwise each directory is searched in order for a copy of the entry's
  #   own name. The copy is `DIR` joined with the name the peer sent, which is
  #   the same relative name the destination holds it under;
  # * the first copy that agrees with the sender's description decides what
  #   happens: `--compare-dest` leaves the name absent, `--copy-dest` copies the
  #   copy into the destination without asking the peer for a byte, and
  #   `--link-dest` hard-links it;
  # * when no copy agrees, the first copy found is the basis a delta is built
  #   from, so only the differences cross the wire. A copy of the wrong size is
  #   still used for that, which is rsync's own behaviour;
  # * directories are never looked up: they are made in the destination as the
  #   list describes them. A symlink is looked up, because its target is the
  #   whole of what it describes: `--compare-dest` leaves it absent and
  #   `--link-dest` links the copy, while `--copy-dest` needs nothing there at
  #   all, since the ordinary path makes the same link (see
  #   `Receiver#prepare_links`);
  # * a fifo, a socket or a device node is looked up the same way, and is a copy
  #   only when it is that kind of node; `--compare-dest` leaves the name absent
  #   and `--link-dest` links it, as for a symlink (`Receiver#settle_basis_special`);
  # * a directory named here is the caller's, not the peer's. It may be
  #   anywhere on the system, and the name that reaches it is the peer's, so
  #   the name is only ever spent *inside* one of these directories and a copy
  #   reached through a link is refused rather than followed out of it.
  #
  # A relative directory is resolved against the destination, which is rsync's
  # rule ("If DIR is a relative path, it is relative to the destination
  # directory"), and an absolute one is used as it stands. A directory that is
  # not there, or is not a directory, is left out of the search with a line in
  # #notices, as stock rsync does; the run goes on with the rest of the list.
  class BasisDirs
    # One directory of the search: the path the peer's names are joined to,
    # and the same directory resolved, which is what a candidate is checked
    # against before it may be read, copied or linked.
    private record Directory, path : String, root : String

    # The directories, in the order given, as they will be searched.
    getter dirs : Array(String)

    # Which family they belong to, which is what decides what a copy that
    # agrees is worth.
    getter mode : BaseMode

    # The directories, with what each is checked against.
    @entries : Array(Directory)

    # The lines stock rsync prints for the directories it had to leave out: one
    # that is not there (a dangling symlink too) or is not a directory. Each
    # one is skipped and the run goes on, exactly as stock does; the caller
    # decides where the lines go.
    getter notices : Array(String)

    # The directories a run was given, or nil when it named none. `sink` is
    # the destination they are resolved against, and it has to be the sink the
    # run settled on rather than the argument it was given.
    def self.for(options : Options, sink : String) : BasisDirs?
      names = options.basedir
      return if names.empty?

      new(names, options.alt_base_mode, sink)
    end

    def initialize(names : Array(String), @mode : BaseMode, sink : String)
      label = @mode.label
      unless label
        # A list without a family of its own has no meaning: what happens to a
        # copy that agrees is exactly what the family decides, and rsync has no
        # default for it either (`--compare-dest` and its two siblings are the
        # only options that fill the list).
        raise Error.new("alternate basis directories need --compare-dest, " \
                        "--copy-dest or --link-dest to say what they are for")
      end

      @dirs = [] of String
      @entries = [] of Directory
      @notices = [] of String
      names.each do |name|
        path = resolve(name, sink)
        # A component this side may not search reads as absent, which is what
        # stock rsync's stat finds too.
        info = begin
          File.info?(path, follow_symlinks: true)
        rescue File::Error
          nil
        end
        unless info
          @notices << "#{label} arg does not exist: #{path}"
          next
        end
        unless info.directory?
          @notices << "#{label} arg is not a dir: #{path}"
          next
        end
        @dirs << path
        @entries << Directory.new(path, File.realpath(path))
      end
    end

    def empty? : Bool
      @entries.empty?
    end

    # The first copy of `name` a search may use, or nil when no directory
    # holds one: the copy a delta is built from.
    # The kinds of copy a basis directory can hold for one entry. A regular file
    # is looked up as a copy of the bytes and a symlink as a link whose target
    # is compared, and neither is looked at the other way round: a link is never
    # read as a file, because its contents belong to wherever it points.
    enum Kind
      # A regular file: the copy a delta is built from, or the file a copy or a
      # link is made out of.
      Regular

      # A symlink, whose target is the whole of what an entry describes.
      Symlink

      # A directory, looked up only to know whether `-i` should stay quiet about
      # one the basis already holds (issue 162).
      Directory

      # A fifo, a socket or a device node. It has no contents, so it is a copy
      # when it is the node the entry describes, and it is never followed.
      Special
    end

    # The first copy of `name` a search may use, or nil when no directory
    # holds one: the copy a delta is built from.
    def first_copy(name : String, kind : Kind = Kind::Regular) : String?
      @entries.each do |dir|
        path = candidate(dir, name, kind)
        return path if path
      end
    end

    # Whether any basis directory holds a real directory at `name`. Only the
    # itemized report asks this: a directory the basis holds still gets made in
    # the destination, but stock rsync prints no `cd+++++++++` line for it
    # (issue 162).
    def holds_directory?(name : String) : Bool
      @entries.any? { |dir| !candidate(dir, name, Kind::Directory).nil? }
    end

    # The first copy of `name` that the block accepts, in the order the
    # directories were given. The block is the caller's because what "agrees"
    # means is a property of the file the sender described and of the options
    # the run is under, not of the directory.
    def match(name : String, kind : Kind = Kind::Regular, &agrees : String -> Bool) : String?
      @entries.each do |dir|
        path = candidate(dir, name, kind)
        next unless path
        return path if agrees.call(path)
      end
    end

    # The copy of one received name inside one directory, or nil when there is
    # none this side may use.
    #
    # The name comes from the peer, so it is checked before it is joined: it
    # has to be a plain relative path with no `..`, no empty component and no
    # control byte. A regular file comes back only when it is not a link and
    # resolves inside the directory it was looked up in, so a link planted in a
    # basis directory is not a way to describe a file outside it to the peer or
    # to link one into the destination. A symlink comes back as itself: its own
    # target is the entry's business and is never followed here.
    private def candidate(dir : Directory, name : String, kind : Kind) : String?
      return unless name_usable?(name)
      return unless parents_real?(name, dir)

      path = File.join(dir.path, name)
      info = File.info?(path, follow_symlinks: false)
      return unless info
      return path if own_kind?(info, kind)
      return unless kind.regular? && info.file?

      # The last component is not a link, so what is left is a link in one of
      # the components above it: `DIR/x -> /etc` would put `DIR/x/passwd`
      # outside the directory the caller named.
      return unless resolves_inside?(path, dir.root)

      path
    rescue File::Error
      # A component this side may not search holds no copy, which is what
      # stock rsync finds too: the entry is transferred, not refused.
      nil
    end

    # Whether the node itself is the kind a lookup asked for. A regular file is
    # checked by the caller, since it also has to resolve inside its directory.
    private def own_kind?(info : File::Info, kind : Kind) : Bool
      case kind
      in .symlink?   then info.symlink?
      in .directory? then info.directory?
      in .special?   then special_node?(info)
      in .regular?   then false
      end
    end

    # Whether a name is a fifo, a socket or a device node, the kinds
    # `Receiver#special?` makes without data.
    private def special_node?(info : File::Info) : Bool
      type = info.type
      type.pipe? || type.socket? || type.character_device? || type.block_device?
    end

    # Whether a received name may be spent inside a basis directory: a name the
    # list carries is already free of a leading slash, of `..` and of a doubled
    # slash, and this is the last word on it before a path call sees it.
    private def name_usable?(name : String) : Bool
      return false if name.empty? || name == "."
      return false if name.starts_with?('/')
      return false if name.to_slice.any? { |byte| byte < 0x20 || byte == 0x7f }

      parts = name.split('/')
      return false if parts.empty?
      return false if parts.any? { |part| part.empty? || part == "." || part == ".." }

      true
    end

    # Whether every component of the name that exists today is a real
    # directory: the same walk `Receiver#guard_parents!` makes inside the sink,
    # for the same reason, over the copy this side is about to read.
    private def parents_real?(name : String, dir : Directory) : Bool
      parts = name.split('/')
      parts.pop
      current = dir.path
      parts.each do |part|
        current = File.join(current, part)
        info = File.info?(current, follow_symlinks: false)
        return true unless info

        return false unless info.directory?
      end
      true
    end

    # Whether `path` really lies in `dir` once both are resolved. `dir` is
    # already a real path, so the comparison is one prefix test.
    private def resolves_inside?(path : String, dir : String) : Bool
      resolved = File.realpath(path)
      return resolved.starts_with?("/") if dir == "/"

      resolved == dir || resolved.starts_with?("#{dir}/")
    rescue File::Error
      false
    end

    # One directory as the run will use it: an absolute one stands alone and a
    # relative one hangs off the destination. Whether it is there, and is a
    # directory, is for #initialize to report. An empty name or a control byte
    # is refused here, since it cannot name anything.
    private def resolve(name : String, sink : String) : String
      label = @mode.label
      if name.empty?
        raise Error.new("#{label}: an empty directory name is no basis")
      end

      name.to_slice.each_with_index do |byte, index|
        next unless byte < 0x20 || byte == 0x7f

        code = byte.to_s(16).rjust(2, '0')
        raise Error.new("#{label} holds a control byte (0x#{code}) at offset " \
                        "#{index}: #{name.inspect}")
      end

      folded = (name.starts_with?('/') ? name : File.join(sink, name)).rstrip('/')
      folded = "/" if folded.empty?
      folded
    end
  end
end
