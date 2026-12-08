module OpenRsyncCrystalCore
  # The local side of a transfer: turning paths into wire entries, and back.
  #
  # openrsync spreads this over `flist_gen_*()` in `flist.c` and the uploader's
  # apply steps in `uploader.c`; here it is just walking a directory and
  # reading the files it finds.
  module LocalTree
    extend self

    # One entry and where it lives on this machine.
    record Node, entry : FileEntry, path : String

    # File type bits for the entry's mode, from `stat(2)`.
    TYPE_BITS = {
      File::Type::File            => FileEntry::FORMAT_FILE,
      File::Type::Directory       => FileEntry::FORMAT_DIR,
      File::Type::Symlink         => FileEntry::FORMAT_LINK,
      File::Type::CharacterDevice => FileEntry::FORMAT_CHAR,
      File::Type::BlockDevice     => FileEntry::FORMAT_BLOCK,
      File::Type::Pipe            => FileEntry::FORMAT_FIFO,
      File::Type::Socket          => FileEntry::FORMAT_SOCKET,
    }

    # How the walk treats a symlink it meets, from the switches that shape it:
    # `-L` follows every link, `-k` only the ones naming a directory, and
    # `--copy-unsafe-links` only the ones that could leave the tree. `-L`
    # decides alone, since it makes the whole walk logical in the reference.
    record Follow,
      links : Bool = false,
      dir_links : Bool = false,
      unsafe_links : Bool = false do
      # Whether any switch makes the walk follow a link at all.
      def enabled? : Bool
        @links || @dir_links || @unsafe_links
      end
    end

    # The identities of the directories above the current one, so a link that
    # points back at one of them ends the walk instead of spiralling.
    private alias Ancestors = Set({Int64, Int64})

    # The deepest directory level a walk descends to. A path of this many
    # components does not fit in PATH_MAX anyway, so the ceiling only catches
    # a pathological structure before it exhausts the fiber stack; taking it
    # as an argument lets a test trip the guard without building such a tree.
    MAX_DEPTH = 4096

    # Describes `sources` for the wire. A recursive source directory is itself
    # sent as ".", like openrsync's `flist_gen_dirs`, so the peer creates the
    # transfer root rather than a directory named after the local path.
    #
    # With a rule list, entries the sender's rules hide are left out and never
    # walked into, and each directory's own rule file is loaded as it is
    # entered and dropped when it is left.
    #
    # `-x` keeps the walk on the filesystem it started from: a directory
    # mounted below a source is listed but not entered. `walk_device` is that
    # filesystem, read from the source when it is nil; taking it as an
    # argument lets a test stand in for a mount it cannot create.
    #
    # `--relative` keeps the whole named path on the wire instead of just the
    # last component, and adds the directories the path hangs off so the peer
    # can recreate them with their attributes; `--no-implied-dirs` leaves
    # those directories out, and the peer then makes them itself with default
    # permissions.
    #
    # A source that cannot be examined is skipped, not fatal: the reference
    # records the failure, carries on with the sources it can read and
    # reports the errors at the end (its exit 23). When `errors` is given,
    # every skip is collected there as "source: reason", one per source.
    #
    # `max_depth` is the walk's depth ceiling, `MAX_DEPTH` by default; a tree
    # deeper than it raises instead of exhausting the fiber stack.
    def scan(sources : Array(String), recursive : Bool, rules : Rules? = nil,
             follow : Follow = Follow.new, one_file_system : Bool = false,
             walk_device : Int64? = nil, relative : Bool = false,
             no_implied_dirs : Bool = false, max_depth : Int32 = MAX_DEPTH,
             errors : Array(String)? = nil) : Array(Node)
      nodes = [] of Node
      contents = Set(String).new
      settings = Settings.new(recursive, rules, follow, one_file_system,
        walk_device, relative, no_implied_dirs, max_depth)

      sources.each do |source|
        add_source(nodes, contents, source, settings)
      rescue error : File::Error
        errors.try(&.<<("#{source}: #{error.message}"))
      end

      mark_top_dirs(nodes, recursive, contents)
      nodes
    end

    # What one scan runs with, so the per-source step can be read on its own.
    private record Settings,
      recursive : Bool,
      rules : Rules?,
      follow : Follow,
      one_file_system : Bool,
      walk_device : Int64?,
      relative : Bool,
      no_implied_dirs : Bool,
      max_depth : Int32

    # One source argument: the entry it becomes, the directories `--relative`
    # implies for it, and the walk into it when it is a directory.
    private def add_source(nodes : Array(Node), contents : Set(String),
                           source : String, settings : Settings) : Nil
      follow = settings.follow
      name = wire_name(source, settings.relative)
      stat = resolved(source, name, follow)
      root = source.ends_with?('/') && stat.directory?
      name = "." if root && !settings.relative
      return if hidden?(settings.rules, name, stat)

      if settings.relative && !settings.no_implied_dirs
        add_implied_dirs(nodes, source, name)
      end

      if entry = node(name, source, stat)
        nodes << entry
      end
      contents << name if root
      return unless stat.directory?

      walk(nodes, source, name == "." ? "" : name, settings.recursive,
        settings.rules, follow, Ancestors.new,
        walk_device_for(source, settings), 0, settings.max_depth)
    end

    # The name an entry travels under: its own last component, or the whole
    # named path under --relative.
    private def wire_name(source : String, relative : Bool) : String
      relative ? normalise(source) : File.basename(source.rstrip('/'))
    end

    # The filesystem the walk stays on under -x, or nil when -x is off.
    private def walk_device_for(source : String, settings : Settings) : Int64?
      device = settings.walk_device
      return device unless device.nil? && settings.one_file_system

      FileIdentity.of(source, follow: settings.follow.enabled?).first
    end

    # Adds the directories `name` hangs off, outermost first, each with its
    # own attributes so the peer can restore them, ported from
    # `flist_append_dirs()`. The path the entry names here is the same
    # relative one that travels, so the local directory is the matching
    # prefix of `source`.
    private def add_implied_dirs(nodes : Array(Node), source : String, name : String) : Nil
      parts = name.split('/')
      return if parts.size < 2

      seen = nodes.map(&.entry.name).to_set
      prefix = ""
      (parts.size - 1).times do |depth|
        prefix = depth.zero? ? parts[depth] : "#{prefix}/#{parts[depth]}"
        local = local_prefix(source, prefix)
        stat = File.info?(local)
        unless stat && stat.directory?
          raise Error.new("#{local}: implied directory is not a directory")
        end

        if seen.add?(prefix) && (entry = node(prefix, local, stat))
          nodes << entry
        end
      end
    end

    # The local path of the wire name `prefix`, a leading run of the folded
    # components of `source`. The parent is folded the way #normalise folds
    # the wire name, but a surplus `..` is kept here: the wire drops it because
    # a name may not rise above the transfer root, while the stat still has to
    # reach the real directory it names. The source's trailing slash is not
    # counted, because otherwise the empty part after it would push every
    # implied directory one level too deep.
    private def local_prefix(source : String, prefix : String) : String
      absolute = source.starts_with?('/')
      folded = [] of String
      File.dirname(source).split('/').each do |part|
        next if part.empty? || part == "."

        if part == ".."
          if folded.empty? || folded.last == ".."
            folded << part
          else
            folded.pop
          end
        else
          folded << part
        end
      end

      surplus = 0
      while surplus < folded.size && folded[surplus] == ".."
        surplus += 1
      end
      count = prefix.split('/').size
      joined = (folded[0, surplus] + folded[surplus, count]).join('/')
      absolute ? "/#{joined}" : joined
    end

    # Cleans a path the way `flist_path_normalize()` does: no leading slash or
    # `./`, no doubled slashes and no trailing `/.`. Unlike that function, a
    # `..` is folded away rather than kept: a wire name is relative to the
    # transfer root, and a conforming receiver rejects one that backtracks.
    # This follows `FilesFrom.parse()` and `sanitize_path()`, where a surplus
    # `..` with nothing left to fold is dropped, so `../x` travels as `x`.
    #
    # One of three near-twins: like `Delete.normalise` it folds to "." when
    # everything folds away, but unlike it this drops a surplus `..`; like
    # `FilesFrom.resolve` it folds a surplus `..`, but this returns "." where
    # that returns "".
    def normalise(path : String) : String
      parts = [] of String
      path.split('/').each do |part|
        next if part.empty? || part == "."

        if part == ".."
          parts.pop? unless parts.empty?
        else
          parts << part
        end
      end
      parts.empty? ? "." : parts.join('/')
    end

    # Describes an explicit list of names below `root`, the way rsync's
    # `send_file_list()` reads a `--files-from` list: every name keeps its
    # place under the transfer root, the directories it hangs off are added as
    # entries of their own, and a name that asked for a directory's contents
    # brings them along. `max_depth` is the walk's depth ceiling, `MAX_DEPTH`
    # by default; a tree deeper than it raises instead of exhausting the
    # fiber stack.
    def from_list(root : String, names : Array(FilesFrom::Name), recursive : Bool,
                  rules : Rules? = nil, follow : Follow = Follow.new,
                  one_file_system : Bool = false, walk_device : Int64? = nil,
                  max_depth : Int32 = MAX_DEPTH,
                  errors : Array(String)? = nil) : Array(Node)
      nodes = [] of Node
      seen = Set(String).new
      walked = Set(String).new
      contents = Set(String).new

      names.each do |name|
        add_listed_name(nodes, seen, walked, contents, root, name,
          recursive, rules, follow, one_file_system, walk_device, max_depth,
          errors)
      rescue error : File::Error
        errors.try(&.<<("#{name.path}: #{error.message}"))
      end

      mark_top_dirs(nodes, recursive, contents)
      nodes
    end

    # One name of a `--files-from` list: the entry it becomes, the
    # directories it hangs off, and the walk into it when it is a directory.
    # A name the rules hide is left out with its parents.
    private def add_listed_name(nodes : Array(Node), seen : Set(String),
                                walked : Set(String), contents : Set(String),
                                root : String, name : FilesFrom::Name,
                                recursive : Bool, rules : Rules?,
                                follow : Follow, one_file_system : Bool,
                                walk_device : Int64?, max_depth : Int32,
                                errors : Array(String)?) : Nil
      wire = name.path.empty? ? "." : name.path
      path = name.path.empty? ? root : File.join(root, name.path)
      stat = resolved(path, wire, follow)

      contents << wire if name.contents?
      return if hidden?(rules, wire, stat)
      return unless add_parents(nodes, seen, root, name.path, rules, follow)

      if seen.add?(wire) && (entry = node(wire, path, stat))
        nodes << entry
      end
      return unless stat.directory?
      return unless walked.add?(wire)

      device = listed_device(root, follow, one_file_system, walk_device, errors)

      walk(nodes, path, wire == "." ? "" : wire, recursive, rules, follow,
        Ancestors.new, device, 0, max_depth)
    end

    # The filesystem the listed names stay on under -x, or nil when -x is
    # off. A root that cannot be examined leaves the walk unrestricted, the
    # way a scan without the pair would; the failure is recorded with the
    # other skips.
    private def listed_device(root : String, follow : Follow,
                              one_file_system : Bool, walk_device : Int64?,
                              errors : Array(String)?) : Int64?
      return walk_device unless walk_device.nil? && one_file_system

      FileIdentity.of(root, follow: follow.enabled?).first
    rescue error : File::Error
      errors.try(&.<<("#{root}: #{error.message}"))
      nil
    end

    # Adds the directories `path` hangs off, outermost first, and reports
    # whether they all survived the rules: a name below a hidden directory is
    # not transferable either.
    private def add_parents(nodes : Array(Node), seen : Set(String), root : String,
                            path : String, rules : Rules?, follow : Follow) : Bool
      return true if path.empty?

      parent = ""
      File.dirname(path).split('/').each do |part|
        next if part.empty? || part == "."

        parent = parent.empty? ? part : "#{parent}/#{part}"
        local = File.join(root, parent)
        stat = resolved(local, parent, follow)
        return false if hidden?(rules, parent, stat)

        if seen.add?(parent) && (entry = node(parent, local, stat))
          nodes << entry
        end
      end

      true
    end

    # Walks a directory, loading its own rule file while inside it. A
    # directory already on the way here is not entered again, which is what
    # stops a link pointing back at its own ancestor, and a descent past
    # `max_depth` levels raises instead of exhausting the fiber stack.
    private def walk(nodes : Array(Node), path : String, prefix : String,
                     recursive : Bool, rules : Rules?, follow : Follow,
                     ancestors : Ancestors, device : Int64?, depth : Int32,
                     max_depth : Int32) : Nil
      if depth >= max_depth
        raise Error.new("#{path}: directory nesting is deeper than the " \
                        "#{max_depth} levels a walk descends")
      end

      identity = begin
        FileIdentity.of(path, follow: follow.enabled?)
      rescue File::Error
        # The directory went away or cannot be examined since it was listed;
        # its entry stays in the list but it is not walked into.
        return
      end
      return if ancestors.includes?(identity)

      # A --relative source keeps the trailing slash it was named with, which
      # the wire prefix drops; measuring the strip against the path without
      # it keeps the offset from landing one separator short.
      base = prefix.empty? ? path : path.chomp('/')
      strip = base.bytesize - prefix.bytesize
      rules.try(&.dir_push(path, strip))
      ancestors << identity
      begin
        collect(nodes, path, prefix, recursive, rules, follow, ancestors, device,
          depth, max_depth)
      ensure
        ancestors.delete(identity)
        rules.try(&.dir_pop(path, strip))
      end
    end

    # Adds the children of `path` beneath `prefix`, depth first. A directory
    # that cannot be read, and a child that cannot be stat'ed, is left out
    # instead of ending the whole walk: one unreadable subtree should not lose
    # every transfer after it, which is the reference's "record it and carry
    # on". The skipped names simply do not appear in the list.
    private def collect(nodes : Array(Node), path : String, prefix : String,
                        recursive : Bool, rules : Rules?, follow : Follow,
                        ancestors : Ancestors, device : Int64?, depth : Int32,
                        max_depth : Int32) : Nil
      children = begin
        Dir.children(path)
      rescue File::Error
        return
      end

      children.each do |child|
        child_path = File.join(path, child)
        name = prefix.empty? ? child : "#{prefix}/#{child}"
        stat = begin
          resolved(child_path, name, follow)
        rescue File::Error
          next
        end
        next if hidden?(rules, name, stat)

        entry = node(name, child_path, stat)
        next if entry.nil?
        nodes << entry
        next unless recursive && stat.directory?
        # -x: the entry is listed, but another filesystem is not walked.
        if device
          child_device = begin
            FileIdentity.of(child_path, follow: follow.enabled?).first
          rescue File::Error
            next
          end
          next if child_device != device
        end

        walk(nodes, child_path, name, recursive, rules, follow, ancestors,
          device, depth + 1, max_depth)
      end
    end

    # The stat an entry should describe: the link's own, or its target's when
    # the walk follows this one. A link whose target is gone stays a link
    # rather than failing the walk, which keeps `-L` over a dangling link from
    # being fatal here.
    private def resolved(path : String, name : String, follow : Follow) : File::Info
      stat = File.info(path, follow_symlinks: false)
      return stat unless stat.symlink? && follows?(path, name, follow)

      File.info?(path) || stat
    end

    # Whether this link is one the switches follow, ported from the entry
    # branches of `flist_gen_dirent()`.
    private def follows?(path : String, name : String, follow : Follow) : Bool
      return true if follow.links

      target = File.info?(path)
      return false unless target

      return true if follow.dir_links && target.directory?
      return true if follow.unsafe_links && unsafe?(path, name)

      false
    end

    # Whether the link's target could leave the tree.
    private def unsafe?(path : String, name : String) : Bool
      LinkTarget.unsafe?(File.readlink(path), name)
    rescue File::Error
      false
    end

    # Marks the directories a delete scan may walk into, ported from
    # `flist_topdirs()`: a recursive transfer marks every directory the caller
    # named, `--dirs` only marks the ones whose contents were asked for, and a
    # directory below a marked one is left unmarked so the same tree is never
    # scanned twice.
    private def mark_top_dirs(nodes : Array(Node), recursive : Bool,
                              contents : Set(String)) : Nil
      marked = Set(String).new

      dirs = nodes.select(&.entry.directory?).map(&.entry.name)
      dirs.sort! { |a, b| FileList.compare_names(a, b) }

      dirs.each do |name|
        # Every marked directory is checked, not just the newest. Under the
        # byte ordering the names are sorted in a directory's descendants are
        # contiguous, so the newest check would do for anything below the
        # transfer root; keeping the whole set makes the invariant explicit
        # and does not depend on that ordering. The root "." is not treated as
        # an ancestor by #subdir?, and the delete scan collapses a "." top
        # into a single walk, which is what keeps a tree from being scanned
        # twice when both it and the root are marked.
        next if marked.any? { |parent| subdir?(name, parent) }
        next unless recursive || contents.includes?(name)

        marked << name
      end

      nodes.each { |node| node.entry.top_level = marked.includes?(node.entry.name) }
    end

    # Whether `name` sits inside the directory `parent`.
    private def subdir?(name : String, parent : String) : Bool
      return false unless name.bytesize > parent.bytesize
      return false unless name.starts_with?(parent)

      name.byte_at(parent.bytesize) == '/'.ord
    end

    # Whether the sender's rules leave this entry out of the transfer.
    private def hidden?(rules : Rules?, name : String, stat : File::Info) : Bool
      return false unless rules
      rules.match(name, stat.directory?, Side::Sender) == -1
    end

    # Builds one entry, or nil when the name vanished between being listed
    # and being described: a link read after the walk saw it is the one race
    # `node()` can lose, and losing one name is not worth losing the list.
    private def node(name : String, path : String, stat : File::Info) : Node?
      link = stat.symlink? ? link_target(path) : nil
      return if stat.symlink? && link.nil?
      size = link ? link.bytesize.to_i64 : stat.size

      Node.new(
        FileEntry.new(
          name,
          size: size,
          mtime: mtime_of(stat),
          mtime_nsec: nsec_of(stat),
          mode: type_bits(stat) | stat.permissions.value.to_u32,
          uid: stat.owner_id.to_u32,
          gid: stat.group_id.to_u32,
          link: link,
        ),
        path,
      )
    end

    # The target of the link at `path`, or nil when it cannot be read.
    private def link_target(path : String) : String?
      File.readlink(path)
    rescue File::Error
      nil
    end

    private def type_bits(stat : File::Info) : UInt32
      TYPE_BITS[stat.type]? || 0_u32
    end

    # The wire's mtime: seconds since the epoch in 32 bits. A file stamped
    # before 1970 or after 2106 does not fit, and `to_u32` would raise on the
    # first such file and lose the whole transfer, so the value wraps the way
    # the reference's `time_t` narrowing does.
    private def mtime_of(stat : File::Info) : UInt32
      (stat.modification_time.to_unix & 0xffff_ffff_i64).to_u32
    end

    # The nanoseconds of the same stamp, which only protocol 31 sends. A whole
    # second reads as zero, which is also the value that keeps the field off
    # the wire below 31.
    private def nsec_of(stat : File::Info) : UInt32
      stat.modification_time.nanosecond.to_u32
    end
  end
end
