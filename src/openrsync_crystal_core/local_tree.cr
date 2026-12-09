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
    alias Ancestors = Set({Int64, Int64})

    # The deepest directory level a walk descends to. A path of this many
    # components does not fit in PATH_MAX anyway, so the ceiling only catches
    # a pathological structure before it exhausts the fiber stack; taking it
    # as an argument lets a test trip the guard without building such a tree.
    MAX_DEPTH = 4096

    # The steps one walk takes: the stat an entry should describe, the entry
    # itself, whether the sender's rules hide it, and the folds a wire name and
    # the directories it hangs off need. The whole-tree walk and the pausable
    # walk of a chunked transfer build a name with the same code, so a name is
    # described the same way whichever walk found it.
    module Steps
      # The name an entry travels under: its own last component, or the whole
      # named path under --relative.
      private def wire_name(source : String, relative : Bool) : String
        relative ? normalise(source) : File.basename(source.rstrip('/'))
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

      # A directory is not part of a transfer that neither recurses nor was
      # asked for directories: rsync prints "skipping directory" and sends
      # nothing of it, so there is no entry to list either.
      private def skipped_directory?(stat : File::Info, settings) : Bool
        stat.directory? && !settings.walks_directories?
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
            mode: type_bits(stat) | permission_bits(stat),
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

      # The permission bits of a mode, the three behaviour-changing ones
      # included. `File::Permissions` carries only the `0777` bits — Crystal
      # keeps setuid, setgid and sticky apart in `File::Info#flags` — while the
      # wire, `chmod(2)` and a `--fake-super` sink all speak the `07777` mode,
      # so leaving them out would describe a file permission set the sender
      # never had.
      private def permission_bits(stat : File::Info) : UInt32
        mode = stat.permissions.value.to_u32
        flags = stat.flags
        mode |= 0o4000_u32 if flags.set_user?
        mode |= 0o2000_u32 if flags.set_group?
        mode |= 0o1000_u32 if flags.sticky?
        mode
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

    include Steps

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
    #
    # `dirs` is `--dirs` (`-d`): a source directory contributes its immediate
    # contents when the argument ends in a slash and its own entry alone
    # otherwise, and every directory in that listing travels as a bare entry
    # with no content. `-r` wins over it, as it does in rsync. `prune_empty` is
    # `--prune-empty-dirs` (`-m`): a directory that ends up with nothing below
    # it is left out once every source has been read, which is the point at
    # which the rules have had their say.
    def scan(sources : Array(String), recursive : Bool, rules : Rules? = nil,
             follow : Follow = Follow.new, one_file_system : Bool = false,
             walk_device : Int64? = nil, relative : Bool = false,
             no_implied_dirs : Bool = false, max_depth : Int32 = MAX_DEPTH,
             errors : Array(String)? = nil, dirs : Bool = false,
             prune_empty : Bool = false) : Array(Node)
      nodes = [] of Node
      contents = Set(String).new
      settings = Settings.new(recursive, rules, follow, one_file_system,
        walk_device, relative, no_implied_dirs, max_depth, dirs, prune_empty)

      sources.each do |source|
        add_source(nodes, contents, source, settings)
      rescue error : File::Error
        errors.try(&.<<("#{source}: #{error.message}"))
      end

      mark_top_dirs(nodes, recursive, contents)
      bare_dirs(nodes) if settings.bare_directories?
      prune_empty_dirs(nodes) if settings.prune_empty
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
      max_depth : Int32,
      dirs : Bool,
      prune_empty : Bool do
      # Whether this scan lists directories without walking into them, which is
      # `-d` and only `-d`: `-r` makes the walk recursive.
      def bare_directories? : Bool
        dirs && !recursive
      end

      # Whether a directory the command line names is part of the transfer at
      # all: `-r` walks it, `-d` lists it, and with neither it is skipped.
      def walks_directories? : Bool
        recursive || dirs
      end
    end

    # One source argument: the entry it becomes, the directories `--relative`
    # implies for it, and the walk into it when it is a directory.
    private def add_source(nodes : Array(Node), contents : Set(String),
                           source : String, settings : Settings) : Nil
      follow = settings.follow
      name = wire_name(source, settings.relative)
      stat = resolved(source, name, follow)
      root = source.ends_with?('/') && stat.directory?
      name = "." if root && !settings.relative
      return if skipped_directory?(stat, settings)
      return if hidden?(settings.rules, name, stat)

      if settings.relative && !settings.no_implied_dirs
        add_implied_dirs(nodes, source, name)
      end

      if entry = node(name, source, stat)
        nodes << entry
      end
      contents << name if root
      return unless stat.directory?

      add_directory(nodes, source, name, root, settings)
    end

    # What one directory argument contributes: `-d`'s single level, `-r`'s whole
    # subtree, or nothing at all.
    #
    # `-d` without `-r`: a directory named with a trailing slash contributes its
    # immediate contents, and one named without a slash contributes only its own
    # entry — rsync's own rule ("a directory's contents are not copied unless
    # the directory name specified is \".\" or ends with a trailing slash"),
    # which is why a bare `rsync -d src dst/` makes an empty `dst/src`.
    private def add_directory(nodes : Array(Node), source : String, name : String,
                              root : Bool, settings : Settings) : Nil
      if settings.bare_directories?
        return unless root

        list_one(nodes, source, name == "." ? "" : name, settings.rules,
          settings.follow)
        return
      end

      walk(nodes, source, name == "." ? "" : name, settings.recursive,
        settings.rules, settings.follow, Ancestors.new,
        walk_device_for(source, settings), 0, settings.max_depth)
    end

    # One directory's immediate contents, listed the way `-d` lists them: no
    # descent, and each directory among them marked as carrying no content in
    # this list. The rules still shape the names it contributes, and its own
    # rule file is loaded for exactly the length of this listing.
    private def list_one(nodes : Array(Node), path : String, prefix : String,
                         rules : Rules?, follow : Follow) : Nil
      strip = (prefix.empty? ? path : path.chomp('/')).bytesize - prefix.bytesize
      rules.try(&.dir_push(path, strip))
      begin
        collect(nodes, path, prefix, false, rules, follow, Ancestors.new, nil,
          0, MAX_DEPTH)
      ensure
        rules.try(&.dir_pop(path, strip))
      end
    end

    # Marks every directory a `-d` list carries as one that holds no content,
    # which is what a protocol-30 list says with `NO_CONTENT_DIR` (measured:
    # `rsync --server --sender -de… . src/` marks every directory but the
    # transfer root that way). The transfer root keeps its attributes because
    # its contents really are in the list.
    private def bare_dirs(nodes : Array(Node)) : Nil
      nodes.each do |node|
        next unless node.entry.directory?
        next if node.entry.name == "."

        node.entry.implied_dir = true
      end
    end

    # Leaves out every directory that has nothing below it, which is
    # `--prune-empty-dirs`. The judgement is made once the rules have had their
    # say, and a chain of empty directories prunes as a whole: a directory
    # survives only when something that is not a directory sits below it. The
    # transfer root always survives — a run that pruned it would leave the
    # caller's own destination out of the list (measured: stock rsync 3.5.0
    # still lists and makes ".", `cd+++++++++ ./`, for a source of empty
    # directories alone).
    private def prune_empty_dirs(nodes : Array(Node)) : Nil
      kept = Set(String).new
      nodes.each do |node|
        name = node.entry.name
        next if node.entry.directory?

        kept << name
        while slash = name.rindex('/')
          name = name[0, slash]
          kept << name
        end
      end

      nodes.reject! do |node|
        node.entry.directory? && node.entry.name != "." && !kept.includes?(node.entry.name)
      end
    end

    # The filesystem the walk stays on under -x, or nil when -x is off.
    private def walk_device_for(source : String, settings : Settings) : Int64?
      device = settings.walk_device
      return device unless device.nil? && settings.one_file_system

      FileIdentity.of(source, follow: settings.follow.enabled?).first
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

    # Splits the command-line arguments into the ones that are there and the
    # ones that are not, in the order they were given. A name counts as missing
    # only when nothing is there at all: a dangling symlink is a name the
    # transfer carries, not a missing argument (`lstat`, not `stat`).
    def split_missing(sources : Array(String)) : {Array(String), Array(String)}
      present = [] of String
      missing = [] of String
      sources.each do |source|
        if File.info?(source, follow_symlinks: false)
          present << source
        else
          missing << source
        end
      end
      {present, missing}
    end

    # The entry a named source that does not exist travels as, when
    # `--delete-missing-args` asked for one: no file type at all, which the
    # receiving side reads as a deletion request. Measured, stock rsync 3.5.0
    # sends exactly one entry for it — `mode=0`, size 0, mtime 0 — under the
    # name the argument had on the command line.
    def missing_node(source : String, relative : Bool = false) : Node
      name = relative ? normalise(source) : File.basename(source.rstrip('/'))
      Node.new(FileEntry.new(name, missing: true), source)
    end

    # One chunk of a pausable walk: the directory whose contents it holds, and
    # those contents.
    record Step, parent : Node, entries : Array(Node)

    # A walk that can stop after the current directory.
    #
    # A chunked transfer writes one chunk per directory *while* the receiving
    # side asks for files, so its sending side cannot walk the whole tree
    # before the first byte moves: it lists one directory, writes that chunk,
    # and walks on only when the receiver's progress says it may (see
    # `FlistWriter::MIN_FILECNT_LOOKAHEAD`). This is that walk.
    #
    # It describes the same entries #scan would, in the same order, and bounds
    # them the same way; the difference is when they are handed over. #start is
    # what the command-line arguments name — the reference's first chunk: every
    # argument, the directories --relative implies for it, and the contents of
    # an argument shaped like a dot directory, which is what a trailing slash
    # makes it. #next_chunk is then one directory at a time, depth first: a
    # directory's contents come before anything a sibling holds, which is the
    # order the reference's directory list is in.
    #
    # Nothing here touches the wire. The caller decides when to walk on, which
    # is what keeps a sender a thousand entries ahead of the receiver and no
    # more.
    class Walk
      include Steps

      # One directory the walk is inside of.
      #
      # A frame is a directory whose chunk has already been written, with the
      # subdirectories it found still to walk — or, while #pending is nil, a
      # directory whose own contents are the next chunk. The run of frames from
      # #roots up to the top of #stack is the path a chunk is listed inside:
      # every one of them contributed its own rule file, and every one of them
      # is an ancestor a link may not lead back into.
      private class Frame
        getter node : Node
        getter path : String
        getter prefix : String
        getter strip : Int32
        getter identity : {Int64, Int64}
        getter device : Int64?
        getter depth : Int32

        # The subdirectories of this directory the walk still has to enter, in
        # the order they were numbered in, or nil until its contents have been
        # listed.
        property pending : Array(Node)?

        # How many of #pending the walk has entered.
        property index : Int32

        def initialize(@node : Node, @path : String, @prefix : String,
                       @strip : Int32, @identity : {Int64, Int64},
                       @device : Int64?, @depth : Int32)
          @pending = nil
          @index = 0
        end

        # Whether this directory's contents have been listed.
        def listed? : Bool
          !@pending.nil?
        end

        # The subdirectories still to enter.
        def remaining : Array(Node)
          @pending || [] of Node
        end
      end

      # One directory's listing: the entries a chunk carries, and the
      # directories among them the walk may enter.
      private record Listing, entries : Array(Node), dirs : Array(Node)

      @sources : Array(String)
      @recursive : Bool
      @rules : Rules?
      @follow : Follow
      @one_file_system : Bool
      @walk_device : Int64?
      @relative : Bool
      @no_implied_dirs : Bool
      @protocol : Int32
      @max_depth : Int32
      @errors : Array(String)?
      @dirs : Bool
      @prune_empty : Bool

      # The directories the arguments named, taken in the order they were
      # given: each is a listed directory whose subdirectories are still to
      # walk, or a named directory whose contents are still to list.
      @roots : Array(Frame)

      # The path the walk is inside of, outermost first.
      @stack : Array(Frame)

      @started : Bool

      def initialize(@sources : Array(String), @recursive : Bool,
                     @rules : Rules? = nil, @follow : Follow = Follow.new,
                     @one_file_system : Bool = false, @walk_device : Int64? = nil,
                     @relative : Bool = false, @no_implied_dirs : Bool = false,
                     @protocol : Int32 = Session::DEFAULT_PROTOCOL,
                     @max_depth : Int32 = MAX_DEPTH,
                     @errors : Array(String)? = nil, @dirs : Bool = false,
                     @prune_empty : Bool = false)
        @roots = [] of Frame
        @stack = [] of Frame
        @started = false
      end

      # Whether this walk lists directories without entering them (`-d`). A
      # chunked transfer never really runs with it — `Options#inc_recurse?`
      # needs `-r` — but the walk describes the same entries `#scan` would
      # however it is called, so the shape is honoured here too.
      private def bare_directories? : Bool
        @dirs && !@recursive
      end

      # The entries the first chunk carries, which is what the arguments name:
      # each argument's entry, the directories --relative implies for it, and
      # the contents of a dot directory among them.
      def start : Array(Node)
        entries = [] of Node
        contents = Set(String).new

        @sources.each do |source|
          add_source(entries, contents, source)
        rescue error : File::Error
          @errors.try(&.<<("#{source}: #{error.message}"))
        end

        # Every directory a delete scan may walk into is one the caller named,
        # and every one of those is in this chunk: a directory a later chunk
        # carries is below one of them, so marking here reaches the same names
        # a whole-tree walk would.
        mark_top_dirs(entries, @recursive, contents)
        @started = true
        entries
      end

      # The next directory to send its contents, or nil when the walk has been
      # everywhere it was asked to go.
      def next_chunk : Step?
        loop do
          frame = @stack.last?
          unless frame
            root = @roots.shift?
            return unless root

            @stack << root
            next
          end

          unless frame.listed?
            listing = list_within(@stack)
            frame.pending = sorted_dirs(listing.dirs)
            return Step.new(frame.node, listing.entries)
          end

          if child = frame.remaining[frame.index]?
            frame.index += 1
            descend(frame, child)
            next
          end

          @stack.pop
        end
      end

      # Whether every directory the walk was asked to enter has been entered.
      def finished? : Bool
        @started && @stack.empty? && @roots.empty?
      end

      # One command-line argument: the entry it becomes, the directories
      # --relative implies for it, and the frame its contents are listed from.
      #
      # A dot directory is listed right here, because the reference's first
      # chunk holds the argument *and* its contents; a directory named as an
      # argument instead is listed in a chunk of its own. An argument that
      # cannot be examined is skipped with the others, and one that vanished
      # between being described and being read is left out: nothing can name it
      # on the wire, so nothing can say where its contents belong.
      private def add_source(entries : Array(Node), contents : Set(String),
                             source : String) : Nil
        name = wire_name(source, @relative)
        stat = resolved(source, name, @follow)
        return if stat.directory? && !@recursive && !@dirs

        root = dot_directory?(source, stat)
        name = "." if root && !@relative
        return if hidden?(@rules, name, stat)

        entry = list_argument(entries, contents, source, name, stat, root)
        return unless entry && stat.directory?

        open_argument(entries, entry, source, name, root)
      end

      # The frame one directory argument is listed from, and the chunk its
      # contents travel in.
      #
      # Under `-d` the argument holds its contents in this chunk only when it
      # was named with a trailing slash, and a directory that is not the
      # transfer root carries no content at all. No frame is kept either way, so
      # no chunk follows: `list` collects no subdirectory to enter when the walk
      # is not recursive.
      private def open_argument(entries : Array(Node), entry : Node, source : String,
                                name : String, root : Bool) : Nil
        if bare_directories?
          if root && (frame = open(entry, source, name == "." ? "" : name,
               walk_device(source)))
            list_root(frame, entries)
          else
            entry.entry.implied_dir = true unless root
          end
          return
        end

        frame = open(entry, source, name == "." ? "" : name, walk_device(source))
        return unless frame

        list_root(frame, entries) if root
        @roots << frame
      end

      # Whether this argument is a directory named so that its contents travel
      # in the first chunk, which is what a trailing slash says.
      private def dot_directory?(source : String, stat : File::Info) : Bool
        return false unless source.ends_with?('/')

        stat.directory?
      end

      # The argument's own entry, the directories --relative implies for it,
      # and the transfer root it declares. Returns the entry, or nil when it
      # could not be described.
      private def list_argument(entries : Array(Node), contents : Set(String),
                                source : String, name : String, stat : File::Info,
                                root : Bool) : Node?
        add_implied_dirs(entries, source, name) if @relative && !@no_implied_dirs

        entry = node(name, source, stat)
        return unless entry

        entries << entry
        contents << name if root
        entry
      end

      # Lists a dot directory's contents into the first chunk, which is that
      # argument's contribution to it, and remembers the subdirectories for the
      # chunks after it.
      private def list_root(frame : Frame, entries : Array(Node)) : Nil
        listing = list_within([frame])
        frame.pending = sorted_dirs(listing.dirs)
        entries.concat(listing.entries)
      end

      # The filesystem the walk stays on under -x, or nil when -x is off, read
      # from the argument the way #scan reads it.
      private def walk_device(source : String) : Int64?
        return @walk_device unless @walk_device.nil? && @one_file_system

        FileIdentity.of(source, follow: @follow.enabled?).first
      end

      # The frame for one directory, or nil when the walk must not enter it: a
      # directory already on the way here, one that cannot be examined, or one
      # deeper than the ceiling.
      private def open(entry : Node, path : String, prefix : String,
                       device : Int64?, depth : Int32 = 0) : Frame?
        if depth >= @max_depth
          raise Error.new("#{path}: directory nesting is deeper than the " \
                          "#{@max_depth} levels a walk descends")
        end

        identity = begin
          FileIdentity.of(path, follow: @follow.enabled?)
        rescue File::Error
          # The directory went away or cannot be examined since it was listed;
          # its entry stays in the list but it is not walked into.
          return
        end
        return if @stack.any? { |frame| frame.identity == identity }

        # A --relative source keeps the trailing slash it was named with, which
        # the wire prefix drops; measuring the strip against the path without
        # it keeps the offset from landing one separator short.
        base = prefix.empty? ? path : path.chomp('/')
        Frame.new(entry, path, prefix, base.bytesize - prefix.bytesize, identity,
          device, depth)
      end

      # Enters one of a frame's subdirectories, if the walk may go in.
      private def descend(parent : Frame, child : Node) : Nil
        frame = open(child, child.path, child.entry.name, parent.device,
          parent.depth + 1)
        @stack << frame if frame
      end

      # Lists the contents of the deepest frame of `chain`, inside every rule
      # file the chain contributed: a directory's rules apply to the names
      # below it, whichever chunk those arrive in.
      private def list_within(chain : Array(Frame)) : Listing
        chain.each { |frame| @rules.try(&.dir_push(frame.path, frame.strip)) }
        leaf = chain.last
        begin
          list(leaf.path, leaf.prefix, leaf.device)
        ensure
          chain.reverse_each { |frame| @rules.try(&.dir_pop(frame.path, frame.strip)) }
        end
      end

      # The children of one directory, one level deep: every entry a chunk
      # carries, and the subdirectories among them the walk may enter. A
      # directory that cannot be read is left out rather than ending the walk,
      # and so is a child that cannot be stat'ed, which is what the whole-tree
      # walk does with them too.
      private def list(path : String, prefix : String, device : Int64?) : Listing
        entries = [] of Node
        dirs = [] of Node

        children = begin
          Dir.children(path)
        rescue File::Error
          return Listing.new(entries, dirs)
        end

        children.each do |child|
          child_path = File.join(path, child)
          name = prefix.empty? ? child : "#{prefix}/#{child}"
          stat = begin
            resolved(child_path, name, @follow)
          rescue File::Error
            next
          end
          next if hidden?(@rules, name, stat)

          entry = node(name, child_path, stat)
          next unless entry
          entries << entry
          next unless @recursive && stat.directory?

          # -x: the entry is listed, but another filesystem is not walked.
          if device
            child_device = begin
              FileIdentity.of(child_path, follow: @follow.enabled?).first
            rescue File::Error
              next
            end
            next if child_device != device
          end

          dirs << entry
        end

        Listing.new(entries, dirs)
      end

      # The order the walk enters a chunk's directories in, which is the order
      # their entries were numbered in: the receiving side sorts a chunk the
      # moment it is complete, so a chunk's directories are numbered sorted
      # within the chunk, and the markers name them in that order.
      private def sorted_dirs(dirs : Array(Node)) : Array(Node)
        dirs.sort! { |a, b| FileList.compare_entries(a.entry, b.entry, @protocol) }
      end
    end
  end
end
