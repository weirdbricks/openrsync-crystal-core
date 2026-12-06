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

    # Describes `sources` for the wire. A recursive source directory is itself
    # sent as ".", like openrsync's `flist_gen_dirs`, so the peer creates the
    # transfer root rather than a directory named after the local path.
    #
    # With a rule list, entries the sender's rules hide are left out and never
    # walked into, and each directory's own rule file is loaded as it is
    # entered and dropped when it is left.
    def scan(sources : Array(String), recursive : Bool,
             rules : Rules? = nil) : Array(Node)
      nodes = [] of Node
      contents = Set(String).new

      sources.each do |source|
        stat = File.info(source, follow_symlinks: false)
        root = source.ends_with?('/') && stat.directory?
        name = root ? "." : File.basename(source.rstrip('/'))
        next if hidden?(rules, name, stat)

        nodes << node(name, source, stat)
        contents << name if root
        walk(nodes, source, name == "." ? "" : name, recursive, rules) if stat.directory?
      end

      mark_top_dirs(nodes, recursive, contents)
      nodes
    end

    # Describes an explicit list of names below `root`, the way rsync's
    # `send_file_list()` reads a `--files-from` list: every name keeps its
    # place under the transfer root, the directories it hangs off are added as
    # entries of their own, and a name that asked for a directory's contents
    # brings them along.
    def from_list(root : String, names : Array(FilesFrom::Name), recursive : Bool,
                  rules : Rules? = nil) : Array(Node)
      nodes = [] of Node
      seen = Set(String).new
      walked = Set(String).new
      contents = Set(String).new

      names.each do |name|
        wire = name.path.empty? ? "." : name.path
        path = name.path.empty? ? root : File.join(root, name.path)
        stat = File.info(path, follow_symlinks: false)

        contents << wire if name.contents?
        next if hidden?(rules, wire, stat)
        next unless add_parents(nodes, seen, root, name.path, rules)

        nodes << node(wire, path, stat) if seen.add?(wire)
        next unless stat.directory?
        next unless walked.add?(wire)

        walk(nodes, path, wire == "." ? "" : wire, recursive, rules)
      end

      mark_top_dirs(nodes, recursive, contents)
      nodes
    end

    # Adds the directories `path` hangs off, outermost first, and reports
    # whether they all survived the rules: a name below a hidden directory is
    # not transferable either.
    private def add_parents(nodes : Array(Node), seen : Set(String), root : String,
                            path : String, rules : Rules?) : Bool
      return true if path.empty?

      parent = ""
      File.dirname(path).split('/').each do |part|
        next if part.empty? || part == "."

        parent = parent.empty? ? part : "#{parent}/#{part}"
        local = File.join(root, parent)
        stat = File.info(local, follow_symlinks: false)
        return false if hidden?(rules, parent, stat)

        nodes << node(parent, local, stat) if seen.add?(parent)
      end

      true
    end

    # Walks a directory, loading its own rule file while inside it.
    private def walk(nodes : Array(Node), path : String, prefix : String,
                     recursive : Bool, rules : Rules?) : Nil
      strip = path.bytesize - (prefix.empty? ? 0 : prefix.bytesize)
      rules.try(&.dir_push(path, strip))
      begin
        collect(nodes, path, prefix, recursive, rules)
      ensure
        rules.try(&.dir_pop(path, strip))
      end
    end

    # Adds the children of `path` beneath `prefix`, depth first.
    private def collect(nodes : Array(Node), path : String, prefix : String,
                        recursive : Bool, rules : Rules?) : Nil
      Dir.children(path).each do |child|
        child_path = File.join(path, child)
        child_stat = File.info(child_path, follow_symlinks: false)
        name = prefix.empty? ? child : "#{prefix}/#{child}"
        next if hidden?(rules, name, child_stat)

        nodes << node(name, child_path, child_stat)
        next unless recursive && child_stat.directory?

        walk(nodes, child_path, name, recursive, rules)
      end
    end

    # Marks the directories a delete scan may walk into, ported from
    # `flist_topdirs()`: a recursive transfer marks every directory the caller
    # named, `--dirs` only marks the ones whose contents were asked for, and a
    # directory below a marked one is left unmarked so the same tree is never
    # scanned twice.
    private def mark_top_dirs(nodes : Array(Node), recursive : Bool,
                              contents : Set(String)) : Nil
      marked = Set(String).new
      top : String? = nil

      dirs = nodes.select(&.entry.directory?).map(&.entry.name)
      dirs.sort! { |a, b| FileList.compare_names(a, b) }

      dirs.each do |name|
        next if top && subdir?(name, top)
        next unless recursive || contents.includes?(name)

        top = name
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

    private def node(name : String, path : String, stat : File::Info) : Node
      link = stat.symlink? ? File.readlink(path) : nil
      size = link ? link.bytesize.to_i64 : stat.size

      Node.new(
        FileEntry.new(
          name,
          size: size,
          mtime: stat.modification_time.to_unix.to_u32,
          mode: type_bits(stat) | stat.permissions.value.to_u32,
          uid: stat.owner_id.to_u32,
          gid: stat.group_id.to_u32,
          link: link,
        ),
        path,
      )
    end

    private def type_bits(stat : File::Info) : UInt32
      TYPE_BITS[stat.type]? || 0_u32
    end
  end
end
