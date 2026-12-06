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

      sources.each do |source|
        stat = File.info(source, follow_symlinks: false)
        root = source.ends_with?('/') && stat.directory?
        name = root ? "." : File.basename(source.rstrip('/'))
        nodes << node(name, source, stat, top_level: true) unless hidden?(rules, name, stat)
        next unless stat.directory?

        strip = strip_offset(source, root)
        rules.try(&.dir_push(source, strip))
        begin
          collect(nodes, source, name == "." ? "" : name, recursive, rules)
        ensure
          rules.try(&.dir_pop(source, strip))
        end
      end

      nodes
    end

    # Adds the children of `path` beneath `prefix`, depth first.
    private def collect(nodes : Array(Node), path : String, prefix : String,
                        recursive : Bool, rules : Rules?) : Nil
      Dir.children(path).each do |child|
        child_path = File.join(path, child)
        child_stat = File.info(child_path, follow_symlinks: false)
        name = prefix.empty? ? child : "#{prefix}/#{child}"
        next if hidden?(rules, name, child_stat)

        nodes << node(name, child_path, child_stat, top_level: false)
        next unless recursive && child_stat.directory?

        strip = child_path.bytesize - name.bytesize
        rules.try(&.dir_push(child_path, strip))
        begin
          collect(nodes, child_path, name, recursive, rules)
        ensure
          rules.try(&.dir_pop(child_path, strip))
        end
      end
    end

    # Where the transfer-relative name starts inside the local path. The
    # transfer root is named ".", which is not a suffix of its own path, so
    # its whole path is stripped, exactly as openrsync's `stripdir` does.
    private def strip_offset(path : String, root : Bool) : Int32
      root ? path.bytesize : path.bytesize - File.basename(path.rstrip('/')).bytesize
    end

    # Whether the sender's rules leave this entry out of the transfer.
    private def hidden?(rules : Rules?, name : String, stat : File::Info) : Bool
      return false unless rules
      rules.match(name, stat.directory?, Side::Sender) == -1
    end

    private def node(name : String, path : String, stat : File::Info,
                     top_level : Bool) : Node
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
          top_level: top_level,
        ),
        path,
      )
    end

    private def type_bits(stat : File::Info) : UInt32
      TYPE_BITS[stat.type]? || 0_u32
    end
  end
end
