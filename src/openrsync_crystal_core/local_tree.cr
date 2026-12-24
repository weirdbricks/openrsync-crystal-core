module OpenRsyncCrystalCore
  # The local side of a transfer: turning paths into wire entries, and back.
  #
  # openrsync spreads this over `flist_gen_*()` in `flist.c` and the uploader's
  # apply steps in `uploader.c`; here it is just walking a directory and
  # reading the files it finds.
  module LocalTree
    extend self

    # One entry and where it lives on this machine. `named` is set on a
    # directory the caller named (an argument or a `--files-from` name), as
    # opposed to one a walk reached below another directory.
    record Node, entry : FileEntry, path : String, named : Bool = false

    # Where a walk records what it could not read, as "path: reason" lines.
    #
    # `errors` is every skip that counts toward the run's exit 23. `failures`
    # is the subset that stock rsync also puts in its I/O error word
    # (`IOERR_GENERAL`): a directory that could not be read, or an entry below
    # one that could not be examined. That word is what tells the receiving
    # side not to delete, so a source argument that does not exist is *not* in
    # it (measured: stock still deletes then, and exits 23). `vanished` is the
    # `IOERR_VANISHED` kind, a name that was listed and gone by the time it was
    # described, which settles exit 24 and does not stop deletions.
    class Problems
      # *follow* is the switches the walk runs with, which decide what stock
      # says about a link it cannot follow (see #link_failure). *diagnostics*
      # is where those lines are announced.
      def initialize(@errors : Array(String)? = nil, @failures : Array(String)? = nil,
                     @vanished : Array(String)? = nil, @follow : Follow = Follow.new,
                     @diagnostics : IO? = nil, @skipped_dirs : Array(String)? = nil)
        @said_unsearchable = Set(String).new
      end

      # A directory a `--files-from` list names and the run does not walk
      # (`--no-dirs`): stock's info line, which the sender writes to its stdout.
      def skipped_directory(name : String) : Nil
        @skipped_dirs.try(&.<<(name))
      end

      # A path the walk met and could not read.
      def unreadable(path : String, error : File::Error) : Nil
        line = "#{path}: #{error.message}"
        @errors.try(&.<<(line))
        @failures.try(&.<<(line))
      end

      # A source argument or a `--files-from` name that could not be examined.
      # One that is not there is an error without the flag (see the class); any
      # other refusal may hide names the sink has, so it keeps them (measured:
      # stock skips deletions for an argument below a directory it may not
      # enter). A link that cannot be followed is the failure of #link_failure.
      def argument(path : String, error : File::Error) : Nil
        return link_failure(path, error, argument: true) if link?(path)
        return unreadable(path, error) unless error.os_error == Errno::ENOENT
        # A name whose directory can be searched is stock's `link_stat` failure
        # (an error, not an I/O error); a missing directory is said by the caller.
        return announce(%(rsync: [sender] link_stat "#{absolute(path)}" failed: #{reason(error)}), io_error: false) if searchable_parent?(path)

        @errors.try(&.<<("#{path}: #{error.message}"))
      end

      # A directory the walk cannot read: stock's `opendir` failure, an I/O error
      # like #unreadable, said in stock's words.
      def unreadable_directory(path : String, error : File::Error) : Nil
        unreadable(path, error)
        @diagnostics.try(&.puts(LogFile.escaped(%(rsync: [sender] opendir "#{absolute(path)}" failed: #{reason(error)}))))
      rescue IO::Error
        # A stream nobody reads is not a reason to stop the transfer.
      end

      # An entry that cannot be examined in a directory that lists but cannot be
      # searched (no search bit). Stock cannot read such a directory, so it says
      # the `opendir` failure once for it, where this walk meets each entry.
      private def unsearchable(path : String, error : File::Error) : Nil
        unreadable(path, error)
        parent = File.dirname(path)
        return unless @said_unsearchable.add?(parent)

        @diagnostics.try(&.puts(LogFile.escaped(%(rsync: [sender] opendir "#{absolute(parent)}" failed: #{reason(error)}))))
      rescue IO::Error
        # A stream nobody reads is not a reason to stop the transfer.
      end

      # The path as stock prints it in these lines: a relative name is joined to
      # the working directory.
      private def absolute(path : String) : String
        path.starts_with?('/') ? path : File.join(Dir.current, path)
      end

      # The system's words for an error, with its number, as stock says them.
      private def reason(error : File::Error) : String
        os_error = error.os_error
        os_error ? "#{os_error.message} (#{os_error.value})" : error.message.to_s
      end

      # Whether the directory a name is in can be entered, which decides whether
      # a missing name is a `link_stat` failure or a failure to enter its parent.
      private def searchable_parent?(path : String) : Bool
        parent = File.dirname(path)
        File.directory?(parent) && File::Info.executable?(parent)
      end

      # A `--files-from` name whose directory is not there, which stock reports
      # as vanished: the notice and the vanished count (exit 24), not an I/O
      # error, so the receiving side's deletions are not stopped.
      def vanished_argument(path : String) : Nil
        @vanished.try(&.<<(path))
        @diagnostics.try(&.puts(LogFile.escaped(%(file has vanished: "#{path}"))))
      rescue IO::Error
        # A stream nobody reads is not a reason to stop the transfer.
      end

      # A `--files-from` name that is not there and was not asked to be ignored
      # (`link_stat` for the name itself): an error, exit 23, and announced, but
      # not an I/O error in the sense of `IOERR_GENERAL`. Stock still lets the
      # receiving side delete (measured: `.` and a missing name with `--delete`
      # ends 23 and removes the extra files, issue 274).
      def missing_argument(path : String) : Nil
        announce(%(rsync: [sender] link_stat "#{path}" failed: No such file or directory (2)),
          io_error: false)
      end

      # A `--files-from` name whose directory the sender cannot enter
      # (`change_dir`, without `--relative`): an I/O error, exit 23, which stops
      # the receiving side's deletions as stock's does (AGENTS.md, issue 240).
      def unenterable_directory(path : String) : Nil
        announce(%(rsync: [sender] change_dir "#{path}" failed: No such file or directory (2)))
      end

      # An entry the walk could not examine: gone since the directory was
      # listed, or unreachable for some other reason.
      def unexaminable(path : String, error : File::Error) : Nil
        # A link whose target is gone is not a vanished name: its own lstat works.
        return link_failure(path, error, argument: false) if link?(path)
        return unsearchable(path, error) unless error.os_error == Errno::ENOENT

        @vanished.try(&.<<("#{path}: #{error.message}"))
      end

      # Whether the name at *path* is a link, by its own lstat. A name behind a
      # directory that cannot be searched is not known to be one.
      private def link?(path : String) : Bool
        File.info?(path, follow_symlinks: false).try(&.symlink?) || false
      rescue File::Error
        false
      end

      # A link the switches follow whose target cannot be read. Stock names it
      # in its own words and counts an I/O error (exit 23, and deletions stop),
      # whatever the reason:
      #
      #   walked link, no referent       symlink has no referent: "PATH"
      #   walked link, anything else     readlink_stat("PATH") failed: REASON
      #   argument under -L              link_stat "PATH" failed: REASON
      #   argument, --copy-unsafe-links  as a walked link, or readlink_stat for a loop
      #
      # The line is announced on the diagnostics stream when there is one, with
      # the bytes of the name escaped as stock escapes them: a terminal reads it.
      private def link_failure(path : String, error : File::Error, argument : Bool) : Nil
        os_error = error.os_error
        reason = os_error ? "#{os_error.message} (#{os_error.value})" : error.message.to_s
        line =
          if os_error == Errno::ENOENT && !(argument && @follow.links)
            %(symlink has no referent: "#{path}")
          elsif argument && @follow.links
            %(rsync: [sender] link_stat "#{path}" failed: #{reason})
          else
            %(rsync: [sender] readlink_stat("#{path}") failed: #{reason})
          end
        announce(line)
      end

      # A walked directory that is its own ancestor through a link. Stock
      # descends such a loop until the kernel refuses the path with ELOOP and
      # fails that opendir; the walk does not descend (see `Walk#walk`), so it
      # counts the same failure here, in the same words, and the run ends in 23.
      def loop(path : String) : Nil
        announce(%(rsync: [sender] opendir "#{path}" failed: #{Errno::ELOOP.message} (#{Errno::ELOOP.value})))
      end

      # Records one error line on the error list, and on the failure list
      # unless it is not an I/O error, and announces it.
      private def announce(line : String, io_error : Bool = true) : Nil
        @errors.try(&.<<(line))
        @failures.try(&.<<(line)) if io_error
        @diagnostics.try(&.puts(LogFile.escaped(line)))
      rescue IO::Error
        # A stream nobody reads is not a reason to stop the transfer.
      end
    end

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
      # named path under --relative, measured from the relative root rather
      # than from this process's own directory.
      private def wire_name(source : String, relative : Bool) : String
        relative ? normalise(relative_path(source)) : File.basename(source.rstrip('/'))
      end

      # Notes an absolute `--relative` argument for the hiding notice, which says
      # its names with the leading slash the path was given with (Rules#notice_name).
      private def note_absolute(rules : Rules?, source : String, name : String, relative : Bool) : Nil
        rules.try(&.note_absolute_root(name)) if Rules.absolute_relative?(source, relative)
      end

      # Where a `--relative` source path is split by the reference's
      # relative-root marker, the first `/./` in it: everything above the
      # marker names the directory the transfer is rooted at on this side, and
      # only what follows it travels. Measured against stock rsync 3.5.0 at
      # protocols 27, 30 and 31, on one tree:
      #
      #     -R a/./b/c.txt    two entries: `b`, `b/c.txt`
      #     -R ./a/./b        two entries, the same two
      #     -R ././a          one entry, `a`, and no `.` at all
      #     -R a/././b/c.txt  `.`, `b` and `b/c.txt`: the marker leaves
      #                       `./b/c.txt` behind, and a leading `./` is what
      #                       implies the transfer root
      #     -R a/./           the transfer root `.` itself, with the contents
      #                       of `a` in the first chunk
      #
      # Only the first marker counts. The dot at the end of `a/./` leaves
      # nothing to travel, which is the transfer root, so the wire name folds
      # to "." there.
      private def split_relative(source : String) : {String, String}
        index = source.index("/./")
        return {".", source} unless index

        above = source[0, index]
        {above.empty? ? "/" : above, source[(index + 3)..]}
      end

      # The local directory a `--relative` source's wire names hang off: the
      # part above the marker, or this process's own directory when the source
      # has no marker. Measured: for `-R a/././b/c.txt` the implied `.`
      # describes `a` — a 0700 `a` beside a 0755 `.` travels as mode 0700 —
      # and the implied `b` beside it describes `a/b`.
      private def relative_root(source : String) : String
        split_relative(source).first
      end

      # The part of a `--relative` source that travels: everything below the
      # relative-root marker, and the source itself when it has none.
      private def relative_path(source : String) : String
        split_relative(source).last
      end

      # The marks an implied directory carries: no content of its own, and a
      # top dir, the pair a receiving side reads as rsync's `FLAG_IMPLIED_DIR`.
      # #implied_dirs marks the transfer root itself; this is for the
      # directories a single list adds below it.
      private def mark_implied(nodes : Array(Node)) : Nil
        nodes.each do |node|
          node.entry.implied_dir = true
          node.entry.top_level = true
        end
      end

      # The directories `name` hangs off, outermost first, each with its own
      # attributes so the peer can restore them, ported from
      # `flist_append_dirs()`. The path the entry names here is the same
      # relative one that travels, so the local directory is the matching
      # prefix of `source`.
      #
      # A parent that is not a directory is an error rather than a name to
      # leave out: the entry would travel with nothing to hang off, which a
      # receiving side refuses. `send_implied_dirs()` reaches the same
      # conclusion the same way, its `link_stat()` failing and the argument
      # being dropped with an error.
      #
      # A parent that is not there at all is different when *absent* is given:
      # the directories above it are returned, the walk stops at it, and its
      # path is added to *absent*. That is what the reference's
      # `send_implied_dirs()` does for a missing argument (measured with
      # `--delete-missing-args`, non-incremental, at 27 to 31): it sends the
      # parents that exist, reports the first absent one as vanished, and then
      # sends the typeless entry alone.
      #
      # An argument spelled `./name` names the transfer root itself as one of
      # its own parents, so it hangs off `.` (measured: stock rsync 3.5.0's
      # `-R ./f` lists `.` before `f`, marked `XMIT_TOP_DIR|XMIT_NO_CONTENT_DIR`
      # — a directory entry for the transfer root, carrying no content of its
      # own). Its local directory is this process's, because that is what the
      # argument's own `.` names — or the part above a relative-root marker,
      # which is the same `.` of that directory — and the two marks are what a
      # receiving side reads as `FLAG_IMPLIED_DIR`: the transfer root keeps its
      # own attributes rather than taking the source's.
      private def implied_dirs(source : String, name : String,
                               absent : Array(String)? = nil) : Array(Node)
        nodes = [] of Node
        if implies_root?(source, name)
          local = relative_root(source)
          stat = FileStat.of?(local, follow: true)
          if stat && (root = node(".", local, stat))
            root.entry.implied_dir = true
            root.entry.top_level = true
            nodes << root
          end
        end

        parts = name.split('/')
        return nodes if parts.size < 2

        prefix = ""
        (parts.size - 1).times do |depth|
          prefix = depth.zero? ? parts[depth] : "#{prefix}/#{parts[depth]}"
          local = local_prefix(source, prefix)
          stat = FileStat.of?(local, follow: true)
          if absent && stat.nil?
            absent << local
            break
          end
          unless stat && stat.directory?
            raise Error.new("#{local}: implied directory is not a directory")
          end

          if entry = node(prefix, local, stat)
            nodes << entry
          end
        end
        nodes
      end

      # Whether the argument spells the transfer root as one of its own
      # parents, which `./name` does and `name` does not. A `.` that is the
      # argument's whole path is the transfer root itself rather than a parent
      # of it, so it is the argument's entry and not an implied one.
      #
      # A `/./` inside the path is the reference's relative-root marker
      # (`rsync -R a/./b/c` sends `b/c`), and nothing above the marker is
      # implied, so a path carrying one implies no root — unless what the
      # marker leaves behind still begins with `./`, which is what
      # `-R a/././b/c.txt` leaves (`./b/c.txt`) and why the reference writes a
      # `.` for it. So the question is asked of the travelling path rather
      # than of the argument.
      private def implies_root?(source : String, name : String) : Bool
        return false if name == "."

        relative_path(source).starts_with?("./")
      end

      # The same names, appended to a list that may already hold some of them:
      # two sources that share a parent describe it once. Each one added is
      # marked as an implied parent: a single list names these directories and
      # nothing else about them, so the mark is what tells the sink to leave
      # their attributes alone and to leave them out of `--delete`'s reach.
      private def add_implied_dirs(nodes : Array(Node), source : String, name : String) : Nil
        seen = nodes.select(&.entry.directory?).map(&.entry.name).to_set
        implied_dirs(source, name).each do |entry|
          next unless seen.add?(entry.entry.name)

          mark_implied([entry])
          nodes << entry
        end
      end

      # The local path of the wire name `prefix`, a leading run of the folded
      # components of the part of `source` that travels, hung off the relative
      # root. The parent is folded the way #normalise folds the wire name, but a
      # surplus `..` is kept here: the wire drops it because a name may not rise
      # above the transfer root, while the stat still has to reach the real
      # directory it names. The source's trailing slash is not counted, because
      # otherwise the empty part after it would push every implied directory one
      # level too deep.
      private def local_prefix(source : String, prefix : String) : String
        travelling = relative_path(source)
        absolute = travelling.starts_with?('/')
        folded = [] of String
        File.dirname(travelling).split('/').each do |part|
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
        joined = "/#{joined}" if absolute

        # The tree's own root is this process's directory, which is what the
        # wire name is relative to; a relative-root marker moves that below the
        # marker instead, so the components above it stay on the path.
        root = relative_root(source)
        return joined if root == "."

        root.ends_with?('/') ? "#{root}#{joined}" : "#{root}/#{joined}"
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
      # `FilesFrom.parse` it folds a surplus `..`, but this returns "." where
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
      # the walk follows this one. One read describes a name that is not a
      # followed link, and a followed one costs the single `stat()` of its
      # target — which is also the stat #follows? judges the link by, so a `-k`
      # link is read once rather than three times.
      #
      # A link the switches *must* follow whose target cannot be read (gone, a
      # loop, behind a directory this user may not search) is not sent as a
      # link: stock lists nothing, says "symlink has no referent" or fails the
      # `stat`, and counts it as an I/O error, so deletions stop. It is raised
      # here for the caller to count, unless the sender's rules leave it out,
      # which is left alone as stock leaves it. `-k` and a safe link under
      # `--copy-unsafe-links` only follow when the target is there, so a
      # dangling one stays a link.
      #
      # The rules are asked differently for the two kinds of name, as stock
      # asks them. A walked link is left out when a rule hides it as a file or
      # as a directory (#hidden_link). A named argument (*argument*) under -L
      # is never left out, since stock fails its link_stat() before it asks the
      # rules; under --copy-unsafe-links alone it is hidden as a file.
      private def resolved(path : String, name : String, follow : Follow,
                           rules : Rules? = nil, argument : Bool = false) : FileStat::Info
        stat = FileStat.of(path)
        return stat unless stat.symlink?

        target = FileStat.of?(path, follow: true)
        unless target
          return stat unless follow.links || (follow.unsafe_links && unsafe?(path, name))

          hiding =
            if argument
              stat if !follow.links && hidden?(rules, name, stat)
            else
              hidden_link(rules, name, stat)
            end
          return hiding if hiding

          return FileStat.of(path, follow: true)
        end
        return stat unless follows?(target, path, name, follow)

        target
      end

      # The stat under which the rules leave out a walked link whose target is
      # gone: the link as a file, or the link as a directory. Stock asks both,
      # and a link either one hides is gone without an error (measured against
      # stock rsync 3.5.0 with `--exclude=a/`, `--filter='H a/'` and a
      # `--include=*/` before `--exclude=*`). Nil when neither hides it.
      private def hidden_link(rules : Rules?, name : String,
                              stat : FileStat::Info) : FileStat::Info?
        return unless rules
        return stat if hidden?(rules, name, stat)

        as_directory = stat.copy_with(type: File::Type::Directory)
        as_directory if hidden?(rules, name, as_directory)
      end

      # Whether this link is one the switches follow, ported from the entry
      # branches of `flist_gen_dirent()`. *target* is the stat of what the link
      # leads to, which the caller has already read.
      private def follows?(target : FileStat::Info, path : String, name : String,
                           follow : Follow) : Bool
        return true if follow.links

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

        # An implied parent is never a delete-scan root: the reference marks
        # it `XMIT_TOP_DIR|XMIT_NO_CONTENT_DIR`, and a receiving side keeps
        # what sits beside it. It is not an ancestor here either — counting it
        # among the marked names made a named directory below it (the `deep`
        # of `-R sub/deep`) look like something below a marked directory and
        # drop its own `TOP_LEVEL` bit, which left every receiver below
        # protocol 30 with no top to scan (issue 163).
        candidates = nodes.select { |node| node.entry.directory? && !node.entry.implied_dir? }
        dirs = candidates.map(&.entry.name)
        dirs.sort! { |a, b| FileList.compare_names(a, b) }
        # The transfer root is decided first: it covers every name below it,
        # whatever order those names sort in.
        if dirs.delete(".")
          dirs.unshift(".")
        end
        named = candidates.select(&.named).map(&.entry.name).to_set

        dirs.each do |name|
          # Every marked directory is checked, not just the newest. Under the
          # byte ordering the names are sorted in a directory's descendants are
          # contiguous, so the newest check would do for anything below the
          # transfer root; keeping the whole set makes the invariant explicit
          # and does not depend on that ordering. A directory the caller named
          # is not covered by a marked one above it: stock marks each argument
          # or list name top (`s/ s/a` marks `a` beside `.`, `-R s/./a s/./a/b`
          # marks both), while what a walk reaches below a marked directory,
          # the root's contents included, stays unmarked. The delete scan
          # collapses a "." top into a single walk, which is what keeps a tree
          # from being scanned twice.
          next if !named.includes?(name) && marked.any? { |parent| subdir?(name, parent) }
          next unless recursive || contents.includes?(name)

          marked << name
        end

        nodes.each do |node|
          # An implied parent keeps the pair `mark_implied` gave it (or the
          # walk's `imply` did): the reference marks it `XMIT_TOP_DIR` beside
          # `NO_CONTENT_DIR`, and the names this scan collected say nothing
          # about it either way.
          next if node.entry.implied_dir?

          node.entry.top_level = marked.includes?(node.entry.name)
        end
      end

      # Whether `name` sits inside the directory `parent`. The transfer root "."
      # holds every other name, whatever its spelling, so anything but "." is
      # inside it.
      private def subdir?(name : String, parent : String) : Bool
        return name != "." if parent == "."
        return false unless name.bytesize > parent.bytesize
        return false unless name.starts_with?(parent)

        name.byte_at(parent.bytesize) == '/'.ord
      end

      # A directory is not part of a transfer that neither recurses nor was
      # asked for directories: rsync prints "skipping directory" and sends
      # nothing of it, so there is no entry to list either.
      private def skipped_directory?(stat : FileStat::Info, settings) : Bool
        stat.directory? && !settings.walks_directories?
      end

      # Whether the sender's rules leave this entry out of the transfer.
      private def hidden?(rules : Rules?, name : String, stat : FileStat::Info,
                          once : Bool = false) : Bool
        return false unless rules

        hidden = rules.match(name, stat.directory?, Side::Sender) == -1
        rules.notice_hiding(name, stat.directory?, once) if hidden
        hidden
      end

      # Builds one entry, or nil when the name vanished between being listed
      # and being described: a link read after the walk saw it is the one race
      # `node()` can lose, and losing one name is not worth losing the list.
      #
      # The identity and the access time come out of the same read, which is
      # where the `-H` grouping, the walk's own ancestor guard and `-U`'s field
      # all get them: a name is stated once.
      private def node(name : String, path : String, stat : FileStat::Info,
                       named : Bool = false) : Node?
        link = stat.symlink? ? link_target(path) : nil
        return if stat.symlink? && link.nil?
        size = link ? link.bytesize.to_i64 : stat.size

        Node.new(
          FileEntry.new(
            name,
            size: size,
            atime: stat.directory? ? 0_i64 : atime_of(stat),
            mtime: mtime_of(stat),
            mtime_nsec: stat.mtime_nsec,
            mode: type_bits(stat) | stat.permissions,
            uid: stat.uid,
            gid: stat.gid,
            rdev: stat.rdev,
            link: link,
            device: stat.device,
            inode: stat.inode,
            nlink: stat.links,
          ),
          path,
          named,
        )
      end

      # The target of the link at `path`, or nil when it cannot be read.
      private def link_target(path : String) : String?
        File.readlink(path)
      rescue File::Error
        nil
      end

      private def type_bits(stat : FileStat::Info) : UInt32
        TYPE_BITS[stat.type]? || 0_u32
      end

      # The wire's mtime: seconds since the epoch, as the 64-bit count the
      # kernel keeps. Below protocol 30 the file-list writer keeps the low 32
      # bits, which is where stock rsync narrows; the entry holds the whole
      # value so a sender at 30 and above loses nothing.
      private def mtime_of(stat : FileStat::Info) : Int64
        stat.mtime_sec
      end

      # The access time `-U` sends, in the same 64 bits. A directory keeps the
      # zero it always carries on the wire, since no field there holds one.
      private def atime_of(stat : FileStat::Info) : Int64
        stat.atime_sec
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
             prune_empty : Bool = false,
             protocol : Int32 = Session::DEFAULT_PROTOCOL,
             failures : Array(String)? = nil,
             vanished : Array(String)? = nil,
             diagnostics : IO? = nil,
             skip_mounts : Bool = false) : Array(Node)
      nodes = [] of Node
      contents = Set(String).new
      problems = Problems.new(errors, failures, vanished, follow, diagnostics)
      settings = Settings.new(recursive, rules, follow, one_file_system,
        walk_device, relative, no_implied_dirs, max_depth, dirs, prune_empty,
        protocol, problems)

      sources.each do |source|
        settings.rules.try(&.base = source) unless source.empty?
        add_source(nodes, contents, source, settings)
      rescue error : File::Error
        problems.argument(source, error)
      end

      # -xx leaves a mount point out of the list altogether, as stock does.
      nodes.reject!(&.entry.no_content?) if skip_mounts
      mark_top_dirs(nodes, recursive, contents)
      bare_dirs(nodes, contents) if settings.bare_directories?
      prune_empty_dirs(nodes, settings.rules) if settings.prune_empty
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
      prune_empty : Bool,
      protocol : Int32,
      problems : Problems do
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

      # Whether a single list names the directories `--relative` implied for an
      # argument. Below protocol 30 `--no-implied-dirs` leaves them out, which
      # is what the reference does there: its own sending side drops them and
      # its receiving side then refuses the name they would have hung off
      # (measured, stock rsync 3.5.0 against itself: `-aR --no-implied-dirs
      # --protocol=27 a/b/c.txt` aborts with "ABORTING due to invalid path from
      # sender" and exit 12). From 30 the mark carries the option instead — the
      # parents are in the list, `implied_dir` is what the sink reads as "keep
      # your own attributes for these", and the same run succeeds (measured: the
      # same command at 30 and 31 exits 0 and creates `a`, `a/b`, `a/b/c.txt`).
      def implies_parents? : Bool
        !no_implied_dirs || protocol >= 30
      end
    end

    # One source argument: the entry it becomes, the directories `--relative`
    # implies for it, and the walk into it when it is a directory.
    private def add_source(nodes : Array(Node), contents : Set(String),
                           source : String, settings : Settings) : Nil
      follow = settings.follow
      name = wire_name(source, settings.relative)
      note_absolute(settings.rules, source, name, settings.relative)
      stat = resolved(source, name, follow, settings.rules, argument: true)
      root = transfer_root?(source, name, stat)
      name = "." if root && !settings.relative
      return if skipped_directory?(stat, settings)
      return if hidden?(settings.rules, name, stat)

      if settings.relative && settings.implies_parents?
        add_implied_dirs(nodes, source, name)
      end

      if entry = node(name, source, stat, named: true)
        # A directory argument's entry wins over an implied description of the
        # same name, whichever order the two arguments are given in: the argument
        # is what the caller asked for, and the implied copy is a parent that
        # only happens to be there. A non-directory argument does not displace
        # the implied directory: the directory keeps the name against it
        # (`FileList.settle_repeat`).
        if entry.entry.directory?
          nodes.reject! { |node| node.entry.name == entry.entry.name && node.entry.implied_dir? }
        end
        nodes << entry
      end
      contents << name if root
      return unless stat.directory?

      add_directory(nodes, source, name, root, stat, settings)
    end

    # Whether this argument is the transfer root: a directory whose contents are
    # the list's own, which a trailing slash asks for and which an argument
    # spelled `.` already is (measured, stock rsync 3.5.0 lists `.` as a top dir
    # for `-R .`, `-R ./` and `-a .` alike). A trailing `/.` asks for the same
    # thing: under --relative its wire name folds to `src`, so the spelling is
    # the only sign left that the contents are wanted (`-dR src/.` sends `src`,
    # `src/f` and `src/sub` in stock rsync 3.5.0).
    private def transfer_root?(source : String, name : String, stat : FileStat::Info) : Bool
      return false unless stat.directory?

      source.ends_with?('/') || source.ends_with?("/.") || name == "."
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
                              root : Bool, stat : FileStat::Info,
                              settings : Settings) : Nil
      if settings.bare_directories?
        return unless root

        list_one(nodes, source, name == "." ? "" : name, settings.rules,
          settings.follow, settings.problems)
        return
      end

      walk(nodes, source, name == "." ? "" : name, settings.recursive,
        settings.rules, settings.follow, Ancestors.new,
        {stat.device, stat.inode}, walk_device_for(stat, settings), 0,
        settings.max_depth, settings.problems)
    end

    # One directory's immediate contents, listed the way `-d` lists them: no
    # descent, and each directory among them marked as carrying no content in
    # this list. The rules still shape the names it contributes, and its own
    # rule file is loaded for exactly the length of this listing.
    private def list_one(nodes : Array(Node), path : String, prefix : String,
                         rules : Rules?, follow : Follow, problems : Problems?) : Nil
      strip = (prefix.empty? ? path : path.chomp('/')).bytesize - prefix.bytesize
      rules.try { |ruleset| ruleset.dir_push(path, strip, ignore_directory: true, sending: true) }
      begin
        collect(nodes, path, prefix, false, rules, follow, Ancestors.new, nil,
          0, MAX_DEPTH, problems)
      ensure
        rules.try(&.dir_pop(path, strip))
      end
    end

    # Marks every directory a `-d` list carries as one that holds no content,
    # which is what a protocol-30 list says with `NO_CONTENT_DIR`. The transfer
    # root is the one directory left unmarked: its immediate contents really are
    # in the list, so it is the one with some.
    #
    # Measured on stock rsync 3.5.0, its own sender's list read back byte for
    # byte (`rsync --server --sender -d… . src/` at protocols 27, 28, 29, 30, 31
    # and 32, with `-p` and `-t` in every combination): the root's word is `19`
    # at every version, and a directory's is `98`/`1a` at 27, 28 and 29 — one
    # byte, with no bit left to carry the mark — and `9c 01`/`1e 01` from 30,
    # the second byte's `0x01` being `NO_CONTENT_DIR`. So the mark is a 30+ form,
    # and `FileList.base_flag` writes it only from 30.
    #
    # `--debug=FLIST4` cannot settle this: its `flags=` is not the wire word. It
    # prints `0` for a subdirectory whose word is `1e 01` and `5` for the root's
    # `19`, having dropped the bits that abbreviate the entry before it and
    # renumbered what is left, so a reading taken from it says nothing about
    # this one.
    #
    # The mark means "this list holds none of this directory's content", not
    # "keep the sink's attributes". A `-d` receiving side still gives such a
    # directory the sender's mode and stamp (measured, `rsync -dpt src/ dst/`
    # over a `dst/sub` holding 0700 and a 1999 stamp leaves it at the source's
    # 0775 and its 2020 stamp, at 27, 30 and 31), which is why marking a `-d`
    # directory this way costs a receiving side nothing.
    private def bare_dirs(nodes : Array(Node), contents : Set(String)) : Nil
      nodes.each do |node|
        next unless node.entry.directory?
        next if node.entry.name == "." || contents.includes?(node.entry.name)

        node.entry.implied_dir = true
      end
    end

    # Leaves out every directory that has nothing below it, which is
    # `--prune-empty-dirs`. The judgement is made once the rules have had their
    # say, and a chain of empty directories prunes as a whole: a directory
    # survives when something that is not a directory sits below it, or when
    # the rules protect it (`Rules#protects_empty_dir?`, as the receiving side
    # judges it). The transfer root always survives — a run that pruned it
    # would leave the caller's own destination out of the list (measured: stock
    # rsync 3.5.0 still lists and makes ".", `cd+++++++++ ./`, for a source of
    # empty directories alone).
    private def prune_empty_dirs(nodes : Array(Node), rules : Rules?) : Nil
      kept = Set(Bytes).new
      nodes.each do |node|
        name = node.entry.name
        next if node.entry.directory? && !rules.try(&.protects_empty_dir?(name))

        bytes = name.to_slice
        kept << bytes
        offset = 0
        while slash = bytes.index('/'.ord.to_u8, offset)
          kept << bytes[0, slash]
          offset = slash + 1
        end
      end

      nodes.reject! do |node|
        node.entry.directory? && node.entry.name != "." &&
          !kept.includes?(node.entry.name.to_slice)
      end
    end

    # Whether a directory the walk lists is a mount point under -x: it lies on
    # another filesystem than the walk's own, so it is listed and not entered.
    def mount_point?(stat : FileStat::Info, recursive : Bool, device : Int64?) : Bool
      recursive && stat.directory? && !device.nil? && stat.device != device
    end

    # The filesystem the walk stays on under -x, or nil when -x is off, read
    # from the stat the argument was already described by.
    private def walk_device_for(stat : FileStat::Info, settings : Settings) : Int64?
      device = settings.walk_device
      return device unless device.nil? && settings.one_file_system

      stat.device
    end

    # What a `--files-from` name the sender does not have becomes. `delete_missing`
    # sends the typeless entry that asks the receiver to delete it; `ignore_missing`
    # (set by `--delete-missing-args` too) drops it in silence; with neither it is
    # an I/O error. `inc_recurse` is the incremental walk of a recursive run from
    # protocol 30: there a name whose directory is absent is reported as vanished
    # and sends no entry. Measured against stock 3.5.0 (AGENTS.md, "A name the
    # list gives that is not there").
    record MissingNames, delete_missing : Bool = false,
      ignore_missing : Bool = false, inc_recurse : Bool = false

    # Describes an explicit list of names below `root`, the way rsync's
    # `send_file_list()` reads a `--files-from` list: every name keeps its
    # place under the transfer root, the directories it hangs off are added as
    # entries of their own, and a name that asked for a directory's contents
    # brings them along. `max_depth` is the walk's depth ceiling, `MAX_DEPTH`
    # by default; a tree deeper than it raises instead of exhausting the
    # fiber stack.
    #
    # Without `relative` (`--no-relative`) the names lose their place: each
    # entry is the name's last component, no parent is added, and a name that
    # asked for a directory's contents (`dir/`) puts them at the top of the
    # list. Measured against stock 3.5.0's sender, `a/b/f` and `a/g` are `f`
    # and `g`, and `a/b/` is `f`, with no entry for `b`.
    def from_list(root : String, names : Array(FilesFrom::Name), recursive : Bool,
                  rules : Rules? = nil, follow : Follow = Follow.new,
                  one_file_system : Bool = false, walk_device : Int64? = nil,
                  max_depth : Int32 = MAX_DEPTH,
                  errors : Array(String)? = nil,
                  failures : Array(String)? = nil,
                  vanished : Array(String)? = nil,
                  diagnostics : IO? = nil,
                  relative : Bool = true,
                  skip_mounts : Bool = false,
                  missing : MissingNames = MissingNames.new,
                  nodirs : Bool = false,
                  skipped_dirs : Array(String)? = nil) : Array(Node)
      problems = Problems.new(errors, failures, vanished, follow, diagnostics, skipped_dirs)
      nodes = [] of Node
      seen = Set({String, Bool}).new
      walked = Set({String, String}).new
      contents = Set(String).new
      device = listed_device(root, follow, one_file_system, walk_device, errors)
      rules.try(&.base = root) unless root.empty?
      # Under incremental recursion (`i` in the compat letters) a directory the
      # list reaches twice is walked once for its names, so stock tells them
      # once; a list sent whole (no `i`, as with `-m`) is walked twice, and
      # stock tells the names twice (measured with rsync 3.5.0).
      rules.try(&.listed_hidden = recursive && missing.inc_recurse ? Set({String, Bool}).new : nil)

      names.each do |name|
        add_listed_name(nodes, seen, walked, contents, root, name,
          recursive, rules, follow, device, max_depth, problems, relative, missing,
          nodirs && !recursive)
      rescue error : File::Error
        problems.argument(name.path.empty? ? root : File.join(root, name.path), error)
      end
      rules.try(&.listed_hidden = nil)

      nodes = merge_described(nodes)
      nodes.reject!(&.entry.no_content?) if skip_mounts
      mark_top_dirs(nodes, recursive, contents)
      # A listed directory that is not walked (no `-r`, no trailing slash) is a
      # bare entry, as `-d` makes one: its own entry, with no content in this
      # list. Stock marks it `NO_CONTENT_DIR` alone (measured at 30 and 31), and
      # a receiving side reads that as "named, not implied" (issue 205).
      bare_dirs(nodes, contents) unless recursive
      nodes
    end

    # Keeps one node for each name and kind of a `--files-from` list, where the
    # list reaches the same entry twice: a directory named and then walked below
    # another name (`a/b` with `a/b/sub`, `.` with `a/b/`), a name with a
    # directory's contents and the same name listed bare, a file a walk and a
    # name both give. Both copies describe the same file, so they differ only in
    # their marks, and the one kept is the copy the list spells out, then the
    # copy that is not an implied parent (`Walk#imply` keeps the same rule for an
    # argument another names itself). The first copy keeps its place. A second
    # chunk for a directory made a stock receiver refuse the list (issue 273:
    # `refusing flist for cleared dir_ndx`), and a second copy of an entry is
    # the same name twice, which a receiver folds: stock does list it twice, so
    # its `--stats` count is higher than this side's.
    private def merge_described(nodes : Array(Node)) : Array(Node)
      merged = [] of Node
      index = {} of {String, Bool} => Int32
      nodes.each do |node|
        key = {node.entry.name, node.entry.directory?}
        if at = index[key]?
          merged[at] = described_once(merged[at], node)
        else
          index[key] = merged.size
          merged << node
        end
      end
      merged
    end

    # The copy of two that describes one name and kind (see #merge_described).
    # Content travels if either copy carries it, as `FileList.settle_repeat`
    # reads two copies: the merged entry is without content only when both are.
    # A named directory's children are listed, so a walk's mount-point mark does
    # not survive a named copy that is walked.
    private def described_once(first : Node, second : Node) : Node
      named = first.named || second.named
      winner, other =
        if first.named != second.named
          first.named ? {first, second} : {second, first}
        elsif first.entry.implied_dir? && !second.entry.implied_dir?
          {second, first}
        else
          {first, second}
        end
      winner.entry.no_content = winner.entry.no_content? && other.entry.no_content?
      return winner if winner.named == named

      Node.new(winner.entry, winner.path, named)
    end

    # Whether a `--files-from` name is a directory that `--no-dirs` leaves out
    # (see #add_listed_name), and if so, names it for the sender to announce.
    private def skipped_listed_directory?(wire : String, stat : FileStat::Info,
                                          skip_dirs : Bool, problems : Problems) : Bool
      return false unless skip_dirs && stat.directory?

      problems.skipped_directory(wire)
      true
    end

    # The stat of a `--files-from` name, or nil when the name is not there
    # (the caller then decides what that means, see #add_missing_listed).
    private def listed_stat(path : String, wire : String, follow : Follow,
                            rules : Rules?) : FileStat::Info?
      resolved(path, wire, follow, rules, argument: true)
    rescue error : File::Error
      raise error unless error.os_error == Errno::ENOENT

      nil
    end

    # One name of a `--files-from` list: the entry it becomes, the
    # directories it hangs off, and the walk into it when it is a directory.
    # A name the rules hide is left out with its parents.
    private def add_listed_name(nodes : Array(Node), seen : Set({String, Bool}),
                                walked : Set({String, String}), contents : Set(String),
                                root : String, name : FilesFrom::Name,
                                recursive : Bool, rules : Rules?,
                                follow : Follow, device : Int64?,
                                max_depth : Int32, problems : Problems,
                                relative : Bool, missing : MissingNames,
                                skip_dirs : Bool = false) : Nil
      wire = listed_wire(name, relative)
      path = listed_path(root, name, relative)
      stat = listed_stat(path, wire, follow, rules)
      return add_missing_listed(nodes, seen, root, name, wire, path, rules,
        follow, recursive, relative, missing, problems) unless stat

      # `--no-dirs` with no recursion skips a named directory outright: no
      # entry, no walk of its contents (stock's "skipping directory" case).
      # Its parents, which `--relative` adds for a name below it, still travel.
      return if skipped_listed_directory?(wire, stat, skip_dirs, problems)

      contents << wire if name.contents? && (relative || wire == ".")
      # A directory's contents named without `relative` go to the top of the
      # list, so that top is the transfer root. It gets the directory's own entry
      # as `.`, with its attributes and stamp, as stock sends it (issue 271): the
      # receiving side then clears the destination root under `--delete` and
      # stamps it. The rules judge the root as they judge an argument's (`.`),
      # and its children in the walk: `--exclude=b/` with `a/b/` still sends
      # the contents of `b`, as stock does.
      top = listed_top?(name, relative, wire, stat)
      return if hidden?(rules, top ? "." : wire, stat)
      return if relative && !add_listed_parents(nodes, seen, root, name, rules, follow)

      if top
        add_listed_top(nodes, seen, contents, path, stat)
      else
        add_listed_entry(nodes, seen, wire, path, stat)
      end

      walk_listed(nodes, walked, path, name, top ? "" : wire,
        recursive, rules, follow, stat, device, max_depth, problems)
    end

    # The top of a `dir/` name without `relative` (issue 271): the transfer root,
    # named `.`, with the directory's own attributes. Stock changes into the
    # directory before it reads it, so a directory it cannot search is named by
    # no entry at all (measured: change_dir fails, exit 23, and the root keeps
    # its own stamp). The walk still reports what it cannot read.
    private def add_listed_top(nodes : Array(Node), seen : Set({String, Bool}),
                               contents : Set(String), path : String,
                               stat : FileStat::Info) : Nil
      return unless File::Info.executable?(path)

      contents << "."
      add_listed_entry(nodes, seen, ".", path, stat)
    end

    # A `--files-from` name the sender does not have, decided the way stock's
    # sender decides it (measured; AGENTS.md, "A name the list gives that is not
    # there"). Without `--relative` the name's directory is the one stock changes
    # into, so a missing one is an I/O error whatever the option. With it, a
    # missing directory is "vanished" (exit 24): the name then travels as the
    # typeless entry only under `--delete-missing-args`, and not at all in an
    # incremental recursive run. A name whose directory is there is listed with
    # the directories it hangs off, and is an error without an ignore option.
    private def add_missing_listed(nodes : Array(Node), seen : Set({String, Bool}),
                                   root : String, name : FilesFrom::Name, wire : String,
                                   path : String, rules : Rules?, follow : Follow,
                                   recursive : Bool, relative : Bool,
                                   missing : MissingNames, problems : Problems) : Nil
      dir = (relative ? name.relative_path : name.path).rpartition('/')[0]
      gone = missing_parents(root, dir)
      if gone.present? && !relative
        problems.unenterable_directory(File.join(root, dir))
        return
      end
      return add_missing_below_gone(nodes, seen, root, wire, path, gone, recursive, missing, problems) if gone.present?

      # Only the typeless entry brings the directories it hangs off along: with
      # neither ignore option, or with `--ignore-missing-args` alone, stock sends
      # nothing for the name, not even its parents (measured with the port as
      # the sender, `a/./b/nothere` sends no `b`).
      unless missing.delete_missing
        return problems.missing_argument(path) unless missing.ignore_missing

        return
      end
      return if relative && !add_listed_parents(nodes, seen, root, name, rules, follow)

      add_typeless(nodes, seen, wire, path)
    end

    # A missing name whose directory is not there, with `--relative`: stock says
    # each missing directory is vanished, and under --delete-missing-args sends
    # the typeless entry. The incremental walk of a recursive run reports the
    # first such directory only, and holds the name back.
    private def add_missing_below_gone(nodes : Array(Node), seen : Set({String, Bool}),
                                       root : String, wire : String, path : String,
                                       gone : Array(String), recursive : Bool,
                                       missing : MissingNames, problems : Problems) : Nil
      return problems.missing_argument(path) unless missing.ignore_missing
      return unless missing.delete_missing

      held = recursive && missing.inc_recurse
      (held ? gone.first(1) : gone).each do |dir_gone|
        problems.vanished_argument(File.join(root, dir_gone))
      end
      add_typeless(nodes, seen, wire, path) unless held
    end

    # The typeless entry a `--files-from` name the sender does not have travels
    # as: no type, which the receiving side reads as a request to delete the name.
    private def add_typeless(nodes : Array(Node), seen : Set({String, Bool}),
                             wire : String, path : String) : Nil
      return unless seen.add?({wire, false})

      nodes << Node.new(FileEntry.new(wire, missing: true), path)
    end

    # The directories on the way to `dir` that are not there, from the top, as
    # paths below the root. Empty when `dir` is empty or all of them are there.
    private def missing_parents(root : String, dir : String) : Array(String)
      gone = [] of String
      return gone if dir.empty?

      prefix = ""
      dir.split('/').each do |part|
        prefix = prefix.empty? ? part : "#{prefix}/#{part}"
        gone << prefix if absent?(File.join(root, prefix))
      end
      gone
    end

    # Whether nothing is at *path*, by its own lstat. Any other failure is left
    # to the caller, which reports it as it always has.
    private def absent?(path : String) : Bool
      FileStat.of(path)
      false
    rescue error : File::Error
      error.os_error == Errno::ENOENT
    end

    # The local path a list name names: the part under the transfer root that
    # its marker leaves (`relative_path`) with `relative`, else its plain path.
    private def listed_path(root : String, name : FilesFrom::Name, relative : Bool) : String
      local = relative ? name.relative_path : name.path
      local.empty? ? root : File.join(root, local)
    end

    # The entry a list name becomes: what travels below its relative-root marker
    # with `relative` (`a/./b/f` is `b/f`), its last component without it, and
    # "." for the root itself.
    private def listed_wire(name : FilesFrom::Name, relative : Bool) : String
      source = relative ? name.travel : name.path
      return "." if source.empty?

      relative ? source : source.rpartition('/')[2]
    end

    # Whether a `dir/` name without `relative` is the directory's contents at
    # the top of the list, which leaves the directory itself out of the list.
    private def listed_top?(name : FilesFrom::Name, relative : Bool,
                            wire : String, stat : FileStat::Info) : Bool
      !relative && name.contents? && stat.directory? && wire != "."
    end

    # The directories a list name's travelling path hangs off, and the root when
    # the name asked for it (`./a`, `a/././b`), kept only for a list that is
    # relative. Both describe the directory the marker's part names on this
    # side (`above`), which is the transfer root when there is no marker.
    # Reports whether they all survived the rules.
    private def add_listed_parents(nodes : Array(Node), seen : Set({String, Bool}),
                                   root : String, name : FilesFrom::Name,
                                   rules : Rules?, follow : Follow) : Bool
      base = name.above.empty? ? root : File.join(root, name.above)
      if name.implies_root? && !name.travel.empty?
        return false unless add_listed_root(nodes, seen, base, rules, follow)
      end
      add_parents(nodes, seen, base, name.travel, rules, follow)
    end

    # A name the list spells out is the argument's own entry, whichever order
    # it comes in: an implied copy of the same name described only the path
    # through it, and the explicit name is what says whether its contents or
    # its top-dir bit are the caller's.
    private def add_listed_entry(nodes : Array(Node), seen : Set({String, Bool}),
                                 wire : String, path : String, stat : FileStat::Info) : Nil
      replace_implied(nodes, seen, wire, stat.directory?)
      if seen.add?({wire, stat.directory?}) && (entry = node(wire, path, stat, named: true))
        nodes << entry
      end
    end

    # A listed directory is walked only when recursion asks for its whole
    # subtree or a trailing slash asked for its contents; a bare name without
    # `-r` is its own entry and nothing else. Only a walk marks the name as
    # walked, so a later `dir/` entry still brings the contents. The walk is
    # keyed by the name's local path and by `prefix`, where its entries hang (""
    # for the top of the list): two names that share a last component are walked
    # apart without `relative`, and one directory listed under two names
    # (`a/b/` and `a/./b/`) is sent under both, as stock sends it.
    private def walk_listed(nodes : Array(Node), walked : Set({String, String}),
                            path : String, name : FilesFrom::Name, prefix : String,
                            recursive : Bool, rules : Rules?, follow : Follow,
                            stat : FileStat::Info, device : Int64?,
                            max_depth : Int32, problems : Problems) : Nil
      return unless stat.directory?
      return unless recursive || name.contents?
      prefix = "" if prefix == "."
      return unless walked.add?({path, prefix})

      walk(nodes, path, prefix, recursive, rules, follow,
        Ancestors.new, {stat.device, stat.inode}, device, 0, max_depth, problems)
    end

    # The filesystem the listed names stay on under -x, or nil when -x is
    # off, read once for the whole list rather than once per name. A root that
    # cannot be examined leaves the walk unrestricted, the way a scan without
    # the pair would; the failure is recorded with the other skips.
    private def listed_device(root : String, follow : Follow,
                              one_file_system : Bool, walk_device : Int64?,
                              errors : Array(String)?) : Int64?
      return walk_device unless walk_device.nil? && one_file_system

      FileStat.of(root, follow: follow.enabled?).device
    rescue error : File::Error
      errors.try(&.<<("#{root}: #{error.message}"))
      nil
    end

    # Adds the transfer root as an implied parent for a `--files-from` entry
    # spelled `./name`, the same way a `./name` argument under `--relative`
    # names it: a `.` entry carrying the source root's attributes and marked
    # as having no content of its own. `root` is the directory it describes:
    # the transfer root, or the part above a relative-root marker (`a/././b`
    # describes `a`, as an argument does). A receiver then puts the source root's
    # stamp on the destination root (issue 167), and a delete scan leaves the
    # root's siblings alone (issue 149).
    private def add_listed_root(nodes : Array(Node), seen : Set({String, Bool}),
                                root : String, rules : Rules?,
                                follow : Follow) : Bool
      stat = resolved(root, ".", follow, rules)
      return false if hidden?(rules, ".", stat)
      return false unless stat.directory?

      if seen.add?({".", true}) && (entry = node(".", root, stat))
        mark_implied([entry])
        nodes << entry
      end
      true
    end

    # Drops an implied copy of `wire` before the list's own entry for it is
    # added, so a later explicit name is not shadowed by a parent an earlier
    # name only reached through.
    private def replace_implied(nodes : Array(Node), seen : Set({String, Bool}),
                                wire : String, directory : Bool) : Nil
      # Only a directory the list spells out displaces the implied one: a file,
      # symlink or other non-directory of the same name is named beside it, and
      # the directory keeps the name (`FileList.settle_repeat`).
      return unless directory

      index = nodes.index { |node| node.entry.name == wire && node.entry.implied_dir? }
      return unless index

      nodes.delete_at(index)
      seen.delete({wire, true})
    end

    # Adds the directories `path` hangs off, outermost first, and reports
    # whether they all survived the rules. `root` is the local directory `path`
    # is relative to (the transfer root, or the part above a relative-root
    # marker): a name below a hidden directory is not transferable either. Each
    # one added is an implied parent, marked as carrying no content of its own
    # so a receiver's delete scan does not treat the siblings a `--files-from`
    # run never mentioned as extraneous (issue 150).
    private def add_parents(nodes : Array(Node), seen : Set({String, Bool}), root : String,
                            path : String, rules : Rules?, follow : Follow) : Bool
      return true if path.empty?

      parent = ""
      File.dirname(path).split('/').each do |part|
        next if part.empty? || part == "."

        parent = parent.empty? ? part : "#{parent}/#{part}"
        local = File.join(root, parent)
        # A parent the name passes through is the directory it leads to, even
        # when it is a link here: stock stats the path below it, as
        # `implied_dirs` does on the scan path.
        stat = resolved(local, parent, Follow.new(links: true), rules)
        return false if hidden?(rules, parent, stat)

        if seen.add?({parent, stat.directory?}) && (entry = node(parent, local, stat))
          mark_implied([entry])
          nodes << entry
        end
      end

      true
    end

    # Walks a directory, loading its own rule file while inside it. A
    # directory already on the way here is not entered again, which is what
    # stops a link pointing back at its own ancestor (the loop is reported as
    # a failure, see Problems#loop), and a descent past `max_depth` levels
    # raises instead of exhausting the fiber stack.
    # *identity* is the device and inode the caller's own stat described the
    # directory from, which is what the guard compares.
    private def walk(nodes : Array(Node), path : String, prefix : String,
                     recursive : Bool, rules : Rules?, follow : Follow,
                     ancestors : Ancestors, identity : {Int64, Int64},
                     device : Int64?, depth : Int32, max_depth : Int32,
                     problems : Problems? = nil) : Nil
      if depth >= max_depth
        raise Error.new("#{path}: directory nesting is deeper than the " \
                        "#{max_depth} levels a walk descends")
      end

      if ancestors.includes?(identity)
        problems.try(&.loop(path))
        return
      end

      # A --relative source keeps the trailing slash it was named with, which
      # the wire prefix drops; measuring the strip against the path without
      # it keeps the offset from landing one separator short.
      base = prefix.empty? ? path : path.chomp('/')
      strip = base.bytesize - prefix.bytesize
      rules.try { |ruleset| ruleset.dir_push(path, strip, ignore_directory: true, sending: true) }
      ancestors << identity
      begin
        collect(nodes, path, prefix, recursive, rules, follow, ancestors, device,
          depth, max_depth, problems)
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
                        max_depth : Int32, problems : Problems? = nil) : Nil
      children = begin
        Dir.children(path).sort!
      rescue error : File::Error
        problems.try(&.unreadable_directory(path, error))
        return
      end

      children.each do |child|
        child_path = File.join(path, child)
        name = prefix.empty? ? child : "#{prefix}/#{child}"
        stat = begin
          resolved(child_path, name, follow, rules)
        rescue error : File::Error
          problems.try(&.unexaminable(child_path, error))
          next
        end
        next if hidden?(rules, name, stat, once: true)

        entry = node(name, child_path, stat)
        next if entry.nil?
        # -x: a mount point is listed without its content, as stock marks it
        # (`NO_CONTENT_DIR`, from protocol 30), so the receiving side keeps what
        # it holds.
        entry.entry.no_content = true if mount_point?(stat, recursive, device)
        nodes << entry
        next unless recursive && stat.directory?
        # -x: the entry is listed, but another filesystem is not walked.
        next if device && stat.device != device

        walk(nodes, child_path, name, recursive, rules, follow, ancestors,
          {stat.device, stat.inode}, device, depth + 1, max_depth, problems)
      end
    end

    # The directory stock's sender changes into for a source argument that is
    # not there, as an absolute path, or nil when the argument is there or its
    # directory is. A name with a trailing slash is its own directory, so
    # `gone/` and `s/sub/nope/` name those (measured: change_dir, exit 23). Any
    # other name needs its parent: `no/such` names `no`.
    def unenterable_source(source : String) : String?
      slashed = source.ends_with?('/')
      dir = slashed ? source.rstrip('/') : File.dirname(source)
      return if dir.empty? || File.directory?(dir)
      return unless File.info?(slashed ? dir : source, follow_symlinks: false).nil?

      File.expand_path(dir)
    rescue File::Error
      nil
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
      rescue File::Error
        # It may well be there: the walk meets it again and records the error.
        present << source
      end
      {present, missing}
    end

    # The entry a named source that does not exist travels as, when
    # `--delete-missing-args` asked for one: no file type at all, which the
    # receiving side reads as a deletion request. Measured, stock rsync 3.5.0
    # sends exactly one entry for it — `mode=0`, size 0, mtime 0 — under the
    # name the argument had on the command line.
    def missing_node(source : String, relative : Bool = false) : Node
      Node.new(FileEntry.new(wire_name(source, relative), missing: true), source)
    end

    # The entries one missing argument travels as: the directories `--relative`
    # implies for it and then the typeless entry itself, which is the shape the
    # reference sends (`send_implied_dirs()` with `MISSING_NAME`). Without them
    # a receiving side has no directory to put the deletion request in — stock
    # rsync answers "parent dir is absent in the file list" and leaves the sink
    # alone — so the parents are described here even though the name below them
    # is not there.
    #
    # A parent that is not there either is not described: the reference sends
    # the directories above it that exist, reports the name as vanished
    # (`IOERR_VANISHED`, exit 24), and sends the typeless entry alone. The
    # receiving side deletes the sink's copy under the parent it has, and
    # warns that the parent is absent from the list (measured at 27, 29, 30 and
    # 31, non-incremental, with `-R --delete-missing-args`). A parent that is
    # not a directory is left out of the list and reported as vanished.
    #
    # `--no-implied-dirs` drops the parents below protocol 30 and names them,
    # marked, from 30 — measured: stock rsync 3.5.0's `-aR --no-implied-dirs
    # --delete-missing-args --protocol=30 --no-inc-recursive a/ghost.txt`
    # writes `a` with `XMIT_TOP_DIR|XMIT_NO_CONTENT_DIR` and then the typeless
    # entry, and deletes the sink's copy.
    def missing_nodes(sources : Array(String), relative : Bool = false,
                      no_implied_dirs : Bool = false,
                      errors : Array(String)? = nil,
                      protocol : Int32 = Session::DEFAULT_PROTOCOL,
                      vanished : Array(String)? = nil) : Array(Node)
      nodes = [] of Node
      sources.each do |source|
        name = wire_name(source, relative)
        # A name that folds to the transfer root (`gone/.`, or `gone/./` under
        # --relative) is not a missing argument: stock rsync fails its
        # change_dir into the absent directory and sends nothing of it. The
        # typeless entry would ask for the destination itself to be deleted,
        # and a receiver refuses it.
        if name == "."
          errors.try(&.<<("#{source}: change_dir failed: No such file or directory"))
          next
        end

        if relative && (!no_implied_dirs || protocol >= 30)
          absent = [] of String
          implied = begin
            implied_dirs(source, name, absent)
          rescue error : Error
            # Vanished, not a general error: the reference reports the name as
            # vanished (`IOERR_VANISHED`, exit 24) and sends nothing of it.
            vanished.try(&.<<("#{source}: #{error.message}"))
            next
          end
          unless absent.empty?
            vanished.try(&.<<("#{source}: #{absent.first}: No such file or directory"))
          end

          mark_implied(implied)
          seen = nodes.map(&.entry.name).to_set
          implied.each do |node|
            nodes << node if seen.add?(node.entry.name)
          end
        end

        nodes << Node.new(FileEntry.new(name, missing: true), source)
      end
      nodes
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

      # One local directory feeding a wire directory. Several arguments can map
      # to one wire name (a/ and b/ both fold to ".", x/s and y/s both to "s"),
      # and their contents belong in that one chunk. The local source carries
      # what the chunk's listing needs: the real path and wire prefix, the
      # offset its rule files are measured from, the stat identity that keeps a
      # link from spiralling, the filesystem -x stays on, the depth ceiling, and
      # the chain of local directories from the argument down that contributes
      # this directory's rules (issue 82).
      private class Origin
        getter path : String
        getter prefix : String
        getter strip : Int32
        getter identity : {Int64, Int64}
        getter device : Int64?
        getter depth : Int32
        getter chain : Array({String, Int32})
        getter lineage : Array({Int64, Int64})

        def initialize(@path : String, @prefix : String, @strip : Int32,
                       @identity : {Int64, Int64}, @device : Int64?,
                       @depth : Int32, @chain : Array({String, Int32}),
                       @lineage : Array({Int64, Int64}))
        end
      end

      # One wire directory the walk is inside of.
      #
      # A frame is a directory whose chunk has already been written, with the
      # subdirectories it found still to walk - or, while #pending is nil, a
      # directory whose own contents are the next chunk. A frame folds every
      # local source that names its wire directory into one chunk, rather than
      # one local path standing in for all of them (issue 82).
      private class Frame
        getter node : Node
        getter prefix : String
        getter origins : Array(Origin)

        # Whether this directory's own contents travel in its chunk. An implied
        # parent's chunk carries the names the arguments left below it and
        # nothing else, which is the reference's `FLAG_CONTENT_DIR` cleared
        # (`send_implied_dirs()`). The walk may find later that it is listing
        # the directory anyway, which is why this can go from false to true.
        property? content : Bool

        # The subdirectories of this directory the walk still has to enter, in
        # the order they were numbered in, or nil until its contents have been
        # listed.
        property pending : Array(Frame)?

        # How many of #pending the walk has entered.
        property index : Int32

        # Whether this directory closes a loop of links: an ancestor of it on
        # the walk's way here. Its entry travels with an empty chunk and its
        # contents never do, even when the walk enters it (#descend): the walk
        # does not go round a loop again.
        getter? closes_loop : Bool

        def initialize(@node : Node, @prefix : String, origin : Origin,
                       @content : Bool = true, @closes_loop : Bool = false)
          @origins = [origin]
          @pending = nil
          @index = 0
        end

        # Adds one local directory to the wire directory this frame stands for.
        # The same local directory reached twice contributes its contents once.
        def add_origin(origin : Origin) : Bool
          return false if @origins.any? { |seen| seen.identity == origin.identity }

          @origins << origin
          true
        end

        # Whether this directory's contents have been listed.
        def listed? : Bool
          !@pending.nil?
        end

        # The subdirectories still to enter.
        def remaining : Array(Frame)
          @pending || [] of Frame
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
      @skip_mounts : Bool
      @walk_device : Int64?
      @relative : Bool
      @protocol : Int32
      @max_depth : Int32
      @errors : Array(String)?
      @dirs : Bool
      @prune_empty : Bool
      @missing : Array(String)

      # The directories the arguments named, taken in the order they were
      # given: each is a listed directory whose subdirectories are still to
      # walk, or a named directory whose contents are still to list.
      @roots : Array(Frame)

      # The path the walk is inside of, outermost first.
      @stack : Array(Frame)

      # The names the arguments left below an implied parent, waiting for the
      # chunk of the directory they sit in: one chunk per directory, carrying
      # what the arguments named below it. The walk takes them out when it
      # reaches that directory, whether it reaches it as an argument's implied
      # parent or as a directory it lists anyway.
      @deferred : Hash(String, Array(Node))

      # Every directory the walk has a frame for, by wire name. A directory has
      # one chunk, so it has one frame however many ways the transfer reached it.
      @frames : Hash(String, Frame)

      # How many entries of the first chunk #fold has taken in.
      @folded : Int32

      # Every name the arguments have placed, so that two arguments below one
      # implied parent describe that parent once — the reference sends such a
      # parent twice and has its own receiving side clear the repeat, which a
      # list written here does not need to reproduce. Kept apart by kind: a
      # name may be placed once as a directory and once as something else
      # (#admit?), since stock sends both copies and the receiving side keeps
      # the directory (`FileList.settle_repeat`).
      @placed_dirs : Set(String)
      @placed_others : Set(String)

      # The names the command line names outright. An implied directory of one
      # argument that another names itself is described once, by the argument:
      # it carries the attributes the caller asked for, and the implied copy
      # would say the directory holds no content.
      @named : Set(String)

      @started : Bool

      def initialize(@sources : Array(String), @recursive : Bool,
                     @rules : Rules? = nil, @follow : Follow = Follow.new,
                     @one_file_system : Bool = false, @walk_device : Int64? = nil,
                     @relative : Bool = false,
                     @protocol : Int32 = Session::DEFAULT_PROTOCOL,
                     @max_depth : Int32 = MAX_DEPTH,
                     @errors : Array(String)? = nil, @dirs : Bool = false,
                     @prune_empty : Bool = false,
                     @missing : Array(String) = [] of String,
                     @vanished : Array(String)? = nil,
                     @failures : Array(String)? = nil,
                     @diagnostics : IO? = nil, @skip_mounts : Bool = false)
        @problems = Problems.new(@errors, @failures, @vanished, @follow, @diagnostics)
        @roots = [] of Frame
        @stack = [] of Frame
        @deferred = Hash(String, Array(Node)).new
        @frames = Hash(String, Frame).new
        @placed_dirs = Set(String).new
        @placed_others = Set(String).new
        @named = Set(String).new
        @folded = 0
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
      # each argument's entry, the first directory `--relative` implies for it,
      # and the contents of a dot directory among them.
      #
      # The rest of an implied path is a chunk of its own: every entry of a
      # chunk has to sit in the directory that chunk belongs to, which is the
      # first thing a receiving side checks (`flist.c`, "invalid path from
      # sender"), so only a name in the transfer root can travel in the first
      # chunk. The implied parents below it are frames (`#open_implied`) whose
      # chunks carry the names the arguments left in them (`@deferred`).
      def start : Array(Node)
        entries = [] of Node
        contents = Set(String).new
        @sources.each { |source| @named << wire_name(source, @relative) }
        @missing.each do |source|
          name = wire_name(source, @relative)
          @named << name unless name == "."
        end

        @sources.each do |source|
          @rules.try(&.base = source) unless source.empty?
          add_source(entries, contents, source)
        rescue error : File::Error
          @problems.argument(source, error)
        end

        @missing.each do |source|
          add_missing(entries, source)
        rescue error : File::Error
          @problems.argument(source, error)
        end

        # Every directory a delete scan may walk into is one the caller named,
        # and every one of those is in this chunk: a directory a later chunk
        # carries is below one of them, so marking here reaches the same names
        # a whole-tree walk would.
        mark_top_dirs(entries, @recursive, contents)
        @started = true
        entries
      end

      # The next directory to send its chunk, or nil when the walk has been
      # everywhere it was asked to go. The directories the arguments imply come
      # first, because they are ancestors of everything else: #roots holds them
      # ahead of the directories the walk itself enters.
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
            # An implied parent's chunk carries what the arguments left below it
            # and no listing of its own.
            if frame.content?
              listed, children = list_origins(frame, frame.origins)
              frame.pending = [] of Frame
              merge_pending(frame, children)
              return Step.new(frame.node, merge(frame.node, listed))
            end

            frame.pending = [] of Frame
            return Step.new(frame.node, merge(frame.node, [] of Node))
          end

          if child = frame.remaining[frame.index]?
            frame.index += 1
            descend(child)
            next
          end

          @stack.pop
        end
      end

      # Whether every directory the walk was asked to enter has been entered,
      # and every chunk the arguments left behind has been handed over.
      def finished? : Bool
        @started && @stack.empty? && @roots.empty?
      end

      # One directory's chunk: what it lists, plus the names the arguments left
      # below it that the listing did not already describe. A name the
      # directory really holds is the better description of it, and one orphaned
      # by a rule that hides nothing of the sort is all that is left.
      private def merge(node : Node, entries : Array(Node)) : Array(Node)
        waiting = @deferred.delete(node.entry.name)
        return entries unless waiting

        seen = entries.map { |listed| {listed.entry.name, listed.entry.directory?} }.to_set
        entries + waiting.reject { |entry| seen.includes?({entry.entry.name, entry.entry.directory?}) }
      end

      # One command-line argument: the entry it becomes, the directories
      # --relative implies for it, and the frame its contents are listed from.
      #
      # The transfer root is the one argument whose contents belong to the first
      # chunk (`send_file_list()` lists a `.` argument right where it reads it)
      # and it is a `.` whatever the source was called — `.` itself, `./`, or
      # the empty path a relative-root marker leaves (`a/./`). A *named*
      # directory — `src/`, or `src/` under `--relative`, whose wire name is
      # `src` — keeps its contents for a chunk of its own, even though a
      # trailing slash is what asked for them. An argument that cannot be
      # examined is skipped with the others, and one that vanished between being
      # described and being read is left out: nothing can name it on the wire,
      # so nothing can say where its contents belong.
      private def add_source(entries : Array(Node), contents : Set(String),
                             source : String) : Nil
        fold(entries)
        name = wire_name(source, @relative)
        note_absolute(@rules, source, name, @relative)
        stat = resolved(source, name, @follow, @rules, argument: true)
        return if stat.directory? && !@recursive && !@dirs

        root = stat.directory? && dot_directory?(source, name)
        name = "." if root && !@relative
        return if hidden?(@rules, name, stat)

        entry = list_argument(entries, contents, source, name, stat, root)
        return unless entry && stat.directory?

        open_argument(entries, entry, source, name, root)
      end

      # One argument this side does not have, which `--delete-missing-args`
      # turns into a typeless entry that asks the receiving side to delete the
      # name. It is placed like any other argument: the directories --relative
      # implies for it belong to the chunks above it, and the entry itself to the
      # chunk of the directory it would have sat in. Without those parents a
      # stock receiving side has nothing to hang the deletion on and warns
      # instead of deleting.
      private def add_missing(entries : Array(Node), source : String) : Nil
        fold(entries)
        name = wire_name(source, @relative)
        # A name that folds to the transfer root (`gone/.`, or `gone/./` under
        # --relative) is not a missing argument: stock rsync fails its
        # change_dir into the absent directory and sends nothing of it. The
        # typeless entry would ask for the destination itself to be deleted,
        # and a receiver refuses it as a non-directory root.
        if name == "."
          @errors.try(&.<<("#{source}: change_dir failed: No such file or directory"))
          return
        end

        entry = Node.new(FileEntry.new(name, missing: true), source)
        implied = begin
          @relative ? implied_dirs(source, name) : [] of Node
        rescue error : Error
          # A parent that is not there either: the reference reports the name as
          # vanished (`IOERR_VANISHED`, exit 24) and sends nothing of it.
          @vanished.try(&.<<("#{source}: #{error.message}"))
          return
        end

        if implied.empty?
          entries << entry if admit?(entry)
        else
          # Below the first chunk, stock's sender leaves a typeless name its
          # rules exclude out of the list altogether ("hiding file ... because
          # of pattern", measured with inc-recursive at 30 and 31 for `-` and
          # `-s` rules). In the first chunk it sends the name whatever the
          # rules say, and the receiving side refuses it. The implied parents
          # are sent either way.
          below = implied.last.entry.name != "."
          hidden = below && missing_excluded?(name)
          imply(entries, implied, hidden ? nil : entry)
        end
      end

      # Whether the sender's rules exclude a typeless name, which has no type
      # for the rules to look at (the question stock's sender asks of it).
      private def missing_excluded?(name : String) : Bool
        rules = @rules
        return false unless rules

        rules.sender_excludes?(name, false)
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
        prefix = name == "." ? "" : name
        if bare_directories?
          if root
            if origin = argument_origin(entry, source, prefix)
              listing = list_origin(origin, prefix)
              entries.concat(listing.entries)
            end
          else
            entry.entry.implied_dir = true unless root
          end
          return
        end

        # A directory the arguments imply may already have its frame; the
        # argument is what says its contents travel, so the frame stays and
        # gains the local source and its listing. Two arguments with one wire
        # name share the frame and merge their contents instead of the second
        # listing the first source a second time (issue 82).
        origin = argument_origin(entry, source, prefix)
        return unless origin

        if frame = @frames[entry.entry.name]?
          added = frame.add_origin(origin)
          frame.content = true
          list_root(frame, entries, [origin]) if root && added
        else
          frame = Frame.new(entry, prefix, origin)
          @frames[entry.entry.name] = frame
          list_root(frame, entries, [origin]) if root
        end
        @roots << frame unless @roots.includes?(frame)
      end

      # Whether this argument is the transfer root, so that its contents belong
      # to the first chunk. A wire name of `.` says the argument *is* the root:
      # `.`, `./` and the empty path a relative-root marker leaves (`a/./`) all
      # name it, and measured, stock rsync 3.5.0's chunked `-R .` is the same
      # walk as `-R ./`.
      #
      # A trailing slash asks for a directory's contents, which is not the same
      # thing: it makes the argument the root only without `--relative`, where a
      # named directory is renamed `.` and its own name is dropped. Under
      # `--relative` a named directory keeps its contents for a chunk of its own
      # however it was spelled — `-R src/` travels as `src` and lists its
      # contents in src's chunk, and so does `-R a/./b/` as `b`.
      private def dot_directory?(source : String, name : String) : Bool
        return true if name == "."

        !@relative && source.ends_with?('/')
      end

      # The argument's own entry, the directories --relative implies for it,
      # and the transfer root it declares. Returns the entry, or nil when it
      # could not be described.
      #
      # The implied parents are described even under `--no-implied-dirs`: a
      # chunked list has nowhere else to put a name below the transfer root, and
      # the reference sends them too (`send_implied_dirs()` is not gated on the
      # option while `inc_recurse` is on). What the option changes there is the
      # flag they carry, which is what tells the sink to leave their attributes
      # alone. A single list leaves them out below protocol 30 only
      # (`Settings#implies_parents?`), because a peer below 30 would refuse the
      # name they hang off.
      private def list_argument(entries : Array(Node), contents : Set(String),
                                source : String, name : String, stat : FileStat::Info,
                                root : Bool) : Node?
        entry = node(name, source, stat, named: true)
        return unless entry

        if root
          entries << entry if admit?(entry)
          contents << name
          return entry
        end

        implied = @relative ? implied_dirs(source, name) : [] of Node
        if implied.empty?
          # A name in the transfer root hangs off nothing, so it belongs to the
          # chunk the command line makes up.
          entries << entry if admit?(entry)
        else
          imply(entries, implied, entry)
        end
        entry
      end

      # Places one argument below the directories --relative implies for it: a
      # name in the transfer root travels in the first chunk, and every name
      # below it belongs to the chunk of the directory it sits in.
      #
      # That is the reference's arrangement for a chunked list, and the reason
      # for it is the check every receiving side makes: an entry of a chunk has
      # to sit in the directory the chunk belongs to (`flist.c`, "invalid path
      # from sender"). `send_implied_dirs()` writes the outermost parent and
      # remembers the rest of the path as a `relname` of the directory above it,
      # which `send1extra()` turns into entries when that directory's chunk is
      # written; this is the same split, made before any of it is written. A nil
      # *entry* is one the sender's rules leave out: its parents are placed all
      # the same.
      private def imply(entries : Array(Node), implied : Array(Node), entry : Node?) : Nil
        # An implied parent carries no content of its own, and both flags are
        # what say so: `NO_CONTENT_DIR` for "no listing of its own", and
        # `TOP_LEVEL` because a receiving side reads the pair as rsync's
        # `FLAG_IMPLIED_DIR` and nothing less — a `NO_CONTENT_DIR` directory
        # without `XMIT_TOP_DIR` is read as neither implied nor content
        # (`flist.c`, `recv_file_entry()`), and then the sink applies attributes
        # the option asked it to leave alone. `--no-implied-dirs` travels as
        # exactly this mark. One that another argument names itself is that
        # directory's own entry instead, so it says what the argument asked for
        # and loses the mark that would have kept its attributes here.
        implied.each do |node|
          if @named.includes?(node.entry.name)
            node.entry.implied_dir = false
            next
          end

          node.entry.implied_dir = true
          node.entry.top_level = true
        end

        # A name in the transfer root travels in the first chunk, whether it is
        # the `.` a `./`-prefixed argument implies or the first component of a
        # relative path; the rest hang below one of those, each with a chunk of
        # its own for the names that sit in it.
        implied.each do |node|
          next if node.entry.name.includes?('/')

          entries << node if admit?(node)
        end
        imply_frames(implied)

        chain = entry ? implied + [entry] : implied
        chain.each_cons(2) do |(parent, child)|
          # A name under the transfer root itself is in the first chunk, which
          # is the chunk the root belongs to.
          if parent.entry.name == "."
            entries << child if admit?(child)
          else
            queue(parent, child)
          end
        end
      end

      # Gives every implied parent a frame of its own, in the order the path
      # descends, so that the walk reaches it: the chunk it heads carries the
      # names the arguments left below it.
      #
      # The transfer root is the exception: the first chunk is already its own,
      # so a frame for it would be a second chunk for a directory the peer has
      # read one for.
      private def imply_frames(implied : Array(Node)) : Nil
        implied.each do |node|
          next if node.entry.name == "."

          existing = @frames[node.entry.name]?
          if existing
            # A directory the walk has already listed - or will - is the same
            # chunk; nothing here may give it a second one. A second local
            # source for it still belongs to the one frame.
            if origin = implied_origin(node)
              existing.add_origin(origin)
            end
            next
          end

          frame = open_implied(node)
          next unless frame

          @frames[node.entry.name] = frame
          @roots << frame
        end
      end

      # The local source an implied parent contributes to its wire directory.
      private def implied_origin(node : Node) : Origin?
        prefix = node.entry.name
        path = node.path
        strip = path.bytesize - prefix.bytesize
        identity = identity_of(node)
        parent_name = prefix.includes?('/') ? prefix.rpartition('/')[0] : ""
        parent = parent_name.empty? ? nil : @frames[parent_name]?
        chain = parent ? parent.origins.first.chain.dup : [] of {String, Int32}
        lineage = parent ? parent.origins.first.lineage.dup : [] of {Int64, Int64}
        chain << {path, strip}
        lineage << identity
        Origin.new(path, prefix, strip, identity, @walk_device,
          prefix.count('/'), chain, lineage)
      end

      # The frame for one implied parent: a directory whose chunk carries the
      # names the arguments left below it rather than its own contents.
      private def open_implied(node : Node) : Frame?
        origin = implied_origin(node)
        return unless origin

        Frame.new(node, node.entry.name, origin, content: false)
      end

      # Adds one name to the chunk of the directory it sits in. Two arguments
      # below the same parent share that chunk, because a receiving side refuses
      # a second chunk for a directory it has already read one for. A name that
      # is already placed — an implied parent one argument implies and another
      # names outright — is not placed twice.
      private def queue(parent : Node, child : Node) : Nil
        return unless admit?(child)

        waiting = @deferred[parent.entry.name]? || [] of Node
        waiting << child
        @deferred[parent.entry.name] = waiting
      end

      # Takes in the names the first chunk has gained since the last call, so
      # that #placed answers for all of them.
      private def fold(entries : Array(Node)) : Nil
        while @folded < entries.size
          entry = entries[@folded].entry
          (entry.directory? ? @placed_dirs : @placed_others) << entry.name
          @folded += 1
        end
      end

      # Whether a node takes its name in the list being built. One copy of each
      # kind may take a name: a directory beside a file, symlink or other
      # non-directory of its name is named too, and the receiving side keeps
      # the directory (`FileList.settle_repeat`). A second copy of one kind is
      # the same entry described twice, and is left out.
      private def admit?(node : Node) : Bool
        kinds = node.entry.directory? ? @placed_dirs : @placed_others
        kinds.add?(node.entry.name) ? true : false
      end

      # Lists the local sources of a dot directory into the first chunk, which
      # is that argument's contribution to it, and remembers the subdirectories
      # for the chunks after it. Each listed name is merged by its wire name, so
      # a second argument adding a root whose name the first already contributed
      # adds the second's other names and merges the subdirectories rather than
      # listing either source twice (issue 82).
      private def list_root(frame : Frame, entries : Array(Node),
                            origins : Array(Origin) = frame.origins) : Nil
        listed, children = list_origins(frame, origins)
        listed.each do |node|
          entries << node if admit?(node)
        end
        merge_pending(frame, children)
      end

      # Adds the subdirectories one listing found to a frame's pending list,
      # keeping one entry per wire name. A directory two local sources both
      # hold has one frame with both sources, so its chunk is listed once with
      # the contents of both (issue 82).
      private def merge_pending(frame : Frame, children : Array(Frame)) : Nil
        pending = frame.pending || [] of Frame
        children.each do |child|
          next if pending.any? { |seen| seen.node.entry.name == child.node.entry.name }

          pending << child
        end
        frame.pending = sorted_frames(pending)
      end

      # The filesystem the walk stays on under -x, or nil when -x is off, read
      # from the stat the argument was already described by.
      private def walk_device(node : Node) : Int64?
        return @walk_device unless @walk_device.nil? && @one_file_system

        node.entry.device
      end

      # The identity a frame guards against spiralling with: the device and
      # inode the walk described the directory from, which the entry carries
      # out of the one stat that built it.
      private def identity_of(node : Node) : {Int64, Int64}
        {node.entry.device, node.entry.inode}
      end

      # The local source one directory argument contributes: a directory whose
      # wire prefix is *prefix*, measured from its own real path.
      private def argument_origin(entry : Node, path : String,
                                  prefix : String) : Origin?
        if 0 >= @max_depth
          raise Error.new("#{path}: directory nesting is deeper than the " \
                          "#{@max_depth} levels a walk descends")
        end

        identity = identity_of(entry)
        # A --relative source keeps the trailing slash it was named with, which
        # the wire prefix drops; measuring the strip against the path without
        # it keeps the offset from landing one separator short.
        base = prefix.empty? ? path : path.chomp('/')
        strip = base.bytesize - prefix.bytesize
        Origin.new(path, prefix, strip, identity, walk_device(entry), 0,
          [{path, strip}], [identity])
      end

      # The local source one subdirectory contributes to its wire frame, under
      # the parent source that found it. One deeper than the ceiling raises.
      # Whether it closes a loop is the caller's to tell (see #child_frame).
      private def child_origin(node : Node, parent : Origin,
                               prefix : String) : Origin
        identity = identity_of(node)
        depth = parent.depth + 1
        if depth >= @max_depth
          raise Error.new("#{node.path}: directory nesting is deeper than the " \
                          "#{@max_depth} levels a walk descends")
        end

        base = prefix.empty? ? node.path : node.path.chomp('/')
        strip = base.bytesize - prefix.bytesize
        chain = parent.chain.dup
        chain << {node.path, strip}
        lineage = parent.lineage.dup
        lineage << identity
        Origin.new(node.path, prefix, strip, identity, parent.device, depth,
          chain, lineage)
      end

      # The frame a listed subdirectory belongs to, creating it or adding this
      # local directory to the one already keyed by the wire name. A directory
      # already on this source's way here closes a loop of links: it is a
      # frame whose entry travels with an empty chunk, which is what the
      # receiving side expects for each directory it is sent, and it is never
      # listed (see Frame#closes_loop?).
      private def child_frame(node : Node, parent : Origin) : Frame?
        prefix = node.entry.name
        origin = child_origin(node, parent, prefix)
        looped = parent.lineage.includes?(origin.identity)
        @problems.loop(node.path) if looped

        if existing = @frames[prefix]?
          existing.add_origin(origin) unless looped
          return existing
        end

        frame = Frame.new(node, prefix, origin, content: !looped && !node.entry.no_content?,
          closes_loop: looped)
        @frames[prefix] = frame
        frame
      end

      # Counts one frame's local sources, merging duplicate wire names so the
      # first source wins for an entry's attributes and a directory two sources
      # both hold has both collected into its frame.
      private def list_origins(frame : Frame,
                               origins : Array(Origin)) : {Array(Node), Array(Frame)}
        entries = [] of Node
        seen = Set({String, Bool}).new
        children = [] of Frame
        child_names = Set(String).new

        origins.each do |origin|
          listing = list_origin(origin, frame.prefix)
          listing.entries.each do |node|
            entries << node if seen.add?({node.entry.name, node.entry.directory?})
          end
          listing.dirs.each do |node|
            child = child_frame(node, origin)
            next unless child
            next unless child_names.add?(node.entry.name)

            children << child
          end
        end
        {entries, children}
      end

      # Lists one local source under its own chain of rule files: a directory's
      # rules apply to the names below it, whichever chunk those arrive in.
      private def list_origin(origin : Origin, prefix : String) : Listing
        origin.chain.each do |frame|
          path, strip = frame
          @rules.try { |ruleset| ruleset.dir_push(path, strip, ignore_directory: true, sending: true) }
        end
        begin
          list(origin.path, prefix, origin.device)
        ensure
          origin.chain.reverse_each do |frame|
            path, strip = frame
            @rules.try(&.dir_pop(path, strip))
          end
        end
      end

      # Enters one of a frame's subdirectories. A directory the arguments had
      # already queued through an implied parent is the same frame, and its
      # chunk is this one: the walk lists its contents here, so it carries them
      # and is not visited a second time.
      private def descend(child : Frame) : Nil
        child.content = true unless child.closes_loop? || child.node.entry.no_content?
        @roots.delete(child)
        @stack << child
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
          Dir.children(path).sort!
        rescue error : File::Error
          @problems.unreadable_directory(path, error)
          return Listing.new(entries, dirs)
        end

        children.each do |child|
          child_path = File.join(path, child)
          name = prefix.empty? ? child : "#{prefix}/#{child}"
          stat = begin
            resolved(child_path, name, @follow, @rules)
          rescue error : File::Error
            @problems.unexaminable(child_path, error)
            next
          end
          next if hidden?(@rules, name, stat)

          entry = node(name, child_path, stat)
          next unless entry

          # -x: a mount point is listed with no content (`NO_CONTENT_DIR`) and
          # its chunk is empty; under -xx it is not listed at all.
          mount = LocalTree.mount_point?(stat, @recursive, device)
          next if mount && @skip_mounts
          entry.entry.no_content = true if mount
          entries << entry
          next unless @recursive && stat.directory?

          # -x: the entry is listed, but another filesystem is not walked. It
          # still gets a frame, so that its empty chunk is sent.
          dirs << entry
        end

        Listing.new(entries, dirs)
      end

      # The order the walk enters a chunk's directories in, which is the order
      # their entries were numbered in: the receiving side sorts a chunk the
      # moment it is complete, so a chunk's directories are numbered sorted
      # within the chunk, and the markers name them in that order.
      private def sorted_frames(frames : Array(Frame)) : Array(Frame)
        frames.sort! { |a, b| FileList.compare_entries(a.node.entry, b.node.entry, @protocol) }
      end
    end
  end
end
