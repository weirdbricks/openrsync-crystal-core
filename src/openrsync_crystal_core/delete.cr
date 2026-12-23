# Copyright (c) Kristaps Dzonsons <kristaps@bsd.lv>
# Copyright (c) 2019 Florian Obser <florian@openbsd.org>
# Copyright (c) 2024, Klara, Inc.
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

module OpenRsyncCrystalCore
  # What the receiving side removes under `--delete`, ported from openrsync's
  # `flist_gen_dels()` and `flist_del()` (`flist.c`).
  #
  # The sender's file list says what the sink should hold. Everything else
  # below the directories that list marks as top level is scanned out of the
  # sink and scheduled: a directory is only scheduled once nothing inside it
  # survived, so a protected entry keeps its parents alive.
  module Delete
    extend self

    # The deepest directory level the scan descends to, shared with the
    # sending walk (`LocalTree::MAX_DEPTH`), for the same reason: a tree
    # deeper than it raises instead of exhausting the fiber stack.
    MAX_DEPTH = LocalTree::MAX_DEPTH

    # Told of a name the scan could not use: what it was doing (the words the
    # failure report starts with), the transfer-relative name it was doing it
    # to, and the error. The failures are a per-directory rule file that could
    # not be used (unreadable, malformed, too big, not a regular file, or
    # outside the directory), which keeps that directory whole; a directory the
    # scan could not read; and an entry it could not look at. The caller counts
    # the failure. The name and the error are all it is told, never what a file
    # held.
    alias Trouble = Proc(String, String, Exception, Nil)

    # The two things a scan reports that stock counts as an I/O error of its
    # delete pass (its `opendir` and `lstat` failures). Only these stop the
    # removals of the directories that come after (see #keep_before_failure);
    # a rule file that cannot be used or a removal the filesystem refuses does not.
    READ_FAILED = "could not read"
    LOOK_FAILED = "could not look at"

    # One path set for deletion: its transfer-relative name, where it lives
    # in the sink, and whether it is a directory.
    #
    # `top` is set for a directory the scan found directly inside a directory
    # the list names (or inside the one a chunk describes), which is the level
    # `--max-delete` counts differently: see #apply.
    struct Candidate
      getter name : String
      getter path : String
      getter? directory : Bool
      getter? top : Bool
      getter? keeps : Bool
      # The pattern of the rule that protects the name, for a name a run that
      # says its names (-vv) keeps as a candidate only to tell it (see #apply).
      getter protects : String?

      def initialize(@name : String, @path : String, @directory : Bool, @top : Bool = false,
                     @keeps : Bool = false, @protects : String? = nil)
      end

      def protects? : Bool
        !@protects.nil?
      end
    end

    # How many names a deletion round removed, one count per kind, which is the
    # breakdown a protocol-31 peer's closing statistics report
    # (`write_del_stats()` in rsync's `main.c`).
    #
    # `skipped` is how many names `--max-delete` kept from being removed, which
    # stock rsync reports as "(N skipped)" and settles its exit 25 on. It is
    # not part of #total: nothing was deleted.
    #
    # `failed` is how many removals the filesystem refused (a directory this
    # side may not write into). Like a skip it is not part of #total, and it is
    # what makes the run end as stock's does, in exit 23.
    record Counts, regular : Int32 = 0, dirs : Int32 = 0, symlinks : Int32 = 0,
      devices : Int32 = 0, specials : Int32 = 0, skipped : Int32 = 0,
      failed : Int32 = 0 do
      def total : Int32
        @regular + @dirs + @symlinks + @devices + @specials
      end
    end

    # What one candidate is, for those same counters. `Gone` is a name that
    # left the sink between the scan and the removal, which no report holds.
    private enum Kind
      Regular
      Directory
      Symlink
      Device
      Special
      Gone
    end

    # Collects what the sink holds and the sender did not offer.
    #
    # Only a transfer that knows what a directory holds scans, which is
    # `--recursive` or `--dirs` — openrsync's own pair. `--dirs` knows the
    # contents of the directories the command line named and nothing below
    # them, so its scan compares those top directories and removes a directory
    # the list does not name whole, contents included (measured: with
    # `-d --delete`, stock rsync 3.5.0 deletes an unlisted `gone/` with
    # everything in it and keeps `sub/extra.txt`, because `sub` *is* listed and
    # its contents are none of this run's business).
    #
    # `walk_device` is the filesystem the walk stays on under `-x`, and is
    # read from the sink when it is nil; taking it as an argument lets a test
    # stand in for a mount boundary it cannot create. `max_depth` is the
    # scan's depth ceiling, `MAX_DEPTH` by default; a sink deeper than it
    # raises instead of exhausting the fiber stack.
    #
    # `backup` is the backup scheme a name this side already copied is
    # protected by, and nil when the caller wants no protection: rsync adds a
    # `P *<suffix>` rule to the end of its filter list for an in-place scheme,
    # so a `--delete` run does not take back the copy an earlier one kept.
    # `--delete-excluded` and `--backup-dir` are the two forms that add no such
    # rule, and the caller passes nil for them.
    def scan(root : String, list : FileList, rules : Rules,
             options : Options, walk_device : Int64? = nil,
             max_depth : Int32 = MAX_DEPTH, backup : Backup? = nil,
             trouble : Trouble? = nil, protocol : Int32 = 31,
             kept : Set(String) = Set(String).new) : Array(Candidate)
      candidates = [] of Candidate
      return candidates unless options.deletes_directories?

      root = named_root(root)

      wanted, listed = described_names(list)

      # A directory the list holds without its content (`no_content_names`) is
      # kept whole, as stock keeps it, so the scan does not search below it.
      # Neither does it search a directory a missing argument names: stock's scan
      # reads the directories of its list, and that name is not one there. Its
      # contents go with it in `Receiver#delete_missing`, or `--max-delete` would
      # be spent on them out of turn (issue 253).
      missing = list.entries.select(&.missing?).map { |entry| normalise(entry.name) }
      kept = (kept.map { |name| normalise(name) } + no_content_names(list) + missing).to_set
      # A top-level root drives the recursive scan below, so one the list does
      # not describe must not seed it: a pruned top-level directory's contents
      # are not the transfer's to delete (issue 89).
      # An implied parent carries `TOP_LEVEL` beside `NO_CONTENT_DIR` (from
      # protocol 30), but it is not a directory this transfer owns: the scan
      # starts at the named directories alone, or a `--delete` would remove
      # everything beside every implied parent (issue 149).
      tops = tops_of(list)
      return candidates if tops.empty?

      # Different spellings of one top fold to the same path; walking it once
      # is enough (tops_of has already dropped the repeats).

      # A "." top directory already covers everything below it, and walking
      # the others as well would scan those trees twice; openrsync skips them
      # for the same reason. That holds only when the scan recurses: with `-d`
      # a "." top looks at its own children alone, so a named directory below
      # it still gets its one-level scan (issue 275).
      tops = ["."] if options.recursive && tops.includes?(".")

      # openrsync walks with FTS_XDEV: another filesystem is not ours to
      # clean out, so a directory mounted below the sink is left whole.
      device = walk_device
      device = FileIdentity.of(root).first if device.nil? && options.one_file_system > 0

      tops.each do |top|
        path = walk_root(root, top, device)
        next unless path

        # `-d` lists a directory's immediate contents and nothing below them,
        # so a directory the list names is never entered; one it does not name
        # is emptied and removed whole by the scan itself.
        scan_directory(candidates, path, top == "." ? "" : top,
          wanted, kept, listed, rules, options, perishing: false, device: device,
          depth: 0, max_depth: max_depth, one_level: !options.recursive,
          backup: backup, trouble: trouble, protocol: protocol, report_kept: true, kept_top: nil)
      end

      candidates
    end

    # The removals a delete pass keeps once its scan could not read a directory
    # or look at an entry (*failures* are the names it reported, READ_FAILED or
    # LOOK_FAILED). Stock checks before each directory of the list whether an
    # I/O error has come up, and a directory it reaches after one is skipped
    # whole with "IO error encountered -- skipping file deletion"; the names
    # before it stay removed, and so do the directory's own names, since the
    # check is per directory. A removal the filesystem refuses is not in
    # *failures*: stock goes on past one (measured). *list* orders the
    # directories, and a name belongs to the nearest directory the list names
    # at or above it. Returns what stays, and whether a directory was reached
    # after the failure (the caller says so once).
    def keep_before_failure(candidates : Array(Candidate), failures : Array(String),
                            list : FileList) : {Array(Candidate), Bool}
      return {candidates, false} if failures.empty?

      order = {} of String => Int32
      list.entries.each_with_index do |entry, index|
        if entry.directory? && !entry.implied_dir? && described?(entry)
          order[normalise(entry.name)] ||= index
        end
      end
      limit = failures.min_of { |name| unit_of(name, order) }
      kept = candidates.select { |candidate| unit_of(candidate.name, order) <= limit }
      # Stock says so at the first directory it reaches after the failure, empty
      # or not (measured: a failing directory with nothing after it is silent).
      {kept, order.any? { |_, index| index > limit }}
    end

    # Splits the candidates into the ones the root removes itself and the rest.
    # A name the root removes is one no directory above it is listed as: stock's
    # `--delete-during` reaches the root before any other entry of a single
    # list, so these go before the missing arguments and the make-ways (issue
    # 258). A name under a listed directory waits for that directory's turn.
    def split_rooted(candidates : Array(Candidate), list : FileList) : {Array(Candidate), Array(Candidate)}
      _, listed = described_names(list)
      candidates.partition do |candidate|
        parts = normalise(candidate.name).split('/')
        (1...parts.size).none? { |size| listed.includes?(parts[0, size].join('/')) }
      end
    end

    # The position in the list of the directory a name belongs to: the name
    # itself when the list names it, else the nearest ancestor it names, and the
    # root (`.`, or -1 when the list does not name it) for a top-level name.
    private def unit_of(name : String, order : Hash(String, Int32)) : Int32
      current = normalise(name)
      until current == "."
        return order[current] if order.has_key?(current)

        slash = current.rindex('/')
        current = slash ? current[0, slash] : "."
      end
      order.fetch(".", -1)
    end

    # What a directory the sink holds has to lose before a name that is not a
    # directory can take its place, and whether anything in it stays (a rule
    # protects it, a backup scheme keeps its copy beside it, a directory cannot
    # be read). Everything below the directory is unwanted, so the same walk as
    # `scan` finds it, children before parents in the order `--max-delete`
    # counts them; the directory itself is not in the answer, because stock
    # neither reports nor counts it.
    #
    # *path* is where the directory lives and *name* its transfer-relative
    # name. A caller that does not delete (`--force` alone) passes empty rules
    # and no protection, which is what makes every name below it go.
    def scan_replaced(path : String, name : String, rules : Rules,
                      options : Options, backup : Backup? = nil,
                      trouble : Trouble? = nil, protocol : Int32 = 31,
                      max_depth : Int32 = MAX_DEPTH) : {Array(Candidate), Bool}
      candidates = [] of Candidate
      kept = scan_directory(candidates, path, normalise(name), Set(String).new,
        Set(String).new, Set(String).new, rules, options, perishing: true, device: nil, depth: 0, max_depth: max_depth,
        one_level: false, backup: backup, trouble: trouble, protocol: protocol,
        report_kept: false, kept_top: nil)
      {candidates, kept}
    end

    # The names the list describes, in the form the sink's names are compared
    # in, and the ones among them that are directories (`listed`). A wire name
    # may carry `./`, a doubled slash or a trailing one, all of which
    # `validate_path!` lets through, while a name met on disk is already
    # canonical; folding the list side keeps a file the sender did name from
    # being scheduled for deletion.
    private def described_names(list : FileList) : {Set(String), Set(String)}
      wanted = Set(String).new
      listed = Set(String).new
      list.entries.each do |entry|
        # An entry the list carries but does not describe (a pruned directory,
        # or a name a fold emptied) is not a name the sink should still hold, so
        # the sink's copy is a candidate. A missing argument is a name the
        # sender did name: stock finds it in its list, so the scan keeps the
        # sink's copy for `Receiver#delete_missing` to remove (issue 253).
        next unless described?(entry)

        wanted << normalise(entry.name)
        listed << normalise(entry.name) if entry.directory?
      end
      {wanted, listed}
    end

    # What one directory of the sink holds and the sender did not offer, which
    # is what a chunked transfer deletes: the receiving side of a push finishes
    # a directory's chunk, compares that one directory against what the chunk
    # named, and removes the rest — rsync's `delete_in_dir()`.
    #
    # *directory* is the transfer-relative name of the directory whose contents
    # the chunk holds, and *list* holds the chunk's entries: together they say
    # everything that directory should still contain, since a directory's
    # children all travel in one chunk. A scan of the whole sink would treat
    # every name a *later* chunk describes as extraneous and delete it.
    def scan_one(root : String, directory : String, list : FileList,
                 rules : Rules, options : Options, walk_device : Int64? = nil,
                 max_depth : Int32 = MAX_DEPTH, backup : Backup? = nil,
                 known : FileList? = nil, trouble : Trouble? = nil,
                 protocol : Int32 = 31) : Array(Candidate)
      candidates = [] of Candidate
      return candidates unless options.recursive

      root = named_root(root)
      wanted = Set(String).new
      list.entries.each do |entry|
        next unless described?(entry)

        wanted << normalise(entry.name)
      end

      device = walk_device
      device = FileIdentity.of(root).first if device.nil? && options.one_file_system > 0

      path = walk_root(root, normalise(directory), device)
      return candidates unless path

      # This directory starts deep in the tree, and what its parents' rule
      # files say still applies to it, so they are in force for the scan as they
      # are for the sender's walk of the same chunk.
      name = normalise(directory)
      ancestors = rule_ancestors(rules, name, known)
      pushed = [] of {String, Int32}
      begin
        ancestors.each do |ancestor|
          return candidates unless push_rules(rules, root, ancestor, pushed, trouble)
        end

        # The chunk's directory is a listed one: the chunk is what the list says
        # it holds, so its children are the top level of this scan.
        listed = Set{name}
        scan_directory(candidates, path, name == "." ? "" : name,
          wanted, Set(String).new, listed, rules, options, perishing: false, device: device,
          depth: 0, max_depth: max_depth, one_level: true, backup: backup,
          trouble: trouble, protocol: protocol, report_kept: true, kept_top: nil)
      ensure
        pushed.reverse_each { |frame| rules.dir_pop(frame[0], frame[1]) }
      end
      candidates
    end

    # Looks at the rule files of one directory (and the parents' above it) so the
    # rules' snapshot holds them as they are now. A chunked transfer calls it as
    # a chunk arrives, before anything is written into that directory, because
    # its scan only runs later; the files it finds then are the ones stock
    # judges by, whatever the transfer does to them in between.
    def capture(root : String, directory : String, rules : Rules,
                known : FileList? = nil) : Nil
      return unless rules.per_directory?

      name = normalise(directory)
      pushed = [] of {String, Int32}
      begin
        (rule_ancestors(rules, name, known) + [name]).each do |frame|
          break unless push_rules(rules, root, frame, pushed, nil)
        end
      ensure
        pushed.reverse_each { |frame| rules.dir_pop(frame[0], frame[1]) }
      end
    end

    # The directories above `name` whose rule files apply to it, outermost
    # first: from the transfer's own top directory down, as the walk that built
    # the list entered them. Nothing but a list with a per-directory rule has
    # any.
    private def rule_ancestors(rules : Rules, name : String,
                               known : FileList?) : Array(String)
      return [] of String unless rules.per_directory? && name != "."

      parts = name.split('/')
      chain = ["."] + (1...parts.size).map { |count| parts.first(count).join('/') }
      return chain unless known

      tops = known.entries.select do |entry|
        entry.directory? && entry.top_level? && !entry.implied_dir?
      end.map { |entry| normalise(entry.name) }
      start = chain.index { |ancestor| tops.includes?(ancestor) }
      start ? chain[start..] : chain
    end

    # Loads the rule file of the directory `name` (the transfer-relative name)
    # for the length of a scan, remembering what to pop. False when the file
    # cannot be used, which keeps the directory.
    private def push_rules(rules : Rules, root : String, name : String,
                           pushed : Array({String, Int32}), trouble : Trouble?) : Bool
      path = name == "." ? root : File.join(root, name)
      strip = rule_strip(path, name == "." ? "" : name)
      begin
        rules.dir_push(path, strip)
      rescue Error | File::Error
        rule_file_trouble(trouble, name)
        return false
      end
      pushed << {path, strip}
      true
    end

    # How much of a path is the sink's own, the way the walks that load rule
    # files measure it.
    private def rule_strip(path : String, prefix : String) : Int32
      base = prefix.empty? ? path : path.chomp('/')
      base.bytesize - prefix.bytesize
    end

    # The destination the caller named, with a link to a directory followed
    # once. It is the one link a scan enters: everything below it is met with
    # lstat, so a link the sink holds (or the peer sent) is still a leaf. A link
    # that leads nowhere stays as it is and the scan finds no directory in it.
    private def named_root(root : String) : String
      File.symlink?(root) ? File.realpath(root) : root
    rescue File::Error
      root
    end

    # The path a top directory is walked from, or nil when it is not one this
    # scan may enter. A sender-named directory that is really a symlink (a
    # kept dirlink under -K) is a leaf: following it would scan a subtree the
    # sender never described and delete names out of whatever it points at,
    # so lstat keeps the scan on the entry the list named. Under -x a top on
    # another filesystem is left whole; the walk's own root is exempt because
    # there is no parent to keep alive and the device was read from it.
    private def walk_root(root : String, top : String, device : Int64?) : String?
      path = top == "." ? root : File.join(root, top)
      info = File.info?(path, follow_symlinks: false)
      return unless info && info.directory?
      return if top != "." && !same_device?(device, path)

      path
    rescue File::Error
      # A top that cannot be examined (a link above it that loops, a parent that
      # cannot be searched) is not entered, so nothing below it is scheduled. The
      # receiver's own lookup of that name is the one that counts the failure.
      nil
    end

    # Whether `path` is on the filesystem the walk stays on. With `-x` off
    # every path is; an identity that cannot be read is treated as elsewhere,
    # so an entry that vanished or cannot be examined is kept rather than
    # deleted.
    private def same_device?(device : Int64?, path : String) : Bool
      return true if device.nil?

      FileIdentity.of(path).first == device
    rescue File::Error
      false
    end

    # Walks one directory of the sink, appending what should go, and reports
    # whether anything in it survived: a directory still holding something is
    # never scheduled. A descent past `max_depth` levels raises instead of
    # exhausting the fiber stack.
    # *one_level* is what a chunked transfer's per-directory cleanup asks for:
    # the names of this directory only, because a chunk describes one
    # directory and says nothing about what is inside the directories below it.
    # A directory this scan is not looking for is still emptied and removed, so
    # its contents travel with it.
    private def scan_directory(candidates : Array(Candidate), path : String,
                               prefix : String, wanted : Set(String), kept : Set(String),
                               listed : Set(String),
                               rules : Rules, options : Options, perishing : Bool,
                               device : Int64?, depth : Int32,
                               max_depth : Int32, one_level : Bool,
                               backup : Backup?, trouble : Trouble?,
                               protocol : Int32, report_kept : Bool, kept_top : Bool?) : Bool
      check_depth!(path, depth, max_depth)

      survivors = false

      children = readable_children(path, prefix.empty? ? "." : prefix, trouble)
      # A directory this side cannot read may hold something a rule protects,
      # so it is left whole instead of being scheduled, and the scan carries
      # on with the directories it can see. It is also a failure of the run
      # (stock's "opendir failed"), counted by the caller.
      return true unless children

      # The directory's own rule file is in force for what it holds, and for
      # what is below it unless the directive says `n`. One that cannot be used
      # may protect anything here, so the directory stays as it is.
      strip = rule_strip(path, prefix)
      begin
        rules.dir_push(path, strip)
      rescue Error | File::Error
        rule_file_trouble(trouble, prefix.empty? ? "." : prefix)
        return true
      end

      begin
        # Names go in reverse sorted order, which decides what `--max-delete`
        # keeps and the order of the lines `-i` prints (measured). A directory
        # the sender offered is searched after the names of this one, in sorted
        # order.
        later = [] of Tuple(String, String)
        sorted_children(path, children, protocol, prefix, trouble).reverse_each do |child, info|
          survivors = true if scan_child(candidates, child, info, path, prefix, wanted, kept, listed,
                                rules, options, perishing, device, depth, max_depth,
                                one_level, backup, trouble, protocol, later, report_kept) || survivors
        end
        later.reverse_each do |child_path, name|
          scan_directory(candidates, child_path, name, wanted, kept, listed, rules, options,
            perishing, device, depth + 1, max_depth, one_level, backup, trouble, protocol,
            report_kept: report_kept, kept_top: nil)
        end
        # Popped by hand on both ways out, not in an `ensure`: a build of Crystal
        # 1.22.3 with incremental-compilation patches (LLVM 23) gets the `ensure`
        # wrong here, and the scan then loses the root's rule file and removes a
        # name it protects (issue 270). The official 1.22.3 builds both alike.
      rescue ex
        rules.dir_pop(path, strip)
        raise ex
      end
      rules.dir_pop(path, strip)

      unless kept_top.nil?
        candidates << Candidate.new(prefix, path, true, top: kept_top, keeps: true) if survivors
      end
      survivors
    end

    # One child of the directory being scanned, and whether it stays: what is
    # kept, what is scheduled, and what survives because a rule protects it or
    # because it cannot be examined at all. A directory the sender offered is
    # not entered here but added to `later`.
    private def scan_child(candidates : Array(Candidate), child : String, info : File::Info?,
                           path : String, prefix : String, wanted : Set(String),
                           kept : Set(String), listed : Set(String), rules : Rules,
                           options : Options, perishing : Bool, device : Int64?,
                           depth : Int32, max_depth : Int32,
                           one_level : Bool, backup : Backup?,
                           trouble : Trouble?, protocol : Int32,
                           later : Array(Tuple(String, String)),
                           report_kept : Bool) : Bool
      name = prefix.empty? ? child : "#{prefix}/#{child}"
      child_path = File.join(path, child)
      # What cannot be stat'ed is kept rather than guessed at, and its parent
      # stays alive because something is still there.
      return true unless info

      if wanted.includes?(name)
        # A name the sender sent that a protecting rule keeps is told as well,
        # as stock's generator tells it (measured: `--filter='P keep'` with a
        # `keep` in the source says "protecting file keep").
        note_protected(candidates, name, child_path, info, rules, options, perishing)
        # A directory the sender offered still has to be searched: what it
        # holds may be gone from the sender. Under -x that search stops at a
        # mount boundary just as the delete branch does, since the sender's
        # name says nothing about the filesystem below it; the parent is
        # already a survivor, so the mount stays put. A chunked transfer's
        # per-directory cleanup stops here as well: a chunk describes one
        # directory and says nothing about the ones below it.
        #
        # A name the list holds as something else that this run leaves alone
        # (`kept`) is not searched: the directory stays whole, as it does in
        # stock rsync (issue 73).
        if info.directory? && !one_level && !kept.includes?(name) && same_device?(device, child_path)
          later << {child_path, name}
        end
        return true
      end

      if protected?(name, info, rules, options, perishing, backup)
        note_protected(candidates, name, child_path, info, rules, options, perishing)
        return true
      end

      unless info.directory?
        candidates << Candidate.new(name, child_path, false)
        return false
      end

      # A directory on another filesystem is left alone under `-x`: what it
      # holds belongs to a tree this transfer does not own.
      return true unless same_device?(device, child_path)

      # Stock gives such a directory its owner write before it reads it (see
      # #make_writable), so the scan below can reach what is inside it.
      make_writable(child_path, options)

      # Something inside survives, so this directory stays too: it could not be
      # removed, and its parent must not be scheduled either.
      return true if scan_directory(candidates, child_path, name, wanted, kept, listed, rules,
                       options, perishing: true, device: device, depth: depth + 1,
                       max_depth: max_depth, one_level: false, backup: backup,
                       trouble: trouble, protocol: protocol, report_kept: report_kept,
                       kept_top: kept_top_for(report_kept, prefix, listed))

      candidates << Candidate.new(name, child_path, true, top: top_directory?(prefix, listed))
      false
    end

    # The protected names of a list, keyed by the index of the candidate each is
    # told before. Stock tells a directory's protected names before anything under
    # that directory is deleted, the nearer directory first and then, within one
    # directory, in the order its entries are read (measured with stock 3.5.0 on
    # tmpfs and ext4). A name's line therefore comes at the first candidate under
    # its directory, and the order of the deletions is the list's own.
    private def protects_by_entry(candidates : Array(Candidate)) : Hash(Int32, Array(Candidate))
      told = {} of Int32 => Array(Candidate)
      return told unless candidates.any?(&.protects?)

      first = {} of String => Int32
      candidates.each_with_index do |candidate, index|
        dir = File.dirname(candidate.path)
        loop do
          first[dir] ||= index
          parent = File.dirname(dir)
          break if parent == dir
          dir = parent
        end
      end
      order = [] of Tuple(Int32, Int32, Int32, Candidate)
      candidates.select(&.protects?).group_by { |named| File.dirname(named.path) }.each do |dir, held|
        read = (Dir.children(dir) rescue [] of String)
        held.each_with_index do |protected_name, index|
          position = read.index(File.basename(protected_name.path)) || index
          order << {first[dir], dir.count('/'), position, protected_name}
        end
      end
      order.sort_by { |entry, depth, position, _| {entry, depth, position} }.each do |entry, _, _, protected_name|
        (told[entry] ||= [] of Candidate) << protected_name
      end
      told
    end

    # A name a protecting rule keeps is told to `protecting` when the run says its
    # names (-vv): it becomes a candidate that #apply tells and does not count,
    # in the scan's order, so the line comes where stock's does. Nothing else
    # about the scan changes.
    private def note_protected(candidates : Array(Candidate), name : String, path : String,
                               info : File::Info, rules : Rules, options : Options,
                               perishing : Bool) : Nil
      return unless options.verbose > 1

      pattern = rules.protecting_pattern(name, info.directory?, Side::Receiver, perishing,
        protections_only: options.del_excl)
      return unless pattern

      candidates << Candidate.new(name, path, info.directory?, protects: pattern)
    end

    # Whether a dry run says a nested kept directory as deleted: it is not the
    # top of the list, and a cap, if there is one, still has room at its turn.
    private def dry_room_for_kept?(candidate : Candidate, options : Options,
                                   limit : Int64?, count : Int) : Bool
      !options.dry_run.disabled? && !candidate.top? && (limit.nil? || count.to_i64 < limit)
    end

    # A directory the scan found kept that the cap comes too late for is one skip
    # when it is not a top directory: stock counts a nested kept directory the
    # cap kept, as it counts a nested directory that still holds a name (issue
    # 272; a kept top directory is named but not counted).
    private def kept_under_cap(candidate : Candidate, count : Int, limit : Int64?,
                               counted : Set(String)?) : Int32
      return 0 if candidate.top? || limit.nil? || count.to_i64 < limit
      return 0 unless counted.nil? || counted.add?(candidate.path)

      1
    end

    # Names a directory the scan found kept, by a rule or by what it holds. Stock
    # says it once for a directory of a listed one, under the cap and in a dry
    # run, and twice for one deeper down (measured). It is not a removal: it does
    # not count against `--max-delete`.
    private def say_kept(candidate : Candidate, options : Options, kept : Proc(Candidate, Nil)?,
                         count : Int, limit : Int64?) : Nil
      capped = limit && count.to_i64 >= limit
      times = (candidate.top? || capped || !options.dry_run.disabled?) ? 1 : 2
      times.times { kept.try(&.call(candidate)) }
    end

    # Candidate#top? for a directory whose keeping is to be named, or nil when the
    # scan names none.
    private def kept_top_for(report_kept : Bool, prefix : String, listed : Set(String)) : Bool?
      report_kept ? top_directory?(prefix, listed) : nil
    end

    # Whether the directory *prefix* is one the list describes, so that the
    # directories inside it are top directories (see Candidate#top?). The root
    # is the list's ".".
    private def top_directory?(prefix : String, listed : Set(String)) : Bool
      listed.includes?(prefix.empty? ? "." : prefix)
    end

    # The children of a directory with what is known about each, in the order
    # the file list sorts them: below protocol 29 by name, from 29 a file before
    # a directory and a directory's name compared with its slash.
    private def sorted_children(path : String, children : Array(String), protocol : Int32,
                                prefix : String, trouble : Trouble?) : Array(Tuple(String, File::Info?))
      pairs = children.map do |child|
        name = prefix.empty? ? child : "#{prefix}/#{child}"
        {child, child_info(File.join(path, child), name, trouble)}
      end
      pairs.sort_by! do |child, info|
        key = child.to_slice
        next {0, key} if protocol < 29
        directory = !!info.try(&.directory?)
        {directory ? 1 : 0, directory ? "#{child}/".to_slice : key}
      end
      pairs
    end

    # Whether a name the sender did not offer stays where it is. Two things
    # keep it: a rule that hides it (with `--delete-excluded` only a protect
    # rule still does, the names an exclude hides go too), and a copy the
    # sink's backup scheme already made under the suffix. rsync spells the
    # second as a `P *<suffix>` rule at the end of the filter list, so the
    # first rule of the user's that matches decides, and the copy rule answers
    # only for a name none of them matches (an `R` or `--include` ahead of it
    # lifts the protection, issue 197). This asks the scheme directly as well,
    # because a pull's receiver has no such rule in its own list (a stock
    # client receiver never sends one; only a sender that pushes puts it on its
    # list, issue 169). A directory either of them hides is not walked into
    # either. `--delete-missing-args` asks the same question of a name the
    # sender does not have (`Receiver#delete_missing`), so it is public.
    def protected?(name : String, info : File::Info, rules : Rules,
                   options : Options, perishing : Bool,
                   backup : Backup?) : Bool
      verdict = rules.match(name, info.directory?, Side::Receiver, perishing,
        protections_only: options.del_excl)
      return verdict == -1 unless backup.try(&.delete_protected?(name))

      verdict != 1
    end

    # The names of the directories the list holds without their content: a
    # mount point under `-x`, which the sender marks `NO_CONTENT_DIR`. The list
    # names what is in such a directory and nothing is, so it is kept whole.
    private def no_content_names(list : FileList) : Array(String)
      list.entries.select { |entry| entry.directory? && entry.no_content? && described?(entry) }
        .map { |entry| normalise(entry.name) }
    end

    # Whether the list's entry describes a name this scan should know about.
    # A pruned directory and a duplicate a fold emptied keep their place in the
    # index space but name nothing the transfer carries. A missing argument
    # names a path the sink may hold, which the scan must not take for an
    # extraneous name: its removal is `Receiver#delete_missing`'s, and the
    # budget counts it there.
    private def described?(entry : FileEntry) : Bool
      !(entry.pruned? || entry.folded?)
    end

    # Refuses a descent past the ceiling, so a pathological sink fails with
    # the house error instead of exhausting the fiber stack.
    private def check_depth!(path : String, depth : Int32, max_depth : Int32) : Nil
      return if depth < max_depth

      raise Error.new("#{path}: directory nesting is deeper than the " \
                      "#{max_depth} levels a scan descends")
    end

    # The children of `path`, or nil when the directory cannot be read (which
    # is reported as a failure of the name *name*).
    private def readable_children(path : String, name : String, trouble : Trouble?) : Array(String)?
      Dir.children(path)
    rescue error : File::Error
      report_trouble(trouble, READ_FAILED, name, error)
      nil
    end

    # The lstat of one child, or nil when it cannot be examined (reported as a
    # failure of *name*); a link is never followed, so a kept dirlink is a leaf
    # of the scan.
    private def child_info(path : String, name : String, trouble : Trouble?) : File::Info?
      File.info(path, follow_symlinks: false)
    rescue error : File::Error
      report_trouble(trouble, LOOK_FAILED, name, error)
      nil
    end

    # Reports what the scan could not do with the name *name*, unless the name
    # is simply gone (ENOENT, ENOTDIR), which no report holds.
    private def report_trouble(trouble : Trouble?, what : String, name : String,
                               error : File::Error) : Nil
      return if error.os_error.in?(Errno::ENOENT, Errno::ENOTDIR)

      trouble.try(&.call(what, name, error))
    end

    # A directory whose rule file could not be used is kept whole, and the
    # report says nothing of what the file held.
    private def rule_file_trouble(trouble : Trouble?, name : String) : Nil
      trouble.try(&.call("could not use the filter file of", name,
        Error.new("kept as it is, nothing in it is deleted")))
    end

    # Gives a directory the owner's write bit when its mode lacks it, before the
    # delete pass reads it, which is what stock does: nothing else of the mode
    # changes, and nothing is put back if the directory is then kept (measured
    # with a read-only directory a protected name keeps: it stays `0755`). A
    # dry run changes nothing, and neither does the superuser (stock's
    # `am_root`: it can write what its mode says it cannot, measured in a user
    # namespace), nor a run with `--super` (measured as a normal user: a `555`
    # directory that is not in the list is not given the bit, and its names
    # are refused as in any other read-only directory, exit 23), a name that is
    # not a directory (a link is never followed) or one whose mode already has
    # the bit. A directory this run may not change (one another user owns)
    # keeps its mode: the read and the removals inside it report what that
    # costs.
    def make_writable(path : String, options : Options) : Nil
      return unless options.dry_run.disabled?
      return if Permissions.root? || options.super_user

      info = File.info?(path, follow_symlinks: false)
      return unless info && info.directory?

      mode = Permissions.mode_of(info) & 0o7777_u32
      return if (mode & 0o200_u32) != 0

      Permissions.chmod_directory(path, mode | 0o200_u32)
    rescue File::Error
      nil
    end

    # Deletes the candidates. They are collected children first, so a
    # directory is emptied before it is removed itself.
    #
    # `--max-delete` caps the run: nil means no cap, a positive number is the
    # cap, and 0 (or any negative number) deletes nothing. The names the cap
    # kept are counted in `Counts#skipped`, the way stock rsync counts them
    # (measured at 27, 29, 30 and 31, every timing, a dry run too):
    # - a name that is not a directory is one skip;
    # - a directory with nothing left in it when its turn comes (it was empty,
    #   or everything in it was removed) is one skip;
    # - a directory that still holds a name when its turn comes is named with
    #   `kept` ("cannot delete non-empty directory") and counted as one skip,
    #   unless it is a top directory (`Candidate#top?`), which stock names but
    #   does not count.
    # Whether a directory still holds a name is known from the names this call
    # has kept (`blocked`), not from the sink, so a dry run, which removes
    # nothing, reads the same answer a real run gives. A dry run still names
    # what a real run would have taken, as every other dry-run report here does.
    #
    # `counted` holds the paths a run has counted as skipped already: a name the
    # cap kept in one scan and meets again in another (the before-run and a
    # make-way over the same name) is named again but counted once.
    #
    # `report` is where `-i` marks a name it removed with a star, ported from
    # `flist_gen_dels()`; nil reports nothing.
    #
    # `backup` moves each removed name into the backup scheme instead of
    # unlinking it, which is rsync's rule that a file deleted under `-b` is
    # renamed rather than removed. A directory is never copied, and a name that
    # is already a copy is not copied again, so both go the ordinary way; the
    # counts are the same either way, because rsync reports a backed-up name as
    # a deletion too.
    #
    # `announce` is told of every name that goes (or would, in a dry run), after
    # the report: a receiving server hands it to its client as a message.
    #
    # A directory that still holds a name when its removal is tried is told to
    # `kept`, as stock says "cannot delete non-empty directory" for it. The run
    # goes on, and the directory is neither counted nor a failure.
    #
    # A removal the filesystem refuses is told to `warn` and counted in
    # `Counts#failed`. It does not count against the cap (measured: with
    # `--max-delete=1` and three names that cannot go, stock tries all three,
    # exits 23 and skips none). A name that is already gone is neither.
    def apply(candidates : Array(Candidate), options : Options,
              report : IO? = nil, backup : Backup? = nil,
              warn : Proc(Candidate, File::Error, Nil)? = nil,
              copy_refused : Proc(Candidate, Backup::CopyFailed, Nil)? = nil,
              kept : Proc(Candidate, Nil)? = nil,
              announce : Proc(Candidate, Nil)? = nil,
              interrupt : Proc(Nil)? = nil,
              log : LogFile? = nil,
              counted : Set(String)? = nil,
              protecting : Proc(Candidate, Nil)? = nil,
              backed_up : Proc(Candidate, String, Nil)? = nil,
              tops : Array(String)? = nil,
              told_top : Proc(String, Nil)? = nil) : Counts
      limit = options.max_delete
      format = LogFile::Format.parse(options.out_format || LogFile::DEFAULT_FORMAT, "--out-format") if report
      counts = Counts.new
      count = 0
      skipped = 0
      failed = 0
      # Directories that still hold a name this call kept (the parents of those
      # names). Candidates come children first, so a directory's answer is in
      # by the time its own turn comes.
      blocked = Set(String).new
      # The parents of the directories a removal left behind (see below).
      holding = Set(String).new
      told_before = protects_by_entry(candidates)
      # The passes of the tops are named in the list's order, each before the
      # first name it owns (see #owning_top), and any left over at the end.
      next_top = 0
      candidates.each_with_index do |candidate, index|
        # Called before each name, so a run that was asked to stop does not
        # take the rest of a long list of removals with it.
        interrupt.try(&.call)
        next_top = tell_passes(tops, told_top, next_top, candidate.name)
        # The protected names a directory holds are told before the first name
        # under it (see #protects_by_entry); a protected name is only told, and
        # is neither removed nor counted.
        told_before[index]?.try(&.each { |protected_name| protecting.try(&.call(protected_name)) })
        next if candidate.protects?
        if candidate.keeps?
          say_kept(candidate, options, kept, count, limit)
          if dry_room_for_kept?(candidate, options, limit, count)
            # A dry run takes a nested kept directory for a removal while the cap
            # has room (measured with stock 3.5.0): it is said as deleted and
            # counts against the cap, as a name a real run removes would.
            count += 1
            counts = tally(counts, Kind::Directory)
            report_deletion(report, candidate, format, log)
            announce.try(&.call(candidate))
          else
            skipped += kept_under_cap(candidate, count, limit, counted)
          end
          next
        end
        if limit && count.to_i64 >= limit
          # A name that is already gone (a make-way of this run removed it, say)
          # is not one the cap kept, and no report holds it.
          next unless still_there?(candidate.path)

          skipped += keep_under_cap(candidate, blocked, counted, kept)
          blocked << File.dirname(candidate.path)
          next
        end
        # The kind is read before anything is removed: a name that has left the
        # sink by the time the removal comes back has nothing left to read.
        kind = kind_of(candidate)
        unless options.dry_run.disabled?
          count += 1
          counts = tally(counts, kind)
          say_backup(candidate, backup, backed_up)
          report_deletion(report, candidate, format, log)
          announce.try(&.call(candidate))
          next
        end

        unless remove(candidate, backup, kept, backed_up: backed_up, copy_refused: ->(refused : Backup::CopyFailed) do
                 failed += 1
                 copy_refused.try(&.call(candidate, refused))
               end) { |error| failed += 1; warn.try(&.call(candidate, error)) }
          # A name that is still there keeps its parent from being empty.
          left_behind(candidate, blocked, holding, kept) if still_there?(candidate.path)
          next
        end

        count += 1
        counts = tally(counts, kind)
        report_deletion(report, candidate, format, log)
        announce.try(&.call(candidate))
      end
      tell_passes(tops, told_top, next_top, nil)
      Counts.new(counts.regular, counts.dirs, counts.symlinks, counts.devices,
        counts.specials, skipped, failed)
    end

    # Names the passes of the tops from *next_top* through the one *name* belongs
    # to (every top when *name* is nil), in order. Returns the next top still to
    # name. Nothing is named without a list or a teller.
    private def tell_passes(tops : Array(String)?, told_top : Proc(String, Nil)?,
                            next_top : Int32, name : String?) : Int32
      return next_top unless tops && told_top

      owner = name ? owning_top(name, tops) : tops.size - 1
      while next_top <= owner
        told_top.call(tops[next_top])
        next_top += 1
      end
      next_top
    end

    # A name a removal left behind keeps its parent from being empty. A directory
    # below the top that holds a directory a removal left behind is named a second
    # time (measured under -b with stock 3.5.0: `top/keepd` is named twice when
    # `top/keepd/q` is kept).
    private def left_behind(candidate : Candidate, blocked : Set(String), holding : Set(String),
                            kept : Proc(Candidate, Nil)?) : Nil
      blocked << File.dirname(candidate.path)
      told_twice = held_directory?(candidate) && holding.includes?(candidate.path)
      holding << File.dirname(candidate.path) if candidate.directory?
      kept.try(&.call(candidate)) if told_twice
    end

    # The copy a removal makes of a regular file or a link under a backup scheme,
    # said as `backed up NAME to COPY` before the removal's own line. A dry run
    # says it too, though it makes no copy (stock does). A copy of a backup is
    # removed without one, so it is not said.
    private def say_backup(candidate : Candidate, backup : Backup?,
                           backed_up : Proc(Candidate, String, Nil)?) : Nil
      return if backup.nil? || backed_up.nil? || candidate.directory?
      return if backup.copy_of_backup?(candidate.name)

      backed_up.call(candidate, backup.copy_name(candidate.name))
    end

    # Whether a name left behind is a directory with something in it, which is
    # what stock names "cannot delete non-empty directory" for.
    private def held_directory?(candidate : Candidate) : Bool
      candidate.directory? && !candidate.top? && File.directory?(candidate.path) &&
        !Dir.empty?(candidate.path)
    end

    # Adds one removed name to the counts. The kind is read from the sink, so
    # it is the kind that was really there rather than what the scan expected:
    # a name that vanished since the scan counts as nothing.
    private def tally(counts : Counts, kind : Kind) : Counts
      regular = counts.regular
      dirs = counts.dirs
      symlinks = counts.symlinks
      devices = counts.devices
      specials = counts.specials

      case kind
      when Kind::Regular   then regular += 1
      when Kind::Directory then dirs += 1
      when Kind::Symlink   then symlinks += 1
      when Kind::Device    then devices += 1
      when Kind::Special   then specials += 1
      end

      Counts.new(regular, dirs, symlinks, devices, specials)
    end

    private def kind_of(candidate : Candidate) : Kind
      return Kind::Directory if candidate.directory?

      info = File.info?(candidate.path, follow_symlinks: false)
      return Kind::Gone unless info

      case info.type
      when File::Type::File    then Kind::Regular
      when File::Type::Symlink then Kind::Symlink
      when File::Type::CharacterDevice,
           File::Type::BlockDevice then Kind::Device
      when File::Type::Pipe, File::Type::Socket then Kind::Special
      else                                           Kind::Directory
      end
    end

    # The report line for a removed name, in the caller's `--out-format` the way
    # rsync fills it (measured): `%i` is `*deleting  `, `%o` is `del.`, a
    # directory's name carries its slash, and the other escapes are those of an
    # empty item. A format with neither `%i` nor `%o` is not used at all: the
    # line is `deleting NAME`. The line is escaped like every other, since the
    # name is whatever the sink holds. The peer's `--log-file`, when the caller
    # named one, gets the same record in its own format.
    private def report_deletion(report : IO?, candidate : Candidate,
                                format : LogFile::Format?, log : LogFile?) : Nil
      return unless (report && format) || log

      if report && format
        report.puts LogFile.escaped(deletion_text(candidate.name, candidate.directory?, format))
      end
      log.try(&.item(deletion_line(candidate.name, candidate.directory?)))
    end

    # The text of one removal's report line, which `Delete.apply` and a receiving
    # server below protocol 29 both print: the caller's `--out-format` filled
    # the way the line above is (see #report_deletion), or `deleting NAME`.
    def deletion_text(name : String, directory : Bool, format : LogFile::Format) : String
      return format.render(deletion_line(name, directory)) if format.has?('i') || format.has?('o')

      "deleting #{directory ? "#{name}/" : name}"
    end

    # The record one removal leaves, for a report line and for the peer's log.
    def deletion_line(name : String, directory : Bool) : LogFile::Line
      mode = directory ? FileEntry::FORMAT_DIR : 0_u32
      LogFile::Line.new(name, mode, 0_i64, 0_i64, nil, false,
        Itemized.new, "del.", deletion: true)
    end

    # Counts one name the cap keeps, and names it to *kept* when it is a
    # directory still holding a name (`blocked`). The name is counted once across
    # the calls of a run (`counted`), and a top directory is named but not
    # counted. Returns the skips it adds (0 or 1).
    private def keep_under_cap(candidate : Candidate, blocked : Set(String),
                               counted : Set(String)?, kept : Proc(Candidate, Nil)?) : Int32
      return 0 unless counted.nil? || counted.add?(candidate.path)

      if candidate.directory? && blocked.includes?(candidate.path)
        kept.try(&.call(candidate))
        candidate.top? ? 0 : 1
      else
        1
      end
    end

    # Whether something is still at *path*: a name that another process removed
    # is gone, and one that cannot be examined is taken as still there.
    private def still_there?(path : String) : Bool
      !File.info?(path, follow_symlinks: false).nil?
    rescue File::Error
      true
    end

    # Removes one candidate and reports whether it really went away. Anything
    # the filesystem refuses is a warning and not the end of the run, which is
    # what `flist_del()` does: a name already gone, a directory this side may
    # not write into and a directory that came back are all left behind while
    # the scan goes on.
    #
    # A backup scheme takes the name instead of letting it go: the copy is what
    # `--backup` asked for, and it is the same move an overwrite makes, so a
    # name the sink already had survives in the place the caller named. Only a
    # name that is not there, which loses no data, and one that is already a
    # copy fall through to the removal.
    #
    # A name whose copy cannot be made is refused through *copy_refused*, which
    # says the step that failed; the name stays (issues 261 and 265).
    private def remove(candidate : Candidate, backup : Backup?, kept : Proc(Candidate, Nil)?,
                       backed_up : Proc(Candidate, String, Nil)? = nil,
                       copy_refused : Proc(Backup::CopyFailed, Nil)? = nil,
                       & : File::Error ->) : Bool
      if candidate.directory?
        # A name inside kept the directory alive, which is not an error: the run
        # goes on, and stock says so ("cannot delete non-empty directory").
        unless Dir.empty?(candidate.path)
          kept.try(&.call(candidate))
          return false
        end

        Dir.delete(candidate.path)
      else
        scheme = backup
        # Every copy is named, so a refused one says the step its copy failed at
        # (issue 265); the caller words a regular file's in its own way.
        if scheme && !scheme.copy_of_backup?(candidate.name) &&
           scheme.keep(candidate.name, candidate.path, named: true)
          # Said once the copy is made, before the removal's own line (stock).
          backed_up.try(&.call(candidate, scheme.copy_name(candidate.name)))
          return true
        end

        File.delete(candidate.path)
      end
      true
    rescue error : Backup::CopyFailed
      copy_refused.try(&.call(error))
      false
    rescue error : File::Error
      # A directory that filled in between the check and the removal is the same
      # report as one that was not empty to begin with.
      if candidate.directory? && error.os_error.in?(Errno::ENOTEMPTY, Errno::EEXIST)
        kept.try(&.call(candidate))
        return false
      end
      # A name another process removed first is not a failure of ours, and
      # neither is one whose directory the run replaced with something else
      # (a link or a file over a directory, which the candidate was scanned in).
      yield error unless error.os_error.in?(Errno::ENOENT, Errno::ENOTDIR)
      false
    end

    # The top-level directories the list names, in the list's order, each once
    # (a "." top stands for the transfer root). A scan walks them in this order,
    # and a `-vv` run names each one's pass in this order too (see #apply).
    def tops_of(list : FileList) : Array(String)
      tops = list.entries.select do |entry|
        entry.directory? && entry.top_level? && !entry.implied_dir? && described?(entry)
      end.map { |entry| normalise(entry.name) }
      tops.uniq!
      tops
    end

    # The index of the top whose pass a name belongs to: the last top in the list
    # that holds it, so a named directory below the "." top is its own pass.
    def owning_top(name : String, tops : Array(String)) : Int32
      tops.rindex { |top| top == "." || name == top || name.starts_with?("#{top}/") } || -1
    end

    # The canonical form a scan compares against: no leading or doubled
    # slash, no `.` component anywhere, and no trailing slash. `validate_path!`
    # accepts all of those on the wire, so a list name and the same name met
    # on disk only line up once both are folded this way. `..` cannot reach
    # here, because the receiving side refuses a backtracking name before it
    # enters the list.
    #
    # One of three near-twins: like `LocalTree.normalise` it folds to "." when
    # everything folds away, but unlike it this leaves a `..` alone; unlike
    # `FilesFrom.parse` it keeps a surplus `..` and returns "." where that
    # returns "".
    private def normalise(name : String) : String
      parts = name.split('/').reject { |part| part.empty? || part == "." }
      parts.empty? ? "." : parts.join('/')
    end
  end
end
