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
  # The `-i` half of `Receiver`: what the sink is compared against and the
  # line each entry earns. Split out of receiver.cr to keep that file
  # walkable; this reopens the same class, so everything here is as private
  # to `Receiver` as it was before the split.
  class Receiver
    # One name of the report: its `-i` line, and below protocol 29 under `-v` its
    # name (see #survey_items).
    private record ItemSaid, line : LogFile::Line?, name : String?, uptodate : String? = nil,
      backup : String? = nil

    # What one reading of a name earns: what it says, and the wire item a receiving
    # server keeps for it.
    private record ItemReading, said : ItemSaid?, wire : {UInt16, String?}?

    # A name a removal may refuse (see #pending_way?): its reading as the list gives
    # it, its reading as a link of its own when it is a follower (`plain`), whether
    # this run makes it, and the index its request is written under.
    private record ItemPending, entry : FileEntry, index : Int32, leader : String?,
      taken : ItemReading, plain : ItemReading?, created : Bool

    # One slot of the report, in the list's order.
    private alias ItemSlot = ItemSaid | ItemPending

    # The report of one list or chunk, worked out before anything is made, in the
    # list's order: what each name says (its `-i` line and, below protocol 29
    # under `-v`, its name) and the wire items a receiving server keeps.
    #
    # A name a removal may refuse (see #pending_way?) is only described here,
    # with what each reading of it earns. Whether the removal refuses it is known
    # once #prepare_ways has tried it, so #report_settled decides then (issue
    # 247). What comes before the first such name is said at once, as it always
    # was (#report_ready).
    private def survey_items(list : FileList, links : HardLinks?) : Array(ItemSlot)
      slots = [] of ItemSlot
      quietly do
        list.entries.each_with_index do |entry, position|
          if pending_way?(entry, links)
            index = @chunks ? entry.wire_index : position
            slots << pending_item(entry, index, links)
          elsif said = survey_entry(entry, links)
            slots << said
          end
        rescue File::Error
          # Nothing is said for it (see #examined_line).
        end
      end
      slots
    end

    # Says what the slots before the first pending name say, and returns the
    # slots from that name on.
    private def report_ready(slots : Array(ItemSlot)) : Array(ItemSlot)
      split = slots.index { |slot| slot.is_a?(ItemPending) } || slots.size
      emit_said(slots[0, split].map { |slot| slot.as(ItemSaid) })
      slots[split..]
    end

    # Settles the slots #report_ready returned, once the removals made by
    # #prepare_ways and #check_follower_ways have been tried, and says what stays.
    # A regular file's way is decided only when its request is written, and so
    # is a follower's of a regular leader: from the first such name on, the slots
    # are returned for #settle_late, so the lines keep the list's order. Such a
    # follower's wire item waits for it too (#request_item).
    private def report_settled(rest : Array(ItemSlot)) : Array(ItemSlot)
      slots = [] of ItemSlot
      rest.each do |slot|
        if slot.is_a?(ItemPending) && !slot.entry.regular?
          settle_item(slot).try { |said| slots << said }
        else
          slots << slot
          @late_names << slot.entry.name if slot.is_a?(ItemPending) && slot.leader
        end
      end
      report_ready(slots)
    end

    # Settles the names #report_settled held back, once the requests of their
    # round are written (so a leader's refusal is known), and sends the wire
    # item of a follower that is still linked. It goes out in the round, before
    # its marker, as stock's does after the leader's data.
    private def settle_late(late : Array(ItemSlot), requests : Requests) : Nil
      saids = late.compact_map do |slot|
        next slot if slot.is_a?(ItemSaid)

        @late_names.delete(slot.entry.name)
        said = settle_item(slot)
        request_item(slot.index, slot.entry, requests) if slot.leader
        said
      end
      emit_said(saids)
    end

    # Writes the lines of the given names to the caller's output and to the log
    # file, and sends their names below protocol 29. A name the sink already
    # agrees with is said as "is uptodate" first: stock's generator says it as it
    # goes, while a changed name is said when its data has arrived (measured at
    # 27 to 31: a run of `c`, `d` uptodate and `a`, `b` changed prints `c`, `d`
    # before `a` and `b`).
    private def emit_said(saids : Array(ItemSaid)) : Nil
      print_items(saids.compact_map(&.line))
      # A client's names go to its own output, and a server's to its client.
      io = @server ? InfoLines.new(@session.wire) : @itemize_io if saids.any?(&.name)
      # One name's "is uptodate" or "exists" line, then its name below protocol
      # 29: the lines keep the list's order (a special made new is named between
      # the uptodate lines of its neighbours, as stock does).
      saids.each do |said|
        said.backup.try { |text| tell_peer(text) }
        said.uptodate.try { |text| tell_peer(text) }
        said.name.try { |name| io.try(&.puts(LogFile.escaped(name))) }
      end
    end

    # The second half of the report: the lines written to the caller's output
    # and to the log file. With neither `--out-format` nor `--log-file-format`
    # named, a printed line is rsync's own default, `%i %n%L`: the eleven change
    # characters, the name, and a link's ` -> target` or a hard link's ` => leader`.
    # The two sinks take different formats: `--out-format` shapes the caller's own
    # output and `--log-file-format` the file's, which is rsync's own split.
    private def print_items(lines : Array(LogFile::Line)) : Nil
      io = @itemize_io
      log = @log
      return unless io || log
      io_format = LogFile::Format.parse(@options.out_format || LogFile::DEFAULT_FORMAT, "--out-format")

      lines.each do |line|
        io.try { |sink| sink.puts(LogFile.escaped(io_format.render(line))) } if LogFile.named_in?(line, io_format)
        log.try(&.item(line)) if log && LogFile.named_in?(line, log.format)
      end
    end

    # What one name says when nothing is pending for it: its line and name, and
    # the wire item a receiving server keeps for it. A follower whose leader's
    # name a non-empty directory refuses is read as a link of its own (#links_for).
    private def survey_entry(entry : FileEntry, links : HardLinks?) : ItemSaid?
      reading = read_entry(entry, links_for(entry, links))
      if wire = reading.wire
        @wire_items[entry.name] = wire
      end
      said = reading.said
      if said && @session.protocol < 29 && (copy = dry_directory_copy(entry))
        said = ItemSaid.new(said.line, said.name, said.uptodate, copy)
      end
      said
    end

    # The `backed up` line a dry run gives a directory that a real run would make
    # over a name holding something else. Stock says it before the directory's
    # own line (measured at 27 and 31 with -b, -vv and -n); the copy is only named.
    private def dry_directory_copy(entry : FileEntry) : String?
      return unless @options.dry_run.full? && dry_copies_told?
      return unless entry.directory? && entry.name != "."
      return if undescribed?(entry) || under_failed_dir?(entry.name) || unwanted_directory?(entry)

      path = path_for(entry)
      return if keep_dirlink?(path)

      dry_backup_line(entry.name, path, deleting: true)
    rescue File::Error
      nil
    end

    # The reading of one name as the list gives it, which is nothing for a name
    # that earns no line (see #unearned?).
    private def read_entry(entry : FileEntry, links : HardLinks?) : ItemReading
      if left = left_out_said(entry)
        return ItemReading.new(left, nil)
      end
      return ItemReading.new(nil, nil) if unearned?(entry, links)

      ItemReading.new(said_for(entry, links), wire_item_for(entry, links))
    end

    # What a receiving server says for a name `--ignore-existing` or `--existing`
    # leaves out, under `-vv` (`--info=name2` does not do it), with `-i` as well: `NAME exists`
    # when the sink holds it, and `not creating new file "NAME"` (or `directory`)
    # when it does not. A directory the sink holds is never said to exist.
    # Measured with rsync 3.5.0 at 31, against a push: the lines come in the
    # list's order with the "is uptodate" ones, and nothing at `-v`.
    private def left_out_said(entry : FileEntry) : ItemSaid?
      return unless @server && @options.verbose > 1
      return if wanted?(entry)

      name = entry.name
      held = !File.info?(path_for_name(name), follow_symlinks: false).nil?
      text = if held
               "#{name} exists" if @options.ignore_existing && !(entry.directory? && sink_directory?(name))
             elsif @options.ignore_non_existing
               kind = entry.directory? ? "directory" : "file"
               %(not creating new #{kind} "#{name}")
             end
      ItemSaid.new(nil, nil, text) if text
    rescue error : File::Error
      unreachable!(entry.name, error)
      nil
    end

    # What a name says: its `-i` line when a line is printed, its name below
    # protocol 29 under `-v`, and "is uptodate" under `-vv`.
    private def said_for(entry : FileEntry, links : HardLinks?) : ItemSaid?
      line = examined_line(entry, links) if @itemize_io || @log
      name = below_29_name(entry, links)
      uptodate = uptodate_text(entry, links)
      ItemSaid.new(line, name, uptodate) if line || name || uptodate
    end

    # The line a receiving server says for a name the sink already agrees with,
    # under `-vv` (or `--info=name2`) and not when `-i` itemizes instead. Stock
    # says it for a regular file, a symlink, a special and a hard link, and not
    # for a directory (measured with rsync 3.5.0 at 27 to 31, push and pull, with
    # `--whole-file`, `--no-whole-file`, `--inplace`, `--append`, `-c` and `-I`).
    private def uptodate_text(entry : FileEntry, links : HardLinks?) : String?
      return unless uptodate_lines_asked?
      return if entry.directory?
      # A hard-link follower is uptodate when its leader is: a leader that is
      # sent again is linked again, and stock says that as `=>` (measured with
      # `-H`), which this side does not say.
      if (leader = link_leader(entry, links)) && (leader_entry = links.try(&.member(leader)))
        return if earned_item(leader_entry, links)
      end
      item = earned_item(entry, links)
      return "#{entry.name} is uptodate" unless item

      entry.name if attributes_only?(item)
    rescue error : File::Error
      unreachable!(entry.name, error)
      nil
    end

    # Whether a name keeps what it holds and only its mode, time, owner or the
    # like is set. Stock says such a name bare under `-vv`, a file, a link and a
    # special alike (measured at 27, 29, 30 and 31, `-c` too).
    private def attributes_only?(item : {Itemized, String?}) : Bool
      flags, leader = item
      leader.nil? && !(flags.transfer? || flags.new_file? || flags.local_change? || flags.hard_link?)
    end

    # Whether a receiving server says "is uptodate": the name level is two (`-vv`
    # or `--info=name2`), and the log format does not itemize. Below protocol 29
    # no item flags travel, so stock says it there under `-i` as well.
    private def uptodate_lines_asked? : Bool
      (@options.verbose > 1 || @options.info_level("NAME") > 1) &&
        (@session.protocol < 29 || !@options.itemizing?)
    end

    # The readings of a pending name: as the list gives it, and, for a follower,
    # as a link of its own, which is what it is when its leader is refused.
    private def pending_item(entry : FileEntry, index : Int32, links : HardLinks?) : ItemPending
      leader = links.try(&.followers[entry.name]?)
      taken = read_entry(entry, links)
      # A regular file's request (or its follower's) is written before its own
      # settling, and it carries the flags kept here.
      if entry.regular? && (wire = taken.wire)
        @wire_items[entry.name] = wire
      end
      ItemPending.new(entry, index, leader, taken,
        leader ? read_entry(entry, nil) : nil, created_by_this_run?(entry, links))
    end

    # Whether a name's way is one a removal may refuse, and so whose reading waits
    # for the removal (issue 247). A run that deletes or forces can have a way
    # refused by a held name; any other run has one refused only where a
    # non-empty directory stands (a removal is not tried then). A symlink or a
    # special waits when something holds its name, or, as a follower, when its
    # leader is such a name. A regular file waits when a
    # directory holds its name, or, as a follower, its leader's name: that way is
    # made when the data is asked for (#request_file). A follower's own name is
    # made at link time (#link_followers), and is not waited for here.
    private def pending_way?(entry : FileEntry, links : HardLinks?) : Bool
      return false if entry.directory?
      unless @options.force_delete || deleting?
        # Without a delete a removal is never tried, and a name is refused only
        # by a non-empty directory it stands on (#make_way!). Only an "is
        # uptodate" line has to wait for that, so no other run looks each name up.
        return @server && uptodate_lines_asked? && refused_way_pending?(entry, links)
      end

      leader = links.try(&.followers[entry.name]?)
      return held_directory?(leader || entry.name) if entry.regular?
      return held_name?(entry.name) unless leader

      leader_entry = links.try(&.member(leader))
      !leader_entry.nil? && !leader_entry.regular? && held_name?(leader)
    end

    # #pending_way? for a run that neither deletes nor forces: a name waits when
    # the non-empty directory its way is refused by stands in the sink.
    private def refused_way_pending?(entry : FileEntry, links : HardLinks?) : Bool
      leader = links.try(&.followers[entry.name]?)
      return refused_name?(leader || entry.name) if entry.regular?
      return refused_name?(entry.name) unless leader

      leader_entry = links.try(&.member(leader))
      !leader_entry.nil? && !leader_entry.regular? && refused_name?(leader)
    end

    # Whether something is at *name* in the sink, a link or a directory included.
    private def held_name?(name : String) : Bool
      !File.info?(path_for_name(name), follow_symlinks: false).nil?
    rescue File::Error
      true
    end

    # Whether a directory is at *name* in the sink.
    private def held_directory?(name : String) : Bool
      info = File.info?(path_for_name(name), follow_symlinks: false)
      !info.nil? && info.directory?
    rescue File::Error
      true
    end

    # The slot of a pending name once its way has been tried: nothing when the
    # removal refused the name, or when a regular follower's leader was refused
    # (stock links nothing then, and says nothing); the plain reading of a link
    # or special follower whose leader was refused; and its own reading otherwise.
    private def settle_item(item : ItemPending) : ItemSaid?
      name = item.entry.name
      leader = item.leader
      if @refused_ways.includes?(name) || (leader && item.entry.regular? && @refused_ways.includes?(leader))
        @wire_items.delete(name)
        return
      end

      plain = item.plain
      if leader && plain && @refused_ways.includes?(leader)
        settle_reading(item.entry, plain, item.created)
      else
        settle_reading(item.entry, item.taken, item.created)
      end
    end

    # The wire item, the count and the say of a settled reading.
    private def settle_reading(entry : FileEntry, reading : ItemReading, created : Bool) : ItemSaid?
      if wire = reading.wire
        @wire_items[entry.name] = wire
      else
        @wire_items.delete(entry.name)
      end
      @stats.count_created(entry) if created && !@server
      reading.said
    end

    # A dry run makes no link, so a follower is named where it stands in the list,
    # as `NAME => LEADER` (measured at 27 with `-aHvvn`). A real run names the link
    # once it is made (#report_made_link).
    private def dry_run_follower_name(entry : FileEntry, links : HardLinks?) : String?
      return if @options.dry_run.disabled?

      leader = links.try(&.followers[entry.name]?)
      return unless leader && earned_item(entry, links)

      "#{entry.name} => #{leader}"
    end

    # The name a receiving server below protocol 29 tells its client under `-v`
    # for one entry, or nil when it names none. Measured with rsync 3.5.0 at 27
    # and 28: each directory a dry run would create (`./` for the transfer root)
    # and each existing directory a real run gives a new time or attributes
    # (`NAME/`, so a directory a removal moved is named) is named, and each symlink
    # a run creates or replaces (`NAME -> TARGET`). A new directory of a real run
    # is not named, an existing directory whose time is already right is not, an
    # unchanged symlink is not named, and `-i` and `--out-format` name none of
    # these. With `--omit-dir-times` no directory's time is compared, so none is
    # named. From 29 the client prints these names from its own list, so nothing
    # is sent here.
    private def below_29_name(entry : FileEntry, links : HardLinks?) : String?
      return unless @server && @session.protocol < 29 && @options.verbose > 0

      dry = dry_run_follower_name(entry, links)
      return dry if dry

      if entry.directory?
        return unless named_directory?(entry, links)

        return entry.name == "." ? "./" : "#{entry.name}/"
      end
      if special?(entry)
        # A special this run makes is named, as a new file is (measured at 27:
        # `-av` and `-avn` name `NAME` for a fifo made new, and not one whose
        # mode alone is set).
        item = earned_item(entry, links)
        return item.try { |(flags, _leader)| entry.name if flags.new_file? }
      end
      return symlink_name(entry, links) if entry.symlink?

      nil
    end

    # A symlink this run makes or retargets is named with its target. A link that
    # only takes a new time is not made again, so it is not named.
    private def symlink_name(entry : FileEntry, links : HardLinks?) : String?
      item = earned_item(entry, links)
      return if item.nil? || attributes_only?(item)

      "#{entry.name} -> #{entry.link}"
    end

    # Whether a receiving server below protocol 29 names a directory under `-v`
    # (measured with rsync 3.5.0 against a stock client's `-av` and `-avn`). One
    # the sink already holds is named when its attributes differ from the
    # sender's, in a dry run as in a real one: a removal or a transfer moves its
    # time, and a dry run's `./` follows the same comparison. A new one is named
    # in a dry run, and in a real run when the time it is made with is not the
    # sender's, which is the case stock sets a time for; `-O` and `--no-times`
    # set none, so a new one is not named then.
    private def named_directory?(entry : FileEntry, links : HardLinks?) : Bool
      return !earned_item(entry, links).nil? if directory_in_sink?(entry)
      return true if @options.dry_run.full?

      @options.preserve_times && !omit_dir_times? && entry.mtime != Time.utc.to_unix
    end

    # Whether the sink already holds a directory at the entry's name (the root
    # being the sink itself, followed when it is a link).
    private def directory_in_sink?(entry : FileEntry) : Bool
      path = entry.name == "." ? root_path(path_for(entry)) : path_for(entry)
      info = File.info?(path, follow_symlinks: false)
      !info.nil? && info.directory?
    end

    # What one entry prints, or nil when it prints nothing (the caller has asked
    # #unearned? already). A lookup that fails for the entry is that entry's
    # failure (#unreachable!), and it prints nothing.
    private def examined_line(entry : FileEntry, links : HardLinks?) : LogFile::Line?
      earned_line(entry, links)
    rescue error : File::Error
      unreachable!(entry.name, error)
      nil
    end

    # What one entry changes as a receiving server reports it, or nil when it
    # changes nothing or cannot be looked at (#unreachable!).
    private def examined_item(entry : FileEntry, links : HardLinks?,
                              unchanged : Bool = false) : {Itemized, String?}?
      earned_item(entry, links, unchanged)
    rescue error : File::Error
      unreachable!(entry.name, error)
      nil
    end

    # Whether an entry earns no line at all, whatever happened to it.
    private def unearned?(entry : FileEntry, links : HardLinks?) : Bool
      # A name the list carries but does not describe — a pruned directory, a
      # missing argument — is not something this run did, so it earns no line.
      return true if undescribed?(entry)
      # An implied parent under `--no-implied-dirs` keeps the sink's own
      # attributes, so this run changes nothing in it and reports nothing
      # (stock prints no line for it; issue 179).
      return true if entry.implied_dir? && @options.noimpdirs
      return true if entry.symlink? && ignored_link?(entry)
      return true if entry.regular? && left_alone?(entry)
      # A special entry this side cannot make is not reported as made.
      return true if skipped_special?(entry)
      return true if basis_answers?(entry, links)
      # A directory the basis holds still gets made in the sink, but stock
      # does not report it as new (issue 162).
      entry.directory? && basis_holds_directory?(entry)
    end

    # A symlink this run neither makes nor replaces is not a change: a run
    # without `-l` skips it, and `--safe-links` drops one that could leave the
    # tree. Stock rsync 3.5.0 prints no itemized line for either (issue 162).
    private def ignored_link?(entry : FileEntry) : Bool
      return true unless @options.preserve_links

      @options.safe_links && unsafe_link?(entry)
    end

    # A file an alternate basis directory already holds is not one this run
    # touches, so it earns no line: stock rsync 3.5.0 prints none for one under
    # `--compare-dest`, `--copy-dest` or `--link-dest` alike, even though two of
    # the three do leave a copy or a link behind. A hard-link follower is the
    # exception: its link is a line of its own. A local copy of a basis copy
    # that differs in an attribute is a change, and earns its `cf` line (issue 280).
    private def basis_answers?(entry : FileEntry, links : HardLinks?) : Bool
      return false unless link_leader(entry, links).nil?
      return !settling_special(entry).nil? if special?(entry)

      entry.regular? && basis_quiet?(entry)
    end

    # Whether an alternate basis directory already holds a directory at the
    # entry's name.
    private def basis_holds_directory?(entry : FileEntry) : Bool
      dirs = @basis
      !dirs.nil? && dirs.holds_directory?(entry.name)
    end

    # The line an entry earns, or nil when the sink already agrees with it.
    private def earned_line(entry : FileEntry, links : HardLinks?) : LogFile::Line?
      item = earned_item(entry, links, unchanged_items_asked?)
      return unless item

      flags, leader = item
      log_line(entry, flags, !leader.nil?, leader)
    end

    # Whether the entry is refused before anything is made: its own name holds a
    # non-empty directory this run may not empty (issue 228), or it is a regular
    # follower whose leader's name does, which stock gives no line either. A
    # link or a special follower of such a leader is read as a link of its own
    # instead (#links_for).
    private def refused_entry?(entry : FileEntry, stat : File::Info?, path : String,
                               links : HardLinks?) : Bool
      leader = links.try(&.followers[entry.name]?)
      return true if entry.regular? && !leader.nil? && refused_name?(leader)
      return false unless stat
      return false if entry.directory? || !stat.directory?
      return true if way_refused?(path)

      !leader.nil? && follower_way_stays?(entry, path)
    end

    # Whether the removal that makes way for a hard-link follower standing on a
    # directory leaves that directory standing, so the follower earns no line
    # and no count (stock says nothing for it, issue 257). Asked before the
    # transfer, when the lines are said; it removes nothing. The removal itself
    # still runs in #link_followers, after the transfer, so an answer of "stays"
    # has to be what that removal finds. Each reason is one it would meet too: an
    # unreadable directory, a name a rule protects, a backup copy left in place,
    # a cap `--max-delete` has no room for, and a candidate whose directory cannot
    # be written (a link or a special gets no owner write bit, a regular file
    # does, as #clear_replaced_directory gives it). The room left is what is left
    # now, which is at least what is left when the link is made, so a "stays"
    # here stays true then.
    private def follower_way_stays?(entry : FileEntry, path : String) : Bool
      return false unless @options.dry_run.disabled?
      return false unless @options.force_delete || deleting?

      scanned = follower_scan(entry, path)
      return true unless scanned

      candidates, kept = scanned
      kept || cap_keeps?(candidates) || copy_keeps?(candidates) ||
        unwritable_below?(entry, path, candidates)
    end

    # What a removal of the follower's directory would take, and whether
    # something stays, as `Delete.scan_replaced` answers it; an empty directory
    # takes nothing, and one that cannot be listed gives nil (it stays).
    private def follower_scan(entry : FileEntry, path : String) : {Array(Delete::Candidate), Bool}?
      begin
        return {[] of Delete::Candidate, false} if Dir.empty?(path)
      rescue File::Error
        return
      end

      # The scan reports nothing (no trouble callback). It gives the owner write
      # bit to the directories below the name, as the removal does, so the
      # removal meets them the same way.
      Delete.scan_replaced(path, entry.name, @rules, @options,
        backup: backup_protect, trouble: nil, protocol: @session.protocol)
    end

    # Whether `--max-delete` has no room left for the names a removal would take.
    private def cap_keeps?(candidates : Array(Delete::Candidate)) : Bool
      limit = @options.max_delete
      !limit.nil? && candidates.count { |candidate| !candidate.protects? }.to_i64 > Math.max(limit - @deleted_total, 0_i64)
    end

    # Whether an in-place backup scheme leaves a copy in the directory for a
    # file the removal would take (a name that is already a copy is deleted).
    private def copy_keeps?(candidates : Array(Delete::Candidate)) : Bool
      scheme = @backup
      return false unless scheme && scheme.dir.nil?

      candidates.any? { |candidate| !candidate.protects? && !candidate.directory? && !scheme.copy_of_backup?(candidate.name) }
    end

    # Whether a name the removal would take sits in a directory it cannot write
    # to. The follower's own directory gets the owner write bit only from a
    # regular file's removal (#clear_replaced_directory); the directories below
    # it get it when the scan enters them, as the removal does.
    private def unwritable_below?(entry : FileEntry, path : String,
                                  candidates : Array(Delete::Candidate)) : Bool
      top_writable = (entry.regular? && !@options.super_user) || owner_writable?(path)
      candidates.any? do |candidate|
        next false if candidate.protects?
        parent = File.dirname(candidate.path)
        parent == path ? !top_writable : !owner_writable?(parent)
      end
    end

    # Whether a directory has the owner's write bit, or the superuser writes it
    # anyway (what #make_writable gives it, and what a removal from it needs).
    private def owner_writable?(path : String) : Bool
      return true if Permissions.root?

      (Permissions.mode_of(File.info(path)) & 0o200_u32) != 0
    end

    # The links an entry is read with. A link or a special follower whose
    # leader's name a non-empty directory refuses is linked to nothing: stock
    # names it as a link of its own, `cL+++++++++ b -> x`, and counts one created
    # name (measured with 3.5.0 under `--no-inc-recursive`, pushing and pulling).
    # A run that deletes or forces does not know this until the removal is tried
    # (see #pending_way?).
    private def links_for(entry : FileEntry, links : HardLinks?) : HardLinks?
      leader = links.try(&.followers[entry.name]?)
      return if leader && !entry.regular? && refused_name?(leader)

      links
    end

    # What an entry changes, with the name of the leader it is linked to when it
    # is a hard-link follower, or nil when the sink already agrees with it
    # (*unchanged* keeps an item that changes nothing, which `-ii` names too).
    private def earned_item(entry : FileEntry, links : HardLinks?,
                            unchanged : Bool = false) : {Itemized, String?}?
      path = path_for(entry)
      # The transfer root is the destination the caller named, and a link to a
      # directory there is followed for its attributes as `apply_one_directory`
      # follows it, so its line describes the directory rather than the link.
      path = root_path(path) if entry.name == "."
      stat = replaced_below?(entry.name) ? nil : File.info?(path, follow_symlinks: false)
      # A name make_way! refuses earns no line, and nor does a follower of one
      # (issue 228).
      return if refused_entry?(entry, stat, path, links)
      # A follower of a hard-link group has no data of its own to move: the
      # name is linked to its leader at the end, which is what `h` says.
      follower = !link_leader(entry, links).nil?
      moved = entry.regular? && !follower &&
              verdict(entry, stat, path, digest_readable?(entry)).transfer?
      flags = flags_for(entry, stat, moved, path, follower)
      # A name the sink already holds as one file with its leader says nothing
      # about the link, but a change to the attributes the two share is still
      # its own (measured: `hf..tp` for such a follower under `-i`, pull and push).
      return if linked_already?(entry, links) && !flags.attributes_changed?
      return unless unchanged || flags.changed?(entry.mode)

      {flags, follower && links ? links.followers[entry.name]? : nil}
    end

    # What a receiving server tells its sender about one name, so a stock client's
    # `-i` prints what it prints against stock (measured: the change flags ride
    # after every request from protocol 29, a name that needs no data is named with
    # its flags alone, and a hard link names its leader). Worked out before anything
    # is written, as the lines are.
    private def wire_item_for(entry : FileEntry, links : HardLinks?) : {UInt16, String?}?
      old = @session.protocol < 29
      return if !@server || (old && !@options.dry_run.full?)

      item = examined_item(entry, links, unchanged_items_asked? && !old)
      return unless item
      # Below 29 no flags travel: a dry run names the files it would send by
      # their index alone, and nothing else is named.
      return if old && !(item[0].transfer? && entry.regular?)

      {wire_bits(entry, item[0], item[1]), item[1]}
    end

    # Whether the names that did not change are sent as items too: `-ii` (the
    # peer's `%I`), or `-i` with the name level at two (`-vv`, or
    # `--info=name2`). Measured with rsync 3.5.0 at 29 to 31 (push, `-avvi`
    # prints `.d ./`, `.f q  sp`, `.L l1 -> f1`, and `-avi` none).
    private def unchanged_items_asked? : Bool
      @options.itemize_all ||
        (@options.itemizing? && (@options.verbose > 1 || @options.info_level("NAME") > 1))
    end

    # A link or a special file made new says it changed as well (`c`).
    private def wire_bits(entry : FileEntry, flags : Itemized, leader : String?) : UInt16
      bits = flags.wire_flags
      bits |= 0x0002_u16 if flags.new_file? && !entry.regular? && !entry.directory? && leader.nil?
      bits
    end

    # Whether the sink holds this follower and its leader as one file, which
    # is a group that needs no link and earns no line.
    private def linked_already?(entry : FileEntry, links : HardLinks?) : Bool
      leader = links.try(&.followers[entry.name]?)
      return false unless leader

      held = File.info?(path_for(entry), follow_symlinks: false)
      other = File.info?(path_for_name(leader), follow_symlinks: false)
      !held.nil? && !other.nil? && held.file? && held.same_file?(other)
    end

    # One entry as a log line: everything an escape can name, taken from the
    # entry rather than from the sink, because a line describes what the sender
    # asked for. A hard-link follower names its leader, which is what `%L`
    # prints with ` => ` where a symlink's target takes ` -> `.
    private def log_line(entry : FileEntry, flags : Itemized,
                         follower : Bool, leader : String?) : LogFile::Line
      LogFile::Line.new(
        name: entry.name,
        mode: entry.mode,
        length: entry.size,
        mtime: entry.mtime,
        link: follower ? leader : (entry.symlink? ? entry.link : nil),
        hard: follower,
        itemized: flags,
        operation: "recv")
    end

    # Whether this pass may hash the copy the sink holds for `entry`, which is
    # the only thing -i reads here: a regular file's digest, and only under
    # --checksum.
    #
    # The rest of the comparison is metadata, and -i is the one place a
    # received name is looked at before prepare_directories runs, because a
    # line describes the sink the sender found rather than the one this run
    # leaves behind. A destination dirlink a list is about to replace is
    # therefore still in place here, and guard_parents! cannot stand in for
    # this test: it would reject a legitimate list over the sink's own
    # pre-existing state. But a digest is content, and hashing a file reached
    # through a link in the sink would compare against a file outside it - and
    # the block checksums the request then offers would carry that file's
    # contents out to the peer. Requiring the file's directory to resolve to
    # the sink or below it is what #below_sink? decides.
    #
    # A copy that fails the test is simply not usable: the entry is reported
    # as one this run transfers, which is what happens to it, since the write
    # side refuses to reach through the link. Nothing is raised here, because
    # a link already in the sink is the destination's own state rather than a
    # name the peer sent, and -i still has to print the line. A name that does
    # not resolve - a missing directory, or a sink that is gone - is not
    # readable either, and the entry simply counts as one to transfer.
    private def digest_readable?(entry : FileEntry) : Bool
      return true unless @options.checksum && entry.regular?

      below_sink?(File.dirname(path_for(entry)))
    end

    # What changed about one entry, from the sink's current state against what
    # the sender described, ported from `itemize()` in rsync's `generator.c`.
    #
    # The time slot is compared whatever `-t` says: `t` means "the time moved
    # and this transfer puts it right", `T` means "the time moved and it will
    # not be set", and which of the two a line carries is `preserving_times`'
    # business, not something to decide by leaving the comparison out.
    #
    # The last two slots are the ones that need more than a field of the
    # entry's: an access control list and an attribute set are compared against
    # what the sink holds. They are the only way an attributes-only update gets
    # a line at all — the data of such an entry already matches, so every other
    # slot stays blank and only `a` or `x` says the run did something.
    private def item_flags(entry : FileEntry, stat : File::Info?, moved : Bool,
                           path : String, follower : Bool) : Itemized
      times = @options.preserve_times
      # A link or a special that is a hard-link follower is compared by its
      # attributes over whatever kind of name the sink holds (measured: stock
      # prints `hL...p` for it over a file or a directory, and a regular
      # follower over the same names is a new name, `+`). A dry run makes no
      # name, so a regular follower over another kind is compared too, as
      # stock's `hf.s.p.....` over a link or a directory and `hf.s.......` over
      # a fifo (issue 257).
      replaces = replaces_name?(entry, follower)
      if stat.nil? || (replaces && !same_kind?(entry, stat))
        # A new file came from the peer, so it is a transfer; a new directory
        # or link was made here, so it is a local change.
        return Itemized.new(new_file: true, transfer: moved, local_change: !moved,
          hard_link: follower, preserving_times: times)
      end

      # A link whose target is made again is a change of the link's content,
      # which the checksum slot says (`c`) the way it says it of a file.
      retargeted = !follower && entry.symlink? && link_moved?(path, entry)
      Itemized.new(
        hard_link: follower,
        local_change: retargeted,
        transfer: moved,
        checksum: (moved && @options.checksum) || retargeted,
        size: entry.regular? && stat.size != entry.size,
        time: time_moved?(entry, path, moved, retargeted),
        perms: perms_moved?(entry, stat, path),
        owner: @options.preserve_uids? && held_owner(path, stat) != entry.uid,
        group: @options.preserve_gids? && held_group(path, stat) != entry.gid,
        atime: atime_moved?(entry, path),
        acl: acl_moved?(entry, path, stat),
        xattr: xattr_moved?(entry, path),
        preserving_times: times,
      )
    end

    # Whether an entry makes the name it describes, so that what the sink holds
    # there is replaced rather than compared (see #item_flags). A dry run makes
    # no name, so a regular follower is compared as well.
    private def replaces_name?(entry : FileEntry, follower : Bool) : Bool
      return true unless follower

      entry.regular? && @options.dry_run.disabled?
    end

    # The flags of one name: a special the sink does not hold is compared with
    # the basis node it would have settled, when one does not settle it.
    private def flags_for(entry : FileEntry, stat : File::Info?, moved : Bool,
                          path : String, follower : Bool) : Itemized
      if stat.nil? && !follower && special?(entry) && (copy = basis_node(entry))
        return basis_node_flags(entry, copy)
      end
      if !follower && entry.regular? && !(stat && stat.file?) && (copy = basis_file(entry))
        return basis_file_flags(entry, moved, copy)
      end

      item_flags(entry, stat, moved, path, follower)
    end

    # The first regular copy of the entry's name in an alternate basis
    # directory, the copy a local copy is made from or a transfer is compared
    # with when the sink holds no regular file there (issue 280).
    private def basis_file(entry : FileEntry) : String?
      dirs = @basis
      return unless dirs

      settling_copy(dirs, entry) || dirs.first_copy(entry.name)
    end

    # The flags of a regular file the sink does not hold, when a basis copy is
    # there. Stock compares what it makes with that copy: a copy made from it
    # is a local change (`cf`, with the attributes that differ from the copy),
    # and a transfer over it is a change against it (`>f...p`, measured issue
    # 280), not a new name (`>f+++++++++`). A copy's attribute slots come from
    # the same comparison as a transfer's, without the data-moved slots.
    private def basis_file_flags(entry : FileEntry, moved : Bool, copy : String) : Itemized
      held = File.info?(copy, follow_symlinks: false)
      return Itemized.new(new_file: true, transfer: moved, local_change: !moved,
        preserving_times: @options.preserve_times) unless held && held.file?

      # A settled copy is made instead of the transfer the verdict names, so it
      # is not moved; `--compare-dest` settles by leaving the name alone.
      dirs = @basis
      local = !dirs.nil? && !dirs.mode.compare? && !settling_copy(dirs, entry).nil?
      flags = item_flags(entry, held, moved && !local, copy, false)
      return flags unless local

      # Without `-t` the copy is stamped with the time it was made, which is not
      # the basis copy's, so the time slot is `T` (measured: `cf..T......`).
      Itemized.new(local_change: true, size: flags.size?,
        time: flags.time? || !@options.preserve_times,
        perms: flags.perms?, owner: flags.owner?, group: flags.group?,
        atime: flags.atime?, acl: flags.acl?, xattr: flags.xattr?,
        preserving_times: flags.preserving_times?)
    end

    # The first node of the basis directories a special the sink does not hold
    # is made beside, when it does not settle the name (see `settling_special`).
    private def basis_node(entry : FileEntry) : String?
      @basis.try(&.first_copy(entry.name, BasisDirs::Kind::Special))
    end

    # The flags of a special made anew over a basis node that does not settle
    # it. Stock compares the node it makes with the basis node, and reports the
    # difference as a local change: the checksum slot always, the mode when `-p`
    # disagrees and the stamp when `-t` does (issue 188, measured against stock
    # 3.5.0: `cSc.t......` for a stamp, `cSc..p.....` for a mode). A basis of
    # another kind of node is compared the same way.
    private def basis_node_flags(entry : FileEntry, copy : String) : Itemized
      held = File.info?(copy, follow_symlinks: false)
      return Itemized.new(new_file: true, local_change: true, preserving_times: @options.preserve_times) unless held

      Itemized.new(
        local_change: true,
        checksum: true,
        perms: perms_moved?(entry, held, copy),
        time: @options.preserve_times && !same_stamp?(entry, copy),
        preserving_times: @options.preserve_times,
      )
    end

    # Whether the itemized time slot reports a change (issue 162). With `-t`
    # the comparison is made wherever the run will put the time right: a
    # directory whose time `-O` or `-b` omits, and a link whose time `-J`
    # omits, are not changes this run makes. Without `-t` the time slot is `T`
    # only when the run puts the time to the transfer time — a file whose data
    # moves, or a link remade for a new target — and never on an unchanged name
    # whose stamp merely differs.
    private def time_moved?(entry : FileEntry, path : String, moved : Bool,
                            retargeted : Bool) : Bool
      if @options.preserve_times
        return false if entry.directory? && omit_dir_times?
        return false if entry.symlink? && @options.omit_link_times

        !same_stamp?(entry, path)
      else
        moved || retargeted
      end
    end

    # Whether what the sink holds at a name is the kind of thing the sender
    # describes there. One that is not is replaced rather than updated, and
    # reported as a new name (measured: a link where a file was, and a file where
    # a directory was, earn the `+` slots). A `--fake-super` sink holds anything
    # that is not a directory as a regular file, so the kind says nothing there.
    private def same_kind?(entry : FileEntry, stat : File::Info) : Bool
      return stat.directory? if entry.directory?
      return true if @options.fake_super

      case entry.mode & FileEntry::FORMAT_MASK
      when FileEntry::FORMAT_LINK   then stat.symlink?
      when FileEntry::FORMAT_BLOCK  then stat.type.block_device?
      when FileEntry::FORMAT_CHAR   then stat.type.character_device?
      when FileEntry::FORMAT_SOCKET then stat.type.socket?
      when FileEntry::FORMAT_FIFO   then stat.type.pipe?
      else                               stat.file?
      end
    end

    # What the sink says the name's mode, owner and group are, which is not
    # always what the name itself holds: a `--fake-super` sink keeps an owner,
    # a mode or a device number it could not apply in `user.rsync.%stat`, and
    # rsync's generator reads that attribute back before it itemizes
    # (`get_stat_xattr()`). Comparing the name's own stat instead reports a
    # change on every run of a sink that already agrees — measured: a setuid
    # file a fake-super sink holds as `0755` plus `104755` in the attribute
    # earned a `p` on every run, where stock rsync 3.5.0 prints nothing.
    private def held_mode(path : String, stat : File::Info) : Int32
      stored = stored_stat(path)
      return (Permissions.mode_of(stat) & 0o7777_u32).to_i unless stored

      (stored.mode & 0o7777).to_i
    end

    private def held_owner(path : String, stat : File::Info) : UInt32
      stored_stat(path).try(&.uid) || stat.owner_id.to_u32
    end

    private def held_group(path : String, stat : File::Info) : UInt32
      stored_stat(path).try(&.gid) || stat.group_id.to_u32
    end

    # The stat the name describes in an attribute, or nil when it holds none —
    # or when this run is not a fake-super one, where the attribute says nothing
    # about the file.
    private def stored_stat(path : String) : Xattrs::Stat?
      return unless @options.fake_super

      Xattrs.read_stat(path)
    end

    # The report's perms slot, which `-p` fills with the whole mode and `-E`
    # with executability alone.
    #
    # The two are exclusive in rsync's own parser as well, since `-E` only
    # means anything when `-p` is off, so a run that asked for both reports the
    # whole mode. A file whose *other* bits differ is not reported by `-E` at
    # all, because nothing is going to move them: measured, a sink of `0640`
    # against a sender's `0600` earns no line.
    private def perms_moved?(entry : FileEntry, stat : File::Info, path : String) : Bool
      # A directory this side opened for the run was widened to `rwx` before
      # the report was built; the sink's own mode is the one to compare against
      # (issue 162).
      held = @opened_dirs[entry.name]? || held_mode(path, stat).to_u32
      if @options.preserve_perms?
        return (entry.mode & 0o7777) != held
      end
      return false unless @options.executability && entry.regular?

      !Permissions.same_executability?(entry.mode, held)
    end

    # The report's access-time slot, which `-U` fills.
    #
    # A directory has no access time on the wire and a symlink's is never
    # reported, which is the reference's own pair of tests: a link carries one
    # and this side stamps it, but rsync's generator only ever sets
    # `ITEM_REPORT_ATIME` for a name that is neither. So a link whose stamp this
    # run puts right earns no line, exactly as it does there.
    private def atime_moved?(entry : FileEntry, path : String) : Bool
      return false unless @options.preserve_atimes?
      return false if entry.directory? || entry.symlink?

      Timestamps.atime(path, follow: false) != entry.atime
    rescue File::Error
      true
    end

    # The report's ACL slot: whether the sink's own `system.posix_acl_access`
    # and `_default` bytes are what this run would write.
    #
    # The two are compared as the kernel blobs they would become rather than as
    # the ACLs they were described by, because only one of those is a fair
    # comparison: what the sender listed is stripped down to what the mode
    # cannot say, and the mode is what fills it back in on both ends (see
    # `Acls.strip`). Compared entry by entry instead, every file that merely
    # repeats its mode would be reported as an ACL change.
    #
    # The mode matters for the transfer root alone: its mode stays the sink's
    # own, so that is the mode the ACL is completed from, which is what
    # `Receiver#apply_one_directory` does. A link has no ACL of its own and
    # carries none, so it never reports one.
    private def acl_moved?(entry : FileEntry, path : String,
                           stat : File::Info) : Bool
      return false unless @options.acls
      return false if entry.symlink?

      return stored_acl_moved?(entry, path) if @options.fake_super

      mode = if entry.name == "."
               @opened_dirs[entry.name]? ||
                 (Permissions.mode_of(stat) & 0o7777_u32)
             else
               entry.mode
             end
      return true if Acls.blob(held_acl(path), mode, false) !=
                       Acls.blob(entry.access_acl || Acl.empty, mode, false)
      return false unless entry.directory?

      # A directory's default ACL is the attribute a sender with none removes,
      # so an empty one here is not "nothing to do": it is a change whenever
      # the sink holds a default ACL at all.
      Acls.blob(held_acl(path, default: true), mode, true) !=
        Acls.blob(entry.default_acl || Acl.empty, mode, true)
    end

    # The same question for a `--fake-super` sink, which keeps the ACL in an
    # attribute: what the report asks is whether the stored blob this run would
    # write is the one the sink holds. Completed from the mode, the two would
    # compare equal as kernel blobs and still be rewritten, because a stored ACL
    # is completed from the sender's mode rather than the sink's (see
    # `Receiver#apply_acls`).
    private def stored_acl_moved?(entry : FileEntry, path : String) : Bool
      return true unless Acls.stored_same?(held_acl(path),
                           entry.access_acl || Acl.empty, entry.mode)
      return false unless entry.directory?

      !Acls.stored_same?(held_acl(path, default: true),
        entry.default_acl || Acl.empty, entry.mode, default: true)
    end

    # What the sink holds for one of the two attributes, as an ACL with nothing
    # in it when the name carries none. Under `--fake-super` that is the stored
    # blob, because the kernel's own name is not what a fake-super sender would
    # read back.
    private def held_acl(path : String, default : Bool = false) : Acl
      (if @options.fake_super
        Acls.read_stored(path, default: default)
      else
        Acls.fetch_path(path, default: default)
      end) || Acl.empty
    end

    # The report's extended-attribute slot: a name the peer sent that this side
    # may write and the sink does not already hold, or a name the sink holds
    # that the peer did not send and this side may remove. Those are the two
    # things `Xattrs.apply_path` acts on, and the namespace rules are its own,
    # so a `system.*` name nothing here may take away is not reported as a
    # change this run makes.
    #
    # The comparison is by value rather than by structure: a name the list
    # could only describe by its digest is the same attribute as the bytes the
    # sink holds, so a long value that did not change is not reported as one
    # that did.
    private def xattr_moved?(entry : FileEntry, path : String) : Bool
      return false unless @options.carries_attributes?

      policy = xattr_policy
      held = Xattrs.collect(path)
      sent = entry.xattrs.select { |item| policy.manages?(item.name) }
      return true unless sent.all? { |item| Xattrs.holds?(held, item) }

      held.any? do |item|
        policy.removable?(item.name) && !Xattrs.holds?(sent, item)
      end
    end

    # Whether the link at `path` has to be made again to name the sender's
    # target, which is the same question `prepare_links` asks before it writes.
    #
    # A `--fake-super` sink holds a link as a regular file whose content is the
    # target, so a name that is not a symlink is not a missing link there: the
    # stored stat says what the placeholder stands for, and reading the name's
    # own kind instead reported `cL` on every run of a sink that already held
    # the link (measured: stock rsync 3.5.0 prints nothing).
    private def link_moved?(path : String, entry : FileEntry) : Bool
      return link_placeholder_moved?(path, entry) if @options.fake_super

      return true unless File.symlink?(path)

      File.readlink(path) != entry.link
    rescue File::Error
      true
    end

    private def link_placeholder_moved?(path : String, entry : FileEntry) : Bool
      stored = stored_stat(path)
      return true unless stored
      return true unless (stored.mode & FileEntry::FORMAT_MASK) == FileEntry::FORMAT_LINK

      Xattrs.placeholder_link(path) != entry.link
    rescue File::Error
      true
    end
  end
end
