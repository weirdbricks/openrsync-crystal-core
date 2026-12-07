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
    # Prints the `-i` line for every entry the sink does not already hold as
    # the sender described it, comparing the state before anything is written.
    # The sending side of a push has no such state to compare, so it has
    # nothing to itemize.
    private def report_items(list : FileList, links : HardLinks?) : Nil
      io = @itemize_io
      return unless io

      list.entries.each do |entry|
        next if entry.directory? && entry.name == "."
        # A special entry this side cannot make is not reported as made.
        next if skipped_special?(entry)

        path = path_for(entry)
        stat = File.info?(path, follow_symlinks: false)
        # A follower of a hard-link group has no data of its own to move: the
        # name is linked to its leader at the end, which is what `h` says.
        follower = links.try(&.follows?(entry.name)) || false
        moved = entry.regular? && !follower &&
                verdict(entry, stat, digest_readable?(entry)).transfer?
        flags = item_flags(entry, stat, moved, path, follower)
        next unless flags.changed?(entry.mode)

        io.puts "#{flags.render(entry.mode)} #{entry.name}#{entry.directory? ? "/" : ""}"
      end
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
    private def item_flags(entry : FileEntry, stat : File::Info?, moved : Bool,
                           path : String, follower : Bool) : Itemized
      times = @options.preserve_times
      if stat.nil?
        # A new file came from the peer, so it is a transfer; a new directory
        # or link was made here, so it is a local change.
        return Itemized.new(new_file: true, transfer: moved, local_change: !moved,
          hard_link: follower, preserving_times: times)
      end

      Itemized.new(
        hard_link: follower,
        local_change: !follower && entry.symlink? && link_moved?(path, entry),
        transfer: moved,
        checksum: moved && @options.checksum,
        size: entry.regular? && stat.size != entry.size,
        time: mtime_of(stat) != entry.mtime,
        perms: @options.preserve_perms &&
               (entry.mode & 0o7777).to_i != stat.permissions.value.to_i,
        owner: @options.preserve_uids && stat.owner_id.to_u32 != entry.uid,
        group: @options.preserve_gids && stat.group_id.to_u32 != entry.gid,
        preserving_times: times,
      )
    end

    # Whether the link at `path` has to be replaced to name the sender's
    # target.
    private def link_moved?(path : String, entry : FileEntry) : Bool
      return true unless File.symlink?(path)

      File.readlink(path) != entry.link
    rescue File::Error
      true
    end
  end
end
