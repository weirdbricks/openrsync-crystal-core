# Copyright (c) Kristaps Dzonsons <kristaps@bsd.lv>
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
  # The chunked file list a sending side writes: incremental recursion's
  # writing half, ported from the chunk handling of rsync's `flist.c`
  # (`send_file_list()`, `send_extra_file_list()`, `send1extra()` and
  # `add_dirs_to_tree()`).
  #
  # A single list is written before any data moves. A chunked one is not: the
  # first chunk is what the command-line arguments name, and every later chunk
  # is one directory the walk has listed, introduced by
  # `Wire::NDX_FLIST_OFFSET - dir_ndx` and closed by its own end-of-list marker.
  # `Wire::NDX_FLIST_EOF` says the walk has no more.
  #
  # Four things differ from a single list and are easy to get wrong:
  #
  # * **One index space, with a gap between chunks.** The first chunk starts at
  #   1 and each chunk starts one past where the previous one ended (rsync's
  #   `flist_new()`), so one index between two chunks names no entry of the
  #   later one: it names the directory whose contents that chunk carries
  #   (`flist_for_ndx()`), which is the one entry a chunk does not contain.
  # * **The index is a position in the *sorted* chunk**, because both sides sort
  #   a chunk the moment it is complete. The order the entries were written in
  #   is only good for the hard-link numbering, which is why a chunk keeps it.
  # * **The directory list is the chunks concatenated**, each chunk's
  #   directories sorted inside it, which is how the peer numbers the same list
  #   (`FileChunks#sort_directories`). A marker names a position in it.
  # * **A hard-link group is numbered by arrival.** The wire index of a group's
  #   first entry is the one it had when it was written, not where it sorts, so
  #   a group that begins in one chunk can be continued in another.
  #
  # The writer holds everything a chunked transfer shares: the entries of every
  # chunk written so far (a request may name any of them), the directory list,
  # the hard-link groups and the attribute caches. It writes bytes and counts
  # them; which directory to walk next and when to write it is the sender's
  # decision.
  class FlistWriter
    # How many entries the writer keeps unretired before it stops writing
    # chunks and waits for the receiver. rsync's `MIN_FILECNT_LOOKAHEAD`: the
    # walk stays this far ahead of the transfer, which is what lets one
    # directory's files be sent while the next directory is still being read.
    MIN_FILECNT_LOOKAHEAD = 1000

    # One chunk: the directory whose contents it holds, the entries it holds,
    # and where they sit in the transfer's one index space.
    class Chunk
      # The directory this chunk's contents came from, or nil for the first
      # chunk, which belongs to no directory and is introduced by no marker.
      getter parent : LocalTree::Node?

      # The wire index the chunk's first entry takes.
      getter ndx_start : Int32

      # The chunk's entries, in the order they were written, sorted into the
      # order their wire indexes number them by #sort!.
      getter nodes : Array(LocalTree::Node)

      # The position of the chunk's parent in the transfer's directory list,
      # or nil while the chunk's own directories have not been added to it.
      property dir_ndx : Int32?

      # How many entries the chunks before this one held together, which is
      # what says how far ahead of the receiver the walk is.
      getter entries_before : Int32

      # Whether the receiving side has finished with this chunk.
      property? retired : Bool

      def initialize(@parent : LocalTree::Node?, @ndx_start : Int32,
                     @nodes : Array(LocalTree::Node), @dir_ndx : Int32?,
                     @entries_before : Int32)
        @retired = false
      end

      # How many entries the chunk holds.
      def size : Int32
        @nodes.size
      end

      # The wire index of the chunk's last entry, or one below #ndx_start while
      # the chunk is empty.
      def last_index : Int32
        @ndx_start + @nodes.size - 1
      end

      # The entry a wire index names, or nil when the index is this chunk's
      # parent slot and the chunk has no parent.
      def node_at(index : Int32) : LocalTree::Node?
        return @parent if index == @ndx_start - 1

        offset = index - @ndx_start
        offset >= 0 && offset < @nodes.size ? @nodes[offset] : nil
      end

      # Puts the chunk's entries in the order their wire indexes name them, and
      # numbers them: the position in the *sorted* chunk, which is what both
      # sides agree on the moment the chunk is complete.
      def sort!(protocol : Int32) : Nil
        @nodes.sort! { |a, b| FileList.compare_entries(a.entry, b.entry, protocol) }
        @nodes.each_with_index { |node, offset| node.entry.wire_index = @ndx_start + offset }
      end
    end

    # The stream the chunks go out on.
    getter wire : Wire

    # Every chunk written so far, in the order they were written.
    getter chunks : Array(Chunk)

    # Every directory the chunks have carried, in the order the peer numbers
    # them: each chunk's directories, sorted inside that chunk.
    getter directories : Array(LocalTree::Node)

    # Whether the walk's end has been written (`Wire::NDX_FLIST_EOF`).
    getter? eof : Bool

    @options : FileList::Options
    @protocol : Int32
    @state : FileList::ChunkState
    @dir_indices : Hash(String, Int32)
    @written : Int32
    @consumed : Int32
    # The position of the first chunk the receiving side has not retired.
    # Retirement is oldest-first, so everything before it is retired and
    # everything at or after it is not: #pending? and #retire_oldest read
    # this cursor instead of scanning every chunk written so far, which
    # made a run with one chunk per directory quadratic in the directory
    # count.
    @first_unretired : Int32

    def initialize(@wire : Wire, @options : FileList::Options, @protocol : Int32)
      @chunks = [] of Chunk
      @directories = [] of LocalTree::Node
      @state = FileList::ChunkState.new
      @dir_indices = Hash(String, Int32).new
      @written = 0
      @consumed = 0
      @first_unretired = 0
      @eof = false
    end

    # How many chunks have been written.
    def count : Int32
      @chunks.size
    end

    # How many entries have been written.
    def written : Int32
      @written
    end

    # How many entries sit in chunks the receiving side has not reached yet,
    # which is what the lookahead is measured in.
    def ahead : Int32
      @written - @consumed
    end

    # Whether a chunk the receiving side has not retired is still held.
    def pending? : Bool
      @first_unretired < @chunks.size
    end

    # The wire index the next chunk's first entry will take: one past where the
    # last chunk ended, which leaves the gap that names a chunk's parent.
    def next_ndx_start : Int32
      last = @chunks.last?
      last ? last.last_index + 2 : 1
    end

    # Writes one chunk: the marker that introduces it when it belongs to a
    # directory, its entries, and the word that closes it.
    #
    # *parent* is the directory the entries came from, whose entry travelled in
    # an earlier chunk; nil makes this the first chunk, which no marker
    # introduces. *io_error* is the reference's `IOERR_*` bitmask, which rides
    # in the chunk's closing word.
    def write(entries : Array(LocalTree::Node), parent : LocalTree::Node?,
              io_error : Int32 = 0) : Chunk
      ndx_start = next_ndx_start
      first = @chunks.empty?
      chunk = Chunk.new(parent, ndx_start, entries, nil, @written)
      @wire.coalesced_writes do
        # A chunk after the first is introduced by the directory it belongs to.
        # The first one is not: the receiving side starts on it, and the
        # directory its contents came from is that chunk's parent slot (or, when
        # the walk began somewhere else, nothing at all).
        if parent && !first
          @wire.write_ndx(Wire::NDX_FLIST_OFFSET - directory_index(parent), @protocol)
        end

        FileList.write_chunk(@wire, @options, entries.map(&.entry), ndx_start,
          @state, io_error)
      end
      chunk.sort!(@protocol)
      add_directories(chunk)
      chunk.dir_ndx = parent.try { |node| @dir_indices[node.entry.name]? }

      @chunks << chunk
      @written += chunk.size
      # The first chunk is what the receiver starts on, so the walk is not
      # ahead of it because of anything the chunk holds.
      consume(chunk) if first
      chunk
    end

    # Records that the walk has no more directories, which is what
    # `Wire::NDX_FLIST_EOF` says wherever an index would have been. It goes out
    # once, right after the last chunk.
    def eof! : Nil
      return if @eof

      @wire.write_ndx(Wire::NDX_FLIST_EOF, @protocol)
      @eof = true
    end

    # Retires the oldest chunk the receiving side has not finished with, which
    # is what one of its end-of-phase markers says. Reports whether there was
    # one: the caller answers the marker and moves the phase on only when this
    # was the last chunk.
    def retire_oldest : Bool
      return false unless pending?

      chunk = @chunks[@first_unretired]
      chunk.retired = true
      @first_unretired += 1
      consume(chunk)
      # The receiving side starts the next chunk as soon as it retires one, so
      # that chunk is reached too. Without this a large chunk the receiver has
      # only begun holds the lookahead full, and the next directory's list is
      # held back while the receiver waits for it (stock sends it straight after
      # the marker; measured: a directory of 1100 up-to-date files, followed by
      # two more directories).
      consume(@chunks[@first_unretired]) if @first_unretired < @chunks.size
      true
    end

    # Records that the receiving side has reached the chunk *index* names, which
    # a request says even before the marker that retires that chunk arrives.
    # Nothing about the transfer changes: it is the lookahead's business, since
    # a chunk the receiver is already asking from is not one the walk is ahead
    # of.
    def note_served(index : Int32) : Nil
      chunk = find_chunk(index)
      consume(chunk) if chunk
    end

    # The entry a wire index names, or nil when nothing sits there. The index
    # one below a chunk's start names the directory the chunk's contents came
    # from, which is the only entry a chunk does not hold itself; a request for
    # it is how the receiving side asks about that directory.
    def node_at(index : Int32) : LocalTree::Node?
      return if index < 0

      find_chunk(index).try(&.node_at(index))
    end

    # How many entries the list holds before the one a wire index names. The two
    # differ because every chunk leaves a gap in the wire indexes.
    def position_of(index : Int32) : Int32
      chunk = find_chunk(index)
      chunk ? Math.max(chunk.entries_before + index - chunk.ndx_start, 0) : 0
    end

    # The chunk a wire index belongs to, of the ones written so far. A binary
    # search, because a transfer has a chunk per directory.
    private def find_chunk(index : Int32) : Chunk?
      low = 0
      high = @chunks.size - 1
      while low <= high
        mid = (low + high) // 2
        chunk = @chunks[mid]
        if chunk.ndx_start - 1 > index
          high = mid - 1
        elsif chunk.last_index < index
          low = mid + 1
        else
          return chunk
        end
      end

      nil
    end

    # Moves the watermark the lookahead is measured from past *chunk*, without
    # ever moving it back: a chunk the receiver has asked from may be retired
    # later, and the other order would lose the progress it already made.
    private def consume(chunk : Chunk) : Nil
      reached = chunk.entries_before + chunk.size
      @consumed = reached if reached > @consumed
    end

    # Adds the chunk's directories to the transfer's directory list, which is
    # the order the peer numbers them in: within a chunk they are sorted, and a
    # later chunk's directories come after every earlier chunk's.
    private def add_directories(chunk : Chunk) : Nil
      chunk.nodes.each do |node|
        next unless node.entry.directory?

        @dir_indices[node.entry.name] = @directories.size
        @directories << node
      end
    end

    # The position of a directory in the transfer's directory list. A directory
    # whose entry has not been written yet cannot be named by a marker, which
    # would mean the walk went into a directory before listing it.
    private def directory_index(node : LocalTree::Node) : Int32
      @dir_indices[node.entry.name]? || raise Error.new(
        "#{node.entry.name}: a chunk names a directory that was never listed")
    end
  end
end
