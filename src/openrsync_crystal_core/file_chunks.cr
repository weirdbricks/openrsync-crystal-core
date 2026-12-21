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
  # The file list of an incremental-recursion pull, read one chunk at a time,
  # ported from the chunk handling of rsync's `flist.c` (`recv_file_list()` and
  # `recv_additional_file_list()`) and `rsync.c` (`read_ndx_and_attrs()`).
  #
  # A single list is written before any data moves. A list that is read in
  # chunks is not: the first chunk is what the sending walk produced for the
  # command-line arguments, and every directory below it arrives later, in the
  # middle of the transfer, introduced by `Wire::NDX_FLIST_OFFSET - dir_ndx` and
  # ending with its own end-of-list marker. The walk says it has no more chunks
  # with `Wire::NDX_FLIST_EOF`.
  #
  # Three things differ from a single list and are easy to get wrong:
  #
  # * There are no id lists. Each entry carries its owners' names inline
  #   (`FileList::USER_NAME_FOLLOWS` and `FileList::GROUP_NAME_FOLLOWS`)
  #   instead, right after the ids.
  # * The wire index is *arrival* order, one growing space shared by every
  #   chunk, and it is not contiguous: each chunk starts one past where the
  #   previous one ended, as rsync's `flist_new()` computes it. The first
  #   chunk starts at 1.
  # * The repeats a list shares — the previous name, the previous entry, the
  #   device halves, the ACL and attribute caches — live for the whole session
  #   rather than for one chunk: rsync keeps them in statics that nothing
  #   resets between chunks.
  #
  # A name a chunk writes twice is one entry named twice, and the reference
  # folds the repeat away (`flist.c`, `flist_sort_and_clean()`): the copy that
  # arrived first keeps the name and the other is emptied. #fold does the same,
  # and the emptied copy keeps its place in the index space, because that is
  # what a request and a hard-link reference are numbered by.
  class FileChunks
    include LeaderLookup

    # Most entries the chunks of one transfer may hold together. A chunk has no
    # length on the wire either, so nothing but a ceiling here bounds how long
    # a hostile peer can keep a reader appending. It is four times what a
    # single list may carry, since a large tree is exactly the transfer that
    # arrives in chunks.
    MAX_ENTRIES = 1 << 22

    # Most bytes of pathnames the chunks of one transfer may hold together,
    # four times the ceiling of a single list.
    MAX_NAME_BYTES = 1 << 28

    # One chunk: the entries it turned out to hold, where they sit in the one
    # list the transfer accumulates, and the directory they belong to.
    class Chunk
      # The wire index of the chunk's directory, or nil for the first chunk,
      # which belongs to no directory (the sender names it -1).
      getter parent : Int32?

      # The wire index the chunk's first entry takes.
      getter ndx_start : Int32

      # The position of the chunk's first entry in the accumulated list.
      getter first : Int32

      # How many entries the chunk holds, a copy a fold emptied included: this
      # is the count the peer numbered the chunk by, so the chunk after it
      # starts where the peer said it does.
      property count : Int32

      # The chunk's entries in the order they arrived, which is the order their
      # hard-link references number them in. #sort_chunk reorders the chunk in
      # the accumulated list, so this is the only record of that order left. A
      # slot a fold emptied names the entry that survived in its place, since a
      # reference numbered there means the copy that kept the name.
      getter arrival : Array(FileEntry)

      # The wire index of a copy a fold emptied, and the entry that answers for
      # it: a peer that names the emptied index — a request for it, or a
      # hard-link group whose first entry was the repeat — means the copy that
      # survived.
      getter folded : Hash(Int32, FileEntry)

      # Every drop a fold made, as the copy that was emptied and the entry it
      # left holding the name. #sort_chunk resolves these into #folded, since a
      # wire index only exists once the chunk has been sorted.
      getter drops : Array(Tuple(FileEntry, FileEntry))

      def initialize(@parent : Int32?, @ndx_start : Int32, @first : Int32,
                     @count : Int32 = 0)
        @arrival = [] of FileEntry
        @folded = Hash(Int32, FileEntry).new
        @drops = [] of Tuple(FileEntry, FileEntry)
      end

      # The entry that answers for a wire index a fold emptied, or nil when the
      # index names a copy that is still in the list.
      def folded_at(index : Int32) : FileEntry?
        @folded[index]?
      end

      # The entry a hard-link reference to this chunk names, or nil when the
      # index is not one of its arrival positions.
      def arrival_at(index : Int32) : FileEntry?
        offset = index - @ndx_start
        offset >= 0 && offset < @arrival.size ? @arrival[offset] : nil
      end

      # The wire index of the chunk's last entry, or one below #ndx_start while
      # the chunk is empty.
      def last_index : Int32
        @ndx_start + @count - 1
      end

      # Whether a wire index names an entry of this chunk.
      def covers?(index : Int32) : Bool
        !@count.zero? && index >= @ndx_start && index <= last_index
      end

      # The position of an entry of this chunk in the accumulated list.
      def position(index : Int32) : Int32
        @first + (index - @ndx_start)
      end
    end

    # Every entry read so far, in arrival order, which is the order the wire
    # indexes name them in.
    getter entries : Array(FileEntry)

    # Every directory read so far, in arrival order. A chunk marker names one of
    # these by its position here, which is how the sender numbers its own
    # directory list (`stats.num_dirs`).
    getter directories : Array(FileEntry)

    # The chunks read so far, in arrival order.
    getter chunks : Array(Chunk)

    # Whether the sender has said it has no more chunks.
    getter? eof : Bool

    # What the peer may name (`RequestedNames`), asked of each entry as it is
    # read, so that no chunk — the first or one that arrives in the middle of an
    # exchange — is ever acted on before it has been held to it. Nil asks
    # nothing.
    property requested : RequestedNames?

    # The list the chunks accumulate into: the one a caller walks, and the one
    # `FileEntry#wire_index` names positions in.
    getter list : FileList

    # The repeats a whole list shares, kept for the whole session.
    @state : FileList::ListState

    # One attribute-set cache and one ACL cache for the whole session, for the
    # reason the class note gives.
    @xattrs : Xattrs::Cache
    @acls : FileList::AclCaches

    # The entry that holds each name read so far, which is the copy that
    # survived when a chunk wrote the name twice. One map rather than a set and
    # a lookup beside it: the strings are shared with the entries, so this is
    # the table a membership set would need anyway.
    @names : Hash(String, FileEntry)
    @name_bytes : Int32
    @chunked_dirs : Set(Int32)
    @next_ndx : Int32
    @last_index : Int32
    @current : Chunk?
    @options : FileList::Options
    @max_entries : Int32
    @max_name_bytes : Int32

    # *max_entries* and *max_name_bytes* are the most the chunks of this
    # transfer may hold together; they are the class ceilings unless a caller
    # says otherwise, which is how a spec proves the refusal without building a
    # tree of four million names.
    def initialize(@options : FileList::Options, @max_entries : Int32 = MAX_ENTRIES,
                   @max_name_bytes : Int32 = MAX_NAME_BYTES)
      @list = FileList.new
      @entries = @list.entries
      @directories = [] of FileEntry
      @chunks = [] of Chunk
      @state = FileList::ListState.new
      @xattrs = Xattrs::Cache.new
      @acls = FileList::AclCaches.new
      @names = Hash(String, FileEntry).new
      @name_bytes = 0
      @chunked_dirs = Set(Int32).new
      @next_ndx = 1
      @last_index = -1
      @current = nil
      @eof = false
      @requested = nil
    end

    # Reads the entries of one chunk up to its own end-of-list marker and
    # records it as #chunks grew by one.
    #
    # *parent* is the directory-list index of the chunk's directory, or nil
    # for the first chunk, which belongs to no directory.
    def read_chunk(wire : Wire, parent : Int32? = nil) : Chunk
      chunk = Chunk.new(parent, @next_ndx, @entries.size)
      directory = chunk_directory(chunk)
      dirs_from = @directories.size
      @current = chunk
      begin
        loop do
          flag = FileList.read_flag(wire, @options)
          break if end_of_chunk?(wire, flag)

          read_one(wire, flag, chunk, directory)
        end
      ensure
        @current = nil
      end

      sort_chunk(chunk, dirs_from)
      @next_ndx = chunk.ndx_start + chunk.count + 1
      @chunks << chunk
      chunk
    end

    # The directory a chunk's entries have to sit in, as the name the receiving
    # side compares each entry's parent against (`flist.c`, `recv_file_list()`).
    # The first chunk belongs to the transfer root, which is the empty name; a
    # marked chunk belongs to the directory its marker named.
    private def chunk_directory(chunk : Chunk) : String
      parent = chunk.parent
      return "" unless parent

      directory = @directories[parent]?
      unless directory
        raise ProtocolError.new(
          "file-list chunk names directory #{parent}, but this side has read " \
          "#{@directories.size}")
      end
      clean_name(directory.name)
    end

    # Cleans a pathname the way `clean_fname()` does in the reference before
    # its parent is compared: no trailing slash, no leading or interior `.`
    # component, and a name that cleans away becomes `.`. The names validation
    # has already refused doubled slashes, leading slashes and backtracking.
    private def clean_name(name : String) : String
      parts = name.split('/')
      kept = [] of String
      parts.each_with_index do |part, index|
        next if part.empty?
        next if part == "." && index != parts.size - 1

        kept << part
      end
      kept.empty? ? "." : kept.join('/')
    end

    # The directory an entry sits in, or the empty string when it sits in the
    # transfer root. The comparison mirrors the reference's `file->dirname`
    # against the chunk's directory name.
    private def entry_parent(name : String) : String
      cleaned = clean_name(name)
      if slash = cleaned.rindex('/')
        cleaned[0, slash]
      else
        ""
      end
    end

    # Refuses an entry whose parent is not the directory the chunk belongs to,
    # which is the check every receiving side makes (`flist.c`, "ABORTING due
    # to invalid path from sender"). Without it a peer could put `b/x` in the
    # chunk of `a`, and per-chunk accounting and delete-during would act on it
    # as though it belonged to a directory it does not.
    private def check_in_chunk_directory!(entry : FileEntry, directory : String) : Nil
      sits = entry_parent(entry.name)
      return if sits == directory

      raise ProtocolError.new(
        "invalid path from sender: #{entry.name} sits in " \
        "#{sits.empty? ? "the transfer root" : sits}, not in " \
        "#{directory.empty? ? "the transfer root" : directory}")
    end

    # Puts a chunk's entries in the order their wire indexes name them, and
    # numbers them.
    #
    # The order is the *sorted* order of the chunk, not the order the sending
    # walk found the names in: both sides sort a chunk the moment it is
    # complete (`flist_sort_and_clean()`), and from then on an entry's index is
    # its position in that sorted chunk. A chunk whose names happened to arrive
    # in sorted order looks the same either way, which is why a transfer of one
    # file per directory never shows the difference.
    #
    # The directories are sorted inside the chunk too, and for the same reason:
    # the sender's directory list is the chunks one after another, each sorted
    # within itself, so a chunk marker names a position in that list.
    private def sort_chunk(chunk : Chunk, dirs_from : Int32) : Nil
      return if chunk.count.zero?

      ordered = @entries[chunk.first, chunk.count]
      ordered.sort! { |a, b| FileList.compare_entries(a, b, @options.protocol) }
      ordered.each_with_index do |entry, offset|
        entry.wire_index = chunk.ndx_start + offset
        @entries[chunk.first + offset] = entry
      end
      chunk.drops.each do |emptied, survivor|
        chunk.folded[emptied.wire_index] = survivor
      end
      sort_directories(dirs_from)
    end

    # Sorts the directories one chunk added, without disturbing the ones the
    # chunks before it contributed.
    private def sort_directories(from : Int32) : Nil
      count = @directories.size - from
      return if count < 2

      ordered = @directories[from, count]
      ordered.sort! { |a, b| FileList.compare_entries(a, b, @options.protocol) }
      count.times { |offset| @directories[from + offset] = ordered[offset] }
    end

    # Reads the chunk a marker named, after checking that the marker names a
    # directory this side has read and that the directory has not already had
    # its one chunk. A marker naming nothing, a marker naming a directory a fold
    # emptied, or a second chunk for the same directory, is a peer rewriting
    # history rather than walking a tree.
    def read_marked_chunk(wire : Wire, index : Int32) : Chunk
      unless Wire.flist_chunk?(index)
        raise ProtocolError.new(
          "peer sent the index #{index} where a file-list chunk was expected")
      end

      dir = Wire.flist_dir(index)
      unless dir >= 0 && dir < @directories.size
        raise ProtocolError.new(
          "file-list chunk names directory #{dir}, but this side has read " \
          "#{@directories.size}")
      end
      if (directory = @directories[dir]).folded?
        raise ProtocolError.new(
          "file-list chunk names the directory #{directory.name}, which is a " \
          "repeat of one this side already holds")
      end
      unless @chunked_dirs.add?(dir)
        raise ProtocolError.new("second file-list chunk for directory #{dir}")
      end

      read_chunk(wire, dir)
    end

    # What rsync does when the very first chunk holds exactly one entry: the
    # generator has nothing to walk yet, so the receiver reads one more message
    # to see whether the walk carries on. Returns the chunk it read, or nil when
    # the walk ended instead.
    def read_extra(wire : Wire) : Chunk?
      return if @eof

      index = wire.read_ndx(@options.protocol)
      case index
      when Wire::NDX_FLIST_EOF
        @eof = true
        nil
      when Wire::NDX_DONE
        raise ProtocolError.new("the sending walk stopped before its first chunk")
      else
        read_marked_chunk(wire, index)
      end
    end

    # Records that the sending walk has no more chunks, which is what
    # `Wire::NDX_FLIST_EOF` says wherever an index would have been.
    def eof! : Nil
      @eof = true
    end

    # Whether this flag word closes the chunk, and the I/O error count that
    # comes with it when the marker says so. A chunk ends with the same word a
    # single list does: a zero, or an error report under the safe end-of-list
    # marker.
    private def end_of_chunk?(wire : Wire, flag : UInt32) : Bool
      if @options.varint_flags
        return false unless flag.zero?

        record_io_error(wire.read_varint)
        return true
      end
      if @options.protocol >= 30 && @options.safe_end_of_list? &&
         flag == (FileList::EXTENDED_FLAGS | FileList::IO_ERROR_ENDLIST)
        record_io_error(wire.read_varint)
        return true
      end

      flag.zero?
    end

    # Reads one entry into the list, holding it to the ceilings the whole
    # transfer shares and folding it away when the chunk already names it.
    private def read_one(wire : Wire, flag : UInt32, chunk : Chunk,
                         directory : String) : Nil
      entry = FileList.read_entry(wire, flag, @state, @options, self, @xattrs, @acls)
      @requested.try(&.check!(entry))
      check_in_chunk_directory!(entry, directory)
      entry.wire_index = chunk.ndx_start + chunk.count

      @name_bytes += entry.name.bytesize
      check_limits!

      @entries << entry
      chunk.arrival << entry
      chunk.count += 1
      @last_index = entry.wire_index
      @directories << entry if entry.directory?

      if @names.has_key?(entry.name)
        fold(chunk, entry)
      else
        @names[entry.name] = entry
      end
      @state.previous = entry
    end

    # Folds a second copy of a name the chunk already holds into the copy that
    # is already there, which is what stock rsync's `flist_sort_and_clean()`
    # does with one name written twice: one of the two keeps the name and the
    # other is emptied, so the sink is told about one entry and not two.
    #
    # The copy that arrived first keeps the name, because that is the one rsync's
    # sort leaves where it was. Two directories fold with the marks of both: a
    # name the command line gave is one the transfer has content for, whichever
    # order the two copies were written in. The emptied copy keeps its place in
    # the chunk — the index space is the one the peer numbered, and
    # `FileEntry#folded?` is what keeps every step that writes, dresses or
    # deletes a name away from it.
    #
    # Two shapes stay refusals. A repeat of an entry of an *earlier* chunk names
    # a walk this side has already written, and no stock sender splits one name
    # over two chunks. A repeat that changes what the name is — a directory
    # where the first copy is a file, or the other way round — would let a peer
    # change what a name holds while naming it twice; stock keeps the directory
    # there (measured: `rsync -a -R link link/sub/f`, where `link` is a symlink
    # named outright and implied as a parent, leaves a directory), and this side
    # refuses instead.
    private def fold(chunk : Chunk, entry : FileEntry) : Nil
      survivor = @names[entry.name]?
      # A chunk's indexes all sit above the ones before it, so an entry whose
      # index is below this chunk's first is one an earlier chunk named: that
      # walk has already been written and cannot be taken back.
      if survivor.nil? || survivor.wire_index < chunk.ndx_start
        raise ProtocolError.new("duplicate pathname #{entry.name}")
      end

      if survivor.directory? != entry.directory?
        raise ProtocolError.new(
          "#{entry.name}: the peer named one path twice, once as a directory " \
          "and once as something else")
      end

      entry.folded = true
      survivor.top_level = true if entry.top_level?
      # A name the command line gave is one the transfer has content for, so
      # the merged copy is never left implied: measured, stock gives the sink
      # the source's mode and stamp for `-aR dir/file dir/` as well as for the
      # other order, and keeping the first copy's implied mark leaves the
      # reversed order's directory holding the sink's own attributes.
      survivor.implied_dir = false unless entry.implied_dir?
      # A hard-link reference numbered at the repeat's arrival position means
      # the copy that kept the name.
      chunk.arrival[chunk.count - 1] = survivor
      chunk.drops << {entry, survivor}
    end

    # Adds an I/O error count that closed a chunk to the transfer's own, which
    # is what rsync's `io_error |= err` collects across chunks.
    private def record_io_error(errors : Int32) : Nil
      @list.io_error |= errors
    end

    # Refuses a transfer that has grown past what a tree could need, in either
    # of the two ways it can grow: many short names, or a few long ones. Both
    # counters only ever move forward by one entry, so the check can sit after
    # the entry was read.
    private def check_limits! : Nil
      if @entries.size + 1 > @max_entries
        raise ProtocolError.new(
          "#{@entries.size + 1} entries is more than the #{@max_entries} an " \
          "incremental file list may carry")
      end
      return unless @name_bytes > @max_name_bytes

      raise ProtocolError.new(
        "#{@name_bytes} bytes of pathnames is more than the #{@max_name_bytes} " \
        "an incremental file list may carry")
    end

    # The entry a wire index names, or nil when nothing sits there. The chunk
    # being read is asked first, since it only joins #chunks once it ends.
    #
    # An index a fold emptied names the copy that kept the name: the entry that
    # sat there is one the peer wrote twice, and the copy it repeats is the one
    # the transfer is about.
    def entry_at(index : Int32) : FileEntry?
      return if index < 0 || index > @last_index

      found = if (current = @current) && index >= current.ndx_start
                current.covers?(index) ? current : nil
              else
                find_chunk(index)
              end
      return unless found

      found.folded_at(index) || @entries[found.position(index)]
    end

    # The entry a hard-link reference names, or nil when nothing sits there.
    #
    # A reference is numbered by where its group's first entry *arrived* in its
    # chunk, which is why the chunk keeps that order beside the sorted one:
    # stock rsync sends the index its own writer remembered, and both sides
    # remember the position they read and wrote the entry at. A chunk's arrival
    # positions and its wire indexes cover the same range, so the chunk that
    # holds the index is the one that holds the reference, and a slot a fold
    # emptied already names the copy that kept the name.
    def leader_at(index : Int32) : FileEntry?
      return if index < 0 || index > @last_index

      current = @current
      if current && index >= current.ndx_start
        return current.arrival_at(index)
      end

      find_chunk(index).try(&.arrival_at(index))
    end

    # The highest wire index read so far.
    def last_index : Int32
      @last_index
    end

    # The wire index of the chunk being read now. A reference below it names an
    # entry of an earlier chunk, which the peer sends in full rather than
    # abbreviated.
    def wire_base : Int32
      @current.try(&.ndx_start) || @next_ndx
    end

    # The chunk a wire index belongs to, of the ones that have ended. A binary
    # search, because a transfer can have a chunk per directory.
    private def find_chunk(index : Int32) : Chunk?
      low = 0
      high = @chunks.size - 1
      while low <= high
        mid = (low + high) // 2
        chunk = @chunks[mid]
        if index < chunk.ndx_start
          high = mid - 1
        elsif index > chunk.last_index
          low = mid + 1
        else
          return chunk
        end
      end

      nil
    end
  end
end
