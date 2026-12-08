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
  # How numeric ids are carried, as openrsync's `enum nidsmode`.
  enum NidsMode
    # Ids are transmitted with their names so the peer can remap them.
    Off = 0

    # Ids are numeric, but the peer is not told (no names are sent).
    Stealth = 1

    # Ids are numeric on both sides and no list is sent at all.
    Full = 2
  end

  # One entry of a transferred file list: the part of openrsync's `struct
  # flist` that travels on the wire.
  class FileEntry
    # Mask and values for the file type bits of #mode.
    FORMAT_MASK   = 0o170000_u32
    FORMAT_FILE   = 0o100000_u32
    FORMAT_DIR    = 0o040000_u32
    FORMAT_LINK   = 0o120000_u32
    FORMAT_CHAR   = 0o020000_u32
    FORMAT_BLOCK  = 0o060000_u32
    FORMAT_FIFO   = 0o010000_u32
    FORMAT_SOCKET = 0o140000_u32

    # Length of a whole-file checksum.
    DIGEST_SIZE = 16

    # Path as written on the wire, relative to the transfer root.
    property name : String

    # File length in bytes.
    property size : Int64

    # Modification time, seconds since the epoch.
    property mtime : UInt32

    # Nanoseconds of the modification time. Protocol 31 carries them as a
    # varint when they are not zero (`XMIT_MOD_NSEC`); below that the field is
    # always zero and nothing on the wire fills it.
    property mtime_nsec : UInt32

    # Permission and file type bits.
    property mode : UInt32

    # Owning user id.
    property uid : UInt32

    # Owning group id.
    property gid : UInt32

    # Device number, for character and block devices.
    property rdev : Int32

    # Symlink target, when the entry is a symlink.
    property link : String?

    # Device number of the containing filesystem, for hard links.
    property device : Int64

    # Inode number, for hard links.
    property inode : Int64

    # Whether this entry is a top-level argument rather than a child.
    property? top_level : Bool

    # Whole-file checksum, sent only with `checksum`.
    property digest : Bytes

    # How many names share this entry's inode, as the sending walk saw it. The
    # wire carries no such field; a sender at protocol 28 and above uses it to
    # decide whether the entry is hard-linked at all, and below that every
    # regular file carries its identity.
    property nlink : Int32 = 1

    # Whether the peer called this entry one of a hard-link group (the flag a
    # protocol 28 peer sets). Below that the bit has no room in the flag byte
    # and both sides derive the grouping from the options and the mode.
    property? hard_linked : Bool = false

    # Name of the entry a protocol-30 list sent this one by reference to, or
    # nil. From 30 a hard-link group is named by the wire index of its first
    # entry instead of by a device and inode pair, so the reader resolves the
    # index to the leader's name and copies the rest of the entry from it.
    property hard_link_leader : String? = nil

    # Whether the peer marked this directory as one it carries no content for,
    # which is how a protocol-30 sender says "this parent exists only because
    # a name reaches through it" (`--no-implied-dirs`). Such a directory is
    # created but keeps the sink's own attributes.
    property? implied_dir : Bool = false

    def initialize(
      @name : String,
      @size : Int64 = 0_i64,
      @mtime : UInt32 = 0_u32,
      @mtime_nsec : UInt32 = 0_u32,
      @mode : UInt32 = 0_u32,
      @uid : UInt32 = 0_u32,
      @gid : UInt32 = 0_u32,
      @rdev : Int32 = 0,
      @link : String? = nil,
      @device : Int64 = 0_i64,
      @inode : Int64 = 0_i64,
      @top_level : Bool = false,
      @digest : Bytes = Bytes.new(DIGEST_SIZE),
      @hard_linked : Bool = false,
      @nlink : Int32 = 1,
      @hard_link_leader : String? = nil,
      @implied_dir : Bool = false,
    )
    end

    def regular? : Bool
      format == FORMAT_FILE
    end

    def directory? : Bool
      format == FORMAT_DIR
    end

    def symlink? : Bool
      format == FORMAT_LINK
    end

    def block_device? : Bool
      format == FORMAT_BLOCK
    end

    def char_device? : Bool
      format == FORMAT_CHAR
    end

    def fifo? : Bool
      format == FORMAT_FIFO
    end

    def socket? : Bool
      format == FORMAT_SOCKET
    end

    private def format : UInt32
      @mode & FORMAT_MASK
    end
  end

  # The file list one side hands the other before any data moves, ported from
  # openrsync `flist_send()` and `flist_recv()`.
  #
  # Entries are sent one at a time, each prefixed by a flag word whose zero
  # value ends the list. The receiver validates every name as it arrives: the
  # peer is assumed hostile, so empty, absolute and backtracking paths are all
  # rejected.
  class FileList
    # Wire flags, part of the rsync protocol.
    TOP_LEVEL = 0x0001_u32
    MODE_SAME = 0x0002_u32
    # 0x04 says "the previous entry's device number" at protocol 27, where the
    # flag word is one byte, and "a second flag byte follows" from 28 on.
    RDEV_SAME      = 0x0004_u32
    EXTENDED_FLAGS = 0x0004_u32
    UID_SAME       = 0x0008_u32
    GID_SAME       = 0x0010_u32
    NAME_SAME      = 0x0020_u32
    NAME_LONG      = 0x0040_u32
    TIME_SAME      = 0x0080_u32
    # The high bits of the two-byte flag word: from protocol 28 a device's
    # major travels once per list, and a minor that fits a byte travels as one.
    RDEV_MAJOR_SAME = 0x0100_u32
    HARDLINKED      = 0x0200_u32
    DEV_SAME        = 0x0400_u32
    RDEV_MINOR_8    = 0x0800_u32
    # Protocol 30 reuses bits 8, 10 and 11. A directory with no content is
    # marked instead of left out, a hard-link group is named by the index of
    # its first entry (`HARDLINKED` alone marks a follower), and the same bit
    # as `HARDLINK_FIRST` turns the list's closing word into an I/O error
    # report.
    NO_CONTENT_DIR   = 0x0100_u32
    HARDLINK_FIRST   = 0x1000_u32
    IO_ERROR_ENDLIST = 0x1000_u32
    # Protocol 31 puts the nanoseconds of a modification time in a varint right
    # after its seconds, and spends this bit to say so.
    MOD_NSEC = 0x2000_u32

    # Longest path the receiver accepts.
    MAX_PATH = 4096

    # Largest nanosecond count a stamp can carry, rsync's `MAX_WIRE_NSEC`.
    MAX_NSEC = 999_999_999

    # Most entries one list may carry. A list has no length on the wire: the
    # peer sends entries until the terminating zero byte, so nothing but a
    # ceiling here bounds how long a hostile peer can keep a reader appending.
    # openrsync has no such bound; this one is far above any real transfer.
    MAX_ENTRIES = 1 << 20

    # Most bytes of names one list may carry altogether, which is what a peer
    # sending a few full-length names at a time runs into.
    MAX_NAME_BYTES = 1 << 26

    # Most identifiers one id list may carry. There is at most one per
    # distinct uid or gid, and the list ends the same unbounded way.
    MAX_IDENTS = 1 << 16

    # A user or group name sent alongside the numeric ids.
    record Ident, id : UInt32, name : String

    # What a transfer preserves. The sender and receiver must agree, since
    # these switch whole fields in and out of every entry. `protocol` is the
    # version the handshake settled on: from 28 the flag word grows a second
    # byte, a device numbers its two halves separately, only a genuinely
    # linked entry carries an identity and only a regular one a digest.
    record Options,
      preserve_uids : Bool = true,
      preserve_gids : Bool = true,
      preserve_links : Bool = true,
      devices : Bool = true,
      specials : Bool = true,
      hard_links : Bool = false,
      checksum : Bool = false,
      relative : Bool = false,
      numeric_ids : NidsMode = NidsMode::Off,
      protocol : Int32 = Session::DEFAULT_PROTOCOL,
      # Whether the list may close with the end-of-list marker that carries an
      # I/O error count (`CF_SAFE_FLIST`). It is a capability, not a version:
      # both sides must agree or the reader sees a closing word it cannot parse.
      safe_flist : Bool = false,
      # Whether the flag word is a byte-reduced integer (`CF_VARINT_FLIST_FLAGS`)
      # rather than one or two bytes. A side only sees this set when the other
      # asked for the negotiated strings with the `v` capability, and then every
      # flag in the list is written the varint way, including the zero that ends
      # it and the I/O error count that follows.
      varint_flags : Bool = false

    # What one direction of a list repeats from the entry before it: the
    # previous name, the previous entry, and the device numbers this side or
    # the peer has already been told. One lives for the length of a single
    # #write or .read.
    class ListState
      property last_name : String
      property previous : FileEntry?
      property last_major : Int32
      property last_dev : Int64

      def initialize(@last_name = "", @previous = nil, @last_major = 0,
                     @last_dev = 0_i64)
      end
    end

    # Entries in the order they are sent.
    getter entries : Array(FileEntry)

    # The `IOERR_*` bitmask a protocol-30 peer put in the word that closed the
    # list, or zero. Below 30 the same number arrives after the id lists; both
    # are recorded here so a caller reads one field whichever way it came.
    property io_error : Int32 = 0

    # User ids received with the list.
    getter uids : Array(Ident)

    # Group ids received with the list.
    getter gids : Array(Ident)

    def initialize(@entries : Array(FileEntry) = [] of FileEntry)
      @uids = [] of Ident
      @gids = [] of Ident
    end

    # Fills the id lists from the entries, so the peer can look the same
    # names up and use its own numbers. Only the default mode names ids:
    # `--numeric-ids` sends no list at all, and its stealth form sends the
    # numbers without their names, so neither has anything to look up. A side
    # that does not preserve uids or gids has no owner to name either.
    def resolve_idents(options : Options = Options.new) : Nil
      return unless options.numeric_ids.off?

      @uids = Idents.collect(@entries) if options.preserve_uids
      @gids = Idents.collect(@entries, is_gid: true) if options.preserve_gids
    end

    # Rewrites the owners of the received entries from the id lists, ported
    # from the tail of `flist_recv()`. Only the default mode remaps: with
    # `--numeric-ids` both sides already agree on the numbers, and its
    # stealth form never carried the names to remap with.
    def assign_idents(options : Options = Options.new) : Nil
      return unless options.numeric_ids.off?

      Idents.assign(@entries, @uids) if options.preserve_uids
      Idents.assign(@entries, @gids, is_gid: true) if options.preserve_gids
    end

    # Writes every entry, the word that closes the list and the id lists.
    #
    # `io_error` is the reference's `IOERR_*` bitmask for entries the sending
    # walk could not read. From protocol 30 with the safe end-of-list marker
    # (the `f` capability, and a rule from 31 on) it rides in the closing word.
    # Below 30 stock rsync reads it from a plain integer after the id lists,
    # which the caller writes because it belongs to the transfer's framing
    # rather than the list.
    def write(wire : Wire, options : Options = Options.new, io_error : Int32 = 0) : Nil
      state = ListState.new
      # From protocol 30 a hard-link group is named once, by the wire index of
      # its first entry, so the writer has to remember where each group began.
      groups = Hash({Int64, Int64}, Int32).new

      @entries.each_with_index do |entry, index|
        flagged = entry_flag(entry, state, options, groups, index)
        write_flag(wire, flagged.flag, entry, options)
        wire.write_varint30(entry.name.bytesize, options.protocol)
        wire.write_bytes(entry.name.to_slice)

        # A follower's entry stops at the reference: everything else about it
        # is the first entry's, which the reader copies.
        if leader = flagged.leader
          wire.write_varint(leader)
          next
        end

        wire.write_varlong30(entry.size, 3, options.protocol)
        if options.protocol >= 30
          wire.write_varlong(entry.mtime.to_i64, 4)
        else
          wire.write_uint(entry.mtime)
        end
        wire.write_varint(entry.mtime_nsec.to_i32) if (flagged.flag & MOD_NSEC) != 0
        wire.write_uint(entry.mode)
        FileList.write_owner(wire, entry.uid, options) if options.preserve_uids
        FileList.write_owner(wire, entry.gid, options) if options.preserve_gids
        write_rdev(wire, entry, flagged.flag, options)
        write_link(wire, entry, options) if entry.symlink? && options.preserve_links
        write_identity(wire, entry, flagged.flag, options)
        wire.write_bytes(entry.digest) if FileList.sends_digest?(entry, options)
      end

      FileList.write_close(wire, options, io_error)
      write_idents(wire, options)
    end

    # The word that ends the list: a bare zero, or the marker that carries the
    # sending walk's I/O error count. The marker needs the `f` capability below
    # protocol 31 and is a rule from it. With the byte-reduced flag word the
    # list always ends with a zero followed by the count, whichever way it came.
    protected def self.write_close(wire : Wire, options : Options, io_error : Int32) : Nil
      if options.varint_flags
        wire.write_varint(0)
        wire.write_varint(io_error)
      elsif !io_error.zero? && options.protocol >= 30 &&
            (options.safe_flist || options.protocol >= 31)
        wire.write_short((EXTENDED_FLAGS | IO_ERROR_ENDLIST).to_u16!)
        wire.write_varint(io_error)
      else
        wire.write_byte(0_u8)
      end
    end

    # Orders names byte-wise (openrsync `flist_cmp`).
    def self.compare_names(a : String, b : String) : Int32
      a.to_slice <=> b.to_slice
    end

    # The kind of one position in a wire name, which is what decides where a
    # name sits in the list a protocol-29 peer sorts. A path component is a
    # directory level, an item is a file's own name, and the trailing marker is
    # the slash a directory carries after its name.
    # The kind of one position in a wire name. A path position is a directory
    # level and carries the slash that follows it; an item is a file's own last
    # position, which has no slash.
    private enum PieceKind
      Item
      Path
    end

    private record Piece, text : String, kind : PieceKind

    # Orders two entries the way the negotiated protocol sorts the list, which
    # is what turns a position into an index. Below 29 that is a plain byte
    # comparison of the names.
    #
    # From 29 rsync compares the two as paths, which is `f_name_cmp` written
    # as a state machine: a directory's name is followed by a slash and a
    # file's is not, an item sorts before a path (a file before a sibling
    # directory of the same name), and the slash itself takes part in the
    # byte comparison. That last part is not a detail: `a b/` sorts before
    # `a/` because a space is below a slash, which a comparison of bare
    # component names would get backwards. The transfer root is the exception,
    # an item with no name at all, which is what puts it first.
    def self.compare_entries(a : FileEntry, b : FileEntry, protocol : Int32) : Int32
      return compare_names(a.name, b.name) if protocol < 29

      compare_pieces(pieces(a), pieces(b))
    end

    # The positions of one entry's name, each with the slash a directory
    # carries after it.
    private def self.pieces(entry : FileEntry) : Array(Piece)
      return [Piece.new("", PieceKind::Item)] if entry.name == "."

      parts = entry.name.split('/')
      unless entry.directory?
        last = parts.pop
        return path_pieces(parts) + [Piece.new(last, PieceKind::Item)]
      end

      path_pieces(parts)
    end

    private def self.path_pieces(parts : Array(String)) : Array(Piece)
      parts.map { |part| Piece.new("#{part}/", PieceKind::Path) }
    end

    private def self.compare_pieces(a : Array(Piece), b : Array(Piece)) : Int32
      index = 0
      while index < a.size && index < b.size
        left = a[index]
        right = b[index]
        return left.kind.value <=> right.kind.value if left.kind != right.kind

        diff = compare_names(left.text, right.text)
        return diff unless diff.zero?

        index += 1
      end

      a.size <=> b.size
    end

    # Sorts the entries into the order their wire indices refer to.
    def sort_by_name!(protocol : Int32 = Session::DEFAULT_PROTOCOL) : Nil
      @entries.sort! { |a, b| FileList.compare_entries(a, b, protocol) }
    end

    # Reads entries until the terminating zero byte, then the id lists.
    #
    # The list is bounded as it arrives: a peer that never sends its zero byte
    # would otherwise be able to fill memory with entries, and a name repeated
    # exactly is refused rather than passed on, because everything downstream
    # indexes the list by name and a pair of identical names is one file
    # described twice.
    def self.read(wire : Wire, options : Options = Options.new) : FileList
      list = new
      state = ListState.new
      names = Set(String).new
      name_bytes = 0

      loop do
        flag = read_flag(wire, options)
        # With the byte-reduced flag word the list ends with a zero and always
        # names its I/O error count after it; there is no marker bit to spend.
        if options.varint_flags
          if flag.zero?
            list.io_error = wire.read_varint
            break
          end
        elsif options.protocol >= 30 && flag == (EXTENDED_FLAGS | IO_ERROR_ENDLIST)
          # From protocol 30 the closing word can name an I/O error count
          # instead of being a lone zero, and the list ends either way.
          list.io_error = wire.read_varint
          break
        end
        break if flag.zero?

        entry = read_entry(wire, flag, state, options, list)
        state.last_name = entry.name
        name_bytes += entry.name.bytesize
        check_size!(list.entries.size + 1, name_bytes)
        raise ProtocolError.new("duplicate pathname #{entry.name}") unless names.add?(entry.name)

        list.entries << entry
        state.previous = entry
      end

      read_idents(wire, list.uids, list.gids, options)
      list
    end

    # The flag word of one entry, or the byte that ends the list. From protocol
    # 28 a low byte with the marker set is followed by the entry's real high
    # byte, which arrives after the terminator has been ruled out. Protocol 30
    # keeps that shape; only the meaning of the high bits changed. With
    # `CF_VARINT_FLIST_FLAGS` the whole word is a byte-reduced integer and no
    # marker bit exists at all.
    private def self.read_flag(wire : Wire, options : Options) : UInt32
      return wire.read_varint.to_u32 if options.varint_flags

      flag = wire.read_byte.to_u32
      return flag if flag.zero? || options.protocol < 28 || (flag & EXTENDED_FLAGS).zero?

      flag | (wire.read_byte.to_u32 << 8)
    end

    private def self.read_entry(
      wire : Wire,
      flag : UInt32,
      state : ListState,
      options : Options,
      list : FileList,
    ) : FileEntry
      previous = state.previous
      entry = FileEntry.new(read_name(wire, flag, state.last_name, options))
      return read_follower(wire, flag, options, list, entry) if follower?(flag, options)

      entry.size = wire.read_varlong30(3, options.protocol)
      entry.mtime = read_mtime(wire, flag, previous, options)
      entry.mtime_nsec = read_nsec(wire) if options.protocol >= 31 && flag?(flag, MOD_NSEC)
      entry.mode = flag?(flag, MODE_SAME) ? previous.try(&.mode) || 0_u32 : wire.read_uint
      check_name_shape!(entry)
      entry.top_level = entry.directory? && flag?(flag, TOP_LEVEL)
      entry.implied_dir = options.protocol >= 30 && (flag & NO_CONTENT_DIR) != 0
      read_ownership(wire, flag, previous, options, entry)
      read_linkage(wire, flag, state, options, entry)
      entry.digest = wire.read_bytes(FileEntry::DIGEST_SIZE) if sends_digest?(entry, options)
      entry.hard_linked = true if options.protocol >= 30 && (flag & HARDLINKED) != 0 && entry.regular?
      entry
    end

    # Whether this entry is a protocol-30 hard-link follower, which the list
    # sends as nothing but its name and the index of its group's first entry.
    private def self.follower?(flag : UInt32, options : Options) : Bool
      options.protocol >= 30 && options.hard_links &&
        (flag & HARDLINKED) != 0 && (flag & HARDLINK_FIRST).zero?
    end

    # Fills in a follower from its group's first entry. The wire says only
    # which entry that is; size, time, mode, owner, device and link are all
    # the leader's, which is already read because a reference only points
    # backwards.
    private def self.read_follower(wire : Wire, flag : UInt32, options : Options,
                                   list : FileList, entry : FileEntry) : FileEntry
      index = wire.read_varint
      if index < 0 || index >= list.entries.size
        raise ProtocolError.new(
          "hard-link reference #{index} does not name an entry of this list")
      end

      leader = list.entries[index]
      entry.size = leader.size
      entry.mtime = leader.mtime
      entry.mtime_nsec = leader.mtime_nsec
      entry.mode = leader.mode
      entry.uid = leader.uid
      entry.gid = leader.gid
      entry.rdev = leader.rdev
      entry.link = leader.link
      entry.hard_linked = true
      entry.hard_link_leader = leader.name
      check_name_shape!(entry)
      entry
    end

    # The modification time: a 32-bit integer below protocol 30, and the
    # byte-reduced form from it. A peer's value that does not fit the 32-bit
    # field the entry keeps is refused rather than truncated to a time in the
    # wrong century.
    private def self.read_mtime(wire : Wire, flag : UInt32, previous : FileEntry?,
                                options : Options) : UInt32
      return previous.try(&.mtime) || 0_u32 if flag?(flag, TIME_SAME)

      unless options.protocol >= 30
        return wire.read_uint
      end

      value = wire.read_varlong(4)
      if value < 0 || value > UInt32::MAX.to_i64
        raise ProtocolError.new("modification time #{value} is out of range")
      end
      value.to_u32
    end

    # The nanoseconds of a modification time, which protocol 31 sends as a
    # varint right after the seconds. A count outside the range a clock holds
    # is refused instead of being handed to one.
    private def self.read_nsec(wire : Wire) : UInt32
      value = wire.read_varint
      unless value >= 0 && value <= MAX_NSEC
        raise ProtocolError.new("modification time nanoseconds #{value} are out of range")
      end

      value.to_u32
    end

    # Reads the uid and gid, which stock rsync repeats for runs of files that
    # share an owner.
    private def self.read_ownership(
      wire : Wire,
      flag : UInt32,
      previous : FileEntry?,
      options : Options,
      entry : FileEntry,
    ) : Nil
      if options.preserve_uids
        entry.uid = flag?(flag, UID_SAME) ? previous.try(&.uid) || 0_u32 : read_owner(wire, options)
      end
      if options.preserve_gids
        entry.gid = flag?(flag, GID_SAME) ? previous.try(&.gid) || 0_u32 : read_owner(wire, options)
      end
    end

    # Reads the device number, symlink target and hard-link identity, each
    # only when the mode and options call for it.
    private def self.read_linkage(
      wire : Wire,
      flag : UInt32,
      state : ListState,
      options : Options,
      entry : FileEntry,
    ) : Nil
      read_rdev(wire, flag, state, options, entry) if sends_device_number?(entry, options)
      entry.link = read_link(wire, options) if entry.symlink? && options.preserve_links
      read_identity(wire, flag, state, options, entry)
    end

    # The device and inode pair. Protocol 27 sends it for every regular file
    # and puts the whole device on the wire. From 28 a flagged entry carries
    # it, the device is left out when the peer already has it, and the value
    # read is kept as the sending side chose it (1-incremented, never zero).
    private def self.read_identity(
      wire : Wire,
      flag : UInt32,
      state : ListState,
      options : Options,
      entry : FileEntry,
    ) : Nil
      if options.protocol < 28
        return unless options.hard_links && entry.regular?

        entry.device = wire.read_long
        entry.inode = wire.read_long
        return
      end

      # From protocol 30 the identity is a reference the entry carried before
      # its fields, so nothing travels here.
      return if options.protocol >= 30

      # The pair follows the flag whatever the mode says, which is what rsync
      # reads: gating on the mode here would leave the pair in the stream as
      # the next entry's flags.
      return unless options.hard_links && (flag & HARDLINKED) != 0

      entry.device = (flag & DEV_SAME) != 0 ? state.last_dev : (state.last_dev = wire.read_long)
      entry.inode = wire.read_long
      entry.hard_linked = entry.regular?
    end

    # The device number. Protocol 27 sends it as one int, or repeats the
    # previous entry's when the flag says so. From 28 the two halves travel
    # separately, in the layout the writer chose: the major once per list, the
    # minor as a byte when it fits, and a special file's zero minor with no
    # major at all.
    private def self.read_rdev(
      wire : Wire,
      flag : UInt32,
      state : ListState,
      options : Options,
      entry : FileEntry,
    ) : Nil
      if options.protocol < 28
        entry.rdev = flag?(flag, RDEV_SAME) ? state.previous.try(&.rdev) || 0 : wire.read_int
        return
      end

      if options.protocol >= 30
        major = flag?(flag, RDEV_MAJOR_SAME) ? state.last_major : (state.last_major = wire.read_varint)
        minor = wire.read_varint
      else
        major = flag?(flag, RDEV_MAJOR_SAME) ? state.last_major : (state.last_major = wire.read_int)
        minor = flag?(flag, RDEV_MINOR_8) ? wire.read_byte.to_i32 : wire.read_int
      end
      # The halves have to land in the range a device number can hold before
      # they reach a shift, or a peer could make this side overflow instead of
      # failing as a protocol error.
      unless major >= 0 && major <= MAX_RDEV_MAJOR && minor >= 0 && minor <= MAX_RDEV_MINOR
        raise ProtocolError.new("device number #{major}:#{minor} is out of range")
      end
      entry.rdev = makedev(major, minor)
    end

    private def self.read_name(
      wire : Wire,
      flag : UInt32,
      last_name : String,
      options : Options,
    ) : String
      shared = flag?(flag, NAME_SAME) ? wire.read_byte.to_i32 : 0
      length = read_name_length(wire, flag, options)

      # Bound the suffix on its own, before any arithmetic or allocation. A
      # hostile peer can claim up to `Int32::MAX` bytes; adding a shared
      # prefix to that would raise `OverflowError` from a checked `Int32`,
      # outside the protocol-error contract, and a `Bytes` would be allocated
      # before a single payload byte had arrived. Checking `length` first also
      # means the sum below can never overflow.
      raise ProtocolError.new("pathname too long (#{length} bytes)") if length >= MAX_PATH

      total = shared + length
      raise ProtocolError.new("zero-length pathname") if total.zero?
      raise ProtocolError.new("pathname too long (#{total} bytes)") if total >= MAX_PATH
      # A shared prefix has to come from the entry that went just before
      # this one, so it can never be longer than that name. Checked before
      # the copy, where the C's unchecked `memcpy` would read past `last`.
      raise ProtocolError.new("name shares more than the last one") if shared > last_name.bytesize

      name = Bytes.new(total)
      unless shared.zero?
        name.to_unsafe.copy_from(last_name.to_slice.to_unsafe, shared)
      end
      suffix = wire.read_bytes(length)
      (name.to_unsafe + shared).copy_from(suffix.to_unsafe, length) unless length.zero?
      # A NUL byte is not something a path can carry. `String.new` accepts it
      # happily, and the failure would surface later from `File.open` as an
      # ordinary filesystem error instead of a clean protocol refusal.
      raise ProtocolError.new("pathname contains a NUL byte") if name.index(0_u8)

      validate_path!(String.new(name), options)
    end

    private def self.validate_path!(name : String, options : Options) : String
      if name.starts_with?('/')
        raise ProtocolError.new("absolute pathname #{name}") unless options.relative

        name = name.lchop('/')
      end
      while name.starts_with?('/')
        name = name.lchop('/')
      end

      raise ProtocolError.new("zero-length pathname") if name.empty?
      if name == ".." || name.starts_with?("../") || name.includes?("/../") || name.ends_with?("/..")
        raise ProtocolError.new("backtracking pathname #{name}")
      end
      # A doubled slash names no component a sink can create: every path
      # built from it would reach the filesystem and fail there as a bare
      # `File::Error` instead of being refused here.
      if name.includes?("//")
        raise ProtocolError.new("doubled slash in pathname #{name}")
      end

      name
    end

    # A trailing slash is the marker of a directory's contents, so it is
    # tolerated on a directory and refused on anything else, where it names a
    # path no sink can open. The mode travels after the name, and may be
    # inherited from the entry before, so this cannot live in
    # `.validate_path!` with the rest of the name checks.
    private def self.check_name_shape!(entry : FileEntry) : Nil
      return unless entry.name.ends_with?('/')
      return if entry.directory?

      raise ProtocolError.new("pathname #{entry.name} ends with a slash but is not a directory")
    end

    private def self.read_link(wire : Wire, options : Options = Options.new) : String
      length = options.protocol >= 30 ? wire.read_varint : wire.read_size
      raise ProtocolError.new("empty link name") if length.zero?
      raise ProtocolError.new("link name too long (#{length} bytes)") if length >= MAX_PATH

      target = wire.read_bytes(length)
      # Same reasoning as a pathname: a NUL would only fail much later, when
      # the link is created, and as a filesystem error rather than a protocol
      # one.
      raise ProtocolError.new("link name contains a NUL byte") if target.index(0_u8)

      String.new(target)
    end

    # Whether this entry's digest travels. Below protocol 28 every entry
    # carries the field, zeros for anything but a regular file, because that is
    # the shape a peer there reads; from 28 only a regular file carries one.
    def self.sends_digest?(entry : FileEntry, options : Options) : Bool
      options.checksum && (entry.regular? || options.protocol < 28)
    end

    # Whether the entry carries a device number. A real device always does when
    # `--devices` is on, but a fifo or a socket has no number the peer could
    # use: below protocol 31 rsync still sends the historical zero for one, and
    # from 31 it leaves the field out altogether.
    def self.sends_device_number?(entry : FileEntry, options : Options) : Bool
      if entry.block_device? || entry.char_device?
        options.devices
      elsif entry.fifo? || entry.socket?
        options.specials && options.protocol < 31
      else
        false
      end
    end

    private def self.flag?(flag : UInt32, bit : UInt32) : Bool
      (flag & bit) != 0
    end

    # The length of a name's suffix: a plain integer or one byte before
    # protocol 30, and the byte-reduced form from it.
    private def self.read_name_length(wire : Wire, flag : UInt32, options : Options) : Int32
      return wire.read_byte.to_i32 unless flag?(flag, NAME_LONG)

      options.protocol >= 30 ? wire.read_varint : wire.read_size
    end

    # A uid or gid: a plain integer below protocol 30, and the byte-reduced
    # form from it. The bits are kept as they came: `(uid_t)-1` means "leave
    # this owner alone", which is not a value a name can be looked up for but
    # is a legitimate one to receive.
    protected def self.read_owner(wire : Wire, options : Options) : UInt32
      if options.protocol >= 30
        wire.read_varint.unsafe_as(UInt32)
      else
        wire.read_uint
      end
    end

    # Refuses a list that has grown past what a transfer could need, in either
    # of the two ways it can grow: many short names, or a few long ones. Both
    # counters only ever move forward by one entry, so the check can sit after
    # the entry was read.
    private def self.check_size!(entries : Int32, name_bytes : Int32) : Nil
      if entries > MAX_ENTRIES
        raise ProtocolError.new("#{entries} entries is more than the #{MAX_ENTRIES} a file list may carry")
      end
      return unless name_bytes > MAX_NAME_BYTES

      raise ProtocolError.new("#{name_bytes} bytes of pathnames is more than the #{MAX_NAME_BYTES} a file list may carry")
    end

    # The flag word of one entry, and the first-entry index when the entry is a
    # hard-link follower the closing part of the entry leaves out. Below
    # protocol 28 the hardlink bit (0x200) has no room in the flag byte and
    # both sides derive it from the options and the mode, so setting it here
    # would only discard it again.
    private record EntryFlag, flag : UInt32, leader : Int32?

    private def entry_flag(entry : FileEntry, state : ListState,
                           options : Options, groups : Hash({Int64, Int64}, Int32),
                           index : Int32) : EntryFlag
      flag = NAME_LONG
      flag |= TOP_LEVEL if entry.top_level?
      flag |= MOD_NSEC if options.protocol >= 31 && !entry.mtime_nsec.zero?
      # From protocol 30 a directory the sender carries no content for is
      # marked rather than left out of the list.
      flag |= NO_CONTENT_DIR if options.protocol >= 30 && entry.implied_dir?
      return EntryFlag.new(flag, nil) if options.protocol < 28

      identity = identity_flag(entry, state, options, groups, index)
      EntryFlag.new(flag | rdev_flag(entry, state, options) | identity.flag, identity.leader)
    end

    # Writes that word. From protocol 28 it grows a second byte, and the low
    # byte says whether that byte follows. A zero flag would end the list
    # instead, so the two zero cases are spelled out: TOP_DIR is meaningless on
    # anything but a directory and a harmless way to spend a bit, while a
    # directory takes the two-byte form. With the byte-reduced flag word there
    # is no marker bit and no second byte: the whole word is one varint, and a
    # zero is still unrepresentable for the same reason.
    private def write_flag(wire : Wire, flag : UInt32, entry : FileEntry, options : Options) : Nil
      if options.varint_flags
        wire.write_varint((flag.zero? ? EXTENDED_FLAGS : flag).to_i32)
        return
      end

      if options.protocol >= 28
        flag |= TOP_LEVEL if flag.zero? && !entry.directory?
        flag |= EXTENDED_FLAGS if (flag & 0xFF00) != 0 || flag.zero?
        unless (flag & EXTENDED_FLAGS).zero?
          wire.write_short((flag & 0xFFFF_u32).to_u16!)
          return
        end
      end

      wire.write_byte(flag.to_u8)
    end

    # Only a regular file the sending walk called hard-linked carries its
    # identity from protocol 28, and the device is left out when the peer
    # already has it. The inode always travels. From protocol 30 an identity is
    # not a device and inode at all: the entry names the wire index of its
    # group's first entry, which the writer resolves here, and a follower's
    # entry carries nothing but that index.
    private def identity_flag(entry : FileEntry, state : ListState,
                              options : Options, groups : Hash({Int64, Int64}, Int32),
                              index : Int32) : EntryFlag
      return EntryFlag.new(0_u32, nil) unless options.hard_links && entry.regular? && entry.hard_linked?

      if options.protocol >= 30
        key = {entry.device, entry.inode}
        if leader = groups[key]?
          return EntryFlag.new(HARDLINKED, leader)
        end

        groups[key] = index
        return EntryFlag.new(HARDLINKED | HARDLINK_FIRST, nil)
      end

      return EntryFlag.new(HARDLINKED | DEV_SAME, nil) if entry.device == state.last_dev

      state.last_dev = entry.device
      EntryFlag.new(HARDLINKED, nil)
    end

    # The device and inode pair, which protocol 27 sends for every regular
    # file because that is the only grouping a peer there can read. From 28
    # only a flagged entry carries it, and the device goes out 1-incremented
    # so that a zero never travels. From 30 the pair is gone: the group's
    # first entry was already named by the writer, and a follower's entry ended
    # at that reference.
    private def write_identity(wire : Wire, entry : FileEntry, flag : UInt32,
                               options : Options) : Nil
      if options.protocol < 28
        return unless options.hard_links && entry.regular?

        wire.write_long(entry.device)
        wire.write_long(entry.inode)
        return
      end
      if options.protocol >= 30
        return
      end

      return if (flag & HARDLINKED).zero?

      wire.write_long(entry.device + 1) if (flag & DEV_SAME).zero?
      wire.write_long(entry.inode)
    end

    # Where a device's number goes from protocol 28: its major travels once
    # and is then shared by every later device, and its minor travels as one
    # byte when it fits in one.
    private def rdev_flag(entry : FileEntry, state : ListState,
                          options : Options) : UInt32
      return 0_u32 unless FileList.sends_device_number?(entry, options)
      # A fifo or a socket has no number the peer could use, so rsync shares
      # the last major and reports a zero minor rather than a number that
      # means nothing. From protocol 30 the one-byte minor form is gone, so
      # only the shared major is flagged and the zero minor travels in full.
      if entry.fifo? || entry.socket?
        return RDEV_MAJOR_SAME | RDEV_MINOR_8 if options.protocol < 30

        return RDEV_MAJOR_SAME
      end

      flag = 0_u32
      major = rdev_major(entry.rdev)
      if major == state.last_major
        flag |= RDEV_MAJOR_SAME
      else
        state.last_major = major
      end
      flag |= RDEV_MINOR_8 if options.protocol < 30 && rdev_minor(entry) <= 0xFF
      flag
    end

    # The device number itself, in the layout #rdev_flag described. Protocol
    # 27 sends the whole number as one int, which is the layout a peer at that
    # version reads.
    private def write_rdev(wire : Wire, entry : FileEntry, flag : UInt32,
                           options : Options) : Nil
      return unless FileList.sends_device_number?(entry, options)
      if options.protocol < 28
        wire.write_int(entry.rdev)
        return
      end

      if options.protocol >= 30
        wire.write_varint(rdev_major(entry.rdev)) if (flag & RDEV_MAJOR_SAME).zero?
        wire.write_varint(rdev_minor(entry))
        return
      end

      wire.write_int(rdev_major(entry.rdev)) if (flag & RDEV_MAJOR_SAME).zero?
      if (flag & RDEV_MINOR_8).zero?
        wire.write_int(rdev_minor(entry))
      else
        wire.write_byte(rdev_minor(entry).to_u8)
      end
    end

    # Bits a Linux `dev_t` gives each half, which is the layout a protocol-28
    # peer speaks: the major in the twelve bits above the low half of the
    # minor, the rest of the minor above the fourth byte. Splitting on the
    # byte boundary alone would drop any minor above 255.
    MAX_RDEV_MAJOR =   0xFFF
    MAX_RDEV_MINOR = 0xFFFFF

    # The major half of a device number, as `major()` reads it.
    private def rdev_major(rdev : Int32) : Int32
      (rdev >> 8) & MAX_RDEV_MAJOR
    end

    # A special file has no device number the peer can use, so rsync reports a
    # zero minor for it rather than a number that means nothing.
    private def rdev_minor(entry : FileEntry) : Int32
      return 0 if entry.fifo? || entry.socket?

      (entry.rdev & 0xFF) | ((entry.rdev >> 12) & ~0xFF)
    end

    # The number the two halves name, as `makedev()` builds it.
    private def self.makedev(major : Int32, minor : Int32) : Int32
      ((major & MAX_RDEV_MAJOR) << 8) | (minor & 0xFF) | ((minor & ~0xFF) << 12)
    end

    private def write_link(wire : Wire, entry : FileEntry, options : Options) : Nil
      target = entry.link || ""
      raise Error.new("#{entry.name}: symlink entry without a target") if target.empty?

      wire.write_varint30(target.bytesize, options.protocol)
      wire.write_bytes(target.to_slice)
    end

    # A uid or gid: a plain integer below protocol 30, and the byte-reduced
    # form from it, where rsync switched to varints for the whole list.
    protected def self.write_owner(wire : Wire, id : UInt32, options : Options) : Nil
      if options.protocol >= 30
        wire.write_varint(id.unsafe_as(Int32))
      else
        wire.write_uint(id)
      end
    end

    private def write_idents(wire : Wire, options : Options) : Nil
      FileList.write_ident_list(wire, @uids, options) if FileList.sends_idents?(options.preserve_uids, options)
      FileList.write_ident_list(wire, @gids, options) if FileList.sends_idents?(options.preserve_gids, options)
    end

    private def self.read_idents(wire : Wire, uids : Array(Ident), gids : Array(Ident),
                                 options : Options) : Nil
      read_ident_list(wire, uids, options) if sends_idents?(options.preserve_uids, options)
      read_ident_list(wire, gids, options) if sends_idents?(options.preserve_gids, options)
    end

    # Whether an id list's *framing* travels: the default mode names its ids,
    # and the stealth `--numeric-ids` form still writes an empty list so the
    # peer reads the same shape (openrsync's `sendidsz` is zero in that
    # mode). Only `NidsMode::Full` drops the lists entirely. This is the
    # predicate both sides share, so a reader consumes exactly what a writer
    # framed.
    protected def self.sends_idents?(preserved : Bool, options : Options) : Bool
      preserved && options.numeric_ids != NidsMode::Full
    end

    # Whether the names themselves may go on the wire. Only the default mode
    # sends them: stealth keeps the numbers and stays silent about the names,
    # even if a caller filled the lists in anyway.
    protected def self.sends_ident_names?(options : Options) : Bool
      options.numeric_ids.off?
    end

    protected def self.write_ident_list(wire : Wire, idents : Array(Ident), options : Options) : Nil
      if FileList.sends_ident_names?(options)
        idents.each do |ident|
          raise Error.new("identifier 0 cannot be sent") if ident.id.zero?
          raise Error.new("#{ident.name}: identifier name too long") if ident.name.bytesize > 255

          write_owner(wire, ident.id, options)
          wire.write_byte(ident.name.bytesize.to_u8)
          wire.write_bytes(ident.name.to_slice)
        end
      end
      write_owner(wire, 0_u32, options)
    end

    protected def self.read_ident_list(wire : Wire, idents : Array(Ident), options : Options) : Nil
      loop do
        id = read_owner(wire, options)
        break if id.zero?

        # A nonzero id is followed by a one-byte name length. A zero-length
        # name is malformed (openrsync only warns, but nothing can be remapped
        # from it), and a stream that ends mid-entry is a protocol failure
        # rather than a bare end of file.
        length = wire.read_byte.to_i32
        raise ProtocolError.new("identifier #{id} has an empty name") if length.zero?

        name = wire.read_bytes(length)
        raise ProtocolError.new("identifier #{id} name contains a NUL byte") if name.index(0_u8)
        if idents.size + 1 > MAX_IDENTS
          raise ProtocolError.new("#{idents.size + 1} identifiers is more than the #{MAX_IDENTS} an id list may carry")
        end

        idents << Ident.new(id, String.new(name))
      end
    rescue IO::EOFError
      raise ProtocolError.new("hangup awaiting identifier list")
    end
  end
end
