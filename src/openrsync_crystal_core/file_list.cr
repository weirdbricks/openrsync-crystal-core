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

    def initialize(
      @name : String,
      @size : Int64 = 0_i64,
      @mtime : UInt32 = 0_u32,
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

    # Longest path the receiver accepts.
    MAX_PATH = 4096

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
      protocol : Int32 = Session::DEFAULT_PROTOCOL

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

    # Writes every entry, the terminating zero byte, and the id lists.
    def write(wire : Wire, options : Options = Options.new) : Nil
      state = ListState.new

      @entries.each do |entry|
        flag = entry_flag(entry, state, options)
        write_flag(wire, flag, entry, options)
        wire.write_int(entry.name.bytesize)
        wire.write_bytes(entry.name.to_slice)
        wire.write_long(entry.size)
        wire.write_uint(entry.mtime)
        wire.write_uint(entry.mode)
        wire.write_uint(entry.uid) if options.preserve_uids
        wire.write_uint(entry.gid) if options.preserve_gids
        write_rdev(wire, entry, flag, options)
        write_link(wire, entry) if entry.symlink? && options.preserve_links
        write_identity(wire, entry, flag, options)
        wire.write_bytes(entry.digest) if FileList.sends_digest?(entry, options)
      end

      wire.write_byte(0_u8)
      write_idents(wire, options)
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
        if left.kind != right.kind
          return left.kind.value <=> right.kind.value
        end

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
        break if flag.zero?

        entry = read_entry(wire, flag, state, options)
        state.last_name = entry.name
        name_bytes += entry.name.bytesize
        check_size!(list.entries.size + 1, name_bytes)
        raise ProtocolError.new("duplicate pathname #{entry.name}") unless names.add?(entry.name)

        list.entries << entry
        state.previous = entry
      end

      list.read_idents(wire, options)
      list
    end

    # The flag word of one entry, or the zero byte that ends the list. From
    # protocol 28 a low byte with the marker set is followed by the entry's
    # real high byte, which arrives after the terminator has been ruled out.
    private def self.read_flag(wire : Wire, options : Options) : UInt32
      flag = wire.read_byte.to_u32
      return flag if flag.zero? || options.protocol < 28 || (flag & EXTENDED_FLAGS).zero?

      flag | (wire.read_byte.to_u32 << 8)
    end

    private def self.read_entry(
      wire : Wire,
      flag : UInt32,
      state : ListState,
      options : Options,
    ) : FileEntry
      previous = state.previous
      entry = FileEntry.new(read_name(wire, flag, state.last_name, options))
      entry.size = wire.read_long
      entry.mtime = flag?(flag, TIME_SAME) ? previous.try(&.mtime) || 0_u32 : wire.read_uint
      entry.mode = flag?(flag, MODE_SAME) ? previous.try(&.mode) || 0_u32 : wire.read_uint
      check_name_shape!(entry)
      entry.top_level = entry.directory? && flag?(flag, TOP_LEVEL)
      read_ownership(wire, flag, previous, options, entry)
      read_linkage(wire, flag, state, options, entry)
      entry.digest = wire.read_bytes(FileEntry::DIGEST_SIZE) if sends_digest?(entry, options)
      entry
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
        entry.uid = flag?(flag, UID_SAME) ? previous.try(&.uid) || 0_u32 : wire.read_uint
      end
      if options.preserve_gids
        entry.gid = flag?(flag, GID_SAME) ? previous.try(&.gid) || 0_u32 : wire.read_uint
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
      entry.link = read_link(wire) if entry.symlink? && options.preserve_links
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

      major = flag?(flag, RDEV_MAJOR_SAME) ? state.last_major : (state.last_major = wire.read_int)
      minor = flag?(flag, RDEV_MINOR_8) ? wire.read_byte.to_i32 : wire.read_int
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
      length = flag?(flag, NAME_LONG) ? wire.read_size : wire.read_byte.to_i32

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

    private def self.read_link(wire : Wire) : String
      length = wire.read_size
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

    def self.sends_device_number?(entry : FileEntry, options : Options) : Bool
      if entry.block_device? || entry.char_device?
        options.devices
      elsif entry.fifo? || entry.socket?
        options.specials
      else
        false
      end
    end

    private def self.flag?(flag : UInt32, bit : UInt32) : Bool
      (flag & bit) != 0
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

    # The flag word of one entry. Below protocol 28 the hardlink bit (0x200)
    # has no room in the flag byte and both sides derive it from the options
    # and the mode, so setting it here would only discard it again.
    private def entry_flag(entry : FileEntry, state : ListState,
                           options : Options) : UInt32
      flag = NAME_LONG
      flag |= TOP_LEVEL if entry.top_level?
      return flag if options.protocol < 28

      flag | rdev_flag(entry, state, options) | identity_flag(entry, state, options)
    end

    # Writes that word. From protocol 28 it grows a second byte, and the low
    # byte says whether that byte follows. A zero flag would end the list
    # instead, so the two zero cases are spelled out: TOP_DIR is meaningless on
    # anything but a directory and a harmless way to spend a bit, while a
    # directory takes the two-byte form.
    private def write_flag(wire : Wire, flag : UInt32, entry : FileEntry, options : Options) : Nil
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
    # already has it. The inode always travels.
    private def identity_flag(entry : FileEntry, state : ListState,
                              options : Options) : UInt32
      return 0_u32 unless options.hard_links && entry.regular? && entry.hard_linked?
      return HARDLINKED | DEV_SAME if entry.device == state.last_dev

      state.last_dev = entry.device
      HARDLINKED
    end

    # The device and inode pair, which protocol 27 sends for every regular
    # file because that is the only grouping a peer there can read. From 28
    # only a flagged entry carries it, and the device goes out 1-incremented
    # so that a zero never travels.
    private def write_identity(wire : Wire, entry : FileEntry, flag : UInt32,
                               options : Options) : Nil
      if options.protocol < 28
        return unless options.hard_links && entry.regular?

        wire.write_long(entry.device)
        wire.write_long(entry.inode)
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
      # means nothing.
      return RDEV_MAJOR_SAME | RDEV_MINOR_8 if entry.fifo? || entry.socket?

      flag = 0_u32
      major = rdev_major(entry.rdev)
      if major == state.last_major
        flag |= RDEV_MAJOR_SAME
      else
        state.last_major = major
      end
      flag |= RDEV_MINOR_8 if rdev_minor(entry) <= 0xFF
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

    private def write_link(wire : Wire, entry : FileEntry) : Nil
      target = entry.link || ""
      raise Error.new("#{entry.name}: symlink entry without a target") if target.empty?

      wire.write_int(target.bytesize)
      wire.write_bytes(target.to_slice)
    end

    private def write_idents(wire : Wire, options : Options) : Nil
      write_ident_list(wire, @uids, options) if sends_idents?(options.preserve_uids, options)
      write_ident_list(wire, @gids, options) if sends_idents?(options.preserve_gids, options)
    end

    protected def read_idents(wire : Wire, options : Options) : Nil
      read_ident_list(wire, @uids) if sends_idents?(options.preserve_uids, options)
      read_ident_list(wire, @gids) if sends_idents?(options.preserve_gids, options)
    end

    # Whether an id list's *framing* travels: the default mode names its ids,
    # and the stealth `--numeric-ids` form still writes an empty list so the
    # peer reads the same shape (openrsync's `sendidsz` is zero in that
    # mode). Only `NidsMode::Full` drops the lists entirely. This is the
    # predicate both sides share, so a reader consumes exactly what a writer
    # framed.
    private def sends_idents?(preserved : Bool, options : Options) : Bool
      preserved && options.numeric_ids != NidsMode::Full
    end

    # Whether the names themselves may go on the wire. Only the default mode
    # sends them: stealth keeps the numbers and stays silent about the names,
    # even if a caller filled the lists in anyway.
    private def sends_ident_names?(options : Options) : Bool
      options.numeric_ids.off?
    end

    private def write_ident_list(wire : Wire, idents : Array(Ident), options : Options) : Nil
      if sends_ident_names?(options)
        idents.each do |ident|
          raise Error.new("identifier 0 cannot be sent") if ident.id.zero?
          raise Error.new("#{ident.name}: identifier name too long") if ident.name.bytesize > 255

          wire.write_uint(ident.id)
          wire.write_byte(ident.name.bytesize.to_u8)
          wire.write_bytes(ident.name.to_slice)
        end
      end
      wire.write_int(0)
    end

    private def read_ident_list(wire : Wire, idents : Array(Ident)) : Nil
      loop do
        id = wire.read_uint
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
