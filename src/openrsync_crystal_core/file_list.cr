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

    # Length of the longest whole-file checksum, which is what a digest nothing
    # filled in is allocated at. The field itself is as long as the session's
    # algorithm (`Checksum::Algorithm#length`), so this is a buffer size and
    # never a wire length: `FileList::Options#checksum_length` is what both
    # directions read and write.
    DIGEST_SIZE = 16

    # The digest an entry carries until one is filled in. Shared and never
    # written to: every path that fills an entry's digest replaces it instead,
    # so a list of 5000 entries spends no buffers on a field most of them never
    # carry.
    ZERO_DIGEST = Bytes.new(DIGEST_SIZE)

    # Path as written on the wire, relative to the transfer root.
    property name : String

    # File length in bytes.
    property size : Int64

    # Modification time, seconds since the epoch, as a signed 64-bit count: from
    # protocol 30 the wire carries any such value, and a file stamped before
    # 1970 or after 2106 is an ordinary entry. Below protocol 30 the wire holds
    # 32 bits and the reader fills this with them taken as unsigned, which is
    # what stock rsync does.
    getter mtime : Int64

    # Takes any integer, so a caller that still passes a `UInt32` keeps working.
    # An unsigned value past `Int64::MAX` wraps instead of raising, because no
    # time a file system holds is that large.
    def mtime=(value : Int) : Int64
      @mtime = value.to_i64!
    end

    # Nanoseconds of the modification time. Protocol 31 carries them as a
    # varint when they are not zero (`XMIT_MOD_NSEC`); below that the field is
    # always zero and nothing on the wire fills it.
    property mtime_nsec : UInt32

    # Access time, in seconds since the epoch, which `-U` makes travel.
    #
    # Only an entry that is not a directory carries one: rsync spends no wire
    # field on a directory's access time, so this stays zero for one and
    # nothing may stamp it. There is no nanosecond half either, because the
    # reference sets the sub-second count to zero whenever it writes an access
    # time; the seconds are the whole value. It is signed 64-bit at every
    # protocol that carries it, as the modification time is from 30.
    getter atime : Int64 = 0_i64

    def atime=(value : Int) : Int64
      @atime = value.to_i64!
    end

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

    # The extended attributes this entry carries, as `-X` lists them. Empty
    # for a transfer that does not ask for them, and for an entry that has
    # none: the set travels for every entry either way, a count of zero being
    # the empty set the cache keeps as set #0.
    property xattrs : Array(Xattr) = [] of Xattr

    # The access control list this entry carries, as `-A` sends it, or nil when
    # the transfer does not ask for one, when the entry is a symlink (a link
    # has no permissions of its own), or when the ACL says nothing the mode does
    # not already say. What the nil means for a received entry is "the mode
    # describes this entry completely", which is what clears a sink's stale
    # ACL.
    property access_acl : Acl? = nil

    # The default ACL this directory carries, or nil. Only a directory has one:
    # it is what names created below it inherit.
    property default_acl : Acl? = nil

    # Whether the peer marked this directory as one it carries no content for,
    # which is how a protocol-30 sender says "this parent exists only because
    # a name reaches through it" (`--no-implied-dirs`). Such a directory is
    # created but keeps the sink's own attributes.
    property? implied_dir : Bool = false

    # Whether this directory is listed without its content: the peer marked it
    # `NO_CONTENT_DIR` (from protocol 30), which a sender does for a mount point
    # it does not enter under `-x`, and which an implied parent carries too. Its
    # children are not in the list, so a deletion scan must not search it.
    property? no_content : Bool = false

    # Whether the peer sent this entry as a missing named source rather than as
    # a name it holds, which is how `--delete-missing-args` asks for the
    # receiving side's copy to go. Such an entry carries no type bits at all
    # (measured: `rsync --server --sender … --delete-missing-args . nope.txt`
    # sends one entry, `mode=0`, size 0, mtime 0), so a mode that names no kind
    # of file is what identifies it — no real entry can look like that.
    property? missing : Bool = false

    # Whether this entry was pruned from the transfer by
    # `--prune-empty-dirs`: it is still in the list, because a wire index names
    # a position in it, but nothing is created for it and nothing is deleted
    # because of it. Marking rather than removing is this port's own choice, so
    # that the index space the peer numbered stays the one this side asks in.
    property? pruned : Bool = false

    # Whether this entry is a second copy of a name the list already holds,
    # which a fold emptied: the copy that arrived first keeps the name, and this
    # one holds nothing but its place in the index space.
    #
    # A wire index is a position in the list the peer numbered, so an entry a
    # fold took out of the transfer cannot be taken out of the list either: a
    # chunk after it starts where the peer said it does, and a request names a
    # position rather than a name. Nothing is written, dressed or deleted
    # because of a folded entry, and a peer that names its index is answered
    # with the copy that survived (`FileChunks#fold`, `FileList.settle_repeat`).
    property? folded : Bool = false

    # The mode the sink held for this name *before* this run touched it, or nil
    # when it held nothing under that name.
    #
    # Nothing on the wire carries it: it is the receiving side's own record of
    # what it found, filled in where the run decides whether a file has to
    # travel (`Receiver#request_file`), and it is what tells a landed file's
    # mode whether it comes from the sender or from the sink when `-p` is off
    # (`Permissions.dest_mode`). A sending side never sets it.
    property sink_mode : UInt32? = nil

    # The length of the copy the last request's block sums described, which is
    # what the answer's block tokens are held to (see `Receiver::Basis`).
    property offered_size : Int64 = 0_i64

    # The index this entry holds in the *peer's* index space, or -1 when the
    # list it came from has no index of its own yet.
    #
    # With incremental recursion the index is not the entry's position in any
    # list this side sorts: it is the order the entry arrived in, which is the
    # order the sending walk wrote it (`unsort_ndx`). The chunked reader fills
    # this in as each entry arrives, and every request names it; a single list
    # below protocol 30 leaves it at -1 because there the index really is the
    # position in the sorted list.
    property wire_index : Int32 = -1

    def initialize(
      @name : String,
      @size : Int64 = 0_i64,
      mtime : Int = 0_i64,
      @mtime_nsec : UInt32 = 0_u32,
      atime : Int = 0_i64,
      @mode : UInt32 = 0_u32,
      @uid : UInt32 = 0_u32,
      @gid : UInt32 = 0_u32,
      @rdev : Int32 = 0,
      @link : String? = nil,
      @device : Int64 = 0_i64,
      @inode : Int64 = 0_i64,
      @top_level : Bool = false,
      @digest : Bytes = ZERO_DIGEST,
      @hard_linked : Bool = false,
      @nlink : Int32 = 1,
      @hard_link_leader : String? = nil,
      @implied_dir : Bool = false,
      @wire_index : Int32 = -1,
      @missing : Bool = false,
      @pruned : Bool = false,
      @folded : Bool = false,
    )
      @mtime = mtime.to_i64!
      @atime = atime.to_i64!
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

    # Whether an entry that arrived over the wire carries no file type at all,
    # which is the form `--delete-missing-args` uses for a name the sender does
    # not have (see #missing?). Read off the mode rather than stored, so a list
    # built by this side can never disagree with what it holds.
    def mode_less? : Bool
      format.zero?
    end
  end

  # Where a reader of a file list resolves the wire index a hard-link follower
  # names, and how far the index space has got.
  #
  # A single list answers all three from its own entries, since below protocol
  # 30 the wire index *is* the position in that list. Incremental recursion
  # spreads the entries over chunks that arrive during the transfer, in one
  # index space with a gap between chunks, so the chunk reader answers them
  # from the chunks it has read.
  module LeaderLookup
    # The entry a wire index names, or nil when nothing sits there.
    abstract def entry_at(index : Int32) : FileEntry?

    # The entry a hard-link reference names, or nil when nothing sits there.
    #
    # Not the same question as #entry_at: a reference is numbered by where its
    # group's first entry *arrived*, because that is what the sending side can
    # name as it writes the entry, while a request names an entry by where it
    # sorts. Only a chunked transfer can tell the two apart, and only when a
    # chunk's names do not arrive in sorted order.
    abstract def leader_at(index : Int32) : FileEntry?

    # The highest wire index read so far, or -1 before any entry arrived. A
    # reference past it names an entry the peer never sent, which is refused
    # rather than looked up in a list that will grow later.
    abstract def last_index : Int32

    # The wire index of the first entry of the list being read right now. A
    # reference below it names an entry of an earlier chunk, which the peer
    # sends in full rather than abbreviated.
    abstract def wire_base : Int32
  end

  # The file list one side hands the other before any data moves, ported from
  # openrsync `flist_send()` and `flist_recv()`.
  #
  # Entries are sent one at a time, each prefixed by a flag word whose zero
  # value ends the list. The receiver validates every name as it arrives: the
  # peer is assumed hostile, so empty, absolute and backtracking paths are all
  # rejected.
  class FileList
    include LeaderLookup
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
    # Bits 10 and 11 mean one thing at protocols 28 and 29 and another from 30.
    # Below 30 they abbreviate a device number that repeats; from 30 the same
    # bits say an owner's name follows its id, which is how a chunked list
    # carries the owners of an entry with no id lists to look them up in. They
    # are separate constants on purpose: a reader that merged them would take
    # the first byte of a name for a device number.
    DEV_SAME           = 0x0400_u32
    RDEV_MINOR_8       = 0x0800_u32
    USER_NAME_FOLLOWS  = 0x0400_u32
    GROUP_NAME_FOLLOWS = 0x0800_u32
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
    # `-U` puts an access time in the entry, right after its mode, and spends
    # this bit to say the value repeats the previous entry's. That bit is in the
    # *high* byte of the flag word, which only exists from protocol 28: below
    # that the word is one byte, the writer drops the bit on the floor and skips
    # the field while the reader, seeing no bit, reads one anyway. rsync 3.5.0
    # therefore desynchronises the moment two entries share an access time
    # (measured: "rejecting unrequested file-list name", and a hang), which is
    # why this port refuses `-U` below 28 rather than copying the bug.
    ATIME_SAME = 0x4000_u32

    # The bits of the I/O-error word a sender puts in the word that closes its
    # list (`IOERR_*` in the reference). Measured against stock rsync 3.5.0: a
    # sender that could not read a source sets the general bit, and one whose
    # `--delete-missing-args` name hangs below a parent that is not there sets
    # the vanished bit instead; a receiving side exits 23 for the first and 24
    # for the second alone, and 23 when both are set.
    IOERR_GENERAL   = 1
    IOERR_VANISHED  = 2
    IOERR_DEL_LIMIT = 4

    # Longest path the receiver accepts.
    MAX_PATH = 4096

    # Largest nanosecond count a stamp can carry, rsync's `MAX_WIRE_NSEC`.
    MAX_NSEC = 999_999_999

    # What one entry costs in memory, before its name: the entry object and its
    # fields, the list's slot for it, and the repeat map. Measured on this port
    # (AGENTS.md, "Memory of a file list"): a list of 12-byte names held about
    # 500 bytes an entry in its sender and about 600 in its receiver at a
    # million entries, and about 690 in a receiver of 120,000 entries, where
    # the fixed parts weigh more. 768 keeps the charge above all of them.
    ENTRY_BYTES = 768_i64

    # Bytes charged per byte of a name. A name is kept more than once while a
    # list is read and sent (the wire copy, the sink copy and the walk's own
    # strings): measured, resident memory grows by 2.2 to 2.7 bytes per name
    # byte, and 3 keeps the charge above it.
    NAME_FACTOR = 3_i64

    # The ceiling when `--max-alloc=0` asks for no limit and this machine's
    # memory cannot be read: a peer must not be able to fill memory just
    # because the limit was turned off, so this is the fallback (4 GiB, about
    # five million entries of 12-byte names).
    LARGEST_CEILING = 4_i64 * 1024 * 1024 * 1024

    # This machine's physical memory in bytes, or nil when `sysconf` cannot say.
    # Read once, when the port loads. `_SC_PHYS_PAGES` is 85 in Linux's C
    # libraries (glibc and musl) and has other numbers elsewhere, which the
    # standard library does not carry, so another system keeps `--max-alloc`.
    def self.physical_memory : Int64?
      {% if flag?(:linux) %}
        pages = LibC.sysconf(85)
        size = LibC.sysconf(LibC::SC_PAGESIZE)
        return if pages <= 0 || size <= 0

        pages.to_i64 * size.to_i64
      {% else %}
        nil
      {% end %}
    end

    PHYSICAL_MEMORY = physical_memory

    # The memory a list's entries are charged, in bytes, for a name of
    # *name_bytes* bytes.
    def self.entry_cost(name_bytes : Int) : Int64
      ENTRY_BYTES + NAME_FACTOR * name_bytes.to_i64
    end

    # The ceiling for one list (or for every chunk of one transfer), given the
    # connection's `--max-alloc` and the machine's *physical* memory. The
    # larger of `--max-alloc` and half the physical memory, so a default
    # `--max-alloc` leaves room for honest lists on a machine with memory to
    # spare; `--max-alloc=0` means all of the physical memory. When memory
    # cannot be read, `--max-alloc` stands, and 0 gives LARGEST_CEILING.
    def self.list_ceiling(max_alloc : Int64, physical : Int64? = PHYSICAL_MEMORY) : Int64
      unless physical
        return max_alloc > 0 ? max_alloc : LARGEST_CEILING
      end
      return physical if max_alloc.zero?

      Math.max(max_alloc, physical // 2)
    end

    # The memory the entries of one list may take, charged as they arrive. A
    # list has no length on the wire: the peer sends entries until the
    # terminating zero byte, so something has to bound how long a hostile peer
    # can keep a reader appending. The bound is memory, not a count of entries,
    # so an honest list of a few million short names is not refused for its
    # length, and a few long names cost as much as many short ones.
    #
    # A reader charges an entry with #charge! after its name has been read and
    # before the entry object is allocated. A transfer's chunks share one
    # budget, so the bound is the same for one list and for chunked lists.
    class Budget
      getter ceiling : Int64
      getter entries : Int32 = 0
      getter bytes : Int64 = 0_i64

      def initialize(@ceiling : Int64)
      end

      # Charges one entry whose name is *name_bytes* long, or refuses it when
      # the list would then cost more than the ceiling.
      def charge!(name_bytes : Int32) : Nil
        cost = FileList.entry_cost(name_bytes)
        total = @bytes + cost
        if total > @ceiling
          raise ProtocolError.new(
            "a file list of #{@entries + 1} entries needs about #{total} bytes " \
            "of memory, more than the #{@ceiling}-byte ceiling (--max-alloc); " \
            "--max-alloc=SIZE raises the ceiling")
        end
        @bytes = total
        @entries += 1
      end
    end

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
      varint_flags : Bool = false,
      # Whether every entry carries its extended attributes (`-X`). The set is
      # a field of its own at the end of each entry, so both command lines have
      # to ask for it or the entries desynchronise. `-X` is refused below
      # protocol 30, where the block's byte-reduced integers do not exist.
      preserve_xattrs : Bool = false,
      # Whether every entry but a symlink carries its access control list, and
      # every directory its default ACL as well (`-A`). Like the attribute set
      # it is a field of its own in every entry, so both command lines have to
      # ask for it, and it is refused below protocol 30 for the same reason.
      preserve_acls : Bool = false,
      # Whether every entry that is not a directory carries its access time
      # (`-U`). Like the digest it is a field of the same entry, so both
      # command lines have to ask for it; unlike the two blocks above it needs
      # only protocol 28, where the flag word grows the high byte that says the
      # value repeats.
      preserve_atimes : Bool = false,
      # Whether an owner is resolved where it is read, which only a chunked list
      # does: it carries the sender's names inline instead of an id list, so the
      # id map and the name lookup have to happen there. A single list sets
      # nothing here and is resolved afterwards, from its id lists.
      inline_ids : Bool = false,
      # The id maps a *receiving* side applies, one per kind: `--usermap` and
      # `--groupmap`. They are compiled from the command line by `IdMap.parse`
      # and reach the list through this, because the mapping happens where the
      # ids are resolved (`Idents.assign`) and nothing else knows the names the
      # sender gave them.
      user_map : IdMap? = nil,
      group_map : IdMap? = nil,
      # How many bytes an entry's whole-file digest field holds, which is the
      # session's `Checksum::Algorithm#length`: sixteen for MD4, MD5 and
      # `xxh128`, eight for `xxh64` and `xxh3`. It is not a free choice - the
      # digest is written into the middle of every entry, so a reader that
      # sizes it by anything but the negotiated algorithm reads the next entry
      # out of its tail.
      checksum_length : Int32 = FileEntry::DIGEST_SIZE,
      # The `--chmod` edits the list's modes take, once: the sending side applies
      # them where it builds the list and the receiving side where it reads each
      # mode (`read_mode`), so neither side sends or reads an unedited one.
      chmod : ChmodSpec? = nil,
      # Whose attribute names the reader may carry, which is `Xattrs::Policy`
      # and the caller's filter rules: `-X` alone refuses a
      # `system.posix_acl_*` name, while a caller that supplied an `x` rule owns
      # the namespaces and the name is read (`Xattrs.check_name!`). A writer
      # never asks this; it is the receiving side's question.
      xattr_policy : Xattrs::Policy = Xattrs::Policy.new,
      # Whether an id list ends with the *name* of id 0 rather than a bare zero,
      # which is the protocol-30 form (`CF_ID0_NAMES`) a stock recorder writes.
      # The name is read and bounded and resolves to nothing: id 0 is this
      # host's root whichever name the peer used, and the only other thing the
      # form changes is the bytes the list occupies.
      id0_names : Bool = false do
      # Whether the list may close with the marker that carries an I/O error
      # count: the negotiated `CF_SAFE_FLIST` capability below protocol 31, and
      # a rule from 31 on whether or not either side asked for it.
      def safe_end_of_list? : Bool
        safe_flist || protocol >= 31
      end

      # The same options with an owner resolved where it is read, which only a
      # chunked list asks for (`Options#inline_ids`).
      def with_inline_ids : Options
        Options.new(
          preserve_uids: preserve_uids, preserve_gids: preserve_gids,
          preserve_links: preserve_links, devices: devices, specials: specials,
          hard_links: hard_links, checksum: checksum, relative: relative,
          numeric_ids: numeric_ids, protocol: protocol, safe_flist: safe_flist,
          varint_flags: varint_flags, preserve_xattrs: preserve_xattrs,
          preserve_acls: preserve_acls, preserve_atimes: preserve_atimes,
          user_map: user_map, group_map: group_map,
          checksum_length: checksum_length, xattr_policy: xattr_policy,
          id0_names: id0_names, inline_ids: true, chmod: chmod)
      end
    end

    # The mode a landed entry carries, read from the wire with `--chmod` applied
    # once. A repeated mode (`MODE_SAME`) is the previous entry's, which already
    # has it: applying a spec twice is not the same as once (`+X` reads the mode
    # it is applied to), so the edit is made where the wire value is read only.
    # A mode with no file type is a deletion request for a missing name, not a
    # mode, and is left as it came.
    private def self.read_mode(wire : Wire, flag : UInt32, previous : FileEntry?,
                               options : Options) : UInt32
      return previous.try(&.mode) || 0_u32 if flag?(flag, MODE_SAME)

      mode = wire.read_uint
      chmod = options.chmod
      return mode if chmod.nil?

      format = mode & FileEntry::FORMAT_MASK
      return mode if format.zero?

      chmod.tweak(mode, format == FileEntry::FORMAT_DIR, format == FileEntry::FORMAT_LINK)
    end

    # What one direction of a list repeats from the entry before it: the
    # previous name, the previous entry, and the device numbers this side or
    # the peer has already been told. One lives for the length of a single
    # #write or .read.
    class ListState
      property last_name : String
      property previous : FileEntry?
      property last_major : Int32
      property last_dev : Int64

      # The last access time that went out, or the last one that came in, which
      # is what the `ATIME_SAME` bit abbreviates. It is a fact about the last
      # entry that carried an access time and not about the previous entry:
      # a directory carries none, so it leaves this value where it was, exactly
      # as the reference's static does.
      property last_atime : Int64

      def initialize(@last_name = "", @previous = nil, @last_major = 0,
                     @last_dev = 0_i64, @last_atime = 0_i64)
      end
    end

    # The two ACL caches one file list reads or writes. Access ACLs and default
    # ACLs are numbered apart, so an index means a different ACL in one list
    # than in the other, and both are filled in the order the ACLs appeared.
    record AclCaches, access : Acls::Cache = Acls::Cache.new,
      default : Acls::Cache = Acls::Cache.new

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

    # The entry a wire index names. One list's index space starts at zero and
    # has no gaps, so the index is the position.
    def entry_at(index : Int32) : FileEntry?
      index >= 0 && index < @entries.size ? @entries[index] : nil
    end

    # The entry a hard-link reference names. A list is read in arrival order, so
    # while it is being read this is the same question #entry_at answers.
    def leader_at(index : Int32) : FileEntry?
      entry_at(index)
    end

    # The highest wire index this list holds, or -1 while it is empty.
    def last_index : Int32
      @entries.size - 1
    end

    # The wire index of the first entry. One list means zero; a chunk of an
    # incremental transfer starts wherever the chunk before it left off.
    def wire_base : Int32
      0
    end

    # Fills the id lists from the entries, so the peer can look the same
    # names up and use its own numbers. Only the default mode names ids:
    # `--numeric-ids` sends no list at all, and its stealth form sends the
    # numbers without their names, so neither has anything to look up. A side
    # that does not preserve uids or gids has no owner to name either, but
    # `-A` names the ids a received ACL holds, so it needs both lists whatever
    # the owner switches say.
    def resolve_idents(options : Options = Options.new) : Nil
      return unless options.numeric_ids.off?

      @uids = Idents.collect(@entries, acls: options.preserve_acls) if options.preserve_uids || options.preserve_acls
      @gids = Idents.collect(@entries, is_gid: true, acls: options.preserve_acls) if options.preserve_gids || options.preserve_acls
    end

    # Rewrites the owners of the received entries from the id lists, ported
    # from the tail of `flist_recv()`. Only the default mode remaps: with
    # `--numeric-ids` both sides already agree on the numbers, and its
    # stealth form never carried the names to remap with. With `-A` the same
    # maps rewrite the ids the received ACLs name, which is `match_acl_ids()`:
    # an ACL that grants a user by the sender's number grants the wrong user
    # here unless the lists are applied to it too.
    def assign_idents(options : Options = Options.new) : Nil
      # Under `--numeric-ids` no name travels, so there is nothing to look up —
      # but a map still applies, and the reference treats every id as nameless
      # so a numeric rule (or `*`) matches it. With neither a list nor a map
      # there is nothing to do at all.
      return unless options.numeric_ids.off? || options.user_map || options.group_map

      if options.preserve_uids || options.preserve_acls || options.user_map
        Idents.assign(@entries, @uids, acls: options.preserve_acls,
          map: options.user_map, names_sent: options.numeric_ids.off?)
      end
      if options.preserve_gids || options.preserve_acls || options.group_map
        Idents.assign(@entries, @gids, is_gid: true, acls: options.preserve_acls,
          map: options.group_map, names_sent: options.numeric_ids.off?)
      end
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
      wire.coalesced_writes do
        FileList.write_entries(wire, options, @entries, 0, ChunkState.new,
          names_inline: false)

        FileList.write_close(wire, options, io_error)
        write_idents(wire, options)
      end
    end

    # Writes one chunk of an incremental-recursion list, and the word that
    # closes it. A chunk is one directory's entries as the sending walk found
    # them, numbered in the one index space every chunk of the transfer
    # shares: *first_index* is the wire index its first entry takes, and an
    # entry's index is its position in the chunk *as written* until both sides
    # sort it, which is what the reference's `flist_sort_and_clean()` does on
    # each side once a chunk is complete.
    #
    # Two things a chunk cannot leave out and a single list can:
    #
    # * The owners travel inline (`USER_NAME_FOLLOWS`/`GROUP_NAME_FOLLOWS`),
    #   because no id list follows a chunk to look them up in.
    # * A hard-link reference is numbered in the one space the chunks share, so
    #   a follower whose leader sits in an *earlier* chunk carries its own
    #   fields: that chunk, and the leader in it, may already be retired on the
    #   receiving side. That is the reference's `first_hlink_ndx < first_ndx`,
    #   and it is the only place a hard-link reference is not abbreviated.
    #
    # *state* carries what the whole transfer repeats — the previous name and
    # entry, the hard-link groups and the two attribute caches — because rsync
    # keeps those in statics that nothing resets between chunks.
    def self.write_chunk(wire : Wire, options : Options, entries : Array(FileEntry),
                         first_index : Int32, state : ChunkState,
                         io_error : Int32 = 0) : Nil
      wire.coalesced_writes do
        write_entries(wire, options, entries, first_index, state, names_inline: true)
        write_close(wire, options, io_error)
      end
    end

    # What one chunked list carries across its chunks. A chunk cannot own any
    # of it: an attribute set an earlier chunk introduced is one index byte in
    # a later one, and a hard-link group may begin in a chunk that has been
    # retired. rsync keeps the same state in statics of `flist.c`.
    class ChunkState
      # The previous name and entry, and the device numbers already sent.
      getter list : ListState

      # The wire index of each hard-link group's first entry, by identity.
      getter groups : Hash({Int64, Int64}, Int32)

      # The attribute-set cache, filled in the order the sets go out.
      getter xattrs : Xattrs::Cache

      # The ACL caches, kept apart from each other: an index means a different
      # ACL in the access list than in the default one.
      getter acls : AclCaches

      # The name each owner id was found to have here, so a chunk of a thousand
      # files does not ask the system for the same name a thousand times. A nil
      # is an id this host cannot name: no name travels for it and the peer
      # keeps the number that was sent.
      getter names : Hash({UInt32, Bool}, String?)

      def initialize
        @list = ListState.new
        @groups = Hash({Int64, Int64}, Int32).new
        @xattrs = Xattrs::Cache.new
        @acls = AclCaches.new
        @names = Hash({UInt32, Bool}, String?).new
      end
    end

    # The entries themselves, which a single list and a chunk write the same
    # way apart from the two differences *names_inline* and *first_index*
    # carry. A single list starts at zero, so its *first_index* is zero and its
    # numbers are the positions it already wrote.
    protected def self.write_entries(wire : Wire, options : Options,
                                     entries : Array(FileEntry), first_index : Int32,
                                     chunk : ChunkState, names_inline : Bool) : Nil
      entries.each_with_index do |entry, index|
        flagged = FileList.entry_flag(entry, chunk.list, options, chunk.groups,
          first_index + index, names_inline: names_inline, names: chunk.names)
        shared = FileList.prefix_shared?(options) ? FileList.shared_prefix(chunk.list.last_name, entry.name) : 0
        flagged = EntryFlag.new(flagged.flag | NAME_SAME, flagged.leader) if shared > 0
        FileList.write_entry(wire, options, entry, flagged, chunk, first_index,
          names_inline, shared)
        chunk.list.last_name = entry.name
      end
    end

    # Whether the names of a list share their prefix with the one before, the
    # way stock rsync writes them. Below protocol 30 a stock receiver under
    # `--relative` reads a directory below a top directory as having content of
    # its own only when its entry carries `NAME_SAME`: one without it is taken
    # for an implied parent, so its names are left out of `--delete`'s reach
    # (issue 181). Only that case is compressed, so other lists keep their bytes.
    protected def self.prefix_shared?(options : Options) : Bool
      options.relative && options.protocol < 30
    end

    # The bytes two names have in common, at most 255 (the one byte the wire
    # gives the count), for the name-prefix compression of #prefix_shared?.
    protected def self.shared_prefix(previous : String, name : String) : Int32
      limit = {previous.bytesize, name.bytesize, 255}.min
      count = 0
      while count < limit && previous.byte_at(count) == name.byte_at(count)
        count += 1
      end
      count
    end

    # One entry: its flag word, its name, and then either the abbreviated
    # follower form or every field it carries.
    protected def self.write_entry(wire : Wire, options : Options, entry : FileEntry,
                                   flagged : EntryFlag, chunk : ChunkState,
                                   first_index : Int32, names_inline : Bool,
                                   shared : Int32 = 0) : Nil
      FileList.write_flag(wire, flagged.flag, entry, options)
      if shared > 0
        wire.write_byte(shared.to_u8)
        wire.write_varint30(entry.name.bytesize - shared, options.protocol)
        wire.write_bytes(entry.name.to_slice[shared..])
      else
        wire.write_varint30(entry.name.bytesize, options.protocol)
        wire.write_bytes(entry.name.to_slice)
      end

      # A follower's entry stops at the reference: everything else about it is
      # the first entry's, which the reader copies. Its attribute set and its
      # ACL still travel, because the wire carries one of each for every entry
      # and a peer that is not folding the group would read the next entry's
      # flags out of the middle of them.
      #
      # A leader in an earlier chunk is the exception: its chunk may already be
      # retired over there, so the entry carries its own fields after the
      # reference. The reference is written either way.
      if leader = flagged.leader
        wire.write_varint(leader)
        if leader >= first_index
          FileList.write_tail(wire, options, entry, chunk, names_inline)
          return
        end
      end

      FileList.write_fields(wire, options, entry, flagged.flag, chunk, names_inline)
      FileList.write_tail(wire, options, entry, chunk, names_inline)
    end

    # Every field an entry carries after its name: its size, its stamp, its
    # mode, its access time, its owners, its device number, its link target, its
    # hard-link identity and the digest `--checksum` puts in the list. A
    # follower of an earlier chunk reaches this too, which is what makes it a
    # full entry.
    protected def self.write_fields(wire : Wire, options : Options, entry : FileEntry,
                                    flag : UInt32, chunk : ChunkState,
                                    names_inline : Bool) : Nil
      wire.write_varlong30(entry.size, 3, options.protocol)
      if options.protocol >= 30
        wire.write_varlong(entry.mtime, 4)
      else
        # Four bytes cannot hold a wider time, and stock rsync keeps the low 32
        # bits (measured: a 1965 file arrives as 2101, a 2110 file as 1973).
        wire.write_uint((entry.mtime & 0xffff_ffff_i64).to_u32)
      end
      wire.write_varint(entry.mtime_nsec.to_i32) if (flag & MOD_NSEC) != 0
      wire.write_uint(entry.mode)
      FileList.write_atime(wire, entry, flag, options)
      FileList.write_owner_fields(wire, options, entry, flag, chunk, names_inline)
      FileList.write_rdev(wire, entry, flag, options)
      FileList.write_link(wire, entry, options) if entry.symlink? && options.preserve_links
      FileList.write_identity(wire, entry, flag, options)
      wire.write_bytes(FileList.digest_field(entry, options)) if FileList.sends_digest?(entry, options)
    end

    # The access time `-U` puts in the entry: a byte-reduced integer with a
    # four-byte floor right after the mode, and nothing at all when the
    # `ATIME_SAME` bit says it repeats the last one that went out. A directory
    # carries neither the value nor the bit, because it has no access time on
    # the wire at all.
    #
    # The reference writes the field with the same `write_varlong(…, 4)` at
    # every protocol, so a four-byte floor is the whole of it and the value is
    # never the fixed integer a below-30 modification time is.
    protected def self.write_atime(wire : Wire, entry : FileEntry, flag : UInt32,
                                   options : Options) : Nil
      return unless FileList.carries_atime?(entry, options)
      return if (flag & ATIME_SAME) != 0

      wire.write_varlong(entry.atime, 4)
    end

    # Whether this entry carries an access time: `-U` is on, and the entry is
    # not a directory.
    protected def self.carries_atime?(entry : FileEntry, options : Options) : Bool
      options.preserve_atimes && !entry.directory?
    end

    # The bit that says this entry's access time repeats the last one written.
    # It is computed *before* the entry goes out, and it updates the value it
    # compares against as it goes, which is what the reference's static does:
    # an entry that carries its own value becomes the new value.
    protected def self.atime_flag(entry : FileEntry, state : ListState,
                                  options : Options) : UInt32
      return 0_u32 unless FileList.carries_atime?(entry, options)

      same = entry.atime == state.last_atime
      state.last_atime = entry.atime unless same
      same ? ATIME_SAME : 0_u32
    end

    # The two owner fields, and the names a chunk carries after them.
    protected def self.write_owner_fields(wire : Wire, options : Options,
                                          entry : FileEntry, flag : UInt32,
                                          chunk : ChunkState, names_inline : Bool) : Nil
      if options.preserve_uids
        FileList.write_owner(wire, entry.uid, options)
        if names_inline && (flag & USER_NAME_FOLLOWS) != 0
          FileList.write_owner_name(wire, entry.uid, chunk)
        end
      end
      return unless options.preserve_gids

      FileList.write_owner(wire, entry.gid, options)
      return unless names_inline && (flag & GROUP_NAME_FOLLOWS) != 0

      FileList.write_owner_name(wire, entry.gid, chunk, is_gid: true)
    end

    # What every entry ends with: the ACL block `-A` puts there and the
    # attribute set `-X` puts there after it. A follower reaches this with
    # nothing else before it.
    protected def self.write_tail(wire : Wire, options : Options, entry : FileEntry,
                                  chunk : ChunkState, names_inline : Bool) : Nil
      FileList.write_acls(wire, entry, options, chunk, names_inline)
      Xattrs.write(wire, entry.xattrs, chunk.xattrs) if options.preserve_xattrs
    end

    # The owner's name right after its id, which only a chunked list sends: one
    # byte of length and then the name, so the peer can look up its own number
    # for that owner with no id list to help it. The flag is set only when the
    # name is really there (see #entry_flag), so this always writes the byte
    # and the bytes the reader is waiting for.
    protected def self.write_owner_name(wire : Wire, id : UInt32, chunk : ChunkState,
                                        is_gid : Bool = false) : Nil
      name = chunk.names[{id, is_gid}]?.to_s
      wire.write_byte(name.bytesize.to_u8)
      wire.write_bytes(name.to_slice)
    end

    # The ACL block `-A` puts in an entry: the access ACL, and then the default
    # ACL a directory carries. A symlink has neither, because a link has no
    # permissions of its own. The block comes after every other field and
    # before the attribute block, which is the order stock rsync writes it in.
    #
    # *names_inline* is what a chunk sets, and it reaches the ACLs too: a chunk
    # carries no id list, so a named entry carries the name its id has here
    # (`Acls.write`) exactly as an owner does, and only the chunk's name cache
    # keeps that from being one lookup per entry.
    protected def self.write_acls(wire : Wire, entry : FileEntry, options : Options,
                                  chunk : ChunkState, names_inline : Bool) : Nil
      return unless options.preserve_acls
      return if entry.symlink?

      names = names_inline ? chunk.names : nil
      Acls.write(wire, entry.access_acl || Acl.empty, chunk.acls.access, names)
      if entry.directory?
        Acls.write(wire, entry.default_acl || Acl.empty, chunk.acls.default, names)
      end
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
            options.safe_end_of_list?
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

    # The slash a directory's name carries after its name, which the path order
    # below compares as part of the text.
    SLASH = '/'.ord.to_u8

    # Orders two entries the way the negotiated protocol sorts the list, which
    # is what turns a position into an index. Below 29 that is a plain byte
    # comparison of the names.
    #
    # From 29 rsync compares the two as paths, which is `f_name_cmp` written
    # as a walk over the two names: a name's positions are its components,
    # each carrying the slash a directory's name has after it and a file's own
    # last one carrying none, an item sorts before a path (a file before a
    # sibling directory of the same name), and the slash itself takes part in
    # the byte comparison. That last part is not a detail: `a b/` sorts before
    # `a/` because a space is below a slash, which a comparison of bare
    # component names would get backwards. The transfer root is the exception,
    # an item with no name at all, which is what puts it first.
    #
    # The walk compares the two names where they are, one component at a time.
    # The state machine it replaces rebuilt both names into arrays of strings
    # for every comparison, which a sort of 5000 entries paid for a million
    # times over.
    def self.compare_entries(a : FileEntry, b : FileEntry, protocol : Int32) : Int32
      return compare_names(a.name, b.name) if protocol < 29

      compare_paths(a, b)
    end

    # One position of a name in the path order: where its component ends, and
    # whether it is the name's last position and an item rather than a path.
    private record Position, stop : Int32, last : Bool, item : Bool

    # The position of the name's component at `pos`. The transfer root is one
    # position: an item with no name at all, which is what puts it first
    # whatever its mode says.
    private def self.position_at(name : Bytes, pos : Int32, root : Bool,
                                 directory : Bool) : Position
      stop = name.index(SLASH, pos) || name.size
      last = stop == name.size
      Position.new(stop, last, last && (root || !directory))
    end

    # The two names compared position by position. A component that ended its
    # name is that name's last position, and the name that ran out of positions
    # first sorts first once everything shared agrees.
    private def self.compare_paths(a : FileEntry, b : FileEntry) : Int32
      aroot = a.name == "."
      broot = b.name == "."
      an = aroot ? Bytes.empty : a.name.to_slice
      bn = broot ? Bytes.empty : b.name.to_slice
      adir = a.directory?
      bdir = b.directory?
      apos = 0
      bpos = 0

      loop do
        left = position_at(an, apos, aroot, adir)
        right = position_at(bn, bpos, broot, bdir)

        return -1 if left.item && !right.item
        return 1 if right.item && !left.item

        diff = compare_component(an, apos, left.stop - apos, left.item,
          bn, bpos, right.stop - bpos, right.item)
        return diff unless diff.zero?

        return 0 if left.last && right.last
        return -1 if left.last
        return 1 if right.last

        apos = left.stop + 1
        bpos = right.stop + 1
      end
    end

    # One position of each name compared: the component's bytes first and then
    # the slash a path carries and an item does not, which is the trailing byte
    # of the position's text rather than anything in the name.
    private def self.compare_component(an : Bytes, apos : Int32, alen : Int32, aitem : Bool,
                                       bn : Bytes, bpos : Int32, blen : Int32, bitem : Bool) : Int32
      shared = Math.min(alen, blen)
      index = 0
      while index < shared
        left = an[apos + index]
        right = bn[bpos + index]
        return -1 if left < right
        return 1 if left > right

        index += 1
      end

      return 0 if alen == blen

      # One component is the other's prefix, so what follows it decides: the
      # slash the position carries, or the other name's next byte.
      if alen < blen
        return -1 if aitem

        left = SLASH
        right = bn[bpos + alen]
      else
        return 1 if bitem

        left = an[apos + blen]
        right = SLASH
      end

      left == right ? 0 : (left < right ? -1 : 1)
    end

    # Sorts the entries into the order their wire indices refer to, and leaves
    # the copy of a repeated name that kept it where the peer keeps it: in the
    # first slot of the run the copies sort into.
    #
    # A request names a position, not a name, and the peer answers from the copy
    # it kept in that position — measured against stock rsync 3.5.0 at protocol
    # 27, whose own receiving side asks for the first slot of the run (the second
    # slot of a two-copy run names the copy a fold emptied). The two copies
    # compare equal, so either can sort first; this puts the survivor there
    # whatever the sort did.
    def sort_by_name!(protocol : Int32 = Session::DEFAULT_PROTOCOL,
                      on_repeat : Proc(String, Int32, Nil)? = nil) : Nil
      @entries.sort! { |a, b| FileList.compare_entries(a, b, protocol) }
      if told = on_repeat
        FileList.each_repeat(@entries, 0) { |name, position| told.call(name, position) }
      end
      place_survivors!
    end

    # Each repeat of a sorted run of names, as stock's clean names it: every copy
    # but the first of the run, with its position (*base* plus its slot in
    # *entries*). A repeat is named whichever copy the fold emptied.
    def self.each_repeat(entries : Array(FileEntry), base : Int32, &block : String, Int32 -> Nil) : Nil
      index = 0
      while index < entries.size
        name = entries[index].name
        stop = index + 1
        while stop < entries.size && entries[stop].name == name
          stop += 1
        end
        (index + 1...stop).each { |slot| block.call(name, base + slot) }
        index = stop
      end
    end

    # Moves the copy of a repeated name that kept it to the head of the run its
    # copies sort into. A list with no repeat is left exactly as it sorted.
    private def place_survivors! : Nil
      index = 0
      while index < @entries.size
        name = @entries[index].name
        stop = index + 1
        while stop < @entries.size && @entries[stop].name == name
          stop += 1
        end
        if stop - index > 1
          if (position = (index...stop).find { |slot| !@entries[slot].folded? }) && position > index
            survivor = @entries[position]
            position.downto(index + 1) { |slot| @entries[slot] = @entries[slot - 1] }
            @entries[index] = survivor
          end
        end
        index = stop
      end
    end

    # Reads entries until the terminating zero byte, then the id lists.
    #
    # The list is bounded as it arrives: a peer that never sends its zero byte
    # would otherwise be able to fill memory with entries. The ceiling is the
    # connection's `--max-alloc` unless *ceiling* says otherwise (a spec's
    # small one). A name the peer sends twice is one entry named twice — a
    # stock sender writes that when one `--relative` argument implies a
    # directory another one names — and the repeat is settled against the copy
    # that holds the name (`settle_repeat`) rather than refused.
    def self.read(wire : Wire, options : Options = Options.new,
                  ceiling : Int64? = nil) : FileList
      list = new
      state = ListState.new
      seen = Hash(String, FileEntry).new
      budget = Budget.new(ceiling || list_ceiling(wire.max_alloc))
      xattrs = Xattrs::Cache.new
      acls = AclCaches.new

      loop do
        flag = read_flag(wire, options)
        # With the byte-reduced flag word the list ends with a zero and always
        # names its I/O error count after it; there is no marker bit to spend.
        if options.varint_flags
          if flag.zero?
            list.io_error = wire.read_varint
            break
          end
        elsif options.protocol >= 30 && options.safe_end_of_list? &&
              flag == (EXTENDED_FLAGS | IO_ERROR_ENDLIST)
          # From protocol 30 the closing word can name an I/O error count
          # instead of being a lone zero, and the list ends either way.
          list.io_error = wire.read_varint
          break
        end
        break if flag.zero?

        entry = read_entry(wire, flag, state, options, list, xattrs, acls, budget)
        list.entries << entry
        if survivor = seen[entry.name]?
          seen[entry.name] = settle_repeat(survivor, entry)
        else
          seen[entry.name] = entry
        end
        state.previous = entry
      end

      check_parents_listed!(list.entries) if options.protocol < 30
      read_idents(wire, list.uids, list.gids, options)
      list
    end

    # Below protocol 30 a single list must name the parent of every entry as a
    # directory of its own: a receiving side refuses a name whose parent is not
    # in the list, "invalid path from sender" (stock 3.5.0 at 27, 28 and 29,
    # measured under `-R --no-implied-dirs`, which is what leaves the parents
    # out). From 30 the parents travel marked, and no check applies. The check
    # is order-free: a parent counts wherever it sits in the list, and a file
    # or link of that name does not count (issue 209). A typeless entry
    # (`--delete-missing-args`, see #mode_less?) is exempt: stock 3.5.0 takes
    # one whose parent is absent, with a warning, and so does it not refuse a
    # typeless name under a missing parent (measured at 27 and 30, push and pull).
    private def self.check_parents_listed!(entries : Array(FileEntry)) : Nil
      directories = Set(String).new
      entries.each { |entry| directories << clean_name(entry.name) if entry.directory? }
      entries.each do |entry|
        next if entry.mode_less?

        cleaned = clean_name(entry.name)
        slash = cleaned.rindex('/') || next
        next if directories.includes?(cleaned[0, slash])

        raise ProtocolError.new("invalid path from sender: #{entry.name}")
      end
    end

    # Cleans a pathname the way `clean_fname()` does in the reference: no
    # trailing slash, no leading or interior `.` component, and a name that
    # cleans away becomes `.`. The names validation has already refused doubled
    # slashes, leading slashes and backtracking.
    def self.clean_name(name : String) : String
      parts = name.split('/')
      kept = [] of String
      parts.each_with_index do |part, index|
        next if part.empty?
        next if part == "." && index != parts.size - 1

        kept << part
      end
      kept.empty? ? "." : kept.join('/')
    end

    # Settles a second copy of a name the list already holds against the copy
    # that holds it, and returns the copy that keeps the name; the other is
    # emptied (`FileEntry#folded?`), so the sink is told about one entry and not
    # two. This is what stock rsync's `flist_sort_and_clean()` does with one name
    # written twice, and `FileChunks#fold` makes the same decision inside a
    # chunk.
    #
    # Two copies of one type: the copy that arrived first keeps the name, and
    # the emptied copy keeps its place in the list, because a request names a
    # position in the sorted list and the peer's own list keeps the slot
    # (`sort_by_name!` puts the survivor in the slot the peer answers from).
    # Two directories fold with the marks of both, since a name the command line
    # gave is one the transfer has content for whichever order the two copies
    # came in (measured: stock gives the destination directory the source's mode
    # and stamp for `-aR dir/ dir/file` in both orders). The marks fold by what
    # a scan reads, not by copying every flag: the merged entry is a scan root
    # only when one copy is a root (top, not implied), and it is implied only when
    # both copies are. An implied parent's top mark is no root: a listed bare
    # name (`p/n`) beside the implied parent of `p/n/f` leaves `p/n` unscanned
    # in both orders, which is how stock keeps the names beside what the list
    # gives (measured at protocols 30 and 31, issue 208).
    #
    # A directory and something else: the directory keeps the name whichever
    # copy came first, and the other is emptied and never created. Measured on
    # stock 3.5.0: `rsync -a p q/ DEST/` with the file `p` and the directory
    # `q/p` leaves the directory, and the same with a symlink, a fifo or a
    # device in place of the file, in both argument orders, at protocols 27 to
    # 31. A peer may not change what a path holds while naming it twice, and a
    # symlink that is never created cannot be written through: the files below
    # the directory land in a real directory.
    def self.settle_repeat(survivor : FileEntry, repeat : FileEntry) : FileEntry
      keeper, emptied =
        if repeat.directory? && !survivor.directory?
          {repeat, survivor}
        else
          {survivor, repeat}
        end

      # A scan root is top and not implied (`delete.cr` reads it that way). The
      # emptied copy's top mark counts only when that copy is a root itself: an
      # implied copy's top mark must not make the merged entry one.
      root = (keeper.top_level? && !keeper.implied_dir?) ||
             (emptied.top_level? && !emptied.implied_dir?)
      emptied.folded = true
      keeper.implied_dir = keeper.implied_dir? && emptied.implied_dir?
      # Content travels if either copy carries it, so the merged entry is
      # without content only when both are.
      keeper.no_content = keeper.no_content? && emptied.no_content?
      # An implied entry is top (a parent the list reaches through), as read off
      # the wire; a merged entry that is no longer implied is top only as a root.
      keeper.top_level = root || keeper.implied_dir?
      keeper
    end

    # The flag word of one entry, or the byte that ends the list. From protocol
    # 28 a low byte with the marker set is followed by the entry's real high
    # byte, which arrives after the terminator has been ruled out. Protocol 30
    # keeps that shape; only the meaning of the high bits changed. With
    # `CF_VARINT_FLIST_FLAGS` the whole word is a byte-reduced integer and no
    # marker bit exists at all.
    #
    # Public because a chunked list (#read_entry's other caller) frames each
    # chunk with exactly the same word.
    def self.read_flag(wire : Wire, options : Options) : UInt32
      if options.varint_flags
        flag = wire.read_varint
        raise ProtocolError.new("file-list flag word #{flag} is negative") if flag < 0

        return flag.to_u32
      end

      flag = wire.read_byte.to_u32
      return flag if flag.zero? || options.protocol < 28 || (flag & EXTENDED_FLAGS).zero?

      flag | (wire.read_byte.to_u32 << 8)
    end

    # One entry, for a caller that reads a list in pieces: #read loops over
    # this plus the id lists, and the chunk reader of incremental recursion
    # calls it once per entry of a chunk. *list* is where a hard-link reference
    # is resolved, and *state* carries the repeats a whole list shares.
    # *budget* is charged once the name is read and before the entry object
    # exists; the name itself is at most MAX_PATH bytes, so a refused entry
    # costs one such name and nothing more.
    def self.read_entry(
      wire : Wire,
      flag : UInt32,
      state : ListState,
      options : Options,
      list : LeaderLookup,
      xattrs : Xattrs::Cache,
      acls : AclCaches,
      budget : Budget,
    ) : FileEntry
      wire_name, sink_name = read_name(wire, flag, state.last_name, options)
      budget.charge!(wire_name.bytesize)
      state.last_name = wire_name
      entry = FileEntry.new(sink_name)
      if follower?(flag, options)
        return read_follower(wire, flag, state, options, list, entry, xattrs, acls)
      end

      read_fields(wire, flag, state, options, entry)
      read_tail(wire, flag, options, entry, xattrs, acls)
      entry
    end

    # Every field of an entry from its size onwards, read in the order stock
    # rsync writes them. Split out of #read_entry because a hard-link follower
    # of an earlier chunk carries the same fields rather than a reference to a
    # leader's, so the same reads serve both.
    private def self.read_fields(wire : Wire, flag : UInt32, state : ListState,
                                 options : Options, entry : FileEntry) : Nil
      previous = state.previous
      entry.size = read_size(wire, options)
      entry.mtime = read_mtime(wire, flag, previous, options)
      entry.mtime_nsec = read_nsec(wire) if options.protocol >= 31 && flag?(flag, MOD_NSEC)
      entry.mode = read_mode(wire, flag, previous, options)
      check_name_shape!(entry)
      entry.top_level = entry.directory? && flag?(flag, TOP_LEVEL)
      # `NO_CONTENT_DIR` alone is a directory the list names without its
      # content (`-d`, or a `--files-from` name): stock reads only the pair
      # with `TOP_LEVEL` as an implied parent (`FLAG_IMPLIED_DIR`), and a
      # named one keeps its attributes under `--no-implied-dirs` (issue 179).
      entry.implied_dir = options.protocol >= 30 && (flag & NO_CONTENT_DIR) != 0 &&
                          entry.top_level?
      # The mark alone, without `TOP_LEVEL`, is what stock reads as a directory
      # with no content (a mount point under `-x`); the deletion scan honours it
      # wherever the directory is, not only as an implied parent.
      entry.no_content = options.protocol >= 30 && (flag & NO_CONTENT_DIR) != 0 &&
                         entry.directory?
      read_atime(wire, flag, state, options, entry)
      refuse_stray_owner_name!(flag, options)
      read_ownership(wire, flag, previous, options, entry)
      read_linkage(wire, flag, state, options, entry)
    end

    # A file's length. The byte-reduced form from protocol 30 is signed, and a
    # negative length is no file: refused here so that nothing later does
    # arithmetic on it (below 30, `read_long` refuses it already).
    private def self.read_size(wire : Wire, options : Options) : Int64
      size = wire.read_varlong30(3, options.protocol)
      raise ProtocolError.new("negative file size #{size}") if size < 0

      size
    end

    # The access time `-U` puts right after the mode, or the last one read when
    # the `ATIME_SAME` bit says this entry repeats it. A directory carries
    # neither, so the value stays zero for one and no bit is consulted: a flag
    # belonging to a directory's entry means something else entirely.
    #
    # The value is a signed 64-bit count at every protocol that carries it
    # (measured: stock rsync round-trips a 1965 and a 2110 access time at 28, 29
    # and 31), so any value the peer sends is a time.
    private def self.read_atime(wire : Wire, flag : UInt32, state : ListState,
                                options : Options, entry : FileEntry) : Nil
      return unless carries_atime?(entry, options)

      if flag?(flag, ATIME_SAME)
        entry.atime = state.last_atime
        return
      end

      entry.atime = wire.read_varlong(4)
      state.last_atime = entry.atime
    end

    # A name that follows an owner this side does not read has nowhere to go,
    # and skipping it would mean reading past a field the peer wrote: refuse
    # rather than let the next entry's flags be read out of its middle.
    private def self.refuse_stray_owner_name!(flag : UInt32, options : Options) : Nil
      return unless options.protocol >= 30

      stray_uid = !options.preserve_uids && flag?(flag, USER_NAME_FOLLOWS)
      stray_gid = !options.preserve_gids && flag?(flag, GROUP_NAME_FOLLOWS)
      # Spelled as two raises rather than one message: which of the two was
      # stray is the whole diagnosis.
      raise ProtocolError.new("a uid name follows a uid this side does not read") if stray_uid
      raise ProtocolError.new("a gid name follows a gid this side does not read") if stray_gid
    end

    # What every entry ends with: the digest `--checksum` puts in the list, the
    # ACL block `-A` puts there, the attribute set `-X` puts there after it,
    # and the hard-link marking a protocol-30 peer sets. A follower never
    # reaches this: its entry stopped at the reference, and only its two blocks
    # followed.
    private def self.read_tail(wire : Wire, flag : UInt32, options : Options,
                               entry : FileEntry, xattrs : Xattrs::Cache,
                               acls : AclCaches) : Nil
      entry.digest = wire.read_bytes(options.checksum_length) if sends_digest?(entry, options)
      read_acls(wire, options, entry, acls)
      entry.xattrs = Xattrs.read(wire, xattrs, options.xattr_policy) if options.preserve_xattrs
      return unless options.protocol >= 30 && (flag & HARDLINKED) != 0

      entry.hard_linked = true unless entry.directory?
    end

    # The ACL block `-A` puts in an entry: the access ACL, and then the default
    # ACL a directory carries. A symlink carries neither, because a link has no
    # permissions of its own. The block sits before the attribute block and
    # after every other field of the entry, which is the order stock rsync
    # writes it in.
    private def self.read_acls(wire : Wire, options : Options, entry : FileEntry,
                               caches : AclCaches) : Nil
      return unless options.preserve_acls
      return if entry.symlink?

      entry.access_acl = Acls.read(wire, caches.access, options)
      entry.default_acl = Acls.read(wire, caches.default, options) if entry.directory?
    end

    # Whether this entry is a protocol-30 hard-link follower, which the list
    # sends as nothing but its name and the index of its group's first entry.
    private def self.follower?(flag : UInt32, options : Options) : Bool
      options.protocol >= 30 && options.hard_links &&
        (flag & HARDLINKED) != 0 && (flag & HARDLINK_FIRST).zero?
    end

    # A hard-link follower: the index of its group's first entry, and then
    # either nothing at all or the entry's whole field set.
    #
    # A leader in the *same* chunk is named and the entry stops there, since
    # every field is the leader's and the leader was read a moment ago. A
    # leader in an *earlier* chunk is named too, but the entry carries its own
    # fields: by the time it arrives, the chunk the leader lives in may already
    # be retired on this side (rsync frees a chunk the moment its directory is
    # done), so the reader cannot copy from it. That is `first_hlink_ndx <
    # first_ndx` upstream, and it is why the abbreviated and full forms differ.
    private def self.read_follower(wire : Wire, flag : UInt32, state : ListState,
                                   options : Options, list : LeaderLookup,
                                   entry : FileEntry, xattrs : Xattrs::Cache,
                                   acls : AclCaches) : FileEntry
      index = wire.read_varint
      if index < 0 || index > list.last_index
        raise ProtocolError.new(
          "hard-link reference #{index} does not name an entry already read")
      end

      leader = list.leader_at(index)
      unless leader
        raise ProtocolError.new("hard-link reference #{index} names no entry")
      end

      if index < list.wire_base
        read_fields(wire, flag, state, options, entry)
        read_tail(wire, flag, options, entry, xattrs, acls)
        entry.hard_linked = true unless entry.directory?
        entry.hard_link_leader = leader.name
        return entry
      end

      copy_from_leader(wire, options, entry, leader, xattrs, acls)
    end

    # Fills in an abbreviated follower from its group's first entry. The wire
    # says only which entry that is; size, time, mode, owner, device and link
    # are all the leader's, which is already read because a reference only
    # points backwards.
    private def self.copy_from_leader(wire : Wire, options : Options, entry : FileEntry,
                                      leader : FileEntry, xattrs : Xattrs::Cache,
                                      acls : AclCaches) : FileEntry
      entry.size = leader.size
      entry.mtime = leader.mtime
      entry.mtime_nsec = leader.mtime_nsec
      entry.atime = leader.atime
      entry.mode = leader.mode
      entry.uid = leader.uid
      entry.gid = leader.gid
      entry.rdev = leader.rdev
      entry.link = leader.link
      entry.hard_linked = true
      entry.hard_link_leader = leader.name
      check_name_shape!(entry)

      # The reference is the whole entry, but its two blocks still follow it:
      # stock rsync sends an ACL and an attribute set for a follower too,
      # usually as a reuse of the leader's, and a reader that stopped at the
      # reference would take the next entry's flags out of the middle of them.
      # They are read once the leader's mode is in place, since which blocks an
      # entry has is decided by its kind.
      read_acls(wire, options, entry, acls)
      entry.xattrs = Xattrs.read(wire, xattrs, options.xattr_policy) if options.preserve_xattrs
      entry
    end

    # The modification time: a 32-bit integer below protocol 30, and the
    # byte-reduced signed 64-bit form from it. The 32 bits are taken as
    # unsigned, which is how stock rsync reads them, so a time the sender
    # narrowed lands where stock would put it.
    private def self.read_mtime(wire : Wire, flag : UInt32, previous : FileEntry?,
                                options : Options) : Int64
      return previous.try(&.mtime) || 0_i64 if flag?(flag, TIME_SAME)

      unless options.protocol >= 30
        return wire.read_uint.to_i64
      end

      wire.read_varlong(4)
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
        entry.uid = read_one_owner(wire, flag, previous.try(&.uid), options,
          UID_SAME, USER_NAME_FOLLOWS, false)
      end
      if options.preserve_gids
        entry.gid = read_one_owner(wire, flag, previous.try(&.gid), options,
          GID_SAME, GROUP_NAME_FOLLOWS, true)
      end
    end

    # One of the two owner fields: repeated from the previous entry when the
    # flag says so, and otherwise read as an id — with the owner's name after it
    # when a chunked list sent one.
    private def self.read_one_owner(wire : Wire, flag : UInt32, previous_id : UInt32?,
                                    options : Options, same_bit : UInt32,
                                    name_bit : UInt32, is_gid : Bool) : UInt32
      return previous_id || 0_u32 if flag?(flag, same_bit)

      id = read_owner(wire, options)
      name = ""
      if options.protocol >= 30 && flag?(flag, name_bit)
        name = read_owner_name(wire, id)
      end

      resolve_owner(wire, id, name, options, is_gid)
    end

    # The id an owner takes here. A *chunked* list is the only one that carries
    # the sender's name in the entry itself, so it is the only place an owner is
    # resolved as it is read: the id map first, then this host's number for the
    # name, then the number that was sent. A single list carries no names inline
    # and resolves its owners from the id lists afterwards
    # (`FileList#assign_idents`), which is where the map reaches that path — and
    # applying it twice would map a rule's own output again.
    private def self.resolve_owner(wire : Wire, id : UInt32, name : String,
                                   options : Options, is_gid : Bool) : UInt32
      return id unless options.inline_ids

      map = is_gid ? options.group_map : options.user_map
      mapped = map.try(&.map(id, name))
      return mapped if mapped
      return id unless options.numeric_ids.off?
      return id if name.empty?

      Idents.resolve_name(name, is_gid) || id
    end

    # The owner's name, which a chunked list carries inline because there are no
    # id lists to look it up in: one byte of length and then the name, right
    # after the id. What the name is for is what the id lists are for — finding
    # this host's own number for that owner — so the local id replaces the
    # sender's and a name this host does not know leaves the number alone.
    #
    # The bytes are always consumed, whatever `--numeric-ids` says: a peer that
    # sent the flag wrote them, and stopping short would read the next entry's
    # flags out of the middle of a name.
    private def self.read_owner_name(wire : Wire, id : UInt32) : String
      length = wire.read_byte.to_i32
      return "" if length.zero?

      name = wire.read_bytes(length)
      raise ProtocolError.new("identifier #{id} name contains a NUL byte") if name.index(0_u8)

      String.new(name)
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

        entry.device = read_identity_bits(wire)
        entry.inode = read_identity_bits(wire)
        return
      end

      # From protocol 30 the identity is a reference the entry carried before
      # its fields, so nothing travels here.
      return if options.protocol >= 30

      # The pair follows the flag whatever the mode says, which is what rsync
      # reads: gating on the mode here would leave the pair in the stream as
      # the next entry's flags.
      return unless options.hard_links && (flag & HARDLINKED) != 0

      entry.device = (flag & DEV_SAME) != 0 ? state.last_dev : (state.last_dev = read_identity_bits(wire))
      entry.inode = read_identity_bits(wire)
      entry.hard_linked = !entry.directory?
    end

    # A device or inode is an identity, not a signed length: the writer sends
    # the value's 64 bits, so one with the high bit set arrives as a negative
    # `Int64` and is kept as the same bit pattern rather than refused.
    private def self.read_identity_bits(wire : Wire) : Int64
      wire.read_ulong.unsafe_as(Int64)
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
    ) : {String, String}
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
      # The suffix is read straight into the name's own buffer, where the copy
      # the C makes of it lands: a second allocation and a copy per entry buy
      # nothing.
      wire.read_bytes_into(name[shared, length]) unless length.zero?
      # A NUL byte is not something a path can carry. `String.new` accepts it
      # happily, and the failure would surface later from `File.open` as an
      # ordinary filesystem error instead of a clean protocol refusal.
      raise ProtocolError.new("pathname contains a NUL byte") if name.index(0_u8)

      wire_name = String.new(name)
      {wire_name, validate_path!(wire_name, options)}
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
    #
    # A name whose last component is `.` (`.`, `./.`, `a/.`, and `/.` under
    # `--relative`) denotes the directory it hangs off, and a lone one is the
    # transfer root, which is the destination itself. A non-directory there
    # would replace or redirect what the sink holds at that path, and a
    # typeless one would ask for it to be deleted; stock rsync never sends
    # either, so both are refused. The test is two bytes at the end of the
    # name, since this runs for every entry.
    private def self.check_name_shape!(entry : FileEntry) : Nil
      return if entry.directory?

      name = entry.name
      if name.ends_with?('/')
        raise ProtocolError.new("pathname #{name} ends with a slash but is not a directory")
      end

      last = name.bytesize - 1
      if name.to_unsafe[last] == '.'.ord && (last.zero? || name.to_unsafe[last - 1] == '/'.ord)
        raise ProtocolError.new("pathname #{name} names a directory itself but is not a directory")
      end
    end

    private def self.read_link(wire : Wire, options : Options = Options.new) : String
      length = read_length(wire, options)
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

    # The bytes of the digest field this entry sends, cut or zeroed to the
    # length the negotiated algorithm gives. A digest the sending side computed
    # is already that long; the shorter case is the all-zero digest an entry
    # that carries nothing holds, which below protocol 28 travels for
    # directories, links and special files too. A real digest of the wrong
    # length would mean the entry was built for another session's algorithm,
    # and writing it would shift every field after it.
    def self.digest_field(entry : FileEntry, options : Options) : Bytes
      digest = entry.digest
      return digest if digest.size == options.checksum_length
      return Bytes.new(options.checksum_length) if digest.all?(&.zero?)

      raise ProtocolError.new(
        "a #{digest.size}-byte digest cannot travel as the " \
        "#{options.checksum_length} bytes this session's algorithm sends")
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

      read_length(wire, options)
    end

    # A length the peer chose: a plain integer below protocol 30, and the
    # byte-reduced form from it, which is signed and so has to be checked.
    # Below 30 `read_size` already refuses a negative one.
    private def self.read_length(wire : Wire, options : Options) : Int32
      return wire.read_size unless options.protocol >= 30

      length = wire.read_varint
      raise ProtocolError.new("negative length #{length}") if length < 0

      length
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

    # The flag word of one entry, and the first-entry index when the entry is a
    # hard-link follower the closing part of the entry leaves out. Below
    # protocol 28 the hardlink bit (0x200) has no room in the flag byte and
    # both sides derive it from the options and the mode, so setting it here
    # would only discard it again.
    private record EntryFlag, flag : UInt32, leader : Int32?

    # *index* is the entry's wire index, which a hard-link group's first entry
    # is remembered by. *names_inline* is what a chunk sets: the owner names
    # travel after their ids, since a chunk carries no id list. A name this host
    # cannot give an id, and a list with `--numeric-ids`, set no bit at all —
    # the peer then keeps the number, exactly as it would with no id list.
    protected def self.entry_flag(entry : FileEntry, state : ListState,
                                  options : Options, groups : Hash({Int64, Int64}, Int32),
                                  index : Int32, names_inline : Bool = false,
                                  names : Hash({UInt32, Bool}, String?)? = nil) : EntryFlag
      flag = FileList.base_flag(entry, options)
      flag |= FileList.owner_flag(entry, options, names) if names_inline
      return EntryFlag.new(flag, nil) if options.protocol < 28

      identity = FileList.identity_flag(entry, state, options, groups, index)
      EntryFlag.new(flag | FileList.rdev_flag(entry, state, options) | identity.flag |
                    FileList.atime_flag(entry, state, options), identity.leader)
    end

    # The bits that describe the entry itself: its name is long, a top-level
    # directory says so, a protocol-31 stamp carries its nanoseconds, and from
    # protocol 30 a directory the sender has no content for is marked rather
    # than left out of the list.
    protected def self.base_flag(entry : FileEntry, options : Options) : UInt32
      flag = NAME_LONG
      flag |= TOP_LEVEL if entry.top_level? && FileList.writes_top_level?(entry, options)
      flag |= MOD_NSEC if options.protocol >= 31 && !entry.mtime_nsec.zero?
      flag |= NO_CONTENT_DIR if options.protocol >= 30 && (entry.implied_dir? || entry.no_content?)
      flag
    end

    # Whether the top-dir bit travels for this entry. An implied directory is
    # marked by the *pair* `XMIT_TOP_DIR|XMIT_NO_CONTENT_DIR`, which is a
    # protocol-30 form: below 30 the reference writes no flag bit at all for
    # one. Measured, stock rsync 3.5.0's `-R ./a/b/c.txt` writes the implied
    # `.` with a lone `NAME_LONG` at protocol 27 (receiver-side flags 0, where
    # the same run at 30 and 31 arrives as `FLAG_IMPLIED_DIR`) and with the
    # pair at 30 and 31. So an entry the walk marked implied keeps its top-dir
    # meaning here — the delete scan reads `FileEntry#top_level?` before the
    # flags are written — and drops only the wire bit. Every other entry's
    # top-dir bit is unchanged, at every protocol.
    protected def self.writes_top_level?(entry : FileEntry, options : Options) : Bool
      return true unless entry.implied_dir?

      options.protocol >= 30
    end

    # The two bits that say an owner's name follows its id, which only a chunk
    # sets: no id list follows a chunk, so the name is the only way the peer can
    # find its own number for that owner. A name this host cannot give an id,
    # and a run with `--numeric-ids`, set nothing — the peer then keeps the
    # number, exactly as it would with no id list.
    protected def self.owner_flag(entry : FileEntry, options : Options,
                                  names : Hash({UInt32, Bool}, String?)?) : UInt32
      return 0_u32 unless options.protocol >= 30 && options.numeric_ids.off?

      flag = 0_u32
      if options.preserve_uids && FileList.owner_name(entry.uid, names)
        flag |= USER_NAME_FOLLOWS
      end
      if options.preserve_gids && FileList.owner_name(entry.gid, names, is_gid: true)
        flag |= GROUP_NAME_FOLLOWS
      end
      flag
    end

    # The name an owner id carries here, remembered in *names* so one chunk asks
    # the system once per id. An id with no name here answers nil, which is what
    # keeps the flag off the wire.
    protected def self.owner_name(id : UInt32, names : Hash({UInt32, Bool}, String?)?,
                                  is_gid : Bool = false) : String?
      return Idents.name_of(id, is_gid: is_gid) unless names

      key = {id, is_gid}
      return names[key] if names.has_key?(key)

      names[key] = Idents.name_of(id, is_gid: is_gid)
    end

    # Writes that word. From protocol 28 it grows a second byte, and the low
    # byte says whether that byte follows. A zero flag would end the list
    # instead, so the two zero cases are spelled out: TOP_DIR is meaningless on
    # anything but a directory and a harmless way to spend a bit, while a
    # directory takes the two-byte form. With the byte-reduced flag word there
    # is no marker bit and no second byte: the whole word is one varint, and a
    # zero is still unrepresentable for the same reason.
    protected def self.write_flag(wire : Wire, flag : UInt32, entry : FileEntry, options : Options) : Nil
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
    #
    # *index* is the entry's wire index, and the value remembered for a group is
    # the index its first entry had *as it was written*, which is the one
    # numbering a chunked transfer shares across chunks: both sides number a
    # group's first entry by where it arrived, not by where it sorts, so a
    # group that begins in one chunk can be continued in the next (see
    # FileChunks#leader_at on the reading side).
    # Whether a name takes part in a hard-link group on the wire: the option is
    # on, the name is not a directory, and the list marks it as linked.
    protected def self.grouped?(entry : FileEntry, options : Options) : Bool
      options.hard_links && !entry.directory? && entry.hard_linked?
    end

    protected def self.identity_flag(entry : FileEntry, state : ListState,
                                     options : Options, groups : Hash({Int64, Int64}, Int32),
                                     index : Int32) : EntryFlag
      return EntryFlag.new(0_u32, nil) unless grouped?(entry, options)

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
    protected def self.write_identity(wire : Wire, entry : FileEntry, flag : UInt32,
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
    protected def self.rdev_flag(entry : FileEntry, state : ListState,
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
      major = FileList.rdev_major(entry.rdev)
      if major == state.last_major
        flag |= RDEV_MAJOR_SAME
      else
        state.last_major = major
      end
      flag |= RDEV_MINOR_8 if options.protocol < 30 && FileList.rdev_minor(entry) <= 0xFF
      flag
    end

    # The device number itself, in the layout #rdev_flag described. Protocol
    # 27 sends the whole number as one int, which is the layout a peer at that
    # version reads.
    protected def self.write_rdev(wire : Wire, entry : FileEntry, flag : UInt32,
                                  options : Options) : Nil
      return unless FileList.sends_device_number?(entry, options)
      if options.protocol < 28
        wire.write_int(entry.rdev)
        return
      end

      if options.protocol >= 30
        wire.write_varint(FileList.rdev_major(entry.rdev)) if (flag & RDEV_MAJOR_SAME).zero?
        wire.write_varint(FileList.rdev_minor(entry))
        return
      end

      wire.write_int(FileList.rdev_major(entry.rdev)) if (flag & RDEV_MAJOR_SAME).zero?
      if (flag & RDEV_MINOR_8).zero?
        wire.write_int(FileList.rdev_minor(entry))
      else
        wire.write_byte(FileList.rdev_minor(entry).to_u8)
      end
    end

    # Bits a Linux `dev_t` gives each half, which is the layout a protocol-28
    # peer speaks: the major in the twelve bits above the low half of the
    # minor, the rest of the minor above the fourth byte. Splitting on the
    # byte boundary alone would drop any minor above 255.
    MAX_RDEV_MAJOR =   0xFFF
    MAX_RDEV_MINOR = 0xFFFFF

    # The major half of a device number, as `major()` reads it.
    protected def self.rdev_major(rdev : Int32) : Int32
      {% if flag?(:darwin) %}
        (rdev >> 24) & 0xFF
      {% else %}
        (rdev >> 8) & MAX_RDEV_MAJOR
      {% end %}
    end

    # A special file has no device number the peer can use, so rsync reports a
    # zero minor for it rather than a number that means nothing.
    protected def self.rdev_minor(entry : FileEntry) : Int32
      return 0 if entry.fifo? || entry.socket?

      low_half(entry.rdev)
    end

    private def self.low_half(rdev : Int32) : Int32
      {% if flag?(:darwin) %}
        rdev & 0xFFFFFF
      {% else %}
        (rdev & 0xFF) | ((rdev >> 12) & ~0xFF)
      {% end %}
    end

    # The number the two halves name, as `makedev()` builds it. Public because
    # the fake-super encoding keeps a device apart in two halves that have to
    # be put back together the same way.
    def self.makedev(major : Int32, minor : Int32) : Int32
      # The wire carries the halves; the number itself is the host's own
      # `dev_t`, which macOS splits 8/24 rather than Linux's 12/20.
      {% if flag?(:darwin) %}
        (major << 24) | (minor & 0xFFFFFF)
      {% else %}
        ((major & MAX_RDEV_MAJOR) << 8) | (minor & 0xFF) | ((minor & ~0xFF) << 12)
      {% end %}
    end

    # Both halves of a device number, for a caller that holds the number rather
    # than the entry a special file would report as zero. `rdev_minor` above is
    # the wire's view, which zeroes a special's minor; this one splits whatever
    # number it is given, which is what the fake-super attribute records.
    def self.rdev_halves(rdev : Int32) : {Int32, Int32}
      {rdev_major(rdev), low_half(rdev)}
    end

    protected def self.write_link(wire : Wire, entry : FileEntry, options : Options) : Nil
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

    # Both lists travel whatever the owner switches say when `-A` is on: the
    # ids a received ACL names have to be remapped like any other id, which is
    # what a stock `-rtpA` list shows (a uid list and an empty gid list).
    private def write_idents(wire : Wire, options : Options) : Nil
      FileList.write_ident_list(wire, @uids, options) if FileList.sends_idents?(FileList.sends_uid_idents?(options), options)
      FileList.write_ident_list(wire, @gids, options) if FileList.sends_idents?(FileList.sends_gid_idents?(options), options)
    end

    private def self.read_idents(wire : Wire, uids : Array(Ident), gids : Array(Ident),
                                 options : Options) : Nil
      read_ident_list(wire, uids, options) if sends_idents?(sends_uid_idents?(options), options)
      read_ident_list(wire, gids, options) if sends_idents?(sends_gid_idents?(options), options)
    end

    # Whether the uid list carries anything at all: `-o` for the owners, and
    # `-A` for the ids an ACL names.
    protected def self.sends_uid_idents?(options : Options) : Bool
      options.preserve_uids || options.preserve_acls
    end

    # The gid list's own question.
    protected def self.sends_gid_idents?(options : Options) : Bool
      options.preserve_gids || options.preserve_acls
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
        if id.zero?
          read_id0_name(wire, options)
          break
        end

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

    # The name an id-0-terminated list carries when the peer asked for that
    # form. Id 0 is this host's root whichever name was recorded, so the name is
    # read and bounded rather than resolved.
    protected def self.read_id0_name(wire : Wire, options : Options) : Nil
      return unless options.id0_names

      length = wire.read_byte.to_i32
      raise ProtocolError.new("identifier 0 has an empty name") if length.zero?

      name = wire.read_bytes(length)
      raise ProtocolError.new("identifier 0 name contains a NUL byte") if name.index(0_u8)
    rescue IO::EOFError
      raise ProtocolError.new("hangup awaiting the identifier list's id 0")
    end
  end
end
