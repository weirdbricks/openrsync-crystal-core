# Access control lists on the wire and in the kernel, as `-A` carries them.
#
# There is no openrsync code to port: openrsync carries no ACLs at all. The
# wire layout, the kernel's own layout and the bounds below are therefore taken
# from what stock rsync 3.5.0 sends and accepts, measured byte for byte
# (`acls.c`, `lib/acl.c`, `flist.c`), with this port's limits on top of it.
#
# The kernel keeps a POSIX ACL in the extended attributes
# `system.posix_acl_access` and `system.posix_acl_default`, so nothing here
# needs libacl: the blob is a four-byte version and then eight-byte entries,
# little-endian, in one fixed order.
module OpenRsyncCrystalCore
  # One POSIX access control list: the four entries the file mode also
  # describes, plus the named user and group entries it does not.
  #
  # What travels is only what the mode cannot reproduce. The sending side
  # strips the owner and other entries, and a group entry or a mask the mode's
  # own bits would repeat, so an entry with no ACL of its own is a literal ACL
  # with no flag bits at all (`00 00` on the wire). A nil object entry
  # therefore means "the mode already says this", which is why the kernel
  # translation below needs the entry's mode to be complete.
  class Acl
    # The wire's flag byte: one bit for every object entry that travelled, and
    # one for the name list that follows them.
    USER_OBJ  = 0x01_u8
    GROUP_OBJ = 0x02_u8
    MASK_OBJ  = 0x04_u8
    OTHER_OBJ = 0x08_u8
    NAME_LIST = 0x10_u8

    # Every bit of that byte this port knows. One with another bit set is a
    # format this side would read as something else, so it is refused rather
    # than guessed at.
    KNOWN_FLAGS = USER_OBJ | GROUP_OBJ | MASK_OBJ | OTHER_OBJ | NAME_LIST

    # Most permission bits one entry carries, `rwx`.
    MAX_PERM = 7_u8

    # One named entry: the user or group it belongs to, the permission bits it
    # grants, and which of the two it is. The wire calls the last part the
    # entry's `NAME_IS_USER` bit. The id is mutable because a received list's
    # ids are rewritten from the id lists the way every other id is: a named
    # entry that kept the sender's number would grant a different user here.
    class Named
      property id : UInt32
      property perm : UInt8
      property? user : Bool

      def initialize(@id : UInt32, @perm : UInt8, @user : Bool)
      end

      # Two named entries are one when they grant the same permissions to the
      # same id, which is what makes two ACLs the same cache entry.
      def ==(other : Named) : Bool
        @id == other.id && @perm == other.perm && @user == other.user?
      end

      # Kept with #== so a named entry answers the same way it compares.
      def hash(hasher)
        hasher = @id.hash(hasher)
        hasher = @perm.hash(hasher)
        @user.hash(hasher)
      end
    end

    # The owner's permissions, when the mode's own bits do not already say
    # them. Every field here is nil for an ACL that only repeats the mode.
    property user_obj : UInt8?

    # The owning group's permissions.
    property group_obj : UInt8?

    # The mask, which bounds every named entry's permissions and doubles as the
    # mode's group bits on Linux. Nil means "no mask travelled": a peer with
    # named entries and no mask counts on the mode to supply it.
    property mask_obj : UInt8?

    # Everyone else's permissions.
    property other_obj : UInt8?

    # The named entries, in the order they travelled.
    property names : Array(Named)

    def initialize(@user_obj : UInt8? = nil, @group_obj : UInt8? = nil,
                   @mask_obj : UInt8? = nil, @other_obj : UInt8? = nil,
                   @names : Array(Named) = [] of Named)
    end

    # An ACL that says nothing the mode does not: the shape a file with no ACL
    # of its own travels as, and the one a sink's stale ACL is cleared with.
    EMPTY = new

    def self.empty : Acl
      EMPTY
    end

    # Whether this ACL carries nothing at all, which is the one shape the
    # kernel translation treats as "no ACL here" rather than as an ACL to
    # write.
    def empty? : Bool
      @user_obj.nil? && @group_obj.nil? && @mask_obj.nil? &&
        @other_obj.nil? && @names.empty?
    end

    # Two ACLs are one cache entry when every field matches, which is what lets
    # a repeated ACL cost a single reference on the wire.
    def ==(other : Acl) : Bool
      @user_obj == other.user_obj && @group_obj == other.group_obj &&
        @mask_obj == other.mask_obj && @other_obj == other.other_obj &&
        @names == other.names
    end

    # Kept with #== so an ACL that lands in a set or a hash key answers the
    # same way it compares.
    def hash(hasher)
      hasher = @user_obj.hash(hasher)
      hasher = @group_obj.hash(hasher)
      hasher = @mask_obj.hash(hasher)
      hasher = @other_obj.hash(hasher)
      @names.hash(hasher)
    end
  end

  # Access control lists as `-A` carries them, following stock rsync's format
  # (`acls.c`) and the kernel's own extended-attribute layout (`lib/acl.c`).
  #
  # One access ACL travels per file-list entry after every other field of the
  # entry, and a directory sends its default ACL right after it; the symlinks
  # in between are left out, because a link has no permissions of its own. Each
  # of the two kinds is either a reference to one already sent (`-A`'s own
  # compression: a tree where every file carries the same ACL sends it once) or
  # a literal ACL. Access and default ACLs have separate caches, one of each
  # per file list on both sides, in the order the ACLs appeared.
  module Acls
    extend self

    # Most named entries one ACL may carry, rsync's `MAX_WIRE_ACL_COUNT`. A
    # count is a wire value, so it is bounded before it can size an array.
    MAX_NAMES = 65_536

    # Longest inline name one named entry may carry, which is the wire's own
    # ceiling: its length is a single byte. `Idents::MAX_NAME` is the same
    # number for an owner's name, and both are refused rather than truncated.
    MAX_INLINE_NAME = 255

    # Most entries one kernel ACL may hold. The kernel refuses a longer one
    # itself, and this side refuses it first so a peer cannot make this port
    # rely on the kernel's `EINVAL` for a bound it wrote down.
    MAX_KERNEL_ENTRIES = 4_096

    # The wire's two flag bits inside a named entry's permission value.
    XFLAG_NAME_FOLLOWS = 0x01_i32
    XFLAG_NAME_IS_USER = 0x02_i32

    # The version the kernel stamps on an ACL blob, `ACL_EA_VERSION`.
    VERSION = 2_u32

    # The id an entry with no id of its own carries, `(uint32_t)-1`.
    UNDEFINED_ID = 0xffff_ffff_u32

    # The two attributes the kernel keeps ACLs in.
    ACCESS_NAME  = "system.posix_acl_access"
    DEFAULT_NAME = "system.posix_acl_default"

    # The kernel's entry tags, in the order a valid ACL holds them.
    module Tag
      USER_OBJ  = 0x01_u16
      USER      = 0x02_u16
      GROUP_OBJ = 0x04_u16
      GROUP     = 0x08_u16
      MASK      = 0x10_u16
      OTHER     = 0x20_u16
    end

    # One entry of the kernel's blob: a tag, permission bits and the id a named
    # entry belongs to (`UNDEFINED_ID` for the four object entries).
    record Entry, tag : UInt16, perm : UInt8, id : UInt32

    # The ACLs one file list has sent or read, in the order they appeared,
    # with a hash beside the ordered array so a sending side finds the ACL
    # it already sent in one lookup rather than by comparing against every
    # ACL so far. The array is the numbering the wire depends on — both
    # sides append in the same order — and the hash only ever answers
    # with a position in it, so the two cannot disagree about what a
    # reference names.
    class Cache
      getter acls : Array(Acl)

      @positions : Hash(Acl, Int32)

      def initialize
        @acls = [] of Acl
        @positions = Hash(Acl, Int32).new
      end

      def size : Int32
        @acls.size
      end

      def [](index : Int32) : Acl
        @acls[index]
      end

      # The position of an ACL already held, or nil when this cache holds
      # none equal to it.
      def index_of(acl : Acl) : Int32?
        @positions[acl]?
      end

      # Joins an ACL to the cache at the next position, which is the number
      # the peer uses to name it. The ACL always takes that position — a
      # reader mirrors whatever literals arrived, duplicates included, so
      # a later reference lands where the sender put it — while the hash
      # keeps the first position an ACL appeared at, which is the one a
      # sending side answers a repeat with.
      def add(acl : Acl) : Nil
        @positions[acl] = @acls.size unless @positions.has_key?(acl)
        @acls << acl
      end
    end

    # Writes one entry's ACL: the index of one already sent, or a literal ACL
    # that joins the cache. `cache` is the file list's own, in the order the
    # ACLs appeared, so both sides number them the same way.
    #
    # *names* is a sending side's name cache, and passing one asks for the
    # incremental-recursion form: every named entry carries the name its id has
    # here, inline, because a chunked list has no id list for the peer to look
    # that number up in. Nothing travels when it is nil, which is the form a
    # single list uses — there the id lists do the naming, once for the whole
    # list. Only the literal ACL carries names: a reference later in the list
    # points at the cache entry whose names the peer already resolved.
    def write(wire : Wire, acl : Acl, cache : Cache,
              names : Hash({UInt32, Bool}, String?)? = nil) : Nil
      if index = cache.index_of(acl)
        wire.write_varint(index + 1)
        return
      end

      cache.add(acl)
      wire.write_varint(0)
      write_literal(wire, acl, names)
    end

    # Reads one entry's ACL, resolving a reference against the ACLs already
    # read. A reference past the cache is refused rather than clamped: both
    # sides count ACLs in the same order, so a peer that names one that does
    # not exist has lost track of the stream and every later entry would be
    # read out of the wrong one.
    def read(wire : Wire, cache : Cache, options : FileList::Options? = nil) : Acl
      reference = read_varint(wire, "access control list index")
      return read_literal(wire, cache, options) if reference.zero?

      index = reference - 1
      if index >= cache.size
        raise ProtocolError.new(
          "access control list #{index} was never sent; only #{cache.size} have been")
      end

      cache[index]
    end

    # The kernel's entries for one ACL, in the order the kernel's own validator
    # expects: the owner, the named users, the owning group, the named groups,
    # the mask when there is one, and everyone else.
    #
    # A nil object entry is filled in from the mode, which is what makes an
    # empty access ACL a three-entry mode-derived one — and therefore what
    # clears a stale ACL, since those three entries are the ones a file with no
    # ACL of its own has. A nil entry in a *default* ACL has no mode to fall
    # back on (the mode's group bits describe a directory's own access), so it
    # travels as zero permissions, which is what the reference writes.
    #
    # With named entries and no mask, the mask is derived: the mode's group
    # bits for an access ACL, which is where the kernel keeps it, and the union
    # of what the named entries and the owning group grant for a default ACL.
    def entries(acl : Acl, mode : UInt32, default : Bool) : Array(Entry)
      out = [] of Entry
      out << Entry.new(Tag::USER_OBJ, object_perm(acl.user_obj, mode, 6, default), UNDEFINED_ID)
      out.concat(named_entries(acl, true))
      out << Entry.new(Tag::GROUP_OBJ, object_perm(acl.group_obj, mode, 3, default), UNDEFINED_ID)
      out.concat(named_entries(acl, false))
      if mask = mask_perm(acl, mode, default)
        out << Entry.new(Tag::MASK, mask, UNDEFINED_ID)
      end
      out << Entry.new(Tag::OTHER, object_perm(acl.other_obj, mode, 0, default), UNDEFINED_ID)
      out
    end

    # The blob the kernel keeps in `system.posix_acl_access` or
    # `system.posix_acl_default` for one ACL: the version, then one eight-byte
    # entry per #Entry, little-endian and in canonical order.
    def blob(acl : Acl, mode : UInt32, default : Bool) : Bytes
      encode(entries(acl, mode, default))
    end

    # Serializes entries, refusing anything the kernel would reject rather than
    # letting it answer `EINVAL`: an entry count past #MAX_KERNEL_ENTRIES,
    # permissions past #Acl::MAX_PERM, a missing or repeated object entry, a
    # mask out of place, a named entry with no id, and a named entry without
    # the mask that bounds it.
    def encode(entries : Array(Entry)) : Bytes
      check!(entries)
      bytes = Bytes.new(4 + entries.size * 8)
      IO::ByteFormat::LittleEndian.encode(VERSION, bytes[0, 4])
      entries.each_with_index do |entry, index|
        offset = 4 + index * 8
        IO::ByteFormat::LittleEndian.encode(entry.tag, bytes[offset, 2])
        IO::ByteFormat::LittleEndian.encode(entry.perm.to_u16, bytes[offset + 2, 2])
        IO::ByteFormat::LittleEndian.encode(entry.id, bytes[offset + 4, 4])
      end
      bytes
    end

    # Reads back a blob this port wrote, or one a file system holds. The kernel
    # refuses a blob that does not match its layout, so a malformed one here is
    # refused the same way rather than half-read.
    def decode(bytes : Bytes) : Acl
      if bytes.size < 4 || (bytes.size - 4) % 8 != 0
        raise ProtocolError.new("an access control list blob of #{bytes.size} bytes is not a whole number of entries")
      end
      unless IO::ByteFormat::LittleEndian.decode(UInt32, bytes[0, 4]) == VERSION
        raise ProtocolError.new("an access control list blob is not version #{VERSION}")
      end

      acl = Acl.new
      names = [] of Acl::Named
      (4...bytes.size).step(8) do |offset|
        tag = IO::ByteFormat::LittleEndian.decode(UInt16, bytes[offset, 2])
        perm = IO::ByteFormat::LittleEndian.decode(UInt16, bytes[offset + 2, 2])
        id = IO::ByteFormat::LittleEndian.decode(UInt32, bytes[offset + 4, 4])
        if perm > Acl::MAX_PERM
          raise ProtocolError.new("an access control list entry carries permission bits #{perm}")
        end

        case tag
        when Tag::USER_OBJ  then acl.user_obj = perm.to_u8
        when Tag::GROUP_OBJ then acl.group_obj = perm.to_u8
        when Tag::MASK      then acl.mask_obj = perm.to_u8
        when Tag::OTHER     then acl.other_obj = perm.to_u8
        when Tag::USER      then names << Acl::Named.new(id, perm.to_u8, true)
        when Tag::GROUP     then names << Acl::Named.new(id, perm.to_u8, false)
        else
          raise ProtocolError.new("an access control list entry carries tag 0x#{tag.to_s(16)}")
        end
      end
      acl.names = order_names(names)
      acl
    end

    # Sets one access ACL on an open descriptor, which is how a transferred
    # file takes it: the descriptor is the one its bytes were written through,
    # and the rename into place keeps what it carries.
    def apply_fd(fd : Int32, acl : Acl, mode : UInt32) : Bool
      bytes = blob(acl, mode, false)
      XattrCalls.fsetxattr(fd, ACCESS_NAME, bytes.to_unsafe.as(Void*),
        bytes.size.to_u64, 0).zero?
    end

    # Sets one access ACL through a path, which is how an attributes-only
    # update, a directory and a special file take it. The caller has already
    # shown the path is below the sink.
    def apply_path(path : String, acl : Acl, mode : UInt32) : Bool
      bytes = blob(acl, mode, false)
      XattrCalls.lsetxattr(path, ACCESS_NAME, bytes.to_unsafe.as(Void*),
        bytes.size.to_u64, 0).zero?
    end

    # Sets a directory's default ACL, or removes the attribute when the peer
    # sent an ACL that carries nothing: a directory the sender has no default
    # ACL for must not keep the sink's, or every file created below it would
    # inherit entries nobody described.
    def apply_default(path : String, acl : Acl, mode : UInt32) : Bool
      return remove_default(path) if acl.empty?

      bytes = blob(acl, mode, true)
      XattrCalls.lsetxattr(path, DEFAULT_NAME, bytes.to_unsafe.as(Void*),
        bytes.size.to_u64, 0).zero?
    end

    # Reads one entry's ACL from the file system, or nil when it has none. A
    # file system without ACLs, an entry without one and one this side may not
    # read are all the same absence: never a failure, because a transfer that
    # cannot see an ACL still has to carry the file. Only a stream that stopped
    # half-way is an error, and that is refused by the decoding above.
    def fetch_path(path : String, default : Bool = false) : Acl?
      name = default ? DEFAULT_NAME : ACCESS_NAME
      size = XattrCalls.lgetxattr(path, name, nil, 0)
      if size.negative?
        return if no_acl?

        raise File::Error.new("Cannot read #{name} (errno #{Errno.value})", file: path)
      end

      value = Bytes.new(size)
      read = XattrCalls.lgetxattr(path, name, value.to_unsafe.as(Void*), size.to_u64)
      if read.negative?
        return if no_acl?

        raise File::Error.new("Cannot read #{name} (errno #{Errno.value})", file: path)
      end

      decode(value[0, read])
    end

    # Strips an access ACL down to what the mode cannot already say, ported
    # from `rsync_acl_strip_perms()` in stock rsync's `acls.c`.
    #
    # The owner and "everyone else" entries always go: an access ACL's user and
    # other entries are the mode's own bits by definition, so sending them would
    # only repeat what the entry already carries. The owning group goes when it
    # *is* the mode's group bits, and the mask goes when it is too — but only
    # where named entries exist, because that is when the mode's group bits hold
    # the mask. Without named entries those bits are the owning group's own
    # permissions, so a mask that bounds nothing travels as it stands.
    #
    # What is left is what the mode cannot reproduce, which is why an entry with
    # no ACL of its own is a literal ACL with no flag bits at all (`00 00`).
    # Nothing here touches a *default* ACL: a directory's mode describes the
    # directory's own access, not what the names below it inherit.
    def strip(acl : Acl, mode : UInt32) : Acl
      group = ((mode >> 3) & 7).to_u8
      mask = acl.mask_obj
      Acl.new(
        user_obj: nil,
        group_obj: acl.group_obj == group ? nil : acl.group_obj,
        mask_obj: mask_repeated?(acl, mask, group) ? nil : mask,
        other_obj: nil,
        names: acl.names,
      )
    end

    # Whether a mask is the mode's group bits already, which is worth leaving
    # out only where the mask is there to bound named entries: the kernel keeps
    # an access ACL's mask in exactly those bits.
    private def mask_repeated?(acl : Acl, mask : UInt8?, group : UInt8) : Bool
      return false if mask.nil?

      !acl.names.empty? && mask == group
    end

    # Whether an errno from an ACL attribute means "this entry carries no ACL
    # here": there is none (`ENODATA`), the file system has none (`ENOTSUP`,
    # which Linux spells `EOPNOTSUPP`), or this side may not look (`EPERM`).
    def no_acl? : Bool
      no_acl?(Errno.value)
    end

    # The same question for an errno a caller already has.
    def no_acl?(error : Errno) : Bool
      error == Errno::ENODATA || error == Errno::EOPNOTSUPP || error == Errno::EPERM ||
        darwin_no_attribute?(error)
    end

    # macOS answers a missing attribute with `ENOATTR` (93) and an unsupported
    # file system with `ENOTSUP` (45), neither of which its `Errno` names.
    private def darwin_no_attribute?(error : Errno) : Bool
      {% if flag?(:darwin) %}
        error.value.in?(93, 45)
      {% else %}
        false
      {% end %}
    end

    private def remove_default(path : String) : Bool
      return true if XattrCalls.lremovexattr(path, DEFAULT_NAME).zero?

      no_acl?
    end

    # === The `--fake-super` encoding of an ACL ===
    #
    # A receiving side that cannot put an ACL on a file at all — because it is
    # not the superuser and the file is not its to dress, which is what
    # `--fake-super` means — keeps the list in an attribute instead, under
    # `user.rsync.%aacl` for the access ACL and `user.rsync.%dacl` for a
    # directory's default one. A sending side reads those back as the entry's
    # ACL. Both directions were measured off stock rsync 3.5.0's own sinks and
    # are pinned in `spec/fake_super_acl_spec.cr`.
    #
    # The blob is rsync's own `rsync_acl`: four little-endian 32-bit words for
    # the owner, owning group, mask and other entries (see `NO_ENTRY` for one
    # that is absent), then one `(id, access)` pair per named entry, where the
    # access is the permission bits with `STORE_NAME_IS_USER` set for a user.
    # There is no count: the value's length is the count, which is why a length
    # that is not `16 + 8n` is refused rather than read as something else.
    #
    # Two things about the blob are not obvious and both were measured:
    #
    # * it is *not* the stripped ACL. What travels is stripped, and the
    #   receiving side then puts the mask back — from the mode's group bits for
    #   an access ACL, from the named entries for a default one — exactly as
    #   rsync's `recv_rsync_acl()` does at file-list read time. So the stored
    #   blob of an entry with named entries always carries a mask, and a
    #   fake-super-to-fake-super round trip reproduces it byte for byte;
    # * an access ACL whose entry has no ACL at all is *not* removed: a sink
    #   that already held one is given the all-`NO_ENTRY` blob (sixteen bytes
    #   of `0x80` words) instead. Only the *default* ACL is removed, because
    #   `NO_ENTRY` in its owner word is how rsync says "no default ACL here".

    # The two names the encoding lives under, in the namespace an unprivileged
    # receiver may write.
    ACCESS_STORE  = "#{Xattrs::RSYNC_PREFIX}aacl"
    DEFAULT_STORE = "#{Xattrs::RSYNC_PREFIX}dacl"

    # rsync's `NO_ENTRY`: the word an absent object entry carries. It is a
    # value no permission can be (they are 0..7), which is why it doubles as
    # the flag `rsync_acl_equal_enough()` compares.
    NO_ENTRY = 0x80_u32

    # The bit a stored named entry carries when it names a user rather than a
    # group, rsync's `NAME_IS_USER`. The wire shifts the whole access word left
    # by two and uses its own two flag bits; the stored form does not.
    STORE_NAME_IS_USER = 1_u32 << 31

    # Longest stored blob this port reads. A blob is `16 + 8n` bytes and n is
    # bounded by #MAX_NAMES, which is the wire's own ceiling: a value longer
    # than this cannot be one a peer of this port described, so it is refused
    # before anything is allocated for it.
    MAX_STORED = 16 + 8 * MAX_NAMES

    # The attribute one of the two encodings lives under.
    def stored_name(default : Bool) : String
      default ? DEFAULT_STORE : ACCESS_STORE
    end

    # The blob a receiving side stores for one ACL: the four object words, with
    # the mask put back the way rsync's `recv_rsync_acl()` puts it (see
    # `mask_perm`), and then the named entries. The ACL here is what travelled,
    # which is the stripped one for an access ACL.
    def stored_bytes(acl : Acl, mode : UInt32, default : Bool) : Bytes
      check_stored!(acl)
      complete = refilled(acl, mode, default)
      bytes = Bytes.new(16 + complete.names.size * 8)
      write_stored_word(bytes, 0, complete.user_obj)
      write_stored_word(bytes, 4, complete.group_obj)
      write_stored_word(bytes, 8, complete.mask_obj)
      write_stored_word(bytes, 12, complete.other_obj)
      offset = 16
      complete.names.each do |entry|
        IO::ByteFormat::LittleEndian.encode(entry.id, bytes[offset, 4])
        access = entry.perm.to_u32 | (entry.user? ? STORE_NAME_IS_USER : 0_u32)
        IO::ByteFormat::LittleEndian.encode(access, bytes[offset + 4, 4])
        offset += 8
      end
      bytes
    end

    # Reads one stored blob back as an ACL. Every field is checked before it is
    # used, because the value is a file's own attribute: this port writes one
    # of these itself, but a doubled `-X` copies whatever a peer sent as data
    # and a later `--fake-super` run would then read it as metadata. A length
    # that is not `16 + 8n`, an object word that is neither a permission nor
    # `NO_ENTRY`, a named entry with a bit this port does not know, an id that
    # cannot exist and a name count past #MAX_NAMES are all refused rather than
    # guessed at. Stock rsync stops the run on a length it cannot read and
    # silently mangles a permission one, which is the difference recorded in
    # AGENTS.md.
    def parse_stored(value : Bytes, default : Bool = false) : Acl
      name = stored_name(default)
      if value.size > MAX_STORED
        raise Error.new(
          "#{name} holds #{value.size} bytes, more than the #{MAX_STORED} a stored ACL may take")
      end
      if value.size < 16 || (value.size - 16) % 8 != 0
        raise Error.new(
          "corrupt #{name} value: #{value.size} bytes is not 16 plus a whole number of entries")
      end
      # The length is the count, so the ceiling above is the count's own bound:
      # a blob cannot name more entries than #MAX_NAMES and still be read here.
      count = (value.size - 16) // 8

      acl = Acl.new(
        user_obj: stored_perm(value, 0, name),
        group_obj: stored_perm(value, 4, name),
        mask_obj: stored_perm(value, 8, name),
        other_obj: stored_perm(value, 12, name),
      )
      names = Array(Acl::Named).new(count)
      count.times do |index|
        offset = 16 + index * 8
        id = IO::ByteFormat::LittleEndian.decode(UInt32, value[offset, 4])
        access = IO::ByteFormat::LittleEndian.decode(UInt32, value[offset + 4, 4])
        if (access & ~(Acl::MAX_PERM.to_u32 | STORE_NAME_IS_USER)) != 0
          raise Error.new(
            "#{name} entry #{id} carries access 0x#{access.to_s(16)}, which has a bit this port does not know")
        end
        if id == UNDEFINED_ID
          raise Error.new("#{name} names an entry with no id")
        end

        names << Acl::Named.new(id, (access & Acl::MAX_PERM).to_u8,
          (access & STORE_NAME_IS_USER) != 0)
      end
      acl.names = names
      acl
    end

    # One path's stored ACL, or nil when the name carries none. A file system
    # without the namespace, a name without the attribute and one this side may
    # not read are all the same absence, exactly as `fetch_path` treats the
    # kernel's own names.
    def read_stored(path : String, default : Bool = false) : Acl?
      name = stored_name(default)
      size = XattrCalls.lgetxattr(path, name, nil, 0)
      return if size.negative? && no_acl?
      return if size.negative?
      if size > MAX_STORED
        raise Error.new(
          "#{path}: #{name} holds #{size} bytes, more than the #{MAX_STORED} a stored ACL may take")
      end

      value = Bytes.new(size)
      read = XattrCalls.lgetxattr(path, name, value.to_unsafe.as(Void*), size.to_u64)
      return if read.negative? && no_acl?
      if read.negative?
        raise File::Error.new("Cannot read #{name} (errno #{Errno.value})", file: path)
      end

      parse_stored(value[0, read], default)
    end

    # The same read through an open descriptor, which is where a received file
    # takes its ACL: the temporary file's, or the destination's under
    # `--inplace`, which is the one case where a stored blob is already there.
    def read_stored_fd(fd : Int32, default : Bool = false) : Acl?
      name = stored_name(default)
      size = XattrCalls.fgetxattr(fd, name, nil, 0)
      return if size.negative? && no_acl?
      return if size.negative?
      if size > MAX_STORED
        raise Error.new(
          "descriptor #{fd}: #{name} holds #{size} bytes, more than the #{MAX_STORED} a stored ACL may take")
      end

      value = Bytes.new(size)
      read = XattrCalls.fgetxattr(fd, name, value.to_unsafe.as(Void*), size.to_u64)
      return if read.negative? && no_acl?
      if read.negative?
        raise Error.new("descriptor #{fd}: cannot read #{name} (errno #{Errno.value})")
      end

      parse_stored(value[0, read], default)
    end

    # Whether a sink's stored ACL already says what the sender described, which
    # is what decides whether this side has anything to keep: a receiver that
    # rewrote an unchanged blob every run would make a second run a change. The
    # two rules are ported from `rsync_acl_equal_enough()` and
    # `rsync_acl_equal()`.
    #
    # An access ACL is compared the way rsync compares a *condensed* one: the
    # owner and other entries are the mode's own, so they are not compared at
    # all, the mask must be there in both or in neither, and the owning group
    # only matters when a mask is there to bound it — compared against the
    # mode's group bits when the sender left it out. A default ACL has no mode
    # to be completed from, so it is compared whole.
    def stored_same?(held : Acl?, described : Acl, mode : UInt32,
                     default : Bool = false) : Bool
      described = refilled(described, mode, default)
      return (held || Acl.empty) == described if default

      # A mask that is there on one side and not on the other is the one
      # difference that means "these are ACLs of different shapes". The two
      # masks' own values are not compared: they are the mode's group bits on
      # both sides, and two ACLs that agree on everything else but spell those
      # bits differently are the same list on this file system.
      return false if held.try(&.mask_obj).nil? != described.mask_obj.nil?

      if held.try(&.mask_obj)
        # The stored group word is filled in from the mode when it is absent,
        # and so is the described one, which is what rsync compares when the
        # sender left the owning group out.
        group = held.try(&.group_obj) || ((mode >> 3) & 7).to_u8
        expected = described.group_obj || ((mode >> 3) & 7).to_u8
        return false unless group == expected
      end
      (held.try(&.names) || [] of Acl::Named) == described.names
    end

    # Stores one path's ACL the way a `--fake-super` receiving side must, and
    # returns whether the sink took it. A blob that already says the same thing
    # is left alone, and an empty *default* ACL removes the attribute rather
    # than writing an empty blob: a directory the sender has no default ACL for
    # must not keep the sink's, or every name created below it would inherit
    # entries nobody described.
    def store_path(path : String, acl : Acl, mode : UInt32,
                   default : Bool = false) : Bool
      return true if stored_same?(read_stored(path, default), acl, mode, default)

      if default && acl.user_obj.nil?
        return true if XattrCalls.lremovexattr(path, DEFAULT_STORE).zero?

        return no_acl?
      end

      bytes = stored_bytes(acl, mode, default)
      XattrCalls.lsetxattr(path, stored_name(default), bytes.to_unsafe.as(Void*),
        bytes.size.to_u64, 0).zero?
    end

    # The same through an open descriptor, which is how a received file takes
    # its stored ACL before it is renamed into place.
    def store_fd(fd : Int32, acl : Acl, mode : UInt32,
                 default : Bool = false) : Bool
      return true if stored_same?(read_stored_fd(fd, default), acl, mode, default)
      return false if default && acl.user_obj.nil?

      bytes = stored_bytes(acl, mode, default)
      XattrCalls.fsetxattr(fd, stored_name(default), bytes.to_unsafe.as(Void*),
        bytes.size.to_u64, 0).zero?
    end

    # A stored value this side is about to write, held to the same bounds a
    # reader applies, so the two ends cannot disagree about what fits.
    private def check_stored!(acl : Acl) : Nil
      check_names!(acl.names)
      {acl.user_obj, acl.group_obj, acl.mask_obj, acl.other_obj}.each do |perm|
        next if perm.nil? || perm <= Acl::MAX_PERM

        raise Error.new("a stored access control list carries object permissions #{perm}")
      end
    end

    private def write_stored_word(bytes : Bytes, offset : Int32, perm : UInt8?) : Nil
      IO::ByteFormat::LittleEndian.encode(perm ? perm.to_u32 : NO_ENTRY, bytes[offset, 4])
    end

    private def stored_perm(value : Bytes, offset : Int32, name : String) : UInt8?
      word = IO::ByteFormat::LittleEndian.decode(UInt32, value[offset, 4])
      return if word == NO_ENTRY
      return word.to_u8 if word <= Acl::MAX_PERM

      raise Error.new(
        "#{name} carries object permissions 0x#{word.to_s(16)}, which are neither a permission nor an absent entry")
    end

    private def write_literal(wire : Wire, acl : Acl,
                              names : Hash({UInt32, Bool}, String?)?) : Nil
      wire.write_byte(flags(acl))
      write_perm(wire, acl.user_obj)
      write_perm(wire, acl.group_obj)
      write_perm(wire, acl.mask_obj)
      write_perm(wire, acl.other_obj)
      write_names(wire, acl.names, names) unless acl.names.empty?
    end

    # Which object entries and whether a name list this ACL carries.
    private def flags(acl : Acl) : UInt8
      flags = 0_u8
      flags |= Acl::USER_OBJ if acl.user_obj
      flags |= Acl::GROUP_OBJ if acl.group_obj
      flags |= Acl::MASK_OBJ if acl.mask_obj
      flags |= Acl::OTHER_OBJ if acl.other_obj
      flags |= Acl::NAME_LIST unless acl.names.empty?
      flags
    end

    # A nil object entry is one the mode already says, so it is not written.
    private def write_perm(wire : Wire, perm : UInt8?) : Nil
      wire.write_varint(perm.to_i32) if perm
    end

    # The named entries: a count, then each entry's id and the permission bits
    # with its two flag bits. With a name cache the name follows those bits as a
    # byte of length and then the name itself, which is the form stock rsync
    # writes whenever incremental recursion is on (`send_ida_entries()`): the
    # peer resolves the name to its own id because no id list travels with a
    # chunked list. An id this host cannot name writes no name, and the peer
    # then keeps the number that was sent — which is what an id left out of a
    # list leaves it with too.
    private def write_names(wire : Wire, names : Array(Acl::Named),
                            lookup : Hash({UInt32, Bool}, String?)?) : Nil
      check_names!(names)
      wire.write_varint(names.size)
      names.each do |entry|
        wire.write_varint(entry.id.unsafe_as(Int32))
        xflags = entry.user? ? XFLAG_NAME_IS_USER : 0
        name = lookup ? named_id_text(entry.id, lookup, is_gid: !entry.user?) : nil
        if name
          xflags |= XFLAG_NAME_FOLLOWS
          wire.write_varint((entry.perm.to_i32 << 2) | xflags)
          wire.write_byte(name.bytesize.to_u8)
          wire.write_bytes(name.to_slice)
          next
        end

        wire.write_varint((entry.perm.to_i32 << 2) | xflags)
      end
    end

    # The name an ACL's named entry carries here, remembered in *names* so one
    # list asks the system once per id however many ACLs name it. `Idents` names
    # ids for owners already, and an ACL names the same kind of thing, so the
    # same lookup answers both.
    private def named_id_text(id : UInt32, names : Hash({UInt32, Bool}, String?),
                              is_gid : Bool) : String?
      key = {id, is_gid}
      return names[key] if names.has_key?(key)

      names[key] = Idents.name_of(id, is_gid: is_gid)
    end

    # A literal ACL: the flag byte, the permissions it names in the order its
    # bits are set in (the four arguments below are evaluated in that order, so
    # the reads follow the wire), and then the named entries.
    private def read_literal(wire : Wire, cache : Cache,
                             options : FileList::Options? = nil) : Acl
      flags = wire.read_byte
      unless (flags & ~Acl::KNOWN_FLAGS).zero?
        raise ProtocolError.new(
          "access control list flag byte 0x#{flags.to_s(16)} carries a bit this port does not know")
      end

      acl = Acl.new(
        user_obj: (flags & Acl::USER_OBJ).zero? ? nil : read_perm(wire, "owner permissions"),
        group_obj: (flags & Acl::GROUP_OBJ).zero? ? nil : read_perm(wire, "owning group permissions"),
        mask_obj: (flags & Acl::MASK_OBJ).zero? ? nil : read_perm(wire, "mask permissions"),
        other_obj: (flags & Acl::OTHER_OBJ).zero? ? nil : read_perm(wire, "other permissions"),
      )
      acl.names = read_names(wire, options) unless (flags & Acl::NAME_LIST).zero?
      cache.add(acl)
      acl
    end

    private def read_perm(wire : Wire, what : String) : UInt8
      value = read_varint(wire, what)
      if value < 0 || value > Acl::MAX_PERM
        raise ProtocolError.new("#{what} #{value} is outside the 0..#{Acl::MAX_PERM} an entry carries")
      end

      value.to_u8
    end

    # The named entries: a count bounded before it can size an array, then each
    # entry's id and its permission bits, shifted left to make room for the two
    # flag bits, and — when the entry says so — the name its id had on the
    # sending host.
    #
    # An inline name is the incremental-recursion form (`send_ida_entries()`):
    # a chunked list carries no id list, so the name is the only way this side
    # can find its own number for that user, exactly as an owner's inline name
    # works. `Idents.resolve_name` is that lookup, and a name this host does not
    # know, an empty one and one with no name at all all leave the number that
    # was sent, which is what an id left out of an id list leaves it with too.
    private def read_names(wire : Wire,
                           options : FileList::Options? = nil) : Array(Acl::Named)
      count = read_bounded(wire, "access control list name count", MAX_NAMES)
      names = Array(Acl::Named).new(count)
      count.times do
        # An id is a 32-bit unsigned number that travels in a signed varint, so
        # one of 2^31 or more arrives as a negative count: the same bits, which
        # `Acls.write` sends and stock rsync sends, and not a malformed value.
        id = wire.read_varint.unsafe_as(UInt32)
        value = read_varint(wire, "access control list entry permissions")
        if value < 0 || (value >> 2) > Acl::MAX_PERM
          raise ProtocolError.new(
            "access control list entry permissions #{value} are outside the bits an entry carries")
        end

        flags = value & (XFLAG_NAME_FOLLOWS | XFLAG_NAME_IS_USER)
        user = (flags & XFLAG_NAME_IS_USER) != 0
        if (flags & XFLAG_NAME_FOLLOWS) != 0
          id = resolve_inline_name(wire, id, is_gid: !user, options: options)
        end

        names << Acl::Named.new(id, (value >> 2).to_u8, user)
      end
      names
    end

    # One named entry's inline name: a byte of length and then the name, and
    # the id it has here. The length is a single byte, so nothing longer than
    # 255 can arrive and nothing has to be bounded beyond it; an empty name and a
    # name this host does not know both leave the id the sender sent. A name
    # carrying a NUL is refused rather than looked up, which is what an owner's
    # inline name does: the bytes are handed to the system's user and group
    # tables, and a C string ends at the first NUL.
    #
    # A chunked list carries no id lists, so like an owner's inline name this
    # one is resolved where it is read. The id map comes first, then this
    # host's name lookup, then the sender's number (issue 87); `inline_ids`
    # keeps a single list from applying the map here as well as in
    # `FileList#assign_idents`, where the map is applied once for that shape.
    private def resolve_inline_name(wire : Wire, id : UInt32, is_gid : Bool,
                                    options : FileList::Options? = nil) : UInt32
      length = wire.read_byte
      bytes = length.zero? ? Bytes.empty : wire.read_bytes(length)
      raise ProtocolError.new("an access control list name contains a NUL byte") if bytes.index(0_u8)
      name = String.new(bytes)
      unless options
        return id if name.empty?

        return Idents.resolve_name(name, is_gid: is_gid) || id
      end
      return id unless options.inline_ids

      map = is_gid ? options.group_map : options.user_map
      mapped = map.try(&.map(id, name))
      return mapped if mapped
      return id unless options.numeric_ids.off?
      return id if name.empty?

      Idents.resolve_name(name, is_gid: is_gid) || id
    end

    # A set of named entries this side is about to write, held to the same
    # bounds a reader applies, so the two ends cannot disagree about what fits.
    private def check_names!(names : Array(Acl::Named)) : Nil
      if names.size > MAX_NAMES
        raise Error.new("#{names.size} named entries is more than the #{MAX_NAMES} one access control list may carry")
      end

      names.each do |entry|
        next unless entry.perm > Acl::MAX_PERM

        raise Error.new("named entry #{entry.id} carries permission bits #{entry.perm}, more than #{Acl::MAX_PERM}")
      end
    end

    private def object_perm(perm : UInt8?, mode : UInt32, shift : Int32,
                            default : Bool) : UInt8
      return perm if perm
      return 0_u8 if default

      ((mode >> shift) & 7).to_u8
    end

    # One ACL with the mask `recv_rsync_acl()` puts back when a peer sent named
    # entries and no mask: the mode's group bits for an access ACL, the union of
    # what the named entries and the owning group grant for a default one. This
    # is the shape a receiving side stores and the shape it compares a sink
    # against, which is why it is one step of its own rather than an argument to
    # the encoder.
    private def refilled(acl : Acl, mode : UInt32, default : Bool) : Acl
      mask = mask_perm(acl, mode, default)
      return acl if mask == acl.mask_obj

      Acl.new(acl.user_obj, acl.group_obj, mask, acl.other_obj, acl.names)
    end

    # The mask a named entry is bounded by, or nil when the ACL needs none.
    private def mask_perm(acl : Acl, mode : UInt32, default : Bool) : UInt8?
      return acl.mask_obj if acl.mask_obj
      return if acl.names.empty?
      return ((mode >> 3) & 7).to_u8 unless default

      computed = acl.names.reduce(acl.group_obj || 0_u8) { |mask, entry| mask | entry.perm }
      (computed & Acl::MAX_PERM).to_u8
    end

    # The named entries of one kind, ordered by id: the kernel wants them
    # ascending within their tag, and a peer is free to send them any way it
    # likes.
    private def named_entries(acl : Acl, user : Bool) : Array(Entry)
      selected = acl.names.select { |entry| entry.user? == user }
      selected.sort_by!(&.id)
      selected.map { |entry| Entry.new(user ? Tag::USER : Tag::GROUP, entry.perm, entry.id) }
    end

    # A kernel blob's named entries, in the canonical order a decoded ACL is
    # compared and cached in.
    private def order_names(names : Array(Acl::Named)) : Array(Acl::Named)
      names.sort_by! { |entry| {entry.user? ? 0 : 1, entry.id} }
    end

    # Refuses an entry list the kernel would reject, so the `EINVAL` the kernel
    # answers stays a backstop rather than the only check.
    private def check!(entries : Array(Entry)) : Nil
      if entries.size > MAX_KERNEL_ENTRIES
        raise ProtocolError.new(
          "#{entries.size} access control list entries is more than the #{MAX_KERNEL_ENTRIES} the kernel holds")
      end
      if entries.size < 3
        raise ProtocolError.new(
          "#{entries.size} access control list entries is fewer than the three every ACL has")
      end

      check_shape!(entries)
      check_perms!(entries)
      check_ids!(entries)
    end

    # The order the kernel requires: the owner, the named users, the owning
    # group, the named groups, the mask when there is one, and everyone else —
    # each object entry exactly once, nothing after the last one.
    private def check_shape!(entries : Array(Entry)) : Nil
      ranks = entries.map { |entry| rank(entry.tag) }
      unless ranks == ranks.sort
        raise ProtocolError.new("an access control list is not in the order the kernel requires")
      end
      unless entries.first.tag == Tag::USER_OBJ && entries.last.tag == Tag::OTHER
        raise ProtocolError.new("an access control list must begin with the owner and end with everyone else")
      end
      {Tag::USER_OBJ, Tag::GROUP_OBJ, Tag::OTHER}.each do |tag|
        count = entries.count { |entry| entry.tag == tag }
        next if count == 1

        raise ProtocolError.new("an access control list carries #{count} entries with tag 0x#{tag.to_s(16)}, and must carry one")
      end
      if entries.count { |entry| entry.tag == Tag::MASK } > 1
        raise ProtocolError.new("an access control list carries more than one mask")
      end
      needs_mask = entries.any? { |entry| entry.tag == Tag::USER || entry.tag == Tag::GROUP }
      return unless needs_mask && entries.none? { |entry| entry.tag == Tag::MASK }

      raise ProtocolError.new("an access control list with named entries needs the mask that bounds them")
    end

    private def rank(tag : UInt16) : Int32
      case tag
      when Tag::USER_OBJ  then 0
      when Tag::USER      then 1
      when Tag::GROUP_OBJ then 2
      when Tag::GROUP     then 3
      when Tag::MASK      then 4
      when Tag::OTHER     then 5
      else
        raise ProtocolError.new("an access control list entry carries tag 0x#{tag.to_s(16)}")
      end
    end

    private def check_perms!(entries : Array(Entry)) : Nil
      entries.each do |entry|
        next unless entry.perm > Acl::MAX_PERM

        raise ProtocolError.new("an access control list entry carries permission bits #{entry.perm}")
      end
    end

    # A named entry needs an id, and an object entry has none: the kernel wants
    # `(uint32_t)-1` there, and a real id would be a name this side cannot
    # apply.
    private def check_ids!(entries : Array(Entry)) : Nil
      entries.each do |entry|
        named = entry.tag == Tag::USER || entry.tag == Tag::GROUP
        if named && entry.id == UNDEFINED_ID
          raise ProtocolError.new("an access control list names an entry with no id")
        end
        next if named || entry.id == UNDEFINED_ID

        raise ProtocolError.new("an access control list object entry carries id #{entry.id}")
      end
    end

    private def read_varint(wire : Wire, what : String) : Int32
      value = wire.read_varint
      return value if value >= 0

      raise ProtocolError.new("#{what} #{value} is negative")
    end

    private def read_bounded(wire : Wire, what : String, limit : Int32) : Int32
      value = read_varint(wire, what)
      return value if value <= limit

      raise ProtocolError.new("#{what} #{value} is more than the #{limit} a transfer carries")
    end
  end
end
