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
    def self.empty : Acl
      new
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
    def write(wire : Wire, acl : Acl, cache : Array(Acl),
              names : Hash({UInt32, Bool}, String?)? = nil) : Nil
      if index = cache.index(acl)
        wire.write_varint(index + 1)
        return
      end

      cache << acl
      wire.write_varint(0)
      write_literal(wire, acl, names)
    end

    # Reads one entry's ACL, resolving a reference against the ACLs already
    # read. A reference past the cache is refused rather than clamped: both
    # sides count ACLs in the same order, so a peer that names one that does
    # not exist has lost track of the stream and every later entry would be
    # read out of the wrong one.
    def read(wire : Wire, cache : Array(Acl)) : Acl
      reference = read_varint(wire, "access control list index")
      return read_literal(wire, cache) if reference.zero?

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

      acl = Acl.empty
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
      LibC.fsetxattr(fd, ACCESS_NAME, bytes.to_unsafe.as(Void*),
        bytes.size.to_u64, 0).zero?
    end

    # Sets one access ACL through a path, which is how an attributes-only
    # update, a directory and a special file take it. The caller has already
    # shown the path is below the sink.
    def apply_path(path : String, acl : Acl, mode : UInt32) : Bool
      bytes = blob(acl, mode, false)
      LibC.lsetxattr(path, ACCESS_NAME, bytes.to_unsafe.as(Void*),
        bytes.size.to_u64, 0).zero?
    end

    # Sets a directory's default ACL, or removes the attribute when the peer
    # sent an ACL that carries nothing: a directory the sender has no default
    # ACL for must not keep the sink's, or every file created below it would
    # inherit entries nobody described.
    def apply_default(path : String, acl : Acl, mode : UInt32) : Bool
      return remove_default(path) if acl.empty?

      bytes = blob(acl, mode, true)
      LibC.lsetxattr(path, DEFAULT_NAME, bytes.to_unsafe.as(Void*),
        bytes.size.to_u64, 0).zero?
    end

    # Reads one entry's ACL from the file system, or nil when it has none. A
    # file system without ACLs, an entry without one and one this side may not
    # read are all the same absence: never a failure, because a transfer that
    # cannot see an ACL still has to carry the file. Only a stream that stopped
    # half-way is an error, and that is refused by the decoding above.
    def fetch_path(path : String, default : Bool = false) : Acl?
      name = default ? DEFAULT_NAME : ACCESS_NAME
      size = LibC.lgetxattr(path, name, nil, 0)
      if size.negative?
        return if no_acl?

        raise File::Error.new("Cannot read #{name} (errno #{Errno.value})", file: path)
      end

      value = Bytes.new(size)
      read = LibC.lgetxattr(path, name, value.to_unsafe.as(Void*), size.to_u64)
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
      error == Errno::ENODATA || error == Errno::EOPNOTSUPP || error == Errno::EPERM
    end

    private def remove_default(path : String) : Bool
      return true if LibC.lremovexattr(path, DEFAULT_NAME).zero?

      no_acl?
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
    private def read_literal(wire : Wire, cache : Array(Acl)) : Acl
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
      acl.names = read_names(wire) unless (flags & Acl::NAME_LIST).zero?
      cache << acl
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
    private def read_names(wire : Wire) : Array(Acl::Named)
      count = read_bounded(wire, "access control list name count", MAX_NAMES)
      names = Array(Acl::Named).new(count)
      count.times do
        id = read_varint(wire, "access control list entry id").unsafe_as(UInt32)
        value = read_varint(wire, "access control list entry permissions")
        if value < 0 || (value >> 2) > Acl::MAX_PERM
          raise ProtocolError.new(
            "access control list entry permissions #{value} are outside the bits an entry carries")
        end

        flags = value & (XFLAG_NAME_FOLLOWS | XFLAG_NAME_IS_USER)
        user = (flags & XFLAG_NAME_IS_USER) != 0
        if (flags & XFLAG_NAME_FOLLOWS) != 0
          id = resolve_inline_name(wire, id, is_gid: !user)
        end

        names << Acl::Named.new(id, (value >> 2).to_u8, user)
      end
      names
    end

    # One named entry's inline name — a byte of length and then the name — and
    # the id it has here. The length is a single byte, so nothing longer than
    # 255 can arrive and nothing has to be bounded beyond it; an empty name and a
    # name this host does not know both leave the id the sender sent. A name
    # carrying a NUL is refused rather than looked up, which is what an owner's
    # inline name does: the bytes are handed to the system's user and group
    # tables, and a C string ends at the first NUL.
    private def resolve_inline_name(wire : Wire, id : UInt32, is_gid : Bool) : UInt32
      length = wire.read_byte
      return id if length.zero?

      bytes = wire.read_bytes(length)
      raise ProtocolError.new("an access control list name contains a NUL byte") if bytes.index(0_u8)

      Idents.resolve_name(String.new(bytes), is_gid: is_gid) || id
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
