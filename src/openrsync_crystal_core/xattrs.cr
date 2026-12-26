# Crystal's own bindings carry no extended-attribute calls, so the ones this
# port uses are declared here. The `l` forms do not follow a symlink, which is
# what an entry describes, the `f` forms set and read a name on an open
# descriptor, which is where a received file's own attributes belong.
require "beryl/crypto/compatibility/message_digest_5"

{% unless flag?(:darwin) %}
  lib LibC
    fun llistxattr(path : Char*, list : Char*, size : SizeT) : SSizeT
    fun lgetxattr(path : Char*, name : Char*, value : Void*, size : SizeT) : SSizeT
    fun lsetxattr(path : Char*, name : Char*, value : Void*, size : SizeT, flags : Int) : Int
    fun lremovexattr(path : Char*, name : Char*) : Int
    fun fsetxattr(fd : Int, name : Char*, value : Void*, size : SizeT, flags : Int) : Int
    fun fgetxattr(fd : Int, name : Char*, value : Void*, size : SizeT) : SSizeT
    fun flistxattr(fd : Int, list : Char*, size : SizeT) : SSizeT
    fun fremovexattr(fd : Int, name : Char*) : Int
  end
{% end %}

module OpenRsyncCrystalCore
  # The Linux shape of the extended-attribute calls on every system. On macOS
  # the namespaces differ too (no `user.`/`system.` prefixes are enforced, and
  # POSIX ACLs are not attributes), which these calls do not translate.
  # :nodoc:
  module XattrCalls
    extend self

    # `XATTR_NOFOLLOW`
    NOFOLLOW = 1

    def llistxattr(path, list, size)
      {% if flag?(:darwin) %}
        LibC.listxattr(path, list, size, NOFOLLOW)
      {% else %}
        LibC.llistxattr(path, list, size)
      {% end %}
    end

    def lgetxattr(path, name, value, size)
      {% if flag?(:darwin) %}
        LibC.getxattr(path, name, value, size, 0, NOFOLLOW)
      {% else %}
        LibC.lgetxattr(path, name, value, size)
      {% end %}
    end

    def lsetxattr(path, name, value, size, flags)
      {% if flag?(:darwin) %}
        LibC.setxattr(path, name, value, size, 0, flags | NOFOLLOW)
      {% else %}
        LibC.lsetxattr(path, name, value, size, flags)
      {% end %}
    end

    def lremovexattr(path, name)
      {% if flag?(:darwin) %}
        LibC.removexattr(path, name, NOFOLLOW)
      {% else %}
        LibC.lremovexattr(path, name)
      {% end %}
    end

    def flistxattr(fd, list, size)
      {% if flag?(:darwin) %}
        LibC.darwin_flistxattr(fd, list, size, 0)
      {% else %}
        LibC.flistxattr(fd, list, size)
      {% end %}
    end

    def fgetxattr(fd, name, value, size)
      {% if flag?(:darwin) %}
        LibC.darwin_fgetxattr(fd, name, value, size, 0, 0)
      {% else %}
        LibC.fgetxattr(fd, name, value, size)
      {% end %}
    end

    def fsetxattr(fd, name, value, size, flags)
      {% if flag?(:darwin) %}
        LibC.darwin_fsetxattr(fd, name, value, size, 0, flags)
      {% else %}
        LibC.fsetxattr(fd, name, value, size, flags)
      {% end %}
    end

    def fremovexattr(fd, name)
      {% if flag?(:darwin) %}
        LibC.darwin_fremovexattr(fd, name, 0)
      {% else %}
        LibC.fremovexattr(fd, name)
      {% end %}
    end
  end
end

module OpenRsyncCrystalCore
  # One extended attribute of a file-list entry: the name as it travels,
  # including its namespace prefix, and either its value or the digest that
  # stands in for it.
  #
  # A value above #MAX_INLINE_DATUM is not carried in the file list at all:
  # the list names its real length and a seedless MD5 of it, and the value
  # itself only moves in the request round `-X` answers after the transfer
  # (`Xattrs.read_request`/`#write_answer` on the sending side and
  # `Xattrs.write_request`/`#read_answer` on the receiving one).
  class Xattr
    # Length of the digest that stands in for a long value.
    DIGEST_SIZE = 16

    # The name as it travels, without the NUL that delimits it on the wire,
    # and with its namespace prefix: `user.foo`, `system.posix_acl_access`.
    getter name : String

    # The value, when it travelled. Empty for one that was only described by
    # its digest.
    getter datum : Bytes

    # The value's real length, which travels either way.
    getter datum_length : Int32

    # Seedless MD5 of the value, when the value itself did not travel.
    getter digest : Bytes?

    def initialize(@name : String, @datum : Bytes, @datum_length : Int32,
                   @digest : Bytes? = nil)
    end

    # An attribute whose value travelled whole.
    def self.value(name : String, datum : Bytes) : Xattr
      new(name, datum, datum.size)
    end

    # An attribute whose value was too long to travel and is named by its
    # length and digest instead.
    def self.described(name : String, length : Int32, digest : Bytes) : Xattr
      new(name, Bytes.empty, length, digest)
    end

    # An attribute as the list carries it: the value itself when it fits the
    # inline limit, and the seedless MD5 of it when it does not. A long value
    # is dropped here rather than kept beside its digest, so a set this side
    # built compares equal to the same set read back off the wire.
    def self.for_wire(name : String, datum : Bytes) : Xattr
      return value(name, datum) if datum.size <= Xattrs::MAX_INLINE_DATUM

      described(name, datum.size, Beryl::Crypto::Compatibility::MD5.digest(datum))
    end

    # Whether the value itself arrived, which is the only case this port can
    # put on the receiving side's file without the request round's answer.
    def inline? : Bool
      @digest.nil?
    end

    # The digest that stands for the value: the seedless MD5 the list carried
    # when the value did not travel, and the same digest of the value itself
    # when it did. It is what two descriptions of one value are compared
    # through, and what a receiver checks a copy it already holds against.
    def value_digest : Bytes
      @digest || Beryl::Crypto::Compatibility::MD5.digest(@datum)
    end

    # Whether this attribute and `other` describe the same name and value,
    # which is the comparison rsync's `xattr_diff()` makes: a value that
    # travelled as its digest is the same as one that travelled whole when the
    # lengths agree and the digests do. Two values that both travelled are
    # compared as the bytes they are, so a digest collision cannot pass one off
    # as the other.
    def same?(other : Xattr) : Bool
      return false unless @name == other.name && @datum_length == other.datum_length
      return @datum == other.datum if inline? && other.inline?

      value_digest == other.value_digest
    end

    # Two attributes are the same set member when their name, their real
    # length and the bytes that stand for the value all match, which is what
    # lets a sender reuse a set it has already sent and a reader trust the
    # index it was given.
    def ==(other : Xattr) : Bool
      return false unless @name == other.name && @datum_length == other.datum_length

      @digest == other.digest && @datum == other.datum
    end

    # Kept with #== so an attribute that lands in a set or a hash key answers
    # the same way it compares.
    def hash(hasher)
      hasher = @name.hash(hasher)
      hasher = @datum_length.hash(hasher)
      hasher = @datum.hash(hasher)
      @digest.hash(hasher)
    end

    # Orders attributes by name, the way the wire carries them and the way a
    # sender decides two sets are the same.
    def <=>(other : Xattr) : Int32
      @name.to_slice <=> other.name.to_slice
    end
  end

  # Extended attributes on the wire and on the file system, as `-X` carries
  # them, following stock rsync's format (`xattrs.c`, `flist.c`).
  #
  # There is no openrsync code to port: openrsync carries no attributes at
  # all. The wire layout, the namespace rules and the bounds are therefore
  # taken from what stock rsync 3.5.0 sends and accepts, measured byte for
  # byte, with this port's own limits on top of it.
  #
  # One set travels per file-list entry, after every other field of the entry
  # (the digest included) and for every kind of entry including a symlink. A
  # set is either a reference to one already sent (`-X`'s own compression: a
  # tree where every file carries the same attributes sends them once) or a
  # literal count followed by that many name/value pairs. The cache is one
  # flat list per file list on both sides, in the order the sets appeared.
  module Xattrs
    extend self

    # Longest value that travels whole. Above it the list carries a digest and
    # the value waits for the request round, which is rsync's `MAX_FULL_DATUM`.
    MAX_INLINE_DATUM = 32

    # Most attributes one entry may carry. A count is a wire value, so it is
    # bounded before it can size an array.
    MAX_COUNT = 65_536

    # Longest name that may arrive, trailing NUL included. It is this port's
    # `MAX_PATH` for attribute names: well past any real name (255 is what
    # Linux accepts) and short enough to refuse outright.
    MAX_NAME_LEN = 4_096

    # Largest value one attribute may describe, which is this port's own cap:
    # a peer cannot make this side hold a value it would never apply.
    MAX_DATUM = 1 << 20

    # Most value bytes one entry's set may describe, across all its attributes.
    MAX_BYTES = 8 << 20

    # What one answer message carried: the entry's set with each digest
    # replaced by the value that answered it, and how many values arrived.
    # The count is what a caller reads to tell a transfer that had to be given
    # a long value from one that resolved it against the copy it already had.
    record Answer, items : Array(Xattr), values : Int32

    # The namespace a non-root receiver may touch, and the only one it may
    # remove from. Everything else needs a privilege this port does not rely
    # on.
    USER_PREFIX = "user."

    # Names with this prefix are the metadata a `--fake-super` peer keeps in
    # attributes (`rsync.%stat` and friends). They describe an entry's owner,
    # mode and device, so carrying one as data would be a second truth: only a
    # doubled `-X` copies them, and only a `--fake-super` run reads or writes
    # them as metadata.
    #
    # Linux hands the names back with the kernel's own namespace in front, so
    # what a reader meets is `user.rsync.%stat` and not the bare `rsync.%stat`
    # an rsync on a system with its own namespace scheme would use. The rule
    # was measured off stock rsync 3.5.0: `-X` alone drops
    # `user.rsync.%stat`, `user.rsync.%aacl` and `user.rsync.%`, `-XX` keeps
    # them, and `user.rsync.foo` — rsync's namespace without the `%` that marks
    # a name as rsync's own — is an ordinary attribute either way.
    RSYNC_PREFIX = "user.rsync.%"

    # The same marker without the kernel's namespace in front. This port drops
    # it too, so a name whose placement it cannot know is never mistaken for
    # the sender's own data.
    BARE_RSYNC_PREFIX = "rsync.%"

    # Whether a name is one of rsync's own, in either spelling.
    def rsync_name?(name : String) : Bool
      name.starts_with?(RSYNC_PREFIX) || name.starts_with?(BARE_RSYNC_PREFIX)
    end

    # The name the `--fake-super` encoding of an entry's owner, mode and device
    # lives under, in the namespace a receiver that is not the superuser may
    # write.
    STAT_NAME = "#{RSYNC_PREFIX}stat"

    # The two names the kernel keeps a POSIX access control list in. They
    # belong to `-A`, not to `-X`, and this port refuses one that arrives on
    # the xattr wire rather than copying an ACL through the back door. A peer
    # with `-X` alone does not send them unless the caller has taken the
    # namespace policy over with an `x` filter rule, which is the one case where
    # this side reads the name rather than refusing it (see #check_name! and
    # `Policy#owns_namespace?`).
    ACL_NAMES = {"system.posix_acl_access", "system.posix_acl_default"}

    # The namespace a superuser never carries as an ordinary attribute: rsync's
    # built-in default skips it on both sides, because those names are the file
    # system's own.
    SYSTEM_PREFIX = "system."

    # Who is receiving, which decides whose names this side may write and
    # delete. A non-root receiver only touches `user.`, which is the namespace
    # an unprivileged process owns; a superuser may also set the others.
    #
    # This is also where rsync's *built-in* xattr filtering lives, and where the
    # caller's own rules take it over: `xattrs.c` asks its filter list first and
    # falls back to "a super-user may handle every namespace except `system.*`,
    # an ordinary user only `user.*`" — three or four times over, in both
    # halves of the feature (see the call sites in the reference's
    # `rsync_xal_get`, `receive_xattr`, `copy_xattrs` and `rsync_xal_set`). One
    # rule carrying the `x` modifier switches that default off for the whole
    # process (`Rules#saw_xattr_filter?`), and from then on the rules decide what
    # may be listed, written and removed; the privilege test below stays,
    # because it is a fact about the kernel rather than a filter.
    record Policy,
      # Whether this side runs as a superuser.
      root : Bool = false,
      # Whether `-A` is carrying access control lists, which is the only way a
      # `system.posix_acl_*` name is ever this side's to set.
      acls : Bool = false,
      # Whether a doubled `-X` asked for rsync's own names to be copied as
      # data, which is the one thing that makes them this side's to write.
      # Stock rsync refuses that form together with `--fake-super`.
      copy_all : Bool = false,
      # The caller's filter rules, when the role has any, and the side they are
      # asked about. A receiver's own rules answer for a receiver, which is the
      # default; a sending side asks `Rules#xattr_excluded?` directly.
      rules : Rules? = nil,
      side : Side = Side::Receiver do
      # Whether the caller's own rules hide `name` on this side, which is
      # `-x system.*` or `-xr *` asking for a name to be left alone.
      def filtered?(name : String) : Bool
        @rules.try(&.xattr_excluded?(name, @side)) || false
      end

      # Whether the caller supplied an `x` rule at all, and so owns the
      # namespace policy: what a transfer with no such rule applies by default
      # is no longer applied, and the rules are the whole answer.
      def owns_namespace? : Bool
        @rules.try(&.saw_xattr_filter?) || false
      end

      # Whether a name is this side's to write. `rsync.%` is only with a
      # doubled `-X`, and anything outside `user.` needs the privilege — which
      # is the kernel's answer, not the filter's, and so stands whatever the
      # caller's rules say. A name the rules hide is not written.
      def manages?(name : String) : Bool
        return false if filtered?(name)
        return @copy_all if Xattrs.rsync_name?(name)
        return true if name.starts_with?(USER_PREFIX)

        @root
      end

      # Whether a name the sender did not send may be deleted from the sink.
      # `system.*` never is: a file system's own attribute (an ACL, a
      # capability, a security label is not `system.`) is not `-X`'s to take
      # away, and removing one would be a change the sender never described.
      # That is one of this port's own rules, so a caller's `x` rule can narrow
      # what is removed and never widen it: `-x user.test*` protects a name from
      # removal, `-x user.*` protects every name, and no rule makes a `system.*`
      # name the sink's to lose. rsync's own switch-off would let a root
      # receiver remove one, which this port does not.
      def removable?(name : String) : Bool
        return false unless manages?(name)

        !name.starts_with?(SYSTEM_PREFIX)
      end
    end

    # What `--fake-super` keeps of an entry's privileged metadata: the owner,
    # mode and device a receiver could not apply, stored beside the file so the
    # file itself can belong to whoever ran the backup.
    #
    # The value is stock rsync's own, measured off its sinks:
    #
    #     120777 0,0 1000:1000
    #     ^mode  ^rdev ^uid:gid
    #
    # an octal mode with its file-type bits, the device's major and minor
    # (both zero for anything that is not a device), and the two ids. A
    # receiver stores it for an entry whose described stat it could not put
    # on the file; a sender reads it back and describes the stored stat
    # instead of the file's own.
    struct Stat
      # Longest value this port reads or writes. rsync's own buffer is 256
      # bytes and it refuses anything longer; no real value comes near it,
      # since six octal digits and ten decimal ones are the most either field
      # can need.
      MAX_LENGTH = 255

      # Widest mode a value may describe: every mode bit Linux defines,
      # file-type bits included.
      MAX_MODE = 0o177777_u32

      getter mode : UInt32
      getter uid : UInt32
      getter gid : UInt32
      getter major : Int32
      getter minor : Int32

      def initialize(@mode : UInt32, @uid : UInt32, @gid : UInt32,
                     @major : Int32 = 0, @minor : Int32 = 0)
        if @mode > MAX_MODE
          raise Error.new("mode #{@mode.to_s(8)} is wider than a file mode")
        end
        unless (0..FileList::MAX_RDEV_MAJOR).includes?(@major) &&
               (0..FileList::MAX_RDEV_MINOR).includes?(@minor)
          raise Error.new("device #{@major},#{@minor} does not fit a device number")
        end
      end

      # The stat an entry of the file list describes, which is what a receiving
      # side stores when it cannot apply it. The device halves come off the
      # entry's number the way the wire splits it.
      def self.for_entry(entry : FileEntry) : Stat
        major, minor = FileList.rdev_halves(entry.rdev)
        new(entry.mode, entry.uid, entry.gid, major, minor)
      end

      # The device number the two halves name, in the layout the file list
      # carries.
      def rdev : Int32
        FileList.makedev(@major, @minor)
      end

      # The value as the attribute holds it.
      def to_s(io : IO) : Nil
        io << @mode.to_s(8) << ' ' << @major << ',' << @minor << ' ' << @uid << ':' << @gid
      end

      # Reads one value. A value that is not exactly the five fields above,
      # whose mode is wider than a file mode or which names a device number
      # that cannot exist, is refused rather than half-understood: acting on
      # part of it would describe a file the backup never held. Stock rsync
      # stops the whole run on the same value ("Corrupt ... xattr"), which is
      # the reading this port takes.
      def self.parse(value : Bytes) : Stat
        if value.size > MAX_LENGTH
          raise Error.new(
            "#{STAT_NAME} holds #{value.size} bytes, more than the #{MAX_LENGTH} a stat may take")
        end
        text = String.new(value)
        matched = text.match(/\A([0-7]{1,7}) ([0-9]{1,10}),([0-9]{1,10}) ([0-9]{1,10}):([0-9]{1,10})\z/)
        unless matched
          raise Error.new("corrupt #{STAT_NAME} value #{text.inspect}")
        end

        mode = matched[1].to_u32(8)
        if mode > MAX_MODE
          raise Error.new("#{STAT_NAME} mode #{matched[1]} is wider than a file mode")
        end
        uid = matched[4].to_u32?
        gid = matched[5].to_u32?
        major = matched[2].to_i32?
        minor = matched[3].to_i32?
        if uid && gid && major && minor
          new(mode, uid, gid, major, minor)
        else
          raise Error.new("corrupt #{STAT_NAME} value #{text.inspect}")
        end
      end

      # Whether this and another description say the same thing about a file,
      # which is what decides whether a receiving side still has something to
      # keep: an entry whose stat landed as described needs no attribute.
      def ==(other : Stat) : Bool
        @mode == other.mode && @uid == other.uid && @gid == other.gid &&
          @major == other.major && @minor == other.minor
      end

      # Kept with #== so two descriptions compare the same way in a hash key.
      def hash(hasher)
        hasher = @mode.hash(hasher)
        hasher = @uid.hash(hasher)
        hasher = @gid.hash(hasher)
        hasher = @major.hash(hasher)
        @minor.hash(hasher)
      end
    end

    # Reads one path's stored stat, or nil when it carries none. Only a
    # superuser's own file system can hold an attribute this side could not
    # read, so a name the kernel refuses to describe is the same absence as one
    # that was never set.
    def read_stat(path : String) : Stat?
      value = value_at(path, STAT_NAME)
      return unless value

      Stat.parse(value)
    end

    # Stores one path's stat, replacing a value that said something else, and
    # returns whether the kernel took it. A value the path already stores is
    # left alone: writing it again would move the name's change time for
    # nothing, which is the same skip `Acls.store_path` makes for an unchanged
    # ACL blob. Nothing is removed here: a caller that finds the entry's stat
    # landed as described asks for that on its own (#clear_stat), which is
    # what keeps a sink free of attributes that only repeat what the file
    # already says.
    def write_stat(path : String, stat : Stat) : Bool
      text = stat.to_s
      value = text.to_slice
      return true if value_at(path, STAT_NAME) == value

      XattrCalls.lsetxattr(path, STAT_NAME, value.to_unsafe.as(Void*), value.size.to_u64, 0).zero?
    end

    # Removes one path's stored stat, if it has one. An entry whose stat landed
    # as the sender described it has nothing left to keep, and a value that
    # only repeats the file's own metadata would be a second truth.
    def clear_stat(path : String) : Nil
      XattrCalls.lremovexattr(path, STAT_NAME)
    end

    # Longest link target this port recovers from a placeholder. A target is a
    # path, and no path is longer than this port's own ceiling for one; the
    # bound is here because the value is a file's content, which a listing
    # cannot cap on its own.
    MAX_LINK_TARGET = 4_096

    # The target of a symlink a fake-super sink stored as a regular file whose
    # content is the target, or nil when the name is not a regular file at all.
    #
    # This is how the encoding keeps a link it could not dress with an
    # attribute: an unprivileged process cannot set `user.*` on a symlink, so
    # the sink keeps the target as file data instead. A file too long to be a
    # path is refused rather than cut down to a link pointing somewhere else.
    def placeholder_link(path : String) : String?
      info = File.info?(path, follow_symlinks: false)
      return unless info && info.file?

      if info.size > MAX_LINK_TARGET
        raise Error.new(
          "#{path}: #{info.size} bytes of link target is more than the " \
          "#{MAX_LINK_TARGET} a placeholder may hold")
      end

      String.new(Chunks.read(path))
    end

    # The sets one file list has sent or read, in the order they appeared,
    # with a hash beside the ordered array so a sending side finds the set
    # it already sent in one lookup rather than by comparing against every
    # set so far. The array is the numbering the wire depends on — both
    # sides append in the same order — and the hash only ever answers
    # with a position in it, so the two cannot disagree about what a
    # reference names.
    class Cache
      getter sets : Array(Array(Xattr))

      @positions : Hash(Array(Xattr), Int32)

      def initialize
        @sets = [] of Array(Xattr)
        @positions = Hash(Array(Xattr), Int32).new
      end

      def size : Int32
        @sets.size
      end

      def [](index : Int32) : Array(Xattr)
        @sets[index]
      end

      # The position of a set already held, or nil when this cache holds
      # none equal to it.
      def index_of(items : Array(Xattr)) : Int32?
        @positions[items]?
      end

      # Joins a set to the cache at the next position, which is the number
      # the peer uses to name it. The set always takes that position — a
      # reader mirrors whatever literals arrived, duplicates included, so
      # a later reference lands where the sender put it — while the hash
      # keeps the first position a set appeared at, which is the one a
      # sending side answers a repeat with.
      def add(items : Array(Xattr)) : Nil
        @positions[items] = @sets.size unless @positions.has_key?(items)
        @sets << items
      end
    end

    # Writes one entry's set: the index of a set already sent, or a literal
    # set that joins the cache. `cache` is the file list's own, in the order
    # the sets appeared, so both sides number them the same way.
    def write(wire : Wire, items : Array(Xattr), cache : Cache) : Nil
      check_set!(items)

      if index = cache.index_of(items)
        wire.write_varint(index + 1)
        return
      end

      cache.add(items)
      wire.write_varint(0)
      wire.write_varint(items.size)
      items.each { |item| write_item(wire, item) }
    end

    # Reads one entry's set, resolving a reference against the sets already
    # read. A reference past the cache is refused rather than clamped: both
    # sides count sets in the same order, so a peer that names one that does
    # not exist has lost track of the stream and every later entry would be
    # read out of the wrong set.
    def read(wire : Wire, cache : Cache, policy : Policy = Policy.new) : Array(Xattr)
      reference = read_varint(wire, "extended-attribute set index")
      return read_set(wire, cache, policy) if reference.zero?

      index = reference - 1
      if index >= cache.size
        raise ProtocolError.new(
          "extended-attribute set #{index} was never sent; only #{cache.size} have been")
      end

      cache[index]
    end

    # Reads one path's attributes with `llistxattr`/`lgetxattr`, which do not
    # follow a symlink: an entry describes the name it lists, not its target.
    # Names this port does not carry are dropped here (see #RSYNC_PREFIX), and
    # so is a value above #MAX_DATUM, because a reader of this port's own would
    # refuse a set that described one.
    #
    # `rules` is the caller's filter list, and a name it hides on the sending
    # side is not listed: `-x system.*` keeps the system namespace out of the
    # list, and `-x! user.*` keeps everything but `user.` out. Without a rule
    # carrying the `x` modifier the built-in default applies instead, which is
    # "no `system.*` name ever travels", which is the collection half of what
    # `Policy` answers for a receiver (`user_only ? !HAS_PREFIX(name,
    # USER_PREFIX) : HAS_PREFIX(name, SYSTEM_PREFIX)` in the reference's
    # `rsync_xal_get`). Either way the name is dropped *here*,
    # before the entry's block is built and before the set cache numbers it, so
    # both sides count the same sets.
    #
    # `copy_all` is the doubled `-X`: rsync's own names travel as data then,
    # which is the one mode in which a `rsync.%stat` is the sender's to send.
    def collect(path : String, copy_all : Bool = false,
                rules : Rules? = nil) : Array(Xattr)
      items = [] of Xattr
      names(path).each do |name|
        next if !copy_all && rsync_name?(name)
        next if hidden_from_list?(name, rules)

        datum = value_at(path, name)
        items << Xattr.for_wire(name, datum) if datum
      end
      items.sort!
    end

    # Whether a name is kept out of the set this side lists, which is the
    # sending half of the question `Policy` answers for a receiver.
    private def hidden_from_list?(name : String, rules : Rules?) : Bool
      if rules && rules.saw_xattr_filter?
        return rules.xattr_excluded?(name, Side::Sender)
      end

      name.starts_with?(SYSTEM_PREFIX)
    end

    # Whether `held` already describes the same value as `item`, by name. The
    # `-i` report and the round's own bookkeeping ask it, so one comparison
    # answers both.
    def holds?(held : Array(Xattr), item : Xattr) : Bool
      held.any? { |other| item.same?(other) }
    end

    # The 1-based positions, in one entry's sorted set, of the values this side
    # has to be given: a value the list could only describe by its digest that
    # the sink does not already hold, for a name this side may write at all.
    #
    # A name whose value the digest of the sink's own copy already answers is
    # left alone, which is rsync's `XSTATE_ABBREV` case: the peer keeps the
    # value and nothing travels. A name this side may not write is never asked
    # for, because applying it would be refused anyway.
    def wanted(sent : Array(Xattr), held : Array(Xattr), policy : Policy) : Array(Int32)
      by_name = {} of String => Xattr
      held.each { |item| by_name[item.name] = item }

      positions = [] of Int32
      sent.each_with_index do |item, index|
        next if item.inline?
        next unless policy.manages?(item.name)

        found = by_name[item.name]?
        next if found && item.same?(found)

        positions << index + 1
      end
      positions
    end

    # Sets one received set on an open descriptor: what a transferred file
    # takes, since the descriptor is the one its bytes were written through
    # and the rename into place keeps what it carries. A temporary file has no
    # names to remove, while an in-place or appended update keeps the
    # destination inode, so the sender's set is the whole answer there and a
    # name it did not send is removed here as it is through a path (issue 100).
    #
    # A value that did not travel is copied from the copy the destination
    # already holds at `basis` when that copy really is the value the digest
    # stands for (the same comparison rsync's `rsync_xal_set()` makes against
    # its basis file, which is why a delta over a file whose long attributes did
    # not change costs no attribute bytes). A value nothing answers for is
    # counted, since the file would otherwise land without a name the sender
    # described. Returns the number of names the kernel refused or the transfer
    # could not supply.
    def apply_fd(fd : Int32, items : Array(Xattr), policy : Policy,
                 basis : String? = nil) : Int32
      failures = 0
      sent = Set(String).new
      items.each do |item|
        next unless policy.manages?(item.name)

        sent << item.name
        value = item.inline? ? item.datum : basis.try { |path| held_value(path, item) }
        if value
          failures += 1 unless set_fd(fd, item.name, value)
        else
          failures += 1
        end
      end
      failures + remove_fd_extras(fd, sent, policy)
    end

    # Sets one received set through a path, which is how an attributes-only
    # update and a directory are done: both are reached by name, after
    # `Receiver#guard_parents!` has shown every parent is real and inside the
    # sink. The destination's own names the sender did not send are deleted at
    # the same time, which is what makes `-X` reach the same set on both
    # sides; only names this side may remove are considered (see
    # `Policy#removable?`).
    #
    # A value that did not travel is already in place when the path holds the
    # value its digest stands for, which is rsync's "value is already set when
    # identical"; anything else is a value this side never got, and is counted.
    def apply_path(path : String, items : Array(Xattr), policy : Policy) : Int32
      failures = 0
      sent = Set(String).new
      items.each do |item|
        next unless policy.manages?(item.name)

        sent << item.name
        if item.inline?
          failures += 1 unless set_path(path, item.name, item.datum)
          next
        end

        failures += 1 unless held_value(path, item)
      end
      failures + remove_extras(path, sent, policy)
    end

    # Writes one entry's request: the 1-based positions, in the set the list
    # carried, of the values this side needs, each relative to the position
    # before it and ended by a single zero byte. rsync's
    # `send_xattr_request()` writes the same list and its reader tolerates a
    # negative step, so a position may go backwards; a position may not repeat
    # at all, since a repeat cannot be told from a step of zero folded into the
    # stream.
    def write_request(wire : Wire, positions : Array(Int32)) : Nil
      previous = 0
      seen = Set(Int32).new
      positions.each do |position|
        unless seen.add?(position)
          raise Error.new("extended-attribute position #{position} named twice in one message")
        end
        wire.write_varint(step_from(previous, position))
        previous = position
      end
      wire.write_byte(0_u8)
    end

    # Reads a request and returns the positions it named, checked against the
    # set it refers to. Every refusal here is a peer's claim that cannot be
    # acted on: a list longer than the entry's own set can fill, a position the
    # set does not hold, a value nothing abbreviated stands at, a position
    # named twice even after stepping backwards, and an accumulator that would
    # wrap.
    def read_request(wire : Wire, items : Array(Xattr)) : Array(Int32)
      positions = [] of Int32
      seen = Set(Int32).new
      current = 0
      loop do
        step = wire.read_varint
        break if step.zero?

        if positions.size >= items.size
          raise ProtocolError.new(
            "peer asked for #{positions.size + 1} attribute values where the entry's set holds #{items.size}")
        end
        current = advance(current, step)
        item = item_at(items, current)
        unless seen.add?(current)
          raise ProtocolError.new(
            "peer asked for extended-attribute position #{current} twice")
        end
        if item.inline?
          raise ProtocolError.new(
            "attribute ##{current} (#{item.name}) was not listed by its digest, so it cannot be asked for")
        end
        positions << current
      end
      positions
    end

    # Writes one entry's answer: each value this side can supply, as the
    # position it belongs at (relative to the one before it), its real length —
    # the length read off the source now, which may differ from the one the
    # list described — and the value itself, ended by a single zero byte. The
    # same per-value and per-set caps a reader applies hold here, so this side
    # never writes an answer its own reader would refuse.
    def write_answer(wire : Wire, answers : Array(Tuple(Int32, Bytes))) : Nil
      previous = 0
      seen = Set(Int32).new
      total = 0_i64
      answers.each do |(position, value)|
        unless seen.add?(position)
          raise Error.new("extended-attribute position #{position} named twice in one message")
        end
        if value.size > MAX_DATUM
          raise Error.new("#{value.size} bytes of extended-attribute value is more than the #{MAX_DATUM} a transfer carries")
        end

        total += value.size
        if total > MAX_BYTES
          raise Error.new("#{total} bytes of extended-attribute values is more than the #{MAX_BYTES} one entry may carry")
        end

        wire.write_varint(step_from(previous, position))
        wire.write_varint(value.size)
        wire.write_bytes(value)
        previous = position
      end
      wire.write_byte(0_u8)
    end

    # Reads one entry's answer and puts each value in place of the digest it
    # answered, plus how many values arrived. The set is updated in place, as
    # rsync's own `recv_xattr_request()` rewrites the cached list: every entry
    # that shares the cached set then holds the resolved value and no later
    # request asks for it again (issue 152). The length the answer carries is
    # the value's real one and may differ from the length the list described —
    # the source can have changed since the walk — so the answered length is
    # what the set goes on to apply and what counts against the per-set cap. A
    # zero-length answer is legal: a value can be empty even when the list
    # described forty bytes of it.
    def read_answer(wire : Wire, items : Array(Xattr)) : Answer
      total = 0_i64
      items.each { |item| total += item.datum_length }
      current = 0
      count = 0
      seen = Set(Int32).new
      loop do
        step = wire.read_varint
        break if step.zero?

        count += 1
        if count > items.size
          raise ProtocolError.new(
            "peer answered #{count} attribute values where the entry's set holds #{items.size}")
        end
        current = advance(current, step)
        item = item_at(items, current)
        unless seen.add?(current)
          raise ProtocolError.new(
            "peer answered extended-attribute position #{current} twice")
        end
        if item.inline?
          raise ProtocolError.new(
            "peer answered attribute ##{current} (#{item.name}), which was not listed by its digest")
        end

        length = read_bounded(wire, "extended-attribute value length", MAX_DATUM)
        value = wire.read_bytes(length)
        total = total - item.datum_length + length
        if total > MAX_BYTES
          raise ProtocolError.new(
            "#{total} bytes of extended-attribute values is more than the #{MAX_BYTES} one entry may carry")
        end

        items[current - 1] = Xattr.value(item.name, value)
      end
      Answer.new(items, count)
    end

    # The step from one position to the next. A step of zero is how the message
    # ends, so a caller that names one position twice is a bug on this side of
    # the wire rather than something to put on it.
    private def step_from(previous : Int32, position : Int32) : Int32
      if position == previous
        raise Error.new("extended-attribute position #{position} named twice in one message")
      end

      position - previous
    end

    # The position a step lands on, with the addition checked: a peer whose
    # steps would wrap the accumulator would otherwise name an arbitrary
    # attribute, which is the overflow rsync's `recv_xattr_request()` refuses
    # before it adds.
    private def advance(current : Int32, step : Int32) : Int32
      if (step > 0 && current > Int32::MAX - step) || (step < 0 && current < Int32::MIN - step)
        raise ProtocolError.new("extended-attribute position #{current} + #{step} overflows")
      end

      current + step
    end

    # The attribute one position names, refused when the set does not hold it.
    private def item_at(items : Array(Xattr), position : Int32) : Xattr
      if position < 1 || position > items.size
        raise ProtocolError.new(
          "extended-attribute position #{position} is outside the #{items.size}-name set")
      end

      items[position - 1]
    end

    # One attribute of a value that has no name a sink could use, which is
    # what a peer offers when it invents one.
    #
    # A `system.posix_acl_*` name is refused under `-X` without `-A`, because an
    # ACL is `-A`'s to carry and an ACL the peer slipped through the attribute
    # channel would be a second, unchecked truth. The one exception is a caller
    # that took the namespace policy over with an `x` filter rule: a stock rsync
    # sender then lists its `system.*` names — measured, `-rtX -f'-x user.test*'`
    # against a source holding an ACL puts `system.posix_acl_access` in the list
    # — and refusing the list would fail a transfer the reference completes. The
    # name is read and then kept out of what is written by `Policy#manages?`,
    # which is where a non-root receiver's answer for it lives. (The reference
    # stores it as `user.rsync.%system.posix_acl_access` in that case; see the
    # divergence recorded in AGENTS.md.)
    private def check_name!(name : String, policy : Policy) : Nil
      dot = name.index('.')
      if dot.nil? || dot.zero?
        raise ProtocolError.new(
          "extended-attribute name #{name.inspect} carries no namespace prefix")
      end
      return if policy.acls || policy.owns_namespace? || !ACL_NAMES.includes?(name)

      raise ProtocolError.new(
        "refusing extended-attribute name #{name} under -X: an access control list is -A's to carry")
    end

    # A set this side is about to send, checked against the same bounds a
    # reader applies, so the two ends cannot disagree about what fits.
    private def check_set!(items : Array(Xattr)) : Nil
      if items.size > MAX_COUNT
        raise Error.new("#{items.size} extended attributes is more than the #{MAX_COUNT} one entry may carry")
      end

      total = 0
      items.each do |item|
        check_item!(item)
        total += item.datum_length
      end
      return unless total > MAX_BYTES

      raise Error.new("#{total} bytes of extended-attribute values is more than the #{MAX_BYTES} one entry may carry")
    end

    private def check_item!(item : Xattr) : Nil
      if item.name.bytesize + 1 > MAX_NAME_LEN
        raise Error.new("#{item.name}: extended-attribute name is too long")
      end
      # A long value travels as its digest and never whole: a set that kept one
      # would put bytes on the wire the peer reads as the next name.
      if item.inline? && item.datum_length > MAX_INLINE_DATUM
        raise Error.new("#{item.name}: a value of #{item.datum_length} bytes needs its digest, not the value")
      end
      return unless item.datum_length.negative? || item.datum_length > MAX_DATUM

      raise Error.new("#{item.name}: extended-attribute value is #{item.datum_length} bytes, more than the #{MAX_DATUM} a transfer carries")
    end

    private def write_item(wire : Wire, item : Xattr) : Nil
      wire.write_varint(item.name.bytesize + 1)
      wire.write_varint(item.datum_length)
      wire.write_bytes(item.name.to_slice)
      wire.write_byte(0_u8)
      if digest = item.digest
        wire.write_bytes(digest)
      else
        wire.write_bytes(item.datum)
      end
    end

    # A literal set: how many names follow, then each one's name and value.
    private def read_set(wire : Wire, cache : Cache, policy : Policy) : Array(Xattr)
      count = read_bounded(wire, "extended-attribute count", MAX_COUNT)
      items = [] of Xattr
      total = 0
      count.times do
        item = read_item(wire, policy)
        next unless item

        total += item.datum_length
        if total > MAX_BYTES
          raise ProtocolError.new(
            "#{total} bytes of extended-attribute values is more than the #{MAX_BYTES} one entry may carry")
        end

        items << item
      end
      cache.add(items)
      items
    end

    # One name/value pair. The value's length is read and bounded before
    # anything is allocated for it, and a value longer than #MAX_INLINE_DATUM
    # costs the list sixteen bytes however large it claims to be: the bytes
    # that follow are its digest, never the value.
    private def read_item(wire : Wire, policy : Policy) : Xattr?
      name_length = read_bounded(wire, "extended-attribute name length", MAX_NAME_LEN)
      if name_length.zero?
        raise ProtocolError.new("extended-attribute name is empty")
      end

      datum_length = read_bounded(wire, "extended-attribute value length", MAX_DATUM)
      name = read_name(wire, name_length)
      check_name!(name, policy)
      datum, digest = read_value(wire, datum_length)
      # A name this port drops still costs the stream the bytes it described,
      # so it is read and thrown away rather than skipped.
      return if !policy.copy_all && rsync_name?(name)

      Xattr.new(name, datum, datum_length, digest)
    end

    # The name, which includes its trailing NUL on the wire and may not carry
    # one anywhere else: a NUL would end a C string early, so the name a sink
    # acted on would not be the one the peer meant.
    private def read_name(wire : Wire, length : Int32) : String
      raw = wire.read_bytes(length)
      unless raw[length - 1].zero?
        raise ProtocolError.new("extended-attribute name does not end in a NUL byte")
      end
      if raw[0, length - 1].index(0_u8)
        raise ProtocolError.new("extended-attribute name holds a NUL byte")
      end

      String.new(raw[0, length - 1])
    end

    # The value itself when it is short enough to travel, and its digest when
    # it is not. Only sixteen bytes are read for a long one, whatever length
    # it claims.
    private def read_value(wire : Wire, length : Int32) : {Bytes, Bytes?}
      return {Bytes.empty, wire.read_bytes(Xattr::DIGEST_SIZE)} if length > MAX_INLINE_DATUM

      {wire.read_bytes(length), nil}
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

    private def names(path : String) : Array(String)
      size = XattrCalls.llistxattr(path, nil, 0)
      # A file system with no attribute support, or a name that vanished,
      # carries nothing: the walk has already counted a file it could not read.
      return [] of String if size <= 0

      buffer = Bytes.new(size)
      read = XattrCalls.llistxattr(path, buffer.to_unsafe.as(LibC::Char*), size.to_u64)
      return [] of String if read <= 0

      split_names(buffer[0, read])
    end

    private def fd_names(fd : Int32) : Array(String)
      size = XattrCalls.flistxattr(fd, nil, 0)
      return [] of String if size <= 0

      buffer = Bytes.new(size)
      read = XattrCalls.flistxattr(fd, buffer.to_unsafe.as(LibC::Char*), size.to_u64)
      return [] of String if read <= 0

      split_names(buffer[0, read])
    end

    # A `llistxattr` buffer is the names one after another, each ended by a
    # NUL. A trailing entry with no NUL is not a name and is left out.
    private def split_names(bytes : Bytes) : Array(String)
      names = [] of String
      start = 0
      bytes.each_with_index do |byte, index|
        next unless byte.zero?
        next if index == start

        names << String.new(bytes[start, index - start])
        start = index + 1
      end
      names
    end

    # One attribute's value, or nil when it is not one this side may carry: a
    # name the kernel will not hand over, a value past #MAX_DATUM, and one
    # whose length moved between the two calls all read as absent here, and
    # the cap is what keeps a sender from describing a set its peer's reader
    # would refuse.
    def value_at(path : String, name : String) : Bytes?
      size = XattrCalls.lgetxattr(path, name, nil, 0)
      return if size.negative? || size > MAX_DATUM

      value = Bytes.new(size)
      read = XattrCalls.lgetxattr(path, name, value.to_unsafe.as(Void*), size.to_u64)
      return if read.negative?

      value[0, read]
    end

    # The value a path already holds for one abbreviated attribute, when that
    # copy really is the value the digest stands for: rsync's `rsync_xal_set()`
    # compares the copy it already has against the length and checksum the list
    # carried and copies it from there, which is how a delta over a file whose
    # long attributes did not change costs no attribute bytes at all.
    def held_value(path : String, item : Xattr) : Bytes?
      value = value_at(path, item.name)
      return unless value
      return unless value.size == item.datum_length

      digest = item.digest
      return unless digest
      return unless Beryl::Crypto::Compatibility::MD5.digest(value) == digest

      value
    end

    private def set_fd(fd : Int32, name : String, value : Bytes) : Bool
      XattrCalls.fsetxattr(fd, name, value.to_unsafe.as(Void*), value.size.to_u64, 0).zero?
    end

    private def set_path(path : String, name : String, value : Bytes) : Bool
      XattrCalls.lsetxattr(path, name, value.to_unsafe.as(Void*), value.size.to_u64, 0).zero?
    end

    # The destination's names the sender did not send, removed one by one.
    private def remove_extras(path : String, sent : Set(String), policy : Policy) : Int32
      failures = 0
      names(path).each do |name|
        next if sent.includes?(name)
        next unless policy.removable?(name)

        failures += 1 unless XattrCalls.lremovexattr(path, name).zero?
      end
      failures
    end

    # The same removal through an open descriptor, for an in-place or appended
    # write that keeps the destination's inode.
    private def remove_fd_extras(fd : Int32, sent : Set(String), policy : Policy) : Int32
      failures = 0
      fd_names(fd).each do |name|
        next if sent.includes?(name)
        next unless policy.removable?(name)

        failures += 1 unless XattrCalls.fremovexattr(fd, name).zero?
      end
      failures
    end
  end
end
