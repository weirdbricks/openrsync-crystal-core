require "./spec_helper"
require "file_utils"

# The access-control-list block `-A` puts in every file-list entry but a
# symlink's: an index into the ACLs already sent, or a literal ACL, and then a
# directory's default ACL the same way.
#
# The golden below is a stock rsync 3.5.0 file list, captured from
# `rsync --server --sender -rtpA -e.fxC . <src>/` with a client announcing
# protocol 31. The tree it was taken from is the four shapes that matter: a
# directory root, a file with a named-user entry, a file whose ACL carries only
# a mask, and a directory whose default ACL a child inherits. Each entry's bytes
# are commented with the fields they carry, so the spec says what the wire says
# rather than only agreeing with this port's own encoder.
class AclWireTest < Minitest::Test
  # The whole list, in wire order: a directory root, a file with named entries,
  # a file with a named entry and a group entry, the directory again, and its
  # child.
  #
  #   root      flags 0x201d, ".", size 100, mtime, mode 040775, then
  #             `00 00`  -> access: literal, no flag bits, which is a file with
  #                         no ACL (the mode says everything)
  #             `00 00`  -> default: literal, no flag bits, which is no default
  #                         ACL at all
  #   plain.txt flags 0x209c, name, size 6, mtime, mode 0100744, then
  #             `00 10 01 83e9 12`
  #                      -> access: literal, names only, one entry: id 1001,
  #                         permissions 4 (`12` is `4 << 2 | 2`, the 2 saying the
  #                         entry is a user), and no mask, which the reader takes
  #                         from the mode
  #   acl.txt   flags 0x209c, name, size 4, mtime, mode 0100677, then
  #             `00 12 06 01 83e8 1e`
  #                      -> access: literal, owning group 6 and one named user
  #                         1000 with permissions 7; its mask travelled not at
  #                         all, because the mode's group bits already are it
  #   d         flags 0x209c, name "d", size 60, mtime, mode 040775, then
  #             `01`     -> access: cached ACL #0, the root's
  #             `00 1f 07 07 07 05 01 83e8 1e`
  #                      -> default: literal, every object bit and the name
  #                         list: 7, 7, 7, 5 and one named user 1000 at 7. A
  #                         default ACL is not stripped, which is why its owner
  #                         and other entries are here and an access ACL's
  #                         never are
  #   /child.txt flags 0x20bc (the previous name's prefix), "/child.txt", size
  #             6, mtime, mode 0100644, then
  #             `01 01`  -> access: cached ACL #0, and the xattr block off
  #   then the lone zero that ends the list, the uid list `(1000, "labros")`
  #   and an empty gid list — both of them, although neither `-o` nor `-g` was
  #   given, because the ACL names a user the peer has to look up.
  CAPTURED_LIST =
    "1d20012e0064006b973318ec8e2ba2fd41000000000000" \
    "9c2009706c61696e2e747874000600ec8e2ba2e481000000100183e912" \
    "9c200761636c2e747874000400ec8e2ba2bf8100000012060183e81e" \
    "9c200164003c00ec8e2ba2fd41000001001f070707050183e81e" \
    "bc20010a2f6368696c642e747874000600ec8e2ba2a481000001" \
    "0083e8066c6162726f730000"

  # The same list captured with `-rtpAX`, with `user.tag` set to `alpha` on
  # `acl.txt`. It says where the two blocks sit relative to each other: the
  # ACL comes first, and the attribute set follows it. Every entry but
  # `acl.txt` reuses the empty attribute set (#0), and `acl.txt` sends a
  # literal one.
  CAPTURED_LIST_WITH_ATTRS =
    "1d20012e0064006b973318ec8e2ba2fd410000000000000000" \
    "9c2009706c61696e2e747874000600ec8e2ba2e481000000100183e91201" \
    "9c200761636c2e747874000400ec8e2ba2bf8100000012060183e81e" \
    "00010905757365722e74616700616c706861" \
    "9c200164003c00ec8e2ba2fd41000001001f070707050183e81e01" \
    "bc20010a2f6368696c642e747874000600ec8e2ba2a48100000101" \
    "0083e8066c6162726f730000"

  # What shapes a list of this capture: protocol 31, the safe end-of-list
  # marker, no owner ids (the capture ran without `-o`/`-g`), links carried, and
  # the ACL block on.
  private def options(xattrs : Bool = false) : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(
      preserve_uids: false,
      preserve_gids: false,
      preserve_links: true,
      preserve_xattrs: xattrs,
      preserve_acls: true,
      protocol: 31,
      safe_flist: true,
    )
  end

  private def read(hex : String, xattrs : Bool = false) : OpenRsyncCrystalCore::FileList
    OpenRsyncCrystalCore::FileList.read(wire_for(hex), options(xattrs))
  end

  private def entry(list : OpenRsyncCrystalCore::FileList, name : String) : OpenRsyncCrystalCore::FileEntry
    list.entries.find! { |candidate| candidate.name == name }
  end

  # One entry's access ACL, refused loudly when the capture carried none: a
  # spec that unwrapped a nil would fail somewhere less interesting.
  private def access_acl(list : OpenRsyncCrystalCore::FileList, name : String) : OpenRsyncCrystalCore::Acl
    entry(list, name).access_acl || raise "#{name} carried no access ACL"
  end

  private def default_acl(list : OpenRsyncCrystalCore::FileList, name : String) : OpenRsyncCrystalCore::Acl
    entry(list, name).default_acl || raise "#{name} carried no default ACL"
  end

  def test_the_captured_list_decodes_byte_for_byte
    list = read(CAPTURED_LIST)

    assert_equal [".", "plain.txt", "acl.txt", "d", "d/child.txt"],
      list.entries.map(&.name)
    assert_equal 0, list.io_error
    assert list.entries.first.directory?
    assert entry(list, "d").directory?
    refute entry(list, "plain.txt").directory?
  end

  # The root's ACL is the shape a file with no ACL of its own travels as: a
  # literal ACL with no flag bits. Applied back, it is the three entries the
  # mode already describes, which is what clears a stale ACL on the sink.
  def test_the_root_carries_a_literal_acl_with_no_flag_bits
    acl = access_acl(read(CAPTURED_LIST), ".")
    assert acl.empty?
    assert_nil acl.user_obj
    assert_nil acl.group_obj
    assert_nil acl.mask_obj
    assert_nil acl.other_obj
    assert_empty acl.names
    assert_empty default_acl(read(CAPTURED_LIST), ".").names
  end

  # `flags 0x10`: one named user entry and nothing else, which is the mask the
  # mode supplies and the sender's stripping of everything the mode says.
  def test_a_named_entry_with_no_mask_travels_as_names_only
    acl = access_acl(read(CAPTURED_LIST), "plain.txt")

    assert_equal 1, acl.names.size
    named = acl.names.first
    assert_equal 1001, named.id
    assert_equal 4, named.perm
    assert named.user?, "the entry's NAME_IS_USER bit says it is a user"
    assert_nil acl.mask_obj, "the mask did not travel: the mode's group bits are it"
    assert_nil acl.user_obj
    assert_nil acl.other_obj
  end

  # `flags 0x12`: the owning group is carried because the mode's group bits are
  # the mask rather than the group's own permissions, and the mask itself is
  # left out because it is exactly those bits.
  def test_a_group_entry_travels_only_when_the_mask_is_not_it
    acl = access_acl(read(CAPTURED_LIST), "acl.txt")

    assert_equal 6, acl.group_obj
    assert_nil acl.mask_obj
    assert_equal 1, acl.names.size
    assert_equal 1000, acl.names.first.id
    assert_equal 7, acl.names.first.perm
    assert acl.names.first.user?
  end

  # `flags 0x1f`: a default ACL keeps every object entry, because there is no
  # mode for a default ACL to be derived from. It is the one shape that carries
  # an owner and an "everyone else" entry.
  def test_a_default_acl_travels_in_full
    acl = default_acl(read(CAPTURED_LIST), "d")

    assert_equal 7, acl.user_obj
    assert_equal 7, acl.group_obj
    assert_equal 7, acl.mask_obj
    assert_equal 5, acl.other_obj
    assert_equal 1, acl.names.size
    assert_equal 1000, acl.names.first.id
    assert_equal 7, acl.names.first.perm
  end

  # Both directories in the capture reuse the root's access ACL, which is what
  # the cache is for: the object is the one the root's entry created.
  def test_a_repeated_acl_is_one_reference
    list = read(CAPTURED_LIST)
    root = entry(list, ".")
    directory = entry(list, "d")
    child = entry(list, "d/child.txt")

    assert_same root.access_acl, directory.access_acl
    assert_same root.access_acl, child.access_acl
    refute_same root.default_acl, directory.default_acl,
      "the two caches are separate, so a default ACL never reuses an access one"
  end

  # The lists travel even though neither `-o` nor `-g` was given: a peer that
  # cannot look up the user an ACL names would grant the number instead.
  def test_the_id_lists_carry_the_ids_an_acl_names
    list = read(CAPTURED_LIST)

    assert_equal [{1000_u32, "labros"}], list.uids.map { |ident| {ident.id, ident.name} }
    assert_empty list.gids
  end

  # The ACL block comes before the attribute block, and both are per entry.
  def test_the_attribute_set_follows_the_acl_block
    list = read(CAPTURED_LIST_WITH_ATTRS, xattrs: true)

    acl = entry(list, "acl.txt")
    assert_equal 6, (acl.access_acl || raise "acl.txt carried no access ACL").group_obj
    assert_equal 1, acl.xattrs.size
    assert_equal "user.tag", acl.xattrs.first.name
    assert_equal "alpha", String.new(acl.xattrs.first.datum)
    assert_empty entry(list, "plain.txt").xattrs
  end

  # A peer without `-A` sends no block at all: the entries end where they
  # always did, and nothing here tries to read an ACL out of the closing word.
  def test_a_list_without_the_option_carries_no_block
    without = OpenRsyncCrystalCore::FileList.read(wire_for(
      "1d20012e0064006b973318ec8e2ba2fd410000" \
      "9c2009706c61696e2e747874000600ec8e2ba2e4810000" \
      "00"),
      OpenRsyncCrystalCore::FileList::Options.new(
        preserve_uids: false, preserve_gids: false,
        protocol: 31, safe_flist: true))

    assert_equal 2, without.entries.size
    assert_nil without.entries[1].access_acl
  end

  # The encoder writes what the capture holds, byte for byte: the strip shapes
  # of the four ACLs above, and nothing the mode already says.
  def test_the_encoder_writes_the_bytes_the_capture_holds
    list = read(CAPTURED_LIST)

    assert_equal "0000", encode(access_acl(list, "."))
    assert_equal "00100183e912", encode(access_acl(list, "plain.txt"))
    assert_equal "0012060183e81e", encode(access_acl(list, "acl.txt"))
    assert_equal "001f070707050183e81e", encode(default_acl(list, "d"))
  end

  # And an ACL it has already written is one reference, which is the whole
  # point of the cache: a tree whose files share an ACL pays for it once.
  def test_the_encoder_reuses_an_acl_it_already_wrote
    list = read(CAPTURED_LIST)
    cache = OpenRsyncCrystalCore::Acls::Cache.new

    assert_equal "00100183e912", encode(access_acl(list, "plain.txt"), cache)
    assert_equal "01", encode(access_acl(list, "plain.txt"), cache)
    assert_equal 1, cache.size
  end

  private def encode(acl : OpenRsyncCrystalCore::Acl,
                     cache : OpenRsyncCrystalCore::Acls::Cache = OpenRsyncCrystalCore::Acls::Cache.new,
                     names : Hash({UInt32, Bool}, String?)? = nil) : String
    io = IO::Memory.new
    OpenRsyncCrystalCore::Acls.write(OpenRsyncCrystalCore::Wire.new(io), acl, cache, names)
    io.to_slice.hexstring
  end

  # The incremental-recursion form: a named entry carries its id's name inline,
  # which is what a chunked list writes because no id list follows it. The name
  # is looked up once per id, through the same cache an owner's name uses, and
  # only a name this host has travels.
  def test_the_encoder_writes_an_inline_name_when_it_is_asked_for
    acl = OpenRsyncCrystalCore::Acl.new(
      names: [OpenRsyncCrystalCore::Acl::Named.new(1_000_u32, 7_u8, true)])
    names = Hash({UInt32, Bool}, String?).new
    names[{1_000_u32, false}] = "someuser"

    # The literal with the name after the entry's permission bits: the flags
    # byte, the one named entry, its id, its permissions with both flag bits
    # (`1f` is `7 << 2 | 2 | 1`), the length byte and the name.
    assert_equal "001001" + "83e8" + "1f" + "08" + "someuser".to_slice.hexstring,
      encode(acl, names: names)
    # An id this host cannot name travels the way a single list writes it: the
    # same permission bits without the "a name follows" flag (`1e`), and no
    # bytes after them.
    unnamed = OpenRsyncCrystalCore::Acl.new(
      names: [OpenRsyncCrystalCore::Acl::Named.new(4_000_000_u32, 7_u8, true)])
    looked_up = encode(unnamed, names: Hash({UInt32, Bool}, String?).new)
    assert_equal encode(unnamed), looked_up,
      "an id with no name here wrote one anyway"
    assert looked_up.ends_with?("1e"), "the name-follows bit was set with no name"
    # And with no cache at all no entry is named, whatever the system knows:
    # that form is the one a single list writes, where the id lists do it.
    assert_equal "001001" + "83e8" + "1e", encode(acl)
  end

  private def wire_for(hex : String) : OpenRsyncCrystalCore::Wire
    bytes = Bytes.new(hex.size // 2) { |index| hex[index * 2, 2].to_u8(16) }
    OpenRsyncCrystalCore::Wire.new(IO::Memory.new(bytes))
  end
end

# The kernel's own side of `-A`: the entries an ACL becomes, the blob those
# entries are written as, and what an entry with no ACL looks like. Everything
# here is compared against bytes a real file system holds, not against this
# port's idea of them.
class AclKernelTest < Minitest::Test
  private def acl(user_obj : UInt8? = nil, group_obj : UInt8? = nil,
                  mask_obj : UInt8? = nil, other_obj : UInt8? = nil,
                  names : Array(OpenRsyncCrystalCore::Acl::Named) = [] of OpenRsyncCrystalCore::Acl::Named) : OpenRsyncCrystalCore::Acl
    OpenRsyncCrystalCore::Acl.new(user_obj: user_obj, group_obj: group_obj,
      mask_obj: mask_obj, other_obj: other_obj, names: names)
  end

  private def named(id : UInt32, perm : UInt8, user : Bool = true) : OpenRsyncCrystalCore::Acl::Named
    OpenRsyncCrystalCore::Acl::Named.new(id, perm, user)
  end

  # An empty access ACL is the three entries the mode describes, which is the
  # shape that clears a stale ACL: those three are what a file with no ACL has.
  def test_an_empty_access_acl_is_the_mode_derived_entries
    entries = OpenRsyncCrystalCore::Acls.entries(
      acl, 0o100677_u32, false)

    assert_equal 3, entries.size
    assert_equal({OpenRsyncCrystalCore::Acls::Tag::USER_OBJ, 6_u8},
      {entries[0].tag, entries[0].perm})
    assert_equal({OpenRsyncCrystalCore::Acls::Tag::GROUP_OBJ, 7_u8},
      {entries[1].tag, entries[1].perm})
    assert_equal({OpenRsyncCrystalCore::Acls::Tag::OTHER, 7_u8},
      {entries[2].tag, entries[2].perm})
  end

  # Named entries with no mask are bounded by the mode's group bits, which is
  # where the kernel keeps an access ACL's mask. Sending one without a mask
  # would be refused by the kernel outright, so this is not optional.
  def test_a_named_entry_takes_its_mask_from_the_mode
    entries = OpenRsyncCrystalCore::Acls.entries(
      acl(names: [named(1000_u32, 7_u8)]), 0o100744_u32, false)

    masks = entries.select { |entry| entry.tag == OpenRsyncCrystalCore::Acls::Tag::MASK }
    assert_equal 1, masks.size
    assert_equal 4_u8, masks.first.perm, "the mode's group bits bound the named entry"
  end

  # A default ACL has no mode to fall back on, so its mask is the union of what
  # its named entries and its owning group grant — the reference's own rule.
  def test_a_default_acl_derives_its_mask_from_its_own_entries
    entries = OpenRsyncCrystalCore::Acls.entries(
      acl(group_obj: 4_u8, other_obj: 5_u8, names: [named(1000_u32, 2_u8, false)]),
      0o40755_u32, true)

    masks = entries.select { |entry| entry.tag == OpenRsyncCrystalCore::Acls::Tag::MASK }
    assert_equal 1, masks.size
    assert_equal 6_u8, masks.first.perm
  end

  # The blob for the ACL of a file the capture above came from: a named user,
  # no mask on the wire, and the bytes a real `system.posix_acl_access` holds.
  def test_the_blob_is_the_bytes_a_real_acl_holds
    bytes = OpenRsyncCrystalCore::Acls.blob(
      acl(group_obj: 6_u8, names: [named(1000_u32, 7_u8)]), 0o100677_u32, false)

    assert_equal("0200000001000600ffffffff02000700e803000004000600ffffffff" \
                 "10000700ffffffff20000700ffffffff",
      bytes.hexstring)
  end

  # A directory's default ACL, which keeps every entry it was sent with.
  def test_a_default_acl_blob_keeps_its_object_entries
    bytes = OpenRsyncCrystalCore::Acls.blob(
      acl(user_obj: 7_u8, group_obj: 7_u8, mask_obj: 7_u8, other_obj: 5_u8,
        names: [named(1000_u32, 7_u8)]), 0o40775_u32, true)

    assert_equal("0200000001000700ffffffff02000700e803000004000700ffffffff" \
                 "10000700ffffffff20000500ffffffff",
      bytes.hexstring)
  end

  # Named entries are written in the order the kernel wants them, whatever
  # order the peer sent them in.
  def test_named_entries_are_written_in_id_order
    entries = OpenRsyncCrystalCore::Acls.entries(
      acl(names: [named(1002_u32, 4_u8), named(1000_u32, 6_u8)]), 0o100644_u32, false)

    ids = entries.select { |entry| entry.tag == OpenRsyncCrystalCore::Acls::Tag::USER }.map(&.id)
    assert_equal [1000_u32, 1002_u32], ids
  end

  # A blob this port wrote reads back as the ACL it came from, which is also
  # what a file system hands back through #fetch_path.
  def test_a_blob_round_trips
    original = acl(group_obj: 6_u8, names: [named(1000_u32, 7_u8), named(50_u32, 4_u8, false)])
    bytes = OpenRsyncCrystalCore::Acls.blob(original, 0o100677_u32, false)

    decoded = OpenRsyncCrystalCore::Acls.decode(bytes)
    assert_equal 6, decoded.group_obj
    assert_equal 7, decoded.mask_obj, "the derived mask is part of what is stored"
    assert_equal [{1000_u32, 7_u8, true}, {50_u32, 4_u8, false}],
      decoded.names.map { |entry| {entry.id, entry.perm, entry.user?} }
  end

  # Applying an ACL through a path and reading it back gives the same bytes:
  # the translation is only right if the kernel agrees.
  def test_an_applied_acl_reads_back_the_same
    with_file(0o677) do |path|
      original = acl(group_obj: 6_u8, names: [named(1000_u32, 7_u8)])
      bytes = OpenRsyncCrystalCore::Acls.blob(original, 0o100677_u32, false)
      assert OpenRsyncCrystalCore::Acls.apply_path(path, original, 0o100677_u32)

      held = spec_xattr(path, "system.posix_acl_access")
      assert_equal bytes.hexstring, held.try(&.hexstring)

      stored = OpenRsyncCrystalCore::Acls.fetch_path(path)
      assert_equal bytes.hexstring,
        stored.try { |acl| OpenRsyncCrystalCore::Acls.blob(acl, 0o100677_u32, false).hexstring }
    end
  end

  # An empty access ACL on a file that had one takes it away, which is how a
  # stale ACL is cleared: the three mode-derived entries are not an ACL the
  # kernel stores.
  def test_an_empty_access_acl_clears_a_stale_one
    with_file(0o677) do |path|
      named_acl = acl(group_obj: 6_u8, names: [named(1000_u32, 7_u8)])
      assert OpenRsyncCrystalCore::Acls.apply_path(path, named_acl, 0o100677_u32)
      refute_nil spec_xattr(path, "system.posix_acl_access")

      assert OpenRsyncCrystalCore::Acls.apply_path(
        path, OpenRsyncCrystalCore::Acl.empty, 0o100640_u32)

      assert_nil spec_xattr(path, "system.posix_acl_access"), "the stale ACL survived"
      assert_nil OpenRsyncCrystalCore::Acls.fetch_path(path)
      assert_equal 0o640, File.info(path).permissions.value & 0o777
    end
  end

  # An empty default ACL removes the attribute instead of writing one: a
  # directory the sender has no default ACL for must not keep the sink's.
  def test_an_empty_default_acl_removes_the_attribute
    with_directory do |path|
      assert OpenRsyncCrystalCore::Acls.apply_default(path,
        acl(user_obj: 7_u8, group_obj: 7_u8, other_obj: 5_u8), 0o40775_u32)
      refute_nil spec_xattr(path, "system.posix_acl_default")

      assert OpenRsyncCrystalCore::Acls.apply_default(path,
        OpenRsyncCrystalCore::Acl.empty, 0o40775_u32)

      assert_nil spec_xattr(path, "system.posix_acl_default")
    end
  end

  # An entry with no ACL is an absence, never a failure, and neither is a file
  # system that cannot hold one. `fetch_path` is what the sending side will read
  # a name's ACL with.
  def test_an_entry_with_no_acl_reads_as_none
    with_file(0o644) do |path|
      assert_nil OpenRsyncCrystalCore::Acls.fetch_path(path)
      assert_nil OpenRsyncCrystalCore::Acls.fetch_path(path, default: true)
    end
  end

  # `ENOTSUP` is what a file system without ACLs answers, and it means the same
  # thing as "no ACL": the entry still has to travel. `/proc` is the one file
  # system every Linux has that refuses the attribute outright, which is what
  # makes this a real syscall and not a stub.
  def test_a_file_system_without_acls_reads_as_none
    assert OpenRsyncCrystalCore::Acls.no_acl?(Errno::EOPNOTSUPP)
    assert OpenRsyncCrystalCore::Acls.no_acl?(Errno::ENODATA)
    assert OpenRsyncCrystalCore::Acls.no_acl?(Errno::EPERM)
    refute OpenRsyncCrystalCore::Acls.no_acl?(Errno::EIO)

    if File.exists?("/proc/self/environ")
      assert_nil OpenRsyncCrystalCore::Acls.fetch_path("/proc/self/environ"),
        "a file system that refuses the attribute is an absence, not an error"
    end
  end

  private def with_file(bits : Int32, &)
    path = File.join(tmpdir, "acl-#{Random::Secure.hex(4)}.txt")
    File.write(path, "x\n")
    File.chmod(path, bits)
    begin
      yield path
    ensure
      File.delete(path) if File.exists?(path)
    end
  end

  private def with_directory(&)
    path = File.join(tmpdir, "acl-#{Random::Secure.hex(4)}")
    Dir.mkdir_p(path)
    begin
      yield path
    ensure
      Dir.delete(path) if Dir.exists?(path)
    end
  end

  private def tmpdir : String
    Dir.tempdir
  end
end

# What a hostile peer can claim about an ACL, and what this side does with each
# claim: a spec per bound, because every one of these is a count, an index or a
# bit that would otherwise be believed.
class AclBoundTest < Minitest::Test
  private def wire(& : OpenRsyncCrystalCore::Wire -> Nil) : OpenRsyncCrystalCore::Wire
    io = IO::Memory.new
    yield OpenRsyncCrystalCore::Wire.new(io)
    OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice))
  end

  private def read(wire : OpenRsyncCrystalCore::Wire,
                   cache : OpenRsyncCrystalCore::Acls::Cache = OpenRsyncCrystalCore::Acls::Cache.new,
                   options : OpenRsyncCrystalCore::FileList::Options? = nil) : OpenRsyncCrystalCore::Acl
    OpenRsyncCrystalCore::Acls.read(wire, cache, options)
  end

  # The head of a literal ACL with one flag byte, which is where every bound
  # below starts.
  private def literal(flags : UInt8, & : OpenRsyncCrystalCore::Wire -> Nil) : OpenRsyncCrystalCore::Wire
    wire do |writer|
      writer.write_varint(0)
      writer.write_byte(flags)
      yield writer
    end
  end

  # A reference past the cache is refused rather than clamped: both sides
  # number ACLs in the same order, so a peer that names one that does not exist
  # has lost track of the stream.
  def test_a_reference_past_the_cache_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(wire(&.write_varint(5)))
    end

    assert_includes error.message.to_s, "was never sent"
  end

  def test_a_reference_into_the_cache_is_answered_with_that_acl
    cache = OpenRsyncCrystalCore::Acls::Cache.new
    cache.add(OpenRsyncCrystalCore::Acl.new(group_obj: 6_u8))
    acl = read(wire(&.write_varint(1)), cache)

    assert_same cache[0], acl
  end

  # The count is bounded before it can size an array.
  def test_a_name_count_over_the_bound_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(literal(OpenRsyncCrystalCore::Acl::NAME_LIST) do |writer|
        writer.write_varint(65_537)
      end)
    end

    assert_includes error.message.to_s, "65536"
  end

  # An object entry's permissions are three bits, and a peer that claims more is
  # refused rather than masked down to something it did not say.
  def test_an_object_permission_over_seven_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(literal(OpenRsyncCrystalCore::Acl::USER_OBJ) { |writer| writer.write_varint(8) })
    end

    assert_includes error.message.to_s, "owner permissions"
  end

  # A flag byte with a bit this port does not know describes entries it would
  # read as the next field, so the whole entry is refused.
  def test_an_unknown_flag_bit_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(literal(0x20_u8, &.write_varint(0)))
    end

    assert_includes error.message.to_s, "0x20"
  end

  # A named entry's permission value carries its flags in the low two bits, and
  # the value past those is three bits: anything above is refused.
  def test_a_named_entry_with_permissions_above_seven_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(literal(OpenRsyncCrystalCore::Acl::NAME_LIST) do |writer|
        writer.write_varint(1)
        writer.write_varint(1000)
        writer.write_varint((8 << 2) | 2)
      end)
    end

    assert_includes error.message.to_s, "permissions"
  end

  # An inline name is the incremental-recursion form: a chunked list carries no
  # id list, so the name is the only way this side can find its own number for
  # a named entry. The name is believed over the number, exactly as an owner's
  # inline name is.
  def test_an_inline_name_replaces_the_id_it_names
    acl = read(inline_named(id: 1_000_u32, name: "root", user: true))

    if local = OpenRsyncCrystalCore::Idents.resolve_name("root")
      # "root" is id 0 on any Unix that has the name, and never 1000, so this is
      # only true when the name really was looked up.
      assert_equal local, acl.names.first.id
    end
    assert acl.names.first.user?
  end

  # A name this host does not know leaves the number the sender sent, which is
  # what an id left out of an id list leaves it with too.
  def test_an_inline_name_this_host_does_not_know_keeps_the_number
    acl = read(inline_named(id: 1_000_u32, name: "openrsync-nobody-xyzzy", user: true))

    assert_equal 1_000_u32, acl.names.first.id
  end

  # An empty name is the same as no name: the number stays.
  def test_an_inline_name_of_no_bytes_keeps_the_number
    acl = read(inline_named(id: 1_000_u32, name: "", user: false))

    assert_equal 1_000_u32, acl.names.first.id
    refute acl.names.first.user?
  end

  # A name is handed to the system's user and group tables, where a C string
  # ends at the first NUL: a peer that sends one inside a name has sent a field
  # this side cannot look up, so the stream is refused rather than half-read.
  def test_an_inline_name_with_a_nul_byte_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(literal(OpenRsyncCrystalCore::Acl::NAME_LIST) do |writer|
        writer.write_varint(1)
        writer.write_varint(1_000)
        writer.write_varint((7 << 2) | 2 | 1)
        writer.write_byte(5_u8)
        writer.write_bytes(Bytes[0x72_u8, 0x6f_u8, 0x00_u8, 0x6f_u8, 0x74_u8])
      end)
    end

    assert_includes error.message.to_s, "NUL"
  end

  # A name is exactly as long as its length byte says, so the ACL that follows
  # it is read from the right place. A name that ran on would take the next
  # entry's bytes with it.
  def test_an_inline_name_costs_exactly_its_length
    cache = OpenRsyncCrystalCore::Acls::Cache.new
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io)
    writer.write_varint(0)
    writer.write_byte(OpenRsyncCrystalCore::Acl::NAME_LIST)
    writer.write_varint(1)
    writer.write_varint(1_000)
    writer.write_varint((7 << 2) | 2 | 1)
    writer.write_byte(7_u8)
    writer.write_bytes("someone".to_slice)
    # The ACL that follows: an owner permission and nothing else.
    writer.write_varint(0)
    writer.write_byte(OpenRsyncCrystalCore::Acl::USER_OBJ)
    writer.write_varint(5)

    reader = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice))
    first = read(reader, cache)
    second = read(reader, cache)

    assert_equal 1, first.names.size
    assert_equal 1_000_u32, first.names.first.id
    assert_equal 5_u8, second.user_obj,
      "the ACL after an inline name was read from the middle of the name"
  end

  # A chunked list has no id lists, so a named entry's inline name is resolved
  # where it is read. The id map comes first, exactly as it does for an owner
  # (issue 87): a name that also resolves on this host must still take the
  # mapped id, not the host's own lookup.
  def test_an_inline_name_takes_the_id_map_first
    options = OpenRsyncCrystalCore::FileList::Options.new(
      preserve_acls: true, protocol: 31, inline_ids: true,
      user_map: OpenRsyncCrystalCore::IdMap.parse("root:4242", usernames: true))
    acl = read(inline_named(id: 1_000_u32, name: "root", user: true), options: options)

    assert_equal 4242_u32, acl.names.first.id
  end

  # `--numeric-ids` sends no names for owners, and an ACL's inline name is not
  # looked up either; a numeric map still applies to the sender's id.
  def test_an_inline_name_is_not_looked_up_under_numeric_ids_but_a_numeric_map_applies
    plain = OpenRsyncCrystalCore::FileList::Options.new(
      preserve_acls: true, protocol: 31, inline_ids: true,
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Full)
    acl = read(inline_named(id: 1_000_u32, name: "root", user: true), options: plain)
    assert_equal 1_000_u32, acl.names.first.id,
      "a numeric-only list must keep the sender's number"

    mapped = OpenRsyncCrystalCore::FileList::Options.new(
      preserve_acls: true, protocol: 31, inline_ids: true,
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Full,
      user_map: OpenRsyncCrystalCore::IdMap.parse("1000:4242", usernames: true))
    acl = read(inline_named(id: 1_000_u32, name: "root", user: true), options: mapped)
    assert_equal 4242_u32, acl.names.first.id
  end

  # A named entry is a user or a group, and only its own map applies; a map
  # that matches nothing falls through to the host's name lookup.
  def test_user_and_group_maps_are_separate_and_an_unmatched_map_falls_through
    options = OpenRsyncCrystalCore::FileList::Options.new(
      preserve_acls: true, protocol: 31, inline_ids: true,
      user_map: OpenRsyncCrystalCore::IdMap.parse("*:1111", usernames: true),
      group_map: OpenRsyncCrystalCore::IdMap.parse("4:2222", usernames: false))
    user = read(inline_named(id: 1_000_u32, name: "root", user: true), options: options)
    group = read(inline_named(id: 4_u32, name: "adm", user: false), options: options)

    assert_equal 1111_u32, user.names.first.id
    assert_equal 2222_u32, group.names.first.id

    unmatched = OpenRsyncCrystalCore::FileList::Options.new(
      preserve_acls: true, protocol: 31, inline_ids: true,
      user_map: OpenRsyncCrystalCore::IdMap.parse("nobody-xyzzy:4242", usernames: true))
    acl = read(inline_named(id: 1_000_u32, name: "root", user: true), options: unmatched)
    if local = OpenRsyncCrystalCore::Idents.resolve_name("root")
      assert_equal local, acl.names.first.id
    end
  end

  # A single list carries no inline names of its own, and its map is applied
  # once, later, by `FileList#assign_idents`; the reader must not map an id
  # that an inline name (a nonconforming or recorded list) carries a second time.
  def test_a_single_list_reader_does_not_apply_the_map_twice
    options = OpenRsyncCrystalCore::FileList::Options.new(
      preserve_acls: true, protocol: 31, inline_ids: false,
      user_map: OpenRsyncCrystalCore::IdMap.parse("*:4242", usernames: true))
    acl = read(inline_named(id: 1_000_u32, name: "root", user: true), options: options)

    assert_equal 1_000_u32, acl.names.first.id
  end

  # A named entry with an inline name, as a chunked list writes it: the id, the
  # permission bits with both flag bits, then a byte of length and the name.
  private def inline_named(id : UInt32, name : String, user : Bool) : OpenRsyncCrystalCore::Wire
    literal(OpenRsyncCrystalCore::Acl::NAME_LIST) do |writer|
      writer.write_varint(1)
      writer.write_varint(id.unsafe_as(Int32))
      writer.write_varint((7 << 2) | (user ? 2 : 0) | 1)
      writer.write_byte(name.bytesize.to_u8)
      writer.write_bytes(name.to_slice)
    end
  end

  # The count a peer may claim is bounded by the wire's own limit, but the
  # entries it becomes are bounded by the kernel's: 4096 of them, mask
  # included, so an ACL with 4093 named entries is refused before `setxattr`
  # rather than by the kernel's `EINVAL`.
  def test_more_kernel_entries_than_the_kernel_holds_is_refused
    names = Array(OpenRsyncCrystalCore::Acl::Named).new(4_093) do |index|
      OpenRsyncCrystalCore::Acl::Named.new(1_000_u32 + index, 4_u8, true)
    end
    acl = OpenRsyncCrystalCore::Acl.new(names: names)

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Acls.blob(acl, 0o100644_u32, false)
    end
    assert_includes error.message.to_s, "4096"

    names.pop
    assert_equal 4_096, OpenRsyncCrystalCore::Acls.entries(acl, 0o100644_u32, false).size
    refute_empty OpenRsyncCrystalCore::Acls.blob(acl, 0o100644_u32, false)
  end

  # An entry list out of the order the kernel requires is refused by this side
  # first: the kernel's `EINVAL` is a backstop, not the check.
  def test_an_entry_list_out_of_order_is_refused
    entries = [
      OpenRsyncCrystalCore::Acls::Entry.new(OpenRsyncCrystalCore::Acls::Tag::GROUP_OBJ, 7_u8, OpenRsyncCrystalCore::Acls::UNDEFINED_ID),
      OpenRsyncCrystalCore::Acls::Entry.new(OpenRsyncCrystalCore::Acls::Tag::USER_OBJ, 7_u8, OpenRsyncCrystalCore::Acls::UNDEFINED_ID),
      OpenRsyncCrystalCore::Acls::Entry.new(OpenRsyncCrystalCore::Acls::Tag::OTHER, 7_u8, OpenRsyncCrystalCore::Acls::UNDEFINED_ID),
    ]

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Acls.encode(entries)
    end
    assert_includes error.message.to_s, "order"
  end

  # A named entry with no id, and a mask missing where named entries need one,
  # are the other two shapes the kernel refuses.
  def test_a_named_entry_without_an_id_is_refused
    entries = [
      OpenRsyncCrystalCore::Acls::Entry.new(OpenRsyncCrystalCore::Acls::Tag::USER_OBJ, 7_u8, OpenRsyncCrystalCore::Acls::UNDEFINED_ID),
      OpenRsyncCrystalCore::Acls::Entry.new(OpenRsyncCrystalCore::Acls::Tag::USER, 7_u8, OpenRsyncCrystalCore::Acls::UNDEFINED_ID),
      OpenRsyncCrystalCore::Acls::Entry.new(OpenRsyncCrystalCore::Acls::Tag::GROUP_OBJ, 7_u8, OpenRsyncCrystalCore::Acls::UNDEFINED_ID),
      OpenRsyncCrystalCore::Acls::Entry.new(OpenRsyncCrystalCore::Acls::Tag::MASK, 7_u8, OpenRsyncCrystalCore::Acls::UNDEFINED_ID),
      OpenRsyncCrystalCore::Acls::Entry.new(OpenRsyncCrystalCore::Acls::Tag::OTHER, 7_u8, OpenRsyncCrystalCore::Acls::UNDEFINED_ID),
    ]

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Acls.encode(entries)
    end
    assert_includes error.message.to_s, "no id"
  end

  def test_named_entries_without_a_mask_are_refused
    entries = [
      OpenRsyncCrystalCore::Acls::Entry.new(OpenRsyncCrystalCore::Acls::Tag::USER_OBJ, 7_u8, OpenRsyncCrystalCore::Acls::UNDEFINED_ID),
      OpenRsyncCrystalCore::Acls::Entry.new(OpenRsyncCrystalCore::Acls::Tag::USER, 7_u8, 1_000_u32),
      OpenRsyncCrystalCore::Acls::Entry.new(OpenRsyncCrystalCore::Acls::Tag::GROUP_OBJ, 7_u8, OpenRsyncCrystalCore::Acls::UNDEFINED_ID),
      OpenRsyncCrystalCore::Acls::Entry.new(OpenRsyncCrystalCore::Acls::Tag::OTHER, 7_u8, OpenRsyncCrystalCore::Acls::UNDEFINED_ID),
    ]

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Acls.encode(entries)
    end
    assert_includes error.message.to_s, "mask"
  end
end

# The ids an ACL names travel in the id lists like every other id: registered
# by the side that builds the list, and remapped by the side that reads it. An
# entry that kept the sender's number would grant the wrong user here.
class AclIdentTest < Minitest::Test
  private def entry(acl : OpenRsyncCrystalCore::Acl) : OpenRsyncCrystalCore::FileEntry
    entry = OpenRsyncCrystalCore::FileEntry.new("file.txt", mode: 0o100644_u32)
    entry.access_acl = acl
    entry
  end

  private def named(id : UInt32, user : Bool = true) : OpenRsyncCrystalCore::Acl::Named
    OpenRsyncCrystalCore::Acl::Named.new(id, 7_u8, user)
  end

  # The list is built from the ACL as well as from the owners, which is what
  # puts the user an ACL names on the wire under `-A` alone.
  def test_a_named_id_reaches_the_id_list
    ours = LibC.getuid.to_u32
    acl = OpenRsyncCrystalCore::Acl.new(names: [named(ours)])
    idents = OpenRsyncCrystalCore::Idents.collect([entry(acl)], acls: true)

    assert_equal [ours], idents.map(&.id)
    refute_empty idents.first.name

    assert_empty OpenRsyncCrystalCore::Idents.collect([entry(acl)]),
      "without -A an ACL's ids are not the list's business"
  end

  # A named user is rewritten from the uid list and left alone by the gid list,
  # and a name the reading host does not know keeps the number it arrived with.
  def test_a_named_id_is_remapped_from_its_own_list
    acl = OpenRsyncCrystalCore::Acl.new(names: [named(12_345_u32)])
    entry = entry(acl)
    local = [OpenRsyncCrystalCore::FileList::Ident.new(12_345_u32, "root")]

    OpenRsyncCrystalCore::Idents.assign([entry], local, is_gid: true, acls: true)
    assert_equal 12_345, acl.names.first.id, "the gid list is not the users' to remap"

    OpenRsyncCrystalCore::Idents.assign([entry], local, acls: true)
    assert_equal 0, acl.names.first.id, "root's number here is what the name resolves to"

    unknown = OpenRsyncCrystalCore::Acl.new(names: [named(12_345_u32)])
    OpenRsyncCrystalCore::Idents.assign([entry(unknown)],
      [OpenRsyncCrystalCore::FileList::Ident.new(12_345_u32, "nobody-here")], acls: true)
    assert_equal 12_345, unknown.names.first.id, "a name this host does not know keeps the number"
  end
end

# The stripping the sending side does, ported from `rsync_acl_strip_perms()`:
# what travels is what the mode cannot say. Every rule below was measured
# against stock rsync 3.5.0 — the wire bytes of a `-rtpA` list for the same
# tree — and the interop suite repeats that end to end, so a rule that drifts
# takes a capture with it.
class AclStripTest < Minitest::Test
  private def acl(user_obj : UInt8? = nil, group_obj : UInt8? = nil,
                  mask_obj : UInt8? = nil, other_obj : UInt8? = nil,
                  names : Array(OpenRsyncCrystalCore::Acl::Named) = [] of OpenRsyncCrystalCore::Acl::Named) : OpenRsyncCrystalCore::Acl
    OpenRsyncCrystalCore::Acl.new(user_obj: user_obj, group_obj: group_obj,
      mask_obj: mask_obj, other_obj: other_obj, names: names)
  end

  private def named(id : UInt32, perm : UInt8 = 7_u8, user : Bool = true) : OpenRsyncCrystalCore::Acl::Named
    OpenRsyncCrystalCore::Acl::Named.new(id, perm, user)
  end

  private def strip(acl : OpenRsyncCrystalCore::Acl, mode : UInt32) : OpenRsyncCrystalCore::Acl
    OpenRsyncCrystalCore::Acls.strip(acl, mode)
  end

  private def encode(acl : OpenRsyncCrystalCore::Acl,
                     cache : OpenRsyncCrystalCore::Acls::Cache = OpenRsyncCrystalCore::Acls::Cache.new) : String
    io = IO::Memory.new
    OpenRsyncCrystalCore::Acls.write(OpenRsyncCrystalCore::Wire.new(io), acl, cache)
    io.to_slice.hexstring
  end

  # An access ACL's owner and "everyone else" entries are the mode's own user
  # and other bits by definition, so neither ever travels.
  def test_the_owner_and_everyone_else_are_always_stripped
    result = strip(acl(user_obj: 6_u8, group_obj: 4_u8, other_obj: 4_u8), 0o100644_u32)

    assert_nil result.user_obj
    assert_nil result.other_obj
    assert result.empty?, "an ACL the mode already says carries nothing"
  end

  # The owning group travels when the mode's group bits are not it, which for
  # an ACL with named entries means those bits are the mask.
  def test_the_owning_group_travels_only_when_the_mode_does_not_say_it
    same = strip(acl(user_obj: 7_u8, group_obj: 4_u8, mask_obj: 4_u8), 0o100644_u32)
    assert_nil same.group_obj

    different = strip(
      acl(user_obj: 6_u8, group_obj: 6_u8, mask_obj: 7_u8, other_obj: 7_u8,
        names: [named(1000_u32)]), 0o100677_u32)
    assert_equal 6, different.group_obj
    assert_nil different.mask_obj, "the mask is the mode's group bits, so it does not travel"
  end

  # A mask with no named entries bounds nothing, and the mode's group bits are
  # then the owning group's own permissions rather than a mask, so the mask
  # travels although the two numbers agree.
  def test_a_mask_without_named_entries_travels
    result = strip(
      acl(user_obj: 6_u8, group_obj: 7_u8, mask_obj: 5_u8, other_obj: 4_u8),
      0o100655_u32)

    assert_equal 7, result.group_obj
    assert_equal 5, result.mask_obj
    assert_equal "00060705", encode(result)
  end

  # With named entries the mask is what the mode's group bits hold, so sending
  # it as well would say the same thing twice.
  def test_a_mask_beside_named_entries_is_stripped
    result = strip(
      acl(group_obj: 4_u8, mask_obj: 4_u8, names: [named(1000_u32, 4_u8)]),
      0o100644_u32)

    assert_nil result.mask_obj
    assert_equal 1, result.names.size
  end

  # The named entries are exactly what the mode cannot say, so every one of
  # them travels, in the order they arrived.
  def test_named_entries_always_travel
    names = [named(1000_u32, 7_u8), named(1001_u32, 5_u8, false)]
    result = strip(acl(user_obj: 6_u8, other_obj: 4_u8, names: names), 0o100644_u32)

    assert_equal names, result.names
  end

  # A file with no ACL of its own is the shape the golden's first entry holds:
  # a literal ACL with no flag bits at all.
  def test_an_acl_the_mode_already_says_is_two_zero_bytes
    assert_equal "0000", encode(strip(
      acl(user_obj: 6_u8, group_obj: 4_u8, other_obj: 4_u8), 0o100644_u32))
  end

  # Two names whose ACLs differ on the file system but strip to the same shape
  # are one cache entry, which is the point of stripping before encoding: the
  # cache compares what travels, not what the kernel holds.
  def test_two_acls_that_strip_alike_share_one_cache_entry
    cache = OpenRsyncCrystalCore::Acls::Cache.new
    first = strip(acl(user_obj: 6_u8, group_obj: 4_u8, other_obj: 4_u8),
      0o100644_u32)
    second = strip(acl(user_obj: 7_u8, group_obj: 4_u8, other_obj: 0_u8),
      0o100744_u32)

    assert_equal "0000", encode(first, cache)
    assert_equal "01", encode(second, cache)
    assert_equal 1, cache.size
  end
end

# What the sending side reads off the file system for `-A`: one access ACL per
# entry, stripped against the mode the entry carries, and one default ACL per
# directory, whole. The walk is the only part exercised here; where the bytes
# end up on the wire is the encoder's business, above.
class AclFillTest < Minitest::Test
  # A sender whose walk can be read with no peer on the other end, since
  # nothing of the ACL pass touches the wire.
  class Probe < OpenRsyncCrystalCore::Sender
    def fill : Array(OpenRsyncCrystalCore::FileEntry)
      nodes = local_nodes
      fill_acls(nodes)
      nodes.map(&.entry)
    end
  end

  private def entries(root : String, acls : Bool = true) : Hash(String, OpenRsyncCrystalCore::FileEntry)
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new))
    session.negotiate(OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL, 0x1234)
    options = OpenRsyncCrystalCore::Options.new(recursive: true, acls: acls)

    Probe.new(session, options, ["#{root}/"]).fill.to_h { |entry| {entry.name, entry} }
  end

  private def access_acl(entry : OpenRsyncCrystalCore::FileEntry) : OpenRsyncCrystalCore::Acl
    entry.access_acl || raise "#{entry.name} carried no access ACL"
  end

  # A named user is what the mode cannot say, so the entry carries it and
  # nothing the mode already says.
  def test_a_named_user_acl_is_read_and_stripped
    with_tree do |root|
      set_named_acl(File.join(root, "named.txt"))
      entry = entries(root)["named.txt"]

      acl = access_acl(entry)
      refute acl.empty?
      assert_nil acl.user_obj
      assert_nil acl.other_obj
      assert_equal 1000, acl.names.first.id
      assert acl.names.first.user?
    end
  end

  # A file whose ACL only repeats its mode carries an ACL with no flag bits:
  # what `00 00` on the wire means, and what clears a sink's stale ACL.
  def test_a_file_with_no_acl_carries_an_empty_one
    with_tree do |root|
      entry = entries(root)["plain.txt"]

      assert access_acl(entry).empty?
    end
  end

  # A default ACL has no mode to be derived from, so it travels whole: every
  # object entry and the mask included.
  def test_a_directory_default_acl_is_carried_in_full
    with_tree do |root|
      directory = File.join(root, "d")
      Dir.mkdir_p(directory)
      spec_set_acl(directory, [
        {0x01_u16, 7_u8, 0xffff_ffff_u32},
        {0x02_u16, 7_u8, 1000_u32},
        {0x04_u16, 7_u8, 0xffff_ffff_u32},
        {0x10_u16, 7_u8, 0xffff_ffff_u32},
        {0x20_u16, 5_u8, 0xffff_ffff_u32},
      ], default: true)

      entry = entries(root)["d"]

      default = entry.default_acl || raise "d carried no default ACL"
      assert_equal 7, default.user_obj
      assert_equal 7, default.group_obj
      assert_equal 7, default.mask_obj
      assert_equal 5, default.other_obj
      assert_equal 1, default.names.size
    end
  end

  # A directory with no default ACL carries the empty one, which is what tells
  # the receiving side to remove whatever the sink holds there.
  def test_a_directory_without_a_default_acl_carries_the_empty_one
    with_tree do |root|
      directory = entries(root)["plain.dir"]

      assert (directory.default_acl || raise "no default ACL field").empty?
    end
  end

  # A link has no permissions of its own, so it carries neither ACL — and the
  # reader of such an entry expects no block at all.
  def test_a_symlink_carries_no_acl
    with_tree do |root|
      entry = entries(root)["plain.link"]

      assert_nil entry.access_acl
      assert_nil entry.default_acl
    end
  end

  # Without the option the pass does nothing: no ACL is read and the entry
  # describes only what the mode says, which is what a peer without `-A`
  # expects.
  def test_the_pass_is_inert_without_the_option
    with_tree do |root|
      set_named_acl(File.join(root, "named.txt"))

      assert_nil entries(root, acls: false)["named.txt"].access_acl
    end
  end

  private def with_tree(&)
    root = File.join(Dir.tempdir, "openrsync-acl-fill-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      File.write(File.join(root, "plain.txt"), "plain\n")
      File.chmod(File.join(root, "plain.txt"), 0o644)
      File.write(File.join(root, "named.txt"), "named\n")
      File.chmod(File.join(root, "named.txt"), 0o644)
      Dir.mkdir_p(File.join(root, "plain.dir"))
      File.symlink("plain.txt", File.join(root, "plain.link"))
      yield root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def set_named_acl(path : String) : Nil
    spec_set_acl(path, [
      {0x01_u16, 6_u8, 0xffff_ffff_u32},
      {0x02_u16, 4_u8, 1000_u32},
      {0x04_u16, 4_u8, 0xffff_ffff_u32},
      {0x10_u16, 4_u8, 0xffff_ffff_u32},
      {0x20_u16, 4_u8, 0xffff_ffff_u32},
    ])
  end
end

# The option itself: both roles now carry it, it implies `-p`, it needs protocol
# 30, and it travels on the peer's command line and back.
class AclOptionTest < Minitest::Test
  private def options(acls : Bool) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, acls: acls)
  end

  private def session : OpenRsyncCrystalCore::Session
    OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 31)
  end

  # Both halves take the option: a sender reads each name's ACL, so a push no
  # longer has to refuse rather than describe every file as one with none.
  def test_both_roles_take_the_option
    sender = OpenRsyncCrystalCore::Sender.new(session, options(acls: true), ["/"])
    assert_equal 0, sender.errors

    receiver = OpenRsyncCrystalCore::Receiver.new(session, options(acls: true), tmpdir, sources: nil)
    assert_equal 0, receiver.errors
  end

  # `-A` implies `-p`, the way rsync's own option handling settles it: an
  # access ACL is written as the kernel's attribute and the mode's group bits
  # are its mask, so a receiving peer that kept its own mode would end up with
  # the two disagreeing.
  def test_the_option_implies_preserved_perms
    assert options(acls: true).preserve_perms?
    refute options(acls: false).preserve_perms?
    assert OpenRsyncCrystalCore::Options.new(preserve_perms: true).preserve_perms?
  end

  # `-A` and `-X` are both refused below protocol 30, where the block's
  # byte-reduced integers do not exist.
  def test_the_option_needs_protocol_30
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgs.build(options(acls: true), :receiver,
        sources: ["/tmp"], protocol: 29)
    end

    assert_includes error.message.to_s, "protocol 30"
  end

  # And it travels on the peer's command line, right after `-X`, which is where
  # stock rsync puts it, with the `-p` it implies.
  def test_the_option_reaches_the_peers_command_line
    argv = OpenRsyncCrystalCore::ServerArgs.build(options(acls: true), :receiver,
      sources: ["/tmp"], protocol: 31)

    assert_includes argv, "-A"
    assert_equal ["-p", "-A"], argv.select { |word| word == "-p" || word == "-A" },
      "an ACL is meaningless on a peer that keeps its own mode"
  end

  # A stock client's `-A` is read back into the options the server role runs
  # with, both spellings of it.
  def test_the_server_reads_the_option_back
    {["-A"], ["--acls"]}.each do |flag|
      invocation = OpenRsyncCrystalCore::ServerArgv.parse(
        ["--server", "--sender", *flag, ".", "/tmp"])

      assert invocation.options.acls, "#{flag.first} should ask for ACLs"
    end
  end

  private def tmpdir : String
    Dir.tempdir
  end
end
