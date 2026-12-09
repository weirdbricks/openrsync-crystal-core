require "./spec_helper"
require "file_utils"

# The `--fake-super` encoding of an entry's access control list: the blob a
# receiving side that cannot put an ACL on a file keeps in `user.rsync.%aacl`
# (or `user.rsync.%dacl` for a directory's default ACL), and the value a
# sending side reads back as the entry's ACL.
#
# Every golden below was measured off stock rsync 3.5.0: a real `-aA` push into
# a receiver running `--fake-super`, dumped with `os.listxattr`/`os.getxattr`.
# The values are rsync's own bytes, not this port's idea of them, and the
# comment beside each says which shape of ACL produced it. The one thing a
# measurement had to be careful about: a *local* `rsync -aA --fake-super` makes
# both ends fake-super, so its sender reads the stored ACL instead of the kernel
# one and an ordinary source's ACLs never travel. The reference runs put
# `--fake-super` on the receiving side alone.
class FakeSuperAclStoreTest < Minitest::Test
  # The two names the encoding lives under, spelled out rather than read from
  # the library: a spec that used the port's own constants could not tell a
  # renamed attribute from a changed one.
  AACL = "user.rsync.%aacl"
  DACL = "user.rsync.%dacl"

  # The kernel's own two names, which an entry in a fake-super sink must not
  # carry: the whole point of the encoding is that the ACL could not be put
  # there.
  KERNEL_ACL  = "system.posix_acl_access"
  KERNEL_DACL = "system.posix_acl_default"

  # `-aA --fake-super` of the tree `with_acl_tree` builds, name by name. A nil
  # says stock rsync stored nothing, which is the ordinary case: an ACL the mode
  # already says is not worth an attribute.
  CAPTURED = {
    # u::rw-, u:5000:rw-, g::r--, mask::rw-, o::r-- on a mode-0664 file. The
    # owning group travelled from the sender (4 is not the mode's 6) and the
    # mask did not (6 *is* the mode's group bits), so the receiver put the mask
    # back from the mode: that refill is the reason this blob is not the
    # stripped one that crossed the wire.
    "named_user" => "800000000400000006000000800000008813000006000080",
    # The same ACL plus g:6000:r--. The words are unchanged — the named group
    # is one more `(id, access)` pair, and a group entry has no
    # `NAME_IS_USER` bit.
    "named_both" => "8000000004000000060000008000000088130000060000807017000004000000",
    # u::rw-, g::r--, mask::r--, o::r-- on a mode-0644 file: no named entries,
    # so the mask bounds nothing and travels as it stands (`mask_repeated?`).
    "maskonly" => "80000000800000000400000080000000",
    # An ACL equal to its mode, and a file with no ACL at all: nothing stored.
    "equalmode" => nil,
    "plain"     => nil,
    # A directory whose access ACL has a named user (7 = rwx) and whose mode's
    # group bits are 7, which is the mask.
    "inherit" => "800000008000000007000000800000007017000007000080",
    # A directory with no access ACL and no default ACL.
    "noinherit" => nil,
    # The child of `inherit`, which inherited its default ACL: an owning group
    # of 5 that the mode's 4 does not say, and a mask of 4 that it does.
    "inherit/child"   => "800000000500000004000000800000008813000007000080",
    "noinherit/plain" => nil,
  }

  # The default ACL `inherit` carried, stored whole: a default ACL has no mode
  # to be stripped against, so its owner and other entries are here as well.
  CAPTURED_DEFAULT = "070000000500000007000000000000008813000007000080"

  # The blob a sink gets when it held an ACL and the sender described none: not
  # an empty value and not a removed attribute, but four `NO_ENTRY` words.
  NO_ENTRY_BLOB = "80000000800000008000000080000000"

  # This port's encoder writes the bytes stock rsync wrote, for the same tree.
  # The ACL comes off the file system as the sending walk would read it, is
  # stripped the way the walk strips it, and only then is stored: so the two
  # steps being right is what this asserts, not just the last one.
  def test_the_captured_blobs_are_what_this_port_writes_for_those_files
    with_acl_tree do |root|
      CAPTURED.each do |name, expected|
        path = File.join(root, name)
        mode = disk_mode(path)
        described = OpenRsyncCrystalCore::Acls.strip(disk_acl(path), mode)
        stored = OpenRsyncCrystalCore::Acls.stored_bytes(described, mode, false).hexstring

        if expected
          assert_equal expected, stored, "#{name} stored different bytes than stock rsync"
        else
          # A blob of four `NO_ENTRY` words and no names is what storing this
          # shape would write; the encoding promises nothing at all instead.
          assert_equal NO_ENTRY_BLOB, stored, name
          assert described.empty?, "#{name} has an ACL the mode does not explain"
        end
      end
    end
  end

  def test_a_directory_default_acl_is_stored_whole
    with_acl_tree do |root|
      path = File.join(root, "inherit")
      mode = disk_mode(path)
      acl = OpenRsyncCrystalCore::Acls.decode(spec_xattr(path, KERNEL_DACL) ||
                                              raise "inherit carries no kernel default ACL")

      assert_equal CAPTURED_DEFAULT,
        OpenRsyncCrystalCore::Acls.stored_bytes(acl, mode, true).hexstring
    end
  end

  # The blob reads back as the ACL it describes, with the four object entries
  # and the named ones where they were. `NO_ENTRY` reads as "the mode says
  # this", which is a nil field here.
  def test_the_captured_blobs_parse_back_to_the_acl_they_describe
    named = OpenRsyncCrystalCore::Acls.parse_stored(hex(AACL_VALUE))

    assert_nil named.user_obj, "the owner entry was stripped, so it is absent"
    assert_equal 4, named.group_obj
    assert_equal 6, named.mask_obj
    assert_nil named.other_obj
    assert_equal 1, named.names.size
    assert_equal 5000, named.names.first.id
    assert_equal 6, named.names.first.perm
    assert named.names.first.user?

    both = OpenRsyncCrystalCore::Acls.parse_stored(hex(CAPTURED["named_both"].to_s))
    assert_equal [5000_u32, 6000_u32], both.names.map(&.id)
    assert both.names.first.user?
    refute both.names.last.user?
    assert_equal 4, both.names.last.perm

    default = OpenRsyncCrystalCore::Acls.parse_stored(hex(CAPTURED_DEFAULT), default: true)
    assert_equal 7, default.user_obj
    assert_equal 5, default.group_obj
    assert_equal 7, default.mask_obj
    assert_equal 0, default.other_obj
    assert_equal 5000, default.names.first.id
  end

  # The words are little-endian 32-bit, and an absent one is `0x80`: the layout
  # a byte-level reader has to get right, pinned where the words are readable
  # rather than only through the codec.
  def test_the_four_words_are_little_endian_and_an_absent_one_is_eighty
    bytes = hex(CAPTURED["named_user"].to_s)
    words = (0..3).map { |index| IO::ByteFormat::LittleEndian.decode(UInt32, bytes[index * 4, 4]) }

    assert_equal [0x80_u32, 4_u32, 6_u32, 0x80_u32], words
    assert_equal 0x80_u32, OpenRsyncCrystalCore::Acls::NO_ENTRY
    assert_equal 5000_u32, IO::ByteFormat::LittleEndian.decode(UInt32, bytes[16, 4])
    assert_equal 0x8000_0006_u32,
      IO::ByteFormat::LittleEndian.decode(UInt32, bytes[20, 4]),
      "a named entry's access word carries its permissions and the user bit"
  end

  # A blob this port writes is a blob it reads: the round trip is what makes a
  # fake-super sink able to hand its own ACLs back.
  def test_a_stored_blob_round_trips
    [
      {OpenRsyncCrystalCore::Acl.empty, 0o100644_u32, false},
      {OpenRsyncCrystalCore::Acls.parse_stored(hex(CAPTURED["named_user"].to_s)), 0o100664_u32, false},
      {OpenRsyncCrystalCore::Acls.parse_stored(hex(CAPTURED_DEFAULT), default: true), 0o040775_u32, true},
    ].each do |(acl, mode, default)|
      bytes = OpenRsyncCrystalCore::Acls.stored_bytes(acl, mode, default)
      parsed = OpenRsyncCrystalCore::Acls.parse_stored(bytes, default: default)

      assert_equal acl, parsed
    end
  end

  # What a receiving side does with a path it is about to write an ACL to,
  # measured against a stock sink: an entry with nothing to keep carries no
  # attribute, and one that does carries the blob.
  def test_a_path_is_stored_where_stock_rsync_stores_one
    with_acl_tree do |root|
      path = File.join(root, "named_user")
      mode = disk_mode(path)
      described = OpenRsyncCrystalCore::Acls.strip(disk_acl(path), mode)

      assert OpenRsyncCrystalCore::Acls.store_path(path, described, mode)
      assert_equal CAPTURED["named_user"], stored_hex(path, AACL)

      # Storing the same thing again changes nothing and rewrites nothing: a
      # second run of the same transfer leaves the sink as the first one did.
      assert OpenRsyncCrystalCore::Acls.store_path(path, described, mode)
      assert_equal CAPTURED["named_user"], stored_hex(path, AACL)
    end
  end

  # The same through an open descriptor, which is where a received file takes
  # its ACL before the rename into place. The stored value is compared against
  # what the descriptor already holds, so an `--inplace` write over a file a
  # previous run dressed does not rewrite it.
  def test_a_descriptor_takes_the_same_blob_the_path_does
    with_acl_tree do |root|
      path = File.join(root, "named_user")
      mode = disk_mode(path)
      described = OpenRsyncCrystalCore::Acls.strip(disk_acl(path), mode)

      File.open(path, "r") do |file|
        assert OpenRsyncCrystalCore::Acls.store_fd(file.fd, described, mode)
        assert_equal CAPTURED["named_user"], stored_hex(path, AACL)
        read = OpenRsyncCrystalCore::Acls.read_stored_fd(file.fd) ||
               raise "the descriptor carries no stored ACL"
        assert_equal OpenRsyncCrystalCore::Acls.parse_stored(hex(CAPTURED["named_user"].to_s)),
          read
        # A second store finds the blob it wrote and writes nothing.
        assert OpenRsyncCrystalCore::Acls.store_fd(file.fd, described, mode)
      end
    end
  end

  # A sink that already held an ACL and is sent an entry with none keeps the
  # inert all-`NO_ENTRY` blob rather than losing the attribute: that is what a
  # stock rsync sink holds afterwards, and a later fake-super sender reads it
  # back as "the mode says everything".
  def test_a_stale_stored_acl_becomes_the_absent_one
    with_acl_tree do |root|
      path = File.join(root, "plain")
      spec_set_xattr(path, AACL, hex(CAPTURED["named_user"].to_s))

      assert OpenRsyncCrystalCore::Acls.store_path(path, OpenRsyncCrystalCore::Acl.empty,
        disk_mode(path))
      assert_equal NO_ENTRY_BLOB, stored_hex(path, AACL)
      assert stored_acl(path, AACL).empty?
    end
  end

  # A directory's default ACL is the one that is *removed*: a directory the
  # sender has no default ACL for must not keep the sink's, or every name
  # created below it would inherit entries nobody described.
  def test_a_stale_stored_default_acl_is_removed
    with_acl_tree do |root|
      path = File.join(root, "noinherit")
      spec_set_xattr(path, DACL, hex(CAPTURED_DEFAULT))

      assert OpenRsyncCrystalCore::Acls.store_path(path, OpenRsyncCrystalCore::Acl.empty,
        disk_mode(path), default: true)
      assert_nil spec_xattr(path, DACL)
      # ... and removing one that is not there is not a failure.
      assert OpenRsyncCrystalCore::Acls.store_path(path, OpenRsyncCrystalCore::Acl.empty,
        disk_mode(path), default: true)
    end
  end

  # An access ACL is compared the way rsync's `rsync_acl_equal_enough()` does:
  # only as much of it as the mode cannot say. A held blob that says exactly
  # what the sender described is not rewritten, and one that says something
  # else is.
  def test_an_unchanged_blob_is_recognised_as_the_same
    described = OpenRsyncCrystalCore::Acls.parse_stored(hex(CAPTURED["named_user"].to_s))
    mode = 0o100664_u32

    assert OpenRsyncCrystalCore::Acls.stored_same?(described, described, mode)
    # The same ACL as it crossed the wire, mask and owning group stripped: the
    # two must compare equal or every run would rewrite every blob.
    stripped = OpenRsyncCrystalCore::Acls.strip(described, mode)
    assert OpenRsyncCrystalCore::Acls.stored_same?(described, stripped, mode)

    # A sink holding nothing, being sent an ACL the mode cannot explain, is a
    # change; one being sent an ACL the mode explains is not.
    refute OpenRsyncCrystalCore::Acls.stored_same?(nil, stripped, mode)
    assert OpenRsyncCrystalCore::Acls.stored_same?(nil,
      OpenRsyncCrystalCore::Acl.empty, 0o100644_u32)

    # A different named entry is a different ACL.
    other = OpenRsyncCrystalCore::Acls.parse_stored(hex(CAPTURED["named_both"].to_s))
    refute OpenRsyncCrystalCore::Acls.stored_same?(described, other, mode)
  end

  # A default ACL has no mode to be completed from, so it is compared whole:
  # an owning group the sender changed is a change even when the mask that
  # bounds it is the same.
  def test_a_default_acl_is_compared_whole
    held = OpenRsyncCrystalCore::Acls.parse_stored(hex(CAPTURED_DEFAULT), default: true)
    mode = 0o040775_u32

    assert OpenRsyncCrystalCore::Acls.stored_same?(held, held, mode, default: true)
    refute OpenRsyncCrystalCore::Acls.stored_same?(nil, held, mode, default: true)
    assert OpenRsyncCrystalCore::Acls.stored_same?(nil,
      OpenRsyncCrystalCore::Acl.empty, mode, default: true)

    changed = OpenRsyncCrystalCore::Acl.new(user_obj: 7_u8, group_obj: 4_u8,
      mask_obj: 7_u8, other_obj: 0_u8,
      names: [OpenRsyncCrystalCore::Acl::Named.new(5000_u32, 7_u8, true)])
    refute OpenRsyncCrystalCore::Acls.stored_same?(held, changed, mode, default: true)
  end

  private AACL_VALUE = "800000000400000006000000800000008813000006000080"

  private def hex(text : String) : Bytes
    bytes = Bytes.new(text.size // 2)
    text.scan(/../).each_with_index do |match, index|
      bytes[index] = match[0].to_u8(16)
    end
    bytes
  end

  # One attribute's value as the hex this file's golden table is written in. A
  # name that carries none is a failure of the test rather than a value to
  # unwrap, so it raises with the name it looked for.
  private def stored_hex(path : String, name : String) : String
    value = spec_xattr(path, name)
    raise "#{path} carries no #{name}" unless value

    value.hexstring
  end

  private def stored_acl(path : String, name : String) : OpenRsyncCrystalCore::Acl
    OpenRsyncCrystalCore::Acls.parse_stored(spec_xattr(path, name) ||
                                            raise "#{path} carries no #{name}")
  end

  private def disk_mode(path : String) : UInt32
    File.info(path).permissions.value.to_u32
  end

  # The ACL a name carries, as the walk reads it. A kernel that holds no ACL for
  # a name is the shape a file whose ACL only repeats its mode has: there is
  # nothing to store, which is the row of the table that expects no attribute.
  private def disk_acl(path : String) : OpenRsyncCrystalCore::Acl
    value = spec_xattr(path, KERNEL_ACL)
    return OpenRsyncCrystalCore::Acl.empty unless value

    OpenRsyncCrystalCore::Acls.decode(value)
  end

  # The tree the golden table was measured from, built with the kernel's own
  # blobs rather than through the encoder under test: one file per shape of
  # access ACL, a directory with both an access and a default ACL, and the
  # child that inherited the default one.
  private def with_acl_tree(&)
    root = File.join(Dir.tempdir, "openrsync-fake-acl-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      named = File.join(root, "named_user")
      File.write(named, "named\n")
      spec_set_acl(named, [
        {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_USER, 6_u8, 5000_u32},
        {ACL_TAG_GROUP_OBJ, 4_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_MASK, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
      ])

      both = File.join(root, "named_both")
      File.write(both, "both\n")
      spec_set_acl(both, [
        {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_USER, 6_u8, 5000_u32},
        {ACL_TAG_GROUP_OBJ, 4_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_GROUP, 4_u8, 6000_u32},
        {ACL_TAG_MASK, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
      ])

      mask_only = File.join(root, "maskonly")
      File.write(mask_only, "mask\n")
      spec_set_acl(mask_only, [
        {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_GROUP_OBJ, 4_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_MASK, 4_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
      ])

      equal = File.join(root, "equalmode")
      File.write(equal, "equal\n")
      spec_set_acl(equal, [
        {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_GROUP_OBJ, 4_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 0_u8, ACL_ID_UNDEFINED},
      ])
      File.chmod(equal, 0o640)

      plain = File.join(root, "plain")
      File.write(plain, "plain\n")
      File.chmod(plain, 0o644)

      inherit = File.join(root, "inherit")
      Dir.mkdir_p(inherit)
      spec_set_acl(inherit, [
        {ACL_TAG_USER_OBJ, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_USER, 7_u8, 6000_u32},
        {ACL_TAG_GROUP_OBJ, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 5_u8, ACL_ID_UNDEFINED},
      ])
      spec_set_acl(inherit, [
        {ACL_TAG_USER_OBJ, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_USER, 7_u8, 5000_u32},
        {ACL_TAG_GROUP_OBJ, 5_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 0_u8, ACL_ID_UNDEFINED},
      ], default: true)

      child = File.join(inherit, "child")
      File.write(child, "child\n")
      spec_set_acl(child, [
        {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_USER, 7_u8, 5000_u32},
        {ACL_TAG_GROUP_OBJ, 5_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_MASK, 4_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
      ])
      File.chmod(child, 0o644)

      no_inherit = File.join(root, "noinherit")
      Dir.mkdir_p(no_inherit)
      File.write(File.join(no_inherit, "plain"), "plain\n")
      File.chmod(File.join(no_inherit, "plain"), 0o644)
      yield root
    ensure
      FileUtils.rm_rf(root)
    end
  end
end

# A stored blob is a file's own attribute, and a doubled `-X` copies whatever a
# peer sends as data, so the value a later `--fake-super` run reads as metadata
# is not always one this port wrote. Every field is bounded before it is used,
# the way the `rsync.%stat` parser bounds its own.
class FakeSuperAclGuardTest < Minitest::Test
  private def parse(bytes : Bytes, default : Bool = false) : OpenRsyncCrystalCore::Acl
    OpenRsyncCrystalCore::Acls.parse_stored(bytes, default: default)
  end

  # The length is the count, so anything that is not sixteen bytes plus a whole
  # number of eight-byte pairs is refused rather than read as a shorter or
  # longer ACL. Stock rsync stops the run on the same value.
  def test_a_length_that_is_not_a_whole_number_of_entries_is_refused
    [
      Bytes.empty,
      Bytes.new(8),
      Bytes.new(15),
      Bytes.new(17),
      Bytes.new(121),
    ].each do |value|
      error = assert_raises(OpenRsyncCrystalCore::Error) { parse(value) }
      assert_includes error.message.to_s, "corrupt", "a #{value.size}-byte value"
    end
  end

  # An object word is a permission (0..7) or `NO_ENTRY`, and nothing else. Stock
  # rsync 3.5.0 reads any other value straight into its ACL and writes whatever
  # the kernel makes of it, which is a silent change to a file's permissions;
  # this port refuses instead (see AGENTS.md).
  def test_an_object_word_that_is_neither_a_permission_nor_absent_is_refused
    [0x08_u32, 0x09_u32, 0x7f_u32, 0x81_u32, 0xffff_ffff_u32].each do |word|
      bytes = Bytes.new(16)
      4.times do |index|
        IO::ByteFormat::LittleEndian.encode(index.zero? ? word : 0x80_u32,
          bytes[index * 4, 4])
      end

      error = assert_raises(OpenRsyncCrystalCore::Error) { parse(bytes) }
      assert_includes error.message.to_s, "object permissions", "word 0x#{word.to_s(16)}"
    end
  end

  # A named entry's access word carries the permission bits and the user bit;
  # one with any other bit set is a format this port would read as a different
  # entry.
  def test_a_named_entry_with_an_unknown_bit_is_refused
    [0x0000_0008_u32, 0x0000_0010_u32, 0x4000_0000_u32, 0x0000_0107_u32].each do |access|
      bytes = Bytes.new(24)
      (0...4).each { |index| IO::ByteFormat::LittleEndian.encode(0x80_u32, bytes[index * 4, 4]) }
      IO::ByteFormat::LittleEndian.encode(5000_u32, bytes[16, 4])
      IO::ByteFormat::LittleEndian.encode(access, bytes[20, 4])

      error = assert_raises(OpenRsyncCrystalCore::Error) { parse(bytes) }
      assert_includes error.message.to_s, "does not know", "access 0x#{access.to_s(16)}"
    end
  end

  # `(uint32_t)-1` is the id an entry without one carries, and a named entry
  # that has none is one no file system could apply.
  def test_a_named_entry_without_an_id_is_refused
    bytes = Bytes.new(24)
    (0...4).each { |index| IO::ByteFormat::LittleEndian.encode(0x80_u32, bytes[index * 4, 4]) }
    IO::ByteFormat::LittleEndian.encode(0xffff_ffff_u32, bytes[16, 4])
    IO::ByteFormat::LittleEndian.encode(0x8000_0006_u32, bytes[20, 4])

    error = assert_raises(OpenRsyncCrystalCore::Error) { parse(bytes) }
    assert_includes error.message.to_s, "no id"
  end

  # The count is the value's length, so the length's own ceiling is the count's
  # bound: it is #MAX_NAMES of them, which is the wire's ceiling, and a peer
  # cannot make the reader build a larger array than that.
  def test_a_value_longer_than_a_stored_acl_may_be_is_refused
    limit = OpenRsyncCrystalCore::Acls::MAX_STORED
    assert_equal 16 + 8 * OpenRsyncCrystalCore::Acls::MAX_NAMES, limit

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse(Bytes.new(limit + 8))
    end
    assert_includes error.message.to_s, limit.to_s
  end

  # The encoder is held to the same numbers, so this port never writes a blob
  # its own reader would refuse.
  def test_the_encoder_refuses_a_permission_it_would_refuse_to_read
    acl = OpenRsyncCrystalCore::Acl.new(user_obj: 8_u8)

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::Acls.stored_bytes(acl, 0o100644_u32, false)
    end
    assert_includes error.message.to_s, "object permissions"
  end

  def test_the_encoder_refuses_more_names_than_one_acl_may_carry
    names = Array.new(OpenRsyncCrystalCore::Acls::MAX_NAMES + 1) do |index|
      OpenRsyncCrystalCore::Acl::Named.new(index.to_u32, 4_u8, true)
    end
    acl = OpenRsyncCrystalCore::Acl.new(mask_obj: 4_u8, names: names)

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::Acls.stored_bytes(acl, 0o100644_u32, false)
    end
    assert_includes error.message.to_s, OpenRsyncCrystalCore::Acls::MAX_NAMES.to_s
  end

  # A name with no stored ACL at all is the ordinary case, not an error: an
  # entry that has none is what most of a sink looks like.
  def test_a_name_with_no_stored_acl_reads_as_none
    Dir.tempdir.tap do |root|
      path = File.join(root, "openrsync-fake-acl-none-#{Random::Secure.hex(6)}")
      File.write(path, "x\n")
      begin
        assert_nil OpenRsyncCrystalCore::Acls.read_stored(path)
        assert_nil OpenRsyncCrystalCore::Acls.read_stored(path, default: true)
      ensure
        File.delete(path)
      end
    end
  end
end

# What the sending walk describes for `-A` under `--fake-super`: the stored ACL
# instead of the kernel's, stripped against the mode the entry already carries
# from its stored stat.
class FakeSuperAclWalkTest < Minitest::Test
  AACL = "user.rsync.%aacl"
  DACL = "user.rsync.%dacl"

  # A sender whose walk can be read with no peer on the other end, since
  # nothing of the ACL pass touches the wire.
  class Probe < OpenRsyncCrystalCore::Sender
    def fill : Array(OpenRsyncCrystalCore::FileEntry)
      nodes = local_nodes
      fill_fake_super(nodes)
      fill_acls(nodes)
      nodes.map(&.entry)
    end
  end

  private def entries(root : String, fake_super : Bool) : Hash(String, OpenRsyncCrystalCore::FileEntry)
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new))
    session.negotiate(OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL, 0x1234)
    options = OpenRsyncCrystalCore::Options.new(recursive: true, acls: true,
      fake_super: fake_super)

    Probe.new(session, options, ["#{root}/"]).fill.to_h { |entry| {entry.name, entry} }
  end

  # A fake-super backup as a source: `b/aacl.txt` carries its ACL in an
  # attribute instead of on the file, and the walk has to describe it.
  def test_a_fake_super_walk_reads_the_stored_acl
    with_backup do |root|
      entry = entries(root, fake_super: true)["aacl.txt"]
      acl = entry.access_acl || raise "aacl.txt carried no access ACL"

      assert_equal [5000_u32], acl.names.map(&.id)
      assert_equal 6, acl.names.first.perm
      # The owning group and the mask were both the mode's group bits in the
      # stored blob (4 == 4), so the strip leaves them out and the mode fills
      # them back in on the receiving side.
      assert_nil acl.group_obj
      assert_nil acl.mask_obj
      assert_nil acl.user_obj
      assert_nil acl.other_obj
    end
  end

  # ... and without the option the very same tree describes nothing, because
  # the placeholder file has no ACL of its own: reading the kernel is what a
  # non-fake-super walk does, and the sink's stored ACL is not the file's.
  def test_a_plain_walk_reads_the_kernel_and_finds_nothing
    with_backup do |root|
      acl = entries(root, fake_super: false)["aacl.txt"].access_acl ||
            raise "aacl.txt carried no access ACL"

      assert acl.empty?
    end
  end

  # A directory's stored default ACL is described whole, and the empty one is
  # described as empty so the peer removes whatever it holds.
  def test_a_stored_default_acl_is_described_whole
    with_backup do |root|
      found = entries(root, fake_super: true)

      default = found["d"].default_acl || raise "d carried no default ACL"
      assert_equal 7, default.user_obj
      assert_equal 5, default.group_obj
      assert_equal 7, default.mask_obj
      assert_equal 0, default.other_obj
      assert_equal 5000, default.names.first.id

      plain = found["plaindir"].default_acl || raise "plaindir carried no default ACL"
      assert plain.empty?
    end
  end

  # A value this side did not write stops the walk rather than being guessed
  # at, exactly as a malformed `rsync.%stat` does: stock rsync 3.5.0 fails the
  # whole run on one.
  def test_a_malformed_stored_acl_stops_the_walk
    with_backup do |root|
      spec_set_xattr(File.join(root, "plain.txt"), AACL, Bytes[0x80_u8, 0, 0, 0, 1, 2, 3])

      error = assert_raises(OpenRsyncCrystalCore::Error) { entries(root, fake_super: true) }
      assert_includes error.message.to_s, "corrupt"
    end
  end

  # A malformed *default* ACL is refused the same way, and says which of the two
  # names it came from.
  def test_a_malformed_stored_default_acl_names_its_attribute
    with_backup do |root|
      spec_set_xattr(File.join(root, "plaindir"), DACL, Bytes.new(20))

      error = assert_raises(OpenRsyncCrystalCore::Error) { entries(root, fake_super: true) }
      assert_includes error.message.to_s, DACL
    end
  end

  private def hex(text : String) : Bytes
    bytes = Bytes.new(text.size // 2)
    text.scan(/../).each_with_index do |match, index|
      bytes[index] = match[0].to_u8(16)
    end
    bytes
  end

  # The backup a fake-super sink is: a regular file holding a stored ACL, a
  # directory holding a stored default ACL, and names that carry neither.
  private def with_backup(&)
    root = File.join(Dir.tempdir, "openrsync-fake-acl-walk-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      aacl = File.join(root, "aacl.txt")
      File.write(aacl, "aacl\n")
      File.chmod(aacl, 0o644)
      # The mode a fake-super sink lands (the ACL's mask is its group bits) with
      # the stored ACL beside it.
      spec_set_xattr(aacl, AACL, hex("800000000400000004000000800000008813000006000080"))
      File.chmod(aacl, 0o644)

      plain = File.join(root, "plain.txt")
      File.write(plain, "plain\n")
      File.chmod(plain, 0o644)

      dir = File.join(root, "d")
      Dir.mkdir_p(dir)
      spec_set_xattr(dir, DACL, hex("070000000500000007000000000000008813000007000080"))

      plain_dir = File.join(root, "plaindir")
      Dir.mkdir_p(plain_dir)
      yield root
    ensure
      FileUtils.rm_rf(root)
    end
  end
end

# The two names are rsync's own metadata, so `-X` must not copy them as data
# and a doubled `-XX` must. The rule is the same one `user.rsync.%stat` was
# already held to, and these are the names that had to be covered by it.
class FakeSuperAclNameTest < Minitest::Test
  AACL = "user.rsync.%aacl"
  DACL = "user.rsync.%dacl"

  def test_the_metadata_names_are_the_ones_stock_rsync_writes
    assert_equal "user.rsync.%aacl", OpenRsyncCrystalCore::Acls::ACCESS_STORE
    assert_equal "user.rsync.%dacl", OpenRsyncCrystalCore::Acls::DEFAULT_STORE
    # Every name the encoding uses is one the `rsync.%` filter recognises, which
    # is what keeps `-X` from carrying it as data.
    [AACL, DACL, OpenRsyncCrystalCore::Xattrs::STAT_NAME].each do |name|
      assert OpenRsyncCrystalCore::Xattrs.rsync_name?(name), name
    end
  end

  # `-X` drops them; `-XX` carries them as data, byte for byte. A name like
  # `user.rsync.foo`, without the `%` that marks rsync's own, is an ordinary
  # attribute either way.
  def test_only_a_doubled_x_carries_the_stored_acls_as_data
    with_attributes do |path|
      plain = OpenRsyncCrystalCore::Xattrs.collect(path)
      assert_equal ["user.rsync.foo"], plain.map(&.name)

      copied = OpenRsyncCrystalCore::Xattrs.collect(path, copy_all: true)
      assert_equal [AACL, DACL, "user.rsync.foo"], copied.map(&.name).sort!
      found = copied.find { |item| item.name == AACL } ||
              raise "the doubled -X dropped #{AACL}"
      assert_equal OpenRsyncCrystalCore::Acls.parse_stored(hex(SAMPLE)),
        OpenRsyncCrystalCore::Acls.parse_stored(found.datum)
    end
  end

  # A policy that may only write what a plain `-X` describes never removes one
  # of these names from a sink, which is what keeps an attribute the encoding
  # just wrote from being taken away by the attribute pass beside it.
  def test_a_plain_x_may_not_remove_a_stored_acl
    policy = OpenRsyncCrystalCore::Xattrs::Policy.new

    refute policy.manages?(AACL)
    refute policy.removable?(AACL)
    refute policy.removable?(DACL)
    assert OpenRsyncCrystalCore::Xattrs::Policy.new(copy_all: true).manages?(AACL)
  end

  private SAMPLE = "800000000400000006000000800000008813000006000080"

  private def hex(text : String) : Bytes
    bytes = Bytes.new(text.size // 2)
    text.scan(/../).each_with_index do |match, index|
      bytes[index] = match[0].to_u8(16)
    end
    bytes
  end

  private def with_attributes(&)
    root = File.join(Dir.tempdir, "openrsync-fake-acl-names-#{Random::Secure.hex(6)}")
    path = File.join(root, "f")
    Dir.mkdir_p(root)
    begin
      File.write(path, "x\n")
      spec_set_xattr(path, AACL, hex(SAMPLE))
      spec_set_xattr(path, DACL, hex("070000000500000007000000000000008813000007000080"))
      spec_set_xattr(path, "user.rsync.foo", "kept")
      yield path
    ensure
      FileUtils.rm_rf(root)
    end
  end
end
