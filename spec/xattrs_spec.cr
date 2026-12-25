require "./spec_helper"
require "digest/md5"

# The extended-attribute block `-X` puts at the end of every file-list entry:
# an index into the sets already sent, or a literal set of name/value pairs.
#
# The golden below is a stock rsync 3.5.0 file list, captured from
# `rsync --server --sender -rtpX -e.fx . <src>/` with a client announcing
# protocol 31: a directory root and four files, where two of them share one
# attribute set, two share the empty one, and one value is long enough to
# travel as its digest. Each entry's bytes are commented with the fields they
# carry, so the spec says what the wire says rather than only agreeing with
# this port's own encoder.
class XattrWireTest < Minitest::Test
  # `user.big` on a 40-byte value: the seedless MD5 the list carries instead of
  # the value, which is what a 40-'A' value really hashes to.
  BIG_DIGEST = "a9451e544b3ae4ad6baad228d5a46198"

  # The whole list, in wire order. Every entry ends with its attribute block:
  #
  #   root      flags 0x201d, ".", size 120, mtime, nsec, mode, then
  #             `00 00`  -> a literal set with no names, which is set #0
  #   twin1.txt flags 0x209e, name, size 40, nsec, then
  #             `00 01 09 28 "user.big\0" <md5>` -> set #1
  #   big.txt   flags 0x209e, name, size 40, nsec, then
  #             `02`     -> reuse set #1
  #   small.txt flags 0x209e, name, size 2, nsec, then
  #             `00 01 0b 02 "user.small\0" "xy"` -> set #2
  #   plain.txt flags 0x209c, name, size 6, nsec, mode, then
  #             `01`     -> reuse set #0
  #   then the lone zero that ends the list.
  CAPTURED_LIST =
    "1d20012e0078006b462b18f09f6c3138fd4100000000" \
    "9e20097477696e312e747874002800f09f6c3138" \
    "00010928757365722e62696700#{BIG_DIGEST}" \
    "9e20076269672e747874002800f09f6c313802" \
    "9e2009736d616c6c2e747874000200f09f6c3138" \
    "00010b02757365722e736d616c6c007879" \
    "9c2009706c61696e2e747874000600f09f6c3138b481000001" \
    "00"

  # What shapes a list of this capture: protocol 31, the safe end-of-list
  # marker, no owner ids (the capture ran without `-o`/`-g`), links and devices
  # carried, and the attribute block on.
  private def options : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(
      preserve_uids: false,
      preserve_gids: false,
      preserve_links: true,
      preserve_xattrs: true,
      protocol: 31,
      safe_flist: true,
    )
  end

  private def read(hex : String) : OpenRsyncCrystalCore::FileList
    OpenRsyncCrystalCore::FileList.read(wire_for(hex), options)
  end

  def test_the_captured_list_decodes_byte_for_byte
    list = read(CAPTURED_LIST)

    assert_equal [".", "twin1.txt", "big.txt", "small.txt", "plain.txt"],
      list.entries.map(&.name)
    assert_equal 0, list.io_error
    assert list.entries.first.directory?
  end

  # The root carries the empty set as a literal, which is what gives the cache
  # its set #0: every later entry with no attributes is one reference to it.
  def test_the_root_carries_the_empty_set_the_rest_reuse
    list = read(CAPTURED_LIST)
    root = list.entries.first
    plain = list.entries.find! { |entry| entry.name == "plain.txt" }

    assert_empty root.xattrs
    assert_empty plain.xattrs
    assert_same root.xattrs, plain.xattrs,
      "plain.txt should reuse set #0 rather than send an empty set again"
  end

  # A value of 40 bytes is not carried: the entry names its real length and the
  # digest that stands in for it, and the value itself waits for the request
  # round (`-X`'s later half, which stage X1 does not implement).
  def test_a_long_value_travels_as_its_digest
    list = read(CAPTURED_LIST)
    twin = list.entries.find! { |entry| entry.name == "twin1.txt" }

    assert_equal 1, twin.xattrs.size
    attribute = twin.xattrs.first
    assert_equal "user.big", attribute.name
    assert_equal 40, attribute.datum_length
    refute attribute.inline?, "a 40-byte value should not travel whole"
    assert_empty attribute.datum
    assert_equal Bytes.new(16) { |index| BIG_DIGEST[index * 2, 2].to_u8(16) },
      attribute.digest
  end

  # Twin files are one set: the second entry is a single reference to the first
  # one's, which is why the cache exists at all.
  def test_a_repeated_set_is_one_reference
    list = read(CAPTURED_LIST)
    twin = list.entries.find! { |entry| entry.name == "twin1.txt" }
    big = list.entries.find! { |entry| entry.name == "big.txt" }

    assert_same twin.xattrs, big.xattrs,
      "big.txt should reuse the set twin1.txt sent"
  end

  # A value short enough to travel arrives inline, with its name's length
  # counted including the trailing NUL.
  def test_a_short_value_travels_whole
    list = read(CAPTURED_LIST)
    small = list.entries.find! { |entry| entry.name == "small.txt" }

    assert_equal 1, small.xattrs.size
    attribute = small.xattrs.first
    assert_equal "user.small", attribute.name
    assert_equal 2, attribute.datum_length
    assert attribute.inline?
    assert_equal "xy", String.new(attribute.datum)
  end

  # A list that carries no attributes at all is a different block, not a
  # shorter one: with `-X` off nothing is written, and the entries end where
  # they always did.
  def test_a_list_without_the_option_carries_no_block
    list = OpenRsyncCrystalCore::FileList.read(wire_for(
      "1d20012e0078006b462b18f09f6c3138fd410000" \
      "9e20076269672e747874002800f09f6c3138" \
      "00"),
      OpenRsyncCrystalCore::FileList::Options.new(
        preserve_uids: false, preserve_gids: false,
        protocol: 31, safe_flist: true))

    assert_equal 2, list.entries.size
    assert_empty list.entries[1].xattrs
  end

  private def wire_for(hex : String) : OpenRsyncCrystalCore::Wire
    bytes = Bytes.new(hex.size // 2) { |index| hex[index * 2, 2].to_u8(16) }
    OpenRsyncCrystalCore::Wire.new(IO::Memory.new(bytes))
  end
end

# What a hostile peer can claim about an attribute block, and what this side
# does with each claim: a spec per bound, because every one of these is a
# length or an index that would otherwise be believed.
class XattrBoundTest < Minitest::Test
  private def wire(& : OpenRsyncCrystalCore::Wire -> Nil) : OpenRsyncCrystalCore::Wire
    io = IO::Memory.new
    yield OpenRsyncCrystalCore::Wire.new(io)
    OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice))
  end

  private def read(wire : OpenRsyncCrystalCore::Wire,
                   cache : OpenRsyncCrystalCore::Xattrs::Cache = OpenRsyncCrystalCore::Xattrs::Cache.new) : Array(OpenRsyncCrystalCore::Xattr)
    OpenRsyncCrystalCore::Xattrs.read(wire, cache)
  end

  # Writes the head of a literal set: the index that says "a set follows", the
  # count, and one attribute's two lengths.
  private def literal(& : OpenRsyncCrystalCore::Wire -> Nil) : OpenRsyncCrystalCore::Wire
    wire do |block_wire|
      block_wire.write_varint(0)
      yield block_wire
    end
  end

  # A set index is a reference into the sets already sent. One past the cache
  # is refused rather than clamped: clamping would apply the wrong attributes
  # to a file and leave the rest of the stream in step, which is worse than
  # stopping.
  def test_a_set_index_past_the_cache_is_refused
    cache = OpenRsyncCrystalCore::Xattrs::Cache.new
    cache.add([] of OpenRsyncCrystalCore::Xattr)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(wire(&.write_varint(2)), cache)
    end

    assert_includes error.message.to_s, "never sent"
    assert_equal 1, cache.size
  end

  def test_a_count_past_the_bound_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(literal do |block_wire|
        block_wire.write_varint(OpenRsyncCrystalCore::Xattrs::MAX_COUNT + 1)
      end)
    end

    assert_includes error.message.to_s, "extended-attribute count"
  end

  def test_a_name_length_past_the_bound_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(literal do |block_wire|
        block_wire.write_varint(1)
        block_wire.write_varint(OpenRsyncCrystalCore::Xattrs::MAX_NAME_LEN + 1)
      end)
    end

    assert_includes error.message.to_s, "name length"
  end

  def test_a_name_that_does_not_end_in_a_nul_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(literal do |block_wire|
        block_wire.write_varint(1)
        block_wire.write_varint(5)
        block_wire.write_varint(1)
        block_wire.write_bytes("userx".to_slice)
      end)
    end

    assert_includes error.message.to_s, "NUL byte"
  end

  def test_a_name_with_an_interior_nul_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(literal do |block_wire|
        block_wire.write_varint(1)
        block_wire.write_varint(6)
        block_wire.write_varint(1)
        block_wire.write_bytes("us\u0000er\u0000".to_slice)
      end)
    end

    assert_includes error.message.to_s, "NUL byte"
  end

  # A value length of 0x7fffffff must never reach an allocation. The block only
  # ever carries sixteen bytes for a value that long, so the reader has to
  # refuse the number rather than read the bytes that could follow: the stream
  # below ends right after the name, and the failure is the cap, not an EOF.
  def test_a_value_length_the_transfer_could_not_hold_is_refused_before_it_allocates
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(literal do |block_wire|
        block_wire.write_varint(1)
        block_wire.write_varint(9)
        block_wire.write_varint(0x7fffffff)
        block_wire.write_bytes("user.big\u0000".to_slice)
      end)
    end

    assert_includes error.message.to_s, "value length"
  end

  def test_a_value_one_byte_past_the_per_value_cap_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(literal do |block_wire|
        block_wire.write_varint(1)
        block_wire.write_varint(9)
        block_wire.write_varint(OpenRsyncCrystalCore::Xattrs::MAX_DATUM + 1)
      end)
    end

    assert_includes error.message.to_s, "value length"
  end

  # Eight MiB is the total one entry's set may describe, whether the values
  # travel or not: nine values of one MiB each are sixteen bytes apiece on the
  # wire and still more than a transfer will hold.
  def test_a_set_past_the_per_entry_byte_cap_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read(literal do |block_wire|
        block_wire.write_varint(9)
        9.times do
          block_wire.write_varint(9)
          block_wire.write_varint(OpenRsyncCrystalCore::Xattrs::MAX_DATUM)
          block_wire.write_bytes("user.big\u0000".to_slice)
          block_wire.write_bytes(Bytes.new(16))
        end
      end)
    end

    assert_includes error.message.to_s, "bytes of extended-attribute values"
  end

  # A set the sender builds is held to the same bounds, so this side never puts
  # a block on the wire its own reader would refuse.
  def test_a_set_this_side_sends_is_held_to_the_same_bounds
    io = IO::Memory.new
    encoder = OpenRsyncCrystalCore::Wire.new(io)
    oversized = [OpenRsyncCrystalCore::Xattr.described(
      "user.big", OpenRsyncCrystalCore::Xattrs::MAX_DATUM + 1, Bytes.new(16))]

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::Xattrs.write(encoder, oversized,
        OpenRsyncCrystalCore::Xattrs::Cache.new)
    end
    assert_includes error.message.to_s, "value is"
  end

  # And a set that fits round-trips, reference and all.
  def test_a_set_round_trips_and_repeats_as_one_reference
    big = OpenRsyncCrystalCore::Xattr.described("user.big", 40,
      Bytes.new(16, &.to_u8))
    small = OpenRsyncCrystalCore::Xattr.value("user.small", "xy".to_slice)
    io = IO::Memory.new
    encoder = OpenRsyncCrystalCore::Wire.new(io)
    cache = OpenRsyncCrystalCore::Xattrs::Cache.new
    OpenRsyncCrystalCore::Xattrs.write(encoder, [big, small], cache)
    OpenRsyncCrystalCore::Xattrs.write(encoder, [big, small], cache)
    OpenRsyncCrystalCore::Xattrs.write(encoder, [] of OpenRsyncCrystalCore::Xattr, cache)

    back = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice))
    read_cache = OpenRsyncCrystalCore::Xattrs::Cache.new
    first = OpenRsyncCrystalCore::Xattrs.read(back, read_cache)
    second = OpenRsyncCrystalCore::Xattrs.read(back, read_cache)
    third = OpenRsyncCrystalCore::Xattrs.read(back, read_cache)

    assert_equal [big, small], first
    assert_same first, second, "the repeated set should be one reference"
    assert_empty third
  end
end

# The namespaces a name may come from. A name without a prefix is refused
# outright, `rsync.%` is `--fake-super`'s and is dropped, and an access control
# list arriving under `-X` is refused rather than copied.
class XattrNamespaceTest < Minitest::Test
  private def wire(& : OpenRsyncCrystalCore::Wire -> Nil) : OpenRsyncCrystalCore::Wire
    io = IO::Memory.new
    yield OpenRsyncCrystalCore::Wire.new(io)
    OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice))
  end

  private def read(name : String, value : String = "v") : Array(OpenRsyncCrystalCore::Xattr)
    stream = wire do |block_wire|
      block_wire.write_varint(0)
      block_wire.write_varint(1)
      block_wire.write_varint(name.bytesize + 1)
      block_wire.write_varint(value.bytesize)
      block_wire.write_bytes(name.to_slice)
      block_wire.write_byte(0_u8)
      block_wire.write_bytes(value.to_slice)
    end

    OpenRsyncCrystalCore::Xattrs.read(stream, OpenRsyncCrystalCore::Xattrs::Cache.new)
  end

  def test_a_name_without_a_namespace_prefix_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { read("big") }
    assert_includes error.message.to_s, "namespace prefix"
  end

  def test_a_name_whose_prefix_is_only_a_dot_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { read(".big") }
    assert_includes error.message.to_s, "namespace prefix"
  end

  # `-XX` is not implemented, so the metadata it keeps in attributes is not
  # this side's to act on: it is read (the stream has to stay in step) and
  # dropped, not refused, because a peer that sends one is not offering
  # anything this port would copy through.
  def test_a_fake_super_name_is_dropped
    assert_empty read("rsync.%stat", "v")
  end

  def test_an_access_control_list_is_refused_under_the_attribute_option
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read("system.posix_acl_access", "v")
    end
    assert_includes error.message.to_s, "access control list"
  end

  # A non-root receiver writes and removes only in the namespace it owns, and
  # never takes a `system.*` name away, whatever its privilege.
  def test_an_unprivileged_receiver_touches_only_the_user_namespace
    policy = OpenRsyncCrystalCore::Xattrs::Policy.new

    assert policy.manages?("user.tag")
    refute policy.manages?("trusted.tag")
    refute policy.manages?("security.selinux")
    refute policy.manages?("system.posix_acl_access")
    refute policy.manages?("rsync.%stat")

    assert policy.removable?("user.tag")
    refute policy.removable?("system.posix_acl_access")
  end

  def test_a_superuser_receiver_may_set_the_other_namespaces_but_remove_no_system_name
    policy = OpenRsyncCrystalCore::Xattrs::Policy.new(root: true)

    assert policy.manages?("trusted.tag")
    assert policy.manages?("system.posix_acl_access")
    refute policy.manages?("rsync.%stat")

    assert policy.removable?("trusted.tag")
    refute policy.removable?("system.posix_acl_access")
    refute policy.removable?("rsync.%stat")
  end
end

# The block against a real file system: what a sender reads with
# `llistxattr`/`lgetxattr`, and what a receiver sets and removes.
class XattrFileSystemTest < Minitest::Test
  # A non-trivial POSIX access control list, which the kernel keeps in
  # `system.posix_acl_access` instead of folding into the mode: version 2, then
  # user-object, a named user, group-object, mask and other.
  ACL_HEX = "0200000001000600ffffffff02000400e8030000" \
            "04000600ffffffff10000400ffffffff" \
            "20000400ffffffff"

  private def hex_bytes(hex : String) : Bytes
    Bytes.new(hex.size // 2) { |index| hex[index * 2, 2].to_u8(16) }
  end

  private def with_file(&)
    path = File.join(Dir.tempdir, "openrsync-xattr-#{Random::Secure.hex(6)}")
    File.write(path, "data\n")
    begin
      yield path
    ensure
      File.delete(path) if File.exists?(path)
    end
  end

  # The sending walk reads a name's own attributes and sorts them by name, so
  # two files with the same set send the same bytes whatever order the kernel
  # listed them in.
  def test_the_sending_walk_reads_and_sorts_a_paths_attributes
    with_file do |path|
      spec_set_xattr(path, "user.b", "second")
      spec_set_xattr(path, "user.a", "first")

      attributes = OpenRsyncCrystalCore::Xattrs.collect(path)
      assert_equal ["user.a", "user.b"], attributes.map(&.name)
      assert_equal "first", String.new(attributes.first.datum)
      assert attributes.first.inline?
    end
  end

  def test_a_path_with_no_attributes_collects_as_the_empty_set
    with_file do |path|
      assert_empty OpenRsyncCrystalCore::Xattrs.collect(path)
    end
  end

  # An attributes-only update reaches the sink's own file through its path. The
  # names the sender did not send go, the `system.*` ones stay, and the set the
  # sender did describe lands.
  def test_applying_through_a_path_sets_the_sent_names_and_removes_the_rest
    with_file do |path|
      spec_set_xattr(path, "user.stale", "gone")
      spec_set_xattr(path, "system.posix_acl_access", hex_bytes(ACL_HEX))

      failures = OpenRsyncCrystalCore::Xattrs.apply_path(path,
        [OpenRsyncCrystalCore::Xattr.value("user.kept", "kept".to_slice)],
        OpenRsyncCrystalCore::Xattrs::Policy.new)

      assert_equal 0, failures
      attributes = spec_xattrs(path)
      assert_equal ["system.posix_acl_access", "user.kept"], attributes.keys.sort!
      assert_equal "kept", String.new(attributes["user.kept"])
    end
  end

  # The transferred-file path sets through the descriptor the bytes were
  # written through. A fresh temporary file has no extras to remove.
  def test_applying_through_a_descriptor_sets_the_sent_names
    with_file do |path|
      File.open(path, "r+") do |file|
        failures = OpenRsyncCrystalCore::Xattrs.apply_fd(file.fd,
          [OpenRsyncCrystalCore::Xattr.value("user.fresh", "v".to_slice)],
          OpenRsyncCrystalCore::Xattrs::Policy.new)
        assert_equal 0, failures
      end

      assert_equal "v", String.new(spec_xattrs(path)["user.fresh"])
    end
  end

  # An in-place or appended update keeps the destination's inode, so a name
  # the sender did not send is removed through the descriptor as well: the
  # sender's set is the whole answer (issue 100).
  def test_applying_through_a_descriptor_removes_the_names_the_sender_did_not_send
    with_file do |path|
      spec_set_xattr(path, "user.stale", "gone")
      File.open(path, "r+") do |file|
        failures = OpenRsyncCrystalCore::Xattrs.apply_fd(file.fd,
          [OpenRsyncCrystalCore::Xattr.value("user.fresh", "v".to_slice)],
          OpenRsyncCrystalCore::Xattrs::Policy.new)
        assert_equal 0, failures
      end

      assert_nil spec_xattr(path, "user.stale"),
        "a stale attribute survived on the existing inode"
      assert_equal "v", spec_xattr_text(path, "user.fresh")
    end
  end

  # A value that arrived as its digest and was never answered for is one this
  # side did not get: the name is left alone (removing it would undo the copy
  # the round was going to make) and the miss is counted, which is what rsync
  # reports as "Missing abbreviated xattr value".
  def test_a_value_that_arrived_as_a_digest_and_was_never_answered_is_counted
    with_file do |path|
      described = OpenRsyncCrystalCore::Xattr.described("user.big", 40,
        Digest::MD5.digest("A" * 40))

      failures = OpenRsyncCrystalCore::Xattrs.apply_path(path, [described],
        OpenRsyncCrystalCore::Xattrs::Policy.new)

      assert_equal 1, failures
      assert_nil spec_xattr(path, "user.big")
    end
  end

  # And when the path already holds the value the digest stands for, there is
  # nothing to apply and nothing to ask for: rsync's "value is already set when
  # identical", which is how an attributes-only update leaves a long value
  # alone.
  def test_a_digest_the_path_already_satisfies_is_left_in_place
    with_file do |path|
      spec_set_xattr(path, "user.big", "A" * 40)
      described = OpenRsyncCrystalCore::Xattr.described("user.big", 40,
        Digest::MD5.digest("A" * 40))

      failures = OpenRsyncCrystalCore::Xattrs.apply_path(path, [described],
        OpenRsyncCrystalCore::Xattrs::Policy.new)

      assert_equal 0, failures
      assert_equal "A" * 40, spec_xattr_text(path, "user.big")
    end
  end

  # A transferred file is a new inode, so a value the list could only describe
  # has to come from somewhere. The copy the destination already held is that
  # somewhere when it is the same value, which is what a delta over a file
  # whose long attributes did not change relies on: no value crosses the wire,
  # and the file still lands with its set.
  def test_applying_through_a_descriptor_copies_a_long_value_from_the_basis
    with_file do |path|
      spec_set_xattr(path, "user.big", "A" * 40)
      described = OpenRsyncCrystalCore::Xattr.described("user.big", 40,
        Digest::MD5.digest("A" * 40))

      fresh = "#{path}.fresh"
      begin
        File.write(fresh, "data\n")
        File.open(fresh, "r+") do |file|
          failures = OpenRsyncCrystalCore::Xattrs.apply_fd(file.fd, [described],
            OpenRsyncCrystalCore::Xattrs::Policy.new, path)
          assert_equal 0, failures
        end

        assert_equal "A" * 40, spec_xattr_text(fresh, "user.big")
      ensure
        File.delete(fresh) if File.exists?(fresh)
      end
    end
  end

  # A basis that holds a different value is no basis at all: the digest is
  # checked, not just the length, so a delta cannot dress a file with an
  # attribute the sender would have refused.
  def test_a_basis_holding_another_value_is_not_copied
    with_file do |path|
      spec_set_xattr(path, "user.big", "B" * 40)
      described = OpenRsyncCrystalCore::Xattr.described("user.big", 40,
        Digest::MD5.digest("A" * 40))

      fresh = "#{path}.fresh"
      begin
        File.write(fresh, "data\n")
        File.open(fresh, "r+") do |file|
          failures = OpenRsyncCrystalCore::Xattrs.apply_fd(file.fd, [described],
            OpenRsyncCrystalCore::Xattrs::Policy.new, path)
          assert_equal 1, failures
        end

        assert_nil spec_xattr(fresh, "user.big")
      ensure
        File.delete(fresh) if File.exists?(fresh)
      end
    end
  end

  def test_a_name_outside_the_namespace_this_side_may_write_is_dropped
    with_file do |path|
      failures = OpenRsyncCrystalCore::Xattrs.apply_path(path,
        [OpenRsyncCrystalCore::Xattr.value("trusted.tag", "v".to_slice)],
        OpenRsyncCrystalCore::Xattrs::Policy.new)

      assert_equal 0, failures
      assert_empty spec_xattrs(path)
    end
  end
end

# The request/answer round `-X` runs after the file list: the receiver names the
# values it could only be given by digest, and the sender answers them in the
# same message as its own flags.
#
# The layout is rsync's (`send_xattr_request()` in `xattrs.c`): a run of
# byte-reduced integers, each a 1-based position in the entry's sorted set
# relative to the one before it, ended by a single zero byte; an answer carries
# the position, the value's real length and the value itself between those.
class XattrRoundTest < Minitest::Test
  # A value long enough that the list carries its digest rather than the value.
  private def long(name : String, text : String) : OpenRsyncCrystalCore::Xattr
    OpenRsyncCrystalCore::Xattr.described(name, text.bytesize, Digest::MD5.digest(text))
  end

  private def short(name : String, text : String) : OpenRsyncCrystalCore::Xattr
    OpenRsyncCrystalCore::Xattr.value(name, text.to_slice)
  end

  # One value in an answer message, as the bytes the wire carries.
  private def bytes(text : String) : Bytes
    text.to_slice
  end

  # One pair of an answer message written by hand: the step, the length and the
  # value. A hostile answer has to be built this way, because this side's own
  # encoder refuses the answers its reader would.
  private def answer_pair(wire : OpenRsyncCrystalCore::Wire, step : Int32,
                          value : Bytes) : Nil
    wire.write_varint(step)
    wire.write_varint(value.size)
    wire.write_bytes(value)
  end

  private def wire(& : OpenRsyncCrystalCore::Wire -> Nil) : OpenRsyncCrystalCore::Wire
    io = IO::Memory.new
    yield OpenRsyncCrystalCore::Wire.new(io)
    OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice))
  end

  # A set with a long value, a short one and a second long one, so a position
  # can be checked against something that is not there and against something
  # that is but did not travel as a digest.
  private def mixed : Array(OpenRsyncCrystalCore::Xattr)
    [long("user.a", "A" * 40), short("user.b", "xy"), long("user.c", "C" * 33)]
  end

  # A set every one of whose values is abbreviated, which is what a list that
  # is all long values carries: the count a message may hold is then the only
  # thing that can refuse a fifth position.
  private def all_long(count : Int32 = 3) : Array(OpenRsyncCrystalCore::Xattr)
    (0...count).map { |index| long("user.v#{index}", "#{index}" * 40) }
  end

  # A request this side writes is one the other side reads back as the same
  # positions: two values, each named relative to the one before it.
  def test_a_request_round_trips
    stream = wire { |block_wire| OpenRsyncCrystalCore::Xattrs.write_request(block_wire, [1, 3]) }
    assert_equal [1, 3], OpenRsyncCrystalCore::Xattrs.read_request(stream, mixed)
  end

  # rsync's reader tolerates a negative step, so a position may go backwards
  # even though this side never writes one that way. A list that does is still
  # a list, and the values are still the ones it names.
  def test_a_request_may_step_backwards
    stream = wire do |block_wire|
      block_wire.write_varint(3)
      block_wire.write_varint(-2)
      block_wire.write_byte(0_u8)
    end

    assert_equal [3, 1], OpenRsyncCrystalCore::Xattrs.read_request(stream, mixed)
  end

  # A repeat that is not consecutive used to slip past the check for a step
  # of zero: +1, +1, -1 names position 1 twice. The reader tracks every
  # position it has seen, so the second naming is refused (issue 143).
  def test_a_request_that_names_a_position_twice_is_refused
    stream = wire do |block_wire|
      block_wire.write_varint(1)
      block_wire.write_varint(1)
      block_wire.write_varint(-1)
      block_wire.write_byte(0_u8)
    end

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Xattrs.read_request(stream, all_long)
    end
    assert_includes error.message.to_s, "twice"
  end

  # A message that names nothing is a single zero byte, which is what an item
  # whose values all fit in the list gets.
  def test_an_empty_request_is_one_zero_byte
    io = IO::Memory.new
    OpenRsyncCrystalCore::Xattrs.write_request(OpenRsyncCrystalCore::Wire.new(io), [] of Int32)

    assert_equal Bytes[0_u8], io.to_slice
  end

  def test_a_position_outside_the_set_is_refused
    stream = wire do |block_wire|
      block_wire.write_varint(4)
      block_wire.write_byte(0_u8)
    end

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Xattrs.read_request(stream, mixed)
    end
    assert_includes error.message.to_s, "outside the 3-name set"
  end

  # A value that fits in the list is not one the peer can ask for: it is
  # already there, and asking for it again is a peer that has lost the set.
  def test_a_position_holding_a_short_value_is_refused
    stream = wire do |block_wire|
      block_wire.write_varint(2)
      block_wire.write_byte(0_u8)
    end

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Xattrs.read_request(stream, mixed)
    end
    assert_includes error.message.to_s, "not listed by its digest"
  end

  # A peer that keeps naming positions would otherwise be read for as long as
  # it talks: with the terminator, a request may hold one entry per attribute
  # the set has and no more.
  def test_a_list_longer_than_the_set_can_fill_is_refused
    stream = wire do |block_wire|
      block_wire.write_varint(1)
      block_wire.write_varint(1)
      block_wire.write_varint(1)
      block_wire.write_varint(1)
      block_wire.write_byte(0_u8)
    end

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Xattrs.read_request(stream, all_long)
    end
    assert_includes error.message.to_s, "where the entry's set holds 3"
  end

  # The accumulator is a 32-bit integer, so a step that would push it past the
  # bottom is refused rather than wrapped into a position nobody named.
  def test_a_step_that_runs_the_accumulator_off_its_end_is_refused
    stream = wire do |block_wire|
      block_wire.write_varint(Int32::MIN)
      block_wire.write_varint(-1)
      block_wire.write_byte(0_u8)
    end

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Xattrs.read_request(stream, mixed)
    end
    assert_includes error.message.to_s, "extended-attribute position"
  end

  # An answer replaces the digest with the value that answered it, and the
  # value is what the set goes on to apply.
  def test_an_answer_replaces_the_digest_with_its_value
    stream = wire do |block_wire|
      OpenRsyncCrystalCore::Xattrs.write_answer(block_wire, [{1, bytes("A" * 40)}, {3, bytes("C" * 33)}])
    end

    answer = OpenRsyncCrystalCore::Xattrs.read_answer(stream, mixed)
    assert_equal 2, answer.values
    assert_equal ["user.a", "user.b", "user.c"], answer.items.map(&.name)
    assert answer.items[0].inline?
    assert_equal "A" * 40, String.new(answer.items[0].datum)
    assert_equal 40, answer.items[0].datum_length
    assert_equal "xy", String.new(answer.items[1].datum), "a value that travelled is untouched"
    assert_equal "C" * 33, String.new(answer.items[2].datum)
  end

  # The answer rewrites the set in place, as rsync's `recv_xattr_request()`
  # does: a second entry that shares the same cached set sees the resolved
  # value and does not ask the sender for it again (issue 152).
  def test_an_answer_rewrites_the_shared_set_in_place
    items = mixed
    stream = wire { |block_wire| OpenRsyncCrystalCore::Xattrs.write_answer(block_wire, [{1, bytes("A" * 40)}]) }
    answer = OpenRsyncCrystalCore::Xattrs.read_answer(stream, items)

    assert items[0].inline?, "the shared set was not resolved in place"
    assert_equal "A" * 40, String.new(items[0].datum)
    assert_same items[0], answer.items[0]
  end

  # The length the answer carries is the value's real one and may differ from
  # the one the list described: the source can have changed since the walk.
  def test_an_answered_length_replaces_the_listed_one
    stream = wire { |block_wire| OpenRsyncCrystalCore::Xattrs.write_answer(block_wire, [{1, bytes("shorter")}]) }

    answer = OpenRsyncCrystalCore::Xattrs.read_answer(stream, mixed)
    assert_equal 7, answer.items[0].datum_length
    assert_equal "shorter", String.new(answer.items[0].datum)
  end

  # An empty value is a value: a name the list described by forty bytes of
  # digest can honestly be answered with nothing at all.
  def test_a_zero_length_answer_is_a_value
    stream = wire { |block_wire| OpenRsyncCrystalCore::Xattrs.write_answer(block_wire, [{1, Bytes.empty}]) }

    answer = OpenRsyncCrystalCore::Xattrs.read_answer(stream, mixed)
    assert_equal 1, answer.values
    assert answer.items[0].inline?
    assert_equal 0, answer.items[0].datum_length
    assert_empty answer.items[0].datum
  end

  # The same non-consecutive repeat in an answer is refused before it can
  # replace a value a second time (issue 143).
  def test_an_answer_that_names_a_position_twice_is_refused
    stream = wire do |block_wire|
      answer_pair(block_wire, 1, bytes("A" * 40))
      answer_pair(block_wire, 1, bytes("B" * 40))
      answer_pair(block_wire, -1, bytes("C" * 40))
      block_wire.write_byte(0_u8)
    end

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Xattrs.read_answer(stream, all_long)
    end
    assert_includes error.message.to_s, "twice"
  end

  def test_an_answered_position_outside_the_set_is_refused
    # The first answer is a position the set holds; the second steps past it.
    stream = wire do |block_wire|
      OpenRsyncCrystalCore::Xattrs.write_answer(block_wire,
        [{1, Bytes.empty}, {4, Bytes.empty}])
    end

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Xattrs.read_answer(stream, mixed)
    end
    assert_includes error.message.to_s, "outside the 3-name set"
  end

  # An answer for a value the list carried whole is an answer to a question
  # nobody asked, and a second answer for the same position is the same thing.
  def test_an_answer_for_a_value_that_travelled_whole_is_refused
    stream = wire { |block_wire| OpenRsyncCrystalCore::Xattrs.write_answer(block_wire, [{2, bytes("no")}]) }

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Xattrs.read_answer(stream, mixed)
    end
    assert_includes error.message.to_s, "not listed by its digest"
  end

  def test_an_answer_longer_than_the_set_can_fill_is_refused
    stream = wire do |block_wire|
      OpenRsyncCrystalCore::Xattrs.write_answer(block_wire, [
        {1, Bytes.empty}, {2, Bytes.empty}, {3, Bytes.empty}, {4, Bytes.empty},
      ])
    end

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Xattrs.read_answer(stream, all_long)
    end
    assert_includes error.message.to_s, "where the entry's set holds 3"
  end

  # The fetched length is bounded before anything is allocated for it, the same
  # way a value in the list is.
  def test_an_answered_value_past_the_per_value_cap_is_refused
    stream = wire do |block_wire|
      block_wire.write_varint(1)
      block_wire.write_varint(OpenRsyncCrystalCore::Xattrs::MAX_DATUM + 1)
    end

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Xattrs.read_answer(stream, mixed)
    end
    assert_includes error.message.to_s, "value length"
  end

  # And the set's own cap holds across the answer: the lengths the answer
  # carries are the ones that count, so a set of small digests can be answered
  # into something larger than a transfer will hold.
  def test_an_answer_past_the_per_set_cap_is_refused
    items = all_long(9)
    huge = Bytes.new(OpenRsyncCrystalCore::Xattrs::MAX_DATUM) { 0x41_u8 }
    # Written by hand, because this side's own encoder refuses what it would
    # not accept: the cap is there for a peer whose writer has none.
    stream = wire do |block_wire|
      9.times { answer_pair(block_wire, 1, huge) }
      block_wire.write_byte(0_u8)
    end

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::Xattrs.read_answer(stream, items)
    end
    assert_includes error.message.to_s, "bytes of extended-attribute values"
  end

  # A sender is held to the caps its own reader applies, so it never writes an
  # answer the peer would refuse.
  def test_an_answer_this_side_writes_is_held_to_the_same_bounds
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::Xattrs.write_answer(wire,
        [{1, Bytes.new(OpenRsyncCrystalCore::Xattrs::MAX_DATUM + 1)}])
    end
    assert_includes error.message.to_s, "value is"
  end

  # The positions this side asks for are the digests the sink does not already
  # hold, and only for names it may write.
  def test_the_positions_wanted_are_the_values_the_sink_lacks
    sent = mixed
    held = [long("user.a", "A" * 40), short("user.b", "xy"), long("user.c", "D" * 33)]

    assert_equal [3], OpenRsyncCrystalCore::Xattrs.wanted(sent, held,
      OpenRsyncCrystalCore::Xattrs::Policy.new)
  end

  # A name the sink already answers for is not asked for at all, which is what
  # makes a delta over a file whose long attributes did not change cost nothing.
  def test_a_value_the_sink_already_holds_is_not_wanted
    sent = mixed
    held = [long("user.a", "A" * 40), short("user.b", "xy"), long("user.c", "C" * 33)]

    assert_empty OpenRsyncCrystalCore::Xattrs.wanted(sent, held,
      OpenRsyncCrystalCore::Xattrs::Policy.new)
  end

  # A name this side may not write is never fetched: applying it would be
  # refused anyway, so the bytes would be paid for and thrown away.
  def test_a_name_this_side_may_not_write_is_not_wanted
    sent = [long("trusted.big", "A" * 40)]

    assert_empty OpenRsyncCrystalCore::Xattrs.wanted(sent, [] of OpenRsyncCrystalCore::Xattr,
      OpenRsyncCrystalCore::Xattrs::Policy.new)
    assert_equal [1], OpenRsyncCrystalCore::Xattrs.wanted(sent,
      [] of OpenRsyncCrystalCore::Xattr,
      OpenRsyncCrystalCore::Xattrs::Policy.new(root: true))
  end

  # Two descriptions of one value are the same value, and `-i` reads the same
  # comparison: a digest that stands for the bytes the sink holds is not a
  # change.
  def test_a_digest_and_the_value_it_stands_for_are_the_same_attribute
    text = "A" * 40
    described = long("user.a", text)
    whole = OpenRsyncCrystalCore::Xattr.value("user.a", text.to_slice)

    assert described.same?(whole)
    assert whole.same?(described)
    refute described == whole, "the structures are still different, the values are not"
    assert OpenRsyncCrystalCore::Xattrs.holds?([whole], described)
    refute described.same?(long("user.a", "B" * 40))
    refute described.same?(OpenRsyncCrystalCore::Xattr.value("user.a", text.to_slice[0, 39]))
  end
end
