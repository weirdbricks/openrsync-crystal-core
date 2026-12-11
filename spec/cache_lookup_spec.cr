require "./spec_helper"

# The `-X` and `-A` block caches answer a repeated set or ACL with the
# position it first appeared at: a hash beside the ordered array finds it in
# one lookup, and the array keeps the numbering both sides share. These specs
# pin that numbering — including for sets built anew per entry, which is the
# per-file case the lookup exists for — so the wire cannot drift while the
# scan goes away.
class CacheLookupTest < Minitest::Test
  private def xattr_set(tag : String) : Array(OpenRsyncCrystalCore::Xattr)
    [OpenRsyncCrystalCore::Xattr.value("user.tag", tag.to_slice)]
  end

  private def acl_for(id : UInt32) : OpenRsyncCrystalCore::Acl
    OpenRsyncCrystalCore::Acl.new(
      names: [OpenRsyncCrystalCore::Acl::Named.new(id, 7_u8, true)])
  end

  # Many distinct attribute sets, each rebuilt from scratch, then the first
  # few again: every repeat must come back as the reference its first
  # appearance earned, in first-appearance order, and the cache must hold
  # exactly the distinct sets.
  def test_xattr_sets_repeat_by_first_appearance
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    cache = OpenRsyncCrystalCore::Xattrs::Cache.new

    200.times do |i|
      OpenRsyncCrystalCore::Xattrs.write(wire, xattr_set("tag#{i}"), cache)
    end
    200.times do |i|
      OpenRsyncCrystalCore::Xattrs.write(wire, xattr_set("tag#{i}"), cache)
    end

    assert_equal 200, cache.size

    back = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice))
    read_cache = OpenRsyncCrystalCore::Xattrs::Cache.new
    first_round = Array.new(200) { OpenRsyncCrystalCore::Xattrs.read(back, read_cache) }
    second_round = Array.new(200) { OpenRsyncCrystalCore::Xattrs.read(back, read_cache) }

    assert_equal 200, read_cache.size
    200.times do |i|
      assert_equal xattr_set("tag#{i}"), first_round[i]
      assert_same first_round[i], second_round[i],
        "set #{i} was not answered as its first appearance"
    end
  end

  # The empty set is a set like any other: it joins once and repeats as
  # index one, which is easy to get backwards now that a miss and a hit at
  # position zero are both falsy-looking numbers.
  def test_the_empty_xattr_set_repeats_at_the_first_position
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    cache = OpenRsyncCrystalCore::Xattrs::Cache.new
    empty = [] of OpenRsyncCrystalCore::Xattr

    OpenRsyncCrystalCore::Xattrs.write(wire, empty, cache)
    OpenRsyncCrystalCore::Xattrs.write(wire, empty, cache)

    assert_equal 1, cache.size
    assert_equal 0, cache.index_of(empty)

    back = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice))
    read_cache = OpenRsyncCrystalCore::Xattrs::Cache.new
    assert_empty OpenRsyncCrystalCore::Xattrs.read(back, read_cache)
    assert_empty OpenRsyncCrystalCore::Xattrs.read(back, read_cache)
    assert_equal 1, read_cache.size
  end

  # A set joined twice takes two positions — a reader mirrors whatever
  # literals arrived, duplicates included, so a later reference lands where
  # the sender put it — while the lookup keeps answering with the first
  # position, which is what an encoder already reusing a set writes.
  def test_a_set_joined_twice_keeps_two_positions_and_its_first_lookup
    cache = OpenRsyncCrystalCore::Xattrs::Cache.new
    first = xattr_set("one")
    second = xattr_set("two")

    cache.add(first)
    cache.add(second)
    cache.add(xattr_set("one"))

    assert_equal 3, cache.size
    assert_equal 0, cache.index_of(first)
    assert_equal 1, cache.index_of(second)
    assert_same first, cache[0]
    assert_equal first, cache[2]
  end

  # The same numbering for access control lists, again with each ACL built
  # anew so the lookup cannot lean on object identity.
  def test_acls_repeat_by_first_appearance
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    cache = OpenRsyncCrystalCore::Acls::Cache.new

    200.times do |i|
      OpenRsyncCrystalCore::Acls.write(wire, acl_for(i.to_u32), cache)
    end
    200.times do |i|
      OpenRsyncCrystalCore::Acls.write(wire, acl_for(i.to_u32), cache)
    end

    assert_equal 200, cache.size

    back = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice))
    read_cache = OpenRsyncCrystalCore::Acls::Cache.new
    first_round = Array.new(200) { OpenRsyncCrystalCore::Acls.read(back, read_cache) }
    second_round = Array.new(200) { OpenRsyncCrystalCore::Acls.read(back, read_cache) }

    assert_equal 200, read_cache.size
    200.times do |i|
      assert_equal acl_for(i.to_u32), first_round[i]
      assert_same first_round[i], second_round[i],
        "ACL #{i} was not answered as its first appearance"
    end
  end

  def test_the_empty_acl_repeats_at_the_first_position
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    cache = OpenRsyncCrystalCore::Acls::Cache.new

    OpenRsyncCrystalCore::Acls.write(wire, OpenRsyncCrystalCore::Acl.new, cache)
    OpenRsyncCrystalCore::Acls.write(wire, OpenRsyncCrystalCore::Acl.new, cache)

    assert_equal 1, cache.size
    assert_equal 0, cache.index_of(OpenRsyncCrystalCore::Acl.new)

    back = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice))
    read_cache = OpenRsyncCrystalCore::Acls::Cache.new
    assert OpenRsyncCrystalCore::Acls.read(back, read_cache).empty?
    assert OpenRsyncCrystalCore::Acls.read(back, read_cache).empty?
    assert_equal 1, read_cache.size
  end

  def test_an_acl_joined_twice_keeps_two_positions_and_its_first_lookup
    cache = OpenRsyncCrystalCore::Acls::Cache.new
    first = acl_for(1_u32)
    second = acl_for(2_u32)

    cache.add(first)
    cache.add(second)
    cache.add(acl_for(1_u32))

    assert_equal 3, cache.size
    assert_equal 0, cache.index_of(first)
    assert_equal 1, cache.index_of(second)
    assert_same first, cache[0]
    assert_equal first, cache[2]
  end
end
