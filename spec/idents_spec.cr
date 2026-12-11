require "./spec_helper"
require "system/user"
require "system/group"

class IdentsTest < Minitest::Test
  # `find_by?` keeps a minimal container, where the running id has no entry in
  # the user or group database, from turning a lookup into an error; the test
  # that needs the name then skips instead of failing.
  private def me : System::User?
    System::User.find_by?(id: LibC.getuid.to_s)
  end

  # The group the running user belongs to comes from its passwd entry, since
  # Crystal binds no `getgid()`. A host that cannot answer yields nil and the
  # caller skips rather than failing.
  private def my_gid : UInt32?
    me.try(&.group_id).try(&.to_u32?)
  end

  private def my_group : System::Group?
    gid = my_gid
    return unless gid

    System::Group.find_by?(id: gid.to_s)
  end

  private def options(preserve_uids : Bool = true,
                      preserve_gids : Bool = true,
                      numeric_ids : OpenRsyncCrystalCore::NidsMode = OpenRsyncCrystalCore::NidsMode::Off)
    OpenRsyncCrystalCore::FileList::Options.new(
      preserve_uids: preserve_uids,
      preserve_gids: preserve_gids,
      numeric_ids: numeric_ids,
    )
  end

  def test_collect_names_every_id_once_and_never_root
    user = me
    skip "no user entry for the current id" unless user

    entries = [
      entry("a", uid: 0_u32, gid: 0_u32),
      entry("b", uid: LibC.getuid, gid: 0_u32),
      entry("c", uid: LibC.getuid, gid: 0_u32),
    ]

    uids = OpenRsyncCrystalCore::Idents.collect(entries)
    assert_equal [LibC.getuid], uids.map(&.id)
    assert_equal [user.username], uids.map(&.name)
  end

  def test_collect_leaves_out_an_id_with_no_name
    # Ids no host is likely to own resolve to nothing, so the peer keeps the
    # number it was given instead of being handed a name.
    uids = OpenRsyncCrystalCore::Idents.collect([entry("a", uid: 4_294_967_294_u32)])
    assert_empty uids
  end

  def test_collect_names_groups_from_the_group_database
    group = my_group
    gid = my_gid
    skip "no group for the current id" unless group && gid

    gids = OpenRsyncCrystalCore::Idents.collect([entry("a", gid: gid)], is_gid: true)
    assert_equal [group.name], gids.map(&.name)
  end

  def test_assign_maps_a_known_name_to_the_local_id
    user = me
    skip "no user entry for the current id" unless user

    entries = [entry("a", uid: 12_345_u32), entry("b", uid: 0_u32)]
    idents = [OpenRsyncCrystalCore::FileList::Ident.new(12_345_u32, user.username)]

    OpenRsyncCrystalCore::Idents.assign(entries, idents)

    assert_equal LibC.getuid, entries[0].uid
    assert_equal 0_u32, entries[1].uid
  end

  def test_assign_keeps_a_number_whose_name_the_host_does_not_know
    entries = [entry("a", uid: 12_345_u32)]
    idents = [OpenRsyncCrystalCore::FileList::Ident.new(12_345_u32, "no-such-user-openrsync")]

    OpenRsyncCrystalCore::Idents.assign(entries, idents)

    assert_equal 12_345_u32, entries[0].uid
  end

  def test_assign_keeps_a_number_that_came_without_a_name
    entries = [entry("a", uid: 12_345_u32)]
    idents = [OpenRsyncCrystalCore::FileList::Ident.new(12_345_u32, "")]

    OpenRsyncCrystalCore::Idents.assign(entries, idents)

    assert_equal 12_345_u32, entries[0].uid
  end

  def test_the_id_lists_survive_the_wire_and_remap_the_entries
    skip "no user entry for the current id" unless me

    list = OpenRsyncCrystalCore::FileList.new([
      entry("a", uid: LibC.getuid, gid: LibC.getuid),
      entry("b", uid: LibC.getuid, gid: LibC.getuid),
    ])
    list.resolve_idents(options)
    refute_empty list.uids

    io = IO::Memory.new
    list.write(OpenRsyncCrystalCore::Wire.new(io), options)
    io.rewind

    received = OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io), options)
    assert_equal list.uids, received.uids
    received.assign_idents(options)

    received.entries.each { |file| assert_equal LibC.getuid, file.uid }
  end

  def test_numeric_ids_sends_no_list_and_remaps_nothing
    list = OpenRsyncCrystalCore::FileList.new([entry("a", uid: 12_345_u32)])
    list.resolve_idents(options(numeric_ids: OpenRsyncCrystalCore::NidsMode::Full))
    assert_empty list.uids

    io = IO::Memory.new
    list.write(OpenRsyncCrystalCore::Wire.new(io), options(numeric_ids: OpenRsyncCrystalCore::NidsMode::Full))
    io.rewind

    received = OpenRsyncCrystalCore::FileList.read(
      OpenRsyncCrystalCore::Wire.new(io),
      options(numeric_ids: OpenRsyncCrystalCore::NidsMode::Full))
    assert_empty received.uids
    received.assign_idents(options(numeric_ids: OpenRsyncCrystalCore::NidsMode::Full))
    assert_equal 12_345_u32, received.entries[0].uid
  end

  def test_stealth_numeric_ids_are_not_remapped_either
    list = OpenRsyncCrystalCore::FileList.new([entry("a", uid: 12_345_u32)])
    list.resolve_idents(options(numeric_ids: OpenRsyncCrystalCore::NidsMode::Stealth))

    io = IO::Memory.new
    list.write(OpenRsyncCrystalCore::Wire.new(io), options(numeric_ids: OpenRsyncCrystalCore::NidsMode::Stealth))
    io.rewind

    received = OpenRsyncCrystalCore::FileList.read(
      OpenRsyncCrystalCore::Wire.new(io),
      options(numeric_ids: OpenRsyncCrystalCore::NidsMode::Stealth))
    assert_empty received.uids
    received.assign_idents(options(numeric_ids: OpenRsyncCrystalCore::NidsMode::Stealth))
    assert_equal 12_345_u32, received.entries[0].uid
  end

  def test_an_owner_that_is_not_preserved_has_no_list
    list = OpenRsyncCrystalCore::FileList.new([entry("a", uid: LibC.getuid)])
    list.resolve_idents(options(preserve_uids: false))
    assert_empty list.uids
  end

  def test_a_shared_acl_is_remapped_once_not_twice
    acl = OpenRsyncCrystalCore::Acl.new(names: [
      OpenRsyncCrystalCore::Acl::Named.new(1001_u32, 4_u8, true),
    ])
    first = entry("a", uid: 2001_u32)
    first.access_acl = acl
    second = entry("b", uid: 2002_u32)
    second.access_acl = acl

    OpenRsyncCrystalCore::Idents.assign([first, second], [
      OpenRsyncCrystalCore::FileList::Ident.new(1001_u32, "root"),
      OpenRsyncCrystalCore::FileList::Ident.new(2001_u32, "root"),
      OpenRsyncCrystalCore::FileList::Ident.new(2002_u32, "root"),
    ], acls: true)

    assert_equal 0_u32, acl.names[0].id
    assert_equal 0_u32, first.uid
    assert_equal 0_u32, second.uid
  end

  def test_an_acl_id_with_no_listed_name_keeps_its_number
    acl = OpenRsyncCrystalCore::Acl.new(names: [
      OpenRsyncCrystalCore::Acl::Named.new(4242_u32, 4_u8, true),
    ])
    entry = entry("a", uid: 1001_u32)
    entry.access_acl = acl

    OpenRsyncCrystalCore::Idents.assign([entry], [
      OpenRsyncCrystalCore::FileList::Ident.new(1001_u32, "root"),
    ], acls: true)

    assert_equal 4242_u32, acl.names[0].id
  end

  def test_collect_skips_acl_ids_of_the_other_kind
    user = me
    skip "no user entry for the current id" unless user

    acl = OpenRsyncCrystalCore::Acl.new(names: [
      OpenRsyncCrystalCore::Acl::Named.new(LibC.getuid, 4_u8, true),
      OpenRsyncCrystalCore::Acl::Named.new(LibC.getuid, 4_u8, false),
    ])
    entry = entry("a", uid: 0_u32, gid: 0_u32)
    entry.access_acl = acl

    assert_equal [LibC.getuid],
      OpenRsyncCrystalCore::Idents.collect([entry], acls: true).map(&.id)
    assert_empty OpenRsyncCrystalCore::Idents.collect([entry])
  end

  def test_resolve_name_refuses_a_name_the_wire_cannot_carry
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::Idents.resolve_name("a" * 256)
    end
    assert_includes error.message.to_s, "too long"
    assert_nil OpenRsyncCrystalCore::Idents.resolve_name("no-such-user-openrsync")
  end

  def test_name_of_an_unknown_id_is_nil
    assert_nil OpenRsyncCrystalCore::Idents.name_of(4_294_967_294_u32)
    assert_nil OpenRsyncCrystalCore::Idents.name_of(4_294_967_294_u32, is_gid: true)
  end

  private def entry(name : String, uid : UInt32 = 0_u32, gid : UInt32 = 0_u32) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(name, size: 1_i64, mode: 0o100644_u32, uid: uid, gid: gid)
  end
end
