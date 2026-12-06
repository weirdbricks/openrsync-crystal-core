require "./spec_helper"

class HardLinksTest < Minitest::Test
  include OpenRsyncCrystalCore

  def test_a_group_hands_every_other_name_to_its_first
    links = build(entry("a.txt", 7, 11), entry("b.txt", 7, 11), entry("c.txt", 7, 11))

    assert_equal({"b.txt" => "a.txt", "c.txt" => "a.txt"}, links.followers)
    refute links.follows?("a.txt")
    assert links.follows?("b.txt")
  end

  def test_names_of_different_inodes_stand_alone
    links = build(entry("a.txt", 7, 11), entry("b.txt", 7, 12), entry("c.txt", 8, 11))

    assert_empty links.followers
  end

  def test_a_group_of_one_has_no_follower
    assert_empty build(entry("a.txt", 7, 11)).followers
  end

  # A peer that says nothing about grouping sends zeros, which group nothing:
  # every name is its own file.
  def test_a_pair_of_zeros_groups_nothing
    assert_empty build(entry("a.txt", 0, 0), entry("b.txt", 0, 0)).followers
  end

  # Only regular files carry an identity at this protocol, and a directory
  # that did carry one would still not be a link target.
  def test_only_regular_files_join_a_group
    links = build(entry("a.txt", 7, 11),
      entry("dir", 7, 11, mode: FileEntry::FORMAT_DIR),
      entry("link", 7, 11, mode: FileEntry::FORMAT_LINK))

    assert_empty links.followers
  end

  # The leader is the first name of the group in the order the list was
  # sorted into, so the same group leads with the same file on every run.
  def test_the_leader_is_the_first_name_of_the_sorted_group
    list = FileList.new([entry("zzz.txt", 7, 11), entry("aaa.txt", 7, 11)])
    list.sort_by_name!

    assert_equal({"zzz.txt" => "aaa.txt"}, HardLinks.build(list).followers)
  end

  private def build(*entries : FileEntry) : HardLinks
    HardLinks.build(FileList.new(entries.to_a))
  end

  private def entry(name : String, device : Int64, inode : Int64,
                    mode : UInt32 = FileEntry::FORMAT_FILE) : FileEntry
    FileEntry.new(name, device: device, inode: inode, mode: mode)
  end
end
