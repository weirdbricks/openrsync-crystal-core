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

  # A directory is no link target, so it never joins a group, whatever identity
  # it carries.
  def test_a_directory_never_joins_a_group
    links = build(entry("a.txt", 7, 11),
      entry("dir", 7, 11, mode: FileEntry::FORMAT_DIR))

    assert_empty links.followers
  end

  # A symlink and a fifo with a shared identity are a group like a regular
  # file's (issue 175: stock links them from protocol 28). A group that holds
  # one of them is led by its first name, not by the receiver's election.
  def test_links_and_specials_group_and_lead_with_their_first_name
    links = build(entry("a.txt", 7, 11, mode: FileEntry::FORMAT_LINK),
      entry("b.txt", 7, 11, mode: FileEntry::FORMAT_LINK),
      entry("p", 7, 22, mode: FileEntry::FORMAT_FIFO),
      entry("q", 7, 22, mode: FileEntry::FORMAT_FIFO))

    assert_equal({"b.txt" => "a.txt", "q" => "p"}, links.followers)
    elected = links.elect({} of String => String) { |_members| "b.txt" }
    assert_equal({"b.txt" => "a.txt", "q" => "p"}, elected.followers)
  end

  # From protocol 30 a stock sender may name a later name of the group as its
  # leader (the group is written in its own order). The receiver leads a link
  # group with the first name of the list all the same.
  def test_a_link_group_leads_with_its_first_name_not_the_named_one
    follower = entry("a.txt", 0, 0, mode: FileEntry::FORMAT_LINK)
    follower.hard_link_leader = "b.txt"
    named = entry("b.txt", 0, 0, mode: FileEntry::FORMAT_LINK)
    named.hard_linked = true

    links = build(follower, named)

    assert_equal({"b.txt" => "a.txt"}, links.elect({} of String => String) { nil }.followers)
  end

  # The leader is the first name of the group in the order the list was
  # sorted into, so the same group leads with the same file on every run.
  def test_the_leader_is_the_first_name_of_the_sorted_group
    list = FileList.new([entry("zzz.txt", 7, 11), entry("aaa.txt", 7, 11)])
    list.sort_by_name!

    assert_equal({"zzz.txt" => "aaa.txt"}, HardLinks.build(list).followers)
  end

  # From protocol 30 the list names each follower's leader directly, so the
  # groups come from the names the reader resolved rather than from any
  # device or inode the entries still carry.
  def test_a_named_leader_groups_without_an_identity
    follower = entry("b.txt", 0, 0)
    follower.hard_link_leader = "a.txt"

    links = build(entry("a.txt", 0, 0), follower)

    assert_equal({"b.txt" => "a.txt"}, links.followers)
    assert links.follows?("b.txt")
    refute links.follows?("a.txt")
  end

  # A follower naming itself as its leader is no follower at all: linking a
  # name to itself would unlink the leader's own path first.
  def test_a_name_that_names_itself_as_leader_stands_alone
    named = entry("a.txt", 0, 0)
    named.hard_link_leader = "a.txt"

    assert_empty build(named).followers
  end

  # A name repeated on the list is never its own follower either, even when
  # the repeat shares the group its first copy leads.
  def test_a_repeat_never_follows_itself
    links = build(entry("a.txt", 7, 11), entry("a.txt", 7, 11), entry("b.txt", 7, 11))

    assert_equal({"b.txt" => "a.txt"}, links.followers)
    refute links.follows?("a.txt")
  end

  # Two groups in one list lead independently: each group's first name takes
  # its own followers and no other group's.
  def test_two_groups_lead_independently
    links = build(
      entry("a.txt", 7, 11), entry("b.txt", 7, 11),
      entry("x.txt", 7, 22), entry("y.txt", 7, 22),
    )

    assert_equal({"b.txt" => "a.txt", "y.txt" => "x.txt"}, links.followers)
  end

  # The receiver elects the leader (issue 58): the block's answer leads, the
  # group's other names follow it, and the choice is remembered by group so a
  # later chunk's members follow it too.
  def test_an_elected_leader_takes_the_other_names
    links = build(entry("a.txt", 7, 11), entry("b.txt", 7, 11), entry("c.txt", 7, 11))
    chosen = {} of String => String
    elected = links.elect(chosen, &.last.name)

    assert_equal({"a.txt" => "c.txt", "b.txt" => "c.txt"}, elected.followers)
    assert_equal({"a.txt" => "c.txt"}, chosen)
    # Asked again, the group keeps its leader without asking.
    again = links.elect(chosen) { |_members| "a.txt" }
    assert_equal({"a.txt" => "c.txt", "b.txt" => "c.txt"}, again.followers)
  end

  def test_a_group_nobody_leads_has_no_followers
    links = build(entry("a.txt", 7, 11), entry("b.txt", 7, 11))

    assert_empty links.elect({} of String => String) { |_members| nil }.followers
  end

  private def build(*entries : FileEntry) : HardLinks
    HardLinks.build(FileList.new(entries.to_a))
  end

  private def entry(name : String, device : Int64, inode : Int64,
                    mode : UInt32 = FileEntry::FORMAT_FILE) : FileEntry
    FileEntry.new(name, device: device, inode: inode, mode: mode)
  end
end
