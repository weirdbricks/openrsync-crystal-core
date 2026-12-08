require "./spec_helper"
require "file_utils"

class FileIdentityTest < Minitest::Test
  include OpenRsyncCrystalCore

  @root : String = ""

  def setup
    root = File.join(Dir.tempdir, "openrsync-identity-#{Random::Secure.hex(6)}")
    @root = root
    Dir.mkdir_p(root)
  end

  def teardown
    FileUtils.rm_rf(@root)
  end

  def test_hard_links_share_their_identity
    first = File.join(@root, "one.txt")
    second = File.join(@root, "two.txt")
    File.write(first, "same\n")
    File.link(first, second)

    assert_equal FileIdentity.of(first), FileIdentity.of(second)
  end

  def test_separate_files_have_separate_inodes
    first = File.join(@root, "one.txt")
    second = File.join(@root, "two.txt")
    File.write(first, "one\n")
    File.write(second, "two\n")

    one_device, one_inode = FileIdentity.of(first)
    two_device, two_inode = FileIdentity.of(second)

    assert_equal one_device, two_device
    refute_equal one_inode, two_inode
  end

  # The identity is the one of the link itself, as `lstat()` gives it: a
  # symlink is not the file it points at.
  def test_a_symlink_reports_its_own_inode
    target = File.join(@root, "target.txt")
    link = File.join(@root, "link.txt")
    File.write(target, "target\n")
    File.symlink(target, link)

    refute_equal FileIdentity.of(target), FileIdentity.of(link)
  end

  def test_a_missing_path_is_an_error
    error = assert_raises(File::Error) { FileIdentity.of(File.join(@root, "gone")) }
    assert_includes error.message.to_s, "ENOENT"
  end

  # A walk that follows links describes the target, so it asks for the
  # target's identity.
  def test_following_a_link_reports_the_target
    target = File.join(@root, "target.txt")
    File.write(target, "target\n")
    link = File.join(@root, "link.txt")
    File.symlink("target.txt", link)

    assert_equal OpenRsyncCrystalCore::FileIdentity.of(target),
      OpenRsyncCrystalCore::FileIdentity.of(link, follow: true)
    refute_equal OpenRsyncCrystalCore::FileIdentity.of(target),
      OpenRsyncCrystalCore::FileIdentity.of(link)
  end

  def test_a_fresh_file_has_one_link
    path = File.join(@root, "one.txt")
    File.write(path, "one\n")

    assert_equal 1, FileIdentity.links(path)
  end

  def test_both_names_of_a_hard_link_report_two_links
    first = File.join(@root, "one.txt")
    second = File.join(@root, "two.txt")
    File.write(first, "same\n")
    File.link(first, second)

    assert_equal 2, FileIdentity.links(first)
    assert_equal 2, FileIdentity.links(second)
  end

  # The single call a walk uses has to say what the two narrower ones say: the
  # pair from `of` and the count from `links`, out of one `lstat()`.
  def test_the_group_agrees_with_the_narrower_calls
    first = File.join(@root, "one.txt")
    second = File.join(@root, "two.txt")
    File.write(first, "same\n")
    File.link(first, second)

    device, inode, nlink = FileIdentity.group(second)

    assert_equal FileIdentity.of(second), {device, inode}
    assert_equal FileIdentity.links(second), nlink
    assert_equal 2, nlink
  end

  def test_a_missing_path_is_an_error_for_the_link_count
    error = assert_raises(File::Error) { FileIdentity.links(File.join(@root, "gone")) }
    assert_includes error.message.to_s, "ENOENT"
  end
end
