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

  # One `stat()` describes a name: the walk since the stat-once perf work
  # reads size, stamps, ids and links out of `FileStat` instead of asking
  # the kernel separately for each, so the fields have to agree with the
  # calls they replaced.
  def test_one_stat_describes_the_name_the_walk_sends
    path = File.join(@root, "one.txt")
    File.write(path, "hello\n")
    File.chmod(path, 0o4750)
    File.utime(Time.unix(1_500_000_000), Time.unix(1_600_000_000), path)

    info = OpenRsyncCrystalCore::FileStat.of(path)

    assert info.type.file?
    assert_equal 0o4750_u32, info.permissions
    assert_equal 6_i64, info.size
    assert_equal 1_600_000_000_i64, info.mtime_sec
    assert_equal 1_500_000_000_i64, info.atime_sec
    assert_equal LibC.getuid.to_u32, info.uid
    assert_equal OpenRsyncCrystalCore::FileStat.of(@root).gid, info.gid
    assert_equal 1, info.links
    refute info.directory?
    refute info.symlink?
  end

  # A directory is described by the same read, with its kind saying so: the
  # walk's entry for it comes out of this stat, and `-x` reads the device
  # from it.
  def test_one_stat_describes_a_directory
    info = OpenRsyncCrystalCore::FileStat.of(@root)

    assert info.directory?
    assert info.type.directory?
    assert_equal OpenRsyncCrystalCore::FileIdentity.of(@root), {info.device, info.inode}
  end

  # The nil-returning twin is what a receiver asks when a name should be
  # examined without being a failure to miss: a copy that is not there
  # holds nothing certain, and a caller that guessed at its ids would skip
  # work it still owes.
  def test_the_optional_stat_of_a_missing_name_is_nil
    assert_nil OpenRsyncCrystalCore::FileStat.of?(File.join(@root, "gone"))
    assert OpenRsyncCrystalCore::FileStat.of?(@root)
  end

  # A link read without following is the link itself, in kind and in size:
  # its target's path length, not the target's contents.
  def test_one_stat_of_a_link_is_the_link
    target = File.join(@root, "target.txt")
    link = File.join(@root, "link.txt")
    File.write(target, "target\n")
    File.symlink("target.txt", link)

    info = OpenRsyncCrystalCore::FileStat.of(link)
    followed = OpenRsyncCrystalCore::FileStat.of(link, follow: true)

    assert info.symlink?
    assert_equal "target.txt".bytesize.to_i64, info.size
    assert followed.type.file?, "the followed stat should describe the target"
    assert_equal 7_i64, followed.size
  end
end
