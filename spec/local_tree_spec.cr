require "./spec_helper"
require "file_utils"
require "socket"

class LocalTreeTest < Minitest::Test
  include OpenRsyncCrystalCore

  @root : String = ""

  def setup
    @root = File.join(Dir.tempdir, "openrsync-tree-#{Random::Secure.hex(6)}")
    {
      "a.txt"          => "a\n",
      "skip.tmp"       => "tmp\n",
      "sub/b.txt"      => "b\n",
      "sub/deep/c.txt" => "c\n",
      "other/d.txt"    => "d\n",
    }.each do |name, content|
      path = File.join(@root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
    end
  end

  def teardown
    FileUtils.rm_rf(@root)
  end

  def test_a_single_name_comes_alone
    nodes = from_list("a.txt")

    assert_equal ["a.txt"], names(nodes)
    refute nodes.first.entry.top_level?
  end

  # rsync adds the directories a name hangs off, so the peer can create the
  # path without being told about it separately.
  def test_implied_directories_are_added
    nodes = from_list("sub/deep/c.txt")

    assert_equal ["sub", "sub/deep", "sub/deep/c.txt"], names(nodes)
    assert nodes.find! { |node| node.entry.name == "sub" }.entry.directory?
  end

  def test_a_name_ending_in_a_slash_brings_the_contents
    nodes = from_list("sub/")

    assert_equal ["sub", "sub/b.txt", "sub/deep"], names(nodes)
  end

  def test_recursion_reaches_inside_the_named_directory
    nodes = from_list("sub/", recursive: true)

    assert_equal ["sub", "sub/b.txt", "sub/deep", "sub/deep/c.txt"], names(nodes)
  end

  def test_the_source_directory_is_named_dot
    nodes = from_list(".", recursive: true)

    assert_equal ".", nodes.first.entry.name
    assert_includes names(nodes), "sub/deep/c.txt"
  end

  def test_a_name_twice_is_listed_once
    nodes = from_list("a.txt", "a.txt", "sub", "sub/")

    assert_equal ["a.txt", "sub", "sub/b.txt", "sub/deep"], names(nodes)
  end

  def test_rules_hide_a_named_entry
    rules = Rules.new
    rules.add("- *.tmp")

    nodes = from_list("skip.tmp", "a.txt", rules: rules)

    assert_equal ["a.txt"], names(nodes)
  end

  def test_a_name_below_a_hidden_directory_is_dropped
    rules = Rules.new
    rules.add("- sub")

    nodes = from_list("sub/b.txt", rules: rules)

    assert_empty nodes
  end

  # With --recursive every named directory is a delete scan root, while
  # --dirs only marks the ones whose contents were asked for.
  def test_top_directories_follow_the_recursive_rule
    recursive = from_list("sub", "sub/deep", "other/", recursive: true)
    assert_equal ["other", "sub"], top_names(recursive)

    dirs = from_list("sub", "sub/deep", "other/")
    assert_equal ["other"], top_names(dirs)
  end

  def test_following_every_link_describes_its_target
    File.symlink("sub", File.join(@root, "dirlink"))
    File.symlink("a.txt", File.join(@root, "filelink"))

    nodes = LocalTree.scan(["#{@root}/"], recursive: true,
      follow: LocalTree::Follow.new(links: true))

    assert_includes names(nodes), "dirlink/deep/c.txt"
    assert nodes.find! { |node| node.entry.name == "dirlink" }.entry.directory?
    assert nodes.find! { |node| node.entry.name == "filelink" }.entry.regular?
    refute nodes.any?(&.entry.symlink?)
  end

  # -k follows only the links that name a directory.
  def test_following_dir_links_leaves_the_others_alone
    File.symlink("sub", File.join(@root, "dirlink"))
    File.symlink("a.txt", File.join(@root, "filelink"))

    nodes = LocalTree.scan(["#{@root}/"], recursive: true,
      follow: LocalTree::Follow.new(dir_links: true))

    assert_includes names(nodes), "dirlink/b.txt"
    assert nodes.find! { |node| node.entry.name == "filelink" }.entry.symlink?
  end

  # --copy-unsafe-links follows only what could leave the tree.
  def test_following_unsafe_links_leaves_a_safe_one_a_link
    outside = File.join(Dir.tempdir, "openrsync-outside-#{Random::Secure.hex(4)}.txt")
    File.write(outside, "out\n")
    File.symlink("../#{File.basename(outside)}", File.join(@root, "escape.link"))
    File.symlink("a.txt", File.join(@root, "safe.link"))

    begin
      nodes = LocalTree.scan(["#{@root}/"], recursive: true,
        follow: LocalTree::Follow.new(unsafe_links: true))

      assert nodes.find! { |node| node.entry.name == "escape.link" }.entry.regular?
      assert nodes.find! { |node| node.entry.name == "safe.link" }.entry.symlink?
    ensure
      File.delete(outside)
    end
  end

  def test_a_link_whose_target_is_gone_stays_a_link
    File.symlink("nowhere", File.join(@root, "dangling"))

    nodes = LocalTree.scan(["#{@root}/"], recursive: true,
      follow: LocalTree::Follow.new(links: true))

    assert nodes.find! { |node| node.entry.name == "dangling" }.entry.symlink?
  end

  # A link back at a directory already on the way here ends the walk instead
  # of spiralling into it.
  def test_a_link_back_at_an_ancestor_stops_the_walk
    File.symlink("..", File.join(@root, "sub", "back"))

    nodes = LocalTree.scan(["#{@root}/"], recursive: true,
      follow: LocalTree::Follow.new(links: true))

    assert nodes.find! { |node| node.entry.name == "sub/back" }.entry.directory?
    refute_includes names(nodes), "sub/back/a.txt"
  end

  # -x lists a mount point but does not enter it. A device other than the
  # source's stands in for a mount boundary a test cannot create.
  def test_one_file_system_lists_a_mount_point_without_entering_it
    Dir.mkdir_p(File.join(@root, "mnt"))
    File.write(File.join(@root, "mnt", "old.txt"), "old\n")

    nodes = LocalTree.scan(["#{@root}/"], recursive: true, one_file_system: true,
      walk_device: FileIdentity.of(@root).first + 1)

    assert_includes names(nodes), "mnt"
    refute_includes names(nodes), "mnt/old.txt"
  end

  def test_a_walked_source_keeps_its_root_top_level
    nodes = LocalTree.scan(["#{@root}/"], recursive: true, rules: nil)

    assert_includes top_names(nodes), "."
    assert_equal [".", "other", "sub"], top_names(nodes)
  end

  def test_a_source_without_a_slash_is_not_a_delete_root_in_dirs_mode
    nodes = LocalTree.scan([@root], recursive: false, rules: nil)

    assert_empty top_names(nodes)
  end

  # --relative puts the whole named path on the wire, and adds the
  # directories it hangs off with their own attributes.
  def test_relative_keeps_the_whole_named_path
    prefix = @root.lchop('/')
    nodes = LocalTree.scan([File.join(@root, "sub/deep/c.txt")], recursive: true,
      relative: true)

    assert_equal ["tmp", "#{prefix}", "#{prefix}/sub", "#{prefix}/sub/deep",
                  "#{prefix}/sub/deep/c.txt"].sort!, names(nodes)
    assert nodes.find! { |node| node.entry.name == "#{prefix}/sub" }.entry.directory?
  end

  # --no-implied-dirs leaves those directories out, so the peer makes them
  # itself with default permissions.
  def test_no_implied_dirs_leaves_the_directories_out
    prefix = @root.lchop('/')
    nodes = LocalTree.scan([File.join(@root, "sub/deep/c.txt")], recursive: true,
      relative: true, no_implied_dirs: true)

    assert_equal ["#{prefix}/sub/deep/c.txt"], names(nodes)
  end

  def test_normalise_strips_the_path_noise
    assert_equal "a/b", LocalTree.normalise("./a//b/")
    assert_equal "a/../b", LocalTree.normalise("a/./../b")
    assert_equal ".", LocalTree.normalise("./")
    assert_equal "tmp/x", LocalTree.normalise("/tmp/x")
  end

  # A fifo and a socket are described as the things they are, so the peer
  # knows what to make on its side.
  def test_special_files_carry_their_own_type_bits
    assert_equal 0, LibC.mkfifo(File.join(@root, "pipe"), 0o644)
    server = UNIXServer.new(File.join(@root, "sock"))

    begin
      nodes = LocalTree.scan(["#{@root}/"], recursive: true, rules: nil)
      by_name = {} of String => FileEntry
      nodes.each { |node| by_name[node.entry.name] = node.entry }

      assert_equal FileEntry::FORMAT_FIFO, by_name["pipe"].mode & FileEntry::FORMAT_MASK
      assert_equal FileEntry::FORMAT_SOCKET, by_name["sock"].mode & FileEntry::FORMAT_MASK
    ensure
      server.close
    end
  end

  private def from_list(*paths : String, recursive : Bool = false, rules : Rules? = nil)
    names = paths.flat_map { |path| FilesFrom.parse_all(path) }
    LocalTree.from_list(@root, names, recursive, rules)
  end

  private def names(nodes : Array(LocalTree::Node)) : Array(String)
    nodes.map(&.entry.name).sort! { |a, b| FileList.compare_names(a, b) }
  end

  private def top_names(nodes : Array(LocalTree::Node)) : Array(String)
    names(nodes.select(&.entry.top_level?))
  end
end
