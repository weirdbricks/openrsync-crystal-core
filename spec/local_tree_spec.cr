require "./spec_helper"
require "file_utils"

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

  def test_a_walked_source_keeps_its_root_top_level
    nodes = LocalTree.scan(["#{@root}/"], recursive: true, rules: nil)

    assert_includes top_names(nodes), "."
    assert_equal [".", "other", "sub"], top_names(nodes)
  end

  def test_a_source_without_a_slash_is_not_a_delete_root_in_dirs_mode
    nodes = LocalTree.scan([@root], recursive: false, rules: nil)

    assert_empty top_names(nodes)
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
