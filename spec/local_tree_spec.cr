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

  # Issue #90: a bare directory in a --files-from list is only its own entry
  # without recursion; it does not bring its children until `-r` asks. A
  # trailing slash still asks for one level.
  def test_a_bare_listed_directory_only_walks_when_recursion_asks
    nodes = from_list("sub")
    assert_equal ["sub"], names(nodes)

    recursive = from_list("sub", recursive: true)
    assert_equal ["sub", "sub/b.txt", "sub/deep", "sub/deep/c.txt"], names(recursive)
  end

  # Issue 205: a bare listed directory holds no content in the list, which is
  # `NO_CONTENT_DIR` alone on the wire (implied_dir without top_level), as stock
  # marks it. A name that is walked, by `-r` or a trailing slash, is not marked.
  def test_a_bare_listed_directory_is_marked_as_holding_no_content
    sub = from_list("sub").find! { |node| node.entry.name == "sub" }.entry

    assert sub.implied_dir?
    refute sub.top_level?
  end

  def test_a_listed_directory_whose_contents_travel_is_not_marked
    walked = from_list("sub/").find! { |node| node.entry.name == "sub" }.entry
    recursive = from_list("sub", recursive: true).find! { |node| node.entry.name == "sub" }.entry

    refute walked.implied_dir?
    refute recursive.implied_dir?
  end

  # A name the list spells out is the directory's own entry even when another
  # name implies it, so it is bare and not an implied parent.
  def test_a_named_directory_another_name_implies_stays_bare
    sub = from_list("sub", "sub/deep/c.txt").find! { |node| node.entry.name == "sub" }.entry

    assert sub.implied_dir?
    refute sub.top_level?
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
  # --dirs only marks the ones whose contents were asked for. A name given
  # below another name is top too: stock marks `sub/deep` for this list
  # (measured at protocols 27, 30 and 31).
  def test_top_directories_follow_the_recursive_rule
    recursive = from_list("sub", "sub/deep", "other/", recursive: true)
    assert_equal ["other", "sub", "sub/deep"], top_names(recursive).uniq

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

  # Under -L a link with no referent is not listed: stock sends nothing, counts
  # an I/O error (the failure that stops deletions) and goes on.
  def test_a_followed_link_whose_target_is_gone_is_not_listed_and_is_a_failure
    File.symlink("nowhere", File.join(@root, "dangling"))
    File.symlink("loop", File.join(@root, "loop"))
    errors = [] of String
    failures = [] of String

    nodes = LocalTree.scan(["#{@root}/"], recursive: true,
      follow: LocalTree::Follow.new(links: true), errors: errors, failures: failures)

    refute_includes names(nodes), "dangling"
    refute_includes names(nodes), "loop"
    assert_includes names(nodes), "a.txt"
    assert_equal 2, errors.size
    assert_equal 2, failures.size
  end

  def test_a_hidden_link_with_no_referent_is_no_error
    File.symlink("nowhere", File.join(@root, "dangling"))
    errors = [] of String
    rules = Rules.new
    rules.add("- dangling")

    LocalTree.scan(["#{@root}/"], recursive: true, rules: rules,
      follow: LocalTree::Follow.new(links: true), errors: errors)

    assert_empty errors
  end

  # Stock asks the rules about a walked link as a directory as well as a file,
  # so a directory-only pattern hides a followed link whose target is gone
  # (issue 189: `-aL --exclude=a/` used to exit 23 and stop deletions).
  def test_a_directory_only_pattern_hides_a_followed_link_with_no_referent
    File.symlink("nowhere", File.join(@root, "dangling"))
    errors = [] of String
    rules = Rules.new
    rules.add("- dangling/")

    nodes = LocalTree.scan(["#{@root}/"], recursive: true, rules: rules,
      follow: LocalTree::Follow.new(links: true), errors: errors)

    assert_empty errors
    refute_includes names(nodes), "dangling"
  end

  # Stock's link_stat() of a named argument fails under -L before the rules are
  # asked, so an excluded one is still an error (issue 189: the port passed it
  # over silently).
  def test_a_named_link_with_no_referent_under_dash_l_is_an_error_even_when_excluded
    File.symlink("nowhere", File.join(@root, "dangling"))
    errors = [] of String
    failures = [] of String
    rules = Rules.new
    rules.add("- dangling")

    nodes = LocalTree.scan(["#{@root}/dangling", "#{@root}/a.txt"], recursive: false,
      rules: rules, follow: LocalTree::Follow.new(links: true),
      errors: errors, failures: failures)

    assert_equal 1, errors.size
    assert_equal errors, failures
    assert_equal %(rsync: [sender] link_stat "#{@root}/dangling" failed: No such file or directory (2)),
      errors.first
    refute_includes names(nodes), "dangling"
  end

  # --copy-unsafe-links asks the rules about a named unsafe link as a file only:
  # `--exclude=u` leaves it out, `--exclude=u/` does not (measured against stock
  # rsync 3.5.0).
  def test_a_named_unsafe_link_is_hidden_as_a_file_only
    File.symlink("/nonexistent/abs", File.join(@root, "unsafe"))
    hidden = Rules.new
    hidden.add("- unsafe")
    hidden_errors = [] of String
    LocalTree.scan(["#{@root}/unsafe"], recursive: false, rules: hidden,
      follow: LocalTree::Follow.new(unsafe_links: true), errors: hidden_errors)
    assert_empty hidden_errors

    dir_only = Rules.new
    dir_only.add("- unsafe/")
    errors = [] of String
    LocalTree.scan(["#{@root}/unsafe"], recursive: false, rules: dir_only,
      follow: LocalTree::Follow.new(unsafe_links: true), errors: errors)
    assert_equal 1, errors.size
  end

  # The lines stock writes for a link it cannot follow, announced on the
  # diagnostics stream: a walked link with no referent is named as
  # `symlink has no referent`, and an argument under -L as `link_stat`.
  def test_a_link_that_cannot_be_followed_is_announced_in_stock_words
    File.symlink("nowhere", File.join(@root, "dangling"))
    diagnostics = IO::Memory.new

    LocalTree.scan(["#{@root}/"], recursive: true,
      follow: LocalTree::Follow.new(links: true), diagnostics: diagnostics)
    assert_equal %(symlink has no referent: "#{@root}/dangling"\n), diagnostics.to_s

    named = IO::Memory.new
    LocalTree.scan(["#{@root}/dangling"], recursive: false,
      follow: LocalTree::Follow.new(links: true), diagnostics: named)
    assert_equal %(rsync: [sender] link_stat "#{@root}/dangling" failed: No such file or directory (2)\n),
      named.to_s
  end

  # `lstat` of a name in a directory that cannot be searched fails too, and that
  # is the failure of this one argument, not the end of the walk.
  def test_an_argument_behind_an_unsearchable_directory_is_a_counted_failure
    barred = File.join(@root, "barred")
    Dir.mkdir_p(File.join(barred, "in"))
    File.chmod(barred, 0o000)
    return if File::Info.readable?(barred) # root searches it all the same
    failures = [] of String

    LocalTree.scan([File.join(barred, "in/"), File.join(barred, "in")],
      recursive: true, failures: failures)
    assert_equal 2, failures.size
  ensure
    File.chmod(barred, 0o755) if barred
  end

  # What a sender's walk cannot read is said on the diagnostics stream in stock's
  # words: a named name that is not there while its directory is (`link_stat`),
  # and a directory that cannot be read (`opendir`), each with its path as stock
  # prints it, which is absolute.
  def test_a_missing_name_and_an_unreadable_directory_are_announced_in_stock_words
    barred = File.join(@root, "barred")
    Dir.mkdir(barred)
    File.chmod(barred, 0o000)
    return if File::Info.readable?(barred) # root reads it all the same
    diagnostics = IO::Memory.new
    errors = [] of String

    LocalTree.scan([File.join(@root, "gone"), barred], recursive: true,
      errors: errors, diagnostics: diagnostics)

    assert_equal 2, errors.size
    assert_equal [%(rsync: [sender] link_stat "#{@root}/gone" failed: No such file or directory (2)),
                  %(rsync: [sender] opendir "#{barred}" failed: Permission denied (13))],
      diagnostics.to_s.lines
  ensure
    File.chmod(barred, 0o755) if barred
  end

  # The line reaches a terminal, so a name's control bytes are escaped in it.
  def test_the_line_for_a_link_escapes_the_bytes_of_its_name
    File.symlink("nowhere", File.join(@root, "e\e[31m\xe9\n"))
    diagnostics = IO::Memory.new

    LocalTree.scan(["#{@root}/"], recursive: true,
      follow: LocalTree::Follow.new(links: true), diagnostics: diagnostics)
    assert_equal %(symlink has no referent: "#{@root}/e\\#033[31m\\#351\\#012"\n), diagnostics.to_s
  end

  def test_a_closed_diagnostics_stream_does_not_stop_the_walk
    File.symlink("nowhere", File.join(@root, "dangling"))
    diagnostics = IO::Memory.new
    diagnostics.close
    failures = [] of String

    LocalTree.scan(["#{@root}/"], recursive: true, failures: failures,
      follow: LocalTree::Follow.new(links: true), diagnostics: diagnostics)
    assert_equal 1, failures.size
  end

  # -k follows a link only when its target is a directory, so a dangling one is
  # a link like any other; --copy-unsafe-links fails only an unsafe one.
  def test_dangling_links_under_dir_links_and_unsafe_links
    File.symlink("nowhere", File.join(@root, "safe"))
    File.symlink("/nonexistent/abs", File.join(@root, "unsafe"))
    errors = [] of String

    kept = LocalTree.scan(["#{@root}/"], recursive: true,
      follow: LocalTree::Follow.new(dir_links: true), errors: errors)
    assert_empty errors
    assert kept.find! { |node| node.entry.name == "safe" }.entry.symlink?
    assert kept.find! { |node| node.entry.name == "unsafe" }.entry.symlink?

    nodes = LocalTree.scan(["#{@root}/"], recursive: true,
      follow: LocalTree::Follow.new(unsafe_links: true), errors: errors)
    assert_equal 1, errors.size
    assert nodes.find! { |node| node.entry.name == "safe" }.entry.symlink?
    refute_includes names(nodes), "unsafe"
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

  # Stock descends such a loop until the kernel refuses the path, then fails
  # the opendir. The walk does not descend, but it fails the same way: the
  # line is announced in stock's words and counted, so the run ends in 23 and
  # deletions stop, instead of the loop vanishing with exit 0 (issue 225).
  def test_a_link_back_at_an_ancestor_is_announced_and_counted
    File.symlink("..", File.join(@root, "sub", "back"))
    failures = [] of String
    diagnostics = IO::Memory.new

    LocalTree.scan(["#{@root}/"], recursive: true,
      follow: LocalTree::Follow.new(links: true), failures: failures,
      diagnostics: diagnostics)

    line = %(rsync: [sender] opendir "#{@root}/sub/back" failed: Too many levels of symbolic links (40))
    assert_equal [line], failures
    assert_equal "#{line}\n", diagnostics.to_s
  end

  # The chunked walk, which a sender uses under incremental recursion, lists
  # the loop's entry and sends it an empty chunk: stock's receiver expects a
  # chunk for each directory it is sent, and the loop's contents never come.
  def test_a_chunked_walk_sends_a_link_back_as_an_empty_chunk
    File.symlink("..", File.join(@root, "sub", "back"))
    failures = [] of String

    walk = LocalTree::Walk.new(["#{@root}/"], true,
      follow: LocalTree::Follow.new(links: true), failures: failures)
    listed = [] of String
    listed.concat(names(walk.start))
    loop_sizes = [] of Int32
    while step = walk.next_chunk
      listed.concat(names(step.entries))
      loop_sizes << step.entries.size if step.parent.entry.name == "sub/back"
    end

    assert_includes listed, "sub/back"
    refute_includes listed, "sub/back/a.txt"
    assert_equal [0], loop_sizes
    assert_equal 1, failures.size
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

  # A mount point under -x is listed with its no-content mark (stock's
  # `NO_CONTENT_DIR`, from protocol 30), so a receiving side keeps what it holds.
  # Under -xx it is not listed at all, as stock does not list it.
  def test_one_file_system_marks_a_mount_point_as_having_no_content
    Dir.mkdir_p(File.join(@root, "mnt"))
    File.write(File.join(@root, "mnt", "old.txt"), "old\n")
    stand_in = FileIdentity.of(@root).first + 1

    nodes = LocalTree.scan(["#{@root}/"], recursive: true, one_file_system: true,
      walk_device: stand_in)
    assert nodes.find { |node| node.entry.name == "mnt" }.try(&.entry.no_content?)

    skipped = LocalTree.scan(["#{@root}/"], recursive: true, one_file_system: true,
      walk_device: stand_in, skip_mounts: true)
    refute_includes names(skipped), "mnt"
  end

  # The chunked walk sends a mount point an empty chunk, as stock does for a
  # directory it marks without content: its contents never come, and stock's
  # receiver waits for a chunk for every directory it is sent.
  def test_a_chunked_walk_sends_a_mount_point_an_empty_chunk
    Dir.mkdir_p(File.join(@root, "mnt"))
    File.write(File.join(@root, "mnt", "old.txt"), "old\n")

    walk = LocalTree::Walk.new(["#{@root}/"], true, one_file_system: true,
      walk_device: FileIdentity.of(@root).first + 1)
    listed = names(walk.start)
    mount_sizes = [] of Int32
    while step = walk.next_chunk
      listed.concat(names(step.entries))
      mount_sizes << step.entries.size if step.parent.entry.name == "mnt"
    end

    assert_includes listed, "mnt"
    refute_includes listed, "mnt/old.txt"
    assert_equal [0], mount_sizes
  end

  # A trailing slash sends the root's contents without marking them: stock marks
  # only `.` (measured at protocols 27, 30 and 31, with and without
  # inc-recursive), so a receiver's -x resets its device at the root alone and
  # a mount point below it is left to the walk.
  def test_a_walked_source_marks_only_its_root
    assert_equal ["."], top_names(LocalTree.scan(["#{@root}/"], recursive: true, rules: nil))
    assert_equal ["."], top_names(LocalTree.scan(["#{@root}/."], recursive: true, rules: nil))
    assert_equal ["."], top_names(LocalTree.scan(["#{@root}/"], recursive: false, dirs: true, rules: nil))
  end

  # An argument that names a directory beside the root is top in its own right
  # (stock: `s/ s/a` marks `./` and `a/`), and the root's contents below it are
  # not.
  def test_a_named_directory_beside_the_root_is_top_level
    nodes = LocalTree.scan(["#{@root}/", "#{@root}/sub"], recursive: true, rules: nil)

    # Two nodes are named `sub`, one per argument; the wire merges them.
    assert_equal [".", "sub"], top_names(nodes).uniq
  end

  def test_a_source_without_a_slash_is_not_a_delete_root_in_dirs_mode
    nodes = LocalTree.scan([@root], recursive: false, rules: nil)

    assert_empty top_names(nodes)
  end

  # --relative puts the whole named path on the wire, and adds the
  # directories it hangs off with their own attributes. The implied names are
  # every prefix of the source path, so the expected list is derived from the
  # root rather than assuming a one-component TMPDIR.
  def test_relative_keeps_the_whole_named_path
    prefix = @root.lchop('/')
    components = prefix.split('/')
    implied = (1..components.size).map { |count| components[0, count].join('/') }

    nodes = LocalTree.scan([File.join(@root, "sub/deep/c.txt")], recursive: true,
      relative: true)
    expected = implied + ["#{prefix}/sub", "#{prefix}/sub/deep",
                          "#{prefix}/sub/deep/c.txt"]

    assert_equal expected.sort!, names(nodes)
    assert nodes.find! { |node| node.entry.name == "#{prefix}/sub" }.entry.directory?
  end

  # The local directory an implied name stands for is the matching prefix of
  # the source, even when the source ends in a slash: the empty part after it
  # used to push every implied directory (here "tmp") one level too deep.
  def test_relative_implies_the_right_local_directory_from_a_trailing_slash
    prefix = @root.lchop('/')
    components = prefix.split('/')

    # `dirs: true` because a directory is part of a transfer only when the walk
    # was asked to look at directories at all: without `-r` or `-d` a named
    # directory is skipped, which is what stock rsync does ("skipping
    # directory"). The implied names are what this test is about.
    nodes = LocalTree.scan(["#{@root}/sub/"], recursive: false, relative: true,
      dirs: true)

    first = nodes.find! { |node| node.entry.name == components.first }
    assert_equal "/#{components.first}", first.path
    whole = nodes.find! { |node| node.entry.name == prefix }
    assert_equal "/#{prefix}", whole.path
  end

  # A source that steps up travels as a name relative to the transfer root: a
  # `..` is folded away, or dropped when there is nothing left to fold, so the
  # peer never receives a name it would refuse. The local path keeps the step
  # up, which is where the file really is.
  def test_a_relative_source_with_a_step_up_travels_without_one
    Dir.cd(File.join(@root, "sub")) do
      nodes = LocalTree.scan(["../a.txt"], recursive: false, relative: true)

      assert_equal ["a.txt"], nodes.map(&.entry.name)
      assert_equal ["../a.txt"], nodes.map(&.path)
    end
  end

  # A `..` that folds away a real component disappears without moving the
  # implied directories off their real paths.
  def test_a_folded_step_up_keeps_the_implied_directories_real
    Dir.cd(File.join(@root, "sub")) do
      nodes = LocalTree.scan(["../other/d.txt"], recursive: false, relative: true)

      assert_equal ["other", "other/d.txt"], names(nodes)
      assert_equal "../other", nodes.find! { |node| node.entry.name == "other" }.path
      assert_equal "../other/d.txt",
        nodes.find! { |node| node.entry.name == "other/d.txt" }.path
    end
  end

  # --no-implied-dirs leaves those directories out, so the peer makes them
  # itself with default permissions.
  def test_no_implied_dirs_leaves_the_directories_out
    prefix = @root.lchop('/')
    nodes = LocalTree.scan([File.join(@root, "sub/deep/c.txt")], recursive: true,
      relative: true, no_implied_dirs: true)

    assert_equal ["#{prefix}/sub/deep/c.txt"], names(nodes)
  end

  # An argument spelled `./a.txt` names the transfer root as one of its own
  # parents, so the list carries a directory entry for it. Measured: stock
  # rsync 3.5.0's `-R ./a.txt` writes two entries, `.` marked
  # `XMIT_TOP_DIR|XMIT_NO_CONTENT_DIR` and then `a.txt`, and creates only
  # `a.txt` at the sink.
  def test_a_dot_slash_argument_implies_the_transfer_root
    nodes = in_root { LocalTree.scan(["./a.txt"], recursive: false, relative: true) }

    assert_equal [".", "a.txt"], names(nodes)
    root = nodes.find! { |node| node.entry.name == "." }.entry
    assert root.directory?, "the implied root is a directory entry"
    assert root.implied_dir?, "the implied root carries no content of its own"
    assert root.top_level?, "an implied parent travels as a top dir"
  end

  # The implied root is described from this process's own directory, which is
  # what the argument's `.` names, and it is the same entry whatever the path
  # below it: one `.` for every component `--relative` implies.
  def test_a_dot_slash_argument_keeps_the_root_first_and_the_parents_below_it
    nodes = in_root do
      LocalTree.scan(["./sub/deep/c.txt"], recursive: false, relative: true)
    end

    assert_equal [".", "sub", "sub/deep", "sub/deep/c.txt"], names(nodes)
    assert_equal ".", nodes.first.path, "the implied root is this directory"
    assert_equal "sub", nodes[1].path
  end

  # `./` is the transfer root itself rather than one of its own parents, so the
  # argument's entry is the only `.` and it keeps its content: measured, stock
  # lists six entries for the same tree, one `.` without the implied mark and
  # the contents below it.
  def test_a_dot_slash_directory_is_the_root_and_not_an_implied_parent
    nodes = in_root { LocalTree.scan(["./"], recursive: true, relative: true) }

    assert_equal 1, nodes.count { |node| node.entry.name == "." }
    root = nodes.find! { |node| node.entry.name == "." }.entry
    refute root.implied_dir?, "the root a trailing slash asked for holds its contents"
    assert names(nodes).includes?("a.txt"), "the root's contents travel with it"
  end

  # An argument's entry wins over an implied description of the same name,
  # whichever order the two are given in: the caller named the root, so the
  # root is what the argument asked for.
  def test_a_named_root_wins_over_an_implied_copy_of_it
    nodes = in_root do
      LocalTree.scan(["./a.txt", "./"], recursive: true, relative: true)
    end

    assert_equal 1, nodes.count { |node| node.entry.name == "." }
    root = nodes.find! { |node| node.entry.name == "." }.entry
    refute root.implied_dir?, "the named root is the argument's own entry"
  end

  # One `.` serves every argument that reaches through it, as one implied
  # parent serves every path below it.
  def test_two_dot_slash_arguments_imply_one_root
    nodes = in_root do
      LocalTree.scan(["./a.txt", "./sub/b.txt"], recursive: false, relative: true)
    end

    assert_equal 1, nodes.count { |node| node.entry.name == "." }
    assert_equal [".", "a.txt", "sub", "sub/b.txt"], names(nodes)
  end

  # A `.` in front of the whole path is folded away with nothing implied when a
  # `/./` follows it, which is the reference's relative-root marker: measured,
  # `-R ././a.txt` writes one entry, `a.txt`. Neither the marker nor this
  # folding is a name that travels, so no root is implied either.
  def test_a_relative_root_marker_implies_no_root
    nodes = in_root do
      LocalTree.scan(["././a.txt"], recursive: false, relative: true)
    end

    assert_equal ["a.txt"], names(nodes)
  end

  # --no-implied-dirs leaves the whole set out of a single list below protocol
  # 30, the transfer root included: it is what tells the sink to make those
  # directories for itself, which it cannot do for a name it was not given.
  def test_no_implied_dirs_leaves_the_implied_root_out
    nodes = in_root do
      LocalTree.scan(["./a.txt"], recursive: false, relative: true,
        no_implied_dirs: true)
    end

    assert_equal ["a.txt"], names(nodes)
  end

  # From protocol 30 the parents are IN the list and the mark is what carries
  # the option: a peer below 30 refuses a name whose parent is not there, and a
  # peer from 30 reads the mark as "keep your own attributes for this
  # directory". Measured, stock rsync 3.5.0 against itself:
  # `-aR --no-implied-dirs --protocol=27 a/b/c.txt` aborts with "ABORTING due to
  # invalid path from sender" (exit 12), while the same run at 30 and 31 exits 0
  # and creates `a`, `a/b` and `a/b/c.txt`, and its single list at 30 holds `a`
  # and `a/b` marked `XMIT_TOP_DIR|XMIT_NO_CONTENT_DIR`.
  def test_no_implied_dirs_names_the_parents_marked_from_protocol_30
    nodes = in_root do
      LocalTree.scan(["./sub/b.txt"], recursive: false, relative: true,
        no_implied_dirs: true, protocol: 30)
    end

    assert_equal [".", "sub", "sub/b.txt"], names(nodes)
    ["sub"].each do |name|
      parent = nodes.find! { |node| node.entry.name == name }.entry
      assert parent.implied_dir?, "#{name} carries no content of its own"
      assert parent.top_level?, "#{name} travels as an implied parent"
    end

    below = in_root do
      LocalTree.scan(["./sub/b.txt"], recursive: false, relative: true,
        no_implied_dirs: true, protocol: 27)
    end
    assert_equal ["sub/b.txt"], names(below), "below 30 the parents stay out"
  end

  # Without the option a single list names those parents too, and marks them
  # the same way: the chunked walk has always done so (`Walk#imply`), and the
  # two list shapes describe one tree.
  def test_a_single_list_marks_the_directories_relative_implies
    nodes = in_root do
      LocalTree.scan(["./sub/b.txt"], recursive: false, relative: true,
        protocol: 30)
    end

    assert_equal [".", "sub", "sub/b.txt"], names(nodes)
    parent = nodes.find! { |node| node.entry.name == "sub" }.entry
    assert parent.implied_dir?
    assert parent.top_level?
  end

  # The relative-root marker: the first `/./` in an argument names the
  # directory the transfer is rooted at on this side, and only what follows it
  # travels. Measured, stock rsync 3.5.0's `-R a/./b/c.txt` writes exactly two
  # entries — `b` (implied) and `b/c.txt` — and nothing above the marker, and
  # its `--stats` counts "Number of files: 2 (reg: 1, dir: 1)".
  def test_a_relative_root_marker_drops_everything_above_it
    nodes = in_root do
      LocalTree.scan(["sub/./deep/c.txt"], recursive: false, relative: true)
    end

    assert_equal ["deep", "deep/c.txt"], names(nodes)
    assert_equal "sub/deep",
      nodes.find! { |node| node.entry.name == "deep" }.path,
      "the entry is read from the real path"
    assert_equal "sub/./deep/c.txt",
      nodes.find! { |node| node.entry.name == "deep/c.txt" }.path
    parent = nodes.find! { |node| node.entry.name == "deep" }.entry
    assert parent.implied_dir?, "the parent below the marker is implied"
    assert parent.top_level?
  end

  # A marker standing in front of real components leaves nothing above it to
  # imply, even when the argument once began with `./`.
  def test_a_relative_root_marker_in_front_of_real_components_implies_no_root
    nodes = in_root do
      LocalTree.scan(["./sub/./b.txt"], recursive: false, relative: true)
    end

    assert_equal ["b.txt"], names(nodes)
    assert_equal "./sub/./b.txt", nodes.first.path
  end

  # Two markers: the first one splits, so what travels still begins with `./`
  # and the transfer root is implied after all. Measured, stock rsync 3.5.0's
  # `-R a/././b/c.txt` writes `.`, `b` and `b/c.txt`, and the `.` it describes
  # is `a` (a 0700 `a` beside a 0755 `.` travels as mode 0700).
  def test_two_markers_leave_a_leading_dot_that_implies_the_root
    nodes = in_root do
      LocalTree.scan(["sub/././b.txt"], recursive: false, relative: true)
    end

    assert_equal [".", "b.txt"], names(nodes)
    root = nodes.find! { |node| node.entry.name == "." }
    assert_equal "sub", root.path, "the implied root is the marker's directory"
    assert root.entry.implied_dir?
    assert root.entry.top_level?
  end

  # A marker with nothing below it names the transfer root itself, so the
  # argument holds its contents and no root is implied on top of it.
  def test_a_relative_root_marker_with_nothing_below_it_is_the_transfer_root
    nodes = in_root do
      LocalTree.scan(["sub/./"], recursive: true, relative: true)
    end

    assert_equal [".", "b.txt", "deep", "deep/c.txt"], names(nodes)
    refute nodes.find! { |node| node.entry.name == "." }.entry.implied_dir?
  end

  # The chunked walk places the same root, in the first chunk: a chunk may hold
  # only names in the directory it belongs to, and the transfer root is what
  # that chunk belongs to. Measured: stock's chunked `-R ./a.txt` is one chunk
  # of two entries.
  def test_the_walk_puts_the_implied_root_in_the_first_chunk
    in_root do
      chunks = walk_chunks(["./a.txt"])

      assert_equal 1, chunks.size
      assert_equal [".", "a.txt"], chunks.first.entries.map(&.entry.name)
      root = chunks.first.entries.find! { |node| node.entry.name == "." }.entry
      assert root.implied_dir?
      assert root.top_level?
    end
  end

  # The root gets no chunk of its own: the first chunk already is its chunk,
  # and a peer refuses a second one for a directory it has read one for. So
  # `./sub/b.txt` is the root and `sub` in the first chunk, then one chunk for
  # `sub` — measured, three entries over two chunks.
  def test_the_walk_gives_the_implied_root_no_chunk_of_its_own
    in_root do
      chunks = walk_chunks(["./sub/b.txt"])

      assert_equal 2, chunks.size
      assert_equal [".", "sub"], chunks.first.entries.map(&.entry.name)
      assert_equal "sub", chunks[1].parent.try(&.entry.name)
      assert_equal ["sub/b.txt"], chunks[1].entries.map(&.entry.name)
    end
  end

  # `./` is the root's own chunk, so its contents travel in the first one and
  # the subdirectories follow in chunks of their own — the same shape stock
  # sends for a dot directory.
  def test_the_walk_puts_a_named_root_s_contents_in_the_first_chunk
    in_root do
      chunks = walk_chunks(["./"])

      assert_equal [".", "a.txt", "other", "skip.tmp", "sub"],
        chunk_names(chunks.first)
      refute chunks.first.entries.first.entry.implied_dir?
      assert_equal %w[other sub sub/deep],
        chunks[1..].compact_map { |chunk| chunk.parent.try(&.entry.name) }.sort!
    end
  end

  # An argument spelled `.` with no trailing slash is the transfer root too, so
  # its contents belong to the first chunk. Measured, stock rsync 3.5.0's
  # chunked `-R .` is the same walk as `-R ./`: the root and its immediate
  # contents in the first chunk, one chunk per directory below it.
  def test_the_walk_treats_a_bare_dot_argument_as_the_transfer_root
    in_root do
      bare = walk_chunks(["."])
      slash = walk_chunks(["./"])

      assert_equal [".", "a.txt", "other", "skip.tmp", "sub"],
        chunk_names(bare.first)
      refute bare.first.entries.first.entry.implied_dir?
      assert_equal chunk_names(slash.first), chunk_names(bare.first),
        "`.` and `./` describe one list"
      assert_equal slash.size, bare.size
      assert_equal 4, bare.size, "the root, other, sub and sub/deep"
    end
  end

  # The transfer root is a delete scan root however it was spelled, which is
  # what the top-dir bit says.
  def test_a_bare_dot_argument_is_a_top_level_directory
    in_root do
      nodes = LocalTree.scan(["."], recursive: true, relative: true)

      assert_includes names(nodes), "."
      assert_includes top_names(nodes), "."
      refute nodes.find! { |node| node.entry.name == "." }.entry.implied_dir?
    end
  end

  # The root's contents are the first chunk's, and only the root is top in it:
  # stock marks the contents of `.` with no top-dir bit (measured with and
  # without inc-recursive), so a directory below the root is not a delete root.
  def test_the_walk_marks_only_the_root_top_level
    in_root do
      chunks = walk_chunks(["."])
      first = chunks.first.entries

      assert_equal ["."], first.select(&.entry.top_level?).map(&.entry.name)
      assert_includes chunk_names(chunks.first), "sub"
      refute first.find! { |node| node.entry.name == "sub" }.entry.top_level?
    end
  end

  # The same shape with a relative-root marker in it: `sub/./deep/c.txt`
  # travels as `deep/c.txt` with `deep` implied, so the first chunk holds
  # `deep` and the second holds the file — measured, stock rsync 3.5.0's
  # chunked `-R a/./b/c.txt` is two chunks of one entry each.
  def test_the_walk_places_a_marker_relative_path_over_two_chunks
    chunks = in_root { walk_chunks(["sub/./deep/c.txt"]) }

    assert_equal 2, chunks.size
    assert_equal ["deep"], chunks.first.entries.map(&.entry.name)
    assert_equal "deep", chunks[1].parent.try(&.entry.name)
    assert_equal ["deep/c.txt"], chunks[1].entries.map(&.entry.name)
    parent = chunks.first.entries.first
    assert_equal "sub/deep", parent.path, "the parent is read from the real path"
    assert parent.entry.implied_dir?
  end

  # Two arguments below one root describe it once, and both names travel in the
  # first chunk.
  def test_the_walk_places_two_dot_slash_arguments_below_one_root
    in_root do
      chunks = walk_chunks(["./a.txt", "./sub/b.txt"])

      assert_equal [".", "a.txt", "sub"], chunks.first.entries.map(&.entry.name)
      assert_equal 2, chunks.size
    end
  end

  # A missing argument that folds to the transfer root (`gone/.`) is not a
  # typeless entry for the chunked walk either: stock fails its change_dir into
  # the absent directory and sends nothing of it. The typeless entry would name
  # the transfer root itself, which a receiver refuses as a non-directory root.
  def test_a_chunked_walk_does_not_emit_a_missing_transfer_root
    errors = [] of String
    walk = LocalTree::Walk.new([] of String, true,
      missing: [File.join(@root, "gone", "."), File.join(@root, "nope.txt")],
      errors: errors)

    entries = walk.start
    assert_equal ["nope.txt"], names(entries)
    assert entries.all?(&.entry.mode_less?)
    assert_equal 1, errors.size
    assert_includes errors.first, "gone"
    assert_includes errors.first, "change_dir failed"
  end

  # Below the first chunk, stock's sender leaves a typeless name its rules
  # exclude out of the list (issue 236: `sub/gone` under `-R` with `- gone` or
  # `-s gone`, at protocols 30 and 31 with inc-recursive). The implied parent
  # is still sent, and in the first chunk the name is sent whatever the rules
  # say, which the receiving side then refuses.
  def test_a_chunked_walk_leaves_an_excluded_missing_name_out_of_a_segment
    gone = File.join(@root, ".", "sub", "gone")
    top = File.join(@root, ".", "gone")
    ["- gone", "-s gone"].each do |line|
      rules = Rules.new
      rules.add(line)
      walk = LocalTree::Walk.new([] of String, true, relative: true, rules: rules,
        missing: [gone, top])

      first = walk.start
      segments = [] of String
      while step = walk.next_chunk
        segments.concat(names(step.entries))
      end

      assert_equal ["gone", "sub"], names(first), "first chunk with #{line}"
      refute_includes segments, "sub/gone", "segment with #{line}"
    end
  end

  # The same walk with no rule keeps the name in its parent's segment, where
  # stock's sender writes it.
  def test_a_chunked_walk_keeps_a_missing_name_in_its_segment_without_a_rule
    gone = File.join(@root, ".", "sub", "gone")
    walk = LocalTree::Walk.new([] of String, true, relative: true, missing: [gone])

    first = walk.start
    segments = [] of String
    while step = walk.next_chunk
      segments.concat(names(step.entries))
    end

    assert_equal ["sub"], names(first)
    assert_equal ["sub/gone"], segments
  end

  def test_normalise_strips_the_path_noise
    assert_equal "a/b", LocalTree.normalise("./a//b/")
    assert_equal "b", LocalTree.normalise("a/./../b")
    assert_equal ".", LocalTree.normalise("./")
    assert_equal "tmp/x", LocalTree.normalise("/tmp/x")
  end

  # Unlike `flist_path_normalize()`, which keeps a `..`, a wire name folds it
  # away so a conforming receiver does not refuse the list.
  def test_normalise_folds_a_step_up
    assert_equal "b", LocalTree.normalise("a/../b")
    assert_equal "x", LocalTree.normalise("../x")
    assert_equal "x", LocalTree.normalise("../../x")
    assert_equal ".", LocalTree.normalise("..")
  end

  # Two directory arguments whose wire names fold together (a/ and b/ both
  # name the transfer root ".") each contribute their own contents to that one
  # chunk. The second source used to be listed as a copy of the first, losing
  # the second root entirely (issue 82).
  def test_the_walk_merges_two_root_arguments_with_one_wire_name
    a = File.join(@root, "multi-a")
    b = File.join(@root, "multi-b")
    Dir.mkdir_p(File.join(a, "sub"))
    Dir.mkdir_p(File.join(b, "sub"))
    File.write(File.join(a, "from-a"), "A\n")
    File.write(File.join(b, "from-b"), "B\n")
    File.write(File.join(a, "same"), "from a\n")
    File.write(File.join(b, "same"), "from b\n")
    File.write(File.join(a, "sub", "as"), "AS\n")
    File.write(File.join(b, "sub", "bs"), "BS\n")

    chunks = walk_chunks(["#{a}/", "#{b}/"], relative: false)

    assert_equal [".", "from-a", "from-b", "same", "sub"],
      chunk_names(chunks.first)
    same = chunks.first.entries.find! { |node| node.entry.name == "same" }
    assert_equal File.join(a, "same"), same.path,
      "the first source's entry must win the duplicate wire name"
    assert_equal 2, chunks.size, "one chunk for the root and one for sub"
    assert_equal "sub", chunks[1].parent.try(&.entry.name)
    assert_equal ["sub/as", "sub/bs"], chunk_names(chunks[1])
  end

  # The same fold for two arguments that share a basename: x/s and y/s both
  # travel as one wire "s", and their contents merge into its chunk instead of
  # the second listing the first source again (issue 82).
  def test_the_walk_merges_same_basename_directory_arguments
    x = File.join(@root, "x", "s")
    y = File.join(@root, "y", "s")
    Dir.mkdir_p(x)
    Dir.mkdir_p(y)
    File.write(File.join(x, "from-x"), "X\n")
    File.write(File.join(y, "from-y"), "Y\n")
    File.write(File.join(x, "same"), "x\n")
    File.write(File.join(y, "same"), "y\n")

    chunks = walk_chunks([x, y], relative: false)

    assert_equal ["s"], chunk_names(chunks.first)
    assert_equal 2, chunks.size
    assert_equal "s", chunks[1].parent.try(&.entry.name)
    assert_equal ["s/from-x", "s/from-y", "s/same"], chunk_names(chunks[1])
    same = chunks[1].entries.find! { |node| node.entry.name == "s/same" }
    assert_equal File.join(x, "same"), same.path
  end

  # A directory that cannot be read is left out of the walk instead of
  # ending it; the entries beside it still travel. Root sees through the
  # permission, so the case is skipped there.
  def test_an_unreadable_directory_is_left_out
    skip "root sees through directory permissions" if LibC.getuid == 0

    locked = File.join(@root, "locked")
    Dir.mkdir_p(locked)
    File.write(File.join(locked, "inside.txt"), "inside\n")
    File.chmod(locked, 0o000)

    begin
      nodes = LocalTree.scan(["#{@root}/"], recursive: true)

      assert_includes names(nodes), "locked"
      assert_includes names(nodes), "a.txt"
      refute_includes names(nodes), "locked/inside.txt"
    ensure
      File.chmod(locked, 0o755)
    end
  end

  # The same directory is recorded, not just dropped: it counts as an error and
  # it is the kind the I/O error word carries (stock rsync then tells the
  # receiving side not to delete). A source argument that does not exist is an
  # error too, but not that kind, because stock still deletes then.
  def test_an_unreadable_directory_is_recorded_as_an_io_failure
    skip "root sees through directory permissions" if LibC.getuid == 0

    locked = File.join(@root, "locked")
    Dir.mkdir_p(locked)
    File.chmod(locked, 0o000)

    begin
      errors = [] of String
      failures = [] of String
      LocalTree.scan(["#{@root}/"], recursive: true, errors: errors, failures: failures)

      assert_equal 1, errors.size
      assert_equal 1, failures.size
      assert_includes failures.first, "locked"

      errors.clear
      failures.clear
      LocalTree.scan(["#{@root}/nothere"], recursive: true, errors: errors, failures: failures)

      assert_equal 1, errors.size
      assert_empty failures
    ensure
      File.chmod(locked, 0o755)
    end
  end

  # The chunked walk records the same failure as the whole-tree one.
  def test_a_chunked_walk_records_an_unreadable_directory_as_an_io_failure
    skip "root sees through directory permissions" if LibC.getuid == 0

    locked = File.join(@root, "locked")
    Dir.mkdir_p(locked)
    File.chmod(locked, 0o000)

    begin
      errors = [] of String
      failures = [] of String
      walk = LocalTree::Walk.new(["#{@root}/"], true, errors: errors, failures: failures)
      walk.start
      while walk.next_chunk
      end

      assert_equal 1, failures.size
      assert_equal 1, errors.size
    ensure
      File.chmod(locked, 0o755)
    end
  end

  # A name that went between the listing and its stat is the vanished kind,
  # which settles exit 24 and lets deletions go on.
  def test_a_name_gone_since_the_listing_is_recorded_as_vanished
    errors = [] of String
    failures = [] of String
    vanished = [] of String
    gone = File.join(@root, "gone")
    error = assert_raises(File::Error) { FileStat.of(gone) }

    LocalTree::Problems.new(errors, failures, vanished).unexaminable(gone, error)

    assert_equal 1, vanished.size
    assert_empty errors
    assert_empty failures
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

  # A file stamped before 1970 is a negative count of seconds, which the wire
  # carries from protocol 30 and the list writer narrows below it, so the walk
  # holds the whole value and does not raise over one old file.
  def test_a_timestamp_before_the_epoch_is_kept_whole
    path = File.join(@root, "old.txt")
    File.write(path, "old\n")
    stamp = Time.unix(-100_000)
    File.utime(stamp, stamp, path)

    node = from_list("old.txt").find! { |entry| entry.entry.name == "old.txt" }

    assert_equal -100_000_i64, node.entry.mtime
  end

  # The one stat an entry is built from is where `-H`'s identity and `-U`'s
  # field come from too: the walk describes a name's device, inode, link count
  # and access time without looking at it a second time, which is what
  # `Sender#fill_identities` and the wire's encoder then read.
  def test_the_walk_describes_an_identity_and_an_access_time
    first = File.join(@root, "first.txt")
    File.write(first, "same\n")
    File.link(first, File.join(@root, "second.txt"))
    stamp = Time.unix(1_500_000_000)
    File.utime(stamp, File.info(first).modification_time, first)

    nodes = from_list("a.txt", "first.txt", "second.txt")
    entries = nodes.to_h { |node| {node.entry.name, node.entry} }

    twin = entries["first.txt"]
    other = entries["second.txt"]
    lone = entries["a.txt"]
    assert_equal 2, twin.nlink
    assert_equal 2, other.nlink
    assert_equal twin.device, other.device
    assert_equal twin.inode, other.inode
    assert_equal 1, lone.nlink
    refute_equal twin.inode, lone.inode
    assert_equal stamp.to_unix.to_u32, twin.atime
    assert_equal stamp.to_unix.to_u32, other.atime
  end

  # A tree deeper than the walk's ceiling raises instead of exhausting the
  # fiber stack; the small cap stands in for the real bound, which no tree
  # that fits PATH_MAX can reach.
  def test_a_scan_into_a_deeper_tree_raises
    Dir.mkdir_p(File.join(@root, "d1", "d2", "d3"))

    error = assert_raises(Error) do
      LocalTree.scan(["#{@root}/"], recursive: true, max_depth: 2)
    end

    assert_includes error.message, "deeper than"
  end

  def test_a_listed_walk_into_a_deeper_tree_raises
    Dir.mkdir_p(File.join(@root, "d1", "d2", "d3"))

    error = assert_raises(Error) do
      LocalTree.from_list(@root, FilesFrom.parse_all("d1/"), true, max_depth: 1)
    end

    assert_includes error.message, "deeper than"
  end

  # ---- a `/./` inside a listed name (issue 267) ---------------------------

  # `sub/./deep/c.txt` names what follows the marker: `deep` (implied) and
  # `deep/c.txt`, and nothing for `sub`, as stock sends the same name.
  def test_a_relative_root_marker_leaves_the_part_above_it_off_the_list
    assert_equal ["deep", "deep/c.txt"], names(from_list("sub/./deep/c.txt"))
  end

  # A `.` after the marker with more after it brings the transfer root along,
  # described by the part above the marker (`sub`), as `./sub` does for an
  # argument: the root's entry is implied, and carries no content of its own.
  def test_a_dot_after_the_marker_brings_the_part_above_it_as_the_root
    nodes = from_list("sub/././deep/c.txt")

    assert_equal [".", "deep", "deep/c.txt"], names(nodes)
    root = nodes.find! { |node| node.entry.name == "." }
    assert root.entry.implied_dir?
  end

  # `sub/./` is the contents of `sub` with no entry for `sub` itself.
  def test_a_marker_with_nothing_after_it_sends_the_contents
    listed = names(from_list("sub/./"))

    assert_includes listed, "b.txt"
    assert_includes listed, "deep"
    refute_includes listed, "sub"
  end

  # Without --relative the marker is only a dot: the last component travels,
  # as it does for `sub/deep/c.txt`.
  # One directory listed under two names is walked for each of them (measured:
  # stock sends `sub/deep` and `deep` with their contents).
  def test_a_directory_listed_with_and_without_a_marker_is_sent_under_both_names
    ["sub/deep/\nsub/./deep/\n", "sub/./deep/\nsub/deep/\n"].each do |list|
      assert_equal ["deep", "deep/c.txt", "sub", "sub/deep", "sub/deep/c.txt"], names(from_list(list)).sort!
    end
  end

  def test_without_relative_a_marker_names_the_last_component
    assert_equal ["c.txt"], names(from_list("sub/./deep/c.txt", relative: false))
  end

  # A trailing `/.` asks for the directory's contents as a trailing slash does
  # (issue 268): the same list, with and without recursion.
  def test_a_name_ending_in_a_dot_is_the_same_list_as_a_trailing_slash
    assert_equal names(from_list("sub/")), names(from_list("sub/."))
    assert_equal names(from_list("sub/", recursive: true)),
      names(from_list("sub/.", recursive: true))
    assert_equal names(from_list("sub/", relative: false)),
      names(from_list("sub/.", relative: false))
  end

  # ---- the contents of a listed directory without --relative (issue 271) ----

  # `sub/` without --relative sends the contents at the top, and the top is
  # the transfer root: it carries `sub`'s own attributes and stamp, as the root
  # of an argument `sub/` does, so the receiving side clears the destination
  # root under --delete and stamps it (stock sends `.` for it).
  def test_a_contents_name_without_relative_gives_the_top_its_own_entry
    nodes = from_list("sub/", relative: false)

    root = nodes.find! { |node| node.entry.name == "." }
    assert_equal File.info(File.join(@root, "sub")).modification_time.to_unix, root.entry.mtime
    assert root.entry.top_level?
    refute root.entry.implied_dir?
    assert_equal [".", "b.txt", "deep"], names(nodes)
  end

  # A directory stock cannot search (change_dir fails) is named by no entry at
  # all: the root keeps its own stamp, and the walk reports what it cannot read.
  def test_a_contents_name_for_a_directory_that_cannot_be_searched_has_no_top_entry
    sub = File.join(@root, "sub")
    File.chmod(sub, 0o644)
    begin
      refute_includes names(from_list("sub/", relative: false)), "."
    ensure
      File.chmod(sub, 0o755)
    end
  end

  # A name that is not a directory's contents has no top entry: a file name,
  # or a bare directory, sends what it sends and no `.`.
  def test_a_name_without_contents_gives_no_top_entry
    refute_includes names(from_list("sub/b.txt", relative: false)), "."
    refute_includes names(from_list("sub", relative: false)), "."
  end

  # The rules judge the top as they judge an argument's root: `--exclude=*`
  # leaves `.` in (stock stamps the root from the directory), and they judge the
  # children in the walk, so an excluded child goes while the rest is sent.
  def test_the_rules_judge_the_top_by_its_children
    everything = Rules.new
    everything.add("- *")
    assert_equal ["."], names(from_list("sub/", relative: false, rules: everything))

    one_directory = Rules.new
    one_directory.add("- deep/")
    assert_equal [".", "b.txt"], names(from_list("sub/", relative: false, rules: one_directory))
  end

  private def from_list(*paths : String, recursive : Bool = false, rules : Rules? = nil,
                        relative : Bool = true)
    names = paths.flat_map { |path| FilesFrom.parse_all(path) }
    LocalTree.from_list(@root, names, recursive, rules, relative: relative)
  end

  # ---- a list that reaches one directory twice (issue 273) -----------------

  # `sub` walks everything below it and `sub/deep` names one of those again:
  # each entry is in the list once, and the copy the list spells out is the
  # one kept, so the directory is named (`named`) and carries its contents.
  def test_a_directory_walked_and_named_is_described_once
    nodes = from_list("sub", "sub/deep", recursive: true)

    assert_equal ["sub", "sub/b.txt", "sub/deep", "sub/deep/c.txt"], names(nodes)
    assert nodes.find! { |node| node.entry.name == "sub/deep" }.named
  end

  def test_a_name_listed_three_times_is_described_once
    nodes = from_list("sub", "sub/", "sub/deep", recursive: true)

    assert_equal ["sub", "sub/b.txt", "sub/deep", "sub/deep/c.txt"], names(nodes)
  end

  def test_a_file_listed_inside_a_walked_directory_is_described_once
    assert_equal ["sub", "sub/b.txt", "sub/deep", "sub/deep/c.txt"],
      names(from_list("sub/b.txt", "sub", recursive: true))
  end

  # The implied parents of `sub/deep/c.txt` describe `sub` and `sub/deep` as
  # parents only. Walking `sub` reaches `sub/deep` as a directory with its
  # contents, and that copy is the one the list keeps.
  def test_an_implied_parent_the_walk_reaches_is_kept_as_its_content_copy
    nodes = from_list("sub/deep/c.txt", "sub", recursive: true)

    assert_equal ["sub", "sub/b.txt", "sub/deep", "sub/deep/c.txt"], names(nodes)
    refute nodes.find! { |node| node.entry.name == "sub/deep" }.entry.implied_dir?
    refute nodes.find! { |node| node.entry.name == "sub" }.entry.implied_dir?
  end

  # Without --relative the names lose their place: the contents of `sub/` put
  # `deep` at the top, and a bare `sub/deep` names it again. One entry each.
  def test_without_relative_a_directory_reached_twice_is_described_once
    nodes = from_list("sub/", "sub/deep", relative: false, recursive: true)

    assert_equal [".", "b.txt", "deep", "deep/c.txt"], names(nodes)
  end

  # ---- a name the list gives that is not there (issue 240) -----------------

  # Under --delete-missing-args a name the list gives under a directory it also
  # names travels as the typeless entry, beside its parent: that entry is the
  # request that the receiving side delete its copy.
  def test_a_missing_nested_name_under_delete_missing_is_a_typeless_entry
    nodes, errors, vanished = missing_list("sub/b.txt\nsub/gone\n",
      missing: LocalTree::MissingNames.new(delete_missing: true, ignore_missing: true))

    gone = nodes.find! { |node| node.entry.name == "sub/gone" }
    assert gone.entry.missing?, "the name should travel without a type"
    assert_empty errors
    assert_empty vanished
  end

  # The same name with no option is an error (exit 23) and no entry, and
  # stock says so in its words: a link_stat of the name's full path.
  def test_a_missing_nested_name_without_an_option_is_an_error
    nodes, errors, _ = missing_list("sub/gone\n", missing: LocalTree::MissingNames.new)

    refute nodes.any? { |node| node.entry.name == "sub/gone" }
    assert_equal ["rsync: [sender] link_stat \"#{File.join(@root, "sub/gone")}\" failed: " \
                  "No such file or directory (2)"], errors
  end

  # That error is not an I/O error for the receiving side: IOERR_GENERAL stops
  # its deletions, and stock lets them run past a missing name (measured at 27,
  # 30 and 31, issue 274). The change_dir failure without --relative still is one.
  def test_a_missing_listed_name_is_an_error_but_not_an_io_failure
    errors = [] of String
    failures = [] of String
    LocalTree.from_list(@root, FilesFrom.parse_all("sub/gone\n"), true,
      errors: errors, failures: failures)

    assert_equal 1, errors.size
    assert_empty failures
  end

  def test_a_name_whose_directory_cannot_be_entered_is_an_io_failure
    errors = [] of String
    failures = [] of String
    LocalTree.from_list(@root, FilesFrom.parse_all("nope/gone\n"), true, relative: false,
      errors: errors, failures: failures)

    assert_equal 1, errors.size
    assert_equal errors, failures
  end

  # --ignore-missing-args alone drops the name in silence.
  def test_a_missing_name_under_ignore_is_dropped_without_a_word
    nodes, errors, vanished = missing_list("sub/gone\n",
      missing: LocalTree::MissingNames.new(ignore_missing: true))

    refute nodes.any? { |node| node.entry.name == "sub/gone" }
    assert_empty errors
    assert_empty vanished
  end

  # A missing name below a directory that exists sends nothing for that
  # directory when the name is dropped: stock sends no `deep` for
  # `sub/./deep/gone` under --ignore-missing-args (measured with the port as
  # the sender).
  def test_a_missing_name_under_ignore_sends_no_parent_it_hangs_off
    nodes, errors, _ = missing_list("sub/./deep/gone\n",
      missing: LocalTree::MissingNames.new(ignore_missing: true))

    assert_empty names(nodes)
    assert_empty errors
  end

  # Under --delete-missing-args the typeless name travels with the directory it
  # hangs off (`deep`), as stock sends it too (measured: `a/./b/nothere` gives
  # `./b` on both sides).
  def test_a_missing_name_under_delete_missing_sends_its_parent
    nodes, errors, _ = missing_list("sub/./deep/gone\n",
      missing: LocalTree::MissingNames.new(delete_missing: true, ignore_missing: true))

    assert_equal ["deep", "deep/gone"], names(nodes)
    assert_empty errors
  end

  # A name whose directory is not there is "vanished" and sends no entry in an
  # incremental recursive run, which reports the first such directory only.
  def test_a_missing_directory_holds_the_name_in_an_incremental_walk
    nodes, errors, vanished = missing_list("nope/gone\n", recursive: true,
      missing: LocalTree::MissingNames.new(delete_missing: true, ignore_missing: true,
        inc_recurse: true))

    refute nodes.any?(&.entry.name.includes?("gone"))
    assert_equal [File.join(@root, "nope")], vanished
    assert_empty errors
  end

  # Without the incremental walk the name is sent with its typeless entry, and
  # the missing directory is still reported as vanished.
  def test_a_missing_directory_sends_the_name_without_the_incremental_walk
    nodes, _, vanished = missing_list("nope/gone\n", recursive: true,
      missing: LocalTree::MissingNames.new(delete_missing: true, ignore_missing: true))

    gone = nodes.find! { |node| node.entry.name == "nope/gone" }
    assert gone.entry.missing?
    assert_equal [File.join(@root, "nope")], vanished
  end

  # Without --relative the name's directory is the one stock changes into, so
  # a missing one is a change_dir failure whatever the option.
  def test_a_missing_directory_without_relative_is_a_change_dir_failure
    nodes, errors, vanished = missing_list("nope/gone\n", relative: false,
      missing: LocalTree::MissingNames.new(delete_missing: true, ignore_missing: true))

    assert_empty nodes
    assert_empty vanished
    assert_equal ["rsync: [sender] change_dir \"#{File.join(@root, "nope")}\" failed: " \
                  "No such file or directory (2)"], errors
  end

  # A `--files-from` list whose names the sender may not have, with what it
  # reported and what it counted as vanished.
  private def missing_list(*paths : String, missing : LocalTree::MissingNames,
                           recursive : Bool = false, relative : Bool = true) : {Array(LocalTree::Node), Array(String), Array(String)}
    names = paths.flat_map { |path| FilesFrom.parse_all(path) }
    errors = [] of String
    vanished = [] of String
    nodes = LocalTree.from_list(@root, names, recursive, nil, relative: relative,
      errors: errors, vanished: vanished, missing: missing)
    {nodes, errors, vanished}
  end

  # Runs *block* with this process standing in the test tree, which is what an
  # argument spelled `./name` is relative to.
  private def in_root(&)
    Dir.cd(@root) { yield }
  end

  # A file and a directory of one name, named by two arguments: stock sends both
  # copies in the first chunk, in either argument order, and the receiving side
  # keeps the directory. The walk therefore keeps the directory beside the file,
  # so the chunk of the directory's contents has a directory to belong to. A
  # walk that dropped the directory would name a directory the list never
  # listed, which the chunked writer refuses.
  def test_a_directory_is_named_beside_a_file_of_its_name_in_either_order
    Dir.mkdir_p(File.join(@root, "s", "q", "p"))
    File.write(File.join(@root, "s", "p"), "x")
    File.write(File.join(@root, "s", "q", "p", "f"), "y")

    [["#{@root}/s/p", "#{@root}/s/q/"], ["#{@root}/s/q/", "#{@root}/s/p"]].each do |sources|
      chunks = walk_chunks(sources, relative: false)
      copies = chunks.first.entries.select { |node| node.entry.name == "p" }
      kinds = copies.map { |node| node.entry.directory? ? 1 : 0 }.sort!
      assert_equal [0, 1], kinds, "both copies of p are in the first chunk"

      assert chunks.any? { |chunk| (parent = chunk.parent) && parent.entry.name == "p" && parent.entry.directory? },
        "the directory's own contents chunk is written for it"
    end
  end

  # Without --relative a `--files-from` name keeps only its last component: the
  # directories it hangs off are not sent, so a receiver never sees a parent it
  # did not ask for (stock's sender lists `a/b/f` as `f`).
  def test_without_relative_a_name_is_its_last_component
    assert_equal ["c.txt"], names(from_list("sub/deep/c.txt", relative: false))
  end

  # `dir/` without --relative puts the directory's contents at the top of the
  # list, with no entry named for the directory itself (measured against stock:
  # `a/b/` is `f`, not `b`) but a `.` for the transfer root, which stock sends
  # with the directory's attributes (issue 271): one level without -r, and the
  # whole subtree with it.
  def test_without_relative_a_trailing_slash_puts_the_contents_at_the_top
    assert_equal [".", "b.txt", "deep"], names(from_list("sub/", relative: false))
    assert_equal [".", "b.txt", "deep", "deep/c.txt"],
      names(from_list("sub/", recursive: true, relative: false))
  end

  # Two names with one last component are one entry, as stock keeps one of them.
  def test_without_relative_names_sharing_a_last_component_are_one_entry
    File.write(File.join(@root, "other", "b.txt"), "o\n")

    assert_equal ["b.txt"], names(from_list("sub/b.txt\nother/b.txt\n", relative: false))
  end

  # A listed directory without -r is a single bare entry under its own name.
  def test_without_relative_a_bare_directory_is_its_own_entry
    nodes = from_list("sub/deep\n", relative: false)

    assert_equal ["deep"], names(nodes)
    assert nodes.first.entry.implied_dir?
  end

  # `--no-dirs` with a list skips a directory the list names, and says so
  # (issue 283): stock's sending client prints "skipping directory sub" and
  # sends nothing for it. The parents of a listed file still travel.
  def test_no_dirs_skips_a_listed_directory_and_names_it
    skipped = [] of String
    nodes = LocalTree.from_list(@root, FilesFrom.parse_all("a.txt\nsub\n"), false,
      nodirs: true, skipped_dirs: skipped)

    assert_equal ["a.txt"], names(nodes)
    assert_equal ["sub"], skipped
  end

  def test_no_dirs_keeps_the_parents_of_a_listed_file
    skipped = [] of String
    nodes = LocalTree.from_list(@root, FilesFrom.parse_all("sub/b.txt\n"), false,
      nodirs: true, skipped_dirs: skipped)

    assert_equal ["sub", "sub/b.txt"], names(nodes)
    assert_empty skipped
  end

  # Without the switch a listed directory stays a bare entry, as it always has.
  def test_a_listed_directory_is_bare_without_no_dirs
    nodes = from_list("sub\n")

    assert_equal ["sub"], names(nodes)
  end

  # One chunk of a walk: the directory whose contents it holds, or nil for the
  # first chunk, which belongs to no directory the list names before it.
  record WalkChunk,
    parent : LocalTree::Node?,
    entries : Array(LocalTree::Node)

  # Every chunk a walk writes, the first one included: it is what the sending
  # side hands the chunk writer.
  private def walk_chunks(sources : Array(String),
                          protocol : Int32 = 31,
                          relative : Bool = true) : Array(WalkChunk)
    walk = LocalTree::Walk.new(sources, true, relative: relative, protocol: protocol)
    chunks = [WalkChunk.new(nil, walk.start)]
    while step = walk.next_chunk
      chunks << WalkChunk.new(step.parent, step.entries)
    end
    chunks
  end

  private def chunk_names(chunk : WalkChunk) : Array(String)
    chunk.entries.map(&.entry.name).sort! { |a, b| FileList.compare_names(a, b) }
  end

  private def names(nodes : Array(LocalTree::Node)) : Array(String)
    nodes.map(&.entry.name).sort! { |a, b| FileList.compare_names(a, b) }
  end

  private def top_names(nodes : Array(LocalTree::Node)) : Array(String)
    names(nodes.select(&.entry.top_level?))
  end
end
