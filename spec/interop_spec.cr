require "./spec_helper"
require "file_utils"

class InteropTest < Minitest::Test
  # Files the fixture tree covers: plain, empty, nested, a file big enough to
  # span several literal chunks, and a symlink.
  NESTED_TEXT = "nested line\n" * 2500
  DEEP_TEXT   = "deeper\n" * 400

  def test_push_to_stock_rsync_receiver
    with_trees do |source, dest|
      run_client(OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: dest)) do |session|
        OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run
      end

      assert_same_tree source, dest
    end
  end

  def test_pull_from_stock_rsync_sender
    with_trees do |source, dest|
      run_client(OpenRsyncCrystalCore::ServerArgs.build(options, :receiver, sources: ["#{source}/"])) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, options, dest).run
      end

      assert_same_tree source, dest
    end
  end

  def test_pull_reusing_the_local_copy
    with_trees do |source, dest|
      # A same-size copy with a different middle and an old timestamp forces
      # the receiver to offer real block checksums instead of asking for the
      # file whole.
      target = File.join(dest, "sub", "nested.txt")
      Dir.mkdir_p(File.dirname(target))
      File.write(target, NESTED_TEXT.sub("nested line", "changed line"))
      old = Time.unix(1_600_000_000)
      File.utime(old, old, target)

      run_client(OpenRsyncCrystalCore::ServerArgs.build(options, :receiver, sources: ["#{source}/"])) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, options, dest).run
      end

      assert_same_tree source, dest
    end
  end

  def test_push_honours_exclude_rules
    with_trees do |source, dest|
      rules = OpenRsyncCrystalCore::Rules.new
      rules.add("- sub/deep")
      rules.add("- empty.txt")

      run_client(OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: dest)) do |session|
        OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"], rules).run
      end

      expected = tree(source).reject do |name, _|
        name == "empty.txt" || name.starts_with?("sub/deep")
      end
      assert_equal expected, tree(dest)
    end
  end

  def test_push_sends_only_the_names_an_explicit_list_holds
    with_trees do |source, dest|
      names = OpenRsyncCrystalCore::FilesFrom.parse_all("hello.txt\nsub/\n")

      run_client(OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: dest)) do |session|
        OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"], names: names).run
      end

      expected = tree(source).select do |name, _|
        name == "hello.txt" || name == "sub" || name.starts_with?("sub/")
      end
      assert_equal expected, tree(dest)
    end
  end

  def test_pull_takes_only_the_names_an_explicit_list_holds
    with_trees do |source, dest|
      pull = options(files_from: true)
      names = OpenRsyncCrystalCore::FilesFrom.parse_all("hello.txt\nsub/\n")

      argv = OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver, sources: ["#{source}/"])
      run_client(argv) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, pull, dest, names: names).run
      end

      expected = tree(source).select do |name, _|
        name == "hello.txt" || name == "sub" || name.starts_with?("sub/")
      end
      assert_equal expected, tree(dest)
    end
  end

  def test_push_deletes_what_the_source_no_longer_holds
    with_trees do |source, dest|
      File.write(File.join(dest, "stale.txt"), "old\n")
      Dir.mkdir_p(File.join(dest, "gone"))
      File.write(File.join(dest, "gone", "old.txt"), "old\n")

      push = options(del: OpenRsyncCrystalCore::DeleteMode::Before)
      run_client(OpenRsyncCrystalCore::ServerArgs.build(push, :sender, sink: dest)) do |session|
        OpenRsyncCrystalCore::Sender.new(session, push, ["#{source}/"]).run
      end

      assert_same_tree source, dest
    end
  end

  def test_push_keeps_what_the_rules_protect_from_deletion
    with_trees do |source, dest|
      File.write(File.join(dest, "protected.txt"), "kept\n")
      File.write(File.join(dest, "stale.txt"), "old\n")

      rules = OpenRsyncCrystalCore::Rules.new
      rules.add("- protected.txt")

      push = options(del: OpenRsyncCrystalCore::DeleteMode::Before)
      run_client(OpenRsyncCrystalCore::ServerArgs.build(push, :sender, sink: dest)) do |session|
        OpenRsyncCrystalCore::Sender.new(session, push, ["#{source}/"], rules).run
      end

      assert_equal "kept\n", File.read(File.join(dest, "protected.txt"))
      refute File.exists?(File.join(dest, "stale.txt"))
    end
  end

  # The peer compares its copy against the digest in our file list, so this
  # only passes when that digest is the seedless whole-file MD4 stock rsync
  # expects.
  def test_push_with_checksum_skips_a_copy_the_peer_already_has
    with_trees do |source, dest|
      push = options(checksum: true)
      push_tree(push, source, dest)
      target = File.join(dest, "hello.txt")

      # Same bytes, different timestamp: only the digest can say they match.
      old = Time.unix(1_600_000_000)
      File.utime(old, old, target)
      before = File.info(target)

      push_tree(push, source, dest)

      after = File.info(target)
      assert before.same_file?(after), "the peer rewrote a file it already had"
      assert_equal File.info(File.join(source, "hello.txt")).modification_time.to_unix,
        after.modification_time.to_unix
      assert_equal "hello\n", File.read(target)
    end
  end

  def test_push_with_checksum_still_sends_a_copy_that_differs
    with_trees do |source, dest|
      push = options(checksum: true)
      push_tree(push, source, dest)
      target = File.join(dest, "hello.txt")

      # Same length and the same mtime as the source: only the digest tells
      # the peer that the bytes are stale.
      File.write(target, "hella\n")
      stamp = File.info(File.join(source, "hello.txt")).modification_time
      File.utime(stamp, stamp, target)

      push_tree(push, source, dest)

      assert_equal "hello\n", File.read(target)
    end
  end

  # A zero inode is a key stock rsync's hard-link table refuses, so this only
  # passes when the list carries the real device and inode of every file.
  def test_push_with_hard_links_carries_the_identity_the_peer_groups_by
    with_trees do |source, dest|
      File.link(File.join(source, "hello.txt"), File.join(source, "hello.again.txt"))

      push_tree(options(hard_links: true), source, dest)

      first = File.info(File.join(dest, "hello.txt"))
      second = File.info(File.join(dest, "hello.again.txt"))
      assert first.same_file?(second), "the peer did not make one inode of the pair"
      assert_equal "hello\n", File.read(File.join(dest, "hello.again.txt"))
    end
  end

  def test_pull_with_hard_links_makes_one_inode_of_the_group
    with_trees do |source, dest|
      File.link(File.join(source, "hello.txt"), File.join(source, "hello.again.txt"))

      pull_tree(options(hard_links: true), source, dest)

      first = File.info(File.join(dest, "hello.txt"))
      second = File.info(File.join(dest, "hello.again.txt"))
      assert first.same_file?(second), "the pair is still two separate files"
      assert_equal "hello\n", File.read(File.join(dest, "hello.again.txt"))
      assert_equal File.info(File.join(source, "hello.txt")).permissions, second.permissions

      # A second run finds the pair already linked and leaves it alone.
      pull_tree(options(hard_links: true), source, dest)
      assert first.same_file?(File.info(File.join(dest, "hello.txt"))),
        "a run recreated a link that was already right"
    end
  end

  # The delete scan reads the same list, so a follower is a wanted name and
  # never a candidate, whatever the timing of the deletions.
  def test_pull_with_hard_links_and_delete_leaves_the_group_alone
    with_trees do |source, dest|
      File.link(File.join(source, "hello.txt"), File.join(source, "hello.again.txt"))
      File.write(File.join(dest, "stale.txt"), "old\n")

      pull_tree(options(hard_links: true, del: OpenRsyncCrystalCore::DeleteMode::Before),
        source, dest)

      first = File.info(File.join(dest, "hello.txt"))
      second = File.info(File.join(dest, "hello.again.txt"))
      assert first.same_file?(second), "the deletions broke the group"
      refute File.exists?(File.join(dest, "stale.txt"))
    end
  end

  def test_push_with_copy_links_sends_what_the_links_point_at
    with_trees do |source, dest|
      File.symlink("sub", File.join(source, "dirlink"))
      File.symlink("hello.txt", File.join(source, "filelink"))

      push_tree(options(copy_links: true), source, dest)

      assert File.directory?(File.join(dest, "dirlink"))
      refute File.symlink?(File.join(dest, "dirlink"))
      assert_equal "nested line\n" * 2500, File.read(File.join(dest, "dirlink", "nested.txt"))
      assert File.file?(File.join(dest, "filelink"))
      refute File.symlink?(File.join(dest, "filelink"))
      assert_equal "hello\n", File.read(File.join(dest, "filelink"))
    end
  end

  def test_push_with_copy_dirlinks_follows_only_the_directory_links
    with_trees do |source, dest|
      File.symlink("sub", File.join(source, "dirlink"))
      File.symlink("hello.txt", File.join(source, "filelink"))

      push_tree(options(copy_dirlinks: true), source, dest)

      assert File.directory?(File.join(dest, "dirlink"))
      refute File.symlink?(File.join(dest, "dirlink"))
      assert File.symlink?(File.join(dest, "filelink"))
    end
  end

  def test_push_with_copy_unsafe_links_converts_only_the_escaping_ones
    with_trees do |source, dest|
      outside = File.join(File.dirname(source), "outside.txt")
      File.write(outside, "out\n")
      File.symlink("../outside.txt", File.join(source, "escape.link"))

      push_tree(options(copy_unsafe_links: true), source, dest)

      assert_equal "out\n", File.read(File.join(dest, "escape.link"))
      refute File.symlink?(File.join(dest, "escape.link"))
      assert File.symlink?(File.join(dest, "hello.link"))
    end
  end

  def test_pull_with_safe_links_drops_a_link_that_leaves_the_tree
    with_trees do |source, dest|
      File.symlink("/etc/hostname", File.join(source, "abs.link"))
      File.symlink("../secret", File.join(source, "escape.link"))

      pull_tree(options(safe_links: true), source, dest)

      refute File.symlink?(File.join(dest, "abs.link"))
      refute File.symlink?(File.join(dest, "escape.link"))
      assert File.symlink?(File.join(dest, "hello.link"))
      assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
    end
  end

  # The peer applies --safe-links itself when it receives, so the same tree
  # arrives without the links that could leave it.
  def test_push_with_safe_links_lets_the_peer_drop_an_escaping_link
    with_trees do |source, dest|
      File.symlink("/etc/hostname", File.join(source, "abs.link"))
      File.symlink("../secret", File.join(source, "escape.link"))

      push_tree(options, source, dest)
      assert File.symlink?(File.join(dest, "abs.link"))

      FileUtils.rm_rf(dest)
      Dir.mkdir_p(dest)

      push_tree(options(safe_links: true), source, dest)

      refute File.symlink?(File.join(dest, "abs.link"))
      refute File.symlink?(File.join(dest, "escape.link"))
      assert File.symlink?(File.join(dest, "hello.link"))
    end
  end

  # A destination symlink to a directory would be written through, so the
  # entry replaces it with the directory the sender described instead.
  def test_pull_replaces_a_destination_dirlink_with_a_real_directory
    with_trees do |source, dest|
      elsewhere = File.join(File.dirname(dest), "elsewhere")
      Dir.mkdir_p(elsewhere)
      File.symlink(elsewhere, File.join(dest, "sub"))

      pull_tree(options, source, dest)

      refute File.symlink?(File.join(dest, "sub"))
      assert File.directory?(File.join(dest, "sub"))
      assert_equal "nested line\n" * 2500, File.read(File.join(dest, "sub", "nested.txt"))
      assert_empty Dir.children(elsewhere)
    end
  end

  def test_pull_with_keep_dirlinks_writes_through_a_link_inside_the_sink
    with_trees do |source, dest|
      real = File.join(dest, "real")
      Dir.mkdir_p(real)
      File.symlink("real", File.join(dest, "sub"))

      pull_tree(options(keep_dirlinks: true), source, dest)

      assert File.symlink?(File.join(dest, "sub"))
      assert_equal "nested line\n" * 2500, File.read(File.join(real, "nested.txt"))
      assert_equal "deeper\n" * 400, File.read(File.join(real, "deep", "more.txt"))
    end
  end

  # openrsync would write through a link that leaves the sink; stock rsync
  # refuses. This port replaces the link, so the subtree stays inside.
  def test_pull_with_keep_dirlinks_refuses_to_write_outside_the_sink
    with_trees do |source, dest|
      elsewhere = File.join(File.dirname(dest), "elsewhere")
      Dir.mkdir_p(elsewhere)
      File.symlink(elsewhere, File.join(dest, "sub"))

      pull_tree(options(keep_dirlinks: true), source, dest)

      refute File.symlink?(File.join(dest, "sub"))
      assert File.directory?(File.join(dest, "sub"))
      assert_equal "nested line\n" * 2500, File.read(File.join(dest, "sub", "nested.txt"))
      assert_empty Dir.children(elsewhere)
    end
  end

  def test_pull_with_update_keeps_a_newer_copy
    with_trees do |source, dest|
      pull = options(update: true)
      pull_tree(pull, source, dest)
      target = File.join(dest, "hello.txt")

      # Newer and different: --update leaves the destination's version, and
      # does not even repair its timestamp.
      File.write(target, "hella\n")
      newer = File.info(File.join(source, "hello.txt")).modification_time + 1.hour
      File.utime(newer, newer, target)
      before = File.info(target)

      pull_tree(pull, source, dest)

      after = File.info(target)
      assert before.same_file?(after)
      assert_equal "hella\n", File.read(target)
      assert_equal newer.to_unix, after.modification_time.to_unix
    end
  end

  def test_pull_with_update_still_sends_an_older_copy
    with_trees do |source, dest|
      pull = options(update: true)
      pull_tree(pull, source, dest)
      target = File.join(dest, "hello.txt")

      File.write(target, "hella\n")
      old = Time.unix(1_600_000_000)
      File.utime(old, old, target)

      pull_tree(pull, source, dest)

      assert_equal "hello\n", File.read(target)
    end
  end

  def test_pull_with_ignore_existing_leaves_the_destination_alone
    with_trees do |source, dest|
      pull = options(ignore_existing: true)
      pull_tree(pull, source, dest)
      target = File.join(dest, "hello.txt")

      File.write(target, "hella\n")
      old = Time.unix(1_600_000_000)
      File.utime(old, old, target)

      pull_tree(pull, source, dest)

      assert_equal "hella\n", File.read(target)
    end
  end

  def test_pull_with_ignore_non_existing_leaves_a_missing_file_missing
    with_trees do |source, dest|
      pull_tree(options, source, dest)
      target = File.join(dest, "hello.txt")
      File.delete(target)

      pull_tree(options(ignore_non_existing: true), source, dest)

      refute File.exists?(target)
      assert_equal "nested line\n" * 2500, File.read(File.join(dest, "sub", "nested.txt"))
    end
  end

  def test_pull_with_checksum_skips_a_copy_we_already_have
    with_trees do |source, dest|
      pull = options(checksum: true)
      pull_tree(pull, source, dest)
      target = File.join(dest, "hello.txt")

      # Same bytes, different timestamp: only the digest can say they match.
      old = Time.unix(1_600_000_000)
      File.utime(old, old, target)
      before = File.info(target)

      pull_tree(pull, source, dest)

      assert before.same_file?(File.info(target)), "we rewrote a file we already had"
      assert_equal "hello\n", File.read(target)
    end
  end

  def test_pull_with_checksum_still_asks_for_a_copy_that_differs
    with_trees do |source, dest|
      pull = options(checksum: true)
      pull_tree(pull, source, dest)
      target = File.join(dest, "hello.txt")

      # Same length and the same mtime as the source: only the digest can
      # tell that the bytes are stale.
      File.write(target, "hella\n")
      stamp = File.info(File.join(source, "hello.txt")).modification_time
      File.utime(stamp, stamp, target)

      pull_tree(pull, source, dest)

      assert_equal "hello\n", File.read(target)
    end
  end

  def test_pull_with_size_only_keeps_a_copy_of_the_same_size
    with_trees do |source, dest|
      pull = options(size_only: true)
      pull_tree(pull, source, dest)
      target = File.join(dest, "hello.txt")

      # Same size, stale bytes, and an old timestamp: --size-only decides on
      # the length alone.
      File.write(target, "hella\n")
      old = Time.unix(1_600_000_000)
      File.utime(old, old, target)
      before = File.info(target)

      pull_tree(pull, source, dest)

      assert before.same_file?(File.info(target)), "a size-only run rewrote the file"
      assert_equal "hella\n", File.read(target)
    end
  end

  def test_pull_fixes_the_metadata_of_a_file_it_skips
    with_trees do |source, dest|
      pull = options
      pull_tree(pull, source, dest)
      target = File.join(dest, "hello.txt")
      origin = File.info(File.join(source, "hello.txt"))

      # Right bytes and timestamp, wrong permissions: nothing to transfer,
      # but the attributes still have to follow the source.
      File.chmod(target, 0o600)
      before = File.info(target)
      assert_equal origin.modification_time.to_unix, before.modification_time.to_unix

      pull_tree(pull, source, dest)

      after = File.info(target)
      assert before.same_file?(after), "the file was rewritten instead of fixed"
      assert_equal origin.permissions, after.permissions
    end
  end

  def test_pull_deletes_what_the_source_no_longer_holds
    with_trees do |source, dest|
      File.write(File.join(dest, "stale.txt"), "old\n")
      Dir.mkdir_p(File.join(dest, "gone"))
      File.write(File.join(dest, "gone", "old.txt"), "old\n")

      pull = options(del: OpenRsyncCrystalCore::DeleteMode::Before)
      run_client(OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver, sources: ["#{source}/"])) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, pull, dest).run
      end

      assert_same_tree source, dest
    end
  end

  def test_pull_keeps_what_the_rules_protect_from_deletion
    with_trees do |source, dest|
      File.write(File.join(dest, "protected.txt"), "kept\n")
      File.write(File.join(dest, "stale.txt"), "old\n")

      rules = OpenRsyncCrystalCore::Rules.new
      rules.add("- protected.txt")

      pull = options(del: OpenRsyncCrystalCore::DeleteMode::Before)
      run_client(OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver, sources: ["#{source}/"])) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, pull, dest, rules).run
      end

      assert_equal "kept\n", File.read(File.join(dest, "protected.txt"))
      refute File.exists?(File.join(dest, "stale.txt"))
    end
  end

  def test_pull_max_delete_caps_the_run
    with_trees do |source, dest|
      stale = %w[stale1.txt stale2.txt]
      stale.each { |name| File.write(File.join(dest, name), "old\n") }

      pull = options(del: OpenRsyncCrystalCore::DeleteMode::Before, max_delete: 1_i64)
      run_client(OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver, sources: ["#{source}/"])) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, pull, dest).run
      end

      assert_equal 1, stale.count { |name| File.exists?(File.join(dest, name)) }
    end
  end

  def test_pull_dry_run_deletes_nothing
    with_trees do |source, dest|
      File.write(File.join(dest, "stale.txt"), "old\n")

      pull = options(del: OpenRsyncCrystalCore::DeleteMode::Before,
        dry_run: OpenRsyncCrystalCore::DryRun::TransferOnly)
      run_client(OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver, sources: ["#{source}/"])) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, pull, dest).run
      end

      assert File.exists?(File.join(dest, "stale.txt"))
    end
  end

  def test_pull_honours_exclude_rules
    with_trees do |source, dest|
      rules = OpenRsyncCrystalCore::Rules.new
      rules.add("- hello.link")
      rules.add("- sub/deep")

      run_client(OpenRsyncCrystalCore::ServerArgs.build(options, :receiver, sources: ["#{source}/"])) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, options, dest, rules).run
      end

      expected = tree(source).reject do |name, _|
        name == "hello.link" || name.starts_with?("sub/deep")
      end
      assert_equal expected, tree(dest)
    end
  end

  def test_a_cleared_rule_list_does_not_filter_anything
    with_trees do |source, dest|
      rules = OpenRsyncCrystalCore::Rules.new
      rules.add("- *.txt")
      rules.add("!")

      run_client(OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: dest)) do |session|
        OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"], rules).run
      end

      assert_same_tree source, dest
    end
  end

  private def options(files_from : Bool = false,
                      checksum : Bool = false,
                      size_only : Bool = false,
                      hard_links : Bool = false,
                      copy_links : Bool = false,
                      copy_dirlinks : Bool = false,
                      copy_unsafe_links : Bool = false,
                      safe_links : Bool = false,
                      keep_dirlinks : Bool = false,
                      update : Bool = false,
                      ignore_existing : Bool = false,
                      ignore_non_existing : Bool = false,
                      del : OpenRsyncCrystalCore::DeleteMode = OpenRsyncCrystalCore::DeleteMode::None,
                      max_delete : Int64 = 0_i64,
                      dry_run : OpenRsyncCrystalCore::DryRun = OpenRsyncCrystalCore::DryRun::Disabled)
    OpenRsyncCrystalCore::Options.new(
      recursive: true,
      preserve_times: true,
      preserve_perms: true,
      preserve_links: true,
      files_from: files_from,
      checksum: checksum,
      size_only: size_only,
      hard_links: hard_links,
      copy_links: copy_links,
      copy_dirlinks: copy_dirlinks,
      copy_unsafe_links: copy_unsafe_links,
      safe_links: safe_links,
      keep_dirlinks: keep_dirlinks,
      update: update,
      ignore_existing: ignore_existing,
      ignore_non_existing: ignore_non_existing,
      del: del,
      max_delete: max_delete,
      dry_run: dry_run,
    )
  end

  # Starts stock rsync with `argv`, handshakes, runs the block, and insists on
  # a clean exit with nothing on stderr.
  private def push_tree(options : OpenRsyncCrystalCore::Options, source : String,
                        dest : String) : Nil
    run_client(OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: dest)) do |session|
      OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run
    end
  end

  private def pull_tree(options : OpenRsyncCrystalCore::Options, source : String,
                        dest : String) : Nil
    run_client(OpenRsyncCrystalCore::ServerArgs.build(options, :receiver, sources: ["#{source}/"])) do |session|
      OpenRsyncCrystalCore::Receiver.new(session, options, dest).run
    end
  end

  private def run_client(argv : Array(String), &) : Nil
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child))
    OpenRsyncCrystalCore::Handshake.client(session)
    yield session
    child.close_write
    # Read the peer's diagnostics to EOF first: it closes them as it exits, and
    # waiting first would close the stream under us.
    stderr = child.stderr.gets_to_end
    status = child.wait(30.seconds)
    assert_equal 0, status, "rsync exited #{status}: #{stderr}"
    assert_equal "", stderr
  end

  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-interop-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      build_fixture(source)
      Dir.mkdir_p(dest)
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def build_fixture(root : String) : Nil
    {
      "hello.txt"         => "hello\n",
      "empty.txt"         => "",
      "sub/nested.txt"    => NESTED_TEXT,
      "sub/deep/more.txt" => DEEP_TEXT,
    }.each do |name, content|
      path = File.join(root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
    end
    File.symlink("hello.txt", File.join(root, "hello.link"))
  end

  private def assert_same_tree(expected : String, actual : String) : Nil
    assert_equal tree(expected), tree(actual)
  end

  # Paths, contents, symlink targets and permission bits, plus file mtimes,
  # which only match when both sides preserved them.
  private def tree(root : String) : Hash(String, String)
    entries = {} of String => String
    prefix = root.ends_with?("/") ? root : "#{root}/"

    Dir.glob("#{prefix}**/*").sort!.each do |path|
      relative = path[prefix.size..]
      entries[relative] =
        if File.symlink?(path)
          "link:#{File.readlink(path)}"
        elsif File.directory?(path)
          "dir:#{perms(path)}"
        else
          info = File.info(path)
          "file:#{perms(path)}:#{info.modification_time.to_unix}:#{File.read(path)}"
        end
    end

    entries
  end

  private def perms(path : String) : String
    (File.info(path).permissions.value & 0o777).to_s(8)
  end
end
