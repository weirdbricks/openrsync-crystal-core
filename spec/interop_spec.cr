require "./spec_helper"
require "file_utils"

class InteropTest < Minitest::Test
  # Files the fixture tree covers: plain, empty, nested, a file big enough to
  # span several literal chunks, and a symlink. The nested one is 60,000 bytes,
  # which a transfer with no local copy sends as two literal runs of 32,768 and
  # 27,232 bytes, so both ends meet the chunking; at 30,000 it fitted a single
  # token and that path stayed untested.
  NESTED_TEXT = "nested line\n" * 5000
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
        OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"]).run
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
        OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"]).run
      end

      assert_same_tree source, dest
    end
  end

  # A pull of a few thousand files is where the two pipes between the ends fill
  # at once unless the requests go out while their answers are read: a stock
  # sender answers each request as it reads one, so once its answers have
  # nowhere to go it stops reading requests and both ends park. Measured: 2000
  # files of 4 KiB used to pull fine and 4090 to hang both processes.
  def test_pull_of_thousands_of_small_files_keeps_both_pipes_moving
    with_trees do |source, dest|
      5000.times { |i| File.write(File.join(source, "many#{i}.txt"), "x" * 4096) }
      # `--delete-before` is one of the four options that narrow a receiving
      # side to one whole list at any protocol, which is the shape under test.
      pull_tree(options(del: OpenRsyncCrystalCore::DeleteMode::Before), source,
        dest, protocol: 31)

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

  # `--no-dirs` with a list: a push skips the listed directory, says so on its
  # stdout as stock does, and sends nothing for it (issue 283).
  def test_push_with_no_dirs_skips_a_listed_directory
    with_trees do |source, dest|
      names = OpenRsyncCrystalCore::FilesFrom.parse_all("hello.txt\nsub\n")
      push = options.copy_with(recursive: false, nodirs: true)
      info = IO::Memory.new

      run_client(OpenRsyncCrystalCore::ServerArgs.build(push, :sender, sink: dest)) do |session|
        sender = OpenRsyncCrystalCore::Sender.new(session, push, ["#{source}/"], names: names)
        sender.info_output = info
        sender.run
      end

      assert_equal "skipping directory sub\n", info.to_s
      assert_equal tree(source).select { |name, _| name == "hello.txt" }, tree(dest)
    end
  end

  # A source stock's sender cannot change into is announced on the diagnostics
  # stream and counted as an I/O error (exit 23), whether it ends in a slash
  # (`gone/` is its own directory) or sits in a missing one (`nope/such` names
  # `nope`). The rest of the list still goes (issue 284).
  def test_push_announces_a_source_stock_cannot_enter
    with_trees do |source, dest|
      options = options().copy_with(recursive: false, ignore_missing_args: true)
      said = IO::Memory.new
      child = OpenRsyncCrystalCore::Transport::Child.new(
        OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: dest))
      session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
        local_version: OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL)
      OpenRsyncCrystalCore::Handshake.client(session)
      sender = OpenRsyncCrystalCore::Sender.new(session, options,
        ["#{source}/gone/", "#{source}/nope/such", "#{source}/hello.txt"])
      sender.diagnostics = said
      sender.run
      child.close_write
      child.stderr.gets_to_end
      # Stock's receiver exits 23 for the sender's I/O error; the names that
      # could be entered still went.
      assert_equal 23, child.wait(30.seconds)

      assert_equal "rsync: [sender] change_dir \"#{File.join(source, "gone")}\" failed: " \
                   "No such file or directory (2)\n" \
                   "rsync: [sender] change_dir \"#{File.join(source, "nope")}\" failed: " \
                   "No such file or directory (2)\n", said.to_s
      assert_equal 2_i64, sender.errors
      assert_equal tree(source).select { |name, _| name == "hello.txt" }, tree(dest)
    end
  end

  def test_pull_takes_only_the_names_an_explicit_list_holds
    with_trees do |source, dest|
      # `--files-from` implies `-R` in rsync's own parser, so that is what a
      # caller following rsync passes; without it the sender is told
      # `--no-relative` and the names lose their place under the source.
      pull = options(files_from: true, relative: true)
      names = OpenRsyncCrystalCore::FilesFrom.parse_all("hello.txt\nsub/\n")

      argv = OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver, sources: ["#{source}/"])
      run_client(argv) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, pull, dest, names: names, sources: ["#{source}/"]).run
      end

      expected = tree(source).select do |name, _|
        name == "hello.txt" || name == "sub" || name.starts_with?("sub/")
      end
      assert_equal expected, tree(dest)
    end
  end

  # A pull with an explicit name list hands it to the remote sender while the
  # file list comes back. Protocol 30 changes how the list itself is encoded,
  # not that forwarding, so both versions are checked.
  def test_pull_takes_only_the_names_an_explicit_list_holds_at_protocol_30
    with_trees do |source, dest|
      pull = options(files_from: true, relative: true)
      names = OpenRsyncCrystalCore::FilesFrom.parse_all("hello.txt\nsub/\n")

      argv = OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver,
        sources: ["#{source}/"], protocol: 30)
      run_client(argv, 30) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, pull, dest, names: names, sources: ["#{source}/"]).run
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
      assert_equal NESTED_TEXT, File.read(File.join(dest, "dirlink", "nested.txt"))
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
      assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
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
      assert_equal NESTED_TEXT, File.read(File.join(real, "nested.txt"))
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
      assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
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
      assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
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
        OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["#{source}/"]).run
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
        OpenRsyncCrystalCore::Receiver.new(session, pull, dest, rules, sources: ["#{source}/"]).run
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
        OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["#{source}/"]).run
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
        OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["#{source}/"]).run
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
        OpenRsyncCrystalCore::Receiver.new(session, options, dest, rules, sources: ["#{source}/"]).run
      end

      expected = tree(source).reject do |name, _|
        name == "hello.link" || name.starts_with?("sub/deep")
      end
      assert_equal expected, tree(dest)
    end
  end

  # A merge file the local caller names is the user's own list of rules: this
  # side reads it into the list and forwards the rules it holds, so a stock
  # rsync sender at protocol 27 lists exactly what the file allows. The
  # directive itself does not travel for a merge that excludes, since its
  # rules already do; the case is here so the local side of a merge stays
  # pinned against the real peer.
  def test_pull_with_a_local_merge_file_filters_at_the_peer
    with_trees do |source, dest|
      merge = File.join(File.dirname(source), "merge.rules")
      File.write(merge, "*.txt\n")

      rules = OpenRsyncCrystalCore::Rules.new
      rules.add("merge,- #{merge}")

      run_client(OpenRsyncCrystalCore::ServerArgs.build(options, :receiver, sources: ["#{source}/"])) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, options, dest, rules, sources: ["#{source}/"]).run
      end

      refute File.exists?(File.join(dest, "hello.txt"))
      refute File.exists?(File.join(dest, "sub", "nested.txt"))
      assert File.symlink?(File.join(dest, "hello.link"))
    end
  end

  # The id lists after the file list have to be what the peer expects, and a
  # non-root run cannot give a file away, so only the group is really set.
  def test_push_with_owners_names_the_ids_for_the_peer
    with_trees do |source, dest|
      push_tree(options(preserve_uids: true, preserve_gids: true), source, dest)

      assert_same_tree source, dest
      assert_equal File.info(File.join(source, "hello.txt")).owner_id,
        File.info(File.join(dest, "hello.txt")).owner_id
      assert_equal File.info(File.join(source, "hello.txt")).group_id,
        File.info(File.join(dest, "hello.txt")).group_id
    end
  end

  def test_pull_with_owners_remaps_the_ids_the_peer_names
    with_trees do |source, dest|
      pull_tree(options(preserve_uids: true, preserve_gids: true), source, dest)

      assert_same_tree source, dest
      assert_equal File.info(File.join(source, "hello.txt")).owner_id,
        File.info(File.join(dest, "hello.txt")).owner_id
      assert_equal File.info(File.join(source, "hello.txt")).group_id,
        File.info(File.join(dest, "hello.txt")).group_id
    end
  end

  # --relative keeps the whole named path, so the peer recreates the source
  # directory inside the sink instead of copying just its contents.
  def test_push_with_relative_keeps_the_named_path
    with_trees do |source, dest|
      Dir.cd(File.dirname(source)) do
        push_tree(options(relative: true), "source", dest)
      end

      sub = File.join(dest, "source")
      assert File.directory?(sub)
      assert_equal "hello\n", File.read(File.join(sub, "hello.txt"))
      assert_equal NESTED_TEXT, File.read(File.join(sub, "sub", "nested.txt"))
      assert File.symlink?(File.join(sub, "hello.link"))
      assert_equal ["source"], Dir.children(dest)
    end
  end

  # The directories a --relative name hangs off are entries of their own, so
  # their attributes travel; --no-implied-dirs leaves them out and the peer
  # makes them with default permissions instead.
  def test_push_with_relative_carries_the_attributes_of_implied_dirs
    with_trees do |source, dest|
      File.chmod(source, 0o700)
      File.chmod(File.join(source, "sub"), 0o700)

      push = options(relative: true)
      Dir.cd(File.dirname(source)) do
        run_client(OpenRsyncCrystalCore::ServerArgs.build(push, :sender, sink: dest)) do |session|
          OpenRsyncCrystalCore::Sender.new(session, push, ["source/sub/nested.txt"]).run
        end
      end

      assert_equal "700", perms(File.join(dest, "source"))
      assert_equal "700", perms(File.join(dest, "source", "sub"))
      assert_equal NESTED_TEXT, File.read(File.join(dest, "source", "sub", "nested.txt"))
    end
  end

  # A pull with --relative asks the peer for the whole path too, and the
  # receiver makes the directories the list names.
  def test_pull_with_relative_keeps_the_named_path
    with_trees do |source, dest|
      root = File.dirname(source)
      Dir.cd(root) do
        run_client(OpenRsyncCrystalCore::ServerArgs.build(options(relative: true), :receiver,
          sources: ["source/"])) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options(relative: true), dest, sources: ["source/"]).run
        end
      end

      sub = File.join(dest, "source")
      assert File.directory?(sub)
      assert_equal "hello\n", File.read(File.join(sub, "hello.txt"))
      assert_equal NESTED_TEXT, File.read(File.join(sub, "sub", "nested.txt"))
      assert File.symlink?(File.join(sub, "hello.link"))
    end
  end

  # A `-R` pull of an absolute source path: the stock sender writes wire names
  # with a leading slash, the receiver strips it and recreates the whole path
  # below the sink. Measured against stock rsync 3.5.0 itself (`-aR
  # /tmp/oar_src/sub/deep/f.txt` lands at `<dest>/tmp/oar_src/sub/deep/f.txt`).
  # The shared-prefix byte counts the slash, so the reader measures it against
  # the wire name rather than the stripped one.
  def test_a_relative_pull_of_an_absolute_source_path
    [27, 30, 31].each do |protocol|
      with_trees do |source, dest|
        name = File.join(source, "sub", "nested.txt")
        run_client(OpenRsyncCrystalCore::ServerArgs.build(options(relative: true), :receiver,
          sources: [name], protocol: protocol), protocol) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options(relative: true), dest, sources: [name]).run
        end
        landed = File.join(dest, name)
        assert File.file?(landed), "protocol #{protocol}: #{landed} missing; tree=#{tree(dest).inspect}"
        assert_equal NESTED_TEXT, File.read(landed)
      end
    end
  end

  # The same pull chunked (`i`): the chunk reader shares the wire-name fix.
  def test_a_chunked_relative_pull_of_an_absolute_source_path
    with_trees do |source, dest|
      name = File.join(source, "sub", "nested.txt")
      argv = OpenRsyncCrystalCore::ServerArgs.build(options(relative: true), :receiver,
        sources: [name], protocol: 31, inc_recurse: true)
      child = OpenRsyncCrystalCore::Transport::Child.new(argv)
      session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
        local_version: 31, inc_recurse_requested: true)
      OpenRsyncCrystalCore::Handshake.client(session)
      OpenRsyncCrystalCore::Receiver.new(session, options(relative: true), dest, sources: [name]).run
      child.close_write
      stderr = child.stderr.gets_to_end
      assert_equal 0, child.wait(30.seconds), stderr
      assert_equal "", stderr
      landed = File.join(dest, name)
      assert File.file?(landed), "chunked: #{landed} missing; tree=#{tree(dest).inspect}"
      assert_equal NESTED_TEXT, File.read(landed)
    end
  end

  # The push half: this side's walk of an absolute `-R` source writes the same
  # stripped names stock's sender writes, and a stock receiver recreates the
  # whole path below the sink.
  def test_a_relative_push_of_an_absolute_source_path
    with_trees do |source, dest|
      name = File.join(source, "sub", "nested.txt")
      argv = OpenRsyncCrystalCore::ServerArgs.build(options(relative: true), :sender,
        sink: dest, protocol: 31)
      run_client(argv, 31) do |session|
        OpenRsyncCrystalCore::Sender.new(session, options(relative: true), [name]).run
      end
      landed = File.join(dest, name)
      assert File.file?(landed), "push: #{landed} missing; tree=#{tree(dest).inspect}"
      assert_equal NESTED_TEXT, File.read(landed)
    end
  end

  # Below protocol 30 the peer leaves the implied parents out of the list and
  # this side makes them; from 30 it lists them marked as directories it
  # carries no content for, and the attributes stay the sink's own either way.
  # Below 30 stock's own sender leaves the parents out and its receiver refuses
  # that list (measured with the fake sender harness), so only 30 is exercised.
  def test_pull_with_no_implied_dirs_makes_the_parents_itself
    [30].each do |protocol|
      with_trees do |source, dest|
        File.chmod(File.join(source, "sub"), 0o700)
        pull = options(relative: true, noimpdirs: true)
        root = File.dirname(source)

        Dir.cd(root) do
          run_client(OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver,
            sources: ["source/sub/nested.txt"], protocol: protocol), protocol) do |session|
            OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["source/sub/nested.txt"]).run
          end
        end

        # The parents are made with the process's umask, as stock does (0755
        # under the usual 022, whatever the run's own umask is here).
        made = File.join(root, "umask-probe")
        Dir.mkdir_p(made)
        expected = perms(made)
        Dir.delete(made)
        assert_equal expected, perms(File.join(dest, "source")), "protocol #{protocol}"
        assert_equal expected, perms(File.join(dest, "source", "sub")), "protocol #{protocol}"
        assert_equal NESTED_TEXT, File.read(File.join(dest, "source", "sub", "nested.txt")),
          "protocol #{protocol}"
      end
    end
  end

  # -S leaves a long run of zeros as a hole instead of writing it out.
  def test_pull_with_sparse_leaves_the_zeros_unwritten
    with_trees do |source, dest|
      hole = 4096 * 64
      File.write(File.join(source, "zeros.bin"), Bytes.new(hole) + "tail".to_slice)
      target = File.join(dest, "zeros.bin")

      pull_tree(options(sparse: true), source, dest)

      assert_equal hole + 4, File.size(target)
      assert_equal "tail", File.read(target)[-4..]
      assert allocated(target) < hole, "the zeros were written out"
    end
  end

  # -S leaves a long run of zeros as a hole at protocol 30 too. The hole is
  # made by this side, so the check is that the 30 file list and channel did
  # not disturb the sparse path.
  def test_pull_with_sparse_leaves_the_zeros_unwritten_at_protocol_30
    with_trees do |source, dest|
      hole = 4096 * 64
      File.write(File.join(source, "zeros.bin"), Bytes.new(hole) + "tail".to_slice)
      target = File.join(dest, "zeros.bin")

      pull_tree(options(sparse: true), source, dest, protocol: 30)

      assert_equal hole + 4, File.size(target)
      assert_equal "tail", File.read(target)[-4..]
      assert allocated(target) < hole, "the zeros were written out"
    end
  end

  # The counters a caller reports on are filled as the transfer runs, and a
  # pull also learns what the peer said it moved.
  def test_a_pull_fills_in_the_transfer_stats
    with_trees do |source, dest|
      pull = options
      captured = [] of OpenRsyncCrystalCore::TransferStats

      run_client(OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver,
        sources: ["#{source}/"])) do |session|
        receiver = OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["#{source}/"])
        receiver.run
        captured << receiver.stats
      end

      stats = captured.first
      assert_equal 4_i64, stats.files_transferred
      assert stats.total_files > stats.files_transferred
      assert stats.total_size > 0
      assert stats.transferred_size >= stats.files_transferred
      assert stats.unmatched > 0, "a fresh pull sends everything as literals"
      assert stats.file_list_size > 0
      assert stats.peer_sent > 0, "the sender never reported what it wrote"
    end
  end

  def test_a_push_fills_in_the_transfer_stats
    with_trees do |source, dest|
      push = options
      captured = [] of OpenRsyncCrystalCore::TransferStats

      run_client(OpenRsyncCrystalCore::ServerArgs.build(push, :sender, sink: dest)) do |session|
        sender = OpenRsyncCrystalCore::Sender.new(session, push, ["#{source}/"])
        sender.run
        captured << sender.stats
      end

      stats = captured.first
      assert_equal 4_i64, stats.files_transferred
      assert stats.total_size > 0
      assert stats.unmatched > 0
      assert stats.file_list_size > 0
      assert stats.sent > stats.received
    end
  end

  # -i names every entry whose data or attributes moved, and says nothing
  # about a second run that finds everything already right.
  def test_a_pull_itemizes_what_it_changes
    with_trees do |source, dest|
      pull = options
      first = IO::Memory.new

      run_client(OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver,
        sources: ["#{source}/"])) do |session|
        receiver = OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["#{source}/"])
        receiver.itemize_io = first
        receiver.run
      end

      lines = first.to_s.lines
      assert_includes lines, ">f+++++++++ hello.txt"
      assert_includes lines, ">f+++++++++ empty.txt"
      assert_includes lines, "cd+++++++++ sub/"
      assert_includes lines, "cL+++++++++ hello.link -> hello.txt"

      second = IO::Memory.new
      run_client(OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver,
        sources: ["#{source}/"])) do |session|
        receiver = OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["#{source}/"])
        receiver.itemize_io = second
        receiver.run
      end

      assert_empty second.to_s.lines

      # A link whose target changed is a local change, not a transfer.
      File.delete(File.join(source, "hello.link"))
      File.symlink("empty.txt", File.join(source, "hello.link"))
      third = IO::Memory.new

      run_client(OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver,
        sources: ["#{source}/"])) do |session|
        receiver = OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["#{source}/"])
        receiver.itemize_io = third
        receiver.run
      end

      # The checksum slot says the target changed, and the line says to what; the
      # time slot depends on the second the new link was made in.
      assert third.to_s.lines.any? { |line| line.starts_with?("cLc") && line.ends_with?(" hello.link -> empty.txt") }
      assert_equal "empty.txt", File.readlink(File.join(dest, "hello.link"))
    end
  end

  # An attributes-only update is the one change `-i` had no way to report: the
  # data of such a file already matches, so every slot but the ACL's and the
  # attribute set's stays blank. Stock rsync prints `.f.......a.` and
  # `.f........x` for exactly these two, and so does this.
  def test_a_pull_itemizes_an_attribute_only_update
    with_trees do |source, dest|
      pull = options(acls: true, xattrs: true)
      argv = OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver,
        sources: ["#{source}/"], protocol: 31)

      # The first run moves everything, so nothing but attributes can differ
      # afterwards.
      run_client(argv, 31) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["#{source}/"]).run
      end

      # An ACL whose mask is the mode's own group bits, so only the ACL
      # changes: the mode stays what the sink already holds.
      spec_set_acl(File.join(source, "hello.txt"), [
        {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_USER, 4_u8, 1000_u32},
        {ACL_TAG_GROUP_OBJ, 4_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_MASK, 4_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
      ])
      spec_set_xattr(File.join(source, "empty.txt"), "user.tag", "hello")

      io = IO::Memory.new
      run_client(argv, 31) do |session|
        receiver = OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["#{source}/"])
        receiver.itemize_io = io
        receiver.run
      end

      lines = io.to_s.lines
      lines.sort!
      assert_equal [".f........x empty.txt", ".f.......a. hello.txt"], lines,
        "the sink's ACL and attribute set are what moved, and nothing else"
      refute_nil spec_xattr(File.join(dest, "hello.txt"), "system.posix_acl_access")
      assert_equal "hello", spec_xattr_text(File.join(dest, "empty.txt"), "user.tag")
    end
  end

  # -i marks a removal with a star, and a directory it removes with a slash.
  def test_a_pull_itemizes_what_it_deletes
    with_trees do |source, dest|
      File.write(File.join(dest, "stale.txt"), "old\n")
      Dir.mkdir_p(File.join(dest, "gone"))
      File.write(File.join(dest, "gone", "old.txt"), "old\n")

      pull = options(del: OpenRsyncCrystalCore::DeleteMode::Before)
      io = IO::Memory.new
      run_client(OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver,
        sources: ["#{source}/"])) do |session|
        receiver = OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["#{source}/"])
        receiver.itemize_io = io
        receiver.run
      end

      lines = io.to_s.lines
      assert_includes lines, "*deleting   stale.txt"
      assert_includes lines, "*deleting   gone/old.txt"
      assert_includes lines, "*deleting   gone/"
      refute File.exists?(File.join(dest, "stale.txt"))
    end
  end

  # -n changes nothing at all: no data, no directories, no metadata, but the
  # report still says what a real run would have done.
  def test_a_full_dry_run_pull_changes_nothing
    with_trees do |source, dest|
      pull = options(dry_run: OpenRsyncCrystalCore::DryRun::Full)
      io = IO::Memory.new

      run_client(OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver,
        sources: ["#{source}/"])) do |session|
        receiver = OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["#{source}/"])
        receiver.itemize_io = io
        receiver.run
      end

      assert_empty Dir.children(dest)
      assert_includes io.to_s.lines, ">f+++++++++ hello.txt"
      assert_includes io.to_s.lines, "cd+++++++++ sub/"
    end
  end

  # The same `-n` with the roles swapped: this side sends and stock receives,
  # and both processes were told not to transfer. The peer's generator still
  # names the files it would have taken, so what crosses is a request with no
  # block prologue behind it and the attributes-only answer one earns. Nothing
  # lands and nothing is claimed to have landed.
  def test_a_full_dry_run_push_changes_nothing
    [27, 30, 31].each do |protocol|
      with_trees do |source, dest|
        push = options(dry_run: OpenRsyncCrystalCore::DryRun::Full)

        push_tree(push, source, dest, protocol: protocol)

        assert_empty Dir.children(dest),
          "a dry run at #{protocol} wrote to the sink"
      end
    end
  end

  # The other dry mode reads the sender's data and throws it away: the peer
  # was not told -n, so its bytes still have to be consumed.
  def test_a_transfer_only_dry_run_consumes_without_writing
    with_trees do |source, dest|
      pull = options(dry_run: OpenRsyncCrystalCore::DryRun::TransferOnly)

      run_client(OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver,
        sources: ["#{source}/"])) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["#{source}/"]).run
      end

      assert_empty Dir.children(dest)
    end
  end

  # --ignore-times throws the quick check away: a file whose size and
  # timestamp already match is still sent.
  def test_pull_with_ignore_times_replaces_a_matching_copy
    with_trees do |source, dest|
      pull_tree(options, source, dest)
      target = File.join(dest, "hello.txt")
      before = File.info(target)

      pull_tree(options(ignore_times: true), source, dest)

      refute before.same_file?(File.info(target)), "the file was skipped"
      assert_equal "hello\n", File.read(target)
    end
  end

  # -O leaves a directory's timestamp alone while everything else still
  # follows the sender.
  def test_pull_with_omit_dir_times_skips_the_directory_time
    with_trees do |source, dest|
      old = Time.unix(1_600_000_000)
      File.utime(old, old, File.join(source, "sub"))

      pull_tree(options(omit_dir_times: true), source, dest)
      sub = File.join(dest, "sub")

      refute_equal old.to_unix, File.info(sub).modification_time.to_unix
      assert_equal perms(File.join(source, "sub")), perms(sub)

      # Without the flag the same directory does take the sender's time.
      pull_tree(options, source, dest)
      assert_equal old.to_unix, File.info(sub).modification_time.to_unix
    end
  end

  # A follower of a hard-link group has no data of its own, so its -i line
  # names a hard link rather than a transfer.
  def test_a_pull_itemizes_a_hard_link_follower
    with_trees do |source, dest|
      File.link(File.join(source, "hello.txt"), File.join(source, "hello.again.txt"))

      pull = options(hard_links: true)
      io = IO::Memory.new
      run_client(OpenRsyncCrystalCore::ServerArgs.build(pull, :receiver,
        sources: ["#{source}/"])) do |session|
        receiver = OpenRsyncCrystalCore::Receiver.new(session, pull, dest, sources: ["#{source}/"])
        receiver.itemize_io = io
        receiver.run
      end

      # A group the sink holds nowhere is led by its last name, as stock does,
      # so "hello.txt"'s data is the one that travels and "hello.again.txt" is
      # the follower.
      lines = io.to_s.lines
      assert_includes lines, ">f+++++++++ hello.txt"
      assert_includes lines, "hf+++++++++ hello.again.txt => hello.txt"
      assert File.info(File.join(dest, "hello.txt"))
        .same_file?(File.info(File.join(dest, "hello.again.txt")))
    end
  end

  # A one-byte file is the edge of the literal and digest paths: the whole file
  # is one short token, and the checksum that follows covers one byte.
  def test_a_single_byte_file_survives_both_directions
    with_trees do |source, dest|
      File.write(File.join(source, "one.txt"), "x")

      push_tree(options, source, dest)
      assert_equal "x", File.read(File.join(dest, "one.txt"))

      FileUtils.rm_rf(dest)
      Dir.mkdir_p(dest)

      pull_tree(options, source, dest)
      assert_equal "x", File.read(File.join(dest, "one.txt"))
    end
  end

  # A destination stamped outside the 32 bits the file list carries is a
  # perfectly valid file, and the conversion that reads its time used to raise
  # for it, ending the transfer. The reference truncates to the field's width
  # and carries on, so both the verdict and the report compare the same 32
  # bits. The first run takes the verdict path, the second the itemised one.
  def test_pull_with_a_timestamp_outside_the_wire_range
    with_trees do |source, dest|
      target = File.join(dest, "hello.txt")
      origin = File.info(File.join(source, "hello.txt")).modification_time.to_unix
      File.write(target, "hello\n")

      [Time.unix(-100_000), Time.unix(5_000_000_000)].each_with_index do |stamp, run|
        File.utime(stamp, stamp, target)
        reported = IO::Memory.new

        run_client(OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{source}/"])) do |session|
          receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"])
          receiver.itemize_io = reported if run == 1
          receiver.run
        end

        assert_equal "hello\n", File.read(target)
        assert_equal origin, File.info(target).modification_time.to_unix
        if run == 1
          assert_includes reported.to_s.lines, ">f..t...... hello.txt"
        end
      end
    end
  end

  # Without -t a time that moved cannot be put right, and -i says so with a
  # capital T. The comparison happens either way; only the letter depends on
  # whether the transfer sets times, which is what makes T a report and not a
  # missing feature.
  def test_a_pull_without_times_itemizes_a_time_it_cannot_set
    with_trees do |source, dest|
      pull_tree(options, source, dest)
      target = File.join(dest, "hello.txt")
      old = Time.unix(1_600_000_000)
      File.utime(old, old, target)

      keeps_nothing = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_perms: true, preserve_links: true)
      reported = IO::Memory.new

      run_client(OpenRsyncCrystalCore::ServerArgs.build(keeps_nothing, :receiver,
        sources: ["#{source}/"])) do |session|
        receiver = OpenRsyncCrystalCore::Receiver.new(session, keeps_nothing, dest, sources: ["#{source}/"])
        receiver.itemize_io = reported
        receiver.run
      end

      assert_includes reported.to_s.lines, ">f..T...... hello.txt"
    end
  end

  # --delete-excluded deletes what the rules hide even when no --delete timing
  # was named: the peer reads the pair as a delete transfer, so this side has
  # to reach the same names or the two ends disagree about the sink.
  def test_pull_with_delete_excluded_alone_removes_the_excluded_names
    with_trees do |source, dest|
      pull_tree(options, source, dest)
      File.write(File.join(dest, "skip.tmp"), "old\n")

      rules = OpenRsyncCrystalCore::Rules.new
      rules.add("- *.tmp")

      excl = options(del_excl: true)
      run_client(OpenRsyncCrystalCore::ServerArgs.build(excl, :receiver,
        sources: ["#{source}/"])) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, excl, dest, rules, sources: ["#{source}/"]).run
      end

      refute File.exists?(File.join(dest, "skip.tmp"))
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

  # Protocols 28 and 29 change the file list rather than the transfer: a
  # two-byte flag word, split device numbers, an identity only for a linked
  # entry and a digest only for a regular one. Each version runs in both
  # directions, because a mismatch shows up as a refused list (or a skipped
  # file) rather than as anything visible in the report.
  def test_push_to_stock_rsync_receiver_at_protocol_28
    with_trees do |source, dest|
      push_tree(options, source, dest, protocol: 28)
      assert_same_tree source, dest
    end
  end

  def test_pull_from_stock_rsync_sender_at_protocol_28
    with_trees do |source, dest|
      pull_tree(options, source, dest, protocol: 28)
      assert_same_tree source, dest
    end
  end

  def test_push_to_stock_rsync_receiver_at_protocol_29
    with_trees do |source, dest|
      push_tree(options, source, dest, protocol: 29)
      assert_same_tree source, dest
    end
  end

  def test_pull_from_stock_rsync_sender_at_protocol_29
    with_trees do |source, dest|
      pull_tree(options, source, dest, protocol: 29)
      assert_same_tree source, dest
    end
  end

  def test_pull_reusing_the_local_copy_at_protocol_29
    with_trees do |source, dest|
      target = File.join(dest, "sub", "nested.txt")
      Dir.mkdir_p(File.dirname(target))
      File.write(target, NESTED_TEXT.sub("nested line", "changed line"))
      old = Time.unix(1_600_000_000)
      File.utime(old, old, target)

      pull_tree(options, source, dest, protocol: 29)

      assert_same_tree source, dest
    end
  end

  # At 28 a non-regular entry carries no list digest, so a peer that expected
  # sixteen zero bytes would read the next entry's flag out of this one.
  def test_push_with_checksums_at_protocol_28
    with_trees do |source, dest|
      push_tree(options(checksum: true), source, dest, protocol: 28)
      assert_same_tree source, dest
    end
  end

  def test_pull_with_checksums_at_protocol_29
    with_trees do |source, dest|
      pull_tree(options(checksum: true), source, dest, protocol: 29)
      assert_same_tree source, dest
    end
  end

  # At 28 the peer sets the hard-link bit only on names that really share an
  # inode, and the sender's identity pair travels only for those.
  def test_push_keeps_hard_links_at_protocol_29
    with_trees do |source, dest|
      File.link(File.join(source, "hello.txt"), File.join(source, "hello.hard"))

      push_tree(options(hard_links: true), source, dest, protocol: 29)

      assert_same_tree source, dest
      assert_linked dest, "hello.txt", "hello.hard"
    end
  end

  def test_pull_keeps_hard_links_at_protocol_29
    with_trees do |source, dest|
      File.link(File.join(source, "hello.txt"), File.join(source, "hello.hard"))

      pull_tree(options(hard_links: true), source, dest, protocol: 29)

      assert_same_tree source, dest
      assert_linked dest, "hello.txt", "hello.hard"
    end
  end

  # A directory whose name sorts below the slash another directory carries is
  # exactly where a component-wise sort and rsync's path sort disagree, so both
  # directions would ask for the wrong index there: the peer refuses a request
  # for a directory it knows as a file, or the bytes land on the wrong name.
  def test_names_that_sort_near_the_slash_travel_at_protocol_29
    root = File.join(Dir.tempdir, "openrsync-order-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(File.join(source, "a b"))
      Dir.mkdir_p(File.join(source, "a"))
      File.write(File.join(source, "a b", "f"), "f\n")
      File.write(File.join(source, "a", "g"), "g\n")
      Dir.mkdir_p(dest)

      push_tree(options, source, dest, protocol: 29)
      assert_same_tree source, dest

      FileUtils.rm_rf(Dir.glob(File.join(dest, "*")))
      pull_tree(options, source, dest, protocol: 29)
      assert_same_tree source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A fifo is the one special this port can make as a non-root user, and it is
  # encoded through the split device number a 28 peer uses (major reused, one
  # byte of minor), so it exercises that path end to end.
  def test_push_carries_a_fifo_at_protocol_29
    with_trees do |source, dest|
      LibC.mkfifo(File.join(source, "a.fifo"), 0o644)
      specials = OpenRsyncCrystalCore::Options.new(
        recursive: true, preserve_times: true, preserve_perms: true,
        preserve_links: true, specials: true)

      push_tree(specials, source, dest, protocol: 29)

      assert_equal ::File::Type::Pipe, File.info(File.join(dest, "a.fifo")).type
    end
  end

  # Protocol 30 changes the preamble (a compatibility-flags word before the
  # seed), the file list's numeric forms, the index encoding, the checksum's
  # algorithm and seed order, and the closing marker. Both directions run here,
  # and the transfer cases that 28 and 29 get are repeated.
  def test_push_to_stock_rsync_receiver_at_protocol_30
    with_trees do |source, dest|
      push_tree(options, source, dest, protocol: 30)
      assert_same_tree source, dest
    end
  end

  def test_pull_from_stock_rsync_sender_at_protocol_30
    with_trees do |source, dest|
      pull_tree(options, source, dest, protocol: 30)
      assert_same_tree source, dest
    end
  end

  def test_pull_reusing_the_local_copy_at_protocol_30
    with_trees do |source, dest|
      target = File.join(dest, "sub", "nested.txt")
      Dir.mkdir_p(File.dirname(target))
      File.write(target, NESTED_TEXT.sub("nested line", "changed line"))
      old = Time.unix(1_600_000_000)
      File.utime(old, old, target)

      pull_tree(options, source, dest, protocol: 30)

      assert_same_tree source, dest
    end
  end

  def test_push_with_checksums_at_protocol_30
    with_trees do |source, dest|
      push_tree(options(checksum: true), source, dest, protocol: 30)
      assert_same_tree source, dest
    end
  end

  def test_pull_with_checksums_at_protocol_30
    with_trees do |source, dest|
      pull_tree(options(checksum: true), source, dest, protocol: 30)
      assert_same_tree source, dest
    end
  end

  def test_push_keeps_hard_links_at_protocol_30
    with_trees do |source, dest|
      File.link(File.join(source, "hello.txt"), File.join(source, "hello.hard"))

      push_tree(options(hard_links: true), source, dest, protocol: 30)

      assert_same_tree source, dest
      assert_linked dest, "hello.txt", "hello.hard"
    end
  end

  def test_pull_keeps_hard_links_at_protocol_30
    with_trees do |source, dest|
      File.link(File.join(source, "hello.txt"), File.join(source, "hello.hard"))

      pull_tree(options(hard_links: true), source, dest, protocol: 30)

      assert_same_tree source, dest
      assert_linked dest, "hello.txt", "hello.hard"
    end
  end

  # A push at 30 has to find the blocks the receiver already holds. A wrong
  # block checksum would still "work": every file would travel whole while the
  # transfer reported success, so the match count is what this pins.
  def test_a_push_at_protocol_30_matches_the_receivers_blocks
    with_trees do |source, dest|
      target = File.join(dest, "sub", "nested.txt")
      old = Time.unix(1_600_000_000)

      [27, 30].each do |protocol|
        Dir.mkdir_p(File.dirname(target))
        File.write(target, NESTED_TEXT.sub("nested line", "changed line"))
        File.utime(old, old, target)

        stats = OpenRsyncCrystalCore::TransferStats.new
        run_client(OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: dest,
          protocol: protocol), protocol) do |session|
          sender = OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"])
          sender.run
          stats = sender.stats
        end

        assert stats.matched > 0, "the receiver's blocks were not matched at #{protocol}"
        assert_same_tree source, dest
      end
    end
  end

  # The owner lists travel as byte-reduced numbers at 30, and the pull has to
  # read them before the count that closes the list.
  def test_owners_travel_at_protocol_30
    with_trees do |source, dest|
      owned = options(preserve_uids: true, preserve_gids: true)

      push_tree(owned, source, dest, protocol: 30)
      assert_same_tree source, dest

      FileUtils.rm_rf(Dir.glob(File.join(dest, "*")))
      pull_tree(owned, source, dest, protocol: 30)
      assert_same_tree source, dest
    end
  end

  def test_deletes_travel_at_protocol_30
    with_trees do |source, dest|
      File.write(File.join(dest, "stale.txt"), "gone\n")

      push_tree(options(del: OpenRsyncCrystalCore::DeleteMode::During), source, dest,
        protocol: 30)

      assert_same_tree source, dest
    end
  end

  def test_push_carries_a_fifo_at_protocol_30
    with_trees do |source, dest|
      LibC.mkfifo(File.join(source, "a.fifo"), 0o644)
      specials = OpenRsyncCrystalCore::Options.new(
        recursive: true, preserve_times: true, preserve_perms: true,
        preserve_links: true, specials: true)

      push_tree(specials, source, dest, protocol: 30)

      assert_equal ::File::Type::Pipe, File.info(File.join(dest, "a.fifo")).type
    end
  end

  # Protocol 31 closes a transfer with one more round than 30 does, and the
  # frame that ends it is answered both ways. A side that stops talking one
  # marker early leaves stock rsync waiting; one that talks one marker too long
  # desynchronises its goodbye, so both directions are checked.
  def test_push_to_stock_rsync_receiver_at_protocol_31
    with_trees do |source, dest|
      push_tree(options, source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  def test_pull_from_stock_rsync_sender_at_protocol_31
    with_trees do |source, dest|
      pull_tree(options, source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  def test_pull_reusing_the_local_copy_at_protocol_31
    with_trees do |source, dest|
      target = File.join(dest, "sub", "nested.txt")
      Dir.mkdir_p(File.dirname(target))
      File.write(target, NESTED_TEXT.sub("nested line", "changed line"))
      old = Time.unix(1_600_000_000)
      File.utime(old, old, target)

      pull_tree(options, source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  # Compression is the one feature whose negotiation changes the file list as
  # well as the token stream: asking for it advertises `v`, which also turns on
  # the byte-reduced flag word. Both directions at 30 and 31 cover the two name
  # lists and the token codec against the reference peer.
  def test_a_compressed_push_reaches_stock_rsync_at_protocol_30
    with_trees do |source, dest|
      push_tree(options(compress: true), source, dest, protocol: 30)

      assert_same_tree source, dest
    end
  end

  def test_a_compressed_pull_reaches_stock_rsync_at_protocol_30
    with_trees do |source, dest|
      pull_tree(options(compress: true), source, dest, protocol: 30)

      assert_same_tree source, dest
    end
  end

  def test_a_compressed_push_reaches_stock_rsync_at_protocol_31
    with_trees do |source, dest|
      push_tree(options(compress: true), source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  # A compressed delta is the case the codec is really for: the literal runs
  # and the reference runs interleave, and the receiver rebuilds the file from
  # its own copy plus the compressed stream.
  def test_a_compressed_delta_pull_reuses_the_local_copy
    with_trees do |source, dest|
      target = File.join(dest, "sub", "nested.txt")
      Dir.mkdir_p(File.dirname(target))
      File.write(target, NESTED_TEXT.sub("nested line", "changed line"))
      old = Time.unix(1_600_000_000)
      File.utime(old, old, target)

      pull_tree(options(compress: true), source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  # Below protocol 30 nothing is negotiated: a bare `-z` is the legacy `zlib`
  # stream, which both ends write with no list and which feeds a changed file's
  # matched blocks into the compressor's dictionary. Both directions at 27, 28
  # and 29, with and without an older copy of the nested file at the destination.
  def test_a_zlib_compressed_push_and_pull_reach_stock_rsync_below_30
    [27, 28, 29].each do |protocol|
      with_trees do |source, dest|
        push_tree(options(compress: true), source, dest, protocol: protocol)

        assert_same_tree source, dest
      end

      with_trees do |source, dest|
        seed_changed_copy(dest)
        push_tree(options(compress: true), source, dest, protocol: protocol)

        assert_same_tree source, dest
      end

      with_trees do |source, dest|
        seed_changed_copy(dest)
        pull_tree(options(compress: true), source, dest, protocol: protocol)

        assert_same_tree source, dest
      end
    end
  end

  # A named method below protocol 30 is the one the command line gave, as it is
  # above: stock rsync at 27 and 29 writes what `--compress-choice` names.
  def test_an_explicit_compression_choice_reaches_stock_rsync_below_30
    methods = [OpenRsyncCrystalCore::Compression::Zlibx,
               OpenRsyncCrystalCore::Compression::Zlib]
    methods << OpenRsyncCrystalCore::Compression::Zstd if OpenRsyncCrystalCore::Zstd.available?
    methods << OpenRsyncCrystalCore::Compression::Lz4 if OpenRsyncCrystalCore::Lz4.available?
    methods.each do |method|
      with_trees do |source, dest|
        seed_changed_copy(dest)
        push_tree(options(compress: true, compress_choice: method), source, dest, protocol: 27)

        assert_same_tree source, dest
      end

      with_trees do |source, dest|
        seed_changed_copy(dest)
        pull_tree(options(compress: true, compress_choice: method), source, dest, protocol: 29)

        assert_same_tree source, dest
      end
    end
  end

  # A level is the method's own number below protocol 30 too: a zlib level of
  # zero turns the stream off on both ends, so the transfer is plain.
  def test_a_zlib_compression_level_below_protocol_30_reaches_stock_rsync
    with_trees do |source, dest|
      push_tree(options(compress: true, compress_level: 9), source, dest, protocol: 28)

      assert_same_tree source, dest
    end

    with_trees do |source, dest|
      pull_tree(options(compress: true, compress_level: 0), source, dest, protocol: 28)

      assert_same_tree source, dest
    end
  end

  # A named method travels to the peer on its command line and skips both name
  # lists, so these are the explicit-choice forms stock rsync has always used
  # (`--new-compress` for zlibx and `--compress-choice=zstd` for zstd).
  def test_a_zlibx_choice_push_reaches_stock_rsync_without_negotiating
    with_trees do |source, dest|
      push_tree(options(compress: true, compress_choice: OpenRsyncCrystalCore::Compression::Zlibx),
        source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  def test_a_zlibx_choice_pull_reaches_stock_rsync_without_negotiating
    with_trees do |source, dest|
      pull_tree(options(compress: true, compress_choice: OpenRsyncCrystalCore::Compression::Zlibx),
        source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  def test_a_zstd_choice_push_reaches_stock_rsync_without_negotiating
    skip "libzstd is not installed" unless OpenRsyncCrystalCore::Zstd.available?

    with_trees do |source, dest|
      push_tree(options(compress: true, compress_choice: OpenRsyncCrystalCore::Compression::Zstd),
        source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  def test_a_zstd_choice_pull_reaches_stock_rsync_without_negotiating
    skip "libzstd is not installed" unless OpenRsyncCrystalCore::Zstd.available?

    with_trees do |source, dest|
      pull_tree(options(compress: true, compress_choice: OpenRsyncCrystalCore::Compression::Zstd),
        source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  # The legacy `zlib` stream: the peer is told to write it on its command line
  # (`--old-compress`), because rsync's name lists only offer it to a peer that
  # asks for it. Its matched data feeds the dictionary on both sides, which is
  # the part no other method has.
  def test_a_legacy_zlib_choice_push_reaches_stock_rsync
    with_trees do |source, dest|
      push_tree(options(compress: true, compress_choice: OpenRsyncCrystalCore::Compression::Zlib),
        source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  def test_a_legacy_zlib_choice_pull_reaches_stock_rsync
    with_trees do |source, dest|
      pull_tree(options(compress: true, compress_choice: OpenRsyncCrystalCore::Compression::Zlib),
        source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  # A delta is where the legacy dictionary matters: the literal runs are
  # compressed against blocks the peer already has, and only a matching
  # history decodes them.
  def test_a_legacy_zlib_delta_push_reuses_the_remote_copy
    with_trees do |source, dest|
      target = File.join(dest, "sub", "nested.txt")
      Dir.mkdir_p(File.dirname(target))
      File.write(target, NESTED_TEXT.sub("nested line", "changed line"))
      old = Time.unix(1_600_000_000)
      File.utime(old, old, target)

      push_tree(options(compress: true, compress_choice: OpenRsyncCrystalCore::Compression::Zlib),
        source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  # lz4 is only in this build when the shared library is, which is the same
  # condition the negotiation uses to offer it.
  def test_an_lz4_choice_push_reaches_stock_rsync
    skip "lz4 codec is not available" unless OpenRsyncCrystalCore::Lz4.available?

    with_trees do |source, dest|
      push_tree(options(compress: true, compress_choice: OpenRsyncCrystalCore::Compression::Lz4),
        source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  def test_an_lz4_choice_pull_reaches_stock_rsync
    skip "lz4 codec is not available" unless OpenRsyncCrystalCore::Lz4.available?

    with_trees do |source, dest|
      pull_tree(options(compress: true, compress_choice: OpenRsyncCrystalCore::Compression::Lz4),
        source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  # `--compress-level` is forwarded to the peer, so both ends write and read
  # the same stream at the level the caller named.
  def test_a_zlibx_level_is_honoured_in_both_directions
    [1, 9].each do |level|
      with_trees do |source, dest|
        push_tree(options(compress: true,
          compress_choice: OpenRsyncCrystalCore::Compression::Zlibx,
          compress_level: level), source, dest, protocol: 31)

        assert_same_tree source, dest
      end
    end
  end

  def test_a_zstd_level_is_honoured_in_both_directions
    skip "libzstd is not installed" unless OpenRsyncCrystalCore::Zstd.available?

    [1, 12].each do |level|
      with_trees do |source, dest|
        pull_tree(options(compress: true,
          compress_choice: OpenRsyncCrystalCore::Compression::Zstd,
          compress_level: level), source, dest, protocol: 31)

        assert_same_tree source, dest
      end
    end
  end

  # A zlib level of zero is rsync's way of asking for no compression at all:
  # both sides settle on a plain token stream even though the flag was given.
  def test_a_zero_zlib_level_leaves_a_plain_transfer
    with_trees do |source, dest|
      push_tree(options(compress: true,
        compress_choice: OpenRsyncCrystalCore::Compression::Zlibx,
        compress_level: 0), source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  # The suffix list travels on the receiving client's command line, where the
  # sending peer reads it. This port's own senders see it the way rsync's do,
  # which is where it would matter, so the transfer is the proof that the
  # argument is accepted by both ends.
  def test_a_skip_compress_list_travels_to_the_sending_peer
    with_trees do |source, dest|
      pull_tree(options(compress: true, skip_compress: "gz/jpg"), source, dest,
        protocol: 31)

      assert_same_tree source, dest
    end
  end

  def test_a_compressed_delta_push_reuses_the_remote_copy
    with_trees do |source, dest|
      target = File.join(dest, "sub", "nested.txt")
      Dir.mkdir_p(File.dirname(target))
      File.write(target, NESTED_TEXT.sub("nested line", "changed line"))
      old = Time.unix(1_600_000_000)
      File.utime(old, old, target)

      push_tree(options(compress: true), source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  def test_push_with_checksums_at_protocol_31
    with_trees do |source, dest|
      push_tree(options(checksum: true), source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  def test_pull_with_checksums_at_protocol_31
    with_trees do |source, dest|
      pull_tree(options(checksum: true), source, dest, protocol: 31)

      assert_same_tree source, dest
    end
  end

  def test_push_keeps_hard_links_at_protocol_31
    with_trees do |source, dest|
      File.link(File.join(source, "hello.txt"), File.join(source, "hello.hard"))

      push_tree(options(hard_links: true), source, dest, protocol: 31)

      assert_same_tree source, dest
      assert_linked dest, "hello.txt", "hello.hard"
    end
  end

  def test_pull_keeps_hard_links_at_protocol_31
    with_trees do |source, dest|
      File.link(File.join(source, "hello.txt"), File.join(source, "hello.hard"))

      pull_tree(options(hard_links: true), source, dest, protocol: 31)

      assert_same_tree source, dest
      assert_linked dest, "hello.txt", "hello.hard"
    end
  end

  # The deletion report and the round it closes are both protocol 31 additions,
  # so this is the one place the two ends could disagree about where the
  # transfer ends.
  def test_deletes_travel_at_protocol_31
    with_trees do |source, dest|
      File.write(File.join(dest, "stale.txt"), "gone\n")
      deleting = options(del: OpenRsyncCrystalCore::DeleteMode::During)

      pushed = OpenRsyncCrystalCore::TransferStats.new
      run_client(OpenRsyncCrystalCore::ServerArgs.build(deleting, :sender,
        sink: dest, protocol: 31), 31) do |session|
        sender = OpenRsyncCrystalCore::Sender.new(session, deleting, ["#{source}/"])
        sender.run
        pushed = sender.stats
      end
      refute File.exists?(File.join(dest, "stale.txt")), "the push left a stale name"
      # The receiving side reported the removal in the round 31 gives it, and
      # the report is read as counts rather than as an index.
      assert_equal 1_i64, pushed.deleted_files, "the deletion report was not read"

      File.write(File.join(dest, "stale.txt"), "gone\n")
      FileUtils.rm_rf(Dir.glob(File.join(dest, "sub")))

      pulled = OpenRsyncCrystalCore::TransferStats.new
      run_client(OpenRsyncCrystalCore::ServerArgs.build(deleting, :receiver,
        sources: ["#{source}/"], protocol: 31), 31) do |session|
        receiver = OpenRsyncCrystalCore::Receiver.new(session, deleting, dest, sources: ["#{source}/"])
        receiver.run
        pulled = receiver.stats
      end

      assert_same_tree source, dest
      # A pull removes the stale name here and reports it to the sender, which
      # echoes the counts back; both sides must survive that exchange.
      assert_equal 1_i64, pulled.deleted_files, "the pull did not count its deletion"
    end
  end

  # A fifo carries no device number from protocol 31 on, which is the field a
  # 30 list still spends two bytes on.
  def test_push_carries_a_fifo_at_protocol_31
    with_trees do |source, dest|
      LibC.mkfifo(File.join(source, "a.fifo"), 0o644)
      specials = OpenRsyncCrystalCore::Options.new(
        recursive: true, preserve_times: true, preserve_perms: true,
        preserve_links: true, specials: true)

      push_tree(specials, source, dest, protocol: 31)

      assert_equal ::File::Type::Pipe, File.info(File.join(dest, "a.fifo")).type
    end
  end

  def test_pull_carries_a_fifo_at_protocol_31
    with_trees do |source, dest|
      LibC.mkfifo(File.join(source, "a.fifo"), 0o644)
      specials = OpenRsyncCrystalCore::Options.new(
        recursive: true, preserve_times: true, preserve_perms: true,
        preserve_links: true, specials: true)

      pull_tree(specials, source, dest, protocol: 31)

      assert_equal ::File::Type::Pipe, File.info(File.join(dest, "a.fifo")).type
    end
  end

  # Protocol 31 carries the nanoseconds of each modification time, so a file
  # stamped inside a second arrives with the same sub-second value it left
  # with. The seconds match at every protocol; the nanoseconds only here.
  def test_nanosecond_times_travel_at_protocol_31
    with_trees do |source, dest|
      stamp = Time.unix_ns(1_700_000_000_123_456_789)
      path = File.join(source, "hello.txt")
      File.utime(stamp, stamp, path)
      link = File.join(source, "hello.link")

      push_tree(options, source, dest, protocol: 31)

      assert_equal 123_456_789, File.info(File.join(dest, "hello.txt")).modification_time.nanosecond,
        "the push lost the nanoseconds"

      FileUtils.rm_rf(Dir.glob(File.join(dest, "*")))
      pull_tree(options, source, dest, protocol: 31)

      assert_equal 123_456_789, File.info(File.join(dest, "hello.txt")).modification_time.nanosecond,
        "the pull lost the nanoseconds"
      # The link keeps its own stamp, set through the link rather than its
      # target.
      source_link = File.info(link, follow_symlinks: false)
      dest_link = File.info(File.join(dest, "hello.link"), follow_symlinks: false)
      assert_equal source_link.modification_time.to_unix, dest_link.modification_time.to_unix
    end
  end

  # `-X` puts every entry's extended attributes in the file list, and the
  # receiving side applies them before a received file is renamed into place.
  # Both directions are checked at 30 and 31, because the block is spelled with
  # the byte-reduced integers that version added.
  def test_a_pull_carries_extended_attributes
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        attach_attributes(source)

        pull_tree(options(xattrs: true), source, dest, protocol: protocol)

        assert_same_tree source, dest
        assert_equal xattr_tree(source), xattr_tree(dest),
          "the pull lost an attribute at protocol #{protocol}"
      end
    end
  end

  def test_a_push_carries_extended_attributes
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        attach_attributes(source)

        push_tree(options(xattrs: true), source, dest, protocol: protocol)

        assert_same_tree source, dest
        assert_equal xattr_tree(source), xattr_tree(dest),
          "the push lost an attribute at protocol #{protocol}"
      end
    end
  end

  # A dry run changes nothing on disk, attributes included: the sink keeps the
  # set it had even where the source's differs.
  def test_a_dry_run_leaves_the_sinks_attributes_alone
    with_trees do |source, dest|
      attach_attributes(source)
      pull_tree(options(xattrs: true), source, dest, protocol: 31)
      before = xattr_tree(dest)

      File.delete(File.join(source, "hello.txt")) if File.exists?(File.join(source, "hello.txt"))
      File.write(File.join(source, "hello.txt"), "hello\n")
      spec_set_xattr(File.join(source, "hello.txt"), "user.tag", "changed")
      pull_tree(options(xattrs: true, dry_run: OpenRsyncCrystalCore::DryRun::Full),
        source, dest, protocol: 31)

      assert_equal before, xattr_tree(dest), "a dry run changed the sink's attributes"
    end
  end

  # The other dry mode leaves the peer believing it may transfer, so this side
  # must not set the attribute flag at all: a value fetched for a sink nothing
  # is putting it on would be bytes paid for and thrown away. Nothing changes
  # and nothing crosses.
  def test_a_transfer_only_dry_run_fetches_no_attribute_value
    with_trees do |source, dest|
      long = "A" * 40
      spec_set_xattr(File.join(source, "hello.txt"), "user.big", long)
      pull_tree(options(xattrs: true), source, dest, protocol: 31)
      target = File.join(dest, "hello.txt")
      spec_set_xattr(target, "user.big", "B" * 40)
      stamp = File.info(target).modification_time

      pull = options(xattrs: true,
        dry_run: OpenRsyncCrystalCore::DryRun::TransferOnly)
      receiver = receiver_for(pull, source, dest, protocol: 31)

      assert_equal 0, receiver.xattr_values_received,
        "a dry run must not ask the peer for attribute values"
      assert_equal "B" * 40, spec_xattr_text(target, "user.big"),
        "a dry run changed the sink's attributes"
      assert_equal stamp, File.info(target).modification_time
    end
  end

  # The attribute set on the sink is the source's, so a name the source does
  # not carry is removed even though the file itself is already right: this is
  # the attributes-only update, which transfers no data at all.
  def test_a_destination_attribute_the_source_lacks_is_removed
    with_trees do |source, dest|
      attach_attributes(source)
      pull_tree(options(xattrs: true), source, dest, protocol: 31)
      target = File.join(dest, "hello.txt")
      spec_set_xattr(target, "user.stale", "stale")
      stamp = File.info(target).modification_time

      pull_tree(options(xattrs: true), source, dest, protocol: 31)

      assert_nil spec_xattr(target, "user.stale"), "the stale attribute survived"
      assert_equal xattr_tree(source), xattr_tree(dest)
      assert_equal stamp, File.info(target).modification_time,
        "the file was rewritten instead of taking an attribute update"
    end
  end

  # The values `-X` lists by digest are fetched by the round that follows the
  # transfer, in both directions: one byte, the 32-byte limit itself, and three
  # lengths past it. The 2048-byte value is the one that would have cost the
  # list sixteen bytes whatever its length; here it crosses as itself.
  def test_a_long_value_crosses_in_either_direction
    [30, 31].each do |protocol|
      lengths = [1, 32, 33, 40, 2048]

      with_trees do |source, dest|
        attach_long_attributes(source, lengths)

        pull_tree(options(xattrs: true), source, dest, protocol: protocol)

        assert_same_tree source, dest
        assert_long_attributes(dest, lengths, "the pull")
        assert_equal xattr_tree(source), xattr_tree(dest),
          "the pull lost an attribute at protocol #{protocol}"
      end

      with_trees do |source, dest|
        attach_long_attributes(source, lengths)

        push_tree(options(xattrs: true), source, dest, protocol: protocol)

        assert_same_tree source, dest
        assert_long_attributes(dest, lengths, "the push")
        assert_equal xattr_tree(source), xattr_tree(dest),
          "the push lost an attribute at protocol #{protocol}"
      end
    end
  end

  # A directory carries an attribute set of its own and has no data to
  # transfer, so the round is the only thing that can move a value too long for
  # the list to it. (A symlink's own set is the same case and cannot be built
  # here: the kernel refuses every extended attribute on a symbolic link to an
  # unprivileged process, `user.*` and `trusted.*` alike, so there is no
  # fixture this suite could set one on.)
  def test_a_long_value_reaches_a_directory
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        long = "A" * 40
        spec_set_xattr(File.join(source, "sub"), "user.dir", long)

        pull_tree(options(xattrs: true), source, dest, protocol: protocol)

        assert_equal long, spec_xattr_text(File.join(dest, "sub"), "user.dir"),
          "the pull lost a directory's long value at protocol #{protocol}"
      end

      with_trees do |source, dest|
        long = "A" * 40
        spec_set_xattr(File.join(source, "sub"), "user.dir", long)

        push_tree(options(xattrs: true), source, dest, protocol: protocol)

        assert_equal long, spec_xattr_text(File.join(dest, "sub"), "user.dir"),
          "the push lost a directory's long value at protocol #{protocol}"
      end
    end
  end

  # The same resolution in the sending direction: a stock receiver whose sink
  # already holds the long value compares its own copy against the digest and
  # asks for nothing, so the value costs no bytes on the wire even though the
  # file itself is sent again.
  def test_a_push_does_not_resend_a_long_value_the_sink_already_holds
    with_trees do |source, dest|
      long = "A" * 40
      spec_set_xattr(File.join(source, "hello.txt"), "user.big", long)
      push_tree(options(xattrs: true), source, dest, protocol: 31)

      File.write(File.join(source, "hello.txt"), "hello again\n")
      sender = sender_for(options(xattrs: true), source, dest, protocol: 31)

      assert_equal 0, sender.xattr_values_answered,
        "the long value the sink already held should not have been sent"
      assert_equal long, spec_xattr_text(File.join(dest, "hello.txt"), "user.big"),
        "the file landed without the value it already had"
      assert_equal "hello again\n", File.read(File.join(dest, "hello.txt"))
    end
  end

  # An attribute-only difference is not a reason to rewrite the file: the round
  # asks for the values the list could only describe and answers them, and the
  # data of an entry whose size and stamp already match is never asked for.
  def test_an_attribute_only_difference_transfers_no_data
    with_trees do |source, dest|
      long = "A" * 40
      spec_set_xattr(File.join(source, "hello.txt"), "user.big", long)
      pull_tree(options(xattrs: true), source, dest, protocol: 31)
      target = File.join(dest, "hello.txt")
      stamp = File.info(target).modification_time
      inode = inode(target)
      assert_equal long, spec_xattr_text(target, "user.big")

      # The same file with a different long value, and nothing else changed.
      spec_set_xattr(File.join(source, "hello.txt"), "user.big", "B" * 40)
      options = options(xattrs: true)
      receiver = receiver_for(options, source, dest, protocol: 31)

      assert_equal "B" * 40, spec_xattr_text(target, "user.big")
      assert_equal 0, receiver.stats.files_transferred,
        "an attribute-only difference transferred the file"
      assert_equal 1, receiver.xattr_values_received,
        "the new value should have crossed the wire"
      assert_equal stamp, File.info(target).modification_time
      assert_equal inode, inode(target), "the file was replaced instead of updated"
    end
  end

  # A delta whose destination already holds the same long value resolves it
  # locally: the digest matches the copy the sink has, so the receiver asks for
  # nothing, and the file is still dressed from that copy when its bytes land
  # in a new inode.
  def test_a_delta_resolves_a_long_value_the_sink_already_holds
    with_trees do |source, dest|
      long = "A" * 40
      spec_set_xattr(File.join(source, "hello.txt"), "user.big", long)
      pull_tree(options(xattrs: true), source, dest, protocol: 31)

      # The file's data changes, so it has to be sent again, but the long
      # attribute stays exactly as it was.
      File.write(File.join(source, "hello.txt"), "hello again\n")
      options = options(xattrs: true)
      receiver = receiver_for(options, source, dest, protocol: 31)

      assert_equal 1, receiver.stats.files_transferred,
        "the changed file should have been sent"
      assert_equal 0, receiver.xattr_values_received,
        "the long value the sink already held should not have been fetched"
      assert_equal long, spec_xattr_text(File.join(dest, "hello.txt"), "user.big"),
        "the file landed without the value it already had"
      assert_equal "hello again\n", File.read(File.join(dest, "hello.txt"))
    end
  end

  # `-A` puts each entry's access ACL in the file list, and a directory's
  # default ACL right after it. What is compared is the kernel's own bytes on
  # both sides, not this port's idea of an ACL: a `-A` transfer is right when
  # `system.posix_acl_access` and `_default` hold the same blob on the sink as
  # on the source, for every name in the tree.
  def test_a_pull_carries_access_control_lists
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        attach_acls(source)

        pull_tree(options(acls: true), source, dest, protocol: protocol)

        assert_same_tree source, dest
        assert_equal acl_tree(source), acl_tree(dest),
          "the pull lost an ACL at protocol #{protocol}"
      end
    end
  end

  # A socket is not carried by `-a`, so the fixture's symlink is the one entry
  # `-A` leaves alone: a link has no permissions of its own, and neither side
  # may end up with an ACL attribute on it.
  def test_a_pull_leaves_a_symlink_without_an_acl
    with_trees do |source, dest|
      attach_acls(source)

      pull_tree(options(acls: true), source, dest, protocol: 31)

      assert_nil spec_xattr(File.join(dest, "hello.link"), "system.posix_acl_access")
    end
  end

  # The destination's own ACLs are not the sender's to keep: an ACL the source
  # does not carry is taken off the sink, and one it starts carrying is put
  # there, both without a byte of file data moving (the file already matches).
  def test_the_sinks_acl_follows_the_source_without_a_transfer
    with_trees do |source, dest|
      attach_acls(source)
      pull_tree(options(acls: true), source, dest, protocol: 31)
      target = File.join(dest, "hello.txt")
      stamp = File.info(target).modification_time
      refute_nil spec_xattr(target, "system.posix_acl_access")

      # The source stops having an ACL at all: three mode-derived entries are
      # not an ACL the kernel stores, so the attribute goes away.
      spec_set_acl(File.join(source, "hello.txt"), [
        {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_GROUP_OBJ, 4_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
      ])
      pull_tree(options(acls: true), source, dest, protocol: 31)

      assert_nil spec_xattr(target, "system.posix_acl_access"), "the stale ACL survived"
      assert_equal stamp, File.info(target).modification_time,
        "the file was rewritten instead of taking an ACL update"

      # And it gains one again, with a group entry this time.
      spec_set_acl(File.join(source, "hello.txt"), [
        {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_USER, 7_u8, 1000_u32},
        {ACL_TAG_GROUP_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
      ])
      pull_tree(options(acls: true), source, dest, protocol: 31)

      assert_equal acl_tree(source), acl_tree(dest)
    end
  end

  # A destination directory that already carries a default ACL the source does
  # not have loses it, and — because it goes before any child is created — the
  # names below it are not made with it either.
  def test_a_stale_default_acl_does_not_reach_the_directories_children
    with_trees do |source, dest|
      stale = File.join(dest, "sub")
      Dir.mkdir_p(stale)
      spec_set_acl(stale, [
        {ACL_TAG_USER_OBJ, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_USER, 7_u8, 1000_u32},
        {ACL_TAG_GROUP_OBJ, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 7_u8, ACL_ID_UNDEFINED},
      ], default: true)

      pull_tree(options(acls: true), source, dest, protocol: 31)

      assert_nil spec_xattr(stale, "system.posix_acl_default"), "the stale default ACL survived"
      assert_nil spec_xattr(File.join(dest, "sub", "nested.txt"), "system.posix_acl_access"),
        "a name created below the directory inherited an ACL nobody described"
      assert_equal acl_tree(source), acl_tree(dest)
    end
  end

  # A dry run changes nothing on disk, ACLs included: the sink keeps the ACLs
  # it had even where the source's differ.
  def test_a_dry_run_leaves_the_sinks_acls_alone
    with_trees do |source, dest|
      attach_acls(source)
      pull_tree(options(acls: true), source, dest, protocol: 31)
      before = acl_tree(dest)

      # Everything about the source's ACLs changes, and a file that has none
      # gains one, so a dry run that applied anything would show it.
      spec_set_acl(File.join(source, "hello.txt"), [
        {ACL_TAG_USER_OBJ, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_GROUP_OBJ, 5_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 5_u8, ACL_ID_UNDEFINED},
      ])
      spec_set_acl(File.join(source, "empty.txt"), [
        {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_USER, 4_u8, 1001_u32},
        {ACL_TAG_GROUP_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_MASK, 4_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
      ])

      [OpenRsyncCrystalCore::DryRun::Full,
       OpenRsyncCrystalCore::DryRun::TransferOnly].each do |dry|
        pull_tree(options(acls: true, dry_run: dry), source, dest, protocol: 31)

        assert_equal before, acl_tree(dest), "a #{dry} dry run changed the sink's ACLs"
      end
    end
  end

  # `-A` and `-X` on one command line: the ACL block and the attribute block
  # sit side by side in every entry, and a stock peer also copies the ACL into
  # the attribute set. The ACL block is the authoritative one, and the copy is
  # a `system.*` name this side may not write anyway, so it is dropped rather
  # than applied twice over.
  def test_a_pull_carries_acls_and_attribute_sets_together
    with_trees do |source, dest|
      attach_acls(source)
      attach_attributes(source)

      pull_tree(options(acls: true, xattrs: true), source, dest, protocol: 31)

      assert_same_tree source, dest
      assert_equal acl_tree(source), acl_tree(dest)
      assert_equal xattr_tree(source), xattr_tree(dest)
    end
  end

  # And the same block in the sending direction: the sink's own
  # `system.posix_acl_access`/`_default` bytes have to be the source's, for the
  # same four shapes and at both protocols the block exists at. This is where a
  # strip that takes away too much — or too little — shows: the pull tests only
  # ever read the reference's own stripping, while here this side writes it.
  def test_a_push_carries_access_control_lists
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        attach_acls(source)

        push_tree(options(acls: true), source, dest, protocol: protocol)

        assert_same_tree source, dest
        assert_equal acl_tree(source), acl_tree(dest),
          "the push lost an ACL at protocol #{protocol}"
      end
    end
  end

  # `-A` and `-X` on one command line, pushed: the ACL block and the attribute
  # block sit side by side in every entry the sender writes, and the ACL still
  # lands as one attribute on the sink rather than being written twice.
  def test_a_push_carries_acls_and_attribute_sets_together
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        attach_acls(source)
        attach_attributes(source)

        push_tree(options(acls: true, xattrs: true), source, dest, protocol: protocol)

        assert_same_tree source, dest
        assert_equal acl_tree(source), acl_tree(dest),
          "the push lost an ACL at protocol #{protocol}"
        assert_equal xattr_tree(source), xattr_tree(dest),
          "the push lost an attribute at protocol #{protocol}"
      end
    end
  end

  # The four ACL shapes `-A` has to carry, none of which the fixture carries on
  # its own: a named user entry; an ACL that is only a mask, which is the one
  # access ACL whose mask travels; a file with no ACL at all; and a directory
  # whose default ACL the names below it inherit, so a child created by the
  # transfer has to end up without one.
  private def attach_acls(root : String) : Nil
    spec_set_acl(File.join(root, "hello.txt"), [
      {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_USER, 7_u8, 1000_u32},
      {ACL_TAG_GROUP_OBJ, 6_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
    ])
    spec_set_acl(File.join(root, "empty.txt"), [
      {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_GROUP_OBJ, 7_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_MASK, 5_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
    ])
    spec_set_acl(File.join(root, "sub"), [
      {ACL_TAG_USER_OBJ, 7_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_USER, 7_u8, 1000_u32},
      {ACL_TAG_GROUP_OBJ, 7_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_OTHER, 5_u8, ACL_ID_UNDEFINED},
    ], default: true)
  end

  # Every ACL attribute of every name under a tree, the tree's own root
  # included, hex encoded so the kernel's bytes compare as bytes.
  private def acl_tree(root : String) : Hash(String, Hash(String, String))
    prefix = root.ends_with?("/") ? root : "#{root}/"
    names = ["."] + Dir.glob("#{prefix}**/*").sort!.map { |path| path[prefix.size..] }
    entries = {} of String => Hash(String, String)
    names.each do |name|
      path = name == "." ? root : File.join(root, name)
      attributes = {} of String => String
      {"system.posix_acl_access", "system.posix_acl_default"}.each do |attribute|
        value = spec_xattr(path, attribute)
        attributes[attribute] = value.hexstring if value
      end
      entries[name] = attributes unless attributes.empty?
    end
    entries
  end

  # One attribute per length, all on the same file, so a single entry's set
  # holds values on both sides of the 32-byte limit and one far past it.
  private def attach_long_attributes(root : String, lengths : Array(Int32)) : Nil
    lengths.each do |length|
      spec_set_xattr(File.join(root, "hello.txt"), "user.v#{length}", value_of(length))
    end
  end

  private def assert_long_attributes(root : String, lengths : Array(Int32),
                                     what : String) : Nil
    lengths.each do |length|
      assert_equal value_of(length),
        spec_xattr_text(File.join(root, "hello.txt"), "user.v#{length}"),
        "#{what} lost the #{length}-byte value"
    end
  end

  private def value_of(length : Int32) : String
    "x" * length
  end

  # A push whose sender is handed back, so a spec can read how many attribute
  # values it was asked for.
  private def sender_for(options : OpenRsyncCrystalCore::Options, source : String,
                         dest : String,
                         protocol : Int32 = OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL) : OpenRsyncCrystalCore::Sender
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: dest,
      protocol: protocol)
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol)
    OpenRsyncCrystalCore::Handshake.client(session)
    sender = OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"])
    sender.run
    child.close_write
    stderr = child.stderr.gets_to_end
    status = child.wait(30.seconds)
    assert_equal 0, status, "rsync exited #{status}: #{stderr}"
    assert_equal "", stderr
    sender
  end

  # A pull whose receiver is handed back, so a spec can read what it moved and
  # how many attribute values it had to be given.
  private def receiver_for(options : OpenRsyncCrystalCore::Options, source : String,
                           dest : String,
                           protocol : Int32 = OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL) : OpenRsyncCrystalCore::Receiver
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["#{source}/"], protocol: protocol)
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol)
    OpenRsyncCrystalCore::Handshake.client(session)
    receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"])
    receiver.run
    child.close_write
    stderr = child.stderr.gets_to_end
    status = child.wait(30.seconds)
    assert_equal 0, status, "rsync exited #{status}: #{stderr}"
    assert_equal "", stderr
    receiver
  end

  # A tree whose attributes all fit the inline limit: two files with one set (so
  # the block's cache is exercised in both directions), one file with a set of
  # its own, and a directory. Every other entry of the fixture carries the empty
  # set, which shares set #0.
  private def attach_attributes(root : String) : Nil
    spec_set_xattr(File.join(root, "hello.txt"), "user.tag", "hello")
    spec_set_xattr(File.join(root, "hello.txt"), "user.other", "second")
    spec_set_xattr(File.join(root, "sub", "nested.txt"), "user.tag", "hello")
    spec_set_xattr(File.join(root, "sub", "deep", "more.txt"), "user.tag", "hello")
    spec_set_xattr(File.join(root, "sub"), "user.dir", "d")
  end

  # The attributes of every name under a tree, hex encoded so a binary value
  # compares as bytes rather than as text.
  private def xattr_tree(root : String) : Hash(String, Hash(String, String))
    prefix = root.ends_with?("/") ? root : "#{root}/"
    entries = {} of String => Hash(String, String)
    Dir.glob("#{prefix}**/*").sort!.each do |path|
      attributes = spec_xattrs(path).transform_values(&.hexstring)
      entries[path[prefix.size..]] = attributes unless attributes.empty?
    end
    entries
  end

  private def options(files_from : Bool = false,
                      preserve_uids : Bool = false,
                      preserve_gids : Bool = false,
                      relative : Bool = false,
                      noimpdirs : Bool = false,
                      sparse : Bool = false,
                      ignore_times : Bool = false,
                      omit_dir_times : Bool = false,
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
                      del_excl : Bool = false,
                      max_delete : Int64? = nil,
                      dry_run : OpenRsyncCrystalCore::DryRun = OpenRsyncCrystalCore::DryRun::Disabled,
                      compress : Bool = false,
                      compress_choice : OpenRsyncCrystalCore::Compression? = nil,
                      compress_level : Int32? = nil,
                      skip_compress : String? = nil,
                      xattrs : Bool = false,
                      acls : Bool = false)
    OpenRsyncCrystalCore::Options.new(
      recursive: true,
      preserve_times: true,
      preserve_perms: true,
      preserve_links: true,
      preserve_uids: preserve_uids,
      preserve_gids: preserve_gids,
      relative: relative,
      noimpdirs: noimpdirs,
      sparse: sparse,
      ignore_times: ignore_times,
      omit_dir_times: omit_dir_times,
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
      del_excl: del_excl,
      max_delete: max_delete,
      dry_run: dry_run,
      compress: compress,
      compress_choice: compress_choice,
      compress_level: compress_level,
      skip_compress: skip_compress,
      xattrs: xattrs,
      acls: acls,
    )
  end

  # Starts stock rsync with `argv`, handshakes, runs the block, and insists on
  # a clean exit with nothing on stderr. `protocol` is the version this side
  # announces; the peer answers with its own and the handshake settles on the
  # lower of the two.
  # An older copy of the nested file at the destination, the same size with its
  # first line changed, so a transfer matches most of the file and a legacy zlib
  # stream has matched data to put in its dictionary.
  private def seed_changed_copy(dest : String) : Nil
    target = File.join(dest, "sub", "nested.txt")
    Dir.mkdir_p(File.dirname(target))
    File.write(target, NESTED_TEXT.sub("nested line", "changed line"))
    old = Time.unix(1_600_000_000)
    File.utime(old, old, target)
  end

  private def push_tree(options : OpenRsyncCrystalCore::Options, source : String,
                        dest : String,
                        protocol : Int32 = OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL) : Nil
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: dest,
      protocol: protocol)
    run_client(argv, protocol, compress: options.compress,
      compress_choice: options.compress_choice,
      compress_level: options.compress_level) do |session|
      OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run
    end
  end

  private def pull_tree(options : OpenRsyncCrystalCore::Options, source : String,
                        dest : String,
                        protocol : Int32 = OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL) : Nil
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["#{source}/"], protocol: protocol)
    run_client(argv, protocol, compress: options.compress,
      compress_choice: options.compress_choice,
      compress_level: options.compress_level) do |session|
      OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"]).run
    end
  end

  private def run_client(argv : Array(String),
                         protocol : Int32 = OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL,
                         compress : Bool = false,
                         compress_choice : OpenRsyncCrystalCore::Compression? = nil,
                         compress_level : Int32? = nil,
                         &) : Nil
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol, wants_compression: compress,
      compression_choice: compress_choice,
      compression_level_request: compress_level)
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

    # An old stamp on the directories, so a transfer that fails to restore
    # them is visible even when both runs land in the same second.
    old = Time.unix(1_600_000_000)
    %w[. sub sub/deep].each { |dir| File.utime(old, old, File.join(root, dir)) }
  end

  private def assert_same_tree(expected : String, actual : String) : Nil
    assert_equal tree(expected), tree(actual)
  end

  # The inode a path names, asked of the kernel directly (`File::Info` does
  # not publish it) so a hard-link pair can be shown to share one.
  private def inode(path : String) : UInt64
    stat = LibC::Stat.new
    LibC.stat(path, pointerof(stat))
    stat.st_ino
  end

  private def assert_linked(dest : String, first : String, second : String) : Nil
    assert_equal inode(File.join(dest, first)), inode(File.join(dest, second)),
      "#{first} and #{second} should name one inode"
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

  # Blocks the file actually occupies, in bytes.
  private def allocated(path : String) : Int64
    stat = LibC::Stat.new
    LibC.stat(path, pointerof(stat))
    stat.st_blocks.to_i64 * 512
  end

  private def perms(path : String) : String
    (File.info(path).permissions.value & 0o777).to_s(8)
  end
end
