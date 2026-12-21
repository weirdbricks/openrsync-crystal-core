require "./spec_helper"
require "file_utils"

# Incremental recursion against stock rsync, in both directions: a pull that
# asks for a chunked file list with the `i` capability and reads the chunks as
# they arrive, and a push that asks for one and writes it.
#
# The tree is deliberately larger than rsync's `MIN_FILECNT_LOOKAHEAD` (1000
# files), because that is what makes the sender create chunks *during* the
# transfer instead of writing them all before the first request: with fewer
# files the whole list is already on the wire and the interleaving that this
# mode is about never happens.
class InteropIncRecurseTest < Minitest::Test
  # The protocols a chunked list exists at.
  PROTOCOLS = [30, 31]

  # The stamp every tree here pins its directories and files to, so a run that
  # forgets one is visible even when both lands fall in the same second.
  STAMP = 1_500_000_000

  # Files the big tree holds: 40 directories of 30 files, which is over the
  # lookahead the sender keeps ahead of the receiver.
  BIG_DIRS  = 40
  BIG_FILES = 30

  def test_a_pull_reads_a_chunked_list_at_protocol_30
    with_tree { |source, dest| assert_pulled(source, dest, 30) }
  end

  def test_a_pull_reads_a_chunked_list_at_protocol_31
    with_tree { |source, dest| assert_pulled(source, dest, 31) }
  end

  # A chunk that arrives between two answers: with a tree over the sender's
  # lookahead, the walk is still running while the files are being asked for,
  # so chunk markers and file data share the stream.
  def test_a_chunk_arrives_between_two_answers
    with_tree do |source, dest|
      receiver = pull(source, dest, 31, options)
      assert_equal trees(source), trees(dest)
      assert receiver.chunks_received > 2,
        "expected the walk to chunk #{BIG_DIRS} directories as it went"
      assert_equal big_tree_entries, receiver.stats.total_files
    end
  end

  # Every file the big tree holds: the bulk of them, plus the one below a
  # directory.
  private def big_tree_files : Int64
    (BIG_DIRS * BIG_FILES + 1).to_i64
  end

  # Every entry the big tree holds: its files, its #{BIG_DIRS} directories, the
  # directory below one of them, and the transfer root itself.
  private def big_tree_entries : Int64
    big_tree_files + BIG_DIRS + 2
  end

  # -H across chunks: the leader's name is in an earlier chunk than its
  # followers, so the followers travel with their own fields and this side
  # links them once the transfer is done.
  def test_hard_links_resolve_across_chunks
    with_named_tree("hard links") do |source, dest|
      leader = File.join(source, "a", "file.txt")
      %w[b c].each do |sub|
        Dir.mkdir_p(File.join(source, sub))
        File.link(leader, File.join(source, sub, "follower.txt"))
      end

      receiver = pull(source, dest, 31, options(hard_links: true))

      assert_equal trees(source), trees(dest)
      assert receiver.chunks_received > 2
      assert_linked(dest, "a/file.txt", "b/follower.txt")
      assert_linked(dest, "a/file.txt", "c/follower.txt")
    end
  end

  # --delete-during is the one delete timing that fits a list arriving
  # mid-transfer, and it is what a chunked pull is asked for with.
  def test_delete_during_removes_what_the_source_no_longer_holds
    with_named_tree("delete during") do |source, dest|
      File.write(File.join(dest, "stale.txt"), "old\n")

      receiver = pull(source, dest, 31, options(del: OpenRsyncCrystalCore::DeleteMode::During))

      assert_equal trees(source), trees(dest)
      assert receiver.chunks_received > 1
    end
  end

  # --delete-before cannot have a chunked *pull* — the sink has to be settled
  # before the first byte — so the receiving side never sends the letter, the
  # peer never announces the flag, and the transfer runs as a single list. This
  # is the half of rsync's `set_allow_inc_recurse()` that reads `!am_sender`.
  def test_a_pull_with_delete_before_asks_for_one_list
    with_named_tree("delete before") do |source, dest|
      File.write(File.join(dest, "stale.txt"), "old\n")

      deleting = options(del: OpenRsyncCrystalCore::DeleteMode::Before)
      role = OpenRsyncCrystalCore::TransferRole::Receiver
      refute OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(deleting, 31, role)
      argv = OpenRsyncCrystalCore::ServerArgs.build(deleting, :receiver,
        sources: ["#{source}/"], protocol: 31, inc_recurse: false)
      refute_includes argv, "-e.ifxC"

      receiver = pull(source, dest, 31, deleting)

      assert_equal trees(source), trees(dest)
      assert_equal 1, receiver.chunks_received
    end
  end

  # The one-entry case: a single file, and a single empty directory, both leave
  # the first chunk holding exactly one entry, which is the shape rsync reads
  # one more message for.
  def test_the_one_entry_first_chunk_of_a_single_file
    root = temp_tree("inc recurse one file")
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(source)
      File.write(File.join(source, "hello.txt"), "hello\n")
      old = Time.unix(1_500_000_000)
      File.utime(old, old, File.join(source, "hello.txt"))
      dest = File.join(root, "dest")
      Dir.mkdir_p(dest)

      receiver = pull(File.join(source, "hello.txt"), dest, 31, options, slash: false)

      assert_equal 1, receiver.chunks_received
      assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
    ensure
      FileUtils.rm_rf(root)
    end
  end

  def test_the_one_entry_first_chunk_of_an_empty_directory
    root = temp_tree("inc recurse empty")
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(source)
      old = Time.unix(1_500_000_000)
      File.utime(old, old, source)
      dest = File.join(root, "dest")
      Dir.mkdir_p(dest)
      File.utime(old, old, dest)

      receiver = pull(source, dest, 31, options)

      # One entry — the directory itself — and no chunk after it: the walk ends
      # where the one-entry special case expects another chunk.
      assert_equal 1, receiver.chunks_received
      assert_equal 1, receiver.stats.total_files
      assert_equal old.to_unix, File.info(dest).modification_time.to_unix
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A plain pull at 30 with no `i` is unchanged: one list, before any data.
  def test_a_pull_without_the_letter_reads_one_list
    with_named_tree("no letter") do |source, dest|
      receiver = pull(source, dest, 31, options, letter: false)
      assert_equal trees(source), trees(dest)
      assert_equal 1, receiver.chunks_received
    end
  end

  private def assert_pulled(source : String, dest : String, protocol : Int32) : Nil
    receiver = pull(source, dest, protocol, options)

    assert_equal trees(source), trees(dest)
    # One chunk for the first list — the transfer root and its directories —
    # and one per directory the walk went into, which is what a chunked pull
    # looks like: 42 chunks for the first list plus 41 directories.
    assert_equal BIG_DIRS + 2, receiver.chunks_received
    # The capture that matters: at these protocols the whole tree still arrives
    # with every file and every directory attribute intact.
    assert_equal big_tree_entries, receiver.stats.total_files
    assert_equal big_tree_files, receiver.stats.files_transferred
  end

  # A push writes the list the same way a pull reads it: the first chunk is
  # what the command line names, and every directory after it is a chunk of its
  # own, written while the receiver is asking for files.
  def test_a_push_writes_a_chunked_list_at_protocol_30
    with_tree { |source, dest| assert_pushed(source, dest, 30) }
  end

  def test_a_push_writes_a_chunked_list_at_protocol_31
    with_tree { |source, dest| assert_pushed(source, dest, 31) }
  end

  # The statistics the receiver reads are real measurements, not the zeros a
  # port that never timed its own walk reports: a received file-list time of
  # zero is what `--stats` on the far side would print as nothing at all.
  def test_a_push_reports_a_sane_file_list_time
    with_tree do |source, dest|
      sender = push(source, dest, 31, options)

      assert sender.stats.file_list_size.positive?, "the list was not counted"
      assert sender.stats.file_list_build_ms >= 1,
        "a list that took no time at all is a list nobody measured"
      assert sender.stats.file_list_xfer_ms >= 0,
        "the transfer time cannot be negative"
      assert sender.stats.file_list_build_ms < 60_000,
        "the build time reads as garbage: #{sender.stats.file_list_build_ms}ms"
    end
  end

  # -H across chunks: the leader's name is in an earlier chunk than its
  # followers, so those carry their own fields and the receiver links them once
  # the pair is in.
  def test_a_push_keeps_hard_links_across_chunks
    with_named_tree("push hard links") do |source, dest|
      leader = File.join(source, "a", "file.txt")
      %w[b c].each do |sub|
        Dir.mkdir_p(File.join(source, sub))
        File.link(leader, File.join(source, sub, "follower.txt"))
      end

      sender = push(source, dest, 31, options(hard_links: true))

      assert_equal trees(source), trees(dest)
      assert sender.chunks_written > 2
      assert_linked(dest, "a/file.txt", "b/follower.txt")
      assert_linked(dest, "a/file.txt", "c/follower.txt")
    end
  end

  # --delete-during is the one delete timing a chunked push can be asked for:
  # the receiving peer removes a directory's extraneous names as that
  # directory's chunk arrives, which is what its own generator does.
  def test_a_push_deletes_during_the_chunk_rounds
    with_named_tree("push delete during") do |source, dest|
      Dir.mkdir_p(File.join(dest, "a"))
      File.write(File.join(dest, "a", "stale.txt"), "old\n")
      File.write(File.join(dest, "stale.txt"), "old\n")

      sender = push(source, dest, 31, options(del: OpenRsyncCrystalCore::DeleteMode::During))

      refute File.exists?(File.join(dest, "a", "stale.txt")), "the push left a stale name"
      refute File.exists?(File.join(dest, "stale.txt")), "the push left a stale name"
      assert sender.chunks_written > 1
      assert_equal trees(source), trees(dest)
    end
  end

  # The other half of the same clause: a *push* keeps the letter under
  # `--delete-before`, because the sink it has to settle is the peer's and the
  # peer is the receiving side. The peer then answers without the flag — it is
  # the side that cannot carry a list arriving mid-transfer — so the run is one
  # whole list, which is the fallback every stock client uses too.
  def test_a_push_keeps_the_letter_under_delete_before
    with_named_tree("push delete before") do |source, dest|
      File.write(File.join(dest, "stale.txt"), "old\n")
      deleting = options(del: OpenRsyncCrystalCore::DeleteMode::Before)
      role = OpenRsyncCrystalCore::TransferRole::Sender

      assert OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(deleting, 31, role)
      argv = OpenRsyncCrystalCore::ServerArgs.build(deleting, :sender,
        sink: "#{dest}/", protocol: 31, inc_recurse: true)
      assert_includes argv, "-e.ifxCv"

      sender = push(source, dest, 31, deleting)

      refute File.exists?(File.join(dest, "stale.txt"))
      assert_equal 1, sender.chunks_written,
        "the peer announced the flag for a delete-before run"
      assert_equal trees(source), trees(dest)
    end
  end

  # `-A` does not disarm the letter: a chunked list carries an ACL's ids by
  # name inline, so the block is the same one a single list sends and the peer
  # resolves those names here (`Acls#read_names`), which is what stock rsync's
  # own receiver does. A push under `-A` is therefore chunked like any other.
  def test_a_push_under_acls_is_chunked_and_keeps_the_acls
    with_named_tree("push acls") do |source, dest|
      spec_set_acl(File.join(source, "a", "file.txt"), [
        {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_USER, 7_u8, 1000_u32},
        {ACL_TAG_GROUP_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
      ])

      preserving = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_times: true, preserve_perms: true, acls: true)
      assert OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(preserving, 31,
        OpenRsyncCrystalCore::TransferRole::Sender)

      sender = push(source, dest, 31, preserving)

      assert sender.chunks_written > 1
      assert_equal trees(source), trees(dest)
      assert_equal spec_xattr(File.join(source, "a", "file.txt"), "system.posix_acl_access"),
        spec_xattr(File.join(dest, "a", "file.txt"), "system.posix_acl_access"),
        "the chunked push lost an ACL"
    end
  end

  # A `--files-from` list is read whole before anything goes out, but a chunked
  # list is still one directory per chunk and not one chunk for the whole list:
  # the receiving side refuses an entry whose parent is not the directory the
  # chunk belongs to. So the list is split the way a walk would have produced
  # it, root first and then a directory at a time.
  def test_a_push_of_an_explicit_list_splits_into_chunks
    with_named_tree("push files from") do |source, dest|
      Dir.mkdir_p(File.join(source, "a", "nested"))
      File.write(File.join(source, "a", "nested", "deep.txt"), "deep\n")
      stamp_directories(source)

      names = OpenRsyncCrystalCore::FilesFrom.parse_all("a/\nb/\n")
      sender = push(source, dest, 31, options, names: names)

      # The root's own entries, then a, its child directory, and b.
      assert_equal 4, sender.chunks_written
      expected = trees(source).select do |name, _|
        name == "a" || name.starts_with?("a/") || name == "b" || name.starts_with?("b/")
      end
      assert_equal expected, trees(dest)
      assert_equal 6, sender.stats.total_files,
        "the root, three directories and two files"
    end
  end

  # The one-entry case: a single file, and a single empty directory, both leave
  # the first chunk holding exactly one entry, and the walk ends there.
  def test_a_push_of_one_file_is_one_chunk
    root = temp_tree("inc recurse push one file")
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(source)
      File.write(File.join(source, "hello.txt"), "hello\n")
      dest = File.join(root, "dest")
      Dir.mkdir_p(dest)

      sender = push(File.join(source, "hello.txt"), dest, 31, options, slash: false)

      assert_equal 1, sender.chunks_written
      assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
    ensure
      FileUtils.rm_rf(root)
    end
  end

  def test_a_push_of_one_empty_directory_is_one_chunk
    root = temp_tree("inc recurse push empty")
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(source)
      old = Time.unix(1_500_000_000)
      File.utime(old, old, source)
      dest = File.join(root, "dest")
      Dir.mkdir_p(dest)
      File.utime(old, old, dest)

      sender = push(source, dest, 31, options)

      assert_equal 1, sender.chunks_written
      assert_equal old.to_unix, File.info(dest).modification_time.to_unix
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A delta against a chunked push: the receiving peer still reuses its own
  # copy, so the chunked framing is not in the way of the block checksums.
  def test_a_chunked_push_still_sends_a_delta
    root = temp_tree("inc recurse push delta")
    begin
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      Dir.mkdir_p(File.join(source, "sub"))
      Dir.mkdir_p(File.join(dest, "sub"))

      text = String.build { |io| 4000.times { |line| io << "line #{line} of the file\n" } }
      File.write(File.join(source, "sub", "big.txt"), text)
      # The receiver's copy differs in the middle, so its block checksums find
      # everything around the change.
      File.write(File.join(dest, "sub", "big.txt"), text.sub("line 2000", "line XXXX"))
      old = Time.unix(1_500_000_000)
      File.utime(old, old, File.join(source, "sub", "big.txt"))
      newer = Time.unix(1_500_001_000)
      File.utime(newer, newer, File.join(dest, "sub", "big.txt"))
      stamp_directories(source)
      stamp_directories(dest)

      sender = push(source, dest, 31, options)

      assert sender.chunks_written > 1
      assert sender.stats.matched.positive?,
        "the receiver sent no reusable blocks, so nothing matched"
      assert_equal text, File.read(File.join(dest, "sub", "big.txt"))
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # === `--list-only` ===

  # A listing that arrives in chunks prints the same lines as stock rsync's own
  # listing, in the same order, and creates nothing. The chunk count is asserted
  # so the run really was chunked: a tree past the sender's lookahead is what
  # makes the walk write chunks while the transfer runs.
  def test_a_pull_reads_a_chunked_listing_at_protocol_30
    with_tree { |source, dest| assert_listed(source, dest, 30) }
  end

  def test_a_pull_reads_a_chunked_listing_at_protocol_31
    with_tree { |source, dest| assert_listed(source, dest, 31) }
  end

  # The push half: the letter goes on the peer's command line, so this side
  # writes the walk in chunks and the *receiving* peer prints it, which is what
  # stock rsync does with a push (measured: a stock client's push prints the
  # lines its remote receiver sent back). Those lines are what is compared here.
  def test_a_push_writes_a_chunked_listing_at_protocol_30
    with_tree { |source, dest| assert_listed_by_the_peer(source, dest, 30) }
  end

  def test_a_push_writes_a_chunked_listing_at_protocol_31
    with_tree { |source, dest| assert_listed_by_the_peer(source, dest, 31) }
  end

  private def assert_listed(source : String, dest : String, protocol : Int32) : Nil
    listing = IO::Memory.new
    receiver = pull(source, dest, protocol, options(list_only: true),
      listing: listing)

    assert_empty Dir.children(dest), "a listing created something at the destination"
    assert_equal BIG_DIRS + 2, receiver.chunks_received,
      "the listing did not arrive in chunks at #{protocol}"
    assert_equal big_tree_entries, receiver.stats.total_files
    assert_equal stock_listing(source, protocol),
      listing.to_s.lines.map(&.chomp),
      "the listing differs from stock rsync's own at #{protocol}"
  end

  private def assert_listed_by_the_peer(source : String, dest : String,
                                        protocol : Int32) : Nil
    relayed = [] of String
    sender = push(source, dest, protocol, options(list_only: true),
      relayed: relayed)

    assert_empty Dir.children(dest), "a listing created something at the destination"
    assert_equal BIG_DIRS + 2, sender.chunks_written,
      "the listing was written as one list at #{protocol}"
    assert_equal big_tree_entries, sender.stats.total_files
    # `Wire#peer_messages` keeps a bounded buffer, so what this side holds is the
    # tail of what the peer printed: those lines are the reference's last ones,
    # in the reference's order.
    refute_empty relayed, "the receiving peer printed nothing"
    assert_equal stock_listing(source, protocol).last(relayed.size), relayed,
      "the peer's listing differs from stock rsync's own at #{protocol}"
  end

  # What stock rsync prints for the same tree, through the same walk: a stock
  # client pulling from a stock sender, which is the only way to ask two 3.5.0
  # processes for the reference's own lines in the reference's own order.
  private def stock_listing(source : String, protocol : Int32) : Array(String)
    root = File.join(Dir.tempdir, "openrsync-inc-listing-#{Random::Secure.hex(6)}")
    dest = File.join(root, "dest")
    Dir.mkdir_p(dest)
    begin
      outcome = run_rsync(["-r", "--list-only", "--protocol=#{protocol}",
                           "-e", stand_in, "host:#{source}/", "#{dest}/"])
      assert outcome.status.success?, outcome.diagnostics
      assert_equal "", outcome.diagnostics
      outcome.stdout.lines.map(&.chomp)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # === several arguments folded onto one wire name ===

  # A push of two dot-directory arguments (a/ b/) merges both roots into the
  # transfer root's one chunk, so the peer receives both sources instead of the
  # first source twice (issue 82). A pre-existing name from the second root is
  # updated rather than deleted by --delete, and a stale name still goes.
  def test_a_push_merges_multiple_source_arguments_with_one_wire_name
    root = temp_tree("multi root push")
    begin
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      Dir.mkdir_p(File.join(source, "a", "sub"))
      Dir.mkdir_p(File.join(source, "b", "sub"))
      File.write(File.join(source, "a", "from-a"), "A\n")
      File.write(File.join(source, "b", "from-b"), "B\n")
      File.write(File.join(source, "a", "same"), "from a\n")
      File.write(File.join(source, "b", "same"), "from b\n")
      File.write(File.join(source, "a", "sub", "as"), "AS\n")
      File.write(File.join(source, "b", "sub", "bs"), "BS\n")
      stamp_directories(source)
      Dir.mkdir_p(dest)
      File.write(File.join(dest, "from-b"), "old B\n")
      File.write(File.join(dest, "stale.txt"), "old\n")

      transfer = options(del: OpenRsyncCrystalCore::DeleteMode::During)
      push_sources(source, dest, ["a/", "b/"], 31, transfer)

      assert_equal ["from-a", "from-b", "same", "sub"], Dir.children(dest).sort
      assert_equal "A\n", File.read(File.join(dest, "from-a"))
      assert_equal "B\n", File.read(File.join(dest, "from-b"))
      assert_equal "from a\n", File.read(File.join(dest, "same")),
        "the first source's file must win the duplicate wire name"
      assert_equal "AS\n", File.read(File.join(dest, "sub", "as"))
      assert_equal "BS\n", File.read(File.join(dest, "sub", "bs"))
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # Same-basename directory arguments x/s and y/s fold to one wire directory s,
  # and its chunk carries the contents of both local directories (issue 82).
  def test_a_push_merges_same_basename_directory_arguments
    root = temp_tree("same basename push")
    begin
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      Dir.mkdir_p(File.join(source, "x", "s"))
      Dir.mkdir_p(File.join(source, "y", "s"))
      File.write(File.join(source, "x", "s", "from-x"), "X\n")
      File.write(File.join(source, "y", "s", "from-y"), "Y\n")
      File.write(File.join(source, "x", "s", "same"), "x\n")
      File.write(File.join(source, "y", "s", "same"), "y\n")
      stamp_directories(source)
      Dir.mkdir_p(dest)

      push_sources(source, dest, ["x/s", "y/s"], 31, options)

      assert_equal ["s"], Dir.children(dest)
      assert_equal "X\n", File.read(File.join(dest, "s", "from-x"))
      assert_equal "Y\n", File.read(File.join(dest, "s", "from-y"))
      assert_equal "x\n", File.read(File.join(dest, "s", "same")),
        "the first source's file must win the duplicate wire name"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # === a pathname one argument implies and another names ===

  # `rsync -aR dir/ dir/file` names one directory twice: `dir/` names it and
  # `dir/file` implies it. Stock rsync's sender writes both entries and its own
  # receiving side folds the repeat away (`flist.c`, `flist_sort_and_clean()`),
  # so the transfer has two entries and one of each file — measured on the same
  # tree, `--stats` reports "Number of files: 4 (reg: 2, dir: 2)" and one
  # regular file transferred at protocols 30 and 31. This is the shape a chunked
  # list has to fold for itself, since the peer is the side that wrote it.
  def test_a_relative_pull_folds_the_directory_one_argument_implies
    PROTOCOLS.each do |protocol|
      with_repeated_directory do |source, dest|
        receiver = pull_sources(source, dest, ["dir/", "dir/file"], protocol)

        assert_equal underneath(source, "dir"), trees(dest), "at #{protocol}"
        assert_equal 2, receiver.chunks_received,
          "one chunk for the arguments and one for the directory's contents"
        assert_equal 4, receiver.stats.total_files,
          "both copies hold a place in the list, as they do in the peer's"
        assert_equal 1, receiver.stats.files_transferred,
          "the repeat is not a second copy of the file"
      end
    end
  end

  # The same two arguments the other way round: the implied copy arrives first,
  # and the copy that keeps the name is still one the transfer has content for.
  def test_a_relative_pull_folds_the_repeat_whatever_order_the_arguments_come
    PROTOCOLS.each do |protocol|
      with_repeated_directory do |source, dest|
        receiver = pull_sources(source, dest, ["dir/file", "dir/"], protocol)

        assert_equal underneath(source, "dir"), trees(dest), "at #{protocol}"
        assert_equal 4, receiver.stats.total_files
        assert_equal 1, receiver.stats.files_transferred
      end
    end
  end

  # A directory implied two levels down and named by the other argument, which
  # is the same fold with the implied parents in between: the peer writes `a`,
  # then `a/b` twice — once named and once implied — and the file below it.
  # Measured against stock on the same tree: "Number of files: 5 (reg: 2,
  # dir: 3)", one regular file transferred.
  def test_a_relative_pull_folds_a_directory_implied_two_levels_down
    PROTOCOLS.each do |protocol|
      with_implied_parent_tree do |source, dest|
        receiver = pull_sources(source, dest, ["a/b/c.txt", "a/b"], protocol)

        assert_equal underneath(source, "a"), trees(dest), "at #{protocol}"
        assert_equal 3, receiver.chunks_received
        assert_equal 5, receiver.stats.total_files
        assert_equal 1, receiver.stats.files_transferred
      end
    end
  end

  # The push half of the same shape, written by this side and read by stock
  # rsync's receiving side. The sending walk describes the directory once, so
  # there is no repeat for the peer to fold and the transfer is the same one.
  def test_a_relative_push_of_a_directory_one_argument_implies
    PROTOCOLS.each do |protocol|
      with_repeated_directory do |source, dest|
        sender = push_sources(source, dest, ["dir/", "dir/file"], protocol)

        assert_equal underneath(source, "dir"), trees(dest), "at #{protocol}"
        assert_equal 2, sender.chunks_written
        assert_equal 2, sender.stats.total_files,
          "this side writes the directory once"
        assert_equal 1, sender.stats.files_transferred
      end
    end
  end

  # A delta over the entry a fold kept: the sink already holds the name with
  # other bytes, so the receiving side offers its copy as blocks and the sender
  # answers with the change. The file the repeat described is not a second
  # request, and the bytes that land are the copy that kept the name.
  def test_a_relative_pull_sends_a_delta_over_the_folded_entry
    PROTOCOLS.each do |protocol|
      with_repeated_directory do |source, dest|
        text = String.build { |io| 4000.times { |line| io << "line #{line} of the file\n" } }
        File.write(File.join(source, "dir", "file"),
          text.sub("line 2000", "line XXXX"))
        File.utime(Time.unix(STAMP), Time.unix(STAMP), File.join(source, "dir", "file"))
        Dir.mkdir_p(File.join(dest, "dir"))
        File.write(File.join(dest, "dir", "file"), text)

        receiver = pull_sources(source, dest, ["dir/", "dir/file"], protocol)

        assert_equal text.sub("line 2000", "line XXXX"),
          File.read(File.join(dest, "dir", "file")), "at #{protocol}"
        assert receiver.stats.matched.positive?,
          "the sink's own copy was not offered as blocks at #{protocol}"
        assert_equal 1, receiver.stats.files_transferred
      end
    end
  end

  # What a repeated name is not: two copies that disagree about the file *type*.
  # Stock rsync keeps the directory there and makes it (measured: `rsync -aR
  # link link/sub/f` leaves `link` a directory); this side refuses, so a peer
  # cannot change what a name is while naming it twice.
  def test_a_relative_pull_refuses_a_repeat_that_changes_the_file_type
    root = temp_tree("folded type")
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(File.join(source, "real", "sub"))
      File.write(File.join(source, "real", "sub", "f"), "hi\n")
      File.symlink("real", File.join(source, "link"))
      dest = File.join(root, "dest")
      Dir.mkdir_p(dest)

      transfer = relative_options
      error = Dir.cd(source) do
        argv = OpenRsyncCrystalCore::ServerArgs.build(transfer, :receiver,
          sources: ["link", "link/sub/f"], protocol: 31, inc_recurse: true)
        child = OpenRsyncCrystalCore::Transport::Child.new(argv)
        session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
          local_version: 31, inc_recurse_requested: true)
        OpenRsyncCrystalCore::Handshake.client(session)
        receiver = OpenRsyncCrystalCore::Receiver.new(session, transfer, dest, sources: ["link", "link/sub/f"])
        begin
          assert_raises(OpenRsyncCrystalCore::ProtocolError) { receiver.run }
        ensure
          # The peer is a stock rsync left mid-transfer by a list this side would
          # not read, so it reports the stream as broken. What matters here is
          # the refusal, not what it cost the peer.
          child.close_write
          child.stderr.gets_to_end
          child.wait(60.seconds)
        end
      end

      assert_match(/named one path twice/, error.message)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # === the same fold, in one list ===

  # One list is the shape below protocol 30 and the shape a run an option
  # disarms chunking for takes, and a stock sender writes the repeat there too:
  # it is the *receiving* side that folds it (`flist.c`,
  # `flist_sort_and_clean()`), which is this side. Measured on the same tree at
  # protocols 27, 30 and 31 in both argument orders: "Number of files: 4 (reg: 2,
  # dir: 2)", one regular file transferred, and the directory the command line
  # named carrying the source's own mode and stamp — which is what the marks of
  # both copies fold into.
  def test_a_single_list_pull_folds_the_directory_one_argument_implies
    single_list_rows.each do |protocol, transfer|
      [["dir/", "dir/file"], ["dir/file", "dir/"]].each do |sources|
        with_repeated_directory do |source, dest|
          File.chmod(File.join(source, "dir"), 0o700)
          File.utime(Time.unix(STAMP), Time.unix(STAMP), File.join(source, "dir"))

          receiver = pull_sources(source, dest, sources, protocol, transfer)

          assert_equal 1, receiver.chunks_received, "#{sources} at #{protocol} chunked"
          assert_equal 4, receiver.stats.total_files,
            "#{sources} at #{protocol}: both copies hold a place in the list"
          assert_equal 1, receiver.stats.files_transferred,
            "#{sources} at #{protocol}: the repeat is not a second copy of the file"
          assert_equal underneath(source, "dir"), trees(dest), "#{sources} at #{protocol}"
          assert_equal STAMP.to_i64,
            File.info(File.join(dest, "dir")).modification_time.to_unix,
            "#{sources} at #{protocol}: the directory the argument named is not implied"
        end
      end
    end
  end

  # The same fold with an implied parent in between, in one list: `-aR a/b/c.txt
  # a/b` names `a/b` twice. Measured against stock on the same tree, the count
  # includes both copies — "Number of files: 5 (reg: 2, dir: 3)" for that order,
  # and 6 (reg: 2, dir: 4) for the two arguments reversed, where `a` is implied
  # twice as well. One regular file travels either way.
  def test_a_single_list_pull_folds_a_directory_implied_two_levels_down
    [{["a/b/c.txt", "a/b"], 5_i64}, {["a/b", "a/b/c.txt"], 6_i64}].each do |sources, expected|
      single_list_rows.each do |protocol, transfer|
        with_implied_parent_tree do |source, dest|
          receiver = pull_sources(source, dest, sources, protocol, transfer)

          assert_equal 1, receiver.chunks_received, "#{sources} at #{protocol} chunked"
          assert_equal expected, receiver.stats.total_files, "#{sources} at #{protocol}"
          assert_equal 1, receiver.stats.files_transferred, "#{sources} at #{protocol}"
          assert_equal underneath(source, "a"), trees(dest), "#{sources} at #{protocol}"
        end
      end
    end
  end

  # A delta over the entry a fold kept, in one list: the sink already holds the
  # name with other bytes, so the receiving side offers its copy as blocks and
  # the sender answers with the change. The request names the slot the peer kept
  # the name in, and the copy a fold emptied is not a second request.
  def test_a_single_list_pull_sends_a_delta_over_the_folded_entry
    with_repeated_directory do |source, dest|
      text = String.build { |io| 4000.times { |line| io << "line #{line} of the file\n" } }
      File.write(File.join(source, "dir", "file"),
        text.sub("line 2000", "line XXXX"))
      File.utime(Time.unix(STAMP), Time.unix(STAMP), File.join(source, "dir", "file"))
      Dir.mkdir_p(File.join(dest, "dir"))
      File.write(File.join(dest, "dir", "file"), text)

      receiver = pull_sources(source, dest, ["dir/", "dir/file"], 27)

      assert_equal text.sub("line 2000", "line XXXX"),
        File.read(File.join(dest, "dir", "file"))
      assert receiver.stats.matched.positive?,
        "the sink's own copy was not offered as blocks"
      assert_equal 1, receiver.stats.files_transferred
      assert_equal 4, receiver.stats.total_files
    end
  end

  # The push half at the protocols one list is the only shape. This side's
  # single-list walk repeats a name there itself — `-aR dir/ dir/file` describes
  # `dir/file` twice, once from the walk of `dir/` and once as the argument —
  # and the peer folds it, which is the same fold seen from the other side of
  # the wire. A chunked push describes it once, so this list is the longer of
  # the two and still sends one copy of the file.
  def test_a_single_list_push_of_a_directory_one_argument_implies
    single_list_rows.each do |protocol, transfer|
      with_repeated_directory do |source, dest|
        sender = push_sources(source, dest, ["dir/", "dir/file"], protocol, transfer)

        assert_equal 1, sender.chunks_written, "at #{protocol}"
        assert_equal 3, sender.stats.total_files,
          "both the walk and the argument describe `dir/file` at #{protocol}"
        assert_equal 1, sender.stats.files_transferred, "at #{protocol}"
        assert_equal underneath(source, "dir"), trees(dest), "at #{protocol}"
      end
    end
  end

  # The protocols and options that leave one list: below 30 nothing chunks, and
  # at 30 and 31 an option that narrows a *receiving* side does the same
  # (`set_allow_inc_recurse()`), so the fold has to happen in the list reader.
  private def single_list_rows : Array(Tuple(Int32, OpenRsyncCrystalCore::Options))
    [
      {27, relative_options},
      {30, relative_options(prune_empty: true)},
      {31, relative_options(del: OpenRsyncCrystalCore::DeleteMode::Before)},
    ]
  end

  # === the disarming options, in both directions ===

  # One row of the table below: a set of options, whether each direction puts the
  # `i` letter on the remote command line, and how many chunks the run then
  # costs (1 is one whole list).
  #
  # The table is the reference's rule, measured: rsync's
  # `set_allow_inc_recurse()` (`compat.c:162`) narrows a *receiving* side for
  # `--delete-before`, `--delete-after`, `-m` and `--delay-updates`, so a push
  # keeps the letter under all four and its receiving peer — which is the
  # narrowed side — answers with one whole list. `--use-qsort` narrows both
  # roles, and a bare `--delete` narrows neither at protocol 30 and above, where
  # rsync reads it as a during-run (`compat.c:683`).
  #
  # The rows agree with the reference on both halves, because the word this port
  # writes for an untimed delete is the timing the protocol settles it to
  # (`DeleteMode#settled`, `ServerArgs#append_delete`): `--delete-before` below
  # 30, where nothing chunks anyway, and `--delete-during` from 30, which is a
  # timing a list arriving mid-transfer fits. A bare `--delete` therefore keeps
  # its letter in both directions and chunks in both, and `--delete-excluded`
  # alone — a delete transfer with no timing of its own — is settled the same
  # way.
  private record DisarmRow,
    name : String,
    transfer : OpenRsyncCrystalCore::Options,
    push_letter : Bool,
    pull_letter : Bool,
    push_chunks : Int32,
    pull_chunks : Int32

  private def disarm_rows : Array(DisarmRow)
    before = OpenRsyncCrystalCore::DeleteMode::Before
    after = OpenRsyncCrystalCore::DeleteMode::After
    bare = OpenRsyncCrystalCore::DeleteMode::Unspecified
    chunked = DisarmRow.new("plain", options, true, true, BIG_DIRS + 2, BIG_DIRS + 2)
    [
      chunked,
      DisarmRow.new("--delete-before", options(del: before), true, false, 1, 1),
      DisarmRow.new("--delete-after", options(del: after), true, false, 1, 1),
      DisarmRow.new("--delete", options(del: bare), true, true, BIG_DIRS + 2, BIG_DIRS + 2),
      DisarmRow.new("--delete-excluded", options(del_excl: true), true, true,
        BIG_DIRS + 2, BIG_DIRS + 2),
      DisarmRow.new("-m", options(prune_empty: true), true, false, 1, 1),
      DisarmRow.new("--delay-updates", options(delay_updates: true), true, false, 1, 1),
      DisarmRow.new("--use-qsort", options(use_qsort: true), false, false, 1, 1),
    ]
  end

  # Every row, in both directions, at the two protocols a chunked list exists
  # at: the letter this side writes, the chunks the run costs, and the tree it
  # leaves behind — which is the one thing that must not change with the flag.
  def test_the_disarming_options_in_both_directions
    [30, 31].each do |protocol|
      disarm_rows.each do |row|
        with_tree do |source, dest|
          assert_disarm_row(source, dest, row, protocol)
        end
      end
    end
  end

  private def assert_disarm_row(source : String, dest : String, row : DisarmRow,
                                protocol : Int32) : Nil
    stale = File.join(dest, "stale.txt")
    File.write(stale, "old\n")

    sender = push(source, dest, protocol, row.transfer)
    assert_equal row.push_letter, letter_asked?(row.transfer, :sender, protocol),
      "#{row.name} at #{protocol}: wrong answer for a push"
    assert_equal row.push_chunks, sender.chunks_written,
      "#{row.name} at #{protocol}: a push wrote the wrong number of chunks"
    assert_stale(row, stale, "push")
    assert_same_big_tree(source, dest, sender.stats, "push #{row.name} at #{protocol}")

    File.write(stale, "old\n")
    receiver = pull(source, dest, protocol, row.transfer)
    assert_equal row.pull_letter, letter_asked?(row.transfer, :receiver, protocol),
      "#{row.name} at #{protocol}: wrong answer for a pull"
    assert_equal row.pull_chunks, receiver.chunks_received,
      "#{row.name} at #{protocol}: a pull read the wrong number of chunks"
    assert_stale(row, stale, "pull")
    assert_same_big_tree(source, dest, receiver.stats, "pull #{row.name} at #{protocol}")
  end

  # Whether this side puts the `i` letter on a remote command line built for
  # *mode*, which is the same question the spec's own helpers ask.
  private def letter_asked?(transfer : OpenRsyncCrystalCore::Options,
                            mode : Symbol, protocol : Int32) : Bool
    role = OpenRsyncCrystalCore::TransferRole.for(mode)
    asks = OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(transfer, protocol, role)
    argv = case mode
           when :sender
             OpenRsyncCrystalCore::ServerArgs.build(transfer, mode,
               sources: ["src/"], sink: "dest/", protocol: protocol, inc_recurse: asks)
           else
             OpenRsyncCrystalCore::ServerArgs.build(transfer, mode,
               sources: ["src/"], protocol: protocol, inc_recurse: asks)
           end
    letter = argv.any?(&.starts_with?("-e.i"))
    # The command line and the session are two halves of one answer, so the
    # letter has to be there exactly when the predicate said so.
    assert_equal asks, letter,
      "#{mode} at #{protocol}: the letter does not follow the predicate"
    letter
  end

  # The tree and the counts every row still owes, whatever became of the flag.
  private def assert_same_big_tree(source : String, dest : String,
                                   stats : OpenRsyncCrystalCore::TransferStats,
                                   what : String) : Nil
    assert_equal trees(source), trees(dest), "#{what}: the tree differs"
    assert_equal big_tree_entries, stats.total_files, "#{what}: the list is short"
  end

  # Whether one run left the spec's own stale name where it was, or removed it
  # without being asked.
  private def assert_stale(deleting : Bool, stale : String, what : String) : Nil
    if deleting
      refute File.exists?(stale), "#{what}: the stale name survived"
    else
      assert File.exists?(stale), "#{what}: it deleted without being asked"
      File.delete(stale)
    end
  end

  # A delete timing that reached the sink removed the stale name; the rows that
  # name no timing leave it, because nothing asked for it to go. The name is
  # taken back out of the sink either way, so the tree comparison that follows
  # is about the transfer and not about this spec's own file.
  private def assert_stale(row : DisarmRow, stale : String, what : String) : Nil
    deleting = row.transfer.delete_timing != OpenRsyncCrystalCore::DeleteMode::None
    if deleting
      refute File.exists?(stale), "#{what} #{row.name}: the stale name survived"
    else
      assert File.exists?(stale), "#{what} #{row.name}: it deleted without being asked"
      File.delete(stale)
    end
  end

  # Protocol 27 carries no capability string and no chunked list at all: every
  # delete timing is one whole list there, which is what the version-dependent
  # half of the field predicate is about. Below 30 an untimed `--delete` is a
  # before-run — the timing it is still spelled with, and the one the peer
  # performs — so the stale name goes without anything chunking.
  # `-m`, `--delay-updates` and `--use-qsort` are left out because a stock 3.5.0
  # peer refuses the first two below protocol 29 outright.
  def test_protocol_27_reads_one_list_whatever_the_delete_timing
    before = OpenRsyncCrystalCore::DeleteMode::Before
    after = OpenRsyncCrystalCore::DeleteMode::After
    bare = OpenRsyncCrystalCore::DeleteMode::Unspecified
    [options, options(del: before), options(del: after), options(del: bare),
     options(del_excl: true)].each do |transfer|
      deleting = transfer.delete_timing != OpenRsyncCrystalCore::DeleteMode::None
      [:sender, :receiver].each do |mode|
        assert_equal 1, run_at_27(transfer, mode, deleting),
          "#{transfer.del} (excluded: #{transfer.del_excl}) in #{mode}: something chunked at 27"
      end
    end
  end

  # One protocol-27 run in *mode*: the chunks it cost, and whether the stale
  # name this spec wrote into the sink is gone — which is what a before-run at
  # 27 has to do, one whole list or not.
  private def run_at_27(transfer : OpenRsyncCrystalCore::Options, mode : Symbol,
                        deleting : Bool) : Int32
    chunks = 0
    with_named_tree("protocol 27") do |source, dest|
      stale = File.join(dest, "stale.txt")
      File.write(stale, "old\n")
      chunks = if mode == :sender
                 push(source, dest, 27, transfer).chunks_written
               else
                 pull(source, dest, 27, transfer).chunks_received
               end
      assert_stale(deleting, stale, "#{mode} at 27")
    end
    chunks
  end

  # The word an untimed `--delete` writes on the remote command line is the
  # timing the protocol settles it to, and the measured outcome follows it: a
  # stock receiving server narrows itself on `--delete-before` and answers
  # without the flag, while a during-run at 30 and 31 is a timing a chunked
  # list fits, so the letter survives and the run chunks. `--delete-excluded`
  # alone names the same untimed timing.
  def test_the_settled_timing_word_is_what_makes_a_bare_delete_chunk
    bare = options(del: OpenRsyncCrystalCore::DeleteMode::Unspecified)
    {27 => "--delete-before", 30 => "--delete-during", 31 => "--delete-during"}
      .each do |protocol, word|
        with_named_tree("settled timing") do |source, dest|
          stale = File.join(dest, "stale.txt")
          File.write(stale, "old\n")

          argv = OpenRsyncCrystalCore::ServerArgs.build(bare, :sender,
            sources: ["#{source}/"], sink: dest, protocol: protocol,
            inc_recurse: letter_asked?(bare, :sender, protocol))
          assert_includes argv, word, "a push at #{protocol}"
          refute_includes argv, "--delete-before", "a push at #{protocol}" if protocol >= 30

          push(source, dest, protocol, bare)
          refute File.exists?(stale), "the push left a stale name at #{protocol}"
          assert_equal trees(source), trees(dest), "the push at #{protocol}"
        end
      end
  end

  # A dry run removes nothing, whatever the protocol settles the untimed flag
  # to: the scan finds the same candidates either way and `Delete.apply` reports
  # them without touching the sink.
  def test_a_bare_delete_dry_run_removes_nothing
    bare = options(del: OpenRsyncCrystalCore::DeleteMode::Unspecified,
      dry_run: OpenRsyncCrystalCore::DryRun::Full)
    [27, 30, 31].each do |protocol|
      with_named_tree("bare delete dry run") do |source, dest|
        stale = File.join(dest, "stale.txt")
        File.write(stale, "old\n")
        before = trees(dest)

        pull(source, dest, protocol, bare)

        assert_equal before, trees(dest), "a dry run at #{protocol} changed the sink"
        assert File.exists?(stale), "a dry run at #{protocol} removed the stale name"
      end
    end
  end

  # A push of `source/` into `dest` with the letter asked for when the options
  # allow it, and a clean exit from the peer insisted on.
  #
  # A push with `--list-only` is listed by its *receiving* peer, which is what
  # stock rsync does: the lines come back over the message channel and land in
  # `relayed`, in the order the peer printed them.
  private def push(source : String, dest : String, protocol : Int32,
                   transfer : OpenRsyncCrystalCore::Options,
                   slash : Bool = true, letter : Bool = true,
                   names : Array(OpenRsyncCrystalCore::FilesFrom::Name)? = nil,
                   relayed : Array(String)? = nil) : OpenRsyncCrystalCore::Sender
    asks = letter && OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(transfer,
      protocol, OpenRsyncCrystalCore::TransferRole::Sender)
    sources = [slash ? "#{source}/" : source]
    argv = OpenRsyncCrystalCore::ServerArgs.build(transfer, :sender,
      sources: sources, sink: dest, protocol: protocol, inc_recurse: asks)
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol, inc_recurse_requested: asks)
    OpenRsyncCrystalCore::Handshake.client(session)
    sender = OpenRsyncCrystalCore::Sender.new(session, transfer, sources, names: names)
    begin
      sender.run
    ensure
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(60.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      assert_equal "", stderr
      if relayed
        session.wire.peer_messages.each do |frame|
          next unless frame.tag == OpenRsyncCrystalCore::IOTag::Info

          relayed.concat(String.new(frame.payload).lines.map(&.chomp))
        end
      end
    end
    sender
  end

  private def assert_pushed(source : String, dest : String, protocol : Int32) : Nil
    sender = push(source, dest, protocol, options)

    assert_equal trees(source), trees(dest)
    # One chunk for the first list — the transfer root and its directories —
    # and one per directory the walk went into.
    assert_equal BIG_DIRS + 2, sender.chunks_written
    assert_equal big_tree_entries, sender.stats.total_files
    assert_equal big_tree_files, sender.stats.files_transferred
    assert sender.stats.file_list_size.positive?
  end

  private def options(hard_links : Bool = false,
                      del : OpenRsyncCrystalCore::DeleteMode = OpenRsyncCrystalCore::DeleteMode::None,
                      del_excl : Bool = false,
                      prune_empty : Bool = false, delay_updates : Bool = false,
                      use_qsort : Bool = false, list_only : Bool = false,
                      dry_run : OpenRsyncCrystalCore::DryRun = OpenRsyncCrystalCore::DryRun::Disabled) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, hard_links: hard_links, del: del, del_excl: del_excl,
      prune_empty: prune_empty, delay_updates: delay_updates,
      use_qsort: use_qsort, list_only: list_only, dry_run: dry_run)
  end

  # A pull of `source/` into `dest`, with the letter asked for when the options
  # allow it, and a clean exit from the peer insisted on. *listing* collects the
  # lines a `--list-only` run prints.
  private def pull(source : String, dest : String, protocol : Int32,
                   transfer : OpenRsyncCrystalCore::Options,
                   slash : Bool = true, letter : Bool = true,
                   listing : IO? = nil) : OpenRsyncCrystalCore::Receiver
    asks = letter && OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(transfer,
      protocol, OpenRsyncCrystalCore::TransferRole::Receiver)
    argv = OpenRsyncCrystalCore::ServerArgs.build(transfer, :receiver,
      sources: [slash ? "#{source}/" : source], protocol: protocol, inc_recurse: asks)
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol, inc_recurse_requested: asks)
    OpenRsyncCrystalCore::Handshake.client(session)
    receiver = OpenRsyncCrystalCore::Receiver.new(session, transfer, dest, sources: [slash ? "#{source}/" : source])
    receiver.listing_io = listing if listing
    begin
      receiver.run
    ensure
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(60.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      assert_equal "", stderr
    end
    receiver
  end

  # A tree bigger than the sender's lookahead, in nested directories, with its
  # directory stamps pinned so a transfer that forgets them is visible.
  private def with_tree(&)
    root = temp_tree("inc recurse")
    begin
      source = File.join(root, "source")
      BIG_DIRS.times do |dir|
        path = File.join(source, "d#{dir}")
        Dir.mkdir_p(path)
        BIG_FILES.times do |file|
          File.write(File.join(path, "f#{file}.txt"), "content #{dir} #{file}\n")
        end
      end
      # One directory below a directory, so a chunk can point at a directory an
      # earlier chunk carried.
      Dir.mkdir_p(File.join(source, "d0", "nested"))
      File.write(File.join(source, "d0", "nested", "deep.txt"), "deep\n")
      stamp_directories(source)
      dest = File.join(root, "dest")
      Dir.mkdir_p(dest)
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The smaller tree the hard-link and deletion cases use: three directories of
  # a file each, which is still more than one chunk.
  private def with_named_tree(name : String, &)
    root = temp_tree(name)
    begin
      source = File.join(root, "source")
      %w[a b c].each do |dir|
        Dir.mkdir_p(File.join(source, dir))
        File.write(File.join(source, dir, "file.txt"), "#{dir}\n")
      end
      stamp_directories(source)
      dest = File.join(root, "dest")
      Dir.mkdir_p(dest)
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def temp_tree(name : String) : String
    root = File.join(Dir.tempdir, "openrsync-inc-#{name.gsub(' ', '-')}-#{Random::Secure.hex(4)}")
    Dir.mkdir_p(root)
    root
  end

  # The tree a `-R dir/ dir/file` run names twice: one directory, one file in it,
  # both stamped.
  private def with_repeated_directory(&)
    root = temp_tree("folded argument")
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(File.join(source, "dir"))
      File.write(File.join(source, "dir", "file"), "hi\n")
      stamp_directories(source)
      File.utime(Time.unix(STAMP), Time.unix(STAMP), File.join(source, "dir", "file"))
      dest = File.join(root, "dest")
      Dir.mkdir_p(dest)
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The tree a `-R a/b/c.txt a/b` run names twice: a directory two levels down,
  # implied by one argument and named by the other.
  private def with_implied_parent_tree(&)
    root = temp_tree("folded implied argument")
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(File.join(source, "a", "b"))
      File.write(File.join(source, "a", "b", "c.txt"), "deep\n")
      stamp_directories(source)
      File.utime(Time.unix(STAMP), Time.unix(STAMP), File.join(source, "a", "b", "c.txt"))
      dest = File.join(root, "dest")
      Dir.mkdir_p(dest)
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # What *name* and everything below it look like on disk, which is what a
  # `--relative` transfer of that path should leave at the sink.
  private def underneath(root : String, name : String) : Hash(String, String)
    trees(root).select do |path, _|
      path == name || path.starts_with?("#{name}/")
    end
  end

  # The transfer options a `--relative` case runs with.
  private def relative_options(
    prune_empty : Bool = false,
    del : OpenRsyncCrystalCore::DeleteMode = OpenRsyncCrystalCore::DeleteMode::None,
  ) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, relative: true, prune_empty: prune_empty, del: del)
  end

  # A pull of several arguments from *cwd* — the shape a `--relative` transfer
  # gets from a command line that names one path twice — with the letter asked
  # for and a clean exit from the peer insisted on.
  private def pull_sources(cwd : String, dest : String, sources : Array(String),
                           protocol : Int32,
                           transfer : OpenRsyncCrystalCore::Options = relative_options) : OpenRsyncCrystalCore::Receiver
    asks = OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(transfer, protocol,
      OpenRsyncCrystalCore::TransferRole::Receiver)
    receiver : OpenRsyncCrystalCore::Receiver? = nil
    Dir.cd(cwd) do
      argv = OpenRsyncCrystalCore::ServerArgs.build(transfer, :receiver,
        sources: sources, protocol: protocol, inc_recurse: asks)
      child = OpenRsyncCrystalCore::Transport::Child.new(argv)
      session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
        local_version: protocol, inc_recurse_requested: asks)
      OpenRsyncCrystalCore::Handshake.client(session)
      receiver = OpenRsyncCrystalCore::Receiver.new(session, transfer, dest, sources: sources)
      begin
        receiver.run
      ensure
        child.close_write
        stderr = child.stderr.gets_to_end
        status = child.wait(60.seconds)
        assert_equal 0, status, "rsync exited #{status}: #{stderr}"
        assert_equal "", stderr
      end
    end
    receiver || raise "the pull never built a receiver"
  end

  # The same for a push, whose sending walk is this side's own.
  private def push_sources(cwd : String, dest : String, sources : Array(String),
                           protocol : Int32,
                           transfer : OpenRsyncCrystalCore::Options = relative_options) : OpenRsyncCrystalCore::Sender
    asks = OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(transfer, protocol,
      OpenRsyncCrystalCore::TransferRole::Sender)
    sender : OpenRsyncCrystalCore::Sender? = nil
    Dir.cd(cwd) do
      argv = OpenRsyncCrystalCore::ServerArgs.build(transfer, :sender,
        sources: sources, sink: dest, protocol: protocol, inc_recurse: asks)
      child = OpenRsyncCrystalCore::Transport::Child.new(argv)
      session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
        local_version: protocol, inc_recurse_requested: asks)
      OpenRsyncCrystalCore::Handshake.client(session)
      sender = OpenRsyncCrystalCore::Sender.new(session, transfer, sources)
      begin
        sender.run
      ensure
        child.close_write
        stderr = child.stderr.gets_to_end
        status = child.wait(60.seconds)
        assert_equal 0, status, "rsync exited #{status}: #{stderr}"
        assert_equal "", stderr
      end
    end
    sender || raise "the push never built a sender"
  end

  # An old stamp on every directory, so a run that forgets to restore them is
  # visible even when both runs land in the same second.
  private def stamp_directories(root : String) : Nil
    old = Time.unix(1_500_000_000)
    Dir.glob("#{root}/**/").each { |dir| File.utime(old, old, dir) }
  end

  # Paths, contents, symlink targets and permission bits, plus file mtimes.
  private def trees(root : String) : Hash(String, String)
    entries = {} of String => String
    prefix = root.ends_with?("/") ? root : "#{root}/"
    Dir.glob("#{prefix}**/*").sort!.each do |path|
      relative = path[prefix.size..]
      entries[relative] =
        if File.symlink?(path)
          "link:#{File.readlink(path)}"
        elsif File.directory?(path)
          "dir:#{(File.info(path).permissions.value & 0o777).to_s(8)}"
        else
          info = File.info(path)
          "file:#{(info.permissions.value & 0o777).to_s(8)}:#{info.modification_time.to_unix}:#{File.read(path)}"
        end
    end
    entries
  end

  # The inode a path names, asked of the kernel directly.
  private def inode(path : String) : UInt64
    stat = LibC::Stat.new
    LibC.stat(path, pointerof(stat))
    stat.st_ino
  end

  private def assert_linked(dest : String, first : String, second : String) : Nil
    assert_equal inode(File.join(dest, first)), inode(File.join(dest, second)),
      "#{first} and #{second} should name one inode"
  end

  # === the harness a stock-to-stock run needs ===

  # The stand-in for ssh: the first word is the host, the rest is the command a
  # remote login shell would run, which runs here.
  private def stand_in : String
    @@stand_in ||= begin
      path = File.join(Dir.tempdir, "openrsync-inc-stand-in-#{Random::Secure.hex(6)}")
      File.write(path, "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n")
      File.chmod(path, 0o755)
      at_exit { File.delete(path) rescue nil }
      path
    end
  end

  @@stand_in : String?

  private record RunOutcome, status : Process::Status, stdout : String,
    diagnostics : String

  private def run_rsync(argv : Array(String)) : RunOutcome
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("rsync", argv, output: output, error: diagnostics)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    status = select
    when result = finished.receive
      result
    when timeout(2.minutes)
      process.terminate(graceful: false)
      raise OpenRsyncCrystalCore::Error.new("rsync did not finish: #{argv}")
    end

    RunOutcome.new(status, output.to_s, diagnostics.to_s)
  end
end
