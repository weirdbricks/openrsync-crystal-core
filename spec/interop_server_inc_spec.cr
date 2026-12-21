require "./spec_helper"
require "file_utils"

# Incremental recursion in the *server* role, against a stock rsync 3.5 client:
# the client asks with the `i` capability letter and this side answers with
# `CF_INC_RECURSE`, so a pull writes the list in chunks while the client's
# receiver asks for files, and a push reads the chunks the client's sender
# writes while this side's receiver works through them.
#
# The tree is deliberately bigger than rsync's `MIN_FILECNT_LOOKAHEAD` (1000
# entries), because that is what makes the *sender* create chunks during the
# transfer rather than writing them all before the first request. How the list
# crossed is invisible from the client's side, so the server writes its own
# counters to the file `OPENRSYNC_SERVER_STATS` names (see
# spec/support/rsync_server.cr) and that is what the chunk counts below are read
# from.
class InteropServerIncRecurseTest < Minitest::Test
  # The stand-in runs as `<program> <host> <remote words...>`, so the host is
  # `$1` and the rest is the command a remote login shell would run.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # Files the big tree holds: 40 directories of 30 files, which is over the
  # lookahead a sender keeps ahead of the receiver.
  BIG_DIRS  = 40
  BIG_FILES = 30

  # The protocols a chunked list exists at: the flags that carry the letter are
  # protocol 30's, and 31 is where the list's closing marker becomes a rule.
  PROTOCOLS = [30, 31]

  # Every file the big tree holds: the bulk of them, plus the one below a
  # directory.
  def big_tree_files : Int64
    (BIG_DIRS * BIG_FILES + 1).to_i64
  end

  # Every entry the big tree holds: its files, its #{BIG_DIRS} directories, the
  # directory below one of them, and the transfer root itself.
  def big_tree_entries : Int64
    big_tree_files + BIG_DIRS + 2
  end

  # One chunk for the list the transfer opens with — the transfer root and its
  # directories — and one per directory the walk went into.
  def big_tree_chunks : Int32
    BIG_DIRS + 2
  end

  # === a pull: this side writes the chunks ===

  def test_a_stock_client_pull_reads_a_chunked_list_at_protocol_30
    with_big_tree { |source, dest, program| assert_pulled(source, dest, program, 30) }
  end

  def test_a_stock_client_pull_reads_a_chunked_list_at_protocol_31
    with_big_tree { |source, dest, program| assert_pulled(source, dest, program, 31) }
  end

  # === a push: this side reads them ===

  def test_a_stock_client_push_writes_a_chunked_list_at_protocol_30
    with_big_tree { |source, dest, program| assert_pushed(source, dest, program, 30) }
  end

  def test_a_stock_client_push_writes_a_chunked_list_at_protocol_31
    with_big_tree { |source, dest, program| assert_pushed(source, dest, program, 31) }
  end

  # `-H` across chunks: the leader is in one directory's chunk and its followers
  # are in later ones, so the leader's entry is already retired when they
  # arrive. A follower whose leader travelled in an earlier chunk carries its own
  # fields, and both sides still end up with one inode.
  def test_a_pull_keeps_hard_links_across_chunks
    with_named_tree("pull hard links") do |source, dest, program|
      leader = File.join(source, "a", "file.txt")
      %w[b c].each do |sub|
        File.link(leader, File.join(source, "#{sub}-follow.txt"))
      end
      stamp_directories(source)

      stats = pull(source, dest, program, 31, ["-H"])

      assert_same_tree source, dest
      assert stats["chunks"].to_i > 1
      assert_linked dest, "a/file.txt", "b-follow.txt"
      assert_linked dest, "a/file.txt", "c-follow.txt"
    end
  end

  def test_a_push_keeps_hard_links_across_chunks
    with_named_tree("push hard links") do |source, dest, program|
      leader = File.join(source, "a", "file.txt")
      %w[b c].each do |sub|
        File.link(leader, File.join(source, "#{sub}-follow.txt"))
      end
      stamp_directories(source)

      stats = push(source, dest, program, 31, ["-H"])

      assert_same_tree source, dest
      assert stats["chunks"].to_i > 1
      assert_linked dest, "a/file.txt", "b-follow.txt"
      assert_linked dest, "a/file.txt", "c-follow.txt"
    end
  end

  # `--delete-during` is the one delete timing that fits a list arriving
  # mid-transfer. On a push this side deletes a directory as its chunk retires;
  # on a pull the client's own generator does, and this side writes the chunks.
  def test_a_push_deletes_while_the_chunks_arrive
    with_named_tree("push delete during") do |source, dest, program|
      Dir.mkdir_p(File.join(dest, "a"))
      File.write(File.join(dest, "a", "stale.txt"), "old\n")
      File.write(File.join(dest, "stale.txt"), "old\n")

      stats = push(source, dest, program, 31, ["--delete-during"])

      refute File.exists?(File.join(dest, "stale.txt")), "the push left a stale name"
      refute File.exists?(File.join(dest, "a", "stale.txt")), "the push left a stale name"
      assert_same_tree source, dest
      assert stats["chunks"].to_i > 1
    end
  end

  def test_a_pull_deletes_while_the_chunks_are_written
    with_named_tree("pull delete during") do |source, dest, program|
      Dir.mkdir_p(File.join(dest, "a"))
      File.write(File.join(dest, "a", "stale.txt"), "old\n")
      File.write(File.join(dest, "stale.txt"), "old\n")

      stats = pull(source, dest, program, 31, ["--delete-during"])

      refute File.exists?(File.join(dest, "stale.txt")), "the pull left a stale name"
      refute File.exists?(File.join(dest, "a", "stale.txt")), "the pull left a stale name"
      assert_same_tree source, dest
      assert stats["chunks"].to_i > 1
    end
  end

  # A delete timing that needs the sink settled before the first byte cannot
  # have a list that arrives mid-transfer. The client sends the letter anyway
  # (rsync's own client only narrows it for a *receiving* side), and this side
  # answers without the flag, so the client reads one whole list — the same
  # fallback it uses against any server that does not chunk.
  def test_a_delete_before_keeps_the_list_whole
    with_named_tree("push delete before") do |source, dest, program|
      File.write(File.join(dest, "stale.txt"), "old\n")

      stats = push(source, dest, program, 31, ["--delete-before"])

      refute File.exists?(File.join(dest, "stale.txt"))
      assert_same_tree source, dest
      assert_equal 1, stats["chunks"].to_i, "the flag was announced for a before-run"
    end
  end

  # The rest of the reference's asymmetric rule, in the server role: `-m` and
  # `--delay-updates` narrow a *receiving* side only, so a stock client's push
  # still sends the `i` letter and this side, which is the receiving half,
  # answers without the flag. The client reads one whole list.
  def test_a_push_that_asks_for_pruning_or_delayed_updates_keeps_the_list_whole
    [["-m"], ["--delay-updates"], ["--delete-after"]].each do |words|
      with_named_tree("push narrowed") do |source, dest, program|
        stale = File.join(dest, "stale.txt")
        File.write(stale, "old\n")

        stats = push(source, dest, program, 31, words)

        assert_equal 1, stats["chunks"].to_i,
          "#{words.first}: the flag was announced for a receiving side that cannot chunk"
        assert_stale(words.first == "--delete-after", stale, words.first)
        assert_same_tree source, dest
      end
    end
  end

  # A bare `--delete` is the other side of the same clause: from protocol 30 the
  # client's own predicate reads it as a during-run, so it stays narrowed
  # neither way and this receiving server announces the flag. The deletions are
  # then a during-run too (`DeleteMode#settled`), which on this side means a
  # directory is cleaned as its chunk retires — the moment the reference's
  # generator picks.
  def test_a_push_with_a_bare_delete_is_chunked_from_protocol_30
    PROTOCOLS.each do |protocol|
      with_named_tree("push bare delete") do |source, dest, program|
        Dir.mkdir_p(File.join(dest, "a"))
        File.write(File.join(dest, "a", "stale.txt"), "old\n")
        File.write(File.join(dest, "stale.txt"), "old\n")

        stats = push(source, dest, program, protocol, ["--delete"])

        refute File.exists?(File.join(dest, "stale.txt")),
          "the push at #{protocol} left a stale name"
        refute File.exists?(File.join(dest, "a", "stale.txt")),
          "the push at #{protocol} left a stale name"
        assert_same_tree source, dest
        assert stats["chunks"].to_i > 1,
          "the flag was withheld for a during-run at #{protocol}"
      end
    end
  end

  # `--delete-excluded` on its own is a delete transfer with no timing of its
  # own, so both ends settle it by the protocol: this receiving server keeps the
  # flag from 30 and reads one whole list at 27, and the stale names go either
  # way.
  def test_a_push_with_delete_excluded_alone_is_settled_by_the_protocol
    PROTOCOLS.each do |protocol|
      with_named_tree("push delete excluded") do |source, dest, program|
        Dir.mkdir_p(File.join(dest, "a"))
        File.write(File.join(dest, "a", "stale.txt"), "old\n")
        File.write(File.join(dest, "stale.txt"), "old\n")

        stats = push(source, dest, program, protocol, ["--delete-excluded"])

        refute File.exists?(File.join(dest, "stale.txt")),
          "the push at #{protocol} left a stale name"
        refute File.exists?(File.join(dest, "a", "stale.txt")),
          "the push at #{protocol} left a stale name"
        assert_same_tree source, dest
        assert stats["chunks"].to_i > 1,
          "the flag was withheld for a during-run at #{protocol}"
      end
    end

    with_named_tree("push delete excluded 27") do |source, dest, program|
      Dir.mkdir_p(File.join(dest, "a"))
      File.write(File.join(dest, "a", "stale.txt"), "old\n")
      File.write(File.join(dest, "stale.txt"), "old\n")

      stats = push(source, dest, program, 27, ["--delete-excluded"])

      refute File.exists?(File.join(dest, "stale.txt")), "the push at 27 left a stale name"
      refute File.exists?(File.join(dest, "a", "stale.txt")), "the push at 27 left a stale name"
      assert_same_tree source, dest
      assert_equal 1, stats["chunks"].to_i, "something chunked at 27"
    end
  end

  # The same two shapes from the other side of the wire: a stock client's
  # *pull* keeps the letter, because the client is the receiving side and its
  # own predicate settles a bare `--delete` as a during-run from 30. This
  # sending server is never narrowed by a delete timing, so it writes the chunks
  # the client asked for and the client's generator deletes as they arrive; at
  # 27 there is no letter at all and the whole list arrives in one piece.
  def test_a_pull_with_a_bare_delete_or_delete_excluded_is_settled_by_the_protocol
    ["--delete", "--delete-excluded"].each do |word|
      PROTOCOLS.each do |protocol|
        with_named_tree("pull settled timing") do |source, dest, program|
          Dir.mkdir_p(File.join(dest, "a"))
          File.write(File.join(dest, "a", "stale.txt"), "old\n")
          File.write(File.join(dest, "stale.txt"), "old\n")

          stats = pull(source, dest, program, protocol, [word])

          assert_equal "sender", stats["role"], "#{word} at #{protocol}"
          refute File.exists?(File.join(dest, "stale.txt")),
            "#{word} at #{protocol} left a stale name"
          refute File.exists?(File.join(dest, "a", "stale.txt")),
            "#{word} at #{protocol} left a stale name"
          assert_same_tree source, dest
          assert stats["chunks"].to_i > 1,
            "#{word} at #{protocol} did not chunk a pull that asked for it"
        end
      end

      with_named_tree("pull settled timing 27") do |source, dest, program|
        Dir.mkdir_p(File.join(dest, "a"))
        File.write(File.join(dest, "a", "stale.txt"), "old\n")
        File.write(File.join(dest, "stale.txt"), "old\n")

        stats = pull(source, dest, program, 27, [word])

        refute File.exists?(File.join(dest, "stale.txt")), "#{word} at 27 left a stale name"
        refute File.exists?(File.join(dest, "a", "stale.txt")), "#{word} at 27 left a stale name"
        assert_same_tree source, dest
        assert_equal 1, stats["chunks"].to_i, "#{word} chunked at 27"
      end
    end
  end

  # A dry run removes nothing: the client hands `-n` to this side, so the sink
  # is neither written nor cleaned, whatever the protocol settles the untimed
  # flag to.
  def test_a_push_dry_run_changes_nothing
    PROTOCOLS.each do |protocol|
      with_named_tree("push dry run") do |source, dest, program|
        stale = File.join(dest, "stale.txt")
        File.write(stale, "old\n")
        before = tree(dest)

        push(source, dest, program, protocol, ["--delete", "-n"])

        assert_equal before, tree(dest), "a dry run at #{protocol} changed the sink"
        assert File.exists?(stale), "a dry run at #{protocol} removed the stale name"
      end
    end
  end

  # And the same option below protocol 30, where rsync reads a bare `--delete`
  # as a before-run and there is no flag word to carry an answer at all: one
  # list, and the deletions still happen.
  def test_a_push_with_a_bare_delete_below_protocol_30_reads_one_list
    with_named_tree("push bare delete 27") do |source, dest, program|
      File.write(File.join(dest, "stale.txt"), "old\n")

      stats = push(source, dest, program, 27, ["--delete"])

      refute File.exists?(File.join(dest, "stale.txt")), "the push left a stale name"
      assert_same_tree source, dest
      assert_equal 1, stats["chunks"].to_i
    end
  end

  # A pull is the other role: the client is the receiving side, so *its* own
  # predicate drops the letter under a delete timing, `-m` and `--delay-updates`
  # and this sending server is never asked. It answers with one list, and it
  # would write the chunks if it were asked.
  def test_a_pull_under_a_narrowing_option_is_never_asked_to_chunk
    [["--delete-before"], ["--delete-after"], ["-m"]].each do |words|
      with_named_tree("pull narrowed") do |source, dest, program|
        stale = File.join(dest, "stale.txt")
        File.write(stale, "old\n")

        stats = pull(source, dest, program, 31, words)

        assert_equal 1, stats["chunks"].to_i,
          "#{words.first}: the sending server chunked a pull that did not ask"
        assert_stale(words.first != "-m", stale, words.first)
        assert_same_tree source, dest
      end
    end
  end

  # The name this spec wrote into the sink: gone when the run asked for a
  # deletion, and taken back out by hand when it did not, so the tree comparison
  # that follows is about the transfer.
  private def assert_stale(deleted : Bool, path : String, what : String) : Nil
    if deleted
      refute File.exists?(path), "#{what}: the stale name survived"
    else
      assert File.exists?(path), "#{what}: it deleted without being asked"
      File.delete(path)
    end
  end

  # The one-entry case: a single file, and a single empty directory, both leave
  # the first chunk holding exactly one entry, which is the shape the receiving
  # side reads one more message for.
  def test_a_pull_of_one_file_and_one_empty_directory
    with_single_tree("pull one") do |source, dest, program|
      stats = pull(File.join(source, "hello.txt"), dest, program, 31, [] of String, slash: false)

      assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
      assert_equal 1, stats["chunks"].to_i
      assert_equal 1, stats["files"].to_i
    end
  end

  def test_a_push_of_one_file_and_one_empty_directory
    with_single_tree("push one") do |source, dest, program|
      stats = push(File.join(source, "hello.txt"), dest, program, 31, [] of String, slash: false)

      assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
      assert_equal 1, stats["chunks"].to_i
      assert_equal 1, stats["files"].to_i
    end
  end

  # The shape a stock client writes when one argument implies a directory and
  # another names it: `-aR dir/ dir/file` sends the directory twice, in the
  # chunk of the arguments, and this receiving server folds the repeat the way
  # the client's own receiving side would (`flist.c`, `flist_sort_and_clean()`).
  # Measured on the same tree: four entries in the list — both copies hold a
  # place in the peer's numbering — and one regular file transferred.
  def test_a_push_of_a_repeated_relative_argument_is_folded
    PROTOCOLS.each do |protocol|
      with_repeated_directory do |source, dest, program|
        run_rsync(["-a", "-R", "--old-args", "--protocol=#{protocol}",
                   "--stats", "-e", program, "--rsync-path=#{server_binary}",
                   "dir/", "dir/file", "host:#{dest}/"], chdir: source)

        assert_equal underneath(source, "dir"), tree(dest), "at #{protocol}"
        stats = read_stats
        assert_equal 2, stats["chunks"].to_i, "at #{protocol}"
        assert_equal 4, stats["entries"].to_i,
          "both copies hold a place in the list at #{protocol}"
        assert_equal 1, stats["files"].to_i,
          "the repeat is not a second copy of the file"
      end
    end
  end

  def test_a_pull_of_one_empty_directory_is_one_chunk
    with_empty_directory("pull empty") do |source, dest, program|
      stats = pull(source, dest, program, 31)

      assert_equal 1, stats["chunks"].to_i
      assert_equal old_stamp, File.info(dest).modification_time.to_unix
    end
  end

  def test_a_push_of_one_empty_directory_is_one_chunk
    with_empty_directory("push empty") do |source, dest, program|
      stats = push(source, dest, program, 31)

      assert_equal 1, stats["chunks"].to_i
      assert_equal old_stamp, File.info(dest).modification_time.to_unix
    end
  end

  # A delta through a chunked list: the receiving side of each direction still
  # offers its own copy as blocks, so a chunked transfer reuses what the sink
  # already holds instead of sending the whole file.
  def test_a_chunked_pull_and_push_still_send_a_delta
    with_delta_tree("pull delta") do |source, dest, program|
      output = run_rsync(pull_argv(source, dest, program,
        ["--protocol=31", "--stats"]))

      assert_same_tree source, dest
      assert matched_bytes(output) > 0,
        "the receiver matched nothing, so the delta was not reused"

      stats = read_stats
      assert stats["chunks"].to_i > 1
    end

    with_delta_tree("push delta") do |source, dest, program|
      output = run_rsync(push_argv(source, dest, program,
        ["--protocol=31", "--stats"]))

      assert_same_tree source, dest
      assert matched_bytes(output) > 0,
        "the receiver matched nothing, so the delta was not reused"
      assert read_stats["chunks"].to_i > 1
    end
  end

  # `-A` travels in a chunked list: the ACL block is the block a single list
  # sends, and the ids its named entries carry are named inline because a chunk
  # has no id list beside it.
  def test_a_pull_under_acls_is_chunked_and_keeps_the_acls
    PROTOCOLS.each do |protocol|
      with_acls_tree("pull acls") do |source, dest, program|
        stats = pull(source, dest, program, protocol, ["-A"])

        assert_same_tree source, dest
        assert stats["chunks"].to_i > 1
        assert_equal spec_xattr(File.join(source, "a", "file.txt"), "system.posix_acl_access"),
          spec_xattr(File.join(dest, "a", "file.txt"), "system.posix_acl_access"),
          "the chunked pull lost an ACL at protocol #{protocol}"
      end
    end
  end

  def test_a_push_under_acls_is_chunked_and_keeps_the_acls
    PROTOCOLS.each do |protocol|
      with_acls_tree("push acls") do |source, dest, program|
        stats = push(source, dest, program, protocol, ["-A"])

        assert_same_tree source, dest
        assert stats["chunks"].to_i > 1
        assert_equal spec_xattr(File.join(source, "a", "file.txt"), "system.posix_acl_access"),
          spec_xattr(File.join(dest, "a", "file.txt"), "system.posix_acl_access"),
          "the chunked push lost an ACL at protocol #{protocol}"
      end
    end
  end

  # A stock client pulling several sources from this side's sending server:
  # `host:source/a/ host:source/b/` fold onto the transfer root phrase ".", and
  # the server sends both roots' contents rather than the first one twice
  # (issue 82). A name the second root holds is kept under --delete, not deleted.
  def test_a_stock_client_pull_merges_multiple_sources_with_one_wire_name
    PROTOCOLS.each do |protocol|
      root = temp_tree("multi root pull")
      begin
        source = File.join(root, "source")
        dest = make_dest(root)
        program = make_program(root)
        Dir.mkdir_p(File.join(source, "a", "sub"))
        Dir.mkdir_p(File.join(source, "b", "sub"))
        File.write(File.join(source, "a", "from-a"), "A\n")
        File.write(File.join(source, "b", "from-b"), "B\n")
        File.write(File.join(source, "a", "same"), "from a\n")
        File.write(File.join(source, "b", "same"), "from b\n")
        File.write(File.join(source, "a", "sub", "as"), "AS\n")
        File.write(File.join(source, "b", "sub", "bs"), "BS\n")
        stamp_directories(source)
        File.write(File.join(dest, "from-b"), "old B\n")
        File.write(File.join(dest, "stale.txt"), "old\n")

        run_rsync(["-a", "--delete-during", "--protocol=#{protocol}",
                   "-e", program, "--rsync-path=#{server_binary}",
                   "host:#{source}/a/", "host:#{source}/b/", "#{dest}/"])

        assert_equal ["from-a", "from-b", "same", "sub"], Dir.children(dest).sort,
          "at protocol #{protocol}"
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
  end

  # Same-basename directory arguments x/s and y/s in the stock-client pull
  # direction: both contents must arrive under the one wire directory s, and a
  # duplicate name is the first source's (issue 82).
  def test_a_stock_client_pull_merges_same_basename_directory_arguments
    PROTOCOLS.each do |protocol|
      root = temp_tree("same basename pull")
      begin
        source = File.join(root, "source")
        dest = make_dest(root)
        program = make_program(root)
        Dir.mkdir_p(File.join(source, "x", "s"))
        Dir.mkdir_p(File.join(source, "y", "s"))
        File.write(File.join(source, "x", "s", "from-x"), "X\n")
        File.write(File.join(source, "y", "s", "from-y"), "Y\n")
        File.write(File.join(source, "x", "s", "same"), "x\n")
        File.write(File.join(source, "y", "s", "same"), "y\n")
        stamp_directories(source)

        run_rsync(["-a", "--protocol=#{protocol}",
                   "-e", program, "--rsync-path=#{server_binary}",
                   "host:#{source}/x/s", "host:#{source}/y/s", "#{dest}/"])

        assert_equal ["s"], Dir.children(dest), "at protocol #{protocol}"
        assert_equal "X\n", File.read(File.join(dest, "s", "from-x"))
        assert_equal "Y\n", File.read(File.join(dest, "s", "from-y"))
        assert_equal "x\n", File.read(File.join(dest, "s", "same")),
          "the first source's file must win the duplicate wire name"
      ensure
        FileUtils.rm_rf(root)
      end
    end
  end

  # === `--list-only` ===

  # A listing the server *writes*: the client asks with the letter, this side
  # answers with the flag and walks the tree in chunks, and the client's own
  # receiver prints the lines. What it prints is compared with the lines two
  # stock processes print for the same tree, and the server's counters say the
  # walk really carried 43 chunks.
  def test_a_stock_client_pull_lists_a_chunked_walk_at_protocol_30
    with_big_tree { |source, dest, program| assert_listed_pull(source, dest, program, 30) }
  end

  def test_a_stock_client_pull_lists_a_chunked_walk_at_protocol_31
    with_big_tree { |source, dest, program| assert_listed_pull(source, dest, program, 31) }
  end

  # A listing the server *reads*: the client's sender writes the chunks, this
  # side is the receiving half and sends the lines back as info messages, and
  # nothing is created. The client's output has to be stock's listing, and the
  # counters and the empty sink say the chunks were read.
  def test_a_stock_client_push_lists_a_chunked_walk_at_protocol_30
    with_big_tree { |source, dest, program| assert_listed_push(source, dest, program, 30) }
  end

  def test_a_stock_client_push_lists_a_chunked_walk_at_protocol_31
    with_big_tree { |source, dest, program| assert_listed_push(source, dest, program, 31) }
  end

  private def assert_listed_pull(source : String, dest : String, program : String,
                                 protocol : Int32) : Nil
    output = run_rsync(pull_argv(source, dest, program,
      ["--protocol=#{protocol}", "--list-only"]))
    stats = read_stats

    assert_equal big_tree_chunks, stats["chunks"].to_i,
      "the listing was not written in chunks at #{protocol}"
    assert_equal big_tree_entries, stats["entries"].to_i
    assert_empty Dir.children(dest), "a listing created something at the destination"
    assert_equal stock_listing(source, dest, program, protocol),
      output.lines.map(&.chomp),
      "the client's listing differs from stock rsync's own at #{protocol}"
  end

  private def assert_listed_push(source : String, dest : String, program : String,
                                 protocol : Int32) : Nil
    output = run_rsync(push_argv(source, dest, program,
      ["--protocol=#{protocol}", "--list-only"]))
    stats = read_stats

    assert_equal "receiver", stats["role"]
    assert_equal big_tree_chunks, stats["chunks"].to_i,
      "the listing did not arrive in chunks at #{protocol}"
    assert_equal big_tree_entries, stats["entries"].to_i
    assert_empty Dir.children(dest), "a listing created something at the destination"
    assert_equal stock_listing(source, dest, program, protocol),
      output.lines.map(&.chomp),
      "the client's push listing differs from stock rsync's own at #{protocol}"
  end

  # What two stock rsync processes print for the same tree, through the same
  # walk: a stock client pulling from a stock sender (no `--rsync-path`, so the
  # far end is the real thing).
  private def stock_listing(source : String, dest : String, program : String,
                            protocol : Int32) : Array(String)
    output = run_rsync(["-r", "--list-only", "--protocol=#{protocol}",
                        "-e", program, "host:#{source}/", "#{dest}/"])
    output.lines.map(&.chomp)
  end

  # === one direction at a time ===

  private def assert_pulled(source : String, dest : String, program : String,
                            protocol : Int32) : Nil
    stats = pull(source, dest, program, protocol)

    assert_same_tree source, dest
    assert_equal big_tree_chunks, stats["chunks"].to_i, "the list did not arrive in chunks"
    assert_equal big_tree_entries, stats["entries"].to_i
    assert_equal big_tree_files, stats["files"].to_i
    assert stats["list_bytes"].to_i > 0
    assert stats["build_ms"].to_i >= 1,
      "a file-list build time of zero is not a measurement"
  end

  private def assert_pushed(source : String, dest : String, program : String,
                            protocol : Int32) : Nil
    stats = push(source, dest, program, protocol)

    assert_same_tree source, dest
    assert_equal big_tree_chunks, stats["chunks"].to_i, "the list did not arrive in chunks"
    assert_equal big_tree_entries, stats["entries"].to_i
    assert_equal big_tree_files, stats["files"].to_i
    assert stats["list_bytes"].to_i > 0
  end

  # A pull of `source/` into `dest` by a stock client, with the server's own
  # counters read back afterwards.
  private def pull(source : String, dest : String, program : String,
                   protocol : Int32, words : Array(String) = [] of String,
                   slash : Bool = true) : Hash(String, String)
    run_rsync(pull_argv(source, dest, program,
      ["--protocol=#{protocol}"] + words, slash: slash))
    read_stats
  end

  # The same for a push.
  private def push(source : String, dest : String, program : String,
                   protocol : Int32, words : Array(String) = [] of String,
                   slash : Bool = true) : Hash(String, String)
    run_rsync(push_argv(source, dest, program,
      ["--protocol=#{protocol}"] + words, slash: slash))
    read_stats
  end

  private def pull_argv(source : String, dest : String, program : String,
                        words : Array(String), slash : Bool = true) : Array(String)
    ["-a"] + words + ["-e", program, "--rsync-path=#{server_binary}",
                      "host:#{slash ? "#{source}/" : source}", "#{dest}/"]
  end

  private def push_argv(source : String, dest : String, program : String,
                        words : Array(String), slash : Bool = true) : Array(String)
    ["-a"] + words + ["-e", program, "--rsync-path=#{server_binary}",
                      "#{slash ? "#{source}/" : source}", "host:#{dest}/"]
  end

  # === the server's own counters ===

  @@server : String?

  @stats_path : String?

  # What the server role kept, as `name=value` pairs, from the file the support
  # program wrote. A run that wrote none is a run whose server never started.
  private def read_stats : Hash(String, String)
    path = @stats_path || raise "no server ran"
    values = {} of String => String
    File.read_lines(path).each do |line|
      name, _, value = line.partition('=')
      values[name] = value
    end
    values
  end

  # A path the next server writes its counters to, unique per run.
  private def stats_path : String
    path = File.join(Dir.tempdir, "openrsync-server-stats-#{Random::Secure.hex(6)}")
    ENV["OPENRSYNC_SERVER_STATS"] = path
    @stats_path = path
    path
  end

  # === harness ===

  private def server_binary : String
    @@server ||= build_server
  end

  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-server-bin-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    binary = File.join(root, "rsync-server")
    source = File.expand_path("support/rsync_server.cr", __DIR__)
    output = IO::Memory.new
    status = Process.run("crystal", ["build", "--no-debug", source, "-o", binary],
      output: output, error: output, chdir: File.expand_path("..", __DIR__))
    raise "could not build #{source}:\n#{output}" unless status.success?

    at_exit { FileUtils.rm_rf(root) }
    binary
  end

  # Runs stock rsync as a client and insists on a clean exit, with the server's
  # counters pointed at a fresh path.
  private def run_rsync(argv : Array(String), chdir : String? = nil) : String
    env = {"OPENRSYNC_SERVER_STATS" => stats_path}
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("rsync", argv, output: output, error: diagnostics,
      env: env, chdir: chdir)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    status = select
    when result = finished.receive
      result
    when timeout(2.minutes)
      # A regression in the closing rounds would otherwise wedge the suite
      # instead of failing the spec that caused it.
      process.terminate(graceful: false)
      raise OpenRsyncCrystalCore::Error.new("rsync did not finish: #{argv}")
    end

    unless status.success?
      raise OpenRsyncCrystalCore::Error.new(
        "rsync exited #{status.exit_code}: #{output}\n#{diagnostics}")
    end
    assert_equal "", diagnostics.to_s, "the client complained on stderr"
    output.to_s
  end

  # The bytes a `--stats` run says it took from the copy already at the
  # destination, which is zero when a whole file crossed instead.
  private def matched_bytes(output : String) : Int64
    matched = output.match(/Matched data: ([\d,]+) bytes/)
    return 0_i64 unless matched

    matched[1].gsub(",", "").to_i64
  end

  # === trees ===

  private def temp_tree(name : String) : String
    root = File.join(Dir.tempdir, "openrsync-server-inc-#{name.gsub(' ', '-')}-#{Random::Secure.hex(4)}")
    Dir.mkdir_p(root)
    root
  end

  # A tree past the sender's lookahead, in nested directories, with the
  # stand-in program and the sink beside it.
  private def with_big_tree(&)
    root = temp_tree("big")
    begin
      source = File.join(root, "source")
      BIG_DIRS.times do |dir|
        path = File.join(source, "d#{dir}")
        Dir.mkdir_p(path)
        BIG_FILES.times do |file|
          File.write(File.join(path, "f#{file}.txt"), "content #{dir} #{file}\n")
        end
      end
      # One directory below a directory, so a chunk can name a directory an
      # earlier chunk carried.
      Dir.mkdir_p(File.join(source, "d0", "nested"))
      File.write(File.join(source, "d0", "nested", "deep.txt"), "deep\n")
      stamp_directories(source)
      yield source, make_dest(root), make_program(root)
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
      yield source, make_dest(root), make_program(root)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A tree with one file and one empty directory, for the one-entry shapes.
  private def with_single_tree(name : String, &)
    root = temp_tree(name)
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(source)
      File.write(File.join(source, "hello.txt"), "hello\n")
      File.utime(Time.unix(old_stamp), Time.unix(old_stamp),
        File.join(source, "hello.txt"))
      yield source, make_dest(root), make_program(root)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A source holding nothing but the transfer root, and a sink stamped to match.
  private def with_empty_directory(name : String, &)
    root = temp_tree(name)
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(source)
      File.utime(Time.unix(old_stamp), Time.unix(old_stamp), source)
      dest = make_dest(root)
      File.utime(Time.unix(old_stamp), Time.unix(old_stamp), dest)
      yield source, dest, make_program(root)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A tree whose one big file differs from the copy the sink already holds, so a
  # delta has something to reuse.
  private def with_delta_tree(name : String, &)
    root = temp_tree(name)
    begin
      source = File.join(root, "source")
      dest = make_dest(root)
      Dir.mkdir_p(File.join(source, "sub"))
      Dir.mkdir_p(File.join(dest, "sub"))
      text = String.build { |io| 4_000.times { |line| io << "line #{line} of the file\n" } }
      File.write(File.join(source, "sub", "big.txt"), text)
      File.write(File.join(dest, "sub", "big.txt"), text.sub("line 2000", "line XXXX"))
      File.utime(Time.unix(old_stamp), Time.unix(old_stamp),
        File.join(source, "sub", "big.txt"))
      File.utime(Time.unix(old_stamp + 1_000), Time.unix(old_stamp + 1_000),
        File.join(dest, "sub", "big.txt"))
      stamp_directories(source)
      stamp_directories(dest)
      yield source, dest, make_program(root)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A tree whose ACLs carry named entries, which is the shape a chunk has to
  # name inline.
  private def with_acls_tree(name : String, &)
    root = temp_tree(name)
    begin
      source = File.join(root, "source")
      %w[a b c].each do |dir|
        Dir.mkdir_p(File.join(source, dir))
        File.write(File.join(source, dir, "file.txt"), "#{dir}\n")
      end
      spec_set_acl(File.join(source, "a", "file.txt"), [
        {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_USER, 7_u8, 1_000_u32},
        {ACL_TAG_GROUP_OBJ, 6_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
      ])
      spec_set_acl(File.join(source, "b"), [
        {ACL_TAG_USER_OBJ, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_USER, 7_u8, 1_000_u32},
        {ACL_TAG_GROUP_OBJ, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
        {ACL_TAG_OTHER, 5_u8, ACL_ID_UNDEFINED},
      ], default: true)
      stamp_directories(source)
      yield source, make_dest(root), make_program(root)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The tree a `-R dir/ dir/file` run names twice: one directory, one file in it,
  # both stamped.
  private def with_repeated_directory(&)
    root = temp_tree("repeated argument")
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(File.join(source, "dir"))
      File.write(File.join(source, "dir", "file"), "hi\n")
      stamp_directories(source)
      File.utime(Time.unix(old_stamp), Time.unix(old_stamp),
        File.join(source, "dir", "file"))
      yield source, make_dest(root), make_program(root)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # What *name* and everything below it look like on disk, which is what a
  # `--relative` transfer of that path should leave at the sink.
  private def underneath(root : String, name : String) : Hash(String, String)
    tree(root).select do |path, _|
      path == name || path.starts_with?("#{name}/")
    end
  end

  private def make_dest(root : String) : String
    dest = File.join(root, "dest")
    Dir.mkdir_p(dest)
    dest
  end

  private def make_program(root : String) : String
    program = File.join(root, "stand-in")
    File.write(program, STAND_IN)
    File.chmod(program, 0o755)
    program
  end

  # An old stamp on every directory, so a run that forgets to restore them is
  # visible even when both runs land in the same second.
  private def stamp_directories(root : String) : Nil
    Dir.glob("#{root}/**/").each do |dir|
      File.utime(Time.unix(old_stamp), Time.unix(old_stamp), dir)
    end
  end

  private def old_stamp : Int64
    1_500_000_000_i64
  end

  # === the sink, compared ===

  private def assert_same_tree(expected : String, actual : String) : Nil
    assert_equal tree(expected), tree(actual)
  end

  # Paths, contents, symlink targets, permission bits and file mtimes, which
  # only match when both sides preserved them.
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

  private def inode(path : String) : UInt64
    stat = LibC::Stat.new
    LibC.stat(path, pointerof(stat))
    stat.st_ino
  end

  private def assert_linked(dest : String, first : String, second : String) : Nil
    assert_equal inode(File.join(dest, first)), inode(File.join(dest, second)),
      "#{first} and #{second} should name one inode"
  end
end
