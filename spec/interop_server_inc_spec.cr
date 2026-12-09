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
  # neither way and this receiving server announces the flag. The deletions then
  # happen once the whole tree is known, which is all a pull can promise here.
  def test_a_push_with_a_bare_delete_is_chunked_at_protocol_31
    with_named_tree("push bare delete") do |source, dest, program|
      Dir.mkdir_p(File.join(dest, "a"))
      File.write(File.join(dest, "a", "stale.txt"), "old\n")
      File.write(File.join(dest, "stale.txt"), "old\n")

      stats = push(source, dest, program, 31, ["--delete"])

      refute File.exists?(File.join(dest, "stale.txt")), "the push left a stale name"
      refute File.exists?(File.join(dest, "a", "stale.txt")), "the push left a stale name"
      assert_same_tree source, dest
      assert stats["chunks"].to_i > 1, "the flag was withheld for a during-run"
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
  private def run_rsync(argv : Array(String)) : String
    env = {"OPENRSYNC_SERVER_STATS" => stats_path}
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("rsync", argv, output: output, error: diagnostics, env: env)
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
