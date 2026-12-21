require "./spec_helper"
require "file_utils"

# `--append` and `--append-verify` against a *stock rsync 3.5.0*, in both
# roles.
#
# What only a real transfer can show is what the option changes on the wire: the
# receiver offers the destination's *length* instead of block checksums, the
# sender starts there and sends literals alone, and the file's digest covers
# either the tail (append) or the whole file (append-verify). Every fixture is
# run through this side and through stock rsync on an identical copy, and the
# two sinks are compared name by name, byte by byte.
#
# A pull drives this shard's `Receiver` against a stock sender through
# `Transport::Child`; a push drives this shard's server (built from
# `spec/support/rsync_server.cr` and named to the client through
# `--rsync-path`) with a stock client and its own options.
class InteropAppendTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The stand-in runs as `<program> <host> <remote words...>`, so the host is
  # `$1` and the rest is the command a remote login shell would run.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # The stamp every fixture and every seeded sink file carries.
  OLD = Time.unix(1_600_000_000)

  # The protocols the pair is exercised at. Below 30 either spelling means
  # `--append-verify` — rsync's manual says so, and its own sender treats them
  # alike — so protocol 27 is where the flag is *not* what says whether the
  # destination's prefix joins the digest.
  PROTOCOLS = [27, 30, 31]

  # What a single-list pull of `with_pair`'s tree writes at protocol 27: the empty
  # filter list, one append request per file that has bytes to add, the failed
  # file asked for again with its block list, and the three markers a protocol-27
  # transfer costs. Stock rsync 3.5.0's own client receiver writes the same 100
  # bytes for a tree of this shape, counted with a tap between two stock
  # processes; a marker of its own for the redo would make it 104.
  REDO_WRITES = 100

  # The source's copy of the file that grows, eight KiB past the sink's.
  GROW_TAIL = "the part that is appended\n" * 300

  @@server : String?
  @@stand_in : String?

  # The counters the server role of the last `run_rsync` wrote. A chunked run and
  # a single list leave the same tree, so this is how a spec sees which shape the
  # list arrived in.
  @stats_path : String?

  # The session the last `pull` built, for a spec that has to see what the run
  # wrote rather than what it counted.
  @last_session : Session?

  # The whole point of the option: the sink ends up exactly as stock rsync's own
  # run leaves it, for both spellings, at both protocols. The prefix the sink
  # already held is kept byte for byte and the tail is what arrives.
  def test_a_pull_appending_matches_stock_rsync
    PROTOCOLS.each do |protocol|
      [AppendMode::Append, AppendMode::Verify].each do |mode|
        with_pair do |source, dest, reference|
          pull(options(mode), source, dest, protocol)
          stock(source, reference, [flag(mode)], protocol)

          assert_equal tree(reference), tree(dest), "#{flag(mode)} at protocol #{protocol}"
          assert_equal grow_source, File.read(File.join(dest, "grow.txt"))
        end
      end
    end
  end

  # An append keeps the destination's inode, so a `-X` name the source no
  # longer carries must go with the rest of the attributes, exactly as stock
  # rsync does (issue 100).
  def test_a_pull_append_removes_a_stale_xattr_like_stock_rsync
    [AppendMode::Append, AppendMode::Verify].each do |mode|
      with_pair do |source, dest, reference|
        spec_set_xattr(File.join(source, "grow.txt"), "user.kept", "kept")
        [dest, reference].each do |sink|
          spec_set_xattr(File.join(sink, "grow.txt"), "user.stale", "gone")
        end
        inode = FileIdentity.of(File.join(dest, "grow.txt"))

        pull(options(mode, xattrs: true), source, dest, 31)
        stock(source, reference, [flag(mode), "-X"], 31)

        assert_equal inode, FileIdentity.of(File.join(dest, "grow.txt")),
          "#{flag(mode)} replaced the destination inode"
        assert_nil spec_xattr(File.join(dest, "grow.txt"), "user.stale"),
          "#{flag(mode)} kept a stale attribute on the existing inode"
        assert_equal "kept", spec_xattr_text(File.join(dest, "grow.txt"), "user.kept")
        assert_equal spec_xattr_text(File.join(reference, "grow.txt"), "user.kept"),
          spec_xattr_text(File.join(dest, "grow.txt"), "user.kept")
      end
    end
  end

  # The inode survives, because an append is an in-place write: rsync's own
  # parser sets `inplace` for both spellings, and the file that grows is the
  # file that was there.
  def test_a_pull_append_keeps_the_inode_it_grows
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, _reference|
        before = FileIdentity.of(File.join(dest, "grow.txt"))

        pull(options(AppendMode::Append), source, dest, protocol)

        assert_equal before, FileIdentity.of(File.join(dest, "grow.txt")),
          "the file was replaced rather than grown at protocol #{protocol}"
      end
    end
  end

  # A destination that is *not* shorter is skipped: not transferred, not
  # truncated and — measured against stock rsync 3.5.0 — not even given the
  # sender's attributes. Both ends have to leave it alone, whatever the times
  # say, which is what makes the pair of trees equal here.
  def test_a_destination_that_is_not_shorter_is_left_alone
    PROTOCOLS.each do |protocol|
      [AppendMode::Append, AppendMode::Verify].each do |mode|
        with_pair do |source, dest, reference|
          longer = File.join(dest, "long.txt")
          same = File.join(dest, "same.txt")
          before_longer = {File.read(longer), File.info(longer).modification_time}
          before_same = {File.read(same), File.info(same).modification_time}

          pull(options(mode), source, dest, protocol)
          stock(source, reference, [flag(mode)], protocol)

          assert_equal tree(reference), tree(dest), "#{flag(mode)} at protocol #{protocol}"
          assert_equal before_longer,
            {File.read(longer), File.info(longer).modification_time},
            "a destination longer than the source was touched at protocol #{protocol}"
          assert_equal before_same,
            {File.read(same), File.info(same).modification_time},
            "a same-length destination was touched at protocol #{protocol}"
        end
      end
    end
  end

  # A sink whose leading bytes are not the source's is the difference between
  # the two spellings, and it was measured rather than guessed:
  #
  # * `--append` trusts the prefix, so the tail lands on top of the wrong bytes
  #   and the result is the sink's prefix followed by the source's tail;
  # * `--append-verify` hashes the prefix, so the digest fails, the file is
  #   asked for again in the redo phase and the second attempt is a whole-file
  #   in-place update that leaves the source's bytes.
  #
  # Both exits are 0 and both results match what stock rsync produces on the
  # same sink.
  def test_a_wrong_prefix_separates_the_two_spellings
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        pull(options(AppendMode::Append), source, dest, protocol)
        stock(source, reference, ["--append"], protocol)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        expected = protocol < 30 ? stale_source : wrong_prefix + stale_source[wrong_prefix.size..]
        assert_equal expected, File.read(File.join(dest, "stale.txt")),
          if protocol < 30
            "--append below protocol 30 did not behave as --append-verify " \
            "at protocol #{protocol}"
          else
            "--append did not trust the sink's prefix at protocol #{protocol}"
          end
      end

      # The verifying spelling gets its own fixture, because the run before it
      # leaves the sink at exactly the source's length — which is a sink the
      # option skips.
      with_pair do |source, dest, reference|
        receiver = pull(options(AppendMode::Verify), source, dest, protocol)
        stock(source, reference, ["--append-verify"], protocol)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_equal stale_source, File.read(File.join(dest, "stale.txt")),
          "--append-verify did not re-send a file whose prefix was wrong " \
          "at protocol #{protocol}"
        # A verification that fails is a redo and not an error, here as in the
        # reference, which prints "update retained (will try again)" and exits 0.
        assert_equal 0, receiver.errors,
          "a redo was counted as an error at protocol #{protocol}"
      end
    end
  end

  # Nothing about the offer is a block list: the sender matches nothing, so the
  # bytes it sends are literals from the destination's length onwards. The
  # receiver's own counters are where that is visible.
  def test_an_append_offers_no_blocks
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, _reference|
        receiver = pull(options(AppendMode::Append), source, dest, protocol)

        assert_equal 0, receiver.stats.matched,
          "the sender matched a block at protocol #{protocol}"
        assert receiver.stats.unmatched > 0,
          "the sender sent nothing at protocol #{protocol}"
      end
    end
  end

  # The server role: a stock client pushes with the spelling it builds for this
  # side (`--append`, and `--append --append` for the verifying form) and the
  # files it sends grow the ones already there. Below 30 the words still travel
  # and both mean the verifying form. The client's own sender reports
  # no matched data, which is how the spec sees that this side offered a length
  # rather than a block list.
  def test_a_stock_push_append_grows_the_files_this_side_finds
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        before = FileIdentity.of(File.join(dest, "grow.txt"))

        output = run_rsync(push_argv(source, dest,
          ["--append", "--stats", "--protocol=#{protocol}"]))
        stock(source, reference, ["--append"], protocol)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_equal before, FileIdentity.of(File.join(dest, "grow.txt")),
          "the file was replaced rather than grown at protocol #{protocol}"
        assert_equal 0, matched_bytes(output),
          "the client's sender matched data at protocol #{protocol}"
      end
    end
  end

  # A redo costs no round of its own, and that is a fact about the bytes rather
  # than about the tree: a single list's redo is asked inside the round the second
  # phase's marker ends, so the run writes exactly what a run with nothing to redo
  # writes. A marker of its own makes the run one round long, which retires a
  # phase on the sending peer early — its closing message then answers a round this
  # side is not waiting for, and its exit races the goodbye, which is the
  # intermittent "Broken pipe" this pin was added for. The count is the reference's
  # too: stock rsync 3.5.0's own client receiver writes the same bytes for the same
  # tree (measured with a tap between two stock processes).
  def test_a_single_list_redo_costs_no_round_of_its_own
    with_pair do |source, dest, _reference|
      pull(options(AppendMode::Verify), source, dest, 27)

      assert_equal REDO_WRITES,
        @last_session.try(&.wire.total_write),
        "the redo cost a round of its own: one marker more than stock writes"
    end
  end

  # And the verifying spelling over the same seam, with a sink whose prefix is
  # wrong: this side's receiver has to fail the digest, ask for the file again
  # and take the whole copy the redo sends.
  #
  # From protocol 30 the client asks for a chunked list, so the redo is the
  # in-round one: it names an index of the chunk the file belongs to, while that
  # chunk is still the current one on the client's sender. A redo asked after the
  # last chunk retired is refused by that peer outright ("File-list index N not
  # in 0 - -1", measured), and the chunk count below is what says which of the
  # two shapes the run took.
  def test_a_stock_push_append_verify_resends_a_wrong_prefix
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        run_rsync(push_argv(source, dest,
          ["--append-verify", "--protocol=#{protocol}"]))
        stock(source, reference, ["--append-verify"], protocol)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_equal stale_source, File.read(File.join(dest, "stale.txt")),
          "the redo did not replace the wrong prefix at protocol #{protocol}"
        assert_equal "receiver", server_stats["role"]
        # Every name of this fixture sits in the transfer root, so the list is
        # one chunk and the redo has nothing to outlive. The fixture below, with
        # directories below the root, is the one that puts a redo in a chunk that
        # later chunks follow.
        assert_equal "1", server_stats["chunks"]
      end
    end
  end

  # The same run over a tree with directories below the root, which is the shape
  # that tells the two redo timings apart: the failing file sits in the first
  # chunk and later chunks are still to be walked, so the redo has to be asked
  # before the sender retires that chunk.
  def test_a_chunked_push_append_verify_redoes_a_file_of_a_retired_chunk
    [30, 31].each do |protocol|
      with_chunked_pair do |source, dest, reference|
        run_rsync(push_argv(source, dest,
          ["--append-verify", "--protocol=#{protocol}"]))
        stock(source, reference, ["--append-verify"], protocol)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_equal chunked_stale, File.read(File.join(dest, "stale.txt")),
          "the root file's wrong prefix survived at protocol #{protocol}"
        assert_equal chunked_stale, File.read(File.join(dest, "sub1", "stale.txt")),
          "the subdirectory file's wrong prefix survived at protocol #{protocol}"
        stats = server_stats
        assert_equal "receiver", stats["role"]
        assert stats["chunks"].to_i > 1,
          "the push at #{protocol} was one whole list, so the redo was never in a chunk"
      end
    end
  end

  # The redo comes after the requests of the whole round, so the peer's echoes
  # of the items written behind the failing file (new directories, which a
  # receiving server asks for as reports with no data) are still on the wire
  # when the redo's answers are read. They are owed, and the redo's limit on
  # reports has to count them: it used to allow one per file asked for again and
  # ended the run with "peer sent 3 reports without the redo they answer".
  def test_a_push_redo_reads_the_echoes_owed_by_the_requests_behind_it
    [30, 31].each do |protocol|
      with_pair do |source, dest, reference|
        4.times do |i|
          path = File.join(source, "t#{i}")
          Dir.mkdir_p(path)
          File.utime(OLD, OLD, path)
        end
        run_rsync(push_argv(source, dest, ["-i", "--append-verify", "--protocol=#{protocol}"]))
        stock(source, reference, ["--append-verify"], protocol)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_equal stale_source, File.read(File.join(dest, "stale.txt")),
          "the redo did not replace the wrong prefix at protocol #{protocol}"
      end
    end
  end

  # A chunked pull against a stock *sender*, which is the half that was refused
  # outright: asked after the last chunk retired, the redo named an index that
  # peer had already dropped ("File-list index 3 not in 0 - -1
  # (read_ndx_and_attrs)", exit 2). The list arrives in pieces here, so the redo
  # of a root file is asked inside the first chunk's round.
  def test_a_chunked_pull_append_verify_takes_the_redo_from_a_stock_sender
    [30, 31].each do |protocol|
      with_chunked_pair do |source, dest, reference|
        receiver = pull(options(AppendMode::Verify), source, dest, protocol,
          chunked: true)
        stock(source, reference, ["--append-verify"], protocol)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert receiver.chunks_received > 1,
          "the pull at #{protocol} read one whole list, so no redo was in a chunk"
        assert_equal 0, receiver.errors,
          "a failed verification was counted as an error at protocol #{protocol}"
        assert_equal chunked_stale, File.read(File.join(dest, "sub1", "stale.txt"))
      end
    end
  end

  # The same direction the other way round: this side's `Sender` pushes a chunked
  # list to a stock receiving server, whose generator asks for the failed file's
  # redo inside the chunk's round. The request carries a block list and no phase
  # marker has gone by, so the answer has to be the whole copy because that index
  # has already been sent.
  def test_a_chunked_push_append_verify_is_served_by_this_sides_sender
    [30, 31].each do |protocol|
      with_chunked_pair do |source, dest, reference|
        sender = push_with_sender(options(AppendMode::Verify), source, dest, protocol)
        stock(source, reference, ["--append-verify"], protocol)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert sender.chunks_written > 1,
          "the push at #{protocol} wrote one whole list, so no redo was in a chunk"
        assert_equal chunked_stale, File.read(File.join(dest, "sub1", "stale.txt"))
      end
    end
  end

  # And a chunked pull *served* by this side's sender, where the generator asking
  # for the redo is a stock client. Its redo request carries a block list for the
  # copy the sink now holds, and no phase marker has gone by, so the sender has to
  # read that prologue as a whole-file one because it has already sent that index
  # (rsync's `FLAG_FILE_SENT`).
  def test_a_chunked_pull_append_verify_is_served_by_this_sides_sender
    [30, 31].each do |protocol|
      with_chunked_pair do |source, dest, reference|
        run_rsync(["-a", "--append-verify", "--protocol=#{protocol}",
                   "-e", stand_in, "--rsync-path=#{server_binary}",
                   "host:#{source}/", "#{dest}/"])
        stock(source, reference, ["--append-verify"], protocol)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_equal chunked_stale, File.read(File.join(dest, "sub1", "stale.txt"))
        stats = server_stats
        assert_equal "sender", stats["role"]
        assert stats["chunks"].to_i > 1,
          "the pull at #{protocol} was one whole list, so no redo was in a chunk"
      end
    end
  end

  # And a pull, where the flag travels on the *sending* peer's command line too:
  # this side's server sender has to accept a word it can act on only as a
  # sender, and start the file where the receiver's offer says.
  def test_a_stock_pull_append_is_served_by_this_sides_sender
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        run_rsync(["-a", "--append", "--protocol=#{protocol}", "-e", stand_in,
                   "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])
        stock(source, reference, ["--append"], protocol)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_equal grow_source, File.read(File.join(dest, "grow.txt"))
      end
    end
  end

  # A command line that pairs the option with one it cannot mean is refused by
  # name, before the handshake, because a dropped flag would run a different
  # transfer than the one that was asked for. Stock rsync refuses both pairs
  # from its own parser with exit 1.
  def test_a_server_command_line_pairing_append_is_refused
    [{"--partial-dir=.parts", "--append cannot be used with --partial-dir"},
     {"-W", "--append cannot be used with --whole-file"}].each do |args|
      word, reason = args
      child = Transport::Child.new([server_binary, "--server", "--append", word,
                                    ".", "/tmp/openrsync-append/"])
      begin
        child.close_write
        stderr = child.stderr.gets_to_end
        status = child.wait(30.seconds)

        assert_equal 1, status, "the server exited #{status}: #{stderr}"
        assert_includes stderr, reason
      ensure
        child.close
      end
    end
  end

  # The argv spelling, measured off stock rsync 3.5.0 through a logging
  # stand-in for ssh: one `--append` for the trusting form, two for the
  # verifying one, and never the named `--append-verify` (rsync's server counts
  # the words).
  def test_the_remote_command_line_carries_rsyncs_own_spelling
    {AppendMode::Append => ["--append"],
     AppendMode::Verify => ["--append", "--append"]}.each do |mode, words|
      argv = ServerArgs.build(options(mode), :sender, sink: "dst/", host: "host",
        protocol: 31)

      assert_equal words, argv.select { |word| word == "--append" }
      refute_includes argv, "--append-verify"
      refute_includes argv, "--inplace"
    end
  end

  private def flag(mode : AppendMode) : String
    mode.verifies? ? "--append-verify" : "--append"
  end

  private def options(mode : AppendMode, xattrs : Bool = false) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, append: mode, xattrs: xattrs)
  end

  # The file the sink holds a proper prefix of, and the one it holds a wrong
  # prefix of.
  private def grow_source : String
    grow_prefix + GROW_TAIL
  end

  private def grow_prefix : String
    "0123456789abcdefghij\n" * 40
  end

  private def stale_source : String
    "stale file, whole\n" * 12
  end

  # The file the chunked fixture's sinks hold a wrong prefix of. `--append-verify`
  # fails its digest, asks for it whole, and takes the copy the redo sends.
  private def chunked_stale : String
    "the stale file a chunked run redoes\n" * 40
  end

  private def chunked_prefix : String
    "not the source at all\n"
  end

  # A source tree with directories below the root, and two identical sinks whose
  # copies of the stale file hold a wrong prefix. The directories are what make
  # the list arrive in pieces, so the redo of a root file is asked while chunks
  # below it are still to be walked — the moment the reference asks for one and
  # the moment a retired chunk can no longer answer.
  private def with_chunked_pair(&)
    root = File.join(Dir.tempdir, "openrsync-append-chunked-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      {
        "stale.txt"       => chunked_stale,
        "sub1/stale.txt"  => chunked_stale,
        "sub1/plain.txt"  => "kept as it is\n",
        "sub2/deep/x.txt" => "deeper still\n",
      }.each do |name, content|
        path = File.join(source, name)
        Dir.mkdir_p(File.dirname(path))
        File.write(path, content)
        File.utime(OLD, OLD, path)
      end
      Dir.glob("#{source}/**/").each { |dir| File.utime(OLD, OLD, dir) }

      ["stale.txt", "sub1/stale.txt"].each do |name|
        [dest, reference].each do |sink|
          path = File.join(sink, name)
          Dir.mkdir_p(File.dirname(path))
          File.write(path, chunked_prefix)
          File.utime(OLD, OLD, path)
        end
      end
      [dest, reference].each do |sink|
        ["", "sub1", "sub2"].each do |dir|
          path = File.join(sink, dir)
          Dir.mkdir_p(path)
          File.utime(OLD, OLD, path)
        end
      end
      File.utime(OLD, OLD, source)
      yield source, dest, reference
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def wrong_prefix : String
    "not the source at all\n"
  end

  # A source tree and two identical sinks. The sink holds: a proper prefix of a
  # file that grows, a copy *longer* than its source, one of exactly the same
  # length, a name the source does not hold, and a file whose prefix is wrong.
  private def with_pair(&)
    root = File.join(Dir.tempdir, "openrsync-append-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      Dir.mkdir_p(source)
      [
        {"grow.txt", grow_source},
        {"long.txt", "short\n"},
        {"same.txt", "same length\n"},
        {"stale.txt", stale_source},
      ].each do |name, content|
        path = File.join(source, name)
        File.write(path, content)
        File.utime(OLD, OLD, path)
      end
      File.utime(OLD, OLD, source)

      {
        "grow.txt"  => grow_prefix,
        "long.txt"  => "a much longer copy of the short file\n" * 4,
        "same.txt"  => "same length\n",
        "stale.txt" => wrong_prefix,
        "extra.txt" => "not in the source\n",
      }.each do |name, content|
        [dest, reference].each do |sink|
          path = File.join(sink, name)
          Dir.mkdir_p(File.dirname(path))
          File.write(path, content)
          File.utime(OLD, OLD, path)
        end
      end
      [dest, reference].each { |sink| File.utime(OLD, OLD, sink) }
      yield source, dest, reference
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def tree(root : String) : Hash(String, String)
    entries = {} of String => String
    return entries unless Dir.exists?(root)

    prefix = root.ends_with?("/") ? root : "#{root}/"
    Dir.glob("#{prefix}**/*").sort!.each do |path|
      name = path[prefix.size..]
      entries[name] =
        if File.symlink?(path)
          "link:#{File.readlink(path)}"
        elsif File.directory?(path)
          "dir"
        else
          "file:#{File.read(path)}"
        end
    end
    entries
  end

  # How long a transfer against a stock peer may take before the spec gives up.
  TRANSFER_TIMEOUT = 2.minutes

  # A push driven from this side's `Sender` against a stock rsync *receiving
  # server*, which is the one arrangement the server-role tests above do not
  # reach: the generator asking for the redo is a stock server's, and this side's
  # sender has to answer it inside the chunk's round.
  private def push_with_sender(options : Options, source : String, dest : String,
                               protocol : Int32) : Sender
    argv = ServerArgs.build(options, :sender, sink: "#{dest}/", protocol: protocol,
      inc_recurse: true)
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol,
        inc_recurse_requested: true)
      Handshake.client(session)
      sender = Sender.new(session, options, ["#{source}/"])
      perform_sender(sender, child)
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      assert_equal "", stderr
      sender
    ensure
      child.close
    end
  end

  private def perform_sender(sender : Sender, child : Transport::Child) : Nil
    finished = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        sender.run
      rescue error
        exception = error
      end
      finished.send(exception)
    end

    exception = select
    when result = finished.receive
      result
    when timeout(TRANSFER_TIMEOUT)
      child.terminate
      raise Error.new("the transfer did not finish within #{TRANSFER_TIMEOUT}")
    end

    raise exception if exception
  end

  # A pull: this side's receiver against a stock rsync sender, over the same
  # seam a transport shard uses.
  #
  # *chunked* is the caller's choice, exactly as it is for a real run: the `i`
  # letter asks the sending peer for a list in pieces and the session is built
  # to read one. Both halves come from one answer (`Options#inc_recurse?`), which
  # is why they are passed together here.
  private def pull(options : Options, source : String, dest : String,
                   protocol : Int32, chunked : Bool = false) : Receiver
    argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"],
      protocol: protocol, inc_recurse: chunked)
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol,
        inc_recurse_requested: chunked)
      Handshake.client(session)
      @last_session = session
      receiver = Receiver.new(session, options, dest, sources: ["#{source}/"])
      perform(receiver, child)
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      assert_equal "", stderr
      receiver
    ensure
      child.close
    end
  end

  private def perform(receiver : Receiver, child : Transport::Child) : Nil
    finished = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        receiver.run
      rescue error
        exception = error
      end
      finished.send(exception)
    end

    exception = select
    when result = finished.receive
      result
    when timeout(TRANSFER_TIMEOUT)
      child.terminate
      raise Error.new("the transfer did not finish within #{TRANSFER_TIMEOUT}")
    end

    raise exception if exception
  end

  # The reference run: stock rsync on both ends, the same tree, the same flags
  # and the same protocol. The protocol matters here more than anywhere else:
  # below 30 either append spelling hashes the destination's prefix, so a
  # reference run at 32 would not be comparing like with like.
  private def stock(source : String, dest : String, args : Array(String),
                    protocol : Int32) : Nil
    output = IO::Memory.new
    status = Process.run("rsync", ["-a", "--no-whole-file",
                                   "--protocol=#{protocol}"] + args +
                                  ["#{source}/", "#{dest}/"],
      output: output, error: output)
    return if status.success?

    raise Error.new("the reference run exited #{status.exit_code}: #{output}")
  end

  private def run_rsync(argv : Array(String)) : String
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("rsync", argv, output: output, error: diagnostics,
      env: {"OPENRSYNC_SERVER_STATS" => stats_path})
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    status = select
    when result = finished.receive
      result
    when timeout(2.minutes)
      process.terminate(graceful: false)
      raise Error.new("rsync did not finish: #{argv}")
    end

    unless status.success?
      raise Error.new("rsync exited #{status.exit_code}: #{output}\n#{diagnostics}")
    end
    output.to_s
  end

  private def push_argv(source : String, dest : String,
                        words : Array(String)) : Array(String)
    ["-a", "--no-whole-file"] + words +
      ["-e", stand_in, "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"]
  end

  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-append-prog-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      path = File.join(root, "stand-in")
      File.write(path, STAND_IN)
      File.chmod(path, 0o755)
      at_exit { FileUtils.rm_rf(root) }
      path
    end
  end

  private def server_binary : String
    @@server ||= build_server
  end

  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-append-server-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    binary = File.join(root, "rsync-server")
    source = File.expand_path("support/rsync_server.cr", __DIR__)
    command = ["crystal", "build", "--no-debug", source, "-o", binary]
    lock = File.join(ENV["HOME"]? || Dir.tempdir, ".cache", "agent-compile.lock")
    if File.directory?(File.dirname(lock)) && Process.run("flock", ["-n", lock, "true"]).success?
      command = ["flock", lock] + command
    end
    output = IO::Memory.new
    status = Process.run(command.first, command[1..], output: output, error: output,
      chdir: File.expand_path("..", __DIR__))
    raise "could not build #{source}:\n#{output}" unless status.success?

    at_exit { FileUtils.rm_rf(root) }
    binary
  end

  # A path the next server writes its counters to, unique per run.
  private def stats_path : String
    path = File.join(Dir.tempdir, "openrsync-append-stats-#{Random::Secure.hex(6)}")
    @stats_path = path
    path
  end

  # What the server role kept, as `name=value` pairs (see
  # `spec/support/rsync_server.cr`).
  private def server_stats : Hash(String, String)
    path = @stats_path || raise "no server ran"
    values = {} of String => String
    File.read_lines(path).each do |line|
      name, _, value = line.partition('=')
      values[name] = value
    end
    values
  end

  private def matched_bytes(output : String) : Int64
    matched = output.match(/Matched data: ([\d,]+) bytes/)
    return 0_i64 unless matched

    matched[1].gsub(",", "").to_i64
  end
end
