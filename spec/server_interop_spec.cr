require "./spec_helper"
require "file_utils"

# The server role against a *stock rsync client*: the same seam spec/interop
# runs from the other side, with the parts swapped.
#
# The client reaches this shard the way it reaches a real peer: `--rsync-path`
# names a program, and a stand-in for ssh joins the remote words with spaces
# and hands them to a shell, which is exactly what ssh does with a remote
# command. That program is `spec/support/rsync_server.cr`, built once per run
# from the shard's own source, so a passing spec means the library spoke the
# protocol and not a second implementation of it.
class ServerInteropTest < Minitest::Test
  # The stand-in runs as `<program> <host> <remote words...>`, so the host is
  # `$1` and the rest is the command a remote login shell would run.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # A file big enough to span several literal runs of a sender's chunking, so a
  # transfer meets the framing more than once per file.
  NESTED_TEXT = "nested line\n" * 5000

  # The protocols a stock rsync 3.5 client can be pinned to, which is also the
  # spread of wire formats this port claims: the first version it speaks, the
  # first with the client's own framing, and the first with the closed rounds.
  PROTOCOLS = [27, 30, 31]

  @@server : String?

  def test_a_push_from_a_stock_client_reaches_the_sink
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, program|
        run_rsync(["-a", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

        assert_same_tree source, dest
        assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
        assert_equal "deeper\n" * 400, File.read(File.join(dest, "sub", "deep", "more.txt"))
      end
    end
  end

  def test_a_pull_from_our_server_reaches_the_sink
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, program|
        run_rsync(["-a", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

        assert_same_tree source, dest
        assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
        assert_equal "hello.txt", File.readlink(File.join(dest, "hello.link"))
      end
    end
  end

  # A stock client's `-z` below protocol 30 is the legacy `zlib` stream, which
  # this server settles from its command line alone. Both directions at 27, 28
  # and 29, with an older copy of the nested file at the destination so the
  # matched data reaches the dictionary on both ends.
  def test_a_zlib_compressed_push_and_pull_from_a_stock_client_below_30
    [27, 28, 29].each do |protocol|
      with_trees do |source, dest, program|
        seed_changed_nested(dest)
        run_rsync(push_argv(source, dest, program, ["-z", "--protocol=#{protocol}"]))

        assert_same_tree source, dest
      end

      with_trees do |source, dest, program|
        seed_changed_nested(dest)
        run_rsync(pull_argv(source, dest, program, ["-z", "--protocol=#{protocol}"]))

        assert_same_tree source, dest
      end
    end
  end

  # This port's client against this port's server, compressed with no method
  # named, which is the `-az` a user types. Since issue 296 the server
  # announces `v` when the client's capability string asks for it, so the
  # ends negotiate: the checksum settles on xxh128 (the first name both
  # menus share) and the compression on zstd where that codec is available,
  # rather than on the protocol default and the legacy stream. A push and a
  # pull, each over a destination with an older copy of the nested file, so
  # the matched data runs the dictionary on both ends.
  def test_our_compressed_push_and_pull_between_our_client_and_server
    with_trees do |source, dest, _program|
      seed_changed_nested(dest)
      session = run_our_client(:push, source, dest)

      assert_same_tree source, dest
      assert_negotiated(session)
    end

    with_trees do |source, dest, _program|
      seed_changed_nested(dest)
      session = run_our_client(:pull, source, dest)

      assert_same_tree source, dest
      assert_negotiated(session)
    end
  end

  # What the negotiation settled on: xxh128 and the first compression name in
  # rsync's own menu that this build can write and both ends offered.
  private def assert_negotiated(session : OpenRsyncCrystalCore::Session) : Nil
    assert session.varint_flist_flags?, "the server did not announce `v`"
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::XXH128,
      session.checksum_algorithm
    expected = if OpenRsyncCrystalCore::Zstd.available?
                 OpenRsyncCrystalCore::Compression::Zstd
               elsif OpenRsyncCrystalCore::Lz4.available?
                 OpenRsyncCrystalCore::Compression::Lz4
               else
                 OpenRsyncCrystalCore::Compression::Zlibx
               end
    assert_equal expected, session.compression
  end

  # #211: a per-directory rule file this server cannot read is no rules, so the
  # pull still sends everything else. Stock's own sender ends such a run with
  # exit 23 for the file it could not open, and a directory's rule file that
  # cannot be read stays out of the sink.
  def test_a_pull_from_our_server_sends_the_rest_when_a_rule_file_cannot_be_read
    [29, 30, 31].each do |protocol|
      with_trees do |source, dest, program|
        File.write(File.join(source, ".excl"), "hello\n")
        File.chmod(File.join(source, ".excl"), 0o000)
        File.write(File.join(source, "sub", ".excl"), "*.o\n")
        File.chmod(File.join(source, "sub", ".excl"), 0o000)

        status = Process.run("rsync", ["-a", "--filter=: .excl", "--protocol=#{protocol}",
                                       "-e", program, "--rsync-path=#{server_binary}",
                                       "host:#{source}/", "#{dest}/"],
          output: IO::Memory.new, error: IO::Memory.new).exit_code

        assert_equal 23, status, "protocol #{protocol}"
        assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
        assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
        refute File.exists?(File.join(dest, ".excl")), "protocol #{protocol}"
        refute File.exists?(File.join(dest, "sub", ".excl")), "protocol #{protocol}"
      end
    end
  end

  # A stock client's `-R` pull of an absolute source path: the client asks the
  # server for the whole path and the list travels with stock's leading-slash wire
  # names, which this side's reader strips to sink-relative names. The destination
  # gains the full path below the sink, as stock-to-stock lands it.
  def test_a_relative_pull_of_an_absolute_source_from_a_stock_client
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, program|
        name = File.join(source, "sub", "nested.txt")
        run_rsync(["-aR", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "host:#{name}", "#{dest}/"])

        landed = File.join(dest, name)
        assert File.file?(landed), "protocol #{protocol}: #{landed} missing"
        assert_equal NESTED_TEXT, File.read(landed)
      end
    end
  end

  # The push half: a stock client's `-R` of an absolute source pushes wire names
  # with a leading slash to this side's receiving server, which strips them the
  # same way.
  def test_a_relative_push_of_an_absolute_source_from_a_stock_client
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, program|
        name = File.join(source, "sub", "nested.txt")
        run_rsync(["-aR", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", name, "host:#{dest}/"])

        landed = File.join(dest, name)
        assert File.file?(landed), "protocol #{protocol}: #{landed} missing"
        assert_equal NESTED_TEXT, File.read(landed)
      end
    end
  end

  # A stock client's full dry run against this side's *sending* server, in both
  # list shapes and at every protocol: `-n` is handed to this side too, which is
  # what makes the client's generator name the files it would have taken and put
  # no block prologue behind the names. The answer is the entry's index and
  # flags and nothing else, so both ends finish instead of each waiting for the
  # other — measured against stock rsync 3.5.0, which answers exactly that way.
  # `run_rsync` fails on anything but exit 0 and an empty stderr, which is the
  # exit status this pins; the rest is the untouched sink, the untouched source
  # and a report that still says what a real run would have done.
  def test_a_pull_dry_run_changes_nothing_and_finishes
    PROTOCOLS.each do |protocol|
      # 30 and 31 chunk at the client's own request, and `--no-inc-recursive` is
      # the shape a client that asked for no chunks is answered with.
      [true, false].each do |chunked|
        words = ["-n", "--protocol=#{protocol}"]
        words << "--no-inc-recursive" unless chunked
        with_trees do |source, dest, program|
          source_before = tree(source)
          itemized = run_rsync(["-a", *words, "--itemize-changes", "-e", program,
                                "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

          assert_equal({} of String => String, tree(dest),
            "a dry run at #{protocol} wrote to the sink")
          assert_equal source_before, tree(source),
            "a dry run at #{protocol} changed the source"
          # Below protocol 29 no change flags travel, so a stock client can only
          # report its files as missing data (`?`); those columns are its own
          # report, and this side's answers are the same bytes stock's own
          # server writes either way.
          lines = itemized.lines
          assert lines.any?(&.matches?(/^>f[+?]{9} sub\/nested\.txt$/)),
            "no transfer was reported at #{protocol}:\n#{itemized}"
          assert lines.any?(&.matches?(/^cL[+?]{9} hello\.link -> hello\.txt$/)),
            "the link was not reported at #{protocol}:\n#{itemized}"

          # A destination the client names that is not there stays absent: the
          # full form makes no directory any more than it writes a file.
          missing = File.join(dest, "made-here")
          run_rsync(["-a", *words, "-e", program, "--rsync-path=#{server_binary}",
                     "host:#{source}/", "#{missing}/"])
          refute File.exists?(missing),
            "a dry run at #{protocol} made the destination directory"
        end
      end
    end
  end

  # A push onto a copy the sink already holds: the client sender reads its own
  # block checksums out of our prologue and sends the delta, which only works
  # when the receiver offered them against a basis of the same size.
  def test_a_push_rebuilds_from_the_copy_the_sink_already_holds
    with_trees do |source, dest, program|
      target = File.join(dest, "sub", "nested.txt")
      Dir.mkdir_p(File.dirname(target))
      File.write(target, NESTED_TEXT.sub("nested line", "changed line"))
      File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), target)

      output = run_rsync(["-a", "--protocol=31", "--stats", "-e", program,
                          "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

      assert_same_tree source, dest
      assert matched_bytes(output) > 0,
        "the sender matched nothing, so the sink's copy was not offered as a basis"
    end
  end

  # And the other way round: our sender has to read the client receiver's block
  # checksums and answer with a token stream that rebuilds the file.
  def test_a_pull_rebuilds_from_the_copy_the_sink_already_holds
    with_trees do |source, dest, program|
      target = File.join(dest, "sub", "nested.txt")
      Dir.mkdir_p(File.dirname(target))
      File.write(target, NESTED_TEXT.sub("nested line", "changed line"))
      File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), target)

      output = run_rsync(["-a", "--protocol=31", "--stats", "-e", program,
                          "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

      assert_same_tree source, dest
      assert matched_bytes(output) > 0,
        "the receiver matched nothing, so the delta was not rebuilt from the basis"
    end
  end

  # A destination the client creates: rsync makes the directory when the list
  # holds more than one entry or the argument ends in a slash, and takes the
  # name itself for a transfer of one.
  def test_a_push_makes_the_destination_the_client_named
    with_trees do |source, dest, program|
      missing = File.join(dest, "made-here")
      run_rsync(["-a", "--protocol=31", "-e", program,
                 "--rsync-path=#{server_binary}", "#{source}/", "host:#{missing}/"])

      assert File.directory?(missing), "the destination directory was not made"
      assert_same_tree source, missing

      renamed = File.join(dest, "renamed.txt")
      run_rsync(["-a", "--protocol=31", "-e", program,
                 "--rsync-path=#{server_binary}", "#{source}/hello.txt", "host:#{renamed}"])

      assert_equal "hello\n", File.read(renamed),
        "a single file did not take the destination's own name"
    end
  end

  # `--delete` makes the receiving side ask the client sender for its filter
  # list, so this exercises the one direction the roles read rules in a push.
  def test_a_push_deletes_what_the_source_no_longer_holds_and_keeps_excluded_names
    with_trees do |source, dest, program|
      File.write(File.join(dest, "stale.txt"), "old\n")
      File.write(File.join(dest, "empty.txt"), "kept\n")

      run_rsync(["-a", "--delete", "--exclude=empty.txt", "--protocol=31",
                 "-e", program, "--rsync-path=#{server_binary}",
                 "#{source}/", "host:#{dest}/"])

      refute File.exists?(File.join(dest, "stale.txt")), "the push left a stale name"
      assert_equal "kept\n", File.read(File.join(dest, "empty.txt")),
        "an excluded name did not survive the deletion it was protected from"
    end
  end

  # A pull always sends the client's rules to the server sender, which is what
  # keeps an excluded name out of the list before it is even built.
  def test_a_pull_applies_the_clients_exclude_rules_to_the_list
    with_trees do |source, dest, program|
      run_rsync(["-a", "--exclude=deep", "--protocol=31", "-e", program,
                 "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

      refute File.exists?(File.join(dest, "sub", "deep")), "an excluded directory was sent"
      assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
    end
  end

  # Issue #125: a stock client's absolute-modifier rule resolves against the
  # source tree the sending server walks. The rule is `-/ PATH` with the whole
  # source path, and the file it names must not be sent.
  def test_a_pull_honours_the_clients_absolute_filter_rule
    with_trees do |source, dest, program|
      target = File.join(source, "hello.txt")
      run_rsync(["-a", "--filter=-/ #{target}", "--protocol=31", "-e", program,
                 "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

      refute File.exists?(File.join(dest, "hello.txt")), "the absolute rule excluded nothing"
      assert_equal "", File.read(File.join(dest, "empty.txt"))
    end
  end

  # A pull with `--files-from` hands the names to the sender over the
  # connection: unframed below protocol 31, which is the one window where the
  # client answers with a bare write on a framed connection, and inside the
  # frame at 31.
  def test_a_pull_sends_only_the_names_an_explicit_list_holds
    [27, 30, 31].each do |protocol|
      with_trees do |source, dest, program|
        list = File.join(dest, "..", "names-#{protocol}")
        File.write(list, "hello.txt\nsub/\n")

        run_rsync(["-a", "--files-from=#{list}", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

        assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
        assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
        refute File.exists?(File.join(dest, "empty.txt")), "a name outside the list came through"
        refute File.exists?(File.join(dest, "hello.link")), "a name outside the list came through"
      end
    end
  end

  # A `--files-from` list with nothing in it is a transfer of nothing, and the
  # reference's *sending server* stops the moment it has written the empty list:
  # `do_server_sender()` returns on a first list with no entries in it, so no
  # round is served and nothing more is read. Its client applies the same rule
  # from its own end — a list with nothing in it never reaches `do_recv()` — so
  # it writes no marker and reads no statistics, and asking it for one would
  # leave both ends parked. Measured against stock rsync 3.5.0 at 27, 30 and 31,
  # with and without `-n`, over a list this side reads itself
  # (`--files-from=:FILE`) and one the client forwards (`--files-from=FILE`),
  # and with the list chunked (`-a -r`) or whole (`-a`).
  def test_a_stock_client_pulling_an_empty_list_finishes_cleanly
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, program|
        list = File.join(dest, "..", "empty-#{protocol}")
        File.write(list, "")
        [["--files-from=:#{list}"], ["--files-from=#{list}"]].each do |form|
          [["-a"], ["-a", "-r"], ["-a", "-r", "-n"]].each do |words|
            run_rsync(words + form + ["--protocol=#{protocol}", "-e", program,
                                      "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

            assert_empty Dir.children(dest),
              "an empty list at #{protocol} (#{(words + form).join(" ")}) wrote to the sink"
          end
        end
      end
    end
  end

  # `-X` on a stock client's command line reaches both roles. The push proves
  # the argv parser accepts the flag and the list a stock client writes is read
  # and applied here, and it is the round's sending half: the stock receiver
  # names the values it could only be given by digest and this side answers
  # them. The pull is the receiving half: the block this side writes is one a
  # stock receiver applies, and the values this side's own receiver asks for are
  # the ones a stock sender fetches.
  def test_a_push_with_extended_attributes_reaches_the_sink
    [30, 31].each do |protocol|
      with_trees do |source, dest, program|
        spec_set_xattr(File.join(source, "hello.txt"), "user.tag", "hello")
        spec_set_xattr(File.join(source, "hello.txt"), "user.big", "A" * 40)
        spec_set_xattr(File.join(source, "sub", "nested.txt"), "user.tag", "nested")

        run_rsync(["-aX", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

        assert_same_tree source, dest
        assert_equal "hello", spec_xattr_text(File.join(dest, "hello.txt"), "user.tag"),
          "the push lost an attribute at protocol #{protocol}"
        assert_equal "A" * 40, spec_xattr_text(File.join(dest, "hello.txt"), "user.big"),
          "the push lost a value the list could only describe at protocol #{protocol}"
      end
    end
  end

  def test_a_pull_with_extended_attributes_reaches_the_sink
    [30, 31].each do |protocol|
      with_trees do |source, dest, program|
        spec_set_xattr(File.join(source, "hello.txt"), "user.tag", "hello")
        spec_set_xattr(File.join(source, "hello.txt"), "user.big", "A" * 40)
        spec_set_xattr(File.join(source, "sub"), "user.dir", "d")

        run_rsync(["-aX", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

        assert_same_tree source, dest
        assert_equal "hello", spec_xattr_text(File.join(dest, "hello.txt"), "user.tag"),
          "the pull lost an attribute at protocol #{protocol}"
        assert_equal "A" * 40, spec_xattr_text(File.join(dest, "hello.txt"), "user.big"),
          "the pull lost a value the list could only describe at protocol #{protocol}"
        assert_equal "d", spec_xattr_text(File.join(dest, "sub"), "user.dir")
      end
    end
  end

  # `-A` on a stock client's command line, in both directions: the push proves
  # the argv parser accepts the flag and that the ACL block a stock client
  # writes is read and applied here, and the pull proves this side's own sender
  # writes a block the client's receiver takes. A sender that answered with
  # empty ACLs would strip the sink's.
  def test_a_push_with_access_control_lists_reaches_the_sink
    [30, 31].each do |protocol|
      with_trees do |source, dest, program|
        spec_set_acl(File.join(source, "hello.txt"), [
          {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_USER, 7_u8, 1000_u32},
          {ACL_TAG_GROUP_OBJ, 6_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
        ])
        spec_set_acl(File.join(source, "sub"), [
          {ACL_TAG_USER_OBJ, 7_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_USER, 7_u8, 1000_u32},
          {ACL_TAG_GROUP_OBJ, 7_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_OTHER, 5_u8, ACL_ID_UNDEFINED},
        ], default: true)

        run_rsync(["-aA", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

        assert_same_tree source, dest
        assert_equal spec_xattr(File.join(source, "hello.txt"), "system.posix_acl_access"),
          spec_xattr(File.join(dest, "hello.txt"), "system.posix_acl_access"),
          "the push lost an ACL at protocol #{protocol}"
        assert_equal spec_xattr(File.join(source, "sub"), "system.posix_acl_default"),
          spec_xattr(File.join(dest, "sub"), "system.posix_acl_default"),
          "the push lost a default ACL at protocol #{protocol}"
        assert_nil spec_xattr(File.join(dest, "sub", "nested.txt"), "system.posix_acl_access"),
          "a name created by the push inherited an ACL nobody described"
      end
    end
  end

  # The other direction: this side's sender has to list each name's ACL (and
  # strip it the way the client's receiver expects) for a stock client to put
  # the same `system.posix_acl_*` bytes on the sink.
  def test_a_pull_with_access_control_lists_reaches_the_sink
    [30, 31].each do |protocol|
      with_trees do |source, dest, program|
        spec_set_acl(File.join(source, "hello.txt"), [
          {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_USER, 7_u8, 1000_u32},
          {ACL_TAG_GROUP_OBJ, 6_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
        ])
        spec_set_acl(File.join(source, "sub"), [
          {ACL_TAG_USER_OBJ, 7_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_USER, 7_u8, 1000_u32},
          {ACL_TAG_GROUP_OBJ, 7_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_OTHER, 5_u8, ACL_ID_UNDEFINED},
        ], default: true)

        run_rsync(["-aA", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

        assert_same_tree source, dest
        assert_equal spec_xattr(File.join(source, "hello.txt"), "system.posix_acl_access"),
          spec_xattr(File.join(dest, "hello.txt"), "system.posix_acl_access"),
          "the pull lost an ACL at protocol #{protocol}"
        assert_equal spec_xattr(File.join(source, "sub"), "system.posix_acl_default"),
          spec_xattr(File.join(dest, "sub"), "system.posix_acl_default"),
          "the pull lost a default ACL at protocol #{protocol}"
        assert_nil spec_xattr(File.join(dest, "sub", "nested.txt"), "system.posix_acl_access"),
          "a name created by the pull inherited an ACL nobody described"
      end
    end
  end

  # An `x` filter rule a stock client passes travels over the connection, not on
  # the command line, so what this side has to do is read it and filter the
  # attribute names it lists. `-x user.test*` hides those names from the sending
  # side of a pull, which is the shape a stock client asks for.
  def test_a_pull_honours_an_xattr_rule_a_stock_client_sends
    [30, 31].each do |protocol|
      with_trees do |source, dest, program|
        target = File.join(source, "hello.txt")
        spec_set_xattr(target, "user.test1", "one")
        spec_set_xattr(target, "user.test2", "two")
        spec_set_xattr(target, "user.tag", "kept")

        run_rsync(["-aX", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "-f-x user.test*",
                   "host:#{source}/", "#{dest}/"])

        held = spec_xattrs(File.join(dest, "hello.txt"))
        assert_equal "kept", String.new(held["user.tag"]), "protocol #{protocol}"
        refute held.has_key?("user.test1"),
          "a hidden name was sent at protocol #{protocol}"
        refute held.has_key?("user.test2"),
          "a hidden name was sent at protocol #{protocol}"
      end
    end
  end

  # A receiver-only rule is the one that stops an attribute from being deleted,
  # and a stock client's push carries its rules only when the transfer also
  # deletes (`receiver_wants_list`). The sink keeps every name it had, and takes
  # on none of the sender's, which is what the reference does with the same
  # rule: the receiver is shown nothing, so it applies nothing.
  def test_a_push_honours_a_receiver_only_xattr_rule_a_stock_client_sends
    [30, 31].each do |protocol|
      with_trees do |source, dest, program|
        spec_set_xattr(File.join(source, "hello.txt"), "user.tag", "theirs")
        target = seed_sink(source, dest)
        spec_set_xattr(target, "user.keep", "mine")
        spec_set_xattr(target, "user.stale", "mine-too")

        run_rsync(["-aX", "--delete", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "-f-xr *",
                   "#{source}/", "host:#{dest}/"])

        held = spec_xattrs(target)
        assert_equal "mine", String.new(held["user.keep"]), "protocol #{protocol}"
        assert_equal "mine-too", String.new(held["user.stale"]),
          "a receiver-only rule must stop the deletion at protocol #{protocol}"
        refute held.has_key?("user.tag"),
          "a name the receiver was shown nothing of was applied at protocol #{protocol}"
      end
    end
  end

  # A rule that protects one name is the sharpest form of the same claim: the
  # set still arrives and the sink's other extra names still go, while the name
  # the rule matches is the one thing the receiving side will not take away.
  def test_a_push_protects_one_xattr_name_a_stock_client_names
    [30, 31].each do |protocol|
      with_trees do |source, dest, program|
        spec_set_xattr(File.join(source, "hello.txt"), "user.tag", "theirs")
        target = seed_sink(source, dest)
        spec_set_xattr(target, "user.keep", "mine")
        spec_set_xattr(target, "user.stale", "mine-too")

        run_rsync(["-aX", "--delete", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "-f-xr user.keep",
                   "#{source}/", "host:#{dest}/"])

        held = spec_xattrs(target)
        assert_equal "theirs", String.new(held["user.tag"]),
          "the sender's own set should still arrive at protocol #{protocol}"
        assert_equal "mine", String.new(held["user.keep"]),
          "a protected name was deleted at protocol #{protocol}"
        refute held.has_key?("user.stale"),
          "an unprotected extra name should have gone at protocol #{protocol}"
      end
    end
  end

  # And without the rule the same push does both: the sender's name lands and
  # the sink's extra name goes, which is what makes the pair above a
  # demonstration rather than a coincidence.
  def test_a_push_without_the_rule_rewrites_the_sinks_attribute_set
    with_trees do |source, dest, program|
      spec_set_xattr(File.join(source, "hello.txt"), "user.tag", "theirs")
      target = seed_sink(source, dest)
      spec_set_xattr(target, "user.stale", "mine-too")

      run_rsync(["-aX", "--delete", "--protocol=31", "-e", program,
                 "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

      held = spec_xattrs(target)
      assert_equal "theirs", String.new(held["user.tag"])
      refute held.has_key?("user.stale"), "the sink's extra name should have gone"
    end
  end

  # Nothing the client can put on this side's command line is dropped: an
  # option the roles cannot carry out stops the transfer with the reason on
  # the client's stderr instead of running a different one.
  def test_an_option_the_server_cannot_act_on_stops_the_transfer
    with_trees do |source, dest, program|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        run_rsync(["-a", "--iconv=UTF-8,UTF-8", "--protocol=31", "-e", program,
                   "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
      end

      assert_includes error.message.to_s, "name conversion"
    end
  end

  # `-z` in both directions against a stock client. The client's `v`
  # capability asks this side for the name lists (issue 296), so the ends
  # negotiate the compression method instead of settling on the flag's
  # legacy stream alone.
  def test_a_zlib_compressed_push_and_pull_reach_the_sink
    [30, 31].each do |protocol|
      with_trees do |source, dest, program|
        run_rsync(push_argv(source, dest, program, ["-z", "--protocol=#{protocol}"]))

        assert_same_tree source, dest
        assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
        assert_equal "hello.txt", File.readlink(File.join(dest, "hello.link"))
      end

      with_trees do |source, dest, program|
        run_rsync(pull_argv(source, dest, program, ["-z", "--protocol=#{protocol}"]))

        assert_same_tree source, dest
        assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
        assert_equal "hello.txt", File.readlink(File.join(dest, "hello.link"))
      end
    end
  end

  # An explicit method needs no negotiation either: rsync puts the name on this
  # side's command line, so both ends write the stream it names.
  def test_an_explicit_compression_choice_reaches_the_sink_in_both_directions
    methods = ["zlibx"]
    methods.unshift("zstd") if OpenRsyncCrystalCore::Zstd.available?
    methods.each do |method|
      [30, 31].each do |protocol|
        word = "--compress-choice=#{method}"

        with_trees do |source, dest, program|
          run_rsync(push_argv(source, dest, program, [word, "--protocol=#{protocol}"]))

          assert_same_tree source, dest
          assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
        end

        with_trees do |source, dest, program|
          run_rsync(pull_argv(source, dest, program, [word, "--protocol=#{protocol}"]))

          assert_same_tree source, dest
          assert_equal "deeper\n" * 400, File.read(File.join(dest, "sub", "deep", "more.txt"))
        end
      end
    end
  end

  # zstd and lz4 are the methods whose codecs are loaded at run time, so each
  # is only writable where its codec is; without it the name is refused with
  # the library it needs, which is rsync's own build-time condition.
  def test_the_lz4_choice_reaches_the_sink_where_the_library_is
    unless OpenRsyncCrystalCore::Lz4.available?
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::ServerArgv.parse(
          %w[--server -r --compress-choice=lz4 . dest/])
      end
      assert_includes error.message.to_s, "liblz4"
      return
    end

    [30, 31].each do |protocol|
      with_trees do |source, dest, program|
        run_rsync(push_argv(source, dest, program,
          ["--compress-choice=lz4", "--protocol=#{protocol}"]))

        assert_same_tree source, dest
        assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
      end

      with_trees do |source, dest, program|
        run_rsync(pull_argv(source, dest, program,
          ["--compress-choice=lz4", "--protocol=#{protocol}"]))

        assert_same_tree source, dest
        assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
      end
    end
  end

  # `--compress-level` rides beside the flag and both ends read the same
  # number: nine is the strongest deflate level, and zero is rsync's way of
  # asking for no compression at all, which has to leave a plain transfer that
  # both sides agree on rather than a stream one of them is not writing.
  def test_a_compression_level_reaches_both_ends
    ["9", "0"].each do |level|
      [30, 31].each do |protocol|
        words = ["-z", "--compress-level=#{level}", "--protocol=#{protocol}"]

        with_trees do |source, dest, program|
          run_rsync(push_argv(source, dest, program, words))

          assert_same_tree source, dest
          assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
        end

        with_trees do |source, dest, program|
          run_rsync(pull_argv(source, dest, program, words))

          assert_same_tree source, dest
          assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
        end
      end
    end
  end

  # A delta through a compressed stream, in both directions. The legacy zlib
  # dictionary keeps the data it never sends, so the receiving side of each
  # direction rebuilds it from the blocks it copies out of its own basis: a
  # mismatch there shows up as a digest the answer cannot match.
  def test_a_compressed_delta_rebuilds_from_the_basis_in_both_directions
    [30, 31].each do |protocol|
      with_trees do |source, dest, program|
        held = File.join(dest, "sub", "nested.txt")
        Dir.mkdir_p(File.dirname(held))
        File.write(held, NESTED_TEXT.sub("nested line", "changed line"))
        File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), held)

        output = run_rsync(push_argv(source, dest, program,
          ["-z", "--protocol=#{protocol}", "--stats"]))

        assert_same_tree source, dest
        assert matched_bytes(output) > 0,
          "the compressed push matched nothing at protocol #{protocol}"
      end

      with_trees do |source, dest, program|
        held = File.join(dest, "sub", "nested.txt")
        Dir.mkdir_p(File.dirname(held))
        File.write(held, NESTED_TEXT.sub("nested line", "changed line"))
        File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), held)

        output = run_rsync(pull_argv(source, dest, program,
          ["-z", "--protocol=#{protocol}", "--stats"]))

        assert_same_tree source, dest
        assert matched_bytes(output) > 0,
          "the compressed pull matched nothing at protocol #{protocol}"
      end
    end
  end

  # `--skip-compress` names the suffixes rsync's per-file skip logic would
  # leave uncompressed. rsync 3.5 compiles that logic out, so the list changes
  # no bytes, but the option still reaches this side and has to be accepted
  # rather than refused.
  def test_a_skip_compress_list_changes_nothing
    [30, 31].each do |protocol|
      with_trees do |source, dest, program|
        run_rsync(push_argv(source, dest, program,
          ["-z", "--skip-compress=gz/jpg", "--protocol=#{protocol}"]))

        assert_same_tree source, dest
      end

      with_trees do |source, dest, program|
        run_rsync(pull_argv(source, dest, program,
          ["-z", "--skip-compress=gz/jpg", "--protocol=#{protocol}"]))

        assert_same_tree source, dest
      end
    end
  end

  # A stock client's words for one direction, with the options the spec under
  # test adds in front of the ones every run needs.
  private def push_argv(source : String, dest : String, program : String,
                        words : Array(String)) : Array(String)
    ["-a"] + words + ["-e", program, "--rsync-path=#{server_binary}",
                      "#{source}/", "host:#{dest}/"]
  end

  private def pull_argv(source : String, dest : String, program : String,
                        words : Array(String)) : Array(String)
    ["-a"] + words + ["-e", program, "--rsync-path=#{server_binary}",
                      "host:#{source}/", "#{dest}/"]
  end

  # The program the client runs, built once per spec run into a directory of
  # its own that goes away with the process.
  # The sink a previous run left behind: the source's own bytes and stamp, so
  # the transfer is an attributes-only update and the receiving side's deletion
  # half is reached (a transferred file only ever takes names, never loses one).
  private def seed_sink(source : String, dest : String) : String
    target = File.join(dest, "hello.txt")
    FileUtils.cp(File.join(source, "hello.txt"), target)
    stamp = File.info(File.join(source, "hello.txt")).modification_time
    File.utime(stamp, stamp, target)
    target
  end

  private def seed_changed_nested(dest : String) : Nil
    target = File.join(dest, "sub", "nested.txt")
    Dir.mkdir_p(File.dirname(target))
    File.write(target, NESTED_TEXT.sub("nested line", "changed line"))
    old = Time.unix(1_600_000_000)
    File.utime(old, old, target)
  end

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

  # Runs stock rsync as a client and insists on a clean exit. The output is
  # returned because `--stats` is how a spec sees that a delta happened.
  private def run_rsync(argv : Array(String)) : String
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("rsync", argv, output: output, error: diagnostics)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    status = select
    when result = finished.receive
      result
    when timeout(2.minutes)
      # A regression in the closing rounds would otherwise wedge the
      # suite instead of failing the spec that caused it.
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

  # This port's client, in this process, against this port's server program:
  # the command line `-az` gives, driven the way spec/interop_no_send_spec.cr
  # drives its client. A deadline ends a run that wedges, so a regression fails
  # this spec instead of the suite.
  private def run_our_client(direction : Symbol, source : String, dest : String) : OpenRsyncCrystalCore::Session
    protocol = 31
    transfer = OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, preserve_links: true, compress: true)
    argv = if direction == :pull
             OpenRsyncCrystalCore::ServerArgs.build(transfer, :receiver,
               sources: ["#{source}/"], protocol: protocol)
           else
             OpenRsyncCrystalCore::ServerArgs.build(transfer, :sender,
               sources: ["#{source}/"], sink: dest, protocol: protocol)
           end
    child = OpenRsyncCrystalCore::Transport::Child.new([server_binary] + argv[1..])
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol, wants_compression: transfer.compression?)
    done = Channel(Exception?).new(1)
    spawn do
      OpenRsyncCrystalCore::Handshake.client(session)
      if direction == :pull
        OpenRsyncCrystalCore::Receiver.new(session, transfer, dest, sources: ["#{source}/"]).run
      else
        OpenRsyncCrystalCore::Sender.new(session, transfer, ["#{source}/"]).run
      end
      done.send(nil)
    rescue error
      done.send(error)
    end

    select
    when result = done.receive
      raise result if result
    when timeout(2.minutes)
      child.terminate
      raise OpenRsyncCrystalCore::Error.new("our #{direction} did not finish")
    end

    child.close_write
    status = child.wait(2.minutes)
    assert_equal 0, status, "our #{direction} exited #{status}"
    session
  end

  # The bytes a `--stats` run says it took from the copy already at the
  # destination, which is zero when a whole file crossed instead.
  private def matched_bytes(output : String) : Int64
    matched = output.match(/Matched data: ([\d,]+) bytes/)
    return 0_i64 unless matched

    matched[1].gsub(",", "").to_i64
  end

  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-server-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    program = File.join(root, "stand-in")
    begin
      build_fixture(source)
      Dir.mkdir_p(dest)
      File.write(program, STAND_IN)
      File.chmod(program, 0o755)
      yield source, dest, program
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def build_fixture(root : String) : Nil
    {
      "hello.txt"         => "hello\n",
      "empty.txt"         => "",
      "sub/nested.txt"    => NESTED_TEXT,
      "sub/deep/more.txt" => "deeper\n" * 400,
    }.each do |name, content|
      path = File.join(root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
    end
    File.symlink("hello.txt", File.join(root, "hello.link"))

    # An old stamp on the directories, so a transfer that fails to restore them
    # is visible even when both runs land in the same second.
    old = Time.unix(1_600_000_000)
    %w[. sub sub/deep].each { |dir| File.utime(old, old, File.join(root, dir)) }
  end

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
end
