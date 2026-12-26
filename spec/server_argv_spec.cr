require "./spec_helper"

# The command line a stock client hands its peer, read back into options.
#
# The shapes pinned here are the ones rsync 3.5.0 writes: a push carries the
# destination and no `--sender`, a pull carries `--sender` and the sources, and
# from protocol 30 both carry the `-e` capability string packed onto the end of
# the flag cluster.
class ServerArgvTest < Minitest::Test
  alias FilesFrom = OpenRsyncCrystalCore::FilesFrom

  # What `rsync -a` sends for `rsync -a src/ host:dst/` at protocol 27.
  PUSH_27 = %w[--server -logDtpr . /tmp/dst/]

  # And what it sends at protocol 30 and above.
  PUSH_30 = %w[--server -logDtpre.iLsfxCIvu . /tmp/dst/]

  # A pull: `--sender` and the sources after the full stop, with no path of the
  # local side's in sight.
  PULL_31 = %w[--server --sender -logDtpre.iLsfxCIvu . /tmp/src/ /tmp/other]

  def test_a_push_carries_the_destination_and_leaves_this_side_receiving
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(PUSH_27)

    refute invocation.sender?
    assert_equal :receiver, invocation.mode
    assert_equal ["/tmp/dst/"], invocation.paths
    assert invocation.options.recursive
    assert invocation.options.preserve_times
    assert invocation.options.preserve_links
    assert invocation.options.preserve_perms
    assert_equal "", invocation.capabilities
  end

  def test_a_pull_carries_the_sources_and_leaves_this_side_sending
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(PULL_31)

    assert invocation.sender?
    assert_equal :sender, invocation.mode
    assert_equal ["/tmp/src/", "/tmp/other"], invocation.paths
    assert_equal ".iLsfxCIvu", invocation.capabilities
  end

  def test_the_capability_letters_are_kept_as_the_client_wrote_them
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(PUSH_30)

    assert_equal ".iLsfxCIvu", invocation.capabilities
    refute invocation.sender?
  end

  # The one invariant the two halves of the protocol share: the words
  # `ServerArgs.build` writes are the words this parser reads back. The program
  # name is the first element of the built argv and never part of what a peer
  # sees, since `ARGV` in the peer starts after it.
  def test_the_argv_builder_and_the_parser_agree
    options = OpenRsyncCrystalCore::Options.new(
      recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, hard_links: true,
      numeric_ids: OpenRsyncCrystalCore::NumericIds::Full,
      del: OpenRsyncCrystalCore::DeleteMode::Before, max_delete: 4_i64,
      bwlimit: 4096_i64, block_size: 2048_i64)

    pushed = OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: "dest/")
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(pushed[1..])

    refute invocation.sender?
    assert_equal ["dest/"], invocation.paths
    assert invocation.options.recursive
    assert invocation.options.preserve_times
    assert invocation.options.hard_links
    assert invocation.options.numeric_ids.full?
    assert_equal OpenRsyncCrystalCore::DeleteMode::Before, invocation.options.del
    assert_equal 4_i64, invocation.options.max_delete
    # `ServerArgs.build` writes whole KiB per second, so the roles read it back
    # as the bytes they pace themselves in.
    assert_equal 4096_i64, invocation.options.bwlimit
    assert_equal 2048_i64, invocation.options.block_size

    pulled = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["src/"], protocol: 30)
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(pulled[1..])

    assert invocation.sender?
    assert_equal ["src/"], invocation.paths
    # `v` asks for the negotiated names, which a run with no named digest has.
    assert_equal ".fxCv", invocation.capabilities
  end

  def test_the_capability_string_travels_however_rsync_packs_it
    ["-e.fxC", "-le.fxC", "-logDtpre.iLsfxCIvu"].each do |cluster|
      invocation = OpenRsyncCrystalCore::ServerArgv.parse(
        ["--server", cluster, ".", "dest/"])

      assert_equal cluster.split('e', 2)[1], invocation.capabilities
    end
  end

  # The word an untimed `--delete` writes on the peer's command line is the
  # timing the protocol settles it to (`DeleteMode#settled`), so the two ends
  # cannot read the flag differently: `--delete-before` below 30, exactly as
  # before, and `--delete-during` from 30. A stock rsync 3.5.0 peer measures
  # the same way — its own client writes the bare flag and its server settles it
  # by the protocol (`compat.c:683`) — and the during-run is what lets the run
  # chunk, since a receiving peer narrows itself on a before-run and answers
  # without `CF_INC_RECURSE`.
  def test_the_word_an_untimed_delete_writes_follows_the_protocol
    bare = OpenRsyncCrystalCore::Options.new(recursive: true,
      del: OpenRsyncCrystalCore::DeleteMode::Unspecified)

    {27 => "--delete-before", 30 => "--delete-during", 31 => "--delete-during"}
      .each do |protocol, word|
        argv = OpenRsyncCrystalCore::ServerArgs.build(bare, :sender,
          sources: ["src/"], sink: "dst/", protocol: protocol)

        assert_includes argv, word, "sender at #{protocol}"
        unless word == "--delete-before"
          refute_includes argv, "--delete-before", "sender at #{protocol}"
        end

        # A pull's peer is the sender, which never deletes, so the settled
        # timing is kept home (issue 112).
        pulled = OpenRsyncCrystalCore::ServerArgs.build(bare, :receiver,
          sources: ["src/"], sink: "dst/", protocol: protocol)
        refute pulled.any?(&.starts_with?("--delete")),
          "receiver at #{protocol} should send no delete timing"
      end
  end

  # `--delete-excluded` on its own is a delete transfer too, and its timing is
  # the untimed one (`Options#delete_timing`), so the word it writes is settled
  # the same way — the flag alone would leave the peer to pick.
  def test_delete_excluded_alone_writes_the_settled_timing
    excluded = OpenRsyncCrystalCore::Options.new(recursive: true, del_excl: true)

    below = OpenRsyncCrystalCore::ServerArgs.build(excluded, :sender,
      sink: "dst/", protocol: 27)
    assert_includes below, "--delete-before"
    assert_includes below, "--delete-excluded"

    above = OpenRsyncCrystalCore::ServerArgs.build(excluded, :sender,
      sink: "dst/", protocol: 31)
    assert_includes above, "--delete-during"
    assert_includes above, "--delete-excluded"
    refute_includes above, "--delete-before"
  end

  # The parser reads back the timing the word names, which is the same answer
  # the receiving side then performs.
  def test_the_settled_word_reads_back_as_the_timing_it_names
    {27 => OpenRsyncCrystalCore::DeleteMode::Before,
     30 => OpenRsyncCrystalCore::DeleteMode::During}.each do |protocol, mode|
      options = OpenRsyncCrystalCore::Options.new(recursive: true,
        del: OpenRsyncCrystalCore::DeleteMode::Unspecified)
      argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender,
        sink: "dst/", protocol: protocol)

      invocation = OpenRsyncCrystalCore::ServerArgv.parse(argv[1..])
      assert_equal mode, invocation.options.delete_timing.settled(protocol)
    end
  end

  # A stock client's own word is the bare flag at every protocol, and it stays
  # untimed here: the protocol settles it, exactly as the reference's server
  # does, so a push that arrives at 30 or 31 is a during-run.
  def test_a_stock_clients_bare_delete_settles_at_the_servers_protocol
    invocation = parse_words("--server -rltp --delete . dest/")
    options = invocation.options

    assert_equal OpenRsyncCrystalCore::DeleteMode::Unspecified, options.del
    assert_equal OpenRsyncCrystalCore::DeleteMode::Before, options.delete_timing.settled(27)
    assert_equal OpenRsyncCrystalCore::DeleteMode::During, options.delete_timing.settled(30)
    assert_equal OpenRsyncCrystalCore::DeleteMode::During, options.delete_timing.settled(31)
  end

  def test_a_standalone_dash_e_takes_the_next_word
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(
      ["--server", "-r", "-e", ".fxC", ".", "dest/"])

    assert_equal ".fxC", invocation.capabilities
    assert_equal ["dest/"], invocation.paths
  end

  # A stock client's own option forms, one per family this port can act on.
  def test_the_switches_a_stock_client_sends_are_read
    invocation = parse_words(
      "--server -clHogDtpre.iLsfxCIvu -x -I -B2048 --bwlimit=100 --delete " \
      "--checksum-seed=7 --numeric-ids --max-delete=5 --ignore-existing " \
      "--existing --size-only --ignore-errors --safe-links " \
      "--copy-unsafe-links --no-implied-dirs --relative --specials --partial " \
      "--from0 --stats --info=STATS2 --log-format=X . /tmp/dst/")

    options = invocation.options
    assert options.hard_links
    assert options.preserve_uids
    assert options.preserve_gids
    assert options.preserve_times
    assert options.preserve_perms
    assert options.preserve_links
    assert options.devices
    assert options.specials
    assert options.checksum
    assert options.recursive
    assert_equal 1, options.one_file_system
    assert_equal OpenRsyncCrystalCore::DeleteMode::Unspecified, options.del
    assert options.numeric_ids.full?
    assert options.ignore_existing
    assert options.ignore_non_existing
    assert options.size_only
    assert options.ignore_times
    assert options.ignore_errors
    assert options.safe_links
    assert options.copy_unsafe_links
    assert options.noimpdirs
    assert options.relative
    assert options.partial
    assert options.from0
    assert_equal 5_i64, options.max_delete
    assert_equal 100_i64 * 1024, options.bwlimit
    assert_equal 2048_i64, options.block_size
    assert_equal 7, invocation.seed
  end

  # `-X` is one of the two ways rsync spells `--xattrs`, and the only one a
  # stock client puts in a flag cluster. A doubled one is the wider form that
  # copies rsync's own names as data too, which `spec/fake_super_spec.cr`
  # covers beside `--fake-super` itself.
  def test_the_attribute_letter_and_its_long_form_are_read
    short = parse_words("--server -rX . dest/")
    assert short.options.xattrs

    long = parse_words("--server -r --xattrs . dest/")
    assert long.options.xattrs

    plain = parse_words("--server -r . dest/")
    refute plain.options.xattrs
  end

  # `-A` and `--acls` are the two spellings a stock client uses, and a
  # receiving server acts on both. A doubled one is not `--fake-super` here:
  # it is the same flag twice, which asks for the same transfer.
  def test_the_acl_letter_and_its_long_form_are_read
    short = parse_words("--server -rA . dest/")
    assert short.options.acls

    long = parse_words("--server -r --acls . dest/")
    assert long.options.acls

    plain = parse_words("--server -r . dest/")
    refute plain.options.acls
  end

  # `-I` is the letter a stock client sends; this port's client writes the long
  # form on a push, and a receiving server has to read it as the same switch.
  def test_the_ignore_times_letter_and_its_long_form_are_read
    short = parse_words("--server -rI . dest/")
    assert short.options.ignore_times

    long = parse_words("--server -r --ignore-times . dest/")
    assert long.options.ignore_times

    plain = parse_words("--server -r . dest/")
    refute plain.options.ignore_times
  end

  def test_a_repeated_x_is_the_doubled_one_file_system
    invocation = parse_words("--server -xxr . dest/")

    assert_equal 2, invocation.options.one_file_system
  end

  # `-D` is `--devices --specials` in one letter, and the long forms adjust it
  # either way, which is how rsync spells the pair on a server's command line.
  def test_the_device_and_special_letter_carries_both_until_told_otherwise
    both = parse_words("--server -Dr . dest/")
    assert both.options.devices
    assert both.options.specials

    devices_only = parse_words("--server -Dr --no-specials . dest/")
    assert devices_only.options.devices
    refute devices_only.options.specials

    specials_only = parse_words("--server -r --specials . dest/")
    refute specials_only.options.devices
    assert specials_only.options.specials
  end

  def test_a_wiped_argument_list_walks_the_dot_directory
    invocation = parse_words("--server --sender -r .")

    assert_equal ["."], invocation.paths
  end

  def test_verbosity_and_eight_bit_output_change_nothing
    invocation = parse_words("--server -vvvqr8 . dest/")

    assert_equal ["dest/"], invocation.paths
  end

  # A receiver takes one destination; a peer that names more is asking for
  # something this side cannot work out.
  def test_a_receiver_refuses_more_than_one_destination
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -r . one two")
    end
    assert_includes error.message.to_s, "one destination"
  end

  def test_a_command_line_without_the_server_word_is_refused
    [["-r", ".", "dest/"], ["--sender", "-r", ".", "dest/"]].each do |words|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::ServerArgv.parse(words)
      end
      assert_includes error.message.to_s, "--server"
    end
  end

  def test_a_command_line_without_a_full_stop_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -r dest/")
    end
    assert_includes error.message.to_s, "full stop"
  end

  # The full stop is the directory the paths are resolved in, and this port
  # only ever runs in the current one: any other would be a chdir it would have
  # to make before a path meant anything.
  def test_a_full_stop_that_names_another_directory_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -r /tmp/module dest/")
    end
    assert_includes error.message.to_s, "full stop"
  end

  # Nothing this port cannot carry out is silently dropped: each refusal names
  # the option and says why.
  def test_options_this_port_cannot_act_on_are_refused
    {
      "-F"                  => "unknown option",
      "-N"                  => "creation time",
      "--iconv=UTF-8,UTF-8" => "name conversion",
      "--chown=root:root"   => "--usermap=*:USER",
      "--debug=ALL"         => "diagnostics are the caller's",
      "--delay-symlinks"    => "unknown option",
      "--update-links"      => "unknown option",
      "--stream-source"     => "stream source",
      "--copy-devices"      => "reading a device's contents",
      "--write-devices"     => "writing a peer's bytes into a device node",
      # Not an option stock rsync 3.5.0 has at all (measured: exit 1,
      # "--ignore-non-existing-directory: unknown option"), so this side names
      # that rather than pretending to act on it.
      "--ignore-non-existing-directory" => "unknown option",
    }.each do |word, expected|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::ServerArgv.parse(["--server", "-r", word, ".", "dest/"])
      end
      assert_includes error.message.to_s, expected, "for #{word}"
    end
  end

  # `--secluded-args` is carried now, so it is no longer refused as an option:
  # what it needs is the connection its words arrive on, and a parse without one
  # says so by name (see `spec/protect_args_spec.cr`).
  def test_secluded_args_is_carried_and_needs_the_connection
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(["--server", "-r", "--protect-args",
                                              ".", "dest/"])
    end
    assert_includes error.message.to_s, "--secluded-args"
    assert_includes error.message.to_s, "connection"
  end

  def test_an_option_that_is_not_rsyncs_is_refused_as_unknown
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -r --frobnicate . dest/")
    end
    assert_includes error.message.to_s, "unknown option"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -Qr . dest/")
    end
    assert_includes error.message.to_s, "unknown option"
  end

  # A word after the full stop is a path or nothing, never an option. Without
  # `--secluded-args` the shell that started this side expands a wildcard into
  # the words after the stop, so `*` can bring `--delete`, `-e` and `-n` in
  # after `.`. Stock's server reads those as options (`-e` takes the name after
  # it, and `-n` is a dry run), and this side acts on none of them: each such
  # word is absorbed while another path follows it.
  def test_a_word_after_the_full_stop_that_reads_as_an_option_is_absorbed
    invocation = parse_words("--server -r . -o")
    refute invocation.options.preserve_uids,
      "-o after the full stop is a name the shell expanded, not an option"
    assert_equal ["-o"], invocation.paths,
      "with no other path named, the absorbed word is the path it is"

    invocation = parse_words("--server -r . src/ --not-an-option")
    assert_equal ["src/"], invocation.paths
  end

  # The words of a shell that expanded `*` to `--delete -e -n a k` after the
  # full stop: the names are the paths, and the `-e` among them does not take
  # `-n` or `a` as a capability string, nor replace the client's own, so nothing
  # is refused.
  def test_a_shell_expansion_of_dash_names_after_the_full_stop_names_the_paths
    invocation = parse_words("--server --sender -logDtpre.iLsfxC . --delete -e -n a k")

    assert_equal ["a", "k"], invocation.paths
    assert_equal ".iLsfxC", invocation.capabilities
  end

  # With every name after the stop a dash name, those names are the sources and
  # the directory default does not walk the directory in their place.
  def test_names_that_are_all_absorbed_are_the_sources_and_nothing_is_walked
    invocation = parse_words("--server --sender -r . --delete")

    assert_equal ["--delete"], invocation.paths
  end

  # A bare `-` is a name, not an option, and it stays a path, as stock sends it.
  def test_a_bare_dash_after_the_full_stop_is_a_path
    invocation = parse_words("--server --sender -r . a -")

    assert_equal ["a", "-"], invocation.paths
  end

  def test_an_empty_path_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(["--server", "-r", ".", "dest/", ""])
    end
    assert_includes error.message.to_s, "empty path"
  end

  def test_a_control_byte_in_a_path_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(["--server", "-r", ".", "dest/\u0007"])
    end
    assert_includes error.message.to_s, "control byte"
  end

  def test_a_capability_string_longer_than_a_command_line_carries_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -e.#{"x" * 100} . dest/")
    end
    assert_includes error.message.to_s, "too long"
  end

  def test_a_switch_that_takes_no_value_refuses_one
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server --delete=yes . dest/")
    end
    assert_includes error.message.to_s, "takes no value"
  end

  def test_a_value_that_is_not_a_number_is_refused
    ["--checksum-seed=abc", "--timeout=soon", "--max-delete=many"].each do |word|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::ServerArgv.parse(["--server", word, "-r", ".", "dest/"])
      end
      assert_includes error.message.to_s, "number", "for #{word}"
    end

    # `--bwlimit` and `-B` use rsync's size grammar, whose diagnostic says the
    # value is invalid.
    ["--bwlimit=lots", "--block-size=x"].each do |word|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::ServerArgv.parse(["--server", word, "-r", ".", "dest/"])
      end
      assert_includes error.message.to_s, "invalid", "for #{word}"
    end
  end

  def test_a_value_that_is_missing_altogether_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server --bwlimit= -r . dest/")
    end
    assert_includes error.message.to_s, "needs a value"
  end

  def test_a_seed_outside_the_protocol_field_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server --checksum-seed=99999999999 . dest/")
    end
    assert_includes error.message.to_s, "out of range"
  end

  # Stock rsync spells "delete nothing" as -1 on a peer's command line (a stock
  # client turns its own 0 into -1), so a negative number is the cap of zero and
  # an absent option is no cap at all.
  def test_max_delete_reads_rsyncs_spelling_of_delete_nothing
    assert_equal 0_i64, parse_words("--server --max-delete=-1 . dest/").options.max_delete
    assert_equal 0_i64, parse_words("--server --max-delete=-9 . dest/").options.max_delete
    assert_equal 0_i64, parse_words("--server --max-delete=0 . dest/").options.max_delete
    assert_equal 3_i64, parse_words("--server --max-delete=3 . dest/").options.max_delete
  end

  def test_max_delete_not_given_is_no_limit
    assert_nil parse_words("--server . dest/").options.max_delete
  end

  def test_a_timeout_becomes_the_read_deadline
    invocation = parse_words("--server --timeout=30 . dest/")

    assert_equal 30.seconds, invocation.timeout
  end

  # Stock rsync settles option order last-one-wins for the switches that have
  # a long negation, rather than letting one spelling always win (issue 114).
  def test_option_order_is_last_one_wins
    {
      "-r --no-r"                          => :recursive,
      "--mkpath --no-mkpath"               => :mkpath,
      "--delay-updates --no-delay-updates" => :delay_updates,
      "--super --no-super"                 => :super_user,
      "--relative --no-relative"           => :relative,
      "--specials --no-specials"           => :specials,
      "--open-noatime --no-open-noatime"   => :open_noatime,
      "-W --no-W"                          => :whole_file,
      "--whole-file --no-whole-file"       => :whole_file,
    }.each do |words, field|
      off = parse_words("--server #{words} . dest/").options
      assert off_method(off, field), "#{words} should settle off"

      positive, negative = words.split(' ', 2)
      on_words = "#{negative} #{positive}"
      on = parse_words("--server #{on_words} . dest/").options
      assert on_method(on, field), "#{on_words} should settle on"
    end

    assert parse_words("--server --no-r -r . dest/").options.recursive
    assert parse_words("--server --no-mkpath --mkpath . dest/").options.mkpath
    assert parse_words("--server --no-delay-updates --delay-updates . dest/")
      .options.delay_updates
    assert parse_words("--server --no-super --super . dest/").options.super_user
    assert parse_words("--server --no-relative --relative . dest/").options.relative
    assert parse_words("--server --no-specials --specials . dest/").options.specials
    assert parse_words("--server --no-specials -D . dest/").options.specials
    refute parse_words("--server -D --no-specials . dest/").options.specials

    # The two removal spellings are last-one-wins too.
    assert_equal 2, parse_words("--server --remove-source-files --remove-sent-files . dest/")
      .options.remove_source_files
    assert_equal 1, parse_words("--server --remove-sent-files --remove-source-files . dest/")
      .options.remove_source_files

    # Append and append-verify are one option in two strengths, in order.
    assert_equal OpenRsyncCrystalCore::AppendMode::Verify,
      parse_words("--server --append --append-verify . dest/").options.append
    assert_equal OpenRsyncCrystalCore::AppendMode::Append,
      parse_words("--server --append-verify --append . dest/").options.append
    assert_equal OpenRsyncCrystalCore::AppendMode::Verify,
      parse_words("--server --append --append . dest/").options.append
  end

  # The command lines a stock client writes for `--inplace -S --no-W` (issue
  # 187): it sends `--no-W` beside `--inplace`, and this side must take it
  # rather than refuse it. Measured with a logging stand-in for ssh against
  # rsync 3.5.0. A whole-file word beside `--append` is still the refusal it
  # was, whichever spelling set it last.
  def test_a_stock_no_whole_file_word_is_read_and_the_append_refusal_follows_it
    push = parse_words("--server -logDtprSe.iLsfxCIvu --inplace --no-W . dst/")
    assert push.options.inplace
    assert push.options.sparse
    refute push.options.whole_file

    long = parse_words("--server -logDtprSe.iLsfxCIvu --inplace --no-whole-file . dst/")
    refute long.options.whole_file

    append = parse_words("--server -logDtpre.iLsfxCIvu --append --no-W . dst/")
    assert append.options.appending?
    refute append.options.whole_file

    # `-W` set by the cluster is still whole-file, and so is `--whole-file`.
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -lWogDtpre.iLsfxCIvu --append . dst/")
    end
    assert_includes error.message.to_s, "--append cannot be used with --whole-file"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -logDtpre.iLsfxCIvu --append --whole-file . dst/")
    end
    assert_includes error.message.to_s, "--append cannot be used with --whole-file"

    # The last spelling decides: `--no-W` after `-W` clears it, so the append
    # is accepted, and `-W` after `--no-W` sets it again, so it is refused.
    refute parse_words("--server -logDtpre.iLsfxCIvu -W --no-W --append . dst/")
      .options.whole_file
    assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -logDtpre.iLsfxCIvu --no-W -W --append . dst/")
    end
  end

  # Two different explicit delete timings are a syntax error in stock rsync;
  # a repeat of the same one, or a bare --delete beside one, is not (issue 114).
  def test_multiple_explicit_delete_timings_are_refused
    [%w[--delete-before --delete-after], %w[--delete-during --delete-delay],
     %w[--delete-after --delete-before]].each do |words|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse_words("--server -r #{words.join(' ')} . dest/")
      end
      assert_includes error.message.to_s, "multiple --delete-WHEN"
    end

    assert_equal OpenRsyncCrystalCore::DeleteMode::Before,
      parse_words("--server -r --delete-before --delete-before . dest/").options.del
    assert_equal OpenRsyncCrystalCore::DeleteMode::During,
      parse_words("--server -r --delete --delete-during . dest/").options.del
    assert_equal OpenRsyncCrystalCore::DeleteMode::During,
      parse_words("--server -r --delete-during --delete . dest/").options.del
  end

  # The long `--atimes` populates the same option as `-U`, hangs off the same
  # preserve flag, and keeps `--no-atimes` in order. Its repeat sets
  # `--open-noatime`, as stock rsync documents for a doubled `-U` (issue 115).
  def test_the_atimes_spellings_and_their_repeat_are_normalized
    long = parse_words("--server -r --atimes . dest/").options
    assert_equal 1, long.atimes
    assert long.preserve_atimes?
    refute long.open_noatime

    short = parse_words("--server -r -U . dest/").options
    assert_equal long.atimes, short.atimes
    assert short.preserve_atimes?

    repeated = parse_words("--server -r --atimes --atimes . dest/").options
    assert repeated.preserve_atimes?
    assert repeated.open_noatime

    doubled = parse_words("--server -r -UU . dest/").options
    assert doubled.preserve_atimes?
    assert doubled.open_noatime, "a doubled -U sets --open-noatime"

    cleared = parse_words("--server -r --atimes --no-atimes . dest/").options
    refute cleared.preserve_atimes?
    assert_equal 0, cleared.atimes
    reenabled = parse_words("--server -r --no-atimes --atimes . dest/").options
    assert reenabled.preserve_atimes?
  end

  # `--atimes` below protocol 28 was silently dropped before, so the long form
  # bypassed the refusal; now the option is populated and refused by name.
  def test_the_atimes_long_form_reaches_the_protocol_28_gate
    options = parse_words("--server -r --atimes . dest/").options
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: "dst/",
        protocol: 27)
    end
    assert_includes error.message.to_s, "access times need protocol 28"
  end

  # `--bwlimit` reads rsync's size grammar with KiB as its default suffix, and
  # a huge value is refused as "too large" instead of escaping as an
  # OverflowError (issue 113).
  def test_bwlimit_uses_the_size_grammar_and_bounds_the_value
    assert_equal 102_400_i64,
      parse_words("--server --bwlimit=100 -r . dest/").options.bwlimit
    assert_equal 1_048_576_i64,
      parse_words("--server --bwlimit=1m -r . dest/").options.bwlimit
    assert_equal 1024_i64,
      parse_words("--server --bwlimit=1K -r . dest/").options.bwlimit
    assert_equal 1_572_864_i64,
      parse_words("--server --bwlimit=1.5M -r . dest/").options.bwlimit

    ["--bwlimit=999999999999999999999", "--bwlimit=-1",
     "--bwlimit=9223372036854775807"].each do |word|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse_words("--server #{word} -r . dest/")
      end
      assert_includes error.message.to_s, "too large", "for #{word}"
    end
  end

  # A huge `--bwlimit` used to raise an unhandled OverflowError out of the
  # server; it is a syntax error with the value named, as stock rsync's is
  # (issue 113).
  def test_a_huge_bwlimit_is_a_syntax_error_not_an_escape
    status = OpenRsyncCrystalCore::Server.run(
      ["--server", "--bwlimit=999999999999999999999", "-r", ".", "dest/"],
      IO::Memory.new, IO::Memory.new, IO::Memory.new)
    assert_equal OpenRsyncCrystalCore::Server::EXIT_SYNTAX, status

    status = OpenRsyncCrystalCore::Server.run(
      ["--server", "-r", "-B134217728", ".", "dest/"],
      IO::Memory.new, IO::Memory.new, IO::Memory.new)
    assert_equal OpenRsyncCrystalCore::Server::EXIT_SYNTAX, status,
      "a block size past the protocol ceiling must not start a transfer"
  end

  # `-B` also accepts size suffixes, refuses negative and huge values, and
  # bounds the result so a later conversion to Int32 cannot overflow (issue 113).
  def test_block_size_reads_suffixes_and_refuses_bad_values
    assert_equal 1024_i64,
      parse_words("--server -r -B1K . dest/").options.block_size
    assert_equal 1024_i64,
      parse_words("--server -r --block-size=1K . dest/").options.block_size
    assert_equal 512_i64,
      parse_words("--server -r --block-size=0.5K . dest/").options.block_size
    assert_equal 0_i64,
      parse_words("--server -r -B0 . dest/").options.block_size

    # Protocol 27 allows up to 512 MiB, which the parser learns from the
    # version the server announces.
    older = OpenRsyncCrystalCore::ServerArgv.parse(
      ["--server", "-r", "-B131073", ".", "dest/"], nil, 27)
    assert_equal 131_073_i64, older.options.block_size

    ["-B-1", "--block-size=-1", "-B999999999999999999999",
     "--block-size=536870913", "--block-size=131073"].each do |word|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse_words("--server -r #{word} . dest/")
      end
      assert_includes error.message.to_s, "too large", "for #{word}"
    end

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -r -B-1 . dest/")
    end
    assert_includes error.message.to_s, "max: 128.00K"
  end

  # Integer options are 32-bit in stock rsync, so a value past that is refused
  # rather than wrapped or passed to an unchecked conversion (issue 113).
  def test_integer_options_are_bounded_to_the_32_bit_range
    ["--timeout=2147483648", "--timeout=-2147483649",
     "--max-delete=2147483648", "--max-delete=-2147483649"].each do |word|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse_words("--server #{word} -r . dest/")
      end
      assert_includes error.message.to_s, "out of range", "for #{word}"
    end
  end

  # A sending side builds the list, so a size filter would have to drop entries
  # there. This port has none, and accepting one would send files the peer asked
  # not to have.
  def test_a_size_filter_is_refused_of_a_sending_side
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server --sender --max-size=1m -r . src/")
    end
    assert_includes error.message.to_s, "max-size"
  end

  # A receiving side applies the limits itself: a stock sender lists every file
  # and sends none of them to a peer that sends, so they reach this side only.
  def test_a_size_filter_is_read_of_a_receiving_side
    invocation = parse_words("--server --min-size=1m --max-size=2m -r . dest/")

    refute invocation.sender?
    assert_equal 1_048_576_i64, invocation.options.min_size
    assert_equal 2_097_152_i64, invocation.options.max_size
    assert_equal -1_i64, parse_words("--server -r . dest/").options.max_size
  end

  # Compression, in the shapes a stock rsync 3.5.0 client puts on this side's
  # command line: `-z` in the flag cluster with nothing else, an explicit
  # method as a word of its own, and the level beside either. None of it is
  # negotiated, so the method here is the stream the peer is writing.
  def test_the_compression_a_stock_client_asks_for_is_read
    cases = {
      # `rsync -z`: the flag alone, which is the legacy zlib stream.
      "-logDtprze.iLsfxCIvu" => OpenRsyncCrystalCore::Compression::Zlib,
      # `rsync --old-compress` spells both: the flag and the name.
      "-logDtprze.iLsfxCIvu --old-compress" => OpenRsyncCrystalCore::Compression::Zlib,
      # `rsync --new-compress` and `--compress-choice=zlibx` write one word.
      "-logDtpre.iLsfxCIvu --new-compress"         => OpenRsyncCrystalCore::Compression::Zlibx,
      "-logDtpre.iLsfxCIvu --compress-choice=none" => OpenRsyncCrystalCore::Compression::None,
      # `--compress` is the long spelling of `-z`.
      "-logDtpre.iLsfxCIvu --compress" => OpenRsyncCrystalCore::Compression::Zlib,
      # A level with no method is compression at the zlib method's default,
      # which is what rsync's own parser settles on for it.
      "-logDtpre.iLsfxCIvu --compress-level=9" => OpenRsyncCrystalCore::Compression::Zlib,
      # A doubled flag is rsync's own spelling of zlibx.
      "-logDtprzze.iLsfxCIvu" => OpenRsyncCrystalCore::Compression::Zlibx,
      # `--no-compress` clears the flag, and a later `-z` turns it back on.
      "-logDtpre.iLsfxCIvu --no-compress"    => OpenRsyncCrystalCore::Compression::None,
      "-logDtpre.iLsfxCIvu --no-compress -z" => OpenRsyncCrystalCore::Compression::Zlib,
    }
    if OpenRsyncCrystalCore::Zstd.available?
      cases["-logDtpre.iLsfxCIvu --compress-choice=zstd"] = OpenRsyncCrystalCore::Compression::Zstd
    end
    cases.each do |words, expected|
      invocation = parse_words("--server #{words} . dest/")

      assert_equal expected, invocation.compression, "for #{words}"
    end
  end

  # The level is kept as it arrived, because what it means depends on the
  # method: a zlib level of zero is rsync's way of asking for no compression at
  # all, and only `CompressionLevel.resolve` may read it that way.
  def test_a_compress_level_is_kept_as_it_arrived
    {
      "-z --compress-level=9"    => 9,
      "-z --compress-level=0"    => 0,
      "-z --compress-level=-1"   => -1,
      "-z --compress-level=1536" => 1536,
      # The whole 32-bit range the task's ceiling allows, clamped later.
      "-z --compress-level=-2147483648" => Int32::MIN,
      "-z --compress-level=2147483647"  => Int32::MAX,
    }.each do |words, expected|
      invocation = parse_words("--server #{words} . dest/")

      assert_equal expected, invocation.compression_level_request, "for #{words}"
    end
  end

  def test_a_command_line_that_asks_for_no_compression_carries_none
    invocation = parse_words("--server -logDtpre.iLsfxCIvu . dest/")

    assert_equal OpenRsyncCrystalCore::Compression::None, invocation.compression
    assert_nil invocation.compression_level_request
  end

  # `--skip-compress` names the suffixes rsync's per-file skip logic would
  # leave alone. rsync 3.5 compiles that logic out, so the list changes no
  # bytes, but a peer that sends it is asking for nothing this side cannot do:
  # the option is read and ignored rather than refused.
  def test_a_skip_compress_list_is_read_and_ignored
    invocation = parse_words(
      "--server --sender -logDtprze.iLsfxCIvu --skip-compress=gz/jpg . src/")

    assert_equal OpenRsyncCrystalCore::Compression::Zlib, invocation.compression
    assert invocation.sender?
  end

  # An explicit method is a name this port can write, or a refusal that says
  # which name it could not. `auto` names no method: it clears any choice and
  # leaves the pick to the `v` name lists (issue 296).
  def test_a_compression_method_this_port_cannot_write_is_refused
    auto = parse_words("--server -r --new-compress --compress-choice=auto . dest/")
    assert_nil auto.compression_choice
    assert_equal OpenRsyncCrystalCore::Compression::None, auto.compression

    {
      "--compress-choice=brotli" => "not a compression method",
      "--compress-choice="       => "needs a value",
      "--compress=yes"           => "takes no value",
      "--old-compress=zlib"      => "takes no value",
      "--new-compress=zlibx"     => "takes no value",
      "--no-compress=1"          => "takes no value",
    }.each do |word, expected|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse_words("--server -r #{word} . dest/")
      end
      assert_includes error.message.to_s, expected, "for #{word}"
    end
  end

  def test_a_compress_level_that_is_not_a_number_is_refused
    ["nine", "9.5", "0x9"].each do |value|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse_words("--server -r --compress-level=#{value} . dest/")
      end
      assert_includes error.message.to_s, "not a number", "for #{value}"
    end
  end

  def test_a_compress_level_outside_the_32_bit_range_is_refused
    ["99999999999", "-2147483649"].each do |value|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse_words("--server -r --compress-level=#{value} . dest/")
      end
      assert_includes error.message.to_s, "out of range", "for #{value}"
    end
  end

  # A control byte cannot reach a diagnostic or a method lookup as something
  # other than what the peer meant.
  def test_a_control_byte_in_a_compression_value_is_refused
    ["--compress-choice=zsta\u{01}", "--compress-level=9\u{01}",
     "--skip-compress=gz\u{01}"].each do |word|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse_words("--server -r #{word} . dest/")
      end
      assert_includes error.message.to_s, "control byte", "for #{word}"
    end
  end

  # zstd and lz4 are the methods whose libraries are loaded at run time, so
  # each name is only writable where its library is: the same condition
  # rsync's own build applies, moved to where it can be checked.
  def test_the_lz4_choice_follows_the_library_it_needs
    if OpenRsyncCrystalCore::Lz4.available?
      invocation = parse_words("--server -r --compress-choice=lz4 . dest/")

      assert_equal OpenRsyncCrystalCore::Compression::Lz4, invocation.compression
    else
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse_words("--server -r --compress-choice=lz4 . dest/")
      end
      assert_includes error.message.to_s, "liblz4"
    end
  end

  def test_the_zstd_choice_follows_the_library_it_needs
    if OpenRsyncCrystalCore::Zstd.available?
      invocation = parse_words("--server -r --compress-choice=zstd . dest/")

      assert_equal OpenRsyncCrystalCore::Compression::Zstd, invocation.compression
    else
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse_words("--server -r --compress-choice=zstd . dest/")
      end
      assert_includes error.message.to_s, "libzstd"
    end
  end

  def test_a_delete_timing_keeps_its_timing
    {
      "--delete-before" => OpenRsyncCrystalCore::DeleteMode::Before,
      "--delete-during" => OpenRsyncCrystalCore::DeleteMode::During,
      "--delete-delay"  => OpenRsyncCrystalCore::DeleteMode::Delay,
      "--delete-after"  => OpenRsyncCrystalCore::DeleteMode::After,
      "--delete"        => OpenRsyncCrystalCore::DeleteMode::Unspecified,
    }.each do |word, mode|
      invocation = OpenRsyncCrystalCore::ServerArgv.parse(
        ["--server", "-r", word, ".", "dest/"])

      assert_equal mode, invocation.options.del, "for #{word}"
    end
  end

  def test_a_dry_run_is_the_full_one
    invocation = parse_words("--server -nrlpt . dest/")

    assert_equal OpenRsyncCrystalCore::DryRun::Full, invocation.options.dry_run
  end

  # A later `--files-from=-` wins over an earlier file path, so the connection
  # is read rather than the stale file.
  def test_a_final_connection_list_clears_an_earlier_path
    invocation = parse_words("--server --sender -r --files-from /var/lists/names --files-from=- . src/")

    assert invocation.options.files_from
    assert_nil invocation.options.files_from_path

    reversed = parse_words("--server --sender -r --files-from=- --files-from /var/lists/names . src/")
    assert_equal "/var/lists/names", reversed.options.files_from_path
  end

  # On a receiving side the stale path would have made a connection list look
  # like a host file, which a receiving side is not allowed to read.
  def test_a_final_connection_list_on_a_receiving_side_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -r --files-from /var/lists/names --files-from=- . dest/")
    end
    assert_includes error.message.to_s, "receiving side"
  end

  # A peer's unknown option name or short cluster is escaped before it reaches
  # a diagnostic, so a control byte or newline cannot inject a second line.
  def test_unknown_option_names_and_clusters_are_escaped
    {"--bad\u0007name" => "\\#007", "--bad\nname" => "\\#012",
     "-r\u0007" => "\\#007"}.each do |word, escaped|
      error = assert_raises(OpenRsyncCrystalCore::Error, "for #{word.inspect}") do
        OpenRsyncCrystalCore::ServerArgv.parse(["--server", word, ".", "dest/"])
      end
      assert_includes error.message.to_s, "unknown option", "for #{word.inspect}"
      assert_includes error.message.to_s, escaped, "for #{word.inspect}"
      refute_includes error.message.to_s, "\u0007", "for #{word.inspect}"
      refute_includes error.message.to_s, "\n", "for #{word.inspect}"
    end
  end

  def test_files_from_is_the_connection_form_only
    invocation = parse_words("--server --sender -r --files-from=- --from0 . src/")

    assert invocation.options.files_from
    assert invocation.options.from0
    # `-` is the names off the connection, so there is no file to open here.
    assert_nil invocation.options.files_from_path
  end

  # A list on this host is what a stock client writes for `--files-from=:FILE`
  # in either direction: the prefix names the far end, which is *this* side
  # once the command line has arrived, so the path travels bare.
  def test_a_list_on_this_host_is_read_here
    invocation = parse_words("--server --sender -r --files-from /var/lists/names . src/")

    assert invocation.options.files_from
    assert_equal "/var/lists/names", invocation.options.files_from_path
    source = invocation.options.files_from_source
    assert_equal FilesFrom::Origin::Local, source.try(&.origin)
  end

  # rsync's own parser accepts either shape, and a stock client writes the two
  # words; the `=` form arrives from a client that spelled it itself.
  def test_a_list_on_this_host_may_carry_its_value_attached
    invocation = parse_words("--server --sender -r --files-from=/var/lists/names . src/")

    assert_equal "/var/lists/names", invocation.options.files_from_path
  end

  # `--files-from` implies `-R` in rsync's own parser, whichever side reads the
  # command line, and `--no-relative` is the word that turns it back off — the
  # one `ServerArgs` writes when the caller turned it off.
  def test_a_list_implies_relative_paths
    implied = parse_words("--server --sender -r --files-from /var/lists/names . src/")
    assert implied.options.relative

    refused = parse_words("--server --sender -r --files-from /var/lists/names --no-relative . src/")
    refute refused.options.relative
  end

  # A receiving server reads a list this host holds — it is the side that
  # forwards those names back to the client's sender — but a forwarded list
  # belongs to the side that builds one, and a receiving side builds none.
  def test_a_receiving_side_reads_a_file_but_not_a_connection_list
    invocation = parse_words("--server -r --files-from /var/lists/names . dest/")

    assert invocation.options.files_from
    assert_equal "/var/lists/names", invocation.options.files_from_path
  end

  # A client that forwarded a host prefix verbatim wrote a command line rsync
  # refuses outright ("The --files-from sent to the server cannot specify a
  # host"), and so does this side.
  def test_a_host_prefix_in_the_servers_list_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server --sender -r --files-from example.com:/lists . src/")
    end
    assert_includes error.message.to_s, "cannot name a host"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server --sender -r --files-from rsync://host/module/list . src/")
    end
    assert_includes error.message.to_s, "daemon"
  end

  # The names are resolved against one source directory, which is the shape
  # rsync's sender chdirs into before it reads them.
  def test_files_from_needs_exactly_one_source
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server --sender -r --files-from=- . one two")
    end
    assert_includes error.message.to_s, "one source directory"
  end

  # And only a sending side builds a list from them.
  def test_files_from_is_refused_of_a_receiving_side
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -r --files-from=- . dest/")
    end
    assert_includes error.message.to_s, "receiving side"
  end

  # One command line per test, split where an argument never holds a space in
  # this port's own use of it.
  private def parse_words(words : String) : OpenRsyncCrystalCore::ServerArgv::Invocation
    OpenRsyncCrystalCore::ServerArgv.parse(words.split(' '))
  end

  private def on_method(options : OpenRsyncCrystalCore::Options, field : Symbol) : Bool
    case field
    when :recursive     then options.recursive
    when :mkpath        then options.mkpath
    when :delay_updates then options.delay_updates
    when :super_user    then options.super_user
    when :relative      then options.relative
    when :specials      then options.specials
    when :open_noatime  then options.open_noatime
    when :whole_file    then options.whole_file
    else                     raise "unknown field #{field}"
    end
  end

  private def off_method(options : OpenRsyncCrystalCore::Options, field : Symbol) : Bool
    !on_method(options, field)
  end
end
