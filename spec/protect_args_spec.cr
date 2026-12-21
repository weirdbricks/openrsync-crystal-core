require "./spec_helper"
require "file_utils"

# `--secluded-args` (`-s`, the name rsync 3.5 spells it; `--protect-args` is the
# older one): the tail of the remote command line arrives over the connection
# instead of on it.
#
# Measured against a stock rsync 3.5.0 client through a logging stand-in for
# ssh, before any of this was written:
#
# * the peer is started as `--server -slogDtpre.iLsfxCIvu` — the letter, and no
#   full stop and no path at all;
# * the connection opens with `rsync\0.\0/tmp/dst/\0\0` and only then the
#   version banner, at protocols 27, 29, 30 and 31 alike, so there is no version
#   below which the words do not travel;
# * every word rsync would have put on the command line travels in that stream,
#   options and values included, with `rsync` as the first word — its own
#   parser skips it as `argv[0]` — and an empty word ends the list.
class ProtectArgsTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The builder stops the command line where rsync stops it, and puts the letter
  # that says so on it.
  def test_the_command_line_stops_after_the_capability_cluster
    args = build(protect_args: true)

    assert_includes args, "-s"
    assert_equal "-s", args.last,
      "the letter has to be the last word: everything after it is on the connection"
    refute_includes args, "."
    refute_includes args, "/tmp/dst/"
  end

  # And the words it would have written are the ones the connection carries, in
  # the same order, with rsync's own two markers around them.
  def test_the_protected_words_are_the_tail_of_the_same_command_line
    words = OpenRsyncCrystalCore::ServerArgs.protected_arguments(
      OpenRsyncCrystalCore::Options.new(recursive: true),
      :sender, sources: ["src/"], sink: "/tmp/dst/")

    assert_equal "rsync", words.first,
      "rsync's own writer puts the program name in front"
    assert_equal ["rsync", ".", "/tmp/dst/"], words
  end

  # This port keeps the options that take values on the command line, where
  # rsync moves them into the stream: both work, because a peer parses its
  # command line before it reads the words, and only the tail — the full stop
  # and the paths — has to arrive over the connection.
  def test_the_options_that_take_values_stay_on_the_command_line
    options = OpenRsyncCrystalCore::Options.new(recursive: true, backup_dir: "/tmp/bak")
    args = OpenRsyncCrystalCore::ServerArgs.build(options, :sender,
      sources: ["src/"], sink: "/tmp/dst/", host: "host", protect_args: true)
    words = OpenRsyncCrystalCore::ServerArgs.protected_arguments(options, :sender,
      sources: ["src/"], sink: "/tmp/dst/")

    assert_includes args, "/tmp/bak"
    assert_equal ["rsync", ".", "/tmp/dst/"], words
  end

  # A command line that asks for secluded arguments cannot be parsed without the
  # connection they arrive on, and says so instead of inventing a tail.
  def test_a_command_line_that_wants_arguments_refuses_to_be_parsed_without_one
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(%w[--server -ltrs .])
    end
    assert_includes error.message.to_s, "--secluded-args"
    assert_includes error.message.to_s, "connection"
  end

  # A peer that never ends its word list is stopped by the ceiling rather than
  # by a buffer that grows until the machine gives out.
  def test_an_endless_word_list_is_refused
    stream = IO::Memory.new
    # Short words, so the ceiling the words add up to is what stops it rather
    # than one word's own length.
    (OpenRsyncCrystalCore::ServerArgv::MAX_PROTECTED_BYTES + 64).times do
      stream.write("a".to_slice)
      stream.write_byte(0_u8)
    end
    stream.rewind

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(%w[--server -ltrs], stream)
    end
    assert_includes error.message.to_s, "secluded arguments"
  end

  # An empty stream is not a command line: the placeholder word alone names no
  # path to work on.
  def test_a_stream_with_no_words_is_refused
    stream = IO::Memory.new
    stream.write_byte(0_u8)
    stream.rewind

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(%w[--server -ltrs], stream)
    end
    assert_includes error.message.to_s, "no command line"
  end

  # The stream is the tail of the same grammar, so the full stop and the paths
  # in it are read exactly as they would have been on the command line.
  def test_the_words_are_parsed_as_the_tail_of_the_command_line
    stream = words_stream(["rsync", "--bwlimit=100", "--temp-dir", "/tmp/t",
                           ".", "/tmp/dst/"])

    invocation = OpenRsyncCrystalCore::ServerArgv.parse(%w[--server -ltrs], stream)

    assert invocation.protect_args?
    assert_equal ["/tmp/dst/"], invocation.paths
    assert_equal 102_400, invocation.options.bwlimit
    assert_equal "/tmp/t", invocation.options.temp_dir
    refute invocation.sender?
  end

  # `--sender` may travel in the stream as well, because the words are parsed as
  # the tail of the same command line.
  def test_the_mode_can_arrive_in_the_stream
    stream = words_stream(["rsync", "--sender", ".", "src/"])

    invocation = OpenRsyncCrystalCore::ServerArgv.parse(%w[--server -ltrs], stream)

    assert invocation.sender?
    assert_equal ["src/"], invocation.paths
  end

  # A stock rsync server reads these words too, so the client side has to work
  # against one: this side sends the stream and the peer builds its list from it.
  def test_a_push_to_a_stock_server_sends_its_arguments_over_the_connection
    root = File.join(Dir.tempdir, "openrsync-protect-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(File.join(source, "sub"))
      File.write(File.join(source, "a.txt"), "hello\n")
      File.write(File.join(source, "sub", "b.txt"), "world\n")

      options = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_times: true, preserve_perms: true)
      argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender,
        sources: ["#{source}/"], sink: "#{dest}/", protect_args: true)
      words = OpenRsyncCrystalCore::ServerArgs.protected_arguments(options, :sender,
        sources: ["#{source}/"], sink: "#{dest}/")

      child = OpenRsyncCrystalCore::Transport::Child.new(argv)
      begin
        session = OpenRsyncCrystalCore::Session.new(
          OpenRsyncCrystalCore::Wire.new(child), local_version: 31)
        OpenRsyncCrystalCore::Handshake.client(session, arguments: words)
        OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run
        child.close_write
        assert_equal 0, child.wait(30.seconds)
      ensure
        child.close
      end

      assert_equal "hello\n", File.read(File.join(dest, "a.txt"))
      assert_equal "world\n", File.read(File.join(dest, "sub", "b.txt"))
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # And the same with this port's own server on the far side, driven over pipes:
  # its command line has no dot and no path, so the paths can only have come
  # from the connection.
  def test_a_push_to_this_ports_own_server_sends_its_arguments_over_the_connection
    root = File.join(Dir.tempdir, "openrsync-protect-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "a.txt"), "hello\n")

      to_server_r, to_server_w = IO.pipe
      to_client_r, to_client_w = IO.pipe
      diagnostics = IO::Memory.new
      server = Channel(Int32).new(1)
      spawn do
        server.send(OpenRsyncCrystalCore::Server.run(%w[--server -ltrs],
          to_server_r, to_client_w, diagnostics))
      end
      Fiber.yield

      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(to_client_r, to_server_w)),
        local_version: 31)
      OpenRsyncCrystalCore::Handshake.client(session,
        arguments: ["rsync", ".", "#{dest}/"])
      options = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_times: true, preserve_perms: true)
      OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run

      status = select
      when result = server.receive
        result
      when timeout(2.minutes)
        raise "the run did not finish"
      end
      assert_equal OpenRsyncCrystalCore::Server::EXIT_OK, status, diagnostics.to_s
      assert_equal "hello\n", File.read(File.join(dest, "a.txt"))
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def build(protect_args : Bool) : Array(String)
    OpenRsyncCrystalCore::ServerArgs.build(
      OpenRsyncCrystalCore::Options.new(recursive: true), :sender,
      sources: ["src/"], sink: "/tmp/dst/", host: "host",
      protect_args: protect_args)
  end

  # The words arrive without a shell, so a wildcard in one of them is expanded
  # here, as stock's server expands it: each match is a source of its own, and
  # a `*` matches a leading dot too.
  def test_a_secluded_source_wildcard_is_expanded_by_this_side
    with_names(%w[a1.txt a2.txt .hid b.txt]) do |dir|
      stream = words_stream(["rsync", ".", File.join(dir, "a*.txt"), File.join(dir, "*.hid")])
      invocation = OpenRsyncCrystalCore::ServerArgv.parse(%w[--server --sender -s], stream)

      assert_equal [File.join(dir, "a1.txt"), File.join(dir, "a2.txt"), File.join(dir, ".hid")],
        invocation.paths
    end
  end

  # A pattern that matches nothing is kept as it was written, so the transfer
  # fails on it as it does on stock.
  def test_a_secluded_wildcard_that_matches_nothing_is_kept_as_written
    with_names(%w[a1.txt]) do |dir|
      pattern = File.join(dir, "zz*")
      stream = words_stream(["rsync", ".", pattern])
      invocation = OpenRsyncCrystalCore::ServerArgv.parse(%w[--server --sender -s], stream)

      assert_equal [pattern], invocation.paths
    end
  end

  # Without the letter the shell that started this side has done the expanding,
  # so the path is the one it was given.
  def test_a_wildcard_is_not_expanded_here_without_secluded_args
    with_names(%w[a1.txt]) do |dir|
      pattern = File.join(dir, "a*")
      invocation = OpenRsyncCrystalCore::ServerArgv.parse(%w[--server --sender -r .] + [pattern])

      assert_equal [pattern], invocation.paths
    end
  end

  # A receiver takes one destination. A pattern that names one directory is that
  # directory; one that names several is refused, as it is when a peer sends two.
  def test_a_secluded_destination_wildcard_must_name_one_directory
    with_names(%w[d1/ d2/]) do |dir|
      one = File.join(dir, "d1*")
      invocation = OpenRsyncCrystalCore::ServerArgv.parse(%w[--server -s], words_stream(["rsync", ".", one]))
      assert_equal [File.join(dir, "d1")], invocation.paths

      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::ServerArgv.parse(%w[--server -s],
          words_stream(["rsync", ".", File.join(dir, "d*")]))
      end
      assert_includes error.message.to_s, "one destination"
    end
  end

  # A name behind a directory this side may not search cannot be seen, so the
  # pattern that reaches it matches nothing and is kept as written. Nothing
  # raises. (A user who can search anything, root for one, skips the check.)
  def test_a_secluded_wildcard_behind_an_unsearchable_directory_does_not_raise
    with_names(%w[a1/]) do |dir|
      locked = File.join(dir, "a1", "locked")
      Dir.mkdir_p(locked)
      File.write(File.join(locked, "x"), "")
      File.chmod(locked, 0o000)
      begin
        skip "this user can search a directory without search permission" if (Dir.children(locked) rescue nil)

        pattern = File.join(dir, "a*", "locked", "x")
        invocation = OpenRsyncCrystalCore::ServerArgv.parse(%w[--server --sender -s],
          words_stream(["rsync", ".", pattern]))

        assert_equal [pattern], invocation.paths
      ensure
        File.chmod(locked, 0o755)
      end
    end
  end

  # Stock's server reads a name its own wildcard expansion produced, after the
  # full stop, as an option: `--delete` and `-n` are read, and `-e` takes the
  # name after it. This side expands the wildcard itself, so a name that starts
  # with a dash is left out of the sources rather than read, and the others are
  # sent. (Measured: stock sends `a1.txt` and nothing from the dash names here.)
  def test_a_secluded_wildcard_leaves_out_a_dash_name_rather_than_read_it
    with_names(%w[a1.txt --delete -e -n]) do |dir|
      Dir.cd(dir) do
        invocation = OpenRsyncCrystalCore::ServerArgv.parse(%w[--server --sender -r -s],
          words_stream(["rsync", ".", "*"]))

        assert_equal ["a1.txt"], invocation.paths
        assert_equal "", invocation.capabilities
      end
    end
  end

  # When the only names a wildcard matches start with a dash, they are the
  # sources, as stock sends them, and the recursive default does not walk the
  # directory in their place (`other.txt` is not sent).
  def test_a_secluded_wildcard_whose_only_matches_start_with_a_dash_sends_them
    with_names(%w[--delete other.txt]) do |dir|
      Dir.cd(dir) do
        invocation = OpenRsyncCrystalCore::ServerArgv.parse(%w[--server --sender -r -s],
          words_stream(["rsync", ".", "--*"]))

        assert_equal ["--delete"], invocation.paths
      end
    end
  end

  # A name the client sent over the connection is a path whatever it starts
  # with, as stock sends it: only what a wildcard expanded is left out above.
  def test_a_dash_name_the_client_sent_over_the_connection_is_a_path
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(%w[--server --sender -s],
      words_stream(["rsync", ".", "-e", "a1.txt"]))

    assert_equal ["-e", "a1.txt"], invocation.paths
    assert_equal "", invocation.capabilities
  end

  # The fixture: the named entries under a fresh directory, a directory's name
  # with a trailing slash.
  private def with_names(names : Array(String), &)
    dir = File.join(Dir.tempdir, "openrsync-secluded-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dir)
    begin
      names.each do |name|
        if name.ends_with?('/')
          Dir.mkdir_p(File.join(dir, name.rchop))
        else
          File.write(File.join(dir, name), "")
        end
      end
      yield dir
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  # A word list as a peer writes one: one NUL per word, and the empty word that
  # ends the list.
  private def words_stream(words : Array(String)) : IO::Memory
    stream = IO::Memory.new
    (words + [""]).each do |word|
      stream.write(word.to_slice)
      stream.write_byte(0_u8)
    end
    stream.rewind
    stream
  end
end
