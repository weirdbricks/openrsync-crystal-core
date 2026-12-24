require "./spec_helper"
require "file_utils"

# `--log-file`, `--log-file-format` and `--out-format`.
#
# Every shape here was measured off stock rsync 3.5.0 before it was written: a
# push with `-M--log-file=FILE` through a logging stand-in for ssh gave the line
# `2026/12/08 21:16:14 [1348689] >f+++++++++ a.txt` — the timestamp, the pid in
# brackets, and the `%i %n%L` expansion — and `-M--log-file-format` gave the
# escape table this port fills.
class LogFileTest < Minitest::Test
  include OpenRsyncCrystalCore

  # A line's prefix is the local time to the second and the process id, which
  # is what rsync's `logit()` writes around every line.
  def test_a_line_carries_the_timestamp_and_the_process_id
    with_log do |path|
      log = LogFile.open(path)
      log.write("hello")
      log.close

      line = File.read(path).lines.first
      assert_match(/\A\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d \[\d+\] hello\z/, line)
    end
  end

  # The per-file line a receiving server writes, in the format rsync gives the
  # log file when none was named: `%i %n%L`.
  def test_the_default_format_is_rsyncs_itemized_line
    entry = log_line(name: "a.txt", mode: 0o100644_u32, length: 6_i64,
      itemized: Itemized.new(new_file: true, transfer: true))

    assert_equal ">f+++++++++ a.txt", LogFile::Format.parse(
      LogFile::DEFAULT_FORMAT, "--log-file-format").render(entry)
  end

  # `%n` names a directory with its trailing slash and `%L` a symlink's target,
  # both of which the measured log shows.
  def test_a_directory_and_a_link_read_the_way_rsync_writes_them
    directory = log_line(name: "sub", mode: 0o040755_u32, length: 0_i64,
      itemized: Itemized.new(new_file: true, local_change: true))
    link = log_line(name: "hello.link", mode: 0o120777_u32, length: 0_i64,
      link: "hello.txt", itemized: Itemized.new(new_file: true, local_change: true))
    follower = log_line(name: "hard", mode: 0o100644_u32, length: 6_i64,
      link: "leader", hard: true, itemized: Itemized.new(new_file: true, hard_link: true))

    format = LogFile::Format.parse("%i %n%L", "--log-file-format")
    assert_equal "cd+++++++++ sub/", format.render(directory)
    assert_equal "cL+++++++++ hello.link -> hello.txt", format.render(link)
    assert_equal "hf+++++++++ hard => leader", format.render(follower)
  end

  # The rest of the escapes this port fills, each against what rsync writes.
  def test_the_escapes_this_port_fills
    line = log_line(name: "a.txt", mode: 0o100754_u32, length: 1234_i64,
      mtime: 1_700_000_000_i64)

    format = LogFile::Format.parse("%l %M %o %B %%", "--log-file-format")
    rendered = format.render(line)

    assert_includes rendered, "1234"
    assert_match(/\d{4}\/\d\d\/\d\d-\d\d:\d\d:\d\d/, rendered)
    assert_includes rendered, "recv"
    assert_includes rendered, "rwxr-xr--"
    assert_includes rendered, "%"
  end

  # An escape this port cannot fill is refused by name rather than expanded into
  # something a reader would believe.
  def test_an_escape_that_cannot_be_filled_is_refused
    %w[%b %c %C %f %h %a %m %P %u %U %G %I %e %x].each do |escape|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        LogFile::Format.parse("#{escape} %n", "--log-file-format")
      end
      assert_includes error.message.to_s, "--log-file-format"
      assert_includes error.message.to_s, escape
    end
  end

  # A width or quote modifier pads what this port writes, so it is refused with
  # the escape it decorates.
  def test_a_padded_escape_is_refused
    %w[%8l %'l %-10n].each do |format|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        LogFile::Format.parse(format, "--log-file-format")
      end
      assert_includes error.message.to_s, "--log-file-format"
    end
  end

  # A received name is the sender's to choose, so a control byte in one must not
  # reach the file: rsync's own `filtered_fwrite()` writes it as `\#ooo`, and so
  # does this.
  def test_a_control_byte_in_a_name_is_escaped
    escaped = IO::Memory.new
    LogFile.escape("ok\tbad\u0001\x9b", escaped)

    assert_equal "ok\tbad\\#001\\#233", escaped.to_s
  end

  # An existing `\#ddd` sequence is escaped too, or the encoding would be
  # ambiguous with what the escaping itself writes.
  def test_an_existing_escape_sequence_is_escaped
    escaped = IO::Memory.new
    LogFile.escape("\\#123", escaped)

    assert_equal "\\#134#123", escaped.to_s
  end

  # The argv forms: a stock client sends the reduced hint and the two formats
  # arrive through `-M`.
  def test_the_argv_forms_are_read
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(
      %w[--server -ltr --log-format=%i --log-file=/tmp/x.log
        --log-file-format=%i\ %n . dest/])

    assert_equal "%i", invocation.options.out_format
    assert_equal "/tmp/x.log", invocation.options.log_file
    assert_equal "%i %n", invocation.options.log_format
  end

  # `--out-format` and `--log-format` are one switch in rsync, so one field
  # here.
  def test_out_format_is_the_same_switch_as_log_format
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(
      %w[--server -ltr --out-format=%i%n . dest/])

    assert_equal "%i%n", invocation.options.out_format
  end

  # The reduced hint a push writes: `%i` when the caller wants itemized output,
  # `%o` when it wants the operation, and a bare `X` when it wants neither.
  # Measured: `--out-format=%i%n` asks a peer for `--log-format=%i`.
  def test_the_remote_command_line_carries_the_reduced_hint
    assert_includes build(out_format: "%i%n"), "--log-format=%i"
    assert_includes build(out_format: "%o %n"), "--log-format=%o"
    assert_includes build(out_format: "OUT %n"), "--log-format=X"
    # A verbose run has rsync pick its own format, so nothing is written.
    refute_includes build(out_format: "OUT %n", verbose: 1), "--log-format"
  end

  # And a pull carries none of it: its peer sends and never reports.
  def test_a_pull_carries_no_log_format_at_all
    args = OpenRsyncCrystalCore::ServerArgs.build(
      OpenRsyncCrystalCore::Options.new(recursive: true, out_format: "%i%n"),
      :receiver, sources: ["src/"], sink: "dest/", host: "host")

    refute_includes args, "--log-format=%i"
  end

  # The log file's own name never travels: measured, a `--log-file` run's remote
  # command line carries no word for it.
  def test_the_log_file_never_travels
    args = OpenRsyncCrystalCore::ServerArgs.build(
      OpenRsyncCrystalCore::Options.new(recursive: true, log_file: "/tmp/x.log",
        log_format: "%i %n"), :sender, sources: ["src/"], sink: "dest/",
      host: "host")

    refute args.any?(&.includes?("log-file"))
  end

  # A push over an IO pair writes one line per item it acted on, in rsync's own
  # shape, and nothing for an item that already agreed.
  def test_a_push_writes_a_line_for_each_item_it_acted_on
    root = File.join(Dir.tempdir, "openrsync-log-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    log = File.join(root, "peer.log")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "a.txt"), "hello\n")
      File.write(File.join(source, "b.txt"), "world\n")

      push(source, dest, ["--server", "-ltr", "--log-file=#{log}", ".", dest])
      lines = File.read(log).lines

      assert_equal 2, lines.size, lines.join("\n")
      assert_match(/\A\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d \[\d+\] >f\+\+\+\+\+\+\+\+\+ a\.txt\z/, lines[0])
      assert_match(/\A\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d \[\d+\] >f\+\+\+\+\+\+\+\+\+ b\.txt\z/, lines[1])
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A deletion reaches the log file too, not only the caller's report: stock
  # rsync 3.5.0 writes `*deleting   gone` into `--log-file` for a removed name.
  def test_a_deletion_writes_a_line_to_the_log_file
    root = File.join(Dir.tempdir, "openrsync-log-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    log = File.join(root, "peer.log")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "kept.txt"), "keep\n")
      File.write(File.join(dest, "kept.txt"), "old\n")
      File.write(File.join(dest, "gone"), "old\n")

      push(source, dest, ["--server", "-ltr", "--delete-before",
                          "--log-file=#{log}", ".", dest])
      lines = File.read(log).lines.map { |line| line.split("] ", 2)[1] }

      assert_includes lines, "*deleting   gone"
      assert lines.any?(&.includes?("kept.txt")),
        "the transferred item's line is missing: #{lines.inspect}"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The named format shapes the file's lines, and a second run over a sink that
  # already agrees writes nothing at all.
  def test_the_named_format_shapes_the_lines_and_an_unchanged_run_writes_none
    root = File.join(Dir.tempdir, "openrsync-log-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    log = File.join(root, "peer.log")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "a.txt"), "hello\n")

      push(source, dest, ["--server", "-ltr", "--log-file=#{log}",
                          "--log-file-format=%o %n %l", ".", dest])
      assert_equal ["recv a.txt 6"], File.read(log).lines.map { |line| line.split("] ", 2)[1] }

      File.write(log, "")
      push(source, dest, ["--server", "-ltr", "--log-file=#{log}", ".", dest])
      assert_empty File.read(log), "a run that changed nothing logged a line"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A dry run creates its log file and writes no item into it: stock's log of a
  # dry run holds its opening and closing lines only (measured at push and pull).
  def test_a_dry_run_writes_no_item_to_its_log_file
    root = File.join(Dir.tempdir, "openrsync-log-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    log = File.join(root, "peer.log")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "a.txt"), "hello\n")

      push(source, dest, ["--server", "-ltrn", "--log-file=#{log}", ".", dest])

      assert File.exists?(log), "a dry run made no log file"
      assert_empty File.read(log), "a dry run wrote an item to its log"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A name that cannot be opened is refused before anything moves, and a
  # symlink is not followed: a peer that planted one would otherwise redirect
  # the run's log into a file of its own choosing.
  def test_a_log_file_that_cannot_be_opened_is_refused
    root = File.join(Dir.tempdir, "openrsync-log-#{Random::Secure.hex(6)}")
    begin
      Dir.mkdir_p(root)
      missing = File.join(root, "no-such-dir", "x.log")
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::LogFile.open(missing)
      end
      assert_includes error.message.to_s, "--log-file"

      target = File.join(root, "target.log")
      File.write(target, "")
      link = File.join(root, "link.log")
      File.symlink(target, link)
      assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::LogFile.open(link)
      end
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # `--out-format` shapes the caller's own `-i` lines: the same expander, a
  # different sink. The peer here is a real rsync sender, so the line is printed
  # for an item the sender really listed.
  def test_out_format_shapes_the_itemized_lines_the_caller_prints
    root = File.join(Dir.tempdir, "openrsync-log-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    printed = IO::Memory.new
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "a.txt"), "hello\n")
      # The transfer root earns a line when it differs from the source's own, so
      # the two are made alike and the line below is the file's alone.
      File.utime(Time.unix(1_000_000_000), Time.unix(1_000_000_000), source)
      File.utime(Time.unix(1_000_000_000), Time.unix(1_000_000_000), dest)
      File.chmod(dest, File.info(source).permissions.value.to_i)

      options = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_times: true, preserve_perms: true, out_format: "OUT %n %l")
      pull(options, source, dest, 31) { |receiver| receiver.itemize_io = printed }

      assert_equal "OUT a.txt 6", printed.to_s.strip
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # And with no format named, a printed line is rsync's own `%i %n%L`: the eleven
  # change characters, the name, and where a link points. The transfer root has
  # a line of its own, as in rsync's report.
  def test_an_itemized_line_without_a_format_is_the_change_string_and_the_name
    root = File.join(Dir.tempdir, "openrsync-log-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    printed = IO::Memory.new
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "a.txt"), "hello\n")
      File.symlink("a.txt", File.join(source, "ln"))
      File.utime(Time.unix(1_000_000_000), Time.unix(1_000_000_000), source)

      options = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_times: true, preserve_perms: true, preserve_links: true)
      pull(options, source, dest, 31) { |receiver| receiver.itemize_io = printed }

      assert_equal [".d..t...... ./", ">f+++++++++ a.txt", "cL+++++++++ ln -> a.txt"],
        printed.to_s.lines.map(&.chomp).sort!
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # What a caller's own sink is written: a control byte, a byte that is not part
  # of a character and a C1 control are escaped, and a whole character is not.
  def test_a_character_is_kept_whole_and_a_stray_byte_is_escaped
    assert_equal "caf\u00e9 \\#377 \\#302\\#205 \\#001 \u0101", LogFile.escaped("caf\u00e9 \xff \u0085 \u0001 \u0101")
    assert_equal "\\#303", LogFile.escaped("\xc3")
    assert_equal "\\#355\\#240\\#200", LogFile.escaped("\xed\xa0\x80")
    assert_equal "\\#340\\#200\\#200", LogFile.escaped("\xe0\x80\x80")
    assert_equal "a\tb", LogFile.escaped("a\tb")
  end

  # A line for a removed name is `*deleting` where the format has `%i` and `del.`
  # where it has `%o`; a format with neither is not used at all (measured).
  def test_a_deleted_name_fills_the_formats_the_way_rsync_does
    line = LogFile::Line.new("gone", 0_u32, 0_i64, 0_i64, nil, false, Itemized.new, "del.",
      deletion: true)
    assert_equal "*deleting   gone", LogFile::Format.parse("%i %n%L", "x").render(line)
    assert_equal "*deleting  |gone|0|---------", LogFile::Format.parse("%i|%n|%l|%B", "x").render(line)
    assert_equal "del. gone", LogFile::Format.parse("%o %n", "x").render(line)
  end

  private def log_line(name : String, mode : UInt32, length : Int64,
                       mtime : Int64 = 1_700_000_000_i64, link : String? = nil,
                       hard : Bool = false,
                       itemized : Itemized = Itemized.new) : LogFile::Line
    LogFile::Line.new(name: name, mode: mode, length: length, mtime: mtime,
      link: link, hard: hard, itemized: itemized, operation: "recv")
  end

  private def build(out_format : String? = nil, verbose : Int32 = 0) : Array(String)
    OpenRsyncCrystalCore::ServerArgs.build(
      OpenRsyncCrystalCore::Options.new(recursive: true, out_format: out_format),
      :sender, sources: ["src/"], sink: "dest/", host: "host", verbose: verbose)
  end

  private def with_log(&) : Nil
    root = File.join(Dir.tempdir, "openrsync-log-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      yield File.join(root, "peer.log")
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A push of `source/` into `dest` with this shard's own client and server over
  # two pipes, the server started with `words`.
  private def push(source : String, dest : String, words : Array(String)) : Nil
    to_server_r, to_server_w = IO.pipe
    to_client_r, to_client_w = IO.pipe
    diagnostics = IO::Memory.new
    server = Channel(Int32).new(1)
    spawn do
      server.send(OpenRsyncCrystalCore::Server.run(words, to_server_r,
        to_client_w, diagnostics))
    end
    Fiber.yield

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(to_client_r, to_server_w)),
      local_version: 31)
    OpenRsyncCrystalCore::Handshake.client(session)
    # A client that asks its server for `-n` is itself a dry run, which is what
    # tells its sender that a name the server asks for carries no data.
    dry = words.any? { |word| word.starts_with?("-") && !word.starts_with?("--") && word.includes?('n') }
    del = if words.any?(&.starts_with?("--delete"))
            OpenRsyncCrystalCore::DeleteMode::Before
          else
            OpenRsyncCrystalCore::DeleteMode::None
          end
    options = OpenRsyncCrystalCore::Options.new(recursive: true,
      preserve_times: true, preserve_perms: true, del: del,
      dry_run: dry ? OpenRsyncCrystalCore::DryRun::Full : OpenRsyncCrystalCore::DryRun::Disabled)
    OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run

    status = select
    when result = server.receive
      result
    when timeout(2.minutes)
      raise "the run did not finish"
    end
    assert_equal OpenRsyncCrystalCore::Server::EXIT_OK, status, diagnostics.to_s
  end

  # A pull of `source/` into `dest` against a stock rsync sender, over the seam
  # a transport shard uses. The block sees the receiver before it runs, which is
  # where a spec attaches the `-i` sink.
  private def pull(options : OpenRsyncCrystalCore::Options, source : String,
                   dest : String, protocol : Int32, &) : Nil
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["#{source}/"], protocol: protocol)
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    begin
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(child), local_version: protocol)
      OpenRsyncCrystalCore::Handshake.client(session)
      receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"])
      yield receiver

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
      when timeout(2.minutes)
        child.terminate
        raise OpenRsyncCrystalCore::Error.new("the transfer did not finish")
      end
      raise exception if exception

      child.close_write
      status = child.wait(30.seconds)
      assert_equal 0, status, "rsync exited #{status}"
    ensure
      child.close
    end
  end
end
