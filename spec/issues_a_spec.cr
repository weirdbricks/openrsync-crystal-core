require "./spec_helper"
require "file_utils"

# Focused regressions for issues 149, 150, 163, 167 and 161: implied
# directories and deletion, `--files-from` parent/root marks, relative delete
# below protocol 30, the leading `./` of a list entry, and
# `--delete-missing-args` exit status and itemization.
class IssuesASpec < Minitest::Test
  include OpenRsyncCrystalCore

  PROTOCOLS = [27, 30, 31]
  STAND_IN  = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"
  DEADLINE  = 60.seconds

  @@server : String?
  @@shell : String?

  # --- issue 149 ----------------------------------------------------------

  def test_issue_149_delete_scan_skips_implied_top_directories
    root = temp_root("149-scan")
    sink = File.join(root, "sink")
    begin
      %w[a extra sub/x sub/extra sub/deep/y sub/deep/extra].each do |name|
        path = File.join(sink, name)
        Dir.mkdir_p(File.dirname(path))
        File.write(path, "#{name}\n")
      end
      entries = [
        FileEntry.new("sub", mode: FileEntry::FORMAT_DIR | 0o755_u32,
          top_level: true, implied_dir: true),
        FileEntry.new("sub/deep", mode: FileEntry::FORMAT_DIR | 0o755_u32,
          top_level: true),
        FileEntry.new("sub/deep/y", mode: FileEntry::FORMAT_FILE | 0o644_u32),
      ]
      options = Options.new(recursive: true, del: DeleteMode::Before)
      candidates = Delete.scan(sink, FileList.new(entries), Rules.new, options,
        protocol: 31)

      assert_equal ["sub/deep/extra"], candidates.map(&.name).sort!

      # An implied root is not a scan root either: only `a` in the list leaves
      # every sibling alone.
      entries = [
        FileEntry.new(".", mode: FileEntry::FORMAT_DIR | 0o755_u32,
          top_level: true, implied_dir: true),
        FileEntry.new("a", mode: FileEntry::FORMAT_FILE | 0o644_u32),
      ]
      assert_empty Delete.scan(sink, FileList.new(entries), Rules.new, options,
        protocol: 31)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  def test_issue_149_stock_client_relative_delete_keeps_siblings
    [31, 30].each do |protocol|
      with_delete_trees do |_root, source, dest|
        outcome = stock_push(source, dest, protocol,
          ["-aR", "--delete-after", "--no-inc-recursive", "sub/deep"], chdir: source)

        assert outcome[0].success?, "protocol #{protocol}: #{outcome[2]}"
        assert_equal %w[a extra sub/deep/y sub/extra sub/x],
          tree_files(dest), "at protocol #{protocol}"
      end
    end
  end

  def test_issue_149_stock_client_files_from_leading_dot_delete_keeps_siblings
    with_delete_trees do |root, source, dest|
      list = File.join(root, "list")
      File.write(list, "./a\n")
      outcome = stock_push(source, dest, 31,
        ["-a", "--delete", "--files-from=:#{list}", "."], chdir: source)

      assert outcome[0].success?, outcome[2]
      assert_equal %w[a extra sub/deep/extra sub/deep/y sub/extra sub/x],
        tree_files(dest)
    end
  end

  # --- issue 150 ----------------------------------------------------------

  def test_issue_150_files_from_parents_are_marked_implied
    root = temp_root("150-mark")
    begin
      Dir.mkdir_p(File.join(root, "sub", "deep"))
      File.write(File.join(root, "sub", "deep", "y"), "y\n")

      nodes = LocalTree.from_list(root, FilesFrom.parse_all("sub/deep/y\n"), true)
      %w[sub sub/deep].each do |name|
        entry = nodes.find! { |node| node.entry.name == name }.entry
        assert entry.implied_dir?, "#{name} should carry no content"
        assert entry.top_level?, "#{name} should travel as an implied parent"
      end
      refute nodes.find! { |node| node.entry.name == "sub/deep/y" }.entry.implied_dir?

      # A later explicit directory is the argument's own entry, not the implied
      # copy an earlier path reached through.
      nodes = LocalTree.from_list(root,
        FilesFrom.parse_all("sub/deep/y\nsub/deep/\n"), false)
      deep = nodes.find! { |node| node.entry.name == "sub/deep" }.entry
      refute deep.implied_dir?, "the explicitly named directory was shadowed"
      assert deep.top_level?, "a directory whose contents were asked for is a top dir"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  def test_issue_150_files_from_push_keeps_siblings_at_every_protocol
    PROTOCOLS.each do |protocol|
      with_delete_trees do |_root, source, dest|
        transfer = Options.new(recursive: true, preserve_times: true,
          preserve_perms: true, preserve_links: true, relative: true,
          files_from: true, del: DeleteMode::Unspecified)
        names = FilesFrom.parse_all("sub/deep/y\n")

        push(transfer, ["#{source}/"], dest, protocol, names: names)

        assert_equal %w[a extra sub/deep/extra sub/deep/y sub/extra sub/x],
          tree_files(dest), "at protocol #{protocol}"
      end
    end
  end

  # --- issue 163 ----------------------------------------------------------

  def test_issue_163_relative_named_directory_keeps_its_top_level_bit
    root = temp_root("163-mark")
    begin
      Dir.mkdir_p(File.join(root, "sub", "deep"))
      File.write(File.join(root, "sub", "deep", "y"), "y\n")
      Dir.cd(root) do
        nodes = LocalTree.scan(["sub/deep"], recursive: true, relative: true)

        named = nodes.find! { |node| node.entry.name == "sub/deep" }.entry
        assert named.top_level?, "a named directory below an implied parent lost TOP_LEVEL"
        parent = nodes.find! { |node| node.entry.name == "sub" }.entry
        assert parent.implied_dir?
        assert parent.top_level?
      end
    ensure
      FileUtils.rm_rf(root)
    end
  end

  def test_issue_163_relative_delete_below_protocol_30_pushing
    [27, 29, 30, 31].each do |protocol|
      with_delete_trees do |_root, source, dest|
        transfer = Options.new(recursive: true, preserve_times: true,
          preserve_perms: true, preserve_links: true, relative: true,
          del: DeleteMode::Unspecified)

        Dir.cd(source) do
          push(transfer, ["sub/deep"], dest, protocol)
        end

        assert_equal %w[a extra sub/deep/y sub/extra sub/x],
          tree_files(dest), "at protocol #{protocol}"
      end
    end
  end

  # --- issue 167 ----------------------------------------------------------

  def test_issue_167_leading_dot_survives_parsing_and_forwarding
    parsed = FilesFrom.parse_all("./a\n").first
    assert_equal "a", parsed.path
    assert parsed.implies_root?
    refute FilesFrom.parse_all("a\n").first.implies_root?
    refute FilesFrom.parse_all("./\n").first.implies_root?

    forwarded = FilesFrom.parse_connection("./a")
    assert_equal "a", forwarded.path
    assert forwarded.implies_root?
    refute FilesFrom.parse_connection("a").implies_root?

    sink = IO::Memory.new
    wire = Wire.new(sink)
    FilesFrom.write_connection(wire, [FilesFrom::Name.new("a", false, true)])
    wire.flush
    assert_equal "./a\0\0", sink.to_s

    sink.rewind
    read = FilesFrom.read_connection(Wire.new(sink))
    assert_equal ["a"], read.map(&.path)
    assert read.first.implies_root?
  end

  def test_issue_167_leading_dot_list_adds_the_implied_root
    root = temp_root("167-tree")
    begin
      File.write(File.join(root, "a"), "a\n")
      nodes = LocalTree.from_list(root, FilesFrom.parse_all("./a\n"), false)

      assert_equal [".", "a"], nodes.map(&.entry.name)
      entry = nodes.find! { |node| node.entry.name == "." }.entry
      assert entry.directory?
      assert entry.implied_dir?
      assert entry.top_level?
      assert_equal root, nodes.find! { |node| node.entry.name == "." }.path

      rules = Rules.new
      requested = RequestedNames.new(["src/"], Options.new(recursive: true,
        relative: true, files_from: true), rules,
        [FilesFrom::Name.new("a", false, true)])
      requested.check_name!(".", true)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  def test_issue_167_server_read_list_sets_the_destination_root_time
    [27, 30, 31].each do |protocol|
      with_dot_file_trees do |_root, source, dest, list|
        outcome = stock_push(source, dest, protocol,
          ["-a", "--files-from=:#{list}", "#{source}/"])

        assert outcome[0].success?, "protocol #{protocol}: #{outcome[2]}"
        assert_equal source_mtime(source), File.info(dest).modification_time.to_unix,
          "the destination root kept the sink's time at #{protocol}"
        assert_equal "a\n", File.read(File.join(dest, "a"))
      end
    end
  end

  def test_issue_167_client_reading_list_with_leading_dot_sets_the_root_time
    [27, 30, 31].each do |protocol|
      with_dot_file_trees do |_root, source, dest, _list|
        transfer = Options.new(recursive: true, preserve_times: true,
          preserve_perms: true, preserve_links: true, relative: true,
          files_from: true)
        names = FilesFrom.parse_all("./a\n")

        push(transfer, ["#{source}/"], dest, protocol, names: names)

        assert_equal source_mtime(source), File.info(dest).modification_time.to_unix,
          "the destination root kept the sink's time at #{protocol}"
        assert_equal "a\n", File.read(File.join(dest, "a"))
      end
    end
  end

  def test_issue_167_pull_local_list_with_leading_dot_sets_the_root_time
    [27, 30, 31].each do |protocol|
      with_dot_file_trees do |_root, source, dest, _list|
        transfer = Options.new(recursive: true, preserve_times: true,
          preserve_perms: true, preserve_links: true, relative: true,
          files_from: true)
        names = FilesFrom.parse_all("./a\n")
        report = IO::Memory.new
        receiver = pull_with_report(transfer, source, dest, protocol, report,
          ["#{source}/"], names: names)

        assert_equal 0_i64, receiver.errors
        assert_equal source_mtime(source), File.info(dest).modification_time.to_unix,
          "the destination root kept the sink's time at #{protocol}"
        assert_equal "a\n", File.read(File.join(dest, "a"))
      end
    end
  end

  def test_issue_167_server_pull_reads_leading_dot_from_the_list
    [27, 30, 31].each do |protocol|
      with_dot_file_trees do |_root, source, dest, list|
        outcome = stock_pull(source, dest, protocol,
          ["-a", "--files-from=:#{list}"], chdir: nil, source_path: "#{source}/")

        assert outcome[0].success?, "protocol #{protocol}: #{outcome[2]}"
        assert_equal source_mtime(source), File.info(dest).modification_time.to_unix,
          "the destination root kept the sink's time at #{protocol}"
        assert_equal "a\n", File.read(File.join(dest, "a"))
      end
    end
  end

  # --- issue 161 ----------------------------------------------------------

  def test_issue_161_non_empty_directory_without_force_exits_zero
    [31, 27].each do |protocol|
      with_missing_trees do |_root, source, dest|
        outcome = stock_push(source, dest, protocol,
          ["-a", "--delete-missing-args", "#{source}/a", "#{source}/gone"])

        assert outcome[0].success?,
          "protocol #{protocol} exited #{outcome[0].exit_code}: #{outcome[2]}"
        assert_includes outcome[1], "cannot delete non-empty directory: gone",
          "at protocol #{protocol}"
        assert_equal "keep\n", File.read(File.join(dest, "gone", "inner", "keep"))
        assert_equal "a\n", File.read(File.join(dest, "a"))
      end
    end
  end

  def test_issue_161_delete_missing_force_itemizes_as_deletions
    [31, 30].each do |protocol|
      with_missing_trees do |_root, source, dest, _absent|
        outcome = stock_push(source, dest, protocol,
          ["-a", "--delete-missing-args", "--force", "-i",
           "#{source}/a", "#{source}/gone", "#{source}/nope"])

        assert outcome[0].success?, "protocol #{protocol}: #{outcome[2]}"
        lines = outcome[1].lines.map(&.chomp)
        assert_includes lines, "*deleting   gone/inner/keep", "at protocol #{protocol}"
        assert_includes lines, "*deleting   gone/inner/", "at protocol #{protocol}"
        assert_includes lines, "*deleting   gone/", "at protocol #{protocol}"
        refute lines.any?(&.includes?("cf+++++++++")),
          "a missing argument was itemized as a creation at #{protocol}: #{lines}"
        refute lines.any?(&.includes?(".f..tpog")),
          "a missing argument was itemized as an update at #{protocol}: #{lines}"
        refute lines.any?(&.includes?("nope")),
          "an absent name the sink never had was reported at #{protocol}: #{lines}"
        refute File.exists?(File.join(dest, "gone"))
      end
    end
  end

  def test_issue_161_pull_force_itemizes_deletions_without_creations
    with_missing_trees do |_root, source, dest, _|
      transfer = Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_links: true, delete_missing_args: true,
        force_delete: true)
      report = IO::Memory.new
      receiver = pull_with_report(transfer, source, dest, 31, report,
        ["#{source}/a", "#{source}/gone", "#{source}/nope"])

      assert_equal 0_i64, receiver.errors
      assert_includes report.to_s, "*deleting   gone/inner/keep\n"
      assert_includes report.to_s, "*deleting   gone/inner/\n"
      assert_includes report.to_s, "*deleting   gone/\n"
      refute report.to_s.includes?("cf+++++++++")
      refute report.to_s.includes?("nope")
      refute File.exists?(File.join(dest, "gone"))
    end
  end

  def test_issue_161_pull_non_empty_directory_without_force_exits_cleanly
    with_missing_trees do |_root, source, dest, _|
      transfer = Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_links: true,
        delete_missing_args: true)
      report = IO::Memory.new
      receiver = pull_with_report(transfer, source, dest, 31, report,
        ["#{source}/a", "#{source}/gone"])

      assert_equal 0_i64, receiver.errors
      assert_includes report.to_s, "cannot delete non-empty directory: gone"
      assert_equal "keep\n", File.read(File.join(dest, "gone", "inner", "keep"))
    end
  end

  # --- helpers ------------------------------------------------------------

  private def temp_root(label : String) : String
    root = File.join(Dir.tempdir, "openrsync-issues-#{label}-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    root
  end

  private def with_delete_trees(&)
    root = temp_root("delete")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      {
        "a"          => "a\n",
        "sub/x"      => "x\n",
        "sub/deep/y" => "y\n",
      }.each do |name, content|
        path = File.join(source, name)
        Dir.mkdir_p(File.dirname(path))
        File.write(path, content)
      end
      {
        "a"              => "a\n",
        "extra"          => "extra\n",
        "sub/x"          => "x\n",
        "sub/extra"      => "sx\n",
        "sub/deep/y"     => "y\n",
        "sub/deep/extra" => "de\n",
      }.each do |name, content|
        path = File.join(dest, name)
        Dir.mkdir_p(File.dirname(path))
        File.write(path, content)
      end
      yield root, source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def with_dot_file_trees(&)
    root = temp_root("dot")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    list = File.join(root, "list")
    begin
      Dir.mkdir_p(source)
      File.write(File.join(source, "a"), "a\n")
      File.write(File.join(source, "other"), "other\n")
      Dir.mkdir_p(dest)
      File.write(list, "./a\n")
      old = Time.unix(1_600_000_000)
      File.utime(old, old, source)
      File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), dest)
      yield root, source, dest, list
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def with_missing_trees(&)
    root = temp_root("missing")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    absent = File.join(source, "nope")
    begin
      Dir.mkdir_p(source)
      File.write(File.join(source, "a"), "a\n")
      Dir.mkdir_p(File.join(dest, "gone", "inner"))
      File.write(File.join(dest, "gone", "inner", "keep"), "keep\n")
      yield root, source, dest, absent
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def source_mtime(source : String) : Int64
    File.info(source).modification_time.to_unix
  end

  private def tree_files(root : String) : Array(String)
    names = [] of String
    prefix = "#{root}/"
    Dir.glob("#{prefix}**/*", match: File::MatchOptions::DotFiles).each do |path|
      names << path[prefix.size..] unless File.directory?(path)
    end
    names.sort!
  end

  # A push this side sends with stock rsync receiving.
  private def push(options : Options, sources : Array(String), dest : String,
                   protocol : Int32, names : Array(FilesFrom::Name)? = nil,
                   chunked : Bool = false) : Sender
    argv = ServerArgs.build(options, :sender, sources: sources, sink: dest,
      protocol: protocol, inc_recurse: chunked)
    child = Transport::Child.new(argv)
    session = Session.new(Wire.new(child), local_version: protocol,
      inc_recurse_requested: chunked)
    session.wire.timeout = DEADLINE
    sender = begin
      Handshake.client(session)
      created = Sender.new(session, options, sources, Rules.new, names)
      created.run
      created
    ensure
      child.close_write rescue nil
    end
    stderr = (child.stderr.gets_to_end rescue "")
    status = child.wait(DEADLINE)
    assert_equal 0, status, "stock receiver exited #{status}: #{stderr}"
    assert_equal "", stderr
    sender
  end

  # A pull this side receives from a stock sender, with a captured `-i` report.
  private def pull_with_report(options : Options, source : String, dest : String,
                               protocol : Int32, report : IO,
                               sources : Array(String),
                               names : Array(FilesFrom::Name)? = nil) : Receiver
    argv = ServerArgs.build(options, :receiver, sources: sources, protocol: protocol)
    child = Transport::Child.new(argv)
    session = Session.new(Wire.new(child), local_version: protocol)
    session.wire.timeout = DEADLINE
    receiver = begin
      Handshake.client(session)
      created = Receiver.new(session, options, dest, Rules.new, names, sources: sources)
      created.itemize_io = report
      created.run
      created
    ensure
      child.close_write rescue nil
    end
    stderr = (child.stderr.gets_to_end rescue "")
    status = child.wait(DEADLINE)
    assert_equal 0, status, "stock sender exited #{status}: #{stderr}"
    assert_equal "", stderr
    receiver
  end

  private record StockOutcome, status : Process::Status, stdout : String, stderr : String

  # A stock rsync client pushing at this shard's server role, through the
  # stand-in for ssh and the server entry point this library ships.
  private def stock_push(source : String, dest : String, protocol : Int32,
                         flags : Array(String), chdir : String? = nil) : {Process::Status, String, String}
    argv = flags + ["--protocol=#{protocol}", "-e", stand_in,
                    "--rsync-path=#{server_binary}"] + [dest_arg(dest)]
    # The caller already includes its own source arguments in flags when it
    # needs special spellings; the common shape above has none, so callers pass
    # them all in `flags` after the options and this only appends the destination.
    outcome = stock_run(argv, chdir)
    {outcome.status, outcome.stdout, outcome.stderr}
  end

  # Rebuilds the full stock argv: options (and source arguments) end before the
  # destination, so `stock_push` above is used with the destination added here.
  private def dest_arg(dest : String) : String
    "host:#{dest}/"
  end

  # A stock rsync client pulling from this shard's server role.
  private def stock_pull(source : String, dest : String, protocol : Int32,
                         flags : Array(String), chdir : String? = nil,
                         source_path : String? = nil) : {Process::Status, String, String}
    argv = flags + ["--protocol=#{protocol}", "-e", stand_in,
                    "--rsync-path=#{server_binary}", "host:#{source_path || "#{source}/"}",
                    "#{dest}/"]
    outcome = stock_run(argv, chdir)
    {outcome.status, outcome.stdout, outcome.stderr}
  end

  private def stock_run(argv : Array(String), chdir : String? = nil) : StockOutcome
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    status = if chdir
               Process.run("rsync", argv, output: output, error: diagnostics, chdir: chdir)
             else
               Process.run("rsync", argv, output: output, error: diagnostics)
             end
    StockOutcome.new(status, output.to_s, diagnostics.to_s)
  end

  private def stand_in : String
    @@shell ||= begin
      path = File.join(Dir.tempdir, "openrsync-issues-stand-in-#{Random::Secure.hex(5)}")
      File.write(path, STAND_IN)
      File.chmod(path, 0o755)
      at_exit { File.delete(path) rescue nil }
      path
    end
  end

  private def server_binary : String
    @@server ||= begin
      root = File.join(Dir.tempdir, "openrsync-issues-bin-#{Random::Secure.hex(6)}")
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
  end
end
