require "./spec_helper"
require "file_utils"

# Regression specs for issues #155 and #157: an anchored dir-merge rule such as
# the one `-F` stands for (`: /.rsync-filter`) is accepted and applied per
# directory, while a sender treats a directory named like a per-directory rule
# file as holding no rules of its own. The delete scan keeps its documented
# refusal of a rule file that is not a regular file.
class DirMergeIssuesTest < Minitest::Test
  include OpenRsyncCrystalCore

  @root : String = ""

  def setup
    @root = File.join(Dir.tempdir, "openrsync-dirmerge-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(@root)
  end

  def teardown
    FileUtils.rm_rf(@root) unless @root.empty?
  end

  def test_a_received_anchored_dir_merge_rule_is_accepted_and_applied
    [29, 30, 31].each do |protocol|
      rules = read_rule(": /.rsync-filter", protocol)
      rule = rules.rules.first
      assert_equal RuleType::DirMerge, rule.type
      assert rule.anchored?
      assert_equal ".rsync-filter", rule.pattern
    end

    tree = File.join(@root, "tree")
    Dir.mkdir_p(File.join(tree, "sub"))
    File.write(File.join(tree, ".rsync-filter"), "- *.o\n")
    File.write(File.join(tree, "keep.c"), "c")
    File.write(File.join(tree, "drop.o"), "o")
    File.write(File.join(tree, "sub", ".rsync-filter"), "- *.tmp\n")
    File.write(File.join(tree, "sub", "keep.txt"), "k")
    File.write(File.join(tree, "sub", "drop.tmp"), "t")

    rules = read_rule(": /.rsync-filter", 31)
    rules.base = tree
    nodes = LocalTree.scan(["#{tree}/"], recursive: true, rules: rules)
    names = nodes.map(&.entry.name.rchop('/'))
    assert_includes names, "keep.c"
    assert_includes names, "sub/keep.txt"
    refute_includes names, "drop.o"
    refute_includes names, "sub/drop.tmp"
  end

  def test_an_anchored_dir_merge_rule_still_refuses_escaping_names
    ["dir-merge /../secret", "dir-merge /../../x", "dir-merge /a\0b"].each do |line|
      error = assert_raises(ProtocolError) { read_rule(line, 31) }
      assert_match "will not read", error.message.to_s, line.inspect
    end
  end

  def test_an_anchored_dir_merge_rule_round_trips_with_its_marker
    rules = Rules.new
    rules.add(": /.rsync-filter")
    bytes = IO::Memory.new
    rules.write(Wire.new(bytes), Side::Receiver, 31)

    received = Rules.new
    bytes.rewind
    received.read(Wire.new(bytes), 31)
    rule = received.rules.first
    assert_equal RuleType::DirMerge, rule.type
    assert rule.anchored?
    assert_equal ".rsync-filter", rule.pattern
  end

  def test_a_sender_treats_a_directory_filter_file_as_no_rules
    source = File.join(@root, "source")
    Dir.mkdir_p(File.join(source, "dm", ".hid"))
    File.write(File.join(source, "dm", ".hid", "content"), "- keep.txt\n")
    File.write(File.join(source, "dm", "keep.txt"), "keep\n")
    File.write(File.join(source, "dm", "other.txt"), "other\n")

    rules = Rules.new
    rules.add(":- .hid")
    rules.base = source
    nodes = LocalTree.scan(["#{source}/"], recursive: true, rules: rules)
    names = nodes.map(&.entry.name.rchop('/'))
    assert_includes names, "dm/keep.txt"
    assert_includes names, "dm/other.txt"
    assert_includes names, "dm/.hid"
  end

  def test_the_delete_scan_still_keeps_a_directory_whose_filter_file_is_a_directory
    sink = File.join(@root, "sink")
    Dir.mkdir_p(File.join(sink, "gone", ".hid"))
    File.write(File.join(sink, "gone", "z.o"), "z\n")
    File.write(File.join(sink, "gone", "w.txt"), "w\n")

    rules = Rules.new
    rules.add(":- .hid")
    options = Options.new(recursive: true, del: DeleteMode::Before)
    entries = [FileEntry.new(".", mode: FileEntry::FORMAT_DIR, top_level: true),
               FileEntry.new("keep.txt")]
    told = [] of String
    candidates = Delete.scan(sink, FileList.new(entries), rules, options,
      trouble: ->(_what : String, name : String, _error : Exception) { told << name; nil })
    assert_empty candidates
    assert_equal ["gone"], told
    assert File.file?(File.join(sink, "gone", "z.o"))
  end

  # A stock client's `-F` and `-FF` send `: /.rsync-filter` to the server on a
  # pull; both forms must finish and apply the source's per-directory rules.
  def test_a_stock_client_pull_with_f_finishes_and_applies_the_rule_file
    skip "rsync is not installed" unless Process.find_executable("rsync")
    [29, 31].each do |protocol|
      with_client_root do |root, program|
        source = File.join(root, "source")
        dest = File.join(root, "dest")
        Dir.mkdir_p(source)
        File.write(File.join(source, ".rsync-filter"), "- *.skip\n")
        File.write(File.join(source, "keep.txt"), "keep\n")
        File.write(File.join(source, "drop.skip"), "skip\n")

        ["-aF", "-aFF"].each do |flag|
          FileUtils.rm_rf(dest)
          Dir.mkdir_p(dest)
          run_stock([flag, "--protocol=#{protocol}", "-e", program,
                     "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

          assert_equal "keep\n", File.read(File.join(dest, "keep.txt")),
            "#{flag} pull at protocol #{protocol}"
          refute File.exists?(File.join(dest, "drop.skip")),
            "#{flag} pull at protocol #{protocol}"
          assert_equal flag == "-aFF", !File.exists?(File.join(dest, ".rsync-filter")),
            "#{flag} pull at protocol #{protocol}"
        end
      end
    end
  end

  # The push half: the stock client sender sends the same anchored directive and
  # `--delete` still succeeds at this port's receiving server.
  def test_a_stock_client_push_with_f_and_delete_finishes
    skip "rsync is not installed" unless Process.find_executable("rsync")
    [29, 31].each do |protocol|
      ["-aF", "-aFF"].each do |flag|
        with_client_root do |root, program|
          source = File.join(root, "source")
          dest = File.join(root, "dest")
          Dir.mkdir_p(source)
          Dir.mkdir_p(dest)
          File.write(File.join(source, ".rsync-filter"), "- *.skip\n")
          File.write(File.join(source, "keep.txt"), "keep\n")
          File.write(File.join(source, "drop.skip"), "skip\n")
          File.write(File.join(dest, "stale.txt"), "old\n")

          run_stock([flag, "--delete", "--protocol=#{protocol}", "-e", program,
                     "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

          assert_equal "keep\n", File.read(File.join(dest, "keep.txt")),
            "#{flag} push at protocol #{protocol}"
          refute File.exists?(File.join(dest, "drop.skip")),
            "#{flag} push at protocol #{protocol}"
          refute File.exists?(File.join(dest, "stale.txt")),
            "#{flag} push at protocol #{protocol}"
          assert_equal flag == "-aFF", !File.exists?(File.join(dest, ".rsync-filter")),
            "#{flag} push at protocol #{protocol}"
        end
      end
    end
  end

  # A pull from this port's server whose source has a directory named like its
  # per-directory rule file finishes and still transfers the tree.
  def test_a_stock_client_pull_with_a_directory_filter_file_finishes
    skip "rsync is not installed" unless Process.find_executable("rsync")
    [29, 31].each do |protocol|
      with_client_root do |root, program|
        source = File.join(root, "source")
        dest = File.join(root, "dest")
        Dir.mkdir_p(File.join(source, "dm", ".hid"))
        File.write(File.join(source, "dm", ".hid", "content"), "- keep.txt\n")
        File.write(File.join(source, "dm", "keep.txt"), "keep\n")
        Dir.mkdir_p(dest)

        run_stock(["-a", "--filter=:- .hid", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])

        assert_equal "keep\n", File.read(File.join(dest, "dm", "keep.txt")),
          "pull at protocol #{protocol}"
      end
    end
  end

  # A push by this port's client with the same directory named as its rule file
  # reaches a stock receiver instead of ending the sender.
  def test_a_client_push_with_a_directory_filter_file_finishes
    skip "rsync is not installed" unless Process.find_executable("rsync")
    [29, 31].each do |protocol|
      source = File.join(@root, "push-source-#{protocol}")
      dest = File.join(@root, "push-dest-#{protocol}")
      Dir.mkdir_p(File.join(source, "dm", ".hid"))
      File.write(File.join(source, "dm", ".hid", "content"), "- keep.txt\n")
      File.write(File.join(source, "dm", "keep.txt"), "keep\n")
      Dir.mkdir_p(dest)

      rules = Rules.new
      rules.add(":- .hid")
      options = Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_links: true)
      argv = ServerArgs.build(options, :sender, sink: dest, protocol: protocol)
      child = Transport::Child.new(argv)
      begin
        session = Session.new(Wire.new(child), local_version: protocol)
        Handshake.client(session)
        Sender.new(session, options, ["#{source}/"], rules).run
        child.close_write
        stderr = child.stderr.gets_to_end
        status = child.wait(30.seconds)
        assert_equal 0, status, "rsync exited #{status}: #{stderr}"
        assert_equal "", stderr
      ensure
        child.close_write rescue nil
        child.wait(2.seconds) rescue nil
      end

      assert_equal "keep\n", File.read(File.join(dest, "dm", "keep.txt")),
        "push at protocol #{protocol}"
    end
  end

  # Issue #198: a pull whose filter is a merge file below protocol 29. This
  # port's client reads the file in place and sends the rules it holds, as
  # stock's client does, so a stock sender at 27 and 28 runs the transfer and
  # leaves out what the file excludes.
  def test_a_client_pull_with_a_merge_file_runs_below_29
    skip "rsync is not installed" unless Process.find_executable("rsync")
    [27, 28, 29, 30].each do |protocol|
      source = File.join(@root, "merge-source-#{protocol}")
      dest = File.join(@root, "merge-dest-#{protocol}")
      rules_file = File.join(@root, "merge-rules-#{protocol}")
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "keep.txt"), "keep\n")
      File.write(File.join(source, "drop.skip"), "skip\n")
      File.write(rules_file, "- *.skip\n")

      rules = Rules.new
      rules.add(". #{rules_file}")
      options = Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_links: true)
      argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"],
        protocol: protocol, inc_recurse: false)
      child = Transport::Child.new(argv)
      begin
        session = Session.new(Wire.new(child), local_version: protocol)
        Handshake.client(session)
        Receiver.new(session, options, dest, rules, sources: ["#{source}/"]).run
        child.close_write
        stderr = child.stderr.gets_to_end
        status = child.wait(30.seconds)
        assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      ensure
        child.close_write rescue nil
        child.wait(2.seconds) rescue nil
      end

      assert_equal "keep\n", File.read(File.join(dest, "keep.txt")),
        "pull at protocol #{protocol}"
      refute File.exists?(File.join(dest, "drop.skip")),
        "pull at protocol #{protocol}"
    end
  end

  # Issue #198: a push whose per-directory rule the peer cannot read is refused
  # below protocol 29 even without a delete, as stock refuses it, before any
  # file moves.
  def test_a_client_push_with_a_dir_merge_is_refused_below_29
    skip "rsync is not installed" unless Process.find_executable("rsync")
    [27, 28].each do |protocol|
      source = File.join(@root, "dirmerge-source-#{protocol}")
      dest = File.join(@root, "dirmerge-dest-#{protocol}")
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "keep.txt"), "keep\n")

      rules = Rules.new
      rules.add(": .rules")
      options = Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_links: true)
      argv = ServerArgs.build(options, :sender, sink: dest, protocol: protocol)
      child = Transport::Child.new(argv)
      begin
        session = Session.new(Wire.new(child), local_version: protocol)
        Handshake.client(session)
        error = assert_raises(FilterError) do
          Sender.new(session, options, ["#{source}/"], rules).run
        end
        assert_match "protocol 29", error.message.to_s, "push at protocol #{protocol}"
      ensure
        child.close_write rescue nil
        child.wait(2.seconds) rescue nil
      end

      refute File.exists?(File.join(dest, "keep.txt")), "push at protocol #{protocol}"
    end
  end

  # Issue #198: stock's client refuses a `--filter=-C` given before `--protocol`
  # when it sends the list below 30, and runs the same push when the protocol
  # comes first or from 30 up. The caller reports that order (`cvs_before_protocol`).
  def test_a_client_push_with_a_cvs_filter_before_the_protocol_is_refused_below_30
    skip "rsync is not installed" unless Process.find_executable("rsync")
    [{27, true}, {28, true}, {29, true}, {30, true}, {27, false}].each do |protocol, before|
      label = "push at protocol #{protocol} (-C before --protocol: #{before})"
      source = File.join(@root, "cvs-source-#{protocol}-#{before}")
      dest = File.join(@root, "cvs-dest-#{protocol}-#{before}")
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "keep.txt"), "keep\n")
      File.write(File.join(source, "core"), "core\n")

      rules = Rules.new
      rules.add("-C")
      rules.cvs_before_protocol = before
      options = Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_links: true)
      argv = ServerArgs.build(options, :sender, sink: dest, protocol: protocol)
      child = Transport::Child.new(argv)
      begin
        session = Session.new(Wire.new(child), local_version: protocol)
        Handshake.client(session)
        sender = Sender.new(session, options, ["#{source}/"], rules)
        if before && protocol < 30
          error = assert_raises(FilterError) { sender.run }
          assert_match "protocol #{protocol}", error.message.to_s, label
        else
          sender.run
          child.close_write
          status = child.wait(30.seconds)
          assert_equal 0, status, label
          assert_equal "keep\n", File.read(File.join(dest, "keep.txt")), label
          refute File.exists?(File.join(dest, "core")), label
        end
      ensure
        child.close_write rescue nil
        child.wait(2.seconds) rescue nil
      end
    end
  end

  private def read_rule(line : String, protocol : Int32) : Rules
    io = IO::Memory.new
    wire = Wire.new(io)
    payload = line.to_slice
    wire.write_int(payload.size)
    wire.write_bytes(payload)
    wire.write_int(0)
    io.rewind

    rules = Rules.new
    rules.read(Wire.new(io), protocol)
    rules
  end

  private def with_client_root(&)
    root = File.join(@root, "client-#{Random::Secure.hex(4)}")
    Dir.mkdir_p(root)
    program = File.join(root, "stand-in")
    File.write(program, "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n")
    File.chmod(program, 0o755)
    yield root, program
  end

  private def run_stock(argv : Array(String)) : Nil
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    status = Process.run("rsync", argv, output: output, error: diagnostics)
    unless status.success?
      raise Error.new("rsync exited #{status.exit_code}: #{output}\n#{diagnostics}")
    end
    assert_equal "", diagnostics.to_s, "the client complained on stderr"
  end

  @@server : String?

  private def server_binary : String
    @@server ||= begin
      root = File.join(Dir.tempdir, "openrsync-dirmerge-server-#{Random::Secure.hex(6)}")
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
