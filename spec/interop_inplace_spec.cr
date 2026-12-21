require "./spec_helper"
require "file_utils"

# `--inplace` against a *stock rsync 3.5.0*, in both roles.
#
# What only a real transfer can show is the thing the option is for: the file
# that lands is the file that was there, so its inode survives the update, its
# old bytes are spent as the delta's basis, and a destination longer than the
# sender's copy loses its tail without ever being replaced. Every fixture is run
# through this side and through stock rsync on an identical copy, and the two
# sinks are compared name by name, byte by byte.
#
# A pull drives this shard's `Receiver` against a stock sender through
# `Transport::Child`; a push drives this shard's server (built from
# `spec/support/rsync_server.cr` and named to the client through
# `--rsync-path`) with a stock client and its own `--inplace`.
class InteropInplaceTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The stand-in runs as `<program> <host> <remote words...>`, so the host is
  # `$1` and the rest is the command a remote login shell would run.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # The stamp every fixture and every seeded sink file carries: old enough that
  # a transfer always sees a difference, and the same on both sides so the two
  # sinks are comparable.
  OLD = Time.unix(1_600_000_000)

  # A file big enough to span several literal runs, so a delta meets the framing
  # more than once per file.
  NESTED_TEXT = "nested line\n" * 5000

  # The two protocols the option is exercised at. Nothing about it changes
  # between them — it is not on the wire at all — but the request and answer
  # bookkeeping either side of it does.
  PROTOCOLS = [30, 31]

  # The sink names whose *type* survives the transfer, so the inode they had is
  # an inode the update had to keep. A name whose type changes — `hello.link`,
  # which the sink holds as a regular file and the source as a link — is not one
  # of them: the link that lands is a new file by definition.
  INODE_KEPT = ["hello.txt", "sub/nested.txt", "sub/mid.bin", "sub/deep/more.txt",
                "run.sh", "stale.txt"]

  @@server : String?
  @@stand_in : String?

  # The whole point of the option: a file that changes keeps the inode it had,
  # and the sink ends up exactly as stock rsync's own `--inplace` run leaves an
  # identical copy. A name the sink does not hold is created, a name whose
  # content and stamp already agree is not written at all, and a link takes the
  # place of the file that was there — all of it through the same code path.
  def test_a_pull_in_place_matches_stock_rsync_and_keeps_every_inode
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        before = inodes(dest)

        pull(options(inplace: true), source, dest, protocol)
        stock(source, reference, ["--inplace"])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        INODE_KEPT.each do |name|
          assert_equal before[name], FileIdentity.of(File.join(dest, name)),
            "#{name} was replaced instead of updated at protocol #{protocol}"
        end
        assert_equal "hello, world\n", File.read(File.join(dest, "hello.txt")),
          "the file that had to change was not updated"
        assert File.exists?(File.join(dest, "empty.txt")),
          "a name the sink did not hold was not created"
      end
    end
  end

  # The contrast that makes the assertion above mean something: the same
  # transfer without the option builds a temporary file and renames it into
  # place, so the inode the sink had is not the one it has afterwards.
  def test_a_pull_without_the_option_replaces_the_inode
    with_pair do |source, dest, _reference|
      before = FileIdentity.of(File.join(dest, "hello.txt"))

      pull(options, source, dest, 31)

      assert_equal "hello, world\n", File.read(File.join(dest, "hello.txt"))
      refute_equal before, FileIdentity.of(File.join(dest, "hello.txt")),
        "a rename into place kept the destination's inode"
    end
  end

  # An in-place update keeps the destination's inode, so a `-X` name the source
  # no longer carries has to be removed from that inode rather than outliving
  # the transfer, exactly as stock rsync does (issue 100).
  def test_a_pull_in_place_removes_a_stale_xattr_like_stock_rsync
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        spec_set_xattr(File.join(source, "hello.txt"), "user.kept", "kept")
        [dest, reference].each do |sink|
          spec_set_xattr(File.join(sink, "hello.txt"), "user.stale", "gone")
        end
        inode = FileIdentity.of(File.join(dest, "hello.txt"))

        pull(options(inplace: true, xattrs: true), source, dest, protocol)
        stock(source, reference, ["--inplace", "-X"])

        assert_equal inode, FileIdentity.of(File.join(dest, "hello.txt")),
          "the in-place write replaced the destination at protocol #{protocol}"
        assert_nil spec_xattr(File.join(dest, "hello.txt"), "user.stale"),
          "a stale attribute survived the in-place write at protocol #{protocol}"
        assert_equal "kept", spec_xattr_text(File.join(dest, "hello.txt"), "user.kept")
        assert_equal spec_xattr_text(File.join(reference, "hello.txt"), "user.kept"),
          spec_xattr_text(File.join(dest, "hello.txt"), "user.kept")
      end
    end
  end

  # A destination longer than the sender's copy is cut back to the sender's
  # size, in the inode it already lived in: an in-place write only ever writes
  # the bytes that arrive, so the tail has to go with `ftruncate`.
  def test_a_pull_in_place_truncates_a_longer_destination
    PROTOCOLS.each do |protocol|
      with_long_destination do |source, dest, reference|
        before = FileIdentity.of(File.join(dest, "long.txt"))

        pull(options(inplace: true), source, dest, protocol)
        stock(source, reference, ["--inplace"])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_equal before, FileIdentity.of(File.join(dest, "long.txt")),
          "the destination was replaced rather than truncated at protocol #{protocol}"
        assert_equal "short\n", File.read(File.join(dest, "long.txt"))
        assert_equal 6, File.info(File.join(dest, "long.txt")).size
      end
    end
  end

  # The destination's own bytes are the delta's basis, so a file that changed in
  # the middle travels as a delta rather than as a whole copy. The receiver's
  # own counter is where that is visible: nothing else would tell a delta over
  # the destination from a fresh file.
  def test_a_pull_in_place_moves_matched_data
    PROTOCOLS.each do |protocol|
      with_delta_pair do |source, dest|
        receiver = pull(options(inplace: true), source, dest, protocol)

        assert receiver.stats.matched > 0,
          "the sender matched nothing at protocol #{protocol}, so the destination " \
          "was not offered as the basis"
        assert receiver.stats.unmatched > 0,
          "the whole file matched, so nothing about the delta was exercised"
        assert_equal File.read(File.join(source, "big.bin")),
          File.read(File.join(dest, "big.bin"))
      end
    end
  end

  # A dry run changes nothing at all, in either mode and at every protocol: no
  # write, no truncation, no attribute, and the destination keeps the inode it
  # had.
  def test_a_dry_run_in_place_changes_nothing
    [DryRun::Full, DryRun::TransferOnly].each do |dry|
      (PROTOCOLS + [27]).each do |protocol|
        with_pair do |source, dest, _reference|
          before = tree(dest)
          before_inodes = inodes(dest)

          pull(options(inplace: true, dry_run: dry), source, dest, protocol)

          assert_equal before, tree(dest), "#{dry} at protocol #{protocol}"
          assert_equal before_inodes, inodes(dest), "#{dry} at protocol #{protocol}"
        end
      end
    end
  end

  # `--backup` beside `--inplace` keeps what it replaces: the destination is
  # copied aside before its first byte is written, which is the one ordering an
  # in-place write can have (the rename path copies last). The copy is also the
  # basis the matched blocks are read out of afterwards, which is stock rsync's
  # own rule.
  def test_a_pull_in_place_with_a_backup_keeps_what_it_replaces
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        before = FileIdentity.of(File.join(dest, "hello.txt"))

        pull(options(inplace: true, backup: true), source, dest, protocol)
        stock(source, reference, ["-b", "--inplace"])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_equal before, FileIdentity.of(File.join(dest, "hello.txt")),
          "the backup scheme replaced the destination at protocol #{protocol}"
        assert_equal "seeded hello, and then some\n",
          File.read(File.join(dest, "hello.txt~"))
        assert_equal OLD.to_unix, File.info(File.join(dest, "hello.txt~")).modification_time.to_unix
      end
    end
  end

  # `--temp-dir` is accepted beside `--inplace` and does nothing: an in-place
  # write has no temporary file to build. Stock rsync accepts the pair too, and
  # the sink has to end up the same either way.
  def test_a_temporary_directory_changes_nothing_beside_inplace
    with_pair do |source, dest, reference, root|
      temp = File.join(root, "scratch")
      Dir.mkdir_p(temp)
      before = inodes(dest)

      pull(options(inplace: true, temp_dir: temp), source, dest, 31)
      stock(source, reference, ["--inplace"])

      assert_equal tree(reference), tree(dest)
      INODE_KEPT.each do |name|
        assert_equal before[name], FileIdentity.of(File.join(dest, name)),
          "#{name} was replaced instead of updated"
      end
      assert_empty Dir.children(temp), "a temporary file was built for an in-place write"
    end
  end

  # The server role: a stock client pushes with `--inplace` on the command line
  # it builds for this side, and the files it sends are written into the ones
  # already there. The client's own sender is what reports the matched data,
  # which is how the spec sees that this side offered the destination as a
  # basis rather than starting from nothing.
  def test_a_stock_push_in_place_keeps_the_inodes_this_side_finds
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        before = inodes(dest)

        output = run_rsync(push_argv(source, dest,
          ["--inplace", "--stats", "--protocol=#{protocol}"]))
        stock(source, reference, ["--inplace"])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        INODE_KEPT.each do |name|
          assert_equal before[name], FileIdentity.of(File.join(dest, name)),
            "#{name} was replaced instead of updated at protocol #{protocol}"
        end
        assert matched_bytes(output) > 0,
          "the client's sender matched nothing at protocol #{protocol}"
      end
    end
  end

  # And the same transfer as a pull, where the client is the receiver: the flag
  # travels on the sender's command line as well, and this side's server sender
  # has to accept a word it never acts on.
  def test_a_stock_pull_with_inplace_is_accepted_by_this_sides_sender
    with_pair do |source, dest, reference|
      run_rsync(["-a", "--inplace", "--protocol=31", "-e", stand_in,
                 "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])
      stock(source, reference, ["--inplace"])

      assert_equal tree(reference), tree(dest)
    end
  end

  # A command line that pairs `--inplace` with `--partial-dir` is refused by
  # name, before the handshake: stock rsync refuses the same pair from its own
  # parser ("--inplace cannot be used with --partial-dir", exit 1), and a server
  # handed one over the connection has to answer the same way rather than start
  # a transfer it cannot run.
  def test_a_server_command_line_pairing_the_two_options_is_refused
    child = Transport::Child.new([server_binary, "--server", "--inplace",
                                  "--partial-dir=.parts", ".", "/tmp/openrsync-inplace/"])
    begin
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)

      assert_equal 1, status, "the server exited #{status}: #{stderr}"
      assert_includes stderr, "--inplace cannot be used with --partial-dir"
    ensure
      child.close
    end
  end

  private def options(inplace : Bool = false, backup : Bool = false,
                      temp_dir : String? = nil,
                      dry_run : DryRun = DryRun::Disabled,
                      xattrs : Bool = false) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, inplace: inplace, backup: backup, temp_dir: temp_dir,
      dry_run: dry_run, xattrs: xattrs)
  end

  # How long a transfer against a stock peer may take before the spec gives up
  # on it. Every run here is a few files, so a peer that is still talking after
  # this is a peer that stopped talking: the spec fails with the reason instead
  # of waiting for a byte that is never coming.
  TRANSFER_TIMEOUT = 2.minutes

  # A pull: this side's receiver against a stock rsync sender, over the same
  # seam a transport shard uses.
  private def pull(options : Options, source : String, dest : String,
                   protocol : Int32) : Receiver
    argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"],
      protocol: protocol)
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol)
      Handshake.client(session)
      receiver = Receiver.new(session, options, dest, sources: ["#{source}/"])
      perform(receiver, child)
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      assert_equal "", stderr
      receiver
    ensure
      # Every pipe the child was started with is closed here, success or not: a
      # write end left open inside this process would keep the next read waiting
      # for an end of stream that never comes.
      child.close
    end
  end

  # Runs the receiving side with a deadline. The peer is a real process, so a
  # transfer that never finishes is a wedged run and not a spec that should sit
  # there: the child is killed and the failure names what was being transferred.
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
  # as the pull that just ran.
  private def stock(source : String, dest : String, args : Array(String)) : Nil
    output = IO::Memory.new
    status = Process.run("rsync", ["-a", "--no-whole-file"] + args +
                                  ["#{source}/", "#{dest}/"],
      output: output, error: output)
    return if status.success?

    raise Error.new("the reference run exited #{status.exit_code}: #{output}")
  end

  # A stock client talking to this shard's server role.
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
    ["-a"] + words + ["-e", stand_in, "--rsync-path=#{server_binary}",
                      "#{source}/", "host:#{dest}/"]
  end

  # The stand-in for ssh: it hands the remote words to a shell the way ssh does,
  # so the client's command line reaches the server as one string.
  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-inplace-prog-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      path = File.join(root, "stand-in")
      File.write(path, STAND_IN)
      File.chmod(path, 0o755)
      at_exit { FileUtils.rm_rf(root) }
      path
    end
  end

  # The program a stock client runs as its peer, built once per suite from this
  # shard's own source, so what it exercises is the server role and not a second
  # implementation of one.
  private def server_binary : String
    @@server ||= build_server
  end

  # The build takes the compile lock every other compiler here takes, but only
  # when the lock is free: a suite started under `flock` would otherwise wait for
  # the process that spawned it.
  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-inplace-server-#{Random::Secure.hex(6)}")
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

  # A source tree and two identical sinks: one this side writes, one the
  # reference run writes. Every sink file the source also holds is one the
  # transfer has to update in place, so its inode is what the spec watches.
  private def with_pair(&)
    root = File.join(Dir.tempdir, "openrsync-inplace-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      build_source(source)
      seed(dest)
      seed(reference)
      yield source, dest, reference, root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def build_source(root : String) : Nil
    {
      "hello.txt"         => "hello, world\n",
      "empty.txt"         => "",
      "sub/nested.txt"    => NESTED_TEXT,
      "sub/mid.bin"       => mid_source_text,
      "sub/deep/more.txt" => "unchanged\n",
      "run.sh"            => "#!/bin/sh\necho hi\n",
    }.each do |name, content|
      path = File.join(root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
      File.utime(OLD, OLD, path)
    end
    File.chmod(File.join(root, "run.sh"), 0o755)
    File.symlink("hello.txt", File.join(root, "hello.link"))

    ["", "sub", "sub/deep"].each { |dir| File.utime(OLD, OLD, File.join(root, dir)) }
  end

  # The sink both runs start from: a changed file, an unchanged one, a mode-only
  # change, a file where the source has a link, and a name the source does not
  # send at all.
  private def seed(root : String) : Nil
    {
      "hello.txt"         => "seeded hello, and then some\n",
      "sub/nested.txt"    => "seeded nested\n",
      "sub/mid.bin"       => mid_sink_text,
      "sub/deep/more.txt" => "unchanged\n",
      "run.sh"            => "#!/bin/sh\necho hi\n",
      "hello.link"        => "seeded link\n",
      "stale.txt"         => "seeded stale\n",
    }.each do |name, content|
      path = File.join(root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
      File.utime(OLD, OLD, path)
    end
    File.chmod(File.join(root, "run.sh"), 0o644)
    ["", "sub", "sub/deep"].each { |dir| File.utime(OLD, OLD, File.join(root, dir)) }
  end

  # A source of one short file and two sinks holding a much longer copy of it,
  # which is the shape an in-place update has to truncate.
  private def with_long_destination(&)
    root = File.join(Dir.tempdir, "openrsync-inplace-long-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      Dir.mkdir_p(source)
      File.write(File.join(source, "long.txt"), "short\n")
      File.utime(OLD, OLD, File.join(source, "long.txt"))
      [dest, reference].each do |sink|
        Dir.mkdir_p(sink)
        File.write(File.join(sink, "long.txt"), "a much longer copy\n" * 20)
        File.utime(OLD, OLD, File.join(sink, "long.txt"))
      end
      yield source, dest, reference
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A source with one large file and a sink whose copy of it differs in one
  # place, so the delta has both matched and literal data to move.
  private def with_delta_pair(&)
    root = File.join(Dir.tempdir, "openrsync-inplace-delta-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      content = delta_text
      File.write(File.join(source, "big.bin"), content)
      File.utime(OLD, OLD, File.join(source, "big.bin"))

      seeded = content[0, 400_000] + ("x" * 1_200) + content[401_000..]
      File.write(File.join(dest, "big.bin"), seeded)
      File.utime(OLD, OLD, File.join(dest, "big.bin"))
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The file both runs have to change in the middle, and the sink's copy of it:
  # the source's bytes with a short insertion, so the two differ in size (which
  # is what makes the quick check ask for a transfer) and the block matcher
  # still finds the rest of the file in the copy the sink holds.
  private def mid_source_text : String
    delta_text[0, 200_000]
  end

  private def mid_sink_text : String
    text = mid_source_text
    text[0, 100_000] + ("y" * 200) + text[100_000..]
  end

  # A megabyte with no long run of one byte in it, so a delta over it has blocks
  # of real content to match rather than a hole.
  private def delta_text : String
    line = "0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmn\n"
    String.build(1_048_576) do |io|
      while io.bytesize < 1_048_576
        io << line
      end
    end[0, 1_048_576]
  end

  # Every regular file's device and inode under a directory, by name.
  private def inodes(root : String) : Hash(String, {Int64, Int64})
    entries = {} of String => {Int64, Int64}
    prefix = root.ends_with?("/") ? root : "#{root}/"

    Dir.glob("#{prefix}**/*").sort!.each do |path|
      next unless File.file?(path) || File.symlink?(path)

      entries[path[prefix.size..]] = FileIdentity.of(path)
    end
    entries
  end

  # Paths, contents, symlink targets, permission bits and file times, which only
  # match when both sides kept them. A directory's stamp is left out on purpose:
  # the two runs are seconds apart, and nothing here is about it.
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

  private def matched_bytes(output : String) : Int64
    matched = output.match(/Matched data: ([\d,]+) bytes/)
    return 0_i64 unless matched

    matched[1].gsub(",", "").to_i64
  end
end
