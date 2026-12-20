require "./spec_helper"
require "file_utils"

# `--temp-dir`, `--partial` and `--partial-dir` against stock rsync 3.5.0, in
# both roles.
#
# Three things are pinned here that a unit spec cannot show: that a received
# file is really built inside the directory `--temp-dir` names and never beside
# its target, that an interrupted transfer leaves its partial copy where
# `--partial-dir` says and that the *next* run resumes from it, and that a
# server receiver reads both options off the client's command line and honours
# them. The derivations those options feed are in temp_partial_spec.
class InteropTempDirTest < Minitest::Test
  # Bytes a stock sender writes per literal run, and enough of a file that a
  # throttled transfer gives a watcher time to see the scratch copy.
  BIG_SIZE = 1_048_576

  # How much of `big.bin` the aborting peer manages to deliver before it hangs
  # up. Big enough that the blocks the next run matches are many, small enough
  # that the copy stays a fraction of the file.
  PARTIAL_BYTES = 65_536

  # Bytes per second the fixture transfer is paced at, in the unit rsync puts on
  # a command line. A mebibyte at half a mebibyte per second is long enough for
  # a watcher fiber to see the file being built and short enough to keep the
  # suite quick.
  BW_LIMIT = 512 * 1024_i64

  # The protocols both directories are exercised at: below 30 nothing about
  # them changes, and above 31 nothing does either.
  PROTOCOLS = [30, 31]

  # A stock client reaches this shard the way it reaches a real peer, through
  # `--rsync-path` and a stand-in for ssh that joins the remote words and hands
  # them to a shell. `spec/support/rsync_server.cr` is this library's own server
  # entry point, so what the client talks to is the code under test.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  @@server : String?

  # A pull builds each file in the directory `--temp-dir` names and moves it
  # into place from there, so nothing is ever created beside the target. The
  # watcher is what makes that an observation rather than a hope: the transfer
  # is paced, so both directories are listed many times while the file is in
  # flight.
  def test_a_pull_builds_its_file_in_the_temporary_directory
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, temp|
        options = pull_options(temp_dir: temp, bwlimit: BW_LIMIT)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{source}/"], protocol: protocol)

        seen = watch(dest, temp) do
          run_client(argv, protocol) do |session|
            OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"]).run
          end
        end

        assert seen[0].any?(&.includes?(".openrsync.")),
          "the scratch copy was never seen in #{temp}: #{seen[1].to_a}"
        assert_empty seen[1].select(&.includes?(".openrsync.")),
          "a scratch copy was built in the sink at protocol #{protocol}"
        assert_same_tree source, dest
        assert_empty Dir.children(temp), "the temporary directory was left with a file in it"
      end
    end
  end

  # `--temp-dir` is only usable within one filesystem, because the rename into
  # place cannot cross two. Stock rsync copies the file in that case; this port
  # refuses with a reason, and the sink is left as it was.
  def test_a_temporary_directory_on_another_filesystem_is_refused
    source_root = File.join(Dir.tempdir, "openrsync-interop-tmp-#{Random::Secure.hex(6)}")
    other = File.join("/dev/shm", "openrsync-temp-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(source_root)
    begin
      unless Dir.exists?("/dev/shm")
        skip "no second filesystem to build a temporary directory on"
      end

      Dir.mkdir_p(other)
      source = File.join(source_root, "source")
      dest = File.join(source_root, "dest")
      build_fixture(source)
      Dir.mkdir_p(dest)

      if OpenRsyncCrystalCore::FileIdentity.of(other).first ==
           OpenRsyncCrystalCore::FileIdentity.of(dest).first
        skip "/dev/shm and #{Dir.tempdir} are the same filesystem here"
      end

      options = pull_options(temp_dir: other)
      argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
        sources: ["#{source}/"], protocol: 31)

      error = assert_raises(OpenRsyncCrystalCore::Error) do
        run_client(argv, 31) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"]).run
        end
      end
      assert_includes error.message.to_s, "across filesystems"
      assert_includes error.message.to_s, "--temp-dir"
      refute File.exists?(File.join(dest, "big.bin")),
        "a copy was left in the sink by a transfer that could not finish"
    ensure
      FileUtils.rm_rf(source_root)
      FileUtils.rm_rf(other)
    end
  end

  # The partial copy of an interrupted file goes into `--partial-dir`, and the
  # next run offers it to the sender as the basis of a delta, which is what
  # makes a resume a resume rather than a second whole file.
  def test_an_interrupted_pull_keeps_its_partial_copy_where_the_next_run_finds_it
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, _temp|
        options = pull_options(partial_dir: ".partials")

        aborted = abort_pull(options, dest, source, protocol)
        assert aborted.is_a?(IO::EOFError),
          "the stub peer did not end the stream: #{aborted.inspect}"

        partial = File.join(dest, ".partials", "big.bin")
        assert File.file?(partial), "no partial copy in the partial directory"
        assert_equal PARTIAL_BYTES, File.info(partial).size,
          "the partial copy does not hold what the peer got through"
        refute File.exists?(File.join(dest, "big.bin")),
          "the partial copy was left at the destination's own name"

        matched = pull_from_stock(source, dest, options, protocol)

        assert matched > 0,
          "the sender matched nothing, so the partial copy was not offered as a basis"
        assert_same_tree source, dest
        refute File.exists?(partial), "the partial copy outlived the transfer that used it"
        refute Dir.exists?(File.join(dest, ".partials")),
          "a partial directory this side made was left behind"
      end
    end
  end

  # `--partial` alone keeps the half file at the destination's own name, and the
  # next run resumes from that instead.
  def test_an_interrupted_pull_with_partial_alone_keeps_the_file_in_place
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, _temp|
        options = pull_options(partial: true)

        abort_pull(options, dest, source, protocol)

        target = File.join(dest, "big.bin")
        assert File.file?(target), "the half file was not kept at the destination"
        assert_equal PARTIAL_BYTES, File.info(target).size

        matched = pull_from_stock(source, dest, options, protocol)

        assert matched > 0,
          "the sender matched nothing, so the destination's half file was not a basis"
        assert_same_tree source, dest
      end
    end
  end

  # Without either option an interrupted transfer keeps nothing, which is rsync's
  # default and the behaviour `--partial` and `--partial-dir` exist to change.
  def test_an_interrupted_pull_without_the_options_keeps_nothing
    with_trees do |source, dest, _temp|
      abort_pull(pull_options, dest, source, 31)

      assert_empty Dir.children(dest), "a transfer that kept nothing left a file behind"
    end
  end

  # The server role: a stock client pushes with `--temp-dir` on the command line
  # it builds, and this side builds the received file there.
  def test_a_push_from_a_stock_client_builds_in_the_temporary_directory
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, temp|
        argv = ["-a", "--bwlimit=#{BW_LIMIT // 1024}", "--temp-dir=#{temp}",
                "--protocol=#{protocol}", "-e", stand_in,
                "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"]

        seen = watch(dest, temp) { run_rsync(argv) }

        assert seen[0].any?(&.includes?(".openrsync.")),
          "the server receiver did not build anything in #{temp}: #{seen[1].to_a}"
        assert_empty seen[1].select(&.includes?(".openrsync.")),
          "the server receiver built a scratch copy in the sink"
        assert_same_tree source, dest
        assert_empty Dir.children(temp)
      end
    end
  end

  # The same for `--partial-dir`, through the one assertion that proves the
  # server did more than accept the flag: the copy it finds there is offered to
  # the client's sender as a basis, and the client says how much it matched.
  def test_a_push_from_a_stock_client_resumes_from_the_partial_directory
    with_trees do |source, dest, _temp|
      FileUtils.mkdir_p(File.join(dest, ".partials"))
      File.write(File.join(dest, ".partials", "big.bin"),
        File.read(File.join(source, "big.bin"))[0, PARTIAL_BYTES])

      output = run_rsync(["-a", "--partial-dir=.partials", "--stats",
                          "--protocol=31", "-e", stand_in,
                          "--rsync-path=#{server_binary}",
                          "#{source}/", "host:#{dest}/"])

      assert matched_bytes(output) > 0,
        "the client's sender matched nothing, so the server did not use the partial copy"
      assert_same_tree source, dest
      refute File.exists?(File.join(dest, ".partials", "big.bin")),
        "the partial copy outlived the transfer that used it"
      refute Dir.exists?(File.join(dest, ".partials"))
    end
  end

  # A pull with stock rsync as the sender, answered by this side's receiver.
  # The bytes the receiver took out of the local copy are what the caller reads
  # to tell a resumed transfer from a whole one.
  private def pull_from_stock(source : String, dest : String,
                              options : OpenRsyncCrystalCore::Options,
                              protocol : Int32) : Int64
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["#{source}/"], protocol: protocol)
    matched = 0_i64
    run_client(argv, protocol) do |session|
      receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"])
      receiver.run
      matched = receiver.stats.matched
    end
    matched
  end

  # One pull of a single file from a peer that answers with part of it and then
  # hangs up, which is what a transfer cut short looks like from here. The
  # exception is returned rather than raised: what it left behind is the point.
  private def abort_pull(options : OpenRsyncCrystalCore::Options, dest : String,
                         source : String, protocol : Int32) : Exception?
    seed = 0x1234_5678
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)),
      local_version: protocol)
    session.negotiate(protocol, seed)

    entry = OpenRsyncCrystalCore::FileEntry.new("big.bin",
      size: BIG_SIZE.to_i64, mtime: 1_700_000_000_u32, mode: 0o100644_u32)
    flist = options.flist_options(protocol, protocol >= 31, false)
    content = File.read(File.join(source, "big.bin"))[0, PARTIAL_BYTES].to_slice
    peer = HalfSender.new(OpenRsyncCrystalCore::Wire.new(
      SpecDuplex.new(peer_in, peer_out)), entry, flist, protocol, content, peer_out)

    done = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        peer.run
      rescue error
        exception = error
      end
      done.send(exception)
    end

    receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: nil)
    raised = nil
    begin
      receiver.run
    rescue error
      raised = error
    end
    done.receive
    raised
  end

  # The sending half of one file, cut short: the list, the request, the ack it
  # was asked to echo, then the literals it got through, and then the stream
  # ends where the next token would have been.
  #
  # Each literal is a whole one - the receiver reads a literal run in one piece
  # before it writes a byte of it - so what reaches the file is exactly the
  # bytes of the runs written here, which is what makes the partial copy's
  # length assertable.
  private class HalfSender
    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entry : OpenRsyncCrystalCore::FileEntry,
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @protocol : Int32, @content : Bytes, @output : IO)
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new([@entry]).write(@wire, @options)

      index = @wire.read_ndx(@protocol)
      raise "the file was not asked for" unless index == 0
      # Both protocols this spec runs at carry a change-flag word after the
      # index.
      @wire.read_short
      # The basis this side offered, which is nothing: the sink is empty on the
      # first run.
      @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE)

      @wire.write_ndx(0, @protocol)
      @wire.write_short(OpenRsyncCrystalCore::Receiver::ITEM_TRANSFER)
      @wire.write_bytes(OpenRsyncCrystalCore::BlkSet.new(0, 0, 0, 0).ack_bytes)

      offset = 0
      while offset < @content.size
        piece = Math.min(OpenRsyncCrystalCore::Sender::MAX_LITERAL,
          @content.size - offset)
        @wire.write_int(piece)
        @wire.write_bytes(@content[offset, piece])
        offset += piece
      end
      @wire.flush
      # No token terminator and no digest: the stream simply ends, which is the
      # abort.
      @output.close
    end
  end

  # Lists both directories while the block runs, so a spec can say what the
  # receiving side built and where. Each listing is the entries of that
  # directory by name, which is all a scratch copy is recognised by.
  private def watch(dest : String, temp : String, &) : Tuple(Array(String), Array(String))
    in_temp = Set(String).new
    in_dest = Set(String).new
    watching = true
    finished = Channel(Nil).new(1)
    spawn do
      while watching
        entries(temp).each { |name| in_temp << name }
        entries(dest).each { |name| in_dest << name }
        entries(File.join(dest, "sub")).each { |name| in_dest << name }
        Fiber.yield
      end
      finished.send(nil)
    end

    begin
      yield
    ensure
      watching = false
      finished.receive
    end

    {in_temp.to_a, in_dest.to_a}
  end

  # A directory's entry names. A directory that is not there yet - the sink of a
  # transfer that has not created it - reads as empty rather than ending the
  # watch.
  private def entries(dir : String) : Array(String)
    Dir.children(dir)
  rescue File::Error
    [] of String
  end

  private def run_client(argv : Array(String),
                         protocol : Int32 = OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL,
                         &) : Nil
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol)
    OpenRsyncCrystalCore::Handshake.client(session)
    yield session
    child.close_write
    # Read the peer's diagnostics to EOF first: it closes them as it exits, and
    # waiting first would close the stream under us.
    stderr = child.stderr.gets_to_end
    status = child.wait(30.seconds)
    assert_equal 0, status, "rsync exited #{status}: #{stderr}"
    assert_equal "", stderr
  end

  # The options a receiving spec runs with: what `-a` asks for, and the two
  # directories under test.
  private def pull_options(partial : Bool = false, partial_dir : String? = nil,
                           temp_dir : String? = nil, bwlimit : Int64 = 0_i64)
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, preserve_links: true, partial: partial,
      partial_dir: partial_dir, temp_dir: temp_dir, bwlimit: bwlimit)
  end

  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-interop-tempdir-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    temp = File.join(root, "scratch")
    begin
      build_fixture(source)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(temp)
      yield source, dest, temp
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def build_fixture(root : String) : Nil
    {
      "hello.txt"         => "hello\n",
      "empty.txt"         => "",
      "sub/nested.txt"    => "nested line\n" * 5000,
      "sub/deep/more.txt" => "deeper\n" * 400,
      "big.bin"           => big_text,
    }.each do |name, content|
      path = File.join(root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
    end
    File.symlink("hello.txt", File.join(root, "hello.link"))

    old = Time.unix(1_600_000_000)
    %w[. sub sub/deep].each { |dir| File.utime(old, old, File.join(root, dir)) }
  end

  # A file with no long run of one byte in it, so a delta over it has blocks of
  # real content to match rather than a hole.
  private def big_text : String
    line = "0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmn\n"
    String.build(BIG_SIZE) do |io|
      while io.bytesize < BIG_SIZE
        io << line
      end
    end[0, BIG_SIZE]
  end

  private def assert_same_tree(expected : String, actual : String) : Nil
    assert_equal tree(expected), tree(actual)
  end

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

  # --- the server role's harness -------------------------------------------------

  private def stand_in : String
    root = File.join(Dir.tempdir, "openrsync-tempdir-standin-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    program = File.join(root, "stand-in")
    File.write(program, STAND_IN)
    File.chmod(program, 0o755)
    at_exit { FileUtils.rm_rf(root) }
    program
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

  private def matched_bytes(output : String) : Int64
    matched = output.match(/Matched data: ([\d,]+) bytes/)
    return 0_i64 unless matched

    matched[1].gsub(",", "").to_i64
  end
end
