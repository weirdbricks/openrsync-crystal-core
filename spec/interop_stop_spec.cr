require "./spec_helper"
require "file_utils"

# A run that is asked to stop, against stock rsync 3.5.0.
#
# Stock's server answers SIGHUP, SIGTERM and SIGINT in the middle of a file by
# cleaning up (its temporary file is removed, or kept as the partial file under
# `--partial`, `--partial-dir` and `--delay-updates`), telling the client why
# and exiting with status 20. The library installs no handler of its own, so
# `spec/support/rsync_server.cr` traps the three signals and calls
# `Server#stop`, and these specs send the signals to the real program and to
# stock's server in the same scenario and compare what is left.
#
# None of it waits on a clock. The signal goes out when a file of the
# transfer has reached a size, which the throttled client cannot reach before
# the poll sees it, and the transfer is too slow to finish before then.
class InteropStopTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The file the signal lands in the middle of, and how much of it must be on
  # disk first. The client paces the transfer, so the file is far from done
  # when the threshold is crossed, however slowly this process is scheduled.
  BIG_SIZE  = 4_000_000
  THRESHOLD =   256_000
  BW_LIMIT  =      1000 # KiB per second, rsync's unit
  SIGNALS   = [Signal::HUP, Signal::TERM, Signal::INT]
  SCENARIOS = [
    {"no option", [] of String},
    {"--partial", ["--partial"]},
    {"--partial-dir", ["--partial-dir=.pd"]},
    {"--inplace", ["--inplace"]},
    {"--delay-updates", ["--delay-updates"]},
    {"--temp-dir", ["--temp-dir=TEMP"]},
    {"--partial --temp-dir", ["--partial", "--temp-dir=TEMP"]},
  ]

  @@server : String?

  # What is left in the destination and its scratch directory once a run was
  # stopped, with the statuses both ends ended with.
  record Outcome, client : Int32, server : Int32, shape : Array(String),
    partials : Array(String)

  def test_a_stopped_server_leaves_what_stock_leaves
    SIGNALS.each do |signal|
      SCENARIOS.each do |label, options|
        stock = push("/usr/bin/rsync", signal, options)
        port = push(server_binary, signal, options)

        assert_equal 20, stock.server, "stock server status, #{label}, #{signal}"
        assert_equal 20, port.server, "server status, #{label}, #{signal}"
        assert_equal stock.client, port.client, "client status, #{label}, #{signal}"
        assert_equal stock.shape, port.shape, "what is left, #{label}, #{signal}"
        assert_equal stock.partials, port.partials, "partial files, #{label}, #{signal}"
      end
    end
  end

  # A client that is killed leaves the server with a pipe nobody reads, which
  # must not end the server on the spot: it cleans up and ends with stock's 12.
  def test_a_server_whose_client_was_killed_leaves_what_stock_leaves
    SCENARIOS.each do |label, options|
      stock = push("/usr/bin/rsync", Signal::KILL, options, at_client: true)
      port = push(server_binary, Signal::KILL, options, at_client: true)

      assert_equal 12, stock.server, "stock server status, #{label}"
      assert_equal 12, port.server, "server status, #{label}"
      assert_equal stock.shape, port.shape, "what is left, #{label}"
      assert_equal stock.partials, port.partials, "partial files, #{label}"
    end
  end

  # The same signals to the same program, many times: a stop that is lost or
  # that leaves a file behind in one run in twenty is a failure, not luck.
  def test_a_stopped_server_never_leaves_its_temporary_file
    7.times do |round|
      SIGNALS.each do |signal|
        outcome = push(server_binary, signal, ["--partial"])
        assert_equal 20, outcome.server, "round #{round}, #{signal}"
        refute outcome.shape.any?(&.includes?(".openrsync.")),
          "round #{round}, #{signal} left #{outcome.shape}"
        assert_equal ["big.bin partial"], outcome.partials
      end
    end
  end

  # A pulling client is stopped by the same call on its session, and ends the
  # way stock's client ends on SIGINT: its temporary file goes, or becomes the
  # partial copy.
  def test_a_stopped_pulling_client_leaves_what_stock_leaves
    [{"no option", [] of String}, {"--partial", ["--partial"]},
     {"--partial-dir", ["--partial-dir=.pd"]}].each do |label, options|
      stock = pull_with_stock(options)
      ours = pull_with_library(options)

      assert_equal stock.shape, ours.shape, "what is left, #{label}"
      assert_equal stock.partials, ours.partials, "partial files, #{label}"
    end
  end

  def test_stop_before_the_run_ends_it_at_once
    with_root do |root|
      server = server_on(root)
      server.stop
      server.stop
      assert_equal 20, finished_within(server)
      server.stop
    end
  end

  # A server blocked reading its peer is woken, and says why it stopped.
  def test_stop_wakes_a_server_blocked_reading
    with_root do |root|
      input_read, input_write = IO.pipe
      output_read, output_write = IO.pipe
      server = Server.new(["--server", "-logDtpr", ".", File.join(root, "dst")],
        input_read, output_write, IO::Memory.new)
      done = Channel(Int32).new(1)
      spawn { done.send(server.run) }

      # The client speaks first; the server answers with its own version, and
      # once that is read it has begun the handshake and is waiting for more.
      input_write.write_bytes(27, IO::ByteFormat::LittleEndian)
      input_write.flush
      output_read.read_bytes(Int32, IO::ByteFormat::LittleEndian)
      server.stop
      server.stop
      assert_equal 20, receive_within(done)
      server.stop
      assert_equal 20, server.status
    end
  end

  # A write that cannot finish (the peer reads nothing) is woken as well.
  def test_stop_wakes_a_write_that_is_blocked
    reader, writer = IO.pipe
    wire = Wire.new(writer)
    started = Channel(Nil).new(1)
    failed = Channel(Exception?).new(1)
    spawn do
      chunk = Bytes.new(65_536)
      started.send(nil)
      loop do
        wire.write_bytes(chunk)
        wire.flush
      end
    rescue error
      failed.send(error)
    end
    started.receive
    wire.stop
    wire.stop
    assert_instance_of Stopped, receive_within(failed)
    reader.close
  end

  def test_a_stopped_wire_refuses_every_read_and_write
    wire = Wire.new(IO::Memory.new)
    refute wire.stopped?
    wire.stop
    wire.stop
    assert wire.stopped?
    assert_raises(Stopped) { wire.read_int }
    assert_raises(Stopped) { wire.write_int(1) }
    assert_raises(Stopped) { wire.check_stopped! }
  end

  def test_a_list_of_removals_stops_between_names
    with_root do |root|
      names = %w[a b c d]
      candidates = names.map do |name|
        path = File.join(root, name)
        File.write(path, name)
        Delete::Candidate.new(name, path, false)
      end
      calls = 0
      interrupt = -> do
        calls += 1
        raise Stopped.new("stop") if calls == 3
      end

      assert_raises(Stopped) do
        Delete.apply(candidates, Options.new, interrupt: interrupt)
      end
      assert_equal %w[c d], Dir.children(root).sort - ["source"]
    end
  end

  # --- machinery ------------------------------------------------------------

  private def server_on(root : String) : Server
    input_read, _input_write = IO.pipe
    _output_read, output_write = IO.pipe
    Server.new(["--server", "-logDtpr", ".", File.join(root, "dst")],
      input_read, output_write, IO::Memory.new)
  end

  private def finished_within(server : Server) : Int32
    done = Channel(Int32).new(1)
    spawn { done.send(server.run) }
    receive_within(done)
  end

  private def receive_within(channel : Channel(T)) : T forall T
    select
    when value = channel.receive
      value
    when timeout(60.seconds)
      raise "the stopped run did not end"
    end
  end

  # Pushes the fixture to `server` (a program that takes `--server`) through a
  # stock client, signals the server once the big file has reached THRESHOLD
  # bytes (or the client itself, *at_client*), and reports what the destination
  # held afterwards.
  private def push(server : String, signal : Signal, options : Array(String),
                   at_client : Bool = false) : Outcome
    with_root do |root|
      work = File.join(root, "work")
      Dir.mkdir_p(work)
      wrapper = write_wrapper(root)
      stand_in = File.join(root, "ssh")
      File.write(stand_in, "#!/bin/sh\nshift\nexec /bin/sh -c \"$*\"\n")
      File.chmod(stand_in, 0o755)
      temp = File.join(root, "scratch")
      Dir.mkdir_p(temp)

      argv = ["-a", "--bwlimit=#{BW_LIMIT}"] +
             options.map(&.sub("TEMP", temp)) +
             ["-e", stand_in, "--rsync-path", wrapper,
              "#{File.join(root, "source")}/", "host:#{File.join(root, "dst")}/"]
      client = Process.new("rsync", argv,
        env: {"REAL" => server, "WDIR" => work}, output: Process::Redirect::Close,
        error: Process::Redirect::Close)
      finished = Channel(Process::Status).new(1)
      ended = false
      spawn do
        status = client.wait
        ended = true
        finished.send(status)
      end

      begin
        pid_file = File.join(work, "pid")
        wait_until("the server never started", -> { ended }) { File.exists?(pid_file) && !File.read(pid_file).strip.empty? }
        wait_until("no file reached #{THRESHOLD} bytes", -> { ended }) do
          growing?(root, THRESHOLD)
        end
        Process.signal(signal, at_client ? client.pid : File.read(pid_file).strip.to_i64)
        status = receive_within(finished)
        server_status = nil
        wait_until("the server never reported a status", -> { false }) do
          status_file = File.join(work, "status")
          server_status = File.exists?(status_file) ? File.read(status_file).strip.presence : nil
          !server_status.nil?
        end
        outcome(root, at_client ? -1 : status.exit_code, server_status.to_s.to_i)
      ensure
        client.terminate rescue nil
      end
    end
  end

  private def write_wrapper(root : String) : String
    wrapper = File.join(root, "wrap.sh")
    # The server runs as a child of this script so that its own status can be
    # read, and keeps this script's stdin: a background job otherwise gets
    # /dev/null.
    File.write(wrapper, <<-SH)
      #!/bin/sh
      exec 3<&0
      "$REAL" "$@" <&3 &
      echo $! > "$WDIR/pid.tmp"
      mv "$WDIR/pid.tmp" "$WDIR/pid"
      wait $!
      echo $? > "$WDIR/status.tmp"
      mv "$WDIR/status.tmp" "$WDIR/status"
      SH
    File.chmod(wrapper, 0o755)
    wrapper
  end

  # Whether a transfer is under way: some file in the destination or the
  # scratch directory belonging to the big file has THRESHOLD bytes or more.
  private def growing?(root : String, size : Int32) : Bool
    {"dst", "scratch"}.any? do |dir|
      base = File.join(root, dir)
      next false unless Dir.exists?(base)

      Dir.glob(File.join(base, "**", "*"), match: File::MatchOptions::DotFiles).any? do |path|
        File.basename(path).includes?("big.bin") && (File.info?(path).try(&.size) || 0) >= size
      end
    end
  end

  private def wait_until(what : String, ended : -> Bool, &) : Nil
    deadline = Time.instant + 60.seconds
    until yield
      raise "#{what}: the client ended first" if ended.call
      raise what if Time.instant > deadline

      sleep 2.milliseconds
    end
  end

  # What a destination holds, as names with the one fact that matters about a
  # file: whether it is the whole of what was sent, or a prefix of it.
  private def outcome(root : String, client : Int32, server : Int32) : Outcome
    shape = [] of String
    partials = [] of String
    source = File.join(root, "source")
    {"dst", "scratch"}.each do |dir|
      base = File.join(root, dir)
      Dir.glob(File.join(base, "**", "*"), match: File::MatchOptions::DotFiles).sort.each do |path|
        relative = path[(root.size + 1)..]
        shape << relative.sub(/\.openrsync\.\h+$/, ".openrsync.XXXX") +
                 (File.directory?(path) ? "/" : "")
        next unless File.file?(path)

        # Stock names its temporary file `.NAME.XXXXXX`; whatever carries the
        # big file's name and is not the whole file is a partial copy.
        next unless path.includes?("big.bin")

        size = File.size(path)
        next if size == BIG_SIZE

        shape[-1] += " (partial)"
        original = Bytes.new(size)
        File.open(File.join(source, "big.bin"), &.read_fully(original))
        assert_equal original, File.open(path) { |io| Bytes.new(size).tap { |got| io.read_fully(got) } },
          "#{relative} is not a prefix of the file sent"
        partials << "big.bin partial" if size > 0
      end
    end
    shape = shape.map(&.sub(/\.big\.bin\.\w{6}/, ".big.bin.XXXXXX"))
    Outcome.new(client, server, shape.sort, partials)
  end

  # A pull: stock's client against stock's server, and SIGINT to the client.
  private def pull_with_stock(options : Array(String)) : Outcome
    with_root do |root|
      stand_in = File.join(root, "ssh")
      File.write(stand_in, "#!/bin/sh\nshift\nexec /bin/sh -c \"$*\"\n")
      File.chmod(stand_in, 0o755)
      Dir.mkdir_p(File.join(root, "dst"))
      client = Process.new("rsync", ["-a", "--bwlimit=#{BW_LIMIT}"] + options +
                                    ["-e", stand_in, "host:#{File.join(root, "source")}/",
                                     "#{File.join(root, "dst")}/"],
        output: Process::Redirect::Close, error: Process::Redirect::Close)
      finished = Channel(Process::Status).new(1)
      ended = false
      spawn do
        status = client.wait
        ended = true
        finished.send(status)
      end
      wait_until("no file reached #{THRESHOLD} bytes", -> { ended }) { growing?(root, THRESHOLD) }
      children = interrupt_with_children(client)
      status = receive_within(finished)
      wait_for_exit(children)
      outcome(root, status.exit_code, 0)
    end
  end

  # What a Ctrl-C does to a stock client: the signal reaches the process and
  # the receiver it forked, which settles the file in flight. Signalling the
  # parent alone leaves the receiver to notice the closed pipe, and what it
  # leaves behind then depends on which of the two wins. Returns the children.
  private def interrupt_with_children(client : Process) : Array(Int64)
    listing = IO::Memory.new
    Process.run("pgrep", ["-P", client.pid.to_s], output: listing)
    children = listing.to_s.split.map(&.to_i64)
    children.each { |pid| Process.signal(Signal::INT, pid) }
    client.signal(Signal::INT)
    children
  end

  # Waits until stock's receiver is gone too: it may outlive the client, and it
  # still renames or removes its temporary file while it ends.
  private def wait_for_exit(pids : Array(Int64)) : Nil
    deadline = Time.instant + 10.seconds
    while pids.any? { |pid| Process.exists?(pid) } && Time.instant < deadline
      sleep 2.milliseconds
    end
  end

  # A pull: this library's receiver against stock's server, stopped through
  # `Receiver#stop` from a fiber that watches the destination.
  private def pull_with_library(options : Array(String)) : Outcome
    with_root do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dst")
      Dir.mkdir_p(dest)
      partial_dir = options.find(&.starts_with?("--partial-dir="))
      opts = Options.new(recursive: true, preserve_times: true, preserve_perms: true,
        preserve_links: true, partial: options.includes?("--partial"),
        partial_dir: partial_dir.try(&.sub("--partial-dir=", "")),
        bwlimit: BW_LIMIT.to_i64 * 1024)
      argv = ServerArgs.build(opts, :receiver, sources: ["#{source}/"],
        protocol: Session::DEFAULT_PROTOCOL)
      child = Transport::Child.new(argv)
      session = Session.new(Wire.new(child), local_version: Session::DEFAULT_PROTOCOL)
      Handshake.client(session)
      receiver = Receiver.new(session, opts, dest, sources: ["#{source}/"])

      ready = Channel(Nil).new(1)
      spawn do
        until growing?(root, THRESHOLD)
          sleep 2.milliseconds
        end
        receiver.stop
        receiver.stop
        ready.send(nil)
      end
      error = begin
        receiver.run
        nil
      rescue ex
        ex
      end
      receive_within(ready)
      receiver.stop
      assert_instance_of Stopped, error
      child.close
      outcome(root, 0, 0)
    end
  end

  private def with_root(&)
    root = File.join(Dir.tempdir, "openrsync-stop-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    Dir.mkdir_p(source)
    begin
      File.write(File.join(source, "aaa.txt"), "first\n" * 20)
      File.write(File.join(source, "big.bin"), Random.new(7).random_bytes(BIG_SIZE))
      Dir.mkdir_p(File.join(source, "sub"))
      File.write(File.join(source, "sub", "zzz.txt"), "last\n")
      yield root
    ensure
      FileUtils.rm_rf(root)
    end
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
end
