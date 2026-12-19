require "./spec_helper"
require "file_utils"

# `--delay-updates` against a *stock rsync 3.5.0*, in both roles.
#
# The option's effect is invisible in the tree it leaves — the same files arrive
# either way — so what these specs have to show is the *moment*: every received
# file is written into a holding directory (`--partial-dir`, or `.~tmp~` in the
# file's own directory) and renamed into place once the transfer is done. A
# paced transfer watched throughout is what turns that into an observation, and
# the reference run is the same command with stock rsync on both ends.
#
# The watcher is a separate process, because a fiber here cannot observe another
# while a child is being waited on: waiting for a process blocks the whole
# thread, which is exactly the stretch these specs look at.
class InteropDelayUpdatesTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The stand-in runs as `<program> <host> <remote words...>`, so the host is
  # `$1` and the rest is the command a remote login shell would run.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # The stamp every fixture and every seeded sink file carries.
  OLD = Time.unix(1_600_000_000)

  # Bytes per second the fixture transfer is paced at, in the unit rsync puts on
  # a command line. Half a mebibyte of content at half a mebibyte per second
  # leaves the watcher plenty of sweeps.
  BW_LIMIT = 512 * 1024_i64

  # Below 30 there is no end-of-phase round to hang the renames on, so the
  # moment has to come from the first phase's own end: protocol 27 is where that
  # is exercised.
  PROTOCOLS = [27, 30, 31]

  # The holding directory rsync makes when no `--partial-dir` was named.
  HOLDING = ".~tmp~"

  # The directory a named `--partial-dir` uses, relative to the fixture root.
  HELD = "held"

  # A marker the old copies carry and the new ones do not, so a tree that kept
  # the wrong bytes says so by name.
  NEW_MARK = "--NEW-BYTES--"

  # What the receiver's own scratch copy is called: `<name>.openrsync.<random>`
  # beside its target. A sweep that holds one is a sweep the transfer is still
  # writing in, which is the moment a delayed update must leave the sink alone.
  TEMP_MARK = ".openrsync."

  # What one sweep of the watcher prints: one line per entry under the
  # directory it watches, as `<type> <path> <size>`. It is a single `find`, so a
  # sweep is one short walk of the tree rather than one process per name, and a
  # `.~tmp~` — a name starting with a dot — is not skipped the way a shell glob
  # would skip it.
  OBSERVER = <<-SH
    #!/bin/sh
    # $1 directory, $2 log, $3 stop file
    target="$1"; log="$2"; stop="$3"
    : > "$log"
    while [ ! -e "$stop" ]; do
      printf '%s\n' '--' >> "$log"
      find "$target" -mindepth 1 -printf '%y %p %s\n' 2>/dev/null >> "$log"
      sleep 0.01
    done
    SH

  @@server : String?
  @@stand_in : String?

  # A pull: the sink keeps every file it had, for as long as the transfer runs,
  # the new bytes wait in the holding directory, and the tree the run leaves is
  # the one stock rsync leaves.
  def test_a_pull_holds_every_file_back_until_the_transfer_is_done
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        sweeps = watch(dest) do
          pull(options(delay_updates: true, bwlimit: BW_LIMIT), source, dest, protocol)
        end

        stock(source, reference, ["--delay-updates"])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_staged(sweeps, "dest", protocol)
        assert_empty holding_dirs(dest),
          "the holding directory was left behind at protocol #{protocol}"
      end
    end
  end

  # The same observation from the server role: a stock client pushes with
  # `--delay-updates` on this side's command line, and the sink is untouched
  # until the last file is in.
  def test_a_stock_push_holds_every_file_back_until_the_transfer_is_done
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        sweeps = watch(dest) do
          run_rsync(push_argv(source, dest,
            ["--delay-updates", "--bwlimit=#{BW_LIMIT // 1024}",
             "--protocol=#{protocol}"]))
        end

        stock(source, reference, ["--delay-updates"])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_staged(sweeps, "dest", protocol)
        assert_empty holding_dirs(dest),
          "the holding directory was left behind at protocol #{protocol}"
      end
    end
  end

  # `--partial-dir` is the holding directory when one is named, which is how
  # rsync spells the option's own directory too: the files wait in the caller's
  # directory instead of a `.~tmp~` beside each of them.
  def test_a_named_partial_directory_is_the_holding_directory
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference, root|
        holding = File.join(root, HELD)
        Dir.mkdir_p(holding)

        sweeps = watch(root) do
          pull(options(delay_updates: true, partial_dir: holding,
            bwlimit: BW_LIMIT), source, dest, protocol)
        end
        stock(source, reference, ["--delay-updates", "--partial-dir", holding])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_staged(sweeps, "dest", protocol)
        assert_empty holding_dirs(dest), "a #{HOLDING} directory was made anyway"
        assert_empty Dir.children(holding), "the named directory was left holding a file"
      end
    end
  end

  # The rename pass happens before this side's own deletions, so a delayed
  # update and a delete timing do not fight over the same tree: stock rsync's
  # `--delete-after` also renames first and deletes afterwards.
  def test_a_delayed_update_with_a_delete_leaves_the_same_tree
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        pull(options(delay_updates: true, del: DeleteMode::After, bwlimit: BW_LIMIT),
          source, dest, protocol)
        stock(source, reference, ["--delay-updates", "--delete-after"])

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert_empty holding_dirs(dest),
          "the holding directory was left behind at protocol #{protocol}"
        refute File.exists?(File.join(dest, "stale.txt")),
          "the delete timing did not remove a name the source dropped"
      end
    end
  end

  # A command line that pairs the option with one that writes in place is
  # refused by name, before the handshake: neither of those has a copy to hold
  # back, and stock rsync refuses both pairs from its own parser.
  def test_a_server_command_line_pairing_delay_updates_is_refused
    [{"--inplace", "--inplace cannot be used with --delay-updates"},
     {"--append", "--append cannot be used with --delay-updates"}].each do |pair|
      word, reason = pair
      child = Transport::Child.new([server_binary, "--server", "--delay-updates",
                                    word, ".", "/tmp/openrsync-delay/"])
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

  # The argv spelling: `--delay-updates` travels to a receiving peer and never
  # to a sending one, which is what stock rsync's own builder does (the staging
  # is the receiving side's work).
  def test_the_remote_command_line_carries_the_flag_only_for_a_receiving_peer
    push = ServerArgs.build(options(delay_updates: true), :sender,
      sink: "dst/", host: "host", protocol: 31)
    pull_argv = ServerArgs.build(options(delay_updates: true), :receiver,
      sources: ["src/"], host: "host", protocol: 31)

    assert_includes push, "--delay-updates"
    refute_includes pull_argv, "--delay-updates"
  end

  # Runs the block with the watcher over `target`, and returns its sweeps with
  # that prefix stripped: each one a list of `<relative name> <size>` lines, or
  # `<name> dir` / `<name> link`.
  private def watch(target : String, &) : Array(Array(String))
    root = File.join(Dir.tempdir, "openrsync-delay-watch-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    script = File.join(root, "observe")
    File.write(script, OBSERVER)
    File.chmod(script, 0o755)
    log = File.join(root, "log")
    stop = File.join(root, "stop")

    process = Process.new("sh", [script, target, log, stop])
    begin
      yield
    ensure
      File.touch(stop)
      process.wait
    end

    prefix = "#{target}/"
    sweeps = [] of Array(String)
    begin
      File.read_lines(log).each do |line|
        if line == "--"
          sweeps << [] of String
          next
        end
        sweeps.last << line.sub(prefix, "") unless sweeps.empty?
      end
    rescue File::Error
      # A log nobody wrote is no sweeps, which the assertions report.
    end
    FileUtils.rm_rf(root)
    sweeps
  end

  # The claim the option makes: while the run is demonstrably mid-transfer — a
  # file is waiting in the holding directory — every name the sink already held
  # still holds the bytes it had. A sweep taken after the transfer has finished
  # is not evidence either way, which is why the assertions are tied to the
  # sweeps that show a staged copy rather than to every sweep.
  #
  # `target` is what the watcher watched and `sink` the name the destination
  # directory has inside it, so a sweep can be read whichever side of the fixture
  # the holding directory is on.
  private def assert_staged(sweeps : Array(Array(String)), sink : String,
                            protocol : Int32) : Nil
    staged = sweeps.select do |sweep|
      sweep.any? do |line|
        line.includes?(HOLDING) || line.includes?(" #{HELD}/") || line.includes?("/#{HELD}/")
      end
    end
    refute_empty staged, "no file was ever seen waiting in a holding directory " \
                         "at protocol #{protocol} among #{sweeps.size} sweeps"

    in_flight = sweeps.select { |sweep| sweep.any?(&.includes?(TEMP_MARK)) }
    refute_empty in_flight, "the transfer was never caught with a file in flight " \
                            "at protocol #{protocol}"

    in_flight.each do |sweep|
      fresh = swept_names(sweep, sink).select { |name, size| size == new_content[name]?.try(&.bytesize) }
      # A sweep is one walk of the tree, so it can catch the rename pass in the
      # middle: what it must never show is a *partly* updated sink, one name
      # already carrying the sender's bytes while another is still in flight.
      next if fresh.empty?
      next if fresh.size == new_content.size

      flunk "a file had its new bytes in place while the rest of the sink was " \
            "still in flight at protocol #{protocol}: #{fresh.keys}"
    end
  end

  # The sink's own regular files as one sweep records them, by name relative to
  # the transfer root, with the size the sweep saw.
  private def swept_names(sweep : Array(String), sink : String) : Hash(String, Int64)
    names = {} of String => Int64
    sweep.each do |line|
      type, path, size = line.split(' ', 3)
      next unless type == "f"
      next if path.includes?(TEMP_MARK) || path.includes?(HOLDING) || path.includes?("/#{HELD}/")

      name = path.starts_with?("#{sink}/") ? path["#{sink}/".size..] : path
      names[name] = size.to_i64? || 0_i64
    end
    names
  end

  # The source's copy of each file, and the older copy the two sinks hold of
  # it. Every pair differs in size as well as content, which is what lets a
  # sweep's size column say whether a name still holds what it held.
  def new_content : Hash(String, String)
    {"one.txt"       => "the first file, new\n",
     "two.txt"       => "the second file, new, and a line of its own\n",
     "sub/three.txt" => text(384 * 1024),
     "sub/four.txt"  => "the fourth file, new\n"}
  end

  def old_content : Hash(String, String)
    {"one.txt"       => "the first file, old#{NEW_MARK}\n",
     "two.txt"       => "the second file, old\n",
     "sub/three.txt" => text(512 * 1024).reverse,
     "sub/four.txt"  => "the fourth file, old#{NEW_MARK}\n",
     "stale.txt"     => "not in the source\n"}
  end

  # A source of four files with real content, and two identical sinks holding an
  # older copy of each of them under the same names.
  private def with_pair(&)
    root = File.join(Dir.tempdir, "openrsync-delay-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      Dir.mkdir_p(source)
      new_content.each do |name, content|
        path = File.join(source, name)
        Dir.mkdir_p(File.dirname(path))
        File.write(path, content)
        File.utime(OLD, OLD, path)
      end
      ["", "sub"].each { |dir| File.utime(OLD, OLD, File.join(source, dir)) }

      [dest, reference].each do |sink|
        old_content.each do |name, content|
          path = File.join(sink, name)
          Dir.mkdir_p(File.dirname(path))
          File.write(path, content)
          File.utime(OLD, OLD, path)
        end
        ["", "sub"].each { |dir| File.utime(OLD, OLD, File.join(sink, dir)) }
      end
      yield source, dest, reference, root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # Bytes with no long run of one byte in them, so a delta over the file has
  # blocks of real content to match rather than a hole.
  private def text(size : Int32) : String
    line = "0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmn\n"
    String.build(size) do |io|
      while io.bytesize < size
        io << line
      end
    end[0, size]
  end

  # Every holding directory left anywhere under the sink.
  private def holding_dirs(root : String) : Array(String)
    return [] of String unless Dir.exists?(root)

    Dir.glob("#{root}/**/#{HOLDING}").sort!
  end

  private def options(delay_updates : Bool = false, partial_dir : String? = nil,
                      bwlimit : Int64 = 0_i64,
                      del : DeleteMode = DeleteMode::None) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, delay_updates: delay_updates, partial_dir: partial_dir,
      bwlimit: bwlimit, del: del)
  end

  # Paths, contents and permission bits, which only match when both sides kept
  # them. A directory's stamp is left out: the two runs are seconds apart.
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
          "file:#{perms(path)}:#{File.read(path)}"
        end
    end
    entries
  end

  private def perms(path : String) : String
    (File.info(path).permissions.value & 0o777).to_s(8)
  end

  TRANSFER_TIMEOUT = 2.minutes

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

  private def stock(source : String, dest : String, args : Array(String)) : Nil
    output = IO::Memory.new
    status = Process.run("rsync", ["-a", "--no-whole-file"] + args +
                                  ["#{source}/", "#{dest}/"],
      output: output, error: output)
    return if status.success?

    raise Error.new("the reference run exited #{status.exit_code}: #{output}")
  end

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
    ["-a", "--no-whole-file"] + words +
      ["-e", stand_in, "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"]
  end

  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-delay-prog-#{Random::Secure.hex(6)}")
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
    root = File.join(Dir.tempdir, "openrsync-delay-server-#{Random::Secure.hex(6)}")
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
end
