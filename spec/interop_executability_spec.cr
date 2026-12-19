require "./spec_helper"
require "file_utils"

# `--executability` / `-E` against a *stock rsync 3.5.0*, in both roles.
#
# The option only means anything while `-p` is off, and then it moves exactly
# one thing: the execute bits of a regular file. Everything else about the mode
# is the sink's own — an existing name keeps every bit it had and a new one
# takes the sender's without the default permissions — so every fixture here is
# run through this side and through stock rsync on an identical copy, and the
# two sinks are compared mode by mode.
class InteropExecutabilityTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The stand-in runs as `<program> <host> <remote words...>`, so the host is
  # `$1` and the rest is the command a remote login shell would run.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # Every fixture and every seeded sink name carries this stamp, so a transfer
  # that rewrites a file does so for its content and not for its time.
  OLD = Time.unix(1_600_000_000)

  PROTOCOLS = [27, 30, 31]

  @@server : String?
  @@stand_in : String?

  # An existing sink keeps its own bits, and the execute bit follows the sender:
  # measured, a `0600` copy of an executable lands `0700` (execute granted to
  # whoever may read it) and a `0755` copy of a plain file lands `0644` (every
  # execute bit cleared).
  def test_a_pull_moves_only_the_execute_bits_of_an_existing_name
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        pull(options(executability: true), source, dest, protocol)
        stock(reference, ["-E"])

        assert_equal modes(reference), modes(dest), "at protocol #{protocol}"
        assert_equal 0o700, mode_of(File.join(dest, "run.sh"))
        assert_equal 0o644, mode_of(File.join(dest, "plain.txt"))
        assert_equal 0o640, mode_of(File.join(dest, "kept.txt")),
          "a file whose execute bits already agreed was changed"
      end
    end
  end

  # A name the sink did not hold takes the sender's mode without the default
  # permissions, which is what a run without `-p` does with or without `-E`.
  def test_a_new_name_takes_the_senders_mode_without_the_default_permissions
    with_pair do |source, dest, reference|
      pull(options(executability: true), source, dest, 30)
      stock(reference, ["-E"])

      assert_equal modes(reference), modes(dest)
      assert_equal 0o750, mode_of(File.join(dest, "fresh.sh"))
      assert_equal 0o640, mode_of(File.join(dest, "fresh.txt"))
      assert_equal 0o755, mode_of(File.join(dest, "setuid.sh")),
        "a special permission bit survived a run without -p"
    end
  end

  # The contrast that makes the first test mean something: without the option
  # every mode in the sink stays exactly as it was, executable or not.
  def test_without_the_option_the_sink_keeps_every_mode_it_had
    with_pair do |source, dest, reference|
      pull(options, source, dest, 30)
      stock(reference, [] of String)

      assert_equal modes(reference), modes(dest)
      assert_equal 0o600, mode_of(File.join(dest, "run.sh")),
        "a mode moved without the option that moves it"
      assert_equal 0o755, mode_of(File.join(dest, "plain.txt"))
    end
  end

  # `-p` beside it wins outright: the whole mode comes from the sender and
  # executability alone is inert, which is rsync's own precedence.
  def test_the_whole_mode_wins_over_executability
    with_pair do |source, dest, reference|
      pull(options(executability: true, preserve_perms: true), source, dest, 30)
      stock(reference, ["-E", "-p"])

      assert_equal modes(reference), modes(dest)
      assert_equal 0o750, mode_of(File.join(dest, "run.sh")),
        "-p did not describe the whole mode"
      assert_equal 0o640, mode_of(File.join(dest, "plain.txt"))
    end
  end

  # `-i` reports the perms slot when the execute bits are what moved, and says
  # nothing when the modes differ in some other bit — because nothing is going
  # to move it.
  def test_the_report_speaks_only_when_executability_moves
    with_pair do |source, dest, _reference|
      pull(options(executability: true), source, dest, 30)

      report = IO::Memory.new
      pull(options(executability: true), source, dest, 30, report: report)
      assert_equal "", report.to_s, "a settled sink still earned a line"
    end

    with_pair do |source, dest, _reference|
      # A sink copy of the executable that is not executable, and a copy of the
      # plain file whose bits differ but whose executability agrees.
      File.chmod(File.join(dest, "run.sh"), 0o600)
      File.chmod(File.join(dest, "kept.txt"), 0o600)

      report = IO::Memory.new
      pull(options(executability: true), source, dest, 30, report: report)

      lines = report.to_s.lines.map(&.strip)
      assert_includes lines, ".f...p..... run.sh"
      refute lines.any?(&.ends_with?("kept.txt")),
        "a mode difference that -E does not move was reported: #{lines}"
      assert_equal 0o700, mode_of(File.join(dest, "run.sh"))
      assert_equal 0o600, mode_of(File.join(dest, "kept.txt")),
        "the other permission bits moved with the execute bits"
    end
  end

  # A `--link-dest` basis is only linked when it agrees about executability:
  # every other permission bit is the basis copy's own business, because a hard
  # link cannot be given one without changing the copy too. Both halves are
  # measured — a basis copy of `0640` against a sender's `0600` is linked, and
  # one of `0640` against a sender's `0750` is copied instead.
  def test_a_basis_copy_is_linked_when_only_the_other_bits_differ
    with_pair do |source, dest, _reference|
      basis = seed_basis(dest, "kept.txt", 0o640, "kept\n")
      # A sink copy that has to be replaced, or nothing is asked of the basis
      # at all.
      stale(File.join(dest, "kept.txt"))

      pull(options(executability: true, basedir: [basis],
        alt_base_mode: BaseMode::Link), source, dest, 30)

      assert_equal FileIdentity.of(File.join(basis, "kept.txt")),
        FileIdentity.of(File.join(dest, "kept.txt")),
        "a basis copy whose execute bits agree was not linked"
      assert_equal 0o640, mode_of(File.join(dest, "kept.txt")),
        "a linked name does not carry the basis copy's bits"
    end
  end

  # The other half of the same rule: executability that disagrees is a copy,
  # not a link.
  def test_a_basis_copy_whose_executability_disagrees_is_copied
    with_pair do |source, dest, _reference|
      basis = seed_basis(dest, "run.sh", 0o640, "#!/bin/sh\necho run\n")
      stale(File.join(dest, "run.sh"))

      pull(options(executability: true, basedir: [basis],
        alt_base_mode: BaseMode::Link), source, dest, 30)

      refute_equal FileIdentity.of(File.join(basis, "run.sh")),
        FileIdentity.of(File.join(dest, "run.sh")),
        "a basis copy whose executability disagrees was linked"
      # The copy is a landed file like any other, so its mode is the sink's own
      # bits with `-E`'s execute granted to whoever may read it.
      assert_equal 0o700, mode_of(File.join(dest, "run.sh"))
    end
  end

  # Both roles: a stock client pushing into this side's server, which is the
  # only arrangement in which `-E` travels on the command line at all.
  def test_a_push_carries_executability_and_matches_stock_rsync
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        push(source, dest, protocol)
        stock(reference, ["-E"])

        assert_equal modes(reference), modes(dest), "at protocol #{protocol}"
        assert_equal 0o700, mode_of(File.join(dest, "run.sh"))
      end
    end
  end

  private def options(executability : Bool = false, preserve_perms : Bool = false,
                      basedir : Array(String) = [] of String,
                      alt_base_mode : BaseMode = BaseMode::Off) : Options
    Options.new(recursive: true, preserve_times: true, preserve_links: true,
      preserve_perms: preserve_perms, executability: executability,
      basedir: basedir, alt_base_mode: alt_base_mode)
  end

  # This side's receiving role against a stock sender.
  private def pull(options : Options, source : String, dest : String,
                   protocol : Int32, report : IO? = nil) : Receiver
    argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"],
      protocol: protocol)
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol)
      Handshake.client(session)
      receiver = Receiver.new(session, options, dest, sources: ["#{source}/"])
      receiver.itemize_io = report
      perform(receiver, child)
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      assert_equal "", stderr
      receiver
    ensure
      child.close
    end
  end

  # A stock client pushing into this side's server role.
  private def push(source : String, dest : String, protocol : Int32) : Nil
    run_rsync(["-rE", "--protocol=#{protocol}", "-e", stand_in,
               "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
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
    when timeout(45.seconds)
      child.terminate
      raise Error.new("the transfer did not finish within 45 seconds")
    end

    raise exception if exception
  end

  # The reference run: stock rsync on both ends, the same tree, the same flags,
  # and no `-t` on either side so nothing but the mode is being compared.
  private def stock(dest : String, args : Array(String)) : Nil
    output = IO::Memory.new
    status = Process.run("rsync", ["-r"] + args + ["#{source_root(dest)}/", "#{dest}/"],
      output: output, error: output)
    return if status.success?

    raise Error.new("the reference run exited #{status.exit_code}: #{output}")
  end

  # `with_pair` puts the source beside the sink, so a run that only knows the
  # sink's path can still find the tree it copies from.
  private def source_root(dest : String) : String
    File.join(File.dirname(dest), "source")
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

  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-exec-prog-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      path = File.join(root, "stand-in")
      File.write(path, STAND_IN)
      File.chmod(path, 0o755)
      at_exit { FileUtils.rm_rf(root) }
      path
    end
  end

  private def server_binary : String
    @@server ||= begin
      root = File.join(Dir.tempdir, "openrsync-exec-server-#{Random::Secure.hex(6)}")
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

  # A source tree and two identical sinks: one this side writes and one the
  # reference run writes. Every sink copy of a source name is one the transfer
  # has to leave alone — or give the sender's execute bits.
  private def with_pair(&)
    root = File.join(Dir.tempdir, "openrsync-exec-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      build_source(source)
      seed(dest)
      seed(reference)
      yield source, dest, reference
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # `run.sh` is executable in the source and plain in the sink, `plain.txt` the
  # other way round, and `kept.txt` agrees about executability but not about
  # everything else.
  private def build_source(root : String) : Nil
    Dir.mkdir_p(root)
    {
      "run.sh"    => "#!/bin/sh\necho run\n",
      "plain.txt" => "plain\n",
      "kept.txt"  => "kept\n",
      "fresh.sh"  => "#!/bin/sh\necho fresh\n",
      "fresh.txt" => "fresh\n",
      "setuid.sh" => "#!/bin/sh\necho setuid\n",
    }.each do |name, content|
      path = File.join(root, name)
      File.write(path, content)
      File.utime(OLD, OLD, path)
    end
    File.chmod(File.join(root, "run.sh"), 0o750)
    File.chmod(File.join(root, "plain.txt"), 0o640)
    File.chmod(File.join(root, "kept.txt"), 0o600)
    File.chmod(File.join(root, "fresh.sh"), 0o750)
    File.chmod(File.join(root, "fresh.txt"), 0o640)
    File.chmod(File.join(root, "setuid.sh"), 0o4755)
  end

  # The sink holds three of those names already, each with a mode that makes
  # the option's decision visible.
  private def seed(root : String) : Nil
    Dir.mkdir_p(root)
    seeded = {
      "run.sh"    => {0o600, "#!/bin/sh\necho run\n"},
      "plain.txt" => {0o755, "plain\n"},
      "kept.txt"  => {0o640, "kept\n"},
    }
    seeded.each do |name, (mode, content)|
      path = File.join(root, name)
      File.write(path, content)
      File.utime(OLD, OLD, path)
      File.chmod(path, mode.to_i)
    end
  end

  # A basis directory holding one copy of one of the sender's names: the same
  # content and stamp the sender describes, and a mode of its own.
  private def seed_basis(dest : String, name : String, mode : Int32,
                         content : String) : String
    basis = File.join(File.dirname(dest), "basis-#{Random::Secure.hex(4)}")
    Dir.mkdir_p(basis)
    path = File.join(basis, name)
    File.write(path, content)
    File.utime(OLD, OLD, path)
    File.chmod(path, mode)
    basis
  end

  # A sink copy that is not the file the sender describes, so the entry really
  # has to travel. The length is the same and the stamp differs, which is the
  # one combination a delta is built for.
  private def stale(path : String) : Nil
    File.write(path, File.read(path).sub(/\w+/, "stale"))
    File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), path)
  end

  # Every name's permission bits under a tree.
  private def modes(root : String) : Hash(String, Int32)
    entries = {} of String => Int32
    return entries unless Dir.exists?(root)

    prefix = root.ends_with?("/") ? root : "#{root}/"
    Dir.glob("#{prefix}**/*").sort!.each do |path|
      next if File.directory?(path) && !File.symlink?(path)

      entries[path[prefix.size..]] = mode_of(path)
    end
    entries
  end

  private def mode_of(path : String) : Int32
    (File.info(path, follow_symlinks: false).permissions.value & 0o7777).to_i32
  end
end
