require "./spec_helper"
require "file_utils"

# `--atimes` / `-U` against a *stock rsync 3.5.0*, in both roles.
#
# What only a real transfer can show: an access time is the one stamp that
# looking at a file destroys. The sender describes the value the walk found, and
# then reads the file to send it, which moves the source's own access time to
# the moment of the read; the receiving side writes the value the list carried
# and must not touch it afterwards, or its own read of the file would undo what
# it just wrote. So the assertions here are a whole-tree comparison of the
# stamps that travel, a proof that the landed file was *not* read again after it
# was stamped, and the measured fact that a source's own access time does not
# survive a run that reads it.
class InteropAtimesTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The stand-in runs as `<program> <host> <remote words...>`, so the host is
  # `$1` and the rest is the command a remote login shell would run.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # The source tree's stamps: an access time per name, all of them old enough
  # that any "now" is visibly different, and one value shared by two files so a
  # run that abbreviated the repeat is exercised too.
  OLD    = Time.unix(1_600_000_000)
  ATIMES = {
    "hello.txt"         => Time.unix(1_500_000_001),
    "empty.txt"         => Time.unix(1_500_000_001),
    "sub/nested.txt"    => Time.unix(1_500_000_002),
    "sub/deep/more.txt" => Time.unix(1_500_000_003),
    "hello.link"        => Time.unix(1_500_000_004),
  }

  # Protocol 27 is missing on purpose: stock rsync 3.5.0 desynchronises its own
  # file list there the moment two entries share an access time (measured), so
  # this side refuses the option below 28 rather than copy that.
  PROTOCOLS = [28, 30, 31]

  @@server : String?
  @@stand_in : String?

  # A pull carries the access times of every name but a directory's, and leaves
  # the tree exactly as a stock run of the same command does — stamps included.
  def test_a_pull_carries_access_times_and_matches_stock_rsync
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        restamp(source)
        pull(options(atimes: 1), source, dest, protocol)
        # The source's files have been read by now, which spends their access
        # times (see the test below), so the reference run gets the fixture's
        # stamps back before it starts: the two runs must describe the same
        # tree or they are not comparable.
        restamp(source)
        stock(source, reference, ["-U"])

        assert_equal atimes(reference), atimes(dest), "at protocol #{protocol}"
        ATIMES.each do |name, stamp|
          assert_equal stamp.to_unix.to_u32, atimes(dest)[name],
            "#{name} did not keep its access time at protocol #{protocol}"
        end
      end
    end
  end

  # A directory has no access time on the wire, so the receiving side must not
  # stamp one. The source's directories are stamped `OLD` by the fixture, and
  # the sink's are the run's own clock.
  def test_a_directory_keeps_the_access_time_the_run_gave_it
    with_pair do |source, dest, _reference|
      restamp(source)
      before = %w[. sub sub/deep].to_h do |name|
        {name, spec_atime(name == "." ? source : File.join(source, name))}
      end
      assert before.values.all? { |stamp| stamp == OLD.to_unix.to_u32 }

      pull(options(atimes: 1), source, dest, 30)

      before.each_key do |name|
        dest_path = name == "." ? dest : File.join(dest, name)
        refute_equal OLD.to_unix.to_u32, spec_atime(dest_path),
          "the directory #{name} was given the sender's access time"
      end
    end
  end

  # The receiving side stamps the access time *after* everything that reads the
  # file: the delta basis, the partial copy and the digest are all behind it. A
  # stamp written before them would be the value the run itself had destroyed,
  # which is what a naive implementation lands — the file's access time is then
  # the moment of the last read.
  def test_a_landed_file_is_not_read_again_after_it_is_stamped
    with_pair do |source, dest, _reference|
      pull(options(atimes: 1), source, dest, 30)

      ATIMES.each_key do |name|
        path = File.join(dest, name)
        next if File.symlink?(path)

        assert_equal ATIMES[name].to_unix.to_u32, spec_atime(path),
          "#{name} was read after its access time was set"
      end
    end
  end

  # A name whose only difference is its access time is not transferred again —
  # its data is right — but the stamp is put right all the same, and `-i` says
  # so with the `u` slot rsync spends on exactly that.
  def test_a_stale_access_time_is_put_right_without_a_transfer
    with_pair do |source, dest, _reference|
      restamp(source)
      pull(options(atimes: 1), source, dest, 30)
      restamp(source)

      target = File.join(dest, "hello.txt")
      before = FileIdentity.of(target)
      File.utime(Time.unix(1_400_000_000), File.info(target).modification_time, target)
      assert_equal 1_400_000_000, spec_atime(target)

      report = IO::Memory.new
      receiver = pull(options(atimes: 1), source, dest, 30, report: report)

      assert_equal ATIMES["hello.txt"].to_unix.to_u32, spec_atime(target)
      assert_equal before, FileIdentity.of(target),
        "the file was rebuilt for an access time that moved on its own"
      assert_equal 0, receiver.stats.files_transferred
      assert_match(/\.f\.\.\.\.\.\.u\.\. hello\.txt/, report.to_s)
    end
  end

  # What a second run does, measured against stock rsync 3.5.0's own behaviour:
  # the first run read every source file, so it spent the very stamps it
  # described, and the second run — which reads nothing, because everything is
  # up to date — describes the moment of the first run's read and moves the sink
  # to it. From then on the values are stable, because no later run reads
  # anything: a third run finds what the second wrote and changes nothing.
  #
  # A symlink is not part of that: the walk reads every link it meets, which
  # spends the link's own access time, so no run can describe the value a run
  # before it left (see the note in AGENTS.md).
  def test_a_second_run_describes_the_read_the_first_one_made
    with_pair do |source, dest, _reference|
      restamp(source)
      pull(options(atimes: 1), source, dest, 30)
      spent = file_atimes(source)

      report = IO::Memory.new
      second = pull(options(atimes: 1), source, dest, 30, report: report)
      assert_equal 0, second.stats.files_transferred
      assert_equal spent, file_atimes(dest),
        "the second run did not describe the read the first one made"

      # Nothing was read this time, so the next run has nothing to say.
      report.clear
      third = pull(options(atimes: 1), source, dest, 30, report: report)
      assert_equal 0, third.stats.files_transferred
      assert_equal spent, file_atimes(dest)
      assert_equal "", report.to_s
    end
  end

  # Without the option nothing about an access time travels: the sink's values
  # are the run's clock and the source's are never consulted.
  def test_without_the_option_no_access_time_travels
    with_pair do |source, dest, reference|
      pull(options, source, dest, 30)
      stock(source, reference, [] of String)

      ATIMES.each do |name, stamp|
        refute_equal stamp.to_unix.to_u32, atimes(dest)[name],
          "#{name} was given an access time without the option"
      end
      assert_equal atimes(reference).keys.sort!, atimes(dest).keys.sort!
    end
  end

  # The measured cost of reading a file, and the reason `-U` is not stable
  # across two runs: a source's own access time does not survive a run that
  # reads it, so the *second* run describes the moment of the first run's read
  # and moves the sink's stamp to it. Stock rsync 3.5.0 behaves the same way;
  # `--open-noatime` is the option that would avoid it, and this port refuses it
  # by name.
  def test_reading_a_source_spends_its_access_time
    with_pair do |source, dest, _reference|
      restamp(source)
      stale = spec_atime(File.join(source, "hello.txt"))
      pull(options(atimes: 1), source, dest, 30)
      read_at = spec_atime(File.join(source, "hello.txt"))

      refute_equal stale, read_at, "the source's access time survived being read"

      # The sink still holds the walk's value, and the next run — which reads
      # nothing, because the file is up to date — describes the spent one.
      assert_equal stale, spec_atime(File.join(dest, "hello.txt"))
      receiver = pull(options(atimes: 1), source, dest, 30)
      assert_equal 0, receiver.stats.files_transferred
      assert_equal read_at, spec_atime(File.join(dest, "hello.txt"))
    end
  end

  # Both roles, through a stock client: what this side's *server* does with the
  # option when a stock client pushes with it.
  def test_a_push_carries_access_times_and_matches_stock_rsync
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        restamp(source)
        push(source, dest, protocol)
        restamp(source)
        stock(source, reference, ["-U"])

        assert_equal atimes(reference), atimes(dest), "at protocol #{protocol}"
      end
    end
  end

  # The option needs the second flag byte, so a run below protocol 28 is refused
  # by name rather than writing a list whose reader looks for a value the writer
  # left out.
  def test_the_option_is_refused_below_protocol_28
    error = assert_raises(Error) do
      ServerArgs.build(options(atimes: 1), :receiver, sources: ["#{Dir.tempdir}/"],
        protocol: 27)
    end
    assert_match(/access times need protocol 28 or higher/, error.message)
  end

  private def options(atimes : Int32 = 0) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, preserve_uids: false, preserve_gids: false,
      atimes: atimes)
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
    run_rsync(["-rltU", "--protocol=#{protocol}", "-e", stand_in,
               "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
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
    when timeout(45.seconds)
      child.terminate
      raise Error.new("the transfer did not finish within 45 seconds")
    end

    raise exception if exception
  end

  # The reference run: stock rsync on both ends, the same tree, the same flags.
  private def stock(source : String, dest : String, args : Array(String)) : Nil
    output = IO::Memory.new
    status = Process.run("rsync", ["-rlt"] + args + ["#{source}/", "#{dest}/"],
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

  # The stand-in for ssh: it hands the remote words to a shell the way ssh does,
  # so the client's command line reaches the server as one string.
  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-atimes-prog-#{Random::Secure.hex(6)}")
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
    @@server ||= begin
      root = File.join(Dir.tempdir, "openrsync-atimes-server-#{Random::Secure.hex(6)}")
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

  # A source tree and two identical, empty sinks: one this side writes and one
  # the reference run writes.
  private def with_pair(&)
    root = File.join(Dir.tempdir, "openrsync-atimes-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      build_source(source)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(reference)
      yield source, dest, reference
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The fixture, stamped on both clocks. A directory's access time is the walk's
  # own business, so it gets no entry of its own in `ATIMES`.
  private def build_source(root : String) : Nil
    {
      "hello.txt"         => "hello\n",
      "empty.txt"         => "",
      "sub/nested.txt"    => "nested line\n" * 20,
      "sub/deep/more.txt" => "deeper\n" * 20,
    }.each do |name, content|
      path = File.join(root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
    end
    File.symlink("hello.txt", File.join(root, "hello.link"))

    ATIMES.each do |name, stamp|
      path = File.join(root, name)
      # A symlink's own stamps, never its target's: `touch -h` is what
      # `File.utime` cannot do, so the sub-second-free pair goes on by hand.
      if File.symlink?(path)
        set_atime(path, stamp, follow: false)
      else
        File.utime(stamp, OLD, path)
      end
    end
    %w[. sub sub/deep].each { |dir| File.utime(OLD, OLD, File.join(root, dir)) }
  end

  # Puts the fixture's access times back on a source that a previous run has
  # read, so two runs of the same command describe the same tree.
  private def restamp(root : String) : Nil
    ATIMES.each do |name, stamp|
      path = File.join(root, name)
      set_atime(path, stamp, follow: false)
    end
  end

  private def set_atime(path : String, stamp : Time, follow : Bool) : Nil
    times = uninitialized LibC::Timespec[2]
    times[0] = LibC::Timespec.new(tv_sec: stamp.to_unix, tv_nsec: 0)
    times[1] = LibC::Timespec.new(tv_sec: OLD.to_unix, tv_nsec: 0)
    flags = follow ? 0 : LibC::AT_SYMLINK_NOFOLLOW
    LibC.utimensat(LibC::AT_FDCWD, path, times, flags)
  end

  # Every name's access time under a tree, read from the kernel rather than from
  # the library so the spec does not check the port against itself.
  private def atimes(root : String) : Hash(String, UInt32)
    entries = {} of String => UInt32
    prefix = root.ends_with?("/") ? root : "#{root}/"
    Dir.glob("#{prefix}**/*").sort!.each do |path|
      entries[path[prefix.size..]] = spec_atime(path)
    end
    entries
  end

  # The access times of the regular files only, which is where the run's own
  # reads show: a name no run read keeps the value it was given.
  private def file_atimes(root : String) : Hash(String, UInt32)
    atimes(root).select do |name, _|
      path = File.join(root, name)
      File.file?(path) && !File.symlink?(path)
    end
  end

  private def spec_atime(path : String) : UInt32
    stat = LibC::Stat.new
    status = LibC.lstat(path, pointerof(stat))
    raise File::Error.new("Cannot stat #{path}", file: path) unless status.zero?

    stat.st_atim.tv_sec.to_u32!
  end
end
