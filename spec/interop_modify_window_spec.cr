require "./spec_helper"
require "file_utils"

# `--modify-window` against a *stock rsync 3.5.0*, in both roles.
#
# The option changes one comparison — two stamps are the same if they differ by
# no more than the window — and that comparison is asked in four places: whether
# a file has to travel, what `-i` says about its time, whether a `--link-dest`
# copy is the file the sender described, and, on the far side of a push, the
# same first question. Every fixture here is run through this side and through
# stock rsync on an identical copy, and the two sinks are compared name by name.
class InteropModifyWindowTest < Minitest::Test
  include OpenRsyncCrystalCore

  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # The sender's stamp, and a sink copy that is two seconds off from it — inside
  # a window of 5 and outside a window of 1 or none at all.
  SENDER_STAMP = 1_640_000_000
  NEAR_STAMP   = 1_640_000_002
  FAR_STAMP    = 1_640_000_010

  PROTOCOLS = [27, 30, 31]

  @@server : String?
  @@stand_in : String?

  # A sink copy two seconds off the sender's stamp does not travel at all under
  # a window of 5, and keeps its own stamp: nothing is rewritten, so the stamp
  # the sink had is the one it keeps.
  def test_a_stamp_inside_the_window_does_not_travel
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        before = inode(File.join(dest, "near.txt"))

        pull(options(window: 5), source, dest, protocol)
        stock(reference, ["--modify-window=5"])

        assert_equal before, inode(File.join(dest, "near.txt")),
          "a file inside the window was rewritten at protocol #{protocol}"
        assert_equal NEAR_STAMP, mtime(File.join(dest, "near.txt"))
        assert_equal stamps(reference), stamps(dest), "at protocol #{protocol}"
      end
    end
  end

  # The contrast: the same sink copy is outside a window of 1, so it travels and
  # lands with the sender's exact stamp.
  def test_a_stamp_outside_the_window_travels
    with_pair do |source, dest, reference|
      pull(options(window: 1), source, dest, 30)
      stock(reference, ["--modify-window=1"])

      assert_equal SENDER_STAMP, mtime(File.join(dest, "near.txt"))
      assert_equal stamps(reference), stamps(dest)
    end
  end

  # Far enough outside any window that even the widest run in this spec has to
  # transfer it, so the window is shown to be a bound and not a licence.
  def test_a_stamp_far_outside_the_window_travels
    with_pair do |source, dest, reference|
      pull(options(window: 5), source, dest, 30)
      stock(reference, ["--modify-window=5"])

      assert_equal SENDER_STAMP, mtime(File.join(dest, "far.txt"))
      assert_equal stamps(reference), stamps(dest)
    end
  end

  # `-i` says nothing about a stamp the window already calls the same, which is
  # what makes the option invisible in a report of a settled sink.
  def test_the_report_says_nothing_about_a_stamp_inside_the_window
    with_pair do |source, dest, _reference|
      report = IO::Memory.new
      pull(options(window: 5), source, dest, 30, report: report)

      refute_includes report.to_s, "near.txt"
      refute_includes report.to_s, "exact.txt"
    end
  end

  # A `--link-dest` copy whose stamp is inside the window is the file the sender
  # described, so it is linked rather than left to the delta — measured against
  # stock, which links the same copy and leaves the sink with the basis's own
  # stamp because a hard link cannot be given another one.
  # `basis_only.txt` is a name the sink does not hold, so the run has to ask the
  # basis directory about it.
  def test_a_basis_copy_inside_the_window_is_linked
    with_pair do |source, dest, _reference|
      basis = seed_basis(source, dest, "basis_only.txt", NEAR_STAMP)

      link_options = options(window: 5, basedir: [basis],
        alt_base_mode: BaseMode::Link)
      pull(link_options, source, dest, 30)

      assert_equal FileIdentity.of(File.join(basis, "basis_only.txt")),
        FileIdentity.of(File.join(dest, "basis_only.txt")),
        "a basis copy inside the window was not linked"
      assert_equal NEAR_STAMP, mtime(File.join(dest, "basis_only.txt"))
    end
  end

  # The other half: without a window the same copy is not the sender's file, so
  # the delta is built instead and the sink gets the sender's stamp.
  def test_a_basis_copy_outside_the_window_is_not_linked
    with_pair do |source, dest, _reference|
      basis = seed_basis(source, dest, "basis_only.txt", NEAR_STAMP)

      link_options = options(basedir: [basis], alt_base_mode: BaseMode::Link)
      pull(link_options, source, dest, 30)

      refute_equal FileIdentity.of(File.join(basis, "basis_only.txt")),
        FileIdentity.of(File.join(dest, "basis_only.txt")),
        "a basis copy outside the window was linked"
      assert_equal SENDER_STAMP, mtime(File.join(dest, "basis_only.txt"))
    end
  end

  # The far side of a push is the side that compares stamps, so the number has
  # to travel: a stock client pushing with the option must reach this side's
  # receiver with it, and leave the same sink stock's own run does.
  def test_a_push_carries_the_window_to_this_sides_receiver
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        before = inode(File.join(dest, "near.txt"))

        push(source, dest, protocol, 5)
        stock(reference, ["--modify-window=5"])

        assert_equal before, inode(File.join(dest, "near.txt")),
          "a file inside the window was rewritten at protocol #{protocol}"
        assert_equal stamps(reference), stamps(dest), "at protocol #{protocol}"
      end
    end
  end

  # `--update` asks the window too: a copy stays when the sender's stamp is
  # newer than it by less than the window (a stamp a window of 5 calls the same
  # is not "older"), whatever the sizes say. One file per stamp difference in a
  # single run, pulled by this side's receiver and pushed to it by stock's
  # client, against stock's own run over the same tree.
  UPDATE_DELTAS  = [0, 3, 4, 5, 6, -3, -4, -5]
  UPDATE_WINDOWS = [nil, 0, 5, -3]

  def test_update_follows_the_window_when_pulling
    UPDATE_WINDOWS.each do |window|
      [27, 30, 31].each do |protocol|
        with_update_tree do |source, dest, reference|
          pull(update_options(window), source, dest, protocol)
          stock(reference, ["-u"] + window_args(window))

          assert_equal contents(reference), contents(dest),
            "window #{window.inspect} at protocol #{protocol}"
        end
      end
    end
  end

  def test_update_follows_the_window_when_receiving_a_push
    UPDATE_WINDOWS.each do |window|
      [30, 31].each do |protocol|
        with_update_tree do |source, dest, reference|
          run_rsync(["-rtu", "--protocol=#{protocol}"] + window_args(window) +
                    ["-e", stand_in, "--rsync-path=#{server_binary}",
                     "#{source}/", "host:#{dest}/"])
          stock(reference, ["-u"] + window_args(window))

          assert_equal contents(reference), contents(dest),
            "window #{window.inspect} at protocol #{protocol}"
        end
      end
    end
  end

  # `--checksum` decides a file by its content, and then compares its stamp with
  # the sender's, nanoseconds included: a copy whose content matches and whose
  # stamp differs only in nanoseconds is given the sender's stamp, as stock's
  # attribute update does (measured against stock rsync 3.5.0). Below protocol
  # 31 the sender's nanoseconds are not on the wire, so they count as zero. The
  # sender's stamp is the same second in every case, so only the nanoseconds
  # decide. Without `--checksum` the same copy is left alone.
  NANO_SECOND = 1_640_000_000_i64
  NANO_CASES  = {
    "the sink has nanoseconds the sender lacks" => {0_u32, 123_456_789_u32},
    "the sender has nanoseconds the sink lacks" => {987_654_321_u32, 0_u32},
    "both have the same nanoseconds"            => {123_456_789_u32, 123_456_789_u32},
  }

  def test_checksum_stamps_a_nanosecond_difference_when_pulling
    PROTOCOLS.each do |protocol|
      [nil, 1].each do |window|
        NANO_CASES.each do |name, (sender_nsec, sink_nsec)|
          with_nano_pair(sender_nsec, sink_nsec) do |source, dest|
            pull(nano_options(checksum: true, window: window), source, dest, protocol)
            assert_equal wire_nanos(sender_nsec, protocol),
              nanos(File.join(dest, "same.txt")),
              "#{name}, window #{window.inspect}, pulled at protocol #{protocol}"
          end
        end
      end
    end
  end

  def test_checksum_stamps_a_nanosecond_difference_when_pushing
    PROTOCOLS.each do |protocol|
      NANO_CASES.each do |name, (sender_nsec, sink_nsec)|
        with_nano_pair(sender_nsec, sink_nsec) do |source, dest|
          run_rsync(["-rtc", "--protocol=#{protocol}", "-e", stand_in,
                     "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
          assert_equal wire_nanos(sender_nsec, protocol),
            nanos(File.join(dest, "same.txt")),
            "#{name}, pushed at protocol #{protocol}"
        end
      end
    end
  end

  def test_without_checksum_a_nanosecond_difference_is_left_alone
    PROTOCOLS.each do |protocol|
      NANO_CASES.each do |name, (sender_nsec, sink_nsec)|
        with_nano_pair(sender_nsec, sink_nsec) do |source, dest|
          pull(nano_options(checksum: false), source, dest, protocol)
          assert_equal sink_nsec, nanos(File.join(dest, "same.txt")),
            "#{name}, pulled at protocol #{protocol}"
        end
      end
    end
  end

  private def nano_options(checksum : Bool, window : Int32? = nil) : Options
    Options.new(recursive: true, preserve_times: true, preserve_links: true,
      preserve_perms: true, checksum: checksum, modify_window: window)
  end

  # A source and a sink holding one identical file each, the sink's and the
  # sender's stamps in the same second and with the given nanoseconds.
  private def with_nano_pair(sender_nsec : UInt32, sink_nsec : UInt32, &)
    root = File.join(Dir.tempdir, "openrsync-nanos-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      [source, dest].each do |dir|
        Dir.mkdir_p(dir)
        File.write(File.join(dir, "same.txt"), "same\n")
      end
      set_nanos(File.join(source, "same.txt"), sender_nsec)
      set_nanos(File.join(dest, "same.txt"), sink_nsec)
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # Stamps a path with the fixed second and the given nanoseconds, through
  # `utimensat` so the nanoseconds are not rounded away.
  private def set_nanos(path : String, nsec : UInt32) : Nil
    times = uninitialized LibC::Timespec[2]
    times[0] = LibC::Timespec.new(tv_sec: NANO_SECOND, tv_nsec: nsec.to_i64)
    times[1] = times[0]
    return if LibC.utimensat(LibC::AT_FDCWD, path, times, 0).zero?

    raise Error.new("could not stamp #{path}")
  end

  private def nanos(path : String) : UInt32
    File.info(path, follow_symlinks: false).modification_time.nanosecond.to_u32
  end

  # The nanoseconds a receiver can see: protocol 31 carries them, and below it
  # the sender's stamp has none.
  private def wire_nanos(sender_nsec : UInt32, protocol : Int32) : UInt32
    protocol >= 31 ? sender_nsec : 0_u32
  end

  private def window_args(window : Int32?) : Array(String)
    window ? ["--modify-window=#{window}"] : [] of String
  end

  private def update_options(window : Int32?) : Options
    Options.new(recursive: true, preserve_times: true, preserve_links: true,
      preserve_perms: true, modify_window: window, update: true)
  end

  # One file per stamp difference: the sender's copy is `delta` seconds newer
  # than the sink's, and the sizes differ.
  private def with_update_tree(&)
    root = File.join(Dir.tempdir, "openrsync-update-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      [source, dest, reference].each { |dir| Dir.mkdir_p(dir) }
      UPDATE_DELTAS.each do |delta|
        name = "d#{delta < 0 ? "m#{-delta}" : delta}.txt"
        File.write(File.join(source, name), "the sender's longer copy\n")
        File.utime(Time.unix(SENDER_STAMP + delta), Time.unix(SENDER_STAMP + delta),
          File.join(source, name))
        {dest, reference}.each do |sink|
          File.write(File.join(sink, name), "old\n")
          File.utime(Time.unix(SENDER_STAMP), Time.unix(SENDER_STAMP),
            File.join(sink, name))
        end
      end
      yield source, dest, reference
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def contents(root : String) : Hash(String, String)
    Dir.children(root).sort!.to_h { |name| {name, File.read(File.join(root, name))} }
  end

  private def options(window : Int32? = nil,
                      basedir : Array(String) = [] of String,
                      alt_base_mode : BaseMode = BaseMode::Off) : Options
    Options.new(recursive: true, preserve_times: true, preserve_links: true,
      preserve_perms: true, modify_window: window, basedir: basedir,
      alt_base_mode: alt_base_mode)
  end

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

  private def push(source : String, dest : String, protocol : Int32,
                   window : Int32) : Nil
    run_rsync(["-rt", "--modify-window=#{window}", "--protocol=#{protocol}",
               "-e", stand_in, "--rsync-path=#{server_binary}",
               "#{source}/", "host:#{dest}/"])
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

  # The reference run: stock rsync on both ends over an identical copy of the
  # source tree, with the same flags.
  private def stock(dest : String, args : Array(String)) : Nil
    source = File.join(File.dirname(dest), "source")
    output = IO::Memory.new
    status = Process.run("rsync", ["-rt"] + args + ["#{source}/", "#{dest}/"],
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

  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-window-prog-#{Random::Secure.hex(6)}")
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
      root = File.join(Dir.tempdir, "openrsync-window-server-#{Random::Secure.hex(6)}")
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

  # A source tree and two identical sinks. The source's names all carry the
  # sender's stamp; the sinks' copies are two seconds off, ten seconds off, or
  # exactly right, so one of each kind of decision is in play.
  private def with_pair(&)
    root = File.join(Dir.tempdir, "openrsync-window-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      Dir.mkdir_p(source)
      %w[near.txt far.txt exact.txt basis_only.txt].each do |name|
        path = File.join(source, name)
        File.write(path, "content of #{name}\n")
        File.utime(Time.unix(SENDER_STAMP), Time.unix(SENDER_STAMP), path)
      end

      seed(dest)
      seed(reference)
      yield source, dest, reference
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def seed(root : String) : Nil
    Dir.mkdir_p(root)
    {
      "near.txt"  => {NEAR_STAMP, "content of near.txt\n"},
      "far.txt"   => {FAR_STAMP, "content of far.txt\n"},
      "exact.txt" => {SENDER_STAMP, "content of exact.txt\n"},
    }.each do |name, (stamp, content)|
      path = File.join(root, name)
      File.write(path, content)
      File.utime(Time.unix(stamp), Time.unix(stamp), path)
    end
  end

  # A basis directory holding one of the sender's names at a stamp of its own.
  private def seed_basis(source : String, dest : String, name : String,
                         stamp : Int32) : String
    basis = File.join(File.dirname(dest), "basis")
    Dir.mkdir_p(basis)
    path = File.join(basis, name)
    File.write(path, File.read(File.join(source, name)))
    File.utime(Time.unix(stamp), Time.unix(stamp), path)
    basis
  end

  # Every name's modification time under a tree.
  private def stamps(root : String) : Hash(String, Int64)
    entries = {} of String => Int64
    prefix = root.ends_with?("/") ? root : "#{root}/"
    Dir.glob("#{prefix}**/*").sort!.each do |path|
      next if File.directory?(path) && !File.symlink?(path)

      entries[path[prefix.size..]] = mtime(path).to_i64
    end
    entries
  end

  private def mtime(path : String) : Int64
    File.info(path, follow_symlinks: false).modification_time.to_unix
  end

  private def inode(path : String) : UInt64
    FileIdentity.of(path)[1].to_u64!
  end
end
