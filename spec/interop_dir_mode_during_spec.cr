require "./spec_helper"
require "file_utils"

# The mode a directory has while a transfer is still writing into it (issue 266),
# against stock rsync 3.5.0 as the other end.
#
# A directory is given its mode when the generator reaches it, before anything is
# put in it, and only its modification time waits for the end of the run. So at
# the moment the first byte of a file lands in a directory, the directory already
# has its mode: a `0700` one is not `0775` while its contents arrive, and a
# `0500` one is worked in as `0700` (the owner's `rwx` added) and gets `0500`
# when the run ends. None of this is timed: the test waits until a temporary file
# of the transfer is in the nested directory, which can only happen after that
# directory was set up, and then looks at the modes. The run is then ended by a
# signal to the client, so nothing waits on the transfer itself.
#
# Both roles are covered: a stock client pushing to this shard's server, and this
# shard's receiver pulling from a stock sender.
class InteropDirModeDuringTest < Minitest::Test
  include OpenRsyncCrystalCore

  DEADLINE = 60.seconds
  BIG      = 2_000_000
  BW_LIMIT =       200 # KiB per second, rsync's unit

  # The source modes of the nested directories, and what the destination held
  # before the run (nil: nothing).
  MODES = [0o700, 0o755, 0o500, 0o2750, 0o1777]
  PRE   = [nil, 0o777, 0o700]

  @@server : String? = nil

  # The mode a directory is worked in with under `-a`: the sent mode and the
  # owner's `rwx`, which a `500` directory gets for the run.
  private def during(mode : Int32) : Int32
    mode | 0o700
  end

  # Without `-p` a new directory takes the sent mode less the umask, and the
  # owner's `rwx` is added the same way.
  private def during_without_p(mode : Int32) : Int32
    (Permissions.dest_mode(mode.to_u32, nil, false, Permissions.default_perms) & 0o7777).to_i32 | 0o700
  end

  def test_a_stock_client_push_keeps_each_directory_at_its_mode_while_it_is_written
    each_case do |mode, pre, options|
      with_tree(mode, pre) do |root|
        client = push(root, options)
        begin
          wait_until("nothing reached the nested directory") { written?(root) }
          check_modes(root, options, mode, pre, "push")
        ensure
          client.signal(Signal::TERM) rescue nil
          client.wait rescue nil
        end
      end
    end
  end

  # This shard's receiver pulls from a stock sender. The check runs in a fiber
  # that sees the first file of the transfer, records what the directories hold,
  # and stops the receiver; the assertions are made back in the test.
  def test_a_pull_into_this_shard_keeps_each_directory_at_its_mode_while_it_is_written
    each_case do |mode, pre, options|
      with_tree(mode, pre) do |root|
        seen = Channel(Tuple(String, String)).new(1)
        dest = File.join(root, "dst")
        opts = Options.new(recursive: true, preserve_times: true,
          preserve_perms: options.includes?("-a"), preserve_links: true,
          bwlimit: BW_LIMIT.to_i64 * 1024)
        argv = ServerArgs.build(opts, :receiver, sources: ["#{File.join(root, "source")}/"],
          protocol: Session::DEFAULT_PROTOCOL)
        child = Transport::Child.new(argv)
        session = Session.new(Wire.new(child), local_version: Session::DEFAULT_PROTOCOL)
        Handshake.client(session)
        receiver = Receiver.new(session, opts, dest, sources: ["#{File.join(root, "source")}/"])
        spawn do
          wait_until("nothing reached the nested directory") { written?(root) }
          seen.send({mode_of(File.join(dest, "priv")), mode_of(File.join(dest, "priv", "sub"))})
          receiver.stop
        end
        begin
          receiver.run
        rescue Stopped
        ensure
          child.close rescue nil
        end
        priv, sub = receive_within(seen)
        assert_modes(priv, sub, mode, pre, options, "pull")
      end
    end
  end

  # The cases: each source mode with each destination state, with `-a`, and the
  # two modes that matter without `-p` (where the umask decides).
  private def each_case(&)
    MODES.each do |mode|
      PRE.each do |pre|
        yield mode, pre, ["-a"]
      end
    end
    [0o700, 0o500].each do |mode|
      yield mode, nil, ["-rt"]
    end
  end

  # Builds the source (`priv` with its mode, `priv/sub` with the same and a big
  # file in it, and a small file in `priv`) and the destination's pre-state.
  private def with_tree(mode : Int32, pre : Int32?, &)
    root = File.join(Dir.tempdir, "openrsync-dir-during-#{Random::Secure.hex(6)}")
    begin
      source = File.join(root, "source")
      dest = File.join(root, "dst")
      Dir.mkdir_p(File.join(source, "priv", "sub"))
      Dir.mkdir_p(dest)
      File.write(File.join(source, "priv", "a_secret"), "x\n")
      File.write(File.join(source, "priv", "sub", "big"), Random.new(266).random_bytes(BIG))
      File.chmod(File.join(source, "priv", "a_secret"), 0o644)
      File.chmod(File.join(source, "priv", "sub", "big"), 0o644)
      [File.join(source, "priv", "a_secret"), File.join(source, "priv", "sub", "big")].each do |path|
        File.utime(Time.unix(1_700_000_000), Time.unix(1_700_000_000), path)
      end
      File.chmod(File.join(source, "priv", "sub"), mode)
      File.chmod(File.join(source, "priv"), mode)
      if pre
        Dir.mkdir_p(File.join(dest, "priv", "sub"))
        File.chmod(File.join(dest, "priv"), pre)
        File.chmod(File.join(dest, "priv", "sub"), pre)
      end
      yield root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # Whether a file of the transfer is in the nested directory.
  private def written?(root : String) : Bool
    sub = File.join(root, "dst", "priv", "sub")
    Dir.exists?(sub) && Dir.children(sub).any? { |name| File.file?(File.join(sub, name)) }
  end

  private def check_modes(root : String, options : Array(String), mode : Int32,
                          pre : Int32?, role : String) : Nil
    priv = mode_of(File.join(root, "dst", "priv"))
    sub = mode_of(File.join(root, "dst", "priv", "sub"))
    assert_modes(priv, sub, mode, pre, options, role)
  end

  # The directory a file is being written into is open for its owner: its mode
  # is the mode it is worked in with. Its parent may already have its final mode
  # (a chunk that has retired is set then, as stock does), which is the mode it
  # keeps once the run ends; it is never wider than that or the working mode.
  private def assert_modes(priv : String, sub : String, mode : Int32, pre : Int32?,
                           options : Array(String), role : String) : Nil
    preserved = options.includes?("-a")
    work = preserved ? during(mode) : during_without_p(mode)
    final = preserved ? mode : (Permissions.dest_mode(mode.to_u32, nil, false, Permissions.default_perms) & 0o7777).to_i32
    label = "#{role} #{mode.to_s(8)} pre #{pre.try(&.to_s(8)) || "absent"} #{options.join(" ")}"
    assert_equal work.to_s(8), sub, "priv/sub while it is written, #{label}"
    assert_includes [final.to_s(8), work.to_s(8)], priv, "priv while it is written, #{label}"
  end

  private def mode_of(path : String) : String
    (Permissions.mode_of(File.info(path, follow_symlinks: false)) & 0o7777).to_s(8)
  end

  private def receive_within(channel : Channel(T)) : T forall T
    select
    when value = channel.receive
      value
    when timeout(DEADLINE)
      raise "the receiver did not report what the directories held"
    end
  end

  private def wait_until(what : String, &) : Nil
    deadline = Time.instant + DEADLINE
    until yield
      raise "#{what} within #{DEADLINE}" if Time.instant > deadline

      sleep 2.milliseconds
    end
  end

  # A stock client pushing to a server built from `spec/support/rsync_server.cr`.
  private def push(root : String, options : Array(String)) : Process
    stand_in = File.join(root, "ssh")
    File.write(stand_in, "#!/bin/sh\nshift\nexec /bin/sh -c \"$*\"\n")
    File.chmod(stand_in, 0o755)
    Process.new("rsync", ["--bwlimit=#{BW_LIMIT}"] + options +
                         ["-e", stand_in, "--rsync-path", server_binary,
                          "#{File.join(root, "source")}/", "host:#{File.join(root, "dst")}/"],
      output: Process::Redirect::Close, error: Process::Redirect::Close)
  end

  private def server_binary : String
    @@server ||= build_server
  end

  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-dir-during-bin-#{Random::Secure.hex(6)}")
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
