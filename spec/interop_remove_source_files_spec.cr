require "./spec_helper"
require "file_utils"

# `--remove-source-files` against a *stock rsync 3.5.0*, in both roles and both
# directions.
#
# The option is a wire element rather than a local decision: a sending side only
# removes a source once the receiving side has reported that file as landed
# (`MSG_SUCCESS`), and that report has to travel *backwards* along a channel
# that is otherwise one-way. Below protocol 30 the receiving side therefore
# frames what it writes, which is what the pull cases here exercise; the push
# cases exercise the other end of the same message.
#
# What the reference does, measured: every file, link and special file whose
# copy landed is removed from the source, the source's *directories* stay, and
# what the sink holds is exactly what a run without the option leaves.
class InteropRemoveSourceFilesTest < Minitest::Test
  include OpenRsyncCrystalCore

  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  PROTOCOLS = [27, 30, 31]

  @@server : String?
  @@stand_in : String?

  # A pull removes what landed and keeps the source's shape, and the sink ends
  # up as a stock run of the same command leaves it.
  def test_a_pull_removes_what_landed
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        pull(options, source, dest, protocol)
        stock(source, reference)

        assert_equal %w[. sub sub/deep], source_shape(source),
          "the source did not keep its shape at protocol #{protocol}"
        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
      end
    end
  end

  # The same for a push into this side's *server* role, where the confirmation
  # is this side's to send and the client's to act on.
  def test_a_push_into_this_sides_server_removes_what_landed
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        push_into_server(source, dest, protocol)
        stock(source, reference)

        assert_equal %w[. sub sub/deep], source_shape(source),
          "the source did not keep its shape at protocol #{protocol}"
        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
      end
    end
  end

  # With `--delay-updates` the report waits for the rename out of the holding
  # directory, which for the last files is after the first round has ended.
  def test_a_delayed_update_still_removes_what_landed
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        pull(options(delay_updates: true), source, dest, protocol)
        stock(source, reference)

        assert_equal %w[. sub sub/deep], source_shape(source), "pull at protocol #{protocol}"
        assert_equal tree(reference), tree(dest), "pull at protocol #{protocol}"
      end

      with_pair do |source, dest, reference|
        push_into_server(source, dest, protocol, ["--delay-updates"])
        stock(source, reference)

        assert_equal %w[. sub sub/deep], source_shape(source), "push at protocol #{protocol}"
        assert_equal tree(reference), tree(dest), "push at protocol #{protocol}"
      end
    end
  end

  # And for a pull *from* this side's sending server, which is the case where
  # this side has to read a client's framed writes below protocol 30: a stock
  # client frames them because it is the one reporting, and a raw read here
  # would take the first frame header as an index.
  def test_a_pull_from_this_sides_server_removes_what_landed
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        pull_from_server(source, dest, protocol)
        stock(source, reference)

        assert_equal %w[. sub sub/deep], source_shape(source),
          "the source did not keep its shape at protocol #{protocol}"
        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
      end
    end
  end

  # Stock reports every file that is already up to date before it asks for any
  # of them, so a pull from this side's server can carry more reports ahead of
  # the first request than the wire once held (issue 170). Source and sink hold
  # the same 1100 files, and every one of them is a source that must go.
  def test_a_pull_from_this_sides_server_with_many_files_already_in_place
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference|
        [source, File.join(File.dirname(source), "twin"), dest, reference].each do |root|
          write_bulk(root)
        end

        pull_from_server(source, dest, protocol)
        stock(source, reference)

        assert_equal %w[. bulk sub sub/deep], source_shape(source),
          "a source was left behind at protocol #{protocol}"
        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
      end
    end
  end

  # The modern spelling is also told about a file the sink already held, so a
  # source whose copy never had to travel is removed too; the deprecated
  # `--remove-sent-files` only hears about files that really crossed. Measured
  # against stock, which keeps the up-to-date source under the old name.
  def test_the_two_spellings_differ_about_a_file_that_never_travelled
    with_pair do |source, dest, _reference|
      # The sink already holds `hello.txt` as the sender describes it.
      File.write(File.join(dest, "hello.txt"), File.read(File.join(source, "hello.txt")))
      copy_stamp(File.join(source, "hello.txt"), File.join(dest, "hello.txt"))
      assert_equal copy_stamp(File.join(source, "hello.txt"), File.join(dest, "hello.txt")),
        File.info(File.join(dest, "hello.txt")).modification_time

      pull(options(remove_source_files: 2), source, dest, 30)
      assert File.exists?(File.join(source, "hello.txt")),
        "--remove-sent-files removed a source that never travelled"
      refute File.exists?(File.join(source, "sub", "nested.txt")),
        "--remove-sent-files did not remove a source that did travel"
    end

    with_pair do |source, dest, _reference|
      File.write(File.join(dest, "hello.txt"), File.read(File.join(source, "hello.txt")))
      copy_stamp(File.join(source, "hello.txt"), File.join(dest, "hello.txt"))

      pull(options, source, dest, 30)
      refute File.exists?(File.join(source, "hello.txt")),
        "--remove-source-files left a source the sink already held"
    end
  end

  # With `-H` every name of a hard-linked file is reported once it is linked,
  # not only the one that travelled (issue 74), and a name that did not land is
  # not: what is left at the source and what the sink holds are a stock run's.
  def test_every_name_of_a_hard_linked_file_is_removed
    {"nothing held"           => NO_SETUP,
     "a name held"            => ->(d : String) { held_name(d, "d/y", "hello\n") },
     "a newer name, -u"       => ->(d : String) { held_name(d, "d/y", "newer\n", 1_900_000_000) },
     "a long file, --append"  => ->(d : String) { held_name(d, "e/z", "a longer text\n") },
     "an early long file, -a" => ->(d : String) { held_name(d, "a", "a longer text\n") },
    }.each do |label, setup|
      words = label.includes?("-u") ? ["-u"] : label.includes?("long") ? ["--append"] : [] of String
      [27, 29, 30, 31].each do |protocol|
        [[] of String, ["--no-inc-recursive"], ["--delay-updates"]].each do |more|
          next if words == ["--append"] && more == ["--delay-updates"]

          expected = moved(words + more, protocol, setup, pull: false, port: false)
          name = "#{label} #{more.join(' ')} at protocol #{protocol}"
          assert_equal expected, moved(words + more, protocol, setup, pull: false, port: true), "push, #{name}"
          assert_equal expected, moved(words + more, protocol, setup, pull: true, port: true), "pull from here, #{name}"
        end
      end
    end
  end

  # A file that fails its check is sent again, and is reported before the marker
  # that retires its chunk: stock ends the run over a later report (issue 77).
  def test_a_file_sent_again_is_reported_in_time
    setup = ->(d : String) {
      held_name(d, "a", "xx")
      held_name(d, "d/y", "yy")
      held_name(d, "e/z", "zz")
    }
    [27, 30, 31].each do |protocol|
      expected = moved(["--no-H", "--append-verify"], protocol, setup, pull: false, port: false)
      assert_equal expected, moved(["--no-H", "--append-verify"], protocol, setup, pull: false, port: true),
        "at protocol #{protocol}"
    end
  end

  NO_SETUP = ->(_d : String) { }

  private def held_name(dest : String, name : String, text : String, stamp = 1_600_000_000) : Nil
    path = File.join(dest, name)
    Dir.mkdir_p(File.dirname(path))
    File.write(path, text)
    File.utime(Time.unix(stamp), Time.unix(stamp), path)
  end

  # One file as `a`, `d/y`, `d/z` and `e/z`, moved by a stock client to or from
  # this side's server or stock's: the contents by name on both sides, and which
  # names of the sink are one file.
  private def moved(words : Array(String), protocol : Int32, setup : Proc(String, Nil),
                    pull : Bool, port : Bool) : {Array(String), Array(Array(String))}
    root = File.join(Dir.tempdir, "openrsync-move-#{Random::Secure.hex(6)}")
    source = File.join(root, "s")
    dest = File.join(root, "t")
    begin
      held_name(source, "a", "hello\n")
      {"d/y", "d/z", "e/z"}.each do |name|
        Dir.mkdir_p(File.dirname(File.join(source, name)))
        File.link(File.join(source, "a"), File.join(source, name))
      end
      Dir.mkdir_p(dest)
      setup.call(dest)
      remote = port ? ["--rsync-path=#{server_binary}"] : [] of String
      ends = pull ? ["host:#{source}/", "#{dest}/"] : ["#{source}/", "host:#{dest}/"]
      run_rsync(["-aH", "--remove-source-files", "--protocol=#{protocol}", "-e", stand_in] +
                remote + words + ends)
      {contents(source) + ["--"] + contents(dest), linked(dest)}
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def files(root : String) : Array(String)
    Dir.glob("#{root}/**/*").select { |path| File.file?(path) }.sort!
  end

  private def contents(root : String) : Array(String)
    files(root).map { |path| "#{path.lchop(root)}: #{File.read(path)}" }
  end

  private def linked(root : String) : Array(Array(String))
    files(root).group_by { |path| FileIdentity.of(path) }.values.map(&.map(&.lchop(root))).sort!
  end

  # A dry run confirms nothing and removes nothing.
  def test_a_dry_run_removes_nothing
    with_pair do |source, dest, _reference|
      before = source_shape(source)
      pull(options(dry_run: true), source, dest, 30)

      assert_equal before, source_shape(source)
      assert_empty Dir.children(dest)
    end
  end

  # The run is clean: a transfer that removed every source it sent still exits
  # 0, which is what the harness asserts for each of the cases above. A pull
  # with the option and nothing to do is clean as well.
  def test_a_second_run_has_nothing_left_to_remove
    with_pair do |source, dest, _reference|
      pull(options, source, dest, 30)
      left = source_shape(source)

      receiver = pull(options, source, dest, 30)

      assert_equal left, source_shape(source)
      assert_equal 0, receiver.errors
    end
  end

  private def options(remove_source_files : Int32 = 1,
                      dry_run : Bool = false, delay_updates : Bool = false) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, preserve_uids: false, preserve_gids: false,
      specials: true, remove_source_files: remove_source_files,
      delay_updates: delay_updates,
      dry_run: dry_run ? DryRun::Full : DryRun::Disabled)
  end

  # This side's receiving role against a stock sender.
  private def pull(options : Options, source : String, dest : String,
                   protocol : Int32) : Receiver
    argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"],
      protocol: protocol)
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol,
        generator_messages: true)
      Handshake.client(session)
      receiver = Receiver.new(session, options, dest, sources: ["#{source}/"])
      perform { receiver.run }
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
  def push_into_server(source : String, dest : String, protocol : Int32,
                       extra : Array(String) = [] of String) : Nil
    run_rsync(["-rltpD", "--remove-source-files", "--protocol=#{protocol}",
               "-e", stand_in, "--rsync-path=#{server_binary}"] + extra +
              ["#{source}/", "host:#{dest}/"])
  end

  # A stock client pulling from this side's server role.
  def pull_from_server(source : String, dest : String, protocol : Int32) : Nil
    run_rsync(["-rltpD", "--remove-source-files", "--protocol=#{protocol}",
               "-e", stand_in, "--rsync-path=#{server_binary}",
               "host:#{source}/", "#{dest}/"])
  end

  # Runs the receiving side with a deadline: a transfer that never finishes is
  # a wedged run and not a spec that should sit there.
  private def perform(&block : -> Nil) : Nil
    finished = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        block.call
      rescue error
        exception = error
      end
      finished.send(exception)
    end

    exception = select
    when result = finished.receive
      result
    when timeout(45.seconds)
      raise Error.new("the transfer did not finish within 45 seconds")
    end

    raise exception if exception
  end

  # The reference run: stock rsync on both ends, over a second copy of the same
  # source tree. It has to be a second copy because the run under test removes
  # the sources it sends, which would leave nothing for the reference to send.
  private def stock(source : String, dest : String) : Nil
    twin = File.join(File.dirname(source), "twin")
    output = IO::Memory.new
    status = Process.run("rsync", ["-rltpD", "--remove-source-files",
                                   "#{twin}/", "#{dest}/"],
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
      root = File.join(Dir.tempdir, "openrsync-remove-prog-#{Random::Secure.hex(6)}")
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
      root = File.join(Dir.tempdir, "openrsync-remove-server-#{Random::Secure.hex(6)}")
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

  # A source tree — a file, a nested file, a symlink and a fifo, all of which the
  # reference removes — and two identical, empty sinks.
  private def with_pair(&)
    root = File.join(Dir.tempdir, "openrsync-remove-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    twin = File.join(root, "twin")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      build_source(source)
      build_source(twin)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(reference)
      yield source, dest, reference
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The files a source and a sink hold in common: the same bytes and the same
  # stamp, so each is up to date on the receiving side.
  private def write_bulk(root : String) : Nil
    dir = File.join(root, "bulk")
    Dir.mkdir_p(dir)
    1100.times do |index|
      path = File.join(dir, "f#{index}.txt")
      File.write(path, "bulk #{index}\n")
      File.utime(Time.unix(1_600_000_000), Time.unix(1_600_000_000), path)
    end
  end

  private def build_source(root : String) : Nil
    Dir.mkdir_p(File.join(root, "sub", "deep"))
    File.write(File.join(root, "hello.txt"), "hello\n")
    File.write(File.join(root, "sub", "nested.txt"), "nested line\n" * 50)
    File.write(File.join(root, "sub", "deep", "more.txt"), "deeper\n" * 20)
    File.symlink("hello.txt", File.join(root, "hello.link"))
    LibC.mkfifo(File.join(root, "pipe"), 0o644_u16)

    old = Time.unix(1_600_000_000)
    %w[. sub sub/deep].each { |dir| File.utime(old, old, File.join(root, dir)) }
  end

  # Every directory under a tree, by name, which is all a source keeps once
  # every file it held has been removed.
  private def source_shape(root : String) : Array(String)
    dirs = [] of String
    prefix = root.ends_with?("/") ? root : "#{root}/"
    dirs << "."
    Dir.glob("#{prefix}**/*").each do |path|
      next unless File.directory?(path)

      dirs << path[prefix.size..]
    end
    dirs.sort!
  end

  # Paths, contents, link targets and modes: what the sink holds.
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
        elsif File.file?(path)
          "file:#{perms(path)}:#{File.read(path)}"
        else
          "special:#{perms(path)}"
        end
    end
    entries
  end

  private def perms(path : String) : String
    (File.info(path, follow_symlinks: false).permissions.value & 0o777).to_s(8)
  end

  private def copy_stamp(from : String, to : String) : Time
    stamp = File.info(from).modification_time
    File.utime(stamp, stamp, to)
    stamp
  end
end
