require "./spec_helper"
require "file_utils"

# A relative `--temp-dir` against stock rsync 3.5.0, in both roles (issue 251).
#
# Stock reads a relative `--temp-dir` from the destination, so `--temp-dir=t`
# is the sink's own `t`, not a directory of the process that was started. This
# port read it from its own working directory and refused the run. What these
# specs pin: the directory is taken from the sink, a missing one is refused
# after the list and before any file, a link at that name is refused rather
# than followed (a file built through it would be written outside the sink),
# and `--delete` treats the directory the way stock does.
class InteropRelativeTempDirTest < Minitest::Test
  include OpenRsyncCrystalCore

  # Protocols the in-process pull is run at: 27 has its own framing, 30 and 31
  # are the newer ones this port negotiates by default.
  PROTOCOLS = [27, 30, 31]

  # A stock client reaches this shard through a stand-in for ssh, which joins
  # the remote words and hands them to a shell (the same as the temporary
  # directory spec).
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  @@server : String?

  # A pull builds its files in `t` under the destination and moves them out of
  # it, and nothing is left there.
  def test_a_pull_takes_a_relative_temporary_directory_from_the_sink
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        Dir.mkdir_p(File.join(dest, "t"))
        options = pull_options(temp_dir: "t")
        argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"], protocol: protocol)

        run_client(argv, protocol) do |session|
          Receiver.new(session, options, dest, sources: ["#{source}/"]).run
        end

        assert_same_tree_but_temp source, dest
        assert_empty Dir.children(File.join(dest, "t")), "protocol #{protocol}"
      end
    end
  end

  # The server role: a stock client pushes with `--temp-dir=t` and this side
  # takes the directory from the sink it was given.
  def test_a_push_from_a_stock_client_takes_a_relative_temporary_directory_from_the_sink
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        Dir.mkdir_p(File.join(dest, "t"))
        run_rsync(["-a", "--temp-dir=t", "--protocol=#{protocol}", "-e", stand_in,
                   "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

        assert_same_tree_but_temp source, dest
        assert_empty Dir.children(File.join(dest, "t")), "protocol #{protocol}"
      end
    end
  end

  # A directory that is not in the sink is refused once the list is in, with
  # stock's reason and exit 1 in the server role, and nothing is written. The
  # sink is made first, as stock makes it.
  def test_a_missing_relative_temporary_directory_is_refused_before_any_file_is_written
    with_trees do |source, dest|
      options = pull_options(temp_dir: "t")
      argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"], protocol: 31)

      error = assert_raises(Error) do
        run_client(argv, 31) do |session|
          Receiver.new(session, options, dest, sources: ["#{source}/"]).run
        end
      end

      assert_includes error.message.to_s, "--temp-dir"
      assert_includes error.message.to_s, "is not a directory"
      assert_empty Dir.children(dest), "a file was written before the refusal"
    end
  end

  # A link at the directory's name, left by an earlier run, is refused before
  # the transfer and nothing is built through it.
  def test_a_relative_temporary_directory_that_is_a_link_is_refused
    with_trees do |source, dest, outside|
      File.symlink(outside, File.join(dest, "t"))
      options = pull_options(temp_dir: "t")
      argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"], protocol: 31)

      error = assert_raises(Error) do
        run_client(argv, 31) do |session|
          Receiver.new(session, options, dest, sources: ["#{source}/"]).run
        end
      end

      assert_includes error.message.to_s, "--temp-dir"
      assert_empty Dir.children(outside), "a file was built outside the sink"
    end
  end

  # The peer replaces the directory with a link inside the same run: the
  # names sort before the files, so the next file would be built through it.
  # Stock writes three temporary files outside the sink and exits 23; this side
  # refuses at the first file, exits 2, and writes nothing outside.
  def test_a_link_that_replaces_the_temporary_directory_in_the_run_is_refused
    with_trees do |source, dest, outside|
      File.symlink(outside, File.join(source, "a"))
      Dir.mkdir_p(File.join(dest, "a"))

      status, _ = rsync_status(["-a", "--temp-dir=a", "-e", stand_in,
                                "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])

      assert_equal 2, status
      assert_empty Dir.children(outside), "a temporary file was built outside the sink"
    end
  end

  # `--delete` removes a temporary directory the source does not have, which
  # stock does too: with the deletion during the transfer the next file has no
  # directory to be built in (23), and after it the transfer completes (0).
  def test_delete_treats_a_relative_temporary_directory_as_stock_does
    {"--delete" => 23, "--delete-after" => 0}.each do |option, expected|
      stock = delete_run(option, "rsync")
      port = delete_run(option, server_binary)

      assert_equal expected, stock[0], "stock status, #{option}"
      assert_equal stock, port, "port against stock, #{option}"
    end
  end

  private def delete_run(option : String, server : String) : {Int32, Hash(String, String)}
    with_trees do |source, dest|
      Dir.mkdir_p(File.join(dest, "t"))
      File.write(File.join(dest, "t", "junk"), "junk\n")

      status, _ = rsync_status(["-a", option, "--temp-dir=t", "-e", stand_in,
                                "--rsync-path=#{server}", "#{source}/", "host:#{dest}/"])
      {status, tree(dest)}
    end
  end

  # The fixture, with fixed times so the two sides compare equal. `outside` is
  # a directory beside the trees, for a link to point at.
  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-relative-temp-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    outside = File.join(root, "outside")
    begin
      build_fixture(source)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(outside)
      yield source, dest, outside
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def build_fixture(root : String) : Nil
    {
      "hello.txt"      => "hello\n",
      "empty.txt"      => "",
      "sub/nested.txt" => "nested line\n" * 200,
    }.each do |name, content|
      path = File.join(root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
    end
    File.symlink("hello.txt", File.join(root, "hello.link"))

    old = Time.unix(1_600_000_000)
    %w[hello.txt empty.txt sub/nested.txt].each { |file| File.utime(old, old, File.join(root, file)) }
    %w[. sub].each { |dir| File.utime(old, old, File.join(root, dir)) }
  end

  private def pull_options(temp_dir : String? = nil) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, temp_dir: temp_dir)
  end

  # Both trees hold the same files, with the scratch directory left out of the
  # destination's side (it is empty, and asserted apart).
  private def assert_same_tree_but_temp(expected : String, actual : String) : Nil
    assert_equal tree(expected), tree(actual).reject { |path, _| path == "t" }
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

  private def stand_in : String
    root = File.join(Dir.tempdir, "openrsync-relative-standin-#{Random::Secure.hex(6)}")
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
    root = File.join(Dir.tempdir, "openrsync-relative-server-bin-#{Random::Secure.hex(6)}")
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

  # Runs a stock client to the end and returns its status and output, without
  # raising on a failure: the statuses are what these specs compare.
  private def rsync_status(argv : Array(String)) : {Int32, String}
    output = IO::Memory.new
    status = Process.run("rsync", argv, output: output, error: output)
    {status.exit_code, output.to_s}
  end

  private def run_rsync(argv : Array(String)) : String
    status, output = rsync_status(argv)
    raise Error.new("rsync exited #{status}: #{output}") unless status == 0

    output
  end

  private def run_client(argv : Array(String),
                         protocol : Int32 = Session::DEFAULT_PROTOCOL,
                         &) : Nil
    child = Transport::Child.new(argv)
    session = Session.new(Wire.new(child), local_version: protocol)
    Handshake.client(session)
    yield session
    child.close_write
    stderr = child.stderr.gets_to_end
    status = child.wait(30.seconds)
    assert_equal 0, status, "rsync exited #{status}: #{stderr}"
  end
end
