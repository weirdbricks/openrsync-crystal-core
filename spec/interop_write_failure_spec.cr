require "./spec_helper"
require "file_utils"

# What a receiving server leaves when the file system refuses a write, against
# a stock rsync 3.5.0 in the same place (issue 63). The refusal is a file size
# limit, which needs no small disk and no privilege: with `SIGXFSZ` ignored a
# write past it fails with an errno, as one on a full disk does.
#
# The new file is smaller than this side's write buffer, so its only write is
# the last one, the one that must not come after the rename.
class InteropWriteFailureTest < Minitest::Test
  include OpenRsyncCrystalCore

  OLD_BYTES = "O" * 20_480
  NEW_BYTES = "N" * 20_000

  @@server : String?

  def test_a_refused_last_write_leaves_what_stock_leaves
    words = [[] of String, ["--fsync"], ["--backup"], ["--delay-updates"],
             ["--partial"], ["--partial-dir=.pd"], ["--temp-dir=."], ["--sparse"],
             ["--copy-dest=../basis"], ["--inplace"], ["--append"]]
    differing = [] of String
    words.each do |options|
      [27, 31].each do |protocol|
        stock = push("rsync", options, protocol)
        ours = push(server_binary, options, protocol)
        next if stock == ours

        differing << "#{options} at #{protocol}\n  stock #{stock}\n  ours  #{ours}"
      end
    end
    assert_empty differing, differing.join('\n')
  end

  # The client's status and every file in the destination, as its length and
  # first byte. A directory is named alone.
  private def push(server : String, options : Array(String),
                   protocol : Int32) : {Int32, Hash(String, String)}
    root = File.join(Dir.tempdir, "openrsync-refused-#{Random::Secure.hex(6)}")
    {"source", "dest", "basis"}.each { |name| Dir.mkdir_p(File.join(root, name)) }
    File.write(File.join(root, "source", "f"), NEW_BYTES)
    held = options.includes?("--append") ? NEW_BYTES[0, 100] : OLD_BYTES
    File.write(File.join(root, "dest", "f"), held)
    if options.any?(&.starts_with?("--copy-dest"))
      FileUtils.cp(File.join(root, "source", "f"), File.join(root, "basis", "f"))
      stamp = File.info(File.join(root, "source", "f")).modification_time
      File.utime(stamp, stamp, File.join(root, "basis", "f"))
    end

    limited = File.join(root, "limited")
    File.write(limited, "#!/bin/sh\ntrap '' XFSZ\nulimit -f 8\nexec #{server} \"$@\"\n")
    ssh = File.join(root, "ssh")
    File.write(ssh, "#!/bin/sh\nshift\nexec sh -c \"$*\"\n")
    {limited, ssh}.each { |path| File.chmod(path, 0o755) }

    dest = File.join(root, "dest")
    status = Process.run("rsync", ["-a", "-W", "--protocol=#{protocol}", *options,
                                   "-e", ssh, "--rsync-path=#{limited}",
                                   "#{root}/source/", "host:#{dest}/"])
    {status.exit_code, listing(dest)}
  ensure
    FileUtils.rm_rf(root) if root
  end

  private def listing(root : String) : Hash(String, String)
    found = {} of String => String
    Dir.glob("#{root}/**/*", match: File::MatchOptions.glob_default | File::MatchOptions::DotFiles).sort!.each do |path|
      name = path[root.size + 1..]
      # Stock keeps the unfinished copy of a delayed update for the next run and
      # this port drops it; the file itself is what must agree.
      next if name.starts_with?(".~tmp~")

      found[name] = File.directory?(path) ? "dir" : "#{File.size(path)} #{File.read(path)[0, 1]}"
    end
    found
  end

  private def server_binary : String
    @@server ||= begin
      directory = File.join(Dir.tempdir, "openrsync-refused-bin-#{Process.pid}")
      Dir.mkdir_p(directory)
      binary = File.join(directory, "rsync-server")
      status = Process.run("crystal", ["build", "--no-debug",
                                       File.expand_path("support/rsync_server.cr", __DIR__), "-o", binary],
        error: Process::Redirect::Inherit)
      raise "the server did not build" unless status.success?

      Minitest.after_run { FileUtils.rm_rf(directory) }
      binary
    end
  end
end
