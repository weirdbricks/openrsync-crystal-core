require "./spec_helper"
require "file_utils"

# A symlink that has to be followed and cannot be (issue 46): under `-L`, or
# under `--copy-unsafe-links` for an unsafe one, stock rsync 3.5.0 sends no
# entry for a link whose target is gone, is a loop or sits behind a directory
# this user cannot search. It says so, counts an I/O error (exit 23, and
# deletions stop unless `--ignore-errors`), and goes on. This port sent such a
# link as a link, with exit 0 and nothing to hold deletions back.
#
# The reference is stock to stock over the same tree. A stock client pulls from
# this shard's server (every list shape at 27, 30 and 31), and this shard's
# sender pushes to a stock server.
class InteropNoReferentTest < Minitest::Test
  DEADLINE = 60.seconds

  # Every run is `-a` plus these words, against the tree below.
  PULLS = [
    %w[-L], %w[-L --delete], %w[-L --delete --ignore-errors], %w[-L -n --delete],
    %w[-L --safe-links --delete], %w[-L --exclude=dang --exclude=loop
      --exclude=unsafe --exclude=viaLocked --delete],
    %w[--copy-unsafe-links --delete], %w[-k --delete],
    %w[-L --files-from=LIST],
    %w[-L --exclude=dang/ --exclude=loop/ --exclude=unsafe/ --delete],
    %w[-L --files-from=LIST --exclude=dang --delete],
  ]

  def test_a_stock_client_pull_matches_stock
    skip "needs a non-root user" if root?

    [27, 30, 31].each do |protocol|
      PULLS.each do |words|
        assert_matches_stock(:pull, words, protocol)
      end
      assert_matches_stock(:pull, %w[-L --delete --no-inc-recursive], protocol)
    end
  end

  def test_our_push_matches_stock
    skip "needs a non-root user" if root?

    [27, 30, 31].each do |protocol|
      [%w[-L], %w[-L --delete], %w[--copy-unsafe-links --delete], %w[-k --delete],
       %w[-L --exclude=dang/ --exclude=loop/ --exclude=unsafe/ --exclude=viaLocked --delete]].each do |words|
        assert_matches_stock(:push, words, protocol)
      end
    end
  end

  private record Outcome, exit_code : Int32, dest : Hash(String, String), errors : Int64

  private def assert_matches_stock(direction : Symbol, words : Array(String),
                                   protocol : Int32) : Nil
    what = "#{direction} #{words.join(' ')} at #{protocol}"
    reference = run(direction, words, protocol, ours: false)
    ours = run(direction, words, protocol, ours: true)

    if direction == :pull
      assert_equal reference.exit_code, ours.exit_code, what
    else
      assert_equal reference.exit_code == 0, ours.errors.zero?, "#{what}: errors #{ours.errors}"
    end
    assert_equal reference.dest, ours.dest, what
  end

  private def run(direction : Symbol, words : Array(String), protocol : Int32,
                  ours : Bool) : Outcome
    with_tree do |source, dest|
      words = words.map(&.sub("LIST", File.join(File.dirname(source), "list")))
      if direction == :pull
        peer = ours ? ["--rsync-path=#{server_binary}"] : [] of String
        argv = ["-a", "--protocol=#{protocol}", "-e", stand_in] + peer + words +
               ["host:#{source}/", "#{dest}/"]
        code = run_stock(argv)
        Outcome.new(code, tree(dest), 0_i64)
      elsif ours
        errors = push_ours(words, source, dest, protocol)
        Outcome.new(0, tree(dest), errors)
      else
        code = run_stock(["-a", "--protocol=#{protocol}"] + words + ["#{source}/", "#{dest}/"])
        Outcome.new(code, tree(dest), 0_i64)
      end
    end
  end

  # This shard's sender, speaking to a stock `--server` that writes `dest`.
  private def push_ours(words : Array(String), source : String, dest : String,
                        protocol : Int32) : Int64
    options = OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, preserve_links: true,
      copy_links: words.includes?("-L"), copy_dirlinks: words.includes?("-k"),
      copy_unsafe_links: words.includes?("--copy-unsafe-links"),
      del: words.includes?("--delete") ? OpenRsyncCrystalCore::DeleteMode::During : OpenRsyncCrystalCore::DeleteMode::None)
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender,
      sources: ["#{source}/"], sink: dest, protocol: protocol)
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol)
    done = Channel(Int64 | Exception).new(1)
    spawn do
      OpenRsyncCrystalCore::Handshake.client(session)
      rules = OpenRsyncCrystalCore::Rules.new
      words.each { |word| rules.add("- #{word.lchop("--exclude=")}") if word.starts_with?("--exclude=") }
      sender = OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"], rules)
      sender.run
      done.send(sender.errors)
    rescue error
      done.send(error)
    end

    result = select
    when value = done.receive
      value
    when timeout(DEADLINE)
      child.terminate
      flunk "the push at #{protocol} did not finish"
    end
    raise result if result.is_a?(Exception)

    child.close_write
    child.wait(DEADLINE)
    result
  end

  # A file, and a link of each kind that cannot be followed: `dang` (gone),
  # `loop` (itself), `unsafe` (absolute and gone), `viaLocked` (its target is
  # in a directory beside the source that cannot be searched), plus a link that works. The sink
  # holds `stale`, which only a run that deletes may remove.
  private def with_tree(&)
    root = File.join(Dir.tempdir, "openrsync-no-referent-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(File.join(root, "locked"))
      Dir.mkdir_p(dest)
      File.write(File.join(source, "f"), "f\n")
      File.write(File.join(root, "locked", "x"), "x\n")
      File.symlink("nothere", File.join(source, "dang"))
      File.symlink("loop", File.join(source, "loop"))
      File.symlink("/nonexistent/abs", File.join(source, "unsafe"))
      File.symlink("../locked/x", File.join(source, "viaLocked"))
      File.symlink("f", File.join(source, "good"))
      File.write(File.join(dest, "stale"), "stale\n")
      File.write(File.join(root, "list"), "f\ndang\n")
      File.chmod(File.join(root, "locked"), 0o600)
      yield source, dest
    ensure
      File.chmod(File.join(root, "locked"), 0o700) rescue nil
      FileUtils.rm_rf(root)
    end
  end

  private def tree(root : String) : Hash(String, String)
    entries = {} of String => String
    prefix = "#{root}/"
    Dir.glob("#{prefix}**/*", match: File::MatchOptions::DotFiles).sort!.each do |path|
      info = File.info(path, follow_symlinks: false)
      entries[path[prefix.size..]] =
        if info.symlink?
          "link:#{File.readlink(path)}"
        else
          info.directory? ? "dir" : "file:#{File.read(path)}"
        end
    end
    entries
  end

  private def root? : Bool
    LibC.geteuid.zero?
  end

  private def run_stock(argv : Array(String)) : Int32
    process = Process.new("rsync", argv, output: Process::Redirect::Close,
      error: Process::Redirect::Close, env: {} of String => String)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    select
    when status = finished.receive
      status.exit_code
    when timeout(DEADLINE)
      process.terminate(graceful: false)
      flunk "rsync did not finish: #{argv}"
    end
  end

  private def stand_in : String
    @@stand_in ||= begin
      path = File.join(Dir.tempdir, "openrsync-no-referent-stand-in-#{Random::Secure.hex(6)}")
      File.write(path, "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n")
      File.chmod(path, 0o755)
      at_exit { File.delete(path) rescue nil }
      path
    end
  end

  @@stand_in : String?
  @@server : String?

  private def server_binary : String
    @@server ||= begin
      root = File.join(Dir.tempdir, "openrsync-no-referent-bin-#{Random::Secure.hex(6)}")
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
end
