require "./spec_helper"
require "file_utils"

# Focused regressions for issues 152, 156, 158, 159, 160, 165 and 166,
# measured against stock rsync 3.5.0 where the issue names it.
class IssuesCTest < Minitest::Test
  include OpenRsyncCrystalCore

  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  STAMP     = Time.unix(1_600_000_000)
  OLD_STAMP = Time.unix(1_500_000_000)

  @@server : String?
  @@stand_in : String?

  # 152: two files with the same >32-byte attribute set must not each ask for
  # the value; stock's sender releases it after the first request.
  def test_identical_long_attribute_sets_are_requested_once_pull_and_push
    [30, 31].each do |protocol|
      with_root do |root|
        source = File.join(root, "source")
        dest = File.join(root, "dest")
        Dir.mkdir_p(source)
        Dir.mkdir_p(dest)
        value = "A" * 100
        begin
          %w[f1 f2].each do |name|
            path = File.join(source, name)
            File.write(path, "#{name}\n")
            File.utime(STAMP, STAMP, path)
            spec_set_xattr(path, "user.t", value)
          end
        rescue
          skip "this file system takes no user.* attributes"
        end

        options = Options.new(recursive: true, preserve_times: true,
          preserve_perms: true, preserve_links: true, xattrs: true)
        receiver = pull(options, source, dest, protocol)
        assert_equal 0, receiver.errors
        %w[f1 f2].each do |name|
          target = File.join(dest, name)
          assert_equal "#{name}\n", File.read(target)
          assert_equal value, spec_xattr_text(target, "user.t")
        end

        # The same pair as an attribute-only update: both entries share the
        # set and wait for the one answer instead of applying a digest early.
        updated = "B" * 100
        %w[f1 f2].each do |name|
          spec_set_xattr(File.join(source, name), "user.t", updated)
        end
        receiver = pull(options, source, dest, protocol)
        assert_equal 0, receiver.errors
        %w[f1 f2].each do |name|
          assert_equal updated, spec_xattr_text(File.join(dest, name), "user.t")
        end

        push_dest = File.join(root, "push-dest")
        Dir.mkdir_p(push_dest)
        push(source, push_dest, ["-aX"], protocol)
        %w[f1 f2].each do |name|
          assert_equal updated, spec_xattr_text(File.join(push_dest, name), "user.t")
        end
      end
    end
  end

  # 156: setuid, setgid and sticky bits are part of the mode when a link-dest
  # copy is compared and when an in-place backup is copied.
  def test_full_mode_is_used_for_basis_links_and_backups
    with_root do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      base = File.join(root, "base")
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(base)
      File.write(File.join(source, "f"), "same\n")
      File.chmod(File.join(source, "f"), 0o4755)
      File.utime(STAMP, STAMP, File.join(source, "f"))
      File.copy(File.join(source, "f"), File.join(base, "f"))
      File.chmod(File.join(base, "f"), 0o4755)
      File.utime(STAMP, STAMP, File.join(base, "f"))

      options = Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_links: true, basedir: [base],
        alt_base_mode: BaseMode::Link)
      pull(options, source, dest, 31)
      assert_equal FileIdentity.of(File.join(base, "f")),
        FileIdentity.of(File.join(dest, "f")),
        "a 4755 basis copy was copied instead of linked"

      # ... and an in-place backup keeps the setting bits it copied.
      old_dest = File.join(root, "inplace")
      Dir.mkdir_p(old_dest)
      old = File.join(old_dest, "f")
      File.write(old, "old\n")
      File.chmod(old, 0o4755)
      File.utime(OLD_STAMP, OLD_STAMP, old)
      changed = File.join(root, "changed")
      Dir.mkdir_p(changed)
      File.write(File.join(changed, "f"), "new content\n")
      File.chmod(File.join(changed, "f"), 0o4755)
      File.utime(STAMP, STAMP, File.join(changed, "f"))
      backup_options = Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_links: true, inplace: true,
        backup: true)
      pull(backup_options, changed, old_dest, 31)
      assert_equal 0o4755, mode(File.join(old_dest, "f~")),
        "an in-place backup lost its setuid bit"
    end
  end

  # 156: an unchanged directory's setting bits are compared in the itemized
  # report, so a second run says nothing about it.
  def test_a_setgid_directory_is_not_itemized_again
    with_root do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      Dir.mkdir_p(File.join(source, "sg"))
      Dir.mkdir_p(dest)
      File.chmod(File.join(source, "sg"), 0o2755)
      File.utime(STAMP, STAMP, File.join(source, "sg"))
      options = Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_links: true)
      pull(options, source, dest, 31)

      report = IO::Memory.new
      pull(options, source, dest, 31, report: report)
      refute report.to_s.includes?("sg"),
        "a second run itemized an unchanged 2755 directory: #{report}"
    end
  end

  # 158: an unchanged symlink is left alone by -b --link-dest, and 159:
  # --compare-dest only leaves a symlink out when its preserved attributes
  # agree too.
  def test_symlinks_under_link_dest_and_compare_dest
    with_root do |root|
      source = File.join(root, "source")
      base = File.join(root, "base")
      dest = File.join(root, "dest")
      Dir.mkdir_p(source)
      Dir.mkdir_p(base)
      Dir.mkdir_p(dest)
      File.symlink("t", File.join(source, "l"))
      File.symlink("t", File.join(base, "l"))
      File.symlink("t", File.join(dest, "l"))
      [source, base, dest].each { |dir| stamp_link(File.join(dir, "l"), STAMP) }
      before = FileIdentity.of(File.join(dest, "l"))
      options = Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_links: true, backup: true,
        basedir: [base], alt_base_mode: BaseMode::Link)
      pull(options, source, dest, 31)
      assert_equal ["l"], Dir.children(dest).sort,
        "an unchanged symlink was backed up again"
      assert_equal before, FileIdentity.of(File.join(dest, "l")),
        "an unchanged symlink was replaced"

      # 159: same target, older base stamp - the link must be made.
      compare_root = File.join(root, "compare")
      csource = File.join(compare_root, "source")
      cbase = File.join(compare_root, "base")
      cdest = File.join(compare_root, "dest")
      Dir.mkdir_p(csource)
      Dir.mkdir_p(cbase)
      Dir.mkdir_p(cdest)
      File.symlink("t", File.join(csource, "l"))
      File.symlink("t", File.join(cbase, "l"))
      stamp_link(File.join(csource, "l"), STAMP)
      stamp_link(File.join(cbase, "l"), OLD_STAMP)
      compare_options = Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_links: true, basedir: [cbase],
        alt_base_mode: BaseMode::Compare)
      pull(compare_options, csource, cdest, 31)
      assert File.symlink?(File.join(cdest, "l")),
        "compare-dest left out a symlink whose attributes differed"
      assert_equal "t", File.readlink(File.join(cdest, "l"))
    end
  end

  # 160: a read-only file under --fake-super stores its stat (without -p too)
  # and stores the masked mode a run without -p describes.
  def test_fake_super_stores_a_read_only_stat_and_masked_modes
    with_root do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "f"), "hello\n")
      File.chmod(File.join(source, "f"), 0o444)
      File.utime(STAMP, STAMP, File.join(source, "f"))

      options = Options.new(recursive: true, preserve_times: true,
        preserve_links: true, fake_super: true)
      receiver = pull(options, source, dest, 31, umask: 0o022)
      assert_equal 0, receiver.errors
      target = File.join(dest, "f")
      assert_equal 0o644, mode(target)
      assert_equal "100444 0,0 0:0", spec_xattr_text(target, "user.rsync.%stat")

      # A second unchanged run keeps the stored stat and the landed mode.
      receiver = pull(options, source, dest, 31, umask: 0o022)
      assert_equal 0, receiver.errors
      assert_equal 0o644, mode(target)
      assert_equal "100444 0,0 0:0", spec_xattr_text(target, "user.rsync.%stat")

      # With -p the same file still lands writable and stores 100444.
    end

    with_root do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "f"), "hello\n")
      File.chmod(File.join(source, "f"), 0o444)
      File.utime(STAMP, STAMP, File.join(source, "f"))
      uid = File.info(File.join(source, "f")).owner_id.to_u32
      gid = File.info(File.join(source, "f")).group_id.to_u32
      options = Options.new(recursive: true, preserve_times: true,
        preserve_links: true, preserve_perms: true, preserve_uids: true,
        preserve_gids: true, fake_super: true)
      receiver = pull(options, source, dest, 31, umask: 0o022)
      assert_equal 0, receiver.errors
      target = File.join(dest, "f")
      assert_equal 0o644, mode(target)
      assert_equal "100444 0,0 #{uid}:#{gid}",
        spec_xattr_text(target, "user.rsync.%stat")
    end

    # Without -p, the stat stores the mode the run lands: masked by the umask,
    # not the sender's raw mode.
    with_root do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      %w[f666 f4755].each_with_index do |name, index|
        path = File.join(source, name)
        File.write(path, "#{index}\n")
        File.chmod(path, name == "f666" ? 0o666 : 0o4755)
        File.utime(STAMP, STAMP, path)
      end
      File.symlink("f666", File.join(source, "l"))
      options = Options.new(recursive: true, preserve_times: true,
        preserve_links: true, fake_super: true)
      receiver = pull(options, source, dest, 31, umask: 0o002)
      assert_equal 0, receiver.errors
      assert_equal 0o664, mode(File.join(dest, "f666"))
      assert_equal "100664 0,0 0:0",
        spec_xattr_text(File.join(dest, "f666"), "user.rsync.%stat")
      assert_equal 0o755, mode(File.join(dest, "f4755"))
      assert_equal "100755 0,0 0:0",
        spec_xattr_text(File.join(dest, "f4755"), "user.rsync.%stat")
      assert_equal "120775 0,0 0:0",
        spec_xattr_text(File.join(dest, "l"), "user.rsync.%stat")
    end
  end

  # 165: without -p a file built from a --copy-dest or --fuzzy basis copy
  # keeps the copy's mode, not the sender's.
  def test_a_basis_copy_lends_its_mode_without_preserve_perms
    with_root do |root|
      source = File.join(root, "source")
      base = File.join(root, "base")
      dest = File.join(root, "dest")
      Dir.mkdir_p(source)
      Dir.mkdir_p(base)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "f"), "1234567890\n")
      File.chmod(File.join(source, "f"), 0o600)
      File.utime(STAMP, STAMP, File.join(source, "f"))
      File.write(File.join(base, "f"), "abcdefghij\n")
      File.chmod(File.join(base, "f"), 0o644)
      File.utime(OLD_STAMP, OLD_STAMP, File.join(base, "f"))
      options = Options.new(recursive: true, preserve_times: true,
        preserve_links: true, basedir: [base], alt_base_mode: BaseMode::Copy)
      pull(options, source, dest, 31, umask: 0o022)
      assert_equal "1234567890\n", File.read(File.join(dest, "f"))
      assert_equal 0o644, mode(File.join(dest, "f")),
        "a file built from a copy-dest basis took the sender's mode"

      fsource = File.join(root, "fsource")
      fdest = File.join(root, "fdest")
      Dir.mkdir_p(fsource)
      Dir.mkdir_p(fdest)
      File.write(File.join(fsource, "foo.bar"), "1234567890\n")
      File.chmod(File.join(fsource, "foo.bar"), 0o600)
      File.utime(STAMP, STAMP, File.join(fsource, "foo.bar"))
      File.write(File.join(fdest, "foo.baz"), "abcdefghij\n")
      File.chmod(File.join(fdest, "foo.baz"), 0o644)
      File.utime(OLD_STAMP, OLD_STAMP, File.join(fdest, "foo.baz"))
      fuzzy = Options.new(recursive: true, preserve_times: true,
        preserve_links: true, fuzzy: 1)
      pull(fuzzy, fsource, fdest, 31, umask: 0o022)
      assert_equal 0o644, mode(File.join(fdest, "foo.bar")),
        "a file built from a fuzzy basis took the sender's mode"
    end
  end

  # 166: --inplace -b names the backup as the delta basis, so blocks the
  # in-place write has already passed can still be matched.
  def test_inplace_backup_uses_the_backup_as_the_basis
    with_root do |root|
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      half = 524_288
      first = Bytes.new(half) { |i| ((i * 37 + 11) & 0xff).to_u8 }
      second = Bytes.new(half) { |i| ((i * 53 + 7) & 0xff).to_u8 }
      source_bytes = IO::Memory.new.tap { |io| io.write(second); io.write(first) }.to_slice
      dest_bytes = IO::Memory.new.tap { |io| io.write(first); io.write(second) }.to_slice
      File.write(File.join(source, "f"), source_bytes)
      File.chmod(File.join(source, "f"), 0o644)
      File.utime(STAMP, STAMP, File.join(source, "f"))
      File.write(File.join(dest, "f"), dest_bytes)
      File.chmod(File.join(dest, "f"), 0o644)
      File.utime(OLD_STAMP, OLD_STAMP, File.join(dest, "f"))

      options = Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_links: true, inplace: true,
        backup: true)
      receiver = pull(options, source, dest, 31)
      assert_equal 0, receiver.errors
      assert_equal source_bytes, File.read(File.join(dest, "f")).to_slice
      assert_equal dest_bytes, File.read(File.join(dest, "f~")).to_slice
      assert receiver.stats.matched > half,
        "the backup was not used as the delta basis (matched #{receiver.stats.matched})"
      assert receiver.stats.unmatched < 4096,
        "the sender fell back to literals (#{receiver.stats.unmatched} bytes) because " \
        "the request did not name the backup basis"

      # The same arrangement through the server role: a stock client sends.
      push_source = File.join(root, "push-source")
      push_dest = File.join(root, "push-dest")
      Dir.mkdir_p(push_source)
      Dir.mkdir_p(push_dest)
      File.write(File.join(push_source, "f"), source_bytes)
      File.chmod(File.join(push_source, "f"), 0o644)
      File.utime(STAMP, STAMP, File.join(push_source, "f"))
      File.write(File.join(push_dest, "f"), dest_bytes)
      File.chmod(File.join(push_dest, "f"), 0o644)
      File.utime(OLD_STAMP, OLD_STAMP, File.join(push_dest, "f"))
      output = push(push_source, push_dest,
        ["-a", "--no-whole-file", "--stats", "--inplace", "-b"], 31)
      assert_equal source_bytes, File.read(File.join(push_dest, "f")).to_slice
      assert_equal dest_bytes, File.read(File.join(push_dest, "f~")).to_slice
      literal = output.match!(/Literal data: ([\d,]+) bytes/)[1].delete(',').to_i64
      assert literal < 4096,
        "the stock sender fell back to #{literal} literal bytes against the server"
    end
  end

  private def with_root(&)
    root = File.join(Dir.tempdir, "openrsync-issues-c-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      yield root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def pull(options : Options, source : String, dest : String,
                   protocol : Int32, umask : Int32? = nil,
                   report : IO? = nil) : Receiver
    previous = umask ? LibC.umask(umask) : nil
    begin
      argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"],
        protocol: protocol)
      child = Transport::Child.new(argv)
      begin
        session = Session.new(Wire.new(child), local_version: protocol)
        Handshake.client(session)
        receiver = Receiver.new(session, options, dest, sources: ["#{source}/"])
        receiver.itemize_io = report
        receiver.run
        child.close_write
        stderr = child.stderr.gets_to_end
        status = child.wait(30.seconds)
        assert_equal 0, status, "rsync exited #{status}: #{stderr}"
        assert_equal "", stderr
        receiver
      ensure
        child.close
      end
    ensure
      LibC.umask(previous) if previous
    end
  end

  private def push(source : String, dest : String, args : Array(String),
                   protocol : Int32) : String
    run_rsync(args + ["--protocol=#{protocol}", "-e", stand_in,
                      "--rsync-path=#{server_binary}",
                      "#{source}/", "host:#{dest}/"])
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
    assert_equal "", diagnostics.to_s, "the client complained on stderr"
    output.to_s
  end

  private def stamp_link(path : String, at : Time) : Nil
    times = uninitialized LibC::Timespec[2]
    times[0] = LibC::Timespec.new(tv_sec: at.to_unix, tv_nsec: at.nanosecond)
    times[1] = times[0]
    LibC.utimensat(LibC::AT_FDCWD, path, times, LibC::AT_SYMLINK_NOFOLLOW)
  end

  private def mode(path : String) : UInt32
    Permissions.mode_of(File.info(path, follow_symlinks: false)) & 0o7777_u32
  end

  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-issues-c-prog-#{Random::Secure.hex(6)}")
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
    root = File.join(Dir.tempdir, "openrsync-issues-c-server-#{Random::Secure.hex(6)}")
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
