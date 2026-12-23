require "./spec_helper"
require "file_utils"

# A name whose backup copy cannot be made, against a *stock rsync 3.5.0* (issue
# 261).
#
# A symlink, a hard-link follower or a fifo that a transfer replaces is copied
# into the backup directory first. Where that copy cannot be made (a read-only
# backup directory, a copy directory that cannot be created, a backup directory
# that is a file), stock replaces the name anyway, without its copy, which throws
# away the only copy of what `--backup` was asked to keep. The port keeps the name
# as it was, says the step that failed as stock says it, counts one failed entry,
# transfers every other name, and ends with exit 23. That is the one place the
# port differs from stock on purpose.
#
# A regular file whose rename cannot make its copy still ends the run with exit
# 11 or 12, as it did before (issue 259); stock's own number for it depends on
# the protocol.
class InteropCopyRefusedTest < Minitest::Test
  include OpenRsyncCrystalCore

  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  PROTOCOLS = [27, 29, 30, 31]

  # What the sink holds at `f`, and the type that name must still have after a
  # refused transfer.
  SINK_TYPES = {"link" => File::Type::Symlink, "fifo" => File::Type::Pipe, "file" => File::Type::File}

  # One side of a pair: its exit status, everything it printed, and the sink and
  # backup directory it wrote.
  record Run, status : Int32, output : String, dest : String, backup : String

  @@server : String?
  @@stand_in : String?

  # The sink's `f` (under *prefix*): a symlink to `old`, a regular file, or a fifo.
  private def build_sink(dir : String, sink : String, prefix : String) : Nil
    Dir.mkdir_p(File.join(dir, prefix))
    path = File.join(dir, prefix, "f")
    case sink
    when "link" then File.symlink("old", path)
    when "file" then File.write(path, "oldold\n")
    when "fifo" then make_fifo(path)
    end
    finish_times(dir)
  end

  # The source's `f` (under *prefix*) is a regular file, a symlink to `newer`, a
  # fifo, a hard-link follower of the regular leader `a`, or absent. The name `z`
  # beside it is always there, so the run has another name to transfer.
  private def build_source(dir : String, source : String, prefix : String) : Nil
    Dir.mkdir_p(File.join(dir, prefix))
    path = File.join(dir, prefix, "f")
    case source
    when "file" then File.write(path, "newnew\n")
    when "link" then File.symlink("newer", path)
    when "fifo" then make_fifo(path)
    when "hl"
      File.write(File.join(dir, prefix, "a"), "newnew\n")
      File.link(File.join(dir, prefix, "a"), path)
    end
    File.write(File.join(dir, prefix, "z"), "zz\n")
    finish_times(dir)
    # A regular file is judged by its stamp as well as its size, so the source's
    # differs from the sink's (which is 2020), as a new file's would.
    File.utime(Time.utc(2021, 1, 1), Time.utc(2021, 1, 1), path) if File.file?(path)
  end

  private def make_fifo(path : String) : Nil
    status = Process.run("mkfifo", [path])
    raise Error.new("mkfifo #{path} failed") unless status.success?
  end

  # The same stamp for every name of a tree, links included, so the quick check
  # does not depend on the second the tree was made in.
  private def finish_times(dir : String) : Nil
    Process.run("find", [dir, "-exec", "touch", "-h", "-d", "2020-01-01", "{}", "+"])
  end

  # Pushes the same source to a sink of the same shape twice: once to this port's
  # server, and once to stock's. *backup* is the shape of the backup directory:
  # `read-only` (it cannot take a copy), `file` (a file is in its way), `writable`,
  # or `none` (the copies go beside the names, with `--suffix`).
  private def push_pair(root : String, sink : String, source : String, prefix : String,
                        protocol : Int32, backup : String, extra : Array(String) = [] of String) : {Run, Run}
    runs = ["port", "stock"].map do |side|
      dest = File.join(root, side, "dest")
      # A relative shape keeps its backup directory inside the destination, which
      # is where a relative `--backup-dir` names it (issue 265).
      relative = backup.ends_with?("-relative")
      bk = relative ? File.join(dest, "bk") : File.join(root, side, "bk")
      build_source(File.join(root, side, "source"), source, prefix)
      build_sink(dest, sink, prefix)
      case backup.rchop("-relative")
      when "read-only" then Dir.mkdir(bk); File.chmod(bk, 0o555)
      when "file"      then File.write(bk, "blocker\n")
      when "writable"  then Dir.mkdir(bk)
        # A dangling link is the backup directory (`bk` -> `nowhere`), or a directory
        # whose `sub` is one (issue 265).
      when "dangling"     then File.symlink("nowhere", bk)
      when "dangling-sub" then Dir.mkdir(bk); File.symlink("nowhere", File.join(bk, "sub"))
      end
      argv = ["-aH", "-b", "--protocol=#{protocol}"] + extra
      argv += backup == "none" ? ["--suffix=.bak"] : ["--backup-dir=#{relative ? "bk" : bk}"]
      argv += ["-e", stand_in]
      argv += ["--rsync-path=#{server_binary}"] if side == "port"
      argv += ["#{File.join(root, side, "source")}/", "host:#{dest}/"]
      status, output = run_rsync_output(argv)
      Run.new(status, output, dest, bk)
    end
    {runs[0], runs[1]}
  end

  private def with_root(& : String ->) : Nil
    root = File.join(Dir.tempdir, "openrsync-copy-refused-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      yield root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-copy-refused-prog-#{Random::Secure.hex(6)}")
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
      root = File.join(Dir.tempdir, "openrsync-copy-refused-bin-#{Random::Secure.hex(6)}")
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

  # The exit status and everything the run printed, stderr included.
  private def run_rsync_output(argv : Array(String)) : {Int32, String}
    output = IO::Memory.new
    process = Process.new("rsync", argv, output: output, error: output)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    select
    when result = finished.receive
      {result.exit_code, output.to_s}
    when timeout(2.minutes)
      process.terminate(graceful: false)
      raise Error.new("rsync did not finish: #{argv}")
    end
  end

  # The line stock says for the step that failed with a copy of *sink* at *bk*.
  private def step_line(sink : String, bk : String) : String
    case sink
    when "link" then %(link "#{bk}/f" -> "old": Permission denied (13))
    when "fifo" then %(mknod "#{bk}/f" failed: Permission denied (13))
    else             %(open "#{bk}/f": Permission denied (13))
    end
  end

  # A name the sink holds as a symlink, a fifo or a regular file, and which the
  # source replaces with a kind the copy cannot be made for: the port keeps the
  # name, says the step, exits 23 as stock does, and transfers the other name.
  # Stock replaces the name without its copy, which the port does not do.
  def test_a_name_whose_copy_cannot_be_made_is_kept_and_the_run_goes_on
    cases = [{"link", "file"}, {"link", "link"}, {"link", "fifo"}, {"link", "hl"},
             {"fifo", "file"}, {"fifo", "link"}, {"fifo", "hl"},
             {"file", "link"}, {"file", "fifo"}]
    cases.each do |sink, source|
      PROTOCOLS.each do |protocol|
        with_root do |root|
          port, stock = push_pair(root, sink, source, "", protocol, "read-only")
          label = "sink #{sink}, source #{source}, protocol #{protocol}"

          assert_equal 23, stock.status, "stock's run is not the premise of this test (#{label})"
          assert_equal stock.status, port.status, "the exit status differs from stock (#{label}): #{port.output}"
          assert_includes port.output, step_line(sink, port.backup), "the step is not said (#{label})"
          assert_empty Dir.children(port.backup), "a copy was made (#{label})"

          kept = File.info(File.join(port.dest, "f"), follow_symlinks: false)
          assert_equal SINK_TYPES[sink], kept.type, "the name was replaced (#{label})"
          if sink == "link"
            assert_equal "old", File.readlink(File.join(port.dest, "f")), "the link changed (#{label})"
          elsif sink == "file"
            assert_equal "oldold\n", File.read(File.join(port.dest, "f")), "the bytes changed (#{label})"
          end
          assert_equal "zz\n", File.read(File.join(port.dest, "z")), "a sibling name was not transferred (#{label})"
        end
      end
    end
  end

  # A regular file whose rename cannot make its copy ends the run, as stock's does
  # (exit 11, or 12 below protocol 31, as measured), and keeps the bytes it had
  # (issue 259).
  def test_a_regular_file_whose_rename_copy_cannot_be_made_still_ends_the_run
    PROTOCOLS.each do |protocol|
      with_root do |root|
        port, stock = push_pair(root, "file", "file", "", protocol, "read-only")
        label = "protocol #{protocol}"

        assert_includes [11, 12], stock.status, "stock's run is not the premise of this test (#{label})"
        assert_equal stock.status, port.status, "the exit status differs from stock (#{label})"
        assert_equal "oldold\n", File.read(File.join(port.dest, "f")), "the bytes were lost (#{label})"
      end
    end
  end

  # `--delete` does not take a symlink whose copy cannot be made: the name stays,
  # the step is said, and the run exits 23. Stock takes the link without its copy.
  def test_a_symlink_the_delete_would_remove_stays_when_its_copy_cannot_be_made
    PROTOCOLS.each do |protocol|
      with_root do |root|
        port, _ = push_pair(root, "link", "none", "", protocol, "read-only", ["--delete"])
        label = "protocol #{protocol}"

        assert_equal 23, port.status, "the exit status is not 23 (#{label}): #{port.output}"
        assert_includes port.output, step_line("link", port.backup), "the step is not said (#{label})"
        assert_equal "old", File.readlink(File.join(port.dest, "f")), "the link was removed (#{label})"
      end
    end
  end

  # `--remove-source-files` takes the source of every name that landed. The source
  # of a refused name stays, so its bytes are not lost with the sink's name.
  def test_remove_source_files_keeps_the_source_of_a_refused_name
    PROTOCOLS.each do |protocol|
      with_root do |root|
        port, _ = push_pair(root, "link", "file", "", protocol, "read-only", ["--remove-source-files"])
        label = "protocol #{protocol}"

        assert_equal 23, port.status, "the exit status is not 23 (#{label}): #{port.output}"
        source = File.join(root, "port", "source")
        assert_equal "newnew\n", File.read(File.join(source, "f")), "the source of a refused name was removed (#{label})"
        refute File.exists?(File.join(source, "z")), "a landed source was kept (#{label})"
      end
    end
  end

  # A copy whose directory cannot be made refuses the name: the directory is said
  # (`backup mkdir`), the symlink stays and the run exits 23. Stock says the same
  # line but exits 0 here, which is measured and not copied.
  def test_a_copy_directory_that_cannot_be_made_refuses_the_name
    PROTOCOLS.each do |protocol|
      with_root do |root|
        port, _ = push_pair(root, "link", "file", "sub/", protocol, "read-only")
        label = "protocol #{protocol}"

        assert_equal 23, port.status, "the exit status is not 23 (#{label}): #{port.output}"
        assert_includes port.output, %(backup mkdir #{port.backup}/sub failed), "the step is not said (#{label})"
        assert_equal "old", File.readlink(File.join(port.dest, "sub", "f")), "the link was replaced (#{label})"
      end
    end
  end

  # A `--backup-dir` that names a dangling link (issue 265). The copy cannot be
  # opened, so the port says the step as stock does, exits as stock does, keeps
  # the link, and creates nothing at what the link points at. The link is
  # `nowhere` beside it, outside the destination for an absolute name and inside
  # it for a relative one.
  def test_a_dangling_backup_dir_is_said_as_stock_says_it
    PROTOCOLS.each do |protocol|
      ["dangling", "dangling-relative"].each do |backup|
        with_root do |root|
          port, stock = push_pair(root, "file", "file", "", protocol, backup)
          label = "protocol #{protocol}, #{backup}"
          given = backup.ends_with?("-relative") ? "bk" : port.backup

          assert_includes [11, 12], stock.status, "stock's run is not the premise of this test (#{label})"
          assert_equal stock.status, port.status, "the exit status differs from stock (#{label}): #{port.output}"
          assert_includes port.output, %(rsync: [receiver] open "#{port.backup}/f": No such file or directory (2)), "the open is not said (#{label})"
          assert_includes port.output, %(rsync: [receiver] keep_backup failed: "#{port.dest}/f" -> "#{given}/f": No such file or directory (2)), "the keep is not said (#{label})"
          assert_equal "oldold\n", File.read(File.join(port.dest, "f")), "the bytes changed (#{label})"
          assert_equal "nowhere", File.readlink(port.backup), "the link was replaced (#{label})"
          refute File.exists?(File.join(port.dest, "nowhere")), "a directory was made at the link's target (#{label})"
          refute File.exists?(File.join(root, "port", "nowhere")), "a directory was made outside (#{label})"
        end
      end
    end
  end

  # The same copy under `--inplace` (stock's generator says `open`) and under
  # `--delay-updates` (stock's receiver says `open` and `keep_backup failed`).
  def test_a_dangling_backup_dir_is_said_for_an_inplace_and_a_delayed_copy
    PROTOCOLS.each do |protocol|
      with_root do |root|
        port, stock = push_pair(root, "file", "file", "", protocol, "dangling", ["--inplace"])
        label = "protocol #{protocol}, --inplace"

        assert_equal 23, stock.status, "stock's run is not the premise of this test (#{label})"
        assert_equal stock.status, port.status, "the exit status differs from stock (#{label}): #{port.output}"
        assert_includes port.output, %(rsync: [generator] open "#{port.backup}/f": No such file or directory (2)), "the open is not said (#{label})"
        assert_equal "nowhere", File.readlink(port.backup), "the link was replaced (#{label})"
      end

      with_root do |root|
        port, stock = push_pair(root, "file", "file", "", protocol, "dangling", ["--delay-updates"])
        label = "protocol #{protocol}, --delay-updates"

        assert_equal 23, stock.status, "stock's run is not the premise of this test (#{label})"
        assert_equal stock.status, port.status, "the exit status differs from stock (#{label}): #{port.output}"
        assert_includes port.output, %(rsync: [receiver] open "#{port.backup}/f": No such file or directory (2)), "the open is not said (#{label})"
        assert_equal "nowhere", File.readlink(port.backup), "the link was replaced (#{label})"
      end
    end
  end

  # A symlink at the name is copied as a link, and the lines say `link` and the
  # `stat` of the copy, as stock's do. The name stays a link to `old`.
  def test_a_symlink_with_a_dangling_backup_dir_is_kept_and_said
    PROTOCOLS.each do |protocol|
      with_root do |root|
        port, stock = push_pair(root, "link", "file", "", protocol, "dangling")
        label = "protocol #{protocol}"

        assert_equal 23, stock.status, "stock's run is not the premise of this test (#{label})"
        assert_equal stock.status, port.status, "the exit status differs from stock (#{label}): #{port.output}"
        assert_includes port.output, %(rsync: [generator] link "#{port.backup}/f" -> "old": No such file or directory (2)), "the link is not said (#{label})"
        assert_includes port.output, %(rsync: [generator] stat "#{port.backup}/f" failed: No such file or directory (2)), "the stat is not said (#{label})"
        assert_equal "old", File.readlink(File.join(port.dest, "f")), "the link changed (#{label})"
      end
    end
  end

  # A link inside the backup directory (`bk/sub`) that points nowhere. Stock
  # replaces that link with a directory and succeeds, which this port does not do
  # (the link is kept, as issue 265 decided): the copy fails at its open, the
  # step is said as for the top-level link, and the other names are transferred.
  def test_a_dangling_link_below_the_backup_dir_is_kept_and_its_copy_fails
    PROTOCOLS.each do |protocol|
      with_root do |root|
        port, _ = push_pair(root, "file", "file", "sub/", protocol, "dangling-sub")
        label = "protocol #{protocol}"

        assert_includes [11, 12], port.status, "the exit status is not 11 or 12 (#{label}): #{port.output}"
        assert_includes port.output, %(rsync: [receiver] open "#{port.backup}/sub/f": No such file or directory (2)), "the open is not said (#{label})"
        assert_includes port.output, %(rsync: [receiver] keep_backup failed: "#{port.dest}/sub/f" -> "#{port.backup}/sub/f": No such file or directory (2)), "the keep is not said (#{label})"
        assert_equal "nowhere", File.readlink(File.join(port.backup, "sub")), "the link was replaced (#{label})"
        refute File.exists?(File.join(port.dest, "nowhere")), "a directory was made at the link's target (#{label})"
        assert_equal "oldold\n", File.read(File.join(port.dest, "sub", "f")), "the bytes changed (#{label})"
      end
    end
  end

  # `--delete` removes a regular file whose copy cannot be opened: the open and the
  # keep_backup lines are said, as stock says them for the same copy, and the name
  # stays. With the backup link protected, stock and the port end the same way.
  def test_a_delete_whose_copy_cannot_be_opened_is_said_and_kept
    PROTOCOLS.each do |protocol|
      with_root do |root|
        port, stock = push_pair(root, "file", "none", "", protocol, "dangling", ["--delete", "--exclude=/bk"])
        label = "protocol #{protocol}, backup link protected"

        assert_equal stock.status, port.status, "the exit status differs from stock (#{label}): #{port.output}"
        assert_includes port.output, %(rsync: [generator] open "#{port.backup}/f": No such file or directory (2)), "the open is not said (#{label})"
        assert_includes port.output, %(rsync: [generator] keep_backup failed: "#{port.dest}/f" -> "#{port.backup}/f": No such file or directory (2)), "the keep is not said (#{label})"
        assert_equal "oldold\n", File.read(File.join(port.dest, "f")), "the name was removed (#{label})"
      end

      with_root do |root|
        port, _ = push_pair(root, "file", "none", "", protocol, "dangling", ["--delete"])
        label = "protocol #{protocol}, backup link not protected"

        assert_equal 23, port.status, "the exit status is not 23 (#{label}): #{port.output}"
        assert_equal "nowhere", File.readlink(port.backup), "the backup link was removed (#{label})"
        assert_equal "oldold\n", File.read(File.join(port.dest, "f")), "the name was removed (#{label})"
      end
    end
  end

  # A read-only backup directory named relative to the destination: the keep line
  # gives the name as the user wrote it, and a copy directory that cannot be made
  # is said as `backup mkdir bk/sub`, as stock says it (issue 265).
  def test_a_relative_backup_dir_is_named_as_given
    PROTOCOLS.each do |protocol|
      with_root do |root|
        port, stock = push_pair(root, "file", "file", "", protocol, "read-only-relative")
        label = "protocol #{protocol}, file"

        assert_equal stock.status, port.status, "the exit status differs from stock (#{label}): #{port.output}"
        assert_includes port.output, %(keep_backup failed: "#{port.dest}/f" -> "bk/f": Permission denied (13)), "the keep is not named as given (#{label})"
      end

      with_root do |root|
        port, stock = push_pair(root, "link", "file", "sub/", protocol, "read-only-relative")
        label = "protocol #{protocol}, link under sub"

        assert_equal stock.status, port.status, "the exit status differs from stock (#{label}): #{port.output}"
        assert_includes port.output, "backup mkdir bk/sub failed: Permission denied (13)", "the directory is not named as given (#{label})"
      end
    end
  end
end
