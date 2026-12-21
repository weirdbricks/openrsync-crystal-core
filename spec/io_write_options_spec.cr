require "./spec_helper"
require "file_utils"

# The three options that shape how a received file is written — `--fsync`,
# `--preallocate` and `--open-noatime` — in the argument tables, on the remote
# command line, and at the syscalls they name.
#
# Every number here was measured off stock rsync 3.5.0 first: its own remote
# command line through a logging stand-in for ssh, and its syscalls through
# `strace`.
class IoWriteOptionsTest < Minitest::Test
  # A remote command line for a push: this side sends, so its peer receives.
  PUSH = %w[--server -ltr . dest/]

  def test_the_three_options_are_read_into_the_options_they_describe
    push = parse(%w[--server -ltr --fsync --preallocate --open-noatime . dest/])
    options = push.options

    assert options.fsync, "--fsync did not reach the options"
    assert options.preallocate, "--preallocate did not reach the options"
    assert options.open_noatime, "--open-noatime did not reach the options"
    refute push.sender?

    pull = parse(%w[--server --sender -ltr --fsync . src/])
    assert pull.options.fsync,
      "a sending end keeps the flag a pull hands it, as rsync's own sender does"
    assert pull.sender?
  end

  # None of the three takes a value, and rsync writes none of them with one.
  def test_a_value_on_any_of_them_is_refused
    %w[--fsync=1 --preallocate=yes --open-noatime=1].each do |word|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        parse(["--server", "-ltr", word, ".", "dest/"])
      end
      assert_includes error.message.to_s, word.split('=').first
      assert_includes error.message.to_s, "takes no value"
    end
  end

  # `--fsync` and `--preallocate` are the receiving side's, so a stock client
  # writes them onto a receiving peer's command line and nowhere else
  # (measured: `rsync -a --fsync --preallocate src/ host:dst/` asks its peer
  # for both, and a pull asks for neither).
  def test_the_two_receiving_options_travel_on_a_push_and_not_on_a_pull
    options = OpenRsyncCrystalCore::Options.new(recursive: true,
      preserve_times: true, fsync: true, preallocate: true)

    push = build(options, :sender, sources: ["src/"], sink: "dest/")
    assert_includes push, "--fsync"
    assert_includes push, "--preallocate"

    pull = build(options, :receiver, sources: ["src/"], sink: "dest/")
    refute_includes pull, "--fsync",
      "a pull's peer sends and never writes a file, so it has nothing to flush"
    refute_includes pull, "--preallocate"
  end

  # `--open-noatime` is not one of those: a sender opens its sources too, so
  # rsync writes it whichever end it is on (measured in both directions).
  def test_open_noatime_travels_in_both_directions
    options = OpenRsyncCrystalCore::Options.new(recursive: true, open_noatime: true)

    assert_includes build(options, :sender, sources: ["src/"], sink: "dest/"),
      "--open-noatime"
    assert_includes build(options, :receiver, sources: ["src/"], sink: "dest/"),
      "--open-noatime"
  end

  # A run that asked for none of them writes none of them: the three are
  # off by default and rsync's own command line carries no word for a
  # default.
  def test_none_of_them_is_written_when_none_was_asked_for
    args = build(OpenRsyncCrystalCore::Options.new(recursive: true), :sender,
      sources: ["src/"], sink: "dest/")

    %w[--fsync --preallocate --open-noatime].each do |word|
      refute_includes args, word
    end
  end

  # rsync's `do_fallocate()` never reserves exactly the file's own length: a
  # reservation of the final size would make the later `ftruncate()` to that
  # size a no-op. Measured: a 100000-byte file is reserved with 99999 bytes and
  # a 3-byte one with 4.
  def test_the_reserved_length_never_equals_the_files_own_length
    assert_equal 99_999_i64, OpenRsyncCrystalCore::Preallocation.reservation_length(100_000_i64)
    assert_equal 4_i64, OpenRsyncCrystalCore::Preallocation.reservation_length(3_i64)
    assert_equal 0_i64, OpenRsyncCrystalCore::Preallocation.reservation_length(0_i64)
    assert_equal 0_i64, OpenRsyncCrystalCore::Preallocation.reservation_length(-5_i64),
      "a negative size reserves nothing"
    assert_equal 2_i64, OpenRsyncCrystalCore::Preallocation.reservation_length(1_i64)
  end

  # The reservation itself: the blocks are allocated and the file's length does
  # not move, which is what `FALLOC_FL_KEEP_SIZE` is for.
  def test_a_reservation_allocates_blocks_and_leaves_the_length_alone
    with_temp do |path|
      File.open(path, "w") do |file|
        before = allocated_blocks(file.fd)
        assert OpenRsyncCrystalCore::Preallocation.reserve(file.fd, 1_048_576_i64,
          file.info.size)
        assert_equal 0_i64, file.info.size,
          "the reservation moved the end of the file"
        assert allocated_blocks(file.fd) > before,
          "the blocks were not allocated, so nothing was reserved"
      end
    end
  end

  # A descriptor no filesystem will reserve space on is not an error: the
  # reservation is an optimisation of the file's layout and the transfer is
  # written the ordinary way without it. Stock rsync 3.5.0 warns and carries
  # on here (measured with a shim that fails `fallocate()` with `EOPNOTSUPP`).
  def test_a_reservation_a_filesystem_refuses_is_not_fatal
    reader, writer = IO.pipe
    begin
      refute OpenRsyncCrystalCore::Preallocation.reserve(writer.fd, 4096_i64)
    ensure
      reader.close
      writer.close
    end
  end

  # The extending fallback is only safe when the trim back to the original
  # length succeeds: leaving a file extended after a failed rollback would
  # silently corrupt its length, so a failed trim is a write failure instead
  # of returning false with the length changed.
  def test_a_failed_preallocation_rollback_is_a_write_failure
    allocate = ->(_fd : Int32, mode : Int32, _offset : Int64, _length : Int64) {
      mode == OpenRsyncCrystalCore::Preallocation::KEEP_SIZE ? -1 : 0
    }
    trim = ->(_fd : Int32, _length : Int64) { -1 }

    error = assert_raises(OpenRsyncCrystalCore::WriteFailure) do
      OpenRsyncCrystalCore::Preallocation.reserve(0, 4096_i64, 0_i64,
        name: "file", fallocate: allocate, ftruncate: trim)
    end
    assert_includes error.message.to_s, "cannot restore the length"
  end

  # `--open-noatime` is a flag on the open, and one this process may not always
  # set: only the file's owner (or `CAP_FOWNER`) may ask for it. Stock rsync
  # 3.5.0 fails instead — measured: `rsync -a --open-noatime /etc/passwd dst/`
  # as a non-root user is "send_files failed to open ... Operation not
  # permitted", exit 23 — so the fallback is this port's own.
  def test_an_open_noatime_that_is_not_permitted_falls_back_to_a_plain_open
    # A file owned by somebody else is what provokes `EPERM`, and a spec cannot
    # make one without root. What it can pin is the other half: a file this
    # process owns opens either way, and the flag is really passed.
    with_temp do |path|
      File.write(path, "hello\n")
      fd = OpenRsyncCrystalCore::Chunks.open_descriptor(path, LibC::O_RDONLY, 0, true)
      assert fd >= 0, "a plain read of a file this process owns failed"

      flags = LibC.fcntl(fd, LibC::F_GETFL)
      refute_equal 0, flags & LibC::NOATIME,
        "the descriptor does not carry O_NOATIME, so the flag never reached the open"
      LibC.close(fd)
    end
  end

  # The other half of the same open: without the option no `O_NOATIME` is asked
  # for at all, which is what every other transfer does.
  def test_a_plain_open_carries_no_noatime_flag
    with_temp do |path|
      File.write(path, "hello\n")
      fd = OpenRsyncCrystalCore::Chunks.open_descriptor(path, LibC::O_RDONLY, 0, false)
      flags = LibC.fcntl(fd, LibC::F_GETFL)
      assert_equal 0, flags & LibC::NOATIME
      LibC.close(fd)
    end
  end

  # A transfer with all three switches on over an IO pair, which is the only
  # place the three code paths run together: the reservation before the bytes,
  # the flush before the rename, and the destination opened without an access
  # time.
  def test_a_push_with_all_three_writes_the_file_through_them
    root = File.join(Dir.tempdir, "openrsync-iowrite-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      # Larger than one literal run, so the writer really streams it.
      content = "line of text\n" * 20_000
      File.write(File.join(source, "big.txt"), content)
      File.write(File.join(source, "small.txt"), "hello\n")

      to_server_r, to_server_w = IO.pipe
      to_client_r, to_client_w = IO.pipe
      diagnostics = IO::Memory.new
      words = ["--server", "-ltr", "--fsync", "--preallocate", "--open-noatime",
               ".", dest]
      server = Channel(Int32).new(1)
      spawn do
        server.send(OpenRsyncCrystalCore::Server.run(words, to_server_r,
          to_client_w, diagnostics))
      end
      Fiber.yield

      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(to_client_r, to_server_w)),
        local_version: 31)
      OpenRsyncCrystalCore::Handshake.client(session)
      options = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_times: true, preserve_perms: true, preserve_links: true)
      OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run

      status = receive(server)
      assert_equal OpenRsyncCrystalCore::Server::EXIT_OK, status, diagnostics.to_s
      assert_equal content, File.read(File.join(dest, "big.txt"))
      assert_equal "hello\n", File.read(File.join(dest, "small.txt"))
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # And the same three on the in-place path, where the flush has to come after
  # the length is settled rather than before a rename.
  def test_an_in_place_push_with_all_three_writes_the_destination_through_them
    root = File.join(Dir.tempdir, "openrsync-iowrite-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      content = "abc\n" * 30_000
      File.write(File.join(source, "file.txt"), content)
      # The destination already holds a copy, so the in-place write updates it
      # where it lies and its inode has to survive.
      target = File.join(dest, "file.txt")
      File.write(target, content.sub("abc", "xyz"))
      # An old stamp on the copy, so the quick check cannot call it up to date
      # and skip the transfer this spec is about.
      File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), target)
      inode = OpenRsyncCrystalCore::FileIdentity.of(target)

      to_server_r, to_server_w = IO.pipe
      to_client_r, to_client_w = IO.pipe
      diagnostics = IO::Memory.new
      words = ["--server", "-ltr", "--inplace", "--fsync", "--preallocate",
               "--open-noatime", ".", dest]
      server = Channel(Int32).new(1)
      spawn do
        server.send(OpenRsyncCrystalCore::Server.run(words, to_server_r,
          to_client_w, diagnostics))
      end
      Fiber.yield

      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(to_client_r, to_server_w)),
        local_version: 31)
      OpenRsyncCrystalCore::Handshake.client(session)
      options = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_times: true, preserve_perms: true, inplace: true)
      OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run

      status = receive(server)
      assert_equal OpenRsyncCrystalCore::Server::EXIT_OK, status, diagnostics.to_s
      assert_equal content, File.read(target)
      assert_equal inode, OpenRsyncCrystalCore::FileIdentity.of(target),
        "the in-place path replaced the inode it was asked to write through"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The blocks a descriptor has allocated, from the one `fstat()` that carries
  # them: Crystal's `File::Info` keeps them private, the same way it keeps the
  # device and inode `FileIdentity` asks the kernel for.
  private def allocated_blocks(fd : Int32) : Int64
    stat = LibC::Stat.new
    return 0_i64 unless LibC.fstat(fd, pointerof(stat)).zero?

    stat.st_blocks.to_i64
  end

  private def parse(words : Array(String)) : OpenRsyncCrystalCore::ServerArgv::Invocation
    OpenRsyncCrystalCore::ServerArgv.parse(words)
  end

  private def build(options : OpenRsyncCrystalCore::Options, mode : Symbol,
                    sources : Array(String) = [] of String,
                    sink : String? = nil) : Array(String)
    OpenRsyncCrystalCore::ServerArgs.build(options, mode,
      sources: sources, sink: sink, host: "host")
  end

  private def with_temp(&) : Nil
    root = File.join(Dir.tempdir, "openrsync-iowrite-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      yield File.join(root, "file")
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def receive(channel : Channel(Int32)) : Int32
    select
    when status = channel.receive
      status
    when timeout(2.minutes)
      raise "the run did not finish"
    end
  end
end
