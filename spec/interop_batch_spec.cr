require "socket"
require "./spec_helper"
require "file_utils"

# Batch files against a *stock rsync 3.5.0*, in both directions.
#
# The format is measured, not ported: openrsync has no batch mode, so what a
# batch file holds came from files stock rsync 3.5.0 wrote and from the stream
# captures in `spec/fixtures`. These specs close the loop: a batch this side
# writes is replayed by stock rsync, a batch stock rsync writes is replayed by
# this side, and both directions of the recording are exercised — a push, where
# this side is the sender whose own output is recorded, and a pull, where the
# peer's stream is.
class InteropBatchTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The stand-in runs as `<program> <host> <remote words...>`, so the host is
  # `$1` and the rest is the command a remote login shell would run.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # The stamp every fixture and every seeded sink file carries, so a transfer
  # always sees a difference and the two runs are comparable.
  OLD = Time.unix(1_600_000_000)

  # The protocols a batch is written and replayed at. Protocol 27 is deliberately
  # absent and refused by name: its answers carry no change-flag word, so a report
  # the recording's own generator asked for cannot be told from a file this side
  # asked for (measured — such a batch replays to nothing).
  PROTOCOLS = [30, 31]

  @@server : String?
  @@stand_in : String?

  # A batch recorded by this side's sender and replayed by stock rsync: the
  # push that writes it and the replay into a second sink leave the tree the
  # original transfer left, which is the whole promise of the format.
  def test_a_batch_this_side_writes_on_a_push_replays_with_stock_rsync
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference, root|
        batch = File.join(root, "pushed")
        seeded = seed_of(dest)

        push(options(write_batch: batch), source, dest, protocol)
        stock(source, reference, [] of String)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert File.exists?(batch), "no batch file was written at protocol #{protocol}"
        assert_equal tree(reference), replay_with_stock(batch, seeded),
          "the batch does not replay into the tree the transfer left " \
          "at protocol #{protocol}"
      end
    end
  end

  # An `--append` recording of a file the destination holds the start of. Stock's
  # parser sets `--inplace` for `--append`, so its recording carries that bit
  # too, and a replay without it writes the kept prefix out as zeros (measured:
  # exit 0 and `00 00 00 00` in front of the tail).
  def test_an_append_batch_this_side_writes_replays_with_stock_rsync
    root = File.join(Dir.tempdir, "openrsync-batch-append-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      File.write(File.join(source, "a"), "0123456789abcdef\n")
      File.write(File.join(dest, "a"), "0123")
      batch = File.join(root, "appended")

      push(Options.new(recursive: true, preserve_times: true, preserve_perms: true,
        preserve_links: true, write_batch: batch, append: AppendMode::Append),
        source, dest, 31)

      assert_equal tree(source), replay_with_stock(batch, {"a" => "0123"}, ["--append"])
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # Where the totals of a push stand. From protocol 31 a replay reads them
  # before the last end-of-phase marker. Written after it they are read one byte
  # off, which still parses for many sizes; a total size with bit 15 set (40,000
  # here) makes the misread number one byte longer, and the replay waits for a
  # marker that never comes. This side's reader goes first, because it fails
  # there where stock hangs.
  def test_the_totals_of_a_push_batch_stand_where_a_replay_reads_them
    [30, 31, 32].each do |protocol|
      with_pair do |source, dest, _reference, root|
        File.write(File.join(source, "large"), "0123456789abcdef" * 2_500)
        batch = File.join(root, "large-batch")
        seeded = seed_of(dest)

        push(options(write_batch: batch), source, dest, protocol)

        replay = File.join(root, "again")
        seed_sink(replay, seeded)
        Batch.replay(batch, options, "#{replay}/")
        assert_equal tree(dest), tree(replay), "at protocol #{protocol}"
        assert_equal tree(dest), replay_with_stock(batch, seeded), "at protocol #{protocol}"
      end
    end
  end

  # The other direction of the same push: a stock client records its push while
  # this side's receiving server takes the bytes-free stream. The destination is
  # left as it was and the server writes no file named by the option.
  def test_a_stock_push_with_only_write_batch_is_served_here_without_a_write
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, _reference, root|
        batch = File.join(root, "stock-only")
        before = tree(dest)
        seeded = seed_of(dest)
        cwd = File.join(root, "cwd")
        Dir.mkdir_p(cwd)

        output = IO::Memory.new
        status = Process.run("rsync", ["-a", "--no-whole-file", "--only-write-batch=#{batch}",
                                       "--protocol=#{protocol}", "-e", stand_in,
                                       "--rsync-path=#{server_binary}",
                                       "#{source}/", "host:#{dest}/"],
          output: output, error: output, chdir: cwd)
        assert status.success?, "rsync exited #{status.exit_code} at protocol #{protocol}: #{output}"

        assert_equal before, tree(dest), "the destination changed at protocol #{protocol}"
        refute File.exists?(File.join(cwd, "X")), "the server opened the batch name"
        assert_equal transfer_with_stock(source, seeded), replay_with_stock(batch, seeded),
          "the recording does not replay at protocol #{protocol}"
      end
    end
  end

  # The same recording written from the receiving side: a pull records the
  # stream the sending peer wrote, and stock rsync can replay that too.
  def test_a_batch_this_side_writes_on_a_pull_replays_with_stock_rsync
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference, root|
        batch = File.join(root, "pulled")
        seeded = seed_of(dest)

        pull(options(write_batch: batch), source, dest, protocol)
        stock(source, reference, [] of String)

        assert_equal tree(reference), tree(dest), "at protocol #{protocol}"
        assert File.exists?(batch), "no batch file was written at protocol #{protocol}"
        assert_equal tree(reference), replay_with_stock(batch, seeded),
          "the recorded stream does not replay into the tree the transfer left " \
          "at protocol #{protocol}"
      end
    end
  end

  # And the other direction: stock rsync writes the batch, this side replays it
  # into a sink of its own, and the tree it leaves is the one the reference
  # transfer left.
  def test_a_batch_stock_rsync_writes_replays_here
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, reference, root|
        batch = File.join(root, "stock")
        seeded = seed_of(dest)

        output = IO::Memory.new
        status = Process.run("rsync", ["-a", "--no-whole-file", "--write-batch=#{batch}",
                                       "--protocol=#{protocol}", "#{source}/", "#{dest}/"],
          output: output, error: output)
        assert status.success?, "stock rsync exited #{status.exit_code}: #{output}"

        replay = File.join(root, "replayed")
        seed_sink(replay, seeded)
        receiver = Batch.replay(batch, options, "#{replay}/")
        stock(source, reference, [] of String)

        assert_equal tree(reference), tree(replay), "at protocol #{protocol}"
        assert_equal tree(reference), tree(dest), "the reference tree moved"
        assert_equal 0, receiver.errors, "the replay counted an error at protocol #{protocol}"
      end
    end
  end

  # A recording this side writes and this side replays is the round trip the
  # format has to survive on its own: same tree, same file times.
  def test_a_batch_this_side_writes_replays_here
    PROTOCOLS.each do |protocol|
      with_pair do |source, dest, _reference, root|
        batch = File.join(root, "roundtrip")
        seeded = seed_of(dest)

        push(options(write_batch: batch), source, dest, protocol)

        replay = File.join(root, "again")
        seed_sink(replay, seeded)
        Batch.replay(batch, options, "#{replay}/")

        assert_equal tree(dest), tree(replay), "at protocol #{protocol}"
        assert_equal File.read(File.join(source, "changed.txt")),
          File.read(File.join(replay, "changed.txt"))
      end
    end
  end

  # A batch recorded with `--only-write-batch` on a pull leaves the destination
  # alone and still replays: the recording is the same stream, only the write
  # this side would have done is dropped.
  def test_only_write_batch_records_without_updating_the_destination
    with_pair do |source, dest, _reference, root|
      batch = File.join(root, "only")
      before = tree(dest)
      seeded = seed_of(dest)

      pull(options(only_write_batch: batch), source, dest, 31)

      assert_equal before, tree(dest), "the destination was updated anyway"
      assert File.exists?(batch), "no batch file was written"
      assert_equal transfer_with_stock(source, seeded), replay_with_stock(batch, seeded),
        "the batch does not replay into the tree the transfer would have left"
    end
  end

  # A batch recorded below protocol 30 is refused by name rather than replayed:
  # its answers carry no change-flag word, so a report the recording's generator
  # asked for cannot be told from a file this side asked for.
  def test_a_batch_recorded_below_protocol_30_is_refused
    root = File.join(Dir.tempdir, "openrsync-batch-old-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      path = File.join(root, "old")
      write_batch_header(path, flags: Batch.bit(Batch::StreamFlag::Recurse),
        protocol: 27, seed: 0)
      error = assert_raises(Error) { Batch::Reader.open(path) }
      assert_includes error.message.to_s, "a batch recorded below protocol 30 does not replay here"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The combinations that cannot mean anything are refused by name, before
  # anything is written. Stock rsync refuses the first two from its own parser.
  def test_the_batch_combinations_that_cannot_work_are_refused
    error = assert_raises(Error) do
      options(write_batch: "a", read_batch: "b").refuse_batch_conflicts!
    end
    assert_includes error.message.to_s, "--write-batch and --read-batch cannot be used together"

    error = assert_raises(Error) do
      Options.new(recursive: true, read_batch: "b", files_from: true).refuse_batch_conflicts!
    end
    assert_includes error.message.to_s, "--read-batch cannot be used with --files-from"

    error = assert_raises(Error) do
      Options.new(recursive: true, write_batch: "a",
        compress: true, compress_choice: Compression::Zstd).refuse_batch_conflicts!
    end
    assert_includes error.message.to_s, "--write-batch records the legacy zlib stream"

    # The legacy method is the one a batch records, and it is not refused.
    Options.new(recursive: true, write_batch: "a", compress: true,
      compress_choice: Compression::Zlib).refuse_batch_conflicts!
  end

  # A push that only records: the peer keeps the bytes back, so the destination
  # is left as it was, the recording holds the stream a `--write-batch` run would,
  # and it replays to the tree that transfer would have left. Stock rsync is the
  # peer, and this side replays the recording as well as stock does.
  # Both with a single list and with incremental recursion, whose nested
  # directories arrive in chunks.
  def test_a_push_with_only_write_batch_leaves_the_destination_alone
    PROTOCOLS.each do |protocol|
      [false, true].each do |inc|
        with_pair do |source, dest, _reference, root|
          batch = File.join(root, "only-pushed")
          before = tree(dest)
          stamps_before = stamps(dest)
          seeded = seed_of(dest)
          shape = "at protocol #{protocol}, incremental recursion #{inc}"

          sender = push(options(only_write_batch: batch), source, dest, protocol, inc)

          assert_equal inc, sender.chunks_written > 1, "the list shape is not #{shape}"
          assert_equal before, tree(dest), "the destination changed #{shape}"
          assert_equal stamps_before, stamps(dest), "a time changed #{shape}"
          assert File.exists?(batch), "no batch file was written #{shape}"

          expected = transfer_with_stock(source, seeded)
          assert_equal expected, replay_with_stock(batch, seeded),
            "stock does not replay the recording into the transfer's tree #{shape}"
          replay = File.join(root, "replayed-here")
          seed_sink(replay, seeded)
          Batch.replay(batch, options, "#{replay}/")
          assert_equal expected, tree(replay),
            "this side does not replay the recording into the transfer's tree #{shape}"
        end
      end
    end
  end

  # The peer is told the file data is not to be read, so none of it crosses the
  # wire: the file goes into the recording only. The file is large enough that
  # sending it would show.
  def test_a_push_with_only_write_batch_sends_no_file_data
    with_pair do |source, dest, _reference, root|
      File.write(File.join(source, "bulk.bin"), Random::Secure.random_bytes(200_000))
      batch = File.join(root, "bulk")

      sender = push(options(only_write_batch: batch), source, dest, 31)

      refute File.exists?(File.join(dest, "bulk.bin")), "the file was written"
      assert File.size(batch) > 200_000, "the recording holds no file data"
      assert sender.stats.sent < 10_000,
        "the peer was sent #{sender.stats.sent} bytes, which is more than its file list and answers"
    end
  end

  # A deletion is announced and not made: the name the sink holds that the
  # source does not is still there, and the recording replays the deletion.
  def test_a_push_with_only_write_batch_and_delete_removes_nothing
    with_pair do |source, dest, _reference, root|
      batch = File.join(root, "deleting")
      before = tree(dest)
      seeded = seed_of(dest)

      push(options(only_write_batch: batch, del: DeleteMode::Before), source, dest, 31)

      assert_equal before, tree(dest), "a name was deleted"
      assert_equal transfer_with_stock(source, seeded, ["--delete"]),
        replay_with_stock(batch, seeded, ["--delete"]),
        "the recording does not replay the deletion"
    end
  end

  # `-z`: the compressed tokens are the recording's too, and the recording is
  # the zlib stream it has always been.
  def test_a_push_with_only_write_batch_and_compression_records_the_compressed_stream
    with_pair do |source, dest, _reference, root|
      batch = File.join(root, "compressed")
      before = tree(dest)
      seeded = seed_of(dest)

      push(options(only_write_batch: batch, compress: true), source, dest, 31)

      assert_equal before, tree(dest), "the destination changed"
      assert_equal transfer_with_stock(source, seeded, ["-z"]),
        replay_with_stock(batch, seeded), "the compressed recording does not replay"
    end
  end

  # A dry run records nothing, and stock writes no file under `-n` either.
  def test_only_write_batch_under_a_dry_run_records_nothing
    with_pair do |source, dest, _reference, root|
      batch = File.join(root, "dry")
      before = tree(dest)

      push(options(only_write_batch: batch).copy_with(dry_run: DryRun::Full), source, dest, 31)

      assert_equal before, tree(dest), "the destination changed"
      refute File.exists?(batch), "a dry run wrote a batch file"
    end
  end

  # A batch file is a recorded peer stream, so it gets the same treatment a wire
  # does: it has to be a regular file, its header has to be one this port
  # speaks, and its flags have to be ones a recorded stream can be read with.
  def test_a_batch_file_that_cannot_be_replayed_is_refused_by_name
    root = File.join(Dir.tempdir, "openrsync-batch-bad-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      empty = File.join(root, "empty")
      File.write(empty, "")
      error = assert_raises(Error) { Batch::Reader.open(empty) }
      assert_includes error.message.to_s, "at least"

      future = File.join(root, "future")
      write_batch_header(future, flags: 0, protocol: 99, seed: 0)
      error = assert_raises(Error) { Batch::Reader.open(future) }
      assert_includes error.message.to_s, "protocol 99 is not one this port speaks"

      directory = File.join(root, "dir")
      Dir.mkdir_p(directory)
      error = assert_raises(Error) { Batch::Reader.open(directory) }
      assert_includes error.message.to_s, "not a regular file"

      error = assert_raises(Error) { Batch::Reader.open(File.join(root, "absent")) }
      assert_includes error.message.to_s, "no such batch file"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The header is what a replay reads before it reads a byte of the stream, so
  # its shape is worth pinning on its own: the flags word, the protocol, the
  # compatibility flags (from 30) and the seed.
  def test_a_batch_header_is_read_the_way_it_is_written
    root = File.join(Dir.tempdir, "openrsync-batch-head-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      path = File.join(root, "head")
      write_batch_header(path, flags: 0x9f, protocol: 31, seed: 0x6ed37300,
        compat: 0x1ff_u32)

      reader = Batch::Reader.open(path)
      assert_equal 31, reader.protocol
      assert_equal 0x1ff_u32, reader.compat_flags
      assert_equal 0x6ed37300, reader.seed
      assert_equal 0x9f, reader.stream_flags
      assert reader.flag?(Batch::StreamFlag::Recurse)
      assert reader.flag?(Batch::StreamFlag::Dirs)
      refute reader.flag?(Batch::StreamFlag::HardLinks)
      assert reader.chunked?
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A recorded stream that says it was chunked is replayed chunked, and one that
  # does not is not: the flag is the only thing that says which layout the bytes
  # have.
  def test_the_recorded_flags_decide_the_layout_and_the_shape
    root = File.join(Dir.tempdir, "openrsync-batch-flags-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      path = File.join(root, "shaped")
      write_batch_header(path, flags: Batch.bit(Batch::StreamFlag::Recurse) |
                                      Batch.bit(Batch::StreamFlag::Owner) |
                                      Batch.bit(Batch::StreamFlag::AppendVerify),
        protocol: 31, seed: 0, compat: 0x1ff_u32)

      reader = Batch::Reader.open(path)
      replayed = reader.options(Options.new)
      assert replayed.recursive
      assert replayed.preserve_uids
      refute replayed.preserve_links
      assert_equal AppendMode::Verify, replayed.append
      assert_nil replayed.write_batch
      assert_nil replayed.only_write_batch
      # The id-0 name form is a recorded stream's own, and it is read for a batch
      # because a stock recorder always asks for it.
      assert_equal 0x1ff_u32 & ~Batch::IGNORED_FLAGS, reader.session_flags
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A stock recording may leave a report-only answer before a phase marker that
  # this replay never asked for. `-d` does, and the replay has to consume it
  # instead of treating it as an answer out of order.
  def test_a_stock_minus_d_batch_replays_its_report_only_answer
    PROTOCOLS.each do |protocol|
      root = File.join(Dir.tempdir, "openrsync-batch-dirs-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      begin
        source = File.join(root, "source")
        dest = File.join(root, "dest")
        batch = File.join(root, "dirs")
        replay = File.join(root, "replayed")
        Dir.mkdir_p(File.join(source, "sub"))
        Dir.mkdir_p(dest)
        File.write(File.join(source, "a.txt"), "a\n")
        File.write(File.join(source, "sub", "b.txt"), "b\n")

        output = IO::Memory.new
        status = Process.run("rsync", ["-d", "--write-batch=#{batch}",
                                       "--protocol=#{protocol}", "#{source}/", "#{dest}/"],
          output: output, error: output)
        assert status.success?, "stock rsync exited #{status.exit_code}: #{output}"

        reader = Batch::Reader.open(batch)
        assert reader.flag?(Batch::StreamFlag::Dirs), "at protocol #{protocol}"
        refute reader.flag?(Batch::StreamFlag::Recurse), "at protocol #{protocol}"
        restored = reader.options(Options.new)
        assert restored.dirs, "the replay did not restore -d at protocol #{protocol}"
        refute restored.recursive, "the replay invented -r at protocol #{protocol}"

        Dir.mkdir_p(replay)
        receiver = Batch.replay(batch, Options.new, "#{replay}/")
        assert_equal 0, receiver.errors, "the -d replay counted an error at protocol #{protocol}"
        assert_equal "a\n", File.read(File.join(replay, "a.txt"))
        assert File.directory?(File.join(replay, "sub")),
          "the -d replay did not make the listed directory at protocol #{protocol}"
        refute File.exists?(File.join(replay, "sub", "b.txt")),
          "the -d replay walked into a subdirectory at protocol #{protocol}"
      ensure
        FileUtils.rm_rf(root)
      end
    end
  end

  # `-d` travels in the flag word as its own bit even when `-r` is off, and a
  # replay reads it back into `dirs` rather than `recursive`.
  def test_the_dirs_flag_is_written_and_read_independently_of_recursion
    root = File.join(Dir.tempdir, "openrsync-batch-dirsflag-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      path = File.join(root, "dirs")
      recording = Options.new(dirs: true, write_batch: path)
      session = Session.new(Wire.new(IO::Memory.new), local_version: 30)
      writer = Batch::Writer.for(recording, session, sender: true) ||
               raise "the writer was not built"
      writer.close(nil, nil)

      reader = Batch::Reader.open(path)
      assert reader.flag?(Batch::StreamFlag::Dirs)
      refute reader.flag?(Batch::StreamFlag::Recurse)
      restored = reader.options(Options.new)
      assert restored.dirs
      refute restored.recursive

      recursive_path = File.join(root, "recursive")
      recursive = Options.new(recursive: true, write_batch: recursive_path)
      recursive_writer = Batch::Writer.for(recursive, session, sender: true) ||
                         raise "the recursive writer was not built"
      recursive_writer.close(nil, nil)
      recursive_reader = Batch::Reader.open(recursive_path)
      assert recursive_reader.flag?(Batch::StreamFlag::Recurse)
      assert recursive_reader.flag?(Batch::StreamFlag::Dirs)

      only_recurse = File.join(root, "only-recurse")
      write_batch_header(only_recurse, flags: Batch.bit(Batch::StreamFlag::Recurse),
        protocol: 30, seed: 0, compat: 0_u32)
      replayed = Batch::Reader.open(only_recurse).options(Options.new)
      assert replayed.recursive
      refute replayed.dirs
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A nested tree recorded with stock `-r` is chunked: the later chunks' file
  # answers can sit before the chunk that owns their parent directory, and the
  # replay has to prepare that directory and keep every file.
  def test_a_nested_chunked_stock_batch_replays_every_file
    [30, 31, 32].each do |protocol|
      root = File.join(Dir.tempdir, "openrsync-batch-nested-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      begin
        source = File.join(root, "source")
        dest = File.join(root, "dest")
        replay = File.join(root, "replayed")
        batch = File.join(root, "nested")
        Dir.mkdir_p(File.join(source, "d", "e"))
        Dir.mkdir_p(dest)
        Dir.mkdir_p(replay)
        {"f" => "f\n", "d/g" => "g\n", "d/e/h" => "h\n"}.each do |name, content|
          File.write(File.join(source, name), content)
        end

        output = IO::Memory.new
        status = Process.run("rsync", ["-r", "--write-batch=#{batch}",
                                       "--protocol=#{protocol}", "#{source}/", "#{dest}/"],
          output: output, error: output)
        assert status.success?, "stock rsync exited #{status.exit_code}: #{output}"

        reader = Batch::Reader.open(batch)
        assert reader.chunked?, "stock did not record a chunked list at protocol #{protocol}"
        receiver = Batch.replay(batch, options, "#{replay}/")
        assert_equal 0, receiver.errors,
          "the nested replay counted an error at protocol #{protocol}: #{receiver.problems}"
        assert receiver.chunks_received >= 3, "at protocol #{protocol}"
        assert_equal tree(source), tree(replay), "at protocol #{protocol}"
      ensure
        FileUtils.rm_rf(root)
      end
    end
  end

  # A hard link whose names sit in different directories spans two chunks of a
  # stock recording, and the data is on the name in the later chunk: the earlier
  # name is a link to it. A chunked election sees only the earlier chunk when it
  # elects a leader for that name, so the replay has to take the recording's own
  # answers, or it loses the name.
  def test_a_stock_hard_link_across_directories_replays_both_names
    root = File.join(Dir.tempdir, "openrsync-batch-hard-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      replay = File.join(root, "replayed")
      batch = File.join(root, "hard")
      Dir.mkdir_p(File.join(source, "a"))
      Dir.mkdir_p(dest)
      Dir.mkdir_p(replay)
      File.write(File.join(source, "a", "n"), "n\n")
      File.link(File.join(source, "a", "n"), File.join(source, "z"))

      output = IO::Memory.new
      status = Process.run("rsync", ["-aH", "--write-batch=#{batch}", "#{source}/", "#{dest}/"],
        output: output, error: output)
      assert status.success?, "stock rsync exited #{status.exit_code}: #{output}"

      receiver = Batch.replay(batch, options, "#{replay}/")
      assert_equal 0, receiver.errors, "the replay counted an error: #{receiver.problems}"
      assert_equal tree(source), tree(replay)
      assert File.info(File.join(replay, "z")).same_file?(File.info(File.join(replay, "a", "n"))),
        "z is not a hard link to a/n in the replay"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The leader's name in such an answer is the recording's word. One changed to
  # a path outside the destination is refused, and nothing is linked to it.
  def test_a_recorded_link_to_a_name_outside_the_list_is_refused
    root = File.join(Dir.tempdir, "openrsync-batch-escape-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      source = File.join(root, "source")
      replay = File.join(root, "replayed")
      batch = File.join(root, "hard")
      [File.join(source, "aaaa"), File.join(root, "dest"), replay].each { |path| Dir.mkdir_p(path) }
      File.write(File.join(source, "aaaa", "n"), "n\n")
      File.link(File.join(source, "aaaa", "n"), File.join(source, "z"))
      File.write(File.join(root, "sec"), "outside\n")
      assert Process.run("rsync", ["-aH", "--write-batch=#{batch}", "#{source}/",
                                   "#{root}/dest/"]).success?

      # The last place that holds the name with its length is the answer's.
      bytes = File.open(batch, &.getb_to_end)
      word = "\u0006aaaa/n".to_slice
      at = (0..bytes.size - word.size).to_a.reverse!.find { |index| bytes[index, word.size] == word }
      raise "the recording names no leader" unless at
      "../sec".to_slice.copy_to(bytes + (at + 1))
      File.write(batch, bytes)

      assert_raises(ProtocolError) { Batch.replay(batch, options, "#{replay}/") }
      refute File.exists?(File.join(replay, "z"))
      assert_equal 1, File.info(File.join(root, "sec")).@stat.st_nlink
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A stock archive-mode recording carries `-D`, which in rsync means both
  # devices and specials. Below protocol 31 a fifo or socket carries a
  # historical device field only when specials are enabled, so the replay has
  # to restore both and make the nodes.
  def test_a_stock_archive_batch_restores_fifos_and_sockets_below_protocol_31
    root = File.join(Dir.tempdir, "openrsync-batch-specials-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      source = File.join(root, "source")
      dest = File.join(root, "dest")
      replay = File.join(root, "replayed")
      batch = File.join(root, "archive")
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(replay)
      File.write(File.join(source, "a.txt"), "a\n")
      assert_equal 0, LibC.mkfifo(File.join(source, "pipe"), 0o644)
      UNIXServer.new(File.join(source, "sock")).close(delete: false)

      output = IO::Memory.new
      status = Process.run("rsync", ["-a", "--write-batch=#{batch}",
                                     "--protocol=30", "#{source}/", "#{dest}/"],
        output: output, error: output)
      assert status.success?, "stock rsync exited #{status.exit_code}: #{output}"

      reader = Batch::Reader.open(batch)
      assert reader.flag?(Batch::StreamFlag::Devices)
      restored = reader.options(Options.new)
      assert restored.devices
      assert restored.specials

      receiver = Batch.replay(batch, options, "#{replay}/")
      assert_equal 0, receiver.errors, "the replay counted an error: #{receiver.problems}"
      assert_equal "a\n", File.read(File.join(replay, "a.txt"))
      assert_equal File::Type::Pipe, File.info(File.join(replay, "pipe")).type
      assert_equal File::Type::Socket, File.info(File.join(replay, "sock")).type
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A header that ends inside its protocol-30 varint or seed is a malformed
  # batch, not an IO::EOFError leaking out of the reader.
  def test_a_truncated_protocol_30_header_is_a_library_error
    root = File.join(Dir.tempdir, "openrsync-batch-trunc-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      full = File.join(root, "full")
      write_batch_header(full, flags: 0, protocol: 30, seed: 0, compat: 0x1ff_u32)
      bytes = File.read(full).to_slice
      assert bytes.size > Batch::MIN_HEADER

      (Batch::MIN_HEADER...bytes.size).each do |size|
        path = File.join(root, "trunc-#{size}")
        File.write(path, bytes[0, size])
        error = assert_raises(Error) { Batch::Reader.open(path) }
        assert_includes error.message.to_s, "header", "at #{size} bytes"
      end
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A recording made with --iconv cannot be replayed here, and neither can a
  # flags word naming a layout bit this port does not know: both are refused
  # while the header is validated, before the stream is read.
  def test_iconv_and_unknown_stream_flags_are_refused
    root = File.join(Dir.tempdir, "openrsync-batch-flags-bad-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      iconv = File.join(root, "iconv")
      write_batch_header(iconv,
        flags: Batch.bit(Batch::StreamFlag::Recurse) | Batch.bit(Batch::StreamFlag::Iconv),
        protocol: 31, seed: 0, compat: 0_u32)
      error = assert_raises(Error) { Batch::Reader.open(iconv) }
      assert_includes error.message.to_s, "--iconv"

      unknown = File.join(root, "unknown")
      write_batch_header(unknown,
        flags: Batch.bit(Batch::StreamFlag::Recurse) | (1 << 20),
        protocol: 31, seed: 0, compat: 0_u32)
      error = assert_raises(Error) { Batch::Reader.open(unknown) }
      assert_includes error.message.to_s, "stream flags"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A zlib level of zero settles on a plain stream, so recording it is valid
  # and the header carries Compress=0. A caller's residual method or level
  # cannot change how a recorded stream is read, and a recorded Compress bit
  # selects zlib even when the caller names nothing.
  def test_batch_compression_follows_the_settled_method_and_header_flag
    root = File.join(Dir.tempdir, "openrsync-batch-compress-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      path = File.join(root, "level0")
      recording = Options.new(recursive: true, write_batch: path,
        compress: true, compress_level: 0)
      recording.refuse_batch_conflicts!

      session = Session.new(Wire.new(IO::Memory.new), local_version: 30,
        wants_compression: true, compression_level_request: 0, recording: true)
      session.negotiate(30, 0)
      session.settle_compression(Compression::Zlib, 0)
      refute session.compress?
      writer = Batch::Writer.for(recording, session, sender: true) ||
               raise "the writer was not built"
      writer.close(nil, nil)

      reader = Batch::Reader.open(path)
      refute reader.flag?(Batch::StreamFlag::Compress)
      plain = reader.options(Options.new)
      refute plain.compression?
      residual = reader.options(Options.new(compress: true,
        compress_choice: Compression::Zstd, compress_level: 6))
      refute residual.compression?
      replayed = Batch.session(reader, residual)
      refute replayed.compress?
      assert_equal Compression::None, replayed.compression

      compressed_path = File.join(root, "compressed")
      write_batch_header(compressed_path,
        flags: Batch.bit(Batch::StreamFlag::Recurse) | Batch.bit(Batch::StreamFlag::Compress),
        protocol: 31, seed: 0, compat: 0_u32)
      compressed_reader = Batch::Reader.open(compressed_path)
      compressed = Batch.session(compressed_reader,
        compressed_reader.options(Options.new))
      assert compressed.compress?
      assert_equal Compression::Zlib, compressed.compression
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The one batch word that travels is a push's `--only-write-batch=X`, which
  # tells the receiving server to take no bytes. The recording is this side's
  # own, so its name never travels, and neither does any other batch word.
  def test_the_remote_command_line_carries_only_write_batch_on_a_push_only
    pushed = ServerArgs.build(options(only_write_batch: "bat"), :sender,
      sink: "dst/", host: "host", protocol: 31)
    assert_includes pushed, "--only-write-batch=X"
    refute_includes pushed, "--only-write-batch=bat"
    refute_includes pushed, "bat"

    pulled = ServerArgs.build(options(only_write_batch: "bat"), :receiver,
      sources: ["src/"], host: "host", protocol: 31)
    refute pulled.any?(&.starts_with?("--only-write-batch")), "a pull sent: #{pulled}"

    dry = ServerArgs.build(options(only_write_batch: "bat").copy_with(dry_run: DryRun::Full),
      :sender, sink: "dst/", host: "host", protocol: 31)
    refute dry.any?(&.starts_with?("--only-write-batch")), "a dry run sent: #{dry}"

    # Under `-s` the word travels with the protected ones: a stock server does
    # not honour it on the command line and waits for the bytes held back.
    secluded = ServerArgs.build(options(only_write_batch: "bat"), :sender,
      sink: "dst/", host: "host", protocol: 31, protect_args: true)
    refute secluded.any?(&.starts_with?("--only-write-batch")), "on the command line: #{secluded}"
    words = ServerArgs.protected_arguments(options(only_write_batch: "bat"), :sender, sink: "dst/")
    assert_includes words, "--only-write-batch=X"

    pushed_write = ServerArgs.build(options(write_batch: "bat"), :sender,
      sink: "dst/", host: "host", protocol: 31)
    refute pushed_write.any?(&.starts_with?("--write-batch")), "--write-batch travelled"

    invocation = OpenRsyncCrystalCore::ServerArgv.parse(
      %w[--server -logDtpre.iLsfxCIvu --only-write-batch=X . /tmp/dst/])
    assert_equal "X", invocation.options.only_write_batch
    assert_nil invocation.options.write_batch
    assert_nil invocation.options.read_batch
  end

  # A stock client's `--only-write-batch` asks a *receiving* server to take the
  # file list and the answers and keep the bytes back, which this side does (the
  # push specs above). A *sending* server cannot: its batch file is the one the
  # recording side keeps. Stock fails there with RERR_STREAMIO (12), and so does
  # this side.
  def test_a_sending_server_naming_only_write_batch_fails_with_stream_status
    child = Transport::Child.new([server_binary, "--server", "--sender",
                                  "--only-write-batch=x", ".", Dir.tempdir])
    begin
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)

      assert_equal 12, status, "the server exited #{status}: #{stderr}"
      assert_includes stderr, "--only-write-batch"
    ensure
      child.close
    end
  end

  private def options(write_batch : String? = nil, only_write_batch : String? = nil,
                      read_batch : String? = nil, del : DeleteMode = DeleteMode::None,
                      compress : Bool = false) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, write_batch: write_batch,
      only_write_batch: only_write_batch, read_batch: read_batch, del: del,
      compress: compress, compress_choice: compress ? Compression::Zlib : nil)
  end

  # The tree a stock transfer leaves when it starts from the same sink the batch
  # recording started from, which is what a replay has to reproduce.
  private def transfer_with_stock(source : String, seeded : Hash(String, String),
                                  args : Array(String) = [] of String) : Hash(String, String)
    root = File.join(Dir.tempdir, "openrsync-batch-ref-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      seed_sink(root, seeded)
      stock(source, root, args)
      tree(root)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # Replays a batch with stock rsync into a sink seeded the way the original
  # destination was, and returns that sink's tree.
  private def replay_with_stock(batch : String, seeded : Hash(String, String),
                                args : Array(String) = [] of String) : Hash(String, String)
    root = File.join(Dir.tempdir, "openrsync-batch-replay-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      seed_sink(root, seeded)
      output = IO::Memory.new
      status = Process.run("rsync", ["-a", "--read-batch=#{batch}"] + args + ["#{root}/"],
        output: output, error: output)
      raise Error.new("stock rsync exited #{status.exit_code}: #{output}") unless status.success?

      tree(root)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # What one destination held, so a replay can be given the same starting point.
  # Both sinks are seeded identically, which is what makes the recording's
  # deltas valid for either of them.
  private def seed_of(_dest : String) : Hash(String, String)
    sink_content
  end

  # The older copy each sink starts from.
  def sink_content : Hash(String, String)
    {"changed.txt"    => "the changed file, older\n" * 3,
     "sub/nested.txt" => "nested, old\n",
     "stale.txt"      => "not in the source\n"}
  end

  private def seed_sink(root : String, seeded : Hash(String, String)) : Nil
    Dir.mkdir_p(root)
    seeded.each do |name, content|
      path = File.join(root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
      File.utime(OLD, OLD, path)
    end
  end

  # A source tree and two identical sinks: one this side writes, one the stock
  # reference writes. The sink holds older copies of three names, so a transfer
  # and a replay both have deltas to move.
  private def with_pair(&)
    root = File.join(Dir.tempdir, "openrsync-batch-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(File.join(source, "sub"))
      File.write(File.join(source, "changed.txt"), "the changed file\n")
      File.write(File.join(source, "added.txt"), "a name the sink does not hold\n")
      File.write(File.join(source, "sub", "nested.txt"), "nested, new\n" * 40)
      File.symlink("changed.txt", File.join(source, "link"))
      {"changed.txt"    => "the changed file\n",
       "added.txt"      => "a name the sink does not hold\n",
       "sub/nested.txt" => "nested, new\n" * 40}.each do |name, _|
        File.utime(OLD, OLD, File.join(source, name))
      end
      ["", "sub"].each { |dir| File.utime(OLD, OLD, File.join(source, dir)) }

      [dest, reference].each do |sink|
        seed_sink(sink, sink_content)
        ["", "sub"].each { |dir| File.utime(OLD, OLD, File.join(sink, dir)) }
      end
      yield source, dest, reference, root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # Writes a batch header by hand, so a spec can state one shape without a
  # transfer: the flags word, the protocol, the compatibility flags and the
  # seed.
  private def write_batch_header(path : String, flags : Int32, protocol : Int32,
                                 seed : Int32, compat : UInt32 = 0_u32) : Nil
    File.open(path, "wb") do |io|
      wire = Wire.new(io)
      wire.write_int(flags)
      wire.write_int(protocol)
      wire.write_varint(compat.to_i32) if protocol >= 30
      wire.write_int(seed)
    end
  end

  # Paths, contents, link targets and permission bits.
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
          "dir"
        else
          "file:#{perms(path)}:#{File.read(path)}"
        end
    end
    entries
  end

  # Modification times of every name under a root, the root included, which
  # `tree` leaves out. A destination nothing wrote to keeps every one.
  private def stamps(root : String) : Hash(String, Int64)
    prefix = root.ends_with?("/") ? root : "#{root}/"
    stamps = {"" => File.info(root, follow_symlinks: false).modification_time.to_unix}
    Dir.glob("#{prefix}**/*").sort!.each do |path|
      stamps[path[prefix.size..]] = File.info(path, follow_symlinks: false).modification_time.to_unix
    end
    stamps
  end

  private def perms(path : String) : String
    (File.info(path).permissions.value & 0o777).to_s(8)
  end

  TRANSFER_TIMEOUT = 2.minutes

  private def pull(options : Options, source : String, dest : String,
                   protocol : Int32) : Receiver
    argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"],
      protocol: protocol)
    child = Transport::Child.new(argv)
    begin
      # A recording pins the two methods a batch file cannot carry, so the
      # session has to know it is one before the handshake trades any names.
      session = Session.new(Wire.new(child), local_version: protocol,
        recording: options.recording?)
      Handshake.client(session)
      receiver = Receiver.new(session, options, dest, sources: ["#{source}/"])
      perform { receiver.run }
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      receiver
    ensure
      child.close
    end
  end

  # A push: this side's sender against a stock receiving peer, which is the
  # direction whose recording is this side's own output.
  private def push(options : Options, source : String, dest : String,
                   protocol : Int32, inc : Bool = false) : Sender
    argv = ServerArgs.build(options, :sender, sink: "#{dest}/", protocol: protocol,
      inc_recurse: inc)
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol,
        recording: options.recording?, inc_recurse_requested: inc)
      Handshake.client(session)
      sender = Sender.new(session, options, ["#{source}/"])
      perform { sender.run }
      child.close_write
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      sender
    ensure
      child.close
    end
  end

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
    when timeout(TRANSFER_TIMEOUT)
      raise Error.new("the transfer did not finish within #{TRANSFER_TIMEOUT}")
    end

    raise exception if exception
  end

  private def stock(source : String, dest : String, args : Array(String)) : Nil
    output = IO::Memory.new
    status = Process.run("rsync", ["-a", "--no-whole-file"] + args +
                                  ["#{source}/", "#{dest}/"],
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

  private def push_argv(source : String, dest : String,
                        words : Array(String)) : Array(String)
    ["-a", "--no-whole-file"] + words +
      ["-e", stand_in, "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"]
  end

  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-batch-prog-#{Random::Secure.hex(6)}")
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
    root = File.join(Dir.tempdir, "openrsync-batch-server-#{Random::Secure.hex(6)}")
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
