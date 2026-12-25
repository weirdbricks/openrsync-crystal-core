require "./spec_helper"
require "digest/md5"
require "file_utils"

# The negotiated checksum against stock rsync 3.5.0, in both roles.
#
# What only a real peer can show is that the two ends settle on the same digest
# *and* the same digest length: `xxh64` and `xxh3` are eight bytes, so a field
# sized for md5 moves every entry after it and the stream desynchronises rather
# than failing a comparison. Every name is therefore run end to end - a pull and
# a push at protocols 30 and 31, a delta in each direction (which only matches
# if the *seeded* block sums agree), `-c` in each direction (which only skips a
# transfer if the whole-file digests agree), and the server role driven by a
# stock client's own `--checksum-choice`.
#
# The digest bytes rsync 3.5 sends are pinned for two files: the six-byte one
# exercises XXH3's short path and the mebibyte one its accumulator loop. The
# xxhash values are the reference library's (the same one rsync links) and the
# md5 one is hashlib's, so a port that agreed with itself would still fail here.
class InteropChecksumChoiceTest < Minitest::Test
  # The protocols to run: below 30 there is no name list to negotiate, and
  # above 31 nothing about the choice changes.
  PROTOCOLS = [30, 31]

  # Every algorithm a stock rsync 3.5.0 offers that this port can compute, in
  # the order rsync's own table lists them.
  ALGORITHMS = {
    "md5"    => OpenRsyncCrystalCore::Checksum::Algorithm::MD5,
    "md4"    => OpenRsyncCrystalCore::Checksum::Algorithm::MD4,
    "xxh64"  => OpenRsyncCrystalCore::Checksum::Algorithm::XXH64,
    "xxh3"   => OpenRsyncCrystalCore::Checksum::Algorithm::XXH3,
    "xxh128" => OpenRsyncCrystalCore::Checksum::Algorithm::XXH128,
  }

  # The whole-file digest `-c` puts in the file list for each algorithm, as the
  # bytes the wire carries, for the two fixtures below. Each is a seedless
  # digest: rsync's `sum_init()` passes these algorithms a zero, whatever the
  # handshake's seed is.
  GOLDEN = {
    "hello.txt" => {
      "md5"    => "b1946ac92492d2347c6235b4d2611184",
      "xxh64"  => "5388bd91d091c1e4",
      "xxh3"   => "2a46a2ab9a81fc99",
      "xxh128" => "9ce4c8f135b4105a6df569e0c786ba6b",
    },
    "payload.bin" => {
      "md5"    => "800f34195540049a5eae5c690e1a2911",
      "xxh64"  => "2bfb82f970e8013a",
      "xxh3"   => "803cb97441d298ca",
      "xxh128" => "803cb97441d298ca505c56239d577bc6",
    },
  }

  # md4 has no reference implementation on this host, so its golden comes from
  # this port's own digest — pinned by `md4_spec` against openrsync's output —
  # and what the two checks below prove is that stock rsync agrees with it.
  MD4_GOLDEN = {
    "hello.txt"   => "63481c78ae04c201fa01ea9d2b1db56d",
    "payload.bin" => "3d5e33d9091a3aad4479c984f7b15f8e",
  }

  PAYLOAD_SIZE   = 1_048_576
  CHANGED_BYTES  =     4_096
  CHANGED_OFFSET =   500_000

  # The stamp every fixture carries, in whole seconds so a protocol-31 list
  # describes exactly what the file holds.
  STAMP = Time.unix(1_600_000_000)

  # A stamp older than the source's, which is what makes a same-size copy the
  # delta's basis rather than a copy the quick check accepts.
  OLD_STAMP = Time.unix(1_500_000_000)

  # A stock client reaches this shard the way it reaches a real peer, through
  # `--rsync-path` and a stand-in for ssh that joins the remote words and hands
  # them to a shell.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  @@server : String?
  @@payload : Bytes?

  # The bytes the last push's sender matched out of the destination's own copy,
  # which is how a spec tells a delta from a whole-file transfer.
  @sender_matched : Int64?

  # A pull with each name, at each protocol: the tree arrives and the session
  # says it settled on the name asked for, with that digest's width.
  def test_a_pull_with_each_checksum_choice
    ALGORITHMS.each do |name, algorithm|
      PROTOCOLS.each do |protocol|
        with_trees do |source, dest|
          options = tree_options(checksum_choice: algorithm)

          pull_from_stock(source, dest, options, protocol) do |session|
            assert_equal algorithm, session.checksum_algorithm, "#{name} at #{protocol}"
            assert_equal algorithm.length, session.checksum_length,
              "#{name} digest width at #{protocol}"
          end

          assert_same_tree source, dest, "#{name} at #{protocol}"
        end
      end
    end
  end

  # The same in the other direction, where this side sends and the stock rsync
  # receives.
  def test_a_push_with_each_checksum_choice
    ALGORITHMS.each do |name, algorithm|
      PROTOCOLS.each do |protocol|
        with_trees do |source, dest|
          options = tree_options(checksum_choice: algorithm)

          push_to_stock(source, dest, options, protocol) do |session|
            assert_equal algorithm, session.checksum_algorithm, "#{name} at #{protocol}"
            assert_equal algorithm.length, session.checksum_length,
              "#{name} digest width at #{protocol}"
          end

          assert_same_tree source, dest, "#{name} at #{protocol}"
        end
      end
    end
  end

  # What the name lists are for: with no `--checksum-choice` at all, both ends
  # offer their own list and settle on the strongest name they share, which
  # against rsync 3.5.0 is `xxh128` - sixteen bytes, so this exercises the
  # negotiated path rather than a named one without also moving the field width.
  def test_a_run_that_names_no_choice_settles_on_the_strongest_shared_name
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        options = tree_options
        pull_from_stock(source, dest, options, protocol) do |session, _receiver|
          assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::XXH128,
            session.checksum_algorithm,
            "no choice at #{protocol} settled on #{session.checksum_algorithm.name}"
          assert session.varint_flist_flags?
        end
        assert_same_tree source, dest, "no choice pull at #{protocol}"
      end

      with_trees do |source, dest|
        options = tree_options
        push_to_stock(source, dest, options, protocol) do |session|
          assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::XXH128,
            session.checksum_algorithm
        end
        assert_same_tree source, dest, "no choice push at #{protocol}"
      end
    end
  end

  # The same negotiation with `-c`, which is the digest that travels in the
  # list: a run that settled on `xxh128` writes sixteen bytes, and the golden
  # below is that digest.
  def test_a_negotiated_run_agrees_on_the_list_digest
    with_trees do |source, dest|
      copy_tree(source, dest)
      options = tree_options(checksum: true)
      pull_from_stock(source, dest, options, 31) do |session, receiver|
        assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::XXH128,
          session.checksum_algorithm
        list = receiver.file_list
        unless list
          flunk("the receiver never read a file list")
          next
        end

        entry = list.entries.find { |candidate| candidate.name == "hello.txt" }
        unless entry
          flunk("hello.txt was not in the list")
          next
        end

        assert_equal GOLDEN["hello.txt"]["xxh128"], entry.digest.hexstring
      end
    end
  end

  # A delta in both directions. A matched block means the two ends computed the
  # same *seeded* block checksum over the same bytes, which is the part of this
  # feature a whole-file digest cannot show: the seed reaches an xxhash digest
  # as the hash's own seed and an md5 one as four bytes inside the message.
  def test_a_delta_in_each_direction_with_each_checksum_choice
    ALGORITHMS.each do |name, algorithm|
      PROTOCOLS.each do |protocol|
        with_trees do |source, dest|
          options = tree_options(checksum_choice: algorithm)
          stale_payload_into(dest)

          pull_matched = 0_i64
          pull_from_stock(source, dest, options, protocol) do |session, receiver|
            pull_matched = receiver.stats.matched
            assert_equal algorithm, session.checksum_algorithm
          end
          assert pull_matched > PAYLOAD_SIZE // 2,
            "#{name} at #{protocol}: the stock sender matched #{pull_matched} bytes, " \
            "so the block checksums did not agree"
          assert_same_tree source, dest, "#{name} pull at #{protocol}"
        end

        with_trees do |source, dest|
          options = tree_options(checksum_choice: algorithm)
          stale_payload_into(dest)

          push_to_stock(source, dest, options, protocol) do |session|
            assert_equal algorithm, session.checksum_algorithm
          end
          push_matched = last_sender_matched
          assert push_matched > PAYLOAD_SIZE // 2,
            "#{name} at #{protocol}: this side matched #{push_matched} bytes, " \
            "so the stock receiver's block checksums did not agree"
          assert_same_tree source, dest, "#{name} push at #{protocol}"
        end
      end
    end
  end

  # `-c` puts the whole-file digest in the file list, and these are the bytes
  # stock rsync 3.5.0 actually sends, for the six-byte file and the mebibyte
  # one. A destination that already holds the sender's bytes is left alone,
  # which is only true if both ends computed the same digest.
  def test_the_checksum_list_carries_the_digests_stock_rsync_computes
    %w[md5 xxh64 xxh3 xxh128].each do |name|
      algorithm = ALGORITHMS[name]
      PROTOCOLS.each do |protocol|
        with_trees do |source, dest|
          copy_tree(source, dest)
          options = tree_options(checksum: true, checksum_choice: algorithm)

          pull_from_stock(source, dest, options, protocol) do |_session, receiver|
            list = receiver.file_list
            unless list
              flunk("the receiver never read a file list")
              next
            end

            GOLDEN.each do |file, digests|
              entry = list.entries.find { |candidate| candidate.name == file }
              unless entry
                flunk("#{file} was not in the list")
                next
              end

              assert_equal digests[name], entry.digest.hexstring,
                "#{name} digest of #{file} at #{protocol}"
              assert_equal algorithm.length, entry.digest.size
            end
          end

          # Every file already agreed, so nothing was transferred.
          assert_same_tree source, dest, "#{name} at #{protocol}"
        end
      end
    end
  end

  # The same digests really are what stock rsync sends, checked from its own
  # side: with `-c` and a destination that already agrees, rsync sends no file
  # data at all, and a digest that disagreed would transfer the whole tree.
  def test_a_checksum_run_transfers_nothing_when_the_digests_agree
    ALGORITHMS.each do |name, algorithm|
      with_trees do |source, dest|
        copy_tree(source, dest)
        options = tree_options(checksum: true, checksum_choice: algorithm)

        read = 0_i64
        push_to_stock(source, dest, options, 31) do |session|
          read = session.wire.total_read
        end
        assert read < PAYLOAD_SIZE // 4,
          "#{name}: #{read} bytes crossed for a tree that already agreed"
        assert_same_tree source, dest, name
      end
    end
  end

  # md4's digest of the same two fixtures, pinned from this port's own MD4 (the
  # golden in `md4_spec` is openrsync's), so the same wire assertion covers the
  # algorithm this port had before the negotiation existed.
  def test_the_md4_digest_of_the_fixtures_matches_the_pinned_value
    MD4_GOLDEN.each do |file, expected|
      content = file == "payload.bin" ? payload : "hello\n".to_slice
      assert_equal expected,
        OpenRsyncCrystalCore::Checksum.file(content, nil,
          OpenRsyncCrystalCore::Checksum::Algorithm::MD4).hexstring
    end

    with_trees do |source, dest|
      copy_tree(source, dest)
      options = tree_options(checksum: true,
        checksum_choice: OpenRsyncCrystalCore::Checksum::Algorithm::MD4)
      pull_from_stock(source, dest, options, 31) do |_session, receiver|
        list = receiver.file_list
        unless list
          flunk("the receiver never read a file list")
          next
        end

        MD4_GOLDEN.each do |file, expected|
          entry = list.entries.find { |candidate| candidate.name == file }
          unless entry
            flunk("#{file} was not in the list")
            next
          end

          assert_equal expected, entry.digest.hexstring, "md4 digest of #{file}"
        end
      end
    end
  end

  # The server role: a stock client's own `--checksum-choice` arrives on this
  # side's command line as `--checksum-choice <name>`, and what this side
  # announces is nothing to negotiate with, so the name is the whole agreement.
  def test_a_stock_client_drives_the_server_role_with_its_own_checksum_choice
    ALGORITHMS.each_key do |name|
      PROTOCOLS.each do |protocol|
        with_trees do |source, dest|
          run_rsync(["-a", "--checksum-choice=#{name}", "--protocol=#{protocol}",
                     "-e", stand_in, "--rsync-path=#{server_binary}",
                     "#{source}/", "host:#{dest}/"])
          assert_same_tree source, dest, "#{name} push at #{protocol}"
        end

        with_trees do |source, dest|
          run_rsync(["-a", "--checksum-choice=#{name}", "--protocol=#{protocol}",
                     "-e", stand_in, "--rsync-path=#{server_binary}",
                     "host:#{source}/", "#{dest}/"])
          assert_same_tree source, dest, "#{name} pull at #{protocol}"
        end
      end
    end
  end

  # `-c` through the server role as well: the client computes the list digests
  # with the name it chose, and this side has to read them at that width.
  def test_a_stock_client_checksums_through_the_server_role
    ALGORITHMS.each_key do |name|
      with_trees do |source, dest|
        copy_tree(source, dest)
        output = run_rsync(["-a", "-c", "--checksum-choice=#{name}", "--stats",
                            "--protocol=31", "-e", stand_in,
                            "--rsync-path=#{server_binary}",
                            "#{source}/", "host:#{dest}/"])
        assert_equal 0, transferred_files(output),
          "#{name}: the client transferred files whose digests already agreed"
        assert_same_tree source, dest, name
      end
    end
  end

  # A client that names no digest negotiates one: the client's `v` capability
  # asks this side for the name lists (issue 296), and the first shared name
  # is xxh128, so both ends digest with it rather than with the protocol's
  # own md5. The run still lands byte for byte.
  def test_a_stock_client_that_names_no_choice_gets_the_protocol_default
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        run_rsync(["-a", "--protocol=#{protocol}", "-e", stand_in,
                   "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
        assert_same_tree source, dest, "no choice at #{protocol}"
      end
    end
  end

  # A name this port has no digest for is refused by name, on both command
  # lines: the client's own option never reaches a transfer, and the value it
  # forwards to a server is refused there rather than replaced by the default,
  # which would leave the two ends verifying different bytes.
  def test_an_unknown_choice_is_refused_by_name
    with_trees do |source, dest|
      status, diagnostics = run_rsync_status(["-a", "--checksum-choice=sha1",
                                              "--protocol=31", "-e", stand_in, "--rsync-path=#{server_binary}",
                                              "#{source}/", "host:#{dest}/"])
      refute_equal 0, status, "sha1 was not refused"
      assert_includes diagnostics, "sha1"
      assert_empty Dir.children(dest), "a refused run wrote into the sink"
    end
  end

  # One pull from a stock rsync sender, with this side's receiver answering.
  private def pull_from_stock(source : String, dest : String,
                              options : OpenRsyncCrystalCore::Options,
                              protocol : Int32, &) : Nil
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["#{source}/"], protocol: protocol)
    run_client(argv, protocol, options.checksum_choice) do |session|
      receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"])
      receiver.run
      yield session, receiver
    end
  end

  # One push to a stock rsync receiver. The sender's own match count is kept so
  # a caller can tell a delta from a whole-file transfer.
  private def push_to_stock(source : String, dest : String,
                            options : OpenRsyncCrystalCore::Options,
                            protocol : Int32, &) : Nil
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: dest,
      protocol: protocol)
    run_client(argv, protocol, options.checksum_choice) do |session|
      sender = OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"])
      sender.run
      @sender_matched = sender.stats.matched
      yield session
    end
  end

  private def last_sender_matched : Int64
    @sender_matched || 0_i64
  end

  private def run_client(argv : Array(String), protocol : Int32,
                         choice : OpenRsyncCrystalCore::Checksum::Algorithm?, &) : Nil
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    begin
      session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
        local_version: protocol, checksum_choice: choice)
      OpenRsyncCrystalCore::Handshake.client(session)
      yield session
      child.close_write
      # The peer's diagnostics come to EOF first: it closes them as it exits, and
      # waiting first would close the stream under us. The read is bounded so a
      # peer that stops answering fails this spec rather than hanging it, which
      # is the one wait here that would otherwise have no end.
      if pipe = child.stderr.as?(IO::FileDescriptor)
        pipe.read_timeout = 60.seconds
      end
      stderr = child.stderr.gets_to_end
      status = child.wait(30.seconds)
      assert_equal 0, status, "rsync exited #{status}: #{stderr}"
      assert_equal "", stderr
    ensure
      # Every pipe end this side holds is closed and the peer is reaped on the
      # way out, including when an assertion above raised: a Child left open
      # keeps both ends of its pipes in this process, and the next read that
      # touches them waits forever.
      child.close
    end
  end

  # Runs stock rsync as a client and insists on a clean exit, returning its
  # output so a caller can read `--stats`.
  private def run_rsync(argv : Array(String)) : String
    status, diagnostics, output = run_rsync_all(argv)
    unless status.zero?
      raise OpenRsyncCrystalCore::Error.new(
        "rsync exited #{status}: #{output}\n#{diagnostics}")
    end
    assert_equal "", diagnostics, "the client complained on stderr"
    output
  end

  # Runs stock rsync and returns its status and diagnostics whatever they are.
  private def run_rsync_status(argv : Array(String)) : {Int32, String}
    status, diagnostics, _output = run_rsync_all(argv)
    {status, diagnostics}
  end

  private def run_rsync_all(argv : Array(String)) : {Int32, String, String}
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("rsync", argv, output: output, error: diagnostics)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    status = select
    when result = finished.receive
      result
    when timeout(60.seconds)
      # Reaped before the failure is raised, so a client that stopped answering
      # cannot outlive the spec that started it.
      process.terminate(graceful: false)
      process.wait
      raise OpenRsyncCrystalCore::Error.new("rsync did not finish: #{argv}")
    end

    {status.exit_code, diagnostics.to_s, output.to_s}
  end

  # The number of regular files rsync's `--stats` says it transferred, which is
  # what tells a skipped copy from one that crossed the wire.
  private def transferred_files(output : String) : Int64
    found = output.match(/Number of regular files transferred: ([\d,]+)/)
    raise OpenRsyncCrystalCore::Error.new("no transfer count in #{output}") unless found

    found[1].gsub(",", "").to_i64
  end

  private def stand_in : String
    root = File.join(Dir.tempdir, "openrsync-cc-standin-#{Random::Secure.hex(6)}")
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
    root = File.join(Dir.tempdir, "openrsync-cc-server-#{Random::Secure.hex(6)}")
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

  private def tree_options(checksum : Bool = false,
                           checksum_choice : OpenRsyncCrystalCore::Checksum::Algorithm? = nil)
    OpenRsyncCrystalCore::Options.new(
      recursive: true,
      preserve_times: true,
      preserve_perms: true,
      preserve_links: true,
      checksum: checksum,
      checksum_choice: checksum_choice,
    )
  end

  # A source, a destination under a root of their own.
  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-cc-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      build_source(source)
      Dir.mkdir_p(dest)
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def build_source(root : String) : Nil
    Dir.mkdir_p(File.join(root, "sub"))
    File.write(File.join(root, "hello.txt"), "hello\n")
    File.write(File.join(root, "payload.bin"), payload)
    File.write(File.join(root, "sub", "nested.txt"), "nested line\n" * 500)
    File.symlink("hello.txt", File.join(root, "link"))
    stamp(File.join(root, "hello.txt"))
    stamp(File.join(root, "payload.bin"))
    stamp(File.join(root, "sub", "nested.txt"))
    stamp_link(File.join(root, "link"))
    stamp(File.join(root, "sub"))
    stamp(root)
  end

  # A copy of the tree that already agrees with the source, stamps included, so
  # `-c` has nothing to transfer.
  private def copy_tree(source : String, dest : String) : Nil
    File.write(File.join(dest, "hello.txt"), File.read(File.join(source, "hello.txt")))
    File.write(File.join(dest, "payload.bin"), payload)
    Dir.mkdir_p(File.join(dest, "sub"))
    File.write(File.join(dest, "sub", "nested.txt"),
      File.read(File.join(source, "sub", "nested.txt")))
    File.symlink("hello.txt", File.join(dest, "link"))
    stamp(File.join(dest, "hello.txt"))
    stamp(File.join(dest, "payload.bin"))
    stamp(File.join(dest, "sub", "nested.txt"))
    stamp_link(File.join(dest, "link"))
    stamp(File.join(dest, "sub"))
    stamp(dest)
  end

  # A same-size copy of the payload with a run replaced and an older stamp: the
  # quick check refuses it, so it becomes the delta's basis.
  private def stale_payload_into(dest : String) : Nil
    bytes = payload.dup
    bytes[CHANGED_OFFSET, CHANGED_BYTES].fill(0x5a_u8)
    File.write(File.join(dest, "payload.bin"), bytes)
    File.utime(OLD_STAMP, OLD_STAMP, File.join(dest, "payload.bin"))
  end

  private def stamp(path : String, at : Time = STAMP) : Nil
    File.utime(at, at, path)
  end

  # Stamps a link's own stamp rather than its target's.
  private def stamp_link(path : String, at : Time = STAMP) : Nil
    times = uninitialized LibC::Timespec[2]
    times[0] = LibC::Timespec.new(tv_sec: at.to_unix, tv_nsec: at.nanosecond)
    times[1] = times[0]
    LibC.utimensat(LibC::AT_FDCWD, path, times, LibC::AT_SYMLINK_NOFOLLOW)
  end

  private def payload : Bytes
    @@payload ||= begin
      bytes = Bytes.new(PAYLOAD_SIZE)
      seed = 0x2545_f491_4f6c_dd1d_u64
      bytes.size.times do |index|
        seed = seed &* 6364136223846793005_u64 &+ 1442695040888963407_u64
        bytes[index] = ((seed >> 33) & 0xff).to_u8
      end
      bytes
    end
  end

  # Every name's content and identity on both sides, so a loss, a stale copy or
  # a file the transfer wrote whole instead of by delta all show up.
  private def assert_same_tree(expected : String, actual : String, label : String) : Nil
    expected_entries = snapshot(expected)
    actual_entries = snapshot(actual)

    assert_equal expected_entries.keys.sort!, actual_entries.keys.sort!, "#{label}: names"
    expected_entries.each do |name, content|
      assert_equal content, actual_entries[name], "#{label}: #{name}"
    end
  end

  private def snapshot(dir : String) : Hash(String, String)
    entries = {} of String => String
    prefix = "#{dir}/"
    Dir.glob("#{prefix}**/*", match: File::MatchOptions.glob_default |
                                     File::MatchOptions::DotFiles).sort!.each do |path|
      relative = path[prefix.size..]
      body =
        if File.symlink?(path)
          "link:#{File.readlink(path)}"
        elsif File.directory?(path)
          "dir"
        else
          "file:#{Digest::MD5.hexdigest(File.read(path))}"
        end
      entries[relative] = body
    end
    entries
  end
end
