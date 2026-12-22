require "./spec_helper"
require "file_utils"
require "socket"

# `--fake-super` against stock rsync 3.5.0, from both sides of the same seam
# spec/interop uses: this port's client driving a real `rsync --server` through
# `Transport::Child`, and a real `rsync --server` filling this port's sink.
#
# The subject is one encoding seen from two directions. A receiving side that
# cannot put an owner, a mode or a device on a file keeps them in
# `user.rsync.%stat`; a sending side reads that attribute instead of the file's
# own stat. Every expectation below is therefore about *bytes another
# implementation wrote*, not about this port agreeing with itself.
class InteropFakeSuperTest < Minitest::Test
  # The attribute the encoding lives under. Spelled out rather than read from
  # the library: a spec that used the port's own constant could not tell a
  # renamed attribute from a changed one.
  STAT = "user.rsync.%stat"

  # The ACL half of the same encoding, also spelled out.
  AACL = "user.rsync.%aacl"

  # An owner no unprivileged receiver can give a file away to, with a setuid
  # bit beside it: the one combination a fake-super sink must keep.
  STORED_STAT = "104755 0,0 5000:6000"

  # A character device as a backup keeps it: a regular file standing in for
  # /dev/null's neighbour, with the number in the attribute.
  STORED_DEVICE = "20644 1,3 0:0"

  # The protocols the attribute block exists at, which is also the spread the
  # plan pins every feature to.
  PROTOCOLS = [30, 31]

  # The remote shell the reference runs use. rsync splits it into words itself,
  # runs `sh -c 'exec sh -c "$*"'` with the remote command as the arguments, and
  # the inner `sh -c` joins them back into the command line `--rsync-path`
  # asked for — so the far side really is a separate `rsync --fake-super`.
  REMOTE_SHELL = "sh -c 'exec sh -c \"$*\"'"

  # A stock client reaches this shard through `--rsync-path` and a stand-in for
  # ssh that joins the remote words and hands them to a shell.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  @@server : String?

  private record RunOutcome, status : Process::Status, stdout : String,
    diagnostics : String

  # Our sender pushing to a stock receiver: what the walk described is what the
  # peer's sink stored. The two entries whose stat only the attribute knows —
  # the stored owner and the stored device — come back byte for byte.
  def test_a_push_lands_the_stored_stat_in_a_stock_sink
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        options = options(fake_super: true, xattrs: true)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender,
          sink: dest, protocol: protocol)
        # `--fake-super` never travels on a command line this port builds, so a
        # spec that wants a stock receiver running with it has to say so: it is
        # the same word a client sends with `-M--fake-super`, in the place rsync
        # puts it.
        argv.insert(-2, "--fake-super")

        run_client(argv, protocol) do |session|
          OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run
        end

        assert_equal STORED_STAT, spec_xattr_text(File.join(dest, "owned.txt"), STAT)
        assert_equal STORED_DEVICE, spec_xattr_text(File.join(dest, "dev"), STAT),
          "the device's number did not survive the encoding"
        assert_equal "120777 0,0 #{our_uid(dest)}:#{our_gid(dest)}",
          spec_xattr_text(File.join(dest, "link"), STAT)
        assert_equal "41777 0,0 #{our_uid(dest)}:#{our_gid(dest)}",
          spec_xattr_text(File.join(dest, "sticky"), STAT)
        # A file the source described as a link through its attribute is a
        # placeholder holding the target, which is what the peer wrote there.
        forged = File.join(dest, "forged.txt")
        assert File.file?(forged), "a described link lands as a placeholder file"
        assert_equal "forged\n", File.read(forged)
        assert_equal "120777 0,0 5000:6000", spec_xattr_text(forged, STAT)
        # A plain file whose stat landed as described keeps no attribute at
        # all, which is what makes the encoding a record of what is missing
        # rather than a second copy of everything.
        assert_nil spec_xattr_text(File.join(dest, "plain.txt"), STAT)
        assert_equal "content\n", File.read(File.join(dest, "plain.txt"))
      end
    end
  end

  # Our receiver pulling from a stock sender: the sink keeps the source's real
  # stat where it could not apply it, and reads nothing into an entry whose
  # stat the sender never described that way.
  def test_a_pull_stores_the_sources_real_stat
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest|
        options = options(fake_super: true, xattrs: true)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{source}/"], protocol: protocol)

        run_client(argv, protocol) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"]).run
        end

        # The setuid bit and the ids the sink could not apply are in the
        # attribute, and the file itself carries its access bits only.
        assert_equal "104755 0,0 #{our_uid(dest)}:#{our_gid(dest)}",
          spec_xattr_text(File.join(dest, "setuid.txt"), STAT).to_s
        assert_equal 0o755, perms(File.join(dest, "setuid.txt")),
          "the privileged bit must not be set on the file itself"
        assert_equal "41777 0,0 #{our_uid(dest)}:#{our_gid(dest)}",
          spec_xattr_text(File.join(dest, "sticky"), STAT)

        # A link is kept as a regular file holding its target, because an
        # unprivileged process cannot put an attribute on a link at all.
        link = File.join(dest, "link")
        assert File.file?(link), "a fake-super sink keeps a link as a file"
        refute File.symlink?(link)
        assert_equal "plain.txt", File.read(link)
        assert_equal "120777 0,0 #{our_uid(dest)}:#{our_gid(dest)}", spec_xattr_text(link, STAT)

        # A plain file needs no attribute, and an attribute the sender never
        # described as metadata must not become one: `forged.txt` carries a
        # `rsync.%stat` of its own in the source, which a sender without
        # `--fake-super` lists as the plain file it is. Nothing here may turn
        # that into an owner, a mode or a device.
        assert_nil spec_xattr_text(File.join(dest, "plain.txt"), STAT)
        assert_nil spec_xattr_text(File.join(dest, "forged.txt"), STAT)
        assert_equal perms(File.join(source, "forged.txt")),
          perms(File.join(dest, "forged.txt"))
        refute File.directory?(File.join(dest, "forged.txt"))
        refute File.symlink?(File.join(dest, "forged.txt"))
      end
    end
  end

  # And back out again: our sender reading the sink the pull just filled
  # describes the stored owner and mode, so a second stock sink ends up with
  # the same attribute the first one holds.
  def test_a_round_trip_reproduces_the_owner_and_mode
    PROTOCOLS.each do |protocol|
      with_trees do |source, first, second|
        options = options(fake_super: true, xattrs: true)
        run_client(OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{source}/"], protocol: protocol), protocol) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options, first, sources: ["#{source}/"]).run
        end

        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender,
          sink: second, protocol: protocol)
        argv.insert(-2, "--fake-super")
        run_client(argv, protocol) do |session|
          OpenRsyncCrystalCore::Sender.new(session, options, ["#{first}/"]).run
        end

        %w[setuid.txt sticky link].each do |name|
          assert_equal spec_xattr_text(File.join(first, name), STAT),
            spec_xattr_text(File.join(second, name), STAT),
            "#{name} did not come back out of the second sink as it went in"
        end
        assert_equal 0o755, perms(File.join(second, "setuid.txt"))
      end
    end
  end

  # The decisive comparison: a sink this port filled and a sink stock rsync
  # filled, from the same source, hold the same attribute on every name. Both
  # runs are a `-aX --fake-super` transfer of the same tree, so a difference
  # here is a difference in what the encoding means.
  def test_our_sink_matches_a_stock_sink_of_the_same_source
    with_trees do |source, dest, second|
      options = options(fake_super: true, xattrs: true)
      argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
        sources: ["#{source}/"], protocol: 31)
      # Both ends of the comparison have to be doing the same thing, so the
      # stock sender is asked for `--fake-super` too: it is what makes it read
      # the stored stat instead of the file's own, and without it the two sinks
      # would be descriptions of two different trees.
      argv.insert(-2, "--fake-super")
      run_client(argv, 31) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"]).run
      end

      # The reference run is a local copy, which is how stock rsync applies
      # `--fake-super` to both ends of one command line.
      status = Process.run("rsync", ["-aX", "--fake-super", "#{source}/", "#{second}/"],
        output: Process::Redirect::Close, error: Process::Redirect::Close)
      assert status.success?, "the reference run failed"

      %w[plain.txt setuid.txt owned.txt dev sticky].each do |name|
        assert_equal spec_xattr_text(File.join(second, name), STAT),
          spec_xattr_text(File.join(dest, name), STAT),
          "#{name} holds a different attribute than a stock rsync sink of the same source"
        assert_equal perms(File.join(second, name)), perms(File.join(dest, name)),
          "#{name} landed with different permission bits than in a stock rsync sink"
      end
    end
  end

  # The whole tree has to arrive, not only the metadata: a fake-super run is
  # still a transfer.
  def test_the_data_and_the_tree_arrive_too
    with_trees do |source, dest|
      options = options(fake_super: true)
      argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
        sources: ["#{source}/"], protocol: 31)

      run_client(argv, 31) do |session|
        OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"]).run
      end

      assert_equal "content\n", File.read(File.join(dest, "plain.txt"))
      assert_equal "owned content\n", File.read(File.join(dest, "owned.txt"))
      assert File.directory?(File.join(dest, "sticky"))
    end
  end

  # An in-place write spends the destination itself, so the attributes a
  # fake-super sink already carries are the ones the run has to *correct*: a
  # rename would have thrown them away with the old inode. Stock rsync 3.5.0 is
  # the reference for what is left there — the `%stat` the sender's description
  # no longer agrees with is replaced, and a `%aacl` that differs becomes the
  # blob the run would store — and the two sinks are compared name by name.
  def test_an_inplace_pull_corrects_the_stored_attributes_like_stock_rsync
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, reference|
        # Both sinks hold the file's previous content under a stale owner, a
        # stale mode and an access ACL with a named entry: an in-place write has
        # data, a stat and an ACL to put right.
        stale(File.join(dest, "setuid.txt"))
        stale(File.join(reference, "setuid.txt"))
        inode = OpenRsyncCrystalCore::FileIdentity.of(File.join(dest, "setuid.txt"))

        # This side: a pull into the sink, with both options local to it.
        options = options(fake_super: true, xattrs: true, acls: true, inplace: true)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{source}/"], protocol: protocol)
        run_client(argv, protocol) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"]).run
        end

        # The reference: stock's client receiving with the same two options,
        # from a stock sender that was told neither of them.
        status = Process.run("rsync",
          ["-aAX", "--inplace", "--fake-super", "--protocol=#{protocol}",
           "--rsh", REMOTE_SHELL, "host:#{source}/", "#{reference}/"],
          output: Process::Redirect::Close, error: Process::Redirect::Close)
        assert status.success?, "the reference in-place run failed"

        assert_equal inode, OpenRsyncCrystalCore::FileIdentity.of(File.join(dest, "setuid.txt")),
          "the in-place write replaced the destination instead of spending it"
        assert_equal "setuid content\n", File.read(File.join(dest, "setuid.txt"))
        assert_equal "104755 0,0 #{our_uid(dest)}:#{our_gid(dest)}",
          spec_xattr_text(File.join(dest, "setuid.txt"), STAT)
        assert_equal spec_xattr_text(File.join(reference, "setuid.txt"), STAT),
          spec_xattr_text(File.join(dest, "setuid.txt"), STAT),
          "the stored stat is not the one a stock fake-super sink holds"
        assert_equal hex("80000000800000008000000080000000"),
          spec_xattr(File.join(dest, "setuid.txt"), AACL)
        assert_equal spec_xattr(File.join(reference, "setuid.txt"), AACL),
          spec_xattr(File.join(dest, "setuid.txt"), AACL),
          "the stored access ACL is not the one a stock fake-super sink holds"
        assert_equal perms(File.join(reference, "setuid.txt")),
          perms(File.join(dest, "setuid.txt"))
      end
    end
  end

  # A second run of the same in-place transfer changes nothing and reports
  # nothing, which is what makes the attributes above a record rather than a
  # rewrite: stock rsync 3.5.0 prints no `-i` line for a sink that already says
  # the right thing, and the placeholder it keeps for a link stays the file it
  # was.
  def test_a_second_inplace_run_reports_nothing_and_keeps_the_inode
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, _reference|
        options = options(fake_super: true, xattrs: true, acls: true, inplace: true)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{source}/"], protocol: protocol)
        pull_with_report(argv, options, dest, protocol)
        link = OpenRsyncCrystalCore::FileIdentity.of(File.join(dest, "link"))
        setuid = OpenRsyncCrystalCore::FileIdentity.of(File.join(dest, "setuid.txt"))

        report = pull_with_report(argv, options, dest, protocol)

        assert_empty report.to_s.lines,
          "a second in-place run reported #{report.to_s.lines.inspect}"
        assert_equal link, OpenRsyncCrystalCore::FileIdentity.of(File.join(dest, "link")),
          "a second run rewrote the fake-super link placeholder"
        assert_equal setuid, OpenRsyncCrystalCore::FileIdentity.of(File.join(dest, "setuid.txt"))
      end
    end
  end

  # The server role meets `--fake-super` only through the `-M--fake-super` a
  # client passes: this port never writes the option onto a peer's command line,
  # so no other spec reaches a fake-super *server*. The same push against a
  # stock rsync running `--fake-super` on its receiving side is the reference.
  def test_a_stock_client_pushing_at_a_fake_super_server_matches_a_stock_sink
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, reference|
        outcome = stock_push(source, dest, protocol, ["-aX", "-M--fake-super"])
        assert outcome.status.success?, outcome.diagnostics
        assert_equal "", outcome.diagnostics

        mirror = stock_push(source, reference, protocol, ["-aX"],
          rsync_path: "rsync --fake-super")
        assert mirror.status.success?, mirror.diagnostics

        %w[plain.txt setuid.txt owned.txt dev sticky].each do |name|
          assert_equal spec_xattr(File.join(reference, name), STAT),
            spec_xattr(File.join(dest, name), STAT),
            "#{name} holds a different #{STAT} than a stock fake-super sink"
          assert_equal perms(File.join(reference, name)), perms(File.join(dest, name)),
            "#{name} landed with different permission bits"
        end
        assert_equal "120777 0,0 #{our_uid(dest)}:#{our_gid(dest)}",
          spec_xattr_text(File.join(dest, "link"), STAT)
        assert_equal "content\n", File.read(File.join(dest, "plain.txt"))
      end
    end
  end

  # The `-i` report is the receiving side's, so a stock rsync's own lines under
  # `--fake-super` are the only thing that can say this port's agree with
  # anything but themselves. Compared for the first run and for a second one
  # over the tree above: every change string and name is the same, and a name
  # stock rsync says nothing about is one this side says nothing about.
  def test_the_itemized_report_matches_a_stock_fake_super_client
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, reference|
        options = options(fake_super: true, xattrs: true, acls: true)
        ours = pull_with_report(
          OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
            sources: ["#{source}/"], protocol: protocol), options, dest, protocol)

        status, stock = itemized_reference(source, reference, protocol)
        assert status.success?, "the reference run failed: #{stock}"

        assert_equal stock.lines.map(&.chomp), ours.to_s.lines.map(&.chomp),
          "the first run's report differs from stock rsync's"

        # And a second run, where stock rsync prints nothing at all.
        again = pull_with_report(
          OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
            sources: ["#{source}/"], protocol: protocol), options, dest, protocol)
        status, stock_again = itemized_reference(source, reference, protocol)
        assert status.success?, "the second reference run failed: #{stock_again}"

        assert_empty stock_again.lines
        assert_empty again.to_s.lines,
          "a second run reported #{again.to_s.lines.inspect} where stock rsync reported nothing"
      end
    end
  end

  # A fake-super special is an empty regular placeholder. A stale regular file
  # at its name must not keep its payload: stock rsync replaces it with an
  # empty placeholder, and so must this side (issue 109).
  def test_a_fake_super_special_placeholder_does_not_keep_a_stale_payload
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, reference|
        assert_equal 0, LibC.mkfifo(File.join(source, "fifo"), 0o644_u16)
        payload = "thirteen bytes"
        [dest, reference].each do |sink|
          File.write(File.join(sink, "fifo"), payload)
        end

        options = options(fake_super: true, xattrs: true)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{source}/"], protocol: protocol)
        argv.insert(-2, "--fake-super")
        run_client(argv, protocol) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"]).run
        end

        status = Process.run("rsync", ["-aX", "--fake-super", "#{source}/", "#{reference}/"],
          output: Process::Redirect::Close, error: Process::Redirect::Close)
        assert status.success?, "the reference run failed"

        target = File.join(dest, "fifo")
        assert File.file?(target), "the fifo placeholder is not a regular file"
        assert_equal 0, File.info(target).size,
          "the fifo placeholder kept a stale payload"
        assert_equal spec_xattr_text(File.join(reference, "fifo"), STAT),
          spec_xattr_text(target, STAT),
          "the fifo placeholder's stored stat is not stock rsync's"
      end
    end
  end

  # A fifo or socket already at its name is the thing the list describes, with
  # the wrong mode and time set: stock rsync keeps the node, sets its attributes
  # and makes no placeholder beside it, under `--fake-super` as without it
  # (issue 196).
  def test_a_fake_super_special_already_in_place_is_kept_and_corrected
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, reference|
        place_special(File.join(source, "fifo"), :fifo, 0o644, 1_600_000_000)
        place_special(File.join(source, "socket"), :socket, 0o644, 1_600_000_000)
        [dest, reference].each do |sink|
          place_special(File.join(sink, "fifo"), :fifo, 0o600, 1_700_000_000)
          place_special(File.join(sink, "socket"), :socket, 0o600, 1_700_000_000)
        end

        options = options(fake_super: true, xattrs: true)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{source}/"], protocol: protocol)
        argv.insert(-2, "--fake-super")
        run_client(argv, protocol) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"]).run
        end

        status = Process.run("rsync", ["-aX", "--fake-super", "#{source}/", "#{reference}/"],
          output: Process::Redirect::Close, error: Process::Redirect::Close)
        assert status.success?, "the reference run failed"

        %w[fifo socket].each do |name|
          target = File.join(dest, name)
          info = File.info(target, follow_symlinks: false)
          assert_equal File.info(File.join(reference, name), follow_symlinks: false).type,
            info.type, "#{name} is not the kind stock rsync leaves"
          assert_equal name == "fifo", info.type.pipe?,
            "#{name} was replaced by a placeholder"
          assert_equal 0o644, info.permissions.value,
            "#{name} kept the wrong mode"
          assert_equal 1_600_000_000, info.modification_time.to_unix,
            "#{name} kept the wrong time"
          assert_nil spec_xattr_text(target, STAT),
            "#{name} has a stored stat although it landed as described"
        end
      end
    end
  end

  # Makes a fifo or a socket at *path* with the mode and the time given.
  private def place_special(path : String, kind : Symbol, mode : Int32,
                            mtime : Int64) : Nil
    if kind == :fifo
      assert_equal 0, LibC.mkfifo(path, 0o600_u16)
    else
      UNIXServer.new(path).close(delete: false)
    end
    File.chmod(path, mode)
    File.utime(Time.unix(mtime), Time.unix(mtime), path)
  end

  # A fake-super basis copy is a regular placeholder whose real mode and ids
  # belong to the placeholder file, not to the entry the sender described. The
  # comparison has to read its stored `rsync.%stat`, which is what stock rsync
  # accepts for a `--compare-dest` or `--link-dest` match (issue 108).
  def test_basis_matching_reads_a_fake_super_placeholders_stored_stat
    {
      OpenRsyncCrystalCore::BaseMode::Link    => :linked,
      OpenRsyncCrystalCore::BaseMode::Compare => :absent,
    }.each do |mode, outcome|
      with_trees do |source, dest, basis|
        status = Process.run("rsync", ["-aX", "--fake-super", "#{source}/", "#{basis}/"],
          output: Process::Redirect::Close, error: Process::Redirect::Close)
        assert status.success?, "the reference basis sink failed"

        options = options(fake_super: true, xattrs: true,
          basedir: [basis], alt_base_mode: mode)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{source}/"], protocol: 31)
        argv.insert(-2, "--fake-super")
        run_client(argv, 31) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"]).run
        end

        %w[setuid.txt owned.txt].each do |name|
          target = File.join(dest, name)
          case outcome
          when :linked
            assert File.file?(target), "#{name} did not reach the sink under --link-dest"
            assert_equal OpenRsyncCrystalCore::FileIdentity.of(File.join(basis, name)),
              OpenRsyncCrystalCore::FileIdentity.of(target),
              "#{name} was copied instead of linked from its fake-super basis"
          when :absent
            refute File.exists?(target),
              "#{name} was transferred instead of being left absent under --compare-dest"
          end
        end
      end
    end
  end

  private def options(fake_super : Bool = false, xattrs : Bool = false,
                      acls : Bool = false, inplace : Bool = false,
                      basedir : Array(String) = [] of String,
                      alt_base_mode : OpenRsyncCrystalCore::BaseMode = OpenRsyncCrystalCore::BaseMode::Off) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(
      preserve_uids: true, preserve_gids: true, preserve_perms: true,
      preserve_times: true, preserve_links: true, devices: true,
      specials: true, recursive: true, fake_super: fake_super, xattrs: xattrs,
      acls: acls, inplace: inplace, basedir: basedir,
      alt_base_mode: alt_base_mode)
  end

  # One pull into a sink with `-i`'s report handed back.
  private def pull_with_report(argv : Array(String),
                               options : OpenRsyncCrystalCore::Options,
                               sink : String, protocol : Int32) : IO::Memory
    report = IO::Memory.new
    run_client(argv, protocol) do |session|
      receiver = OpenRsyncCrystalCore::Receiver.new(session, options, sink, sources: nil)
      receiver.itemize_io = report
      receiver.run
    end
    report
  end

  # The stale state an in-place write has to correct: the file's previous
  # content, an owner and a mode the sender will not describe, and an access
  # ACL with a named entry in it.
  private def stale(path : String) : Nil
    File.write(path, "old content\n")
    File.chmod(path, 0o600)
    old = Time.unix(1_500_000_000)
    File.utime(old, old, path)
    spec_set_xattr(path, STAT, "100644 0,0 5000:6000")
    # user_obj 7, one named user (5000) at read|execute, mask 5, other 4.
    spec_set_xattr(path, AACL, hex("07000000050000000500000004000000" \
                                   "8813000004000080"))
  end

  # A stock client pushing at a receiving *server*: this library's own entry
  # point by default, or whatever command the caller names, which is how the
  # same push reaches a stock `rsync --fake-super` for the reference.
  private def stock_push(source : String, dest : String, protocol : Int32,
                         flags : Array(String),
                         rsync_path : String? = nil) : RunOutcome
    argv = flags + ["--protocol=#{protocol}", "-e", stand_in,
                    "--rsync-path=#{rsync_path || server_binary}",
                    "#{source}/", "host:#{dest}/"]
    run_rsync(argv)
  end

  # One `-i` run of stock's own client receiving into `dest` from the same
  # source, with `--fake-super` on its receiving side alone.
  private def itemized_reference(source : String, dest : String,
                                 protocol : Int32) : {Process::Status, String}
    output = IO::Memory.new
    process = Process.new("rsync",
      ["-aXA", "--fake-super", "-i", "--protocol=#{protocol}",
       "--rsh", REMOTE_SHELL, "host:#{source}/", "#{dest}/"],
      output: output, error: Process::Redirect::Close)
    {process.wait, output.to_s}
  end

  # The source tree every spec starts from: one file per thing the encoding has
  # to keep, plus a file that lies about itself.
  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-fake-super-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    second = File.join(root, "second")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(second)
      File.write(File.join(source, "plain.txt"), "content\n")
      File.chmod(File.join(source, "plain.txt"), 0o644)

      File.write(File.join(source, "setuid.txt"), "setuid content\n")
      File.chmod(File.join(source, "setuid.txt"), 0o4755)

      # The entry a backup keeps for something it could not create: a regular
      # file whose attribute says it is a device owned by root.
      File.write(File.join(source, "dev"), "")
      spec_set_xattr(File.join(source, "dev"), STAT, STORED_DEVICE)

      # The same idea for an owner and a mode the receiver cannot apply.
      File.write(File.join(source, "owned.txt"), "owned content\n")
      spec_set_xattr(File.join(source, "owned.txt"), STAT, STORED_STAT)

      # ... and the hostile case: an attribute that describes something else
      # entirely, on an entry a plain sender lists as a regular file.
      File.write(File.join(source, "forged.txt"), "forged\n")
      File.chmod(File.join(source, "forged.txt"), 0o640)
      spec_set_xattr(File.join(source, "forged.txt"), STAT, "120777 0,0 5000:6000")

      Dir.mkdir(File.join(source, "sticky"))
      File.chmod(File.join(source, "sticky"), 0o1777)

      File.symlink("plain.txt", File.join(source, "link"))

      old = Time.unix(1_600_000_000)
      [".", "sticky"].each { |dir| File.utime(old, old, File.join(source, dir)) }
      yield source, dest, second
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def run_client(argv : Array(String),
                         protocol : Int32,
                         &) : Nil
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(child), local_version: protocol)
    OpenRsyncCrystalCore::Handshake.client(session)
    yield session
    child.close_write
    # Read the peer's diagnostics to EOF first: it closes them as it exits, and
    # waiting first would close the stream under us.
    stderr = child.stderr.gets_to_end
    status = child.wait(30.seconds)
    assert_equal 0, status, "rsync exited #{status}: #{stderr}"
    assert_equal "", stderr
  end

  private def our_uid(dir : String) : UInt32
    File.info(File.join(dir, "plain.txt")).owner_id.to_u32
  end

  # The group a file of the tree just written is in, which is the one a
  # receiving side describes for it: Crystal declares `getgid` nowhere, and the
  # stat of a file this process made already carries the answer.
  private def our_gid(dir : String) : UInt32
    File.info(File.join(dir, "plain.txt")).group_id.to_u32
  end

  private def perms(path : String) : Int32
    (File.info(path).permissions.value & 0o7777).to_i32
  end

  private def hex(text : String) : Bytes
    bytes = Bytes.new(text.size // 2)
    text.scan(/../).each_with_index do |match, index|
      bytes[index] = match[0].to_u8(16)
    end
    bytes
  end

  private def stand_in : String
    build_script("stand-in", STAND_IN)
  end

  # This library's own server entry point, built once for the whole class.
  private def server_binary : String
    @@server ||= begin
      root = File.join(Dir.tempdir, "openrsync-fake-super-bin-#{Random::Secure.hex(6)}")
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

  private def build_script(name : String, body : String) : String
    root = File.join(Dir.tempdir, "openrsync-fake-super-#{name}-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    program = File.join(root, name)
    File.write(program, body)
    File.chmod(program, 0o755)
    at_exit { FileUtils.rm_rf(root) }
    program
  end

  private def run_rsync(argv : Array(String)) : RunOutcome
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
      raise "rsync did not finish: #{argv}"
    end

    RunOutcome.new(status, output.to_s, diagnostics.to_s)
  end
end
