require "./spec_helper"
require "file_utils"

# The ACL half of `--fake-super` against stock rsync 3.5.0, from both sides of
# the same seam `spec/interop_fake_super_spec.cr` uses: this port's client
# driving a real `rsync --server` through `Transport::Child`, and a real
# `rsync --server` filling this port's sink.
#
# The subject is one encoding seen from two directions. A receiving side that
# cannot put an access control list on a file keeps it in `user.rsync.%aacl` (or
# `user.rsync.%dacl` for a directory's default ACL); a sending side reads that
# attribute instead of the kernel's `system.posix_acl_*`. Every expectation
# below is therefore about *bytes another implementation wrote*, not about this
# port agreeing with itself.
#
# One thing a measurement has to get right, and the reason the reference runs
# here are not plain local copies: a local `rsync -aA --fake-super` puts the
# option on *both* ends of one command line, so its sender reads the stored
# attribute instead of the kernel and an ordinary tree's ACLs never travel. The
# reference sink therefore has `--fake-super` on its receiving side alone, which
# is what `--rsync-path` behind a remote shell that runs the command here gives.
class InteropFakeSuperAclTest < Minitest::Test
  # The attribute names, spelled out rather than read from the library: a spec
  # that used the port's own constants could not tell a renamed attribute from a
  # changed one.
  AACL = "user.rsync.%aacl"
  DACL = "user.rsync.%dacl"

  # The kernel's own names, which a fake-super sink must *not* carry: the whole
  # point of the encoding is that the ACL could not be put there.
  KERNEL_ACL  = "system.posix_acl_access"
  KERNEL_DACL = "system.posix_acl_default"

  # The protocols the ACL block exists at, which is also the spread the plan
  # pins every feature to.
  PROTOCOLS = [30, 31]

  # Every name the fixture has, in the order a reader meets them, so a failing
  # comparison says which one moved.
  NAMES = %w[named_user named_both maskonly equalmode plain
    inherit inherit/child noinherit noinherit/plain]

  # The remote shell the reference runs use. rsync splits it into words itself,
  # runs `sh -c 'exec sh -c "$*"'` with the remote command as the arguments,
  # and the inner `sh -c` joins them back into the command line `--rsync-path`
  # asked for — so the far side really is a separate `rsync --fake-super`.
  REMOTE_SHELL = "sh -c 'exec sh -c \"$*\"'"

  # A push of this port's, into a stock receiver running `--fake-super`: the
  # sink's stored blobs are the ones stock rsync wrote for the same source. The
  # ACL block on that wire is this port's (the sender strips it), so this is the
  # half that fails when the strip or the block drifts.
  def test_a_push_leaves_a_stock_fake_super_sink_the_blobs_stock_wrote
    PROTOCOLS.each do |protocol|
      with_trees do |source, ours, reference|
        stock_fake_super_sink(source, reference)

        options = options(fake_super: false)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender,
          sink: ours, protocol: protocol)
        # `--fake-super` never travels on a command line this port builds, so a
        # spec that wants a stock receiver running with it has to say so: it is
        # the same word a client sends with `-M--fake-super`, in the place rsync
        # puts it.
        argv.insert(-2, "--fake-super")

        run_client(argv, protocol) do |session|
          OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run
        end

        compare_sinks(ours, reference)
      end
    end
  end

  # The receiving side proper: a sink this port filled from a stock sender and a
  # sink stock rsync filled from the same source hold the same blob on every
  # name. The peer here is a stock *sender*, which reads the kernel's ACLs, so
  # this is the shape of a backup of an ordinary tree.
  def test_our_fake_super_sink_matches_a_stock_fake_super_sink
    PROTOCOLS.each do |protocol|
      with_trees do |source, ours, reference|
        stock_fake_super_sink(source, reference)

        options = options(fake_super: true)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{source}/"], protocol: protocol)
        run_client(argv, protocol) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options, ours, sources: ["#{source}/"]).run
        end

        compare_sinks(ours, reference)
        # The ACLs went to the attribute, not to the files: an unprivileged
        # receiver that applied them would have had nothing to store.
        NAMES.each do |name|
          assert_nil spec_xattr(File.join(ours, name), KERNEL_ACL), name
          assert_nil spec_xattr(File.join(ours, name), KERNEL_DACL), name
        end
        # The directory whose child inherited its default ACL keeps the entry
        # the child's own ACL names, which is what makes the inheritance part of
        # the tree rather than of the run.
        assert_equal hex("800000000500000004000000800000008813000007000080"),
          spec_xattr(File.join(ours, "inherit/child"), AACL)
      end
    end
  end

  # Out again: a stock fake-super sender's stored ACL becomes a real ACL on a
  # sink without the option. This is the restore, and it has to reproduce the
  # tree the backup was taken from — every kernel blob and every mode.
  def test_a_pull_from_a_stock_fake_super_sender_restores_the_real_acl
    PROTOCOLS.each do |protocol|
      with_trees do |source, backup, restored|
        stock_fake_super_sink(source, backup)

        options = options(fake_super: false)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{backup}/"], protocol: protocol)
        # The *sending* side is the fake-super one here, so it is the peer's
        # command line that carries the word.
        argv.insert(-2, "--fake-super")
        run_client(argv, protocol) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options, restored, sources: ["#{backup}/"]).run
        end

        NAMES.each do |name|
          assert_equal spec_xattr(File.join(source, name), KERNEL_ACL),
            spec_xattr(File.join(restored, name), KERNEL_ACL),
            "#{name} did not come back with the source's access ACL"
          assert_equal spec_xattr(File.join(source, name), KERNEL_DACL),
            spec_xattr(File.join(restored, name), KERNEL_DACL),
            "#{name} did not come back with the source's default ACL"
        end
      end
    end
  end

  # ... or the stored form again, when the sink keeps ACLs the same way: a pull
  # from a fake-super sender into a fake-super sink reproduces the source's
  # blobs, which is what makes a backup of a backup possible.
  def test_a_pull_into_a_fake_super_sink_keeps_the_stored_form
    PROTOCOLS.each do |protocol|
      with_trees do |source, backup, second|
        stock_fake_super_sink(source, backup)

        options = options(fake_super: true)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{backup}/"], protocol: protocol)
        argv.insert(-2, "--fake-super")
        run_client(argv, protocol) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options, second, sources: ["#{backup}/"]).run
        end

        compare_sinks(second, backup)
      end
    end
  end

  # And a round trip out of a sink this port filled: our sender reads the stored
  # ACL, so a second stock sink ends up with the same bytes the first one holds.
  def test_a_round_trip_reproduces_the_stored_acl
    PROTOCOLS.each do |protocol|
      with_trees do |source, first, second|
        options = options(fake_super: false)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender,
          sink: first, protocol: protocol)
        argv.insert(-2, "--fake-super")
        run_client(argv, protocol) do |session|
          OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run
        end

        # This side's sender now reads that sink, and a stock receiver with
        # `--fake-super` writes the second one.
        sender = options(fake_super: true)
        argv = OpenRsyncCrystalCore::ServerArgs.build(sender, :sender,
          sink: second, protocol: protocol)
        argv.insert(-2, "--fake-super")
        run_client(argv, protocol) do |session|
          OpenRsyncCrystalCore::Sender.new(session, sender, ["#{first}/"]).run
        end

        compare_sinks(second, first)
      end
    end
  end

  # A second run of the same transfer changes nothing, which is what `-i`
  # reports: the stored blobs are compared against what the run would write (the
  # way rsync's `equal_enough` compares them), so a sink that already says the
  # right thing is not rewritten. Without that comparison every run would report
  # an ACL change on every name and rewrite every blob.
  def test_a_second_fake_super_run_reports_no_acl_change
    PROTOCOLS.each do |protocol|
      with_trees do |source, sink, _reference|
        options = options(fake_super: true)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{source}/"], protocol: protocol)

        report = pull_with_report(argv, options, sink, protocol)
        assert report.to_s.lines.any?(&.ends_with?(" named_user")),
          "the first run reported nothing"

        again = pull_with_report(argv, options, sink, protocol)
        assert_empty again.to_s.lines,
          "a second run of the same fake-super transfer reported #{again.to_s.lines.inspect}"

        # ... and a blob that says something else is a change, in the ACL slot
        # of the report and nowhere else.
        spec_set_xattr(File.join(sink, "named_user"), AACL,
          hex("800000000400000006000000800000008813000004000080"))
        changed = pull_with_report(argv, options, sink, protocol).to_s.lines
        report = changed.find(&.ends_with?(" named_user")) ||
                 raise "a changed stored ACL was not reported: #{changed.inspect}"
        assert_equal 'a', report[9]?, "the ACL slot of #{report.inspect} was not the one set"
        assert_equal '.', report[10]?, "the attribute slot of #{report.inspect} was set"
      end
    end
  end

  # A directory the sender has no default ACL for has the sink's stored default
  # ACL *removed*, not overwritten with an empty one: stock rsync 3.5.0 does the
  # same (`del_def_xattr_acl()`), and a directory left holding one would give
  # every name created below it an ACL nobody described.
  def test_an_empty_default_acl_removes_the_stored_one
    PROTOCOLS.each do |protocol|
      with_trees do |source, backup, sink|
        stock_fake_super_sink(source, backup)

        options = options(fake_super: true)
        pull = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
          sources: ["#{backup}/"], protocol: protocol)
        pull.insert(-2, "--fake-super")
        run_client(pull, protocol) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options, sink, sources: ["#{backup}/"]).run
        end

        # The sink now holds what the backup holds; plant the two attributes a
        # previous run could have left behind on names the sender describes
        # without them, and run the same transfer again.
        stale = File.join(sink, "noinherit")
        spec_set_xattr(stale, DACL,
          hex("070000000500000007000000000000008813000007000080"))
        spec_set_xattr(File.join(sink, "plain"), AACL,
          hex("800000000400000006000000800000008813000006000080"))

        run_client(pull, protocol) do |session|
          OpenRsyncCrystalCore::Receiver.new(session, options, sink, sources: ["#{backup}/"]).run
        end

        assert_nil spec_xattr(stale, DACL),
          "a directory the sender has no default ACL for kept the sink's"
        # An access ACL is not removed but made inert: four `NO_ENTRY` words,
        # which is what a stock sink holds after the same run.
        assert_equal hex("80000000800000008000000080000000"),
          spec_xattr(File.join(sink, "plain"), AACL)
      end
    end
  end

  # One pull into a sink, with `-i`'s report handed back.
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

  # The reference this whole file is judged against: stock rsync's own client
  # with `--fake-super` on its *receiving* side only.
  private def stock_fake_super_sink(source : String, dest : String) : Nil
    status = Process.run("rsync",
      ["-aA", "--rsh", REMOTE_SHELL, "--rsync-path", "rsync --fake-super",
       "#{source}/", "host:#{dest}/"],
      output: Process::Redirect::Close, error: Process::Redirect::Close)
    assert status.success?, "the reference run into #{dest} failed"
  end

  # Two sinks hold the same stored ACL on every name.
  private def compare_sinks(ours : String, reference : String) : Nil
    NAMES.each do |name|
      {AACL, DACL}.each do |attribute|
        expected = spec_xattr(File.join(reference, name), attribute)
        actual = spec_xattr(File.join(ours, name), attribute)

        assert_equal expected, actual,
          "#{name} holds a different #{attribute} than a stock rsync sink"
      end
    end
  end

  # The fixture every spec starts from: one file per shape of access ACL, a
  # directory carrying both an access and a default ACL, the child that
  # inherited the default one, and the two shapes that must store nothing.
  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-fake-acl-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    ours = File.join(root, "ours")
    reference = File.join(root, "reference")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(ours)
      Dir.mkdir_p(reference)
      build_source(source)
      yield source, ours, reference
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def build_source(source : String) : Nil
    set_acl(File.join(source, "named_user"), [
      {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_USER, 6_u8, 5000_u32},
      {ACL_TAG_GROUP_OBJ, 4_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_MASK, 6_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
    ])
    set_acl(File.join(source, "named_both"), [
      {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_USER, 6_u8, 5000_u32},
      {ACL_TAG_GROUP_OBJ, 4_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_GROUP, 4_u8, 6000_u32},
      {ACL_TAG_MASK, 6_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
    ])
    set_acl(File.join(source, "maskonly"), [
      {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_GROUP_OBJ, 4_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_MASK, 4_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
    ])
    set_acl(File.join(source, "equalmode"), [
      {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_GROUP_OBJ, 4_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_OTHER, 0_u8, ACL_ID_UNDEFINED},
    ], mode: 0o640)
    plain = File.join(source, "plain")
    File.write(plain, "plain\n")
    File.chmod(plain, 0o644)

    inherit = File.join(source, "inherit")
    Dir.mkdir_p(inherit)
    spec_set_acl(inherit, [
      {ACL_TAG_USER_OBJ, 7_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_USER, 7_u8, 6000_u32},
      {ACL_TAG_GROUP_OBJ, 7_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_OTHER, 5_u8, ACL_ID_UNDEFINED},
    ])
    # The default ACL an ordinary child inherits, copied into the child's own
    # ACL below because the fixture is built rather than created through it.
    spec_set_acl(inherit, [
      {ACL_TAG_USER_OBJ, 7_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_USER, 7_u8, 5000_u32},
      {ACL_TAG_GROUP_OBJ, 5_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_MASK, 7_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_OTHER, 0_u8, ACL_ID_UNDEFINED},
    ], default: true)
    child = File.join(inherit, "child")
    File.write(child, "child\n")
    spec_set_acl(child, [
      {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_USER, 7_u8, 5000_u32},
      {ACL_TAG_GROUP_OBJ, 5_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_MASK, 4_u8, ACL_ID_UNDEFINED},
      {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
    ])
    File.chmod(child, 0o644)

    no_inherit = File.join(source, "noinherit")
    Dir.mkdir_p(no_inherit)
    plain = File.join(no_inherit, "plain")
    File.write(plain, "plain\n")
    File.chmod(plain, 0o644)
  end

  # One file with an access ACL: the bytes are the kernel's own layout, so the
  # fixture is what a real ACL looks like rather than what this port would
  # write.
  private def set_acl(path : String, entries : Array(Tuple(UInt16, UInt8, UInt32)),
                      default : Bool = false, mode : Int32? = nil) : Nil
    File.write(path, "#{File.basename(path)}\n")
    spec_set_acl(path, entries, default: default)
    File.chmod(path, mode) if mode
  end

  private def hex(text : String) : Bytes
    bytes = Bytes.new(text.size // 2)
    text.scan(/../).each_with_index do |match, index|
      bytes[index] = match[0].to_u8(16)
    end
    bytes
  end

  private def options(fake_super : Bool) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(
      preserve_uids: true, preserve_gids: true, preserve_perms: true,
      preserve_times: true, preserve_links: true, devices: true,
      specials: true, recursive: true, acls: true, fake_super: fake_super)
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
end
