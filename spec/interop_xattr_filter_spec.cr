require "./spec_helper"
require "file_utils"

# The `x` filter modifier against stock rsync 3.5.0, client role: an attribute
# name is filtered by the *same* rule list a path is, and the caller's rules are
# the whole namespace policy once there is one.
#
# What the reference does was measured first, with `--debug=FILTER3` and with
# the sink's own attribute names read back afterwards, and each spec below is
# the port's version of one of those runs:
#
# * `-x system.*` hides the system namespace, and the sink keeps whatever
#   `system.*` name it already had;
# * `-x! user.*` hides everything that is not a `user.` name;
# * `-xr *` hides every name on the *receiving* side, which is both halves of
#   the receiving answer: nothing is applied and nothing is removed;
# * a wildcard rule hides the names it names, and protects the sink's copies of
#   them from removal;
# * with no rule at all the built-in default stands, and the difference a rule
#   makes is that a `system.*` name then travels.
#
# A `system.*` name is a real fixture here: `system.posix_acl_access` is the one
# this host lets an unprivileged process put on its own file, which is why the
# ACL blob below is written raw rather than through the `-A` encoder.
class InteropXattrFilterTest < Minitest::Test
  # The access control list the sink holds from a previous run: version 2, then
  # user-object, group-object, mask and other, with no named entries.
  ACL_BLOB = Bytes.new(4 + 4 * 8).tap do |bytes|
    IO::ByteFormat::LittleEndian.encode(2_u32, bytes[0, 4])
    [{0x01_u16, 6_u8}, {0x04_u16, 4_u8}, {0x10_u16, 4_u8}, {0x20_u16, 4_u8}]
      .each_with_index do |(tag, perm), index|
        offset = 4 + index * 8
        IO::ByteFormat::LittleEndian.encode(tag, bytes[offset, 2])
        IO::ByteFormat::LittleEndian.encode(perm.to_u16, bytes[offset + 2, 2])
        IO::ByteFormat::LittleEndian.encode(0xffff_ffff_u32, bytes[offset + 4, 4])
      end
  end

  def test_a_pull_with_a_system_rule_keeps_the_sinks_system_name
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        target = File.join(source, "hello.txt")
        spec_set_xattr(target, "user.a", "same")
        spec_set_xattr(target, "user.b", "from-source")
        seed_sink(dest)
        spec_set_xattr(File.join(dest, "hello.txt"), "user.a", "same")

        pull_tree(options, source, dest, protocol, rules("-x system.*"))

        assert_attribute File.join(dest, "hello.txt"), "user.b", "from-source", protocol
        assert_attribute File.join(dest, "hello.txt"), "user.a", "same", protocol
        assert_nil spec_xattr(File.join(dest, "hello.txt"), "user.stale"),
          "a user name the source lacks is still removed at protocol #{protocol}"
        assert_equal ACL_BLOB, spec_xattr(File.join(dest, "hello.txt"), "system.posix_acl_access"),
          "the sink's system name was touched at protocol #{protocol}"
      end
    end
  end

  def test_a_pull_with_a_negated_user_rule_copies_only_the_user_namespace
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        spec_set_xattr(File.join(source, "hello.txt"), "user.b", "from-source")
        spec_set_xattr(File.join(source, "hello.txt"), "system.posix_acl_access", ACL_BLOB)
        seed_sink(dest)

        pull_tree(options, source, dest, protocol, rules("-x! user.*"))

        assert_attribute File.join(dest, "hello.txt"), "user.b", "from-source", protocol
        assert_nil spec_xattr(File.join(dest, "hello.txt"), "user.stale"),
          "a user name the sender did not send is removed at protocol #{protocol}"
        assert_equal ACL_BLOB, spec_xattr(File.join(dest, "hello.txt"), "system.posix_acl_access"),
          "a system name is not the sender's to send with this rule"
      end
    end
  end

  # `-xr *` is the manual's "prevent any attributes from being deleted": the
  # sink keeps exactly the set it had, and takes on nothing the source holds.
  def test_a_pull_with_a_receiver_only_wildcard_changes_no_attribute
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        spec_set_xattr(File.join(source, "hello.txt"), "user.b", "from-source")
        seed_sink(dest)
        before = spec_xattrs(File.join(dest, "hello.txt"))

        pull_tree(options, source, dest, protocol, rules("-xr *"))

        assert_equal before, spec_xattrs(File.join(dest, "hello.txt")),
          "a receiver-only wildcard changed the sink at protocol #{protocol}"
        assert_equal "hello\n", File.read(File.join(dest, "hello.txt")),
          "the file itself still transfers"
      end
    end
  end

  def test_a_pull_with_a_wildcard_rule_skips_the_names_it_names
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        target = File.join(source, "hello.txt")
        spec_set_xattr(target, "user.test1", "one")
        spec_set_xattr(target, "user.test2", "two")
        spec_set_xattr(target, "user.tag", "kept")
        seed_sink(dest)
        spec_set_xattr(File.join(dest, "hello.txt"), "user.test9", "sink")

        pull_tree(options, source, dest, protocol, rules("-x user.test*"))

        held = spec_xattrs(File.join(dest, "hello.txt"))
        assert_equal "kept", String.new(held["user.tag"]), "protocol #{protocol}"
        refute held.has_key?("user.test1"), "a hidden name was applied at protocol #{protocol}"
        refute held.has_key?("user.test2"), "a hidden name was applied at protocol #{protocol}"
        assert_equal "sink", String.new(held["user.test9"]),
          "a hidden name was removed from the sink at protocol #{protocol}"
      end
    end
  end

  # The push direction of the same rule. The sending side hides the system
  # namespace from its own list, so the source's ACL name never travels, and the
  # stock receiver — whose own default is in force, since a push without
  # `--delete` sends it no rules — treats the sink's `system.*` name as it
  # always does: it never removes one.
  def test_a_push_with_a_system_rule_sends_no_system_name
    [30, 31].each do |protocol|
      with_trees do |source, dest|
        target = File.join(source, "hello.txt")
        spec_set_xattr(target, "user.tag", "kept")
        spec_set_xattr(target, "system.posix_acl_access", ACL_BLOB)
        sink = seed_sink(dest)

        push_tree(options, source, dest, protocol, rules("-x system.*"))

        assert_equal "kept", spec_xattr_text(File.join(dest, "hello.txt"), "user.tag"),
          "protocol #{protocol}"
        assert_nil spec_xattr(File.join(dest, "hello.txt"), "user.stale"),
          "a user name the source lacks is still removed at protocol #{protocol}"
        held = spec_xattrs(File.join(dest, "hello.txt"))
        refute held.keys.any?(&.starts_with?("user.rsync.")),
          "the source's system name should never have been listed at protocol #{protocol}"
        assert_equal ACL_BLOB, held["system.posix_acl_access"],
          "the sink's own system name stands, and it took none of the source's"
        assert_equal ACL_BLOB, spec_xattr(sink, "system.posix_acl_access")
      end
    end
  end

  # A name the rules let through and the receiving side may not write is read
  # and then left alone, not refused: the reference's own sender lists a
  # `system.*` name once the caller owns the namespaces, so a list holding one
  # has to be readable. (The reference stores it as
  # `user.rsync.%system.posix_acl_access`; this port drops it. See AGENTS.md.)
  def test_a_pull_reads_a_system_name_the_rules_let_through
    with_trees do |source, dest|
      spec_set_xattr(File.join(source, "hello.txt"), "user.tag", "kept")
      spec_set_xattr(File.join(source, "hello.txt"), "system.posix_acl_access", ACL_BLOB)
      seed_sink(dest)

      pull_tree(options, source, dest, 31, rules("-x user.other"))

      assert_equal "kept", spec_xattr_text(File.join(dest, "hello.txt"), "user.tag")
      assert_equal ACL_BLOB, spec_xattr(File.join(dest, "hello.txt"), "system.posix_acl_access"),
        "the sink's own system name stands"
    end
  end

  # The push direction, which is where the default and an explicit rule differ
  # in what crosses the wire: with no rule a `system.*` name never travels, and
  # with one it does (rsync's `saw_xattr_filter` switches its built-in filter
  # off). The stock receiver stores such a name in the namespace it may write,
  # which is exactly what the reference does with it.
  def test_a_rule_switches_the_built_in_default_off_on_a_push
    with_trees do |source, dest|
      target = File.join(source, "hello.txt")
      spec_set_xattr(target, "user.tag", "kept")
      spec_set_xattr(target, "system.posix_acl_access", ACL_BLOB)

      push_tree(options, source, dest, 31)
      refute spec_xattrs(File.join(dest, "hello.txt")).keys.any?(&.includes?("acl")),
        "no rule means the system namespace stays out of the list"

      FileUtils.rm_rf(dest)
      Dir.mkdir_p(dest)

      # A delete transfer is the one push whose rules the receiver reads at all,
      # so it is the one where the receiver's own built-in filter is switched
      # off as well — which is why the name lands in the namespace an
      # unprivileged receiver may write. That is the reference's own arrangement
      # for a non-root sink, and this port's (see AGENTS.md).
      push_tree(options(del: OpenRsyncCrystalCore::DeleteMode::Before), source, dest,
        31, rules("-x user.other"))

      assert_equal "kept", spec_xattr_text(File.join(dest, "hello.txt"), "user.tag")
      assert_equal ACL_BLOB,
        spec_xattr(File.join(dest, "hello.txt"), "user.rsync.system.posix_acl_access"),
        "with a rule the system namespace travels, and the stock receiver stores it " \
        "where an unprivileged process may write"
    end
  end

  # `-i` reports an attribute set that moved, in the `x` slot at the end of the
  # line — and says nothing about a name the caller's rules hide, because such a
  # name is neither written nor removed. The second run below has one change the
  # rules allow and one they hide; the third run drops the rule, and the same
  # hidden name becomes a change again, which is what makes the pair mean
  # something.
  def test_a_pull_itemizes_only_the_attribute_changes_the_rules_allow
    with_trees do |source, dest|
      spec_set_xattr(File.join(source, "hello.txt"), "user.keep", "mine")

      pull_tree(options, source, dest, 31)
      assert_equal "mine", spec_xattr_text(File.join(dest, "hello.txt"), "user.keep")

      # The source drops that name and gains another, and neither file's data
      # or stamp moves, so attributes are all that can differ. Rewriting the
      # file moves the directory's own time, which is put back: otherwise the
      # root line appears whenever the clock ticked over in between.
      root_time = File.info(source).modification_time
      File.delete(File.join(source, "hello.txt"))
      File.write(File.join(source, "hello.txt"), "hello\n")
      File.utime(Time.unix(1_600_000_000), Time.unix(1_600_000_000),
        File.join(source, "hello.txt"))
      File.utime(root_time, root_time, source)
      spec_set_xattr(File.join(source, "empty.txt"), "user.tag", "hello")

      assert_equal [".f........x empty.txt"],
        itemize(source, dest, rules("-x user.keep")),
        "a hidden name must not be reported as a change"
      assert_equal "mine", spec_xattr_text(File.join(dest, "hello.txt"), "user.keep"),
        "and it must not be removed either"

      assert_equal [".f........x hello.txt"],
        itemize(source, dest),
        "without the rule the sink's extra name is a change this run makes"
      assert_nil spec_xattr(File.join(dest, "hello.txt"), "user.keep")
    end
  end

  # One pull with `-i` on, returning the lines it printed, sorted.
  private def itemize(source : String, dest : String,
                      rules : OpenRsyncCrystalCore::Rules? = nil) : Array(String)
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["#{source}/"], protocol: 31)
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: 31)
    OpenRsyncCrystalCore::Handshake.client(session)
    io = IO::Memory.new
    receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest,
      rules || OpenRsyncCrystalCore::Rules.new, sources: ["#{source}/"])
    receiver.itemize_io = io
    receiver.run
    child.close_write
    stderr = child.stderr.gets_to_end
    status = child.wait(30.seconds)
    assert_equal 0, status, "rsync exited #{status}: #{stderr}"
    io.to_s.lines.sort!
  end

  private def assert_attribute(path : String, name : String, value : String,
                               protocol : Int32) : Nil
    assert_equal value, spec_xattr_text(path, name),
      "#{name} is wrong at protocol #{protocol}"
  end

  # The sink a previous run left behind, returned by path: an attribute the
  # source agrees with, one it lacks (so the deletion half has something to do)
  # and a `system.*` name.
  private def seed_sink(dest : String) : String
    target = File.join(dest, "hello.txt")
    Dir.mkdir_p(dest)
    File.write(target, "hello\n")
    File.utime(Time.unix(1_600_000_000), Time.unix(1_600_000_000), target)
    spec_set_xattr(target, "user.a", "same")
    spec_set_xattr(target, "user.stale", "gone")
    spec_set_xattr(target, "system.posix_acl_access", ACL_BLOB)
    target
  end

  private def rules(*lines : String) : OpenRsyncCrystalCore::Rules
    list = OpenRsyncCrystalCore::Rules.new
    lines.each { |line| list.add(line) }
    list
  end

  private def options(del : OpenRsyncCrystalCore::DeleteMode = OpenRsyncCrystalCore::DeleteMode::None) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(
      recursive: true,
      preserve_times: true,
      preserve_perms: true,
      xattrs: true,
      del: del,
    )
  end

  private def push_tree(options : OpenRsyncCrystalCore::Options, source : String,
                        dest : String, protocol : Int32,
                        rules : OpenRsyncCrystalCore::Rules? = nil) : Nil
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: dest,
      protocol: protocol)
    run_client(argv, protocol) do |session|
      OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"],
        rules || OpenRsyncCrystalCore::Rules.new).run
    end
  end

  private def pull_tree(options : OpenRsyncCrystalCore::Options, source : String,
                        dest : String, protocol : Int32,
                        rules : OpenRsyncCrystalCore::Rules? = nil) : Nil
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["#{source}/"], protocol: protocol)
    run_client(argv, protocol) do |session|
      OpenRsyncCrystalCore::Receiver.new(session, options, dest,
        rules || OpenRsyncCrystalCore::Rules.new, sources: ["#{source}/"]).run
    end
  end

  private def run_client(argv : Array(String), protocol : Int32, &) : Nil
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol)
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

  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-xfilter-interop-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      {"hello.txt" => "hello\n", "empty.txt" => ""}.each do |name, content|
        path = File.join(source, name)
        File.write(path, content)
        File.utime(Time.unix(1_600_000_000), Time.unix(1_600_000_000), path)
      end
      Dir.mkdir_p(dest)
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end
end
