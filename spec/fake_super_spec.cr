require "./spec_helper"
require "file_utils"

# The `--fake-super` encoding of an entry's privileged metadata: the
# `rsync.%stat` string a receiving side stores when it cannot put an owner, a
# mode or a device on the file, and the same string a sending side reads back.
#
# Every golden below was measured off stock rsync 3.5.0: a real `-aX
# --fake-super` transfer into a sink, dumped with `os.listxattr`/`os.getxattr`.
# The values are rsync's own bytes, not this port's idea of them, and the
# comment beside each says which kind of entry produced it.
class FakeSuperStatTest < Minitest::Test
  # The strings stock rsync wrote, and what each one means.
  CAPTURED = {
    # a regular file this port could not set the setuid bit on
    "104755 0,0 1000:1000" => {mode: 0o104755_u32, uid: 1000_u32, gid: 1000_u32, major: 0, minor: 0},
    # the same file with an owner the receiver could not apply either
    "104755 0,0 5000:6000" => {mode: 0o104755_u32, uid: 5000_u32, gid: 6000_u32, major: 0, minor: 0},
    # a directory with the sticky bit
    "41777 0,0 1000:1000" => {mode: 0o41777_u32, uid: 1000_u32, gid: 1000_u32, major: 0, minor: 0},
    # a symlink, which a fake-super sink keeps as a file holding its target
    "120777 0,0 1000:1000" => {mode: 0o120777_u32, uid: 1000_u32, gid: 1000_u32, major: 0, minor: 0},
    # a fifo
    "10664 0,0 1000:1000" => {mode: 0o10664_u32, uid: 1000_u32, gid: 1000_u32, major: 0, minor: 0},
    # a socket
    "140775 0,0 1000:1000" => {mode: 0o140775_u32, uid: 1000_u32, gid: 1000_u32, major: 0, minor: 0},
    # a character device, whose placeholder is a regular file on disk
    "20644 1,3 0:0" => {mode: 0o20644_u32, uid: 0_u32, gid: 0_u32, major: 1, minor: 3},
    # a plain file from a run that preserved neither owner nor group: the ids
    # are the zeros such a run describes, not the receiver's own
    "100644 0,0 0:0" => {mode: 0o100644_u32, uid: 0_u32, gid: 0_u32, major: 0, minor: 0},
  }

  def test_the_captured_values_parse_to_the_stat_they_describe
    CAPTURED.each do |text, fields|
      stat = OpenRsyncCrystalCore::Xattrs::Stat.parse(text.to_slice)

      assert_equal fields[:mode], stat.mode, text
      assert_equal fields[:uid], stat.uid, text
      assert_equal fields[:gid], stat.gid, text
      assert_equal fields[:major], stat.major, text
      assert_equal fields[:minor], stat.minor, text
    end
  end

  def test_a_stat_encodes_to_the_bytes_stock_rsync_writes
    CAPTURED.each do |text, fields|
      stat = OpenRsyncCrystalCore::Xattrs::Stat.new(fields[:mode], fields[:uid],
        fields[:gid], fields[:major], fields[:minor])

      assert_equal text, stat.to_s
    end
  end

  # The device number the two halves name, in the layout the file list carries:
  # a major in the twelve bits above the low half of the minor, the rest of the
  # minor above the fourth byte.
  def test_the_two_halves_of_a_device_are_put_back_together
    stat = OpenRsyncCrystalCore::Xattrs::Stat.parse("20644 1,3 0:0".to_slice)
    assert_equal OpenRsyncCrystalCore::FileList.makedev(1, 3), stat.rdev

    wide = OpenRsyncCrystalCore::Xattrs::Stat.parse("60644 8,70000 0:0".to_slice)
    major, minor = OpenRsyncCrystalCore::FileList.rdev_halves(wide.rdev)
    assert_equal 8, major
    assert_equal 70_000, minor
  end

  # An entry's described stat is what a receiving side stores, so the number a
  # device entry carries has to come out as the two halves the attribute holds.
  def test_a_device_entry_becomes_the_stat_it_describes
    entry = OpenRsyncCrystalCore::FileEntry.new("dev", mode: 0o20644_u32,
      uid: 0_u32, gid: 0_u32, rdev: OpenRsyncCrystalCore::FileList.makedev(1, 3))

    stat = OpenRsyncCrystalCore::Xattrs::Stat.for_entry(entry)

    assert_equal "20644 1,3 0:0", stat.to_s
  end

  # A value this side did not write is refused rather than half-understood:
  # acting on part of one would describe a file the backup never held. Stock
  # rsync stops the whole run on the same value.
  def test_a_malformed_value_is_refused
    [
      "garbage",
      "104755 0,0",           # a field short
      "104755 0,0 5:6 extra", # and one too many
      "104755 0,0:5,6",       # the two separators swapped
      "104755 0,0 5:6\n",     # a newline inside the value
      "084755 0,0 5:6",       # a mode that is not octal
      "1777777 0,0 5:6",      # a mode wider than a file mode
      "104755 0,0 5000:",     # an empty half
      "-104755 0,0 5:6",      # a sign no field takes
    ].each do |text|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::Xattrs::Stat.parse(text.to_slice)
      end

      assert_includes error.message.to_s, "stat", text
    end
  end

  # A ten-digit field whose value does not fit the type it is read into used
  # to pass the regex and raise ArgumentError from the checked conversion.
  # Every field is bounded where it is read and refused as the library's own
  # error instead (issue 142).
  def test_an_out_of_range_field_is_refused_as_a_stat_error
    [
      "104755 0,0 9999999999:5000",
      "104755 0,0 5000:9999999999",
      "104755 0,0 4294967296:0",
      "104755 0,0 0:4294967296",
      "104755 9999999999,0 5000:5000",
      "104755 0,9999999999 5000:5000",
    ].each do |text|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::Xattrs::Stat.parse(text.to_slice)
      end

      assert_includes error.message.to_s, "stat", text
    end
  end

  def test_a_value_longer_than_a_stat_is_refused
    text = "1" * (OpenRsyncCrystalCore::Xattrs::Stat::MAX_LENGTH + 1)

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::Xattrs::Stat.parse(text.to_slice)
    end

    assert_includes error.message.to_s, OpenRsyncCrystalCore::Xattrs::Stat::MAX_LENGTH.to_s
  end

  # A device number wider than the field can hold is a value no `makedev()`
  # could build, so it never becomes one.
  def test_a_device_number_that_cannot_exist_is_refused
    assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::Xattrs::Stat.new(0o20644_u32, 0_u32, 0_u32, 0x1000, 0)
    end
    assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::Xattrs::Stat.new(0o20644_u32, 0_u32, 0_u32, 0, 0x100000)
    end
  end

  def test_two_descriptions_of_the_same_stat_are_equal
    first = OpenRsyncCrystalCore::Xattrs::Stat.parse("104755 0,0 5:6".to_slice)
    second = OpenRsyncCrystalCore::Xattrs::Stat.new(0o104755_u32, 5_u32, 6_u32)
    other = OpenRsyncCrystalCore::Xattrs::Stat.parse("104755 0,0 5:7".to_slice)

    assert_equal first, second
    assert first != other
  end
end

# The attribute a `--fake-super` run writes and reads, on a real file system:
# the name it lives under, the value it holds, and the two things a name this
# side did not ask for may never become.
class FakeSuperAttributeTest < Minitest::Test
  def test_a_stat_round_trips_through_a_real_attribute
    with_file do |path|
      stat = OpenRsyncCrystalCore::Xattrs::Stat.new(0o104755_u32, 5000_u32, 6000_u32)

      assert OpenRsyncCrystalCore::Xattrs.write_stat(path, stat)
      assert_equal "104755 0,0 5000:6000", spec_xattr_text(path, "user.rsync.%stat")

      read = OpenRsyncCrystalCore::Xattrs.read_stat(path)
      assert_equal stat, read

      OpenRsyncCrystalCore::Xattrs.clear_stat(path)
      assert_nil OpenRsyncCrystalCore::Xattrs.read_stat(path)
    end
  end

  def test_a_name_without_a_stat_reads_as_nothing
    with_file do |path|
      assert_nil OpenRsyncCrystalCore::Xattrs.read_stat(path)
    end
  end

  # The placeholder a fake-super sink keeps for a symlink: a regular file whose
  # content is the target.
  def test_a_placeholder_link_gives_back_the_target_it_holds
    with_dest do |dir|
      path = File.join(dir, "link")
      File.write(path, "some/target")

      assert_equal "some/target", OpenRsyncCrystalCore::Xattrs.placeholder_link(path)
    end
  end

  def test_a_placeholder_link_refuses_a_content_that_cannot_be_a_path
    with_dest do |dir|
      path = File.join(dir, "link")
      File.write(path, "x" * (OpenRsyncCrystalCore::Xattrs::MAX_LINK_TARGET + 1))

      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::Xattrs.placeholder_link(path)
      end

      assert_includes error.message.to_s, "link target"
    end
  end

  def test_a_name_that_is_not_a_regular_file_holds_no_target
    with_dest do |dir|
      assert_nil OpenRsyncCrystalCore::Xattrs.placeholder_link(dir)
    end
  end

  # rsync's own names are `user.rsync.%…` on Linux, and the `%` is what marks
  # one: a name that only shares the namespace prefix is an ordinary attribute
  # and travels with `-X`, which is what stock rsync 3.5.0 does.
  def test_rsync_names_are_recognised_in_both_spellings
    refute OpenRsyncCrystalCore::Xattrs.rsync_name?("user.plain")
    refute OpenRsyncCrystalCore::Xattrs.rsync_name?("user.rsync.foo")
    refute OpenRsyncCrystalCore::Xattrs.rsync_name?("user.xrsync.%stat")
    refute OpenRsyncCrystalCore::Xattrs.rsync_name?("system.posix_acl_access")

    assert OpenRsyncCrystalCore::Xattrs.rsync_name?("user.rsync.%stat")
    assert OpenRsyncCrystalCore::Xattrs.rsync_name?("user.rsync.%aacl")
    assert OpenRsyncCrystalCore::Xattrs.rsync_name?("user.rsync.%")
    assert OpenRsyncCrystalCore::Xattrs.rsync_name?("rsync.%stat")
  end

  # `-X` drops rsync's own names and keeps everything else, which is the
  # difference the doubled flag makes: with it the same name travels as data.
  def test_collect_drops_rsync_names_unless_the_option_is_doubled
    with_file do |path|
      spec_set_xattr(path, "user.rsync.%stat", "104755 0,0 5000:6000")
      spec_set_xattr(path, "user.rsync.foo", "kept")
      spec_set_xattr(path, "user.plain", "kept too")

      plain = OpenRsyncCrystalCore::Xattrs.collect(path).map(&.name)
      assert_equal ["user.plain", "user.rsync.foo"], plain

      doubled = OpenRsyncCrystalCore::Xattrs.collect(path, copy_all: true).map(&.name)
      assert_equal ["user.plain", "user.rsync.%stat", "user.rsync.foo"], doubled
    end
  end

  # A name this side did not ask for is not one it may write: rsync's own name
  # is only the receiver's to set with a doubled `-X`, and the fake-super
  # attribute this port writes goes through its own call, never through a
  # received set.
  def test_the_receiver_policy_refuses_rsync_names_without_the_doubled_flag
    plain = OpenRsyncCrystalCore::Xattrs::Policy.new(root: true)
    refute plain.manages?("user.rsync.%stat")
    refute plain.removable?("user.rsync.%stat")
    assert plain.manages?("user.plain")

    # A doubled `-X` is the one mode that carries rsync's own names, so it is
    # also the one where the sink's copy of one is this side's to take away.
    doubled = OpenRsyncCrystalCore::Xattrs::Policy.new(root: true, copy_all: true)
    assert doubled.manages?("user.rsync.%stat")
    assert doubled.removable?("user.rsync.%stat")
  end

  private def with_file(&)
    with_dest do |dir|
      path = File.join(dir, "file")
      File.write(path, "content\n")
      yield path
    end
  end

  private def with_dest(&)
    dir = File.join(Dir.tempdir, "openrsync-fake-super-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dir)
    begin
      yield dir
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end

# The two command lines: what this side asks a peer for, and what it accepts
# from one. `--fake-super` is the feature's odd corner — it never travels, so
# the builder writes no word for it and the parser has to accept the one a
# client puts there with `-M--fake-super`.
class FakeSuperArgvTest < Minitest::Test
  def test_fake_super_adds_no_word_to_the_peers_command_line
    plain = OpenRsyncCrystalCore::ServerArgs.build(base, :sender, sink: "/dest")
    super_run = OpenRsyncCrystalCore::ServerArgs.build(
      base(fake_super: true), :sender, sink: "/dest")

    assert_equal plain, super_run,
      "--fake-super is this side's own business and must not reach the peer"
    refute super_run.includes?("--fake-super")
  end

  # A doubled `-X` is not: it is the peer that has to copy rsync's own names as
  # data, so it travels the way rsync spells it, as the same letter twice.
  def test_a_doubled_x_travels_as_the_same_letter_twice
    single = OpenRsyncCrystalCore::ServerArgs.build(
      base(xattrs: true), :sender, sink: "/dest", protocol: 31)
    doubled = OpenRsyncCrystalCore::ServerArgs.build(
      base(xattrs: true, copy_all_xattrs: true), :sender, sink: "/dest",
      protocol: 31)

    assert_equal 1, single.count("-X")
    assert_equal 2, doubled.count("-X"),
      "the wider form is the same letter a second time, which is how rsync spells -XX"
  end

  def test_the_doubled_form_needs_the_single_one
    options = base(copy_all_xattrs: true)

    error = assert_raises(OpenRsyncCrystalCore::Error) { options.flist_options(31) }
    assert_includes error.message.to_s, "needs -X"
  end

  def test_the_doubled_form_and_fake_super_contradict_each_other
    options = base(fake_super: true, xattrs: true, copy_all_xattrs: true)

    error = assert_raises(OpenRsyncCrystalCore::Error) { options.flist_options(31) }
    assert_includes error.message.to_s, "conflicts"
  end

  # A stock client reaches a server with the flag only when it was asked for
  # the far side, which is rsync's `-M--fake-super`.
  def test_a_server_accepts_the_flag_a_stock_client_sends_for_it
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(
      ["--server", "-logDtpre.iLsfxCIvu", "--fake-super", ".", "/dest"])

    assert invocation.options.fake_super
    assert_equal :receiver, invocation.mode
    refute invocation.options.xattrs
    assert_equal ["/dest"], invocation.paths
  end

  def test_a_server_accepts_the_doubled_x_and_reads_it_as_the_wider_form
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(
      ["--server", "-logDtpXXre.iLsfxCIvu", ".", "/dest"])

    assert invocation.options.carries_attributes?
    assert invocation.options.copy_all_xattrs
    refute invocation.options.fake_super
  end

  # The same command line stock rsync refuses, with the same reason.
  def test_a_server_refuses_the_flag_beside_the_doubled_x
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(
        ["--server", "-logDtpXXre.iLsfxCIvu", "--fake-super", ".", "/dest"])
    end

    assert_includes error.message.to_s, "conflicts"
  end

  # `--fake-super` changes no byte of the file list, so a run at 27 carries it
  # as happily as one at 31; the doubled form does change the list, and the
  # protocol gate that refuses `-X` below 30 refuses it too.
  def test_fake_super_is_not_gated_on_a_protocol
    # The stat it reads and writes is the file list's own fields, not a block
    # the byte-reduced integers of protocol 30 spell, so the list it describes
    # is the plain one at every version this port speaks.
    assert_equal base.flist_options(31), base(fake_super: true).flist_options(31)
    refute base(fake_super: true).flist_options(31).preserve_xattrs
  end

  def test_the_doubled_form_is_gated_like_the_attribute_block
    options = base(xattrs: true, copy_all_xattrs: true)

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: "/dest", protocol: 27)
    end

    assert_includes error.message.to_s, "protocol 30"
  end

  private def base(fake_super : Bool = false, xattrs : Bool = false,
                   copy_all_xattrs : Bool = false) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(
      preserve_uids: true, preserve_gids: true, preserve_perms: true,
      preserve_times: true, preserve_links: true, devices: true,
      specials: true, recursive: true, fake_super: fake_super,
      xattrs: xattrs, copy_all_xattrs: copy_all_xattrs)
  end
end
