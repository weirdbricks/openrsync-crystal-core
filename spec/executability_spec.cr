require "./spec_helper"
require "file_utils"

# `--executability` / `-E`, as a rule: the mode a landed entry gets when `-p` is
# off, which is `Permissions.dest_mode` — rsync's own `dest_mode()`.
#
# Every row of the table below was measured against stock rsync 3.5.0 with a
# umask of 022 (`spec/interop_executability_spec.cr` drives the same rules
# through a real transfer).
class ExecutabilityTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The umask every measurement was taken with.
  UMASK = 0o022_u32

  # A name the sink did not hold takes the sender's mode masked by the default
  # permissions: its access bits stay and every special bit goes. Measured with
  # a fresh sink: 0700 lands as 0700, 0777 as 0755, 04755 as 0755.
  def test_a_new_name_takes_the_senders_mode_without_the_default_permissions
    default = Permissions.default_perms_for(UMASK)

    assert_equal 0o700, landed(0o100700, nil, false, default)
    assert_equal 0o640, landed(0o100640, nil, false, default)
    assert_equal 0o755, landed(0o100777, nil, false, default)
    assert_equal 0o755, landed(0o104755, nil, false, default),
      "a new file kept a special permission bit"
  end

  # A name that was there keeps every bit it had, sender or no sender.
  def test_an_existing_name_keeps_its_own_bits
    default = Permissions.default_perms_for(UMASK)

    assert_equal 0o600, landed(0o100750, 0o100600, false, default)
    assert_equal 0o755, landed(0o104755, 0o100755, false, default),
      "an existing file took a special permission bit from the sender"
    assert_equal 0o640, landed(0o100600, 0o100640, false, default)
  end

  # With `-E` the execute bits of a regular file follow the sender. Measured:
  # a sink of 0600 against a sender's 0750 becomes 0700, because the sender's
  # file is executable and the sink's was not, so execute is granted to
  # everyone who could already read it — never to everyone.
  def test_executability_grants_and_clears_only_the_execute_bits
    default = Permissions.default_perms_for(UMASK)

    assert_equal 0o700, landed(0o100750, 0o100600, true, default)
    assert_equal 0o644, landed(0o100640, 0o100755, true, default)
    assert_equal 0o640, landed(0o100640, 0o100640, true, default)
    assert_equal 0o755, landed(0o100700, 0o100755, true, default),
      "a file that was already executable was changed"
    assert_equal 0o500, landed(0o100700, 0o100400, true, default),
      "execute was granted to a group that could not read the file"
  end

  # `-E` says nothing about a new name: the default permissions already decide
  # what it gets, and a file the sender marks executable is executable because
  # its own mode says so.
  def test_executability_changes_nothing_for_a_name_the_sink_did_not_hold
    default = Permissions.default_perms_for(UMASK)

    assert_equal landed(0o100750, nil, false, default),
      landed(0o100750, nil, true, default)
  end

  # A directory, a link or a special file is not what `-E` is about: rsync
  # tests the file's kind before it touches a bit, and a directory's bits are
  # the sink's whatever the sender says.
  def test_executability_is_a_regular_files_rule
    default = Permissions.default_perms_for(UMASK)

    assert_equal 0o755, landed(FileEntry::FORMAT_DIR | 0o700_u32, 0o755_u32,
      true, default)
    assert_equal 0o755, landed(FileEntry::FORMAT_LINK | 0o777_u32, 0o755_u32,
      true, default)
    assert_equal 0o644, landed(FileEntry::FORMAT_FIFO | 0o700_u32, 0o644_u32,
      true, default)
  end

  # The default permissions are the umask's complement, which is rsync's
  # `ACCESSPERMS & ~orig_umask`. The process's own umask is only read, never
  # changed: a caller that never asked about modes must not disturb the process
  # it runs in.
  # `-E` is written onto a *receiving* peer's command line and nowhere else,
  # which is stock rsync's own rule (`preserve_executability && am_sender`):
  # the side that acts on it is the receiver, so a push hands it over and a pull
  # keeps it. `-a` beside it writes nothing either, because `-p` is what wins.
  def test_the_option_travels_to_a_receiving_peer_only
    push = ServerArgs.build(Options.new(recursive: true, executability: true),
      :sender, sink: "dst")
    assert_includes push, "-E"

    pull = ServerArgs.build(Options.new(recursive: true, executability: true),
      :receiver, sources: ["src/"])
    refute_includes pull, "-E"

    whole = ServerArgs.build(Options.new(recursive: true, executability: true,
      preserve_perms: true), :sender, sink: "dst")
    refute_includes whole, "-E"

    with_acls = ServerArgs.build(Options.new(recursive: true, executability: true,
      acls: true), :sender, sink: "dst", protocol: 30)
    refute_includes with_acls, "-E",
      "-A implies -p, so executability alone has nothing left to preserve"
  end

  # The letter is read back in either role, because a peer that wrote it is the
  # side that decided the option is in play.
  def test_the_letter_is_read_in_both_roles
    [["--sender"], [] of String].each do |role|
      words = ["--server"] + role + ["-rEe.iLsfxCIvu", ".", "dst/"]
      options = ServerArgv.parse(words).options

      assert options.executability, words.inspect
      assert options.executability?, "-E should be live with -p off"
    end
  end

  # `-p` beside it turns it inert, which is rsync's own precedence: the whole
  # mode is preserved, so executability on its own has nothing left to decide.
  def test_the_whole_mode_wins_over_executability
    options = ServerArgv.parse(["--server", "-rEp", ".", "dst/"]).options

    assert options.executability
    refute options.executability?
  end

  # The permission bits of what a landed entry gets, which is what `chmod` acts
  # on: `dest_mode` returns the whole mode, kind included, as the reference's
  # own does.
  private def landed(source : UInt32, sink : UInt32?, executability : Bool,
                     default : UInt32) : UInt32
    Permissions.dest_mode(source, sink, executability, default) & Permissions::CHMOD_BITS
  end

  def test_the_default_permissions_come_from_the_umask
    assert_equal 0o755, Permissions.default_perms_for(0o022_u32)
    assert_equal 0o700, Permissions.default_perms_for(0o077_u32)
    assert_equal 0o777, Permissions.default_perms_for(0o000_u32)
    assert_equal 0o750, Permissions.default_perms_for(0o027_u32)

    before = Permissions.current_umask
    Permissions.default_perms
    assert_equal before, Permissions.current_umask, "reading the umask changed it"
    assert_equal Permissions.default_perms_for(before), Permissions.default_perms
  end

  # The kind of a landed file is part of its mode, which is what a `--link-dest`
  # copy has to agree about as well as its bits.
  def test_a_landed_files_mode_carries_its_kind
    root = File.join(Dir.tempdir, "openrsync-perms-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      file = File.join(root, "f")
      File.write(file, "x")
      File.chmod(file, 0o4750)
      info = File.info(file, follow_symlinks: false)

      assert_equal FileEntry::FORMAT_FILE | 0o4750, Permissions.mode_of(info)
      assert Permissions.executable?(Permissions.mode_of(info))
      assert_equal FileEntry::FORMAT_DIR,
        Permissions.mode_of(File.info(root, follow_symlinks: false)) & FileEntry::FORMAT_MASK
      File.symlink("f", File.join(root, "l"))
      assert_equal FileEntry::FORMAT_LINK,
        Permissions.mode_of(File.info(File.join(root, "l"), follow_symlinks: false)) &
        FileEntry::FORMAT_MASK
    ensure
      FileUtils.rm_rf(root)
    end
  end
end
