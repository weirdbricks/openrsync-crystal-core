require "./spec_helper"
require "file_utils"

# The `-p`-off chmod skip in `Receiver#apply_mode`, which compares the
# held mode and `Permissions.dest_mode`'s target under the same mask.
#
# A whole transfer cannot pin this with a change-time assertion: the
# landed kinds differ only for a `--fake-super` placeholder (a regular
# file standing for a special file or a link), and `apply_fake_stat`
# rewrites `rsync.%stat` after the chmod decision on every such entry,
# which moves the change time whatever the mode pass did — the same
# reason `spec/receiver_spec.cr` pins no ctime under `--fake-super`.
# So these specs drive `apply_mode` itself, through a subclass probe
# the way `spec/sender_spec.cr` drives a sender's private walk, and
# read the change time it leaves behind.
class ApplyModeSkipTest < Minitest::Test
  # A receiver that hands its private mode pass to the spec.
  class ModeProbe < OpenRsyncCrystalCore::Receiver
    def apply_mode_for(entry : OpenRsyncCrystalCore::FileEntry, path : String) : Nil
      apply_mode(entry, path)
    end
  end

  # A character device described by the sender, landed by a fake-super
  # sink as a regular placeholder already holding the target permission
  # bits (`dest_mode` with no sink copy is the sender's mode masked by
  # the default permissions): the kinds differ (`020000` described,
  # `0100000` held), so a raw comparison can never skip and the chmod
  # moves the change time for nothing. Under the mask the skip fires.
  def test_a_placeholder_already_holding_the_target_bits_is_not_chmodded_again
    with_landed(0o644) do |dir, path|
      probe = probe_for(dir)
      entry = OpenRsyncCrystalCore::FileEntry.new("dev",
        mode: OpenRsyncCrystalCore::FileEntry::FORMAT_CHAR | 0o644_u32,
        rdev: OpenRsyncCrystalCore::FileList.makedev(1, 3))
      past_tick(path)
      before = change_time(path)

      probe.apply_mode_for(entry, path)

      assert_equal 0o644, landed_perms(path)
      assert_equal before, change_time(path),
        "a chmod that changed nothing still moved the change time"
    end
  end

  # The same placeholder for a fifo, whose kind bits differ from the
  # regular kind it landed under in the same way.
  def test_a_fifo_placeholder_already_holding_the_target_bits_is_not_chmodded_again
    with_landed(0o644) do |dir, path|
      probe = probe_for(dir)
      entry = OpenRsyncCrystalCore::FileEntry.new("pipe",
        mode: OpenRsyncCrystalCore::FileEntry::FORMAT_FIFO | 0o644_u32)
      past_tick(path)
      before = change_time(path)

      probe.apply_mode_for(entry, path)

      assert_equal 0o644, landed_perms(path)
      assert_equal before, change_time(path),
        "a chmod that changed nothing still moved the change time"
    end
  end

  # The other side of the mask: a placeholder whose permission bits
  # differ from the target is still chmodded, so the masked skip does
  # not swallow a change that really moves.
  def test_a_placeholder_holding_other_bits_is_still_chmodded
    with_landed(0o600) do |dir, path|
      probe = probe_for(dir)
      entry = OpenRsyncCrystalCore::FileEntry.new("dev",
        mode: OpenRsyncCrystalCore::FileEntry::FORMAT_CHAR | 0o644_u32,
        rdev: OpenRsyncCrystalCore::FileList.makedev(1, 3))
      past_tick(path)
      before = change_time(path)

      probe.apply_mode_for(entry, path)

      assert_equal 0o644, landed_perms(path),
        "a mode the copy did not hold was left alone"
      refute_equal before, change_time(path),
        "a chmod that moved the mode left the change time alone"
    end
  end

  # A regular file whose kind already matches the described one keeps
  # skipping under `-p` off when the sink held nothing and the default
  # permissions leave the sender's bits standing (a description below
  # the umask's complement): the masked comparison must not break the
  # skip that already worked.
  def test_a_matching_kind_already_holding_the_target_bits_is_not_chmodded_again
    with_landed(0o700) do |dir, path|
      probe = probe_for(dir)
      entry = OpenRsyncCrystalCore::FileEntry.new("file",
        mode: OpenRsyncCrystalCore::FileEntry::FORMAT_FILE | 0o700_u32)
      past_tick(path)
      before = change_time(path)

      probe.apply_mode_for(entry, path)

      assert_equal 0o700, landed_perms(path)
      assert_equal before, change_time(path),
        "a chmod that changed nothing still moved the change time"
    end
  end

  # A receiver with `-p` off over a fake-super sink: no `-p`, no `-E`,
  # and `sink_mode` left nil, which is the state `apply_mode`'s
  # fallback branch decides from (a name the sink did not hold).
  private def probe_for(dir : String) : ModeProbe
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new))
    options = OpenRsyncCrystalCore::Options.new(recursive: true,
      fake_super: true, devices: true, specials: true)
    ModeProbe.new(session, options, dir, sources: nil)
  end

  # A landed placeholder: a regular file holding *perms*, stamped so
  # the only later writes are the ones the mode pass is about to make.
  private def with_landed(perms : Int32, &)
    dir = File.join(Dir.tempdir, "openrsync-apply-mode-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dir)
    begin
      path = File.join(dir, "placeholder")
      File.write(path, "")
      File.chmod(path, perms)
      File.utime(Time.unix(1_700_000_000), Time.unix(1_700_000_000), path)
      yield dir, path
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  # Waits past one change-time tick of the file system holding *path*:
  # a chmod inside the same tick leaves the stamp it already had, so
  # a skip and a redundant chmod look alike until a tick has passed.
  # 10ms is several ticks on every file system this suite runs on.
  private def past_tick(path : String) : Nil
    sleep 0.01.seconds
    nil
  end

  # The change time of a name, in nanoseconds, which is what a chmod
  # that changed nothing would still move.
  private def change_time(path : String) : Int64
    stat = LibC::Stat.new
    raise "could not stat #{path}" unless LibC.lstat(path, pointerof(stat)).zero?

    stat.st_ctim.tv_sec * 1_000_000_000_i64 + stat.st_ctim.tv_nsec
  end

  # The permission bits a landed name holds.
  private def landed_perms(path : String) : Int32
    stat = LibC::Stat.new
    raise "could not stat #{path}" unless LibC.lstat(path, pointerof(stat)).zero?

    (stat.st_mode & 0o7777).to_i32
  end
end
