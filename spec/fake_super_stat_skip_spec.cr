require "./spec_helper"
require "file_utils"

# The `--fake-super` `%stat` rewrite skip: `Receiver#apply_fake_stat` stores
# what the sender described whenever landed and described differ, which
# under `--fake-super` is essentially every name, so without the skip in
# `Xattrs.write_stat` every re-run and every attribute-only update rewrote
# `rsync.%stat` and moved the name's change time for an identical value.
#
# These specs drive a whole `--fake-super` receiver run the way
# `spec/receiver_spec.cr`'s attribute-only updates do, then read the
# attribute's own change time. A tick passes before that read and before
# the run it is compared against: on a filesystem whose change time
# ticks coarsely, a write inside the same tick as the seeding leaves the
# stamp it already had, so a rewrite and no rewrite look alike until a
# tick has passed (see `spec/apply_mode_skip_spec.cr`).
class FakeSuperStatSkipTest < Minitest::Test
  # The sender in a single-file transfer, answering with the whole file
  # whenever the receiver asks for it and with nothing but its index when
  # the copy already matches, which is the attribute-only update.
  class Sender
    def initialize(@wire : Wire, @entry : OpenRsyncCrystalCore::FileEntry,
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @seed : Int32, @content : Bytes)
      @asked = false
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new([@entry]).write(@wire, @options)
      @wire.write_int(0)

      markers = 0
      while markers < 2
        index = @wire.read_int
        if index == -1
          markers += 1
          @wire.write_int(-1)
          next
        end

        @asked = true
        answer(index)
      end

      3.times { @wire.write_long(0_i64) }
      raise "expected the end of the transfer" unless @wire.read_int == -1
    end

    # Whether the receiver asked for data in this run.
    getter? asked : Bool

    private def answer(index : Int32) : Nil
      OpenRsyncCrystalCore::BlkSet.from_ack(
        @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE))
      @wire.write_int(index)
      @wire.write_bytes(OpenRsyncCrystalCore::BlkSet.new(0, 0, 0, 0).ack_bytes)
      @wire.write_int(@content.size)
      @wire.write_bytes(@content)
      @wire.write_int(0)
      @wire.write_bytes(Checksum.file(@content, @seed))
    end
  end

  # A second `--fake-super` run over a name whose description did not
  # change — same content, same stamp, same setuid mode the landed copy
  # could not take — settles it as an attribute-only update and must not
  # rewrite `rsync.%stat` or move its change time.
  def test_a_second_fake_super_run_over_an_unchanged_name_does_not_rewrite_its_stat
    with_dest do |dest|
      entry = described_entry
      run_transfer(dest, entry, asked: true)

      target = File.join(dest, "hello.txt")
      assert_equal 0o755, landed_perms(target),
        "the setuid bit landed on a fake-super copy"
      assert_equal "104755 0,0 1000:1000", spec_xattr_text(target, "user.rsync.%stat")

      past_tick(target)
      before = change_time(target)
      stored = spec_xattr_text(target, "user.rsync.%stat")

      run_transfer(dest, entry, asked: false)

      assert_equal stored, spec_xattr_text(target, "user.rsync.%stat")
      assert_equal before, change_time(target),
        "the stored stat was rewritten though nothing it describes changed"
    end
  end

  # The other side of the skip: a description that really changed — the
  # mode the sender now describes, at the same access bits — replaces the
  # stored stat instead of being skipped with it.
  def test_a_changed_fake_super_description_rewrites_its_stat
    with_dest do |dest|
      run_transfer(dest, described_entry, asked: true)
      target = File.join(dest, "hello.txt")

      past_tick(target)
      before = change_time(target)

      run_transfer(dest, described_entry(mode: 0o102755_u32), asked: false)

      assert_equal "102755 0,0 1000:1000", spec_xattr_text(target, "user.rsync.%stat")
      refute_equal before, change_time(target),
        "a stat the sender changed was left stale"
    end
  end

  private def with_dest(&)
    dest = File.join(Dir.tempdir, "openrsync-fake-super-stat-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dest)
    begin
      yield dest
    ensure
      FileUtils.rm_rf(dest)
    end
  end

  # The entry the sender describes: a setuid file owned by ids this
  # process cannot apply, so its stat travels in `rsync.%stat` and the
  # copy lands with this process's ids and plain access bits.
  private def described_entry(mode : UInt32 = 0o104755_u32) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new("hello.txt", size: 3_i64,
      mtime: 1_700_000_000_u32, mode: mode, uid: 1000_u32, gid: 1000_u32)
  end

  # One `--fake-super` transfer of one entry into *dest*, and whether it
  # asked for the file's bytes: the first run lands them, later runs over
  # the copy it landed settle as attribute-only updates.
  private def run_transfer(dest : String, entry : OpenRsyncCrystalCore::FileEntry,
                           asked : Bool) : Nil
    options = OpenRsyncCrystalCore::Options.new(recursive: true,
      preserve_times: true, preserve_perms: true, preserve_uids: true,
      preserve_gids: true, fake_super: true)
    seed = 0x1234_5678
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      Wire.new(SpecDuplex.new(ours_in, ours_out)))
    session.negotiate(OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL, seed)
    receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: nil)
    peer = Sender.new(Wire.new(SpecDuplex.new(peer_in, peer_out)), entry,
      options.flist_options, seed, "hey".to_slice)

    done = Channel(Exception?).new(1)
    spawn do
      error = nil
      begin
        peer.run
      rescue ex
        error = ex
      end
      done.send(error)
    end
    receiver.run
    if error = done.receive
      raise error
    end

    assert_equal asked, peer.asked?,
      "the transfer asked for the bytes where it should not have"
    assert_equal 0, receiver.errors,
      "the fake-super transfer was reported as failed"
  end

  # Waits past one change-time tick of the file system holding *path*:
  # a write inside the same tick leaves the stamp it already had, so a
  # skip and a redundant rewrite look alike until a tick has passed.
  # 10ms is several ticks on every file system this suite runs on.
  private def past_tick(path : String) : Nil
    sleep 0.01.seconds
    nil
  end

  # The change time of a name, in nanoseconds, which is what a rewritten
  # attribute would move.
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
