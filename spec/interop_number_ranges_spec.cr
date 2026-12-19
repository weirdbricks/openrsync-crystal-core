require "./spec_helper"
require "file_utils"

# The number ranges against a *stock rsync 3.5.0*, in every role this port
# plays: a time that does not fit 32 bits (#29), a byte counter past 2 GiB
# (#32), and an ACL that names an id of 2^31 or more (#35).
#
# Each transfer is compared with a stock-to-stock run of the same command at
# the same protocol, so what is asserted is "lands where stock lands", not what
# this port believes stock does. The four roles are a pull (this side receives
# from a stock sender), a push (this side sends to a stock receiver), and this
# side's server role answering a stock client in each direction.
class InteropNumberRangesTest < Minitest::Test
  include OpenRsyncCrystalCore

  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  # The times the tree carries. Protocol 27 narrows each to its low 32 bits.
  STAMPS = {
    "old"  => -157_766_400_i64,
    "new"  => 4_417_977_600_i64,
    "max"  => Int64::MAX,
    "min"  => Int64::MIN,
    "zero" => 0_i64,
    "sub"  => -157_766_400_i64,
    "link" => 4_417_977_600_i64,
  }

  PROTOCOLS = [27, 30, 31]

  @@server : String?
  @@stand_in : String?

  def test_a_pull_lands_every_time_where_stock_lands_it
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, reference|
        pull(options, source, dest, protocol)
        stock(source, reference, protocol)

        assert_equal times(reference), times(dest), "pull at protocol #{protocol}"
      end
    end
  end

  def test_a_push_lands_every_time_where_stock_lands_it
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, reference|
        push(options, source, dest, protocol)
        stock(source, reference, protocol)

        assert_equal times(reference), times(dest), "push at protocol #{protocol}"
      end
    end
  end

  def test_the_server_role_receiving_lands_every_time_where_stock_lands_it
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, reference|
        run_rsync(["-rlt", "--protocol=#{protocol}", "-e", stand_in,
                   "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
        stock(source, reference, protocol)

        assert_equal times(reference), times(dest), "server receiving at protocol #{protocol}"
      end
    end
  end

  def test_the_server_role_sending_lands_every_time_where_stock_lands_it
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, reference|
        run_rsync(["-rlt", "--protocol=#{protocol}", "-e", stand_in,
                   "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])
        stock(source, reference, protocol)

        assert_equal times(reference), times(dest), "server sending at protocol #{protocol}"
      end
    end
  end

  # What a second run makes of the copy the first one left: the quick check
  # compares the stamp it landed with the one the list carries, at the extremes
  # too, and finds nothing to do.
  def test_a_second_pull_finds_nothing_to_transfer
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, _reference|
        pull(options, source, dest, protocol)
        printed = IO::Memory.new
        pull(options, source, dest, protocol, printed)

        assert_equal "", printed.to_s.lines.reject(&.starts_with?(".d")).join,
          "a second pull at protocol #{protocol} moved something"
      end
    end
  end

  # An access time is a signed 64-bit count at every protocol that has one.
  def test_access_times_land_where_stock_lands_them
    [28, 29, 31].each do |protocol|
      with_trees(atimes: true) do |source, dest, reference|
        pull(options(atimes: 1), source, dest, protocol)
        restamp_atimes(source)
        stock(source, reference, protocol, ["-U"])

        assert_equal atimes(reference), atimes(dest), "pull at protocol #{protocol}"
        assert_equal STAMPS["max"], atimes(dest)["max"]
      end
    end
  end

  # `--update` and `--modify-window` at the extremes: the comparisons overflow
  # nothing, and a file whose copy holds a time 2^64 away is simply different.
  def test_the_modify_window_and_update_survive_extreme_stamps
    with_trees do |source, dest, _reference|
      pull(options, source, dest, 31)
      set_mtime(File.join(dest, "max"), Int64::MIN)
      set_mtime(File.join(dest, "min"), Int64::MAX)

      pull(options(modify_window: 5), source, dest, 31)
      assert_equal STAMPS["max"], times(dest)["max"]
      assert_equal STAMPS["min"], times(dest)["min"]

      set_mtime(File.join(dest, "max"), Int64::MIN)
      pull(options(update: true), source, dest, 31)
      assert_equal STAMPS["max"], times(dest)["max"]
    end
  end

  # #35, in every role and with and without --numeric-ids.
  def test_acls_naming_big_ids_travel_in_every_role
    with_acl_trees do |source, dest, reference|
      [false, true].each do |numeric|
        flags = numeric ? ["-A", "--numeric-ids"] : ["-A"]

        reset(dest)
        pull(acl_options(numeric), source, dest, 31)
        assert_equal acls(source), acls(dest), "pull, numeric ids #{numeric}"

        reset(dest)
        push(acl_options(numeric), source, dest, 31)
        assert_equal acls(source), acls(dest), "push, numeric ids #{numeric}"

        reset(dest)
        run_rsync(["-rt"] + flags + ["--protocol=31", "-e", stand_in,
                                     "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
        assert_equal acls(source), acls(dest), "server receiving, numeric ids #{numeric}"

        reset(dest)
        run_rsync(["-rt"] + flags + ["--protocol=31", "-e", stand_in,
                                     "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])
        assert_equal acls(source), acls(dest), "server sending, numeric ids #{numeric}"
      end
      assert_equal acls(source), acls(reference)
    end
  end

  # The `--fake-super` form keeps the ids in the attribute blob, and a second
  # transfer that reads it back sends them again.
  def test_a_fake_super_pull_stores_the_big_ids
    with_acl_trees do |source, dest, _reference|
      pull(acl_options(true, fake_super: true), source, dest, 31)

      stored = spec_xattr(File.join(dest, "f"), "user.rsync.%aacl")
      raise "no ACL attribute was stored" unless stored

      acl = Acls.parse_stored(stored)
      assert_equal [3_000_000_000_u32, 3_000_000_001_u32], acl.names.map(&.id)
    end
  end

  # #32 at the wire: once the connection has read 2 GiB the receiver's report
  # says so in 64 bits. The counter is seeded rather than moved, and the two
  # ends are this port's own, because stock rsync speaks nothing above 32.
  def test_the_byte_count_a_receiver_reports_past_2_gib_is_64_bits_wide
    [3_000_000_000_i64, 5_000_000_000_i64].each do |seed|
      with_trees do |source, dest, _reference|
        sent = report_for(source, dest, seed)

        counts = sent.select(&.tag.stats?).map(&.payload)
        assert_equal [8], counts.map(&.size)
        count = IO::ByteFormat::LittleEndian.decode(Int64, counts.first)
        assert count >= seed, "reported #{count}, less than the #{seed} already read"
        assert_equal [8], sent.select(&.tag.block_stats?).map(&.payload.size)
        assert_equal STAMPS["max"], times(dest)["max"]
      end
    end
  end

  # Runs this port's receiver against its own sender at protocol 33 with the
  # receiver's read counter set to `seed`, and returns the messages the sender
  # was sent beside the data.
  private def report_for(source : String, dest : String, seed : Int64) : Array(Mplex::Frame)
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    receiver_session = Session.new(Wire.new(SpecDuplex.new(ours_in, ours_out)),
      local_version: Session::SUPPORTED_MAX)
    sender_session = Session.new(Wire.new(SpecDuplex.new(peer_in, peer_out)),
      local_version: Session::SUPPORTED_MAX)
    greeted = Channel(Exception?).new(1)
    spawn do
      error = nil
      begin
        Handshake.server(sender_session, 0x1234_5678)
      rescue ex
        error = ex
      end
      greeted.send(error)
    end
    Handshake.client(receiver_session)
    if refused = greeted.receive
      raise refused
    end
    assert_equal 33, receiver_session.protocol
    receiver_session.wire.seed_total_read(seed)

    opts = options
    finished = Channel(Exception?).new(1)
    spawn do
      error = nil
      begin
        # What the server entry point does before it hands the connection to its
        # sender: the filter rules arrive first, then the reader starts.
        rules = Rules.new
        rules.read(sender_session.wire, sender_session.protocol)
        sender_session.wire.start_reader
        Sender.new(sender_session, opts, ["#{source}/"], rules, server: true).run
      rescue ex
        error = ex
      end
      finished.send(error)
    end

    receiver = Receiver.new(receiver_session, opts, dest, sources: ["#{source}/"])
    result = Channel(Exception?).new(1)
    spawn do
      error = nil
      begin
        receiver.run
      rescue ex
        error = ex
      end
      result.send(error)
    end

    [result, finished].each do |channel|
      select
      when error = channel.receive
        raise error if error
      when timeout(45.seconds)
        flunk "the in-process transfer did not finish within 45 seconds"
      end
    end
    # The messages follow the goodbye, so the sender stopped reading before they
    # landed: close the receiver's end and read to the end of the stream, which
    # is where the wire files them under `peer_messages`.
    receiver_session.wire.close
    begin
      sender_session.wire.read_byte
    rescue IO::EOFError
    end
    sender_session.wire.peer_messages.dup
  end

  private def options(atimes : Int32 = 0, modify_window : Int32? = nil,
                      update : Bool = false) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, atimes: atimes, modify_window: modify_window, update: update)
  end

  private def acl_options(numeric : Bool, fake_super : Bool = false) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, acls: true, fake_super: fake_super,
      numeric_ids: numeric ? NumericIds::Full : NumericIds::Off)
  end

  # This side's receiving role against a stock sender.
  private def pull(options : Options, source : String, dest : String,
                   protocol : Int32, report : IO? = nil) : Nil
    argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"], protocol: protocol)
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol)
      Handshake.client(session)
      receiver = Receiver.new(session, options, dest, sources: ["#{source}/"])
      receiver.itemize_io = report
      perform { receiver.run }
      finish(child)
    ensure
      child.close
    end
  end

  # This side's sending role against a stock receiver.
  private def push(options : Options, source : String, dest : String, protocol : Int32) : Nil
    argv = ServerArgs.build(options, :sender, sink: dest, protocol: protocol)
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol)
      Handshake.client(session)
      sender = Sender.new(session, options, ["#{source}/"])
      perform { sender.run }
      finish(child)
    ensure
      child.close
    end
  end

  private def finish(child : Transport::Child) : Nil
    child.close_write
    stderr = child.stderr.gets_to_end
    status = child.wait(30.seconds)
    assert_equal 0, status, "rsync exited #{status}: #{stderr}"
    assert_equal "", stderr
  end

  # Runs one side of a transfer with a deadline: the peer is a real process, so
  # a wedged run is killed by the spec rather than left to hang it.
  private def perform(&block : ->) : Nil
    finished = Channel(Exception?).new(1)
    spawn do
      error = nil
      begin
        block.call
      rescue ex
        error = ex
      end
      finished.send(error)
    end

    select
    when error = finished.receive
      raise error if error
    when timeout(45.seconds)
      raise Error.new("the transfer did not finish within 45 seconds")
    end
  end

  private def stock(source : String, dest : String, protocol : Int32,
                    args : Array(String) = [] of String) : Nil
    output = IO::Memory.new
    status = Process.run("rsync", ["-rlt", "--protocol=#{protocol}"] + args +
                                  ["#{source}/", "#{dest}/"], output: output, error: output)
    return if status.success?

    raise Error.new("the reference run exited #{status.exit_code}: #{output}")
  end

  private def run_rsync(argv : Array(String)) : Nil
    output = IO::Memory.new
    process = Process.new("rsync", argv, output: output, error: output)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    status = select
    when result = finished.receive
      result
    when timeout(2.minutes)
      process.terminate(graceful: false)
      raise Error.new("rsync did not finish: #{argv}")
    end
    raise Error.new("rsync exited #{status.exit_code}: #{output}") unless status.success?
  end

  private def stand_in : String
    @@stand_in ||= begin
      root = File.join(Dir.tempdir, "openrsync-ranges-prog-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      path = File.join(root, "stand-in")
      File.write(path, STAND_IN)
      File.chmod(path, 0o755)
      at_exit { FileUtils.rm_rf(root) }
      path
    end
  end

  # The program a stock client runs as its peer, built once from this shard's
  # own source.
  private def server_binary : String
    @@server ||= begin
      root = File.join(Dir.tempdir, "openrsync-ranges-server-#{Random::Secure.hex(6)}")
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

  # Every name's modification time under a tree, read through `lstat`.
  private def times(root : String) : Hash(String, Int64)
    names(root).to_h { |name| {name, FileStat.of(File.join(root, name)).mtime_sec} }
  end

  private def atimes(root : String) : Hash(String, Int64)
    names(root).reject { |name| name == "sub" }
      .to_h { |name| {name, FileStat.of(File.join(root, name)).atime_sec} }
  end

  private def names(root : String) : Array(String)
    Dir.glob("#{root}/**/*", match: File::MatchOptions::DotFiles).map(&.lchop("#{root}/")).sort!
  end

  private def acls(root : String) : Hash(String, Bytes?)
    names(root).to_h do |name|
      path = File.join(root, name)
      {name, spec_xattr(path, "system.posix_acl_access")}
    end
  end

  private def reset(dest : String) : Nil
    FileUtils.rm_rf(dest)
    Dir.mkdir_p(dest)
  end

  # A source tree and two empty sinks: one this side writes and one the
  # reference run writes. The file system must hold a 64-bit time, or the
  # transfer would be compared against what it clamped.
  private def with_trees(atimes : Bool = false, &)
    root = File.join(Dir.tempdir, "openrsync-ranges-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      build_source(source, atimes)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(reference)
      yield source, dest, reference
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def build_source(root : String, atimes : Bool) : Nil
    Dir.mkdir_p(File.join(root, "sub"))
    STAMPS.each_key do |name|
      File.write(File.join(root, name), "#{name}\n") unless name == "sub" || name == "link"
    end
    File.symlink("zero", File.join(root, "link"))
    File.write(File.join(root, "sub", "inner"), "inner\n")
    STAMPS.each do |name, stamp|
      path = File.join(root, name)
      set_times(path, stamp, stamp)
      unless FileStat.of(path).mtime_sec == stamp
        skip "this file system does not hold a 64-bit time"
      end
    end
    set_times(File.join(root, "sub", "inner"), 1_700_000_000_i64, 1_700_000_000_i64)
    set_times(File.join(root, "sub"), STAMPS["sub"], STAMPS["sub"])
    restamp_atimes(root) if atimes
  end

  private def restamp_atimes(root : String) : Nil
    STAMPS.each do |name, stamp|
      next if name == "sub"

      path = File.join(root, name)
      set_times(path, stamp, FileStat.of(path).mtime_sec)
    end
    set_times(File.join(root, "sub", "inner"), 1_700_000_000_i64, 1_700_000_000_i64)
  end

  # Two files whose access ACLs name an id of 2^31 or more, one as a user and
  # one as a group.
  private def with_acl_trees(&)
    root = File.join(Dir.tempdir, "openrsync-ranges-acl-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    reference = File.join(root, "reference")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(reference)
      path = File.join(source, "f")
      File.write(path, "f\n")
      File.chmod(path, 0o644)
      begin
        spec_set_acl(path, [
          {ACL_TAG_USER_OBJ, 6_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_USER, 4_u8, 3_000_000_000_u32},
          {ACL_TAG_GROUP_OBJ, 4_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_GROUP, 4_u8, 3_000_000_001_u32},
          {ACL_TAG_MASK, 6_u8, ACL_ID_UNDEFINED},
          {ACL_TAG_OTHER, 4_u8, ACL_ID_UNDEFINED},
        ])
      rescue
        skip "this file system takes no POSIX ACLs"
      end
      stock_acls(source, reference)
      yield source, dest, reference
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def stock_acls(source : String, reference : String) : Nil
    output = IO::Memory.new
    status = Process.run("rsync", ["-rtA", "#{source}/", "#{reference}/"], output: output, error: output)
    raise Error.new("the reference run exited #{status.exit_code}: #{output}") unless status.success?
  end

  private def set_mtime(path : String, value : Int64) : Nil
    set_times(path, FileStat.of(path).atime_sec, value)
  end

  private def set_times(path : String, atime : Int64, mtime : Int64) : Nil
    times = uninitialized LibC::Timespec[2]
    times[0] = LibC::Timespec.new(tv_sec: atime, tv_nsec: 0)
    times[1] = LibC::Timespec.new(tv_sec: mtime, tv_nsec: 0)
    LibC.utimensat(LibC::AT_FDCWD, path, times, LibC::AT_SYMLINK_NOFOLLOW)
  end
end

# A spec has no other way to start a connection part-way through its life: the
# counter is a 64-bit total, and moving 2 GiB through a pipe to see it matter
# would take longer than the rest of the suite.
class OpenRsyncCrystalCore::Wire
  def seed_total_read(value : Int64) : Nil
    @total_read = value
  end
end
