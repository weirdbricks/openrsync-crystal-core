require "./spec_helper"
require "file_utils"

# The refusals and repairs a hostile or careless peer provokes on the
# receiving side: a file list nothing bounds, a list that names one path twice
# as two different things, a special file nothing ever made, and the runs that
# have to carry on after the filesystem says no.
class ReceiverFixTest < Minitest::Test
  # A file list that never ends: distinct entries generated as the reader asks
  # for them, so a spec can drive the ceilings without holding a hostile list
  # in memory. A conforming sender always ends with a zero byte and never
  # repeats a name, which is exactly what this stream does not do.
  class EndlessList < IO
    @entry : Bytes

    def initialize(@name_size : Int32 = 0)
      @index = 0
      @offset = 0
      @entry = entry_bytes(@index)
    end

    def read(slice : Bytes) : Int32
      index = 0
      while index < slice.size
        if @offset >= @entry.size
          @index += 1
          @entry = entry_bytes(@index)
          @offset = 0
        end

        piece = Math.min(slice.size - index, @entry.size - @offset)
        slice[index, piece].copy_from(@entry[@offset, piece])
        index += piece
        @offset += piece
      end
      index
    end

    def write(slice : Bytes) : Nil
      raise NotImplementedError.new("a received list is read-only")
    end

    # One entry, its name carrying the index so no two names are alike. A name
    # of the asked-for length stays below `MAX_PATH`, so the length is the
    # ceiling reached rather than a refusal of its own.
    private def entry_bytes(index : Int32) : Bytes
      name = @name_size.zero? ? "f#{index}" : "f#{index.to_s.rjust(@name_size - 1, '0')}"
      io = IO::Memory.new
      wire = OpenRsyncCrystalCore::Wire.new(io)
      wire.write_byte(OpenRsyncCrystalCore::FileList::NAME_LONG.to_u8)
      wire.write_int(name.bytesize)
      wire.write_bytes(name.to_slice)
      wire.write_long(0_i64)
      wire.write_uint(0_u32) # mtime
      wire.write_uint(0o100644_u32)
      wire.write_uint(0_u32) # uid
      wire.write_uint(0_u32) # gid
      io.to_slice
    end
  end

  # The sending half of protocol 27, cut down to a list and the two phase
  # markers: enough for a transfer whose entries carry no data at all.
  class ScriptedSender
    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entries : Array(OpenRsyncCrystalCore::FileEntry),
                   @options : OpenRsyncCrystalCore::FileList::Options)
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new(@entries).write(@wire, @options)
      @wire.write_int(0)
      # Nothing was asked for: these entries carry no data.
      raise "a file without data was asked for" unless @wire.read_int == -1

      @wire.write_int(-1)
      @wire.write_int(-1)
      3.times { @wire.write_long(0_i64) }
    end
  end

  # A list has no length field on the wire, so a peer that never sends its
  # terminating zero byte would keep a reader appending for ever. The memory
  # the entries may take is bounded, and reaching the ceiling is a refusal
  # rather than a slow death. The ceiling is passed in small so that the spec
  # does not have to fill a gigabyte to reach it.
  def test_a_list_with_no_end_is_refused_at_the_memory_ceiling
    wire = OpenRsyncCrystalCore::Wire.new(EndlessList.new)

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.read(wire, options_numeric, 50_000_i64)
    end
    assert_refused_for_memory(error)
  end

  # The other way a list grows: a few very long names at a time. Each one
  # costs about as much as three hundred short ones, so the same ceiling holds
  # far fewer of them.
  def test_a_list_of_long_names_is_refused_at_the_memory_ceiling
    # Below MAX_PATH, so each name is a name and not a refusal of its own.
    wire = OpenRsyncCrystalCore::Wire.new(EndlessList.new(
      OpenRsyncCrystalCore::FileList::MAX_PATH - 1))

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.read(wire, options_numeric, 100_000_i64)
    end
    assert_refused_for_memory(error)
  end

  # The ceiling is the connection's own `--max-alloc` and nothing else: a
  # peer's list is never charged more memory than one allocation the
  # connection already allows, whatever the machine holds. A small
  # `--max-alloc` on the wire refuses a list of ten 1-byte names long before
  # half the physical memory would.
  def test_the_wire_ceiling_is_max_alloc_and_not_the_machine_memory
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::Wire.new(io)
    10.times { |index| write_plain(writer, (97 + index).chr.to_s) }
    writer.write_byte(0_u8)
    io.rewind

    wire = OpenRsyncCrystalCore::Wire.new(io)
    wire.max_alloc = 5_000_i64

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.read(wire, options_numeric)
    end
    assert_refused_for_memory(error)
    assert error.message.to_s.includes?("5000-byte ceiling"), error.message
  end

  # The ceiling is `--max-alloc` itself, so a user who raises it gets exactly
  # the value they asked for and nothing more.
  def test_the_ceiling_is_max_alloc_itself
    gib = 1024_i64 * 1024 * 1024
    assert_equal gib, OpenRsyncCrystalCore::FileList.list_ceiling(gib)
    assert_equal 16_i64 * gib, OpenRsyncCrystalCore::FileList.list_ceiling(16_i64 * gib)
    assert_equal 1_i64, OpenRsyncCrystalCore::FileList.list_ceiling(1_i64)
  end

  # `--max-alloc=0` asks for no limit, and a peer must not be able to fill
  # memory just because the limit was turned off, so 0 falls back to the
  # largest list the port holds.
  def test_max_alloc_zero_falls_back_to_the_largest_ceiling
    assert_equal OpenRsyncCrystalCore::FileList::LARGEST_CEILING,
      OpenRsyncCrystalCore::FileList.list_ceiling(0_i64)
  end

  # An honest list is held to what its entries cost and no more: three entries
  # fit a ceiling of exactly three, and a fourth does not fit it.
  def test_an_honest_list_fits_the_ceiling_it_costs
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    3.times { |index| write_plain(wire, "n#{index}.txt") }
    wire.write_byte(0_u8)
    io.rewind

    ceiling = 3_i64 * OpenRsyncCrystalCore::FileList.entry_cost("n0.txt".bytesize)
    list = OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io),
      options_numeric, ceiling)
    assert_equal 3, list.entries.size
  end

  private def assert_refused_for_memory(error : Exception) : Nil
    message = error.message.to_s
    assert message.includes?("needs about"), message
    assert message.includes?("--max-alloc"), message
  end

  # A stock sender lists one name twice when a `--relative` argument implies a
  # directory another one names, and the receiving side folds the repeat into
  # the copy that arrived first instead of refusing it. The emptied copy keeps
  # its place, because a request names a position in the list and the peer's own
  # list keeps the slot.
  def test_a_duplicate_name_is_folded_into_the_copy_that_arrived_first
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    2.times { write_plain(wire, "same.txt") }
    wire.write_byte(0_u8)
    io.rewind

    list = OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io),
      options_numeric)

    assert_equal %w[same.txt same.txt], list.entries.map(&.name)
    refute list.entries[0].folded?
    assert list.entries[1].folded?
    assert_equal 1, list.last_index
  end

  # The same through the shorthand the wire uses for a run of names: a full
  # prefix and an empty suffix spells the name that went before it.
  def test_a_name_that_repeats_through_a_shared_prefix_is_folded
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    write_plain(wire, "same.txt")
    flag = OpenRsyncCrystalCore::FileList::NAME_SAME |
           OpenRsyncCrystalCore::FileList::NAME_LONG
    wire.write_byte(flag.to_u8)
    wire.write_byte("same.txt".bytesize.to_u8)
    wire.write_int(0)
    wire.write_long(0_i64)
    wire.write_uint(0_u32)
    wire.write_uint(0o100644_u32)
    wire.write_uint(0_u32)
    wire.write_uint(0_u32)
    wire.write_byte(0_u8)
    io.rewind

    list = OpenRsyncCrystalCore::FileList.read(OpenRsyncCrystalCore::Wire.new(io),
      options_numeric)

    assert_equal %w[same.txt same.txt], list.entries.map(&.name)
    refute list.entries[0].folded?
    assert list.entries[1].folded?
  end

  # Two copies of one directory name fold by what a scan reads (issue 208). A
  # bare name (`NO_CONTENT_DIR` alone, named and not implied) is no scan root,
  # and neither is the implied parent of a file below it, which is top but
  # implied. So a bare name beside an implied parent is no root, in either
  # order, and it is named: stock scans a name only when one copy gives it
  # content.
  def test_a_bare_name_beside_an_implied_parent_is_neither_a_root_nor_implied
    [[dir_entry(false, false), dir_entry(true, true)],
     [dir_entry(true, true), dir_entry(false, false)]].each do |pair|
      keeper = OpenRsyncCrystalCore::FileList.settle_repeat(pair[0], pair[1])
      refute keeper.top_level?, "a bare name beside an implied parent became a scan root"
      refute keeper.implied_dir?, "a bare name beside an implied parent stayed implied"
    end
  end

  # A root beside an implied parent is still a root and named, in either order,
  # and two implied parents of one name stay implied.
  def test_a_root_beside_an_implied_parent_stays_a_root_and_named
    [[dir_entry(true, false), dir_entry(true, true)],
     [dir_entry(true, true), dir_entry(true, false)]].each do |pair|
      keeper = OpenRsyncCrystalCore::FileList.settle_repeat(pair[0], pair[1])
      assert keeper.top_level?, "a root beside an implied parent lost its root"
      refute keeper.implied_dir?, "a root beside an implied parent was left implied"
    end

    keeper = OpenRsyncCrystalCore::FileList.settle_repeat(dir_entry(true, true),
      dir_entry(true, true))
    assert keeper.top_level?, "two implied parents lost their top mark"
    assert keeper.implied_dir?, "two implied parents were not implied"
  end

  private def dir_entry(top : Bool, implied : Bool) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new("p/n", mode: 0o040755_u32,
      top_level: top, implied_dir: implied)
  end

  # A name can never be its own follower: the receiver would clear the leader's
  # path before trying to link it to itself.
  def test_a_leader_never_follows_itself
    links = OpenRsyncCrystalCore::HardLinks.build(OpenRsyncCrystalCore::FileList.new(
      [linked_entry("a.txt"), linked_entry("a.txt")]))

    assert_empty links.followers
    refute links.follows?("a.txt")
  end

  # An ack echo with a non-zero block count and a zero block length parses
  # (the C's own reader accepts it) but serves nothing: the transfer refuses
  # it before any block is read, instead of an IndexError past the buffer.
  class ZeroLengthBasisSender
    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entry : OpenRsyncCrystalCore::FileEntry,
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @seed : Int32)
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new([@entry]).write(@wire, @options)
      @wire.write_int(0)

      raise "the file was not asked for" unless @wire.read_int == 0
      @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE)

      @wire.write_int(0)
      @wire.write_bytes(OpenRsyncCrystalCore::BlkSet.new(1, 0, 16, 5).ack_bytes)
      @wire.write_int(OpenRsyncCrystalCore::BlkMatcher::Step.token_for(0))
      @wire.write_int(0)
      @wire.write_bytes(Bytes.new(OpenRsyncCrystalCore::FileEntry::DIGEST_SIZE))

      @wire.write_int(-1)
      @wire.write_int(-1)
      3.times { @wire.write_long(0_i64) }
    end
  end

  def test_an_echo_of_blocks_with_no_length_is_refused_at_the_basis
    dest = File.join(Dir.tempdir, "openrsync-fix-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dest)
    target = File.join(dest, "data.bin")
    File.write(target, "abcdefghij")

    seed = 0x1234_5678
    options = OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true)
    entry = OpenRsyncCrystalCore::FileEntry.new("data.bin", size: 10_i64,
      mtime: 1_700_000_000_u32, mode: 0o100644_u32)

    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)))
    session.negotiate(OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL, seed)
    receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: nil)
    peer = ZeroLengthBasisSender.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer_in, peer_out)),
      entry, options.flist_options, seed)

    done = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        peer.run
      rescue error
        exception = error
      end
      done.send(exception)
    end

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { receiver.run }
    assert_match(/blocks of zero length/, error.message)
    assert_equal "abcdefghij", File.read(target)
  end

  # A hostile peer names `p` twice, once as a symlink to a directory outside the
  # destination and once as a directory with a file below it, and sends the two
  # in either order. Stock keeps the directory (`settle_repeat`), so the symlink
  # is emptied and never created: the directory is made, and nothing is written
  # outside the destination. The peer then goes away, which ends the transfer
  # wherever it stands; what is asserted is what was made before that.
  class HostileNameSender
    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entries : Array(OpenRsyncCrystalCore::FileEntry),
                   @options : OpenRsyncCrystalCore::FileList::Options)
    end

    def run : Nil
      @wire.read_int
      OpenRsyncCrystalCore::FileList.new(@entries).write(@wire, @options)
      @wire.write_int(0)
      @wire.flush
    end
  end

  def test_a_hostile_symlink_and_directory_of_one_name_write_nothing_outside
    [:link_first, :dir_first].each do |order|
      root = File.join(Dir.tempdir, "openrsync-fix-#{Random::Secure.hex(6)}")
      outside = File.join(root, "outside")
      dest = File.join(root, "dest")
      Dir.mkdir_p(outside)
      Dir.mkdir_p(dest)

      link = OpenRsyncCrystalCore::FileEntry.new("p", mode: 0o120777_u32, link: outside)
      dir = OpenRsyncCrystalCore::FileEntry.new("p", size: 40_i64,
        mtime: 1_600_000_000_u32, mode: 0o040755_u32)
      file = OpenRsyncCrystalCore::FileEntry.new("p/f", size: 4_i64,
        mtime: 1_600_000_000_u32, mode: 0o100644_u32)
      named = order == :link_first ? [link, dir] : [dir, link]

      options = OpenRsyncCrystalCore::Options.new(recursive: true, preserve_links: true,
        preserve_times: true, preserve_perms: true)
      seed = 0x1234_5678
      ours_in, peer_out = IO.pipe
      peer_in, ours_out = IO.pipe
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)))
      session.negotiate(27, seed)
      receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: nil)
      peer = HostileNameSender.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer_in, peer_out)),
        named + [file], options.flist_options)

      spawn do
        peer.run
      rescue
        # The receiver's end is what the spec asserts on.
      ensure
        peer_out.close rescue nil
      end

      begin
        receiver.run
      rescue OpenRsyncCrystalCore::Error | IO::Error
        # The peer left the stream before the transfer could finish.
      end

      assert File.directory?(File.join(dest, "p")), "the directory is made, #{order}"
      refute File.symlink?(File.join(dest, "p")), "the symlink is not made, #{order}"
      assert_empty Dir.children(outside), "nothing is written outside the destination, #{order}"
      FileUtils.rm_rf(root)
    end
  end

  # A deletion the filesystem refuses is a warning, not the end of the run:
  # the entries after it still go, and the report names only what went.
  def test_a_deletion_that_is_refused_carries_on
    skip "root may remove a file it does not own" if LibC.geteuid.zero?

    root = Dir.tempdir
    sink = File.join(root, "openrsync-fix-#{Random::Secure.hex(6)}")
    blocked_dir = File.join(sink, "locked")
    blocked = File.join(blocked_dir, "kept.txt")
    gone = File.join(sink, "gone.txt")
    Dir.mkdir_p(blocked_dir)
    File.write(blocked, "kept\n")
    File.write(gone, "gone\n")
    File.chmod(blocked_dir, 0o500)

    begin
      candidates = [
        OpenRsyncCrystalCore::Delete::Candidate.new("locked/kept.txt", blocked, false),
        OpenRsyncCrystalCore::Delete::Candidate.new("gone.txt", gone, false),
      ]
      report = IO::Memory.new
      # The blocked entry comes first, so anything after it only happens if the
      # refusal was carried past rather than out of the run.
      OpenRsyncCrystalCore::Delete.apply(candidates,
        OpenRsyncCrystalCore::Options.new(del: OpenRsyncCrystalCore::DeleteMode::Before), report)

      assert File.exists?(blocked)
      refute File.exists?(gone)
      assert_equal "*deleting   gone.txt\n", report.to_s
    ensure
      File.chmod(blocked_dir, 0o700)
      FileUtils.rm_rf(sink)
    end
  end

  # A dry run removes nothing but still names what a real run would have taken.
  def test_a_dry_run_reports_the_deletions_it_would_make
    sink = File.join(Dir.tempdir, "openrsync-fix-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(sink)
    stale = File.join(sink, "stale.txt")
    File.write(stale, "stale\n")

    begin
      report = IO::Memory.new
      OpenRsyncCrystalCore::Delete.apply(
        [OpenRsyncCrystalCore::Delete::Candidate.new("stale.txt", stale, false)],
        OpenRsyncCrystalCore::Options.new(del: OpenRsyncCrystalCore::DeleteMode::Before,
          dry_run: OpenRsyncCrystalCore::DryRun::Full), report)

      assert_equal "*deleting   stale.txt\n", report.to_s
      assert File.exists?(stale)
    ensure
      FileUtils.rm_rf(sink)
    end
  end

  # The size in the file list is the sender's claim about the file, and a file
  # that changed since is not that long: the writer ends it where the bytes
  # ended, short or long, and says how many there were.
  def test_a_writer_that_came_up_short_ends_where_the_bytes_ended
    with_file do |file, path|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file)
      writer.write("abc".to_slice)
      writer.finish

      assert_equal 3, writer.written
      file.flush
      assert_equal 3, File.size(path)
    end
  end

  def test_a_writer_that_overran_ends_where_the_bytes_ended
    with_file do |file, path|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file)
      writer.write("abcdef".to_slice)
      writer.finish

      assert_equal 6, writer.written
      file.flush
      assert_equal 6, File.size(path)
    end
  end

  # A run of zeros held back to be a hole counts towards the length just as
  # written bytes do.
  def test_a_trailing_hole_is_counted_towards_the_length
    with_file do |file, path|
      writer = OpenRsyncCrystalCore::SparseWriter.new(file, 4096_i64)
      writer.write("ab".to_slice)
      writer.write(Bytes.new(8192))
      writer.finish

      assert_equal 8194, writer.written
      file.flush
      assert_equal 8194, File.size(path)
    end
  end

  # A fifo has no data to send, so nothing ever asked for it and nothing ever
  # made it either: -i claimed a local change that did not happen. It is made
  # where it belongs now, and the report says so truthfully.
  def test_a_fifo_the_peer_lists_is_made
    with_sink do |sink|
      entry = OpenRsyncCrystalCore::FileEntry.new("pipe", mode: 0o010644_u32,
        mtime: 1_700_000_000_u32)
      receiver, peer = pair(sink, [entry], specials: true)
      lines = IO::Memory.new
      receiver.itemize_io = lines
      run_pair(receiver, peer)

      info = File.info?(File.join(sink, "pipe"), follow_symlinks: false)
      assert info && info.type.pipe?, "the fifo was never made"
      assert_equal 0, receiver.errors
      assert_equal "cS+++++++++ pipe\n", lines.to_s
    end
  end

  # A transfer that does not carry specials makes nothing and says so in a
  # notice. It is not an error: stock exits 0 (measured against 3.5.0).
  def test_a_fifo_the_transfer_does_not_carry_is_a_notice
    with_sink do |sink|
      entry = OpenRsyncCrystalCore::FileEntry.new("pipe", mode: 0o010644_u32,
        mtime: 1_700_000_000_u32)
      receiver, peer = pair(sink, [entry], specials: false)
      lines = IO::Memory.new
      receiver.itemize_io = lines
      run_pair(receiver, peer)

      refute File.exists?(File.join(sink, "pipe"))
      assert_equal 0, receiver.errors
      assert_equal [%(skipping non-regular file "pipe")], receiver.problems
      assert_empty lines.to_s
    end
  end

  # A device node is a `mknod()` call only a superuser may make, so a run that
  # is not root makes none and says so in a notice, as stock does (exit 0).
  def test_a_device_node_needs_root
    skip "root makes the node instead" if LibC.geteuid.zero?

    with_sink do |sink|
      entry = OpenRsyncCrystalCore::FileEntry.new("dev", mode: 0o020644_u32,
        mtime: 1_700_000_000_u32, rdev: 0x103)
      receiver, peer = pair(sink, [entry], devices: true)
      lines = IO::Memory.new
      receiver.itemize_io = lines
      run_pair(receiver, peer)

      refute File.exists?(File.join(sink, "dev"))
      assert_equal 0, receiver.errors
      assert_equal [%(skipping non-regular file "dev")], receiver.problems
      assert_empty lines.to_s
    end
  end

  # A sink named with a trailing slash used to defeat the prefix test that
  # decides whether a directory the list left out is this side's to make, so
  # the directory under it was never created and the entry inside it failed.
  def test_a_sink_with_a_trailing_slash_still_has_its_directories_made
    with_sink do |sink|
      # Below 30 the parent is listed (stock refuses a list without it).
      dir = OpenRsyncCrystalCore::FileEntry.new("sub", mode: 0o040755_u32,
        mtime: 1_700_000_000_u32)
      entry = OpenRsyncCrystalCore::FileEntry.new("sub/link", mode: 0o120777_u32,
        link: "target", mtime: 1_700_000_000_u32)
      receiver, peer = pair("#{sink}/", [dir, entry], relative: true, noimpdirs: true,
        preserve_links: true)
      run_pair(receiver, peer)

      assert File.directory?(File.join(sink, "sub"))
      assert File.symlink?(File.join(sink, "sub", "link"))
    end
  end

  private def with_file(&)
    path = File.join(Dir.tempdir, "openrsync-fix-#{Random::Secure.hex(6)}")
    File.open(path, "w", 0o600) do |file|
      yield file, path
    end
  ensure
    File.delete(path) if path && File.exists?(path)
  end

  private def with_sink(&)
    sink = File.join(Dir.tempdir, "openrsync-fix-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(sink)
    begin
      yield sink
    ensure
      FileUtils.rm_rf(sink)
    end
  end

  # One complete entry: a long name, no link, no device.
  private def write_plain(wire : OpenRsyncCrystalCore::Wire, name : String,
                          mode : UInt32 = 0o100644_u32) : Nil
    wire.write_byte(OpenRsyncCrystalCore::FileList::NAME_LONG.to_u8)
    wire.write_int(name.bytesize)
    wire.write_bytes(name.to_slice)
    wire.write_long(0_i64)
    wire.write_uint(0_u32) # mtime
    wire.write_uint(mode)
    wire.write_uint(0_u32) # uid
    wire.write_uint(0_u32) # gid
  end

  private def options_numeric : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Full)
  end

  # A regular file that shares a device and inode with its neighbour, so the
  # two are one hard-link group.
  private def linked_entry(name : String) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(name, size: 4_i64, mtime: 1_700_000_000_u32,
      mode: 0o100644_u32, device: 7_i64, inode: 11_i64)
  end

  private def pair(sink : String, entries : Array(OpenRsyncCrystalCore::FileEntry),
                   specials : Bool = false, devices : Bool = false,
                   relative : Bool = false, noimpdirs : Bool = false,
                   preserve_links : Bool = false)
    seed = 0x1234_5678
    options = OpenRsyncCrystalCore::Options.new(recursive: true,
      preserve_times: true, preserve_perms: true, specials: specials,
      devices: devices, relative: relative, noimpdirs: noimpdirs,
      preserve_links: preserve_links)
    receiver, peer_wire = ends_of(options, sink, seed)
    peer = ScriptedSender.new(peer_wire, entries, options.flist_options)
    {receiver, peer}
  end

  # Both ends of one transfer over a pair of pipes.
  private def ends_of(options : OpenRsyncCrystalCore::Options, sink : String,
                      seed : Int32)
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)))
    session.negotiate(OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL, seed)

    {OpenRsyncCrystalCore::Receiver.new(session, options, sink, sources: nil),
     OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer_in, peer_out))}
  end

  private def run_pair(receiver : OpenRsyncCrystalCore::Receiver,
                       peer : ScriptedSender) : Nil
    done = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        peer.run
      rescue error
        exception = error
      end
      done.send(exception)
    end

    receiver.run
    if error = done.receive
      raise error
    end
  end
end
