require "./spec_helper"
require "file_utils"

# Incremental recursion — `CF_INC_RECURSE`, the `i` capability letter — on the
# receiving side: the file list of a pull arrives in chunks during the transfer
# instead of in one piece before it.
#
# Everything here is hermetic. The chunk reader is driven from bytes written by
# hand, except for one golden capture: `spec/fixtures/flist/inc-recurse.hex` is
# the file-list part of a stock rsync 3.5.0 sender's stream, recorded with
#
#   rsync --server --sender -g -o -p -r -t -e.ifxC . <tree>/
#
# over a tree of `.`, `top.txt` and `sub/{a.txt,b.txt}`, whose mtimes were all
# pinned to 1_500_000_000. What it shows is the shape a chunked list has: the
# first chunk carries the command-line argument and its directories, a marker
# names the directory the next chunk belongs to, and the walk ends with
# `NDX_FLIST_EOF`. Its owner ids and names are whoever captured it, which is why
# nothing here asserts them.
class IncRecurseTest < Minitest::Test
  FIXTURES = "#{__DIR__}/fixtures/flist"

  # The options a chunked list is read with: protocol 31, times and modes kept,
  # nothing that adds a field to an entry.
  private def options(protocol : Int32 = 31,
                      preserve_uids : Bool = false,
                      preserve_gids : Bool = false,
                      hard_links : Bool = false) : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(
      preserve_uids: preserve_uids,
      preserve_gids: preserve_gids,
      preserve_links: true,
      hard_links: hard_links,
      protocol: protocol,
      safe_flist: protocol >= 31,
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Full,
    )
  end

  # A chunk reader over the bytes a fake peer wrote.
  private def reader_for(wire : Wire, protocol : Int32 = 31,
                         max_entries : Int32 = OpenRsyncCrystalCore::FileChunks::MAX_ENTRIES,
                         max_name_bytes : Int32 = OpenRsyncCrystalCore::FileChunks::MAX_NAME_BYTES) : OpenRsyncCrystalCore::FileChunks
    OpenRsyncCrystalCore::FileChunks.new(options(protocol), max_entries, max_name_bytes)
  end

  # One entry as a sending peer writes it at protocol 31: the long-name flag,
  # the name, and then the fields nothing abbreviated. The flag word is a lone
  # byte because none of its high bits are set.
  private def write_file_entry(wire : Wire, name : String, size : Int64 = 4_i64,
                               mtime : UInt32 = 1_600_000_000_u32,
                               mode : UInt32 = 0o100644_u32,
                               flag : UInt32 = 0_u32) : Nil
    word = OpenRsyncCrystalCore::FileList::NAME_LONG | flag
    if (word & 0xFF00).zero?
      wire.write_byte(word.to_u8)
    else
      wire.write_short((word | OpenRsyncCrystalCore::FileList::EXTENDED_FLAGS).to_u16!)
    end
    wire.write_varint(name.bytesize)
    wire.write_bytes(name.to_slice)
    wire.write_varlong(size, 3)
    wire.write_varlong(mtime.to_i64, 4)
    wire.write_uint(mode)
  end

  private def write_directory_entry(wire : Wire, name : String,
                                    mtime : UInt32 = 1_600_000_000_u32) : Nil
    write_file_entry(wire, name, size: 40_i64, mtime: mtime, mode: 0o040755_u32)
  end

  # The word that ends a chunk.
  private def write_end(wire : Wire) : Nil
    wire.write_byte(0_u8)
  end

  private def with_dest(&)
    dest = File.join(Dir.tempdir, "openrsync-inc-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dest)
    begin
      yield dest
    ensure
      FileUtils.rm_rf(dest)
    end
  end

  # The transfer options a receiver is built with, which are the ones the
  # list was written under.
  private def receiver_options : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true)
  end

  # A wire reading from `io`, positioned at its start.
  private def rewind(io : IO::Memory) : Wire
    io.rewind
    Wire.new(io)
  end

  # A chunk of one directory, then the marker that introduced it, so a spec
  # reads what the transfer really carries rather than only the entry bytes.
  def test_a_chunk_marker_names_the_directory_its_entries_belong_to
    io = IO::Memory.new
    peer = Wire.new(io)
    write_directory_entry(peer, ".")
    write_end(peer)
    peer.write_ndx(Wire::NDX_FLIST_OFFSET, 31)
    write_file_entry(peer, "sub/a.txt")
    write_file_entry(peer, "sub/b.txt")
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire)
    first = chunks.read_chunk(wire)

    assert_nil first.parent
    assert_equal 1, first.ndx_start
    assert_equal 1, first.count
    assert_equal 1, chunks.directories.size

    marker = wire.read_ndx(31)
    assert Wire.flist_chunk?(marker)
    assert_equal 0, Wire.flist_dir(marker)

    second = chunks.read_marked_chunk(wire, marker)
    assert_equal 0, second.parent
    # The one index between the chunks is rsync's own gap: a chunk starts one
    # past where the previous one ended, so indexes run 1, 2 then 4, 5.
    assert_equal 3, second.ndx_start
    assert_equal ["sub/a.txt", "sub/b.txt"], chunks.entries[1..].map(&.name)
    assert_equal [3, 4], chunks.entries[1..].map(&.wire_index)
  end

  # A chunk's entries are numbered in the order the *chunk is sorted into*, not
  # the order the walk found them in: both sides sort a chunk the moment it is
  # complete, which is what makes an index mean the same thing on both ends.
  def test_a_chunks_entries_are_numbered_in_sorted_order
    io = IO::Memory.new
    peer = Wire.new(io)
    write_file_entry(peer, "z.txt")
    write_file_entry(peer, "a.txt")
    write_file_entry(peer, "m.txt")
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire)
    chunks.read_chunk(wire)

    assert_equal ["a.txt", "m.txt", "z.txt"], chunks.entries.map(&.name)
    assert_equal [1, 2, 3], chunks.entries.map(&.wire_index)
    assert_equal "m.txt", chunks.entry_at(2).try(&.name)
    assert_nil chunks.entry_at(0)
    assert_nil chunks.entry_at(4)
    assert_equal 3, chunks.last_index
  end

  # The golden capture: two chunks of a real stock sender, its owner names
  # inline, and the marker that says the walk is over.
  def test_the_captured_two_chunk_stream_decodes
    bytes = File.read("#{FIXTURES}/inc-recurse.hex").strip.hexbytes
    wire = Wire.new(IO::Memory.new(bytes))
    # The capture was taken with `-o -g`, so every entry carries its owners'
    # names inline; a transfer that did not preserve them would refuse the
    # stream rather than read past a name it has no use for.
    chunks = OpenRsyncCrystalCore::FileChunks.new(
      options(preserve_uids: true, preserve_gids: true))

    first = chunks.read_chunk(wire)
    assert_nil first.parent
    assert_equal 1, first.ndx_start
    assert_equal 3, first.count
    assert_equal [".", "top.txt", "sub"], chunks.entries.map(&.name)
    assert chunks.entries[0].directory?
    assert chunks.entries[1].regular?
    assert_equal 4_i64, chunks.entries[1].size
    assert_equal 0o100644_u32, chunks.entries[1].mode
    assert_equal [1, 2, 3], chunks.entries.map(&.wire_index)
    assert_equal [".", "sub"], chunks.directories.map(&.name)

    marker = wire.read_ndx(31)
    assert_equal Wire::NDX_FLIST_OFFSET - 1, marker

    second = chunks.read_marked_chunk(wire, marker)
    assert_equal 1, second.parent
    assert_equal 5, second.ndx_start
    assert_equal ["sub/a.txt", "sub/b.txt"], chunks.entries[3..].map(&.name)
    assert_equal [5, 6], chunks.entries[3..].map(&.wire_index)
    assert_equal 2_i64, chunks.entry_at(5).try(&.size)
    assert_equal 3_i64, chunks.entry_at(6).try(&.size)

    assert_equal Wire::NDX_FLIST_EOF, wire.read_ndx(31)
    chunks.eof!
    assert chunks.eof?
    assert_equal 2, chunks.chunks.size
    refute chunks.entry_at(4) # the gap between the two chunks
  end

  # The first chunk of a real pull is the command-line argument and the
  # directories below it, so the one-entry case — an rsync reads one more
  # message when the first chunk holds a single entry — is what a single file
  # or a single empty directory arrives as.
  def test_a_single_entry_first_chunk_reads_one_more_message
    io = IO::Memory.new
    peer = Wire.new(io)
    write_file_entry(peer, "hello.txt")
    write_end(peer)
    peer.write_ndx(Wire::NDX_FLIST_EOF, 31)

    wire = rewind(io)
    chunks = reader_for(wire)
    chunks.read_chunk(wire)
    assert_equal 1, chunks.entries.size
    assert_nil chunks.read_extra(wire)
    assert chunks.eof?
  end

  # A chunk has no id lists, so the owner of an entry travels as a name right
  # after the id. Bits 10 and 11 are what say so, and they mean something else
  # below protocol 30.
  def test_an_owner_name_follows_its_id_and_resolves_locally
    io = IO::Memory.new
    peer = Wire.new(io)
    wire_options = options(preserve_uids: true, preserve_gids: true)
    flag = OpenRsyncCrystalCore::FileList::NAME_LONG |
           OpenRsyncCrystalCore::FileList::USER_NAME_FOLLOWS |
           OpenRsyncCrystalCore::FileList::GROUP_NAME_FOLLOWS
    peer.write_short((flag | OpenRsyncCrystalCore::FileList::EXTENDED_FLAGS).to_u16!)
    peer.write_varint("root.txt".bytesize)
    peer.write_bytes("root.txt".to_slice)
    peer.write_varlong(4_i64, 3)
    peer.write_varlong(1_600_000_000_i64, 4)
    peer.write_uint(0o100644_u32)
    # uid 0 by a name this host knows, then gid 4242 by one it does not.
    peer.write_varint(0)
    peer.write_byte(4_u8)
    peer.write_bytes("root".to_slice)
    peer.write_varint(4242)
    peer.write_byte(13_u8)
    peer.write_bytes("nosuchgroup-x".to_slice)
    write_end(peer)

    wire = rewind(io)
    chunks = OpenRsyncCrystalCore::FileChunks.new(wire_options)
    chunks.read_chunk(wire)

    entry = chunks.entries.first
    assert_equal "root.txt", entry.name
    assert_equal 0_u32, entry.uid
    # A name this host does not know leaves the number the peer sent.
    assert_equal 4242_u32, entry.gid
  end

  # Below protocol 30 those two bits abbreviate a device number instead, so a
  # reader that merged the constants would read a name's first byte as one.
  def test_the_owner_name_bits_are_not_read_below_protocol_30
    assert_equal 0x0400_u32, OpenRsyncCrystalCore::FileList::DEV_SAME
    assert_equal 0x0400_u32, OpenRsyncCrystalCore::FileList::USER_NAME_FOLLOWS
    assert_equal 0x0800_u32, OpenRsyncCrystalCore::FileList::RDEV_MINOR_8
    assert_equal 0x0800_u32, OpenRsyncCrystalCore::FileList::GROUP_NAME_FOLLOWS
  end

  # A name that follows an owner this side does not read would leave its bytes
  # in the stream, so it is refused where it is seen.
  def test_an_owner_name_for_an_owner_this_side_does_not_read_is_refused
    io = IO::Memory.new
    peer = Wire.new(io)
    flag = OpenRsyncCrystalCore::FileList::NAME_LONG |
           OpenRsyncCrystalCore::FileList::USER_NAME_FOLLOWS
    peer.write_short((flag | OpenRsyncCrystalCore::FileList::EXTENDED_FLAGS).to_u16!)
    peer.write_varint(5)
    peer.write_bytes("a.txt".to_slice)
    peer.write_varlong(4_i64, 3)
    peer.write_varlong(1_600_000_000_i64, 4)
    peer.write_uint(0o100644_u32)
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { chunks.read_chunk(wire) }
    assert_match(/uid name follows a uid this side does not read/, error.message)
  end

  # A marker naming a directory this side has not read is a peer pointing into
  # a list that does not exist, which is how a chunk could claim a directory
  # the sending walk never described.
  def test_a_chunk_for_an_unread_directory_is_refused
    io = IO::Memory.new
    peer = Wire.new(io)
    write_directory_entry(peer, ".")
    write_end(peer)
    peer.write_ndx(Wire::NDX_FLIST_OFFSET - 7, 31)
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire)
    chunks.read_chunk(wire)
    marker = wire.read_ndx(31)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      chunks.read_marked_chunk(wire, marker)
    end
    assert_match(/names directory 7, but this side has read 1/, error.message)
  end

  # One chunk per directory: a second chunk for the same directory is a peer
  # rewriting a list this side already read.
  def test_a_second_chunk_for_the_same_directory_is_refused
    io = IO::Memory.new
    peer = Wire.new(io)
    write_directory_entry(peer, ".")
    write_end(peer)
    2.times do
      peer.write_ndx(Wire::NDX_FLIST_OFFSET, 31)
      write_file_entry(peer, "sub/a.txt")
      write_end(peer)
    end

    wire = rewind(io)
    chunks = reader_for(wire)
    chunks.read_chunk(wire)
    chunks.read_marked_chunk(wire, wire.read_ndx(31))
    marker = wire.read_ndx(31)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      chunks.read_marked_chunk(wire, marker)
    end
    assert_match(/second file-list chunk for directory 0/, error.message)
  end

  # Anything between the known markers and the chunk base is not a chunk at all,
  # so a peer that invents an index there is refused rather than guessed at.
  def test_an_index_that_is_not_a_chunk_marker_is_refused
    io = IO::Memory.new
    peer = Wire.new(io)
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      chunks.read_marked_chunk(wire, -5)
    end
    assert_match(/-5 where a file-list chunk was expected/, error.message)
  end

  # The ceilings are the whole transfer's, not one chunk's: a walk that keeps
  # sending chunks has to be bounded somewhere.
  def test_the_entries_of_every_chunk_together_are_bounded
    io = IO::Memory.new
    peer = Wire.new(io)
    write_file_entry(peer, "a.txt")
    write_file_entry(peer, "b.txt")
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire, max_entries: 1)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { chunks.read_chunk(wire) }
    assert_match(/2 entries is more than the 1/, error.message)
  end

  def test_the_pathnames_of_every_chunk_together_are_bounded
    io = IO::Memory.new
    peer = Wire.new(io)
    write_file_entry(peer, "aaaaaaaa.txt")
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire, max_name_bytes: 4)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { chunks.read_chunk(wire) }
    assert_match(/12 bytes of pathnames is more than the 4/, error.message)
  end

  def test_a_duplicate_pathname_across_chunks_is_refused
    io = IO::Memory.new
    peer = Wire.new(io)
    write_file_entry(peer, "a.txt")
    write_end(peer)
    write_file_entry(peer, "a.txt")
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire)
    chunks.read_chunk(wire)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { chunks.read_chunk(wire) }
    assert_match(/duplicate pathname a\.txt/, error.message)
  end

  # A follower whose leader is in the same chunk is nothing but the reference:
  # everything else is the leader's, already read.
  def test_a_follower_in_the_same_chunk_is_abbreviated
    io = IO::Memory.new
    peer = Wire.new(io)
    write_file_entry(peer, "a.txt", size: 9_i64)
    peer.write_short((OpenRsyncCrystalCore::FileList::NAME_LONG |
                      OpenRsyncCrystalCore::FileList::HARDLINKED |
                      OpenRsyncCrystalCore::FileList::EXTENDED_FLAGS).to_u16!)
    peer.write_varint("b.txt".bytesize)
    peer.write_bytes("b.txt".to_slice)
    peer.write_varint(1) # the leader's index
    write_end(peer)

    wire = rewind(io)
    chunks = OpenRsyncCrystalCore::FileChunks.new(options(hard_links: true))
    chunks.read_chunk(wire)

    follower = chunks.entries.last
    assert_equal "b.txt", follower.name
    assert_equal 9_i64, follower.size
    assert follower.hard_linked?
    assert_equal "a.txt", follower.hard_link_leader
  end

  # A follower whose leader arrived in an *earlier* chunk carries its own
  # fields: the chunk the leader lives in may already be retired, so there is
  # nothing left here to copy from. That is rsync's `first_hlink_ndx <
  # first_ndx`, and it is the one place a hard-link reference is not
  # abbreviated.
  def test_a_follower_of_an_earlier_chunk_carries_all_of_its_fields
    io = IO::Memory.new
    peer = Wire.new(io)
    write_directory_entry(peer, ".")
    write_file_entry(peer, "a.txt", size: 9_i64)
    write_end(peer)
    peer.write_ndx(Wire::NDX_FLIST_OFFSET, 31)
    peer.write_short((OpenRsyncCrystalCore::FileList::NAME_LONG |
                      OpenRsyncCrystalCore::FileList::HARDLINKED |
                      OpenRsyncCrystalCore::FileList::EXTENDED_FLAGS).to_u16!)
    peer.write_varint("later.txt".bytesize)
    peer.write_bytes("later.txt".to_slice)
    peer.write_varint(2) # the leader, "a.txt", in the chunk before this one
    peer.write_varlong(9_i64, 3)
    peer.write_varlong(1_600_000_001_i64, 4)
    peer.write_uint(0o100600_u32)
    write_end(peer)

    wire = rewind(io)
    chunks = OpenRsyncCrystalCore::FileChunks.new(options(hard_links: true))
    chunks.read_chunk(wire)
    chunks.read_marked_chunk(wire, wire.read_ndx(31))

    follower = chunks.entries.last
    assert_equal "later.txt", follower.name
    assert_equal 0o100600_u32, follower.mode
    assert_equal 1_600_000_001_u32, follower.mtime
    assert follower.hard_linked?
    assert_equal "a.txt", follower.hard_link_leader
  end

  # A chunked list carries no id lists at all, so nothing follows the word that
  # ends a chunk.
  def test_no_identifier_lists_follow_a_chunk
    io = IO::Memory.new
    peer = Wire.new(io)
    write_file_entry(peer, "a.txt")
    write_end(peer)
    peer.write_int(0) # what a single list's I/O error count would be

    wire = rewind(io)
    chunks = OpenRsyncCrystalCore::FileChunks.new(options)
    chunks.read_chunk(wire)

    # The four bytes are still there: the chunk stopped at its own marker.
    assert_equal 4, io.size - io.pos
  end

  # A session that never asked for a chunked list never reads one: a marker
  # arriving in its answer stream is a peer writing a list this side has no
  # room for, and it is refused where it appears rather than read as an index.
  def test_a_receiver_will_not_read_a_chunk_it_never_asked_for
    with_dest do |dest|
      ours_in, peer_out = IO.pipe
      peer_in, ours_out = IO.pipe
      session = OpenRsyncCrystalCore::Session.new(
        Wire.new(SpecDuplex.new(ours_in, ours_out)), local_version: 31)
      session.negotiate(31, 0x1234_5678)
      session.negotiate_flags(OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST)
      session.seed = 0x1234_5678

      list = OpenRsyncCrystalCore::FileList.new([
        OpenRsyncCrystalCore::FileEntry.new("a.txt", size: 4_i64,
          mtime: 1_600_000_000_u32, mode: 0o100644_u32),
      ])
      peer_wire = Wire.new(peer_out)
      peer = spawn do
        list.write(peer_wire, options(31))
        # The marker a chunked transfer would use, in a transfer that is not
        # one. It arrives where an answer should be.
        peer_wire.write_ndx(Wire::NDX_FLIST_OFFSET, 31)
        peer_wire.flush
        sleep 1.second
      rescue
        # The receiver hung up, which is the point.
      end

      receiver = OpenRsyncCrystalCore::Receiver.new(session, receiver_options, dest)
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { receiver.run }
      assert_match(/peer sent file-list chunk 0, which only a chunked transfer carries/, error.message)
      peer_out.close
      peer_in.close
      Fiber.yield
      peer
    end
  rescue IO::Error
    # Pipe teardown races are not what this asserts.
  end

  # The `-e` letters: `i` asks for a chunked list, so it travels only when this
  # side wants one, in whichever direction.
  def test_the_capability_string_asks_for_a_chunked_list_on_request
    assert_equal "e.ifxC", OpenRsyncCrystalCore::Session.capability_string(30, inc_recurse: true)
    assert_equal "e.ifxCv", OpenRsyncCrystalCore::Session.capability_string(30, negotiate: true, inc_recurse: true)
    # Without the request the letters are exactly what they were.
    assert_equal "e.fxC", OpenRsyncCrystalCore::Session.capability_string(30)
    assert_nil OpenRsyncCrystalCore::Session.capability_string(29, inc_recurse: true)
  end

  # The flag is honoured only by a receive that asked for it: every other
  # session still refuses it rather than misreading a list that is not there.
  def test_a_session_refuses_the_flag_it_did_not_ask_for
    session = OpenRsyncCrystalCore::Session.new(Wire.new(IO::Memory.new), local_version: 31)
    session.negotiate(31)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      session.negotiate_flags(OpenRsyncCrystalCore::CompatFlags::INC_RECURSE)
    end
    assert_match(/compatibility flags 0x1/, error.message)
    refute session.inc_recurse?
  end

  def test_a_session_that_asked_honours_the_flag
    session = OpenRsyncCrystalCore::Session.new(Wire.new(IO::Memory.new),
      local_version: 31, inc_recurse_requested: true)
    session.negotiate(31)
    refute session.inc_recurse?
    session.negotiate_flags(OpenRsyncCrystalCore::CompatFlags::INC_RECURSE)
    assert session.inc_recurse?
  end

  def test_the_letter_without_the_announcement_reads_one_list
    session = OpenRsyncCrystalCore::Session.new(Wire.new(IO::Memory.new),
      local_version: 31, inc_recurse_requested: true)
    session.negotiate(31)
    session.negotiate_flags(OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST)
    refute session.inc_recurse?
  end

  def test_a_chunked_list_needs_protocol_30
    error = assert_raises(ArgumentError) do
      OpenRsyncCrystalCore::Session.new(Wire.new(IO::Memory.new),
        local_version: 27, inc_recurse_requested: true)
    end
    assert_match(/needs protocol 30 or higher/, error.message)
  end

  # Either direction asks, and only when the caller says so: the peer's answer
  # is a whole different list layout, which the session has to be built for too.
  def test_the_command_line_asks_for_a_chunked_list_in_both_directions
    options = OpenRsyncCrystalCore::Options.new(recursive: true)
    assert_includes OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["host/"], protocol: 31, inc_recurse: true), "-e.ifxCv"
    refute_includes OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["host/"], protocol: 31), "-e.ifxC"
    # A push asks its receiving peer whether it can read chunks, and writes
    # them when it says it can.
    assert_includes OpenRsyncCrystalCore::ServerArgs.build(options, :sender,
      sink: "dest/", protocol: 31, inc_recurse: true), "-e.ifxCv"
    refute_includes OpenRsyncCrystalCore::ServerArgs.build(options, :sender,
      sink: "dest/", protocol: 31), "-e.ifxC"
    # Below protocol 30 there is no letter to send at all.
    refute_includes OpenRsyncCrystalCore::ServerArgs.build(options, :sender,
      sink: "dest/", protocol: 29, inc_recurse: true), "-e.ifxC"
  end

  # rsync's own `set_allow_inc_recurse()` (`compat.c:162`), which is asymmetric:
  # `-r` and `--use-qsort` narrow both roles, and the delete timings, `-m` and
  # `--delay-updates` narrow a *receiving* side only, so a push keeps the letter
  # under them and reads the peer's answer instead. `-A` is not one of these
  # rules: a chunked list carries an ACL's ids by name inline, which both sides
  # here write and read (`Acls`), exactly as stock rsync does.
  #
  # Every row below was measured against stock rsync 3.5.0 as well, in both
  # directions and at protocols 27, 30 and 31: see
  # `spec/interop_inc_spec.cr` for the runs, which read the letter off the remote
  # command line and the peer's answer off its own report.
  def test_the_options_that_disarm_a_chunked_list
    sender = OpenRsyncCrystalCore::TransferRole::Sender
    receiver = OpenRsyncCrystalCore::TransferRole::Receiver

    recursive = OpenRsyncCrystalCore::Options.new(recursive: true)
    assert recursive.inc_recurse?(31, receiver)
    assert recursive.inc_recurse?(31, sender)
    refute OpenRsyncCrystalCore::Options.new.inc_recurse?(31, receiver)
    refute recursive.inc_recurse?(29, receiver)
    refute recursive.inc_recurse?(29, sender)

    # The two timings that fit a list arriving mid-transfer, in both roles.
    during = OpenRsyncCrystalCore::Options.new(recursive: true,
      del: OpenRsyncCrystalCore::DeleteMode::During)
    assert during.inc_recurse?(31, receiver)
    delay = OpenRsyncCrystalCore::Options.new(recursive: true,
      del: OpenRsyncCrystalCore::DeleteMode::Delay)
    assert delay.inc_recurse?(31, receiver)

    # `--delete-before` and `--delete-after` narrow a pull and leave a push
    # alone: the sink is the receiving side's, so only it cannot take a list
    # that arrives while it works.
    [OpenRsyncCrystalCore::DeleteMode::Before,
     OpenRsyncCrystalCore::DeleteMode::After].each do |mode|
      disarmed = OpenRsyncCrystalCore::Options.new(recursive: true, del: mode)
      refute disarmed.inc_recurse?(31, receiver), "#{mode} cannot have a chunked pull"
      assert disarmed.inc_recurse?(31, sender), "a push keeps the letter under #{mode}"
      # And the command line is where that shows: for a pull, no `i` means the
      # peer never announces the flag, so neither side is ever in the disarmed
      # state.
      refute OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(disarmed, 31, receiver)
      assert OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(disarmed, 31, sender)
    end

    # A bare `--delete` is settled by the protocol: `delete_before` below 30,
    # `delete_during` from 30 (`compat.c:683`). So the same command line narrows
    # a chunked list at 27 and leaves it alone at 30 and 31 — and it only ever
    # narrows a receiving side.
    bare = OpenRsyncCrystalCore::Options.new(recursive: true,
      del: OpenRsyncCrystalCore::DeleteMode::Unspecified)
    refute bare.inc_recurse?(29, receiver)
    refute bare.inc_recurse?(27, receiver)
    assert bare.inc_recurse?(30, receiver)
    assert bare.inc_recurse?(31, receiver)
    assert bare.inc_recurse?(30, sender)

    # `--delete-excluded` on its own is a bare `--delete` to rsync's parser
    # (`options.c:2334`), so it follows the same rule.
    excluded = OpenRsyncCrystalCore::Options.new(recursive: true, del_excl: true)
    refute excluded.inc_recurse?(29, receiver)
    assert excluded.inc_recurse?(31, receiver)
    assert excluded.inc_recurse?(31, sender)

    # `-m` and `--delay-updates` are the same shape: the receiving side prunes
    # and stages, so a pull loses the letter and a push keeps it.
    pruning = OpenRsyncCrystalCore::Options.new(recursive: true, prune_empty: true)
    refute pruning.inc_recurse?(31, receiver)
    assert pruning.inc_recurse?(31, sender)
    delayed = OpenRsyncCrystalCore::Options.new(recursive: true, delay_updates: true)
    refute delayed.inc_recurse?(31, receiver)
    assert delayed.inc_recurse?(31, sender)

    # `--use-qsort` is the other both-role narrowing, because it decides how the
    # list is built, not where its entries land.
    qsort = OpenRsyncCrystalCore::Options.new(recursive: true, use_qsort: true)
    refute qsort.inc_recurse?(31, receiver)
    refute qsort.inc_recurse?(31, sender)

    # `-A` keeps the letter: the ACL block's named entries travel by name, so
    # nothing about the chunked form is refused.
    acls = OpenRsyncCrystalCore::Options.new(recursive: true, acls: true)
    assert acls.inc_recurse?(31, receiver)
    assert OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(acls, 31, receiver)
    assert OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(recursive, 31, receiver)
  end

  # `--list-only` is not in the reference's predicate at all — a stock pull that
  # lists is chunked, measured at 30 and 31 — but this port reads a listing as
  # one list (`Receiver#run_listing`), so it withholds the letter in both roles
  # rather than misread a chunked stream. The names printed are the same either
  # way, and `spec/interop_inc_spec.cr` runs the case.
  def test_a_listing_asks_for_one_list_on_purpose
    listing = OpenRsyncCrystalCore::Options.new(recursive: true, list_only: true)
    refute listing.inc_recurse?(31, OpenRsyncCrystalCore::TransferRole::Receiver)
    refute listing.inc_recurse?(31, OpenRsyncCrystalCore::TransferRole::Sender)
    refute OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(listing, 31,
      OpenRsyncCrystalCore::TransferRole::Receiver)
  end
end
