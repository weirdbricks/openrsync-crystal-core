require "./spec_helper"

# The writing half of incremental recursion, on its own: what a chunk puts on
# the wire, how the one index space every chunk shares is laid out, and what
# the directory list a marker indexes holds.
#
# Nothing here talks to a peer. Every chunk is read back with the receiving
# side's own reader (`FileChunks`), so a disagreement between the two halves
# shows up as a failure in this file rather than as a mysterious tree
# difference in the interop suite.
class FlistWriterTest < Minitest::Test
  PROTOCOL = 31

  # The owner every entry of this file has, read from the system so the
  # inline-owner case is about the bytes rather than about who runs the suite.
  USER = System::User.find_by(id: "1000") || System::User.find_by(id: "0") ||
         raise "this suite needs a user to own the entries it writes"
  UID = USER.id.to_u32

  # What a chunk is written with. `numeric_ids` is off by default, which is the
  # mode that carries owner names; `--numeric-ids` turns them off.
  private def write_options(preserve_uids : Bool = false,
                            preserve_gids : Bool = false,
                            hard_links : Bool = false,
                            numeric_ids : OpenRsyncCrystalCore::NidsMode = OpenRsyncCrystalCore::NidsMode::Off,
                            protocol : Int32 = PROTOCOL) : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(
      preserve_uids: preserve_uids,
      preserve_gids: preserve_gids,
      preserve_links: true,
      hard_links: hard_links,
      protocol: protocol,
      safe_flist: protocol >= 31,
      numeric_ids: numeric_ids,
    )
  end

  # What a chunk is read back with, which has to agree with what it was written
  # with or a field ends up in the wrong place.
  private def read_options(preserve_uids : Bool = false,
                           preserve_gids : Bool = false,
                           hard_links : Bool = false,
                           protocol : Int32 = PROTOCOL) : OpenRsyncCrystalCore::FileList::Options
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

  # One entry of a tree, as the walk would describe it. The local path is only
  # ever a label here: nothing in this file opens a file.
  private def node(name : String, size : Int64 = 4_i64,
                   mode : UInt32 = 0o100644_u32) : OpenRsyncCrystalCore::LocalTree::Node
    OpenRsyncCrystalCore::LocalTree::Node.new(
      OpenRsyncCrystalCore::FileEntry.new(name, size: size,
        mtime: 1_600_000_000_u32, mode: mode, uid: UID, gid: UID),
      "/nowhere/#{name}")
  end

  private def directory(name : String) : OpenRsyncCrystalCore::LocalTree::Node
    node(name, size: 40_i64, mode: 0o040755_u32)
  end

  # A node that is a member of a hard-link group.
  private def linked(name : String, size : Int64 = 4_i64) : OpenRsyncCrystalCore::LocalTree::Node
    member = node(name, size: size)
    member.entry.device = 1_i64
    member.entry.inode = 2_i64
    member.entry.hard_linked = true
    member
  end

  private def writer_for(preserve_uids : Bool = false,
                         preserve_gids : Bool = false,
                         hard_links : Bool = false,
                         numeric_ids : OpenRsyncCrystalCore::NidsMode = OpenRsyncCrystalCore::NidsMode::Off,
                         protocol : Int32 = PROTOCOL) : {OpenRsyncCrystalCore::FlistWriter, IO::Memory}
    io = IO::Memory.new
    options = write_options(preserve_uids, preserve_gids, hard_links,
      numeric_ids, protocol)
    {OpenRsyncCrystalCore::FlistWriter.new(Wire.new(io), options, protocol), io}
  end

  # The whole stream as the receiving side reads it: the first chunk, then
  # every index after it — chunk markers and `NDX_FLIST_EOF` both arrive in
  # that one index space.
  private def read_walk(io : IO::Memory, preserve_uids : Bool = false,
                        preserve_gids : Bool = false, hard_links : Bool = false,
                        protocol : Int32 = PROTOCOL) : OpenRsyncCrystalCore::FileChunks
    io.rewind
    wire = Wire.new(io)
    chunks = OpenRsyncCrystalCore::FileChunks.new(
      read_options(preserve_uids, preserve_gids, hard_links, protocol),
      OpenRsyncCrystalCore::FileChunks::MAX_ENTRIES,
      OpenRsyncCrystalCore::FileChunks::MAX_NAME_BYTES)
    chunks.read_chunk(wire)
    loop do
      index = wire.read_ndx(protocol)
      if index == Wire::NDX_FLIST_EOF
        chunks.eof!
        break
      end
      unless Wire.flist_chunk?(index)
        raise "unexpected index #{index} after #{chunks.chunks.size} chunks"
      end

      chunks.read_marked_chunk(wire, index)
    end
    chunks
  end

  # A wire positioned at the start of a stream a spec wrote.
  private def rewind(io : IO::Memory) : OpenRsyncCrystalCore::Wire
    io.rewind
    Wire.new(io)
  end

  # The first chunk starts at one and the next one starts two past its end: the
  # index in between is the gap that names a chunk's parent directory.
  def test_the_index_space_starts_at_one_and_skips_one_between_chunks
    writer, io = writer_for
    first = writer.write([node("a.txt"), node("b.txt"), directory("sub")], nil)
    assert_equal 1, first.ndx_start
    assert_equal 3, first.size
    assert_equal 3, first.last_index
    assert_equal [1, 2, 3], first.nodes.map(&.entry.wire_index)
    # 4 is the gap: the parent slot of the chunk that carries "sub"s contents.
    assert_equal 5, writer.next_ndx_start

    sub = writer.directories[0]
    assert_equal "sub", sub.entry.name
    second = writer.write([node("sub/c.txt")], sub)
    assert_equal 5, second.ndx_start
    assert_equal 5, second.nodes[0].entry.wire_index
    writer.eof!

    chunks = read_walk(io)
    assert_equal [1, 5], chunks.chunks.map(&.ndx_start)
    assert_equal %w[a.txt b.txt sub sub/c.txt], chunks.entries.map(&.name)
  end

  # A chunk's entries are numbered in the order they *sort*, not the order the
  # walk found them in: both sides sort a chunk the moment it is complete.
  def test_a_chunks_entries_are_numbered_in_sorted_order
    writer, io = writer_for
    writer.write([node("b.txt"), node("a.txt"), node("c.txt")], nil)
    writer.eof!

    chunks = read_walk(io)
    assert_equal %w[a.txt b.txt c.txt], chunks.entries.map(&.name)
    assert_equal [1, 2, 3], chunks.entries.map(&.wire_index)
  end

  # The marker that introduces a chunk names the directory it belongs to, by
  # its position in the directory list the chunks built together.
  def test_every_chunk_after_the_first_is_introduced_by_its_directory
    writer, io = writer_for
    writer.write([directory("."), directory("a"), directory("b")], nil)
    assert_equal %w[. a b], writer.directories.map(&.entry.name)
    assert_nil writer.chunks[0].dir_ndx

    a = writer.directories[1]
    b = writer.directories[2]
    writer.write([node("a/x.txt")], a)
    writer.write([node("b/y.txt")], b)
    writer.eof!
    assert_equal [nil, 1, 2], writer.chunks.map(&.dir_ndx)

    chunks = read_walk(io)
    assert_equal [nil, 1, 2], chunks.chunks.map(&.parent)
    assert_equal %w[. a b a/x.txt b/y.txt], chunks.entries.map(&.name)
  end

  # The end of the walk is said once, wherever an index would have been.
  def test_the_walk_ends_with_one_eof_marker
    writer, io = writer_for
    writer.write([node("a.txt")], nil)
    refute writer.eof?
    writer.eof!
    assert writer.eof?

    chunks = read_walk(io)
    assert chunks.eof?
    assert_equal 1, chunks.chunks.size
  end

  # A request names an entry by its wire index, and the index one below a
  # chunk's start names the directory the chunk's contents came from — the one
  # entry a chunk does not hold itself.
  def test_a_request_names_an_entry_or_the_chunk_s_parent
    writer, _ = writer_for
    dot = directory(".")
    writer.write([dot, directory("top")], dot)
    top = writer.directories[1]
    writer.write([node("top/a.txt"), node("top/b.txt")], top)

    assert_equal "top/a.txt", writer.node_at(4).try(&.entry.name)
    assert_equal "top/b.txt", writer.node_at(5).try(&.entry.name)
    # 3 is the gap: the parent of the second chunk.
    assert_equal "top", writer.node_at(3).try(&.entry.name)
    assert_nil writer.node_at(6)
    assert_nil writer.node_at(-1)
    # The first chunk's parent slot is index 0, and it holds the "." argument.
    assert_equal ".", writer.node_at(0).try(&.entry.name)
  end

  # A walk that began somewhere other than a dot directory has no parent slot
  # to offer: the first chunk's parent is nothing, and index zero names
  # nothing.
  def test_the_first_chunk_has_no_parent_when_the_walk_did_not_begin_at_one
    writer, _ = writer_for
    writer.write([directory("src")], nil)
    writer.write([node("src/a.txt")], writer.directories[0])

    assert_nil writer.node_at(0)
    assert_equal "src", writer.node_at(1).try(&.entry.name)
    # 2 is the second chunk's parent slot, which is the directory it came from.
    assert_equal "src", writer.node_at(2).try(&.entry.name)
    assert_equal "src/a.txt", writer.node_at(3).try(&.entry.name)
  end

  # An owner travels inline — a byte of length and the name after the id —
  # because no id list follows a chunk to look it up in. The bytes carry the
  # name this host gives the id, and the flag bits say they are there.
  def test_an_owner_name_travels_inline
    writer, io = writer_for(preserve_uids: true, preserve_gids: true)
    writer.write([node("a.txt")], nil)
    writer.eof!

    assert_includes String.new(io.to_slice), USER.username
    flag = OpenRsyncCrystalCore::FileList.read_flag(rewind(io),
      write_options(preserve_uids: true, preserve_gids: true))
    names = OpenRsyncCrystalCore::FileList::USER_NAME_FOLLOWS |
            OpenRsyncCrystalCore::FileList::GROUP_NAME_FOLLOWS
    assert_equal names, flag & names

    chunks = read_walk(io, preserve_uids: true, preserve_gids: true)
    assert_equal UID, chunks.entries.first.uid
    assert_equal UID, chunks.entries.first.gid
  end

  # With `--numeric-ids` no name travels: the numbers are the contract between
  # the two sides, exactly as they are for a list with no id lists.
  def test_numeric_ids_carry_no_owner_name
    writer, io = writer_for(preserve_uids: true,
      numeric_ids: OpenRsyncCrystalCore::NidsMode::Full)
    writer.write([node("a.txt")], nil)
    writer.eof!

    flag = OpenRsyncCrystalCore::FileList.read_flag(rewind(io),
      write_options(preserve_uids: true,
        numeric_ids: OpenRsyncCrystalCore::NidsMode::Full))
    assert_equal 0_u32, flag & OpenRsyncCrystalCore::FileList::USER_NAME_FOLLOWS

    chunks = read_walk(io, preserve_uids: true)
    assert_equal UID, chunks.entries.first.uid
  end

  # A hard-link reference is numbered by where a group's first entry *arrived*,
  # not by where it sorts: the writer numbers the group as it writes, and the
  # receiving side keeps that order beside the sorted one for exactly this
  # lookup.
  def test_a_hard_link_reference_names_the_entry_that_arrived_first
    writer, io = writer_for(hard_links: true)
    # The walk found z.txt first, so it is the group's first entry even though
    # a.txt sorts before it.
    writer.write([linked("z.txt"), linked("a.txt")], nil)
    writer.eof!

    chunks = read_walk(io, hard_links: true)
    assert_equal %w[a.txt z.txt], chunks.entries.map(&.name)
    # The group's first entry took the chunk's first index because it arrived
    # first, so that index is where the reference points.
    assert_equal "z.txt", chunks.leader_at(1).try(&.name)
    follower = chunks.entries.find!(&.name.==("a.txt"))
    assert follower.hard_linked?
    assert_equal "z.txt", follower.hard_link_leader
  end

  # A follower whose leader is in an earlier chunk carries its own fields: that
  # chunk, and the leader in it, may already be retired on the receiving side.
  # The reference is written first, exactly as the abbreviated form has it.
  def test_a_follower_of_an_earlier_chunk_carries_all_of_its_fields
    writer, io = writer_for(hard_links: true)
    writer.write([directory("first"), directory("second")], nil)
    assert_equal %w[first second], writer.directories.map(&.entry.name)

    # The leading file of the group arrives first and sorts *second*, so the
    # reference can only resolve through the arrival order: a lookup in the
    # sorted space would name "first/a.txt" instead.
    writer.write([linked("first/b.txt", size: 9_i64), node("first/a.txt")],
      writer.directories[0])
    follower = linked("second/b.txt", size: 9_i64)
    # A stamp of its own, so what the reader ends up with can only be the
    # follower's own field rather than a copy of its leader's.
    follower.entry.mtime = 1_600_000_001_u32
    writer.write([follower], writer.directories[1])
    writer.eof!

    chunks = read_walk(io, hard_links: true)
    read = chunks.entries.find!(&.name.==("second/b.txt"))
    assert read.hard_linked?
    assert_equal 1_600_000_001_u32, read.mtime
    assert_equal "first/b.txt", read.hard_link_leader
  end

  # The lookahead is measured in the entries of chunks the receiving side has
  # not finished with: nothing is ahead until a chunk after the first is
  # written, and a retired chunk stops counting.
  def test_what_the_walk_is_ahead_of_is_what_the_receiver_has_not_reached
    writer, _ = writer_for
    writer.write([directory("."), directory("a")], nil)
    assert_equal 0, writer.ahead

    a = writer.directories[1]
    writer.write([node("a/1.txt"), node("a/2.txt")], a)
    assert_equal 2, writer.ahead

    writer.write([node("a/3.txt")], a)
    assert_equal 3, writer.ahead

    # Retiring a chunk means the receiving side has started the one after it, so
    # that chunk is no longer ahead either: stock sends the next directory's list
    # straight after the marker that retires the chunk it is on.
    assert writer.pending?
    assert writer.retire_oldest
    assert_equal 1, writer.ahead, "the second chunk was started by retiring the first"
    assert writer.retire_oldest
    assert_equal 0, writer.ahead
    assert writer.retire_oldest
    assert_equal 0, writer.ahead
    refute writer.retire_oldest
    refute writer.pending?
  end

  # A request from a chunk the receiving side has already started counts as
  # progress even before the marker that retires that chunk arrives.
  def test_a_request_moves_the_receiver_s_watermark
    writer, _ = writer_for
    writer.write([directory("."), directory("a")], nil)
    writer.write([node("a/1.txt")], writer.directories[1])
    writer.write([node("a/2.txt")], writer.directories[1])
    assert_equal 2, writer.ahead

    writer.note_served(4)
    assert_equal 1, writer.ahead
    # Serving a later chunk first moves the watermark past everything before it.
    writer.note_served(6)
    assert_equal 0, writer.ahead
  end

  # Retirement is oldest-first by cursor, not by scanning for the first
  # unretired chunk: a chunk written after some have retired is still the one
  # retired next, and retiring past the end answers false without moving.
  def test_retirement_runs_oldest_first_and_a_late_chunk_joins_the_queue
    writer, _ = writer_for
    writer.write([directory("."), directory("a"), directory("b")], nil)
    a = writer.directories[1]
    b = writer.directories[2]
    chunks = [
      writer.write([node("a/1.txt")], a),
      writer.write([node("b/1.txt")], b),
    ]

    assert writer.retire_oldest
    assert writer.chunks[0].retired?
    refute chunks[0].retired?
    assert writer.pending?

    late = writer.write([node("a/2.txt")], a)
    assert writer.retire_oldest
    assert chunks[0].retired?
    refute chunks[1].retired?
    assert writer.retire_oldest
    assert chunks[1].retired?
    assert writer.retire_oldest
    assert late.retired?
    refute writer.pending?
    refute writer.retire_oldest
    assert_equal 0, writer.ahead
  end

  # A chunk the receiver asks from ahead of retirement does not disturb the
  # cursor: serving the newest chunk first still retires the oldest next, and
  # the watermark never moves back when the retired chunk is reached again.
  def test_serving_a_later_chunk_does_not_disturb_retirement_order
    writer, _ = writer_for
    writer.write([directory("."), directory("a")], nil)
    a = writer.directories[1]
    first = writer.write([node("a/1.txt")], a)
    second = writer.write([node("a/2.txt")], a)
    assert_equal 2, writer.ahead

    writer.note_served(second.nodes[0].entry.wire_index)
    assert_equal 0, writer.ahead
    assert writer.pending?
    refute first.retired?
    refute writer.chunks[0].retired?

    assert writer.retire_oldest
    assert writer.chunks[0].retired?
    assert_equal 0, writer.ahead
    assert writer.retire_oldest
    assert first.retired?
    assert writer.retire_oldest
    assert second.retired?
    refute writer.pending?
    refute writer.retire_oldest
  end

  # A writer with nothing written holds nothing pending and retires nothing:
  # the cursor starts past an empty queue rather than at a chunk that is not
  # there yet.
  def test_a_fresh_writer_holds_nothing_to_retire
    writer, _ = writer_for

    refute writer.pending?
    refute writer.retire_oldest
    assert_equal 0, writer.count
    assert_equal 0, writer.ahead
    assert_equal 1, writer.next_ndx_start
  end

  # A chunk naming a directory that was never listed is the walk going into a
  # directory before listing it, and the writer refuses rather than inventing
  # a marker index for it.
  def test_a_chunk_naming_a_directory_never_listed_is_refused
    writer, _ = writer_for
    writer.write([directory(".")], nil)

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      writer.write([node("ghost/a.txt")], directory("ghost"))
    end
    assert_includes error.message.to_s, "a chunk names a directory that was never listed"
  end

  # The walk's end is said once: a second eof! writes no second marker, so the
  # peer reads exactly one end-of-walk where an index would have been.
  def test_the_walk_ends_with_only_one_eof_marker
    writer, io = writer_for
    writer.write([node("a.txt")], nil)
    writer.eof!
    bytes = io.to_slice.dup
    writer.eof!

    assert writer.eof?
    assert_equal bytes, io.to_slice
  end

  # node_at answers for every chunk written so far by binary search, parent
  # slots and gaps included, and for nothing past the end or below zero.
  def test_a_request_names_an_entry_in_any_chunk_written_so_far
    writer, _ = writer_for
    dot = directory(".")
    writer.write([dot, directory("a")], dot)
    a = writer.directories[1]
    writer.write([node("a/only.txt")], a)

    assert_equal ".", writer.node_at(0).try(&.entry.name)
    assert_equal ".", writer.node_at(1).try(&.entry.name)
    assert_equal "a", writer.node_at(2).try(&.entry.name)
    assert_equal "a", writer.node_at(3).try(&.entry.name)
    assert_equal "a/only.txt", writer.node_at(4).try(&.entry.name)
    assert_nil writer.node_at(5)
    assert_nil writer.node_at(-1)
  end

  # A directory the sender carries no content for is marked rather than left
  # out, and that mark is what `--relative`'s implied parents travel with: the
  # chunk naming one holds the names below it and none of the directory's own
  # contents, and a receiving side under `--no-implied-dirs` leaves such a
  # directory's attributes to itself (`NO_CONTENT_DIR`, rsync's
  # `FLAG_IMPLIED_DIR`). The flag has to survive the chunked writer, which is
  # the only place it is decided.
  def test_an_implied_parent_travels_marked_as_carrying_no_content
    writer, io = writer_for
    src = directory("src")
    src.entry.implied_dir = true
    writer.write([src], nil)
    writer.write([node("src/a.txt")], writer.directories[0])
    writer.eof!

    chunks = read_walk(io)
    assert_equal 2, chunks.chunks.size
    implied = chunks.entries.find! { |entry| entry.name == "src" }
    assert implied.implied_dir?, "the implied parent lost its mark"
    held = chunks.entries.find! { |entry| entry.name == "src/a.txt" }
    refute held.implied_dir?, "a file the argument named is not an implied directory"
  end

  # A chunk with no entries is still a chunk: it says the directory is empty,
  # and the receiving side reads its marker and its closing word.
  def test_an_empty_chunk_is_still_a_chunk
    writer, io = writer_for
    writer.write([directory("."), directory("empty")], nil)
    empty = writer.write([] of OpenRsyncCrystalCore::LocalTree::Node,
      writer.directories[1])
    writer.eof!

    assert_equal 0, empty.size
    assert_equal 4, empty.ndx_start
    assert_equal 5, writer.next_ndx_start

    chunks = read_walk(io)
    assert_equal 2, chunks.chunks.size
    assert_equal 0, chunks.chunks[1].count
    assert_equal 2, chunks.entries.size, "the empty chunk added nothing"
  end

  # The transfer root a `./`-prefixed argument implies is an entry of the first
  # chunk like any other, and the first chunk is *its* chunk: the writer names
  # it as that chunk's parent (the index below the chunk's first, which is how
  # a receiving side asks about a directory) rather than writing a second chunk
  # for it, which a peer refuses.
  def test_the_implied_transfer_root_heads_the_first_chunk
    writer, io = writer_for
    root = directory(".")
    root.entry.implied_dir = true
    root.entry.top_level = true
    writer.write([root, node("a.txt"), directory("sub")], root)
    writer.write([node("sub/b.txt")], writer.directories[1])
    writer.eof!

    assert_equal %w[. sub], writer.directories.map(&.entry.name)
    assert_equal ".", writer.node_at(0).try(&.entry.name),
      "the first chunk's parent slot holds the implied root"
    assert_equal 2, writer.count, "one chunk for `sub` and none for the root"

    chunks = read_walk(io)
    assert_equal 2, chunks.chunks.size
    held = chunks.entries.find! { |entry| entry.name == "." }
    assert held.implied_dir?, "the implied root lost its mark"
    assert held.top_level?, "an implied parent travels as a top dir"
    parents = chunks.chunks[1..].compact_map do |chunk|
      chunk.parent.try { |parent| chunks.directories[parent].name }
    end
    assert_equal ["sub"], parents
  end
end
