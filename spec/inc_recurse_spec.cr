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
                         ceiling : Int64? = nil) : OpenRsyncCrystalCore::FileChunks
    OpenRsyncCrystalCore::FileChunks.new(options(protocol), ceiling)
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
                                    mtime : UInt32 = 1_600_000_000_u32,
                                    flag : UInt32 = 0_u32) : Nil
    write_file_entry(wire, name, size: 40_i64, mtime: mtime, mode: 0o040755_u32,
      flag: flag)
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
    write_directory_entry(peer, "sub")
    write_end(peer)
    peer.write_ndx(Wire::NDX_FLIST_OFFSET - 1, 31)
    write_file_entry(peer, "sub/a.txt")
    write_file_entry(peer, "sub/b.txt")
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire)
    first = chunks.read_chunk(wire)

    assert_nil first.parent
    assert_equal 1, first.ndx_start
    assert_equal 2, first.count
    assert_equal 2, chunks.directories.size

    marker = wire.read_ndx(31)
    assert Wire.flist_chunk?(marker)
    assert_equal 1, Wire.flist_dir(marker)

    second = chunks.read_marked_chunk(wire, marker)
    assert_equal 1, second.parent
    # The one index between the chunks is rsync's own gap: a chunk starts one
    # past where the previous one ended, so indexes run 1, 2 then 4, 5.
    assert_equal 4, second.ndx_start
    assert_equal ["sub/a.txt", "sub/b.txt"], chunks.entries[2..].map(&.name)
    assert_equal [4, 5], chunks.entries[2..].map(&.wire_index)
  end

  # An entry has to sit in the directory the chunk belongs to: the reference
  # refuses a name whose parent is not the chunk's directory (`flist.c`,
  # "ABORTING due to invalid path from sender"). Without this check a peer
  # could put `b/x` in the chunk of `a`, and per-chunk accounting and
  # delete-during would act on an invariant that is not there.
  def test_an_entry_outside_its_chunks_directory_is_refused
    io = IO::Memory.new
    peer = Wire.new(io)
    write_directory_entry(peer, "a")
    write_end(peer)
    peer.write_ndx(Wire::NDX_FLIST_OFFSET, 31)
    write_file_entry(peer, "b/x")
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire)
    chunks.read_chunk(wire)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      chunks.read_marked_chunk(wire, wire.read_ndx(31))
    end
    assert_match(/invalid path from sender: b\/x/, error.message)
    assert_match(/not in a/, error.message)
  end

  # The first chunk belongs to the transfer root, so a name that sits below a
  # directory cannot travel in it either.
  def test_a_first_chunk_entry_outside_the_transfer_root_is_refused
    io = IO::Memory.new
    peer = Wire.new(io)
    write_file_entry(peer, "b/x")
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      chunks.read_chunk(wire)
    end
    assert_match(/invalid path from sender: b\/x/, error.message)
    assert_match(/the transfer root/, error.message)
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
    write_directory_entry(peer, "sub")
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
  def test_the_memory_of_every_chunk_together_is_bounded
    io = IO::Memory.new
    peer = Wire.new(io)
    write_file_entry(peer, "a.txt")
    write_file_entry(peer, "b.txt")
    write_end(peer)

    wire = rewind(io)
    # Room for one such entry and not for the second, which is in the same
    # transfer even though it arrives in the same chunk.
    chunks = reader_for(wire, ceiling: OpenRsyncCrystalCore::FileList.entry_cost(5))
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { chunks.read_chunk(wire) }
    assert_match(/of 2 entries needs about/, error.message)
    assert_match(/--max-alloc/, error.message)
  end

  # The name's length counts too: one 12-byte name costs more than a ceiling
  # that holds an entry with a 4-byte name, and the refusal says so.
  def test_the_pathnames_of_every_chunk_together_are_bounded
    io = IO::Memory.new
    peer = Wire.new(io)
    write_file_entry(peer, "aaaaaaaa.txt")
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire, ceiling: OpenRsyncCrystalCore::FileList.entry_cost(4))
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { chunks.read_chunk(wire) }
    assert_match(/needs about #{OpenRsyncCrystalCore::FileList.entry_cost(12)} bytes/, error.message)
    assert_match(/--max-alloc/, error.message)
  end

  # One chunk is one list, and a list names a pathname once: the reference
  # clears a repeat inside it (`flist.c`, `flist_sort_and_clean()`), and a
  # repeat that arrives in a *later* chunk is a name this side has already
  # written and a walk a stock sender never makes. It stays a refusal.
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

  # The shape a stock sender really writes: `rsync -aR dir/ dir/file` names the
  # directory twice, once as the argument it is and once as the parent the other
  # argument implies (measured against rsync 3.5.0 at protocols 30 and 31, in
  # both directions). Both copies hold a place in the chunk — that is what the
  # next chunk's first index is counted from — and one of them is emptied.
  def test_a_pathname_a_chunk_writes_twice_is_folded
    io = IO::Memory.new
    peer = Wire.new(io)
    write_directory_entry(peer, "sub", flag: OpenRsyncCrystalCore::FileList::TOP_LEVEL)
    write_directory_entry(peer, "sub",
      flag: OpenRsyncCrystalCore::FileList::TOP_LEVEL |
            OpenRsyncCrystalCore::FileList::NO_CONTENT_DIR)
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire)
    chunk = chunks.read_chunk(wire)

    # Two entries arrived, so the chunk holds two wire indexes and the walk
    # after it starts at 4.
    assert_equal 2, chunk.count
    assert_equal 2, chunks.entries.size
    assert_equal 2, chunks.directories.size
    assert_equal 1, chunks.entries.count(&.folded?)
    assert_equal 1, chunks.directories.count(&.folded?)

    survivor = chunks.entries.find! { |entry| !entry.folded? }
    # Either index names the copy that kept the name, which is what a request
    # or a hard-link reference written against the peer's numbering means.
    assert_same survivor, chunks.entry_at(1)
    assert_same survivor, chunks.entry_at(2)
    assert_same survivor, chunks.leader_at(1)
    assert_same survivor, chunks.leader_at(2)
  end

  # The copy that arrived first is the one the sink is told about, which is the
  # one rsync's sort leaves where it was; the repeat's own fields are never read
  # again. A peer that writes one name as two different sizes therefore cannot
  # change what the transfer fetches.
  def test_the_first_copy_of_a_name_is_the_one_that_survives
    io = IO::Memory.new
    peer = Wire.new(io)
    write_file_entry(peer, "a.txt", size: 4_i64)
    write_file_entry(peer, "a.txt", size: 9_i64)
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire)
    chunks.read_chunk(wire)

    assert_equal [4_i64, 9_i64], chunks.entries.map(&.size)
    assert_equal 4_i64, chunks.entry_at(1).try(&.size)
    assert_equal 4_i64, chunks.entry_at(2).try(&.size)
  end

  # Two copies of one directory fold into one entry with the marks of both, the
  # way `--relative` names a directory on the command line and implies it for
  # another argument: the copy that keeps the name is one the transfer has
  # content for, and the implied mark of the copy that arrived first is the one
  # that decides whether the sink's own attributes are left alone.
  def test_a_folded_directory_keeps_the_marks_of_both_copies
    implied = OpenRsyncCrystalCore::FileList::TOP_LEVEL |
              OpenRsyncCrystalCore::FileList::NO_CONTENT_DIR

    named_first = IO::Memory.new
    peer = Wire.new(named_first)
    write_directory_entry(peer, "sub", flag: OpenRsyncCrystalCore::FileList::TOP_LEVEL)
    write_directory_entry(peer, "sub", flag: implied)
    write_end(peer)
    wire = rewind(named_first)
    chunks = reader_for(wire)
    chunks.read_chunk(wire)
    survivor = chunks.entries.find! { |entry| !entry.folded? }
    assert survivor.top_level?
    refute survivor.implied_dir?, "the argument's copy keeps a directory with content"

    implied_first = IO::Memory.new
    peer = Wire.new(implied_first)
    write_directory_entry(peer, "sub", flag: implied)
    write_directory_entry(peer, "sub", flag: OpenRsyncCrystalCore::FileList::TOP_LEVEL)
    write_end(peer)
    wire = rewind(implied_first)
    chunks = reader_for(wire)
    chunks.read_chunk(wire)
    survivor = chunks.entries.find! { |entry| !entry.folded? }
    refute survivor.implied_dir?,
      "a name the command line gave is never left implied, whichever order the " \
      "two copies arrived in"
    assert survivor.top_level?, "and the name the other copy gave it is kept too"
  end

  # A directory and a non-directory of one name, in one chunk, are one name and
  # the directory keeps it whichever copy the chunk gave first: stock keeps the
  # directory there (measured: `rsync -a p q/` in both orders, and the symlink
  # and fifo versions), and the emptied copy is never created, so a symlink a
  # peer names beside a directory can never be written through.
  def test_a_directory_keeps_its_name_against_a_non_directory_in_one_chunk
    [%w[file dir], %w[dir file]].each do |kinds|
      io = IO::Memory.new
      peer = Wire.new(io)
      kinds.each do |kind|
        if kind == "dir"
          write_directory_entry(peer, "node")
        else
          write_file_entry(peer, "node")
        end
      end
      write_end(peer)

      wire = rewind(io)
      chunks = reader_for(wire)
      chunks.read_chunk(wire)
      survivor = chunks.entries.find! { |entry| !entry.folded? }
      assert survivor.directory?, "the directory keeps the name, in #{kinds.join(" then ")}"
      assert_equal 2, chunks.entries.size
      assert_same survivor, chunks.entry_at(1)
      assert_same survivor, chunks.entry_at(2)
    end
  end

  # The directory list keeps both copies, because a marker names a position in
  # the list the peer numbered; a marker naming the copy a fold emptied is a
  # chunk for a directory this side has already been told about, which is a
  # second chunk for one directory however it is spelled.
  def test_a_chunk_for_a_folded_directory_is_refused
    io = IO::Memory.new
    peer = Wire.new(io)
    write_directory_entry(peer, "sub", flag: OpenRsyncCrystalCore::FileList::TOP_LEVEL)
    write_directory_entry(peer, "sub",
      flag: OpenRsyncCrystalCore::FileList::TOP_LEVEL |
            OpenRsyncCrystalCore::FileList::NO_CONTENT_DIR)
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire)
    chunks.read_chunk(wire)
    folded = chunks.directories.index!(&.folded?)

    body = IO::Memory.new
    peer = Wire.new(body)
    write_file_entry(peer, "sub/a.txt")
    write_end(peer)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      chunks.read_marked_chunk(rewind(body), Wire::NDX_FLIST_OFFSET - folded)
    end
    assert_match(/repeat of one this side already holds/, error.message)
  end

  # A hard-link group whose first entry is the repeat names the copy that kept
  # the name: the reference is an arrival position, and the slot the repeat held
  # answers with the entry it repeats.
  def test_a_hard_link_reference_to_a_folded_copy_names_the_survivor
    io = IO::Memory.new
    peer = Wire.new(io)
    write_file_entry(peer, "a.txt", size: 9_i64)
    write_file_entry(peer, "a.txt", size: 9_i64)
    peer.write_short((OpenRsyncCrystalCore::FileList::NAME_LONG |
                      OpenRsyncCrystalCore::FileList::HARDLINKED |
                      OpenRsyncCrystalCore::FileList::EXTENDED_FLAGS).to_u16!)
    peer.write_varint("b.txt".bytesize)
    peer.write_bytes("b.txt".to_slice)
    peer.write_varint(2) # the arrival position the repeat took
    write_end(peer)

    wire = rewind(io)
    chunks = OpenRsyncCrystalCore::FileChunks.new(options(hard_links: true))
    chunks.read_chunk(wire)

    follower = chunks.entries.find! { |entry| entry.name == "b.txt" }
    assert_equal "a.txt", follower.hard_link_leader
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
    write_directory_entry(peer, "sub")
    write_file_entry(peer, "a.txt", size: 9_i64)
    write_end(peer)
    peer.write_ndx(Wire::NDX_FLIST_OFFSET, 31)
    peer.write_short((OpenRsyncCrystalCore::FileList::NAME_LONG |
                      OpenRsyncCrystalCore::FileList::HARDLINKED |
                      OpenRsyncCrystalCore::FileList::EXTENDED_FLAGS).to_u16!)
    peer.write_varint("sub/later.txt".bytesize)
    peer.write_bytes("sub/later.txt".to_slice)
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
    assert_equal "sub/later.txt", follower.name
    assert_equal 0o100600_u32, follower.mode
    assert_equal 1_600_000_001_u32, follower.mtime
    assert follower.hard_linked?
    assert_equal "a.txt", follower.hard_link_leader
  end

  # An entry that names the transfer root or a directory itself must be a
  # directory, in a chunk as in a whole list, and whichever of the three ways
  # an entry is read it arrived by.
  def test_a_non_directory_named_dot_is_refused_in_a_chunk
    ["a/.", "."].each do |name|
      io = IO::Memory.new
      peer = Wire.new(io)
      write_file_entry(peer, name)
      write_end(peer)

      wire = rewind(io)
      chunks = reader_for(wire)
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { chunks.read_chunk(wire) }
      assert_match(/not a directory/, error.message)
    end
  end

  def test_an_abbreviated_follower_named_dot_is_refused
    io = IO::Memory.new
    peer = Wire.new(io)
    write_file_entry(peer, "a.txt", size: 9_i64)
    peer.write_short((OpenRsyncCrystalCore::FileList::NAME_LONG |
                      OpenRsyncCrystalCore::FileList::HARDLINKED |
                      OpenRsyncCrystalCore::FileList::EXTENDED_FLAGS).to_u16!)
    peer.write_varint(".".bytesize)
    peer.write_bytes(".".to_slice)
    peer.write_varint(1) # the leader's index
    write_end(peer)

    wire = rewind(io)
    chunks = OpenRsyncCrystalCore::FileChunks.new(options(hard_links: true))
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { chunks.read_chunk(wire) }
    assert_match(/not a directory/, error.message)
  end

  def test_a_follower_of_an_earlier_chunk_named_dot_is_refused
    io = IO::Memory.new
    peer = Wire.new(io)
    write_directory_entry(peer, ".")
    write_file_entry(peer, "a.txt", size: 9_i64)
    write_end(peer)
    peer.write_ndx(Wire::NDX_FLIST_OFFSET, 31)
    peer.write_short((OpenRsyncCrystalCore::FileList::NAME_LONG |
                      OpenRsyncCrystalCore::FileList::HARDLINKED |
                      OpenRsyncCrystalCore::FileList::EXTENDED_FLAGS).to_u16!)
    peer.write_varint("sub/.".bytesize)
    peer.write_bytes("sub/.".to_slice)
    peer.write_varint(2)
    peer.write_varlong(9_i64, 3)
    peer.write_varlong(1_600_000_001_i64, 4)
    peer.write_uint(0o100600_u32)
    write_end(peer)

    wire = rewind(io)
    chunks = OpenRsyncCrystalCore::FileChunks.new(options(hard_links: true))
    chunks.read_chunk(wire)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      chunks.read_marked_chunk(wire, wire.read_ndx(31))
    end
    assert_match(/not a directory/, error.message)
  end

  def test_a_directory_named_dot_is_accepted_in_a_chunk
    io = IO::Memory.new
    peer = Wire.new(io)
    write_directory_entry(peer, ".")
    write_file_entry(peer, ".x")
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire)
    chunks.read_chunk(wire)
    assert_equal [".", ".x"], chunks.entries.map(&.name)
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

  # The safe end-of-list marker is a negotiated capability below protocol 31.
  # Without it, those two bytes are an entry flag word and the chunk does not
  # close on them.
  def test_a_chunk_safe_end_marker_is_not_accepted_without_the_capability
    io = IO::Memory.new
    peer = Wire.new(io)
    peer.write_short((OpenRsyncCrystalCore::FileList::EXTENDED_FLAGS |
                      OpenRsyncCrystalCore::FileList::IO_ERROR_ENDLIST).to_u16!)
    peer.write_varint(1)
    peer.write_byte('x'.ord.to_u8)
    peer.write_varlong(0_i64, 3)
    peer.write_varlong(0_i64, 4)
    peer.write_uint(0o100644_u32)
    write_end(peer)

    wire = rewind(io)
    chunks = reader_for(wire, 30)
    chunks.read_chunk(wire)
    assert_equal %w[x], chunks.entries.map(&.name)
    assert_equal 0, chunks.list.io_error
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

      receiver = OpenRsyncCrystalCore::Receiver.new(session, receiver_options, dest, sources: nil)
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
    # `delete_during` from 30 (`compat.c:683`, `DeleteMode#settled`). So the
    # same command line narrows a chunked list at 27 and leaves it alone at 30
    # and 31 — and it only ever narrows a receiving side. The settlement is the
    # same answer the word on the peer's command line is built from and the
    # moment a receiving side deletes, so the three cannot disagree.
    bare = OpenRsyncCrystalCore::Options.new(recursive: true,
      del: OpenRsyncCrystalCore::DeleteMode::Unspecified)
    refute bare.inc_recurse?(29, receiver)
    refute bare.inc_recurse?(27, receiver)
    assert bare.inc_recurse?(30, receiver)
    assert bare.inc_recurse?(31, receiver)
    assert bare.inc_recurse?(30, sender)
    assert_equal OpenRsyncCrystalCore::DeleteMode::Before,
      bare.delete_timing.settled(29)
    assert_equal OpenRsyncCrystalCore::DeleteMode::During,
      bare.delete_timing.settled(30)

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

  # `--list-only` is not in the reference's predicate at all: stock rsync chunks
  # a listing in both directions, measured at 30 and 31 (43 chunks for a tree of
  # 1,247 entries in 42 directories). This port used to withhold the letter in
  # both roles because it read a listing as one list; the reader is
  # `Receiver#run_listed_chunks` now, so the letter is kept exactly as the
  # reference keeps it.
  def test_a_listing_asks_for_a_chunked_list_like_any_other_run
    listing = OpenRsyncCrystalCore::Options.new(recursive: true, list_only: true)
    assert listing.inc_recurse?(31, OpenRsyncCrystalCore::TransferRole::Receiver)
    assert listing.inc_recurse?(31, OpenRsyncCrystalCore::TransferRole::Sender)
    assert OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(listing, 31,
      OpenRsyncCrystalCore::TransferRole::Receiver)
    assert OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(listing, 31,
      OpenRsyncCrystalCore::TransferRole::Sender)
    # The protocol floor and a run that walks nothing still apply, as they do
    # to every other run.
    refute OpenRsyncCrystalCore::Options.new(list_only: true)
      .inc_recurse?(31, OpenRsyncCrystalCore::TransferRole::Receiver)
    refute OpenRsyncCrystalCore::Options.new(recursive: true, list_only: true)
      .inc_recurse?(29, OpenRsyncCrystalCore::TransferRole::Receiver)
  end

  # `--list-only` over a walk that arrives in chunks: a peer writes the root's
  # entries, then the chunk of each of the two directories they name, and the
  # receiver prints the listing from all three, once each, in the walk's order.
  #
  # The order is the point. A directory's contents are printed where that
  # directory stands, so `d0` and what it holds come before `d1` — a receiver
  # that printed each chunk where it arrived would put both directories first and
  # their contents after, because every chunk but the first arrives after the
  # chunk that named it.
  #
  # The rounds are the second half of it: one `NDX_DONE` per chunk retires that
  # chunk and the round that retires the last one *is* the first phase's, so
  # there is one marker here for each of the three chunks and then the three a
  # protocol-31 transfer closes with (the second phase, the delay-updates round
  # and the deletion round), plus the goodbye.
  def test_a_chunked_listing_prints_the_walk_once_and_closes_its_rounds
    with_dest do |dest|
      transfer = listing_options
      chunks, ending = listing_chunks(transfer)

      ours_in, peer_out = IO.pipe
      peer_in, ours_out = IO.pipe
      session = OpenRsyncCrystalCore::Session.new(
        Wire.new(SpecDuplex.new(ours_in, ours_out)),
        local_version: 31, inc_recurse_requested: true)
      session.negotiate(31, LISTING_SEED)
      session.negotiate_flags(OpenRsyncCrystalCore::CompatFlags::INC_RECURSE |
                              OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST)
      session.seed = LISTING_SEED

      receiver = OpenRsyncCrystalCore::Receiver.new(session, transfer, dest,
        OpenRsyncCrystalCore::Rules.new, server: true, dest: dest, sources: nil)
      listing = IO::Memory.new
      receiver.listing_io = listing
      done = spawn_listing(receiver)

      peer = Wire.new(SpecDuplex.new(peer_in, peer_out))
      begin
        peer.write_bytes(chunks[0])
        peer.flush

        # Nothing is asked about what a chunk holds — a listing wants no file and
        # no attribute, so a round is the marker alone — and a sending walk keeps
        # a directory's chunk written ahead of the side printing it, so the next
        # chunk arrives without a request for it.
        expect_listing_round(peer, "the first round")
        peer.write_bytes(chunks[1])
        peer.write_ndx(Wire::NDX_DONE, 31)
        peer.flush

        expect_listing_round(peer, "the second round")
        peer.write_bytes(chunks[2])
        peer.write_bytes(ending)
        peer.write_ndx(Wire::NDX_DONE, 31)
        peer.flush

        # This round retires the last chunk, so one marker per chunk is all the
        # first phase costs: the peer answers it and counts the phase.
        expect_listing_round(peer, "the round that retires the last chunk")
        peer.write_ndx(Wire::NDX_DONE, 31)
        peer.flush

        expect_listing_round(peer, "the second phase")
        peer.write_ndx(Wire::NDX_DONE, 31)
        peer.flush
        expect_listing_round(peer, "the delay-updates phase")
        peer.write_ndx(Wire::NDX_DONE, 31)
        peer.flush
        expect_listing_round(peer, "the deletion phase")
        peer.write_ndx(Wire::NDX_DONE, 31)
        peer.flush
        # The goodbye: the sender reads it and answers nothing.
        expect_listing_round(peer, "the goodbye")

        raise_on_failure(done, "the listing")

        # Three chunks, five entries and one line each: the root, `d0` and what
        # it holds, then `d1` and what it holds.
        assert_equal 3, receiver.chunks_received
        assert_equal 5, receiver.stats.total_files
        lines = listing.to_s.lines.map(&.chomp)
        assert_equal [".", "d0", "d0/x.txt", "d1", "d1/y.txt"],
          lines.map { |line| line.split(/\s+/)[4] },
          "the listing is not the walk's order, printed once each"
        # Seven markers, and not one more: the three chunk rounds and the four a
        # protocol-31 transfer closes with. A marker the peer is not waiting for
        # would retire a phase early, so the count is asserted rather than the
        # shape of each one.
        assert_equal 7, session.wire.total_write
        assert_empty Dir.children(dest), "a listing created something"
      ensure
        peer_in.close rescue nil
        peer_out.close rescue nil
        ours_in.close rescue nil
        ours_out.close rescue nil
      end
    end
  end

  # A listing with no rule list either way and nothing created: the peer writes
  # the walk and reads the rounds, and the one thing this side owes it is the
  # marker that closes each one.
  private def listing_options : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, list_only: true)
  end

  private def spawn_listing(receiver : OpenRsyncCrystalCore::Receiver) : Channel(Exception?)
    done = Channel(Exception?).new(1)
    spawn do
      receiver.run
      done.send(nil)
    rescue error
      done.send(error)
    end
    done
  end

  private def raise_on_failure(done : Channel(Exception?), what : String) : Nil
    error = select
    when value = done.receive
      value
    when timeout(20.seconds)
      raise "#{what} never finished"
    end
    raise error if error
  end

  # The bytes of the walk the listing test drives: the root's own entries, the
  # chunk of each of the two directories they name, and the word that says the
  # walk is over.
  private def listing_chunks(transfer : OpenRsyncCrystalCore::Options) : {Array(Bytes), Bytes}
    io = IO::Memory.new
    writer = OpenRsyncCrystalCore::FlistWriter.new(Wire.new(io),
      transfer.flist_options(31, true, false), 31)
    root = listing_node(".", 0o040755_u32, 40_i64)
    writer.write([root,
                  listing_node("d0", 0o040755_u32, 40_i64),
                  listing_node("d1", 0o040755_u32, 40_i64)], root)
    pieces = [io.to_slice.dup]
    io.clear

    writer.write([listing_node("d0/x.txt", 0o100644_u32, 5_i64)],
      writer.directories[1])
    pieces << io.to_slice.dup
    io.clear

    writer.write([listing_node("d1/y.txt", 0o100644_u32, 6_i64)],
      writer.directories[2])
    pieces << io.to_slice.dup
    io.clear

    writer.eof!
    {pieces, io.to_slice.dup}
  end

  private def listing_node(name : String, mode : UInt32,
                           size : Int64) : OpenRsyncCrystalCore::LocalTree::Node
    OpenRsyncCrystalCore::LocalTree::Node.new(
      OpenRsyncCrystalCore::FileEntry.new(name, size: size,
        mtime: 1_600_000_000_u32, mode: mode), "/nowhere/#{name}")
  end

  # Reads the marker that ends one round of a listing, which is the only thing
  # the receiving side writes in one.
  private def expect_listing_round(peer : Wire, what : String) : Nil
    marker = peer.read_ndx(31)
    return if marker == Wire::NDX_DONE

    raise "expected #{what} to end with a marker, got #{marker}"
  end

  # The seed the hermetic listing sessions run under, so a spec that mixed two
  # of them up would see it in what each one checksums.
  LISTING_SEED = 0x0bad_f00d
end
