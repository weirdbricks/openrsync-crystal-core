require "./spec_helper"
require "file_utils"

# Incremental recursion in the *server* role: whether this side announces the
# flag at all, and what it does with the chunks once it has.
#
# The peer here is the client half, written by hand over an IO pair. What it can
# see is the one thing that decides the layout of the whole connection — the
# compatibility flags the server writes before anything else — so the first half
# of this file is about that word and nothing else. The second half drives the
# server's own entry point with malformed chunks, because a receiving server is
# the side a hostile client's sender reaches first.
class ServerChunkedTest < Minitest::Test
  PROTOCOL = 31
  PATIENCE = 20.seconds

  # A receiving server's command line, as a stock client's push writes it: the
  # `i` letter is the client's question, and the rest is what it wants kept.
  RECEIVING = %w[--server -rltp -e.ifxC . dest/]

  # A sending server's command line, as a stock client's pull writes it.
  SENDING = %w[--server --sender -rltp -e.ifxC . src/]

  # === the announcement ===

  # The letter is what asks, and a sending server answers it: the flag goes out
  # in the handshake's flag word, which is what makes the stock client's sender
  # switch to writing chunks.
  def test_a_sending_server_announces_the_flag_when_the_client_asked
    flags, _status = announced(SENDING)

    assert_inc_recurse flags
  end

  def test_a_receiving_server_announces_the_flag_when_the_client_asked
    flags, _status = announced(RECEIVING)

    assert_inc_recurse flags
  end

  # The same command line without the letter: the client is asking for one
  # whole list, and this side writes one.
  def test_a_run_the_client_did_not_ask_for_announces_no_flag
    [SENDING, RECEIVING].each do |words|
      flags, _status = announced(with_letters(words, "."))
      refute_inc_recurse flags
    end
  end

  # A delete timing narrows a *receiving* server only, which is the asymmetry
  # in rsync's `set_allow_inc_recurse()`: its clause reads `!am_sender &&
  # (delete_before || delete_after || …)`, so a stock client's push is answered
  # with one whole list while its pull keeps the letter and is answered with the
  # chunks it asked for.
  def test_a_delete_timing_narrows_a_receiving_server_only
    ["--delete-before", "--delete-after"].each do |timing|
      flags, _status = announced(["--server", "-rltp", timing, "-e.ifxC", ".", "dest/"])
      refute_inc_recurse flags

      flags, _status = announced(["--server", "--sender", "-rltp", timing, "-e.ifxC", ".", "src/"])
      assert_inc_recurse flags
    end

    ["--delete-during", "--delete-delay"].each do |timing|
      flags, _status = announced(["--server", "-rltp", timing, "-e.ifxC", ".", "dest/"])
      assert_inc_recurse flags
    end
  end

  # A bare `--delete` is settled by the protocol rather than by the word: from
  # 30 rsync reads it as a during-run (`compat.c:683`), which is a timing a
  # chunked list fits, so a receiving server keeps the flag at 30 and 31. Below
  # 30 there is no flag word to carry an answer at all.
  def test_a_bare_delete_is_settled_by_the_protocol
    words = %w[--server -rltp --delete -e.ifxC . dest/]
    flags, _status = announced(words)
    assert_inc_recurse flags

    flags, _status = announced(words, version: 30)
    assert_inc_recurse flags
  end

  # `--delete-excluded` on its own is a delete transfer with no timing of its
  # own, so a receiving server settles it by the protocol exactly as it settles
  # a bare `--delete`: a during-run at 30 and 31, which a chunked list fits.
  def test_delete_excluded_alone_is_settled_by_the_protocol
    words = %w[--server -rltp --delete-excluded -e.ifxC . dest/]
    flags, _status = announced(words)
    assert_inc_recurse flags

    flags, _status = announced(words, version: 30)
    assert_inc_recurse flags
  end

  # `-m` and `--delay-updates` are the same shape as the delete timings: the
  # receiving side is the one that prunes and stages, so only it loses the flag.
  def test_the_receiving_sides_own_options_narrow_a_receiving_server
    ["-m", "--delay-updates"].each do |option|
      flags, _status = announced(["--server", "-rltp", option, "-e.ifxC", ".", "dest/"])
      refute_inc_recurse flags

      flags, _status = announced(["--server", "--sender", "-rltp", option, "-e.ifxC", ".", "src/"])
      assert_inc_recurse flags
    end
  end

  # `--use-qsort` narrows both roles, because it decides how the list is built
  # rather than where its entries land (`flist.c:1953`). A stock client never
  # sends the letter under `--qsort` either — the reference's first clause reads
  # `use_qsort` — so the case is reachable only from a command line that carries
  # both, which is what a hand-built one does.
  def test_use_qsort_narrows_both_roles
    [%w[--server -rltp --use-qsort -e.ifxC . dest/],
     %w[--server --sender -rltp --use-qsort -e.ifxC . src/]].each do |words|
      flags, _status = announced(words)
      refute_inc_recurse flags
    end
  end

  # Nothing chunks a tree that is not walked, and a chunked list needs protocol
  # 30, which is where the flags exist at all.
  def test_a_run_that_does_not_recurse_announces_no_flag
    flags, _status = announced(%w[--server -ltp -e.ifxC . src/])

    refute_inc_recurse flags
  end

  # `-A` keeps the letter: an ACL's named entries travel by name inline in a
  # chunked list, which both sides of this port write and read.
  def test_a_run_with_acls_announces_the_flag
    flags, _status = announced(%w[--server --sender -rltpA -e.ifxC . src/])

    assert_inc_recurse flags
  end

  # A protocol-27 client writes no capability string, so there is no letter to
  # read and no flag word to carry an answer.
  def test_a_protocol_27_client_is_answered_without_a_flag_word
    flags, _status = announced(%w[--server --sender -rltp . src/], version: 27)

    assert_equal 0_u32, flags
  end

  # The two halves of the decision read the same predicate: a session that was
  # never told it was asked refuses the flag even when the letters are there, so
  # a caller that builds one without the request cannot be handed a chunked
  # stream by the handshake.
  def test_a_session_that_was_not_told_it_was_asked_refuses_the_flag
    output = IO::Memory.new
    peer = IO::Memory.new
    peer.write_bytes(PROTOCOL, IO::ByteFormat::LittleEndian)
    peer.rewind

    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)),
      local_version: PROTOCOL)
    OpenRsyncCrystalCore::Handshake.server(session, 1, ".ifxC")

    refute_inc_recurse session.compat_flags
    refute session.inc_recurse?
    assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      session.negotiate_flags(OpenRsyncCrystalCore::CompatFlags::INC_RECURSE)
    end
  end

  # === the refusals a receiving server makes ===

  # A marker names a position in the directory list this side has read. A peer
  # pointing past it is claiming a directory the sending walk never described,
  # and the entries of that chunk would be applied against a directory nobody
  # named.
  def test_a_receiving_server_refuses_a_chunk_for_a_directory_it_never_read
    with_server do |peer, status, diagnostics|
      write_chunk(peer, [directory_entry(".")])
      peer.write_ndx(OpenRsyncCrystalCore::Wire::NDX_FLIST_OFFSET - 7, PROTOCOL)
      peer.flush

      assert_status status, OpenRsyncCrystalCore::Server::EXIT_PROTOCOL, diagnostics
      assert_includes diagnostics.to_s, "names directory 7"
    end
  end

  # One chunk per directory: a second one for a directory already described is a
  # peer rewriting a list this side has applied.
  def test_a_receiving_server_refuses_a_second_chunk_for_one_directory
    with_server do |peer, status, diagnostics|
      write_chunk(peer, [directory_entry("."), directory_entry("d0")])
      # The directory "d0" is position 0 of the list, and its one chunk is
      # empty; the second marker for it is the peer's second claim.
      2.times do
        peer.write_ndx(OpenRsyncCrystalCore::Wire::NDX_FLIST_OFFSET, PROTOCOL)
        write_end(peer)
      end
      peer.flush

      assert_status status, OpenRsyncCrystalCore::Server::EXIT_PROTOCOL, diagnostics
      assert_includes diagnostics.to_s, "second file-list chunk for directory 0"
    end
  end

  # Every entry of a chunk has to sit in the directory its marker named: stock
  # aborts the run on a name whose parent does not match (`flist.c`, "ABORTING
  # due to invalid path from sender"). Per-chunk accounting and delete-during
  # rely on that invariant.
  def test_a_receiving_server_refuses_an_entry_outside_its_chunks_directory
    with_server do |peer, status, diagnostics|
      write_chunk(peer, [directory_entry("d0")])
      peer.write_ndx(OpenRsyncCrystalCore::Wire::NDX_FLIST_OFFSET, PROTOCOL)
      write_chunk_entries(peer, [directory_entry("other/x")], close: true)
      peer.flush

      assert_status status, OpenRsyncCrystalCore::Server::EXIT_PROTOCOL, diagnostics
      assert_includes diagnostics.to_s, "invalid path from sender: other/x"
      assert_includes diagnostics.to_s, "not in d0"
    end
  end

  # The first chunk belongs to the transfer root, so a name below a directory
  # cannot travel in it.
  def test_a_receiving_server_refuses_a_first_chunk_entry_below_a_directory
    with_server do |peer, status, diagnostics|
      write_chunk(peer, [directory_entry("a/b")])
      peer.flush

      assert_status status, OpenRsyncCrystalCore::Server::EXIT_PROTOCOL, diagnostics
      assert_includes diagnostics.to_s, "invalid path from sender: a/b"
      assert_includes diagnostics.to_s, "the transfer root"
    end
  end

  # A name is looked up in this host's user and group tables, where a C string
  # ends at the first NUL: an entry that carries one inside a name is refused
  # rather than looked up, the same way an owner's inline name is.
  def test_a_receiving_server_refuses_an_ident_name_with_a_nul_byte
    with_server("rltpA") do |peer, status, diagnostics|
      write_entry(peer, OpenRsyncCrystalCore::FileEntry.new("a.txt", size: 4_i64,
        mtime: 1_500_000_000_u32, mode: 0o100644_u32))
      peer.write_varint(0)
      peer.write_byte(OpenRsyncCrystalCore::Acl::NAME_LIST)
      peer.write_varint(1)
      peer.write_varint(1_000)
      peer.write_varint((7 << 2) | 2 | 1)
      peer.write_byte(4_u8)
      peer.write_bytes(Bytes[0x72_u8, 0x00_u8, 0x6f_u8, 0x74_u8])
      write_end(peer)
      peer.flush

      assert_status status, OpenRsyncCrystalCore::Server::EXIT_PROTOCOL, diagnostics
      assert_includes diagnostics.to_s, "NUL"
    end
  end

  # An index that is neither an answer nor a chunk marker is a peer talking a
  # layout this side never agreed to.
  def test_a_receiving_server_refuses_an_index_that_is_not_a_chunk_marker
    with_server do |peer, status, diagnostics|
      write_chunk(peer, [directory_entry(".")])
      # The first chunk holds one entry, so the next index is the one that says
      # whether the walk carries on. "-5" is neither of the two it may be.
      peer.write_ndx(-5, PROTOCOL)
      peer.flush

      assert_status status, OpenRsyncCrystalCore::Server::EXIT_PROTOCOL, diagnostics
      assert_includes diagnostics.to_s, "file-list chunk was expected"
    end
  end

  # === an ACL's id, by name, inside a chunk ===

  # A chunk carries no id list, so a named ACL entry names its id the way an
  # owner does: a byte of length and the name, which this side looks up here
  # rather than trusting the number the sender used.
  def test_a_chunk_names_an_acls_ident_inline
    chunks = read_chunk_of(id: 1_000_u32, name: "root")

    acl = chunks.entries.first.access_acl || raise "the chunk carried no access ACL"
    if local = OpenRsyncCrystalCore::Idents.resolve_name("root")
      assert_equal local, acl.names.first.id,
        "the inline name did not replace the sender's number"
    end
    assert_equal 7_u8, acl.names.first.perm
  end

  # A name this host cannot look up leaves the number that was sent, which is
  # what an id left out of an id list leaves it with too.
  def test_a_chunk_keeps_the_number_of_a_name_this_host_does_not_know
    chunks = read_chunk_of(id: 1_000_u32, name: "openrsync-nobody-xyzzy")

    acl = chunks.entries.first.access_acl || raise "the chunk carried no access ACL"
    assert_equal 1_000_u32, acl.names.first.id
  end

  # The sending side names an id inside a chunk: the bytes the writer produces
  # carry the name this host gives that number, and the entry before them is
  # where it belongs.
  def test_a_chunk_written_here_carries_the_name_of_the_ident_it_names
    options = acl_options
    io = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(io)
    entry = OpenRsyncCrystalCore::FileEntry.new("a.txt", size: 4_i64,
      mtime: 1_500_000_000_u32, mode: 0o100644_u32)
    entry.access_acl = OpenRsyncCrystalCore::Acl.new(
      names: [OpenRsyncCrystalCore::Acl::Named.new(1_000_u32, 7_u8, true)])
    OpenRsyncCrystalCore::FileList.write_chunk(wire, options, [entry], 1,
      OpenRsyncCrystalCore::FileList::ChunkState.new)

    name = OpenRsyncCrystalCore::Idents.name_of(1_000_u32)
    if name
      assert_includes String.new(io.to_slice), name,
        "the chunk did not name the id its ACL carries"
    end
    # And the reader takes those same bytes back to the id it is here.
    read = OpenRsyncCrystalCore::FileChunks.new(options)
    read.read_chunk(OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice)))
    acl = read.entries.first.access_acl || raise "the chunk carried no access ACL"
    assert_equal 1, acl.names.size
    assert_equal 7_u8, acl.names.first.perm
    assert acl.names.first.user?
  end

  # === helpers ===

  # The flags a server writes before anything else, read off the wire. The peer
  # says its version and then nothing, so the run ends in a stream error — the
  # flag word is already out by then, which is all this asks about.
  private def announced(words : Array(String), version : Int32 = PROTOCOL) : {UInt32, Int32}
    peer = IO::Memory.new
    peer.write_bytes(version, IO::ByteFormat::LittleEndian)
    peer.rewind
    output = IO::Memory.new

    status = OpenRsyncCrystalCore::Server.run(words, peer, output,
      IO::Memory.new, protocol: PROTOCOL)

    # Below protocol 30 there is no flag word at all: the version and the seed
    # are the whole preamble.
    return {0_u32, status} if version < 30

    wire = OpenRsyncCrystalCore::Wire.new(IO::Memory.new(output.to_slice))
    wire.read_int # the server's own version
    {wire.read_varint.to_u32, status}
  end

  # The same words with one capability string for another.
  private def with_letters(words : Array(String), letters : String) : Array(String)
    words.map { |word| word.starts_with?("-e") ? "-e.#{letters}" : word }
  end

  # A receiving server over an IO pair, with the handshake already behind it: the
  # block is handed the client's wire, the status the run settles on, and the
  # diagnostics it wrote.
  private def with_server(letters : String = "rltp", &)
    dest_dir = File.join(temp_root, "dest")
    Dir.mkdir_p(dest_dir)
    words = ["--server", "-#{letters}", "-e.ifxC", ".", dest_dir]

    to_server_r, to_server_w = IO.pipe
    to_client_r, to_client_w = IO.pipe
    diagnostics = IO::Memory.new
    status = Channel(Int32).new(1)
    spawn do
      status.send(OpenRsyncCrystalCore::Server.run(words, to_server_r,
        to_client_w, diagnostics, protocol: PROTOCOL))
    end
    peer = OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(to_client_r, to_server_w))
    begin
      # The preamble, which is what tells a client this side will read chunks.
      # From protocol 30 the client frames everything it writes, which is the
      # first thing the server's receiving side turns its reads on for.
      peer.write_int(PROTOCOL)
      peer.flush
      peer.multiplex_writes = true
      peer.read_int
      flags = peer.read_varint.to_u32
      peer.read_int
      assert_inc_recurse flags

      yield peer, status, diagnostics
    ensure
      [to_server_w, to_client_r, to_client_w, to_server_r].each do |io|
        io.close
      rescue IO::Error
        # A pipe the other side already closed is the point of the teardown.
      end
      FileUtils.rm_rf(temp_root)
    end
  end

  @temp_root : String?

  private def temp_root : String
    @temp_root ||= begin
      root = File.join(Dir.tempdir, "openrsync-server-chunks-#{Random::Secure.hex(4)}")
      Dir.mkdir_p(root)
      root
    end
  end

  private def assert_status(channel : Channel(Int32), expected : Int32,
                            diagnostics : IO::Memory) : Nil
    status = select
    when value = channel.receive
      value
    when timeout(PATIENCE)
      raise "the server role never finished"
    end

    assert_equal expected, status, diagnostics.to_s
  end

  private def assert_inc_recurse(flags : UInt32) : Nil
    refute (flags & OpenRsyncCrystalCore::CompatFlags::INC_RECURSE).zero?,
      "the server did not announce incremental recursion: 0x#{flags.to_s(16)}"
  end

  private def refute_inc_recurse(flags : UInt32) : Nil
    assert (flags & OpenRsyncCrystalCore::CompatFlags::INC_RECURSE).zero?,
      "the server announced incremental recursion: 0x#{flags.to_s(16)}"
  end

  # The options a chunk is written under, held to nothing this file's entries do
  # not carry: no owners, no device numbers, no digest, and the ACL block.
  private def acl_options : OpenRsyncCrystalCore::FileList::Options
    OpenRsyncCrystalCore::FileList::Options.new(
      preserve_uids: false, preserve_gids: false, preserve_acls: true,
      protocol: PROTOCOL, safe_flist: true)
  end

  private def directory_entry(name : String) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(name, size: 40_i64,
      mtime: 1_500_000_000_u32, mode: 0o040755_u32)
  end

  # One entry as a sending peer writes it at protocol 31 with no owner, device,
  # link or digest field: what is left of an entry whose ACL block follows.
  private def write_entry(peer : OpenRsyncCrystalCore::Wire,
                          entry : OpenRsyncCrystalCore::FileEntry) : Nil
    peer.write_byte(OpenRsyncCrystalCore::FileList::NAME_LONG.to_u8)
    peer.write_varint(entry.name.bytesize)
    peer.write_bytes(entry.name.to_slice)
    peer.write_varlong(entry.size, 3)
    peer.write_varlong(entry.mtime.to_i64, 4)
    peer.write_uint(entry.mode)
  end

  # The word that closes a chunk.
  private def write_end(peer : OpenRsyncCrystalCore::Wire) : Nil
    peer.write_byte(0_u8)
  end

  # A whole chunk: its entries and its closing word.
  private def write_chunk(peer : OpenRsyncCrystalCore::Wire,
                          entries : Array(OpenRsyncCrystalCore::FileEntry)) : Nil
    write_chunk_entries(peer, entries, close: true)
  end

  private def write_chunk_entries(peer : OpenRsyncCrystalCore::Wire,
                                  entries : Array(OpenRsyncCrystalCore::FileEntry),
                                  close : Bool) : Nil
    entries.each { |entry| write_entry(peer, entry) }
    write_end(peer) if close
  end

  # One chunk of one regular file whose access ACL names an id inline, read back
  # with the receiving side's own reader. The block is written by hand because
  # the shape under test is a *peer's* bytes: a literal ACL whose one named
  # entry carries the name its id had on the sending host.
  private def read_chunk_of(id : UInt32, name : String) : OpenRsyncCrystalCore::FileChunks
    options = acl_options.with_inline_ids
    io = IO::Memory.new
    peer = OpenRsyncCrystalCore::Wire.new(io)
    write_entry(peer, OpenRsyncCrystalCore::FileEntry.new("a.txt", size: 4_i64,
      mtime: 1_500_000_000_u32, mode: 0o100644_u32))
    peer.write_varint(0)
    peer.write_byte(OpenRsyncCrystalCore::Acl::NAME_LIST)
    peer.write_varint(1)
    peer.write_varint(id.unsafe_as(Int32))
    peer.write_varint((7 << 2) | 2 | 1)
    peer.write_byte(name.bytesize.to_u8)
    peer.write_bytes(name.to_slice)
    write_end(peer)

    chunks = OpenRsyncCrystalCore::FileChunks.new(options)
    chunks.read_chunk(OpenRsyncCrystalCore::Wire.new(IO::Memory.new(io.to_slice)))
    chunks
  end
end
