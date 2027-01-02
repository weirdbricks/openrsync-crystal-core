require "./spec_helper"
require "file_utils"

# The block list a request carries is the peer's to shape, and the widest
# shape the wire bounds allow is far past what any reading of it costs: on a
# push the sender reads and holds the receiver's list, so a hostile receiver
# can make it read a list and hold an array of blocks no transfer of the file
# asked for needs (findings CP-3, R2-4). The rows are bounded absolutely --
# a block shorter than the builder's minimum is refused where the file's size
# is named, and a count past MAX_BLOCK_LIST_ROWS is not held at all: the rows
# are drained without being retained and the file is answered whole (finding
# R3-3), so an honest destination basis over about 128 GiB, whose list
# describes more rows than the cap holds, still copies. The append prologue,
# which carries no rows, is bounded against the size of the file it was
# requested for.
class BlockListSizeTest < Minitest::Test
  # The widest prologue the wire bounds allow: the count bound with the
  # longest block the protocol allows, which describes 2^41 bytes.
  MAX_GEOMETRY = {1 << 24, 1 << 17, 16, 0}

  # A 16-byte prologue as both parsers read it: block count, block length,
  # checksum length, remainder, each a little-endian 32-bit integer.
  private def prologue(blksz : Int32, len : Int32, csum : Int32,
                       rem : Int32) : Bytes
    io = IO::Memory.new
    {blksz, len, csum, rem}.each do |value|
      io.write_bytes(value, IO::ByteFormat::LittleEndian)
    end
    io.to_slice
  end

  private def int_bytes(value : Int32) : Bytes
    bytes = Bytes.new(4)
    IO::ByteFormat::LittleEndian.encode(value, bytes)
    bytes
  end

  # `count` block rows of the width a prologue with that checksum length
  # carries: the fast checksum and the strong one, both zero. The rows stand
  # in for the ones a real peer streams behind the prologue; they are written
  # in 4096-row batches because a list past the row cap has millions.
  private def rows(count : Int32, csum : Int32) : Bytes
    io = IO::Memory.new
    row = Bytes.new(4 + csum)
    batch = Bytes.new(4096 * row.size)
    written = 0
    while written < count
      n = Math.min(4096, count - written)
      io.write(batch[0, n * row.size])
      written += n
    end
    io.to_slice
  end

  # A push of one 1-byte file whose one request is answered with `offer` and
  # `rows`, then the phase markers and the goodbye when `markers` is set.
  # The stub's writes all fit the pipe buffer, so no fiber reads them: what
  # this is about is what the sender reads and refuses, and its own answers
  # stay in the far pipe's buffer.
  private def push_with(root : String, offer : Bytes, rows : Bytes,
                        markers : Bool = false) : Exception?
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)))
    session.negotiate(OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL, 0x1234)
    sender = OpenRsyncCrystalCore::Sender.new(session,
      OpenRsyncCrystalCore::Options.new(recursive: true), ["#{root}/"],
      OpenRsyncCrystalCore::Rules.new)

    # The request: the file's index -- the transfer root sorts first, so the
    # file is index one -- the peer's block prologue and the rows behind it.
    # Protocol 27 names an index with a plain integer.
    peer_out.write(int_bytes(1))
    peer_out.write(offer)
    peer_out.write(rows)
    3.times { peer_out.write(int_bytes(-1)) } if markers
    # Closing the stub's write end means a sender that reads past the rows
    # actually sent meets a clean end of stream instead of blocking on rows
    # that never come.
    peer_out.close

    begin
      sender.run
      nil
    rescue error
      error
    ensure
      # The sender's answers stay in the far pipe's buffer and nothing reads
      # them back. Its read end is kept open for the run -- a named variable
      # here, so those writes buffer instead of meeting a closed pipe -- and
      # closed once the run is over.
      peer_in.close
    end
  end

  private def with_tree(&)
    root = File.join(Dir.tempdir, "openrsync-blksize-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      yield root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The finding's shape, after the fix: a 1-byte source, and a receiver
  # answering the only request with the widest geometry the bounds allow but
  # sending only eight of its rows. The sender no longer refuses the
  # prologue -- a past-cap list is answered whole -- so it drains toward the
  # declared count and meets the end of the stream: what the drain costs is
  # the wire, not a held block.
  def test_a_max_geometry_offer_with_short_rows_still_ends_in_a_hangup
    with_tree do |root|
      File.write(File.join(root, "a"), "x")
      blksz, len, csum, rem = MAX_GEOMETRY

      error = push_with(root, prologue(blksz, len, csum, rem), rows(8, csum))
      assert_instance_of OpenRsyncCrystalCore::ProtocolError, error
      assert_match(/hangup awaiting block information/, error.try(&.message) || "")
    end
  end

  # The control: an offer describing the file itself -- the geometry a
  # receiver's own builder produces for a 1-byte copy -- is read and
  # answered, so the check refuses only what no transfer of the file could
  # need.
  def test_an_offer_describing_the_file_itself_is_answered
    with_tree do |root|
      File.write(File.join(root, "a"), "x")

      error = push_with(root, prologue(1, 700, 2, 1), rows(1, 2),
        markers: true)
      assert_nil error
    end
  end

  # Reads an offer through the reader the sender uses, naming the file's size
  # (or not), at the protocol given.
  private def read_offer(offer : Bytes, rows : Bytes, expected : Int64?,
                         append : Bool = false,
                         protocol : Int32 = 27) : OpenRsyncCrystalCore::BlkSet
    stream = IO::Memory.new
    stream.write(offer)
    stream.write(rows)
    stream.rewind
    OpenRsyncCrystalCore::BlkSetReader.new(
      OpenRsyncCrystalCore::Wire.new(stream), "file", 16, append, protocol,
      expected).read
  end

  # The reader itself flags the widest geometry at the prologue, before a
  # single row is read: the rows of the finding's exploit are what the flag
  # spares this side from holding, and #read answers the list whole instead.
  def test_the_widest_geometry_is_flagged_at_the_prologue
    blksz, len, csum, rem = MAX_GEOMETRY

    reader = OpenRsyncCrystalCore::BlkSetReader.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(prologue(blksz, len, csum, rem))),
      "file", 16, false, 27, 1_i64)
    reader.read_meta
    assert reader.rows_past_cap?
  end

  # The flag does not depend on the protocol: at 30 the block-length bound is
  # tighter, but the widest geometry's length still sits inside it, and the
  # row count is what flags it there too.
  def test_the_widest_geometry_is_flagged_at_protocol_30_too
    blksz, len, csum, rem = MAX_GEOMETRY

    reader = OpenRsyncCrystalCore::BlkSetReader.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(prologue(blksz, len, csum, rem))),
      "file", 16, false, 30, 1_i64)
    reader.read_meta
    assert reader.rows_past_cap?
  end

  # A destination block list can describe far more bytes than the source file
  # being pushed over it -- replacing a rotated file with a much smaller one
  # (finding R2-3). The list's rows, not its described total, are bounded, so
  # this 2 MiB destination's list is read for an 8 KiB source.
  def test_a_destination_larger_than_the_source_is_read
    offer = prologue(1441, 1456, 2, 0)

    set = read_offer(offer, rows(1441, 2), 8192_i64)
    assert_equal 1441_i64 * 1456, set.size
  end

  # A receiver whose copy grew between runs describes more than the file it
  # was requested for, and the check must not refuse it: the offer below is
  # the geometry a real builder produces for a 4000-byte copy of a file now
  # 3004 bytes, the shape `interop_basis_changed_spec` measures against stock.
  def test_an_offer_for_a_copy_that_grew_between_runs_is_read
    offer = prologue(6, 700, 2, 500)

    set = read_offer(offer, rows(6, 2), 3004_i64)
    assert_equal 4000_i64, set.size
  end

  # A block list's row count is bounded absolutely: a list at the cap is
  # held, and one past it is flagged -- and the row-at-a-time methods refuse
  # a flagged list rather than holding it past the cap.
  def test_the_row_cap_sits_at_the_maximum_list_rows
    cap = OpenRsyncCrystalCore::BlkSet::MAX_BLOCK_LIST_ROWS

    at_cap = OpenRsyncCrystalCore::BlkSetReader.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(prologue(cap, 700, 2, 0))),
      "file", 16, false, 27, 1_i64)
    at_cap.read_meta
    refute at_cap.rows_past_cap?

    past = OpenRsyncCrystalCore::BlkSetReader.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(prologue(cap + 1, 700, 2, 0))),
      "file", 16, false, 27, 1_i64)
    past.read_meta
    assert past.rows_past_cap?
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /past the/) do
      past.read_blocks
    end
  end

  # An append's prologue total accounts for the last partial block, and the
  # bound sits at the factor and slack: one byte inside is read, one past is
  # refused.
  def test_the_total_accounts_for_the_last_partial_block
    blksz, len, csum, _rem = MAX_GEOMETRY
    rem = len - 1
    described = OpenRsyncCrystalCore::BlkSet.prefix_length(blksz, len, rem)
    assert_equal (blksz.to_i64 * len) - (len - rem), described

    slack = OpenRsyncCrystalCore::BlkSet::SIZE_SLACK
    factor = OpenRsyncCrystalCore::BlkSet::SIZE_FACTOR
    boundary = (described - slack + (factor - 1)) // factor
    offer = prologue(blksz, len, csum, rem)

    OpenRsyncCrystalCore::BlkSetReader.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(offer)), "file", 16,
      true, 27, boundary).read_meta
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /describes/) do
      OpenRsyncCrystalCore::BlkSetReader.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new(offer)), "file", 16,
        true, 27, boundary - 1).read_meta
    end
  end

  # An append's prologue stands alone, and the same consistency question
  # answers it: the prefix it describes is the destination's own length, and
  # one wildly past the file it was requested for is refused before the file
  # is sent from there.
  def test_an_append_prologue_wider_than_the_file_is_refused
    blksz, len, csum, rem = MAX_GEOMETRY
    stream = IO::Memory.new(prologue(blksz, len, csum, rem))

    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /describes/) do
      OpenRsyncCrystalCore::BlkSetReader.new(
        OpenRsyncCrystalCore::Wire.new(stream), "file", 16, true, 27,
        1_i64).read_meta
    end

    # The geometry a real append produces for a 1-byte destination reads, and
    # the file is sent from past its one byte.
    stream = IO::Memory.new(prologue(1, 700, 2, 1))
    reader = OpenRsyncCrystalCore::BlkSetReader.new(
      OpenRsyncCrystalCore::Wire.new(stream), "file", 16, true, 27, 1_i64)
    reader.read_meta
    assert_equal 1_i64, reader.append_prefix
    assert_equal OpenRsyncCrystalCore::BlkSetReader::State::Done, reader.state
  end

  # The row cap is the sender's alone: it applies to a reader that is not
  # named a file size too (finding R3-4 -- without it, only the wire's own
  # count bound applied, and that holds some seventeen million rows). The
  # length floor is asked for by a caller that named the file, and a reader
  # no caller tied to a file reads the geometry the wire bounds allow.
  def test_the_row_cap_applies_without_a_file_size_named
    offer = prologue(3000, 700, 2, 0)

    set = read_offer(offer, rows(3000, 2), nil)
    assert_equal 3000, set.blksz
    assert_equal 2_100_000_i64, set.size

    # With a file size named, a destination list that is not wildly past the
    # rows' absolute cap still reads (a larger destination is an honest push).
    set = read_offer(offer, rows(3000, 2), 1_i64)
    assert_equal 2_100_000_i64, set.size

    past = prologue(OpenRsyncCrystalCore::BlkSet::MAX_BLOCK_LIST_ROWS + 1, 700, 2, 0)
    [200_i64 * 1024 * 1024 * 1024, 1_i64, nil].each do |expected|
      reader = OpenRsyncCrystalCore::BlkSetReader.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new(past)), "file", 16,
        false, 27, expected)
      reader.read_meta
      assert reader.rows_past_cap?, "expected #{expected}"
    end

    # The floor: a block below the builder's minimum is refused where the
    # file is named, and the builder's own minimum reads.
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /shorter than/) do
      read_offer(prologue(10, 512, 2, 0), rows(10, 2), 1_i64)
    end
    assert_equal 10, read_offer(prologue(10, 512, 2, 0), rows(10, 2), nil).blksz
    read_offer(prologue(10, 700, 2, 0), rows(10, 2), 1_i64)
  end

  # The total's bound counts the bytes a geometry describes, but reading a
  # list costs one wire read and one held entry per row, not per byte
  # (finding R2-4): 2^24 blocks of one byte describe 16 MiB -- inside the
  # total's bound for any file of a megabyte or more -- while their rows are
  # a wire read and an object each for a file of any size. No builder settles
  # below #BLOCK_SIZE_MIN unless it was told a block size that small, so a
  # block shorter than the builder's own minimum is refused at the prologue,
  # before a single row is read.
  def test_one_byte_blocks_are_refused_at_the_prologue
    offer = prologue(1 << 24, 1, 2, 0)
    two_mib = 2_i64 * 1024 * 1024

    # The described total alone passes for this file: the refusal has to come
    # from the rows' cost, not from the total again.
    described = OpenRsyncCrystalCore::BlkSet.prefix_length(1 << 24, 1, 0)
    assert described <= two_mib * OpenRsyncCrystalCore::BlkSet::SIZE_FACTOR +
                        OpenRsyncCrystalCore::BlkSet::SIZE_SLACK

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::BlkSetReader.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new(offer)), "file", 16,
        false, 27, two_mib).read_meta
    end
    assert_match(/shorter than/, error.message)
  end

  # The same shape end to end: a push of a 2 MiB file whose one request is
  # answered with the row-flood prologue and no rows behind it. The sender
  # must refuse the prologue itself -- the run must not reach the rows, whose
  # absence would otherwise answer the question with a hangup instead.
  def test_the_row_flood_is_refused_before_any_row_is_read
    with_tree do |root|
      File.write(File.join(root, "a"), "x" * (2 * 1024 * 1024))

      error = push_with(root, prologue(1 << 24, 1, 2, 0), Bytes.empty)
      assert_instance_of OpenRsyncCrystalCore::ProtocolError, error
      assert_match(/shorter than/, error.try(&.message) || "")
    end
  end

  # The controls the rows' bound must not touch: a list cut at a large block
  # -- the geometry --block-size=65536 produces for an 8 MiB copy -- and one
  # at the builder's own minimum over a count within what the file's size can
  # justify, both read.
  def test_a_large_block_and_a_minimum_block_list_are_read
    eight_mib = 8_i64 * 1024 * 1024
    big = read_offer(prologue(128, 65_536, 2, 0), rows(128, 2), eight_mib)
    assert_equal 8_i64 * 1024 * 1024, big.size
    assert_equal 65_536, big.len

    one_mib = 1_i64 * 1024 * 1024
    small = read_offer(prologue(1500, 700, 2, 0), rows(1500, 2), one_mib)
    assert_equal 1_050_000_i64, small.size
  end

  # An honest destination basis over about 128 GiB describes more rows than
  # the cap holds (finding R3-3): the geometry of a 200 GiB copy at the
  # protocol's own 128 KiB block is 1,638,400 rows. It is accepted -- not
  # refused -- and answered with the whole file: the set declares no blocks,
  # the prologue rides along as a byte-identical echo, and every row was
  # drained without being held. The cap needs no file size, so the answer is
  # the same with none named, and the same for a source far smaller than the
  # basis it replaces (finding R2-3).
  def test_a_200gib_basis_geometry_is_accepted_and_answered_whole
    rows_count = (200_i64 * 1024 * 1024 * 1024 // 131_072).to_i
    offer = prologue(rows_count, 131_072, 2, 0)
    stream = IO::Memory.new
    stream.write(offer)
    stream.write(rows(rows_count, 2))

    [200_i64 * 1024 * 1024 * 1024, 1_i64, nil].each do |expected|
      stream.rewind
      reader = OpenRsyncCrystalCore::BlkSetReader.new(
        OpenRsyncCrystalCore::Wire.new(stream), "file", 16, false, 30, expected)
      reader.read_meta
      assert reader.rows_past_cap?, "expected #{expected}"

      set = reader.read
      assert_equal 0, set.blksz
      assert_equal offer, set.ack_bytes
      assert_equal stream.size, stream.pos, "expected #{expected}"
    end
  end

  # The fallback end to end: a push of a 1-byte file whose one request
  # carries a past-cap list with all of its rows on the wire. The sender
  # drains the rows without holding them and answers the file whole -- the
  # prologue echoed byte-identically, then the file as one literal run and
  # its digest. The rows are some ten megabytes of pipe, so the stub writes
  # them in a fiber while the sender drains, and reads the answer back.
  def test_a_list_past_the_cap_is_answered_with_the_whole_file
    with_tree do |root|
      File.write(File.join(root, "a"), "x")
      rows_count = (200_i64 * 1024 * 1024 * 1024 // 131_072).to_i
      offer = prologue(rows_count, 131_072, 2, 0)
      rows = rows(rows_count, 2)

      ours_in, peer_out = IO.pipe
      peer_in, ours_out = IO.pipe
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)))
      session.negotiate(OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL, 0x1234)
      options = OpenRsyncCrystalCore::Options.new(recursive: true)
      sender = OpenRsyncCrystalCore::Sender.new(session, options,
        ["#{root}/"], OpenRsyncCrystalCore::Rules.new)

      done = Channel(Exception?).new(1)
      spawn do
        peer_out.write(int_bytes(1))
        peer_out.write(offer)
        peer_out.write(rows)
        3.times { peer_out.write(int_bytes(-1)) }
        peer_out.close

        wire = OpenRsyncCrystalCore::Wire.new(
          SpecDuplex.new(peer_in, IO::Memory.new))
        OpenRsyncCrystalCore::FileList.read(wire, options.flist_options)
        raise "io error count" unless wire.read_int.zero?
        raise "answered out of order" unless wire.read_int == 1
        ack = wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE)
        raise "the sender did not echo the geometry" unless ack == offer
        tokens = [] of Int32
        loop do
          token = wire.read_int
          tokens << token
          break if token.zero?
          wire.read_bytes(token) if token > 0
        end
        raise "expected one literal run" unless tokens == [1, 0]
        wire.read_bytes(OpenRsyncCrystalCore::FileEntry::DIGEST_SIZE)
        done.send(nil)
      rescue error
        done.send(error)
      end

      sender.run
      if error = done.receive
        raise error
      end
      peer_in.close
      ours_out.close
    end
  end
end
