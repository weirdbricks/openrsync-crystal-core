require "./spec_helper"
require "file_utils"

# The block list a request carries is the peer's to shape, and the widest
# shape the wire bounds allow is far past what any file of the transfer could
# hold (finding CP-3): on a push the sender reads and holds the receiver's
# list, so a hostile receiver can make it read a list and hold an array of
# blocks no transfer of the file asked for needs. The widest bound-legal
# prologue -- the count bound with the longest block the protocol allows --
# describes 2^41 bytes and costs a wire read and a block entry per one of
# them, for a file of any size. The sender therefore cross-checks the
# prologue's geometry against the size of the file the request names, and
# refuses at the prologue, before a single block row is read.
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
  # carries: the fast checksum and the strong one. The rows stand in for the
  # ones a real peer streams behind the prologue; the check under test must
  # refuse before any of them is read.
  private def rows(count : Int32, csum : Int32) : Bytes
    io = IO::Memory.new
    count.times do
      io.write_bytes(0_u32, IO::ByteFormat::LittleEndian)
      io.write(Bytes.new(csum))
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
    # Closing the stub's write end means a sender that walks past the
    # prologue meets a clean end of stream instead of blocking on rows that
    # never come; the fix must refuse at the prologue, before any of this.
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

  # The finding's shape: a 1-byte source, and a receiver answering the only
  # request with the widest geometry the bounds allow. The sender must
  # refuse the prologue itself -- before it reads a row -- because the rows'
  # count is past what a block list read may carry.
  def test_a_max_geometry_offer_for_a_one_byte_file_is_refused
    with_tree do |root|
      File.write(File.join(root, "a"), "x")
      blksz, len, csum, rem = MAX_GEOMETRY

      error = push_with(root, prologue(blksz, len, csum, rem), rows(8, csum))
      assert_instance_of OpenRsyncCrystalCore::ProtocolError, error
      message = error.try(&.message) || ""
      assert_match(/blocks/, message)
      assert_match(/1-byte/, message)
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

  # The reader itself refuses the widest geometry at the prologue, with no
  # row behind it to read: the rows of the finding's exploit are what the
  # refusal spares this side, so the prologue alone must be enough to refuse.
  def test_the_widest_geometry_is_refused_at_the_prologue
    blksz, len, csum, rem = MAX_GEOMETRY

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      read_offer(prologue(blksz, len, csum, rem), Bytes.empty, 1_i64)
    end
    assert_match(/blocks/, error.message)
    assert_match(/1-byte/, error.message)
  end

  # The refusal does not depend on the protocol: at 30 the block-length bound
  # is tighter, but the widest geometry's length still sits inside it, and the
  # row count is what refuses it there too.
  def test_the_widest_geometry_is_refused_at_protocol_30_too
    blksz, len, csum, rem = MAX_GEOMETRY

    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /blocks/) do
      read_offer(prologue(blksz, len, csum, rem), Bytes.empty, 1_i64,
        protocol: 30)
    end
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

  # A block list's row count is bounded absolutely: one at the cap is read,
  # one past it is refused at the prologue.
  def test_the_row_cap_sits_at_the_maximum_list_rows
    cap = OpenRsyncCrystalCore::BlkSet::MAX_BLOCK_LIST_ROWS
    offer = prologue(cap, 700, 2, 0)
    OpenRsyncCrystalCore::BlkSetReader.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new(offer)), "file", 16,
      false, 27, 1_i64).read_meta

    past = prologue(cap + 1, 700, 2, 0)
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /blocks/) do
      OpenRsyncCrystalCore::BlkSetReader.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new(past)), "file", 16,
        false, 27, 1_i64).read_meta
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

  # The check is the sender's: a reader that is not named a file size reads
  # what the wire bounds alone allow, as before, and one that is refuses a
  # list past the row cap those bounds alone would have passed.
  def test_a_reader_without_a_file_size_keeps_the_bounds_only
    offer = prologue(3000, 700, 2, 0)

    set = read_offer(offer, rows(3000, 2), nil)
    assert_equal 3000, set.blksz
    assert_equal 2_100_000_i64, set.size

    # With a file size named, a destination list that is not wildly past the
    # rows' absolute cap still reads (a larger destination is an honest push).
    set = read_offer(offer, rows(3000, 2), 1_i64)
    assert_equal 2_100_000_i64, set.size

    past = prologue(OpenRsyncCrystalCore::BlkSet::MAX_BLOCK_LIST_ROWS + 1, 700, 2, 0)
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /blocks/) do
      read_offer(past, Bytes.empty, 1_i64)
    end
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
end
