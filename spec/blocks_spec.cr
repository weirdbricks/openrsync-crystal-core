require "./spec_helper"
require "file_utils"
require "../src/openrsync_crystal_core/blocks"

alias Blk = OpenRsyncCrystalCore::Blk
alias BlkSet = OpenRsyncCrystalCore::BlkSet
alias BlkSetReader = OpenRsyncCrystalCore::BlkSetReader
alias BlkMatcher = OpenRsyncCrystalCore::BlkMatcher
alias BlkSource = OpenRsyncCrystalCore::BlkSource
alias Chunks = OpenRsyncCrystalCore::Chunks

# Block transfer (`blocks.c`): the ack/prologue codec, the block list reader,
# and the sender's delta matcher.
class BlocksTest < Minitest::Test
  # Checksum seed the C goldens were captured with.
  SEED = 0x01020304

  # Byte `i` of every fixture image, the same pattern the C harness filled its
  # buffers with: 03 0a 11 18 1f 26 2d 34 3b 42 49 50 ...
  private def pattern(size : Int32) : Bytes
    Bytes.new(size) { |i| ((i * 7 + 3) & 0xff).to_u8 }
  end

  # The block set the receiver builds for the copy it already has, laid out as
  # `uploader.c`'s `init_blkset()`/`init_blk()` do: blocks of `len` bytes with
  # the last one short, the fast checksum and the seed-suffixed strong digest
  # of each piece.
  private def block_set(data : Bytes, len : Int32, csum = 16) : BlkSet
    blksz = len.zero? ? 0 : data.size // len
    rem = len.zero? ? 0 : (blksz == 0 ? data.size : data.size % len)
    blksz += 1 unless rem.zero?

    blks = Array(Blk).new(blksz)
    offs = 0_i64
    blksz.times do |i|
      length = (i == blksz - 1 && !rem.zero?) ? rem : len
      piece = data[offs.to_i32, length]
      blks << Blk.new(offs, i, length, Checksum.fast(piece),
        Checksum.block(piece, SEED)[0, csum])
      offs += length
    end

    BlkSet.new(blksz, len, csum, rem, blks, offs)
  end

  # Rebuilds a sender file from the matcher's operations the way the receiver
  # does: literals out of the sender's own image, block tokens out of the
  # receiver's copy. A step names a range in the file rather than the bytes,
  # so both images are the caller's.
  private def rebuild(steps : Array(BlkMatcher::Step), sender : Bytes, set : BlkSet,
                      basis : Bytes) : Bytes
    io = IO::Memory.new
    steps.each do |step|
      io.write(step.literal(sender))
      idx = step.index
      next if idx.nil?

      blk = set.blks[idx]
      io.write(basis[blk.offs.to_i32, blk.len])
    end
    io.to_slice
  end

  # Joins byte runs, for the images that are one piece plus another.
  private def concat(*parts : Bytes) : Bytes
    io = IO::Memory.new
    parts.each { |part| io.write(part) }
    io.to_slice
  end

  # Compact rendering of an operation sequence, "<literal hex>/<token>", with
  # each literal cut out of the sender's image.
  private def describe(steps : Array(BlkMatcher::Step), sender : Bytes) : Array(String)
    steps.map { |step| "#{step.literal(sender).hexstring}/#{step.token}" }
  end

  # The fields of each block that the wire or the matcher ever looks at.
  private def describe_blocks(blocks : Array(Blk)) : Array({Int64, Int32, Int32, UInt32, String})
    blocks.map { |blk| {blk.offs, blk.idx, blk.len, blk.chksum_short, blk.chksum_long.hexstring} }
  end

  private def match(data : Bytes, set : BlkSet) : BlkMatcher
    BlkMatcher.new(set, data, SEED)
  end

  private def read_list(stream : Bytes,
                        protocol : Int32 = OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL) : BlkSet
    BlkSetReader.new(Wire.new(IO::Memory.new(stream)), "file",
      BlkSet::MAX_CSUM, false, protocol).read
  end

  # Captured from openrsync's own `blk_recv_ack()`, keyed by the four values it
  # writes (block count, block length, checksum length, remainder): an empty
  # set, a 24-byte basis in three 8-byte blocks with a 16-byte checksum, a
  # 37-byte basis in two 16-byte blocks plus a 5-byte remainder with a 4-byte
  # checksum, and a 1-byte basis.
  ACK_GOLDENS = {
    {0, 0, 0, 0}  => "00000000000000000000000000000000",
    {3, 8, 16, 0} => "03000000080000001000000000000000",
    {3, 16, 4, 5} => "03000000100000000400000005000000",
    {1, 1, 16, 0} => "01000000010000001000000000000000",
  }

  def test_ack_bytes_match_openrsync
    ACK_GOLDENS.each do |(blksz, len, csum, rem), hex|
      assert_equal hex, BlkSet.new(blksz, len, csum, rem).ack_bytes.hexstring,
        "blksz=#{blksz} len=#{len} csum=#{csum} rem=#{rem}"
    end
  end

  def test_ack_round_trips
    ACK_GOLDENS.each_key do |blksz, len, csum, rem|
      set = BlkSet.read_ack(Wire.new(IO::Memory.new(BlkSet.new(blksz, len, csum, rem).ack_bytes)))
      assert_equal blksz, set.blksz
      assert_equal len, set.len
      assert_equal csum, set.csum
      assert_equal rem, set.rem
      assert_empty set.blks
    end
  end

  # `blk_send_ack()`'s checks, confirmed against the real C by feeding it these
  # same 16 bytes: everything but the last two rows is rejected there too.
  def test_ack_validation
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /remainder/) do
      BlkSet.from_ack("03000000100000000400000010000000".hexbytes)
    end
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /remainder/) do
      BlkSet.from_ack("03000000100000000400000011000000".hexbytes)
    end
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /checksum length/) do
      BlkSet.from_ack("03000000100000001100000000000000".hexbytes)
    end
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /negative/) do
      BlkSet.from_ack("ffffffff100000000400000000000000".hexbytes)
    end
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /negative/) do
      BlkSet.from_ack("0300000010000000ffffffff00000000".hexbytes)
    end
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /expected 16/) do
      BlkSet.from_ack(Bytes.new(15))
    end
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /hangup/) do
      BlkSet.read_ack(Wire.new(IO::Memory.new(Bytes.new(8))))
    end

    # A zero block length skips the remainder check, and a full-length
    # checksum is fine, both as in the C.
    BlkSet.from_ack("03000000000000000400000010000000".hexbytes)
    assert_equal 16, BlkSet.from_ack("03000000100000001000000000000000".hexbytes).csum
  end

  # The receiver sizes the buffer a block token is read into from the echoed
  # prologue, and the peer echoes what it likes, so the same bounds the block
  # list reader applies have to hold here. The block cap is the peer's: 128 KiB
  # from protocol 30 and stock's 512 MiB below it.
  def test_a_hostile_ack_geometry_is_refused
    # One block of 128 KiB + 1 bytes at protocol 30, then a list of 16M + 1.
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /block length/) do
      BlkSet.from_ack("01000000010002011000000000000000".hexbytes, protocol: 30)
    end
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /more than/) do
      BlkSet.from_ack("01000001080000001000000000000000".hexbytes)
    end
    # Below 30 the cap is 512 MiB, so one over it is still refused.
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /block length/) do
      BlkSet.from_ack("01000000010000201000000000000000".hexbytes, protocol: 27)
    end

    # Each bound itself is allowed, and a block the protocol-30 peer refuses
    # is fine on an older one.
    assert_equal BlkSet::MAX_BLOCK_LEN_30,
      BlkSet.from_ack("01000000000002001000000000000000".hexbytes, protocol: 30).len
    assert_equal BlkSet::MAX_BLOCK_LEN,
      BlkSet.from_ack("01000000000000201000000000000000".hexbytes, protocol: 27).len
    assert_equal 2_097_152,
      BlkSet.from_ack("01000000000020001000000000000000".hexbytes, protocol: 27).len
  end

  # Block lists as the receiver writes them, fed back through the real
  # `blk_recv()` to confirm the parse: the prologue is exactly `blk_recv_ack()`
  # output (see ACK_GOLDENS), and each block follows as its fast checksum in a
  # 32-bit integer plus `csum` bytes of strong checksum, which is what
  # `blk_recv()` reads. The expectations in #list_goldens are that C run's
  # output.

  # The empty case: `blk_recv_ack()` for a receiver with nothing to offer.
  LIST_EMPTY = "00000000000000000000000000000000"

  # A 24-byte file in three 8-byte blocks, each block its fast checksum as a
  # 32-bit integer then sixteen strong checksum bytes.
  LIST_THREE_BLOCKS = [
    "03000000080000001000000000000000",
    "dc00b802", "63ef4f6b1f5e9c8607590f2db02f4ba6",
    "9c02980a", "7361f3126247fc9e734b114926c46536",
    "5cfe78fd", "82de16fac3ac511208a1944d8f5c07fa",
  ].join

  # A 37-byte file: two 16-byte blocks, a 5-byte remainder, four-byte digests.
  LIST_SHORT_FINAL = [
    "03000000100000000400000005000000",
    "78033014", "dbd332ac",
    "78fcb0e6", "9659db04",
    "b5ffd9fe", "b1ff800b",
  ].join

  # A single one-byte block.
  LIST_ONE_BYTE = [
    "01000000010000001000000000000000",
    "03000300", "309ccf6f4415b69196a9e8bcf6f1ef82",
  ].join

  private def list_goldens
    {
      "empty" => {
        hex: LIST_EMPTY,
        blksz: 0, len: 0, csum: 0, rem: 0, size: 0_i64,
        blocks: [] of {Int64, Int32, Int32, UInt32, String},
      },
      "three-blocks" => {
        hex: LIST_THREE_BLOCKS,
        blksz: 3, len: 8, csum: 16, rem: 0, size: 24_i64,
        blocks: [
          {0_i64, 0, 8, 0x02b800dc_u32, "63ef4f6b1f5e9c8607590f2db02f4ba6"},
          {8_i64, 1, 8, 0x0a98029c_u32, "7361f3126247fc9e734b114926c46536"},
          {16_i64, 2, 8, 0xfd78fe5c_u32, "82de16fac3ac511208a1944d8f5c07fa"},
        ],
      },
      "short-final-and-short-checksum" => {
        hex: LIST_SHORT_FINAL,
        blksz: 3, len: 16, csum: 4, rem: 5, size: 37_i64,
        blocks: [
          {0_i64, 0, 16, 0x14300378_u32, "dbd332ac"},
          {16_i64, 1, 16, 0xe6b0fc78_u32, "9659db04"},
          {32_i64, 2, 5, 0xfed9ffb5_u32, "b1ff800b"},
        ],
      },
      "one-byte" => {
        hex: LIST_ONE_BYTE,
        blksz: 1, len: 1, csum: 16, rem: 0, size: 1_i64,
        blocks: [
          {0_i64, 0, 1, 0x00030003_u32, "309ccf6f4415b69196a9e8bcf6f1ef82"},
        ],
      },
    }
  end

  def test_block_list_reads_match_openrsync
    list_goldens.each do |name, golden|
      set = read_list(golden[:hex].hexbytes)

      assert_equal golden[:blksz], set.blksz, name
      assert_equal golden[:len], set.len, name
      assert_equal golden[:csum], set.csum, name
      assert_equal golden[:rem], set.rem, name
      assert_equal golden[:size], set.size, name
      assert_equal golden[:blocks].size, set.blks.size, name

      golden[:blocks].zip(set.blks).each do |(offs, idx, len, fast, strong), blk|
        assert_equal offs, blk.offs, "#{name} block #{idx} offset"
        assert_equal idx, blk.idx, "#{name} block #{idx} index"
        assert_equal len, blk.len, "#{name} block #{idx} length"
        assert_equal fast, blk.chksum_short, "#{name} block #{idx} fast checksum"
        assert_equal strong, blk.chksum_long.hexstring, "#{name} block #{idx} strong checksum"
      end
    end
  end

  # The strong checksums on the wire are the seed-suffixed ones, so recovering
  # them from the receiver's image is what checks the port.
  def test_block_strong_checksums_are_seeded_digests
    data = pattern(24)
    set = read_list(LIST_THREE_BLOCKS.hexbytes)

    set.blks.each do |blk|
      piece = data[blk.offs.to_i32, blk.len]
      assert_equal Checksum.block(piece, SEED), blk.chksum_long
      assert_equal Checksum.fast(piece), blk.chksum_short
    end
  end

  def test_block_list_is_read_one_block_at_a_time
    reader = BlkSetReader.new(Wire.new(IO::Memory.new(LIST_SHORT_FINAL.hexbytes)), "file")

    assert_equal BlkSetReader::State::Meta, reader.state
    reader.read_meta
    assert_equal BlkSetReader::State::Blocks, reader.state
    assert_equal 3, reader.blksz
    assert_equal 16, reader.len
    assert_equal 4, reader.csum
    assert_equal 5, reader.rem

    first = reader.read_block
    refute_nil first
    assert_equal 0, first.try(&.idx)
    assert_equal 0_i64, first.try(&.offs)
    assert_equal 16_i64, reader.offs

    second = reader.read_block
    assert_equal 1, second.try(&.idx)
    assert_equal 32_i64, reader.offs

    third = reader.read_block
    assert_equal 2, third.try(&.idx)
    assert_equal 5, third.try(&.len)
    assert_equal 37_i64, reader.offs
    assert_equal BlkSetReader::State::Done, reader.state

    assert_nil reader.read_block
    assert_equal 37_i64, reader.block_set.size
  end

  # A partly read set is what the C hands back from `blk_recv()` before the
  # list is complete: no total size yet.
  def test_partially_read_set_has_no_size
    reader = BlkSetReader.new(Wire.new(IO::Memory.new(
      LIST_THREE_BLOCKS.hexbytes)), "file")
    reader.read_block

    assert_equal 1, reader.block_set.blks.size
    assert_equal 0_i64, reader.block_set.size
  end

  # The peer is hostile, so everything `blk_recv()` asserts or errors on is a
  # protocol error here.
  def test_block_list_validation
    # remainder == block length
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /remainder/) do
      read_list("01000000080000001000000008000000".hexbytes)
    end
    # remainder > block length
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /remainder/) do
      read_list("01000000080000001000000009000000".hexbytes)
    end
    # a block that would have zero length
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /zero length/) do
      read_list("01000000000000001000000000000000".hexbytes)
    end
    # checksum longer than a digest (CVE-2024-12084's shape)
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /checksum length/) do
      read_list("01000000080000001100000000000000".hexbytes)
    end
    # negative block count
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /negative/) do
      read_list("ffffffff080000001000000000000000".hexbytes)
    end
    # prologue cut short
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /hangup awaiting block prologue/) do
      read_list("01000000080000001000".hexbytes)
    end
    # blocks cut short
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /hangup awaiting block information/) do
      read_list("0300000008000000100000000000000003000300".hexbytes)
    end
    # a block length no run asks for: the sender sizes its window from it.
    # At protocol 30 the limit is 128 KiB, and at 27 it is 512 MiB.
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /block length/) do
      read_list("01000000010002011000000000000000".hexbytes, 30)
    end
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /block length/) do
      read_list("01000000010000201000000000000000".hexbytes, 27)
    end
    # a block count no run asks for: it would size the loop over the list
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /more than/) do
      read_list("01000001080000001000000000000000".hexbytes)
    end
  end

  def test_empty_list_needs_only_the_prologue
    set = read_list(Bytes.new(BlkSet::ACK_SIZE))
    assert_equal 0, set.blksz
    assert_empty set.blks
    assert_equal 0_i64, set.size
  end

  # The op sequences below are what the real `blk_match()` emitted when its
  # harness ran these exact cases over an mmap of the sender image: one line
  # per call, "literal/token". Token `-(idx + 1)` means "copy block idx",
  # token 0 ends the file.
  def test_identical_file_is_all_matches
    basis = pattern(12)
    set = block_set(basis, 4)
    matcher = match(basis, set)

    assert_equal ["/-1", "/-2", "/-3", "/0"], describe(matcher.steps, basis)
    assert_equal 0_i64, matcher.dirty
    assert_equal 12_i64, matcher.total
    assert_equal 12_i64, matcher.matched
  end

  def test_one_changed_byte_in_the_middle
    basis = pattern(12)
    changed = basis.dup
    changed[6] = 0xee_u8
    set = block_set(basis, 4)
    matcher = match(changed, set)
    steps = matcher.steps

    # Block 0 still matches, block 1 does not, and the run of changed bytes is
    # sent as a literal ahead of the match for block 2. The changed byte is
    # inside the literal, not the matched block.
    assert_equal ["/-1", "1f26ee34/-3", "/0"], describe(steps, changed)
    assert_equal 4_i64, matcher.dirty
    assert_equal 12_i64, matcher.total
    assert_equal 8_i64, matcher.matched
    assert_equal changed, rebuild(steps, changed, set, basis)
  end

  def test_shifted_by_one_byte
    basis = pattern(12)
    shifted = concat(Bytes[0x58], basis)
    set = block_set(basis, 4)
    matcher = match(shifted, set)
    steps = matcher.steps

    # The leading byte is the only literal: the rolling checksum slides one
    # byte and every block is found again.
    assert_equal ["58/-1", "/-2", "/-3", "/0"], describe(steps, shifted)
    assert_equal 1_i64, matcher.dirty
    assert_equal 13_i64, matcher.total
    assert_equal 12_i64, matcher.matched
    assert_equal shifted, rebuild(steps, shifted, set, basis)
  end

  def test_empty_sender_file
    basis = pattern(12)
    set = block_set(basis, 4)
    matcher = match(Bytes.empty, set)
    steps = matcher.steps

    assert_equal ["/0"], describe(steps, Bytes.empty)
    assert_equal 0_i64, matcher.dirty
    assert_equal 0_i64, matcher.total
    assert_equal 0_i64, matcher.matched
    assert_equal Bytes.empty, rebuild(steps, Bytes.empty, set, basis)
  end

  def test_sender_shorter_than_one_block
    basis = pattern(12)
    set = block_set(basis, 4)
    matcher = match(basis[0, 3], set)
    steps = matcher.steps

    # Nothing can match inside the last block, so the whole file is a literal.
    assert_equal ["030a11/0"], describe(steps, basis[0, 3])
    assert_equal 3_i64, matcher.dirty
    assert_equal 3_i64, matcher.total
    assert_equal 0_i64, matcher.matched
    assert_equal basis[0, 3], rebuild(steps, basis[0, 3], set, basis)
  end

  def test_last_partial_block
    basis = pattern(10)
    set = block_set(basis, 4)

    assert_equal 3, set.blksz
    assert_equal 2, set.rem
    assert_equal [4, 4, 2], set.blks.map(&.len)

    matcher = match(basis, set)
    steps = matcher.steps

    assert_equal ["/-1", "/-2", "/-3", "/0"], describe(steps, basis)
    assert_equal 10_i64, matcher.matched
    assert_equal basis, rebuild(steps, basis, set, basis)
  end

  def test_receiver_without_blocks_sends_the_whole_file
    set = block_set(Bytes.empty, 0)
    matcher = match(pattern(6), set)
    steps = matcher.steps

    assert_equal ["030a11181f26/0"], describe(steps, pattern(6))
    assert_equal 6_i64, matcher.dirty
    assert_equal 6_i64, matcher.total
    assert_equal 0_i64, matcher.matched
    assert_equal pattern(6), rebuild(steps, pattern(6), set, Bytes.empty)
  end

  def test_nothing_matches
    basis = pattern(12)
    other = Bytes.new(12) { |i| (0xa0 + i).to_u8 }
    set = block_set(basis, 4)
    matcher = match(other, set)
    steps = matcher.steps

    assert_equal ["a0a1a2a3a4a5a6a7a8a9aaab/0"], describe(steps, other)
    assert_equal 12_i64, matcher.dirty
    assert_equal other, rebuild(steps, other, set, basis)
  end

  def test_gap_of_two_bytes_between_matches
    basis = pattern(12)
    sender = concat(basis[0, 4], Bytes[0x99, 0x88], basis[4, 8])
    set = block_set(basis, 4)
    matcher = match(sender, set)
    steps = matcher.steps

    assert_equal ["/-1", "9988/-2", "/-3", "/0"], describe(steps, sender)
    assert_equal 2_i64, matcher.dirty
    assert_equal 14_i64, matcher.total
    assert_equal 12_i64, matcher.matched
    assert_equal sender, rebuild(steps, sender, set, basis)
  end

  # A four-byte strong checksum is what short digests buy: matches still have
  # to agree on the fast checksum and the length.
  def test_short_strong_checksums_still_match
    basis = pattern(16)
    set = block_set(basis, 8, csum: 4)
    matcher = match(basis, set)

    assert_equal ["/-1", "/-2", "/0"], describe(matcher.steps, basis)
    assert_equal 16_i64, matcher.matched
  end

  def test_matching_past_the_end_raises
    set = block_set(pattern(8), 4)
    matcher = match(pattern(8), set)
    steps = matcher.steps

    assert steps.last.terminator?
    assert matcher.done?
    assert_raises(OpenRsyncCrystalCore::Error) { matcher.next_step }
  end

  def test_matcher_needs_a_complete_block_set
    prologue = BlkSet.from_ack(BlkSet.new(2, 8, 16, 0).ack_bytes)
    assert_raises(ArgumentError) { BlkMatcher.new(prologue, pattern(8), SEED) }
  end

  def test_set_rejects_inconsistent_blocks
    # A block labelled with someone else's index.
    assert_raises(ArgumentError) do
      BlkSet.new(1, 8, 16, 0, [Blk.new(0_i64, 1, 8, 0_u32, Bytes.new(16))] of Blk)
    end
    # A block that describes no bytes.
    assert_raises(ArgumentError) do
      BlkSet.new(1, 8, 16, 0, [Blk.new(0_i64, 0, 0, 0_u32, Bytes.new(16))] of Blk)
    end
    # A block whose digest is not the length the set advertises.
    assert_raises(ArgumentError) do
      BlkSet.new(1, 8, 16, 0, [Blk.new(0_i64, 0, 8, 0_u32, Bytes.new(15))] of Blk)
    end
    assert_raises(ArgumentError) do
      BlkSet.new(1, 8, 17, 0, [Blk.new(0_i64, 0, 8, 0_u32, Bytes.new(17))] of Blk)
    end
    assert_raises(ArgumentError) { BlkSet.new(-1, 8, 16, 0) }
    assert_raises(ArgumentError) { BlkSet.new(0, -8, 16, 0) }

    # A prologue-only set is legitimate: that is all the ack carries.
    assert_equal 2, BlkSet.new(2, 8, 16, 0).blksz
  end

  def test_block_length_is_capped_by_the_peers_protocol
    builder = OpenRsyncCrystalCore::BlockBuilder

    # An explicit request below the ceiling is kept; one above it is refused
    # rather than silently narrowed.
    assert_equal 5_000_000, builder.block_length(1000_i64, 5_000_000, 27)
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /block length/) do
      builder.block_length(1000_i64, 5_000_000, 30)
    end
    assert_equal OpenRsyncCrystalCore::BlkSet::MAX_BLOCK_LEN,
      builder.block_length(1000_i64, OpenRsyncCrystalCore::BlkSet::MAX_BLOCK_LEN, 27)
    assert_equal OpenRsyncCrystalCore::BlkSet::MAX_BLOCK_LEN_30,
      builder.block_length(1000_i64, OpenRsyncCrystalCore::BlkSet::MAX_BLOCK_LEN_30, 30)
    # Below 30 a file above about 1 TiB pushes the square root past 1 MiB and
    # is allowed stock's 512 MiB ceiling; from 30 the same file is 128 KiB.
    assert_equal 2_097_152, builder.block_length(1_i64 << 42, 0, 29)
    assert_equal OpenRsyncCrystalCore::BlkSet::MAX_BLOCK_LEN,
      builder.block_length(1_i64 << 60, 0, 29)
    assert_equal OpenRsyncCrystalCore::BlockBuilder::MAX_BLOCK_LEN_30,
      builder.block_length(1_i64 << 40, 0, 30)
    assert_equal 700, builder.block_length(-5_i64)
    assert_equal 1000, builder.block_length(1_000_000_i64, -1)
  end

  # The square root of a file around 2^62 and above does not fit an Int32,
  # so the protocol ceiling has to be applied before the value is narrowed.
  def test_block_length_applies_the_ceiling_before_narrowing_a_huge_size
    builder = OpenRsyncCrystalCore::BlockBuilder

    [1_i64 << 62, (1_i64 << 62) + 1, Int64::MAX].each do |size|
      assert_equal OpenRsyncCrystalCore::BlkSet::MAX_BLOCK_LEN,
        builder.block_length(size, 0, 29)
      assert_equal OpenRsyncCrystalCore::BlockBuilder::MAX_BLOCK_LEN_30,
        builder.block_length(size, 0, 30)
    end
  end

  def test_a_built_set_caps_its_checksums_at_the_digest
    data = Bytes.new(100, &.to_u8)
    xxh64 = OpenRsyncCrystalCore::Checksum::Algorithm::XXH64
    set = OpenRsyncCrystalCore::BlockBuilder.build(data, 7_i32,
      block_size: 700, csum: 16, algorithm: xxh64)
    assert_equal 8, set.csum
    assert_equal 8, set.blks.first.chksum_long.size

    xxh128 = OpenRsyncCrystalCore::Checksum::Algorithm::XXH128
    full = OpenRsyncCrystalCore::BlockBuilder.build(data, 7_i32,
      block_size: 700, csum: 16, algorithm: xxh128)
    assert_equal 16, full.csum
  end

  def test_block_cutter_counts_empty_exact_and_short_files
    cutter = OpenRsyncCrystalCore::BlockCutter
    assert_equal 0_i64, cutter.block_count(0_i64, 700)
    assert_equal 0, cutter.remainder(0_i64, 700)
    assert_equal 2_i64, cutter.block_count(1400_i64, 700)
    assert_equal 0, cutter.remainder(1400_i64, 700)
    assert_equal 3_i64, cutter.block_count(1401_i64, 700)
    assert_equal 1, cutter.remainder(1401_i64, 700)

    seen = [] of Tuple(Int64, Int32, Int32)
    cutter.each_block(10_i64, 4) { |offset, index, room| seen << {offset, index, room} }
    assert_equal [{0_i64, 0, 4}, {4_i64, 1, 4}, {8_i64, 2, 2}], seen
  end

  def test_a_memory_source_answers_past_its_end_with_nothing
    source = BlkSource::Memory.new("abcd".to_slice)
    assert_equal Int32::MAX, source.capacity
    assert_equal 4_i64, source.size
    assert_nil source.byte(4_i64)
    assert_equal 0x64_u8, source.byte(3_i64)
  end

  def test_a_set_rejects_a_negative_remainder_or_checksum_length
    assert_raises(ArgumentError) { BlkSet.new(0, 700, 0, -1) }
    assert_raises(ArgumentError) { BlkSet.new(0, 700, -1, 0) }
  end

  def test_the_append_prefix_rebuilds_the_length_from_the_geometry
    assert_equal 0_i64, BlkSet.prefix_length(0, 700, 0)
    assert_equal 5_i64, BlkSet.prefix_length(1, 700, 5)
    assert_equal 1400_i64, BlkSet.prefix_length(2, 700, 0)

    empty = BlkSet.append_head(0_i64, protocol: 31)
    assert_equal 0, empty.blksz
    assert_equal 2, empty.csum
    assert_equal 0_i64, empty.append_prefix
    assert_raises(ArgumentError) { BlkSet.append_head(0_i64, csum: 17, protocol: 31) }
  end

  def test_a_block_list_longer_than_the_session_digest_is_refused
    io = IO::Memory.new
    {1, 700, 16, 0}.each { |value| io.write_bytes(value, IO::ByteFormat::LittleEndian) }
    reader = BlkSetReader.new(Wire.new(IO::Memory.new(io.to_slice)), "file", 8)
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { reader.read_meta }
    assert_includes error.message.to_s, "longer than this session's 8-byte digest"
  end

  def test_a_negative_block_list_value_is_refused
    io = IO::Memory.new
    {-1, 700, 16, 0}.each { |value| io.write_bytes(value, IO::ByteFormat::LittleEndian) }
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { read_list(io.to_slice) }
    assert_includes error.message.to_s, "negative size"
  end

  def test_a_hangup_mid_list_names_the_file_and_the_phase
    io = IO::Memory.new
    {1, 700, 16, 0}.each { |value| io.write_bytes(value, IO::ByteFormat::LittleEndian) }
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      BlkSetReader.new(Wire.new(IO::Memory.new(io.to_slice)), "myfile").read
    end
    assert_includes error.message.to_s, "myfile: hangup awaiting block information"

    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      BlkSetReader.new(Wire.new(IO::Memory.new(Bytes.new(8))), "myfile").read
    end
    assert_includes error.message.to_s, "myfile: hangup awaiting block prologue"
  end

  def test_a_list_read_off_the_wire_echoes_its_prologue_bytes
    stream = IO::Memory.new
    {0, 0, 0, 0}.each { |value| stream.write_bytes(value, IO::ByteFormat::LittleEndian) }
    set = BlkSetReader.new(Wire.new(IO::Memory.new(stream.to_slice))).read
    assert_equal stream.to_slice, set.ack_bytes
  end

  # The geometry the receiver offers is what the sender matches against, so
  # the block length and the count have to be the reference's.
  def test_block_length_follows_the_size_unless_one_was_given
    builder = OpenRsyncCrystalCore::BlockBuilder

    assert_equal 1024, builder.block_length(1_000_000_i64, 1024)
    assert_equal 700, builder.block_length(1000_i64)
    assert_equal 700, builder.block_length(489_999_i64)
    # The square root rounded up to a multiple of eight.
    assert_equal 704, builder.block_length(490_000_i64)
    assert_equal 1000, builder.block_length(1_000_000_i64)
  end

  # A configured block size below the sender's floor is raised to it (finding
  # R3-4): the builder no longer produces a list its own sender would refuse,
  # which is what the fuzz harness's --block-size=512 runs used to hit. The
  # geometry a sender reads for a named file is then at the floor and within
  # the row cap.
  def test_a_configured_block_size_below_the_floor_is_raised_to_it
    builder = OpenRsyncCrystalCore::BlockBuilder
    floor = OpenRsyncCrystalCore::BlockBuilder::BLOCK_SIZE_MIN

    assert_equal 700, builder.block_length(1_000_000_i64, 512)
    assert_equal floor, builder.block_length(1_000_000_i64, floor - 1)
    assert_equal floor, builder.block_length(1_000_000_i64, floor)
    assert_equal 1024, builder.block_length(1_000_000_i64, 1024)

    data = Bytes.new(10_000) { |i| (i & 0xff).to_u8 }
    set = builder.build(data, 0_i32, block_size: 512, csum: 2)
    assert_equal 700, set.len
    OpenRsyncCrystalCore::BlkSet.check_row_cost(set.blksz, set.len, 10_000_i64)
  end

  def test_a_built_set_covers_the_file_in_whole_blocks
    data = Bytes.new(2000) { |i| (i & 0xff).to_u8 }
    set = OpenRsyncCrystalCore::BlockBuilder.build(data, seed: 0, block_size: 700, csum: 2)

    assert_equal 3, set.blksz
    assert_equal 700, set.len
    assert_equal 600, set.rem
    assert_equal 2, set.csum
    assert_equal [0_i64, 700_i64, 1400_i64], set.blks.map(&.offs)
    assert_equal [700, 700, 600], set.blks.map(&.len)
    assert_equal [0, 1, 2], set.blks.map(&.idx)
    set.blks.each { |blk| assert_equal 2, blk.chksum_long.size }
    set.blks.each { |blk| assert_equal OpenRsyncCrystalCore::Checksum.fast(data[blk.offs.to_i, blk.len]), blk.chksum_short }
  end

  def test_a_built_set_matches_the_whole_file_when_it_fits_one_block
    data = "hullo".to_slice
    set = OpenRsyncCrystalCore::BlockBuilder.build(data, seed: 0, block_size: 700)

    assert_equal 1, set.blksz
    assert_equal 5, set.rem
    assert_equal 5, set.blks.first.len
    assert_equal 16, set.csum
  end

  # The file-backed builder is the receiver's route to the same block list the
  # in-memory one makes: the same geometry rule, the same checksums, built one
  # block at a time so the basis never becomes an image.
  def test_the_file_backed_builder_matches_the_image_builder
    path = File.join(Dir.tempdir, "openrsync-blocks-#{Random::Secure.hex(6)}.bin")
    empty = "#{path}.empty"
    data = Bytes.new(1000) { |i| ((i * 7 + 3) & 0xff).to_u8 }
    File.open(path, "w", &.write(data))
    File.write(empty, "")

    begin
      from_image = OpenRsyncCrystalCore::BlockBuilder.build(data, SEED,
        block_size: 700, csum: 2)
      from_file = BlkSet.build_file(path, SEED, block_size: 700, csum: 2)

      assert_equal from_image.blksz, from_file.blksz
      assert_equal from_image.len, from_file.len
      assert_equal from_image.csum, from_file.csum
      assert_equal from_image.rem, from_file.rem
      assert_equal from_image.size, from_file.size
      assert_equal describe_blocks(from_image.blks), describe_blocks(from_file.blks)

      # Nothing to describe, which the receiver turns into the empty prologue.
      assert_equal 0, BlkSet.build_file(empty, SEED).blksz
    ensure
      File.delete?(path)
      File.delete?(empty)
    end
  end

  # The matcher walks a file through a window, so a source at or above 2 GiB
  # works: the window is one block plus one byte, addressed by `Int64` offset,
  # and never an image of the file, which cannot describe that much. A sparse
  # file keeps the check cheap.
  def test_the_window_reads_a_file_past_the_whole_file_limit
    root = File.join(Dir.tempdir, "openrsync-blocks-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    path = File.join(root, "sparse.bin")
    far = 3_i64 * 1024 * 1024 * 1024 - 32
    begin
      File.open(path, "w") do |file|
        file.truncate(far + 32)
        file.seek(far)
        file.write(pattern(32))
      end
    rescue ex
      FileUtils.rm_rf(root)
      skip "cannot create a sparse 3 GiB file: #{ex.message}"
    end

    begin
      Chunks::Reader.open(path) do |reader|
        window = BlkSource::FromFile.new(reader, 8)

        assert_equal far + 32, window.size
        assert_equal pattern(32), window.at(far, 32)
        # The window slides within what it already holds, and the byte after
        # it is either there or, at the end of the file, nil.
        assert_equal pattern(32)[8, 8], window.at(far + 8, 8)
        assert_equal pattern(32)[8], window.byte(far + 8)
        assert_nil window.byte(window.size)
      end
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A hostile block list can make thousands of blocks share one fast checksum,
  # so every window reaches the candidate set. The old scan recomputed a full
  # MD4 per offset and compared it against every candidate; this file used to
  # take seconds. Keying the candidates by fast sum and length and looking the
  # digest up instead keeps the walk linear. The bound is generous enough for
  # a slow CI box but far below the old quadratic cost.
  def test_a_hostile_block_list_stays_linear
    data = Bytes.new(40 * 1024) # every 8-byte window has fast checksum 0
    window = data[0, 8]
    # A digest that is definitely not the one the window will hash to, so no
    # window ever matches and every offset must rule the candidates out.
    digest = OpenRsyncCrystalCore::Checksum.block(window, SEED)
    digest[0] = (digest[0] ^ 0xff_u8)

    blocks = Array(Blk).new(4096)
    4096.times do |index|
      blocks << Blk.new(index.to_i64 * 8, index, 8, 0_u32, digest)
    end
    set = BlkSet.new(blocks.size, 8, 16, 0, blocks, blocks.size.to_i64 * 8)

    started = Time.instant
    matcher = BlkMatcher.new(set, data, SEED)
    steps = matcher.steps
    elapsed = Time.instant - started

    assert_equal 0_i64, matcher.matched
    assert_equal data.size.to_i64, matcher.total
    assert_equal 1, steps.size
    assert steps.last.terminator?
    assert elapsed < 2.seconds, "hostile block matching took #{elapsed}"
  end
end
