# Copyright (c) 2019 Kristaps Dzonsons <kristaps@bsd.lv>
# Copyright (c) 2024, Klara, Inc.
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

module OpenRsyncCrystalCore
  # One block of the list the receiver sends to describe the file it already
  # has, ported from `struct blk`: the piece's offset and length in the
  # receiver's file plus the two checksums the sender compares against.
  class Blk
    # Offset of the block in the receiver's file.
    getter offs : Int64

    # Index of the block within its set.
    getter idx : Int32

    # Length of the block: the set's block length, except for a short final
    # block.
    getter len : Int32

    # The fast checksum, which travels on the wire as a plain 32-bit integer.
    getter chksum_short : UInt32

    # The strong (MD4) checksum, truncated to the set's checksum length.
    getter chksum_long : Bytes

    def initialize(@offs : Int64, @idx : Int32, @len : Int32,
                   @chksum_short : UInt32, @chksum_long : Bytes)
    end
  end

  # The cut both block builders make: blocks of `length` bytes with a short
  # last one. `BlockBuilder.build()` runs it over an image it already holds and
  # `BlkSet.build_file()` over a file it reads one block at a time, so the
  # count, the offsets and the short final block only have to be right once;
  # each builder supplies the bytes.
  module BlockCutter
    extend self

    # Number of blocks `size` bytes are cut into at `length` bytes each. An
    # Int64 because a huge file's count does not fit the Int32 a set stores:
    # every caller bounds it before narrowing.
    def block_count(size : Int64, length : Int32) : Int64
      size // length + (size % length > 0 ? 1 : 0)
    end

    # Length of the last block when it is shorter than `length`, else zero.
    def remainder(size : Int64, length : Int32) : Int32
      (size % length).to_i32
    end

    # Yields the offset in the data, the index and the length of every block
    # `size` bytes are cut into at `length` bytes each, in order.
    def each_block(size : Int64, length : Int32, & : Int64, Int32, Int32 ->) : Nil
      count = block_count(size, length).to_i32
      short = remainder(size, length)
      offset = 0_i64
      count.times do |index|
        room = index == count - 1 && !short.zero? ? short : length
        yield offset, index, room
        offset += room
      end
    end
  end

  # The receiver's block list for a single file: how the copy it already has
  # is cut up, and the checksums of every piece. Ported from
  # `struct blkset`, which is what `blk_recv()` fills in and what the
  # sender's matcher consumes.
  #
  # An append transfer sends the same prologue with **no block list behind it**:
  # the destination's length is cut into blocks the way a plain offer would cut
  # it, and only the geometry crosses the wire, which is how the sender learns
  # where the file it can trust ends (`sender.c`: `s->flength = count * blength -
  # (remainder ? blength - remainder : 0)`). #append_prefix is that length; it is
  # zero for every other set.
  class BlkSet
    # Length of the block prologue and ack, in bytes: block count, block
    # length, checksum length, remainder, each a 32-bit integer.
    ACK_SIZE = 16

    # Longest strong checksum the protocol allows (`CSUM_LENGTH_PHASE2`).
    # The digest itself is 16 bytes, so this is also its full length.
    MAX_CSUM = 16

    # Longest block a peer below protocol 30 may describe, in bytes. Stock
    # rsync calls this `OLD_MAX_BLOCK_SIZE` (512 MiB); protocol 30 lowered its
    # own `MAX_BLOCK_SIZE` to #MAX_BLOCK_LEN_30. `blk_recv()` reads the block
    # length straight off the wire, and both roles size something from it: the
    # sender the window it walks the file through, the receiver the buffer a
    # block token is copied out of, so an unbounded value would be an
    # allocation the peer chooses. Openrsync has no bound at all.
    MAX_BLOCK_LEN = 1 << 29

    # Longest block a protocol-30 peer may describe, rsync's `MAX_BLOCK_SIZE`
    # (128 KiB). It is bounded by the protocol, not this side alone.
    MAX_BLOCK_LEN_30 = 1 << 17

    # Most blocks one file's block list may carry.
    #
    # The count bounds a loop and, through it, how long a peer can keep it
    # going; each block costs its two checksums on the wire, so naming this
    # many is already a hundred megabytes of list. A real run reaches it only
    # by asking for a tiny `--block-size` on a file of tens of gigabytes. The
    # reference has no bound at all and `calloc`s whatever it is told, which
    # a claim of four billion blocks turns into an instant crash.
    MAX_BLOCK_COUNT = 1 << 24

    # Most rows one block list read from a peer may hold (finding R2-4).
    #
    # Reading a list costs one wire read and one held #Blk (plus its checksum
    # buffer) per row, whatever total the geometry describes. The list a
    # receiver sends describes the destination copy, which can be far larger
    # than the source file a push replaces (finding R2-3), so this bound
    # cannot be derived from the requested file's size. It is instead an
    # absolute cap, about a hundred megabytes of held blocks, and it stays
    # meaningful even if the minimum block length is relaxed.
    #
    # A list past the cap is not refused (finding R3-3): an honest destination
    # basis over about 128 GiB, at the protocol's own block length, describes
    # more rows than the cap holds, and stock rsync completes those copies.
    # #BlkSetReader answers one with the whole file instead -- its rows are
    # drained without being held, and the set handed on declares no blocks,
    # so the sender's walk goes out as one literal run. The cap bounds what a
    # peer can make this side *hold*; draining costs wire reads, bounded by
    # #MAX_BLOCK_COUNT.
    MAX_BLOCK_LIST_ROWS = 1 << 20

    # How far an append prologue may describe past the size of the file it was
    # requested for, as a multiple of that size and as an addition to it
    # (#check_append_prefix). An append prologue carries no block rows: it
    # only names the destination prefix, which a sender extends from, so the
    # total it describes is the destination's own length and cannot honestly
    # run past the source. A block-list prologue is bounded by its row cost
    # (#MAX_BLOCK_LIST_ROWS) instead, since the destination it describes can
    # legitimately be much larger than the source.
    SIZE_FACTOR = 16

    # The addition to #SIZE_FACTOR, so a small file's list is not held to the
    # last byte: 64 KiB of geometry is a few dozen blocks and a few hundred
    # kilobytes of wire, where the widest shape the bounds allow describes
    # terabytes.
    SIZE_SLACK = 64 * 1024

    # Number of blocks.
    getter blksz : Int32

    # Bytes per block, except the last.
    getter len : Int32

    # Bytes of strong checksum kept for each block.
    getter csum : Int32

    # Length of the last block when it is shorter than #len, else zero.
    getter rem : Int32

    # The blocks, in order. Empty for the prologue-only set that
    # `.from_ack` and `.read_ack` produce, and shorter than #blksz for the
    # partially read set `BlkSetReader#block_set` hands out, exactly as the C's
    # list starts as a bare `calloc`ed header and fills in block by block.
    getter blks : Array(Blk)

    # Total size of the data the blocks describe.
    getter size : Int64

    # The length of the prefix an append transfer trusts: the destination's own
    # length, rebuilt from the prologue rather than carried beside it, because
    # that is the only place the reference sends it. Zero for a plain set.
    getter append_prefix : Int64

    def initialize(@blksz : Int32, @len : Int32, @csum : Int32, @rem : Int32,
                   @blks : Array(Blk) = [] of Blk, size : Int64? = nil,
                   @append_prefix : Int64 = 0_i64, @raw_ack : Bytes? = nil,
                   validated : Bool = false)
      raise ArgumentError.new("negative block count #{@blksz}") if @blksz < 0
      raise ArgumentError.new("negative block length #{@len}") if @len < 0
      raise ArgumentError.new("negative remainder #{@rem}") if @rem < 0
      unless 0 <= @csum <= MAX_CSUM
        raise ArgumentError.new("checksum length #{@csum} is out of range")
      end
      # The prologue-only set .from_ack produces is empty by design, so a
      # declared count with no block length is refused only once it claims to
      # describe blocks: that is the set whose matcher would read a zero-length
      # window and index past the end of it.
      if @blksz > 0 && @len.zero? && !@blks.empty?
        raise ArgumentError.new("block set declares #{@blksz} blocks of zero length")
      end
      # `validated` is the reader's word that these blocks were built one by
      # one with the right indices, lengths and checksum widths, so the walk
      # below -- linear in the list -- is skipped for a set it just built.
      validate_blocks unless validated

      @size = size || @blks.sum(0_i64, &.len.to_i64)
    end

    # Each block labelled with its place, non-empty, and carrying a checksum
    # of the width the set declares.
    private def validate_blocks : Nil
      @blks.each_with_index do |blk, i|
        unless blk.idx == i
          raise ArgumentError.new("block #{i} is labelled #{blk.idx}")
        end
        raise ArgumentError.new("block #{i} is empty") unless blk.len > 0
        unless blk.chksum_long.size == @csum
          raise ArgumentError.new("block #{i} has a #{blk.chksum_long.size}-byte checksum, " \
                                  "set says #{@csum}")
        end
      end
    end

    # The set an append transfer offers: the prologue a plain offer for the same
    # length would carry, with no block behind it and the length kept as
    # #append_prefix.
    #
    # The geometry is `BlockBuilder.block_length`'s, so a destination that is
    # being grown produces the same block length it would have produced as a
    # delta basis, and the sender rebuilds the length from it: `count * blength`
    # less the unused tail of the last block when the length is not a multiple
    # of it (`receive_sums()` in `sender.c`).
    def self.append_head(size : Int64, block_size : Int32 = 0, csum : Int32 = 2,
                         protocol : Int32 = Session::DEFAULT_PROTOCOL) : BlkSet
      length = BlockBuilder.block_length(size, block_size, protocol)
      total = BlockCutter.block_count(size, length)
      check_bounds(total, length, "append: ", protocol)
      new(total.to_i32, length, csum, BlockCutter.remainder(size, length),
        [] of Blk, size, size)
    end

    # The length an append prologue describes, rebuilt from its geometry alone:
    # `count * blength` less the unused tail of the last block. Both sides of an
    # append need it and neither is sent it as a field of its own, which is why
    # it is a prologue the receiver computes rather than a length it writes
    # (`receive_sums()` in `sender.c` recomputes it exactly this way).
    def self.prefix_length(count : Int32, length : Int32, remainder : Int32) : Int64
      if count.zero? && !remainder.zero?
        raise ProtocolError.new("block remainder #{remainder} with no blocks")
      end

      total = count.to_i64 * length
      return total if remainder.zero?

      total - (length - remainder)
    end

    # The longest block length `protocol` accepts, rsync's `read_sum_head()`
    # rule: 128 KiB from protocol 30 and 512 MiB below it.
    def self.max_block_len(protocol : Int32 = Session::DEFAULT_PROTOCOL) : Int32
      protocol >= 30 ? MAX_BLOCK_LEN_30 : MAX_BLOCK_LEN
    end

    # Builds the 16-byte prologue the sender prefixes a file's data with:
    # block count, block length, checksum length, remainder. Ported from
    # `blk_recv_ack()`, which names the same layout from the sender's side.
    #
    # The C version also takes the file index, but only to keep the signature
    # symmetrical with its call site; it never looks at it, so neither do we.
    def ack_bytes : Bytes
      raw = @raw_ack
      return raw if raw

      bytes = Bytes.new(ACK_SIZE)
      IO::ByteFormat::LittleEndian.encode(@blksz, bytes[0, 4])
      IO::ByteFormat::LittleEndian.encode(@len, bytes[4, 4])
      IO::ByteFormat::LittleEndian.encode(@csum, bytes[8, 4])
      IO::ByteFormat::LittleEndian.encode(@rem, bytes[12, 4])
      bytes
    end

    # Reads the same 16 bytes back off the wire. Ported from `blk_send_ack()`
    # and validates the values through #validate_prologue, keeping that C
    # function's own acceptance of a non-zero block count with a zero block
    # length, which the goldens captured from it pin.
    def self.read_ack(wire : Wire,
                      protocol : Int32 = Session::DEFAULT_PROTOCOL) : self
      from_ack(wire.read_bytes(ACK_SIZE), protocol)
    rescue IO::EOFError
      raise ProtocolError.new("hangup awaiting block ack")
    end

    # Decodes a 16-byte block ack, as #read_ack would have read it.
    def self.from_ack(bytes : Bytes,
                      protocol : Int32 = Session::DEFAULT_PROTOCOL) : self
      unless bytes.size == ACK_SIZE
        raise ProtocolError.new("block ack is #{bytes.size} bytes, expected #{ACK_SIZE}")
      end

      blksz = unpack_size(bytes, 0)
      len = unpack_size(bytes, 4)
      csum = unpack_size(bytes, 8)
      rem = unpack_size(bytes, 12)

      validate_prologue(blksz, len, csum, rem, zero_len_blocks: true,
        protocol: protocol)

      new(blksz, len, csum, rem)
    end

    # Refuses a prologue whose geometry a transfer could not need, before
    # either value can size a buffer or a loop. Both wire directions run it
    # over the four prologue values, so both are hostile until checked: the
    # sender parses the block list the receiver sends, and the receiver parses
    # the echo of the ack it sent, which a peer is free to make up. The two
    # builders run it over the geometry they compute for themselves, so a
    # count this side would refuse coming off the wire never leaves it either.
    # `prefix` is the file name a caller has and this class does not.
    #
    # `zero_len_blocks` keeps `blk_send_ack()`'s own acceptance of a zero
    # block length: the C skips every check that involves the block length
    # then, so a non-zero count may declare zero-length blocks and a
    # non-zero remainder may ride on one, and the goldens captured from it
    # pin both. The block-list reader, whose prologue sizes this side's
    # buffers, passes false and refuses them.
    def self.validate_prologue(blksz : Int32, len : Int32, csum : Int32,
                               rem : Int32, prefix : String = "",
                               zero_len_blocks : Bool = false,
                               protocol : Int32 = Session::DEFAULT_PROTOCOL) : Nil
      validate_remainder(blksz, len, rem, prefix, zero_len_blocks)
      if !zero_len_blocks && blksz > 0 && len.zero?
        raise ProtocolError.new("#{prefix}#{blksz} blocks of zero length")
      end
      if csum > MAX_CSUM
        raise ProtocolError.new("#{prefix}checksum length #{csum} is longer than #{MAX_CSUM} bytes")
      end
      # A block checksum is never shorter than the two bytes phase one asks
      # for (`PHASE_CSUM_SIZE`), so a shorter one describes no real list.
      if blksz > 0 && csum < 2
        raise ProtocolError.new("#{prefix}checksum length #{csum} is shorter than the 2 bytes a block checksum needs")
      end
      check_bounds(blksz, len, prefix, protocol)
    end

    private def self.validate_remainder(blksz : Int32, len : Int32, rem : Int32,
                                        prefix : String, zero_len_blocks : Bool) : Nil
      if !rem.zero? && rem >= len && (len != 0 || !zero_len_blocks)
        raise ProtocolError.new("#{prefix}block remainder #{rem} is not shorter than block size #{len}")
      end
      # A prologue with no blocks describes no partial last block: a
      # remainder on a zero count makes the rebuilt append prefix negative
      # (`prefix_length()` would subtract a block that does not exist).
      if blksz.zero? && !rem.zero?
        raise ProtocolError.new("#{prefix}block remainder #{rem} with no blocks")
      end
    end

    # Refuses a count or length past the wire bounds, whether the values came
    # off the wire or were computed here. `blksz` is read as an `Int` because
    # the builders size a file's list before it is narrowed to the Int32 the
    # set stores, and refusing it there must not overflow on the way in.
    def self.check_bounds(blksz : Int, len : Int32, prefix : String = "",
                          protocol : Int32 = Session::DEFAULT_PROTOCOL) : Nil
      ceiling = max_block_len(protocol)
      if len > ceiling
        raise ProtocolError.new("#{prefix}block length #{len} is longer than the " \
                                "#{ceiling} bytes a block may hold")
      end
      return unless blksz > MAX_BLOCK_COUNT

      raise ProtocolError.new("#{prefix}#{blksz} blocks is more than the " \
                              "#{MAX_BLOCK_COUNT} one file's list may carry")
    end

    # Refuses an append prologue whose described prefix a transfer could not
    # need (finding CP-3). An append prologue carries no block rows: it only
    # names the destination prefix, which a sender extends from, so the total
    # it describes is the destination's own length and cannot honestly run
    # past the source. A block-list prologue is bounded by its row cost
    # (#check_row_cost) instead, since the destination it describes can
    # legitimately be much larger than the source (finding R2-3). `prefix` is
    # the file name a caller has and this class does not.
    def self.check_append_prefix(blksz : Int32, len : Int32, rem : Int32,
                                 expected : Int64,
                                 prefix : String = "") : Nil
      described = prefix_length(blksz, len, rem)
      return if described <= size_limit(expected)

      raise ProtocolError.new("#{prefix}block list describes #{described} bytes, " \
                              "which is more than the #{expected}-byte file it was " \
                              "requested for allows")
    end

    # Bounds what reading a block list costs rather than what it describes:
    # every row is a wire read and one entry the sender holds until the file
    # is answered (finding R2-4). The method reports whether the count is
    # past #MAX_BLOCK_LIST_ROWS; the count is not refused here (finding
    # R3-3): an honest destination basis over about 128 GiB, at the protocol's
    # own block length, describes more rows than the cap holds, and stock
    # rsync completes those copies. #BlkSetReader answers one with the whole
    # file after draining the rows without holding them, so the cap bounds
    # what a peer can make this side hold without cutting off a copy stock
    # completes -- and the cap needs no file size, so it holds whatever the
    # caller names.
    #
    # A caller that named the file's size also gets the length floor: a block
    # shorter than #BlockBuilder::BLOCK_SIZE_MIN describes no list any
    # builder produces, a configured block size included (finding R3-4). The
    # floor is not asked for without a file named: the row cap bounds what a
    # list costs on its own, and a reader no caller has tied to a file reads
    # the geometry the wire bounds allow.
    def self.check_row_cost(blksz : Int32, len : Int32,
                            expected : Int64? = nil,
                            prefix : String = "") : Bool
      return false if blksz.zero?
      if expected && len < BlockBuilder::BLOCK_SIZE_MIN
        raise ProtocolError.new("#{prefix}block length #{len} is shorter than the " \
                                "#{BlockBuilder::BLOCK_SIZE_MIN} bytes a block may hold")
      end
      blksz > MAX_BLOCK_LIST_ROWS
    end

    # The most bytes a prologue for a file of `expected` bytes may describe:
    # #SIZE_FACTOR times the file's size plus #SIZE_SLACK, saturating rather
    # than overflowing for a file near the top of the range.
    private def self.size_limit(expected : Int64) : Int64
      room = (Int64::MAX - SIZE_SLACK) // SIZE_FACTOR
      return Int64::MAX if expected >= room

      expected * SIZE_FACTOR + SIZE_SLACK
    end

    # Builds one file's block list straight from the file, one block at a
    # time.
    #
    # This is the receiver's half of `init_blkset()` for a basis that may not
    # fit in memory: BlockBuilder.build() takes the image the C's caller
    # already has, and this takes the file itself, so the basis never becomes
    # one. The geometry stays BlockBuilder's - the square root rule is the
    # reference's, not this method's - and every block is checksummed out of
    # one reused buffer, so the cost is one block of memory whatever the
    # file's size.
    def self.build_file(path : String, seed : Int32?, block_size : Int32 = 0,
                        csum : Int32 = MAX_CSUM,
                        algorithm : Checksum::Algorithm = Checksum::Algorithm::MD4,
                        protocol : Int32 = Session::DEFAULT_PROTOCOL,
                        seed_first : Bool = false,
                        quiet : Proc(Nil)? = nil) : BlkSet
      Chunks::Reader.open(path) do |reader|
        # A redo asks for the whole digest, and the whole digest of `xxh64` or
        # `xxh3` is eight bytes: rsync caps the count the same way, with
        # `MIN(SUM_LENGTH, xfer_sum_len)`.
        csum = Math.min(csum, algorithm.length)
        length = BlockBuilder.block_length(reader.size, block_size, protocol)
        total = BlockCutter.block_count(reader.size, length)
        # The count is bounded before it becomes the Int32 the set stores, so
        # a huge file overflows nothing.
        check_bounds(total, length, "#{path}: ", protocol)
        count = total.to_i32

        blocks = Array(Blk).new(count)
        buffer = Bytes.new(length)
        BlockCutter.each_block(reader.size, length) do |offset, index, size|
          # A long scan is quiet on the wire; `quiet` lets the caller keep its
          # peer alive while it works (see `Wire#keep_alive`).
          quiet.try &.call
          read = reader.read(offset, buffer[0, size])
          if read < size
            raise BasisShrank.new("#{path}: file ended while its blocks were being built")
          end

          piece = buffer[0, size]
          blocks << Blk.new(
            offset,
            index,
            size,
            Checksum.fast(piece),
            Checksum.block(piece, seed, algorithm, seed_first)[0, csum],
          )
        end

        new(count, length, csum, BlockCutter.remainder(reader.size, length),
          blocks, reader.size)
      end
    end

    # Decodes one 32-bit size out of a buffer, rejecting negatives exactly as
    # `io_unbuffer_size()` does.
    private def self.unpack_size(bytes : Bytes, pos : Int32) : Int32
      value = IO::ByteFormat::LittleEndian.decode(Int32, bytes[pos, 4])
      raise ProtocolError.new("negative block ack value #{value}") if value < 0

      value
    end
  end

  # Reads one file's block list: the prologue (block count, block length,
  # checksum length, remainder) followed by each block's fast checksum as a
  # 32-bit integer and its strong checksum as #BlkSet#csum raw bytes.
  #
  # This is the reading half of `blk_recv()`, which the sender runs over the
  # list the receiver sends. The C version is re-entrant because `iobuf` hands
  # it a non-blocking view of a socket and it has to give up mid-message;
  # `Wire` blocks instead, so the steps below always complete and the end of
  # the list is the block count rather than "no data right now". No `iobuf`
  # also means no re-packing and no allocation hint taken from the peer: the
  # block array grows as blocks arrive, and the prologue's geometry is bounded
  # (see BlkSet::MAX_BLOCK_LEN, BlkSet::MAX_BLOCK_COUNT and
  # BlkSet::MAX_BLOCK_LIST_ROWS) so a peer can neither make this side reserve
  # nor walk a list no transfer could need. A block list's rows are bounded
  # whatever the caller names (BlkSet.check_row_cost): a block shorter than
  # the builder's minimum is refused, and a count past the row cap is answered
  # with the whole file after the rows are drained without being held (finding
  # R3-3), so an honest basis over about 128 GiB still copies. A caller that
  # names the file the list was requested for (BlkSetReader's `expected_size`)
  # further bounds an append prologue's described prefix against that file's
  # size (BlkSet.check_append_prefix).
  class BlkSetReader
    # Where the reader is in the list: the C's `enum send_dl_state` restricted
    # to the states `blk_recv()` uses.
    enum State
      # The prologue has not been read yet.
      Meta
      # Past the prologue, reading blocks.
      Blocks
      # Every block has been read.
      Done
    end

    # Current state.
    getter state : State

    # Whether the prologue declared more rows than this reader will hold
    # (BlkSet::MAX_BLOCK_LIST_ROWS): #read answers such a list with the whole
    # file instead of holding its rows (finding R3-3).
    getter? rows_past_cap : Bool

    # Name used in error messages.
    getter path : String

    # Number of blocks the prologue declared, valid once #read_meta has run.
    getter blksz : Int32

    # Block length from the prologue.
    getter len : Int32

    # Strong checksum length from the prologue.
    getter csum : Int32

    # Remainder from the prologue.
    getter rem : Int32

    # Blocks read so far.
    getter blks : Array(Blk)

    # Offset of the next block in the receiver's file.
    getter offs : Int64

    @wire : Wire
    @idx : Int32
    @ack : Bytes?

    # Longest strong checksum this side can compare against, which is the
    # session's digest width. A peer that declares a longer one is describing a
    # digest this side would read out of fields that are not there.
    @digest_length : Int32

    # Whether the peer is appending, which is the one case where the prologue
    # stands alone: an append request carries the geometry of the destination's
    # existing bytes and no checksum for any of them, so there is no block list
    # to read and the prefix it describes is where the file starts
    # (`receive_sums()` in `sender.c` returns straight from the prologue).
    @append : Bool

    # The size of the file this list was requested for, which the sender names
    # so an append prologue's described prefix is checked against it (an
    # append's total is the destination's own length and cannot honestly run
    # past the source). Nil skips that check alone: the row-cost bounds need
    # no file size and run whatever the caller names.
    @expected_size : Int64?

    # Whether the prologue declared more rows than this side will hold; set
    # by #read_meta.
    @rows_past_cap : Bool

    def initialize(@wire : Wire, @path = "", @digest_length : Int32 = BlkSet::MAX_CSUM,
                   @append : Bool = false,
                   @protocol : Int32 = Session::DEFAULT_PROTOCOL,
                   @expected_size : Int64? = nil)
      @state = State::Meta
      @blksz = 0
      @len = 0
      @csum = 0
      @rem = 0
      @blks = [] of Blk
      @offs = 0_i64
      @idx = 0
      @ack = nil
      @rows_past_cap = false
    end

    # Reads and validates the prologue. Idempotent once it has run.
    def read_meta : Nil
      return unless @state.meta?

      read_prologue
      @state = State::Blocks
      @idx = 0
      if @append
        # The prefix the prologue describes is the whole list: the sender
        # neither reads nor is sent a block checksum, and the file it sends
        # starts past those bytes.
        @offs = append_prefix
        @idx = @blksz
        @state = State::Done
      end
    end

    # The destination's own length, rebuilt from the prologue the way the
    # reference rebuilds it: `count * blength`, less the unused tail of the last
    # block when the length is not a multiple of the block length. Only
    # meaningful for an append request, where it is the offset the file is sent
    # from, and zero otherwise.
    def append_prefix : Int64
      BlkSet.prefix_length(@blksz, @len, @rem)
    end

    # Reads the next block, or returns nil when the list is complete. This is
    # one turn of the C's `for (j = *blkidx; j < s->blksz; j++)` loop.
    def read_block : Blk?
      read_meta
      refuse_rows_past_cap!
      if @idx >= @blksz
        @state = State::Done
        return
      end

      blk = read_one
      @blks << blk
      @idx += 1
      @state = State::Done if @idx == @blksz
      blk
    end

    # Reads every remaining block.
    def read_blocks : Nil
      refuse_rows_past_cap!
      row = 4 + @csum
      while @idx < @blksz
        count = Math.min(@blksz - @idx, 4096)
        raw = @wire.read_bytes(count * row)
        count.times do |i|
          base = i * row
          fast = IO::ByteFormat::LittleEndian.decode(UInt32, raw[base, 4])
          strong = Bytes.new(@csum) { |j| raw[base + 4 + j] } if @csum > 0
          length = (@idx == @blksz - 1 && !@rem.zero?) ? @rem : @len
          blk = Blk.new(@offs, @idx, length, fast, strong || Bytes.empty)
          @blks << blk
          @offs += length
          @idx += 1
        end
      end
      @state = State::Done
    rescue IO::EOFError
      raise ProtocolError.new("#{@path}: hangup awaiting block information")
    end

    # Reads the whole list and returns it. A list past the row cap is not
    # held (finding R3-3): its rows are drained without being retained and
    # the set handed on declares no blocks, so the sender's walk goes out as
    # one literal run and the copy completes whole. The raw prologue rides
    # along as the echo, byte-identical, which is what the receiver reads
    # back to decode the answer.
    def read : BlkSet
      read_meta
      if @rows_past_cap
        discard_blocks
        BlkSet.new(0, 0, 0, 0, [] of Blk, 0_i64, 0_i64, @ack, validated: true)
      else
        read_blocks
        block_set
      end
    end

    # The set as read so far. The C hands back its partially filled set from
    # every call, with the total size only set once the list is complete.
    #
    # The array is the reader's own, shared rather than copied: every block
    # in it was built here with its index, length and checksum width already
    # right (which is also why validation is skipped), and no caller in the
    # transfer mutates a set's list -- the matcher only reads it. A set
    # handed out mid-list therefore grows as reading continues, exactly as
    # the C's partially filled list does; a caller that needs a snapshot
    # keeps reading to the end, where the count is final.
    def block_set : BlkSet
      BlkSet.new(@blksz, @len, @csum, @rem, @blks,
        @state.done? ? @offs : 0_i64, @append ? append_prefix : 0_i64, @ack,
        validated: true)
    end

    private def read_prologue : Nil
      raw = @wire.read_bytes(16)
      @ack = raw
      @blksz = IO::ByteFormat::LittleEndian.decode(Int32, raw[0, 4])
      @len = IO::ByteFormat::LittleEndian.decode(Int32, raw[4, 4])
      @csum = IO::ByteFormat::LittleEndian.decode(Int32, raw[8, 4])
      @rem = IO::ByteFormat::LittleEndian.decode(Int32, raw[12, 4])
      [@blksz, @len, @csum, @rem].each do |value|
        raise ProtocolError.new("negative size #{value}") if value < 0
      end

      BlkSet.validate_prologue(@blksz, @len, @csum, @rem, "#{@path}: ",
        protocol: @protocol)
      # A block checksum longer than the digest this session settled on would
      # be compared against bytes the sender never computes: rsync caps the
      # length at `MIN(SUM_LENGTH, xfer_sum_len)` for the same reason, and a
      # peer that ignores the cap has to be refused rather than read out of a
      # buffer it overruns.
      if @csum > @digest_length
        raise ProtocolError.new("#{@path}: block checksums of #{@csum} bytes are " \
                                "longer than this session's #{@digest_length}-byte digest")
      end
      # The count cap is absolute and needs no file size: a list past it is
      # flagged, and #read answers it with the whole file rather than holding
      # the rows (finding R3-3). The length floor is the builder's own, and a
      # caller that named the file's size asks for it (finding R2-4). An
      # append prologue carries no rows, so what bounds it is the prefix it
      # describes against that file's size (finding CP-3).
      if @append
        if expected = @expected_size
          BlkSet.check_append_prefix(@blksz, @len, @rem, expected, "#{@path}: ")
        end
      else
        @rows_past_cap = BlkSet.check_row_cost(@blksz, @len, @expected_size,
          "#{@path}: ")
      end
    rescue IO::EOFError
      raise ProtocolError.new("#{@path}: hangup awaiting block prologue")
    end

    private def read_one : Blk
      fast = @wire.read_int.unsafe_as(UInt32)
      strong = @wire.read_bytes(@csum)
      length = (@idx == @blksz - 1 && !@rem.zero?) ? @rem : @len
      blk = Blk.new(@offs, @idx, length, fast, strong)
      @offs += length
      blk
    rescue IO::EOFError
      raise ProtocolError.new("#{@path}: hangup awaiting block information")
    end

    # Reads and discards every remaining row, holding nothing: a list past
    # the cap is answered with the whole file, and its rows still have to be
    # consumed or the peer's writes wedge behind the answer. The batches are
    # read into one reused buffer, so what the drain costs is the wire, not
    # memory -- MAX_BLOCK_COUNT caps the count.
    private def discard_blocks : Nil
      row = 4 + @csum
      buffer = Bytes.new(4096 * row)
      while @idx < @blksz
        count = Math.min(@blksz - @idx, 4096)
        @wire.read_bytes_into(buffer[0, count * row])
        @idx += count
      end
      @state = State::Done
    rescue IO::EOFError
      raise ProtocolError.new("#{@path}: hangup awaiting block information")
    end

    # The row-at-a-time methods hand blocks out one held entry at a time, so
    # a list past the cap is refused there rather than held: #read is the
    # bounded route, and it answers such a list with the whole file.
    private def refuse_rows_past_cap! : Nil
      return unless @rows_past_cap

      raise ProtocolError.new("#{@path}: #{blksz} blocks is past the " \
                              "#{BlkSet::MAX_BLOCK_LIST_ROWS} rows a list read may hold; " \
                              "read it with #read, which answers the file whole")
    end
  end

  # The bytes a #BlkMatcher walks, addressed by offset rather than handed over
  # whole.
  #
  # `blk_match()` reads an mmap, so the C holds the entire file by
  # construction. This port cannot: a file at or above 2 GiB has no whole-file
  # `Bytes` to read it into, and the delta path is exactly where such files
  # turn up. The matcher therefore asks a source for the window it is looking
  # at, which is what lets a file-backed walk and an in-memory one share the
  # matcher.
  abstract class BlkSource
    # Length of the data the matcher walks.
    abstract def size : Int64

    # The `count` bytes starting at `offset`. The slice is only valid until the
    # next call, which is all the matcher needs: it hashes or copies the window
    # before asking for another.
    abstract def at(offset : Int64, count : Int32) : Bytes

    # The most one call to #at can return: the window a file's reader keeps,
    # and any count an image can answer from itself.
    abstract def capacity : Int32

    # The byte at `offset`, or nil when that is at or past the end of the data.
    # The matcher uses it for the byte a sliding window pulls in, which is
    # absent only when the window is flush with the end of the file.
    abstract def byte(offset : Int64) : UInt8?

    # A source over an image the caller already holds.
    class Memory < BlkSource
      getter size : Int64

      def initialize(@data : Bytes)
        @size = @data.size.to_i64
      end

      def at(offset : Int64, count : Int32) : Bytes
        @data[offset.to_i32, count]
      end

      def capacity : Int32
        Int32::MAX
      end

      def byte(offset : Int64) : UInt8?
        offset < @size ? @data[offset.to_i32] : nil
      end
    end

    # A source over a file, read through one window.
    #
    # The buffer holds one window - a block plus the byte a slide pulls in -
    # and one read-ahead piece behind it. The piece is what keeps the walk from
    # paying a syscall per byte: a window slides a byte at a time, so the bytes
    # it has not looked at yet are moved to the front of the buffer and one
    # piece is read behind them, which makes the next piece of sliding free.
    # The buffer is reused for the whole file and its size does not depend on
    # the file, so a walk of a file of any size is bounded by one block plus
    # one piece.
    class FromFile < BlkSource
      getter size : Int64

      def initialize(@reader : Chunks::Reader, block : Int32)
        @size = @reader.size
        full = block + 1 + Chunks::SIZE
        @buffer = Bytes.new(@size < full ? Math.max(@size, 1_i64).to_i32 : full)
        @base = 0_i64
        @valid = 0
      end

      def at(offset : Int64, count : Int32) : Bytes
        fill(offset, count)
        @buffer[(offset - @base).to_i32, count]
      end

      def capacity : Int32
        @buffer.size
      end

      def byte(offset : Int64) : UInt8?
        return if offset >= @size

        fill(offset, 1)
        @buffer[(offset - @base).to_i32]
      end

      # Makes sure the bytes `[offset, offset + count)` are in the buffer.
      private def fill(offset : Int64, count : Int32) : Nil
        return if offset >= @base && offset + count <= @base + @valid

        # Keep what the walk still needs and read a piece behind it. Offsets
        # only ever move forward, so the bytes before `offset` are done with;
        # an offset past what the buffer holds keeps nothing at all.
        held = 0
        if offset >= @base
          keep = Math.min(@base + @valid - offset, count.to_i64)
          held = keep.to_i32 if keep > 0
        end
        if held > 0
          @buffer[0, held].move_from(@buffer[(offset - @base).to_i32, held])
        end
        @base = offset
        @valid = held

        while @valid < @buffer.size && @base + @valid < @size
          read = @reader.read(@base + @valid, @buffer[@valid, @buffer.size - @valid])
          break if read <= 0

          @valid += read
        end

        # The file's length was read when the walk began, so a window that
        # cannot be filled means the file was truncated under it. Matching
        # against bytes that are no longer there would describe a file nobody
        # has, so this is an error rather than a short window; the sender
        # counts it as one entry it cannot send and closes the answer out.
        if offset + count > @base + @valid
          raise SourceShrank.new("#{@reader.path}: file shrank while it was being matched")
        end
      end
    end
  end

  # The sender's delta matcher: given the file it wants to send and the block
  # list the receiver built from the copy it already has, walk the file and
  # describe what to send. Ported from `blk_match()` and its helper
  # `blk_find()`; the mmap the C reads through is a #BlkSource here, so the
  # sender can walk a file it could never hold, and a file that shrank during
  # the walk raises instead of describing bytes that are gone.
  #
  # The output is a sequence of #Step, one per C call: the literal run before
  # the next match, then that match's token. `-(idx + 1)` means "the receiver
  # already has block `idx`" and a zero token ends the file.
  class BlkMatcher
    # One `blk_match()` result: the literal run to send and the block token
    # that follows it. Either may be empty: the C sends a zero-length data
    # segment when a match sits exactly where the previous one ended, and the
    # final step is a zero-length literal with the end-of-file token.
    #
    # The run is a range in the file the matcher walked rather than the bytes
    # themselves: the only literal run of a file nothing matches is as long as
    # the file, which is far more than memory.
    struct Step
      # Offset in the file of the first byte of the literal run.
      getter literal_offset : Int64

      # Length of the run, which may be zero.
      getter literal_size : Int64

      # `-(idx + 1)` for a matched block, `0` at end of file.
      getter token : Int32

      # The bytes the token names, taken from the window the matcher was
      # walking when it found the match. They are the file's own at this
      # position, and they are still in that window while the caller works
      # through the step, which is what lets the whole-file digest and a
      # legacy zlib dictionary take them without a read of their own.
      getter matched : Bytes?

      def initialize(@literal_offset : Int64, @literal_size : Int64, @token : Int32,
                     @matched : Bytes? = nil)
      end

      # Index of the block this step matches, or nil for the end of file.
      def index : Int32?
        idx = -(token + 1)
        idx >= 0 ? idx : nil
      end

      # Whether this is the end-of-file token.
      def terminator? : Bool
        token.zero?
      end

      # The literal run as a slice of an image the caller already holds, which
      # a spec or any in-memory caller has. A file-backed matcher never builds
      # one, which is why the step names a range and the sender reads the run
      # out of the file instead.
      def literal(image : Bytes) : Bytes
        image[literal_offset.to_i32, literal_size.to_i32]
      end

      # The token that tells the receiver to copy block `idx` out of its own
      # file.
      def self.token_for(idx : Int32) : Int32
        -(idx + 1)
      end
    end

    # Offset in the file the walk has reached.
    getter offs : Int64

    # Bytes the walk has sent as literals, the C's `st->dirty`.
    getter dirty : Int64

    # Bytes accounted for, literals plus matched blocks, `st->total`.
    getter total : Int64

    # Bytes covered by matches, the C's `sess->total_matched`.
    getter matched : Int64

    # Blocks matched (one per token sent), the windows whose weak checksum and
    # length named a block, and those among them whose strong checksum matched
    # none (`total:` in `-vv`, counted over the walk).
    getter blocks_matched : Int64 = 0_i64
    getter hash_hits : Int64 = 0_i64
    getter false_alarms : Int64 = 0_i64

    @source : BlkSource
    @blocks : BlkSet
    @seed : Int32?
    @algorithm : Checksum::Algorithm
    @seed_first : Bool
    @path : String
    @lengths : Set(UInt64)
    @source_size : Int64
    @block_len : Int32
    @digests : Hash({UInt32, Int32, UInt128}, Blk)
    @inplace : Bool
    @repeats : Hash({UInt32, Int32, UInt128}, Array(Blk))
    @hint : Int32
    @done : Bool

    # The one strong-digest stream every candidate window is hashed through,
    # reset between windows. Its seed and algorithm are this matcher's for
    # its whole life, so resetting it replays the per-file seed placement
    # (seed bytes first or last for MD4/MD5, the hash seed for xxhash) without
    # rebuilding the state -- and, for a seeded XXH3, without rebuilding the
    # custom secret that is a pure function of that seed.
    @digest_stream : Checksum::Stream

    # The bitmap the scan tests before it asks the set: one bit per bucket the
    # packed (fast checksum, length) key can land in, set for every block that
    # exists. A clear bit is the common case and costs one load, while a set
    # one only means "ask the set", so nothing a bit hides can be a match.
    @gate : Bytes

    # The stretch of the source the scan is walking, and the file offset its
    # first byte sits at. One source read covers a run of positions, which is
    # what keeps the per-byte cost to the checksum and the lookup.
    @stretch : Bytes
    @stretch_base : Int64

    # Prepares the two lookups the C keeps in `struct blktab`: the set of
    # (fast checksum, length) pairs that have any candidate, and a map from a
    # candidate's strong checksum to the earliest block carrying it.
    #
    # Keying on the length as well as the fast checksum means a window whose
    # length matches no block costs nothing, and hashing only happens when
    # some block of that length shares the fast sum. The digest map then makes
    # the strong comparison a single lookup instead of a scan: a hostile block
    # list can make thousands of blocks share one fast sum, and the C (and the
    # old port) walked every one of them for every offset. The earliest block
    # wins, exactly as the in-index-order scan did.
    def initialize(@blocks : BlkSet, source : BlkSource, @seed : Int32?,
                   @path = "",
                   @algorithm : Checksum::Algorithm = Checksum::Algorithm::MD4,
                   @seed_first : Bool = false, @inplace : Bool = false)
      if @blocks.blksz > 0 && @blocks.blks.size != @blocks.blksz
        raise ArgumentError.new("#{@path}: block set has #{@blocks.blks.size} " \
                                "of #{@blocks.blksz} blocks")
      end
      @source = source
      @offs = 0_i64
      @dirty = 0_i64
      @total = 0_i64
      @matched = 0_i64
      @lengths = Set(UInt64).new
      @gate = Bytes.new(GATE_BYTES)
      @stretch = Bytes.empty
      @stretch_base = 0_i64
      @source_size = source.size
      @block_len = @blocks.len
      @digests = Hash({UInt32, Int32, UInt128}, Blk).new
      @repeats = Hash({UInt32, Int32, UInt128}, Array(Blk)).new
      @blocks.blks.each do |blk|
        key = pack_len_key(blk.chksum_short, blk.len)
        @lengths.add(key)
        mark_gate(key)
        key = {blk.chksum_short, blk.len, digest_key(blk.chksum_long, @blocks.csum)}
        if first = @digests[key]?
          # Only an in-place walk can need a later copy of the same block, to
          # use when the first one has been overwritten.
          (@repeats[key] ||= [first]) << blk if @inplace
        else
          @digests[key] = blk
        end
      end
      @hint = 0
      @done = false
      @digest_stream = Checksum.stream(@algorithm, @seed, @seed_first)
    end

    # A matcher over an image the caller already holds, which is what a spec
    # or any small-file caller has.
    def self.new(blocks : BlkSet, data : Bytes, seed : Int32?, path = "",
                 algorithm : Checksum::Algorithm = Checksum::Algorithm::MD4,
                 seed_first : Bool = false, inplace : Bool = false)
      new(blocks, BlkSource::Memory.new(data), seed, path, algorithm, seed_first, inplace)
    end

    # Whether the walk has reached end of file.
    def done? : Bool
      @done
    end

    # Produces the next operation, as one call to the C's `blk_match()`
    # produces one (data segment, token) pair.
    def next_step : Step
      raise Error.new("#{@path}: block matching is finished") if @done

      if @source.size > 0 && @blocks.blksz > 0
        match_step
      else
        whole_file_step
      end
    end

    # Runs the whole file through the matcher.
    def steps : Array(Step)
      result = [] of Step
      loop do
        step = next_step
        result << step
        break if step.terminator?
      end
      result
    end

    # An empty file, or a receiver with no blocks: everything is a literal.
    private def whole_file_step : Step
      @dirty = @source_size
      @total = @source_size
      @done = true
      Step.new(0_i64, @source_size, 0)
    end

    private def match_step : Step
      # Stop searching at the length of the file minus the size of the last
      # block: an incremental hash inside the last block is pointless, since
      # if it does not match there, it does not match.
      stop = @source_size + 1 - @blocks.blks.last.len
      last = @offs
      rolling = RollingChecksum.new

      while @offs < stop
        remain = @source_size - @offs
        span = Math.min(remain, @block_len.to_i64).to_i32
        tail = @offs + span < @source_size
        count = span + (tail ? 1 : 0)

        # The window is taken from the stretch the scan is walking and the
        # stretch is fetched anew when the walk has passed its end. Both stay
        # off the per-byte path where they can: the bytes are walked through
        # one pointer, since a slice construction or a checked index per byte
        # costs more than the checksum being computed beside it.
        relative = @offs - @stretch_base
        unless relative >= 0 && relative + count <= @stretch.size
          fetch_stretch(@offs, count)
          relative = 0_i64
        end
        ptr = @stretch.to_unsafe + relative

        # The window is hashed from scratch where a step starts and slid one
        # byte at a time from there on, which is the C's `blk_find()`. The
        # state is the step's own: a match sends the walk past the window, and
        # the next step hashes its own from scratch.
        rolling = RollingChecksum.of(Slice.new(ptr, span)) if @offs == last

        sum = rolling.value
        key = pack_len_key(sum, span)
        if @gate[((key >> 3) & GATE_MASK).to_i32] & (1_u8 << (key & 7)) != 0
          if blk = matched_block(span, sum, Slice.new(ptr, span))
            literal = @offs - last
            @dirty += literal
            @total += literal
            @total += blk.len
            @matched += blk.len
            @blocks_matched += 1
            @offs += blk.len
            @hint = blk.idx + 1
            return Step.new(last, literal, Step.token_for(blk.idx), Slice.new(ptr, span))
          end
        end

        rolling.slide(ptr[0], tail ? ptr[span] : nil, span)
        @offs += 1
      end

      # Flush what is left and stop.
      literal = @source_size - last
      @dirty += literal
      @total += literal
      @done = true
      Step.new(last, literal, 0)
    end

    # The size of the bitmap #match_step tests before it asks #matched_block's
    # set, and the number of bytes fetched behind one window. The bitmap is
    # only a pre-filter (a set bit means "ask the set"), so its size trades a
    # load for a set probe and nothing else.
    GATE_BYTES   = 64 * 1024
    SCAN_STRETCH = 64 * 1024
    GATE_MASK    = (GATE_BYTES - 1).to_u64

    # Fetches the stretch the scan walks, one source read covering a run of
    # positions behind it. The window at any position of the run is the bytes
    # at its offset in the stretch, which is what the caller walks. A source
    # that answers one window at a time gets asked for one window at a time.
    private def fetch_stretch(offset : Int64, count : Int32) : Nil
      span = Math.min(@source_size - offset, (count + SCAN_STRETCH).to_i64).to_i32
      span = Math.min(span, @source.capacity)
      @stretch = @source.at(offset, span)
      @stretch_base = offset
    end

    # Records the key's bucket as one a window could match.
    private def mark_gate(key : UInt64) : Nil
      @gate[((key >> 3) & GATE_MASK).to_i32] |= 1_u8 << (key & 7)
    end

    # Checks one window against the hint and then the table, hashing it at
    # most once. Only a window whose fast sum and length reach some block is
    # hashed at all; the digest then either matches the hint (which keeps the
    # C's precedence) or names an existing candidate, and either way the walk
    # stays linear in the file even when the block list is hostile.
    private def matched_block(size : Int32, sum : UInt32, window : Bytes) : Blk?
      hint = @hint < @blocks.blksz ? @blocks.blks[@hint] : nil
      hint_possible = false
      if hint
        hint_possible = hint.chksum_short == sum && hint.len == size
      end
      return unless hint_possible || @lengths.includes?(pack_len_key(sum, size))

      @hash_hits += 1
      digest = window_digest(window)
      return hint if hint && hint_possible && usable?(hint) && strong_match?(digest, hint)

      found = table_block({sum, size, digest_key(digest, @blocks.csum)})
      @false_alarms += 1 unless found
      found
    end

    # The block the table holds for a key. An in-place walk skips a copy the
    # receiver has written over: the earliest copy may be behind the write
    # point while a later copy of the same bytes is still ahead of it. The
    # copies are in offset order, so a list a hostile peer made long costs a
    # bisection and not a walk.
    private def table_block(key : {UInt32, Int32, UInt128}) : Blk?
      found = @digests[key]?
      return found if found.nil? || usable?(found)

      @repeats[key]?.try(&.bsearch { |blk| blk.offs >= @offs })
    end

    # Whether the receiver still holds this block's old bytes. An in-place
    # receiver has written everything below the walk's offset by the time it
    # copies a block, so a block that sat lower than that is gone, and one at
    # the offset itself is already where it belongs.
    @[AlwaysInline]
    private def usable?(blk : Blk) : Bool
      !@inplace || blk.offs >= @offs
    end

    # A (fast checksum, length) pair as one key, for the set's membership and
    # the bitmap's bucket alike. The mix has to carry the checksum into the low
    # bits, which is where the bucket takes its index and its bit: the pair is
    # the checksum above the length, and one multiply leaves the checksum's
    # contribution above every bit the bucket reads. This is splitmix64's
    # finalizer, so the key is still one-to-one with the pair and the set
    # answers exactly as it did.
    @[AlwaysInline]
    private def pack_len_key(sum : UInt32, len : Int32) : UInt64
      key = (sum.to_u64 << 32) | len.to_u64
      key = (key ^ (key >> 30)) &* 0xBF58476D1CE4E5B9_u64
      key = (key ^ (key >> 27)) &* 0x94D049BB133111EB_u64
      key ^ (key >> 31)
    end

    # The seeded strong digest of the window, identical to `Checksum.block`
    # over the same bytes. The seed is the stream's to place: MD4 and MD5 hash
    # its four bytes into the message on the side `@seed_first` names, while
    # the xxhash digests were created with it as their own seed and have
    # nothing to add here. The stream is this matcher's own, reset rather
    # than rebuilt, so the per-file seed cost is paid once per file.
    private def window_digest(window : Bytes) : Bytes
      @digest_stream.reset
      @digest_stream.update(window)
      @digest_stream.final
    end

    # Packs the first `csum` bytes of a strong checksum into one map key.
    # Only those bytes are compared, so a short checksum must not let its
    # untouched tail split two otherwise equal keys.
    #
    # Eight bytes at a time where it can: two unaligned loads cover every
    # width the protocol negotiates (2, 4, 8, 16), and any other width falls
    # back to the byte tail, so the key is the same little-endian packing
    # either way.
    private def digest_key(digest : Bytes, csum : Int32) : UInt128
      key = 0_u128
      offset = 0
      while offset + 8 <= csum
        key |= (digest.to_unsafe + offset).as(UInt64*)[0].to_u128 << (8 * offset)
        offset += 8
      end
      while offset < csum
        key |= digest[offset].to_u128 << (8 * offset)
        offset += 1
      end
      key
    end

    # Whether the strong checksum of the window is the one the block carries,
    # compared over the set's checksum length.
    private def strong_match?(digest : Bytes, blk : Blk) : Bool
      digest[0, @blocks.csum] == blk.chksum_long
    end
  end
end
