module OpenRsyncCrystalCore
  # Builds the block list a receiver sends to describe the copy it already
  # has, ported from `init_blkset()` and `init_blk()` in openrsync
  # `uploader.c`.
  module BlockBuilder
    extend self

    # Smallest block length, `BLOCK_SIZE_MIN`.
    BLOCK_SIZE_MIN = 700

    # Longest block a protocol-30 peer accepts, rsync's `MAX_BLOCK_SIZE`.
    MAX_BLOCK_LEN_30 = BlkSet::MAX_BLOCK_LEN_30

    # Longest block rsync accepts below protocol 30. The reference raises its
    # `MAX_BLOCK_SIZE` to this for the older protocol, and refuses anything
    # longer at option-parse time.
    MAX_BLOCK_LEN_LEGACY = 1 << 29

    # The longest block a peer at *protocol* accepts: 128 KiB from 30, and
    # 512 MiB below it, which is rsync's own `MAX_BLOCK_SIZE`.
    def max_block_size(protocol : Int32) : Int32
      protocol >= 30 ? MAX_BLOCK_LEN_30 : MAX_BLOCK_LEN_LEGACY
    end

    # That ceiling in rsync's own three-significant-digit spelling, for the
    # diagnostic its option parser writes.
    def max_block_size_text(protocol : Int32) : String
      protocol >= 30 ? "128.00K" : "512.00M"
    end

    # The block length rsync settles on: the configured size, else the square
    # root of the file rounded up to a multiple of eight, never below
    # #BLOCK_SIZE_MIN.
    #
    # The floor applies to a configured size too: this port's sender refuses a
    # list carrying a block shorter than #BLOCK_SIZE_MIN at its prologue
    # (BlkSet.check_row_cost), so a size below it would be built into a list
    # this core then refuses to read back. Raising it to the floor keeps a
    # builder's geometry and a sender's bound the same rule -- stock rsync
    # honours any size, and a copy it makes at a tiny block size simply
    # travels at the floor here.
    #
    # The bound also depends on the protocol: rsync refuses a block longer than
    # its own `MAX_BLOCK_SIZE`, which is 128 KiB from protocol 30 and a much
    # larger 512 MiB below it. So the ceiling is the peer's, not this side's,
    # and a file large enough to push the square root past 128 KiB must not ask
    # a protocol-30 peer for the block it cannot take.
    def block_length(size : Int64, block_size : Int32 = 0,
                     protocol : Int32 = Session::DEFAULT_PROTOCOL) : Int32
      ceiling = BlkSet.max_block_len(protocol)
      if block_size > 0
        if block_size > ceiling
          raise ProtocolError.new("block length #{block_size} is longer than the " \
                                  "#{ceiling} bytes a block may hold")
        end
        return Math.max(block_size, BLOCK_SIZE_MIN)
      end
      return BLOCK_SIZE_MIN if size < BLOCK_SIZE_MIN.to_i64 * BLOCK_SIZE_MIN

      # The square root can exceed Int32's range for files around 2^62 bytes
      # and above, so the ceiling is applied before the value is narrowed.
      root = Math.sqrt(size.to_f64).ceil
      return ceiling if root >= ceiling.to_f64

      length = root.to_i32
      remainder = length % 8
      length += 8 - remainder unless remainder.zero?
      Math.min(length, ceiling)
    end

    # Cuts `data` into blocks and checksums every one, as the reference does
    # before it asks the sender for what it is missing. `csum` is how many
    # strong-checksum bytes travel per block: two in the first phase.
    #
    # That count is capped at the digest's own length, which is what rsync does
    # with `MIN(SUM_LENGTH, xfer_sum_len)`: a redo asks for the whole digest,
    # and the whole digest of `xxh64` or `xxh3` is eight bytes.
    def build(data : Bytes, seed : Int32?, block_size : Int32 = 0,
              csum : Int32 = BlkSet::MAX_CSUM,
              algorithm : Checksum::Algorithm = Checksum::Algorithm::MD4,
              protocol : Int32 = Session::DEFAULT_PROTOCOL,
              seed_first : Bool = false) : BlkSet
      size = data.size.to_i64
      csum = Math.min(csum, algorithm.length)
      length = block_length(size, block_size, protocol)
      count = BlockCutter.block_count(size, length)
      BlkSet.check_bounds(count, length, protocol: protocol)

      blocks = Array(Blk).new(count.to_i32)
      BlockCutter.each_block(size, length) do |offset, index, room|
        chunk = data[offset.to_i32, room]
        blocks << Blk.new(
          offset,
          index,
          room,
          Checksum.fast(chunk),
          Checksum.block(chunk, seed, algorithm, seed_first)[0, csum],
        )
      end

      BlkSet.new(count.to_i32, length, csum, BlockCutter.remainder(size, length),
        blocks, size)
    end
  end
end
