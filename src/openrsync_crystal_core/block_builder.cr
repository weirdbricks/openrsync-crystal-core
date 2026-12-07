module OpenRsyncCrystalCore
  # Builds the block list a receiver sends to describe the copy it already
  # has, ported from `init_blkset()` and `init_blk()` in openrsync
  # `uploader.c`.
  module BlockBuilder
    extend self

    # Smallest block length, `BLOCK_SIZE_MIN`.
    BLOCK_SIZE_MIN = 700

    # The block length rsync settles on: the configured size, else the square
    # root of the file rounded up to a multiple of eight, never below
    # #BLOCK_SIZE_MIN.
    #
    # Both branches stay under `BlkSet::MAX_BLOCK_LEN`, the longest block a
    # peer may describe. The list this builds is the one this side sends, so a
    # length above that bound would come back as a protocol refusal from any
    # peer running this library, and a local `--block-size` that big is not a
    # size stock rsync would accept either.
    def block_length(size : Int64, block_size : Int32 = 0) : Int32
      return Math.min(block_size, BlkSet::MAX_BLOCK_LEN) if block_size > 0
      return BLOCK_SIZE_MIN if size < BLOCK_SIZE_MIN.to_i64 * BLOCK_SIZE_MIN

      length = Math.sqrt(size.to_f64).ceil.to_i32
      remainder = length % 8
      length += 8 - remainder unless remainder.zero?
      Math.min(length, BlkSet::MAX_BLOCK_LEN)
    end

    # Cuts `data` into blocks and checksums every one, as the reference does
    # before it asks the sender for what it is missing. `csum` is how many
    # strong-checksum bytes travel per block: two in the first phase.
    def build(data : Bytes, seed : Int32, block_size : Int32 = 0,
              csum : Int32 = BlkSet::MAX_CSUM) : BlkSet
      length = block_length(data.size.to_i64, block_size)
      count = data.size // length
      remainder = data.size % length
      count += 1 if remainder > 0
      BlkSet.check_bounds(count, length)

      blocks = [] of Blk
      offset = 0
      count.times do |index|
        size = index == count - 1 && remainder > 0 ? remainder : length
        chunk = data[offset, size]
        blocks << Blk.new(
          offset.to_i64,
          index,
          size,
          Checksum.fast(chunk),
          Checksum.block(chunk, seed)[0, csum],
        )
        offset += size
      end

      BlkSet.new(count, length, csum, remainder, blocks, data.size.to_i64)
    end
  end
end
