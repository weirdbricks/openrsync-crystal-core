module OpenRsyncCrystalCore
  # The rolling checksum window openrsync keeps in `struct blkstat` and
  # advances in `blk_find()` (`blocks.c`).
  #
  # `s1` is the signed byte sum of the window, `s2` its weighted sum, both
  # carried modulo 2^32 as the C does. #value combines them the same way
  # `Checksum.fast` does, so a window can be slid one byte at a time instead
  # of being rehashed.
  struct RollingChecksum
    getter s1 : UInt32
    getter s2 : UInt32

    def initialize(@s1 : UInt32 = 0_u32, @s2 : UInt32 = 0_u32)
    end

    # Sums a whole window from scratch, replacing the per-byte slide loop.
    #
    # Both sums wrap modulo 2^32 at every byte, as the C's `uint32`
    # accumulators do; leaving them in a checked `Int64` would raise on a
    # window whose weighted sum passes the `Int64` ceiling instead of
    # wrapping.
    def self.of(window : Bytes) : self
      s1 = 0_i64
      s2 = 0_i64
      window.each do |byte|
        s1 = (s1 + byte.unsafe_as(Int8).to_i64) & 0xffffffff_i64
        s2 = (s2 + s1) & 0xffffffff_i64
      end
      new(s1.to_u32, s2.to_u32)
    end

    # The 32-bit checksum of the current window, identical to
    # `Checksum.fast` over the same bytes.
    def value : UInt32
      ((@s2 & 0xffff) << 16) | (@s1 & 0xffff)
    end

    # Slides the window one byte: drops `dropped`, appends `added`, where
    # `added` is nil when the window has reached the end of the data. `window`
    # is the window length before the slide, which the weighted sum needs to
    # drop the departing byte.
    def slide(dropped : UInt8, added : UInt8?, window : Int32) : Nil
      departing = dropped.unsafe_as(Int8).to_i64
      @s1 = wrap(@s1.to_i64 - departing)
      @s2 = wrap(@s2.to_i64 - window.to_i64 * departing)

      if next_byte = added
        @s1 = wrap(@s1.to_i64 + next_byte.unsafe_as(Int8).to_i64)
        @s2 = wrap(@s2.to_i64 + @s1.to_i64)
      end
    end

    private def wrap(value : Int64) : UInt32
      (value & 0xffffffff_i64).to_u32
    end
  end
end
