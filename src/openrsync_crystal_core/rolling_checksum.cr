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
    @[AlwaysInline]
    def self.of(window : Bytes) : self
      s1 = 0_u32
      s2 = 0_u32
      i = 0
      if window.size > 4
        limit = window.size - 4
        while i < limit
          d0 = window[i].unsafe_as(Int8).to_i32.unsafe_as(UInt32)
          d1 = window[i + 1].unsafe_as(Int8).to_i32.unsafe_as(UInt32)
          d2 = window[i + 2].unsafe_as(Int8).to_i32.unsafe_as(UInt32)
          d3 = window[i + 3].unsafe_as(Int8).to_i32.unsafe_as(UInt32)
          s2 = s2 &+ ((4_u32 &* (s1 &+ d0)) &+ (3_u32 &* d1) &+ (2_u32 &* d2) &+ d3)
          s1 = s1 &+ ((d0 &+ d1) &+ (d2 &+ d3))
          i += 4
        end
      end
      while i < window.size
        s1 &+= window[i].unsafe_as(Int8).to_i32.unsafe_as(UInt32)
        s2 = s2 &+ s1
        i += 1
      end
      new(s1, s2)
    end

    # The 32-bit checksum of the current window, identical to
    # `Checksum.fast` over the same bytes.
    @[AlwaysInline]
    def value : UInt32
      ((@s2 & 0xffff) << 16) | (@s1 & 0xffff)
    end

    # Slides the window one byte: drops `dropped`, appends `added`, where
    # `added` is nil when the window has reached the end of the data. `window`
    # is the window length before the slide, which the weighted sum needs to
    # drop the departing byte.
    @[AlwaysInline]
    def slide(dropped : UInt8, added : UInt8?, window : Int32) : Nil
      departing = dropped.unsafe_as(Int8).to_i32.unsafe_as(UInt32)
      @s2 = @s2 &- (window.to_u32 &* departing)
      @s1 = @s1 &- departing

      if next_byte = added
        @s1 = @s1 &+ next_byte.unsafe_as(Int8).to_i32.unsafe_as(UInt32)
        @s2 = @s2 &+ @s1
      end
    end
  end
end
