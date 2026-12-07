# Copyright (c) Kristaps Dzonsons <kristaps@bsd.lv>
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
  # rsync's two checksums, ported from openrsync `hash.c`.
  #
  # #fast is the cheap checksum that decides whether a window is worth the
  # strong hash; #block and #file are the MD4 digests that sender and receiver
  # compare. Message bytes are read as *signed* char, exactly as the C does,
  # so the digests match stock rsync.
  module Checksum
    extend self

    # Length of the strong checksum in bytes at protocol 27.
    DIGEST_SIZE = MD4::DIGEST_SIZE

    # A fast 32-bit checksum, as described in Tridgell's "Efficient Algorithms
    # for Sorting and Synchronization". The low half is the byte sum and the
    # high half is the weighted sum, which is what lets it roll one byte at a
    # time.
    #
    # The C carries both sums in a `uint32`, so they wrap modulo 2^32 on
    # every step. Accumulating in a checked `Int64` instead would raise as
    # soon as a window's weighted sum passed the `Int64` ceiling, which a few
    # hundred megabytes of high-bit bytes reaches, where the reference merely
    # wraps. Masking each step back to 32 bits keeps the low bits identical
    # without ever approaching that ceiling.
    def fast(data : Bytes) : UInt32
      sum = 0_i64
      partial = 0_i64

      i = 0
      if data.size > 4
        limit = data.size - 4
        while i < limit
          d0 = signed(data[i])
          d1 = signed(data[i + 1])
          d2 = signed(data[i + 2])
          d3 = signed(data[i + 3])
          partial = (partial + (sum + d0) * 4 + d1 * 3 + d2 * 2 + d3) & 0xffffffff_i64
          sum = (sum + d0 + d1 + d2 + d3) & 0xffffffff_i64
          i += 4
        end
      end
      while i < data.size
        sum = (sum + signed(data[i])) & 0xffffffff_i64
        partial = (partial + sum) & 0xffffffff_i64
        i += 1
      end

      ((partial & 0xffff).to_u32 << 16) | (sum & 0xffff).to_u32
    end

    # Little-endian wire encoding of the negotiated checksum seed.
    def seed_bytes(seed : Int32) : Bytes
      value = seed.unsafe_as(UInt32)
      Bytes.new(4) { |i| ((value >> (8 * i)) & 0xff).to_u8 }
    end

    # Strong per-block checksum: MD4 over the block followed by the seed.
    def block(data : Bytes, seed : Int32) : Bytes
      md4 = MD4.new
      md4.update(data)
      md4.update(seed_bytes(seed))
      md4.final
    end

    # Whole-file digest context: the seed is hashed *first*, unlike #block.
    # Feed file data with `MD4#update`, then call `MD4#final`. A `nil` seed
    # gives the seedless form used by `--checksum`.
    def file_stream(seed : Int32?) : MD4
      md4 = MD4.new
      if seed
        md4.update(seed_bytes(seed))
      end
      md4
    end

    # Whole-file digest of `data`, via #file_stream.
    def file(data : Bytes, seed : Int32?) : Bytes
      md4 = file_stream(seed)
      md4.update(data)
      md4.final
    end

    private def signed(byte : UInt8) : Int64
      byte.unsafe_as(Int8).to_i64
    end
  end
end
