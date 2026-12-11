# An OpenSSL-compatible implementation of the RSA Data Security, Inc. MD4
# Message-Digest Algorithm (RFC 1320).
#
# Ported from kristapsdz/openrsync `md4.c`, which carries Alexander Peslyak's
# public-domain implementation:
#
# Homepage:
# http://openwall.info/wiki/people/solar/software/public-domain-source-code/md4
#
# Author:
# Alexander Peslyak, better known as Solar Designer <solar at openwall.com>
#
# This software was written by Alexander Peslyak in 2001. No copyright is
# claimed, and the software is hereby placed in the public domain. In case this
# attempt to disclaim copyright and place the software in the public domain is
# deemed null and void, then the software is
# Copyright (c) 2001 Alexander Peslyak and it is hereby released to the
# general public under the following terms:
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted.
#
# There's ABSOLUTELY NO WARRANTY, express or implied.

module OpenRsyncCrystalCore
  # Streaming MD4 message digest.
  #
  # rsync uses MD4 for both the whole-file transfer checksum (`sum1`) and the
  # strong per-block checksum (`sum2`) at protocol 27. At higher protocols MD5
  # or a negotiated xxhash takes over, so callers pass the digest to use.
  class MD4
    LITTLE_ENDIAN = (Bytes[1_u8, 0, 0, 0].to_unsafe.as(UInt32*))[0] == 1_u32

    # Size of the digest in bytes.
    DIGEST_SIZE = 16

    # Size of the compression function input block in bytes.
    BLOCK_SIZE = 64

    # Bytes held back from the last #update waiting to complete a block.
    @block : Bytes

    # Number of valid bytes in `@block`.
    @block_len : Int32

    # Total message length in bytes, for the trailing length field.
    @byte_count : UInt64

    # True once #final has produced a digest.
    @finalized : Bool

    # Chaining state, little-endian words A, B, C, D.
    @state : StaticArray(UInt32, 4)

    def initialize
      @state = StaticArray[
        0x67452301_u32,
        0xefcdab89_u32,
        0x98badcfe_u32,
        0x10325476_u32,
      ]
      @block = Bytes.new(BLOCK_SIZE)
      @block_len = 0
      @byte_count = 0_u64
      @finalized = false
    end

    # Digests `data` in one call.
    def self.digest(data : Bytes) : Bytes
      md4 = new
      md4.update(data)
      md4.final
    end

    # Digests `data` in one call, returning the hex encoded digest.
    def self.hexdigest(data : Bytes) : String
      digest(data).hexstring
    end

    # Back to the initial state, keeping the held-back block's buffer, so a
    # caller digesting many short messages (the matcher's candidate windows)
    # does not allocate per message.
    def reset : Nil
      @state = StaticArray[
        0x67452301_u32,
        0xefcdab89_u32,
        0x98badcfe_u32,
        0x10325476_u32,
      ]
      @block_len = 0
      @byte_count = 0_u64
      @finalized = false
    end

    # Feeds `data` into the digest. May be called any number of times before
    # #final; the result does not depend on how the message is split.
    def update(data : Bytes) : Nil
      raise FinalizedError.new("MD4 digest is already finalized") if @finalized

      absorb(data)
    end

    # Returns the 16-byte digest and finalizes the context. Calling #update
    # or #final afterwards raises.
    def final : Bytes
      raise FinalizedError.new("MD4 digest is already finalized") if @finalized

      @finalized = true

      bit_count = @byte_count &* 8

      padding_len = @block_len < 56 ? 56 - @block_len : 120 - @block_len
      padding = Bytes.new(padding_len)
      padding[0] = 0x80_u8
      absorb(padding)

      length = Bytes.new(8)
      8.times do |i|
        length[i] = ((bit_count >> (8 * i)) & 0xff_u64).to_u8
      end
      absorb(length)

      digest = Bytes.new(DIGEST_SIZE)
      @state.each_with_index do |word, i|
        4.times do |j|
          digest[i * 4 + j] = ((word >> (8 * j)) & 0xff_u32).to_u8
        end
      end
      digest
    end

    # Finalizes the digest and returns it hex encoded.
    def hexdigest : String
      final.hexstring
    end

    private def absorb(data : Bytes) : Nil
      @byte_count &+= data.size.to_u64

      pos = 0
      if @block_len > 0
        copied = Math.min(BLOCK_SIZE - @block_len, data.size)
        (@block.to_unsafe + @block_len).copy_from(data.to_unsafe, copied)
        @block_len += copied
        pos = copied
        if @block_len == BLOCK_SIZE
          transform(@block)
          @block_len = 0
        end
      end

      while data.size - pos >= BLOCK_SIZE
        transform(data[pos, BLOCK_SIZE])
        pos += BLOCK_SIZE
      end

      if pos < data.size
        @block.to_unsafe.copy_from(data.to_unsafe + pos, data.size - pos)
        @block_len = data.size - pos
      end
    end

    private def transform(block : Bytes) : Nil
      words = StaticArray(UInt32, 16).new(0_u32)
      ptr = block.to_unsafe.as(UInt32*)
      16.times do |i|
        word = ptr[i]
        words[i] = LITTLE_ENDIAN ? word : word.byte_swap
      end

      a = @state[0]
      b = @state[1]
      c = @state[2]
      d = @state[3]

      a = rotl(a &+ f(b, c, d) &+ words[0], 3)
      d = rotl(d &+ f(a, b, c) &+ words[1], 7)
      c = rotl(c &+ f(d, a, b) &+ words[2], 11)
      b = rotl(b &+ f(c, d, a) &+ words[3], 19)
      a = rotl(a &+ f(b, c, d) &+ words[4], 3)
      d = rotl(d &+ f(a, b, c) &+ words[5], 7)
      c = rotl(c &+ f(d, a, b) &+ words[6], 11)
      b = rotl(b &+ f(c, d, a) &+ words[7], 19)
      a = rotl(a &+ f(b, c, d) &+ words[8], 3)
      d = rotl(d &+ f(a, b, c) &+ words[9], 7)
      c = rotl(c &+ f(d, a, b) &+ words[10], 11)
      b = rotl(b &+ f(c, d, a) &+ words[11], 19)
      a = rotl(a &+ f(b, c, d) &+ words[12], 3)
      d = rotl(d &+ f(a, b, c) &+ words[13], 7)
      c = rotl(c &+ f(d, a, b) &+ words[14], 11)
      b = rotl(b &+ f(c, d, a) &+ words[15], 19)

      a = rotl(a &+ g(b, c, d) &+ words[0] &+ 0x5a827999_u32, 3)
      d = rotl(d &+ g(a, b, c) &+ words[4] &+ 0x5a827999_u32, 5)
      c = rotl(c &+ g(d, a, b) &+ words[8] &+ 0x5a827999_u32, 9)
      b = rotl(b &+ g(c, d, a) &+ words[12] &+ 0x5a827999_u32, 13)
      a = rotl(a &+ g(b, c, d) &+ words[1] &+ 0x5a827999_u32, 3)
      d = rotl(d &+ g(a, b, c) &+ words[5] &+ 0x5a827999_u32, 5)
      c = rotl(c &+ g(d, a, b) &+ words[9] &+ 0x5a827999_u32, 9)
      b = rotl(b &+ g(c, d, a) &+ words[13] &+ 0x5a827999_u32, 13)
      a = rotl(a &+ g(b, c, d) &+ words[2] &+ 0x5a827999_u32, 3)
      d = rotl(d &+ g(a, b, c) &+ words[6] &+ 0x5a827999_u32, 5)
      c = rotl(c &+ g(d, a, b) &+ words[10] &+ 0x5a827999_u32, 9)
      b = rotl(b &+ g(c, d, a) &+ words[14] &+ 0x5a827999_u32, 13)
      a = rotl(a &+ g(b, c, d) &+ words[3] &+ 0x5a827999_u32, 3)
      d = rotl(d &+ g(a, b, c) &+ words[7] &+ 0x5a827999_u32, 5)
      c = rotl(c &+ g(d, a, b) &+ words[11] &+ 0x5a827999_u32, 9)
      b = rotl(b &+ g(c, d, a) &+ words[15] &+ 0x5a827999_u32, 13)

      a = rotl(a &+ h(b, c, d) &+ words[0] &+ 0x6ed9eba1_u32, 3)
      d = rotl(d &+ h(a, b, c) &+ words[8] &+ 0x6ed9eba1_u32, 9)
      c = rotl(c &+ h(d, a, b) &+ words[4] &+ 0x6ed9eba1_u32, 11)
      b = rotl(b &+ h(c, d, a) &+ words[12] &+ 0x6ed9eba1_u32, 15)
      a = rotl(a &+ h(b, c, d) &+ words[2] &+ 0x6ed9eba1_u32, 3)
      d = rotl(d &+ h(a, b, c) &+ words[10] &+ 0x6ed9eba1_u32, 9)
      c = rotl(c &+ h(d, a, b) &+ words[6] &+ 0x6ed9eba1_u32, 11)
      b = rotl(b &+ h(c, d, a) &+ words[14] &+ 0x6ed9eba1_u32, 15)
      a = rotl(a &+ h(b, c, d) &+ words[1] &+ 0x6ed9eba1_u32, 3)
      d = rotl(d &+ h(a, b, c) &+ words[9] &+ 0x6ed9eba1_u32, 9)
      c = rotl(c &+ h(d, a, b) &+ words[5] &+ 0x6ed9eba1_u32, 11)
      b = rotl(b &+ h(c, d, a) &+ words[13] &+ 0x6ed9eba1_u32, 15)
      a = rotl(a &+ h(b, c, d) &+ words[3] &+ 0x6ed9eba1_u32, 3)
      d = rotl(d &+ h(a, b, c) &+ words[11] &+ 0x6ed9eba1_u32, 9)
      c = rotl(c &+ h(d, a, b) &+ words[7] &+ 0x6ed9eba1_u32, 11)
      b = rotl(b &+ h(c, d, a) &+ words[15] &+ 0x6ed9eba1_u32, 15)

      @state[0] &+= a
      @state[1] &+= b
      @state[2] &+= c
      @state[3] &+= d
    end

    @[AlwaysInline]
    private def f(x : UInt32, y : UInt32, z : UInt32) : UInt32
      z ^ (x & (y ^ z))
    end

    @[AlwaysInline]
    private def g(x : UInt32, y : UInt32, z : UInt32) : UInt32
      ((x & y) | (x & z)) | (y & z)
    end

    @[AlwaysInline]
    private def h(x : UInt32, y : UInt32, z : UInt32) : UInt32
      x ^ y ^ z
    end

    @[AlwaysInline]
    private def rotl(value : UInt32, count : Int32) : UInt32
      (value << count) | (value >> (32 - count))
    end
  end
end
