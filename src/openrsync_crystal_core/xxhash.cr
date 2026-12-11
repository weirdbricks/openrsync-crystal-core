# The xxHash digests rsync 3.2 added to the negotiated checksum list.
#
# rsync links Cyan4973's xxHash library and names three of its digests in the
# list a protocol-30 client and server exchange: `xxh64`, `xxh3` (the 64-bit
# XXH3) and `xxh128` (XXH3's 128-bit form). Neither Crystal's standard library
# nor anything this port depends on has one, so the three live here.
#
# Written against the algorithms' specification (Cyan4973/xxHash, released
# under the BSD 2-Clause licence); nothing here comes from rsync, which only
# calls the library. The one thing taken from rsync is which form each role
# asks for, and that is `Checksum::Algorithm`'s business rather than this
# file's.
#
# The 64-bit XXH3 and its 128-bit form are the same algorithm up to the final
# merge: one state, one set of accumulators, one long-input loop, and a
# different pair of constants to collapse them. `XXH3#digest64` and
# `XXH3#digest128` therefore share everything but the last step, which is what
# lets one class serve both names in rsync's list.
#
# Copyright (c) 2012-2021 Yann Collet
#
# Permission is granted to anyone to use this software for any purpose,
# including commercial applications, and to alter it and redistribute it
# freely, subject to the following restrictions:
#
# 1. The origin of this software must not be misrepresented; you must not claim
#    that you wrote the original software. If you use this software in a
#    product, an acknowledgment in the product documentation would be
#    appreciated but is not required.
# 2. Altered source versions must be plainly marked as such, and must not be
#    misrepresented as being the original software.
# 3. This notice may not be removed or altered from any source distribution.

module OpenRsyncCrystalCore
  # The xxHash family, fed the way `MD4` is: a constructor, `#update` per
  # piece, and a final digest in the byte order the wire carries.
  #
  # Both classes take a 64-bit seed, which is how rsync seeds a block checksum:
  # `get_checksum2()` hands the handshake's seed to the hash itself, so a block
  # sum is `XXH64(buf, len, checksum_seed)` and never the seed's bytes hashed
  # before or after the data the way MD4 and MD5 do it.
  module XXHash
    extend self

    LITTLE_ENDIAN = (Bytes[1_u8, 0, 0, 0].to_unsafe.as(UInt32*))[0] == 1_u32

    # The primes the mixes are built from, named as the specification names
    # them.
    PRIME32_1 =         0x9E3779B1_u32
    PRIME32_2 =         0x85EBCA77_u32
    PRIME32_3 =         0xC2B2AE3D_u32
    PRIME64_1 = 0x9E3779B185EBCA87_u64
    PRIME64_2 = 0xC2B2AE3D27D4EB4F_u64
    PRIME64_3 = 0x165667B19E3779F9_u64
    PRIME64_4 = 0x85EBCA77C2B2AE63_u64
    PRIME64_5 = 0x27D4EB2F165667C5_u64

    # XXH3's own mixing primes, which its final mixes use in place of the
    # XXH64 ones.
    PRIME_MX1 = 0x165667919E3779F9_u64
    PRIME_MX2 = 0x9FB21C651E98DF25_u64

    # Bytes of input one accumulator pass consumes.
    STRIPE_LEN = 64

    # Bytes of secret each stripe consumes.
    SECRET_CONSUME_RATE = 8

    # Accumulator lanes, one per eight bytes of a stripe.
    ACC_NB = 8

    # The default secret, 192 bytes of nothing in particular. Its length also
    # fixes a block of the long loop (see `XXH3#stripes_per_block`).
    SECRET_DEFAULT_SIZE = 192

    # Shortest secret the algorithm accepts, which is also the offset the
    # mid-length path reads its last mix from.
    SECRET_SIZE_MIN = 136

    # Offsets into the secret the last accumulator pass and the final merge
    # read from. Neither is a multiple of eight, so neither reuses the slice an
    # earlier pass used.
    SECRET_LASTACC_START   =  7
    SECRET_MERGEACCS_START = 11

    # Longest input the short paths handle; past it XXH3 switches to the
    # accumulator loop.
    MIDSIZE_MAX = 240

    # The offsets the mid-length paths shift their secret by.
    MIDSIZE_STARTOFFSET =  3
    MIDSIZE_LASTOFFSET  = 17

    # How much input the streaming state holds between updates: four stripes,
    # which is what lets an update of any size be consumed without ever having
    # to look at bytes it already mixed in.
    INTERNAL_BUFFER_SIZE = 256

    # Stripes the streaming state consumes when it empties its buffer.
    INTERNAL_BUFFER_STRIPES = INTERNAL_BUFFER_SIZE // STRIPE_LEN

    # The default secret.
    SECRET = Bytes[
      0xb8_u8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
      0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
      0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
      0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
      0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
      0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
      0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
      0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
      0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
      0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
      0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce,
      0x45, 0xcb, 0x3a, 0x8f, 0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
    ]

    # One little-endian 32-bit word out of `data`.
    @[AlwaysInline]
    def read32(data : Bytes, offset : Int32) : UInt32
      if LITTLE_ENDIAN
        (data.to_unsafe + offset).as(UInt32*)[0]
      else
        (data.to_unsafe + offset).as(UInt32*)[0].byte_swap
      end
    end

    # One little-endian 64-bit word out of `data`.
    @[AlwaysInline]
    def read64(data : Bytes, offset : Int32) : UInt64
      if LITTLE_ENDIAN
        (data.to_unsafe + offset).as(UInt64*)[0]
      else
        (data.to_unsafe + offset).as(UInt64*)[0].byte_swap
      end
    end

    @[AlwaysInline]
    def rotl32(value : UInt32, count : Int32) : UInt32
      (value << count) | (value >> (32 - count))
    end

    @[AlwaysInline]
    def rotl64(value : UInt64, count : Int32) : UInt64
      (value << count) | (value >> (64 - count))
    end

    @[AlwaysInline]
    def xorshift64(value : UInt64, count : Int32) : UInt64
      value ^ (value >> count)
    end

    @[AlwaysInline]
    def swap32(value : UInt32) : UInt32
      value.byte_swap
    end

    @[AlwaysInline]
    def swap64(value : UInt64) : UInt64
      value.byte_swap
    end

    # The 128-bit product of two 64-bit values as `{low, high}`, which is what
    # both XXH3 mixes fold back into one word.
    @[AlwaysInline]
    def mult64to128(left : UInt64, right : UInt64) : {UInt64, UInt64}
      product = left.to_u128! &* right.to_u128!
      {product.to_u64!, (product >> 64).to_u64!}
    end

    # The high and low halves of a product exclusive-ored together.
    @[AlwaysInline]
    def mul128_fold64(left : UInt64, right : UInt64) : UInt64
      low, high = mult64to128(left, right)
      low ^ high
    end

    # XXH64's final mix.
    @[AlwaysInline]
    def avalanche64(value : UInt64) : UInt64
      value = value ^ (value >> 33)
      value = value &* PRIME64_2
      value = value ^ (value >> 29)
      value = value &* PRIME64_3
      value ^ (value >> 32)
    end

    # XXH3's stronger final mix, which it uses where XXH64 uses #avalanche64.
    @[AlwaysInline]
    def avalanche3(value : UInt64) : UInt64
      value = xorshift64(value, 37)
      value = value &* PRIME_MX1
      xorshift64(value, 32)
    end

    # The mix the 4-to-8-byte path uses: Pelle Evensen's rrmxmx, which
    # scrambles a short input harder than #avalanche3 can.
    @[AlwaysInline]
    def rrmxmx(value : UInt64, length : UInt64) : UInt64
      value = value ^ rotl64(value, 49) ^ rotl64(value, 24)
      value = value &* PRIME_MX2
      value = value ^ ((value >> 35) &+ length)
      value = value &* PRIME_MX2
      xorshift64(value, 28)
    end

    # The secret a seeded XXH3 runs on: the default secret with the seed added
    # to the low half of every 16-byte pair and subtracted from the high half,
    # which is how one seed reaches every constant the algorithm reads.
    def custom_secret(seed : UInt64) : Bytes
      secret = Bytes.new(SECRET_DEFAULT_SIZE)
      rounds = SECRET_DEFAULT_SIZE // 16
      rounds.times do |round|
        low = read64(SECRET, round * 16) &+ seed
        high = read64(SECRET, round * 16 + 8) &- seed
        IO::ByteFormat::LittleEndian.encode(low, secret[round * 16, 8])
        IO::ByteFormat::LittleEndian.encode(high, secret[round * 16 + 8, 8])
      end
      secret
    end

    # The 16-byte mix every mid and short XXH3 path is built from:
    # `mul128_fold64(lo ^ (secret_lo + seed), hi ^ (secret_hi - seed))`.
    @[AlwaysInline]
    def mix16(data : Bytes, offset : Int32, secret : Bytes, secret_offset : Int32,
              seed : UInt64) : UInt64
      input_lo = read64(data, offset)
      input_hi = read64(data, offset + 8)
      mul128_fold64(input_lo ^ (read64(secret, secret_offset) &+ seed),
        input_hi ^ (read64(secret, secret_offset + 8) &- seed))
    end

    # XXH64: the digest rsync names `xxh64`.
    #
    # Four accumulators, one per eight bytes of a 32-byte stripe, as XXH64 has
    # always had; the state holds the trailing bytes so an update may arrive in
    # any size.
    class XXH64
      # Bytes one accumulator pass consumes.
      STRIPE_LEN = 32

      # Bytes held back between updates, one stripe's worth.
      BUFFER_SIZE = 32

      @seed : UInt64
      @accumulators : StaticArray(UInt64, 4)
      @buffer : Bytes
      @buffered : Int32
      @total : UInt64

      def initialize(seed : UInt64 = 0_u64)
        @seed = seed
        @accumulators = StaticArray[
          seed &+ XXHash::PRIME64_1 &+ XXHash::PRIME64_2,
          seed &+ XXHash::PRIME64_2,
          seed,
          seed &- XXHash::PRIME64_1,
        ]
        @buffer = Bytes.new(BUFFER_SIZE)
        @buffered = 0
        @total = 0_u64
      end

      # Back to the constructed state, keeping the seed.
      def reset : Nil
        seed = @seed
        @accumulators = StaticArray[
          seed &+ XXHash::PRIME64_1 &+ XXHash::PRIME64_2,
          seed &+ XXHash::PRIME64_2,
          seed,
          seed &- XXHash::PRIME64_1,
        ]
        @buffered = 0
        @total = 0_u64
      end

      # The digest of `data` in one call, which is the form rsync's block
      # checksum uses.
      def self.digest(data : Bytes, seed : UInt64 = 0_u64) : UInt64
        state = new(seed)
        state.update(data)
        state.final
      end

      def update(data : Bytes) : Nil
        @total &+= data.size.to_u64
        pos = 0
        while pos < data.size
          # A full stripe with nothing held back goes straight into the
          # accumulators, so a large update costs no copying.
          if @buffered.zero? && data.size - pos >= STRIPE_LEN
            consume(data, pos)
            pos += STRIPE_LEN
            next
          end

          taken = Math.min(BUFFER_SIZE - @buffered, data.size - pos)
          @buffer[@buffered, taken].copy_from(data[pos, taken])
          @buffered += taken
          pos += taken
          next unless @buffered == BUFFER_SIZE

          consume(@buffer, 0)
          @buffered = 0
        end
      end

      def final : UInt64
        hash =
          if @total >= STRIPE_LEN
            merge(@accumulators)
          else
            @seed &+ XXHash::PRIME64_5
          end

        finish(hash &+ @total, @buffer, @buffered)
      end

      # The digest as the bytes the wire carries: eight little-endian bytes,
      # which is the order rsync writes `XXH64_digest()` in.
      def final_bytes : Bytes
        bytes = Bytes.new(8)
        IO::ByteFormat::LittleEndian.encode(final, bytes)
        bytes
      end

      @[AlwaysInline]
      private def consume(data : Bytes, offset : Int32) : Nil
        4.times do |lane|
          @accumulators[lane] = round(@accumulators[lane], XXHash.read64(data, offset + lane * 8))
        end
      end

      @[AlwaysInline]
      private def merge(accumulators : StaticArray(UInt64, 4)) : UInt64
        hash = XXHash.rotl64(accumulators[0], 1) &+ XXHash.rotl64(accumulators[1], 7) &+
               XXHash.rotl64(accumulators[2], 12) &+ XXHash.rotl64(accumulators[3], 18)
        accumulators.each do |accumulator|
          hash = hash ^ round(0_u64, accumulator)
          hash = hash &* XXHash::PRIME64_1 &+ XXHash::PRIME64_4
        end
        hash
      end

      @[AlwaysInline]
      private def round(accumulator : UInt64, input : UInt64) : UInt64
        value = accumulator &+ input &* XXHash::PRIME64_2
        value = XXHash.rotl64(value, 31)
        value &* XXHash::PRIME64_1
      end

      # The trailing bytes, mixed in 8, 4 and 1 at a time.
      private def finish(hash : UInt64, data : Bytes, length : Int32) : UInt64
        pos = 0
        remaining = length
        while remaining >= 8
          hash = hash ^ round(0_u64, XXHash.read64(data, pos))
          hash = XXHash.rotl64(hash, 27) &* XXHash::PRIME64_1 &+ XXHash::PRIME64_4
          pos += 8
          remaining -= 8
        end
        if remaining >= 4
          hash = hash ^ (XXHash.read32(data, pos).to_u64 &* XXHash::PRIME64_1)
          hash = XXHash.rotl64(hash, 23) &* XXHash::PRIME64_2 &+ XXHash::PRIME64_3
          pos += 4
          remaining -= 4
        end
        while remaining > 0
          hash = hash ^ (data[pos].to_u64 &* XXHash::PRIME64_5)
          hash = XXHash.rotl64(hash, 11) &* XXHash::PRIME64_1
          pos += 1
          remaining -= 1
        end
        XXHash.avalanche64(hash)
      end
    end

    # XXH3, the algorithm behind both `xxh3` (64-bit) and `xxh128` (128-bit).
    #
    # The two differ only in the last step: the 64-bit form merges the
    # accumulators once, the 128-bit form twice with a different slice of the
    # secret and a different starting value, and negates the second result. One
    # state therefore answers both, which is why #digest64 and #digest128 are
    # methods of the same object.
    #
    # A seed does not travel as bytes here either: a seeded hash runs on
    # #custom_secret and every path reads that secret instead of the default
    # one, so a zero seed is the seedless form.
    class XXH3
      # The accumulator lanes as the specification starts them: the primes in
      # an order that keeps one block's worth of input from cancelling out.
      INITIAL_ACCUMULATORS = StaticArray[
        XXHash::PRIME32_3.to_u64,
        XXHash::PRIME64_1,
        XXHash::PRIME64_2,
        XXHash::PRIME64_3,
        XXHash::PRIME64_4,
        XXHash::PRIME32_2.to_u64,
        XXHash::PRIME64_5,
        XXHash::PRIME32_1.to_u64,
      ]

      @seed : UInt64
      @secret : Bytes
      @secret_limit : Int32
      @stripes_per_block : Int32
      @accumulators : StaticArray(UInt64, 8)
      @buffer : Bytes
      @buffered : Int32
      @stripes_so_far : Int32
      @total : UInt64

      def initialize(seed : UInt64 = 0_u64)
        @seed = seed
        @secret = seed.zero? ? XXHash::SECRET : XXHash.custom_secret(seed)
        @secret_limit = @secret.size - XXHash::STRIPE_LEN
        @stripes_per_block = @secret_limit // XXHash::SECRET_CONSUME_RATE
        @accumulators = INITIAL_ACCUMULATORS
        @buffer = Bytes.new(XXHash::INTERNAL_BUFFER_SIZE)
        @buffered = 0
        @stripes_so_far = 0
        @total = 0_u64
      end

      # Back to the constructed state, keeping the seed and the secret built
      # from it: that secret is the per-file cost a reused state must not pay
      # again per window.
      def reset : Nil
        @accumulators = INITIAL_ACCUMULATORS
        @buffered = 0
        @stripes_so_far = 0
        @total = 0_u64
      end

      # The 64-bit digest of `data`, rsync's `xxh3`.
      def self.digest64(data : Bytes, seed : UInt64 = 0_u64) : UInt64
        state = new(seed)
        state.update(data)
        state.digest64
      end

      # The 128-bit digest of `data` as `{low, high}`, rsync's `xxh128`.
      def self.digest128(data : Bytes, seed : UInt64 = 0_u64) : {UInt64, UInt64}
        state = new(seed)
        state.update(data)
        state.digest128
      end

      def update(data : Bytes) : Nil
        @total &+= data.size.to_u64

        # Short enough to fit beside what is already held: keep it and wait for
        # more.
        if data.size <= XXHash::INTERNAL_BUFFER_SIZE - @buffered
          @buffer[@buffered, data.size].copy_from(data)
          @buffered += data.size
          return
        end

        pos = 0
        unless @buffered.zero?
          load = XXHash::INTERNAL_BUFFER_SIZE - @buffered
          @buffer[@buffered, load].copy_from(data[0, load])
          pos = load
          @accumulators, _, @stripes_so_far = consume(@accumulators, @buffer, 0,
            XXHash::INTERNAL_BUFFER_STRIPES, @stripes_so_far)
          @buffered = 0
        end

        # Everything but a final stripe goes through the accumulators now; that
        # stripe is kept, because the digest mixes the tail of the input in
        # separately.
        if data.size - pos > XXHash::INTERNAL_BUFFER_SIZE
          stripes = (data.size - 1 - pos) // XXHash::STRIPE_LEN
          @accumulators, offset, @stripes_so_far = consume(@accumulators, data, pos, stripes, @stripes_so_far)
          @buffer[XXHash::INTERNAL_BUFFER_SIZE - XXHash::STRIPE_LEN, XXHash::STRIPE_LEN]
            .copy_from(data[offset - XXHash::STRIPE_LEN, XXHash::STRIPE_LEN])
          pos = offset
        end

        rest = data.size - pos
        @buffer[0, rest].copy_from(data[pos, rest])
        @buffered = rest
      end

      def digest64 : UInt64
        return short64(@buffer, @buffered) if @total <= XXHash::MIDSIZE_MAX

        finalize_long64(digest_long)
      end

      def digest128 : {UInt64, UInt64}
        return short128(@buffer, @buffered) if @total <= XXHash::MIDSIZE_MAX

        accumulators = digest_long
        {finalize_long64(accumulators),
         merge_accs(accumulators,
           @secret.size - XXHash::STRIPE_LEN - XXHash::SECRET_MERGEACCS_START,
           ~(@total &* XXHash::PRIME64_2))}
      end

      # The 64-bit digest as the eight little-endian bytes the wire carries.
      def digest64_bytes : Bytes
        bytes = Bytes.new(8)
        IO::ByteFormat::LittleEndian.encode(digest64, bytes)
        bytes
      end

      # The 128-bit digest as the sixteen bytes rsync writes: the low half
      # little-endian, then the high half.
      def digest128_bytes : Bytes
        low, high = digest128
        bytes = Bytes.new(16)
        IO::ByteFormat::LittleEndian.encode(low, bytes[0, 8])
        IO::ByteFormat::LittleEndian.encode(high, bytes[8, 8])
        bytes
      end

      # The accumulators the long-input path leaves, which is the state the
      # digest works on. The live accumulators are copied, because taking a
      # digest must not stop the state from taking more input.
      private def digest_long : StaticArray(UInt64, 8)
        accumulators = @accumulators
        if @buffered >= XXHash::STRIPE_LEN
          stripes = (@buffered - 1) // XXHash::STRIPE_LEN
          accumulators, _ = consume(accumulators, @buffer, 0, stripes, @stripes_so_far)
          accumulators = accumulate512(accumulators, @buffer, @buffered - XXHash::STRIPE_LEN,
            @secret_limit - XXHash::SECRET_LASTACC_START)
        else
          # Less than a stripe is buffered, so the last stripe is made of the
          # tail of the previous one and what this state holds.
          catchup = XXHash::STRIPE_LEN - @buffered
          stripe = Bytes.new(XXHash::STRIPE_LEN)
          stripe[0, catchup].copy_from(
            @buffer[XXHash::INTERNAL_BUFFER_SIZE - catchup, catchup])
          stripe[catchup, @buffered].copy_from(@buffer[0, @buffered])
          accumulators = accumulate512(accumulators, stripe, 0,
            @secret_limit - XXHash::SECRET_LASTACC_START)
        end
        accumulators
      end

      # Consumes `stripes` stripes of `data` from `offset` into `accumulators`,
      # scrambling after every full block of them, and returns the offset after
      # them and how many stripes the current block has seen.
      private def consume(accumulators : StaticArray(UInt64, 8), data : Bytes, offset : Int32,
                          stripes : Int32, stripes_so_far : Int32) : {StaticArray(UInt64, 8), Int32, Int32}
        secret_offset = stripes_so_far * XXHash::SECRET_CONSUME_RATE
        if stripes >= @stripes_per_block - stripes_so_far
          # The block this state is in finishes first, then whole blocks until
          # the stripes run out.
          this_iteration = @stripes_per_block - stripes_so_far
          loop do
            accumulators = accumulate(accumulators, data, offset, secret_offset, this_iteration)
            accumulators = scramble(accumulators)
            offset += this_iteration * XXHash::STRIPE_LEN
            stripes -= this_iteration
            this_iteration = @stripes_per_block
            secret_offset = 0
            break unless stripes >= @stripes_per_block
          end
          stripes_so_far = 0
        end

        if stripes > 0
          accumulators = accumulate(accumulators, data, offset, secret_offset, stripes)
          offset += stripes * XXHash::STRIPE_LEN
          stripes_so_far += stripes
        end

        {accumulators, offset, stripes_so_far}
      end

      private def accumulate(accumulators : StaticArray(UInt64, 8), data : Bytes, offset : Int32,
                             secret_offset : Int32, stripes : Int32) : StaticArray(UInt64, 8)
        stripes.times do |stripe|
          accumulators = accumulate512(accumulators, data, offset + stripe * XXHash::STRIPE_LEN,
            secret_offset + stripe * XXHash::SECRET_CONSUME_RATE)
        end
        accumulators
      end

      # One 64-byte stripe into the lanes: the data's own value goes into the
      # neighbouring lane and the product of the keyed value's two halves goes
      # into this one. The cross-lane add is what keeps a lane's result from
      # cancelling against its own product alone. The endian branch is settled
      # once per stripe, so the lane loop reads unswapped words directly.
      @[AlwaysInline]
      private def accumulate512(accumulators : StaticArray(UInt64, 8), data : Bytes, offset : Int32,
                                secret_offset : Int32) : StaticArray(UInt64, 8)
        if XXHash::LITTLE_ENDIAN
          XXHash::ACC_NB.times do |lane|
            value = (data.to_unsafe + offset + lane * 8).as(UInt64*)[0]
            keyed = value ^ (@secret.to_unsafe + secret_offset + lane * 8).as(UInt64*)[0]
            accumulators[lane ^ 1] = accumulators[lane ^ 1] &+ value
            accumulators[lane] = ((keyed & 0xffff_ffff_u64) &* (keyed >> 32)) &+
                                 accumulators[lane]
          end
        else
          XXHash::ACC_NB.times do |lane|
            value = XXHash.read64(data, offset + lane * 8)
            keyed = value ^ XXHash.read64(@secret, secret_offset + lane * 8)
            accumulators[lane ^ 1] = accumulators[lane ^ 1] &+ value
            accumulators[lane] = ((keyed & 0xffff_ffff_u64) &* (keyed >> 32)) &+
                                 accumulators[lane]
          end
        end
        accumulators
      end

      # Scrambles every lane between blocks, so a block's accumulators do not
      # simply keep adding up.
      @[AlwaysInline]
      private def scramble(accumulators : StaticArray(UInt64, 8)) : StaticArray(UInt64, 8)
        XXHash::ACC_NB.times do |lane|
          value = XXHash.xorshift64(accumulators[lane], 47)
          value = value ^ XXHash.read64(@secret, @secret_limit + lane * 8)
          accumulators[lane] = value &* XXHash::PRIME32_1.to_u64
        end
        accumulators
      end

      private def finalize_long64(accumulators : StaticArray(UInt64, 8)) : UInt64
        merge_accs(accumulators, XXHash::SECRET_MERGEACCS_START,
          @total &* XXHash::PRIME64_1)
      end

      private def merge_accs(accumulators : StaticArray(UInt64, 8), secret_offset : Int32,
                             start : UInt64) : UInt64
        result = start
        4.times do |pair|
          result = result &+ XXHash.mul128_fold64(
            accumulators[pair * 2] ^ XXHash.read64(@secret, secret_offset + pair * 16),
            accumulators[pair * 2 + 1] ^ XXHash.read64(@secret, secret_offset + pair * 16 + 8))
        end
        XXHash.avalanche3(result)
      end

      # Inputs of at most 240 bytes, which the algorithm mixes whole instead of
      # accumulating.
      #
      # These paths read the *default* secret and mix the seed arithmetically
      # (`secret + seed` in the low half of every pair, `secret - seed` in the
      # high), which is not the same thing as the custom secret the long path
      # runs on: a seed here changes each mix rather than the constants it is
      # mixed with.
      private def short64(data : Bytes, length : Int32) : UInt64
        case length
        when 0
          XXHash.avalanche64(@seed ^ (XXHash.read64(XXHash::SECRET, 56) ^ XXHash.read64(XXHash::SECRET, 64)))
        when 1..3    then len1to3_64(data, length)
        when 4..8    then len4to8_64(data, length)
        when 9..16   then len9to16_64(data, length)
        when 17..128 then len17to128_64(data, length)
        else              len129to240_64(data, length)
        end
      end

      private def len1to3_64(data : Bytes, length : Int32) : UInt64
        combined = combined_1to3(data, length)
        bitflip = (XXHash.read32(XXHash::SECRET, 0) ^ XXHash.read32(XXHash::SECRET, 4)).to_u64 &+ @seed
        XXHash.avalanche64(combined.to_u64 ^ bitflip)
      end

      private def len4to8_64(data : Bytes, length : Int32) : UInt64
        seed = @seed ^ (XXHash.swap32(@seed.to_u32!).to_u64 << 32)
        input1 = XXHash.read32(data, 0).to_u64
        input2 = XXHash.read32(data, length - 4).to_u64
        bitflip = (XXHash.read64(XXHash::SECRET, 8) ^ XXHash.read64(XXHash::SECRET, 16)) &- seed
        XXHash.rrmxmx((input2 &+ (input1 << 32)) ^ bitflip, length.to_u64)
      end

      private def len9to16_64(data : Bytes, length : Int32) : UInt64
        bitflip1 = (XXHash.read64(XXHash::SECRET, 24) ^ XXHash.read64(XXHash::SECRET, 32)) &+ @seed
        bitflip2 = (XXHash.read64(XXHash::SECRET, 40) ^ XXHash.read64(XXHash::SECRET, 48)) &- @seed
        input_lo = XXHash.read64(data, 0) ^ bitflip1
        input_hi = XXHash.read64(data, length - 8) ^ bitflip2
        XXHash.avalanche3(length.to_u64 &+ XXHash.swap64(input_lo) &+ input_hi &+
                          XXHash.mul128_fold64(input_lo, input_hi))
      end

      private def len17to128_64(data : Bytes, length : Int32) : UInt64
        accumulator = length.to_u64 &* XXHash::PRIME64_1
        if length > 32
          if length > 64
            if length > 96
              accumulator &+= XXHash.mix16(data, 48, XXHash::SECRET, 96, @seed)
              accumulator &+= XXHash.mix16(data, length - 64, XXHash::SECRET, 112, @seed)
            end
            accumulator &+= XXHash.mix16(data, 32, XXHash::SECRET, 64, @seed)
            accumulator &+= XXHash.mix16(data, length - 48, XXHash::SECRET, 80, @seed)
          end
          accumulator &+= XXHash.mix16(data, 16, XXHash::SECRET, 32, @seed)
          accumulator &+= XXHash.mix16(data, length - 32, XXHash::SECRET, 48, @seed)
        end
        accumulator &+= XXHash.mix16(data, 0, XXHash::SECRET, 0, @seed)
        accumulator &+= XXHash.mix16(data, length - 16, XXHash::SECRET, 16, @seed)
        XXHash.avalanche3(accumulator)
      end

      private def len129to240_64(data : Bytes, length : Int32) : UInt64
        accumulator = length.to_u64 &* XXHash::PRIME64_1
        8.times do |round|
          accumulator &+= XXHash.mix16(data, round * 16, XXHash::SECRET, round * 16, @seed)
        end
        # The last 16 bytes are mixed against a later slice of the secret, and
        # against the accumulator as it was before the avalanche.
        tail = XXHash.mix16(data, length - 16, XXHash::SECRET,
          XXHash::SECRET_SIZE_MIN - XXHash::MIDSIZE_LASTOFFSET, @seed)
        accumulator = XXHash.avalanche3(accumulator)
        (8...(length // 16)).each do |round|
          tail &+= XXHash.mix16(data, round * 16, XXHash::SECRET,
            (round - 8) * 16 + XXHash::MIDSIZE_STARTOFFSET, @seed)
        end
        XXHash.avalanche3(accumulator &+ tail)
      end

      # The 128-bit short paths, which are the 64-bit ones doubled: each mixes
      # two words instead of one and keeps a low and a high half.
      private def short128(data : Bytes, length : Int32) : {UInt64, UInt64}
        case length
        when 0
          {XXHash.avalanche64(@seed ^ (XXHash.read64(XXHash::SECRET, 64) ^ XXHash.read64(XXHash::SECRET, 72))),
           XXHash.avalanche64(@seed ^ (XXHash.read64(XXHash::SECRET, 80) ^ XXHash.read64(XXHash::SECRET, 88)))}
        when 1..3    then len1to3_128(data, length)
        when 4..8    then len4to8_128(data, length)
        when 9..16   then len9to16_128(data, length)
        when 17..128 then len17to128_128(data, length)
        else              len129to240_128(data, length)
        end
      end

      # The four bytes a 1-to-3-byte input is folded into: the first, middle
      # and last byte, with the length in the second byte.
      private def combined_1to3(data : Bytes, length : Int32) : UInt32
        first = data[0].to_u32
        middle = data[length >> 1].to_u32
        last = data[length - 1].to_u32
        (first << 16) | (middle << 24) | last | (length.to_u32 << 8)
      end

      private def len1to3_128(data : Bytes, length : Int32) : {UInt64, UInt64}
        combined_lo = combined_1to3(data, length)
        combined_hi = XXHash.rotl32(XXHash.swap32(combined_lo), 13)
        bitflip_lo = (XXHash.read32(XXHash::SECRET, 0) ^ XXHash.read32(XXHash::SECRET, 4)).to_u64 &+ @seed
        bitflip_hi = (XXHash.read32(XXHash::SECRET, 8) ^ XXHash.read32(XXHash::SECRET, 12)).to_u64 &- @seed
        {XXHash.avalanche64(combined_lo.to_u64 ^ bitflip_lo),
         XXHash.avalanche64(combined_hi.to_u64 ^ bitflip_hi)}
      end

      private def len4to8_128(data : Bytes, length : Int32) : {UInt64, UInt64}
        seed = @seed ^ (XXHash.swap32(@seed.to_u32!).to_u64 << 32)
        input_lo = XXHash.read32(data, 0).to_u64
        input_hi = XXHash.read32(data, length - 4).to_u64
        bitflip = (XXHash.read64(XXHash::SECRET, 16) ^ XXHash.read64(XXHash::SECRET, 24)) &+ seed
        low, high = XXHash.mult64to128((input_lo &+ (input_hi << 32)) ^ bitflip,
          XXHash::PRIME64_1 &+ (length.to_u64 << 2))
        high &+= low << 1
        low ^= high >> 3
        low = XXHash.xorshift64(XXHash.xorshift64(low, 35) &* XXHash::PRIME_MX2, 28)
        {low, XXHash.avalanche3(high)}
      end

      private def len9to16_128(data : Bytes, length : Int32) : {UInt64, UInt64}
        bitflip_lo = (XXHash.read64(XXHash::SECRET, 32) ^ XXHash.read64(XXHash::SECRET, 40)) &- @seed
        bitflip_hi = (XXHash.read64(XXHash::SECRET, 48) ^ XXHash.read64(XXHash::SECRET, 56)) &+ @seed
        input_lo = XXHash.read64(data, 0)
        input_hi = XXHash.read64(data, length - 8)
        low, high = XXHash.mult64to128(input_lo ^ input_hi ^ bitflip_lo, XXHash::PRIME64_1)
        # The length goes into the middle of the product, so the multiply below
        # mixes it into both halves.
        low &+= (length.to_u64 &- 1) << 54
        input_hi ^= bitflip_hi
        high &+= input_hi &+
                 (input_hi.to_u32!.to_u64 &* (XXHash::PRIME32_2.to_u64 &- 1))
        low ^= XXHash.swap64(high)

        product_lo, product_high = XXHash.mult64to128(low, XXHash::PRIME64_2)
        {XXHash.avalanche3(product_lo), XXHash.avalanche3(product_high &+ high &* XXHash::PRIME64_2)}
      end

      private def len17to128_128(data : Bytes, length : Int32) : {UInt64, UInt64}
        low = length.to_u64 &* XXHash::PRIME64_1
        high = 0_u64
        if length > 32
          if length > 64
            if length > 96
              low, high = mix32(low, high, data, 48, length - 64, 96, @seed)
            end
            low, high = mix32(low, high, data, 32, length - 48, 64, @seed)
          end
          low, high = mix32(low, high, data, 16, length - 32, 32, @seed)
        end
        low, high = mix32(low, high, data, 0, length - 16, 0, @seed)
        finish128(low, high, length)
      end

      private def len129to240_128(data : Bytes, length : Int32) : {UInt64, UInt64}
        low = length.to_u64 &* XXHash::PRIME64_1
        high = 0_u64
        offset = 32
        while offset < 160
          low, high = mix32(low, high, data, offset - 32, offset - 16, offset - 32, @seed)
          offset += 32
        end
        low = XXHash.avalanche3(low)
        high = XXHash.avalanche3(high)
        # A length that is a multiple of 32 mixes the last 32 bytes twice,
        # which the specification requires for the hash to stay stable.
        offset = 160
        while offset <= length
          low, high = mix32(low, high, data, offset - 32, offset - 16,
            XXHash::MIDSIZE_STARTOFFSET + offset - 160, @seed)
          offset += 32
        end
        low, high = mix32(low, high, data, length - 16, length - 32,
          XXHash::SECRET_SIZE_MIN - XXHash::MIDSIZE_LASTOFFSET - 16, 0_u64 &- @seed)
        finish128(low, high, length)
      end

      # The 128-bit pair mix: the low half mixes the first 16 bytes and takes
      # the second's raw words, and the high half does the opposite, so neither
      # half can be cancelled out by a multiply by zero.
      private def mix32(low : UInt64, high : UInt64, data : Bytes, first : Int32,
                        second : Int32, secret_offset : Int32, seed : UInt64) : {UInt64, UInt64}
        low &+= XXHash.mix16(data, first, XXHash::SECRET, secret_offset, seed)
        low ^= XXHash.read64(data, second) &+ XXHash.read64(data, second + 8)
        high &+= XXHash.mix16(data, second, XXHash::SECRET, secret_offset + 16, seed)
        high ^= XXHash.read64(data, first) &+ XXHash.read64(data, first + 8)
        {low, high}
      end

      private def finish128(low : UInt64, high : UInt64, length : Int32) : {UInt64, UInt64}
        accumulator_hi = (low &* XXHash::PRIME64_1) &+ (high &* XXHash::PRIME64_4) &+
                         ((length.to_u64 &- @seed) &* XXHash::PRIME64_2)
        {XXHash.avalanche3(low &+ high), 0_u64 &- XXHash.avalanche3(accumulator_hi)}
      end
    end
  end
end
