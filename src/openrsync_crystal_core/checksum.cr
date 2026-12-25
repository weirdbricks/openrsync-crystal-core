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

require "beryl/crypto/compatibility/message_digest_5"

module OpenRsyncCrystalCore
  # rsync's checksums, ported from openrsync `hash.c` and rsync's
  # `checksum.c`.
  #
  # #fast is the cheap checksum that decides whether a window is worth the
  # strong hash; #block and #file are the strong digests that sender and
  # receiver compare. Message bytes are read as *signed* char, exactly as the
  # C does, so the digests match stock rsync.
  #
  # The strong digest is MD4 at protocol 29 and below and MD5 from 30, where
  # rsync's own default changed. From 3.2 it can also be one of the xxhash
  # family, which the two ends name to each other through the `v` capability's
  # name lists (`--checksum-choice`, or the strongest name both offer). **The
  # digest length is part of the wire contract**: MD4, MD5 and `xxh128` are
  # sixteen bytes and `xxh64` and `xxh3` are eight, so a field sized from
  # `MAX_DIGEST_SIZE` instead of from the algorithm desynchronises the list.
  #
  # The algorithms fall into two families by how the seed reaches them, and
  # getting that wrong is invisible to a unit test and fatal to a transfer. MD4
  # and MD5 hash the seed's four bytes *into the message*, before or after the
  # data as `Session#block_seed_first?` settled. The xxhash digests take it as
  # the hash's own seed instead, so a block checksum is one seeded hash of the
  # block and no seed bytes appear in it at all. A session picks one with
  # Algorithm.for or by negotiating, and every transfer path takes the choice
  # as an argument rather than reading a global.
  module Checksum
    extend self

    # Length of the longest strong checksum in bytes, which is what every
    # buffer that has to hold one is sized at. The *session's* digest may be
    # shorter (`Algorithm#length`), and anything on the wire is sized from
    # that rather than from this.
    MAX_DIGEST_SIZE = MD4::DIGEST_SIZE

    # Which strong checksum a session speaks. rsync made MD5 the default in
    # protocol 30 and kept MD4 below it; from 3.2 the two ends exchange name
    # lists through the `v` capability and settle on the strongest name they
    # both offer, which is where the three xxhash digests come from.
    enum Algorithm
      MD4
      MD5
      # XXH64, eight bytes, rsync's `xxh64` (and its `xxhash` alias).
      XXH64
      # XXH3's 64-bit form, eight bytes, rsync's `xxh3`.
      XXH3
      # XXH3's 128-bit form, sixteen bytes, rsync's `xxh128`.
      XXH128

      # The algorithm a negotiated protocol uses when neither end named one:
      # MD5 from protocol 30, MD4 below it. This is rsync's own
      # `parse_csum_name(NULL, 0)`, and it is what a peer that never asks for
      # the name lists settles on.
      def self.for(protocol : Int32) : Algorithm
        protocol >= 30 ? MD5 : MD4
      end

      # The digest length in bytes, which is what every wire field that holds
      # one is sized at.
      def length : Int32
        case self
        when .xxh64?, .xxh3? then 8
        else                      16
        end
      end

      # rsync's own spelling of the name, as `--checksum-choice` takes it and
      # as the two ends write it in their lists.
      def name : String
        case self
        when .md4?   then "md4"
        when .md5?   then "md5"
        when .xxh64? then "xxh64"
        when .xxh3?  then "xxh3"
        else              "xxh128"
        end
      end

      # Whether the seed is this hash's own seed rather than four bytes mixed
      # into the message. It decides both how `Checksum.stream` seeds itself and
      # whether a whole-file digest carries a seed at all: rsync's `sum_init()`
      # hashes the seed in for the pre-30 MD4 form only, and passes these
      # digests a zero.
      def hash_seeded? : Bool
        case self
        when .xxh64?, .xxh3?, .xxh128? then true
        else                                false
        end
      end

      # Whether a block checksum of this digest can put the seed *first*, which
      # is what rsync's `proper_seed_order` capability (`CF_CHKSUM_SEED_FIX`)
      # asks for. Only MD5 follows that flag: its `get_checksum2()` has an MD4
      # branch that appends the seed whatever the flag says, and the xxhash
      # family takes it as the hash's own seed with nothing to order.
      def seed_order_matters? : Bool
        md5?
      end

      # The algorithm a name picks out, or nil when the name is one this port
      # has no digest for. `xxhash` is rsync's alias for `xxh64`, which its own
      # list never offers and its parser accepts.
      def self.parse(text : String) : Algorithm?
        case text.downcase
        when "md4"             then MD4
        when "md5"             then MD5
        when "xxh64", "xxhash" then XXH64
        when "xxh3"            then XXH3
        when "xxh128"          then XXH128
        end
      end
    end

    # One running strong checksum, whichever algorithm the session settled on.
    # The transfer paths hold this rather than an MD4, so the algorithm stays a
    # runtime choice made once per session, and the seed is part of the
    # construction because it is not the same thing for every algorithm.
    abstract class Stream
      abstract def update(data : Bytes) : Nil

      abstract def final : Bytes

      # Returns this stream to the state it was constructed in, seed included,
      # whether or not it was finalized: what the matcher needs is many short
      # digests over one seed per file, and a fresh state each time pays for
      # the seed again (a custom xxhash secret, an EVP context) on every
      # candidate window. Resetting keeps the per-seed cost at construction.
      abstract def reset : Nil
    end

    # The digests that hash the seed's four bytes into the message. Which end
    # of the message the seed goes on is the session's `block_seed_first?`:
    # rsync's `proper_seed_order`, set by a peer that announced
    # `CF_CHKSUM_SEED_FIX`.
    abstract class MessageDigest < Stream
      # The seed bytes still to be hashed after the data, or nil. Held in a
      # `StaticArray` so a stream costs no allocation for its seed.
      @trailing : StaticArray(UInt8, 4)?
      @trailing_set : Bool
      @finalized : Bool
      @seed : StaticArray(UInt8, 4)?
      @seed_first : Bool

      def initialize(seed : Int32?, seed_first : Bool)
        @trailing = nil
        @trailing_set = false
        @finalized = false
        @seed = nil
        @seed_first = seed_first
        return unless seed

        encoded = Checksum.seed_array(seed)
        @seed = encoded
        if seed_first
          absorb(encoded.to_slice)
        else
          @trailing = encoded
          @trailing_set = true
        end
      end

      # Back to the constructed state: the underlying digest is reset and the
      # seed is placed at its end again, so a reused stream digests exactly
      # the message a fresh one would.
      def reset : Nil
        reset_digest
        @finalized = false
        @trailing_set = false
        if encoded = @seed
          if @seed_first
            absorb(encoded.to_slice)
          else
            @trailing = encoded
            @trailing_set = true
          end
        end
      end

      def update(data : Bytes) : Nil
        raise FinalizedError.new("#{digest_name} digest is already finalized") if @finalized

        absorb(data)
      end

      def final : Bytes
        raise FinalizedError.new("#{digest_name} digest is already finalized") if @finalized

        @finalized = true
        if @trailing_set
          @trailing_set = false
          if trailing = @trailing
            absorb(trailing.to_slice)
          end
        end
        finish
      end

      protected abstract def digest_name : String

      protected abstract def absorb(data : Bytes) : Nil

      protected abstract def finish : Bytes

      # Returns the wrapped digest to its initial state.
      protected abstract def reset_digest : Nil
    end

    # MD4, the digest below protocol 30.
    class MD4Stream < MessageDigest
      @md4 = MD4.new

      protected def digest_name : String
        "md4"
      end

      protected def absorb(data : Bytes) : Nil
        @md4.update(data)
      end

      protected def finish : Bytes
        @md4.final
      end

      protected def reset_digest : Nil
        @md4.reset
      end
    end

    # MD5, the digest from protocol 30.
    class MD5Stream < MessageDigest
      @md5 = Beryl::Crypto::Compatibility::MD5.new

      protected def digest_name : String
        "md5"
      end

      protected def absorb(data : Bytes) : Nil
        @md5.update(data)
      end

      protected def finish : Bytes
        @md5.final
      end

      protected def reset_digest : Nil
        @md5.reset
      end
    end

    # XXH64, eight bytes, the digest rsync names `xxh64`. The seed is the
    # hash's own, so there is nothing to hash in before or after the data.
    # The state comes from `LibXxhash` where the library is installed and
    # from `XXHash` where it is not; the digest is the same either way.
    class XXH64Stream < Stream
      @state : XXHash::XXH64 | LibXxhash::NativeXXH64
      @finalized = false
      @seed : UInt64

      def initialize(seed : Int32?)
        @seed = Checksum.hash_seed(seed)
        @state = LibXxhash.xxh64_stream(@seed)
      end

      # The pure state re-seeds its accumulators in place. The library state
      # was freed by `#final`, so it is created again and re-seeded: still one
      # stream object for the matcher's life, without a shadow copy to keep
      # two implementations' lifetimes in step.
      def reset : Nil
        @finalized = false
        case state = @state
        when LibXxhash::NativeXXH64
          if state.finalized?
            @state = LibXxhash.xxh64_stream(@seed)
          else
            state.reset(@seed)
          end
        else
          state.reset
        end
      end

      def update(data : Bytes) : Nil
        raise FinalizedError.new("xxh64 digest is already finalized") if @finalized

        @state.update(data)
      end

      def final : Bytes
        raise FinalizedError.new("xxh64 digest is already finalized") if @finalized

        @finalized = true
        state = @state
        case state
        when LibXxhash::NativeXXH64
          value = state.final
          bytes = Bytes.new(8)
          IO::ByteFormat::LittleEndian.encode(value, bytes)
          bytes
        else
          state.final_bytes
        end
      end

      # Returns the library state when this stream is abandoned before its
      # final digest, instead of waiting for the native wrapper's own GC pass.
      def finalize : Nil
        case state = @state
        when LibXxhash::NativeXXH64 then state.free
        end
      end
    end

    # XXH3, in both the 64-bit and the 128-bit form: one state, and a final
    # that reads as many bytes as the algorithm's digest has. The state
    # comes from `LibXxhash` where the library is installed and from
    # `XXHash` where it is not; the digest is the same either way.
    class XXH3Stream < Stream
      @state : XXHash::XXH3 | LibXxhash::NativeXXH3
      @finalized = false
      @seed : UInt64

      def initialize(@algorithm : Algorithm, seed : Int32?)
        @seed = Checksum.hash_seed(seed)
        @state = LibXxhash.xxh3_stream(@seed, @algorithm.length * 8)
      end

      # As XXH64Stream#reset: the custom secret a seeded pure XXH3 runs on is
      # built once at construction and kept across resets, while a library
      # state freed by `#final` is created again.
      def reset : Nil
        @finalized = false
        case state = @state
        when LibXxhash::NativeXXH3
          if state.finalized?
            @state = LibXxhash.xxh3_stream(@seed, @algorithm.length * 8)
          else
            state.reset(@seed)
          end
        else
          state.reset
        end
      end

      def update(data : Bytes) : Nil
        raise FinalizedError.new("#{@algorithm.name} digest is already finalized") if @finalized

        @state.update(data)
      end

      def final : Bytes
        raise FinalizedError.new("#{@algorithm.name} digest is already finalized") if @finalized

        @finalized = true
        state = @state
        case state
        when LibXxhash::NativeXXH3
          begin
            if @algorithm.length == 8
              value = state.digest64
              bytes = Bytes.new(8)
              IO::ByteFormat::LittleEndian.encode(value, bytes)
              bytes
            else
              low, high = state.digest128
              bytes = Bytes.new(16)
              IO::ByteFormat::LittleEndian.encode(low, bytes[0, 8])
              IO::ByteFormat::LittleEndian.encode(high, bytes[8, 8])
              bytes
            end
          ensure
            state.free
          end
        else
          @algorithm.length == 8 ? state.digest64_bytes : state.digest128_bytes
        end
      end

      # Returns the library state when this stream is abandoned before its
      # final digest, instead of waiting for the native wrapper's own GC pass.
      def finalize : Nil
        case state = @state
        when LibXxhash::NativeXXH3 then state.free
        end
      end
    end

    # A fresh digest context for `algorithm`, seeded the way the session
    # settled on. A nil seed is the seedless form `--checksum` puts in the file
    # list, where neither hash of the seed can matter.
    def stream(algorithm : Algorithm = Algorithm::MD4, seed : Int32? = nil,
               seed_first : Bool = true) : Stream
      case algorithm
      when .md5?            then MD5Stream.new(seed, seed_first)
      when .xxh64?          then XXH64Stream.new(seed)
      when .xxh3?, .xxh128? then XXH3Stream.new(algorithm, seed)
      else                       MD4Stream.new(seed, seed_first)
      end
    end

    # A fast 32-bit checksum, as described in Tridgell's "Efficient Algorithms
    # for Sorting and Synchronization". The low half is the byte sum and the
    # high half is the weighted sum, which is what lets it roll one byte at a
    # time. It is the same sum whatever strong checksum the session settled on:
    # rsync's `get_checksum1()` does not change with the choice.
    #
    # The sums are computed by `RollingChecksum.of`, the one implementation
    # both this and the sliding window share, so the two cannot drift apart.
    def fast(data : Bytes) : UInt32
      RollingChecksum.of(data).value
    end

    # The seed's four bytes on the stack, for the streams that hash them in.
    def seed_array(seed : Int32) : StaticArray(UInt8, 4)
      value = seed.unsafe_as(UInt32)
      array = StaticArray(UInt8, 4).new(0_u8)
      4.times do |i|
        array[i] = ((value >> (8 * i)) & 0xff).to_u8
      end
      array
    end

    # The 64-bit seed an xxhash digest is created with. rsync passes its `int`
    # checksum seed straight to the library, so a negative seed sign-extends
    # into the 64-bit value exactly as C's `int`-to-`uint64` conversion does.
    def hash_seed(seed : Int32?) : UInt64
      return 0_u64 unless seed

      seed.to_i64!.to_u64!
    end

    # Strong per-block checksum. Below protocol 30 an MD4 or MD5 digest is over
    # the block and then the seed, while a protocol-30 peer with
    # `CF_CHKSUM_SEED_FIX` puts the seed first, which is what rsync 3.5's own
    # generator was seen to send. The xxhash digests take the seed as the
    # hash's own seed instead, so `seed_first` says nothing to them. A nil seed
    # (the seedless form a fixed peer uses for a whole-file digest) hashes only
    # the data.
    def block(data : Bytes, seed : Int32?, algorithm : Algorithm = Algorithm::MD4,
              seed_first : Bool = false) : Bytes
      digest = stream(algorithm, seed, seed_first)
      digest.update(data)
      digest.final
    end

    # Whole-file digest context. For MD4 and MD5, `seed_first` is what the
    # reference calls the "proper seed order", and it is a negotiated
    # capability rather than a protocol rule: below 30 the seed is hashed
    # first, and at 30 with `CF_CHKSUM_SEED_FIX` it goes last. The xxhash
    # family takes the seed as its own and has nothing to put at either end. A
    # `nil` seed is the seedless form `--checksum` puts in the file list, where
    # the order cannot matter.
    def file_stream(seed : Int32?, algorithm : Algorithm = Algorithm::MD4,
                    seed_first : Bool = true) : Stream
      stream(algorithm, seed, seed_first)
    end

    # Whole-file digest of `data`, via #file_stream. A transfer path that
    # streams a file hashes it through #file_stream and calls `final` once the
    # last chunk is in.
    def file(data : Bytes, seed : Int32?, algorithm : Algorithm = Algorithm::MD4,
             seed_first : Bool = true) : Bytes
      digest = file_stream(seed, algorithm, seed_first)
      digest.update(data)
      digest.final
    end
  end
end
