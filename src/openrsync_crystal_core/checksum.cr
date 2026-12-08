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

require "digest/md5"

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
  # rsync's own default changed. Both are 16 bytes, so nothing about the wire
  # length changes; only which bytes they are. A session picks one with
  # Algorithm.for, and every transfer path takes the choice as an argument
  # rather than reading a global.
  module Checksum
    extend self

    # Length of a strong checksum in bytes. Both algorithms are 16 bytes, which
    # is why the file-list digest field needs no protocol-dependent length.
    DIGEST_SIZE = MD4::DIGEST_SIZE

    # Which strong checksum a session speaks. rsync made MD5 the default in
    # protocol 30 and kept MD4 below it; a peer at 30 can negotiate a newer
    # algorithm through the `v` capability, which this port does not offer.
    enum Algorithm
      MD4
      MD5

      # The algorithm a negotiated protocol uses.
      def self.for(protocol : Int32) : Algorithm
        protocol >= 30 ? MD5 : MD4
      end
    end

    # One running strong checksum, whichever algorithm the session settled on.
    # The transfer paths hold this rather than an MD4, so the algorithm stays a
    # runtime choice made once per session.
    abstract class Stream
      abstract def update(data : Bytes) : Nil

      abstract def final : Bytes
    end

    # MD4, the digest below protocol 30.
    class MD4Stream < Stream
      @md4 = MD4.new

      def update(data : Bytes) : Nil
        @md4.update(data)
      end

      def final : Bytes
        @md4.final
      end
    end

    # MD5, the digest from protocol 30.
    class MD5Stream < Stream
      @md5 = Digest::MD5.new

      def update(data : Bytes) : Nil
        @md5.update(data)
      end

      def final : Bytes
        @md5.final
      end
    end

    # A fresh digest context for `algorithm`.
    def stream(algorithm : Algorithm = Algorithm::MD4) : Stream
      case algorithm
      when Algorithm::MD5 then MD5Stream.new
      else                     MD4Stream.new
      end
    end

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

    # Strong per-block checksum. Below protocol 30 the digest is over the block
    # and then the seed; a protocol-30 peer with `CF_CHKSUM_SEED_FIX` puts the
    # seed first, which is what rsync 3.5's own generator was seen to send. A
    # nil seed (the seedless form a fixed peer uses for a whole-file digest)
    # hashes only the data.
    def block(data : Bytes, seed : Int32?, algorithm : Algorithm = Algorithm::MD4,
              seed_first : Bool = false) : Bytes
      stream = self.stream(algorithm)
      stream.update(seed_bytes(seed)) if seed && seed_first
      stream.update(data)
      stream.update(seed_bytes(seed)) if seed && !seed_first
      stream.final
    end

    # Whole-file digest context. `seed_first` is what the reference calls the
    # "proper seed order", and it is a negotiated capability rather than a
    # protocol rule: below 30 the seed is hashed first, and at 30 with
    # `CF_CHKSUM_SEED_FIX` it goes last. A `nil` seed is the seedless form
    # `--checksum` puts in the file list, where the order cannot matter.
    def file_stream(seed : Int32?, algorithm : Algorithm = Algorithm::MD4,
                    seed_first : Bool = true) : Stream
      stream = self.stream(algorithm)
      if seed && seed_first
        stream.update(seed_bytes(seed))
      end
      stream
    end

    # Appends the seed to a digest already fed its data, when the negotiated
    # order puts it last, and finishes it. A transfer path that streams a file
    # hashes the data through #file_stream and then calls this once the last
    # chunk is in.
    def finish_file(stream : Stream, seed : Int32?, seed_first : Bool) : Bytes
      stream.update(seed_bytes(seed)) if seed && !seed_first
      stream.final
    end

    # Whole-file digest of `data`, via #file_stream.
    def file(data : Bytes, seed : Int32?, algorithm : Algorithm = Algorithm::MD4,
             seed_first : Bool = true) : Bytes
      stream = file_stream(seed, algorithm, seed_first)
      stream.update(data)
      finish_file(stream, seed, seed_first)
    end

    private def signed(byte : UInt8) : Int64
      byte.unsafe_as(Int8).to_i64
    end
  end
end
