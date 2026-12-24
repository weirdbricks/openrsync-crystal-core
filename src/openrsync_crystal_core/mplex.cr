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
  # rsync's multiplexed framing, ported from openrsync `io.c`.
  #
  # Once multiplexing starts, every message on the wire is a 4-byte
  # little-endian header followed by its payload: the tag sits in the top
  # byte (offset by #OFFSET) and the payload length in the low 24 bits.
  # Anything larger than #MAX_PAYLOAD_SIZE is split into several frames.
  #
  # Before multiplexing starts (the handshake) bytes go out raw, unframed.
  module Mplex
    extend self

    # Message tags are offset by this much in the wire header, so that data
    # (tag 0) never produces a zero high byte.
    OFFSET = 7

    # Largest payload a single frame can describe, since the length shares the
    # header with the tag.
    MAX_PAYLOAD_SIZE = 0xFFFFFF

    # One demultiplexed message.
    record Frame, tag : IOTag, payload : Bytes

    # Encodes a header word: tag in the top byte, length in the low three.
    def header(tag : IOTag, length : Int32) : UInt32
      if length < 0 || length > MAX_PAYLOAD_SIZE
        raise Error.new("payload length #{length} does not fit a multiplex header")
      end

      ((tag.value + OFFSET).to_u32 << 24) | length.to_u32
    end

    # Decodes a header word into its tag and payload length, rejecting tags
    # rsync does not define.
    def decode_header(word : UInt32) : {IOTag, Int32}
      length = (word & 0xFFFFFF).to_i32
      code = (word >> 24).to_i32 - OFFSET
      tag = IOTag.from_value?(code)
      unless tag
        raise ProtocolError.new("unexpected multiplex tag #{code} (header 0x#{word.to_s(16)})")
      end

      {tag, length}
    end

    # Writes `data` as one or more tagged frames, splitting at
    # #MAX_PAYLOAD_SIZE. An empty payload writes nothing, as the reference
    # does.
    # An empty `MSG_DATA` frame: the keep-alive a quiet side sends, which the
    # peer reads as nothing and counts as a sign of life.
    def keepalive(io : IO) : Nil
      io.write_bytes(header(IOTag::Data, 0), IO::ByteFormat::LittleEndian)
    end

    def write(io : IO, tag : IOTag, data : Bytes) : Nil
      offset = 0
      while offset < data.size
        count = Math.min(MAX_PAYLOAD_SIZE, data.size - offset)
        io.write_bytes(header(tag, count), IO::ByteFormat::LittleEndian)
        io.write(data[offset, count])
        offset += count
      end
    end

    # A free-list of frame payload buffers, so a transfer does not push a
    # fresh payload per frame through the collector. The list is small and
    # bounded on purpose: it recycles the few sizes a token stream repeats (a
    # scalar, a flag byte, a literal run), not whatever a peer names, so a
    # peer cannot pin memory by sending many different lengths.
    #
    # Only a data payload belongs here. A message payload can be kept for as
    # long as the transfer runs (`Wire#peer_messages`), so it has to be a
    # buffer nothing recycles.
    class Pool
      # The most buffers the list keeps, one reader channel's worth
      # (`Wire::READER_BUFFER`): that is all a transfer ever has in flight.
      MAX_KEPT = 16

      # The largest payload the list keeps. The churn is the small bulk
      # frames; a bigger one is rare enough that keeping it would only pin
      # memory.
      MAX_KEPT_SIZE = 64 * 1024

      @free : Array(Bytes)

      def initialize
        @free = [] of Bytes
      end

      # A payload of exactly `length` bytes: one the list already holds when
      # it holds one of that size, a fresh one otherwise. The frame owns what
      # it takes until #give returns it.
      def take(length : Int32) : Bytes
        if index = @free.index { |buffer| buffer.size == length }
          @free.delete_at(index)
        else
          Bytes.new(length)
        end
      end

      # Returns a drained payload to the list, for a later frame of the same
      # length. An empty or oversized buffer is left to the collector, and
      # the oldest goes when the list is full.
      def give(buffer : Bytes) : Nil
        return if buffer.size.zero? || buffer.size > MAX_KEPT_SIZE

        @free.shift if @free.size >= MAX_KEPT
        @free << buffer
      end
    end

    # Reads exactly one frame: its header and its payload.
    #
    # `max_alloc` is `--max-alloc`: a frame's payload length is the peer's
    # number, so a payload past the ceiling is refused before it is
    # allocated. Zero is rsync's "no limit", and the default keeps a caller
    # that knows nothing of the option reading frames exactly as it did.
    #
    # A `pool` supplies a data frame's payload, so a drained payload can
    # serve a later frame instead of going through the collector. A message
    # payload is never taken from one: it can be kept (`Wire#peer_messages`),
    # and a buffer that can be kept must not be recycled.
    def read(io : IO, max_alloc : Int64 = 0_i64, pool : Pool? = nil) : Frame
      tag, length = decode_header(io.read_bytes(UInt32, IO::ByteFormat::LittleEndian))
      if max_alloc > 0 && length.to_i64 > max_alloc
        raise ProtocolError.new("a #{length}-byte frame is past the " \
                                "#{max_alloc}-byte allocation ceiling")
      end
      payload =
        if tag.data? && pool
          pool.take(length)
        else
          Bytes.new(length)
        end
      io.read_fully(payload) unless payload.empty?
      Frame.new(tag, payload)
    end
  end
end
