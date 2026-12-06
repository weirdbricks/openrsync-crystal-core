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
  # Before multiplexing starts (the handshake) bytes go out raw, which is what
  # #write_raw is for.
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
    def write(io : IO, tag : IOTag, data : Bytes) : Nil
      offset = 0
      while offset < data.size
        count = Math.min(MAX_PAYLOAD_SIZE, data.size - offset)
        io.write_bytes(header(tag, count), IO::ByteFormat::LittleEndian)
        io.write(data[offset, count])
        offset += count
      end
    end

    # Writes untagged bytes, for the handshake before multiplexing starts.
    def write_raw(io : IO, data : Bytes) : Nil
      io.write(data)
    end

    # Writes untagged bytes, for the handshake before multiplexing starts.
    def write_raw(io : IO, data : String) : Nil
      io << data
    end

    # Reads exactly one frame: its header and its payload.
    def read(io : IO) : Frame
      tag, length = decode_header(io.read_bytes(UInt32, IO::ByteFormat::LittleEndian))
      payload = Bytes.new(length)
      io.read_fully(payload) unless payload.empty?
      Frame.new(tag, payload)
    end
  end
end
