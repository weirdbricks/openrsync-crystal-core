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
  # The typed stream rsync exchanges over a transport, ported from the number
  # and buffer helpers in openrsync's `io.c`.
  #
  # Integers are 4-byte little-endian. A 64-bit value is sent as a 4-byte
  # integer when it is non-negative and fits (protocol 27 sends most counts
  # this way), otherwise as the marker -1 followed by 8 little-endian bytes.
  #
  # Both directions start raw, for the handshake, and switch to `Mplex`
  # framing once the peer has negotiated it, independently per direction.
  # Messages that do not carry data are collected in #peer_messages instead of
  # being returned as data, as the reference reads and logs them out of band.
  class Wire
    # Marker for "a 64-bit value follows" in place of a 32-bit one.
    INT32_MARKER = -1_i32

    # Whether messages read from the peer are framed with `Mplex`. The
    # direction is not symmetric: at protocol 27 only the server multiplexes
    # its writes, so a client reads frames but writes raw.
    property? multiplex_reads : Bool

    # Whether messages written to the peer are framed with `Mplex`.
    property? multiplex_writes : Bool

    # Bytes of payload written so far, excluding frame headers.
    getter total_write : Int64

    # Bytes of payload read so far, excluding frame headers.
    getter total_read : Int64

    # Messages received that carried no data (log output from the peer,
    # errors, and so on).
    getter peer_messages : Array(Mplex::Frame)

    @io : IO
    @pending : Bytes
    @pending_pos : Int32

    def initialize(@io : IO, multiplexed = false)
      @multiplex_reads = multiplexed
      @multiplex_writes = multiplexed
      @total_write = 0_i64
      @total_read = 0_i64
      @peer_messages = [] of Mplex::Frame
      @pending = Bytes.empty
      @pending_pos = 0
    end

    # Writes `data` with `tag`. Only data may be written before multiplexing
    # starts, since untagged output has nowhere to carry a tag.
    def write_bytes(data : Bytes, tag : IOTag = IOTag::Data) : Nil
      if @multiplex_writes
        Mplex.write(@io, tag, data)
      else
        raise Error.new("cannot tag #{tag} before multiplexing starts") unless tag.data?

        @io.write(data)
      end
      @total_write += data.size
    end

    # Writes a 32-bit integer.
    def write_int(value : Int32, tag : IOTag = IOTag::Data) : Nil
      write_bytes(int_bytes(value.unsafe_as(UInt32)), tag)
    end

    # Writes a 32-bit unsigned integer.
    def write_uint(value : UInt32, tag : IOTag = IOTag::Data) : Nil
      write_bytes(int_bytes(value), tag)
    end

    # Writes a 64-bit integer, narrowing to a plain integer when it fits.
    def write_long(value : Int64, tag : IOTag = IOTag::Data) : Nil
      write_ulong(value.unsafe_as(UInt64), tag)
    end

    # Writes a 64-bit unsigned integer, narrowing to a plain integer when it
    # fits, else sending the marker plus 8 bytes.
    def write_ulong(value : UInt64, tag : IOTag = IOTag::Data) : Nil
      if value <= Int32::MAX.to_u64
        write_int(value.to_i32!, tag)
      else
        write_int(INT32_MARKER, tag)
        write_bytes(long_bytes(value), tag)
      end
    end

    # Writes a single byte.
    def write_byte(value : UInt8, tag : IOTag = IOTag::Data) : Nil
      write_bytes(Bytes[value], tag)
    end

    # Reads `count` bytes of payload, pulling frames from the wire as needed
    # and stashing anything that is not data.
    def read_bytes(count : Int32) : Bytes
      buffer = Bytes.new(count)
      offset = 0

      while offset < count
        if @pending_pos < @pending.size
          taken = Math.min(@pending.size - @pending_pos, count - offset)
          (buffer.to_unsafe + offset).copy_from(@pending.to_unsafe + @pending_pos, taken)
          @pending_pos += taken
          offset += taken
          next
        end

        if @multiplex_reads
          frame = Mplex.read(@io)
          if frame.tag.data?
            @pending = frame.payload
            @pending_pos = 0
          else
            @peer_messages << frame
          end
        else
          @io.read_fully(buffer[offset, count - offset])
          offset = count
        end
      end

      @total_read += count
      buffer
    end

    # Reads a 32-bit integer.
    def read_int : Int32
      read_uint.unsafe_as(Int32)
    end

    # Reads a 32-bit unsigned integer.
    def read_uint : UInt32
      IO::ByteFormat::LittleEndian.decode(UInt32, read_bytes(4))
    end

    # Reads a 64-bit integer, rejecting negatives.
    def read_long : Int64
      value = read_ulong.unsafe_as(Int64)
      raise ProtocolError.new("negative long #{value}") if value < 0

      value
    end

    # Reads a 64-bit unsigned integer, expanding the marker form.
    def read_ulong : UInt64
      value = read_int
      return value.to_u64! unless value == INT32_MARKER

      IO::ByteFormat::LittleEndian.decode(UInt64, read_bytes(8))
    end

    # Reads a non-negative size, rejecting negatives.
    def read_size : Int32
      value = read_int
      raise ProtocolError.new("negative size #{value}") if value < 0

      value
    end

    # Reads a single byte.
    def read_byte : UInt8
      read_bytes(1)[0]
    end

    private def int_bytes(value : UInt32) : Bytes
      Bytes.new(4) { |i| ((value >> (8 * i)) & 0xff).to_u8 }
    end

    private def long_bytes(value : UInt64) : Bytes
      Bytes.new(8) { |i| ((value >> (8 * i)) & 0xff).to_u8 }
    end
  end
end
