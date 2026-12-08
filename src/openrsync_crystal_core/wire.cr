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
  # An IO whose reads can be given a deadline, so `Wire` can apply its
  # #timeout without knowing the concrete stream class. `IO::FileDescriptor`
  # already answers `read_timeout=`, so it needs no help; `Transport::Child`
  # includes this to forward the deadline to the pipe it reads from.
  module TimedRead
    abstract def read_timeout=(value : Time::Span?) : Time::Span?
  end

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
    #
    # Retention is bounded twice, at #PEER_MESSAGES frames and at
    # #PEER_MESSAGE_BUDGET payload bytes, and a stashed frame is truncated to
    # #PEER_MESSAGE_MAX bytes: nothing in the transfer reads this buffer, so a
    # peer that talks endlessly while we are writing a file must not be able
    # to grow it without bound. The most recent frames are kept.
    getter peer_messages : Array(Mplex::Frame)

    # Bytes per second this side keeps its writes below, or 0 for no limit.
    # openrsync sleeps in the sender's data loop once the average rate passes
    # the cap; stock rsync's `sleep_for_bwlimit()` sits in the buffered write
    # path, which is where this is too, so either role stays under it.
    getter bwlimit : Int64

    # Sets the cap for the rest of the transfer. The pacing period starts
    # over here, so bytes written before the cap was in effect are not
    # charged against it: a limit introduced mid-stream must not owe for a
    # burst it never governed.
    def bwlimit=(limit : Int64) : Int64
      @write_started = nil
      @paced_from = @total_write
      @bwlimit = limit
    end

    # Frames the reader fiber has taken off the wire and not handed out yet.
    # Sixteen is far more than a quiet protocol needs, and keeps a peer that
    # chatters while we write from stalling on an unbuffered channel.
    READER_BUFFER = 16

    # Number of non-data frames kept in #peer_messages. Far more than a normal
    # transfer produces.
    PEER_MESSAGES = 64

    # Total payload bytes #peer_messages may keep, on top of the frame count
    # of #PEER_MESSAGES. A peer whose frames are enormous therefore cannot pin
    # memory in the diagnostic buffer or in the reader channel: non-data
    # payloads are truncated to #PEER_MESSAGE_MAX bytes before they are
    # stashed anywhere.
    PEER_MESSAGE_BUDGET = 1024 * 1024

    # Payload bytes a stashed non-data frame keeps. These frames are log
    # output, so the tail carries nothing a caller needs; a truncation marker
    # is appended to what is kept.
    PEER_MESSAGE_MAX = 4096

    # Appended to a stashed non-data payload that was cut short, so a reader
    # of #peer_messages can tell a whole message from a truncated one.
    TRUNCATED_MARKER = "\n[truncated]"

    # Deadline applied to one read from the underlying stream. This is the
    # caller's policy, not a protocol rule: rsync itself does not time a peer
    # out, but an unresponsive one would otherwise wedge the transfer forever
    # on a single header byte. A `nil` deadline waits as long as the C does.
    #
    # The deadline only reaches an underlying `IO::FileDescriptor` or a
    # `TimedRead`; a generic in-memory or synthetic IO simply ignores it.
    getter timeout : Time::Span?

    @io : IO
    @pending : Bytes
    @pending_pos : Int32
    @write_started : Time::Instant?
    @paced_from : Int64
    @reader : Channel(Mplex::Frame?)?
    @reader_error : Exception?
    @write_pending : Bool
    @peer_bytes : Int32

    def initialize(@io : IO, multiplexed = false)
      @multiplex_reads = multiplexed
      @multiplex_writes = multiplexed
      @total_write = 0_i64
      @total_read = 0_i64
      @peer_messages = [] of Mplex::Frame
      @pending = Bytes.empty
      @pending_pos = 0
      @bwlimit = 0_i64
      @paced_from = 0_i64
      @write_started = nil
      @reader = nil
      @reader_error = nil
      @write_pending = false
      @peer_bytes = 0
      @timeout = nil
    end

    # Applies #timeout to the underlying stream now, if it understands one.
    def timeout=(span : Time::Span?) : Time::Span?
      @timeout = span
      apply_read_timeout
      span
    end

    # Starts the fiber that drains the peer, ported from the `poll()` loop in
    # openrsync's `io.c` that always keeps reading: a peer that fills its
    # write side with log or error frames while we are writing a file would
    # otherwise stall both sides. Only a framed read stream can be split into
    # messages here, so a raw one is left to the caller.
    def start_reader : Nil
      return unless @multiplex_reads
      return if @reader

      # Only a deadline this wire owns is applied here. A caller that set one
      # on the stream itself keeps it when #timeout was never asked for.
      apply_read_timeout unless @timeout.nil?
      channel = Channel(Mplex::Frame?).new(READER_BUFFER)
      @reader = channel
      io = @io
      spawn { read_frames(io, channel) }
    end

    # Feeds every framed message into the channel until the stream ends, so a
    # caller blocked on a file write never misses what the peer said. A
    # non-data frame enters the channel truncated: frames can sit there for as
    # long as the transfer is busy with data, and a 16 MiB log line is no more
    # worth keeping there than in #peer_messages.
    #
    # Only the stream ending is a sentinel. A `ProtocolError` (an undefined
    # tag, say), a stream failure, or an internal bug is remembered and
    # re-raised by the reader that receives the sentinel, so it surfaces
    # instead of being mistaken for a clean end of file. The sentinel still
    # goes first: a reader waiting on the channel must be woken, or it would
    # hang waiting for a frame that will never come. The channel is closed
    # behind the sentinel, so every later receive fails the same way instead
    # of waiting forever on a second frame that will never come either.
    private def read_frames(io : IO, channel : Channel(Mplex::Frame?)) : Nil
      loop { channel.send(channel_frame(Mplex.read(io))) }
    rescue IO::EOFError
      # A break in the stream is a sentinel, not a lost frame: a waiting
      # reader fails the way a raw read would instead of hanging.
      send_sentinel(channel)
    rescue ex : IO::TimeoutError
      # A timeout is the caller's deadline, not the peer's goodbye, so make
      # it a clear failure rather than a silent end of stream. The cause is
      # kept so the deadline stays recognizable as the caller's own policy.
      @reader_error = StreamError.new("timed out reading from the peer", cause: ex)
      send_sentinel(channel)
    rescue ex : IO::Error
      # Any other stream failure is not a goodbye either: name it, or the
      # caller would read a broken descriptor as a clean end of stream.
      @reader_error = StreamError.new("failed reading from the peer: #{ex.message}", cause: ex)
      send_sentinel(channel)
    rescue ex
      @reader_error = ex
      send_sentinel(channel)
    end

    # The frame a non-data message becomes before it is stashed, here in the
    # reader channel as anywhere else.
    private def channel_frame(frame : Mplex::Frame) : Mplex::Frame
      frame.tag.data? ? frame : truncated(frame)
    end

    private def send_sentinel(channel : Channel(Mplex::Frame?)) : Nil
      channel.send(nil) rescue nil
      channel.close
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
      @write_pending = true
      throttle
    end

    # Pushes anything a buffered stream is holding onto the wire. `Wire` calls
    # this itself before it waits on the peer, so handing it an `IO::Buffered`
    # does not deadlock on a request the peer never receives; a caller that
    # wants the bytes on the wire sooner can ask for it.
    def flush : Nil
      @io.flush
      @write_pending = false
    end

    # Flushes and closes the underlying stream. Closing through `Wire` keeps
    # the buffered-write contract: anything written but not yet flushed goes
    # out before the descriptor is torn down. A flush that fails still closes
    # the stream, so the descriptor is never leaked by an error on the way
    # out; the failure itself is raised to the caller.
    def close : Nil
      flush
    ensure
      @io.close unless @io.closed?
    end

    # Waits long enough that the bytes written since the cap took effect have
    # not averaged more than #bwlimit per second.
    private def throttle : Nil
      limit = @bwlimit
      return unless limit > 0

      now = Time.instant
      started = @write_started ||= now
      elapsed = (now - started).total_seconds
      owed = (@total_write - @paced_from) / limit - elapsed
      sleep(owed.seconds) if owed > 0
    end

    # Writes a 16-bit unsigned integer. The extended file-list flag word of
    # protocol 28 and above goes out this way.
    def write_short(value : UInt16, tag : IOTag = IOTag::Data) : Nil
      write_bytes(short_bytes(value), tag)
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
      # A request written through a buffered stream has to reach the peer
      # before we can wait for its answer, or both sides block.
      flush if @write_pending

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
          frame = next_frame
          if frame.tag.data?
            @pending = frame.payload
            @pending_pos = 0
          else
            record_peer_message(frame)
          end
        else
          read_fully(buffer[offset, count - offset])
          offset = count
        end
      end

      @total_read += count
      buffer
    end

    # Fills `slice` from the stream, turning a read deadline into the library's
    # own error so a stalled peer reads as a clear failure and not as the end
    # of the transfer.
    private def read_fully(slice : Bytes) : Nil
      @io.read_fully(slice)
    rescue ex : IO::TimeoutError
      raise StreamError.new("timed out reading #{slice.size} bytes from the peer", cause: ex)
    end

    # Keeps the most recent non-data frames, each truncated to
    # #PEER_MESSAGE_MAX bytes, dropping the oldest until both the frame count
    # of #PEER_MESSAGES and the byte budget of #PEER_MESSAGE_BUDGET are
    # respected, so a chatty peer cannot exhaust memory.
    private def record_peer_message(frame : Mplex::Frame) : Nil
      frame = truncated(frame)
      @peer_messages << frame
      @peer_bytes += frame.payload.size
      while @peer_messages.size > 1 &&
            (@peer_messages.size > PEER_MESSAGES || @peer_bytes > PEER_MESSAGE_BUDGET)
        @peer_bytes -= @peer_messages.shift.payload.size
      end
    end

    # Copies the head of a non-data payload and marks the tail as cut. The
    # copy matters: a slice of the payload would keep the whole buffer the
    # frame was read into alive for as long as the stash holds it.
    private def truncated(frame : Mplex::Frame) : Mplex::Frame
      payload = frame.payload
      return frame if payload.size <= PEER_MESSAGE_MAX

      marker = TRUNCATED_MARKER.to_slice
      kept = Bytes.new(PEER_MESSAGE_MAX + marker.size)
      payload[0, PEER_MESSAGE_MAX].copy_to(kept[0, PEER_MESSAGE_MAX])
      marker.copy_to(kept[PEER_MESSAGE_MAX, marker.size])
      Mplex::Frame.new(frame.tag, kept)
    end

    # The next framed message, taken from the reader fiber when one is
    # running and straight off the stream otherwise.
    private def next_frame : Mplex::Frame
      unless reader = @reader
        return Mplex.read(@io)
      end

      frame = begin
        reader.receive
      rescue Channel::ClosedError
        nil
      end

      unless frame
        # The draining fiber woke us because the stream failed. Re-raise the
        # failure it saw (a protocol error, a timeout, a bug) if there was
        # one; otherwise this is the ordinary end of the stream, which a
        # second read reports again rather than waiting on forever.
        error = @reader_error
        raise error if error

        raise IO::EOFError.new("peer closed the stream")
      end

      frame
    end

    # Applies #timeout to the underlying stream when it understands one. A
    # plain `IO::Memory` or a test double has no deadlines and is left alone;
    # the pipes and descriptors a real transfer uses do.
    private def apply_read_timeout : Nil
      span = @timeout
      io = @io
      if fd = io.as?(IO::FileDescriptor)
        fd.read_timeout = span
      elsif timed = io.as?(TimedRead)
        timed.read_timeout = span
      end
    end

    # Reads a 16-bit unsigned integer.
    def read_short : UInt16
      IO::ByteFormat::LittleEndian.decode(UInt16, read_bytes(2))
    end

    # Reads a short string, ported from `read_vstring`: a length byte, a
    # second byte when the high bit says the length needs one, then the bytes.
    # The encoding caps the length at 32767, which is also the cap here, so a
    # peer cannot make this side allocate more than the format allows.
    def read_vstring : Bytes
      length = read_byte.to_i32
      length = ((length & ~0x80) << 8) + read_byte if (length & 0x80) != 0
      return Bytes.empty if length.zero?

      read_bytes(length)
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

    private def short_bytes(value : UInt16) : Bytes
      Bytes.new(2) { |i| ((value >> (8 * i)) & 0xff).to_u8 }
    end

    private def long_bytes(value : UInt64) : Bytes
      Bytes.new(8) { |i| ((value >> (8 * i)) & 0xff).to_u8 }
    end
  end
end
