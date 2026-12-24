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
    getter? multiplex_writes : Bool

    # Turns write framing on or off. Anything gathered for a frame goes out
    # first, under the framing it was gathered for: the raw preamble and the
    # frames that follow it must not change places (`Handshake.server` writes
    # one before it turns framing on, and `--files-from` forwarding turns it
    # off and on around the names it writes).
    def multiplex_writes=(framed : Bool) : Bool
      stage_out
      @multiplex_writes = framed
    end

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

    # The files the peer has reported as landed (`MSG_SUCCESS`), in the order it
    # reported them, drained by the sending side once it has written what they
    # name. This is the one per-file acknowledgement the protocol has, and the
    # only thing that ever tells a sender it may remove a source file
    # (`--remove-source-files`). The queue is bounded by #confirmable: an honest
    # peer confirms each entry this side has put on the wire once, and drains
    # nothing itself, so a report beyond that count is a peer talking without
    # being asked.
    getter confirmed : Array(Confirmation)

    # How many entries this side has put on the wire, which is the most success
    # reports an honest peer can owe before this side drains any. The sending
    # side raises it before it writes entries (a peer may confirm an entry while
    # the rest of the list is still going out), and it stays 0 on every side
    # that sends no files, so a success report reaching one is refused at once.
    property confirmable : Int32 = 0

    # The file indexes the peer has said it will not send (`MSG_NO_SEND`), in
    # the order it said so, and only while a receiving side asks for them
    # (#collect_no_sends=): a side that never reads them keeps them with the
    # other messages, so nothing here can grow with nobody to drain it.
    getter no_sends : Array(Int32)

    # The `IOERR_*` bits the peer has announced in `MSG_IO_ERROR` messages so
    # far: a sender that could not read a file says so this way, after its list
    # has gone, and a receiving side that deletes late must still hear it. Only
    # a well-formed four-byte message counts, and any other length is refused
    # like a malformed success report; the bits are a mask, so a hostile peer
    # can set nothing here that the list's own closing word could not.
    getter peer_io_error : Int32 = 0

    # Whether a `MSG_NO_SEND` is decoded and queued in #no_sends instead of
    # being stashed as an ordinary message. Set by a receiving side that speaks
    # protocol 30 or later, which is the only place the message exists.
    property? collect_no_sends : Bool = false

    # Bytes per second this side keeps its writes below, or 0 for no limit.
    # openrsync sleeps in the sender's data loop once the average rate passes
    # the cap; stock rsync's `sleep_for_bwlimit()` sits in the buffered write
    # path, which is where this is too, so either role stays under it.
    getter bwlimit : Int64

    # `--max-alloc`: the largest single allocation this side may make from a
    # length the peer named, which is what rsync's own option caps
    # (`options.c`, where it is the ceiling on one `malloc`/`realloc`). Zero is
    # rsync's "no limit" spelling, and the default is rsync's own default of
    # one gibibyte, so a peer's numbers are bounded before one of them reaches
    # a buffer even when a caller never mentions the option.
    property max_alloc : Int64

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

    # The most payload bytes one gathered frame carries. Fields written inside
    # #coalesced_writes leave as one frame per this many bytes: enough that a
    # file list or a run of requests costs a handful of frames instead of one
    # per field, and little enough that a peer reads each as one bounded
    # buffer. It is at or below what the reader's free list keeps
    # (`Mplex::Pool`), and below the smallest `--max-alloc` a peer may name, so
    # a frame this side writes is never one a peer has to refuse.
    COALESCE_MAX = 64 * 1024

    # Deadline applied to one read from the underlying stream. This is the
    # caller's policy, not a protocol rule: rsync itself does not time a peer
    # out, but an unresponsive one would otherwise wedge the transfer forever
    # on a single header byte. A `nil` deadline waits as long as the C does.
    #
    # The deadline only reaches an underlying `IO::FileDescriptor` or a
    # `TimedRead`; a generic in-memory or synthetic IO simply ignores it.
    getter timeout : Time::Span?

    # When the last write went to the stream, which is what #keep_alive counts
    # the quiet span from.
    @last_sent : Time::Instant = Time.instant

    # How many payload bytes follow a varint's first byte, selected by that
    # byte's top six bits. Ported from `int_byte_extra[]` in rsync's `io.c`: the
    # leading-one count of the first byte names the width, so 0x00..0x7f is a
    # lone byte and 0xf0 opens the widest form. The table stops at six because
    # neither a 32-bit varint nor a 64-bit varlong needs more.
    INT_BYTE_EXTRA = [
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
      2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 5, 6,
    ]

    # The index that ends a phase, `NDX_DONE` in rsync. From protocol 30 it
    # travels as a lone zero byte instead of a 32-bit -1.
    NDX_DONE = -1_i32

    # The index that announces a deletion report, `NDX_DEL_STATS` in rsync.
    # Protocol 31's generator sends it before the marker that closes the round
    # its deletions belong to, and the sender reads it wherever it names an
    # index.
    NDX_DEL_STATS = -3_i32

    # The base of the two markers that carry the chunked file list of
    # incremental recursion, `NDX_FLIST_OFFSET` in rsync. A chunk is introduced
    # by `NDX_FLIST_OFFSET - dir_ndx`, where `dir_ndx` is the wire index of a
    # directory already in the list, and the entries that follow belong to that
    # directory rather than to the transfer as a whole.
    NDX_FLIST_OFFSET = -101_i32

    # The index that says the sending walk has no more chunks to send,
    # `NDX_FLIST_EOF`. It travels where an index would, and the peer's whole
    # list is then complete.
    NDX_FLIST_EOF = -2_i32

    # Whether an index introduces a file-list chunk instead of naming an entry.
    # The two values are far apart on purpose: no transfer has a hundred
    # negative indexes of its own, and `NDX_DONE`, `NDX_FLIST_EOF` and
    # `NDX_DEL_STATS` sit above the base, so one comparison covers them all.
    def self.flist_chunk?(index : Int32) : Bool
      index <= NDX_FLIST_OFFSET
    end

    # The directory a chunk marker names, which is the wire index of an entry
    # the receiving side already holds.
    def self.flist_dir(index : Int32) : Int32
      NDX_FLIST_OFFSET - index
    end

    # The running bases of the byte-reduced index form. Each side writes its
    # own indexes and reads the other's, so the two directions keep separate
    # state; this is the `prev_positive`/`prev_negative` pair that rsync keeps
    # static in `write_ndx()` and `read_ndx()`.
    record NdxState, positive : Int32 = -1, negative : Int32 = 1

    @io : IO
    @pending : Bytes
    @pending_pos : Int32
    @pending_held : Bool
    @pool : Mplex::Pool
    @stage : Bytes
    @stage_size : Int32
    @stage_owner : Fiber?
    @coalescing : Int32
    @write_started : Time::Instant?
    @paced_from : Int64
    @reader : Channel(Mplex::Frame?)?
    @reader_error : Exception?
    @stopped : Atomic(Int32)
    @reporting : Atomic(Int32)
    @write_pending : Bool
    @peer_bytes : Int32
    @ndx_read : NdxState
    @ndx_write : NdxState

    # The file a batch recording copies this side's writes into, or nil. It is
    # armed and disarmed by the role that records (`--write-batch`), and only
    # data is copied: a non-data message is out of band and has no place in a
    # stream a peer replays.
    property batch_sink : IO?

    # Whether what is written now goes to the batch recording alone: the sum
    # head, the tokens and the file digest of a `--only-write-batch` run, which
    # stock rsync writes to its batch file (`f_xfer`) instead of the socket.
    # Set only by #batch_only. Such bytes are neither sent nor counted as sent,
    # so the closing totals of the recording say what crossed the wire, as
    # stock's do.
    @batch_only : Bool

    # Where the info and deletion messages the peer sends go as they are read,
    # in the order they come, instead of #peer_messages, for a caller that prints
    # them with its own output (a client sender's `-i` lines). Nil keeps them.
    property message_sink : Proc(Mplex::Frame, Nil)?

    # The same, for the other direction: the file a batch recording copies what
    # this side *reads* into. A receiving recorder arms this one.
    property batch_record : IO?

    # Whether a fiber of its own is writing this stream while other code reads
    # it, which is how one round's requests go out while their answers are
    # read. A read then leaves the output side alone — the writing fiber pushes
    # what it writes, at the end of every message — because two fibers moving
    # one buffer at once lose or repeat bytes mid-message.
    property? writes_owned : Bool = false

    def initialize(@io : IO, multiplexed = false)
      @multiplex_reads = multiplexed
      @multiplex_writes = multiplexed
      @total_write = 0_i64
      @total_read = 0_i64
      @peer_messages = [] of Mplex::Frame
      @confirmed = [] of Confirmation
      @no_sends = [] of Int32
      @pending = Bytes.empty
      @pending_pos = 0
      @pending_held = false
      @pool = Mplex::Pool.new
      @stage = Bytes.empty
      @stage_size = 0
      @stage_owner = nil
      @coalescing = 0
      @bwlimit = 0_i64
      @max_alloc = Session::DEFAULT_MAX_ALLOC
      @paced_from = 0_i64
      @write_started = nil
      @reader = nil
      @reader_error = nil
      @stopped = Atomic(Int32).new(0)
      @reporting = Atomic(Int32).new(0)
      @write_pending = false
      @peer_bytes = 0
      @timeout = nil
      @ndx_read = NdxState.new
      @ndx_write = NdxState.new
      @batch_sink = nil
      @batch_only = false
      @message_sink = nil
      @batch_record = nil
    end

    # Asks the run that uses this wire to end now, from another fiber or thread
    # (a program's own `Signal` trap is the intended caller).
    #
    # The library installs no signal handlers, so this is the whole contract:
    # after the call every read and write on the wire raises `Stopped`
    # instead of touching the stream, and a read or write that is blocked at
    # that moment is woken, because the stream is closed under it (pass
    # `close_io: false` to leave it open, which only a caller that wakes the
    # blocked reader and writer itself may do; `Server#stop` does). The run then
    # ends through its error path, which is the one a closed connection takes,
    # so a file in progress is kept or removed as it is then. Calling it twice,
    # before the run starts, or after it ended is harmless. It does not wait
    # for the run to finish.
    def stop(close_io : Bool = true) : Nil
      @stopped.set(1)
      return unless close_io

      @io.close unless @io.closed?
    rescue IO::Error
      # Already closed from the other side, which is what was asked for.
    end

    # Whether #stop was called.
    def stopped? : Bool
      @stopped.get == 1
    end

    # Raises `Stopped` when #stop was called. A loop that does local work for a
    # long time without touching the wire (a deletion scan, a round of
    # renames) calls it once per entry, so a stop is noticed there too.
    def check_stopped! : Nil
      raise Stopped.new("the run was asked to stop") if stopped?
    end

    # Runs the block with writes allowed after #stop: the one message a
    # stopping side owes its peer, the exit status, which a client reads to
    # settle its own. Whatever the block writes goes through the same
    # stream, so it fails the usual way when the stream is already closed.
    def reporting_stop(&)
      @reporting.set(1)
      yield
    ensure
      @reporting.set(0)
    end

    # The stream operations below run through this: a stopped wire raises
    # `Stopped` before touching the stream, and a failure that the stop itself
    # caused (the stream closed under a blocked call) is reported as `Stopped`
    # too, not as a broken connection.
    private def guard(writing : Bool = false, &)
      check_stopped! unless writing && @reporting.get == 1
      yield
    rescue error : IO::Error
      raise Stopped.new("the run was asked to stop", cause: error) if stopped? && @reporting.get == 0

      raise error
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

    # Reads with framing off for the length of the block, restoring whatever
    # was in effect afterwards.
    #
    # Below protocol 31 a forwarded `--files-from` list arrives this way: the
    # side that writes it turns its own multiplexing off for exactly that
    # stretch (`io_end_multiplex_out(MPLX_TO_BUFFERED)` in rsync's `io.c`), so
    # a frame header read there would be taken out of the middle of a name.
    # The draining fiber must not be running while this is used: it reads
    # frames, and it would eat the raw names. `Sender` and `Server` are the
    # two callers, and both read this window before they start that fiber.
    def raw_reads(&)
      framed = @multiplex_reads
      @multiplex_reads = false
      begin
        yield
      ensure
        @multiplex_reads = framed
      end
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
      loop do
        check_stopped!
        channel.send(channel_frame(Mplex.read(io, @max_alloc, @pool)))
      end
    rescue ex : Stopped
      @reader_error = ex
      send_sentinel(channel)
    rescue IO::EOFError
      # A break in the stream is a sentinel, not a lost frame: a waiting
      # reader fails the way a raw read would instead of hanging.
      @reader_error = Stopped.new("the run was asked to stop") if stopped?
      send_sentinel(channel)
    rescue ex : IO::TimeoutError
      # A timeout is the caller's deadline, not the peer's goodbye, so make
      # it a clear failure rather than a silent end of stream. The cause is
      # kept so the deadline stays recognizable as the caller's own policy.
      @reader_error = StreamError.new("timed out reading from the peer", cause: ex)
      send_sentinel(channel)
    rescue ex : IO::Error
      # Any other stream failure is not a goodbye either: name it, or the
      # caller would read a broken descriptor as a clean end of stream. One
      # the stop caused is the stop.
      @reader_error = stopped? ? Stopped.new("the run was asked to stop", cause: ex) : StreamError.new("failed reading from the peer: #{ex.message}", cause: ex)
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

    # Runs the block with everything it writes going to the batch recording
    # alone, and nothing to the peer. The mode is restored when the block ends,
    # whether it returns or raises. It needs a recording to write to.
    def batch_only(& : -> Nil) : Nil
      raise Error.new("no batch recording is armed to take the bytes") unless @batch_sink

      previous = @batch_only
      @batch_only = true
      begin
        yield
      ensure
        @batch_only = previous
      end
    end

    # Writes `data` with `tag`. Only data may be written before multiplexing
    # starts, since untagged output has nowhere to carry a tag.
    def write_bytes(data : Bytes, tag : IOTag = IOTag::Data) : Nil
      check_stopped! unless @reporting.get == 1

      # Inside #batch_only the bytes are the recording's and no one else's: they
      # are not staged, framed, paced or counted, so the peer's stream and its
      # totals are the ones a stock run's would be.
      if @batch_only
        @batch_sink.try(&.write(data))
        return
      end

      # A recording copies the raw stream, before any framing: that is what a
      # batch file holds, and what its reader expects.
      @batch_sink.try(&.write(data)) if tag.data?
      if tag.data?
        if @coalescing.zero?
          stage_out
          emit(data, IOTag::Data)
        else
          stage(data)
        end
      else
        raise Error.new("cannot tag #{tag} before multiplexing starts") unless @multiplex_writes

        # A message cannot share a frame with data, so what was gathered goes
        # out ahead of it and the order the bytes were written in survives.
        stage_out
        emit(data, tag)
      end
      @total_write += data.size
      @write_pending = true
      throttle
    end

    # Writes with the data fields gathered into fewer frames for the length of
    # the block: one frame per #COALESCE_MAX bytes instead of one per field,
    # which is what a file list entry, a request or an answer is mostly made
    # of. The bytes on the wire are unchanged (a peer reassembles one message
    # across frames, and both `Mplex` and the reference's demux do); only their
    # framing differs, which is why this is safe against stock rsync.
    #
    # The gathering ends with the block: whatever is still held leaves as one
    # frame, so nothing gathered here can be read as part of a later message. A
    # block may nest inside another; only the outermost one writes out.
    #
    # One fiber at a time writes a stream, and a block makes that explicit: a
    # second fiber writing while one is open would have its fields folded into
    # the other's message, so that is refused rather than silently corrupting.
    def coalesced_writes(&) : Nil
      @coalescing += 1
      begin
        yield
      ensure
        @coalescing -= 1
        if @coalescing.zero?
          begin
            stage_out
          ensure
            @stage_owner = nil
          end
        end
      end
    end

    # Gathers `data` for one frame, writing what is held when the frame would
    # grow past #COALESCE_MAX. A field at or past that size is written through
    # in frames of its own: copying it would cost a buffer as big as the field
    # to save a header.
    private def stage(data : Bytes) : Nil
      return if data.empty?

      own_stage
      if data.size >= COALESCE_MAX
        stage_out
        begin
          @stage_owner = Fiber.current
          emit(data, IOTag::Data)
        ensure
          @stage_owner = nil
        end
        return
      end

      stage_out if @stage_size + data.size > COALESCE_MAX
      @stage_owner = Fiber.current
      @stage = Bytes.new(COALESCE_MAX) if @stage.size < COALESCE_MAX
      (@stage.to_unsafe + @stage_size).copy_from(data.to_unsafe, data.size)
      @stage_size += data.size
    end

    # Writes what has been gathered as one frame, and leaves the buffer to the
    # fields that follow. The count is taken before the write starts, so a
    # write that fails part-way is not written twice by a later flush; the
    # stream is broken either way.
    private def stage_out : Nil
      size = @stage_size
      return if size.zero?

      own_stage
      begin
        emit(@stage[0, size], IOTag::Data)
      ensure
        @stage_size = 0
        @stage_owner = nil
      end
    end

    # The gather buffer belongs to one fiber at a time: what it holds is one
    # message, and a second fiber writing while it is held would have its own
    # bytes land in the middle of it.
    private def own_stage : Nil
      owner = @stage_owner
      return if owner.nil? || owner == Fiber.current

      raise Error.new("two fibers are writing one stream at once")
    end

    # One write of gathered bytes, framed or raw as the stream currently is.
    private def emit(data : Bytes, tag : IOTag) : Nil
      guard(writing: true) do
        if @multiplex_writes
          Mplex.write(@io, tag, data)
        else
          @io.write(data)
        end
      end
      @last_sent = Time.instant
    end

    # Sends an empty data frame when this side has written nothing for half of
    # #timeout, so a peer that reads with that deadline does not give up on a
    # long quiet phase of this side's own (a big local checksum scan, say).
    # rsync's client does the same: its empty `MSG_DATA` frame is what a stock
    # peer reads as a sign of life. Only a framed stream has such a frame, so
    # below protocol 30 (raw writes) nothing is sent. Call it from a loop that
    # does long local work; it is a no-op when no deadline is set.
    def keep_alive : Nil
      span = @timeout
      return if span.nil? || !@multiplex_writes
      return if Time.instant - @last_sent < span / 2

      guard(writing: true) { Mplex.keepalive(@io) }
      @last_sent = Time.instant
      flush
    end

    # Pushes anything a buffered stream is holding onto the wire. `Wire` calls
    # this itself before it waits on the peer, so handing it an `IO::Buffered`
    # does not deadlock on a request the peer never receives; a caller that
    # wants the bytes on the wire sooner can ask for it.
    def flush : Nil
      stage_out
      guard(writing: true) { @io.flush }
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
      buffer = StaticArray(UInt8, 2).new(0_u8)
      IO::ByteFormat::LittleEndian.encode(value, buffer.to_slice)
      write_bytes(buffer.to_slice, tag)
    end

    # Writes a 32-bit integer.
    def write_int(value : Int32, tag : IOTag = IOTag::Data) : Nil
      write_uint(value.unsafe_as(UInt32), tag)
    end

    # Writes a 32-bit unsigned integer.
    def write_uint(value : UInt32, tag : IOTag = IOTag::Data) : Nil
      buffer = StaticArray(UInt8, 4).new(0_u8)
      IO::ByteFormat::LittleEndian.encode(value, buffer.to_slice)
      write_bytes(buffer.to_slice, tag)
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
        buffer = StaticArray(UInt8, 8).new(0_u8)
        IO::ByteFormat::LittleEndian.encode(value, buffer.to_slice)
        write_bytes(buffer.to_slice, tag)
      end
    end

    # Writes a single byte.
    def write_byte(value : UInt8, tag : IOTag = IOTag::Data) : Nil
      buffer = StaticArray(UInt8, 1).new(0_u8)
      buffer[0] = value
      write_bytes(buffer.to_slice, tag)
    end

    # Writes a 32-bit integer in the byte-reduced form protocol 30 uses for
    # file-list flags, ids and lengths, ported from `write_varint()`. The first
    # byte carries its own size: a value below 0x80 is that one byte, and a
    # wider one sets its top bits to say how many bytes follow.
    def write_varint(value : Int32, tag : IOTag = IOTag::Data) : Nil
      buffer = StaticArray(UInt8, 5).new(0_u8)
      write_bytes(varint_bytes(value, buffer.to_slice), tag)
    end

    # Writes a short string the way `write_vstring()` does: the length in one
    # byte, or in two when its high bit says a second follows. The format caps
    # the length at 32767, which is where the second byte's seven payload bits
    # end, so a longer string is refused rather than truncated.
    def write_vstring(text : String, tag : IOTag = IOTag::Data) : Nil
      bytes = text.to_slice
      if bytes.size > 0x7fff
        raise Error.new("string of #{bytes.size} bytes is longer than the format carries")
      end

      if bytes.size > 0x7f
        length = StaticArray(UInt8, 2).new(0_u8)
        length[0] = (bytes.size >> 8).to_u8 | 0x80
        length[1] = (bytes.size & 0xff).to_u8
        write_bytes(length.to_slice, tag)
      else
        lead = StaticArray(UInt8, 1).new(0_u8)
        lead[0] = bytes.size.to_u8
        write_bytes(lead.to_slice, tag)
      end
      write_bytes(bytes, tag) unless bytes.empty?
    end

    # A protocol-30 value that was an `int` before: `write_varint30()`.
    def write_varint30(value : Int32, protocol : Int32, tag : IOTag = IOTag::Data) : Nil
      if protocol >= 30
        write_varint(value, tag)
      else
        write_int(value, tag)
      end
    end

    # Writes a 64-bit integer in the byte-reduced form, ported from
    # `write_varlong()`. At least `min_bytes` bytes are written, which is how
    # the reference keeps a file's size and time from collapsing to one byte
    # and confusing a reader that expects a minimum.
    #
    # A value with all eight bytes in use (a negative time, a time past the
    # year 2^56) goes out in a nine-byte form: the lead byte, then the eight
    # bytes. The reader's lead byte names at most six more bytes, so the form
    # fits only when the minimum is three or more, which a size, a time and
    # every other caller here satisfies (measured: stock rsync sends a 1965
    # time as `f8 00 ad 98 f6 ff ff ff ff`). A narrower minimum cannot carry
    # it and is refused rather than written corrupt.
    def write_varlong(value : Int64, min_bytes : Int32, tag : IOTag = IOTag::Data) : Nil
      buffer = StaticArray(UInt8, 10).new(0_u8)
      write_bytes(varlong_bytes(value, min_bytes, buffer.to_slice), tag)
    end

    # A protocol-30 value that was a `longint` before: `write_varlong30()`.
    def write_varlong30(value : Int64, min_bytes : Int32, protocol : Int32,
                        tag : IOTag = IOTag::Data) : Nil
      if protocol >= 30
        write_varlong(value, min_bytes, tag)
      else
        write_long(value, tag)
      end
    end

    # Writes a file-list index. Below protocol 30 it is a plain integer; from
    # 30 it is the byte-reduced form `write_ndx()` sends, which names an index
    # by its distance from the previous one so a walk over a sorted list mostly
    # costs one byte per request.
    #
    # The two chunk markers of incremental recursion, #NDX_FLIST_OFFSET-based
    # indexes and #NDX_FLIST_EOF, go through here like any other negative
    # index: rsync moves the negative base for them and for
    # #NDX_DEL_STATS alike, and only #NDX_DONE leaves both bases where it found
    # them. A side that special-cased the markers into a full-width form, or
    # that reset the base between chunks, would desynchronise the very next
    # index the peer sends.
    def write_ndx(index : Int32, protocol : Int32, tag : IOTag = IOTag::Data) : Nil
      unless protocol >= 30
        write_int(index, tag)
        return
      end

      buffer = StaticArray(UInt8, 6).new(0_u8)
      write_bytes(ndx_bytes(index, buffer.to_slice), tag)
    end

    # Reads `count` bytes of payload, pulling frames from the wire as needed
    # and stashing anything that is not data.
    def read_bytes(count : Int32) : Bytes
      check_stopped!
      # The length is the peer's number: `--max-alloc` is the ceiling on what
      # one allocation may cost, and it is checked before one byte of buffer
      # exists. openrsync bounds each site instead (a literal token, a block
      # size, a name), which is what this ceiling sits on top of.
      if @max_alloc > 0 && count.to_i64 > @max_alloc
        raise ProtocolError.new("a #{count}-byte read is past the " \
                                "#{@max_alloc}-byte allocation ceiling")
      end

      buffer = Bytes.new(count)
      offset = 0

      while offset < count
        if @pending_pos < @pending.size
          taken = Math.min(@pending.size - @pending_pos, count - offset)
          piece = @pending[@pending_pos, taken]
          (buffer.to_unsafe + offset).copy_from(piece.to_unsafe, taken)
          # A recording receiving side copies what it reads, unframed: the
          # stream a peer wrote, not the frames it was sent in.
          @batch_record.try(&.write(piece))
          @pending_pos += taken
          offset += taken
          next
        end

        if @multiplex_reads
          frame = next_frame
          if frame.tag.data?
            adopt_payload(frame.payload)
          else
            record_peer_message(frame)
          end
        else
          piece = buffer[offset, count - offset]
          read_fully(piece)
          @batch_record.try(&.write(piece))
          offset = count
        end
      end

      @total_read += count
      buffer
    end

    def read_bytes_into(dest : Bytes) : Bytes
      check_stopped!
      count = dest.size
      if @max_alloc > 0 && count.to_i64 > @max_alloc
        raise ProtocolError.new("a #{count}-byte read is past the " \
                                "#{@max_alloc}-byte allocation ceiling")
      end
      offset = 0
      while offset < count
        if @pending_pos < @pending.size
          taken = Math.min(@pending.size - @pending_pos, count - offset)
          piece = @pending[@pending_pos, taken]
          (dest.to_unsafe + offset).copy_from(piece.to_unsafe, taken)
          @batch_record.try(&.write(piece))
          @pending_pos += taken
          offset += taken
          next
        end
        if @multiplex_reads
          frame = next_frame
          if frame.tag.data?
            adopt_payload(frame.payload)
          else
            record_peer_message(frame)
          end
        else
          piece = dest[offset, count - offset]
          read_fully(piece)
          @batch_record.try(&.write(piece))
          offset = count
        end
      end
      @total_read += count
      dest
    end

    # Reads `count` bytes that sit in one frame and returns them as a view of
    # that frame's payload, or nil when they do not sit in one (the caller
    # falls back to #read_bytes, which reassembles across frames).
    #
    # The view is the caller's to keep: a payload handed out this way is
    # retired rather than recycled, so no later frame is ever read into it.
    def read_transient(count : Int32) : Bytes?
      check_stopped!
      if @max_alloc > 0 && count.to_i64 > @max_alloc
        raise ProtocolError.new("a #{count}-byte read is past the " \
                                "#{@max_alloc}-byte allocation ceiling")
      end
      unless @multiplex_reads
        return
      end
      if @pending.size - @pending_pos < count
        if @pending_pos < @pending.size
          return
        end

        frame = next_frame
        unless frame.tag.data?
          record_peer_message(frame)
          return
        end
        adopt_payload(frame.payload)
        if @pending.size < count
          return
        end
      end
      slice = @pending[@pending_pos, count]
      @batch_record.try(&.write(slice))
      @pending_pos += count
      @total_read += count
      @pending_held = true
      slice
    end

    # Points the pending bytes at a frame's payload and recycles the payload
    # it replaces. A payload #read_transient handed a caller is retired
    # instead of recycled: that caller may still be reading the view it
    # took, and a buffer may serve a later frame only once no caller can
    # hold it.
    private def adopt_payload(payload : Bytes) : Nil
      @pool.give(@pending) unless @pending_held
      @pending = payload
      @pending_pos = 0
      @pending_held = false
    end

    # Waits for the next framed message, pushing any buffered writes out
    # first: a request written through a buffered stream has to reach the
    # peer before we can wait for its answer, or both sides block. That push
    # happens here, at the one point a framed read can block, rather than at
    # every scalar read: fields already gathered in a frame's payload are
    # served without touching the write side at all. When a fiber of its own
    # writes this stream (#writes_owned?), that fiber pushes its own messages
    # and this one leaves the buffer alone, because two fibers moving one
    # buffer at once lose or repeat bytes mid-message.
    private def flush_before_wait : Nil
      flush if @write_pending && !@writes_owned
    end

    # Fills `slice` from the stream, turning a read deadline into the library's
    # own error so a stalled peer reads as a clear failure and not as the end
    # of the transfer. Like #next_frame, this is a point a read can block on,
    # so buffered writes go out first (see #flush_before_wait).
    private def read_fully(slice : Bytes) : Nil
      flush_before_wait
      guard { @io.read_fully(slice) }
    rescue ex : IO::TimeoutError
      raise StreamError.new("timed out reading #{slice.size} bytes from the peer", cause: ex)
    end

    # One `MSG_SUCCESS`: the file-list index a receiving side reports as landed,
    # and — only when its peer is a local rsync rather than a remote one — the
    # device and inode of the file it landed there.
    #
    # The pair is the sender's guard against removing a source that *is* the
    # sink: a transfer from a directory into a subdirectory of itself would
    # otherwise delete what it just wrote, and the reference compares the two
    # numbers before it unlinks anything (`successful_send()`'s `local_server`
    # test). A remote peer sends the index alone, so the length of the message
    # is what says which form arrived.
    record Confirmation, index : Int32, device : Int64? = nil, inode : Int64? = nil

    # The most no-sends kept undrained. A receiving side drains the queue every
    # time it waits for an index, and a sender writes one per skipped file in
    # between answers, so a queue this long is a peer that talks without
    # being asked rather than one with files to skip.
    MAX_NO_SENDS = 1024

    # A `MSG_NO_SEND` carries the index alone.
    NO_SEND_SIZE = 4

    # A `MSG_IO_ERROR` carries the `IOERR_*` bits and nothing else.
    IO_ERROR_SIZE = 4

    # How a sender that cannot send `MSG_IO_ERROR` words a vanished file.
    VANISHED_NOTICE = "file has vanished: "

    # The two lengths a `MSG_SUCCESS` may have: the index, or the index and the
    # pair.
    CONFIRMATION_SIZE       = 4
    LOCAL_CONFIRMATION_SIZE = 4 + 8 + 8

    # Hands an info or deletion frame to #message_sink when a sender set one, so
    # a push prints the peer's own messages in stream order. Returns whether it
    # did; anything else is kept by the caller.
    private def hand_to_message_sink(frame : Mplex::Frame) : Bool
      sink = @message_sink
      return false unless sink && (frame.tag.info? || frame.tag.deleted?)
      sink.call(frame)
      true
    end

    # Keeps the most recent non-data frames, each truncated to
    # #PEER_MESSAGE_MAX bytes, dropping the oldest until both the frame count
    # of #PEER_MESSAGES and the byte budget of #PEER_MESSAGE_BUDGET are
    # respected, so a chatty peer cannot exhaust memory.
    #
    # A success report is not one of those: it is the one message the transfer
    # acts on, so it is decoded and queued instead of stashed. A length that is
    # neither of the two the reference sends is refused the way rsync refuses
    # it, because guessing would mean reading somebody else's bytes as an
    # index.
    private def record_peer_message(frame : Mplex::Frame) : Nil
      if frame.tag.success?
        confirmation = decode_confirmation(frame.payload)
        if @confirmed.size >= @confirmable
          raise ProtocolError.new(
            "peer sent success reports past the #{@confirmable} entries this side " \
            "has put on the wire, without this side draining them")
        end
        @confirmed << confirmation
        return
      end

      if frame.tag.no_send? && @collect_no_sends
        queue_no_send(frame.payload)
        return
      end

      if frame.tag.io_error?
        unless frame.payload.size == IO_ERROR_SIZE
          raise ProtocolError.new(
            "an I/O error message of #{frame.payload.size} bytes is not one this protocol sends")
        end
        @peer_io_error |= IO::ByteFormat::LittleEndian.decode(Int32, frame.payload)
        return
      end

      note_vanished(frame)
      return if hand_to_message_sink(frame)

      frame = truncated(frame)
      @peer_messages << frame
      @peer_bytes += frame.payload.size
      while @peer_messages.size > 1 &&
            (@peer_messages.size > PEER_MESSAGES || @peer_bytes > PEER_MESSAGE_BUDGET)
        @peer_bytes -= @peer_messages.shift.payload.size
      end
    end

    # A sender below protocol 30 has no `MSG_NO_SEND` and no way to say that a
    # file was gone but its words: stock rsync's receiving side takes the
    # notice "file has vanished: ..." as the vanished bit (measured at 27, where
    # it is the only thing that tells the two ends apart).
    private def note_vanished(frame : Mplex::Frame) : Nil
      return unless frame.tag.info? || frame.tag.warning? || frame.tag.error_xfer?
      return unless frame.payload.size >= VANISHED_NOTICE.bytesize
      return unless frame.payload[0, VANISHED_NOTICE.bytesize] == VANISHED_NOTICE.to_slice

      @peer_io_error |= FileList::IOERR_VANISHED
    end

    # One `MSG_NO_SEND`: a single 32-bit index, nothing else. Any other length
    # is refused for the reason a success report's is, and the queue is bounded
    # because a hostile peer can send these for as long as it likes.
    private def queue_no_send(payload : Bytes) : Nil
      unless payload.size == NO_SEND_SIZE
        raise ProtocolError.new(
          "a no-send message of #{payload.size} bytes is not one this protocol sends")
      end
      if @no_sends.size >= MAX_NO_SENDS
        raise ProtocolError.new("peer sent more than #{MAX_NO_SENDS} no-send messages in a row")
      end

      @no_sends << IO::ByteFormat::LittleEndian.decode(Int32, payload)
    end

    # Whether the peer sends more data before *span* of silence: true at once
    # when bytes are already waiting, false when nothing at all arrives for the
    # whole span. Any frame counts as a sign of life, keepalives included, so the
    # span is counted from the last frame, not from the call. A chunked receiving
    # side waits with it for the next chunk of a sending walk (see
    # `Receiver#read_ahead`). Frames that arrive meanwhile are taken as a read
    # would take them. Without the reader fiber nothing can time out, so the
    # answer is true and the caller reads as it always did.
    def await_data?(span : Time::Span) : Bool
      check_stopped!
      return true if @pending_pos < @pending.size
      reader = @reader
      return true unless @multiplex_reads && reader

      flush_before_wait
      deadline = Time.instant + span
      loop do
        left = deadline - Time.instant
        return false unless left.positive?

        frame = nil
        silent = false
        begin
          select
          when value = reader.receive
            frame = value
          when timeout(left)
            silent = true
          end
        rescue Channel::ClosedError
          # The stream ended: the read that follows raises the failure, as
          # #next_frame does.
          return true
        end
        return false if silent
        # The sentinel: the stream ended, and the read that follows says how.
        return true unless frame

        deadline = Time.instant + span
        if frame.tag.data?
          adopt_payload(frame.payload)
          return true if @pending_pos < @pending.size
        else
          record_peer_message(frame)
        end
      end
    end

    # Waits until the next read has a data byte to take or a no-send has been
    # queued, whichever comes first, and says which: false means the queue
    # holds something the caller has to deal with before it reads on.
    #
    # A receiving side waits for an index that may never come, because the
    # sender announced it would skip the file instead of answering. The frame
    # that says so is read here as a frame and not as bytes, which is what
    # lets the caller stop waiting without a byte of an index half read.
    def data_or_no_send? : Bool
      check_stopped!
      return false unless @no_sends.empty?
      return true unless @multiplex_reads && @collect_no_sends

      while @pending_pos >= @pending.size
        frame = next_frame
        if frame.tag.data?
          adopt_payload(frame.payload)
        else
          record_peer_message(frame)
          return false unless @no_sends.empty?
        end
      end
      true
    end

    private def decode_confirmation(payload : Bytes) : Confirmation
      case payload.size
      when CONFIRMATION_SIZE
        Confirmation.new(IO::ByteFormat::LittleEndian.decode(Int32, payload))
      when LOCAL_CONFIRMATION_SIZE
        Confirmation.new(
          IO::ByteFormat::LittleEndian.decode(Int32, payload[0, 4]),
          IO::ByteFormat::LittleEndian.decode(Int64, payload[4, 8]),
          IO::ByteFormat::LittleEndian.decode(Int64, payload[12, 8]))
      else
        raise ProtocolError.new(
          "a success report of #{payload.size} bytes is not one this protocol sends")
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
      check_stopped!
      flush_before_wait
      unless reader = @reader
        return guard { Mplex.read(@io, @max_alloc, @pool) }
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

        check_stopped!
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
      buffer = StaticArray(UInt8, 2).new(0_u8)
      read_bytes_into(buffer.to_slice)
      IO::ByteFormat::LittleEndian.decode(UInt16, buffer.to_slice)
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

    # Reads the byte-reduced form `read_varint()` reads. The first byte names
    # the width, and the bits it keeps are the value's high byte, so a peer
    # cannot make this side read past the five bytes the form allows.
    #
    # The widest form carries four payload bytes and leaves its lead byte's low
    # bits out of the result, exactly as the reference does: nothing a
    # conforming sender writes needs them, and refusing them instead would
    # reject the reference's own all-ones encoding of a negative value.
    def read_varint : Int32
      first = read_byte
      extra = INT_BYTE_EXTRA[first >> 2]
      return first.to_i32 if extra.zero?

      if extra >= 5
        raise ProtocolError.new("varint needs #{extra} more bytes than the form allows")
      end

      buffer = StaticArray(UInt8, 5).new(0_u8)
      read_bytes_into(buffer.to_slice[0, extra])
      buffer[extra] = first & ((1_u8 << (8 - extra)) - 1)
      IO::ByteFormat::LittleEndian.decode(Int32, buffer.to_slice[0, 4])
    end

    # A protocol-30 value that was an `int` before: `read_varint30()`.
    def read_varint30(protocol : Int32) : Int32
      protocol >= 30 ? read_varint : read_int
    end

    # Reads the byte-reduced 64-bit form `read_varlong()` reads, taking at
    # least `min_bytes` bytes. A width the form cannot hold is a protocol
    # error rather than an overflow of the accumulator.
    def read_varlong(min_bytes : Int32) : Int64
      unless 1 <= min_bytes <= 8
        raise ArgumentError.new("varlong needs 1..8 minimum bytes, got #{min_bytes}")
      end

      first = StaticArray(UInt8, 8).new(0_u8)
      read_bytes_into(first.to_slice[0, min_bytes])
      buffer = StaticArray(UInt8, 9).new(0_u8)
      (min_bytes - 1).times { |index| buffer[index] = first[index + 1] }

      extra = INT_BYTE_EXTRA[first[0] >> 2]
      if extra.zero?
        buffer[min_bytes - 1] = first[0]
      else
        if min_bytes + extra > buffer.size
          raise ProtocolError.new("varlong needs #{min_bytes + extra} bytes, more than the form holds")
        end

        read_bytes_into(buffer.to_slice[min_bytes - 1, extra])
        buffer[min_bytes + extra - 1] = first[0] & ((1_u8 << (8 - extra)) - 1)
      end

      IO::ByteFormat::LittleEndian.decode(Int64, buffer.to_slice[0, 8])
    end

    # A protocol-30 value that was a `longint` before: `read_varlong30()`.
    def read_varlong30(min_bytes : Int32, protocol : Int32) : Int64
      protocol >= 30 ? read_varlong(min_bytes) : read_long
    end

    # Reads a file-list index, the counterpart of #write_ndx. Below protocol 30
    # it is a plain integer; from 30 it is `read_ndx()`'s byte-reduced form,
    # where a lone zero byte is #NDX_DONE. The negative base is one running
    # count for the whole session, chunk markers included: it is not reset when
    # a chunk retires.
    def read_ndx(protocol : Int32) : Int32
      return read_int unless protocol >= 30

      first = read_byte
      if first == 0
        return NDX_DONE
      elsif first == 0xFF
        negative = true
        first = read_byte
      else
        negative = false
      end

      state = @ndx_read
      base = negative ? state.negative : state.positive

      if first == 0xFE
        # Two forms share the marker: a two-byte distance, or the whole value
        # with its top byte's high bit set to tell the two apart.
        high_or_second = read_byte
        other = read_byte
        if (high_or_second & 0x80) != 0
          tail = StaticArray(UInt8, 2).new(0_u8)
          read_bytes_into(tail.to_slice)
          value = (other.to_u32 |
                   (tail[0].to_u32 << 8) |
                   (tail[1].to_u32 << 16) |
                   ((high_or_second.to_u32 & 0x7F) << 24))
        else
          value = ((high_or_second.to_u32 << 8) &+ other.to_u32 &+ base.unsafe_as(UInt32))
        end
      else
        value = (first.to_u32 &+ base.unsafe_as(UInt32))
      end

      # A peer-supplied index that does not fit a signed 32-bit int would be
      # read as an array position, so it is refused before anything uses it.
      if value > Int32::MAX.to_u32
        raise ProtocolError.new("file index #{value} does not fit a signed 32-bit integer")
      end

      magnitude = value.to_i32
      if negative
        @ndx_read = NdxState.new(positive: state.positive, negative: magnitude)
        -magnitude
      else
        @ndx_read = NdxState.new(positive: magnitude, negative: state.negative)
        magnitude
      end
    end

    # Reads a 32-bit unsigned integer.
    def read_uint : UInt32
      buffer = StaticArray(UInt8, 4).new(0_u8)
      read_bytes_into(buffer.to_slice)
      IO::ByteFormat::LittleEndian.decode(UInt32, buffer.to_slice)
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

      buffer = StaticArray(UInt8, 8).new(0_u8)
      read_bytes_into(buffer.to_slice)
      IO::ByteFormat::LittleEndian.decode(UInt64, buffer.to_slice)
    end

    # Reads a non-negative size, rejecting negatives.
    def read_size : Int32
      value = read_int
      raise ProtocolError.new("negative size #{value}") if value < 0

      value
    end

    # Reads a single byte.
    def read_byte : UInt8
      buffer = StaticArray(UInt8, 1).new(0_u8)
      read_bytes_into(buffer.to_slice)
      buffer[0]
    end

    # The bytes #write_varint sends: the value's significant bytes, low byte
    # first after a lead byte whose own size is written into its top bits. They
    # are built in the caller's scratch, at least five bytes of it, which keeps
    # a scalar write off the heap.
    private def varint_bytes(value : Int32, buffer : Bytes) : Bytes
      4.times { |index| buffer[index + 1] = ((value.unsafe_as(UInt32) >> (8 * index)) & 0xff).to_u8 }

      count = 4
      while count > 1 && buffer[count].zero?
        count -= 1
      end

      bit = (1_u8 << (8 - count)).to_u8
      if buffer[count] >= bit
        count += 1
        buffer[0] = (~(bit.to_i32 - 1) & 0xff).to_u8
      elsif count > 1
        buffer[0] = (buffer[count].to_i32 | ~(bit.to_i32 * 2 - 1) & 0xff).to_u8
      else
        buffer[0] = buffer[1]
      end

      buffer[0, count]
    end

    # The bytes #write_varlong sends, the same shape with a minimum width.
    private def varlong_bytes(value : Int64, min_bytes : Int32, buffer : Bytes) : Bytes
      unless 1 <= min_bytes <= 8
        raise ArgumentError.new("varlong needs 1..8 minimum bytes, got #{min_bytes}")
      end

      8.times { |index| buffer[index + 1] = ((value.unsafe_as(UInt64) >> (8 * index)) & 0xff).to_u8 }

      count = 8
      while count > min_bytes && buffer[count].zero?
        count -= 1
      end

      bit = (1_u8 << (7 - count + min_bytes)).to_u8
      if buffer[count] >= bit
        count += 1
        if count > 8 && min_bytes < 3
          raise Error.new("varlong cannot carry #{value} in #{min_bytes} minimum bytes")
        end

        buffer[0] = (~(bit.to_i32 - 1) & 0xff).to_u8
      elsif count > min_bytes
        buffer[0] = (buffer[count].to_i32 | ~(bit.to_i32 * 2 - 1) & 0xff).to_u8
      else
        buffer[0] = buffer[count]
      end

      buffer[0, count]
    end

    # The bytes #write_ndx sends: a lone zero for #NDX_DONE, a leading 0xff for
    # a negative index, then the distance from the last index of the same sign.
    private def ndx_bytes(index : Int32, buffer : Bytes) : Bytes
      count = 0

      if index == NDX_DONE
        buffer[0] = 0_u8
        return buffer[0, 1]
      elsif index >= 0
        base = @ndx_write.positive
        @ndx_write = NdxState.new(positive: index, negative: @ndx_write.negative)
        distance = index - base
        magnitude = index
      else
        buffer[0] = 0xFF
        count = 1
        magnitude = -index
        base = @ndx_write.negative
        @ndx_write = NdxState.new(positive: @ndx_write.positive, negative: magnitude)
        distance = magnitude - base
      end

      if distance < 0xFE && distance > 0
        buffer[count] = distance.to_u8
        count += 1
      elsif distance < 0 || distance > 0x7FFF
        buffer[count] = 0xFE
        buffer[count + 1] = ((magnitude.to_u32 >> 24) | 0x80).to_u8
        buffer[count + 2] = (magnitude & 0xff).to_u8
        buffer[count + 3] = ((magnitude >> 8) & 0xff).to_u8
        buffer[count + 4] = ((magnitude >> 16) & 0xff).to_u8
        count += 5
      else
        buffer[count] = 0xFE
        buffer[count + 1] = (distance >> 8).to_u8
        buffer[count + 2] = (distance & 0xff).to_u8
        count += 3
      end

      buffer[0, count]
    end
  end
end
