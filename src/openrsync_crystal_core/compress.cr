require "compress/zlib"

# The stdlib's zlib binding leaves out the two calls this port needs to reuse
# one decompressor for every file of a transfer: `inflateReset` and the sync
# point query. They are declared here rather than replaced, so the rest of the
# stream state still comes from the stdlib's own binding.
lib LibZ
  fun inflateReset(stream : ZStream*) : Error
end

# The zstd calls rsync's `token.c` makes through libzstd. Only the streaming
# entries are needed: the framing (flag bytes, `END_FLAG`) is rsync's, not
# zstd's, and a frame is never ended by this port because rsync keeps one frame
# open across every file of a transfer.
@[Link("zstd")]
lib LibZstd
  type CCtx = Void*
  type DCtx = Void*

  # `ZSTD_c_compressionLevel`, from zstd.h's `ZSTD_cParameter`.
  C_COMPRESSION_LEVEL = 100

  struct InBuffer
    src : UInt8*
    size : LibC::SizeT
    pos : LibC::SizeT
  end

  struct OutBuffer
    dst : UInt8*
    size : LibC::SizeT
    pos : LibC::SizeT
  end

  enum EndDirective
    Continue = 0
    Flush    = 1
    End      = 2
  end

  fun ZSTD_createCCtx : CCtx
  fun ZSTD_freeCCtx(cctx : CCtx) : LibC::SizeT
  fun ZSTD_createDCtx : DCtx
  fun ZSTD_freeDCtx(dctx : DCtx) : LibC::SizeT
  fun ZSTD_CCtx_setParameter(cctx : CCtx, param : Int32, value : Int32) : LibC::SizeT
  fun ZSTD_compressStream2(cctx : CCtx, output : OutBuffer*, input : InBuffer*,
                           end_op : EndDirective) : LibC::SizeT
  fun ZSTD_decompressStream(dctx : DCtx, output : OutBuffer*, input : InBuffer*) : LibC::SizeT
  fun ZSTD_DStreamOutSize : LibC::SizeT
  fun ZSTD_isError(code : LibC::SizeT) : UInt32
  fun ZSTD_getErrorName(code : LibC::SizeT) : LibC::Char*
end

module OpenRsyncCrystalCore
  # The compression method one transfer settled on. `zlibx` and `zstd` are the
  # two this port writes; the legacy `zlib` stream needs a modified zlib
  # (rsync's `Z_INSERT_ONLY` trick, which feeds matched data into the
  # dictionary without emitting it), so a peer that picks it cannot be served
  # and the negotiation refuses rather than writing a stream it cannot produce.
  enum Compression
    None
    Zlibx
    Zstd
  end

  # The compressed token stream of rsync's `token.c`, in both directions.
  #
  # Compression does not change what a token means, only how the stream is
  # encoded. A literal run travels as deflate output in frames of at most
  # `MAX_DATA_COUNT` bytes, each prefixed by a flag byte pair that says so; a
  # matched-block reference travels as a token flag, and consecutive
  # references travel as one run. A file ends with `END_FLAG`, and the
  # compressor starts over for the next file.
  #
  # The `zlibx` method is what stock rsync uses when the negotiation picked
  # "zlibx": matched data is not fed into the compressor's dictionary, so
  # every literal run is closed with a sync flush whose four marker bytes
  # (`00 00 ff ff`) are trimmed from the wire because the receiving side
  # supplies them itself. That is what lets a stock zlib produce the stream.
  #
  # The `zstd` method uses the same flags and the same file boundaries, but its
  # payload is raw zstd output with nothing trimmed, and one zstd frame spans
  # the whole transfer, flushed at each boundary rather than reset.
  module Compressed
    # The flag byte that ends a file's stream.
    END_FLAG = 0x00_u8

    # A block reference, absolute or relative to the last one, with or without
    # a 16-bit run count of the blocks that follow it.
    TOKEN_LONG    = 0x20_u8
    TOKENRUN_LONG = 0x21_u8
    TOKEN_REL     = 0x80_u8
    TOKENRUN_REL  = 0xc0_u8

    # A frame of deflate output: the top bits say so, the low six are the
    # length's high bits.
    DEFLATED_DATA = 0x40_u8

    # Largest frame a flag byte pair can describe.
    MAX_DATA_COUNT = 16383

    # A run of block references covers at most this many blocks; rsync breaks
    # a longer run rather than overflow the 16-bit count.
    MAX_RUN = 65536

    # rsync's default level for both zlib methods.
    DEFAULT_LEVEL = 6

    # zstd's default level, `ZSTD_CLEVEL_DEFAULT`.
    ZSTD_DEFAULT_LEVEL = 3

    # The four bytes a sync flush leaves at the end of its output, which the
    # sender trims and the receiver supplies.
    SYNC_MARKER = Bytes[0_u8, 0x00, 0xff_u8, 0xff_u8]

    # Writes compressed payload as frames, none longer than one flag byte pair
    # can describe. Both methods share this framing; only the payload differs.
    def self.write_frame(wire : Wire, data : Bytes) : Nil
      offset = 0
      while offset < data.size
        count = Math.min(MAX_DATA_COUNT, data.size - offset)
        wire.write_byte(DEFLATED_DATA | ((count >> 8) & 0x3f).to_u8)
        wire.write_byte((count & 0xff).to_u8)
        wire.write_bytes(data[offset, count])
        offset += count
      end
    end
  end

  # What the sender drives: one file's token stream in whichever compressed
  # form the session settled on. The bookkeeping of runs and file boundaries is
  # rsync's and identical for both methods; only the literal payload differs.
  abstract class TokenSink
    abstract def literal(bytes : Bytes) : Nil
    abstract def token(index : Int32) : Nil
    abstract def end_file : Nil

    # Releases whatever the sink owns. A caller that owns the sink has to call
    # this on every path.
    abstract def close : Nil
  end

  # Writes one file's token stream in the compressed form, ported from
  # `send_deflated_token()` for `CPRES_ZLIBX`.
  #
  # The caller feeds literal data as it reads the file and names each matched
  # block as it goes; the encoder decides when a run of references ends and
  # when the pending literal data has to be flushed.
  class TokenWriter < TokenSink
    # rsync's marker for "literal data, no token yet", kept as the encoder's
    # own state rather than a value a caller passes.
    private DATA_ONLY = -2

    @stream : LibZ::ZStream
    @framed : Bytes
    @scratch : Bytes
    @carry : Bytes
    @carried : Int32
    @init_done : Bool
    @last_token : Int32
    @run_start : Int32
    @last_run_end : Int32
    @flush_pending : Bool

    def initialize(@wire : Wire, @level : Int32 = Compressed::DEFAULT_LEVEL)
      @stream = LibZ::ZStream.new
      @stream.zalloc = LibZ::AllocFunc.new { |_, items, size| GC.malloc(items * size) }
      @stream.zfree = LibZ::FreeFunc.new { |_, address| GC.free(address) }
      @framed = Bytes.new(Compressed::MAX_DATA_COUNT)
      @scratch = Bytes.new(Compressed::MAX_DATA_COUNT + Compressed::SYNC_MARKER.size)
      @carry = Bytes.new(Compressed::SYNC_MARKER.size)
      @carried = 0
      @init_done = false
      @last_token = -1
      @run_start = 0
      @last_run_end = 0
      @flush_pending = false
    end

    # Feeds a literal run. The bytes are compressed as they arrive, so a run
    # longer than memory never has to be held.
    def literal(bytes : Bytes) : Nil
      if @last_token == -1
        start_file(DATA_ONLY)
      elsif @last_token != DATA_ONLY
        emit_run
        @run_start = DATA_ONLY
      end

      @last_token = DATA_ONLY
      feed(bytes)
      @flush_pending = true
    end

    # Names block `index` of the file list's block set, zero-based.
    def token(index : Int32) : Nil
      raise ProtocolError.new("compressed token #{index} is negative") if index.negative?

      if @last_token == -1
        start_file(index)
      elsif @last_token == DATA_ONLY
        @run_start = index
      elsif index != @last_token + 1 || index >= @run_start + Compressed::MAX_RUN
        emit_run
        @run_start = index
      end

      @last_token = index
      flush if @flush_pending
    end

    # Closes the file: any pending run, the pending flush and the end flag.
    def end_file : Nil
      if @last_token == -1
        # A file with no data and no references: the end flag is the stream.
      elsif @last_token == DATA_ONLY
        @run_start = -1
      else
        emit_run
      end

      flush if @flush_pending
      @last_token = -1
      @flush_pending = false
      @wire.write_byte(Compressed::END_FLAG)
    end

    # Releases the compressor. A caller that owns the writer has to call this
    # on every path.
    def close : Nil
      return unless @init_done

      LibZ.deflateEnd(pointerof(@stream))
      @init_done = false
    end

    # Starts a file's stream: the first file initializes the compressor and
    # every later one resets it, so a file's stream never carries the last
    # one's dictionary.
    private def start_file(run_start : Int32) : Nil
      if @init_done
        check(LibZ.deflateReset(pointerof(@stream)))
      else
        check(LibZ.deflateInit2(pointerof(@stream), @level, LibZ::Z_DEFLATED,
          -LibZ::MAX_BITS, LibZ::DEF_MEM_LEVEL, 0, LibZ.zlibVersion,
          sizeof(LibZ::ZStream)))
        @init_done = true
      end

      @last_run_end = 0
      @run_start = run_start
      @flush_pending = false
      @carried = 0
    end

    # Writes the run of references that ended with the last token, the way
    # `send_deflated_token()` does: a relative or absolute start and, when the
    # run is longer than one block, its 16-bit count.
    private def emit_run : Nil
      relative = @run_start - @last_run_end
      count = @last_token - @run_start

      if relative >= 0 && relative <= 63
        @wire.write_byte((count.zero? ? Compressed::TOKEN_REL : Compressed::TOKENRUN_REL) +
                         relative.to_u8)
      else
        @wire.write_byte(count.zero? ? Compressed::TOKEN_LONG : Compressed::TOKENRUN_LONG)
        @wire.write_int(@run_start)
      end

      unless count.zero?
        @wire.write_byte(count.to_u8)
        @wire.write_byte((count >> 8).to_u8)
      end

      @last_run_end = @last_token
    end

    # Compresses one literal chunk, emitting every frame it produces. Data
    # frames go out whole: only a sync flush has anything to hold back.
    private def feed(bytes : Bytes) : Nil
      return if bytes.empty?

      @stream.next_in = bytes.to_unsafe
      @stream.avail_in = bytes.size.to_u64
      while @stream.avail_in > 0
        produced = deflate_step(@framed.to_unsafe, Compressed::MAX_DATA_COUNT,
          LibZ::Flush::NO_FLUSH)
        emit_frame(@framed[0, produced]) if produced > 0
      end
    end

    # Closes the current literal run with a sync flush and sends its output
    # without the four marker bytes the receiving side supplies. The last four
    # bytes of every flush round are held back as they are produced, so a
    # round that spans several frames still ends with exactly the marker left
    # over, and nothing else has to be buffered.
    private def flush : Nil
      loop do
        produced = deflate_step(@framed.to_unsafe, Compressed::MAX_DATA_COUNT,
          LibZ::Flush::SYNC_FLUSH)
        hold(@framed[0, produced])
        break if @stream.avail_out != 0
      end

      # What is held now is the marker itself.
      @carried = 0
      @flush_pending = false
    end

    # Emits flush output while keeping its last four bytes for the next round.
    private def hold(data : Bytes) : Nil
      return if data.empty?

      @carry[0, @carried].copy_to(@scratch[0, @carried])
      data.copy_to(@scratch[@carried, data.size])
      total = @scratch[0, @carried + data.size]
      if total.size <= Compressed::SYNC_MARKER.size
        total.copy_to(@carry[0, total.size])
        @carried = total.size
        return
      end

      marker = Compressed::SYNC_MARKER.size
      emit_frame(total[0, total.size - marker])
      total[total.size - marker, marker].copy_to(@carry)
      @carried = marker
    end

    private def deflate_step(target : Pointer(UInt8), space : Int32, flush : LibZ::Flush) : Int32
      @stream.next_out = target
      @stream.avail_out = space.to_u64
      check(LibZ.deflate(pointerof(@stream), flush))
      space - @stream.avail_out.to_i32
    end

    # Writes deflate output as frames, none longer than one flag byte pair can
    # describe.
    private def emit_frame(data : Bytes) : Nil
      Compressed.write_frame(@wire, data)
    end

    private def check(result : LibZ::Error) : Nil
      return if result.ok?
      raise Error.new("compressor failed: #{String.new(LibZ.zError(result))}")
    end
  end

  # The zstd compressor behind a `zstd` transfer, ported from
  # `send_zstd_token()`'s `ZSTD_compressStream2` loops.
  #
  # It lives for the whole transfer, not one file: rsync never resets its
  # `ZSTD_CCtx` between files (only the zlib path calls `deflateReset`), so one
  # frame stays open across every file and a fresh context would start a frame
  # the peer's decompressor is not expecting. Literal runs are fed with
  # `ZSTD_e_continue` and closed with `ZSTD_e_flush`, which is the signal that
  # lets the receiver finish the file; nothing is trimmed, unlike `zlibx`.
  class ZstdEncoder
    getter wire : Wire

    @cctx : LibZstd::CCtx
    @framed : Bytes
    @out : LibZstd::OutBuffer
    @in : LibZstd::InBuffer
    @closed : Bool

    def initialize(@wire : Wire, level : Int32 = Compressed::ZSTD_DEFAULT_LEVEL)
      @cctx = LibZstd.ZSTD_createCCtx
      raise Error.new("zstd compressor could not be created") if @cctx.null?

      @framed = Bytes.new(Compressed::MAX_DATA_COUNT)
      @out = LibZstd::OutBuffer.new
      @out.dst = @framed.to_unsafe
      @out.size = 0_u64
      @out.pos = 0_u64
      @in = LibZstd::InBuffer.new
      @in.src = Pointer(UInt8).null
      @in.size = 0_u64
      @in.pos = 0_u64
      check(LibZstd.ZSTD_CCtx_setParameter(@cctx, LibZstd::C_COMPRESSION_LEVEL, level))
      @closed = false
    end

    # Compresses one literal chunk, emitting every frame that fills up. Output
    # that does not fill a frame stays in the context for the next call, the
    # way rsync keeps its own output buffer between calls.
    def feed(bytes : Bytes) : Nil
      return if bytes.empty?

      @in.src = bytes.to_unsafe
      @in.size = bytes.size.to_u64
      @in.pos = 0_u64
      while @in.pos < @in.size
        fresh_output if @out.size.zero?
        check(LibZstd.ZSTD_compressStream2(@cctx, pointerof(@out), pointerof(@in),
          LibZstd::EndDirective::Continue))
        emit_full_frame
      end
    end

    # Ends the current literal run: flushes the context's state and sends
    # whatever it produced, then keeps going while the context still has output
    # owed to the peer.
    def flush : Nil
      loop do
        fresh_output if @out.size.zero?
        @in.src = Pointer(UInt8).null
        @in.size = 0_u64
        @in.pos = 0_u64
        rest = LibZstd.ZSTD_compressStream2(@cctx, pointerof(@out), pointerof(@in),
          LibZstd::EndDirective::Flush)
        check(rest)
        if @out.pos > 0
          Compressed.write_frame(@wire, @framed[0, @out.pos.to_i32])
          @out.size = 0_u64
        end
        break if rest.zero?

        @out.size = 0_u64
      end
    end

    def close : Nil
      return if @closed

      @closed = true
      LibZstd.ZSTD_freeCCtx(@cctx)
    end

    private def fresh_output : Nil
      @out.dst = @framed.to_unsafe
      @out.size = Compressed::MAX_DATA_COUNT.to_u64
      @out.pos = 0_u64
    end

    private def emit_full_frame : Nil
      return unless @out.pos == @out.size

      Compressed.write_frame(@wire, @framed[0, @out.pos.to_i32])
      @out.size = 0_u64
    end

    private def check(code : LibC::SizeT) : Nil
      return if LibZstd.ZSTD_isError(code).zero?
      raise Error.new("zstd compressor failed: #{String.new(LibZstd.ZSTD_getErrorName(code))}")
    end
  end

  # Writes one file's token stream in the zstd form, ported from
  # `send_zstd_token()`. The run and boundary bookkeeping is `TokenWriter`'s;
  # only what happens to the literal bytes differs.
  class ZstdTokenWriter < TokenSink
    private DATA_ONLY = -2

    @encoder : ZstdEncoder
    @last_token : Int32
    @run_start : Int32
    @last_run_end : Int32
    @flush_pending : Bool

    # The encoder is the session's, not this writer's: it spans every file of
    # the transfer, so closing the writer must not release it.
    def initialize(@encoder : ZstdEncoder)
      @last_token = -1
      @run_start = 0
      @last_run_end = 0
      @flush_pending = false
    end

    def literal(bytes : Bytes) : Nil
      if @last_token == -1
        start_file(DATA_ONLY)
      elsif @last_token != DATA_ONLY
        emit_run
        @run_start = DATA_ONLY
      end

      @last_token = DATA_ONLY
      @encoder.feed(bytes)
      @flush_pending = true
    end

    def token(index : Int32) : Nil
      raise ProtocolError.new("compressed token #{index} is negative") if index.negative?

      if @last_token == -1
        start_file(index)
      elsif @last_token == DATA_ONLY
        @run_start = index
      elsif index != @last_token + 1 || index >= @run_start + Compressed::MAX_RUN
        emit_run
        @run_start = index
      end

      @last_token = index
      flush_literals if @flush_pending
    end

    def end_file : Nil
      if @last_token == -1
        # A file with no data and no references: the end flag is the stream.
      elsif @last_token == DATA_ONLY
        @run_start = -1
      else
        emit_run
      end

      flush_literals if @flush_pending
      @last_token = -1
      @flush_pending = false
      wire.write_byte(Compressed::END_FLAG)
    end

    def close : Nil
      # The encoder belongs to the session.
    end

    private def start_file(run_start : Int32) : Nil
      @last_run_end = 0
      @run_start = run_start
      @flush_pending = false
    end

    private def emit_run : Nil
      relative = @run_start - @last_run_end
      count = @last_token - @run_start

      if relative >= 0 && relative <= 63
        wire.write_byte((count.zero? ? Compressed::TOKEN_REL : Compressed::TOKENRUN_REL) +
                        relative.to_u8)
      else
        wire.write_byte(count.zero? ? Compressed::TOKEN_LONG : Compressed::TOKENRUN_LONG)
        wire.write_int(@run_start)
      end

      unless count.zero?
        wire.write_byte(count.to_u8)
        wire.write_byte((count >> 8).to_u8)
      end

      @last_run_end = @last_token
    end

    private def flush_literals : Nil
      @encoder.flush
      @flush_pending = false
    end

    private def wire : Wire
      @encoder.wire
    end
  end

  # What one read of a token stream produced: literal data, a block reference,
  # or the end of the file.
  struct TokenItem
    enum Kind
      Literal
      Block
      End
    end

    getter kind : Kind
    getter bytes : Bytes
    getter index : Int32

    def initialize(@kind : Kind, @bytes : Bytes, @index : Int32)
    end

    def self.literal(bytes : Bytes) : TokenItem
      new(Kind::Literal, bytes, 0)
    end

    def self.block(index : Int32) : TokenItem
      new(Kind::Block, Bytes.empty, index)
    end

    def self.finished : TokenItem
      new(Kind::End, Bytes.empty, 0)
    end

    def literal? : Bool
      kind.literal?
    end

    def block? : Bool
      kind.block?
    end

    def end? : Bool
      kind.end?
    end
  end

  # The zstd decompressor behind a `zstd` transfer, ported from
  # `recv_zstd_token()`. Its output buffer is twice zstd's recommended stream
  # size, which is what tells rsync (and this port) whether a frame was fully
  # consumed by one call: input drained and output short of full.
  class ZstdDecoder
    # The decompressed bytes one `decode` call produced, from the start.
    getter output : Bytes

    @dctx : LibZstd::DCtx
    @in : LibZstd::InBuffer
    @out : LibZstd::OutBuffer
    @closed : Bool

    def initialize
      @dctx = LibZstd.ZSTD_createDCtx
      raise Error.new("zstd decompressor could not be created") if @dctx.null?

      @output = Bytes.new((LibZstd.ZSTD_DStreamOutSize * 2).to_i32)
      @in = LibZstd::InBuffer.new
      @in.src = Pointer(UInt8).null
      @in.size = 0_u64
      @in.pos = 0_u64
      @out = LibZstd::OutBuffer.new
      @out.dst = @output.to_unsafe
      @out.size = @output.size.to_u64
      @out.pos = 0_u64
      @closed = false
    end

    # Hands the decoder one frame of compressed payload.
    def start(frame : Bytes) : Nil
      @in.src = frame.to_unsafe
      @in.size = frame.size.to_u64
      @in.pos = 0_u64
    end

    # One decompression call, returning how many bytes it wrote to `output`.
    def decode : Int32
      @out.dst = @output.to_unsafe
      @out.size = @output.size.to_u64
      @out.pos = 0_u64
      code = LibZstd.ZSTD_decompressStream(@dctx, pointerof(@out), pointerof(@in))
      check(code)
      @out.pos.to_i32
    end

    # Whether the call drained its input without filling the output, which is
    # where rsync goes back to reading flag bytes.
    def drained?(produced : Int32) : Bool
      @in.pos == @in.size && produced < @output.size
    end

    def close : Nil
      return if @closed

      @closed = true
      LibZstd.ZSTD_freeDCtx(@dctx)
    end

    private def check(code : LibC::SizeT) : Nil
      return if LibZstd.ZSTD_isError(code).zero?
      raise ProtocolError.new("zstd decompressor failed: #{String.new(LibZstd.ZSTD_getErrorName(code))}")
    end
  end

  # Reads a token stream, plain or compressed, as one sequence of items. The
  # plain stream is `simple_recv_token()`; the compressed ones are
  # `recv_deflated_token()` for `CPRES_ZLIBX` and `recv_zstd_token()` for
  # `CPRES_ZSTD`, neither of which rebuilds a dictionary from matched data
  # because the sending side never feeds one.
  class TokenReader
    # How the stream is encoded.
    enum Encoding
      Plain
      Zlibx
      Zstd
    end

    # Where the decoder is in the compressed stream, mirroring rsync's
    # `recv_state`: a new file starts at init, plain flags at idle, a frame
    # being inflated, the point just after a frame whose sync flush has to be
    # completed, and a run of block references.
    private enum State
      Init
      Idle
      Inflating
      Inflated
      Running
    end

    # The most a single read returns, so one frame cannot make this side hold
    # more than a sender's chunk. It is rsync's `AVAIL_OUT_SIZE(CHUNK_SIZE)`:
    # 0.1% larger than the 32 KiB a sender feeds, plus 16.
    OUT_SIZE = 32800

    @stream : LibZ::ZStream
    @state : State
    @input : Bytes
    @output : Bytes
    @rx_token : Int32
    @rx_run : Int32
    @reset_done : Bool

    # The zstd side: a decompressor shared across files when a session supplies
    # it, and owned here when a spec builds its own.
    @zstd : ZstdDecoder?
    @owns_zstd : Bool

    def initialize(@wire : Wire, @encoding : Encoding = Encoding::Plain,
                   @zstd : ZstdDecoder? = nil)
      @stream = LibZ::ZStream.new
      @stream.zalloc = LibZ::AllocFunc.new { |_, items, size| GC.malloc(items * size) }
      @stream.zfree = LibZ::FreeFunc.new { |_, address| GC.free(address) }
      @state = State::Init
      @input = Bytes.new(Compressed::MAX_DATA_COUNT)
      @output = Bytes.new(OUT_SIZE)
      @rx_token = 0
      @rx_run = 0
      @reset_done = false
      @owns_zstd = @encoding.zstd? && @zstd.nil?
      @zstd = ZstdDecoder.new if @owns_zstd
    end

    # The reader for the method a session settled on.
    def self.build(session : Session, wire : Wire) : TokenReader
      case session.compression
      when .zstd?
        new(wire, Encoding::Zstd, session.zstd_decoder)
      when .zlibx?
        new(wire, Encoding::Zlibx)
      else
        new(wire, Encoding::Plain)
      end
    end

    # Releases the decompressor. A caller that owns the reader has to call
    # this on every path.
    def close : Nil
      if @owns_zstd
        @zstd.try(&.close)
      elsif @reset_done
        LibZ.inflateEnd(pointerof(@stream))
      end

      @reset_done = false
    end

    def read : TokenItem
      case @encoding
      when .plain? then read_plain
      when .zstd?  then read_zstd
      else              read_compressed
      end
    end

    private def read_plain : TokenItem
      token = @wire.read_int
      return TokenItem.finished if token.zero?

      if token > 0
        if token > Sender::MAX_LITERAL
          raise ProtocolError.new(
            "literal run of #{token} bytes, longer than the #{Sender::MAX_LITERAL} a sender writes")
        end

        return TokenItem.literal(@wire.read_bytes(token))
      end

      raise ProtocolError.new("token #{token} names no block") if token == Int32::MIN

      TokenItem.block(-token - 1)
    end

    private def read_compressed : TokenItem
      loop do
        case @state
        when .init?
          start_file
        when .idle?, .inflated?
          return read_flag
        when .inflating?
          produced = inflate_step
          if @stream.avail_out != 0
            @state = @stream.avail_in.zero? ? State::Inflated : State::Inflating
          end
          return TokenItem.literal(@output[0, produced]) if produced > 0
        when .running?
          return read_run
        end
      end
    end

    # One zstd flag: the same flag bytes as `zlibx`, but the payload is raw zstd
    # output and a frame boundary needs no completion step. The decompressor is
    # never reset between files: one frame spans the whole transfer, so only the
    # token run state starts over.
    private def read_zstd : TokenItem
      loop do
        case @state
        when .init?
          @state = State::Idle
          @rx_token = 0
          @rx_run = 0
        when .idle?
          flag = @wire.read_byte

          if (flag & 0xc0) == Compressed::DEFLATED_DATA
            length = ((flag & 0x3f).to_i32 << 8) + @wire.read_byte
            unless length <= Compressed::MAX_DATA_COUNT
              raise ProtocolError.new("zstd frame of #{length} bytes")
            end

            decoder.start(@wire.read_bytes(length))
            @state = State::Inflating
            next
          end

          if flag == Compressed::END_FLAG
            @state = State::Init
            return TokenItem.finished
          end

          return token_item(flag)
        when .inflating?
          produced = decoder.decode
          @state = State::Idle if decoder.drained?(produced)
          return TokenItem.literal(decoder.output[0, produced]) if produced > 0
        when .running?
          return read_run
        else
          raise ProtocolError.new("zstd reader in an unexpected state")
        end
      end
    end

    # The zstd stream's decompressor, which a transfer shares across files.
    private def decoder : ZstdDecoder
      @zstd || raise ProtocolError.new("zstd stream without a decompressor")
    end

    # One flag byte: a frame of deflate output, a block reference, or the end.
    # A flag that follows a frame first completes that frame's sync flush,
    # whose four marker bytes were trimmed from the wire.
    private def read_flag : TokenItem
      flag = @wire.read_byte

      if (flag & 0xc0) == Compressed::DEFLATED_DATA
        length = ((flag & 0x3f).to_i32 << 8) + @wire.read_byte
        unless length <= Compressed::MAX_DATA_COUNT
          raise ProtocolError.new("deflate frame of #{length} bytes")
        end

        frame = @wire.read_bytes(length)
        @stream.next_in = frame.to_unsafe
        @stream.avail_in = length.to_u64
        @state = State::Inflating
        produced = inflate_step
        @state = State::Inflated if @stream.avail_out != 0 && @stream.avail_in.zero?
        return TokenItem.literal(@output[0, produced]) if produced > 0

        return read_compressed
      end

      if @state.inflated?
        complete_sync_flush
        @state = State::Idle
      end

      if flag == Compressed::END_FLAG
        @state = State::Init
        return TokenItem.finished
      end

      token_item(flag)
    end

    # A block reference, absolute or relative, with or without a run count.
    private def token_item(flag : UInt8) : TokenItem
      if (flag & Compressed::TOKEN_REL) != 0
        increment = (flag & 0x3f).to_i32
        if @rx_token > Int32::MAX - increment
          raise ProtocolError.new("invalid token number in compressed stream")
        end

        @rx_token += increment
      else
        @rx_token = @wire.read_int
        if @rx_token.negative?
          raise ProtocolError.new("invalid token number in compressed stream")
        end
      end

      # A run announces itself in a different bit for each form: bit 6 of a
      # relative flag, bit 0 of an absolute one, which is the difference
      # between `TOKEN_LONG` and `TOKENRUN_LONG`.
      runs = (flag & Compressed::TOKEN_REL) != 0 ? (flag & 0x40) != 0 : (flag & 0x01) != 0
      if runs
        @rx_run = @wire.read_byte.to_i32
        @rx_run += (@wire.read_byte.to_i32 << 8)
        raise ProtocolError.new("invalid token run in compressed stream") if @rx_run <= 0

        @state = State::Running
      end

      TokenItem.block(@rx_token)
    end

    # The next reference of a run, which is always the one after the last.
    private def read_run : TokenItem
      if @rx_run <= 0 || @rx_token == Int32::MAX
        raise ProtocolError.new("invalid token run in compressed stream")
      end

      @rx_token += 1
      @rx_run -= 1
      @state = State::Idle if @rx_run.zero?
      TokenItem.block(@rx_token)
    end

    # Supplies the four marker bytes the sender trimmed, so the inflater is
    # back at a byte boundary before the next flag is read.
    private def complete_sync_flush : Nil
      @stream.next_in = Compressed::SYNC_MARKER.to_unsafe
      @stream.avail_in = Compressed::SYNC_MARKER.size.to_u64
      loop do
        produced = inflate_step
        unless produced.zero?
          raise ProtocolError.new("decompressor produced data after a sync flush")
        end

        break if @stream.avail_in.zero? && @stream.avail_out != 0
      end
    end

    # One inflate call into the output buffer, returning how much it produced.
    private def inflate_step : Int32
      @stream.next_out = @output.to_unsafe
      @stream.avail_out = @output.size.to_u64
      result = LibZ.inflate(pointerof(@stream), LibZ::Flush::NO_FLUSH)
      unless result.ok? || result.buf_error?
        raise ProtocolError.new("inflate failed: #{String.new(LibZ.zError(result))}")
      end

      @output.size - @stream.avail_out.to_i32
    end

    # Begins a file: the decompressor is created once and reset for every file
    # after it, the way `recv_deflated_token()` does.
    private def start_file : Nil
      if @reset_done
        check(LibZ.inflateReset(pointerof(@stream)))
      else
        check(LibZ.inflateInit2(pointerof(@stream), -LibZ::MAX_BITS,
          LibZ.zlibVersion, sizeof(LibZ::ZStream)))
        @reset_done = true
      end

      @state = State::Idle
      @rx_token = 0
      @rx_run = 0
    end

    private def check(result : LibZ::Error) : Nil
      return if result.ok?
      raise Error.new("decompressor failed: #{String.new(LibZ.zError(result))}")
    end
  end
end
