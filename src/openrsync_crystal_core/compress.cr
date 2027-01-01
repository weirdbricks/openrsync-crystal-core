require "compress/zlib"
require "lib_z"
require "zstd"
{% if flag?(:with_flint) %}
  require "flint"
{% end %}

# The stdlib's zlib binding leaves out the two calls this port needs to reuse
# one decompressor for every file of a transfer: `inflateReset` and the sync
# point query. They are declared here rather than replaced, so the rest of the
# stream state still comes from the stdlib's own binding.
lib LibZ
  fun inflateReset(stream : ZStream*) : Error
end

module OpenRsyncCrystalCore
  # The compression method one transfer settled on. `Zlibx`, `Zstd` and `Lz4`
  # are the methods this port writes; `Zlib` is the legacy deflate stream whose
  # matched data also feeds the compressor's dictionary, which this port
  # produces by flushing and discarding the insert's output the way rsync does
  # when it is built against a system zlib.
  enum Compression
    None
    Zlib
    Zlibx
    Lz4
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

  # The LZ4 calls the `lz4` method needs. Native acceleration is opt-in: the
  # default build never loads liblz4, so a peer's name list cannot make this
  # side `dlopen` a shared library and decompress its bytes in native code.
  # A build that wants it compiles with `-Dallow_native_dlopen`, which
  # restores the run-time probe of liblz4 the way rsync's own build-time check
  # does, so a host without the shared library still builds and still offers
  # the other methods. DP-3 narrows how that probe loads it: the versioned
  # soname from absolute trusted system paths only (`NativeLibrary`), never a
  # bare soname through the process's library search path. A build compiled
  # with `-Dwith_flint` uses Flint instead, a pure-Crystal LZ4 block codec
  # with no shared library underneath; that path is optional because a host
  # that does not ask for it must not need the shard installed.
  module Lz4
    extend self

    # One per writer or reader: Flint's encoder carries a reusable hash table,
    # so two transfers running at once must not share one. The liblz4 path has
    # no state and this delegates to the process-wide entry points.
    class Codec
      {% if flag?(:with_flint) %}
        def initialize
          @encoder = Flint::Block::Encoder.new
          @decoder = Flint::Block::Decoder.new
        end

        # The largest raw block `size` bytes of source can take.
        def compress_bound(size : Int32) : Int32
          Flint.raw_compress_bound(size)
        end

        # Compresses `source` into `target`, or nil when the output does not
        # fit. Flint bounds the write by the raw block bound, which the caller
        # sizes `target` for.
        def compress(source : Bytes, target : Bytes) : Int32?
          produced = @encoder.compress_into(source, target.to_unsafe, 0)
          produced <= target.size ? produced : nil
        end

        # Decompresses one raw block into `target`, refusing a frame that would
        # write past it or does not parse.
        def decompress(source : Bytes, target : Bytes) : Int32
          @decoder.decompress_into(source, target)
        rescue e : Flint::Error
          raise ProtocolError.new("an lz4 frame of #{source.size} bytes did not decompress: #{e.message}")
        end
      {% else %}
        def compress_bound(size : Int32) : Int32
          Lz4.compress_bound(size)
        end

        def compress(source : Bytes, target : Bytes) : Int32?
          Lz4.compress(source, target)
        end

        def decompress(source : Bytes, target : Bytes) : Int32
          Lz4.decompress(source, target)
        end
      {% end %}
    end

    {% if flag?(:with_flint) %}
      @@codec : Codec?

      def available? : Bool
        true
      end

      def compress_bound(size : Int32) : Int32
        Flint.raw_compress_bound(size)
      end

      def compress(source : Bytes, target : Bytes) : Int32?
        (@@codec ||= Codec.new).compress(source, target)
      end

      def decompress(source : Bytes, target : Bytes) : Int32
        (@@codec ||= Codec.new).decompress(source, target)
      end
    {% else %}
      # The shared library rsync's builds carry the method with: the
      # versioned soname only (DP-3), loaded from absolute trusted system
      # paths (`NativeLibrary`) and never through the process's library search
      # path, which a planted `liblz4.so.1` would ride on.
      SONAME = "liblz4.so.1"

      # `LZ4_compress_default` and `LZ4_decompress_safe` are both
      # `int f(const char *src, char *dst, int srcSize, int dstCapacity)`: the
      # bytes written, or a negative number for an error or for output that did
      # not fit. `LZ4_compressBound` is the largest output a source size needs.
      alias Compress = (UInt8*, UInt8*, Int32, Int32) -> Int32
      alias Decompress = (UInt8*, UInt8*, Int32, Int32) -> Int32
      alias Bound = (Int32) -> Int32

      @@compress : Compress?
      @@decompress : Decompress?
      @@bound : Bound?
      @@loaded : Bool = false
      @@resolved_path : String? = nil

      # Whether the library is here, loading it the first time it is asked for.
      # The negotiation only offers the method when it is.
      def available? : Bool
        load
        !@@compress.nil?
      end

      # The absolute trusted path the library was resolved from, once it has
      # been asked for, or nil when it is not here (or this build never looks).
      # The specs read it to say which candidate loaded.
      def resolved_path : String?
        load
        @@resolved_path
      end

      # The largest compressed output `size` bytes of source can take.
      def compress_bound(size : Int32) : Int32
        load
        bound = @@bound
        if bound.nil?
          raise Error.new("the lz4 method needs liblz4, which could not be loaded")
        end

        bound.call(size)
      end

      # Compresses `source` into `target`, or nil when the output does not fit.
      def compress(source : Bytes, target : Bytes) : Int32?
        load
        entry = @@compress
        if entry.nil?
          raise Error.new("the lz4 method needs liblz4, which could not be loaded")
        end

        produced = entry.call(source.to_unsafe, target.to_unsafe,
          source.size.to_i32, target.size.to_i32)
        produced.negative? ? nil : produced
      end

      # Decompresses one frame into `target`. A frame a peer wrote cannot be
      # trusted to expand into what it claims: `LZ4_decompress_safe` bounds the
      # write by `target` and reports a frame that wants more, which is then
      # refused rather than written past.
      def decompress(source : Bytes, target : Bytes) : Int32
        load
        entry = @@decompress
        if entry.nil?
          raise ProtocolError.new("the lz4 method needs liblz4, which could not be loaded")
        end

        produced = entry.call(source.to_unsafe, target.to_unsafe,
          source.size.to_i32, target.size.to_i32)
        if produced.negative?
          raise ProtocolError.new("an lz4 frame of #{source.size} bytes did not decompress")
        end

        produced
      end

      # Resolves the three entry points once. A library that is not there leaves
      # all three nil, and every caller reports that rather than guessing.
      private def load : Nil
        return if @@loaded

        @@loaded = true
        # The whole of the native-codecs gate: a build that does not define
        # `allow_native_dlopen` never looks for the library, so no peer input
        # can drive a `dlopen` of native code. `lib_lz4_absent` does the same
        # on a build that does ask, which is how the absent path is exercised
        # on a host that has it.
        {% if flag?(:lib_lz4_absent) || !flag?(:allow_native_dlopen) %}
          return
        {% end %}
        opened = NativeLibrary.open(SONAME)
        return if opened.nil?

        handle, path = opened
        null = Pointer(Void).null
        # DP-3's version check, as in `LibXxhash`: the entry must really live
        # in the versioned soname file the trusted path named. A candidate that
        # loads but carries the entries from somewhere else — or one whose
        # first entry is missing, which cannot be checked — is refused, and
        # every caller reports the library as not there.
        if address = LibC.dlsym(handle, "LZ4_compress_default")
          return unless NativeLibrary.carrier_file(address) == File.basename(path)
          @@compress = Compress.new(address, null)
        else
          return
        end
        if address = LibC.dlsym(handle, "LZ4_decompress_safe")
          @@decompress = Decompress.new(address, null)
        end
        if address = LibC.dlsym(handle, "LZ4_compressBound")
          @@bound = Bound.new(address, null)
        end
        @@resolved_path = path
      end
    {% end %}
  end

  # What a requested `--compress-level` means, ported from rsync's
  # `init_compression_level()`. The rules differ per method because each
  # library counts differently, and a level can turn compression off: for the
  # zlib methods rsync reads 0 as "compress at nothing", which it turns into a
  # plain transfer rather than a stream of stored blocks.
  module CompressionLevel
    # rsync's `CLVL_NOT_SPECIFIED`, the value an absent option carries through
    # its C code. A caller here passes nil for the same thing; the sentinel is
    # spelled out because `--compress-level=-1` is a level, not an absence.
    NOT_SPECIFIED = Int32::MIN

    # `Z_DEFAULT_COMPRESSION`, which the zlib methods read as "the default".
    ZLIB_DEFAULT_COMPRESSION = -1

    # `Z_BEST_SPEED` and `Z_BEST_COMPRESSION`: the range a zlib level is
    # clamped into, after the two special values above are taken out.
    ZLIB_MIN = 1
    ZLIB_MAX = 9

    # The level a transfer writes at, or nil when the request turns
    # compression off. Every level the library cannot take is clamped into its
    # range rather than refused, which is what rsync does with a number it did
    # not have to parse itself.
    def self.resolve(method : Compression, requested : Int32?) : Int32?
      case method
      when .zlibx?, .zlib?
        level = requested
        return Compressed::DEFAULT_LEVEL if level.nil? || level == NOT_SPECIFIED ||
                                            level == ZLIB_DEFAULT_COMPRESSION
        return if level.zero?

        level.clamp(ZLIB_MIN, ZLIB_MAX)
      when .zstd?
        level = requested
        return Compressed::ZSTD_DEFAULT_LEVEL if level.nil? || level == NOT_SPECIFIED ||
                                                 level.zero?

        level.clamp(Zstd.min_clevel, Zstd.max_clevel)
      when .lz4?
        # LZ4 has a single level, and rsync's `off_level` for it is "not
        # specified", so no number can turn the method off.
        0
      else
        return
      end
    end
  end

  # What the sender drives: one file's token stream in whichever compressed
  # form the session settled on.
  abstract class TokenSink
    abstract def literal(bytes : Bytes) : Nil
    abstract def token(index : Int32) : Nil

    # Names block `index`, with the bytes the sender matched there. Only a
    # codec whose dictionary keeps matched data needs them, which is why the
    # default drops them: the two sides agree on the block's position, but not
    # on where in the source the matching data happened to be.
    def token(index : Int32, matched : Bytes?) : Nil
      token(index)
    end

    # Whether this codec needs the bytes of a matched block, so a sender can
    # skip reading them for the methods that do not.
    def wants_matched_bytes? : Bool
      false
    end

    abstract def end_file : Nil

    # Releases whatever the sink owns. A caller that owns the sink has to call
    # this on every path.
    abstract def close : Nil
  end

  # The run and file-boundary bookkeeping every compressed stream shares,
  # ported from the prologue of rsync's `send_token()` arms in `token.c`.
  # The flags that name a run, the 16-bit run counts and the end-of-file marker
  # are the same bytes for every codec; what differs is what happens to a
  # literal run and, for the legacy `zlib` stream, what a matched block does to
  # the compressor's dictionary.
  #
  # The caller feeds literal data as it reads the file and names each matched
  # block as it goes; the writer decides when a run of references ends and when
  # the pending literal data has to be flushed.
  abstract class RunTokenWriter < TokenSink
    # rsync's marker for "literal data, no token yet", kept as the writer's
    # own state rather than a value a caller passes.
    private DATA_ONLY = -2

    @last_token : Int32
    @run_start : Int32
    @last_run_end : Int32
    @flush_pending : Bool

    def initialize
      @last_token = -1
      @run_start = 0
      @last_run_end = 0
      @flush_pending = false
    end

    # Feeds a literal run. The bytes go to the codec as they arrive, so a run
    # longer than memory never has to be held.
    def literal(bytes : Bytes) : Nil
      if @last_token == -1
        start_file(DATA_ONLY)
      elsif @last_token != DATA_ONLY
        emit_run
        @run_start = DATA_ONLY
      end

      @last_token = DATA_ONLY
      write_literals(bytes)
      @flush_pending = true
    end

    # Names block `index` of the file list's block set, zero-based.
    def token(index : Int32) : Nil
      token(index, nil)
    end

    # Names block `index` and hands the codec the bytes the sender matched
    # there, which the legacy `zlib` stream feeds into its dictionary.
    def token(index : Int32, matched : Bytes?) : Nil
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
      close_literal_run
      insert_matched(matched)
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

      close_literal_run
      @last_token = -1
      @flush_pending = false
      wire.write_byte(Compressed::END_FLAG)
    end

    # The codec has nothing of its own to release unless it says so.
    def close : Nil
    end

    # Hands one literal chunk to the codec.
    abstract def write_literals(bytes : Bytes) : Nil

    # Closes the current literal run, which is what tells the peer it can
    # finish the file.
    abstract def flush_literals : Nil

    # The stream the flags and runs are written to.
    abstract def wire : Wire

    # What the codec does with a matched block once the literal run before it
    # is closed. Only the legacy `zlib` stream has anything to do here.
    def insert_matched(matched : Bytes?) : Nil
    end

    # Starts a file's stream. A codec with state of its own resets it here.
    protected def start_file(run_start : Int32) : Nil
      @last_run_end = 0
      @run_start = run_start
      @flush_pending = false
    end

    # Writes the run of references that ended with the last token, the way
    # `send_token()` does: a relative or absolute start and, when the run is
    # longer than one block, its 16-bit count.
    protected def emit_run : Nil
      relative = @run_start - @last_run_end
      count = @last_token - @run_start

      if count.negative? || count >= Compressed::MAX_RUN
        raise ProtocolError.new("compressed token run of #{count + 1} blocks cannot be carried")
      end

      if relative >= 0 && relative <= 63
        wire.write_byte((count.zero? ? Compressed::TOKEN_REL : Compressed::TOKENRUN_REL) +
                        relative.to_u8)
      else
        wire.write_byte(count.zero? ? Compressed::TOKEN_LONG : Compressed::TOKENRUN_LONG)
        wire.write_int(@run_start)
      end

      unless count.zero?
        wire.write_byte((count & 0xff).to_u8)
        wire.write_byte((count >> 8).to_u8)
      end

      @last_run_end = @last_token
    end

    # Ends the literal run a token or the end of the file interrupted.
    private def close_literal_run : Nil
      return unless @flush_pending

      flush_literals
      @flush_pending = false
    end
  end

  # Writes one file's token stream in a deflate form, ported from
  # `send_deflated_token()` for `CPRES_ZLIBX` and `CPRES_ZLIB`.
  #
  # The two deflate methods differ in one thing: the legacy `zlib` stream also
  # feeds every matched block into the compressor's dictionary, so a later
  # literal can be compressed against data the peer already has. rsync does
  # that with its bundled zlib's `Z_INSERT_ONLY` mode; built against a system
  # zlib it flushes and throws the output away, which leaves the same
  # dictionary, because the receiving side rebuilds the history from the basis
  # instead of from the wire. This port does the latter, so it needs no
  # modified zlib.
  #
  # The `zlibx` method is what stock rsync negotiates by default: matched data
  # is not fed into the dictionary, so every literal run is closed with a sync
  # flush whose four marker bytes (`00 00 ff ff`) are trimmed from the wire
  # because the receiving side supplies them itself.
  class TokenWriter < RunTokenWriter
    # The largest piece of a matched block fed to the dictionary at once, which
    # is the 16-bit limit of a deflate stored block that rsync's insert loop
    # honours.
    INSERT_CHUNK = 0xffff

    @stream : LibZ::ZStream
    @framed : Bytes
    @scratch : Bytes
    @carry : Bytes
    @carried : Int32
    @init_done : Bool

    # *legacy* asks for the legacy `zlib` stream, whose matched blocks also
    # enter the compressor's dictionary. *protocol* picks which of rsync's two
    # dictionary updates to imitate, since the versions below 31 keep an
    # upstream bug that repeats the first chunk of a long token.
    def initialize(@wire : Wire, @level : Int32 = Compressed::DEFAULT_LEVEL,
                   @protocol : Int32 = 31, @legacy : Bool = false)
      super()
      @stream = LibZ::ZStream.new
      @stream.zalloc = LibZ::AllocFunc.new { |_, items, size| GC.malloc(items * size) }
      @stream.zfree = LibZ::FreeFunc.new { |_, address| GC.free(address) }
      @framed = Bytes.new(Compressed::MAX_DATA_COUNT)
      @scratch = Bytes.new(Compressed::MAX_DATA_COUNT + Compressed::SYNC_MARKER.size)
      @carry = Bytes.new(Compressed::SYNC_MARKER.size)
      @carried = 0
      @init_done = false
    end

    # The stream the flags and runs go to.
    def wire : Wire
      @wire
    end

    # Whether this writer needs the bytes of a matched block.
    def wants_matched_bytes? : Bool
      @legacy
    end

    # Feeds one matched block into the compressor's dictionary, which is what
    # makes this the legacy `zlib` stream rather than `zlibx`. The output is
    # thrown away: the peer rebuilds the same history from its own copy, so
    # nothing about it travels. The `Z_SYNC_FLUSH` is only how a stock zlib is
    # asked to add the bytes; rsync's bundled zlib does it with `Z_INSERT_ONLY`.
    def insert_matched(matched : Bytes?) : Nil
      return unless @legacy

      bytes = matched
      return if bytes.nil? || bytes.empty?

      remaining = bytes.size
      start = 0
      while remaining > 0
        chunk = Math.min(INSERT_CHUNK, remaining)
        @stream.next_in = bytes.to_unsafe + start
        @stream.avail_in = chunk.to_u64
        loop do
          deflate_step(@framed.to_unsafe, Compressed::MAX_DATA_COUNT, LibZ::Flush::SYNC_FLUSH)
          break if @stream.avail_in.zero? && @stream.avail_out != 0
        end

        remaining -= chunk
        # Below protocol 31 upstream never advances through a long token, so
        # the same first chunk is added to the dictionary again and again; the
        # receiver repeats the bug in its own history, which is why it has to
        # be repeated here or the two dictionaries diverge.
        start = @protocol >= 31 ? bytes.size - remaining : 0
      end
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
    protected def start_file(run_start : Int32) : Nil
      if @init_done
        check(LibZ.deflateReset(pointerof(@stream)))
      else
        check(LibZ.deflateInit2(pointerof(@stream), @level, LibZ::Z_DEFLATED,
          -LibZ::MAX_BITS, LibZ::DEF_MEM_LEVEL, 0, LibZ.zlibVersion,
          sizeof(LibZ::ZStream)))
        @init_done = true
      end

      @carried = 0
      super
    end

    # Compresses one literal chunk, emitting every frame it produces. Data
    # frames go out whole: only a sync flush has anything to hold back.
    def write_literals(bytes : Bytes) : Nil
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
    def flush_literals : Nil
      loop do
        produced = deflate_step(@framed.to_unsafe, Compressed::MAX_DATA_COUNT,
          LibZ::Flush::SYNC_FLUSH)
        hold(@framed[0, produced])
        break if @stream.avail_out != 0
      end

      # What is held now is the marker itself.
      @carried = 0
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

  # The zstd compressor behind a `zstd` transfer.
  #
  # It lives for the whole transfer, not one file: one `::Zstd::StreamingEncoder`
  # frame stays open across every file (feed with `Continue`, flush per file,
  # never `finish` -- rsync never sends `ZSTD_e_end`, so no final block or
  # checksum ever travels). Compressed output is framed in chunks of at most
  # `Compressed::MAX_DATA_COUNT` bytes; a partial frame stays buffered in
  # `@framed` across `feed` calls until it fills or `flush` emits it.
  class ZstdEncoder
    getter wire : Wire

    # The number of zstd compression workers this encoder was built with.
    getter workers : Int32

    @encoder : ::Zstd::StreamingEncoder
    @framed : Bytes
    @framed_pos : Int32
    @closed : Bool

    def initialize(@wire : Wire, level : Int32 = Compressed::ZSTD_DEFAULT_LEVEL,
                   @workers : Int32 = 1)
      @encoder = self.class.make_encoder(level, @workers)
      @framed = Bytes.new(Compressed::MAX_DATA_COUNT)
      @framed_pos = 0
      @closed = false
    end

    def self.make_encoder(level : Int32, workers : Int32 = 1) : ::Zstd::StreamingEncoder
      if workers < 1
        raise Error.new("zstd compressor failed: invalid worker count #{workers}: must be >= 1")
      end

      ::Zstd::StreamingEncoder.new(level: level, checksum: false, workers: workers)
    rescue ex : ::Zstd::Error | ArgumentError
      raise Error.new("zstd compressor failed: #{ex.message}")
    end

    # Compresses one literal chunk, emitting every frame that fills up. Output
    # that does not fill a frame stays buffered for the next call, the way
    # rsync keeps its own output buffer between calls.
    def feed(bytes : Bytes) : Nil
      return if bytes.empty?
      raise Error.new("zstd compressor is closed") if @closed

      rest = bytes
      until rest.empty?
        begin
          result = @encoder.feed(rest, @framed[@framed_pos, @framed.size - @framed_pos])
        rescue ex : ::Zstd::Error | ArgumentError
          raise Error.new("zstd compressor failed: #{ex.message}")
        end
        @framed_pos += result.output_written
        rest = rest[result.input_consumed, rest.size - result.input_consumed] if result.input_consumed > 0
        emit_full_frame
        if result.input_consumed.zero? && result.output_written.zero? && !rest.empty?
          raise Error.new("zstd compressor stalled")
        end
        break if result.need_more_input?
      end
      nil
    end

    # Ends the current literal run: flushes the encoder (a non-final block,
    # never a final one) and sends whatever it produced, looping until the
    # flush is fully drained (`flush_complete?`).
    def flush : Nil
      raise Error.new("zstd compressor is closed") if @closed

      loop do
        begin
          result = @encoder.flush(@framed[@framed_pos, @framed.size - @framed_pos])
        rescue ex : ::Zstd::Error | ArgumentError
          raise Error.new("zstd compressor failed: #{ex.message}")
        end
        @framed_pos += result.output_written
        emit_full_frame
        break if result.flush_complete?
        raise Error.new("zstd compressor stalled") if result.output_written.zero? && @framed_pos.zero?
      end
      if @framed_pos > 0
        Compressed.write_frame(@wire, @framed[0, @framed_pos])
        @framed_pos = 0
      end
      nil
    end

    # Drops the encoder without finalizing it: no final block, no checksum,
    # and any buffered input or undrained output is discarded (`abandon`).
    # Idempotent.
    def close : Nil
      return if @closed

      @closed = true
      begin
        @encoder.abandon
      rescue ::Zstd::Error
        nil
      end
      nil
    end

    private def emit_full_frame : Nil
      return unless @framed_pos == @framed.size

      Compressed.write_frame(@wire, @framed)
      @framed_pos = 0
    end
  end

  # Writes one file's token stream in the zstd form, ported from
  # `send_zstd_token()`. The run and boundary bookkeeping is `RunTokenWriter`'s;
  # only what happens to the literal bytes differs.
  class ZstdTokenWriter < RunTokenWriter
    # The encoder is the session's, not this writer's: it spans every file of
    # the transfer, so closing the writer must not release it.
    def initialize(@encoder : ZstdEncoder)
      super()
    end

    def write_literals(bytes : Bytes) : Nil
      @encoder.feed(bytes)
    end

    def flush_literals : Nil
      @encoder.flush
    end

    def wire : Wire
      @encoder.wire
    end

    def close : Nil
      # The encoder belongs to the session.
    end
  end

  # Writes one file's token stream in the lz4 form, ported from
  # `send_compressed_token()`. Nothing is kept between literals: every frame is
  # an independent LZ4 block, so the method needs no flush and no state beyond
  # the flag that ends each file.
  class Lz4TokenWriter < RunTokenWriter
    def initialize(@wire : Wire)
      super()
      @codec = Lz4::Codec.new
      @framed = Bytes.new(Math.max(@codec.compress_bound(Compressed::MAX_DATA_COUNT),
        Compressed::MAX_DATA_COUNT + 2))
    end

    # Compresses one literal chunk into as many frames as it takes. A frame
    # carries at most `MAX_DATA_COUNT` compressed bytes, so a chunk whose
    # compressed form is larger -- which only incompressible data manages -- is
    # halved until it fits, the way rsync retries it.
    def write_literals(bytes : Bytes) : Nil
      offset = 0
      while offset < bytes.size
        chunk = bytes[offset, Math.min(Compressed::MAX_DATA_COUNT, bytes.size - offset)]
        loop do
          produced = @codec.compress(chunk, @framed)
          if produced && produced <= Compressed::MAX_DATA_COUNT
            Compressed.write_frame(@wire, @framed[0, produced])
            offset += chunk.size
            break
          end

          raise Error.new("lz4 could not fit a one-byte frame") if chunk.size == 1

          chunk = chunk[0, chunk.size // 2]
        end
      end
    end

    # Each frame stands on its own, so there is nothing to flush.
    def flush_literals : Nil
    end

    def wire : Wire
      @wire
    end
  end

  # What one read of a token stream produced: literal data, a block reference,
  # or the end of the file. A literal's bytes are a view of the reader's own
  # buffer, so they are good until the next read.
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
  #
  # One `::Zstd::StreamingDecoder` is shared across every file of a transfer:
  # the sender's frame stays open, so `start` only hands over the next wire
  # frame's payload and the decoder's state carries on. `decode` makes exactly
  # one decompression call into `@output`; callers drain pending output by
  # calling it again (with no input left, it offers empty input).
  class ZstdDecoder
    # The decompressed bytes one `decode` call produced, from the start.
    getter output : Bytes

    @decoder : ::Zstd::StreamingDecoder
    @input : Bytes
    @input_pos : Int32
    @closed : Bool

    def initialize
      @decoder = ::Zstd::StreamingDecoder.new(verify_checksum: true)
      @output = Bytes.new(Zstd.dstream_out_size * 2)
      @input = Bytes.empty
      @input_pos = 0
      @closed = false
    end

    # Hands the decoder one wire frame's compressed payload. The frame's
    # position resets; the decoder itself does not.
    def start(frame : Bytes) : Nil
      @input = frame
      @input_pos = 0
      nil
    end

    # One decompression call, returning how many bytes it wrote to `output`.
    # Input the decoder did not take stays buffered here for the next call,
    # and pending output drains across repeated calls with empty input.
    def decode : Int32
      raise ProtocolError.new("zstd decompressor is closed") if @closed

      begin
        result = if @input_pos < @input.size
                   @decoder.feed(@input[@input_pos, @input.size - @input_pos], @output)
                 else
                   @decoder.next_output(@output)
                 end
      rescue ex : ::Zstd::Error | ArgumentError
        raise ProtocolError.new("zstd decompressor failed: #{ex.message}")
      end
      @input_pos += result.input_consumed
      result.output_produced
    end

    # Whether the call drained its input without filling the output (and no
    # decoded output remains pending), which is where rsync goes back to
    # reading flag bytes.
    def drained?(produced : Int32) : Bool
      @input_pos == @input.size && produced < @output.size &&
        @decoder.pending_output_size.zero?
    end

    # Releases the decoder. Idempotent; an open frame is simply dropped, so
    # a caller that has not drained it through `decode` loses the tail --
    # exactly what freeing the old context did.
    def close : Nil
      return if @closed

      @closed = true
      nil
    end
  end

  # Reads a token stream, plain or compressed, as one sequence of items. The
  # plain stream is `simple_recv_token()`; the compressed ones are
  # `recv_deflated_token()` for `CPRES_ZLIBX` and `recv_zstd_token()` for
  # `CPRES_ZSTD`, neither of which rebuilds a dictionary from matched data
  # because the sending side never feeds one.
  class TokenReader
    # How the stream is encoded. `Zlib` is the legacy deflate stream, whose
    # dictionary the receiving side rebuilds from the blocks it copies out of
    # its basis rather than from anything on the wire.
    enum Encoding
      Plain
      Zlib
      Zlibx
      Lz4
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
    @output : Bytes?
    @rx_token : Int32
    @rx_run : Int32
    @reset_done : Bool

    # The zstd side: a decompressor shared across files when a session supplies
    # it, and owned here when a spec builds its own.
    @zstd : ZstdDecoder?
    @owns_zstd : Bool
    @lz4 : Lz4::Codec?

    # The version both sides settled on, which the legacy stream needs: below
    # protocol 31 the sender repeats the first chunk of a long token in its
    # dictionary, and the history here has to repeat it too.
    @protocol : Int32

    def initialize(@wire : Wire, @encoding : Encoding = Encoding::Plain,
                   @zstd : ZstdDecoder? = nil, @protocol : Int32 = 31)
      @stream = LibZ::ZStream.new
      @stream.zalloc = LibZ::AllocFunc.new { |_, items, size| GC.malloc(items * size) }
      @stream.zfree = LibZ::FreeFunc.new { |_, address| GC.free(address) }
      @state = State::Init
      @output = nil
      @rx_token = 0
      @rx_run = 0
      @reset_done = false
      @owns_zstd = @encoding.zstd? && @zstd.nil?
      @zstd = ZstdDecoder.new if @owns_zstd
      @lz4 = nil
    end

    private def output_buffer : Bytes
      @output ||= Bytes.new(OUT_SIZE)
    end

    # The reader for the method a session settled on.
    def self.build(session : Session, wire : Wire) : TokenReader
      case session.compression
      when .zlib?
        new(wire, Encoding::Zlib, protocol: session.protocol)
      when .zlibx?
        new(wire, Encoding::Zlibx, protocol: session.protocol)
      when .lz4?
        new(wire, Encoding::Lz4, protocol: session.protocol)
      when .zstd?
        new(wire, Encoding::Zstd, session.zstd_decoder, session.protocol)
      else
        new(wire, Encoding::Plain, protocol: session.protocol)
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
      when .lz4?   then read_lz4
      else              read_compressed
      end
    end

    # Whether a block token has to be seen to keep reading: the legacy `zlib`
    # stream only.
    def rebuilds_history? : Bool
      @encoding.zlib?
    end

    # Rebuilds the decompressor's history from a block the file took out of its
    # basis, which is what the legacy `zlib` stream needs: the sender
    # compressed that data into its dictionary without ever sending it, so the
    # only side that can supply it is this one, from the copy it is about to
    # write out of. The bytes go in as a stored block whose five-byte header
    # never travels either.
    #
    # The other methods have nothing to do here: `zlibx` never feeds matched
    # data to the compressor, and the zstd and lz4 streams keep no dictionary
    # across a file.
    def see_token(data : Bytes) : Nil
      return unless @encoding.zlib?
      return if data.empty?

      header = Bytes.new(5)
      remaining = data.size
      start = 0
      chunk = 0
      loop do
        if @stream.avail_in.zero? && remaining > 0
          if chunk.zero?
            chunk = Math.min(TokenWriter::INSERT_CHUNK, remaining)
            header[0] = 0_u8
            header[1] = (chunk & 0xff).to_u8
            header[2] = (chunk >> 8).to_u8
            header[3] = (~chunk & 0xff).to_u8
            header[4] = (~(chunk >> 8) & 0xff).to_u8
            @stream.next_in = header.to_unsafe
            @stream.avail_in = header.size.to_u64
          else
            @stream.next_in = data.to_unsafe + start
            @stream.avail_in = chunk.to_u64
            # Below protocol 31 upstream never advances through a long token,
            # so the same first chunk is added again and again; the sender
            # repeats the bug in its own dictionary, which is why it has to be
            # repeated here.
            start += chunk if @protocol >= 31
            remaining -= chunk
            chunk = 0
          end
        end

        @stream.next_out = output_buffer.to_unsafe
        @stream.avail_out = output_buffer.size.to_u64
        allow_buf_error(LibZ.inflate(pointerof(@stream), LibZ::Flush::SYNC_FLUSH))
        break if remaining.zero? && @stream.avail_out != 0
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

        # The literal is copied into the reader's own buffer rather than
        # taken as a view of the frame payload, so the payload can be
        # recycled as soon as it drains.
        literal = output_buffer[0, token]
        @wire.read_bytes_into(literal)
        return TokenItem.literal(literal)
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
          return TokenItem.literal(output_buffer[0, produced]) if produced > 0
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

    # One lz4 flag: the same flag bytes as `zlibx`, but each frame is an
    # independent LZ4 block, so there is no flush to complete and no state to
    # keep between files beyond the token run.
    private def read_lz4 : TokenItem
      codec = lz4_codec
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
              raise ProtocolError.new("lz4 frame of #{length} bytes")
            end

            produced = codec.decompress(@wire.read_bytes(length), output_buffer)
            return TokenItem.literal(output_buffer[0, produced]) if produced > 0

            next
          end

          if flag == Compressed::END_FLAG
            @state = State::Init
            return TokenItem.finished
          end

          return token_item(flag)
        when .running?
          return read_run
        else
          raise ProtocolError.new("lz4 reader in an unexpected state")
        end
      end
    end

    # The lz4 block decoder, created once for this reader.
    private def lz4_codec : Lz4::Codec
      @lz4 ||= Lz4::Codec.new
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
        return TokenItem.literal(output_buffer[0, produced]) if produced > 0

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

    # A dictionary update that makes no progress reports `Z_BUF_ERROR`, which
    # is not a failure here: it is what a call with nothing to add and nothing
    # to emit returns.
    private def allow_buf_error(result : LibZ::Error) : Nil
      return if result.ok? || result.buf_error?

      raise ProtocolError.new("inflate failed: #{String.new(LibZ.zError(result))}")
    end

    # One inflate call into the output buffer, returning how much it produced.
    private def inflate_step : Int32
      @stream.next_out = output_buffer.to_unsafe
      @stream.avail_out = output_buffer.size.to_u64
      result = LibZ.inflate(pointerof(@stream), LibZ::Flush::NO_FLUSH)
      unless result.ok? || result.buf_error?
        raise ProtocolError.new("inflate failed: #{String.new(LibZ.zError(result))}")
      end

      output_buffer.size - @stream.avail_out.to_i32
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
