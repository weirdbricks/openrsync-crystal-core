module OpenRsyncCrystalCore
  # The libzstd calls the `zstd` method needs, resolved when the library is
  # first asked for.
  #
  # rsync links libzstd into its binary; this port probes the shared library at
  # run time instead, so a host without it still builds and still speaks every
  # other compression method. The soname rsync's own builds link against is
  # looked up first, which also covers a host that installed only the runtime
  # package and has no development symlink.
  module Zstd
    extend self

    # The shared libraries the zstd method can be loaded from, most specific
    # first, in the order a host is likely to carry them.
    LIBRARIES = ["libzstd.so.1", "libzstd.so"]

    # `ZSTD_c_compressionLevel`, from zstd.h's `ZSTD_cParameter`.
    C_COMPRESSION_LEVEL = 100

    # The range zstd reports for its own levels, kept as the fallback here so
    # a level still resolves on a host where only the range query is missing.
    DEFAULT_MIN_LEVEL = -131_072
    DEFAULT_MAX_LEVEL =       22

    struct InBuffer
      property src : UInt8*
      property size : LibC::SizeT
      property pos : LibC::SizeT

      def initialize(@src : UInt8* = Pointer(UInt8).null,
                     @size : LibC::SizeT = 0_u64, @pos : LibC::SizeT = 0_u64)
      end
    end

    struct OutBuffer
      property dst : UInt8*
      property size : LibC::SizeT
      property pos : LibC::SizeT

      def initialize(@dst : UInt8* = Pointer(UInt8).null,
                     @size : LibC::SizeT = 0_u64, @pos : LibC::SizeT = 0_u64)
      end
    end

    enum EndDirective
      Continue = 0
      Flush    = 1
      End      = 2
    end

    alias CreateContext = () -> Pointer(Void)
    alias FreeContext = (Pointer(Void)) -> LibC::SizeT
    alias SetParameter = (Pointer(Void), Int32, Int32) -> LibC::SizeT
    alias CompressStream = (Pointer(Void), OutBuffer*, InBuffer*, Int32) -> LibC::SizeT
    alias DecompressStream = (Pointer(Void), OutBuffer*, InBuffer*) -> LibC::SizeT
    alias DStreamOutSize = () -> LibC::SizeT
    alias CompressionLevel = () -> Int32
    alias IsError = (LibC::SizeT) -> UInt32
    alias ErrorName = (LibC::SizeT) -> LibC::Char*

    @@create_cctx : CreateContext?
    @@free_cctx : FreeContext?
    @@create_dctx : CreateContext?
    @@free_dctx : FreeContext?
    @@set_parameter : SetParameter?
    @@compress_stream : CompressStream?
    @@decompress_stream : DecompressStream?
    @@dstream_out_size : DStreamOutSize?
    @@min_clevel : CompressionLevel?
    @@max_clevel : CompressionLevel?
    @@is_error : IsError?
    @@error_name : ErrorName?
    @@loaded : Bool = false

    # Whether the streaming calls are here, loading the library the first time
    # it is asked for. The negotiation only offers the method when it is.
    def available? : Bool
      load
      !@@create_cctx.nil? && !@@free_cctx.nil? && !@@create_dctx.nil? &&
        !@@free_dctx.nil? && !@@set_parameter.nil? && !@@compress_stream.nil? &&
        !@@decompress_stream.nil? && !@@dstream_out_size.nil? &&
        !@@is_error.nil? && !@@error_name.nil?
    end

    def create_cctx : Pointer(Void)
      entry = @@create_cctx
      raise Error.new("the zstd method needs libzstd, which could not be loaded") if entry.nil?

      entry.call
    end

    def free_cctx(cctx : Pointer(Void)) : Nil
      entry = @@free_cctx
      raise Error.new("the zstd method needs libzstd, which could not be loaded") if entry.nil?

      entry.call(cctx)
      nil
    end

    def create_dctx : Pointer(Void)
      entry = @@create_dctx
      raise Error.new("the zstd method needs libzstd, which could not be loaded") if entry.nil?

      entry.call
    end

    def free_dctx(dctx : Pointer(Void)) : Nil
      entry = @@free_dctx
      raise Error.new("the zstd method needs libzstd, which could not be loaded") if entry.nil?

      entry.call(dctx)
      nil
    end

    def set_parameter(cctx : Pointer(Void), param : Int32, value : Int32) : LibC::SizeT
      entry = @@set_parameter
      raise Error.new("the zstd method needs libzstd, which could not be loaded") if entry.nil?

      entry.call(cctx, param, value)
    end

    def compress_stream2(cctx : Pointer(Void), output : OutBuffer*,
                         input : InBuffer*, directive : EndDirective) : LibC::SizeT
      entry = @@compress_stream
      raise Error.new("the zstd method needs libzstd, which could not be loaded") if entry.nil?

      entry.call(cctx, output, input, directive.value)
    end

    def decompress_stream(dctx : Pointer(Void), output : OutBuffer*,
                          input : InBuffer*) : LibC::SizeT
      entry = @@decompress_stream
      raise Error.new("the zstd method needs libzstd, which could not be loaded") if entry.nil?

      entry.call(dctx, output, input)
    end

    def dstream_out_size : LibC::SizeT
      entry = @@dstream_out_size
      raise Error.new("the zstd method needs libzstd, which could not be loaded") if entry.nil?

      entry.call
    end

    # The lowest level the library accepts, or zstd's own lowest when the
    # running library does not expose the query.
    def min_clevel : Int32
      load
      entry = @@min_clevel
      entry ? entry.call : DEFAULT_MIN_LEVEL
    end

    # The highest level the library accepts, or zstd's own highest when the
    # running library does not expose the query.
    def max_clevel : Int32
      load
      entry = @@max_clevel
      entry ? entry.call : DEFAULT_MAX_LEVEL
    end

    def error?(code : LibC::SizeT) : Bool
      entry = @@is_error
      raise Error.new("the zstd method needs libzstd, which could not be loaded") if entry.nil?

      !entry.call(code).zero?
    end

    def error_name(code : LibC::SizeT) : String
      entry = @@error_name
      raise Error.new("the zstd method needs libzstd, which could not be loaded") if entry.nil?

      String.new(entry.call(code))
    end

    # Resolves the streaming entry points once. A library that is not there
    # leaves them nil, and every caller reports that rather than guessing.
    private def load : Nil
      return if @@loaded

      @@loaded = true
      # A build that defines `lib_zstd_absent` never looks for the library,
      # which is how the optional path is exercised on a host that has it.
      {% if flag?(:lib_zstd_absent) %}
        return
      {% end %}
      handle = Pointer(Void).null
      LIBRARIES.each do |library|
        handle = LibC.dlopen(library, LibC::RTLD_NOW)
        break unless handle.null?
      end
      return if handle.null?

      null = Pointer(Void).null
      if address = LibC.dlsym(handle, "ZSTD_createCCtx")
        @@create_cctx = CreateContext.new(address, null)
      end
      if address = LibC.dlsym(handle, "ZSTD_freeCCtx")
        @@free_cctx = FreeContext.new(address, null)
      end
      if address = LibC.dlsym(handle, "ZSTD_createDCtx")
        @@create_dctx = CreateContext.new(address, null)
      end
      if address = LibC.dlsym(handle, "ZSTD_freeDCtx")
        @@free_dctx = FreeContext.new(address, null)
      end
      if address = LibC.dlsym(handle, "ZSTD_CCtx_setParameter")
        @@set_parameter = SetParameter.new(address, null)
      end
      if address = LibC.dlsym(handle, "ZSTD_compressStream2")
        @@compress_stream = CompressStream.new(address, null)
      end
      if address = LibC.dlsym(handle, "ZSTD_decompressStream")
        @@decompress_stream = DecompressStream.new(address, null)
      end
      if address = LibC.dlsym(handle, "ZSTD_DStreamOutSize")
        @@dstream_out_size = DStreamOutSize.new(address, null)
      end
      if address = LibC.dlsym(handle, "ZSTD_minCLevel")
        @@min_clevel = CompressionLevel.new(address, null)
      end
      if address = LibC.dlsym(handle, "ZSTD_maxCLevel")
        @@max_clevel = CompressionLevel.new(address, null)
      end
      if address = LibC.dlsym(handle, "ZSTD_isError")
        @@is_error = IsError.new(address, null)
      end
      if address = LibC.dlsym(handle, "ZSTD_getErrorName")
        @@error_name = ErrorName.new(address, null)
      end
    end
  end
end
