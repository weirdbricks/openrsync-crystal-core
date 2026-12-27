require "zstd"

module OpenRsyncCrystalCore
  # The `zstd` method's codec, backed by the pure-Crystal `zstd` shard
  # (RFC 8878 frames, no C bindings and no runtime `libzstd` probe).
  #
  # This module keeps the small surface the rest of this port (and its
  # specs) negotiate with: whether the method is available, its level
  # range, and zstd's recommended stream sizes. The streaming work
  # itself lives in `ZstdEncoder`/`ZstdDecoder` (compress.cr), which
  # drive `::Zstd::StreamingEncoder`/`::Zstd::StreamingDecoder`
  # directly, one open frame per transfer -- feed, flush per file,
  # never a final block or checksum, exactly as rsync's `zstd` method
  # writes it.
  module Zstd
    extend self

    # Whether the `zstd` method can be written. Always true: the
    # pure-Crystal implementation has no shared library to load, so
    # there is no "libzstd not found" failure mode left to probe.
    def available? : Bool
      ::Zstd.available?
    end

    # The lowest compression level the encoder accepts.
    def min_clevel : Int32
      ::Zstd.min_level
    end

    # The highest compression level the encoder accepts.
    def max_clevel : Int32
      ::Zstd.max_level
    end

    # `ZSTD_DStreamOutSize()`: the recommended output buffer size for
    # one decompression call. `ZstdDecoder` doubles it, as rsync does.
    def dstream_out_size : Int32
      ::Zstd::LibZstd.dstream_out_size
    end
  end
end
