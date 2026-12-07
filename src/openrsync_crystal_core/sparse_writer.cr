# Copyright (c) 2019 Kristaps Dzonsons <kristaps@bsd.lv>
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
  # Writes the bytes of a received file into an open file, leaving a hole in
  # place of a run of zeros, ported from the `--sparse` branch of openrsync's
  # `buf_copy()` (`downloader.c`) and of rsync's `write_sparse()`.
  #
  # The run has to be at least a filesystem block long to be worth a hole, so
  # a short run is written out as zeros. The file still has to end at the size
  # the sender described: a trailing hole is a seek followed by a truncate,
  # because a seek on its own never lengthens a file.
  class SparseWriter
    # The file being written.
    @file : File

    # Smallest zero run turned into a hole, or zero to write every byte.
    getter hole_size : Int64

    @zeros : Int64

    def initialize(@file : File, @hole_size : Int64 = 0_i64)
      @zeros = 0_i64
    end

    # Writes one chunk of the transfer, holding back a run of zeros until it
    # is known to be either a hole or too short to bother with.
    def write(chunk : Bytes) : Nil
      index = 0
      while index < chunk.size
        if chunk[index].zero?
          @zeros += 1
          index += 1
          next
        end

        release_zeros
        start = index
        while index < chunk.size && !chunk[index].zero?
          index += 1
        end
        @file.write(chunk[start, index - start])
      end
    end

    # Ends the file at `size` bytes: the bytes still held back are either a
    # trailing hole or a short run of zeros that has to be written.
    def finish(size : Int64) : Nil
      if @zeros >= @hole_size && @hole_size > 0
        @file.seek(size)
        @file.truncate(size)
        @zeros = 0_i64
        return
      end

      release_zeros
    end

    # Flushes the held-back run: a hole when it is long enough to be one,
    # otherwise the zeros themselves.
    private def release_zeros : Nil
      return if @zeros.zero?

      count = @zeros
      @zeros = 0_i64
      if @hole_size > 0 && count >= @hole_size
        @file.seek(count, IO::Seek::Current)
      else
        @file.write(Bytes.new(count))
      end
    end
  end
end
