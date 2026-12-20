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
  # Writes the bytes of a received file into an open file descriptor, leaving
  # a hole in place of a run of zeros, ported from the `--sparse` branch of
  # openrsync's `buf_copy()` (`downloader.c`) and of rsync's `write_sparse()`.
  #
  # The run has to be at least a filesystem block long to be worth a hole, so
  # a short run is written out as zeros. The file still has to end at the size
  # the sender described: a trailing hole is a seek followed by a truncate,
  # because a seek on its own never lengthens a file.
  class SparseWriter
    # A zero buffer of a modest, fixed size. A run of zeros is written out of
    # this in pieces instead of being materialised whole, so a 300 MB run (the
    # default path when `--sparse` is off) costs no more memory than a short
    # one, and a run past `Int32::MAX` no longer overflows the slice length.
    # Matches `Chunks::SIZE`, the repo's file-I/O piece size.
    ZERO_PIECE = 64 * 1024

    # The shared zero buffer. It is never modified, so one copy serves every
    # run and every writer in the process.
    ZERO_PIECE_BYTES = Bytes.new(ZERO_PIECE)

    # The file being written. Any `IO::FileDescriptor` opened for writing
    # works, a `File` included: the receiver holds the descriptor its
    # exclusive create returned, and a `File` is one of these. Resizing goes
    # through `ftruncate` directly, because `IO::FileDescriptor` has no
    # `truncate` of its own and both a `File` and a bare descriptor truncate
    # through the same call.
    @file : IO::FileDescriptor

    @hole_size : Int64
    @name : String
    @zeros : Int64
    @written : Int64

    def initialize(@file : IO::FileDescriptor, @hole_size : Int64 = 0_i64,
                   @name : String = "a received file")
      @zeros = 0_i64
      @written = 0_i64
    end

    # Writes one chunk of the transfer, holding back a run of zeros until it
    # is known to be either a hole or too short to bother with.
    def write(chunk : Bytes) : Nil
      if @hole_size <= 0
        @file.write(chunk)
        @written += chunk.size.to_i64
        return
      end

      index = 0
      while index < chunk.size
        if chunk[index].zero?
          start = index
          index += 1
          while index < chunk.size && chunk[index].zero?
            index += 1
          end
          @zeros += index - start
          next
        end

        release_zeros
        nxt = chunk.index(0_u8, index)
        stop = nxt || chunk.size
        @file.write(chunk[index, stop - index])
        @written += stop - index
        index = stop
      end
    rescue error : IO::Error
      raise write_failure(error)
    end

    # Ends the file at `size` bytes: the bytes still held back are either a
    # trailing hole or a short run of zeros that has to be written.
    #
    # The length is checked on both paths now, not only by the truncate below.
    # Where every byte of the file went to the writer the stream has to add up
    # to the size it claims, which is what a stream that stopped early or ran
    # on never did; where the tail is the hole the caller described, the
    # length comes from `size` and only a stream longer than the file is
    # refused. The hole branch stays lenient on the short side on purpose: a
    # trailing hole means the length is whatever `size` says, and a stream
    # that stopped early is caught anyway by the digest over the bytes that
    # arrived, which the truncated zeros contribute nothing to.
    def finish(size : Int64) : Nil
      if @zeros >= @hole_size && @hole_size > 0
        @written += @zeros
        @zeros = 0_i64
        @file.seek(size)
        if LibC.ftruncate(@file.fd, size) != 0
          raise Error.new("cannot set the length to #{size} bytes (errno #{Errno.value})")
        end
        check_length(size, exact: false)
        return
      end

      release_zeros
      check_length(size, exact: true)
    rescue error : IO::Error
      raise write_failure(error)
    end

    # A write the file system refused: a full disk, a quota, a device error.
    # It is the transfer's own end and not one entry's failure (rsync: "write
    # failed on", exit 11), and it is a `File::Error` so the server role maps
    # it to that status instead of reporting a lost connection. The type is
    # what tells the receiver's per-entry handlers to leave it alone.
    private def write_failure(error : IO::Error) : WriteFailure
      return error if error.is_a?(WriteFailure)

      WriteFailure.new("write failed: #{error.message}", file: @name)
    end

    # Refuses a stream that does not add up to the file the sender described.
    private def check_length(size : Int64, exact : Bool) : Nil
      return if exact ? @written == size : @written <= size

      raise Error.new("#{@written} bytes arrived where the sender described #{size}")
    end

    # Flushes the held-back run: a hole when it is long enough to be one,
    # otherwise the zeros themselves. The zeros go out in bounded pieces so
    # the memory a run needs stays constant, and the fiber yields between
    # pieces so a huge run does not starve the reader fiber.
    private def release_zeros : Nil
      return if @zeros.zero?

      count = @zeros
      @zeros = 0_i64
      @written += count
      if @hole_size > 0 && count >= @hole_size
        @file.seek(count, IO::Seek::Current)
      else
        zeros = ZERO_PIECE_BYTES
        while count > 0
          piece = Math.min(count, zeros.size.to_i64).to_i32
          @file.write(zeros[0, piece])
          count -= piece
          Fiber.yield
        end
      end
    end
  end
end
