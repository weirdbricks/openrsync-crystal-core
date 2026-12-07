module OpenRsyncCrystalCore
  # Reads and writes files in bounded pieces, yielding the fiber between them.
  #
  # A blocking regular-file read on a single thread stalls every fiber in the
  # process, the reader fiber included, and that fiber must never stop draining
  # the peer: the protocol deadlocks if one side writes more than the other is
  # reading. Chunking the file I/O bounds how long the scheduler is held, so a
  # frame that arrives mid-file is picked up before the pipe fills. This is the
  # plan's file I/O decision; do not reach for `-Dpreview_mt` or a second
  # execution context instead.
  #
  # Known limitation: #read builds the whole file as one `Bytes`/`IO::Memory`
  # image, whose length is an `Int32`, so a file at or above 2 GiB cannot be
  # read this way. #each streams any size. A streaming redesign of the
  # callers (the delta sender, the `--checksum` walk) is out of scope for this
  # pass; #read refuses such a file up front with a clear error instead of
  # failing inside the buffer's growth.
  module Chunks
    extend self

    # Bytes per piece. Small enough that a yield comes quickly, large enough
    # that the syscall overhead stays marginal.
    SIZE = 64 * 1024

    # Largest file #read can return: one `Int32`-sized image, so anything at
    # or above 2 GiB is refused.
    MAX_READ = Int32::MAX.to_i64

    # Hands the file at `path` to the block one bounded piece at a time,
    # yielding between pieces. The slice is reused for the next piece, so a
    # caller that keeps it has to copy it. A file that vanished under us ends
    # the walk, which is what `File#read` would have reported as a short file
    # anyway.
    def each(path : String, size : Int32 = SIZE, &) : Nil
      File.open(path, "r") do |file|
        buffer = Bytes.new(size)
        loop do
          read = file.read(buffer)
          break if read.zero?

          yield buffer[0, read]
          Fiber.yield
        end
      end
    end

    # The whole file, read in bounded pieces. The result is the same image
    # `File.read` gives, only the blocking is sliced.
    #
    # The image cannot describe 2 GiB or more; see the module note. Checking
    # the size before the first read turns that into a clear `Error` naming
    # the limit rather than an opaque failure from `IO::Memory` partway
    # through a transfer.
    def read(path : String, size : Int32 = SIZE) : Bytes
      length = File.info(path).size
      if length > MAX_READ
        raise Error.new("#{path}: #{length} bytes is at or above the " \
                        "#{MAX_READ + 1}-byte whole-file limit")
      end

      io = IO::Memory.new
      each(path, size) { |piece| io.write(piece) }
      io.to_slice
    end

    # Hands a piece of stream data to the block in bounded pieces, yielding
    # between them. A destination that is not a plain `IO`, such as the sparse
    # writer, uses this directly.
    def each_piece(data : Bytes, size : Int32 = SIZE, &) : Nil
      if data.size <= size
        yield data
        return
      end

      offset = 0
      while offset < data.size
        count = Math.min(size, data.size - offset)
        yield data[offset, count]
        offset += count
        Fiber.yield
      end
    end

    # Writes a chunk of stream data in bounded pieces, yielding between them.
    def write(io : IO, data : Bytes, size : Int32 = SIZE) : Nil
      each_piece(data, size) { |piece| io.write(piece) }
    end
  end
end
