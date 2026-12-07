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
  # Two shapes cover every transfer path. #each walks a file front to back,
  # which is what a whole-file digest needs. #Reader addresses a file by
  # offset, which is what the sender's matcher and the receiver's basis need:
  # a delta never has to hold more than one window of the file, and one window
  # is what makes a file at or above 2 GiB workable, since a whole-file image
  # is an `Int32`-sized `Bytes`. #read builds exactly that image and is kept
  # only for small files; see its note.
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
    # This is a small-file convenience now: no transfer path builds a
    # whole-file image any more, because one cannot describe 2 GiB (see the
    # module note). #each is the streaming reader and #Reader the positional
    # one; #read keeps its size guard so a caller that still asks for an image
    # gets a clear `Error` naming the limit rather than an opaque failure
    # partway through the buffer's growth.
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

    # A file opened for positional reads, addressed by `Int64` offset.
    #
    # This is what a delta reads through on both sides: the sender's matcher
    # asks for the window it is looking at, the receiver for the one block a
    # token names, and the digest walker for the next piece. None of them can
    # use an image, because an image of a file at or above 2 GiB does not fit
    # in the `Int32` length `Bytes` carries, so all of them work from an offset
    # instead. The buffer belongs to the caller, which keeps the memory bound
    # to one window rather than to the file.
    #
    # The read is `IO::FileDescriptor#system_pread`. Crystal 1.22 has no
    # `File#pread`, and its documented `File#read_at` comes only as a block
    # form that builds a `PReader` - a small object with an 8 KiB buffered
    # `IO` inside it - for every call, which a basis of a million blocks would
    # pay a million times. `system_pread` is the scheduler-aware pread
    # `read_at` calls underneath (it retries a descriptor that would block),
    # without the per-call wrapper.
    class Reader
      # The file's name, for error messages.
      getter path : String

      # The file's length when it was opened. Callers bound their offsets by
      # it, so a read is never asked for more than the file had; a file that
      # shrank since then shows up as a short read.
      getter size : Int64

      @file : File

      def initialize(@path : String)
        @file = File.open(@path, "r")
        @size = @file.info.size
      end

      # Opens the file, yields the reader and closes it however the block
      # ends.
      def self.open(path : String, &)
        reader = new(path)
        begin
          yield reader
        ensure
          reader.close
        end
      end

      # Reads at most `into.size` bytes starting at `offset`, and returns how
      # many arrived. Zero means the offset is at or past the end of the file.
      #
      # The fiber yields after the read for the reason the module note gives:
      # a caller that reads in a loop gets the file I/O strategy for free,
      # whatever it does with the bytes next.
      def read(offset : Int64, into : Bytes) : Int32
        return 0 if into.empty? || offset >= @size

        count = Math.min(into.size.to_i64, @size - offset).to_i32
        read = @file.system_pread(into[0, count], offset)
        Fiber.yield
        read
      end

      def close : Nil
        @file.close
      end
    end
  end
end
