# `--open-noatime` needs a flag Crystal's own bindings do not carry.
lib LibC
  # `O_NOATIME`: open the file without moving its access time. Only the file's
  # owner (or a process with `CAP_FOWNER`) may set it, so the open has to be
  # retried without it — see `Chunks.open_descriptor`.
  # macOS has no such flag (0x40000 is not it), so the option asks for nothing
  # there.
  NOATIME = {% if flag?(:darwin) %} 0 {% else %} 0x40000 {% end %}
end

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

    # Opens `path` with `flags` and `mode`, adding `O_NOATIME` when `noatime`
    # asks for it, and hands back the descriptor.
    #
    # The flag is not always ours to set: `open(2)` answers `EPERM` when the
    # caller neither owns the file nor holds `CAP_FOWNER`, which is what happens
    # to a basis copy or a source owned by somebody else. Stock rsync 3.5.0
    # does not retry — measured: `rsync -a --open-noatime /etc/passwd dst/` as a
    # non-root user fails with "send_files failed to open ... Operation not
    # permitted" and exit 23 — so the fallback below is this port's own, and it
    # is deliberate: refusing a file it may read is a lost entry, where the
    # option only ever asked for a read without a side effect.
    def open_descriptor(path : String, flags : Int32, mode : Int32,
                        noatime : Bool) : Int32
      if noatime
        fd = LibC.open(path, flags | LibC::NOATIME, mode)
        return fd unless fd < 0
        return fd unless Errno.value == Errno::EPERM
      end

      LibC.open(path, flags, mode)
    end

    # The same open, as an `IO::FileDescriptor` this side can read from. A name
    # that cannot be opened raises `File::Error`, which is the exception the
    # transfer paths already catch for a source that went away between the walk
    # and the request for it: an `IO::Error` from the descriptor's first use
    # would arrive too late to be counted as that entry's failure.
    def open_file(path : String, flags : Int32, mode : Int32,
                  noatime : Bool) : IO::FileDescriptor
      fd = open_descriptor(path, flags, mode, noatime)
      if fd < 0
        # A name that is gone is told apart from one that cannot be read: it is
        # what a sender reports as vanished rather than as an error.
        error = Errno.value == Errno::ENOENT ? File::NotFoundError : File::Error
        raise error.new("Cannot open #{path} (errno #{Errno.value})", file: path)
      end

      IO::FileDescriptor.new(fd)
    end

    # Hands the file at `path` to the block one bounded piece at a time,
    # yielding between pieces. The slice is reused for the next piece, so a
    # caller that keeps it has to copy it. A file that vanished under us ends
    # the walk, which is what `File#read` would have reported as a short file
    # anyway.
    def each(path : String, size : Int32 = SIZE, noatime : Bool = false, &) : Nil
      file = open_file(path, LibC::O_RDONLY, 0, noatime)
      begin
        buffer = Bytes.new(size)
        loop do
          read = file.read(buffer)
          break if read.zero?

          yield buffer[0, read]
          Fiber.yield
        end
      ensure
        file.close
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

      @file : IO::FileDescriptor
      @regular : Bool

      # `noatime` is `--open-noatime`: the read is a read of the *source* of a
      # delta or of a digest, and leaving the access time where it was is the
      # whole point of the option. See `Chunks.open_descriptor` for what
      # happens to a caller that may not set the flag.
      def initialize(@path : String, noatime : Bool = false)
        @file = Chunks.open_file(@path, LibC::O_RDONLY, 0, noatime)
        info = @file.info
        @size = info.size
        @regular = info.file?
      end

      # The same reader over a descriptor the caller opened itself, with
      # `Chunks.open_descriptor`, when it needs the errno of a failed open.
      def initialize(@path : String, @file : IO::FileDescriptor)
        info = @file.info
        @size = info.size
        @regular = info.file?
      end

      # Whether what was opened is a regular file: a name that was a file when
      # the list was built can be a directory or a device by the time it is
      # asked for, and neither can be read as the bytes the list described.
      def regular? : Bool
        @regular
      end

      # Opens the file, yields the reader and closes it however the block
      # ends.
      def self.open(path : String, noatime : Bool = false, &)
        reader = new(path, noatime)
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
