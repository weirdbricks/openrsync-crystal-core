# Copyright (c) 1999 Weiss
# Copyright (c) 2004 Chris Shoemaker
# Copyright (c) 2004-2022 Wayne Davison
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
  # The batch-file format: a recorded transfer that can be replayed later,
  # against another destination, with no source and no peer.
  #
  # openrsync has no batch mode, so the format comes from stock rsync 3.5.0's
  # `batch.c` and from files it wrote, byte for byte. What a batch file holds,
  # in order:
  #
  # 1. the **stream flags** — one 32-bit word, one bit per option that shaped
  #    the recorded stream, so a replay can put itself in the same shape;
  # 2. the **preamble the recording run settled on** — the protocol version as a
  #    32-bit word, the protocol-30 compatibility flags as a byte-reduced
  #    integer, and the checksum seed as a 32-bit word;
  # 3. the **sender's stream**, exactly as it crossed the wire: unframed,
  #    starting with the file list, with the markers the receiver's requests
  #    drew and the data between them;
  # 4. the **closing totals**, three or five byte-reduced integers, which a
  #    sending recorder appends itself because nobody else would (a client
  #    sender never writes them on a wire) and a receiving recorder gets from
  #    the stream it read.
  #
  # A replay is therefore a *receiver* whose input is a file: it reads the file
  # list, decides what it needs, writes its requests into nothing, and applies
  # the answers the recording holds. Everything the receiving side normally does
  # still happens — the delta basis is the destination it finds, the digest is
  # checked, and a file that does not verify is an error rather than a silently
  # kept copy.
  #
  # The batch file is not a trusted document. It is a *recorded peer stream*,
  # so every name in it goes through the same validation a wire name does, and
  # every length is bounded before it allocates: the header is read field by
  # field with its own limits, the protocol version has to be one this port
  # speaks, and the flags have to be ones a batch stream can be read with.
  module Batch
    # The bit of the stream-flags word each option occupies, in rsync's own
    # order (`batch.c`'s `flag_ptr` table). The bits from 7 up are the ones a
    # protocol added, which is why a batch records the protocol beside them.
    enum StreamFlag
      Recurse      =  0 # `-r`
      Owner        =  1 # `-o`
      Group        =  2 # `-g`
      Links        =  3 # `-l`
      Devices      =  4 # `-D`
      HardLinks    =  5 # `-H`
      Checksum     =  6 # `-c`
      Dirs         =  7 # `-d`, protocol 29
      Compress     =  8 # `-z`, protocol 29
      Iconv        =  9 # `--iconv`, protocol 30
      Acls         = 10 # `-A`, protocol 30
      Xattrs       = 11 # `-X`, protocol 30
      Inplace      = 12 # `--inplace`, protocol 30
      Append       = 13 # `--append`, protocol 30
      AppendVerify = 14 # `--append-verify`, protocol 30
    end

    # The flags a batch stream can be read with, beyond the protocol's own:
    # everything else names a wire format this port would misread.
    #
    # `INPLACE_PARTIAL_DIR` is dropped because it is a behaviour and not a byte:
    # it says the recording side resumed partial transfers in place, which
    # changes nothing about the stream. `ID0_NAMES` is read *for a batch* even
    # though a live peer that announced it is refused, because stock rsync sets
    # it on every batch recorded with `-o` or `-g` (the client's `-e` string
    # carries `u`), and the only place it changes a byte is the id list's
    # terminator, which `FileList::Options#id0_names` reads.
    IGNORED_FLAGS = CompatFlags::INPLACE_PARTIAL_DIR

    # The longest batch-file name this side will hold. rsync's own bound is
    # `MAX_BATCH_NAME_LEN`; this one is generous and exists only so a caller's
    # value cannot be used to build an unbounded diagnostic.
    MAX_NAME = 4096

    # The fewest bytes a header can be: the flags word, the protocol and the
    # seed.
    MIN_HEADER = 12

    # The compression method a batch file records, which is not negotiated: a
    # recording always uses rsync's old-school choice (`compat.c`:
    # `getenv_nstr()` hands a batch writer `zlib`), so a replay knows which
    # stream the data is in without being told.
    BATCH_COMPRESSION = Compression::Zlib

    # The bit of a recorded stream-flags word, as a number.
    def self.bit(flag : StreamFlag) : Int32
      1 << flag.value
    end

    # Every layout bit a replay can honour. `Iconv` is the one known bit left
    # out: it names a filename conversion no replay here performs, so accepting
    # it would silently replay the recorded bytes as local names.
    def self.replayable_flags : Int32
      StreamFlag.values.reduce(0) do |word, flag|
        flag == StreamFlag::Iconv ? word : word | bit(flag)
      end
    end

    # Refuses a batch-file name this side will not hold or open. The name is the
    # caller's, not a peer's, but it still reaches a path call and a diagnostic
    # that spells it out.
    def self.validate_name!(name : String, label : String = "batch file") : Nil
      raise Error.new("the #{label} name is empty") if name.empty?
      if name.bytesize > MAX_NAME
        raise Error.new("the #{label} name is #{name.bytesize} bytes, more than the " \
                        "#{MAX_NAME} this port holds")
      end

      name.to_slice.each_with_index do |byte, index|
        next unless byte < 0x20 || byte == 0x7f

        code = byte.to_s(16).rjust(2, '0')
        raise Error.new("the #{label} name holds a control byte (0x#{code}) at " \
                        "offset #{index}: #{name.inspect}")
      end
    end

    # Writes a batch file: the header, then every byte of the sender's stream as
    # it crosses, then the closing totals.
    #
    # Both directions record, because both can see the stream that matters: a
    # sending side copies what it writes, and a receiving side copies what it
    # reads. Which side this is decides only the closing totals — they are a
    # sending side's own report, so a receiver gets them from the stream it
    # recorded.
    class Writer
      # The file being written.
      getter io : File

      # The name the caller gave.
      getter path : String

      # Whether this side is the sender, which is what says who appends the
      # closing totals.
      getter? sender : Bool

      def initialize(@path : String, @protocol : Int32, @compat_flags : UInt32,
                     @seed : Int32, @options : Options, @sender : Bool)
        check_path!
        @totals_written = false
        @io = File.open(@path, "wb", perm: 0o600)
        write_header
      end

      # The writer a run with `--write-batch` or `--only-write-batch` needs, or
      # nil when the caller asked for no recording. A dry run records nothing:
      # stock rsync writes no batch file under `-n`, whichever of the two it is
      # given (measured at 3.5.0, push and pull).
      def self.for(options : Options, session : Session, sender : Bool) : Writer?
        name = options.batch_file
        return unless name
        return if options.dry_run.full?

        Batch.validate_name!(name)
        {% if flag?(:no_zlib) %}
          if session.compress? || options.compression?
            raise Error.new("--write-batch records the legacy zlib stream, and #{NO_ZLIB_MESSAGE}")
          end
        {% end %}
        # A batch file records the stream and not the methods it was computed
        # with, so the recording has to be the ones a replay can predict: the
        # protocol's own digest and the legacy `zlib` stream. A session built
        # without `recording: true` negotiated something else, and its digests
        # would replay against a method the reader never learns.
        expected = Checksum::Algorithm.for(session.protocol)
        unless session.checksum_algorithm == expected
          raise Error.new("--write-batch records the #{expected.name} digest the " \
                          "protocol dictates, and this session settled on " \
                          "#{session.checksum_algorithm.name}: build the session with " \
                          "`recording: true` so both ends agree on what a replay can read")
        end
        if session.compress? && !session.compression.zlib?
          raise Error.new("--write-batch records the legacy zlib stream, and this " \
                          "session settled on #{session.compression}: build the session " \
                          "with `recording: true`")
        end
        # The header's Compress bit describes the bytes the session actually
        # writes, not what the caller asked for: a zlib level of zero settles
        # on no compression at all, and its stream is plain. Clear the raw
        # method fields too so the flag word cannot disagree with the payload.
        recorded = options.copy_with(compress: session.compress?,
          compress_choice: nil, compress_level: nil)
        new(name, session.protocol, session.compat_flags, session.seed, recorded, sender)
      end

      # Refuses a name a hostile hand could have planted something at: a batch
      # is written by this side, so a link standing where it goes would put the
      # recording somewhere the caller never named.
      private def check_path! : Nil
        info = File.info?(@path, follow_symlinks: false)
        return unless info
        raise Error.new("#{@path}: refusing to write a batch over a symbolic link") if info.symlink?
      end

      # The stream-flags word: one bit per option that shaped the stream this
      # file records. It is what a replay reads to put itself in the same shape,
      # so a bit this side sets for an option it did *not* use would have the
      # replay read a stream it was not given. `--append` and `--append-verify`
      # set the inplace bit too, as stock's parser sets `inplace` for both
      # (measured: 0x3000 and 0x5000 from stock, 0x2000 and 0x4000 without it),
      # and a replay without that bit writes the kept prefix out as zeros.
      def stream_flags : Int32
        {
          # `-d` and `-r` are separate bits: a recursive walk sets both, as
          # stock rsync does, while `-d` alone sets only Dirs.
          StreamFlag::Recurse      => @options.recursive,
          StreamFlag::Dirs         => @options.walks_directories?,
          StreamFlag::Owner        => @options.preserve_uids,
          StreamFlag::Group        => @options.preserve_gids,
          StreamFlag::Links        => @options.preserve_links,
          StreamFlag::Devices      => @options.devices,
          StreamFlag::HardLinks    => @options.hard_links,
          StreamFlag::Checksum     => @options.checksum,
          StreamFlag::Compress     => @options.compression?,
          StreamFlag::Acls         => @options.acls,
          StreamFlag::Xattrs       => @options.xattrs,
          StreamFlag::Inplace      => @options.inplace || @options.appending?,
          StreamFlag::Append       => @options.append.append?,
          StreamFlag::AppendVerify => @options.append.verify?,
        }.reduce(0) { |word, (flag, set)| set ? word | Batch.bit(flag) : word }
      end

      # The header: the flags, the preamble the recording run settled on, and
      # the seed its digests were computed with. A replay needs all three to
      # read the stream that follows, and it has nothing else to read them from.
      private def write_header : Nil
        wire = Wire.new(@io)
        wire.write_int(stream_flags)
        wire.write_int(@protocol)
        wire.write_varint(@compat_flags.to_i32) if @protocol >= 30
        wire.write_int(@seed)
        @io.flush
      end

      # Appends a stretch of the stream as it crosses. Called by `Wire`, which
      # is the one place both directions' data goes through.
      def record(bytes : Bytes) : Nil
        @io.write(bytes)
      end

      # Appends the closing totals, once. Only a sending side writes them,
      # because they are its own report: a client sender never puts them on a
      # wire (`handle_stats()` writes them for `am_server && am_sender` only), so
      # a replay would otherwise have no totals at all. A receiving side recorded
      # the sender's own totals instead, which are already in the stream.
      #
      # The caller picks the moment, because a replay reads them where a server
      # sender would have put them: from protocol 31 that is before the last
      # end-of-phase marker, not after it.
      def write_totals(wire : Wire, stats : TransferStats) : Nil
        return if !sender? || @totals_written

        @totals_written = true
        totals = Wire.new(@io)
        totals.write_varlong30(wire.total_read, 3, @protocol)
        totals.write_varlong30(wire.total_write, 3, @protocol)
        totals.write_varlong30(stats.total_size, 3, @protocol)
        return if @protocol < 29

        totals.write_varlong30(stats.file_list_build_ms, 3, @protocol)
        totals.write_varlong30(stats.file_list_xfer_ms, 3, @protocol)
      end

      # Closes the file, after the totals of a run that had no round to write
      # them in.
      def close(wire : Wire?, stats : TransferStats?) : Nil
        write_totals(wire, stats) if wire && stats
        @io.flush
      ensure
        @io.close unless @io.closed?
      end
    end

    # A batch file read back: the header, then the recorded stream.
    class Reader
      # The protocol version the recording run settled on.
      getter protocol : Int32

      # The protocol-30 flags it announced, or zero below 30.
      getter compat_flags : UInt32

      # The checksum seed its digests were computed with.
      getter seed : Int32

      # The stream-flags word, which is what says how the stream was shaped.
      getter stream_flags : Int32

      # The file the stream is read from, positioned at its first byte.
      getter io : File

      # The name the caller gave, for diagnostics.
      getter path : String

      def initialize(@path : String, @protocol : Int32, @compat_flags : UInt32,
                     @seed : Int32, @stream_flags : Int32, @io : File)
      end

      # Opens and validates a batch file, or says why it cannot be replayed.
      def self.open(path : String) : Reader
        Batch.validate_name!(path)
        info = File.info?(path, follow_symlinks: false)
        raise Error.new("#{path}: no such batch file") unless info
        raise Error.new("#{path}: not a regular file") unless info.file?

        io = File.open(path, "rb")
        begin
          # A header is read field by field, so a file that ends inside one is a
          # batch this side cannot replay rather than an end of stream.
          raise Error.new("#{path}: a batch file is at least #{MIN_HEADER} bytes") if info.size < MIN_HEADER

          wire = Wire.new(io)
          begin
            flags = wire.read_int
            protocol = wire.read_int
          rescue IO::EOFError
            raise Error.new("#{path}: the batch file is truncated inside its header")
          end
          unless Session::SUPPORTED_MIN <= protocol <= Session::SUPPORTED_MAX
            raise Error.new("#{path}: the batch file's protocol #{protocol} is not one " \
                            "this port speaks (#{Session::SUPPORTED_MIN}..#{Session::SUPPORTED_MAX})")
          end
          validate_stream_flags!(path, flags)
          # Below protocol 30 an answer carries no change-flag word, so a report
          # the recording's own generator asked for — a directory's metadata, say
          # — cannot be told from a file this side asked for. Measured: a batch
          # stock rsync 3.5.0 records at protocol 27 replays to nothing here,
          # because its first answer is for the transfer root and this side reads
          # it as an answer to a request it never made. A live 27 transfer is not
          # affected: there this side asks, and a peer answers only what it was
          # asked.
          if protocol < 30
            raise Error.new("#{path}: a batch recorded below protocol 30 does not " \
                            "replay here: its answers carry no change-flag word, so a " \
                            "report the recording's generator asked for cannot be told " \
                            "from a file this side asked for")
          end

          compat = 0_u32
          begin
            if protocol >= 30
              value = wire.read_varint
              if value < 0
                raise Error.new("#{path}: the batch file's compatibility flags #{value} are negative")
              end
              compat = value.to_u32
            end
            seed = wire.read_int
          rescue IO::EOFError
            raise Error.new("#{path}: the batch file is truncated inside its header")
          end
          new(path, protocol, compat, seed, flags, io)
        rescue error
          io.close unless io.closed?
          raise error
        end
      end

      # Refuses a flags word naming an unsupported layout before any stream
      # byte is consumed. In particular, a recording made with `--iconv` keeps
      # the converted names in its bytes, which this port cannot turn back.
      private def self.validate_stream_flags!(path : String, flags : Int32) : Nil
        unsupported = flags & ~Batch.replayable_flags
        return if unsupported.zero?

        if !(unsupported & Batch.bit(StreamFlag::Iconv)).zero?
          raise Error.new("#{path}: the batch file was recorded with --iconv, " \
                          "which this port cannot replay")
        end
        raise Error.new("#{path}: the batch file's stream flags " \
                        "0x#{flags.unsafe_as(UInt32).to_s(16)} name a layout this " \
                        "port cannot replay (unsupported " \
                        "0x#{unsupported.unsafe_as(UInt32).to_s(16)})")
      end

      # Whether one option shaped the recorded stream.
      def flag?(flag : StreamFlag) : Bool
        !(@stream_flags & Batch.bit(flag)).zero?
      end

      # The options a replay runs with: the caller's own, put into the shape the
      # recording had for everything the flag word covers. rsync does the same
      # thing ("Setting the --links option to match the batchfile"), and the
      # reason is the same: the stream was written in that shape, so a replay
      # that kept its own would read a different format.
      #
      # What the flag word does *not* cover is the caller's to pass again — the
      # id lists' spelling under `--numeric-ids`, the filter rules a delete
      # transfer needs, and the name list a `--files-from` run used. That gap is
      # why stock rsync writes a replay script beside the batch.
      def options(caller : Options) : Options
        caller.copy_with(
          recursive: flag?(StreamFlag::Recurse),
          dirs: flag?(StreamFlag::Dirs),
          preserve_uids: flag?(StreamFlag::Owner),
          preserve_gids: flag?(StreamFlag::Group),
          preserve_links: flag?(StreamFlag::Links),
          devices: flag?(StreamFlag::Devices),
          specials: flag?(StreamFlag::Devices),
          hard_links: flag?(StreamFlag::HardLinks),
          checksum: flag?(StreamFlag::Checksum),
          acls: flag?(StreamFlag::Acls),
          xattrs: flag?(StreamFlag::Xattrs),
          inplace: flag?(StreamFlag::Inplace),
          append: append_mode,
          compress: flag?(StreamFlag::Compress),
          compress_choice: nil,
          compress_level: nil,
          write_batch: nil,
          only_write_batch: nil,
          read_batch: caller.read_batch,
        )
      end

      # The append mode the recording ran with: rsync records exactly one of the
      # two bits (`tweaked_append`/`tweaked_append_verify` in `batch.c`).
      private def append_mode : AppendMode
        return AppendMode::Verify if flag?(StreamFlag::AppendVerify)
        return AppendMode::Append if flag?(StreamFlag::Append)

        AppendMode::Off
      end

      # The flags a session may honour for this stream: the recorded ones, less
      # the behaviour that changes no byte, and with incremental recursion
      # dropped when the recorded run did not chunk.
      def session_flags : UInt32
        @compat_flags & ~IGNORED_FLAGS
      end

      # Whether the recorded stream is a chunked file list, which is the one
      # layout difference a replay has to arm its session for.
      def chunked? : Bool
        !(@compat_flags & CompatFlags::INCREMENTAL).zero?
      end

      # The stream a replay reads: the batch file's bytes in, nothing out. A
      # replayed transfer asks its questions of a peer that is not there, so its
      # requests and its markers go to a sink that drops them, exactly as rsync's
      # do (`*f_out_p = from_gen_pipe[1]`, a pipe nobody reads).
      def stream : IO
        ReplayStream.new(@io)
      end
    end

    # The session a replayed recording runs in: the parameters the recording
    # settled on, which the header carries because a replay has no handshake to
    # settle them again.
    #
    # A batch is armed for a chunked list only when the recording announced one,
    # and its flags are read for what they are: a batch session is the one place
    # this port honours the id-0 name form, because a stock recorder asks for it
    # on every batch it writes with `-o` or `-g`.
    def self.session(reader : Reader, options : Options) : Session
      # The digest a recording carries is the protocol's own, because the file
      # has no field to record one in: a replay names it outright so that no
      # list is exchanged and nothing can settle on anything else.
      compressed = reader.flag?(StreamFlag::Compress)
      {% if flag?(:no_zlib) %}
        if compressed
          raise Error.new("this batch recording holds the legacy zlib stream, and #{NO_ZLIB_MESSAGE}")
        end
      {% end %}
      session = Session.new(Wire.new(reader.stream), local_version: reader.protocol,
        inc_recurse_requested: reader.chunked?,
        wants_compression: compressed,
        compression_workers: options.compression_workers,
        checksum_choice: Checksum::Algorithm.for(reader.protocol),
        batch: true)
      session.negotiate(reader.protocol, reader.seed)
      session.negotiate_flags(reader.session_flags) if reader.protocol >= 30
      # A recording holds one stream and no negotiation: rsync forces its own
      # old-school choice on the writer (`compat.c`: a batch writer always
      # settles on `zlib`), so a replay knows the method without being told.
      # The header's own Compress bit is what says whether the stream really
      # carries compressed tokens; a caller's residual method or level must not
      # override it.
      session.settle_compression(BATCH_COMPRESSION) if compressed
      session
    end

    # Replays the recording at `path` into `sink`, and returns the receiver that
    # did it: the peer is the file, and everything the transfer says goes
    # nowhere.
    def self.replay(path : String, caller : Options, sink : String,
                    rules : Rules = Rules.new) : Receiver
      reader = Reader.open(path)
      options = reader.options(caller)
      session = session(reader, options)
      # A replay has no live peer and no arguments: the recording is what the
      # caller chose to replay, so its names are trusted.
      receiver = Receiver.new(session, options, sink, rules, sources: nil)
      receiver.run
      receiver
    end

    # The two-ended view of a recording: bytes come from the file, and anything
    # the replay writes goes nowhere.
    class ReplayStream < IO
      def initialize(@input : File)
      end

      def read(slice : Bytes) : Int32
        @input.read(slice)
      end

      def write(slice : Bytes) : Nil
      end

      def close : Nil
        @input.close unless @input.closed?
      end
    end
  end
end
