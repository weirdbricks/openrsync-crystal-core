module OpenRsyncCrystalCore
  # The peer's log file, `--log-file=FILE`, and the format its lines carry.
  #
  # Stock rsync 3.5.0 writes one line per item it acted on into that file, and
  # the shape of a line was measured off its own receiving server (a push with
  # `-M--log-file=FILE` through a logging stand-in for ssh):
  #
  #     2026/12/08 21:16:14 [1348689] >f+++++++++ a.txt
  #     2026/12/08 21:16:14 [1348689] cL+++++++++ link -> a.txt
  #     2026/12/08 21:16:14 [1348689] cd+++++++++ sub/
  #
  # so a line is `<YYYY/MM/DD HH:MM:SS> [<pid>] <expanded format>`, and the
  # format is `--log-file-format`'s or `%i %n%L` when that was not named. rsync
  # writes two more lines a run — "receiving file list" when the list arrives
  # and the closing `sent N bytes  received M bytes  total size T` — and neither
  # is a per-file line, so this port writes neither; see AGENTS.md.
  #
  # What the file must never do is pass a peer's bytes through unfiltered: a
  # received name is the sender's to choose, so a control byte in it would put
  # terminal escapes into a file an administrator later reads (rsync's own
  # CWE-117 note in `log.c`). Every byte of a line that is not printable is
  # therefore written as `\#ooo`, which is rsync's own spelling.
  class LogFile
    # The format rsync gives the log file when `--log-file-format` was not
    # named (`options.c`: `logfile_format = "%i %n%L"`).
    DEFAULT_FORMAT = "%i %n%L"

    # The escapes this port can fill, as a diagnostic lists them.
    ESCAPES = "%i %n %L %l %M %o %p %t %B %%"

    # One item's worth of a line, as the expander reads it. `link` is a
    # symlink's target or a hard link's leader, and `hard` says which.
    record Line,
      name : String,
      mode : UInt32,
      length : Int64,
      mtime : UInt32,
      link : String?,
      hard : Bool,
      itemized : Itemized,
      operation : String

    # `time` as rsync's `timestring()` writes it: local time to the second.
    def self.timestring(time : Time) : String
      local = time.to_local
      String.build do |io|
        io << local.year << '/' << pad(local.month, 2) << '/' << pad(local.day, 2)
        io << ' ' << pad(local.hour, 2) << ':' << pad(local.minute, 2)
        io << ':' << pad(local.second, 2)
      end
    end

    private def self.pad(value : Int32, width : Int32) : String
      value.to_s.rjust(width, '0')
    end

    # The name a log file was opened for.
    getter path : String

    # The format its lines are expanded with.
    getter format : Format

    @file : IO::FileDescriptor

    # Opens `path`, appending to it as rsync does (`O_APPEND|O_CREAT`, mode
    # 0644). The name arrives on the peer's command line, so a control byte is
    # refused and a symlink is not followed: rsync itself refuses a link here
    # that the caller does not own, because a planted one would redirect the log
    # into a file of the peer's choosing.
    def self.open(path : String, format : String? = nil) : LogFile
      new(path, format)
    end

    def initialize(@path : String, format : String? = nil)
      @format = Format.parse(format || DEFAULT_FORMAT, "--log-file-format")
      fd = LibC.open(@path,
        LibC::O_WRONLY | LibC::O_APPEND | LibC::O_CREAT | LibC::O_NOFOLLOW, 0o644)
      if fd < 0
        raise Error.new("--log-file: cannot open #{@path} (errno #{Errno.value})")
      end

      @file = IO::FileDescriptor.new(fd)
    end

    # Writes one item's line.
    def item(line : Line) : Nil
      write(@format.render(line))
    end

    # Writes one line with the prefix and rsync's escaping, and flushes: a log
    # that a crash swallowed is no use to the administrator reading it.
    def write(text : String) : Nil
      @file << LogFile.timestring(Time.local) << " [" << Process.pid << "] "
      LogFile.escape(text, @file)
      @file << '\n'
      @file.flush
    end

    def close : Nil
      @file.close
    end

    # `text` with every byte rsync's `filtered_fwrite()` escapes written as
    # `\#ooo`: a control byte, a C1 byte, and an existing `\#ddd` sequence,
    # which would otherwise be ambiguous with what this writes. A tab is left
    # alone, as the C leaves it.
    def self.escape(text : String, io : IO) : Nil
      bytes = text.to_slice
      index = 0
      while index < bytes.size
        byte = bytes[index]
        if escaped_sequence?(bytes, index) || (byte != 0x09_u8 && (byte < 0x20 || (0x80..0x9f).includes?(byte)))
          io << "\\#" << byte.to_s(8).rjust(3, '0')
        else
          io.write_byte(byte)
        end
        index += 1
      end
    end

    private def self.escaped_sequence?(bytes : Bytes, index : Int32) : Bool
      return false unless index + 4 < bytes.size
      return false unless bytes[index] == '\\'.ord && bytes[index + 1] == '#'.ord

      digits = bytes[index + 2, 3]
      digits.all? { |byte| byte >= '0'.ord && byte <= '7'.ord }
    end

    # One log format: the literal runs and the escapes rsync's
    # `log_formatted()` can fill, or a refusal naming the escape this port
    # cannot.
    #
    # The set is deliberately small. An escape this port cannot fill exactly —
    # `%b`, the *bytes* a file cost rather than its length, `%f`, the name on
    # the far side, `%h`/`%m`/`%P`/`%u`, which are a daemon's, `%U`/`%G`, which
    # depend on whether the run carries ids, `%C`, the digest, `%I` and `%e` —
    # is refused by name rather than expanded into something a reader would
    # believe. A width or quote modifier (`%8l`, `%'l`) is refused with it,
    # because it pads what this port writes.
    class Format
      # One piece of a format: a literal run, or an escape letter.
      alias Piece = String | Char

      # The escapes this port can fill, which is what `ESCAPES` lists.
      FILLABLE = {'i', 'n', 'L', 'l', 'M', 'o', 'p', 't', 'B', '%'}

      # The pieces, in the order they are written.
      getter pieces : Array(Piece)

      # The text as it was given, for a diagnostic.
      getter source : String

      def self.parse(text : String, label : String) : Format
        new(text, label)
      end

      def initialize(@source : String, label : String)
        @pieces = [] of Piece
        literal = IO::Memory.new
        chars = @source.chars
        index = 0
        while index < chars.size
          char = chars[index]
          if char == '%'
            index += 1
            raise refuse(label, "it ends with a lone %") if index >= chars.size

            escape = chars[index]
            unless FILLABLE.includes?(escape)
              raise refuse(label, "%#{escape} is not an escape this port fills (#{ESCAPES})")
            end

            @pieces << literal.to_s unless literal.size.zero?
            literal.clear
            @pieces << escape
          else
            literal << char
          end
          index += 1
        end
        @pieces << literal.to_s unless literal.size.zero?
      end

      private def refuse(label : String, reason : String) : Error
        Error.new("refusing #{label}=#{@source.inspect}: #{reason}")
      end

      # Whether an escape appears anywhere in the format, which is what the
      # remote command line's reduced `--log-format=` hint is derived from.
      def has?(escape : Char) : Bool
        @pieces.any? { |piece| piece.is_a?(Char) && piece == escape }
      end

      # The line one item earns, with every escape filled in.
      def render(line : Line) : String
        String.build do |io|
          @pieces.each do |piece|
            case piece
            when Char then io << escape(piece, line)
            else           io << piece
            end
          end
        end
      end

      private def escape(letter : Char, line : Line) : String
        case letter
        when 'i' then line.itemized.render(line.mode)
        when 'n' then directory?(line.mode) ? "#{line.name}/" : line.name
        when 'L' then link_of(line)
        when 'l' then line.length.to_s
        when 'M' then LogFile.timestring(Time.unix(line.mtime.to_i)).gsub(' ', '-')
        when 'o' then line.operation
        when 'p' then Process.pid.to_s
        when 't' then LogFile.timestring(Time.local)
        when 'B' then perm_string(line.mode)
        else          "%"
        end
      end

      # A symlink's target, a hard link's leader, or nothing: rsync's `%L`
      # expands to four spaces only when the format pads it with a width, and a
      # width is refused here.
      private def link_of(line : Line) : String
        target = line.link
        return "" unless target

        "#{line.hard ? " => " : " -> "}#{target}"
      end

      private def directory?(mode : UInt32) : Bool
        (mode & FileEntry::FORMAT_MASK) == FileEntry::FORMAT_DIR
      end

      # The nine permission characters rsync's `%B` writes, without the type
      # character `permstring()` puts in front of them. A setuid, setgid or
      # sticky bit takes the execute slot the way `ls` spells it.
      private def perm_string(mode : UInt32) : String
        String.build do |io|
          [{0o400, 0o200, 0o100, 0o4000},
           {0o040, 0o020, 0o010, 0o2000},
           {0o004, 0o002, 0o001, 0o1000}].each do |read, write, exec, special|
            io << (mode & read != 0 ? 'r' : '-')
            io << (mode & write != 0 ? 'w' : '-')
            executable = mode & exec != 0
            if mode & special != 0
              io << (executable ? (special == 0o1000 ? 't' : 's') : (special == 0o1000 ? 'T' : 'S'))
            else
              io << (executable ? 'x' : '-')
            end
          end
        end
      end
    end
  end
end
