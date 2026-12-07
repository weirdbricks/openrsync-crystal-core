module OpenRsyncCrystalCore
  # The name list `--files-from` hands the sender, read from a file or from
  # standard input.
  #
  # openrsync has no such option, so this follows stock rsync's documented
  # behaviour rather than a C file: names are relative to the source
  # directory, a leading slash is dropped, `..` components are resolved away
  # (surplus ones are dropped, never folded past the source directory), and
  # empty entries and whole-entry comments are ignored. A trailing slash
  # keeps its meaning, asking for the directory's contents as well.
  module FilesFrom
    extend self

    # One name of the list.
    struct Name
      # Path relative to the source directory, cleaned of `./` and `..`
      # components. An empty path is the source directory itself.
      getter path : String

      # Whether the entry ended in a slash, or named the source directory,
      # which asks for the directory's contents too (rsync's implied
      # `--dirs`).
      getter? contents : Bool

      def initialize(@path : String, @contents : Bool)
      end
    end

    # Reads a name list from `io`, separated by `delimiter`.
    def read(io : IO, delimiter : Char = '\n') : Array(Name)
      parse_all(io.gets_to_end, delimiter)
    end

    # Reads a name list from `path`, or standard input for "-".
    def read_file(path : String, delimiter : Char = '\n') : Array(Name)
      parse_all(path == "-" ? STDIN.gets_to_end : File.read(path), delimiter)
    end

    # Turns a whole name list into names, dropping the entries that hold
    # nothing to transfer.
    def parse_all(text : String, delimiter : Char = '\n') : Array(Name)
      names = [] of Name
      text.split(delimiter).each do |entry|
        name = parse(entry, delimiter)
        names << name if name
      end
      names
    end

    # Cleans one entry, or returns nil when it holds nothing to transfer: an
    # empty entry, or a comment, which rsync only recognises at the start of
    # an entry.
    #
    # A trailing '\r' belongs to a CRLF line ending, so it is stripped only
    # in the line-delimited mode; a `--from0` name carries whatever bytes it
    # has, '\r' included.
    def parse(entry : String, delimiter : Char = '\n') : Name?
      line = delimiter == '\n' && entry.ends_with?('\r') ? entry.byte_slice(0, entry.bytesize - 1) : entry
      return if line.empty?
      return if line.starts_with?('#') || line.starts_with?(';')
      raise Error.new("name holds a NUL byte: #{line.inspect}") if line.includes?('\0')

      path = resolve(line)
      raise Error.new("#{line}: name is too long") if path.bytesize > FileList::MAX_PATH

      # Test the cleaned line, not the raw entry: a CRLF entry ends in '\r',
      # and its trailing slash would be invisible there, losing the request
      # for the directory's contents.
      Name.new(path, line.ends_with?('/') || path.empty?)
    end

    # Drops the leading slash and folds `.` and `..` components away. A `..`
    # with nothing left to fold is dropped rather than kept, so no entry can
    # rise above the source directory; that is what rsync's `sanitize_path()`
    # does with a depth of zero, which is how it cleans a `--files-from`
    # entry ("../foo" becomes "foo").
    #
    # One of three near-twins: like `LocalTree.normalise` it drops a surplus
    # `..`, but returns "" where that returns "."; like `Delete.normalise`
    # the empty result is the whole directory, but this one folds a `..`
    # away where that leaves one alone.
    private def resolve(line : String) : String
      parts = [] of String
      line.split('/').each do |part|
        next if part.empty? || part == "."

        if part == ".."
          parts.pop? unless parts.empty?
        else
          parts << part
        end
      end

      parts.join('/')
    end
  end
end
