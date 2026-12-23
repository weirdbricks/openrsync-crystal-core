module OpenRsyncCrystalCore
  # The name list `--files-from` hands the sender, read from a file, from
  # standard input, or off the connection.
  #
  # openrsync has no such option, so this follows stock rsync's documented
  # behaviour rather than a C file: names are relative to the source
  # directory, a leading slash is dropped, `..` components are resolved away
  # (surplus ones are dropped, never folded past the source directory), and
  # empty entries and whole-entry comments are ignored. A trailing slash
  # keeps its meaning, asking for the directory's contents as well, and so does
  # a trailing `/.`. A `/./` is the relative-root marker an argument carries:
  # under `--relative` only what follows it travels (`a/./b/f` sends `b/f`), and
  # #Name keeps the part above it (`above`) apart from what travels (`travel`).
  #
  # Three shapes have to be told apart, because rsync treats them differently
  # and the difference is measurable against it:
  #
  # * a list **file** the reading side opens (`--files-from=FILE`): entries
  #   delimited by a newline, a carriage return or a NUL (`--from0` leaves only
  #   the NUL), whole-entry comments dropped unless the list is forwarded, and
  #   every entry cleaned by rsync's `sanitize_path()` — measured on 3.5.0,
  #   `../foo` becomes `foo` and `/sub/b` becomes `sub/b`;
  # * a list read **off the connection** (`--files-from=-`, or a remote list
  #   forwarded to us): always NUL separated whatever `--from0` says, no
  #   comment stripping at all (rsync's `reading_remotely` clears
  #   `RL_DUMP_COMMENTS`), and rsync cleans each entry on the side that builds
  #   the list. This port refuses a name that needs cleaning rather than
  #   folding it, because the bytes came from a peer;
  # * a list named **on the far host** (`--files-from=[HOST:]FILE`): the shape
  #   `#parse_argument` reads here, and `Source` says which end opens it.
  module FilesFrom
    extend self

    # The longest name a file list can carry, which is also the longest one an
    # entry of a `--files-from` list may hold. Taken from the list format
    # itself so the two cannot drift.
    MAX_NAME = FileList::MAX_PATH

    # Total bytes one list may hold, over the connection or in a file.
    #
    # rsync streams a list of any length; this port holds one in memory and
    # forwards it in a single write, so the whole thing is bounded **before**
    # anything is allocated for it. Sixteen mebibytes is roughly a quarter of
    # a million ordinary names, far past any list a transfer is asked for and
    # far short of what a peer could use to pin a receiver's memory.
    MAX_LIST = 16 * 1024 * 1024

    # The prefix of a daemon URL, which this port has no daemon to read from.
    RSYNC_URL = "rsync://"

    # Where the file of a `--files-from` argument lives.
    enum Origin
      # This process opens it: the caller's own list, or the file a peer named
      # on this side's command line.
      Local

      # The far end opens it: the list is that host's, and its names are what
      # this transfer is asked for.
      Remote
    end

    # One `--files-from` argument, split into the host it named (if any) and
    # the path the side that reads it opens.
    struct Source
      # Which end opens #path.
      getter origin : Origin

      # The path, as given: the reading side resolves it against its own
      # working directory.
      getter path : String

      # The host prefix as written, or nil when there was none. An empty
      # string is rsync's `:` shortcut, which means "the far end of the
      # transfer" whichever host that turned out to be.
      getter host : String?

      def initialize(@origin : Origin, @path : String, @host : String? = nil)
      end

      # Whether the far end reads this list.
      def remote? : Bool
        @origin.remote?
      end
    end

    # One name of the list.
    struct Name
      # Path relative to the source directory, cleaned of `.` and `..`
      # components, the way it reads without `--relative`: a `..` may fold
      # back over a relative-root marker here, as stock's local path does. An
      # empty path is the source directory itself. Under `--relative` the path
      # on this side's disk is #relative_path.
      getter path : String

      # Whether the entry ended in a slash, or in `/.` or `/..`, or named the
      # source directory, which asks for the directory's contents too (rsync's
      # implied `--dirs`).
      getter? contents : Bool

      # Whether the part that travels begins with `./`, which asks for the
      # transfer root itself as an implied parent: the same mark an argument
      # spelled `./name` carries under `--relative`, or one that follows a
      # relative-root marker (`a/././b`).
      getter? implies_root : Bool

      # The leading part of the relative path that sits above the first `/./`
      # (the relative-root marker), which the transfer does not send. Empty
      # when the entry has no marker. The local directory an implied parent of
      # #travel describes is this part, so `a/./b/f` stats `b` under `a`.
      getter above : String

      # The part of the relative path that travels: what follows the first
      # `/./`, or the whole path when there is no marker. Under `--relative`
      # this is the name a receiving side sees.
      getter travel : String

      def initialize(@path : String, @contents : Bool, @implies_root : Bool = false,
                     @above : String = "", travel : String? = nil)
        @travel = travel || @path
      end

      # The path under `--relative` on this side's disk: #above and #travel
      # joined, which keeps the part above a marker. This is what stock stats
      # for a name with a marker, and it differs from #path only when a `..`
      # folds back over the marker (`a/./../x/./z` is `a/x/z` here, `x/z` #path).
      def relative_path : String
        return @travel if @above.empty?
        return @above if @travel.empty?

        "#{@above}/#{@travel}"
      end
    end

    # Reads and splits one `--files-from` argument.
    #
    # The three forms are rsync's: `-` for standard input, `FILE` for a file
    # on this host, and `[HOST:]FILE` for a file on the far end, where an empty
    # HOST is the `:` shortcut for "the far end of the transfer". A prefix is
    # a host only when no `/` precedes its `:`, which is rsync's own rule — so
    # `--files-from=./a:b` still names a file called `a:b`.
    #
    # The refusals are this port's: a daemon URL (`rsync://host/module/file`)
    # and a daemon module (`host::module/file`) have no transfer to belong to
    # here, a remote name of `-` means nothing (rsync's own "Invalid
    # --files-from remote filename"), and an empty path names no file at all.
    # Whether the host matches the transfer is not decided here: only the
    # caller knows which end is which, so `ServerArgs.build` settles it.
    def parse_argument(value : String) : Source
      if value.empty?
        raise Error.new("--files-from needs a name, and the argument is empty")
      end
      reject_control!(value)
      if value.downcase.starts_with?(RSYNC_URL)
        raise Error.new("refusing --files-from=#{value.inspect}: a daemon name " \
                        "list has no daemon to read it here")
      end

      colon = host_colon(value)
      return Source.new(Origin::Local, value) unless colon

      prefix = value.byte_slice(0, colon)
      path = value.byte_slice(colon + 1, value.bytesize - colon - 1)
      # `host::module/file` is the daemon spelling of a module-relative path.
      # rsync hands the receiving server `module/file` and lets it fail there;
      # this port has no module, so it refuses the form by name.
      if path.starts_with?(':')
        raise Error.new("refusing --files-from=#{value.inspect}: a daemon " \
                        "module is not a name list this port can read")
      end
      if path.empty?
        raise Error.new("refusing --files-from=#{value.inspect}: the host " \
                        "prefix names no file")
      end
      if path == "-"
        raise Error.new("refusing --files-from=#{value.inspect}: a remote " \
                        "name list cannot be standard input")
      end

      Source.new(Origin::Remote, path, prefix)
    end

    # Where the host part of a `[user@]host:path` spelling ends, or nil when
    # the argument names a local file. The result is the offset of the `:`
    # that separates the two, which is also how rsync's `parse_hostspec()`
    # decides: the first `/` or `:` wins, and a `[` opens an address that may
    # hold colons of its own.
    private def host_colon(value : String) : Int32?
      if value.starts_with?('[')
        closing = value.index(']')
        return unless closing
        return unless value.byte_at?(closing + 1) == ':'.ord

        return closing + 1
      end

      index = 0
      while index < value.bytesize
        case value.byte_at(index)
        when '/'.ord
          return
        when ':'.ord
          return index
        when '@'.ord
          if value.byte_at?(index + 1) == '['.ord
            closing = value.index(']')
            return unless closing
            return unless value.byte_at?(closing + 1) == ':'.ord

            return closing + 1
          end
        end
        index += 1
      end
      nil
    end

    # Rejects a control byte before a name list argument reaches a path call
    # or a diagnostic.
    private def reject_control!(value : String) : Nil
      value.each_byte do |byte|
        next unless byte < 0x20 || byte == 0x7f

        raise Error.new("--files-from=#{value.inspect} carries a control byte")
      end
    end

    # Reads a name list from `io`, separated by `delimiter`.
    #
    # `comments` is false for a list this side forwards to the peer rather than
    # builds itself (see #parse_all).
    def read(io : IO, delimiter : Char = '\n', comments : Bool = true) : Array(Name)
      parse_all(io.gets_to_end, delimiter, comments)
    end

    # Reads a name list from `path`, or standard input for "-".
    #
    # The size is bounded before the file is read: a list is held whole, so a
    # caller that is handed a path by a peer must not be able to make this
    # side allocate however much that file happens to hold.
    def read_file(path : String, delimiter : Char = '\n', comments : Bool = true) : Array(Name)
      return parse_all(STDIN.gets_to_end, delimiter, comments) if path == "-"

      size = File.info(path).size
      if size > MAX_LIST
        raise Error.new("#{path}: a name list of #{size} bytes is larger than " \
                        "the #{MAX_LIST} this side holds")
      end

      parse_all(File.read(path), delimiter, comments)
    end

    # Turns a whole name list into names, dropping the entries that hold
    # nothing to transfer.
    #
    # A newline-delimited list ends an entry at a newline, a carriage return or
    # a NUL, and `--from0` at a NUL only. Stock's reader does the same (measured
    # on 3.5.0: `a<CR>b` is two names, a NUL ends a line, and an old-Mac list
    # with CR line ends works). The split is on bytes: a name is bytes, and a
    # name that is not valid UTF-8 (`caf\xe9`) is a name all the same, so no
    # regular expression or other UTF-8 check is run on the list.
    #
    # `comments` is false for a list the reading side forwards to the peer
    # instead of building: stock clears its comment test for that list (measured
    # on 3.5.0, a `#b` line is a name on a push whose server forwards the list
    # and on a pull whose client does, and a comment on the side that builds it).
    # A comment is a piece that begins with `#` or `;`, so the piece after a
    # carriage return is a line of its own for that test.
    def parse_all(text : String, delimiter : Char = '\n', comments : Bool = true) : Array(Name)
      names = [] of Name
      each_entry(text, delimiter) do |entry|
        name = parse(entry, comments)
        names << name if name
      end
      names
    end

    # Yields each entry of a name list or rule file (`Rules#add_file`), copied
    # byte for byte. Nothing here validates the encoding, so an entry that is not
    # UTF-8 comes out as the bytes it was.
    #
    # A newline-delimited file ends an entry at a newline or a carriage return,
    # so a CRLF line leaves an empty piece behind it. A NUL ends one too when
    # `nul_ends`, which is how a name list is read; a rule file drops the rest of
    # the line instead (measured on 3.5.0, `a<NUL>b` is the pattern `a`). Any
    # other delimiter (`--from0`) is the only byte that ends an entry.
    def each_entry(text : String, delimiter : Char = '\n', nul_ends : Bool = true, & : String ->) : Nil
      bytes = text.to_slice
      start = 0
      while start <= bytes.size
        rest = bytes[start..]
        size = rest.index { |byte| delimits?(byte, delimiter, nul_ends) } || rest.size
        entry = rest[0, size]
        if delimiter == '\n' && (nul = entry.index(0_u8))
          entry = entry[0, nul]
        end
        yield String.new(entry)
        start += size + 1
      end
    end

    # Whether `byte` ends an entry of a file read with `delimiter`.
    private def delimits?(byte : UInt8, delimiter : Char, nul_ends : Bool) : Bool
      return byte == delimiter.ord.to_u8 unless delimiter == '\n'

      byte == 0x0a_u8 || byte == 0x0d_u8 || (nul_ends && byte == 0x00_u8)
    end

    # Cleans one entry, or returns nil when it holds nothing to transfer: an
    # empty entry, or (when `comments`) a comment. The entry arrives already
    # split at its delimiter, so it holds no newline, carriage return or, in a
    # line-delimited list, NUL; any other byte is a byte of the name.
    def parse(entry : String, comments : Bool = true) : Name?
      return if entry.empty?
      return if comments && (entry.starts_with?('#') || entry.starts_with?(';'))

      name = shape(entry)
      raise Error.new("#{LogFile.escaped(entry)}: name is too long") if {name.path, name.relative_path}.max_of(&.bytesize) > MAX_NAME

      name
    end

    # Reads the shape of one entry, the way rsync reads an argument's `/./`
    # (`Steps#relative_path`, measured on 3.5.0 at 27, 30 and 31):
    #
    # * the first `.` between two slashes is the relative-root marker. What
    #   stands above it is the directory the transfer is rooted at on this
    #   side, and only what follows it travels, so `above` is the part as it
    #   stands after the folds below;
    # * a `.` that begins the entry, or that follows the marker and has more
    #   after it, asks for the transfer root as an implied parent (`./a`,
    #   `a/././b`); `a/./.` and `a/./` do not;
    # * a trailing slash, or a last component of `.` or `..`, asks for the
    #   directory's contents (`a/b/`, `a/b/.`, `a/b/c/..`).
    #
    # A `..` after the marker folds away only what comes after the marker
    # (`a/./b/../c` is `a/c`, and `a/./../x` is `a/x`, as stock sends them).
    # When nothing travels, the entry names what the whole of it folds to
    # (`a/./b/..` is `a`, `a/./..` is the transfer root). Stock does not agree
    # on the last of these (it sends `a` with its contents for `a/./..`); see
    # AGENTS.md. A `..` with nothing to fold is dropped, so no entry leaves
    # the source directory; empty and `.` components carry nothing else.
    private def shape(entry : String) : Name
      parts = entry.split('/')
      marker = marker_index(parts)
      plain, _ = fold(parts, nil)
      stack, above = fold(parts, marker)
      if marker && above == stack.size
        stack, _ = fold(parts, nil)
        above = stack.size
      end

      travel = stack[above..].join('/')
      last = parts.last
      contents = last.empty? || last == "." || last == ".." || travel.empty? || plain.empty?
      # A marker with nothing above it, and a name after it (`/./a/f`, `//./a`),
      # asks for the root as an implied parent just as a leading `./` does: stock
      # lists `.` for those (measured at 27 to 31; issue 276). Not when a `..`
      # follows it (`/./../a/f` is `a/f` without one, as stock sends it).
      implied = (implies_root?(parts, marker) || (leading_marker?(parts, marker, above))) && !travel.empty?
      Name.new(plain.join('/'), contents, implied,
        stack[0, above].join('/'), travel)
    end

    # Folds the components of an entry into the path they name, and returns it
    # with the number of components above the marker (`marker`, or none). With a
    # marker, a `..` never pops one of those components.
    private def fold(parts : Array(String), marker : Int32?) : {Array(String), Int32}
      stack = [] of String
      above = 0
      parts.each_with_index do |part, index|
        if index == marker
          above = stack.size
        elsif part == ".."
          stack.pop if stack.size > above
        elsif !part.empty? && part != "."
          stack << part
        end
      end
      {stack, above}
    end

    # The index of the relative-root marker: the first `.` that has a slash on
    # both sides, so it is not the leading `./` and not a final `/.`.
    private def marker_index(parts : Array(String)) : Int32?
      (1...(parts.size - 1)).find { |index| parts[index] == "." }
    end

    # Whether the marker stands with nothing above it and a name, not a `..`,
    # after it: the `/./a` form that an implied root goes with.
    private def leading_marker?(parts : Array(String), marker : Int32?, above : Int32) : Bool
      return false if marker.nil? || above != 0

      following = parts[marker + 1]
      following != ".."
    end

    # Whether what follows the marker (or the entry, without one) begins with a
    # `.` that has more after it: the `./` an implied root is asked by.
    private def implies_root?(parts : Array(String), marker : Int32?) : Bool
      start = marker ? marker + 1 : 0
      parts.size > start + 1 && parts[start] == "."
    end

    # Reads a name list off the connection, the way the peer that forwards one
    # writes it: NUL separated, ended by an empty name, and — below protocol
    # 31 — unframed, because the forwarding side turns its multiplexing off
    # for exactly this stretch (`start_filesfrom_forwarding()` in rsync's
    # `io.c`). From 31 the names travel inside data frames like everything
    # else, which is what the caller's `Wire#raw_reads` window is for.
    #
    # Unlike a list file, no entry here is a comment: rsync clears
    # `RL_DUMP_COMMENTS` for a list that arrives over the connection, so a
    # name that starts with `#` is a name. And unlike a list file, an entry is
    # not cleaned: a name that would have to be folded to stay inside the
    # transfer root is refused, because the bytes are the peer's and a name
    # this side silently rewrote is a name the caller never asked for.
    def read_connection(wire : Wire, limit : Int32 = MAX_LIST) : Array(Name)
      names = [] of Name
      total = 0

      loop do
        entry = read_connection_name(wire)
        break if entry.empty?

        total += entry.bytesize + 1
        if total > limit
          raise ProtocolError.new(
            "a forwarded name list is larger than the #{limit} bytes this side holds")
        end

        names << parse_connection(entry)
      end

      names
    end

    # One name from the connection, up to its NUL. A name longer than the
    # longest one a file list may carry is refused before it is held.
    private def read_connection_name(wire : Wire) : String
      buffer = IO::Memory.new
      loop do
        byte = wire.read_byte
        break if byte.zero?
        if buffer.size >= MAX_NAME
          raise ProtocolError.new("a forwarded name is longer than a file list carries")
        end

        buffer.write_byte(byte)
      end

      String.new(buffer.to_slice)
    end

    # One name that arrived over the connection. A leading slash and a doubled
    # one fold away as a list file's names fold (stock's server reads `/a/f`,
    # `//a/f` and `a//f` as `a/f` below the transfer root, and `/` as its
    # contents, measured at 27 to 31; issue 276). A `..` is refused in whatever
    # spelling it comes, before anything folds, so `/..` and `a//../b` are
    # refused like `../b`. Once folded, a name has no `..` and no empty part, so
    # it cannot name a path outside the transfer root, and a name that folds to
    # nothing is the transfer root itself. The length is checked on the bytes
    # that arrived, before the fold.
    def parse_connection(entry : String) : Name
      if entry.empty?
        raise ProtocolError.new("a forwarded name is empty")
      end
      if entry.split('/').any? { |part| part == ".." }
        raise ProtocolError.new(
          "a forwarded name backtracks out of the transfer root: #{entry.inspect}")
      end
      raise ProtocolError.new("a forwarded name is too long") if entry.bytesize > MAX_NAME

      shape(entry)
    end

    # Writes a name list the way the peer that forwards one reads it: one name
    # per NUL, a directory's contents asked for by a trailing slash, and an
    # empty entry that ends the list. rsync always separates a list that
    # arrives over the connection with NULs, whatever `--from0` says.
    #
    # An entry that names the transfer root itself is written as "." — rsync's
    # own spelling on the wire — because an empty entry is the terminator.
    #
    # The bytes go out a piece at a time: a list is held whole here, so one
    # frame carrying all of it would ask the peer for an allocation as large as
    # the list. `CHUNK` keeps both ends inside a few kilobytes whatever the
    # list holds.
    def write_connection(wire : Wire, names : Array(Name), relative : Bool = true) : Nil
      io = IO::Memory.new
      names.each do |name|
        io << connection_entry(name, relative)
        io.write_byte(0_u8)
        send_piece(wire, io)
      end
      io.write_byte(0_u8)
      wire.write_bytes(io.to_slice)
      # The peer waits for exactly this list before it builds its own side, so
      # the bytes have to be on the wire and not in a buffered stream: whoever
      # forwards them is a fiber whose main side is blocked reading the peer.
      wire.flush
    end

    # Bytes of a forwarded list that travel in one write.
    CHUNK = 32 * 1024

    # Hands what `io` holds to the wire once it reaches #CHUNK, keeping the
    # unflushed tail in the buffer.
    private def send_piece(wire : Wire, io : IO::Memory) : Nil
      return if io.size < CHUNK

      wire.write_bytes(io.to_slice)
      io.clear
    end

    # The entry a name is written as on the connection, for the peer's own
    # `--relative` setting. Under `--relative` it keeps the marker, the implied
    # root and the path, spelled the way #shape reads them back, so the `.` of a
    # list file travels as stock's client would forward it (`a/./b`, `./a`,
    # `a/./` for the contents of `a`). Without it the peer reads only the path
    # and the contents, so the path travels alone. A name with nothing in it is
    # the transfer root, written as ".".
    private def connection_entry(name : Name, relative : Bool) : String
      unless relative
        return "." if name.path.empty?

        return name.contents? ? "#{name.path}/" : name.path
      end

      if name.travel.empty?
        return name.above.empty? ? "." : "#{name.above}/./"
      end

      text = name.above.empty? ? "" : "#{name.above}/./"
      text += "./" if name.implies_root?
      text += name.travel
      name.contents? ? "#{text}/" : text
    end
  end
end
