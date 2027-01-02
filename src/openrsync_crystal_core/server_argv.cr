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
  # The command line a remote-shell client hands its peer, read back into the
  # options the roles run with: the inverse of `ServerArgs.build`.
  #
  # A client runs its peer as
  #
  #     rsync --server [--sender] <flags> . <path>...
  #
  # so what arrives here is one word per remote argument, after the remote
  # login shell has split them. Every word has to be understood or refused:
  # an option this parser dropped would leave the peer expecting a transfer
  # this side is not running, and a word quietly skipped is a desynchronised
  # stream rather than a visible failure. The peer is hostile by definition,
  # since it chose this command line, so nothing here is trusted: a value is
  # parsed and bounded, a path may never look like an option, and an option
  # whose wire effect this port cannot reproduce is a refusal with the reason
  # spelled out.
  module ServerArgv
    extend self

    # Why `--crtimes` and its `-N` are refused, which is the same answer stock
    # rsync 3.5.0 gives on Linux: it is built without creation-time support
    # (`SUPPORT_CRTIMES` is a Darwin and Cygwin feature), so `rsync --crtimes`
    # refuses on the client's own command line with "This rsync does not support
    # --crtimes (-N)" and exit 1, and `rsync --server … -N` refuses with "The
    # server does not support --crtimes (-N)". Measured, both spellings, exit 1,
    # before a byte moves. This port has no creation time anywhere — Linux keeps
    # one in no `stat` field it publishes — so the honest answer is the same
    # refusal, and no wire field is invented for it.
    CRTIMES_REFUSAL = "a creation time has no wire field here, and stock rsync " \
                      "3.5.0 on Linux has no creation times either (it refuses " \
                      "--crtimes with exit 1)"

    # The word every server command line opens with. rsync opens with it
    # ("This should always remain first on the server's command-line"), so a
    # word in front of it is not a command line this port recognises.
    SERVER = "--server"

    # The word that makes this side the sender. Its absence means the
    # opposite: the peer sends and this side receives.
    SENDER = "--sender"

    # The full stop the remote command line carries in front of its paths. It
    # is a daemon module's directory in the protocol, and remote-shell mode
    # always spells it out as the current directory, which is the only one
    # this port accepts: anything else would be a chdir this side would have
    # to perform before a path could be resolved.
    DOT = "."

    # The bytes that make a secluded path a pattern, which the server expands
    # (`expand_secluded`). A backslash alone does not: it is only an escape
    # in a pattern that has one of these.
    GLOB_CHARACTERS = "*?["

    # Longest secluded-argument stream a peer may hand this side, in bytes. The
    # words are the tail of a command line — options, the dot and the paths —
    # and rsync itself caps nothing here (its `read_args()` grows the array as
    # it reads), so the ceiling is this port's own: a peer must not be able to
    # make a parser hold an unbounded word list.
    MAX_PROTECTED_BYTES = 64 * 1024

    # Longest capability string a command line may carry. The value is a
    # short run of letters that even a generous client keeps under sixteen;
    # the ceiling is here so a peer cannot hand this side an unbounded string
    # to hold.
    MAX_CAPABILITIES = 64

    # Long switches, carrying no value, that this side can act on. Anything
    # in none of the three tables is refused.
    ACCEPTED_SWITCHES = Set{
      "numeric-ids",
      "delete",
      "delete-before",
      "delete-during",
      "delete-delay",
      "delete-after",
      "delete-excluded",
      "size-only",
      "ignore-existing",
      "ignore-non-existing",
      "existing",
      "ignore-times",
      "ignore-errors",
      "copy-unsafe-links",
      "safe-links",
      "specials",
      "no-specials",
      "relative",
      "no-relative",
      "no-implied-dirs",
      "no-r",
      "recursive",
      "no-recursive",
      "whole-file",
      "no-W",
      "no-whole-file",
      "partial",
      "inplace",
      "fsync",
      "preallocate",
      "open-noatime",
      "no-open-noatime",
      "delay-updates",
      "no-delay-updates",
      "append",
      "append-verify",
      "no-append",
      "from0",
      "msgs2stderr",
      "no-msgs2stderr",
      "stats",
      "acls",
      "atimes",
      "no-atimes",
      "remove-source-files",
      "remove-sent-files",
      "executability",
      "super",
      "no-super",
      "xattrs",
      "fake-super",
      "backup",
      "mkpath",
      "no-mkpath",
      "dirs",
      "prune-empty-dirs",
      "cvs-exclude",
      "force",
      "list-only",
      "use-qsort",
      "ignore-missing-args",
      "delete-missing-args",
    }

    # Long switches that carry their value in `--name=value`.
    ACCEPTED_VALUES = Set{
      "bwlimit",
      "modify-window",
      "usermap",
      "groupmap",
      "checksum-seed",
      "timeout",
      "max-delete",
      "min-size",
      "max-size",
      "block-size",
      "info",
      "log-format",
      "out-format",
      "log-file",
      "log-file-format",
      "skip-compress",
      "files-from",
      "backup-dir",
      "suffix",
      "temp-dir",
      "partial-dir",
      "compare-dest",
      "copy-dest",
      "link-dest",
      "checksum-choice",
      "max-alloc",
      "only-write-batch",
      "write-batch",
      "read-batch",
    }

    # The options rsync's own server command line may spell as a value word of
    # their own (`--backup-dir /tmp/bak`) instead of with `=` attached. A stock
    # client's push puts `--backup-dir`, `--temp-dir` and `--partial-dir` there
    # as two words while it spells `--suffix=.old` with the value attached, so
    # both shapes of each have to be read: a value taken for a path would
    # desynchronise the run. rsync's `server_options()` is what writes them
    # that way, and its own parser (`popt`) accepts either for either option,
    # which is why this side does too.
    #
    # `--files-from` is there because a remote name list is written as exactly
    # those two words (`--files-from /path/list`, measured through a logging
    # stand-in for ssh against rsync 3.5.0), where the path is the one the peer
    # opens.
    VALUE_WORD_OPTIONS = Set{"backup-dir", "suffix", "temp-dir", "partial-dir",
                             "compare-dest", "copy-dest", "link-dest",
                             "checksum-choice", "files-from"}

    # The checksum names this port has a digest for, in rsync's own spelling,
    # as a diagnostic lists them.
    CHECKSUM_NAMES = "md4, md5, xxh64, xxh3, xxh128"

    # The compression methods `--compress-choice` may name, in the spelling
    # rsync's own table uses. `auto` is deliberately absent: it means "let the
    # name lists pick", and this side announces no such list to pick from.
    {% if flag?(:no_zlib) %}
      COMPRESSION_METHODS = {
        "lz4"  => Compression::Lz4,
        "zstd" => Compression::Zstd,
        "none" => Compression::None,
      }
    {% else %}
      COMPRESSION_METHODS = {
        "zlib"  => Compression::Zlib,
        "zlibx" => Compression::Zlibx,
        "lz4"   => Compression::Lz4,
        "zstd"  => Compression::Zstd,
        "none"  => Compression::None,
      }
    {% end %}

    # rsync options this port cannot act on, with the reason. A refusal that
    # names the option and says why is a diagnosis; a flag dropped without a
    # word is a transfer that did something other than what was asked for.
    REFUSED = {
      # Measured: stock rsync 3.5.0 describes a device as a regular file whose
      # contents are read from the node (`rsync -a --copy-devices /dev/null
      # dst/` leaves an empty regular file with the device's own permission bits
      # and its length from `lseek(SEEK_END)`), and its manual says the option
      # "is refused by default by an rsync daemon" — the position a server here
      # is in, since the peer chose the command line. Refused rather than
      # half-done: sending a device's contents is a read of a node the *peer*
      # named.
      "copy-devices" => "reading a device's contents out for a peer is not something a server here may be asked to do (stock rsync refuses it in a daemon too)",
      "crtimes"      => CRTIMES_REFUSAL,
      "chown"        => "write the two maps it stands for: --usermap=*:USER --groupmap=*:GROUP",
      "debug"        => "diagnostics are the caller's, not the peer's",
      # Measured: rsync 3.5.0 has no such option at all — `rsync
      # --delay-symlinks` answers "rsync: --delay-symlinks: unknown option" and
      # exits 1 — so a command line carrying it was not written by a stock
      # client.
      "delay-symlinks"                => "rsync 3.5.0 has no such option (measured: it answers \"unknown option\" and exits 1)",
      "iconv"                         => "name conversion is not implemented",
      "ignore-non-existing-directory" => "stock rsync 3.5.0 has no such option (measured: exit 1, \"unknown option\"), and a missing name is skipped by --ignore-missing-args instead",
      "stream-source"                 => "a stream source is not implemented, and " \
                         "stock rsync 3.5.0 does not know the option either",
      # Measured: rsync 3.5.0 has no such option either — `rsync --update-links`
      # answers "unknown option" and exits 1.
      "update-links" => "rsync 3.5.0 has no such option (measured: it answers \"unknown option\" and exits 1)",
      # Measured: a stock client writes `--inplace --write-devices` for a push.
      # The write itself is what is refused, because an in-place write here
      # refuses a destination that is not a regular file — that refusal is what
      # keeps a peer's bytes from leaving the sink — and rsync's own manual warns
      # that "you should know what devices are present on the receiving side ...
      # especially when running as root".
      "write-devices" => "writing a peer's bytes into a device node is not safe here: an in-place write refuses a destination that is not a regular file",
    }

    # Short flags this side can act on, apart from `-e` and `-B`, which take
    # the rest of their cluster as a value and are read on their own. `-d`, `-m`
    # and `-C` are here because the roles carry them; `-s` because the words it
    # protects arrive over the connection; `-E`, `-U` and `@` because the
    # metadata options they spell do; `-F` is not, because its per-directory
    # rule file is a local expansion this port does not spell.
    ACCEPTED_LETTERS = "ABCDEHIJKLOsRSUWXbcdegklmnoprtuxzy@"

    # Short flags this port cannot act on, with the reason.
    REFUSED_LETTERS = {
      'N' => CRTIMES_REFUSAL,
    }

    # One parsed command line: the role this side was started in, the options
    # the roles run with, and the paths they work on.
    struct Invocation
      # What this side does, from `--sender`: the opposite of the mode
      # `ServerArgs.build` was asked for on the far end.
      getter mode : Symbol

      # The options the roles run with, built from the flags.
      getter options : Options

      # The paths after the full stop: a sender's sources, or the single
      # destination a receiver works on.
      getter paths : Array(String)

      # The `-e` capability string the client asked for, which is what the
      # protocol-30 flags this side announces are derived from.
      getter capabilities : String

      # The checksum seed the client named, or nil when the handshake should
      # pick one.
      getter seed : Int32?

      # The read deadline the client asked for, from `--timeout`.
      getter timeout : Time::Span?

      # The compression method the command line named outright
      # (`--compress-choice`, `--old-compress`, `--new-compress`), or nil when
      # the command line only asked for compression (`-z`, a level) and left
      # the method to the name lists. A named method skips both compression
      # lists, exactly as it does for a client session.
      getter compression_choice : Compression?

      # The compression method the command line asked for, with a bare `-z`
      # (or a level on its own) read as the legacy `zlib` stream. This is the
      # fallback a run without the `v` capability settles on: the peer has
      # already decided for itself, and that stream is the one it writes.
      # When `v` was asked for and no choice was named, the handshake
      # negotiates instead and this value is not used.
      getter compression : Compression

      # Whether the command line asked for `--secluded-args`, which is what
      # made the tail of it arrive over the connection instead.
      getter? protect_args : Bool

      # The level asked for with `--compress-level`, or nil. Kept as asked
      # because its meaning is per method and a zlib level of zero turns the
      # whole transfer plain on both ends; `CompressionLevel.resolve` is what
      # reads it once the method is known.
      getter compression_level_request : Int32?

      def initialize(@mode : Symbol, @options : Options, @paths : Array(String),
                     @capabilities : String = "", @seed : Int32? = nil,
                     @timeout : Time::Span? = nil,
                     @compression : Compression = Compression::None,
                     @compression_choice : Compression? = nil,
                     @compression_level_request : Int32? = nil,
                     @protect_args : Bool = false)
      end

      # Whether this side sends. A sender's #paths are its sources; a
      # receiver's one path is its destination.
      def sender? : Bool
        @mode == :sender
      end
    end

    # Reads a server command line. `words` is what the remote login shell
    # left after the program name, exactly as `ARGV` holds it in a peer.
    #
    # `arguments` is the connection, and it is read only when the command line
    # carries `--secluded-args` (`-s`): that option moves the tail of the
    # command line — the options that take values, the full stop and the paths —
    # onto the connection, so those words arrive before the handshake. Measured
    # against a stock rsync 3.5.0 client: `rsync -a --protect-args src/ host:dst/`
    # starts its peer as `--server -slogDtpre.iLsfxCIvu` with no dot and no
    # path at all, and the connection opens with `rsync\0.\0<path>\0\0` and
    # only then the version banner — at 27, 29, 30 and 31 alike, so there is no
    # version below which the words do not travel.
    def parse(words : Array(String), arguments : IO? = nil,
              protocol : Int32 = Session::SUPPORTED_MAX) : Invocation
      unless words.first? == SERVER
        raise Error.new("not a server command line: expected #{SERVER} first, " \
                        "got #{words.first?.inspect}")
      end

      Parse.new(words, arguments, protocol).invocation
    end

    # One pass over the words. Kept as its own object so a parse is a little
    # state machine rather than a dozen locals threaded through a loop.
    private class Parse
      # The compression request, kept in rsync's own two pieces: the method a
      # name named, and the level a number asked for, with the `-z` count in
      # `@letters` beside them.
      # The `--modify-window` number, or nil when the command line named none.
      @modify_window : Int32?

      @compress_choice : Compression?
      @compress_level : Int32?

      # The digest a `--checksum-choice` named, or nil when the client left the
      # choice to the protocol. A named one is what both ends run with, and it
      # is the client's own `--checksum-choice` forwarded verbatim on this
      # command line.
      @checksum_choice : Checksum::Algorithm?

      # `--max-alloc`: the ceiling on one allocation from a peer's length, and
      # the spelling the peer wrote it with, which is what the *other* end is
      # told when this side forwards the option.
      @max_alloc : Int64?
      @max_alloc_arg : String?
      @itemize_all : Bool

      # The count of `-v` on the command line. Verbosity changes nothing on
      # the wire, but a receiving server below protocol 29 tells its client
      # what it deleted only when the client asked for it (see `Options#verbose`).
      @verbose : Int32

      # The alternate basis directories, in the order they were given, and the
      # family they belong to. They are the one thing on this command line that
      # repeats, so they do not live in `@values` with the single-valued ones:
      # a second `--link-dest` appends rather than overwrites.
      @basedirs : Array(String)
      @base_mode : BaseMode

      # The file a `--files-from` on this command line names, or nil when the
      # names arrive over the connection (the `-` form) or there is no list.
      @files_from_path : String?

      # The settled append mode, option-by-option in command-line order: two
      # `--append` words are rsync's spelling of `--append-verify`, and a later
      # word overrides an earlier one (`--append-verify --append` trusts).
      @append_mode : AppendMode

      # The settled relative-paths state, nil until one spelling names it, so
      # `--files-from` still implies `-R` when neither `-R` nor `--no-relative`
      # was given.
      @relative : Bool?

      # The settled whole-file state: `-W` and `--whole-file` set it, `--no-W`
      # and `--no-whole-file` clear it, and the last word wins (`--no-W -W`
      # is whole-file, `-W --no-W` is not), as stock keeps it. Off unless a
      # word says otherwise.
      @whole_file : Bool

      # The explicit delete timing the words named, refused when two different
      # ones appear. `@delete_bare` is the untimed `--delete`, which an explicit
      # timing overrides whichever order they arrive in.
      @delete_when : DeleteMode?

      # The recording a stock push names with `--only-write-batch=X`, which this
      # side keeps no file for (the literal `X` is what stock sends). Nil when
      # the command line names none.
      @only_write_batch : String?

      def initialize(@words : Array(String), @arguments : IO? = nil,
                     @protocol : Int32 = Session::SUPPORTED_MAX)
        @sender = false
        @protect_args = false
        @letters = Hash(Char, Int32).new(0)
        @switches = Set(String).new
        @values = Hash(String, String).new
        @capabilities = ""
        @paths = [] of String
        @past_stop = false
        @from_connection = false
        @absorbed_words = [] of String
        @modify_window = nil
        @compress_choice = nil
        @compress_level = nil
        @checksum_choice = nil
        @basedirs = [] of String
        @base_mode = BaseMode::Off
        @files_from_path = nil
        @max_alloc = nil
        @max_alloc_arg = nil
        @itemize_all = false
        @verbose = 0
        @append_mode = AppendMode::Off
        @recursive = false
        @relative = nil
        @whole_file = false
        @mkpath = false
        @delay_updates = false
        @super_user = false
        @devices_enabled = false
        @specials_enabled = false
        @removal = 0
        @delete_when = nil
        @delete_bare = false
        @only_write_batch = nil
        @atimes_count = 0
        @open_noatime = false
      end

      # The invocation the words describe, once every one has been read.
      def invocation : Invocation
        index = 1
        while index < @words.size
          index = word(@words[index], index)
        end

        read_secluded_arguments if @protect_args
        expand_secluded_paths if @protect_args
        resolve_paths
        refuse_batch_on_sender!

        Invocation.new(mode: @sender ? :sender : :receiver, options: options,
          paths: @paths, capabilities: @capabilities, seed: seed,
          timeout: timeout, compression: compression,
          compression_choice: @compress_choice,
          compression_level_request: @compress_level, protect_args: @protect_args)
      end

      # The tail of the command line a client sent over the connection instead
      # of putting it on this side's command line (`--secluded-args`).
      #
      # It is the same grammar as the command line: the words are options, the
      # full stop and the paths, in the order the client would have written
      # them. The first word is rsync's own placeholder for the program name
      # (`send_protected_args()` writes the literal `rsync` there, and its
      # parser skips `argv[0]` as every parser does), and the list ends with an
      # empty word. They are parsed by the same loop, so an option the client
      # sent this way is read exactly as one it wrote itself.
      private def read_secluded_arguments : Nil
        io = @arguments
        unless io
          raise Error.new("refusing --secluded-args: the arguments arrive over " \
                          "the connection, and this command line was parsed " \
                          "without one")
        end

        words = [] of String
        total = 0
        loop do
          word = read_secluded_word(io)
          total += word.bytesize + 1
          if total > MAX_PROTECTED_BYTES
            raise Error.new("the secluded arguments are longer than " \
                            "#{MAX_PROTECTED_BYTES} bytes")
          end

          break if word.empty?

          words << word
        end

        # One word is the program-name placeholder and nothing else, which is
        # not a command line.
        raise Error.new("the secluded arguments hold no command line") if words.size < 2

        words.shift
        @words = words
        @from_connection = true
        index = 0
        while index < @words.size
          index = word(@words[index], index)
        end
      end

      # One word of that stream, up to its NUL. The ceiling is checked by the
      # caller as the words accumulate, so a peer that never writes a NUL is
      # stopped by the total rather than by an unbounded buffer here.
      private def read_secluded_word(io : IO) : String
        buffer = IO::Memory.new
        loop do
          byte = io.read_byte
          raise Error.new("the secluded arguments ended mid-word") if byte.nil?
          break if byte.zero?
          if buffer.size >= FileList::MAX_PATH
            raise Error.new("a secluded argument is longer than a file list's path")
          end

          buffer.write_byte(byte)
        end

        String.new(buffer.to_slice)
      end

      # When nothing but absorbed words follows the full stop, those words are
      # the names given. A file name is only ever sent, never read as an option,
      # so they are the paths, and the dot directory default in `resolve_paths`
      # does not walk the directory in their place.
      private def absorbed_words_are_the_paths : Nil
        @paths = @absorbed_words if @paths.empty? && !@absorbed_words.empty?
      end

      # The dot directory and the paths under it, checked and completed the
      # way rsync's own server startup does.
      private def resolve_paths : Nil
        raise Error.new("the command line carries no #{DOT.inspect} in front of its paths") if @paths.empty?

        dot = @paths.first
        unless dot == DOT
          raise Error.new("the command line's full stop is #{dot.inspect}, and " \
                          "this port only resolves paths against #{DOT}")
        end
        @paths.shift
        absorbed_words_are_the_paths

        if @sender
          # A sender with no source of its own walks the dot directory, which
          # is what rsync does for a recursive run.
          @paths << DOT if @paths.empty? && @recursive
          raise Error.new("a sender needs a source") if @paths.empty?

          refuse_files_from_sources if @values["files-from"]?
          refuse_size_filters
          refuse_basedirs
        else
          @paths << DOT if @paths.empty?
          if @paths.size > 1
            raise Error.new("a receiver takes one destination, got #{@paths.size}")
          end
          if @values["files-from"]?
            # A *receiving* server builds no list, so it has nothing to do
            # with names it is told about over the connection — rsync never
            # writes that form. It does read a list *file* on this host when
            # the client's list is the remote one (`--files-from=:FILE`),
            # because it is the side that forwards those names back to the
            # client's sender (`do_server_recv`'s
            # `start_filesfrom_forwarding()`).
            if @files_from_path.nil?
              raise Error.new("refusing --files-from=- of a receiving side: the " \
                              "names belong to the side that builds the list")
            end
          end
        end
      end

      # The words of `--secluded-args` reach this side without a shell, so the
      # wildcards in the paths after the full stop are expanded here, as stock's
      # server expands them. Without the letter the shell that started this side
      # has done it. The full stop itself is checked by `resolve_paths`, so it is
      # left alone here.
      private def expand_secluded_paths : Nil
        return unless @paths.first? == DOT

        @paths = [DOT] + @paths[1..].flat_map { |path| expand_secluded(path) }
      end

      # The paths a `--secluded-args` word stands for on this host, as stock
      # rsync's server gets them from `glob_expand`: each component with a
      # wildcard matches the names in the directory it is read from (a `*`
      # matches a leading dot too, and `.` and `..` never match), and the
      # matches are kept only if they exist. A word that matches nothing is
      # kept as written, so the transfer fails on it as it does on stock.
      private def expand_secluded(path : String) : Array(String)
        return [path] unless path.to_slice.any? { |byte| GLOB_CHARACTERS.to_slice.includes?(byte) }

        root = path.starts_with?('/') ? "/" : ""
        bases = [root]
        path[root.size..].split('/').each do |part|
          bases = bases.flat_map do |base|
            if part.to_slice.any? { |byte| GLOB_CHARACTERS.to_slice.includes?(byte) }
              listing(base.empty? ? "." : base).select { |name| RMatch.matches?(part, name) }
                .map { |name| join_path(base, name) }
            else
              [join_path(base, part)]
            end
          end
        end

        found = bases.select { |found_path| present?(found_path) }
        return [path] if found.empty?

        # A match that starts with `-` is absorbed, as a shell-expanded word
        # is by `after_the_stop`, so no name reaches the sender as an option.
        @absorbed_words.concat(found.select { |found_path| absorbed_word?(found_path) })
        found.reject { |found_path| absorbed_word?(found_path) }
      end

      # Whether a name is there, as an entry rather than what it points to. A
      # name behind a directory this side may not search cannot be seen, so it
      # is not there.
      private def present?(path : String) : Bool
        !File.info?(path, follow_symlinks: false).nil?
      rescue File::Error
        false
      end

      # The names in a directory, sorted, and none if it cannot be read: a
      # wildcard that cannot be listed matches nothing.
      private def listing(directory : String) : Array(String)
        Dir.children(directory).sort
      rescue File::Error
        [] of String
      end

      private def join_path(base : String, name : String) : String
        return name if base.empty?

        base.ends_with?('/') ? "#{base}#{name}" : "#{base}/#{name}"
      end

      # A name list is resolved against one source directory, which is what
      # rsync's sender chdirs into before it reads the names.
      private def refuse_files_from_sources : Nil
        return if @paths.size == 1

        raise Error.new("--files-from takes one source directory, got #{@paths.size}")
      end

      # A sending side builds the list, so it is the side a size filter would
      # have to drop entries on. This port has no such filter, and a peer that
      # asked for one would receive files it asked not to have.
      private def refuse_size_filters : Nil
        %w[min-size max-size].each do |name|
          next unless @values[name]?

          raise Error.new("refusing --#{name}: a sending peer cannot drop entries by size here")
        end
      end

      # A basis directory is the receiving side's: it is searched for a copy the
      # sender's file may be measured against, which is a side that holds the
      # destination. Stock rsync writes these onto a receiver's command line and
      # never onto a sender's, so one arriving here is a command line whose
      # meaning this side would have to invent.
      private def refuse_basedirs : Nil
        return if @basedirs.empty?

        raise Error.new("refusing #{@base_mode.label}: a sending side has no " \
                        "destination to look a basis directory up in")
      end

      # One word, and the index after it: an option takes no word of its own,
      # while a `-B` or `-e` ending a cluster and a value word after an option
      # that wants one take the next.
      private def word(word : String, index : Int32) : Int32
        return after_the_stop(word, index) if @past_stop

        if word.starts_with?("--")
          long(word, index)
        elsif word.size > 1 && word.starts_with?('-')
          short(word, @words[index + 1]?) ? index + 2 : index + 1
        elsif word == "-"
          raise Error.new("a bare '-' is neither an option nor a path")
        else
          @past_stop = true if word == DOT
          path(word)
          index + 1
        end
      end

      # The basis-directory options are the only options this parser reads after
      # the full stop, where popt reads any option: the pinned forms of a push
      # carry them there, and a value after one is its own word, as in
      # `--link-dest /old`.
      AFTER_STOP_OPTIONS = %w[compare-dest copy-dest link-dest]

      # A word after the full stop is a path, never an option, apart from those
      # basis options. Without `--secluded-args` the shell that started this side
      # has expanded a wildcard into those words, so a name that starts with `-`
      # (`--delete`, `-e`, `-n`) is one stock's server reads as an option, and
      # `-e` takes the name after it. The port acts on none of them: such a word
      # is absorbed here. A word the client sent over the connection is a path,
      # whatever it starts with, as stock sends it.
      private def after_the_stop(word : String, index : Int32) : Int32
        if word.starts_with?("--") && AFTER_STOP_OPTIONS.includes?(word[2..].partition('=')[0])
          return long(word, index)
        end

        if !@from_connection && absorbed_word?(word)
          @absorbed_words << word
        else
          path(word)
        end
        index + 1
      end

      # A word that stock's server would read as an option after the full stop,
      # which is any `-` word longer than the bare `-`.
      private def absorbed_word?(word : String) : Bool
        word.size > 1 && word.starts_with?('-')
      end

      # A path from the command line: never empty, never carrying a control
      # byte, since both would reach a path call as something other than what
      # the peer meant.
      private def path(word : String) : Nil
        raise Error.new("an empty path is not a transfer") if word.empty?

        reject_control!("path", word)
        @paths << word
      end

      # A long option, which is either a switch or `--name=value`, and the
      # index of the word after it.
      private def long(word : String, index : Int32) : Int32
        name, separator, value = word[2..].partition('=')

        case name
        when "sender"
          raise Error.new("--sender takes no value: #{word.inspect}") unless separator.empty?

          @sender = true
          return index + 1
        when "secluded-args", "protect-args"
          # rsync's two spellings of one switch, and either may be written
          # after `-s` without changing what it says.
          raise Error.new("--#{name} takes no value: #{word.inspect}") unless separator.empty?

          @protect_args = true
          return index + 1
        when "server"
          raise Error.new("--server appears twice: #{word.inspect}")
        end

        return index + 1 if compression_option(name, word, separator, value)
        return index + 1 if fuzzy_option(name, word, separator)
        return index + 1 if append_option(name, word, separator)

        taken = value_word(name, word, separator, index)
        return taken if taken

        plain_option(name, word, separator, value)
        index + 1
      end

      # A value that arrives as a word of its own rather than after `=`: see
      # `VALUE_WORD_OPTIONS`. The two words are one option, so both come off
      # the command line together and the value never reaches `path`. Nil when
      # the option took its value after an `=` or is not one of these at all,
      # which is the index of the word after it otherwise.
      private def value_word(name : String, word : String, separator : String,
                             index : Int32) : Int32?
        return unless separator.empty? && VALUE_WORD_OPTIONS.includes?(name)

        taken = @words[index + 1]?
        if taken.nil? || taken.empty?
          raise Error.new("--#{name} needs a value: #{word.inspect} ends the command line")
        end

        store_value(name, taken)
        index + 2
      end

      # Everything that is not compression: a switch this side acts on, a
      # `--name=value` it reads, or a word it refuses by name.
      private def plain_option(name : String, word : String,
                               separator : String, value : String) : Nil
        if reason = REFUSED[name]?
          raise Error.new("refusing --#{name}: #{reason}")
        end

        if ACCEPTED_SWITCHES.includes?(name)
          raise Error.new("--#{name} takes no value: #{word.inspect}") unless separator.empty?

          @switches << name
          note_switch(name)
          return
        end

        unless ACCEPTED_VALUES.includes?(name)
          raise Error.new("unknown option --#{LogFile.escaped(name)}: this port cannot act on it")
        end
        if separator.empty? || value.empty?
          raise Error.new("--#{name} needs a value: #{word.inspect}")
        end

        store_value(name, value)
      end

      # One option value, checked and kept: a control byte is refused before it
      # reaches a path call or a diagnostic, and the one value that names a
      # file this side would have to open is checked for what it may be.
      private def store_value(name : String, value : String) : Nil
        reject_control!("--#{name} value", value)
        if name == "files-from"
          store_files_from(value)
          return
        end

        if mode = BaseMode.from_option(name)
          store_basedir(mode, name, value)
          return
        end

        if name == "checksum-choice"
          @checksum_choice = checksum_method(value)
          return
        end

        # The one value that is a size rather than a name or a path. It is
        # resolved here, so a value rsync would refuse is refused before a
        # single byte moves, and its spelling is kept for the peer's command
        # line.
        if name == "max-alloc"
          resolved = SizeArg.parse_max_alloc(value)
          if resolved == 0
            raise Error.new("refusing --max-alloc=0: this server always holds an " \
                            "allocation ceiling, and a ceiling of zero would drop it")
          end
          @max_alloc_arg = value
          @max_alloc = resolved
          return
        end

        # A log format is a format, not a name: it is parsed here so an escape
        # this port cannot fill is refused with the option named, before a
        # single byte moves, rather than written into a line a reader would
        # believe. `--out-format` and `--log-format` are rsync's two spellings
        # of the same switch, so they share one field.
        case name
        when "log-file-format"
          LogFile::Format.parse(value, "--log-file-format")
          @values[name] = value
          return
        when "out-format", "log-format"
          # A stock client's `-ii` asks its receiving server for `%i%I`: the `%I`
          # is no escape of a line, only the request to name the unchanged
          # names as well.
          value = take_itemize_all(name, value)
          LogFile::Format.parse(value, "--#{name}")
          @values["out-format"] = value
          return
        end
        # A batch option on a *server's* command line is the recording side's
        # own business, and rsync's server ignores one rather than acting on it
        # ("ignoring --write-batch option sent to server"). `--only-write-batch`
        # is the one it acts on: a push's receiving server reads the file list
        # and the answers, takes no bytes, and changes nothing (see
        # `refuse_batch_on_sender!` for the sending case).
        if name == "only-write-batch"
          @only_write_batch = value
          return
        end
        return if name == "write-batch" || name == "read-batch"

        if name == "modify-window"
          @modify_window = modify_window(value, "--modify-window")
          return
        end

        @values[name] = value
      end

      # A stock client's `-ii` asks its receiving server for `%i%I`: the `%I`
      # is no escape of a line, only the request to name the unchanged names.
      private def take_itemize_all(name : String, value : String) : String
        return value unless name == "log-format" && value.includes?("%I")

        @itemize_all = true
        value.gsub("%I", "")
      end

      # `--files-from` on a server's command line, which is one of two things.
      #
      # A bare `-` means the names arrive over the connection: this side is a
      # sending server whose peer forwards them, which is what a pull with a
      # list of its own writes. Anything else names a file **on this host**
      # that the peer asked for — rsync's `--files-from=:FILE` and
      # `--files-from=HOST:FILE` both strip the prefix before they write the
      # peer's command line, so the reading side is handed a plain path it
      # opens itself. A prefix that still carries a host is a client that
      # forwarded the prefix verbatim, which rsync refuses outright ("The
      # --files-from sent to the server cannot specify a host").
      private def store_files_from(value : String) : Nil
        if value == "-"
          @files_from_path = nil
          @values["files-from"] = value
          return
        end

        source = FilesFrom.parse_argument(value)
        if source.remote?
          raise Error.new("refusing --files-from=#{value.inspect}: the --files " \
                          "from a peer sends the server cannot name a host, only " \
                          "a file this side opens")
        end

        @files_from_path = source.path
        @values["files-from"] = value
      end

      # One alternate basis directory, kept in the order it was given. The
      # three options share one list and one meaning — what happens to a copy
      # that agrees is the family's decision for the whole search order — so a
      # repeat of the same family appends and a second family is refused, which
      # is stock rsync's own answer ("the --copy-dest option conflicts with the
      # --link-dest option").
      private def store_basedir(mode : BaseMode, name : String, value : String) : Nil
        label = "--#{name}"
        if value.empty?
          raise Error.new("#{label} needs a directory: an empty one is no basis")
        end

        existing = @base_mode.label
        if existing && existing != label
          raise Error.new("refusing #{label}: #{existing} is already the " \
                          "basis directory family of this run")
        end

        @base_mode = mode
        @basedirs << value
      end

      # A short option cluster, as rsync writes one: `-logDtpre.iLsfxCIvu`
      # carries seven flags and then the `-e` capability string, which eats
      # the rest of the cluster. Returns whether the next word was taken as a
      # value.
      private def short(cluster : String, next_word : String?) : Bool
        index = 1
        while index < cluster.size
          letter = cluster[index]
          case letter
          when 'e', 'B', '@'
            rest = cluster[(index + 1)..]
            argument = rest.empty? ? next_word : rest
            if argument.nil? || argument.empty?
              raise Error.new("-#{letter} needs a value: -#{LogFile.escaped(cluster)}")
            end

            reject_control!("-#{letter} value", argument)
            case letter
            when 'e' then capabilities(argument)
            when '@' then @modify_window = modify_window(argument, "-#{letter}")
            else          @values["block-size"] = argument
            end
            return rest.empty?
          when 'v'
            # Verbosity changes nothing on the wire; the count is kept for the
            # one thing a receiving server does with it (`Options#verbose`).
            @verbose += 1
            index += 1
          when 'q', '8'
            # Quiet and 8-bit output change nothing on the wire.
            index += 1
          else
            enable(letter)
            index += 1
          end
        end

        false
      end

      # Records one plain short flag, or refuses it with the reason.
      private def enable(letter : Char) : Nil
        if reason = REFUSED_LETTERS[letter]?
          raise Error.new("refusing -#{letter}: #{reason}")
        end
        unless ACCEPTED_LETTERS.includes?(letter)
          raise Error.new("unknown option -#{LogFile.escaped(letter.to_s)}: this port cannot act on it")
        end
        # `-s` is not a flag the roles read: it says the command line continued
        # over the connection, which is read once the words here are done.
        @protect_args = true if letter == 's'

        # A doubled `-X` is not a second helping of the same flag: stock rsync
        # reads it as "copy rsync's own attribute names as data too", which is
        # why it counts here and why it is refused beside `--fake-super`.
        @letters[letter] += 1

        # Several flags have a long negation (`--no-r`, `--no-specials`, …),
        # and stock rsync settles the last spelling on the command line. Keep
        # the state as the words arrive rather than reading the sets at the
        # end, where the order would be lost.
        case letter
        when 'r'
          @recursive = true
        when 'R'
          @relative = true
        when 'W'
          @whole_file = true
        when 'D'
          @devices_enabled = true
          @specials_enabled = true
        when 'U'
          note_atimes
        end
      end

      # The compression options, which are a little state machine of their own:
      # a flag counts, a name names a method, `--no-compress` clears both and a
      # level is a number beside either. Returns whether the word was one of
      # them, so the plain option tables are only consulted for the rest.
      private def compression_option(name : String, word : String,
                                     separator : String, value : String) : Bool
        case name
        when "compress"
          compression_flag(word, separator)
        when "old-compress"
          compression_choice(word, separator, Compression::Zlib)
        when "new-compress"
          compression_choice(word, separator, Compression::Zlibx)
        when "no-compress"
          no_compression(word, separator)
        when "compress-choice"
          named_compression(word, separator, value)
        when "compress-level"
          compression_level(word, separator, value)
        else
          return false
        end

        true
      end

      # `--fuzzy` and its negatives. rsync counts the option rather than
      # setting it — one searches the destination's own directory, a second one
      # adds each alternate basis directory — so the long spelling goes through
      # the same count as the letter does, and `--no-fuzzy`/`--no-y` clear it
      # wherever they appear. A value is refused, which is also what stock rsync
      # does ("--fuzzy=/tmp/x: option does not take an argument"); the
      # directory form is the repeated option beside `--compare-dest` and its
      # siblings, not an argument of its own.
      #
      # Returns whether the word was one of these, so the plain option tables
      # `--append` and `--append-verify`, which are one option in two strengths.
      # rsync's own server counts the words rather than reading a name
      # (`case OPT_APPEND: if (am_server) append_mode++;`), which is why the
      # count is kept here; the named form sets the same bit, so a command line
      # that carries either arrives at the same mode.
      private def append_option(name : String, word : String,
                                separator : String) : Bool
        case name
        when "append"
          raise Error.new("--append takes no value: #{word.inspect}") unless separator.empty?

          @append_mode = @append_mode == AppendMode::Append ? AppendMode::Verify : AppendMode::Append
          true
        when "append-verify"
          raise Error.new("--append-verify takes no value: #{word.inspect}") unless separator.empty?

          @append_mode = AppendMode::Verify
          true
        when "no-append"
          raise Error.new("--no-append takes no value: #{word.inspect}") unless separator.empty?

          @append_mode = AppendMode::Off
          true
        else
          false
        end
      end

      # are only consulted for the rest.
      private def fuzzy_option(name : String, word : String, separator : String) : Bool
        case name
        when "fuzzy"
          raise Error.new("--fuzzy takes no value: #{word.inspect}") unless separator.empty?

          enable('y')
        when "no-fuzzy", "no-y"
          raise Error.new("--#{name} takes no value: #{word.inspect}") unless separator.empty?

          @letters['y'] = 0
        else
          return false
        end

        true
      end

      # `--compress`, the long spelling of `-z`. Like the short flag it counts:
      # rsync reads one `z` as the legacy `zlib` method and a doubled `-zz` as
      # `zlibx`, which is where `compression` below takes the count from.
      private def compression_flag(word : String, separator : String) : Nil
        raise Error.new("--compress takes no value: #{word.inspect}") unless separator.empty?

        enable('z')
      end

      # `--old-compress` and `--new-compress`, which rsync treats as names for
      # `zlib` and `zlibx` rather than as flags: they override whatever `-z`
      # said, whatever order the two arrive in.
      private def compression_choice(word : String, separator : String,
                                     method : Compression) : Nil
        raise Error.new("--#{word[2..]} takes no value: #{word.inspect}") unless separator.empty?
        {% if flag?(:no_zlib) %}
          raise ProtocolError.new("#{NO_ZLIB_MESSAGE}, so it cannot write the #{method} compression method")
        {% end %}

        @compress_choice = method
      end

      # `--no-compress` clears the flag and the name, so a `-z` or a level that
      # comes after it turns compression back on, which is what rsync's own
      # parser leaves behind.
      private def no_compression(word : String, separator : String) : Nil
        raise Error.new("--no-compress takes no value: #{word.inspect}") unless separator.empty?

        @letters['z'] = 0
        @compress_choice = nil
      end

      # `--compress-choice=<method>`, the form that names the stream outright
      # and needs no name list on either side.
      private def named_compression(word : String, separator : String,
                                    value : String) : Nil
        if separator.empty? || value.empty?
          raise Error.new("--compress-choice needs a value: #{word.inspect}")
        end

        reject_control!("--compress-choice value", value)
        @compress_choice = compression_method(value)
      end

      # `--compress-level=<n>`. Any 32-bit value is kept as it arrived: what it
      # means depends on the method, and `CompressionLevel.resolve` is where
      # rsync's clamping and its "level zero turns compression off" live.
      private def compression_level(word : String, separator : String,
                                    value : String) : Nil
        if separator.empty? || value.empty?
          raise Error.new("--compress-level needs a value: #{word.inspect}")
        end

        reject_control!("--compress-level value", value)
        parsed = value.to_i64?
        raise Error.new("--compress-level is not a number: #{value.inspect}") unless parsed
        unless Int32::MIN <= parsed <= Int32::MAX
          raise Error.new("--compress-level is out of range: #{value.inspect}")
        end

        @compress_level = parsed.to_i32
      end

      # The method a `--compress-choice` named, in rsync's own spelling. A name
      # this port cannot write is refused rather than replaced. `auto` names
      # no method: it asks for the name lists, so it clears any choice named
      # earlier and leaves the pick to the negotiation.
      private def compression_method(value : String) : Compression?
        name = value.downcase
        return if name == "auto"
        {% if flag?(:no_zlib) %}
          if name == "zlib" || name == "zlibx"
            raise ProtocolError.new("--compress-choice=#{value.inspect}: #{NO_ZLIB_MESSAGE}")
          end
        {% end %}

        method = COMPRESSION_METHODS[name]?
        unless method
          raise Error.new("refusing --compress-choice=#{value.inspect}: " \
                          "#{value.inspect} is not a compression method this port " \
                          "writes (#{COMPRESSION_METHODS.keys.join(", ")})")
        end

        method
      end

      # The number `--modify-window` or `-@` carries. Any 32-bit value is kept:
      # a positive one is a window in seconds and a negative one asks for the
      # nanoseconds to be compared as well, which is why the sign is the whole
      # of its meaning. A value that is not a number, or one that does not fit,
      # is refused by name rather than clamped into a window nobody asked for.
      private def modify_window(value : String, label : String) : Int32
        parsed = value.to_i64?
        unless parsed
          raise Error.new("#{label} is not a number: #{value.inspect}")
        end
        unless Int32::MIN <= parsed <= Int32::MAX
          raise Error.new("#{label} is out of range (number too large or too small): #{value.inspect}")
        end

        parsed.to_i32
      end

      # The digest a `--checksum-choice` named, in rsync's own spelling. A name
      # this port has no digest for is refused by name rather than replaced by
      # the protocol default: the client would then verify bytes against a
      # digest this side never computed. `auto` names no digest: it asks for
      # the name lists, so the choice is cleared and the pick is negotiated.
      #
      # rsync also accepts a comma to name the transfer digest and the
      # `--checksum` digest apart (`--cc=xxh64,md5`). This port has one digest
      # for both, so the pair is refused rather than half-honoured.
      private def checksum_method(value : String) : Checksum::Algorithm?
        return if value.downcase == "auto"

        if algorithm = Checksum::Algorithm.parse(value)
          return algorithm
        end

        raise Error.new("refusing --checksum-choice=#{value.inspect}: this port " \
                        "has no such digest (it knows #{CHECKSUM_NAMES})")
      end

      # The compression the command line asks for, in rsync's own order: a
      # named method wins, a doubled `-zz` is its own spelling of `zlibx`, and
      # one flag or a level on its own is the legacy `zlib` stream that rsync's
      # parser settles on when no name was given.
      private def compression : Compression
        choice = @compress_choice
        {% unless flag?(:no_zlib) %}
          choice ||= Compression::Zlibx if @letters['z'] > 1
        {% end %}
        return choice if choice

        {% if flag?(:no_zlib) %}
          if @letters['z'] > 0 || !@compress_level.nil?
            raise ProtocolError.new("#{NO_ZLIB_MESSAGE}, so it cannot default to the legacy zlib stream")
          end
        {% else %}
          return Compression::Zlib if @letters['z'] > 0 || !@compress_level.nil?
        {% end %}

        Compression::None
      end

      # The `-e` capability string: a run of letters asking for the
      # protocol-30 features the client knows how to read. What this side
      # announces is derived from them, so the string is kept as it arrived
      # and trusted for nothing else.
      private def capabilities(value : String) : Nil
        raise Error.new("the capability string appears twice") unless @capabilities.empty?
        if value.size > MAX_CAPABILITIES
          raise Error.new("a capability string of #{value.size} bytes is too long")
        end

        @capabilities = value
      end

      # The checksum seed the client named, which is what lets a transfer be
      # replayed. A client that names none leaves the handshake to pick one.
      private def seed : Int32?
        value = @values["checksum-seed"]?
        return unless value

        parsed = number(value, "--checksum-seed")
        unless Int32::MIN <= parsed <= Int32::MAX
          raise Error.new("--checksum-seed is out of range (number too large or too small): #{value.inspect}")
        end

        parsed.to_i32
      end

      # The read deadline `--timeout` asks for, in seconds.
      private def timeout : Time::Span?
        value = @values["timeout"]?
        return unless value

        seconds = number32(value, "--timeout")
        # 0 is no deadline, as stock reads it; a zero span would time out at once.
        seconds.zero? ? nil : seconds.seconds
      end

      private def number(value : String, label : String) : Int64
        parsed = value.to_i64?
        raise Error.new("#{label} is not a number: #{value.inspect}") unless parsed

        parsed
      end

      # Stock rsync's integer options (-t, --timeout, --max-delete,
      # --checksum-seed) are 32-bit C ints, and a value outside that range is
      # refused with "number too large or too small" rather than wrapped or
      # handed on to an unchecked `to_i32`.
      private def number32(value : String, label : String) : Int32
        parsed = number(value, label)
        unless Int32::MIN <= parsed <= Int32::MAX
          raise Error.new("#{label} is out of range (number too large or too small): #{value.inspect}")
        end

        parsed.to_i32
      end

      # Whether a value-less long option was named.
      private def switch?(name : String) : Bool
        @switches.includes?(name)
      end

      # Whether a short flag was given at all: `-x` and `-xx` differ, so the
      # count is what some of them are read as.
      private def letter?(letter : Char) : Bool
        @letters[letter] > 0
      end

      # Whether names keep their place under the transfer root.
      #
      # `--files-from` implies it in rsync's own parser (`options.c`:
      # `relative_paths < 0 ? files_from ? 1 : 0`), whichever side reads the
      # command line, and a client that wanted it off says `--no-relative` —
      # which is the word `ServerArgs` writes for exactly that case, since the
      # `--files-from` it wrote would otherwise turn the prefix back on here.
      private def relative? : Bool
        state = @relative
        return state unless state.nil?

        !@values["files-from"]?.nil?
      end

      # A sending server that is given `--only-write-batch` cannot do what it is
      # asked: its batch file is the one the recording side keeps, and this side
      # opens none. Stock rsync fails the same way, at its first write to the
      # batch (exit 12, RERR_STREAMIO), so the status is the one a caller sees.
      private def refuse_batch_on_sender! : Nil
        return unless @sender && (name = @only_write_batch)

        raise StreamError.new("--only-write-batch=#{name} cannot be honoured by a " \
                              "sending server: it has no batch file to write")
      end

      # The options the roles run with. A stock client always empties
      # `--files-from` into the connection rather than naming a file this
      # side could read, which is what the flag is checked for.
      private def options : Options
        refuse_conflicts!

        # A pair of options that cannot both mean anything is refused here, the
        # way stock rsync's own parser refuses it, so the peer hears a syntax
        # error instead of a handshake followed by a refusal: rsync runs this
        # check on its server command line too (`--inplace cannot be used with
        # --partial-dir`, exit 1).
        shape = shape_options
        settled = Options.new(
          del: delete_mode,
          del_excl: switch?("delete-excluded"),
          # The alternate basis directories and the family they belong to, in
          # the order the peer gave them: a stock client writes one word per
          # directory (`--link-dest /a --link-dest /b`), and the order is the
          # order the receiving side searches them in.
          basedir: @basedirs,
          alt_base_mode: @base_mode,
          # `-b` and `--backup` are the same flag, and `--backup-dir` implies
          # it through `Options#backups?` rather than by being copied in here:
          # the field is what the remote command line spells as `--backup`, and
          # rsync does not write that word for a directory-only run either.
          backup: letter?('b') || switch?("backup"),
          backup_dir: @values["backup-dir"]?,
          backup_suffix: @values["suffix"]?,
          backup_suffix_given: !@values["suffix"]?.nil?,
          dry_run: letter?('n') ? DryRun::Full : DryRun::Disabled,
          only_write_batch: @only_write_batch,
          numeric_ids: switch?("numeric-ids") ? NumericIds::Full : NumericIds::Off,
          one_file_system: @letters['x'],
          max_delete: max_delete,
          bwlimit: bwlimit,
          block_size: block_size,
          max_size: size_limit("max-size"),
          min_size: size_limit("min-size"),
          checksum: letter?('c'),
          checksum_choice: @checksum_choice,
          copy_dirlinks: letter?('k'),
          copy_links: letter?('L'),
          copy_unsafe_links: switch?("copy-unsafe-links"),
          from0: switch?("from0"),
          files_from: !@values["files-from"]?.nil?,
          files_from_source: @files_from_path.try do |path|
            FilesFrom::Source.new(FilesFrom::Origin::Local, path)
          end,
          hard_links: letter?('H'),
          ignore_errors: switch?("ignore-errors"),
          ignore_existing: switch?("ignore-existing"),
          ignore_non_existing: switch?("ignore-non-existing") || switch?("existing"),
          ignore_times: letter?('I') || switch?("ignore-times"),
          keep_dirlinks: letter?('K'),
          noimpdirs: switch?("no-implied-dirs"),
          omit_dir_times: letter?('O'),
          omit_link_times: letter?('J'),
          # `--mkpath` and `--fuzzy` are the receiving side's, and a stock
          # client writes both only onto a receiving peer's command line — but
          # either can reach a sending end through `-M`, and rsync's own sender
          # accepts them there and does nothing with them, because it has no
          # destination to make and no basis to look for. This side reads them
          # in both roles for the same reason: the flag is not dropped, it
          # simply has nothing to act on.
          mkpath: @mkpath,
          fuzzy: @letters['y'],
          partial: switch?("partial"),
          # `--delay-updates` is written only onto a receiving peer's command
          # line, which is the side that stages the files; a sending end keeps
          # the flag and has nothing to do with it, as with `--inplace`.
          delay_updates: @delay_updates,
          # The two directories the receiving side builds its scratch and
          # partial copies in. A stock client only writes them for a push,
          # where this side is the receiver; a client that wrote them for a
          # pull would be asking a sender to keep files it never writes.
          temp_dir: @values["temp-dir"]?,
          partial_dir: @values["partial-dir"]?,
          # `--inplace` is written onto either end's command line by a stock
          # client, and only a receiving end acts on it. A sending end keeps the
          # flag and does nothing with it, which is what rsync's own sender does
          # with the one its pull carries.
          inplace: switch?("inplace"),
          # The three options that shape how a received file is written. A
          # stock client writes `--fsync` and `--preallocate` onto a receiving
          # peer's command line only, and `--open-noatime` onto either end's,
          # but all three are read in both roles: a sending end keeps the flag
          # and has nothing to write, exactly as rsync's own sender does with
          # the ones a pull hands it.
          fsync: switch?("fsync"),
          # The allocation ceiling, with rsync's own default when the client
          # named none, and the caller's spelling kept for the peer's command
          # line.
          max_alloc: @max_alloc || Session::DEFAULT_MAX_ALLOC,
          max_alloc_arg: @max_alloc_arg,
          # The log file and the format its lines carry. `--log-file-format` and
          # `--out-format` are the two formats rsync has: the file's and the
          # caller's own output, which `Receiver#itemize_io` prints here.
          log_file: @values["log-file"]?,
          log_format: @values["log-file-format"]?,
          out_format: @values["out-format"]?,
          itemize_all: @itemize_all,
          verbose: @verbose,
          info: @values["info"]?,
          preallocate: switch?("preallocate"),
          open_noatime: @open_noatime,
          append: @append_mode,
          preserve_gids: letter?('g'),
          preserve_links: letter?('l'),
          preserve_perms: letter?('p'),
          preserve_times: letter?('t'),
          preserve_uids: letter?('o'),
          xattrs: letter?('X') || switch?("xattrs"),
          copy_all_xattrs: @letters['X'] > 1,
          # `--fake-super` is this side's own business, which is why stock rsync
          # leaves it off the command line it hands a peer: it only reaches a
          # server when the client asked for it on the far side
          # (`-M--fake-super`), and then it is read here.
          fake_super: switch?("fake-super"),
          acls: letter?('A') || switch?("acls"),
          dirs: shape[:dirs],
          prune_empty: shape[:prune_empty],
          cvs_exclude: shape[:cvs_exclude],
          list_only: shape[:list_only],
          use_qsort: shape[:use_qsort],
          ignore_missing_args: shape[:ignore_missing_args],
          delete_missing_args: shape[:delete_missing_args],
          force_delete: shape[:force_delete],
          # `-E` is written by a stock client only onto a *receiving* peer's
          # command line, because that is the side that acts on it, so it is
          # read here whichever role this side turned out to be: rsync's own
          # parser does the same, and a sending end simply finds nothing to do
          # with it.
          executability: letter?('E') || switch?("executability"),
          # `--super` is written onto a receiving peer's command line by a
          # client that is root or that asked for it, and `--no-super` is how a
          # super-user turns it back off. It is read in either role and acted on
          # by the receiving one alone.
          super_user: @super_user,
          # The two id maps travel to a receiving peer as one word each, and are
          # applied there — which is here when this side is the receiver.
          usermap: @values["usermap"]?,
          groupmap: @values["groupmap"]?,
          # `--modify-window=N` and `-@N` are one number, and only a receiving
          # peer is ever written one: it is the side that compares stamps.
          modify_window: @modify_window,
          # `--remove-source-files` is 1 and its deprecated spelling is 2,
          # which is rsync's own encoding: the two differ in what a sending
          # side is told about a file the sink already held, so the value has
          # to survive the trip.
          remove_source_files: @removal,
          # `-U` is counted, and a repeated request sets `--open-noatime`, which
          # is the normalization stock rsync documents for `-UU` and
          # `--atimes --atimes`. A stock client writes the letter in both
          # directions, since the field travels in every entry either way, so
          # both roles read it here.
          atimes: @atimes_count,
          recursive: @recursive,
          relative: relative?,
          safe_links: switch?("safe-links"),
          size_only: switch?("size-only"),
          sparse: letter?('S'),
          devices: @devices_enabled,
          specials: @specials_enabled,
          update: letter?('u'),
          whole_file: @whole_file,
        )

        settled.refuse_inplace_conflicts!
        settled.validate_id_maps!
        settled
      end

      # The options this file-list-shape group turns on, read from whichever
      # spelling the peer used.
      #
      # `-d` and `--dirs` are one option, and `-r` wins over it: a stock client
      # writes one or the other, and a command line carrying both means what
      # rsync means by it ("--recursive takes precedence"). The listing and the
      # pruning options are each a flag, and each acts on whichever side of the
      # transfer it reaches. A missing named source is the sender's error to
      # forgive and the receiving side's to act on, and
      # `--delete-missing-args` implies `--ignore-missing-args` ("takes the
      # behavior of the (implied) --ignore-missing-args option a step farther").
      #
      # `--use-qsort` acts on nothing this side does — its list is always in the
      # protocol's own order — but it is read rather than dropped because it is
      # one of the two things that rule a chunked list out in *both* roles
      # (`Options#inc_recurse?`): rsync's own client writes it onto a server's
      # command line when the user asked for `--qsort`, and a server that
      # answered with `CF_INC_RECURSE` would then be chunking a list it was told
      # to build the other way.
      private def shape_options : NamedTuple(dirs: Bool, prune_empty: Bool,
        cvs_exclude: Bool, list_only: Bool, use_qsort: Bool,
        ignore_missing_args: Bool,
        delete_missing_args: Bool,
        force_delete: Bool)
        {
          dirs:                (letter?('d') || switch?("dirs")) && !@recursive,
          prune_empty:         letter?('m') || switch?("prune-empty-dirs"),
          cvs_exclude:         letter?('C') || switch?("cvs-exclude"),
          list_only:           switch?("list-only"),
          use_qsort:           switch?("use-qsort"),
          ignore_missing_args: switch?("ignore-missing-args") || switch?("delete-missing-args"),
          delete_missing_args: switch?("delete-missing-args"),
          force_delete:        switch?("force"),
        }
      end

      # Several options are a switch with a long negation, and stock rsync
      # keeps whichever of the two came last. The parse visits words in order,
      # and letters inside a cluster in order, so keeping the state here makes
      # `--no-r -r` and `-r --no-r` mean what they say (issue 114).
      private def note_switch(name : String) : Nil
        note_list_switch(name)
        note_metadata_switch(name)
        note_mode_switch(name)
      end

      private def note_list_switch(name : String) : Nil
        case name
        when "recursive"            then @recursive = true
        when "no-r", "no-recursive" then @recursive = false
        when "relative"             then @relative = true
        when "no-relative"          then @relative = false
        when "mkpath"               then @mkpath = true
        when "no-mkpath"            then @mkpath = false
        when "delay-updates"        then @delay_updates = true
        when "no-delay-updates"     then @delay_updates = false
        end
      end

      private def note_metadata_switch(name : String) : Nil
        case name
        when "super"           then @super_user = true
        when "no-super"        then @super_user = false
        when "specials"        then @specials_enabled = true
        when "no-specials"     then @specials_enabled = false
        when "atimes"          then note_atimes
        when "no-atimes"       then @atimes_count = 0
        when "open-noatime"    then @open_noatime = true
        when "no-open-noatime" then @open_noatime = false
        end
      end

      private def note_mode_switch(name : String) : Nil
        case name
        when "whole-file"            then @whole_file = true
        when "no-W", "no-whole-file" then @whole_file = false
        when "remove-source-files"   then @removal = 1
        when "remove-sent-files"     then @removal = 2
        when "delete"                then @delete_bare = true
        when "delete-before"         then note_delete_when(DeleteMode::Before)
        when "delete-during"         then note_delete_when(DeleteMode::During)
        when "delete-delay"          then note_delete_when(DeleteMode::Delay)
        when "delete-after"          then note_delete_when(DeleteMode::After)
        end
      end

      # `-U`/`--atimes` counts, and the second occurrence also asks for
      # `--open-noatime`, which is what stock rsync's manual promises for a
      # repeated `-U`. `--no-atimes` clears the count but leaves the explicit
      # noatime flag alone, as stock's parser does.
      private def note_atimes : Nil
        @atimes_count += 1
        @open_noatime = true if @atimes_count > 1
      end

      # Two different explicit delete timings are a syntax error in stock
      # rsync ("You may not combine multiple --delete-WHEN options."); the
      # same word repeated is harmless, as is a bare `--delete` beside one.
      private def note_delete_when(mode : DeleteMode) : Nil
        existing = @delete_when
        if existing && existing != mode
          raise Error.new("You may not combine multiple --delete-WHEN options.")
        end

        @delete_when = mode
      end

      # The pairs of options this side cannot give one meaning. They are refused
      # where the command line is read, so the peer hears a syntax error instead
      # of a handshake followed by a refusal.
      #
      # Both are conflicts stock rsync names itself: "-XX" keeps privileged
      # metadata in attributes where "--fake-super" *copies* attributes as data,
      # and "--super" and "--fake-super" are one value in its parser (`am_root`,
      # 2 and -1), so a command line carrying both means whichever came last.
      private def refuse_conflicts! : Nil
        if switch?("fake-super") && @letters['X'] > 1
          raise Error.new("--fake-super conflicts with -XX")
        end
        if @super_user && switch?("fake-super")
          raise Error.new("--super conflicts with --fake-super: one applies " \
                          "privileged metadata, the other keeps it in attributes")
        end
      end

      # `--delete` and how it is timed. A client that names no timing sends
      # the bare flag — stock rsync's own client writes it that way at every
      # protocol — and it stays untimed here: the protocol settles whether it
      # is a before-run or a during-run (`DeleteMode#settled`), which is what
      # rsync's server does with the same word.
      private def delete_mode : DeleteMode
        if timing = @delete_when
          return timing
        end
        return DeleteMode::Unspecified if @delete_bare

        DeleteMode::None
      end

      # `--bwlimit` travels in KiB per second, the unit rsync writes; the
      # roles pace themselves in bytes. Its default suffix is KiB, so a bare
      # number is multiplied by 1024, and an explicit suffix (`1m`, `1K`) is
      # read by the same grammar rsync uses. The size parser checks the range
      # before scaling, so a huge value is refused with "too large" rather
      # than raising an unhandled `OverflowError` out of `Server.run`.
      private def bwlimit : Int64
        value = @values["bwlimit"]?
        return 0_i64 unless value

        SizeArg.parse_size(value, "bwlimit", 0_i64, 'K')
      end

      # `--max-size` or `--min-size` in bytes, -1 when absent. A stock client
      # writes the byte count, and a suffix is read the way the client reads it.
      private def size_limit(name : String) : Int64
        value = @values[name]?
        return -1_i64 unless value

        SizeArg.parse_size(value, "--#{name}", 0_i64)
      end

      # `-B`, in its long spelling, read through rsync's size grammar so
      # `1K`, `1m` and fractions work and a negative value is refused here.
      # The ceiling is the protocol's, 128 KiB from 30 and 512 MiB below it
      # (issue 113); `Server` passes the version it announces, and a standalone
      # parse uses the newest, as stock rsync's server does before a handshake.
      private def block_size : Int64
        value = @values["block-size"]?
        return 0_i64 unless value

        ceiling = BlockBuilder.max_block_size(@protocol)
        text = BlockBuilder.max_block_size_text(@protocol)
        parsed = begin
          SizeArg.parse_size(value, "block-size", 0_i64)
        rescue error : Error
          message = error.message.to_s
          if message.includes?(" is too large") && !message.includes?("max:")
            raise Error.new("#{message} (max: #{text})")
          end
          raise error
        end
        if parsed > ceiling
          raise Error.new("--block-size=#{value} is too large (max: #{text})")
        end
        parsed
      end

      # `--max-delete`: absent is no limit, and rsync spells "delete nothing"
      # as -1 (a stock client turns its own 0 into -1 before it sends), so any
      # negative number reads as 0, the cap that lets nothing through.
      private def max_delete : Int64?
        value = @values["max-delete"]?
        return unless value

        limit = number32(value, "--max-delete")
        limit < 0 ? 0_i64 : limit.to_i64
      end

      # Rejects a control byte before it reaches a path call or a diagnostic.
      private def reject_control!(label : String, value : String) : Nil
        value.to_slice.each_with_index do |byte, index|
          next unless byte < 0x20 || byte == 0x7f

          code = byte.to_s(16).rjust(2, '0')
          raise Error.new("#{label} holds a control byte (0x#{code}) at offset " \
                          "#{index}: #{value.inspect}")
        end
      end
    end
  end
end
