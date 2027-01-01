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
  # The server half of one rsync connection: the peer of a stock client, run
  # over an IO pair rather than through any transport.
  #
  # A client starts this side with a remote command line (see `ServerArgv`),
  # announces its protocol version and waits. From there the work is the two
  # roles this port already had, with the server's own preamble in front:
  #
  # * the handshake answers with this side's version, its protocol-30
  #   compatibility flags and a checksum seed (`Handshake.server`);
  # * the server frames everything it writes and, from protocol 30, reads
  #   frames as well, which `Handshake.server` turns on and nothing else has
  #   to think about;
  # * a sending server reads the peer's filter list before it builds its own,
  #   and a receiving server reads the peer's only when its options asked for
  #   one — the direction rsync's `start_server()` gives each side, and the
  #   opposite of a client's, which writes its list and reads none;
  # * the exit status is rsync's, and an error is announced to the peer the
  #   way rsync announces one, so a client reports a failed transfer instead
  #   of a broken pipe.
  #
  # Nothing here decides how a peer is reached: stdin and stdout by default,
  # any IO pair for a caller that has its own channel.
  class Server
    # rsync's `RERR_*` codes, the subset a server can settle on.
    EXIT_OK          =  0
    EXIT_SYNTAX      =  1 # RERR_SYNTAX: the command line was wrong
    EXIT_PROTOCOL    =  2 # RERR_PROTOCOL: the peer broke the protocol
    EXIT_UNSUPPORTED =  4 # RERR_UNSUPPORTED: a name the peer offered was refused
    EXIT_FILESELECT  =  3 # RERR_FILESELECT: the file list cannot land where asked
    EXIT_FILEIO      = 11 # RERR_FILEIO: a local file could not be reached
    EXIT_STREAMIO    = 12 # RERR_STREAMIO: the stream itself failed
    EXIT_PARTIAL     = 23 # RERR_PARTIAL: some entries did not transfer
    EXIT_VANISHED    = 24 # RERR_VANISHED: files vanished before transfer
    EXIT_DEL_LIMIT   = 25 # RERR_DEL_LIMIT: --max-delete stopped the deletions
    EXIT_SIGNAL      = 20 # RERR_SIGNAL: the run was stopped (`#stop`)

    # The protocol this side announces unless a caller says otherwise. The
    # peer answers with its own and both settle on the lower one, so this is
    # the newest version this port speaks rather than a surprise.
    DEFAULT_PROTOCOL = Session::SUPPORTED_MAX

    # The seed a server picks when the client did not name one, from
    # `setup_protocol()`: the clock and the process, which keeps a replayed
    # transfer's checksums from matching anything else. The clock is narrowed
    # with wrapping: a checked `to_i32` raises `OverflowError` from 2038 on.
    def self.pick_seed : Int32
      (Time.utc.to_unix.to_i32! ^ (Process.pid.to_i32 << 6))
    end

    # Reads and answers one connection, and returns the status this side
    # exits with. `words` is what the remote login shell left after the
    # program name, exactly as `ARGV` holds it.
    def self.run(words : Array(String) = ARGV, input : IO = STDIN,
                 output : IO = STDOUT, diagnostics : IO = STDERR,
                 protocol : Int32 = DEFAULT_PROTOCOL) : Int32
      new(words, input, output, diagnostics, protocol).run
    end

    # The peer's diagnostics, which is where a server says what went wrong:
    # its own output stream carries the protocol, so a message written there
    # would be read as data.
    getter diagnostics : IO

    # The status this side settled on, EXIT_OK until the run ends otherwise.
    getter status : Int32

    # The connection's negotiated state, or nil before the handshake and
    # after the run, when there is no peer left to report to.
    @session : Session?

    # The sending role this run performed, or nil when the command line named a
    # receiving one or the run never started. A caller that reports on what a
    # server did reads the counters here: `Sender#stats`, and the chunk count a
    # chunked file list carries (`Sender#chunks_written`).
    getter sender : Sender?

    # The receiving role this run performed, or nil in a sending run. The same
    # counters live on it, with `Receiver#chunks_received` for a list that
    # arrived in chunks.
    getter receiver : Receiver?

    def initialize(@words : Array(String), input : IO, output : IO,
                   @diagnostics : IO, @protocol : Int32 = DEFAULT_PROTOCOL)
      @streams = Streams.new(input, output)
      # Crystal's `STDOUT` and `STDERR` end the process at the first write to a
      # pipe nobody reads, so a client that went away could end a run before it
      # cleaned up. Here such a write fails like any other.
      {output, @diagnostics}.each do |stream|
        stream.exit_on_broken_pipe = false if stream.is_a?(IO::FileDescriptor)
      end
      @session = nil
      @sender = nil
      @receiver = nil
      @status = EXIT_OK
      @stop_lock = Mutex.new
      @stop_requested = false
    end

    # Asks this run to end now, which is what a server program calls from its
    # own `Signal::HUP`, `TERM` and `INT` traps (the library installs none):
    #
    #     server = OpenRsyncCrystalCore::Server.new(ARGV, STDIN, STDOUT, STDERR)
    #     {Signal::HUP, Signal::TERM, Signal::INT}.each { |s| s.trap { server.stop } }
    #     exit server.run
    #
    # It may be called from any fiber or thread, at any time: before `#run`
    # (which then returns at once), while the run is blocked on the peer or in
    # the middle of a file, and after it ended (where it does nothing). A second
    # call does nothing either, and it never waits: `#run` is what returns.
    #
    # The run ends through the error path a closed connection takes, so a file
    # that was being received is kept or removed as it is then (stock rsync
    # 3.5.0 does the same on SIGHUP, SIGTERM and SIGINT), and the status is
    # `EXIT_SIGNAL`, 20, which the peer is told of from protocol 31 as stock
    # does. Below protocol 31 there is no message for it, so the peer only sees
    # the stream end. A read or write that is blocked is woken by closing the
    # input, and the output as well when a write is in progress; the status
    # message is then not delivered.
    def stop : Nil
      @stop_lock.synchronize do
        @stop_requested = true
        @session.try(&.wire.stop(close_io: false))
        @streams.stop
      end
    end

    # Drives one connection from the command line to the closing goodbye.
    def run : Int32
      # `--secluded-args` moves the tail of this command line onto the
      # connection, so the stream is handed to the parser: the words arrive
      # before the version banner and are read before anything else.
      invocation = ServerArgv.parse(@words, @streams, @protocol)
      session = open_session(invocation)
      run_role(session, invocation)
      session.close
      @status
    rescue error : RefusedName
      fail(error.message, error.exit_status)
    rescue error : LocalFileError
      # A directory the destination needs could not be made or reached (issue 9).
      fail(error.message, error.exit_status)
    rescue error : DestinationNotDirectory
      fail(error.message, error.exit_status)
    rescue error : Backup::Refused
      # A `--backup-dir` that cannot take the copies: stock's line and status
      # (issue 262).
      fail(error.message, error.exit_status)
    rescue error : ProtocolError
      fail(error.message, EXIT_PROTOCOL)
    rescue error : Stopped
      fail(error.message, EXIT_SIGNAL)
    rescue error : StreamError
      fail(error.message, EXIT_STREAMIO)
    rescue error : Error
      # A refusal from the command line or from a role: rsync's own code for
      # a request it will not act on.
      fail(error.message, EXIT_SYNTAX)
    rescue error : File::Error
      fail("a local file could not be reached: #{error.message}", EXIT_FILEIO)
    rescue error : IO::Error
      fail("the connection failed: #{error.message}", EXIT_STREAMIO)
    end

    # The handshake, and the protocol-30 flags the client's `-e` string asks
    # for. The seed is the client's when it named one, so a transfer with
    # `--checksum-seed` can be replayed.
    #
    # When the client's `-e` string carries `v`, the handshake also exchanges
    # the checksum and compression name lists and settles on them, exactly as
    # a stock server does (issue 296): a bare `-z` then negotiates the best
    # method both ends offer instead of falling back to the legacy stream,
    # and an unnamed checksum settles on xxHash rather than the protocol
    # default. A named `--compress-choice` or `--checksum-choice` skips its
    # list on both ends, because the name travelled on this command line.
    # Without `v` — and below protocol 30, where there is no flag word at
    # all — nothing is negotiated: a bare `-z` is the legacy `zlib` stream
    # the peer already settled on, applied below from the command line.
    #
    # Incremental recursion is the one capability this side answers rather than
    # asks for, and two halves of one question decide it: the client's `i`
    # letter (rsync's own test in `set_allow_inc_recurse()`) and the options on
    # this side's own command line, measured with the role this side performs.
    # A *receiving* server cannot carry a list that arrives mid-transfer under a
    # delete timing that needs the sink settled first, `-m` or
    # `--delay-updates`; a sending server is not narrowed by any of them. The
    # session is built from that answer, because it is what lets it honour
    # `CF_INC_RECURSE` (`Session#supported_flags`), and `Handshake.server_flags`
    # announces the flag from the same field. A client that did not ask — or
    # that asked for something this side cannot chunk — is answered with one
    # whole list, in either role.
    private def open_session(invocation : ServerArgv::Invocation) : Session
      session = Session.new(Wire.new(@streams), local_version: @protocol,
        wants_compression: negotiates_compression?(invocation),
        compression_choice: invocation.compression_choice,
        compression_level_request: invocation.compression_level_request,
        compression_workers: invocation.options.compression_workers,
        inc_recurse_requested: announces_inc_recurse?(invocation),
        checksum_choice: invocation.options.checksum_choice,
        generator_messages: reports_per_file?(invocation))
      @stop_lock.synchronize do
        @session = session
        session.wire.stop(close_io: false) if @stop_requested
      end
      session.wire.timeout = invocation.timeout
      Handshake.server(session, invocation.seed || Server.pick_seed,
        invocation.capabilities)
      apply_compression(session, invocation)
      refuse_fuzzy(session, invocation)
      refuse_atimes(session, invocation)
      refuse_attributes(session, invocation)
      refuse_block_size(session, invocation)
      session
    end

    # Whether this side may speak a chunked file list: the client's `i` letter
    # *and* the options on this command line, measured with the role this side
    # is about to perform. rsync's server reads the same halves —
    # `set_allow_inc_recurse()` narrows `allow_inc_recurse` to zero when the
    # client's letters hold no `i`, when the run is not recursive, when the sort
    # routine is `--use-qsort`, and when a *receiving* side's delete timing,
    # `-m` or `--delay-updates` needs the whole list before the first byte — and
    # announces `CF_INC_RECURSE` from that one value. A sending server is not
    # narrowed by the last of those: a stock client that pulls with
    # `--delete-before` keeps its own letter, and this side writes the chunks it
    # asked for.
    private def announces_inc_recurse?(invocation : ServerArgv::Invocation) : Bool
      # A chunked list is a protocol-30 layout, and a client below that version
      # writes no capability string at all.
      return false if @protocol < 30
      return false unless CompatFlags.asks_inc_recurse?(invocation.capabilities)

      role = invocation.sender? ? TransferRole::Sender : TransferRole::Receiver
      invocation.options.inc_recurse?(@protocol, role)
    end

    # Whether the peer's writes are framed below protocol 30, which only happens
    # when this side *sends* to a client that has to report per-file success
    # (`--remove-source-files`): that client frames everything it writes, so a
    # raw read here would take the first frame header as an index.
    #
    # A *receiving* server is the other way round and must not ask: its peer is
    # a stock client's sender, which writes raw until protocol 30 whatever its
    # options say, and this side's own writes are framed at every version
    # anyway, so the success reports it sends need no agreement at all.
    private def reports_per_file?(invocation : ServerArgv::Invocation) : Bool
      invocation.sender? && invocation.options.removes_sources?
    end

    # Whether the session built for this command line should take part in the
    # compression name list at all. It is the `v` letter again: a client that
    # asked for the lists and named no method has a name to agree on, and a
    # named method needs no list. Below protocol 30 there is no `v` word to
    # read the letter from, and nothing is negotiable.
    private def negotiates_compression?(invocation : ServerArgv::Invocation) : Bool
      return false if @protocol < 30
      return false unless CompatFlags.asks_negotiate_names?(invocation.capabilities)
      return false unless invocation.compression_choice.nil?

      !invocation.compression.none?
    end

    # `--fuzzy` is refused below protocol 29, which is stock rsync 3.5.0's own
    # rule ("--fuzzy requires protocol 29 or higher"). Its check sits in the
    # handshake, so a pull that keeps the option to itself is refused as well as
    # a push that hands it to the peer, and this side settles the same question
    # here, where the negotiated version is known. A receiving server reaches it
    # a second time through `FuzzyBasis.for`; this is what covers a *sending*
    # server, which has no basis to look for but a command line that asked for
    # one regardless.
    private def refuse_fuzzy(session : Session,
                             invocation : ServerArgv::Invocation) : Nil
      return unless invocation.options.fuzzy?
      return if session.protocol >= 29

      raise Error.new("refusing --fuzzy: it needs protocol 29 or higher, and " \
                      "this run settled on #{session.protocol}")
    end

    # `-U` is refused below protocol 28, where the flag word is one byte and the
    # bit that abbreviates a repeated access time has nowhere to go, so the
    # writer would leave out a value its reader still looks for. Stock rsync
    # 3.5.0 writes that broken list rather than refusing (measured at 27: the
    # peer's list desynchronises), which is why this side settles the question
    # here, once the negotiated version is known, instead of trusting the
    # client's command line.
    private def refuse_atimes(session : Session,
                              invocation : ServerArgv::Invocation) : Nil
      return unless invocation.options.preserve_atimes?
      return if session.protocol >= 28

      raise Error.new("refusing --atimes: access times need protocol 28 or " \
                      "higher, and this run settled on #{session.protocol}")
    end

    # `-X` and `-A` put attribute and ACL blocks in the file list, spelled with
    # the byte-reduced integers protocol 30 added. The client builder refuses
    # either below 30 before it spawns a peer, but a server cannot trust its
    # peer to have done that, so the negotiated version decides here in both
    # roles.
    private def refuse_attributes(session : Session,
                                  invocation : ServerArgv::Invocation) : Nil
      return if session.protocol >= 30

      if invocation.options.carries_attributes?
        raise Error.new("refusing --xattrs: extended attributes need protocol " \
                        "30 or higher, and this run settled on #{session.protocol}")
      end
      if invocation.options.acls
        raise Error.new("refusing --acls: access control lists need protocol " \
                        "30 or higher, and this run settled on #{session.protocol}")
      end
    end

    # `-B` is bounded by the protocol's ceiling, 128 KiB from protocol 30 and
    # 512 MiB below it, which is stock rsync's `MAX_BLOCK_SIZE`. The command
    # line parse can only refuse the universal ceiling, so the negotiated
    # version settles the rest here, before a block list is built.
    private def refuse_block_size(session : Session,
                                  invocation : ServerArgv::Invocation) : Nil
      size = invocation.options.block_size
      return if size <= BlockBuilder.max_block_size(session.protocol)

      raise Error.new("--block-size=#{size} is too large " \
                      "(max: #{BlockBuilder.max_block_size_text(session.protocol)})")
    end

    # The compression the argv asked for, as the session's stream, for the
    # runs the handshake settled nothing for: below protocol 30, a client
    # that did not ask for `v`, and a named `--compress-choice` the
    # handshake left plain (a zlib level of zero, stock's off switch,
    # settles the named method to none there too). A `-z`
    # and a level on their own are the legacy `zlib` method, and
    # `--no-compress` is none; the level rides along as the request
    # `CompressionLevel.resolve` reads, so a zlib level of zero leaves this
    # side plain exactly as it leaves the peer. The same argv names the same
    # stream a stock peer writes.
    private def apply_compression(session : Session,
                                  invocation : ServerArgv::Invocation) : Nil
      return if session.compress?

      method = invocation.compression_choice || invocation.compression
      return if method.none?

      session.settle_compression(method, invocation.compression_level_request)
    end

    # The role the command line asks for. A sending server reads the peer's
    # filter list before anything else, and the names of a `--files-from`
    # list that arrives over the connection, both of which travel unframed
    # below protocol 31 — so the draining fiber starts after them, not before.
    #
    # A `--files-from` list that names a *file* is this host's, and the side
    # that reads it is whichever side that file is: a sending server uses the
    # names for its own list, and a receiving server forwards them back to the
    # client's sender, which is the side that builds a push's list
    # (`do_server_recv` in `main.c`).
    private def run_role(session : Session, invocation : ServerArgv::Invocation) : Nil
      options = invocation.options
      rules = Rules.new
      if invocation.sender?
        rules.read(session.wire, session.protocol)
        names = list_names(session, options, comments: true)
        session.wire.start_reader
        sender = Sender.new(session, options, invocation.paths, rules, names,
          server: true)
        @sender = sender
        sender.diagnostics = @diagnostics
        sender.run
        @status = sender.errors.zero? ? (sender.vanished.zero? ? EXIT_OK : EXIT_VANISHED) : EXIT_PARTIAL
      else
        names = list_names(session, options, comments: false)
        session.wire.start_reader
        dest = invocation.paths.first
        # No arguments are held against the client's list: a push is limited
        # by the destination the client named, not by what it sends.
        receiver = Receiver.new(session, options, dest, rules, names,
          sources: nil, server: true, dest: dest)
        @receiver = receiver
        receiver.diagnostics = @diagnostics
        receiver.run
        # Stock settles 23 over 24 over 25 when more than one applies (measured).
        @status = if !receiver.errors.zero?
                    EXIT_PARTIAL
                  elsif receiver.vanished?
                    EXIT_VANISHED
                  elsif receiver.delete_limit_reached?
                    EXIT_DEL_LIMIT
                  else
                    EXIT_OK
                  end
      end
    end

    # The names a `--files-from` list on this side's command line holds, or
    # nil when it holds none.
    #
    # A file the client named is read here, under the bounds `FilesFrom`
    # keeps, and its entries are cleaned the way a list file's are (rsync
    # applies `sanitize_path()` to a list *it* reads, and only a list that
    # arrives over the connection is forwarded verbatim). A file that cannot
    # be opened is a command line this side cannot act on, so it is rsync's
    # own exit 1 rather than the 11 a failed transfer source gives.
    #
    # `comments` is false for a receiving server: it forwards the list to the
    # client rather than building one, and stock keeps a forwarded list's
    # comment lines as names.
    private def list_names(session : Session, options : Options, comments : Bool) : Array(FilesFrom::Name)?
      return unless options.files_from

      case path = options.files_from_path
      when nil
        read_names(session)
      else
        begin
          FilesFrom.read_file(path, options.from_delimiter, comments)
        rescue error : File::Error
          raise Error.new("--files-from: #{path}: #{error.message}")
        end
      end
    end

    # The names a `--files-from` list carries, read from the connection the
    # way rsync's sender reads them: NUL separated, ended by an empty name,
    # and unframed below protocol 31, where the peer turns its framing off for
    # exactly this stretch. The names are relative to the single source
    # directory, which is what the caller resolves them against.
    private def read_names(session : Session) : Array(FilesFrom::Name)
      wire = session.wire
      # Below protocol 31 the peer writes them unframed, so this side reads
      # them unframed for the same stretch. The draining fiber is not running
      # yet, which is what makes the window possible.
      return wire.raw_reads { FilesFrom.read_connection(wire) } if session.protocol < 31

      FilesFrom.read_connection(wire)
    end

    # Reports a failure the way a server reports one: the diagnostic goes to
    # the peer's stderr, where a client shows it, and the code is announced on
    # the connection from protocol 31, which is what settles the client's own
    # exit status instead of leaving it to read a truncated stream.
    private def fail(message : String?, status : Int32) : Int32
      complain(message) if message
      announce(status)
      @status = status
    end

    private def complain(message : String) : Nil
      @diagnostics.puts("openrsync-crystal-core: #{printable(message)}")
      @diagnostics.flush
    rescue IO::Error
      # A closed diagnostic stream is not worth failing the run twice over.
    end

    # A diagnostic is one line of text, so any raw control byte a message
    # carries is written as `\#ooo` instead of reaching a terminal or
    # injecting another line.
    private def printable(message : String) : String
      String.build do |io|
        message.each_byte do |byte|
          if byte < 0x20_u8 || byte == 0x7f_u8
            io << "\\#" << byte.to_s(8).rjust(3, '0')
          else
            io.write_byte(byte)
          end
        end
      end
    end

    # Tells the peer this side is stopping with `status`, ported from the
    # announcement `exit_cleanup()` makes: a message carrying the code on the
    # framed channel, which only means anything from protocol 31 on, where the
    # peer reads the four bytes as its own exit status. Below that the same
    # message is empty or absent, so nothing is sent and the peer learns of
    # the failure from the stream ending and from our own exit status.
    private def announce(status : Int32) : Nil
      session = @session
      return unless session
      return unless session.protocol >= 31
      return unless session.wire.multiplex_writes?

      session.wire.reporting_stop do
        session.wire.write_int(status, IOTag::ErrorExit)
        session.wire.flush
      end
    rescue IO::Error
      # The peer is gone; there is nobody left to tell.
    end

    # The two pipes a remote shell hands this side, as the one duplex stream
    # the protocol reads and writes.
    class Streams < IO
      include TimedRead

      def initialize(@input : IO, @output : IO)
        @stopped = Atomic(Int32).new(0)
        @writing = Atomic(Int32).new(0)
      end

      def read(slice : Bytes) : Int32
        raise Stopped.new("the run was asked to stop") if @stopped.get == 1

        @input.read(slice)
      rescue error : IO::Error
        raise Stopped.new("the run was asked to stop", cause: error) if @stopped.get == 1

        raise error
      end

      def write(slice : Bytes) : Nil
        @writing.add(1)
        begin
          @output.write(slice)
        ensure
          @writing.sub(1)
        end
      end

      # Wakes whatever is blocked on either stream: the input is closed so a
      # read fails, and the output is closed too when a write is in progress,
      # because a peer that stopped reading would hold it forever. With no write
      # in progress the output stays open for the status message a stopping
      # server owes its peer.
      def stop : Nil
        @stopped.set(1)
        close_quietly(@input)
        close_quietly(@output) if @writing.get > 0
      end

      private def close_quietly(io : IO) : Nil
        io.close unless io.closed?
      rescue IO::Error
      end

      # Forwards the deadline to the pipe the peer's bytes come from, so
      # `Wire#timeout` reaches a child process as it reaches a descriptor.
      def read_timeout=(value : Time::Span?) : Time::Span?
        if fd = @input.as?(IO::FileDescriptor)
          fd.read_timeout = value
        elsif timed = @input.as?(TimedRead)
          timed.read_timeout = value
        end
        value
      end

      def flush : Nil
        @output.flush
      end
    end
  end
end
