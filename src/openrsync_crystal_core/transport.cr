module OpenRsyncCrystalCore
  # How the protocol reaches a peer, following the plan's Transport shape: a
  # duplex stream for the protocol bytes, the peer's stderr, and its exit
  # status.
  #
  # Nothing here knows about ssh or SSM. The transport shards build the
  # command line and hand it over; tests use the same class to drive a stock
  # `rsync --server` over pipes.
  module Transport
    # A peer process started from an argv. Writing goes to its stdin, reading
    # comes from its stdout, and #stderr is the peer's own diagnostics, which
    # matter because errors are reported there before framing starts.
    class Child < IO
      include TimedRead

      # How long #close waits for the peer to exit on its closed pipes before
      # killing it. Bounded so a wedged or hostile peer cannot keep a caller
      # stuck in teardown.
      CLOSE_TIMEOUT = 5.seconds

      # The argv the peer was started with.
      getter command : Array(String)

      # The peer's stderr, for callers that want to surface its complaints.
      getter stderr : IO

      @process : ::Process
      @closed : Bool
      @reaped : Bool
      @exit_code : Int32?

      def initialize(command : Array(String))
        raise ArgumentError.new("empty command") if command.empty?

        @command = command
        @process = ::Process.new(command[0], command[1..],
          input: ::Process::Redirect::Pipe,
          output: ::Process::Redirect::Pipe,
          error: ::Process::Redirect::Pipe)
        @stderr = @process.error
        @closed = false
        @reaped = false
        @exit_code = nil
      end

      # The peer's process id, for callers that need to signal or watch it.
      def pid : Int64
        @process.pid
      end

      def read(slice : Bytes) : Int32
        @process.output.read(slice)
      end

      def write(slice : Bytes) : Nil
        @process.input.write(slice)
      end

      # Forwards a read deadline to the pipe the peer's output comes from, so
      # `Wire#timeout` reaches a child process as it reaches a bare descriptor.
      def read_timeout=(value : Time::Span?) : Time::Span?
        @process.output.read_timeout = value
      end

      # Flushes the peer's input, the direction this side writes.
      def flush : Nil
        @process.input.flush
      end

      # Whether #close has run.
      def closed? : Bool
        @closed
      end

      # Closes the peer's stdin, which is how a client says "no more requests".
      def close_write : Nil
        @process.input.close
      end

      # Closes the three pipes and reaps the peer. Idempotent: a second call
      # does nothing, and a peer that already exited (through #wait) has
      # nothing left to collect. A peer that ignores its closed input is
      # killed after #CLOSE_TIMEOUT, so teardown cannot hang forever.
      def close : Nil
        return if @closed
        @closed = true

        @process.input.close unless @process.input.closed?
        @process.output.close unless @process.output.closed?
        @process.error.close unless @process.error.closed?

        reap(CLOSE_TIMEOUT) unless @reaped
      end

      # Waits for the peer to exit and returns its status. A peer a previous
      # #wait or #close already collected does not wait again: the code that
      # was seen comes back, so no wait ever reaps twice.
      def wait : Int32
        code = @exit_code
        return code unless code.nil?

        status = @process.wait
        remember(status.normal_exit? ? status.exit_code : -1)
      end

      # Waits with a deadline, then kills the peer and returns -1. The peer is
      # always reaped before this returns, so a wedged process cannot outlive
      # the call as a zombie. A peer a previous #wait or #close already
      # collected is not waited on again: #wait would fail with "no such
      # process", so the code that was seen comes back instead.
      def wait(timeout : Time::Span) : Int32
        code = @exit_code
        return code unless code.nil?

        reap(timeout)
      end

      # Terminates the peer without waiting for it.
      def terminate : Nil
        @process.terminate
      end

      # Waits up to `timeout` for the peer, then sends it SIGKILL and waits
      # for that to be collected. SIGKILL cannot be caught, so the second wait
      # always completes; there is no path that returns before reaping. A wait
      # that fails (a peer reaped under us) closes the channel and reads as
      # -1, rather than escaping this method as an exception.
      private def reap(timeout : Time::Span) : Int32
        channel = Channel(Int32).new(1)
        spawn do
          status = @process.wait
          channel.send(status.normal_exit? ? status.exit_code : -1)
        rescue
          # A peer reaped under us cannot report a status; the caller reads
          # the closed channel as -1.
          channel.close
        end

        select
        when code = channel.receive?
          remember(code || -1)
        when timeout(timeout)
          kill
          remember(channel.receive? || -1)
        end
      end

      # Sends SIGKILL, ignoring a peer that already exited while the deadline
      # ran out and has nothing left to signal.
      private def kill : Nil
        @process.terminate(graceful: false)
      rescue RuntimeError
        # Nothing to signal: the peer exited while the deadline ran out.
      end

      private def remember(code : Int32) : Int32
        @reaped = true
        @exit_code = code
        code
      end
    end
  end
end
