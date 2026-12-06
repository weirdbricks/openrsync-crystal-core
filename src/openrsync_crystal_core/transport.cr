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
      # The argv the peer was started with.
      getter command : Array(String)

      # The peer's stderr, for callers that want to surface its complaints.
      getter stderr : IO

      @process : ::Process

      def initialize(command : Array(String))
        raise ArgumentError.new("empty command") if command.empty?

        @command = command
        @process = ::Process.new(command[0], command[1..],
          input: ::Process::Redirect::Pipe,
          output: ::Process::Redirect::Pipe,
          error: ::Process::Redirect::Pipe)
        @stderr = @process.error
      end

      def read(slice : Bytes) : Int32
        @process.output.read(slice)
      end

      def write(slice : Bytes) : Nil
        @process.input.write(slice)
      end

      # Closes the peer's stdin, which is how a client says "no more requests".
      def close_write : Nil
        @process.input.close
      end

      # Waits for the peer to exit and returns its status.
      def wait : Int32
        status = @process.wait
        status.normal_exit? ? status.exit_code : -1
      end

      # Waits with a deadline, then kills the peer and returns -1. Used by
      # tests so a wedged peer cannot hang the suite.
      def wait(timeout : Time::Span) : Int32
        channel = Channel(Int32).new(1)
        spawn do
          status = @process.wait
          channel.send(status.normal_exit? ? status.exit_code : -1)
        end

        select
        when code = channel.receive
          code
        when timeout(timeout)
          @process.terminate
          -1
        end
      end

      # Terminates the peer without waiting for it.
      def terminate : Nil
        @process.terminate
      end
    end
  end
end
