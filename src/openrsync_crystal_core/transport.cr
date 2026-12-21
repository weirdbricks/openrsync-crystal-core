module OpenRsyncCrystalCore
  # How the protocol reaches a peer, following the plan's Transport shape: a
  # duplex stream for the protocol bytes, the peer's stderr, and its exit
  # status.
  #
  # Nothing here knows about ssh or SSM. The transport shards build the
  # command line and hand it over; tests use the same class to drive a stock
  # `rsync --server` over pipes.
  module Transport
    # The peer's stderr, drained off its pipe as it arrives into memory.
    #
    # A child that fills its stderr pipe blocks until someone reads it, and a
    # caller busy reading stdout would then wait on a child that can no longer
    # write stdout: both ends deadlock. A fiber reads the pipe continuously and
    # parks the bytes here, and `Child#stderr` hands the caller an IO that
    # serves them and blocks only until the next chunk or end of stream.
    class StderrBuffer < IO
      include TimedRead

      @chunks : Deque(Bytes)
      @offset : Int32
      @eof : Bool
      @signal : Channel(Nil)
      @mutex : Mutex
      @timeout : Time::Span?

      def initialize
        @chunks = Deque(Bytes).new
        @offset = 0
        @eof = false
        @signal = Channel(Nil).new(1)
        @mutex = Mutex.new
        @timeout = nil
      end

      def read_timeout=(value : Time::Span?) : Time::Span?
        @timeout = value
      end

      # Takes one chunk the drain fiber read.
      def append(slice : Bytes) : Nil
        return if slice.empty?

        copy = slice.dup
        @mutex.synchronize { @chunks << copy }
        wake
      end

      # Records that the peer's stderr has ended.
      def finish : Nil
        @mutex.synchronize { @eof = true }
        wake
      end

      def read(slice : Bytes) : Int32
        return 0 if slice.empty?

        loop do
          count = @mutex.synchronize do
            if chunk = @chunks.first?
              available = chunk.size - @offset
              copied = Math.min(available, slice.size)
              slice[0, copied].copy_from(chunk[@offset, copied])
              @offset += copied
              if @offset >= chunk.size
                @chunks.shift
                @offset = 0
              end
              copied
            elsif @eof
              0
            else
              -1
            end
          end
          return count unless count == -1

          wait_for_data
        end
      end

      # Stderr is read-only.
      def write(slice : Bytes) : Nil
        raise IO::Error.new("stderr is read-only")
      end

      private def wake : Nil
        select
        when @signal.send(nil)
        else
        end
      end

      private def wait_for_data : Nil
        if timeout = @timeout
          select
          when @signal.receive
          when timeout(timeout)
            raise IO::TimeoutError.new("read timed out")
          end
        else
          @signal.receive
        end
      end
    end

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
      # It is drained in the background, so reading it after a transfer still
      # returns everything the peer wrote.
      getter stderr : StderrBuffer

      @process : ::Process
      @closed : Bool
      @reaped : Bool

      # The peer's remembered exit code, nil until a #wait or #close collects
      # it. A peer that died on a signal reads as -1 here, so use #signaled?
      # to tell that apart from a peer we killed ourselves.
      getter exit_code : Int32?

      # The signal the peer itself died from, recorded when its status is not
      # a normal exit and nil otherwise.
      @exit_signal : Signal?

      # Set once this process sends a kill (the SIGKILL after a deadline, or
      # #terminate), so a signal death we caused is never read as the peer
      # dying on its own.
      @killed_by_us : Bool

      @wbuf : Bytes
      @wcount : Int32

      def initialize(command : Array(String))
        raise ArgumentError.new("empty command") if command.empty?

        @command = command
        @process = ::Process.new(command[0], command[1..],
          input: ::Process::Redirect::Pipe,
          output: ::Process::Redirect::Pipe,
          error: ::Process::Redirect::Pipe)
        @stderr = StderrBuffer.new
        @closed = false
        @reaped = false
        @exit_code = nil
        @exit_signal = nil
        @killed_by_us = false
        @wbuf = Bytes.new(256 * 1024)
        @wcount = 0
        drain_stderr
      end

      # Reads the peer's stderr for the life of the process, so a peer whose
      # diagnostics fill the pipe never stops writing its protocol output.
      private def drain_stderr : Nil
        error = @process.error
        buffer = Bytes.new(8192)
        spawn do
          loop do
            read = error.read(buffer)
            break if read.zero?

            @stderr.append(buffer[0, read])
          end
        rescue IO::Error
          # The pipe closed under us; whatever was read is already buffered.
        ensure
          @stderr.finish
          begin
            error.close unless error.closed?
          rescue IO::Error
          end
        end
      end

      # The peer's process id, for callers that need to signal or watch it.
      def pid : Int64
        @process.pid
      end

      def read(slice : Bytes) : Int32
        @process.output.read(slice)
      end

      def write(slice : Bytes) : Nil
        if slice.size >= @wbuf.size
          flush_buffered
          @process.input.write(slice)
          return
        end
        if @wcount + slice.size > @wbuf.size
          flush_buffered
        end
        @wbuf[@wcount, slice.size].copy_from(slice)
        @wcount += slice.size
      end

      private def flush_buffered : Nil
        return if @wcount.zero?

        @process.input.write(@wbuf[0, @wcount])
        @wcount = 0
      end

      # Forwards a read deadline to the pipe the peer's output comes from, so
      # `Wire#timeout` reaches a child process as it reaches a bare descriptor.
      def read_timeout=(value : Time::Span?) : Time::Span?
        @process.output.read_timeout = value
      end

      # Flushes the peer's input, the direction this side writes.
      def flush : Nil
        flush_buffered
        @process.input.flush
      end

      # Whether #close has run.
      def closed? : Bool
        @closed
      end

      # Closes the peer's stdin, which is how a client says "no more requests".
      def close_write : Nil
        flush_buffered
        @process.input.close
      end

      # Closes the peer's pipes and reaps it. Idempotent: a second call does
      # nothing, and a peer that already exited (through #wait) has nothing
      # left to collect. A peer that ignores its closed input is killed after
      # #CLOSE_TIMEOUT, so teardown cannot hang forever, and the buffered
      # write gets no more than that same budget: a peer that stopped reading
      # its input cannot hold #close in the flush before the deadline starts.
      def close : Nil
        return if @closed
        @closed = true
        started = Time.instant

        flush_for_close(CLOSE_TIMEOUT)
        @process.input.close unless @process.input.closed?
        @process.output.close unless @process.output.closed?
        # The drain fiber owns the stderr pipe and closes it once the peer's
        # end is gone; closing it here could discard diagnostics the caller
        # still wants to read after #close.
        unless @reaped
          remaining = CLOSE_TIMEOUT - (Time.instant - started)
          reap(remaining > Time::Span.zero ? remaining : Time::Span.zero)
        end
      end

      # Flushes buffered writes during teardown, bounded by *limit* so a peer
      # that is not reading its input cannot hold the caller past the reap
      # deadline. A timeout drops the rest: the pipes are about to close.
      private def flush_for_close(limit : Time::Span) : Nil
        return if @wcount.zero?

        begin
          @process.input.write_timeout = limit
          flush_buffered
        rescue IO::TimeoutError
          # The peer is not reading; #reap kills it if it does not exit.
        rescue IO::Error
          # The peer's input end is already gone.
        end
      end

      # Waits for the peer to exit and returns its status. A peer a previous
      # #wait or #close already collected does not wait again: the code that
      # was seen comes back, so no wait ever reaps twice.
      #
      # A peer that died on a signal reads as -1; #signaled? tells that apart
      # from a death this process caused.
      def wait : Int32
        code = @exit_code
        return code unless code.nil?

        remember(@process.wait)
      end

      # Waits with a deadline, then kills the peer and returns -1. The peer is
      # always reaped before this returns, so a wedged process cannot outlive
      # the call as a zombie. A peer a previous #wait or #close already
      # collected is not waited on again: #wait would fail with "no such
      # process", so the code that was seen comes back instead.
      #
      # A peer that died on a signal reads as -1; a peer killed because the
      # deadline ran out has #signaled? false, so the two are distinguishable.
      def wait(timeout : Time::Span) : Int32
        code = @exit_code
        return code unless code.nil?

        reap(timeout)
      end

      # Whether the peer itself terminated from a signal. False when the peer
      # exited normally, when this process sent the kill (#terminate or the
      # SIGKILL after a #wait deadline), or when the peer was reaped under us
      # and reads as -1. Use it to tell a crash from a controlled teardown.
      def signaled? : Bool
        !@killed_by_us && !@exit_signal.nil?
      end

      # Terminates the peer without waiting for it. A peer that already exited
      # has nothing left to signal, so a late terminate is not an error. The
      # kill is recorded only once it is sent: a terminate that raises killed
      # nothing, so a death the peer caused is not mistaken for ours.
      def terminate : Nil
        @process.terminate
        @killed_by_us = true
      rescue RuntimeError
        # Nothing to signal: the peer exited before the terminate reached it.
      end

      # Waits up to `timeout` for the peer, then sends it SIGKILL and waits
      # for that to be collected. SIGKILL cannot be caught, so the second wait
      # always completes; there is no path that returns before reaping. A wait
      # that fails (a peer reaped under us) closes the channel and reads as
      # -1, rather than escaping this method as an exception.
      private def reap(timeout : Time::Span) : Int32
        channel = Channel(::Process::Status).new(1)
        spawn do
          channel.send(@process.wait)
        rescue
          # A peer reaped under us cannot report a status; the caller reads
          # the closed channel as -1.
          channel.close
        end

        select
        when status = channel.receive?
          status ? remember(status) : remember(-1)
        when timeout(timeout)
          kill
          status = channel.receive?
          status ? remember(status) : remember(-1)
        end
      end

      # Sends SIGKILL to a peer that overran its deadline. The kill is recorded
      # once it is sent, before the death it causes is reaped, so a SIGKILL we
      # sent is never read as the peer dying on its own. A kill that raises
      # sends nothing, so it records nothing.
      private def kill : Nil
        @process.terminate(graceful: false)
        @killed_by_us = true
      rescue RuntimeError
        # Nothing to signal: the peer exited while the deadline ran out.
      end

      # Remembers a status. A peer that exited normally records its code; one
      # that died on a signal records -1 and the signal, unless the death came
      # from a kill this process sent. A bare -1 (a peer reaped under us) has
      # no status, so only the code is recalled.
      private def remember(status : ::Process::Status) : Int32
        @reaped = true
        @exit_signal = status.normal_exit? ? nil : status.exit_signal?
        @exit_code = status.normal_exit? ? status.exit_code : -1
      end

      private def remember(code : Int32) : Int32
        @reaped = true
        @exit_code = code
        code
      end
    end
  end
end
