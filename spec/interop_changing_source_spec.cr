require "./spec_helper"
require "file_utils"

# A source file that changes while a transfer runs (issues 43 and 44), against
# stock rsync 3.5.0 in every role: a log file somebody is appending to, one
# that is rotated shorter, one that is removed, and one that is cut again while
# its bytes are being sent.
#
# The tree is `a`, `b` and `c`, sent with `-a --delete-after` and a bandwidth
# limit, and `b` is changed while `a` is on the wire. The change is not timed
# by a sleep: a watcher waits for the receiving side's partial copy of `a` to
# show up in the destination and makes the change then, so `b` is always
# changed after the list was built and before it is opened.
#
# Stock to stock is the reference, run once per scenario, protocol and shape.
# Every run with this shard on either end has to end with the same exit code
# and the same tree: a file that grew or shrank lands as it is now, a vanished
# one is exit 24 and the stale name is still deleted, and a read error (the
# file cut again under its own answer) is exit 23 with the deletions held back.
class InteropChangingSourceTest < Minitest::Test
  DEADLINE = 60.seconds

  # The size of the file whose transfer gives the watcher its moment, and the
  # limit that makes it last about a second (KiB per second). A file cut again
  # while it is read has to be longer than the window a sender reads ahead, so
  # that one is bigger and the run longer.
  BIG         =   500_000
  LIMIT       =       500
  BIG_RECUT   = 3_000_000
  LIMIT_RECUT =      1000

  # A protocol and whether the list is chunked.
  SHAPES = [{27, false}, {31, true}, {31, false}]

  # One way a source changes: the file the watcher waits for a partial copy of
  # before it changes `b`.
  private record Scenario, name : String, watch : String do
    def limit : Int32
      watch == "b" ? LIMIT_RECUT : LIMIT
    end
  end

  GROWS    = Scenario.new("grows", "a")
  SHRINKS  = Scenario.new("shrinks", "a")
  VANISHES = Scenario.new("vanishes", "a")
  RECUT    = Scenario.new("is cut again while read", "b")

  # === stock client, this shard's server ===

  def test_a_stock_client_pull_from_our_server_matches_stock
    each_case(:pull) do |scenario, protocol, chunked|
      assert_same_as_stock(scenario, :pull, protocol, chunked, stock_client(scenario, :pull, protocol, chunked, ours: true))
    end
  end

  def test_a_stock_client_push_to_our_server_matches_stock
    each_case(:push) do |scenario, protocol, chunked|
      assert_same_as_stock(scenario, :push, protocol, chunked, stock_client(scenario, :push, protocol, chunked, ours: true))
    end
  end

  # === this shard's client, a stock server ===

  def test_our_client_pull_from_a_stock_server_matches_stock
    each_case(:pull) do |scenario, protocol, chunked|
      assert_same_as_stock(scenario, :pull, protocol, chunked, our_client(scenario, :pull, protocol, chunked))
    end
  end

  def test_our_client_push_to_a_stock_server_matches_stock
    each_case(:push) do |scenario, protocol, chunked|
      assert_same_as_stock(scenario, :push, protocol, chunked, our_client(scenario, :push, protocol, chunked))
    end
  end

  # What stock does is what the issues say it does; a reference that drifted
  # would make every comparison above pass for the wrong reason.
  def test_the_reference_is_what_the_issues_describe
    grown = reference(GROWS, :pull, 31, true)
    assert_equal 0, grown.exit_code
    assert_equal describe("g" * 6000), grown.dest["b"]
    assert_nil grown.dest["stale"]?

    shrunk = reference(SHRINKS, :push, 31, true)
    assert_equal 0, shrunk.exit_code
    assert_equal describe("h" * 300), shrunk.dest["b"]

    gone = reference(VANISHES, :pull, 31, true)
    assert_equal 24, gone.exit_code
    assert_nil gone.dest["b"]?
    assert_nil gone.dest["stale"]?

    recut = reference(RECUT, :pull, 31, true)
    assert_equal 23, recut.exit_code
    assert_equal "old\n", recut.dest["stale"]
  end

  # The change to `b`, made once whoever asks first: the watcher, or this side's
  # own sender when it is the one on the wire (its writes are flushed in
  # pieces, so the partial copy on the far side shows up late, and a progress
  # line is the exact moment between the answer for `a` and the open of `b`).
  private class Change
    def initialize(@scenario : Scenario, @source : String)
      @done = Atomic(Int32).new(0)
    end

    def apply : Nil
      return unless @done.compare_and_set(0, 1)[1]

      path = File.join(@source, "b")
      case @scenario.name
      when "grows"    then File.write(path, "g" * 6000)
      when "shrinks"  then File.write(path, "h" * 300)
      when "vanishes" then File.delete(path)
      else                 File.open(path, "r+", &.truncate(100))
      end
    end
  end

  # An IO that makes the change when the first progress line is written to it.
  private class Tripwire < IO
    def initialize(@change : Change)
    end

    def read(slice : Bytes) : Int32
      0
    end

    def write(slice : Bytes) : Nil
      @change.apply
    end
  end

  # === what a run is held to ===

  private record Outcome, exit_code : Int32, dest : Hash(String, String), diagnostics : String

  private def each_case(direction : Symbol, &)
    [GROWS, SHRINKS, VANISHES].each do |scenario|
      SHAPES.each do |(protocol, chunked)|
        yield scenario, protocol, chunked
      end
    end
    yield RECUT, 31, true
  end

  private def assert_same_as_stock(scenario : Scenario, direction : Symbol, protocol : Int32,
                                   chunked : Bool, ours : Outcome) : Nil
    what = "#{scenario.name}, #{direction} at #{protocol}#{chunked ? "" : " (one list)"}"
    expected = reference(scenario, direction, protocol, chunked)
    assert_equal expected.exit_code, ours.exit_code, "#{what}: the exit code (#{ours.diagnostics})"
    assert_equal expected.dest, ours.dest, "#{what}: the destination differs"
  end

  @@references = {} of String => Outcome

  private def reference(scenario : Scenario, direction : Symbol, protocol : Int32,
                        chunked : Bool) : Outcome
    @@references["#{scenario.name} #{direction} #{protocol} #{chunked}"] ||=
      stock_client(scenario, direction, protocol, chunked, ours: false)
  end

  # === a stock client's run ===

  private def stock_client(scenario : Scenario, direction : Symbol, protocol : Int32,
                           chunked : Bool, ours : Bool) : Outcome
    with_tree(scenario) do |source, dest, _change|
      peer = ours ? ["--rsync-path=#{server_binary}"] : [] of String
      argv = ["-a", "--delete-after", "--bwlimit=#{scenario.limit}", "--protocol=#{protocol}"]
      argv << "--no-inc-recursive" unless chunked
      argv.concat(["-e", stand_in] + peer)
      if direction == :pull
        argv.concat(["host:#{source}/", "#{dest}/"])
      else
        argv.concat(["#{source}/", "host:#{dest}/"])
      end
      diagnostics = IO::Memory.new
      process = Process.new("rsync", argv, output: Process::Redirect::Close,
        error: diagnostics, env: {} of String => String)
      finished = Channel(Process::Status).new(1)
      spawn { finished.send(process.wait) }

      select
      when status = finished.receive
        Outcome.new(status.exit_code, tree(dest), diagnostics.to_s)
      when timeout(DEADLINE)
        process.terminate(graceful: false)
        flunk "rsync did not finish: #{argv}"
      end
    end
  end

  # === this shard's client ===

  # One run of this shard's client against a stock server: it pulls (receives)
  # or pushes (sends) `source/` into `dest`, and ends if it has not finished by
  # the deadline. The exit code is the one a caller turns the run's counts into.
  private def our_client(scenario : Scenario, direction : Symbol, protocol : Int32,
                         chunked : Bool) : Outcome
    with_tree(scenario) do |source, dest, change|
      transfer = OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, del: OpenRsyncCrystalCore::DeleteMode::After,
        bwlimit: scenario.limit.to_i64 * 1024)
      role = direction == :pull ? OpenRsyncCrystalCore::TransferRole::Receiver : OpenRsyncCrystalCore::TransferRole::Sender
      asks = chunked && OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(transfer, protocol, role)
      argv = if direction == :pull
               OpenRsyncCrystalCore::ServerArgs.build(transfer, :receiver,
                 sources: ["#{source}/"], protocol: protocol, inc_recurse: asks)
             else
               OpenRsyncCrystalCore::ServerArgs.build(transfer, :sender,
                 sources: ["#{source}/"], sink: dest, protocol: protocol, inc_recurse: asks)
             end
      child = OpenRsyncCrystalCore::Transport::Child.new(argv)
      session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
        local_version: protocol, inc_recurse_requested: asks)
      done = Channel(Int32 | Exception).new(1)
      spawn do
        OpenRsyncCrystalCore::Handshake.client(session)
        if direction == :pull
          receiver = OpenRsyncCrystalCore::Receiver.new(session, transfer, dest, sources: ["#{source}/"])
          receiver.run
          done.send(exit_code(receiver.errors, receiver.vanished?))
        else
          sender = OpenRsyncCrystalCore::Sender.new(session, transfer, ["#{source}/"])
          sender.progress = OpenRsyncCrystalCore::Progress.new(Tripwire.new(change)) unless scenario == RECUT
          sender.run
          done.send(exit_code(sender.errors, !sender.vanished.zero?))
        end
      rescue error
        done.send(error)
      end

      code = select
      when value = done.receive
        value
      when timeout(DEADLINE)
        child.terminate
        flunk "the #{direction} at #{protocol} did not finish"
      end
      raise code if code.is_a?(Exception)

      child.close_write
      child.wait(DEADLINE)
      Outcome.new(code, tree(dest), "")
    end
  end

  # Stock's settlement of the counts: an error is 23, and files that vanished
  # with nothing worse are 24.
  private def exit_code(errors : Int64, vanished : Bool) : Int32
    return 23 unless errors.zero?

    vanished ? 24 : 0
  end

  # === trees, the watcher and the harness ===

  # The source and the destination of one run, with the watcher that changes
  # `b` once the partial copy of the watched file has shown up in the
  # destination.
  private def with_tree(scenario : Scenario, &)
    root = File.join(Dir.tempdir, "openrsync-changing-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    watching = true
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      # The file the watcher waits on is the big one, so the change lands while
      # it is still on the wire.
      File.write(File.join(source, "a"), scenario == RECUT ? "x" * 1000 : "a" * BIG)
      File.write(File.join(source, "b"), scenario == RECUT ? "r" * BIG_RECUT : "b" * 1000)
      File.write(File.join(source, "c"), "c\n")
      File.write(File.join(dest, "stale"), "old\n")
      stamp(source)
      change = Change.new(scenario, source)
      spawn { watch(scenario, dest, change) { watching } }
      yield source, dest, change
    ensure
      watching = false
      FileUtils.rm_rf(root)
    end
  end

  # Waits for the partial copy of the watched file, then changes `b`.
  private def watch(scenario : Scenario, dest : String, change : Change, &) : Nil
    deadline = Time.instant + DEADLINE
    while yield && Time.instant < deadline
      partial = Dir.children(dest).find do |name|
        (name.starts_with?(".#{scenario.watch}.") || name.starts_with?("#{scenario.watch}.openrsync.")) &&
          (File.size(File.join(dest, name)) rescue 0) > 20_000
      end
      if partial
        change.apply
        return
      end
      sleep 5.milliseconds
    end
  rescue File::Error
    # The run is over and its tree gone.
  end

  private def stamp(root : String) : Nil
    old = Time.unix(1_500_000_000)
    Dir.glob("#{root}/**/*").each { |path| File.utime(old, old, path) }
    File.utime(old, old, root)
  end

  # Names and contents of what a run leaves in the destination.
  private def tree(root : String) : Hash(String, String)
    entries = {} of String => String
    Dir.children(root).sort!.each do |name|
      path = File.join(root, name)
      entries[name] = File.file?(path) ? describe(File.read(path)) : "?"
    end
    entries
  end

  # A short text as it is, a long one as its length and a hash of it, so a
  # failure names the file and says how it differs without printing a megabyte.
  private def describe(text : String) : String
    text.bytesize <= 20 ? text : "#{text.bytesize} bytes starting #{text[0]}, #{text.hash}"
  end

  private def stand_in : String
    @@stand_in ||= begin
      path = File.join(Dir.tempdir, "openrsync-changing-stand-in-#{Random::Secure.hex(6)}")
      File.write(path, "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n")
      File.chmod(path, 0o755)
      at_exit { File.delete(path) rescue nil }
      path
    end
  end

  @@stand_in : String?
  @@server : String?

  private def server_binary : String
    @@server ||= build_server
  end

  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-changing-bin-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    binary = File.join(root, "rsync-server")
    source = File.expand_path("support/rsync_server.cr", __DIR__)
    output = IO::Memory.new
    status = Process.run("crystal", ["build", "--no-debug", source, "-o", binary],
      output: output, error: output, chdir: File.expand_path("..", __DIR__))
    raise "could not build #{source}:\n#{output}" unless status.success?

    at_exit { FileUtils.rm_rf(root) }
    binary
  end
end
