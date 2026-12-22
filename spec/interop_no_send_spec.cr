require "./spec_helper"
require "file_utils"

# A sender that cannot send a file it was asked for, against stock rsync 3.5.0
# and against this shard's own server, in both directions and both roles.
#
# The file is skipped, the run counts it and ends with rsync's exit 23, and
# nothing waits for an answer that will not come. That last part is what used to
# fail for a chunked transfer: the sender said nothing and the receiver kept
# reading, so every row of the table in issue 31 hung. Each run here has a
# deadline, so a regression fails the spec that caused it instead of wedging the
# suite.
#
# Stock rsync is the reference twice over: the same tree is transferred
# stock-to-stock to get the exit code and the tree a correct run leaves, and the
# run under test has to match both.
#
# The unreadable file is a mode-zero file, so these specs have nothing to prove
# when they run as root.
class InteropNoSendTest < Minitest::Test
  # The protocols a chunked list exists at.
  PROTOCOLS = [30, 31]

  # What every run is given before it is called hung.
  DEADLINE = 60.seconds

  # The options a pull or a push is run under besides the base: the ones that
  # change what happens to a file nobody could send, or to what is around it.
  VARIANTS = [
    [] of String,
    ["--no-inc-recursive"],
    ["--remove-source-files"],
    ["--delay-updates"],
    ["--delete"],
    ["-H"],
    ["-H", "--remove-source-files"],
  ]

  # === a stock client, this shard's server ===

  # A stock client pulls from this server; one file is unreadable. The table's
  # first row, and then the same run under the options that touch a skipped
  # file's neighbours.
  def test_a_stock_client_pull_from_our_server_matches_stock
    return if root?

    PROTOCOLS.each do |protocol|
      VARIANTS.each do |words|
        assert_matches_stock(:pull, words, protocol)
      end
    end
  end

  # The fourth row: a stock client pushes, and this server is the receiving side
  # that has to stop waiting when the client's sender says it skipped a file.
  def test_a_stock_client_push_to_our_server_matches_stock
    return if root?

    PROTOCOLS.each do |protocol|
      VARIANTS.each do |words|
        assert_matches_stock(:push, words, protocol)
      end
    end
  end

  # The same two rows as one list, at every protocol a stock client speaks that
  # has a list at all: there is no message to carry the news below 30, and the
  # single list's marker is where the missing answer is counted.
  def test_a_single_list_exits_23_as_stock_does_at_every_protocol
    return if root?

    [27, 28, 29, 30, 31, 32].each do |protocol|
      [:pull, :push].each do |direction|
        assert_matches_stock(direction, ["--no-inc-recursive"], protocol)
      end
    end
  end

  # The reason is told as well as the skip: at protocol 27 this server sends it on
  # the stream as an error message, and stock's client prints it on stderr. From
  # protocol 29 stock's server writes it to its own stderr instead, which this
  # client does not capture, so only 27 is checked here.
  def test_a_stock_client_at_27_is_told_why_a_file_was_skipped
    return if root?

    with_tree do |source, dest|
      outcome = run_stock(["-a", "--protocol=27", "-e", stand_in,
                           "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])
      assert_equal 23, outcome.exit_code, outcome.diagnostics
      assert_includes outcome.diagnostics,
        %(rsync: [sender] send_files failed to open "#{File.join(source, "a", "f2")}": Permission denied (13)\n)
    end
  end

  # The second row: a log file somebody is appending to is not the size the list
  # said by the time it is asked for. Stock rsync sends such a file as it finds
  # it, and so does this side's sender (issue 43): the run is clean, the rest of
  # the tree arrives, and nothing hangs.
  def test_a_stock_client_pull_of_a_growing_file_does_not_hang
    with_growing_tree do |source, dest|
      appender = Process.new("/bin/sh", ["-c", "while :; do echo more >> #{File.join(source, "log")}; done"])
      begin
        outcome = run_stock(["-a", "--protocol=31", "-e", stand_in,
                             "--rsync-path=#{server_binary}",
                             "host:#{source}/", "#{dest}/"])
        assert_equal 0, outcome.exit_code, "the client said: #{outcome.diagnostics}"
        assert_equal %w[f1 f2 f3 log], Dir.children(dest).sort!
        assert_equal "2\n", File.read(File.join(dest, "f2"))
      ensure
        appender.terminate rescue nil
        appender.wait rescue nil
      end
    end
  end

  # === this shard's client, a stock server ===

  # The third row, pulling: this side receives a chunked list from a stock
  # sender that could not open one file, which it says with the message.
  def test_our_chunked_pull_from_a_stock_sender_finishes
    return if root?

    PROTOCOLS.each do |protocol|
      with_tree do |source, dest|
        outcome = run_client(:pull, source, dest, protocol, chunked: true, peer: :stock)

        assert_equal 1, outcome.errors, "at #{protocol}"
        assert_equal 23, outcome.peer_status, "at #{protocol}"
        assert_equal expected_tree, contents(dest), "at #{protocol}"
      end
    end
  end

  # The third row, pushing: this side sends a chunked list and cannot open one
  # file, and the stock receiver has to be told so or it waits for ever.
  def test_our_chunked_push_to_a_stock_receiver_finishes
    return if root?

    PROTOCOLS.each do |protocol|
      with_tree do |source, dest|
        outcome = run_client(:push, source, dest, protocol, chunked: true, peer: :stock)

        assert_equal 1, outcome.errors, "at #{protocol}"
        assert_equal expected_tree, contents(dest), "at #{protocol}"
      end
    end
  end

  # Both halves of the message are this shard's: a sender that says it and a
  # receiver that reads it, in the one direction and the other, chunked.
  def test_our_client_and_our_server_finish_chunked_in_both_directions
    return if root?

    PROTOCOLS.each do |protocol|
      [:pull, :push].each do |direction|
        with_tree do |source, dest|
          outcome = run_client(direction, source, dest, protocol, chunked: true, peer: :ours)

          assert_equal 1, outcome.errors, "#{direction} at #{protocol}"
          assert_equal expected_tree, contents(dest), "#{direction} at #{protocol}"
        end
      end
    end
  end

  # One list from 27 to 33, against stock rsync where it speaks the version and
  # against this server everywhere: the count is the same one and nothing waits.
  def test_our_single_list_counts_the_skipped_file_at_every_protocol
    return if root?

    (27..33).each do |protocol|
      [:pull, :push].each do |direction|
        peers = protocol <= 32 ? [:stock, :ours] : [:ours]
        peers.each do |peer|
          with_tree do |source, dest|
            outcome = run_client(direction, source, dest, protocol, chunked: false, peer: peer)

            assert_equal 1, outcome.errors, "#{direction} at #{protocol} against #{peer}"
            assert_equal expected_tree, contents(dest), "#{direction} at #{protocol} against #{peer}"
          end
        end
      end
    end
  end

  # === what a run is held to ===

  # What a transfer leaves behind and what it says: this server's run and
  # stock's, over the same tree.
  private record Outcome, exit_code : Int32, dest : Hash(String, String),
    source : Hash(String, String), diagnostics : String

  # Runs one stock client against the stock server and against this one, on
  # trees made the same way, and holds the second to the first: the exit code,
  # what landed, and what is left of the source.
  private def assert_matches_stock(direction : Symbol, words : Array(String),
                                   protocol : Int32) : Nil
    what = "#{direction} #{words.join(' ')} at #{protocol}"
    reference = stock_run(direction, words, protocol, ours: false)
    ours = stock_run(direction, words, protocol, ours: true)

    assert_equal 23, reference.exit_code, "stock to stock, #{what}: #{reference.diagnostics}"
    assert_equal reference.exit_code, ours.exit_code, "#{what}: #{ours.diagnostics}"
    assert_equal reference.dest, ours.dest, "#{what}: the destination differs"
    assert_equal reference.source, ours.source, "#{what}: the source differs"
  end

  private def stock_run(direction : Symbol, words : Array(String), protocol : Int32,
                        ours : Bool) : Outcome
    with_tree(linked: words.includes?("-H")) do |source, dest|
      File.write(File.join(dest, "stale"), "old\n")
      peer = ours ? ["--rsync-path=#{server_binary}"] : [] of String
      argv = ["-a", "--protocol=#{protocol}"] + words + ["-e", stand_in] + peer
      if direction == :pull
        argv.concat(["host:#{source}/", "#{dest}/"])
      else
        argv.concat(["#{source}/", "host:#{dest}/"])
      end
      outcome = run_stock(argv)
      Outcome.new(outcome.exit_code, tree(dest), tree(source), outcome.diagnostics)
    end
  end

  # What a correct run leaves in an empty destination: everything the source
  # holds but the unreadable file.
  private def expected_tree : Hash(String, String)
    {"a/f1" => "1\n", "a/f3" => "3\n", "b/g1" => "g1\n", "b/g2" => "g2\n",
     "b/g3" => "g3\n"}
  end

  # === a stock client's run ===

  private record Run, exit_code : Int32, diagnostics : String

  # Runs stock rsync as a client, and ends it if it has not finished by the
  # deadline: a hang is a failure that names the command.
  private def run_stock(argv : Array(String)) : Run
    diagnostics = IO::Memory.new
    process = Process.new("rsync", argv, output: Process::Redirect::Close,
      error: diagnostics, env: {} of String => String)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    select
    when status = finished.receive
      Run.new(status.exit_code, diagnostics.to_s)
    when timeout(DEADLINE)
      process.terminate(graceful: false)
      flunk "rsync did not finish: #{argv}"
    end
  end

  # === this shard's client ===

  private record ClientRun, errors : Int64, peer_status : Int32

  # One run of this shard's client against the peer: it pulls (receives) or
  # pushes (sends) `source/` into `dest`, with the chunked list asked for or
  # not, and ends if it has not finished by the deadline.
  private def run_client(direction : Symbol, source : String, dest : String,
                         protocol : Int32, chunked : Bool, peer : Symbol) : ClientRun
    transfer = OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true)
    role = direction == :pull ? OpenRsyncCrystalCore::TransferRole::Receiver : OpenRsyncCrystalCore::TransferRole::Sender
    asks = chunked && OpenRsyncCrystalCore::ServerArgs.asks_for_inc_recurse?(transfer, protocol, role)
    argv = if direction == :pull
             OpenRsyncCrystalCore::ServerArgs.build(transfer, :receiver,
               sources: ["#{source}/"], protocol: protocol, inc_recurse: asks)
           else
             OpenRsyncCrystalCore::ServerArgs.build(transfer, :sender,
               sources: ["#{source}/"], sink: dest, protocol: protocol, inc_recurse: asks)
           end
    # The peer is this shard's own server when asked: the same command line,
    # with the program swapped.
    argv = [server_binary] + argv[1..] if peer == :ours

    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol, inc_recurse_requested: asks)
    done = Channel(Int64 | Exception).new(1)
    spawn do
      OpenRsyncCrystalCore::Handshake.client(session)
      if direction == :pull
        receiver = OpenRsyncCrystalCore::Receiver.new(session, transfer, dest, sources: ["#{source}/"])
        receiver.run
        done.send(receiver.errors)
      else
        sender = OpenRsyncCrystalCore::Sender.new(session, transfer, ["#{source}/"])
        sender.run
        done.send(sender.errors)
      end
    rescue error
      done.send(error)
    end

    errors = select
    when value = done.receive
      value
    when timeout(DEADLINE)
      child.terminate
      flunk "the #{direction} at #{protocol} against #{peer} did not finish"
    end
    raise errors if errors.is_a?(Exception)

    child.close_write
    status = child.wait(DEADLINE)
    ClientRun.new(errors, status)
  end

  # === trees and the harness ===

  # Two directories of three files, a stale name in the destination, and the one
  # file nobody can read.
  private def with_tree(linked : Bool = false, &)
    root = File.join(Dir.tempdir, "openrsync-no-send-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(File.join(source, "a"))
      Dir.mkdir_p(File.join(source, "b"))
      Dir.mkdir_p(dest)
      File.write(File.join(source, "a", "f1"), "1\n")
      File.write(File.join(source, "a", "f2"), "2\n")
      File.write(File.join(source, "a", "f3"), "3\n")
      3.times { |index| File.write(File.join(source, "b", "g#{index + 1}"), "g#{index + 1}\n") }
      # A second name for the unreadable file, so `-H` has a follower waiting on
      # a leader that is never sent.
      File.link(File.join(source, "a", "f2"), File.join(source, "b", "link2")) if linked
      stamp(source)
      File.chmod(File.join(source, "a", "f2"), 0o000)
      yield source, dest
    ensure
      File.chmod(File.join(source, "a", "f2"), 0o644) rescue nil
      FileUtils.rm_rf(root)
    end
  end

  # A tree with one file that keeps growing while the transfer runs.
  private def with_growing_tree(&)
    root = File.join(Dir.tempdir, "openrsync-no-send-grow-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      %w[f1 f2 f3].each_with_index { |name, index| File.write(File.join(source, name), "#{index + 1}\n") }
      File.write(File.join(source, "log"), "x" * 100_000)
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # An old stamp on every directory and file, so the trees differ only where a
  # run really did something different.
  private def stamp(root : String) : Nil
    old = Time.unix(1_500_000_000)
    Dir.glob("#{root}/**/*").each { |path| File.utime(old, old, path) }
    File.utime(old, old, root)
  end

  # Names, sizes, link counts and contents under a directory, which is what two
  # runs have to agree on. A file nobody can read is named without its contents.
  private def tree(root : String) : Hash(String, String)
    entries = {} of String => String
    prefix = "#{root}/"
    Dir.glob("#{prefix}**/*", match: File::MatchOptions::DotFiles).sort!.each do |path|
      relative = path[prefix.size..]
      info = File.info(path, follow_symlinks: false)
      entries[relative] =
        if info.directory?
          "dir"
        else
          content = (File.read(path) rescue "?")
          "file:#{info.size}:#{links(path)}:#{content}"
        end
    end
    entries
  end

  # The contents of every file under a directory, by name.
  private def contents(root : String) : Hash(String, String)
    files = {} of String => String
    tree(root).each do |name, described|
      files[name] = described.split(':', 4)[3] if described.starts_with?("file:")
    end
    files
  end

  # How many names the file at a path has.
  private def links(path : String) : UInt64
    stat = LibC::Stat.new
    LibC.stat(path, pointerof(stat))
    stat.st_nlink.to_u64
  end

  private def root? : Bool
    LibC.geteuid.zero?
  end

  # The stand-in for ssh: the first word is the host, the rest is the command a
  # remote login shell would run, which runs here.
  private def stand_in : String
    @@stand_in ||= begin
      path = File.join(Dir.tempdir, "openrsync-no-send-stand-in-#{Random::Secure.hex(6)}")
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

  # This shard's server entry point as a program, which is what a stock client
  # is handed as its remote command and what this side's own client talks to.
  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-no-send-bin-#{Random::Secure.hex(6)}")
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
