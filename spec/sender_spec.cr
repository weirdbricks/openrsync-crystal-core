require "./spec_helper"
require "file_utils"

# The sending half of a transfer, driven by a peer that plays the receiving
# half of protocol 27. The happy paths are in interop_spec against stock
# rsync; this is about the answers and refusals a cooperative peer never
# provokes.
class SenderTest < Minitest::Test
  # What the receiving side does: read the list, ask for the files it was told
  # to, and keep the token stream that comes back.
  class FakeReceiver
    # The token of each answer, in order, including the zero that ends a file.
    getter tokens : Array(Int32)

    # The digest that closed the last answer read.
    getter digest : Bytes

    # How many answers were collected.
    getter answered : Int32

    # The rule list the sender forwarded, if any: only a peer that deletes
    # needs one.
    getter rules : OpenRsyncCrystalCore::Rules

    # The file list exactly as it arrived, for a spec about what the sending
    # side chose to describe rather than about the answers that followed.
    getter list : OpenRsyncCrystalCore::FileList?

    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @flist : OpenRsyncCrystalCore::FileList::Options,
                   @requests : Array(Int32), @expect_rules : Bool = false,
                   @io_errors : Int32 = 0,
                   @skipped : Set(Int32) = Set(Int32).new,
                   @drop : Proc(Nil)? = nil, @shrink : Proc(Nil)? = nil)
      @tokens = [] of Int32
      @digest = Bytes.new(OpenRsyncCrystalCore::FileEntry::DIGEST_SIZE)
      @answered = 0
      @rules = OpenRsyncCrystalCore::Rules.new
      @list = nil
    end

    def run : Nil
      @rules.read(@wire) if @expect_rules
      @list = OpenRsyncCrystalCore::FileList.read(@wire, @flist)
      raise "the io error count should be #{@io_errors}" unless @wire.read_int == @io_errors

      # A peer that gets in the source's way: it cannot do that after its
      # requests without turning the answer into a different kind of failure.
      @drop.try(&.call)

      @requests.each do |index|
        @wire.write_int(index)
        # An empty block set: the receiver has no copy to offer.
        @wire.write_bytes(OpenRsyncCrystalCore::BlkSet.new(0, 0, 0, 0).ack_bytes)
      end

      @requests.each do |index|
        # A file the sender could not send is not answered at all.
        next if @skipped.includes?(index)

        raise "the sender answered out of order" unless @wire.read_int == index

        ack = OpenRsyncCrystalCore::BlkSet.from_ack(
          @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE))
        raise "the sender did not echo the geometry" unless ack.blksz.zero?

        @answered += 1
        read_answer
      end

      # The two phase markers and the end of the transfer: the sender answers
      # the first two and only reads the last.
      3.times { @wire.write_int(-1) }
      2.times { raise "the sender did not answer a marker" unless @wire.read_int == -1 }
    end

    # Reads the literal runs and block references up to the zero token, then
    # the whole-file digest that follows.
    private def read_answer : Nil
      loop do
        token = @wire.read_int
        @tokens << token
        break if token.zero?

        @wire.read_bytes(token) if token > 0
        # Shrinking the source once its first run has gone out: the sender is
        # still in the middle of the file, so its next read is a short one.
        if shrink = @shrink
          @shrink = nil
          shrink.call
        end
      end

      @digest = @wire.read_bytes(OpenRsyncCrystalCore::FileEntry::DIGEST_SIZE)
    end
  end

  # A sender that hands back what its walk filled in. The link count and the
  # flag built from it never reach the wire at this protocol, so this is the
  # only place a spec can read them; it is what an encoder reads to decide
  # whether an entry is hard-linked at all.
  class IdentityProbe < OpenRsyncCrystalCore::Sender
    def fill : Array(OpenRsyncCrystalCore::FileEntry)
      nodes = local_nodes
      fill_identities(nodes)
      nodes.map(&.entry)
    end
  end

  def test_a_file_goes_in_bounded_literals
    with_tree do |root|
      File.write(File.join(root, "big.bin"), Bytes.new(100_000))

      # The transfer root sorts first, so the file is index one. There is
      # nothing to match against, so it goes as literals, and no run is longer
      # than the reference's chunk size.
      peer = run_pair(OpenRsyncCrystalCore::Options.new(recursive: true), root, [1])

      assert_equal 1, peer.answered
      assert_equal [32_768, 32_768, 32_768, 1696, 0], peer.tokens
    end
  end

  # Only a peer that deletes needs the rules: without --delete the list is
  # ours alone, and --delete-excluded removes the excluded files anyway.
  def test_rules_reach_a_deleting_peer_only
    with_tree do |root|
      File.write(File.join(root, "a.txt"), "a\n")
      rules = OpenRsyncCrystalCore::Rules.new
      rules.add("- skip.tmp")

      sending = OpenRsyncCrystalCore::Options.new(recursive: true,
        del: OpenRsyncCrystalCore::DeleteMode::Before)
      peer = run_pair(sending, root, [] of Int32, rules: rules, expect_rules: true)
      assert_equal 1, peer.rules.rules.size

      excluded = OpenRsyncCrystalCore::Options.new(recursive: true,
        del: OpenRsyncCrystalCore::DeleteMode::Before, del_excl: true)
      quiet = run_pair(excluded, root, [] of Int32, rules: rules, expect_rules: false)
      assert_empty quiet.rules.rules
    end
  end

  def test_a_request_for_an_index_the_list_does_not_hold_is_refused
    with_tree do |root|
      owner, _ = primed(OpenRsyncCrystalCore::Options.new(recursive: true), root, 99)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/unknown file index 99/, error.message)
    end
  end

  # Crystal reads a negative index from the end of an array, so a request for
  # -2 used to be answered with a file the peer never named.
  def test_a_request_for_a_negative_index_is_refused
    with_tree do |root|
      File.write(File.join(root, "a.txt"), "a\n")
      owner, _ = primed(OpenRsyncCrystalCore::Options.new(recursive: true), root, -2)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/unknown file index -2/, error.message)
    end
  end

  def test_a_request_for_a_directory_is_refused
    with_tree do |root|
      # Index zero is the transfer root, the "." entry.
      owner, _ = primed(OpenRsyncCrystalCore::Options.new(recursive: true), root, 0)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/not a regular file/, error.message)
    end
  end

  def test_files_from_takes_one_source_directory
    with_tree do |root|
      names = OpenRsyncCrystalCore::FilesFrom.parse_all("big.bin\n")
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new))
      session.negotiate(OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL, 0x1234)

      owner = OpenRsyncCrystalCore::Sender.new(session,
        OpenRsyncCrystalCore::Options.new(recursive: true), [root, root], names: names)

      assert_raises(ArgumentError) { owner.run }
    end
  end

  # `--no-dirs` skips a directory the list names when this side is the client
  # (issue 283), and keeps it when this side serves a pull: stock's receiver
  # creates the directory a server sender lists bare (measured).
  def test_no_dirs_skips_a_listed_directory_only_for_a_client
    with_tree do |root|
      Dir.mkdir_p(File.join(root, "sub"))
      File.write(File.join(root, "sub", "inside.txt"), "inside\n")
      File.write(File.join(root, "a.txt"), "a\n")
      names = OpenRsyncCrystalCore::FilesFrom.parse_all("a.txt\nsub\n")
      nodirs = OpenRsyncCrystalCore::Options.new(files_from: true, relative: true,
        nodirs: true)

      _client, pushed = send_pair(nodirs, root, [] of Int32, names: names)
      assert_equal ["a.txt"], pushed.list.try(&.entries.map(&.name).sort!) || [] of String

      _server, pulled = send_pair(nodirs, root, [] of Int32, names: names, server: true)
      assert_equal ["a.txt", "sub"], pulled.list.try(&.entries.map(&.name).sort!) || [] of String
    end
  end

  # A named source this side does not have is a typeless entry only under
  # `--delete-missing-args`: the entry *is* the deletion request, and the
  # receiving side of a stock peer refuses one unless its own command line asked
  # for the option ("invalid file mode 00", exit 2). `--ignore-missing-args` on
  # its own is silence — the name is dropped and nothing about it travels.
  def test_a_missing_source_travels_only_under_delete_missing_args
    with_tree do |root|
      gone = File.join(root, "nope.txt")

      _owner, asked = send_pair(OpenRsyncCrystalCore::Options.new(recursive: true,
        delete_missing_args: true), root, [] of Int32, sources: [gone])
      entries = asked.list.try(&.entries) || [] of OpenRsyncCrystalCore::FileEntry
      assert_equal 1, entries.size, "the deletion request did not travel"
      # The receiving side reads the entry as a deletion request off this, which
      # is what `Receiver#settle_list` does with it (`entry.missing = mode_less?`).
      assert entries.first.mode_less?, "the entry carries no file type"
      assert_equal "nope.txt", entries.first.name

      _owner, silent = send_pair(OpenRsyncCrystalCore::Options.new(recursive: true,
        ignore_missing_args: true), root, [] of Int32, sources: [gone])
      assert_empty silent.list.try(&.entries) || [] of OpenRsyncCrystalCore::FileEntry,
        "an ignored name travelled as an entry the peer may not read"
    end
  end

  # A source that cannot be opened is not answered at all: the reference counts
  # the failed `openat()` in `send_files()` and moves on, and the peer reads the
  # next answer in the file's place. The count is what a caller turns into
  # rsync's exit 23, so a push whose source vanished says so instead of
  # reporting a complete transfer.
  def test_a_source_that_vanishes_before_it_is_asked_for_is_counted
    with_tree do |root|
      File.write(File.join(root, "a.txt"), "a\n")
      gone = File.join(root, "b.txt")
      File.write(gone, "b\n")

      # The list is ".", "a.txt", "b.txt", so the second file is index two. The
      # peer removes it once the list is on the wire and still asks for it,
      # which is the request the sender cannot serve.
      owner, peer = send_pair(OpenRsyncCrystalCore::Options.new(recursive: true),
        root, [1, 2], plan: PeerPlan.new(skipped: Set{2}, drop: -> { File.delete(gone) }))

      assert_equal 1, peer.answered
      # A name that is gone is the vanished bit and exit 24, not a general error.
      assert_equal 0, owner.errors
      assert_equal 1, owner.vanished
      assert_equal [2, 0], peer.tokens
    end
  end

  # The reason a source was not sent goes to the diagnostics stream, worded as
  # stock words it: a file that cannot be opened is "send_files failed to open"
  # with the system's words, and a file that is gone is "file has vanished".
  def test_a_source_that_cannot_be_opened_is_said_on_the_diagnostics_stream
    skip "root opens any file" if LibC.geteuid.zero?

    with_tree do |root|
      locked = File.join(root, "a.txt")
      File.write(locked, "a\n")
      File.chmod(locked, 0o000)

      begin
        diagnostics = IO::Memory.new
        owner, peer = send_pair(OpenRsyncCrystalCore::Options.new(recursive: true),
          root, [1], plan: PeerPlan.new(skipped: Set{1}), diagnostics: diagnostics)

        assert_equal 0, peer.answered
        assert_equal 1, owner.errors
        assert_equal 0, owner.vanished
        assert_equal %(rsync: [sender] send_files failed to open "#{locked}": Permission denied (13)\n),
          diagnostics.to_s
      ensure
        File.chmod(locked, 0o600)
      end
    end
  end

  # A source that is gone once the list is out is said to have vanished, as an
  # info line, and counted as vanished rather than as an error.
  def test_a_source_that_vanishes_is_said_on_the_diagnostics_stream
    with_tree do |root|
      File.write(File.join(root, "a.txt"), "a\n")
      gone = File.join(root, "b.txt")
      File.write(gone, "b\n")

      diagnostics = IO::Memory.new
      owner, _peer = send_pair(OpenRsyncCrystalCore::Options.new(recursive: true),
        root, [1, 2], plan: PeerPlan.new(skipped: Set{2}, drop: -> { File.delete(gone) }),
        diagnostics: diagnostics)

      assert_equal 1, owner.vanished
      assert_equal 0, owner.errors
      assert_equal %(file has vanished: "#{gone}"\n), diagnostics.to_s
    end
  end

  # A source that is no longer the size the list described is sent as it is
  # now, which is what stock rsync does (its `fstat` at open decides): the peer
  # takes the body for what it is and the whole-file digest judges it.
  def test_a_source_that_changed_size_is_sent_as_it_is
    with_tree do |root|
      path = File.join(root, "a.txt")
      File.write(path, "some text\n")

      owner, peer = send_pair(OpenRsyncCrystalCore::Options.new(recursive: true),
        root, [1],
        plan: PeerPlan.new(
          drop: -> { File.open(path, "w") { |file| file << "shorter\n" } }))

      assert_equal 1, peer.answered
      assert_equal 0, owner.errors
      assert_equal 0, owner.vanished
    end
  end

  # A source that goes short after its answer has started cannot be skipped:
  # the peer is already reading a token stream and is waiting for its
  # terminator. The frame is closed out the way `sender_terminate_file()`
  # closes it, with the terminator and a digest nothing received can match, so
  # the peer asks for the file again in the redo phase.
  def test_a_source_that_shrinks_mid_file_is_closed_out_and_counted
    with_tree do |root|
      path = File.join(root, "big.bin")
      # Far more than the pipes between the two ends can hold, so the sender is
      # certainly still in the middle of the file when it shrinks under it.
      File.write(path, Bytes.new(2_000_000))

      owner, peer = send_pair(OpenRsyncCrystalCore::Options.new(recursive: true),
        root, [1],
        plan: PeerPlan.new(
          shrink: -> { File.open(path, "r+", &.truncate(10)) }))

      assert_equal 1, owner.errors
      assert_equal 1, peer.answered
      assert_equal 0, peer.tokens.last
      assert_equal OpenRsyncCrystalCore::Sender.mismatch_digest(16), peer.digest
    end
  end

  # The file list trailer is where the peer is told the list may be
  # incomplete. A directory the walk could not open is what it carries (stock
  # rsync's `IOERR_GENERAL`, measured), and it is what keeps the peer from
  # deleting what the list does not show.
  def test_a_directory_the_walk_could_not_read_reaches_the_trailer
    skip "root sees through directory permissions" if LibC.getuid == 0

    with_tree do |root|
      File.write(File.join(root, "a.txt"), "a\n")
      locked = File.join(root, "locked")
      Dir.mkdir_p(locked)
      File.chmod(locked, 0o000)

      begin
        owner, _peer = send_pair(OpenRsyncCrystalCore::Options.new(recursive: true),
          root, [] of Int32, plan: PeerPlan.new(io_errors: 1))

        assert_equal 1, owner.errors
      ensure
        File.chmod(locked, 0o755)
      end
    end
  end

  # A source argument that is not there is counted (exit 23) but the trailer
  # stays clear: measured, stock rsync sends 0 and its peer still deletes.
  def test_a_missing_source_argument_is_counted_but_not_flagged
    with_tree do |root|
      File.write(File.join(root, "a.txt"), "a\n")

      owner, _peer = send_pair(OpenRsyncCrystalCore::Options.new(recursive: true),
        root, [] of Int32, plan: PeerPlan.new(io_errors: 0),
        sources: ["#{root}/", "#{root}/missing.txt"])

      assert_equal 1, owner.errors
    end
  end

  # The count a name carries and the flag built from it. The walk is where they
  # come from, and the encoder reads them to decide what travels when the
  # protocol has room for the flag, so a name of a group of one is told apart
  # from one that is part of a group.
  def test_a_hard_linked_pair_is_marked_and_a_lone_file_is_not
    with_tree do |root|
      first = File.join(root, "first.txt")
      second = File.join(root, "second.txt")
      File.write(first, "same\n")
      File.link(first, second)
      File.write(File.join(root, "lone.txt"), "lone\n")

      entries = probe(OpenRsyncCrystalCore::Options.new(recursive: true, hard_links: true),
        root).fill.to_h { |entry| {entry.name, entry} }

      linked = entries["first.txt"]
      twin = entries["second.txt"]
      lone = entries["lone.txt"]

      assert_equal 2, linked.nlink
      assert linked.hard_linked?
      assert_equal 2, twin.nlink
      assert twin.hard_linked?
      assert_equal 1, lone.nlink
      refute lone.hard_linked?

      # The pair is still what a protocol 27 peer groups by, and it is one
      # file, not two.
      assert_equal linked.device, twin.device
      assert_equal linked.inode, twin.inode
      refute_equal linked.inode, lone.inode

      # Every name carries the link count the walk read, and nothing but a
      # regular file is ever one of a group.
      root_entry = entries["."]
      assert_equal 2, root_entry.nlink
      refute root_entry.hard_linked?
    end
  end

  def test_a_mismatch_digest_is_sized_to_the_session_digest
    assert_equal 8, OpenRsyncCrystalCore::Sender.mismatch_digest(8).size
    assert_equal 16, OpenRsyncCrystalCore::Sender.mismatch_digest(16).size
    assert_equal 1_u8, OpenRsyncCrystalCore::Sender.mismatch_digest(16)[0]
    assert_equal Bytes.new(16) { |i| i.zero? ? 1_u8 : 0_u8 },
      OpenRsyncCrystalCore::Sender.mismatch_digest(16)
    assert_empty OpenRsyncCrystalCore::Sender.mismatch_digest(0)
  end

  # A one-piece `--list-only` push prints a name two arguments describe once,
  # the way the peer's own fold keeps one copy. `-rR dir/ dir/file` repeats
  # `dir` and `dir/file` in the local list, and stock rsync prints each once.
  def test_a_one_list_push_lists_a_folded_duplicate_only_once
    with_tree do |root|
      Dir.mkdir_p(File.join(root, "dir"))
      File.write(File.join(root, "dir", "file"), "hi\n")
      File.write(File.join(root, "dir", "other"), "other\n")

      lines = Dir.cd(root) do
        single_listing(OpenRsyncCrystalCore::Options.new(recursive: true,
          relative: true, list_only: true), ["dir/", "dir/file"])
      end

      assert_equal ["dir", "dir/file", "dir/other"],
        lines.map(&.split(' ').last).sort!
    end
  end

  # Nonrecursive `--list-only` implies `-d`: a named directory supplies its
  # immediate contents and its subdirectories as bare entries rather than
  # being skipped, which is what stock rsync lists.
  def test_a_nonrecursive_list_only_walks_one_level
    with_tree do |root|
      File.write(File.join(root, "a.txt"), "a\n")
      Dir.mkdir_p(File.join(root, "sub"))
      File.write(File.join(root, "sub", "inside.txt"), "inside\n")

      lines = single_listing(OpenRsyncCrystalCore::Options.new(list_only: true),
        ["#{root}/"])

      assert_equal [".", "a.txt", "sub"],
        lines.map(&.split(' ').last).sort!
    end
  end

  private def with_tree(&)
    root = File.join(Dir.tempdir, "openrsync-sender-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      yield root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A sender whose walk can be read with no peer on the other end, since
  # nothing of the identity pass touches the wire.
  private def probe(options : OpenRsyncCrystalCore::Options, root : String) : IdentityProbe
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new))
    session.negotiate(OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL, 0x1234)

    IdentityProbe.new(session, options, ["#{root}/"])
  end

  # What the fake peer does besides answering: what it reports in the file
  # list trailer, which requests the sender will not answer, and what it does
  # to the sources before or during the answers.
  record PeerPlan,
    io_errors : Int32 = 0,
    skipped : Set(Int32) = Set(Int32).new,
    drop : Proc(Nil)? = nil,
    shrink : Proc(Nil)? = nil

  # A sender on one end of a pair of pipes and the fake peer on the other,
  # both run here: the peer in a fiber, the sender on this one.
  private def run_pair(options : OpenRsyncCrystalCore::Options, root : String,
                       requests : Array(Int32),
                       rules : OpenRsyncCrystalCore::Rules = OpenRsyncCrystalCore::Rules.new,
                       expect_rules : Bool = false, plan : PeerPlan = PeerPlan.new,
                       sources : Array(String)? = nil) : FakeReceiver
    _, peer = send_pair(options, root, requests, rules, expect_rules, plan, sources)
    peer
  end

  # The same pair, with the sender handed back so a spec can read what it
  # counted.
  private def send_pair(options : OpenRsyncCrystalCore::Options, root : String,
                        requests : Array(Int32),
                        rules : OpenRsyncCrystalCore::Rules = OpenRsyncCrystalCore::Rules.new,
                        expect_rules : Bool = false, plan : PeerPlan = PeerPlan.new,
                        sources : Array(String)? = nil,
                        diagnostics : IO? = nil,
                        names : Array(OpenRsyncCrystalCore::FilesFrom::Name)? = nil,
                        server : Bool = false) : {OpenRsyncCrystalCore::Sender, FakeReceiver}
    owner, peer = pair(options, root, requests, rules, expect_rules, plan, sources, names, server)
    owner.diagnostics = diagnostics

    done = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        peer.run
      rescue error
        exception = error
      end
      done.send(exception)
    end

    owner.run
    if error = done.receive
      raise error
    end

    {owner, peer}
  end

  private def pair(options : OpenRsyncCrystalCore::Options, root : String,
                   requests : Array(Int32), rules : OpenRsyncCrystalCore::Rules,
                   expect_rules : Bool, plan : PeerPlan,
                   sources : Array(String)?,
                   names : Array(OpenRsyncCrystalCore::FilesFrom::Name)? = nil,
                   server : Bool = false) : {OpenRsyncCrystalCore::Sender, FakeReceiver}
    owner, remote = wire_pair(options, root, rules, sources, names, server)
    {owner, FakeReceiver.new(remote, options.flist_options, requests, expect_rules,
      plan.io_errors, plan.skipped, plan.drop, plan.shrink)}
  end

  # A sender whose next request is already on the wire, so the refusal can be
  # read without a peer. The far end of both pipes stays open and ignored.
  private def primed(options : OpenRsyncCrystalCore::Options, root : String,
                     index : Int32) : {OpenRsyncCrystalCore::Sender, OpenRsyncCrystalCore::Wire}
    owner, remote = wire_pair(options, root, OpenRsyncCrystalCore::Rules.new)
    remote.write_int(index)
    {owner, remote}
  end

  private def wire_pair(options : OpenRsyncCrystalCore::Options, root : String,
                        rules : OpenRsyncCrystalCore::Rules,
                        sources : Array(String)? = nil,
                        names : Array(OpenRsyncCrystalCore::FilesFrom::Name)? = nil,
                        server : Bool = false)
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)))
    session.negotiate(OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL, 0x1234)

    owner = OpenRsyncCrystalCore::Sender.new(session, options,
      sources || ["#{root}/"], rules, names, server: server)
    {owner, OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer_in, peer_out))}
  end

  # Runs a one-piece sender against the fake receiver and returns the lines
  # its `--list-only` listing printed.
  private def single_listing(options : OpenRsyncCrystalCore::Options,
                             sources : Array(String)) : Array(String)
    listing = IO::Memory.new
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)))
    session.negotiate(OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL, 0x1234)

    owner = OpenRsyncCrystalCore::Sender.new(session, options, sources)
    owner.listing_io = listing
    peer = FakeReceiver.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer_in, peer_out)),
      options.flist_options, [] of Int32)

    done = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        peer.run
      rescue error
        exception = error
      end
      done.send(exception)
    end

    owner.run
    if error = done.receive
      raise error
    end

    listing.to_s.lines.map(&.chomp)
  end
end
