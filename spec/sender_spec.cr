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

    # How many answers were collected.
    getter answered : Int32

    # The rule list the sender forwarded, if any: only a peer that deletes
    # needs one.
    getter rules : OpenRsyncCrystalCore::Rules

    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @flist : OpenRsyncCrystalCore::FileList::Options,
                   @requests : Array(Int32), @expect_rules : Bool = false)
      @tokens = [] of Int32
      @answered = 0
      @rules = OpenRsyncCrystalCore::Rules.new
    end

    def run : Nil
      @rules.read(@wire) if @expect_rules
      OpenRsyncCrystalCore::FileList.read(@wire, @flist)
      raise "the io error count should be zero" unless @wire.read_int.zero?

      @requests.each do |index|
        @wire.write_int(index)
        # An empty block set: the receiver has no copy to offer.
        @wire.write_bytes(OpenRsyncCrystalCore::BlkSet.new(0, 0, 0, 0).ack_bytes)
      end

      @requests.each do |index|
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
      end

      @wire.read_bytes(OpenRsyncCrystalCore::FileEntry::DIGEST_SIZE)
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
      session.negotiate(OpenRsyncCrystalCore::Session::PROTOCOL, 0x1234)

      owner = OpenRsyncCrystalCore::Sender.new(session,
        OpenRsyncCrystalCore::Options.new(recursive: true), [root, root], names: names)

      assert_raises(ArgumentError) { owner.run }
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

  # A sender on one end of a pair of pipes and the fake peer on the other,
  # both run here: the peer in a fiber, the sender on this one.
  private def run_pair(options : OpenRsyncCrystalCore::Options, root : String,
                       requests : Array(Int32),
                       rules : OpenRsyncCrystalCore::Rules = OpenRsyncCrystalCore::Rules.new,
                       expect_rules : Bool = false) : FakeReceiver
    owner, peer = pair(options, root, requests, rules, expect_rules)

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

    peer
  end

  private def pair(options : OpenRsyncCrystalCore::Options, root : String,
                   requests : Array(Int32), rules : OpenRsyncCrystalCore::Rules,
                   expect_rules : Bool) : {OpenRsyncCrystalCore::Sender, FakeReceiver}
    owner, remote = wire_pair(options, root, rules)
    {owner, FakeReceiver.new(remote, options.flist_options, requests, expect_rules)}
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
                        rules : OpenRsyncCrystalCore::Rules)
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)))
    session.negotiate(OpenRsyncCrystalCore::Session::PROTOCOL, 0x1234)

    owner = OpenRsyncCrystalCore::Sender.new(session, options, ["#{root}/"], rules)
    {owner, OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer_in, peer_out))}
  end
end
