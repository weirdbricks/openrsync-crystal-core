require "./spec_helper"
require "file_utils"

# `--remove-source-files`: the per-file acknowledgement it is built on, the two
# spellings it travels in, and what a sending side does with each confirmation.
#
# The wire element is `MSG_SUCCESS` — the one message of this protocol that
# travels *from* a receiving side to a sending one — and the peer here is a
# scripted one, so a hostile or mistaken report can be handed to a real `Sender`
# without a stock rsync in the way.
class RemoveSourceFilesTest < Minitest::Test
  include OpenRsyncCrystalCore

  # A peer that plays the receiving side of a transfer and reports whatever it
  # is told to. Its writes are framed, which is what makes a tagged message
  # possible at all: below protocol 30 a side only frames its writes when it has
  # a per-file report to make, and this is that side.
  class FakePeer
    def initialize(@wire : Wire, @requests : Array(Int32),
                   @confirm : Array(Int32),
                   @local_pair : {Int64, Int64}? = nil,
                   @bad_length : Bool = false, @unknown : Int32? = nil,
                   @mutate : (-> Nil)? = nil, @dry_run : Bool = false,
                   @early : Array(Int32) = [] of Int32)
      @wire.multiplex_writes = true
    end

    def run : Nil
      FileList.read(@wire, Options.new.flist_options(Session::DEFAULT_PROTOCOL))
      @wire.read_int # the io-error count below protocol 30

      # A receiving side that already holds a file reports it before it asks for
      # anything, as stock's generator does for an up-to-date file, so these
      # arrive ahead of the first request.
      @early.each { |index| @wire.write_int(index, IOTag::Success) }

      # A peer told `-n` names the files it would have taken and writes no
      # block prologue behind the names, and the answer it reads back is the
      # entry's index alone: rsync's `send_files()` skips `receive_sums()` and
      # the tokens for exactly this case (`do_xfers` off), and a peer that
      # wrote a prologue here would be asking for data both ends were told not
      # to move.
      @requests.each do |index|
        @wire.write_int(index)
        @wire.write_bytes(BlkSet.new(0, 0, 0, 0).ack_bytes) unless @dry_run
      end

      @requests.each do |index|
        next unless @wire.read_int == index
        next if @dry_run

        BlkSet.from_ack(@wire.read_bytes(BlkSet::ACK_SIZE))
        read_answer
      end

      report
      3.times { @wire.write_int(-1) }
      2.times { @wire.read_int == -1 }
    end

    private def report : Nil
      # A source that moves between the answer and the confirmation, which is
      # the window rsync's own size-and-stamp check exists for.
      @mutate.try(&.call)

      if @bad_length
        @wire.write_bytes(Bytes[1_u8, 2, 3], IOTag::Success)
        return
      end
      if unknown = @unknown
        @wire.write_int(unknown, IOTag::Success)
        return
      end

      @confirm.each do |index|
        if pair = @local_pair
          payload = Bytes.new(Wire::LOCAL_CONFIRMATION_SIZE)
          IO::ByteFormat::LittleEndian.encode(index, payload[0, 4])
          IO::ByteFormat::LittleEndian.encode(pair[0], payload[4, 8])
          IO::ByteFormat::LittleEndian.encode(pair[1], payload[12, 8])
          @wire.write_bytes(payload, IOTag::Success)
        else
          @wire.write_int(index, IOTag::Success)
        end
      end
    end

    private def read_answer : Nil
      loop do
        token = @wire.read_int
        break if token.zero?

        @wire.read_bytes(token) if token > 0
      end
      @wire.read_bytes(FileEntry::DIGEST_SIZE)
    end
  end

  # A four-byte success report, a twelve-byte one, and a length that is neither:
  # the reference refuses the third with a stream error rather than reading
  # somebody else's bytes as an index.
  def test_a_success_report_is_decoded_or_refused
    assert_equal 7, confirmations("\x07\x00\x00\x00").first.index

    local = confirmations(success_payload(9, 42_i64, 4242_i64)).first
    assert_equal 9, local.index
    assert_equal 42_i64, local.device
    assert_equal 4242_i64, local.inode

    error = assert_raises(ProtocolError) { confirmations("\x01\x02\x03") }
    assert_match(/success report of 3 bytes/, error.message)
  end

  # The two spellings are different *values* in rsync, not a repeat, and both
  # travel in both directions: the side that removes the sources is the sender,
  # which is the peer of a pull and this side on a push.
  def test_both_spellings_travel_in_both_directions
    %i[sender receiver].each do |mode|
      modern = build(Options.new(recursive: true, remove_source_files: 1), mode)
      assert_includes modern, "--remove-source-files", mode.to_s

      old = build(Options.new(recursive: true, remove_source_files: 2), mode)
      assert_includes old, "--remove-sent-files", mode.to_s

      quiet = build(Options.new(recursive: true), mode)
      refute quiet.any?(&.starts_with?("--remove-")), mode.to_s
    end
  end

  def test_both_spellings_are_read_back_with_their_value
    assert_equal 1, parse("--remove-source-files").options.remove_source_files
    assert_equal 2, parse("--remove-sent-files").options.remove_source_files
    assert_equal 0, parse("-r").options.remove_source_files

    assert parse("--remove-source-files").options.modern_removal?
    refute parse("--remove-sent-files").options.modern_removal?
    assert parse("--remove-sent-files").options.removes_sources?
  end

  # A confirmed file is removed once the peer says it landed.
  def test_a_confirmed_source_is_removed
    with_tree do |root|
      file = File.join(root, "a.txt")
      File.write(file, "a\n")

      sender = run_sender(root, [1], [1])

      refute File.exists?(file), "the confirmed source was not removed"
      assert_equal 0, sender.errors
    end
  end

  # A file the peer never confirmed is left where it is: nothing removes a
  # source on the strength of a request alone.
  def test_an_unconfirmed_source_stays
    with_tree do |root|
      file = File.join(root, "a.txt")
      File.write(file, "a\n")

      run_sender(root, [1], [] of Int32)

      assert File.exists?(file), "a source nobody confirmed was removed"
    end
  end

  # A confirmation that names an index this side never sent is refused rather
  # than looked up: a hostile peer must not be able to name a path of its
  # choosing, and Crystal would read a negative index from the end of a list.
  def test_a_confirmation_for_an_index_never_sent_is_refused
    with_tree do |root|
      File.write(File.join(root, "a.txt"), "a\n")

      error = assert_raises(ProtocolError) do
        run_sender(root, [1], [] of Int32, unknown: 99)
      end
      assert_match(/confirmed file index 99/, error.message)
    end
  end

  # A source that changed under the transfer is kept — removing it would destroy
  # data nobody received — and the run is no longer clean, which is rsync's own
  # `FERROR_XFER` for the same case.
  def test_a_source_that_changed_is_kept
    with_tree do |root|
      file = File.join(root, "a.txt")
      File.write(file, "a\n")

      sender = run_sender(root, [1], [1],
        mutate: -> { File.write(file, "changed\n"); nil })

      assert File.exists?(file)
      assert_equal 1, sender.errors
      assert_match(/the source changed/, sender.removal_diagnostics.first)
    end
  end

  # A *local* peer reports the device and inode of the file it landed. When they
  # are the source's own, the sink and the source are one file — a transfer from
  # a directory into a subdirectory of itself — and removing it would take what
  # was just written.
  def test_a_report_naming_the_sources_own_inode_is_refused
    with_tree do |root|
      file = File.join(root, "a.txt")
      File.write(file, "a\n")
      pair = FileIdentity.of(file)

      sender = run_sender(root, [1], [1], local_pair: pair)

      assert File.exists?(file)
      assert_equal 1, sender.errors
      assert_match(/same file/, sender.removal_diagnostics.first)
    end
  end

  # A peer that holds 1025 files reports them all before its first request, the
  # way stock does for files that are already up to date. Those reports are
  # owed (the list carried 1025 files), so none is refused and every source goes.
  def test_reports_ahead_of_the_first_request_are_kept
    with_tree do |root|
      names = (1..1025).map { |i| "f#{i}" }
      names.each { |name| File.write(File.join(root, name), "x\n") }

      sender = run_sender(root, [] of Int32, [] of Int32,
        early: (1..1025).to_a)

      assert_empty Dir.glob(File.join(root, "*"))
      assert_equal 0, sender.errors
    end
  end

  # A peer reports a file once. A second report for an index is refused, not
  # acted on again: the file it names may have been replaced since.
  def test_a_repeated_report_is_refused
    with_tree do |root|
      file = File.join(root, "a.txt")
      File.write(file, "a\n")

      error = assert_raises(ProtocolError) do
        run_sender(root, [1], [1, 1])
      end
      assert_match(/confirmed file index 1 twice/, error.message)
      refute File.exists?(file), "the first report was not acted on"
    end
  end

  # Nothing is removed in a dry run: the peer landed nothing to confirm, and a
  # report that arrives anyway is not a reason to delete a file.
  def test_a_dry_run_removes_nothing
    with_tree do |root|
      file = File.join(root, "a.txt")
      File.write(file, "a\n")

      run_sender(root, [1], [1], dry_run: true)

      assert File.exists?(file), "a dry run removed a source"
    end
  end

  private def success_payload(index : Int32, device : Int64, inode : Int64) : String
    payload = Bytes.new(Wire::LOCAL_CONFIRMATION_SIZE)
    IO::ByteFormat::LittleEndian.encode(index, payload[0, 4])
    IO::ByteFormat::LittleEndian.encode(device, payload[4, 8])
    IO::ByteFormat::LittleEndian.encode(inode, payload[12, 8])
    String.new(payload)
  end

  # The success reports a wire pulls out of a stream, read by asking for the
  # data frame that follows them.
  private def confirmations(payload : String) : Array(Wire::Confirmation)
    io = IO::Memory.new
    writer = Wire.new(io, true)
    writer.write_bytes(payload.to_slice, IOTag::Success)
    writer.write_int(1)

    wire = Wire.new(IO::Memory.new(io.to_slice), true)
    wire.confirmable = 1
    wire.start_reader
    wire.read_int
    wire.confirmed
  end

  private def build(options : Options, mode : Symbol) : Array(String)
    if mode == :sender
      ServerArgs.build(options, :sender, sink: "dst")
    else
      ServerArgs.build(options, :receiver, sources: ["src/"])
    end
  end

  private def parse(word : String) : ServerArgv::Invocation
    ServerArgv.parse(["--server", "-r", word, ".", "dst/"])
  end

  private def with_tree(&)
    root = File.join(Dir.tempdir, "openrsync-remove-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      yield root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A sender driven by a `FakePeer` over a pair of pipes, with framing on in both
  # directions, which is what a per-file report needs.
  private def run_sender(root : String, requests : Array(Int32),
                         confirm : Array(Int32),
                         local_pair : {Int64, Int64}? = nil,
                         unknown : Int32? = nil, dry_run : Bool = false,
                         mutate : (-> Nil)? = nil,
                         early : Array(Int32) = [] of Int32) : Sender
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    wire = Wire.new(SpecDuplex.new(ours_in, ours_out), true)
    session = Session.new(wire)
    session.negotiate(Session::DEFAULT_PROTOCOL, 0x1234)
    # The peer's reports only reach this side because it has to read them: a
    # sending side reads frames at every protocol in that case, which is what
    # `generator_messages` says.
    session.wire.multiplex_reads = true

    options = Options.new(recursive: true, remove_source_files: 1,
      dry_run: dry_run ? DryRun::Full : DryRun::Disabled)
    sender = Sender.new(session, options, ["#{root}/"])
    peer = FakePeer.new(Wire.new(SpecDuplex.new(peer_in, peer_out), true),
      requests, confirm, local_pair: local_pair, unknown: unknown, mutate: mutate,
      dry_run: dry_run, early: early)

    # The peer is not waited for: everything this spec asserts happens inside
    # `run`, which is also where the last report is read — the sending side
    # drains the confirmations once the goodbye has gone by, so the peer's own
    # tail is not a condition of the test.
    spawn { peer.run }
    sender.run
    sender
  end
end
