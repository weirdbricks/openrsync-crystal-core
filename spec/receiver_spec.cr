require "./spec_helper"
require "file_utils"

# The receiving half of a transfer against a peer that is not stock rsync: the
# redo phase, and the refusals a cooperative sender never provokes. The happy
# paths are in interop_spec.
class ReceiverTest < Minitest::Test
  # How the fake sender behaves.
  enum Behaviour
    # Answers the way a well-behaved sender does.
    Honest

    # The first answer carries the wrong bytes, the second the file asked for.
    CorruptOnce

    # Every answer carries the wrong bytes.
    CorruptAlways

    # The answer refers to a block that was never offered.
    StrayBlock

    # The answer is labelled with an index nobody asked for.
    WrongIndex

    # The redo is labelled with an index nobody asked for, while the first
    # answer keeps its own.
    RedoWrongIndex

    # The count after the file list says the peer hit an I/O error.
    ReportsErrors

    # The file is not answered at all: the sending side could not open it.
    SkipsFile

    # The first answer is wrong and the redo is not answered at all: the
    # sending side could not open the file the second time round either.
    SkipsRedo

    # The first phase closes with something other than the end marker.
    StrayMarker

    # The answer opens with a literal run longer than a sender may write.
    HugeLiteral

    # The answer opens with the one token that has no positive counterpart.
    MinToken
  end

  # The sending half of protocol 27, cut down to a single file.
  class FakeSender
    # The indexes the receiver asked for, in order.
    getter requests : Array(Int32)

    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entry : OpenRsyncCrystalCore::FileEntry,
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @seed : Int32, @right : Bytes, @behaviour : Behaviour)
      @requests = [] of Int32
      @attempts = 0
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new([@entry]).write(@wire, @options)
      @wire.write_int(@behaviour.reports_errors? ? 1 : 0)

      markers = 0
      while markers < 2
        index = @wire.read_int
        if index == -1
          markers += 1
          # A marker that is not the end of the phase is what a peer that
          # miscounted its phases sends.
          @wire.write_int(@behaviour.stray_marker? && markers == 1 ? 5 : -1)
          next
        end

        @requests << index
        answer(index)
      end

      # The statistics stock rsync's sender reports before the transfer ends.
      3.times { @wire.write_long(0_i64) }
      raise "expected the end of the transfer" unless @wire.read_int == -1
    end

    private def answer(index : Int32) : Nil
      ack = OpenRsyncCrystalCore::BlkSet.from_ack(
        @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE))
      raise "the receiver offered a basis it does not have" unless ack.blksz.zero?

      @attempts += 1
      # A file the sending side could not open is not answered at all: the
      # phase ends where its answer would have been, and the receiver has to
      # count it and carry on.
      return if @behaviour.skips_file?
      return if @behaviour.skips_redo? && @attempts == 2

      @wire.write_int(echo(index))
      @wire.write_bytes(ack.ack_bytes)
      body
      @wire.write_int(0)
      @wire.write_bytes(OpenRsyncCrystalCore::Checksum.file(@right, @seed))
    end

    # The index the answer is labelled with. A peer that lies about it names
    # a file the receiver is not waiting for.
    private def echo(index : Int32) : Int32
      return index + 1 if @behaviour.wrong_index?
      if @behaviour.redo_wrong_index?
        return @attempts == 1 ? index : index + 1
      end

      index
    end

    # The token stream of one answer, up to its terminator.
    private def body : Nil
      if @behaviour.stray_block?
        # A token pointing at a block of a set that has none.
        @wire.write_int(OpenRsyncCrystalCore::BlkMatcher::Step.token_for(3))
      elsif @behaviour.huge_literal?
        # A well-formed answer whose only fault is a literal run no sender
        # writes, with the bytes behind it so the stream stays readable.
        @wire.write_int(OpenRsyncCrystalCore::Sender::MAX_LITERAL + 1)
        @wire.write_bytes(Bytes.new(OpenRsyncCrystalCore::Sender::MAX_LITERAL + 1) { 0x78_u8 })
      elsif @behaviour.min_token?
        @wire.write_int(Int32::MIN)
      else
        data = wrong? ? "badd!".to_slice : @right
        @wire.write_int(data.size)
        @wire.write_bytes(data)
      end
    end

    private def wrong? : Bool
      @behaviour.corrupt_always? || (@behaviour.corrupt_once? && @attempts == 1) ||
        (@behaviour.redo_wrong_index? && @attempts == 1) ||
        (@behaviour.skips_redo? && @attempts == 1)
    end
  end

  # A peer that sends a list of its own and then answers each request with an
  # index it was told to use, so the receiving side can be shown the answers a
  # real sender never gives. The list is the argument rather than a tree on
  # disk: these transfers are about the request and answer bookkeeping, not
  # about the bytes.
  class ScriptedSender
    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entries : Array(OpenRsyncCrystalCore::FileEntry),
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @seed : Int32, @answers : Array(Int32),
                   @output : IO? = nil, @hang_up : Bool = false)
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new(@entries).write(@wire, @options)
      # No I/O errors to report: this peer's lies are about the answers.
      @wire.write_int(0)

      if @hang_up
        # A peer that stops talking: the receiver's next read is an end of
        # stream, not an answer.
        @output.try(&.close)
        return
      end

      @answers.each do |answer|
        # Anything but a request means the receiver has stopped asking, so
        # there is nothing left to answer.
        break if @wire.read_int == -1
        OpenRsyncCrystalCore::BlkSet.from_ack(
          @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE))
        send_answer(answer)
      end

      # The two phase markers and the statistics a transfer ends with.
      @wire.write_int(-1)
      @wire.write_int(-1)
      3.times { @wire.write_long(0_i64) }
    end

    private def send_answer(index : Int32) : Nil
      @wire.write_int(index)
      @wire.write_bytes(OpenRsyncCrystalCore::BlkSet.new(0, 0, 0, 0).ack_bytes)
      @wire.write_int(4)
      @wire.write_bytes("data".to_slice)
      @wire.write_int(0)
      @wire.write_bytes(OpenRsyncCrystalCore::Checksum.file("data".to_slice, @seed))
    end
  end

  # The sending half of a full dry run at protocol 29, for a list of names with
  # no data behind them. A receiving server asks about each new name with its
  # change flags alone, and the sender echoes every request back (index and
  # flags) without a byte of data, the way rsync's sender does (issue 202). The
  # list is the argument, so no tree is built.
  class DryEchoSender
    getter echoes : Int32 = 0

    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entries : Array(OpenRsyncCrystalCore::FileEntry),
                   @options : OpenRsyncCrystalCore::FileList::Options)
    end

    def run : Nil
      OpenRsyncCrystalCore::FileList.new(@entries).write(@wire, @options)
      @wire.write_int(0)

      loop do
        index = @wire.read_int
        break if index == -1

        flags = @wire.read_short
        @echoes += 1
        @wire.write_int(index)
        @wire.write_short(flags)
      end
      # The first two phases end with the sender's own marker, and the delay
      # phase at 29 with one more, after which the receiver's goodbye arrives.
      @wire.write_int(-1)
      @wire.write_int(-1)
      raise "expected the delay phase to end" unless @wire.read_int == -1
      @wire.write_int(-1)
      raise "expected the goodbye" unless @wire.read_int == -1
    end
  end

  # A sender that records the prologue of the one request it answers, so the
  # spec can see whether a partial copy outside the sink was offered as a
  # basis, and then answers the file with its content.
  class BasisObservingSender
    getter blocks_offered : Int32 = -1

    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entries : Array(OpenRsyncCrystalCore::FileEntry),
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @seed : Int32)
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new(@entries).write(@wire, @options)
      @wire.write_int(0)

      index = @wire.read_int
      raise "the file was not asked for" unless index == 0
      ack = OpenRsyncCrystalCore::BlkSet.from_ack(
        @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE))
      @blocks_offered = ack.blksz
      @wire.read_bytes(ack.blksz * (4 + ack.csum)) if ack.blksz.positive?

      @wire.write_int(index)
      @wire.write_bytes(OpenRsyncCrystalCore::BlkSet.new(0, 0, 0, 0).ack_bytes)
      @wire.write_int(4)
      @wire.write_bytes("data".to_slice)
      @wire.write_int(0)
      @wire.write_bytes(OpenRsyncCrystalCore::Checksum.file("data".to_slice, @seed))

      @wire.write_int(-1)
      @wire.write_int(-1)
      3.times { @wire.write_long(0_i64) }
    end
  end

  # A sender whose one answer is cut off in the middle of a literal run: the
  # stream ends after part of the bytes, so the receiver's temporary copy is
  # settled by `settle_temp` the way a closed connection settles it.
  class TruncatedAnswerSender
    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entries : Array(OpenRsyncCrystalCore::FileEntry),
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @output : IO)
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new(@entries).write(@wire, @options)
      @wire.write_int(0)

      index = @wire.read_int
      raise "the file was not asked for" unless index == 0
      ack = OpenRsyncCrystalCore::BlkSet.from_ack(
        @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE))

      @wire.write_int(index)
      @wire.write_bytes(ack.ack_bytes)
      @wire.write_int(100)
      @wire.write_bytes("part".to_slice)
      @wire.flush
      @output.close
    end
  end

  # A sender that answers every first-round request with the wrong bytes, so
  # every file is redone, and every redo with the right ones. It answers as it
  # reads, which is what fills a pipe whose other end is still writing: the
  # redo batch going out whole parks both ends over narrowed pipes, exactly as
  # the normal round once did, and the interleaved redo is what keeps it
  # moving. The peer parses no block sums — each request's block-count word
  # says how many to skip, so a batch of them is still a batch however the
  # receiver slices it.
  class CorruptFirstSender
    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entries : Array(OpenRsyncCrystalCore::FileEntry),
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @seed : Int32, @contents : Array(Bytes))
      @attempts = Hash(Int32, Int32).new(0)
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new(@entries).write(@wire, @options)
      @wire.write_int(0)

      # Two phases: the round the redo rides in is the second one's.
      markers = 0
      while markers < 2
        index = @wire.read_int
        if index == -1
          markers += 1
          @wire.write_int(-1)
          next
        end

        answer(index)
      end

      3.times { @wire.write_long(0_i64) }
      raise "expected the end of the transfer" unless @wire.read_int == -1
    end

    private def answer(index : Int32) : Nil
      ack = OpenRsyncCrystalCore::BlkSet.from_ack(
        @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE))
      # Skip the block sums the request carried: their count is the prologue's.
      @wire.read_bytes(ack.blksz * (4 + ack.csum)) if ack.blksz.positive?

      @attempts[index] += 1
      first = @attempts[index] == 1
      data = first ? "baddzzzz".to_slice : @contents[index]

      @wire.write_int(index)
      @wire.write_bytes(ack.ack_bytes)
      @wire.write_int(data.size)
      @wire.write_bytes(data)
      @wire.write_int(0)
      @wire.write_bytes(OpenRsyncCrystalCore::Checksum.file(@contents[index], @seed))
    end
  end

  # A sender whose one answer copies its bytes out of the receiver's basis at
  # an offset past the whole-file limit, which is what a delta on a very large
  # file looks like. The basis is grown into its sparse size only after the
  # request has been read: the receiver's own block building would otherwise
  # have to hash three gigabytes of hole before the tokens this spec pins ever
  # arrive, and it is the token that is under test.
  class FarBlockSender
    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entry : OpenRsyncCrystalCore::FileEntry,
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @seed : Int32, @basis : String, @size : Int64,
                   @block_len : Int32, @index : Int32, @content : Bytes)
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new([@entry]).write(@wire, @options)
      @wire.write_int(0)

      # The request, answered with the empty basis the sink had when it went
      # out: the copy is a zero-length file at this point.
      raise "the file was not asked for" unless @wire.read_int == 0
      ack = OpenRsyncCrystalCore::BlkSet.from_ack(
        @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE))
      raise "the receiver offered a basis it does not have" unless ack.blksz.zero?

      # Give the sink its copy, with the block at the far offset the token
      # below names, and nothing but a hole around it.
      File.open(@basis, "r+") do |file|
        file.truncate(@size)
        file.seek(@index.to_i64 * @block_len)
        file.write(@content)
      end

      @wire.write_int(0)
      @wire.write_bytes(OpenRsyncCrystalCore::BlkSet.new(@index + 1, @block_len,
        OpenRsyncCrystalCore::Receiver::PHASE_CSUM_SIZE, 0).ack_bytes)
      @wire.write_int(OpenRsyncCrystalCore::BlkMatcher::Step.token_for(@index))
      @wire.write_int(0)
      @wire.write_bytes(OpenRsyncCrystalCore::Checksum.file(@content, @seed))

      @wire.write_int(-1)
      @wire.write_int(-1)
      3.times { @wire.write_long(0_i64) }
    end
  end

  # A sender that answers with a block token for a block the sink's own copy is
  # too short to hold. The prologue it echoes is its own claim, so an index can
  # reach past the end of the basis even though the copy exists.
  class ShortBasisSender
    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entry : OpenRsyncCrystalCore::FileEntry,
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @block_len : Int32, @index : Int32)
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new([@entry]).write(@wire, @options)
      @wire.write_int(0)

      raise "the file was not asked for" unless @wire.read_int == 0
      # The basis the receiver offered is left unread: nothing else comes back
      # on this stream, so there is nothing to keep in step with.
      @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE)

      @wire.write_int(0)
      @wire.write_bytes(OpenRsyncCrystalCore::BlkSet.new(@index + 1, @block_len,
        OpenRsyncCrystalCore::Receiver::PHASE_CSUM_SIZE, 0).ack_bytes)
      @wire.write_int(OpenRsyncCrystalCore::BlkMatcher::Step.token_for(@index))
      @wire.write_int(0)
      @wire.write_bytes(Bytes.new(OpenRsyncCrystalCore::FileEntry::DIGEST_SIZE))

      @wire.write_int(-1)
      @wire.write_int(-1)
      3.times { @wire.write_long(0_i64) }
    end
  end

  # A sender that answers a first request with a block token and a second with
  # the whole file as a literal run, after the sink's own copy was changed by
  # `change` once the sums describing it had been read. A copy that shrank,
  # vanished or became a link is the case a hard-linked `--inplace` run meets:
  # the name's sums go out, another name's update rewrites the inode, and the
  # answer arrives for a copy that is not the one described.
  class ChangingBasisSender
    getter requests : Array(Int32)

    def initialize(@wire : OpenRsyncCrystalCore::Wire,
                   @entry : OpenRsyncCrystalCore::FileEntry,
                   @options : OpenRsyncCrystalCore::FileList::Options,
                   @seed : Int32, @content : Bytes, @change : Proc(Nil))
      @requests = [] of Int32
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new([@entry]).write(@wire, @options)
      @wire.write_int(0)

      markers = 0
      while markers < 2
        index = @wire.read_int
        if index == -1
          markers += 1
          @wire.write_int(-1)
          next
        end

        @requests << index
        answer(index)
      end

      3.times { @wire.write_long(0_i64) }
      raise "expected the end of the transfer" unless @wire.read_int == -1
    end

    private def answer(index : Int32) : Nil
      ack = OpenRsyncCrystalCore::BlkSet.from_ack(
        @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE))
      @wire.read_bytes(ack.blksz * (4 + ack.csum)) if ack.blksz.positive?

      @wire.write_int(index)
      if @requests.size == 1
        @change.call
        @wire.write_bytes(ack.ack_bytes)
        @wire.write_int(OpenRsyncCrystalCore::BlkMatcher::Step.token_for(0))
        # More tokens follow the one the copy cannot serve, and all of them have
        # to be read for the stream to stay in step.
        @wire.write_int(@content.size)
        @wire.write_bytes(@content)
      else
        @wire.write_bytes(OpenRsyncCrystalCore::BlkSet.new(0, 0, 0, 0).ack_bytes)
        @wire.write_int(@content.size)
        @wire.write_bytes(@content)
      end
      @wire.write_int(0)
      @wire.write_bytes(OpenRsyncCrystalCore::Checksum.file(
        @requests.size == 1 ? @content + @content : @content, @seed))
    end
  end

  def test_a_file_the_peer_sends_intact_lands
    with_dest do |dest|
      owner, peer = pair(Behaviour::Honest, dest)

      run_pair(owner, peer)

      assert_equal "hello", File.read(File.join(dest, "hello.txt"))
      assert_equal [0], peer.requests
    end
  end

  def test_a_file_that_fails_its_checksum_is_asked_for_again
    with_dest do |dest|
      owner, peer = pair(Behaviour::CorruptOnce, dest)

      run_pair(owner, peer)

      assert_equal "hello", File.read(File.join(dest, "hello.txt"))
      assert_equal [0, 0], peer.requests, "the file was not asked for twice"
    end
  end

  def test_a_file_that_fails_twice_is_counted_and_the_transfer_goes_on
    with_dest do |dest|
      owner, peer = pair(Behaviour::CorruptAlways, dest)
      spawn_peer(peer)

      owner.run
      assert_equal 1, owner.errors
      assert_match(/failed verification/, owner.problems.join)
      refute File.exists?(File.join(dest, "hello.txt"))
    end
  end

  def test_a_token_for_a_block_that_was_never_offered_is_refused
    with_dest do |dest|
      owner, peer = pair(Behaviour::StrayBlock, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/block that was never offered/, error.message)
    end
  end

  def test_an_answer_for_an_index_nobody_asked_for_is_refused
    with_dest do |dest|
      owner, peer = pair(Behaviour::WrongIndex, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/unknown file index 1/, error.message)
    end
  end

  # A literal run is a length the peer picks. The ceiling is the chunk size a
  # sender reads a file in, so anything above it is a peer trying to make this
  # side allocate a buffer the transfer could never need.
  def test_a_literal_longer_than_a_sender_writes_is_refused
    with_dest do |dest|
      owner, peer = pair(Behaviour::HugeLiteral, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/literal run of #{OpenRsyncCrystalCore::Sender::MAX_LITERAL + 1} bytes/,
        error.message)
      refute File.exists?(File.join(dest, "hello.txt"))
    end
  end

  # The two ends share one ceiling, so neither can be raised without the other.
  def test_the_literal_ceiling_is_the_sender_chunk_size
    assert_equal OpenRsyncCrystalCore::Sender::MAX_LITERAL,
      OpenRsyncCrystalCore::Receiver::MAX_LITERAL
  end

  # Int32::MIN has no positive counterpart, so working the block index out of
  # it used to raise an overflow where the token deserves a refusal.
  def test_the_smallest_token_is_refused
    with_dest do |dest|
      owner, peer = pair(Behaviour::MinToken, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/names no block/, error.message)
    end
  end

  # A sending peer that reports an I/O error in the word closing its list is
  # telling this side the list is incomplete, and stock rsync's receiving side
  # carries on with what the list holds and settles on exit 23 (measured: a
  # locked directory's contents are walked past, never a protocol stop).
  def test_a_peer_that_reports_io_errors_is_counted_and_the_transfer_carries_on
    with_dest do |dest|
      owner, peer = pair(Behaviour::ReportsErrors, dest)
      spawn_peer(peer)

      owner.run
      assert_equal 1_i64, owner.errors
      refute owner.vanished?
    end
  end

  # A sender that cannot open a source leaves it unanswered and counts an
  # error, the way openrsync's `send_files()` does, so the phase ends where
  # that answer would have been. The file is one this side did not get, and
  # the transfer finishes with it counted rather than waiting for bytes that
  # are never coming.
  def test_a_file_the_sender_skips_is_counted
    with_dest do |dest|
      owner, peer = pair(Behaviour::SkipsFile, dest)

      run_pair(owner, peer)

      assert_equal 1, owner.errors
      assert_equal 1, peer.requests.size
      refute File.exists?(File.join(dest, "hello.txt"))
    end
  end

  # The redo phase speaks the same way: a file that failed its checksum and is
  # then not answered at all is counted, and the transfer does not stop over a
  # source the sending side cannot read.
  def test_a_redo_the_sender_skips_is_counted
    with_dest do |dest|
      owner, peer = pair(Behaviour::SkipsRedo, dest)

      run_pair(owner, peer)

      assert_equal [0, 0], peer.requests
      assert_equal 1, owner.errors
      refute File.exists?(File.join(dest, "hello.txt"))
    end
  end

  def test_a_phase_marker_that_is_not_the_end_is_refused
    with_dest do |dest|
      owner, peer = pair(Behaviour::StrayMarker, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/expected the first phase to end, got 5/, error.message)
    end
  end

  # The redo phase asks for the files that failed in list order, so an answer
  # that names another index is answering a question nobody asked.
  def test_a_redo_echo_that_names_another_file_is_refused
    with_dest do |dest|
      owner, peer = pair(Behaviour::RedoWrongIndex, dest)
      spawn_peer(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/peer answered 1 where the redo of 0 was asked for/, error.message)
      refute File.exists?(File.join(dest, "hello.txt"))
    end
  end

  # Crystal reads a negative index from the end of an array, so an answer of
  # -2 used to name the second-to-last file of a list nobody indexed that way.
  # -2 is also the index that ends a chunked file list, which this transfer
  # never asked for, so either way the frame is refused where it arrives.
  def test_an_answer_for_a_negative_index_is_refused
    with_dest do |dest|
      owner, peer = scripted_pair(receiver_options, dest, three_files, [-2])
      spawn_scripted(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/-2|chunked file list/, error.message)
    end
  end

  # --ignore-existing promises to leave a file alone, so an answer naming its
  # index must not overwrite it.
  def test_an_answer_for_a_file_the_receiver_skipped_is_refused
    with_dest do |dest|
      kept = File.join(dest, "b.txt")
      File.write(kept, "kept")

      # b.txt is skipped, so index one is never asked for; a peer that answers
      # it anyway is rewriting a file the option promised to leave.
      owner, peer = scripted_pair(receiver_options(ignore_existing: true), dest,
        three_files, [1])
      spawn_scripted(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/b\.txt, which was not asked for/, error.message)
      assert_equal "kept", File.read(kept)
    end
  end

  # The basis of a delta is addressed by offset and read one block at a time,
  # so a copy at or above 2 GiB - which the whole-file image used to refuse
  # outright - is served like any other. The block is a hole away from the
  # start, so nothing large is written or hashed.
  def test_a_token_past_the_whole_file_limit_is_copied_from_the_basis
    with_dest do |dest|
      basis = File.join(dest, "data.bin")
      File.write(basis, "")

      block_len = 64 * 1024
      index = (2_i64 * 1024 * 1024 * 1024 // block_len).to_i32 + 1
      offset = index.to_i64 * block_len
      content = Bytes.new(block_len) { |i| ((i * 7 + 3) & 0xff).to_u8 }

      entry = file_entry("data.bin", size: block_len.to_i64)
      owner, peer = far_block_pair(dest, entry, basis, offset + block_len,
        block_len, index, content)
      run_far(owner, peer)

      received = Bytes.new(block_len)
      File.open(File.join(dest, "data.bin"), "r") { |file| file.read_fully(received) }
      assert_equal content, received
    end
  end

  # A block the basis cannot fill is a protocol error, not a short copy: the
  # index and the geometry come from the peer, so the read can reach past the
  # end of the file the sink holds. The sink's own file is left alone.
  def test_a_token_for_a_block_past_the_basis_is_refused
    with_dest do |dest|
      target = File.join(dest, "data.bin")
      File.write(target, "short")

      entry = file_entry("data.bin", size: 8_i64)
      owner, peer = short_basis_pair(dest, entry, 8, 1)
      spawn_watching { peer.run }

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/block 1 lies outside the local copy/, error.message)
      assert_equal "short", File.read(target)
    end
  end

  # A basis that changed between its sums and the answer is no protocol error:
  # the file fails once, the rest of its tokens are read, and it is asked for
  # again without the basis. Run with and without `--inplace`.
  def test_a_basis_that_shrank_vanished_or_became_a_link_is_redone
    changes = {
      "shrank"   => ->(path : String, _outside : String) { File.write(path, "abc") },
      "emptied"  => ->(path : String, _outside : String) { File.write(path, "") },
      "vanished" => ->(path : String, _outside : String) { File.delete(path) },
      "a link"   => ->(path : String, outside : String) {
        File.delete(path)
        File.symlink(outside, path)
      },
    }
    changes.each do |label, change|
      [false, true].each do |inplace|
        with_dest do |dest|
          with_outside do |outside|
            target = File.join(dest, "data.bin")
            File.write(target, "ABCDEFGH")
            secret = File.join(outside, "secret")
            File.write(secret, "keep")
            seed = 0x1234_5678
            options = receiver_options.copy_with(inplace: inplace)
            owner, peer_wire, _ = ends_of(options, dest, seed)
            content = "ABCDEFGH".to_slice
            peer = ChangingBasisSender.new(peer_wire, file_entry("data.bin", size: 8_i64),
              options.flist_options, seed, content, -> { change.call(target, secret) })
            done = spawn_watching { peer.run }
            owner.run
            if error = done.receive
              raise error
            end

            name = "#{label}, inplace=#{inplace}"
            assert_equal 0, owner.errors, name
            assert_equal [0, 0], peer.requests, name
            assert_equal "ABCDEFGH", File.read(target), name
            assert_equal "keep", File.read(secret), name
            refute File.symlink?(target), name
          end
        end
      end
    end
  end

  # -i runs before prepare_directories, so a destination link a list is about
  # to replace is still in place, and its only read - the --checksum digest -
  # must not follow that link out of the sink. The copy outside matches the
  # sender's size and digest, so without the check it would be reported as
  # already present and never asked for; instead it is a transfer, the write
  # side refuses to reach through the link, and the outside file is untouched.
  def test_a_checksum_does_not_follow_a_sink_link_out_of_the_sink
    [30, 31].each do |protocol|
      self.scripted_protocol = protocol
      with_outside do |outside|
        with_dest do |dest|
          secret = File.join(outside, "passwd")
          File.write(secret, "hello")
          File.chmod(secret, 0o644)
          info = File.info(secret)
          File.symlink(outside, File.join(dest, "link"))

          entry = OpenRsyncCrystalCore::FileEntry.new("link/passwd", size: 5_i64,
            mtime: (info.modification_time.to_unix & 0xffff_ffff_i64).to_u32,
            mode: 0o100644_u32,
            digest: OpenRsyncCrystalCore::Checksum.file("hello".to_slice, nil))

          owner, peer = scripted_pair(receiver_options(checksum: true), dest, [entry])
          lines = IO::Memory.new
          owner.itemize_io = lines
          spawn_scripted(peer)

          error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
          assert_match(%r{link/passwd: link is not a directory inside the sink},
            error.message)
          # The line is still printed, and it says the data moves.
          assert_match(/^>f/, lines.to_s)
          assert_equal "hello", File.read(secret)
          assert_equal info.modification_time, File.info(secret).modification_time
        end
      end
    end
  end

  def test_a_checksum_does_not_follow_a_sink_link_out_of_the_sink_below_30_is_refused_at_the_list
    with_outside do |outside|
      with_dest do |dest|
        secret = File.join(outside, "passwd")
        File.write(secret, "hello")
        File.chmod(secret, 0o644)
        info = File.info(secret)
        File.symlink(outside, File.join(dest, "link"))

        entry = OpenRsyncCrystalCore::FileEntry.new("link/passwd", size: 5_i64,
          mtime: (info.modification_time.to_unix & 0xffff_ffff_i64).to_u32,
          mode: 0o100644_u32,
          digest: OpenRsyncCrystalCore::Checksum.file("hello".to_slice, nil))

        owner, peer = scripted_pair(receiver_options(checksum: true), dest, [entry])
        lines = IO::Memory.new
        owner.itemize_io = lines
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{invalid path from sender: link/passwd},
          error.message)
        # Refused at the list, so nothing is itemized or written.
        assert_empty lines.to_s
        assert_equal "hello", File.read(secret)
        assert_equal info.modification_time, File.info(secret).modification_time
      end
    end
  end

  # A directory has no data to send, and the file that follows an answer is
  # built by renaming over the name.
  def test_an_answer_for_a_directory_is_refused
    with_dest do |dest|
      entries = [file_entry("a.txt"), directory_entry("sub"), file_entry("z.txt")]
      owner, peer = scripted_pair(receiver_options, dest, entries, [1])
      spawn_scripted(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/sub, which is not a regular file/, error.message)
    end
  end

  # A peer that falls silent leaves the receiver waiting for a file it asked
  # for; that is the peer's doing, not a broken transport.
  def test_a_peer_that_stops_answering_ends_the_transfer
    with_dest do |dest|
      owner, peer = scripted_pair(receiver_options, dest, three_files, [] of Int32,
        hang_up: true)
      spawn_scripted(peer)

      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_match(/stopped answering before every requested file was sent/, error.message)
      assert_empty Dir.children(dest)
    end
  end

  # A link the peer lists is made before any data arrives, so one list can
  # carry `a -> outside` and `a/passwd` together and use the first to steer the
  # second out of the sink.
  def test_a_file_below_a_link_the_peer_supplied_is_refused
    [30, 31].each do |protocol|
      self.scripted_protocol = protocol
      with_outside do |outside|
        with_dest do |dest|
          entries = [
            OpenRsyncCrystalCore::FileEntry.new("a", mode: 0o120777_u32, link: outside),
            file_entry("a/passwd", size: 5_i64),
          ]
          owner, peer = scripted_pair(receiver_options(preserve_links: true), dest, entries)
          spawn_scripted(peer)

          error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
          assert_match(%r{a/passwd: a is not a directory inside the sink}, error.message)
          # The link itself is the sink's business; nothing was written through
          # it, which is where the escape would have landed.
          assert File.symlink?(File.join(dest, "a"))
          assert_empty Dir.children(outside)
        end
      end
    end
  end

  def test_a_file_below_a_link_the_peer_supplied_is_refused_below_30_is_refused_at_the_list
    with_outside do |outside|
      with_dest do |dest|
        entries = [
          OpenRsyncCrystalCore::FileEntry.new("a", mode: 0o120777_u32, link: outside),
          file_entry("a/passwd", size: 5_i64),
        ]
        owner, peer = scripted_pair(receiver_options(preserve_links: true), dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{invalid path from sender: a/passwd}, error.message)
        # Refused at the list, so the link is never made; nothing was written
        # through it, which is where the escape would have landed.
        assert_empty Dir.children(dest)
        assert_empty Dir.children(outside)
      end
    end
  end

  # The same escape with a link as the thing written: the second link would be
  # made inside the first one's target.
  def test_a_link_below_a_link_the_peer_supplied_is_refused
    [30, 31].each do |protocol|
      self.scripted_protocol = protocol
      with_outside do |outside|
        with_dest do |dest|
          entries = [
            OpenRsyncCrystalCore::FileEntry.new("a", mode: 0o120777_u32, link: outside),
            OpenRsyncCrystalCore::FileEntry.new("a/b", mode: 0o120777_u32, link: "passwd"),
          ]
          owner, peer = scripted_pair(receiver_options(preserve_links: true), dest, entries)
          spawn_scripted(peer)

          error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
          assert_match(%r{a/b: a is not a directory inside the sink}, error.message)
          assert_empty Dir.children(outside)
        end
      end
    end
  end

  def test_a_link_below_a_link_the_peer_supplied_is_refused_below_30_is_refused_at_the_list
    with_outside do |outside|
      with_dest do |dest|
        entries = [
          OpenRsyncCrystalCore::FileEntry.new("a", mode: 0o120777_u32, link: outside),
          OpenRsyncCrystalCore::FileEntry.new("a/b", mode: 0o120777_u32, link: "passwd"),
        ]
        owner, peer = scripted_pair(receiver_options(preserve_links: true), dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{invalid path from sender: a/b}, error.message)
        assert_empty Dir.children(outside)
      end
    end
  end

  # A directory named below a link already in the sink is the same escape by
  # another route: making it with mkdir_p would walk through the link.
  def test_a_directory_below_a_link_in_the_sink_is_refused
    [30, 31].each do |protocol|
      self.scripted_protocol = protocol
      with_outside do |outside|
        with_dest do |dest|
          File.symlink(outside, File.join(dest, "a"))
          entries = [directory_entry("a/sub"), file_entry("a/sub/x")]
          owner, peer = scripted_pair(receiver_options, dest, entries)
          spawn_scripted(peer)

          error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
          assert_match(%r{a/sub: a is not a directory inside the sink}, error.message)
          assert_empty Dir.children(outside)
        end
      end
    end
  end

  def test_a_directory_below_a_link_in_the_sink_is_refused_below_30_is_refused_at_the_list
    with_outside do |outside|
      with_dest do |dest|
        File.symlink(outside, File.join(dest, "a"))
        entries = [directory_entry("a/sub"), file_entry("a/sub/x")]
        owner, peer = scripted_pair(receiver_options, dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{invalid path from sender: a/sub}, error.message)
        assert_empty Dir.children(outside)
      end
    end
  end

  # The walk restates every component from the sink down, so a link below the
  # first component is as good an escape as one at the top.
  def test_a_file_below_a_depth_two_link_the_peer_supplied_is_refused
    [30, 31].each do |protocol|
      self.scripted_protocol = protocol
      with_outside do |outside|
        with_dest do |dest|
          entries = [
            directory_entry("a"),
            OpenRsyncCrystalCore::FileEntry.new("a/link", mode: 0o120777_u32, link: outside),
            file_entry("a/link/passwd", size: 5_i64),
          ]
          owner, peer = scripted_pair(receiver_options(preserve_links: true), dest, entries)
          spawn_scripted(peer)

          error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
          assert_match(%r{a/link/passwd: link is not a directory inside the sink}, error.message)
          assert_empty Dir.children(outside)
        end
      end
    end
  end

  def test_a_file_below_a_depth_two_link_the_peer_supplied_is_refused_below_30_is_refused_at_the_list
    with_outside do |outside|
      with_dest do |dest|
        entries = [
          directory_entry("a"),
          OpenRsyncCrystalCore::FileEntry.new("a/link", mode: 0o120777_u32, link: outside),
          file_entry("a/link/passwd", size: 5_i64),
        ]
        owner, peer = scripted_pair(receiver_options(preserve_links: true), dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{invalid path from sender: a/link/passwd}, error.message)
        assert_empty Dir.children(outside)
      end
    end
  end

  def test_a_file_below_a_depth_three_link_the_peer_supplied_is_refused
    [30, 31].each do |protocol|
      self.scripted_protocol = protocol
      with_outside do |outside|
        with_dest do |dest|
          entries = [
            directory_entry("a"),
            directory_entry("a/b"),
            OpenRsyncCrystalCore::FileEntry.new("a/b/link", mode: 0o120777_u32, link: outside),
            file_entry("a/b/link/passwd", size: 5_i64),
          ]
          owner, peer = scripted_pair(receiver_options(preserve_links: true), dest, entries)
          spawn_scripted(peer)

          error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
          assert_match(%r{a/b/link/passwd: link is not a directory inside the sink}, error.message)
          assert_empty Dir.children(outside)
        end
      end
    end
  end

  def test_a_file_below_a_depth_three_link_the_peer_supplied_is_refused_below_30_is_refused_at_the_list
    with_outside do |outside|
      with_dest do |dest|
        entries = [
          directory_entry("a"),
          directory_entry("a/b"),
          OpenRsyncCrystalCore::FileEntry.new("a/b/link", mode: 0o120777_u32, link: outside),
          file_entry("a/b/link/passwd", size: 5_i64),
        ]
        owner, peer = scripted_pair(receiver_options(preserve_links: true), dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{invalid path from sender: a/b/link/passwd}, error.message)
        assert_empty Dir.children(outside)
      end
    end
  end

  # Without -l nothing makes the link, but one the sink already holds is just
  # as much in the way.
  def test_a_file_below_a_depth_two_link_in_the_sink_is_refused
    [30, 31].each do |protocol|
      self.scripted_protocol = protocol
      with_outside do |outside|
        with_dest do |dest|
          Dir.mkdir_p(File.join(dest, "a"))
          File.symlink(outside, File.join(dest, "a", "link"))
          entries = [directory_entry("a"), file_entry("a/link/passwd", size: 5_i64)]
          owner, peer = scripted_pair(receiver_options, dest, entries)
          spawn_scripted(peer)

          error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
          assert_match(%r{a/link/passwd: link is not a directory inside the sink}, error.message)
          assert_empty Dir.children(outside)
        end
      end
    end
  end

  def test_a_file_below_a_depth_two_link_in_the_sink_is_refused_below_30_is_refused_at_the_list
    with_outside do |outside|
      with_dest do |dest|
        Dir.mkdir_p(File.join(dest, "a"))
        File.symlink(outside, File.join(dest, "a", "link"))
        entries = [directory_entry("a"), file_entry("a/link/passwd", size: 5_i64)]
        owner, peer = scripted_pair(receiver_options, dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{invalid path from sender: a/link/passwd}, error.message)
        assert_empty Dir.children(outside)
      end
    end
  end

  def test_a_link_below_a_depth_two_link_the_peer_supplied_is_refused
    [30, 31].each do |protocol|
      self.scripted_protocol = protocol
      with_outside do |outside|
        with_dest do |dest|
          entries = [
            directory_entry("a"),
            OpenRsyncCrystalCore::FileEntry.new("a/link", mode: 0o120777_u32, link: outside),
            OpenRsyncCrystalCore::FileEntry.new("a/link/b", mode: 0o120777_u32, link: "passwd"),
          ]
          owner, peer = scripted_pair(receiver_options(preserve_links: true), dest, entries)
          spawn_scripted(peer)

          error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
          assert_match(%r{a/link/b: link is not a directory inside the sink}, error.message)
          assert_empty Dir.children(outside)
        end
      end
    end
  end

  def test_a_link_below_a_depth_two_link_the_peer_supplied_is_refused_below_30_is_refused_at_the_list
    with_outside do |outside|
      with_dest do |dest|
        entries = [
          directory_entry("a"),
          OpenRsyncCrystalCore::FileEntry.new("a/link", mode: 0o120777_u32, link: outside),
          OpenRsyncCrystalCore::FileEntry.new("a/link/b", mode: 0o120777_u32, link: "passwd"),
        ]
        owner, peer = scripted_pair(receiver_options(preserve_links: true), dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{invalid path from sender: a/link/b}, error.message)
        assert_empty Dir.children(outside)
      end
    end
  end

  def test_a_directory_below_a_depth_two_link_in_the_sink_is_refused
    [30, 31].each do |protocol|
      self.scripted_protocol = protocol
      with_outside do |outside|
        with_dest do |dest|
          Dir.mkdir_p(File.join(dest, "a"))
          File.symlink(outside, File.join(dest, "a", "link"))
          entries = [directory_entry("a"), directory_entry("a/link/sub")]
          owner, peer = scripted_pair(receiver_options, dest, entries)
          spawn_scripted(peer)

          error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
          assert_match(%r{a/link/sub: link is not a directory inside the sink}, error.message)
          assert_empty Dir.children(outside)
        end
      end
    end
  end

  def test_a_directory_below_a_depth_two_link_in_the_sink_is_refused_below_30_is_refused_at_the_list
    with_outside do |outside|
      with_dest do |dest|
        Dir.mkdir_p(File.join(dest, "a"))
        File.symlink(outside, File.join(dest, "a", "link"))
        entries = [directory_entry("a"), directory_entry("a/link/sub")]
        owner, peer = scripted_pair(receiver_options, dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{invalid path from sender: a/link/sub}, error.message)
        assert_empty Dir.children(outside)
      end
    end
  end

  def test_a_hard_link_leader_below_a_depth_two_link_is_refused
    [30, 31].each do |protocol|
      self.scripted_protocol = protocol
      with_outside do |outside|
        with_dest do |dest|
          Dir.mkdir_p(File.join(dest, "a"))
          File.symlink(outside, File.join(dest, "a", "link"))
          entries = [directory_entry("a"), linked_entry("a/link/lead"), linked_entry("follow")]
          owner, peer = scripted_pair(receiver_options(hard_links: true), dest, entries)
          spawn_scripted(peer)

          error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
          assert_match(%r{a/link/lead: link is not a directory inside the sink}, error.message)
          assert_empty Dir.children(outside)
        end
      end
    end
  end

  def test_a_hard_link_leader_below_a_depth_two_link_is_refused_below_30_is_refused_at_the_list
    with_outside do |outside|
      with_dest do |dest|
        Dir.mkdir_p(File.join(dest, "a"))
        File.symlink(outside, File.join(dest, "a", "link"))
        entries = [directory_entry("a"), linked_entry("a/link/lead"), linked_entry("follow")]
        owner, peer = scripted_pair(receiver_options(hard_links: true), dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{invalid path from sender: a/link/lead}, error.message)
        assert_empty Dir.children(outside)
      end
    end
  end

  def test_a_hard_link_follower_below_a_depth_two_link_is_refused
    [30, 31].each do |protocol|
      self.scripted_protocol = protocol
      with_outside do |outside|
        with_dest do |dest|
          Dir.mkdir_p(File.join(dest, "a"))
          File.symlink(outside, File.join(dest, "a", "link"))
          entries = [directory_entry("a"), linked_entry("lead"), linked_entry("a/link/follow")]
          owner, peer = scripted_pair(receiver_options(hard_links: true), dest, entries)
          spawn_scripted(peer)

          error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
          assert_match(%r{a/link/follow: link is not a directory inside the sink}, error.message)
          assert_empty Dir.children(outside)
        end
      end
    end
  end

  def test_a_hard_link_follower_below_a_depth_two_link_is_refused_below_30_is_refused_at_the_list
    with_outside do |outside|
      with_dest do |dest|
        Dir.mkdir_p(File.join(dest, "a"))
        File.symlink(outside, File.join(dest, "a", "link"))
        entries = [directory_entry("a"), linked_entry("lead"), linked_entry("a/link/follow")]
        owner, peer = scripted_pair(receiver_options(hard_links: true), dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{invalid path from sender: a/link/follow}, error.message)
        assert_empty Dir.children(outside)
      end
    end
  end

  # No false refusal: real directories at any depth are walked and passed.
  def test_a_file_below_deep_real_directories_is_written
    with_dest do |dest|
      entries = [directory_entry("a"), directory_entry("a/b"), directory_entry("a/b/c"),
                 file_entry("a/b/c/x")]
      owner, peer = scripted_pair(receiver_options, dest, entries, [3])
      run_scripted(owner, peer)

      assert_equal "data", File.read(File.join(dest, "a", "b", "c", "x"))
    end
  end

  # -K writes through a destination link that resolves inside the sink, at any
  # depth, and still refuses one that resolves outside.
  # Below 30 the link's parent is listed, as stock requires. Not looped to 30 and
  # up: this scripted peer reads each request as a raw int, not as NDX.
  def test_keep_dirlinks_accepts_a_depth_two_link_resolving_inside_the_sink
    with_dest do |dest|
      Dir.mkdir_p(File.join(dest, "a", "real"))
      File.symlink("real", File.join(dest, "a", "link"))
      entries = [directory_entry("a"), directory_entry("a/link"), file_entry("a/link/x")]
      owner, peer = scripted_pair(keep_dirlinks_options, dest, entries, [2])
      run_scripted(owner, peer)

      assert File.symlink?(File.join(dest, "a", "link"))
      assert_equal "data", File.read(File.join(dest, "a", "real", "x"))
    end
  end

  def test_keep_dirlinks_refuses_a_depth_two_link_resolving_outside_the_sink
    [30, 31].each do |protocol|
      self.scripted_protocol = protocol
      with_outside do |outside|
        with_dest do |dest|
          Dir.mkdir_p(File.join(dest, "a"))
          File.symlink(outside, File.join(dest, "a", "link"))
          entries = [directory_entry("a"), file_entry("a/link/x")]
          owner, peer = scripted_pair(keep_dirlinks_options, dest, entries)
          spawn_scripted(peer)

          error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
          assert_match(%r{a/link/x: link is not a directory inside the sink}, error.message)
          assert_empty Dir.children(outside)
        end
      end
    end
  end

  def test_keep_dirlinks_refuses_a_depth_two_link_resolving_outside_the_sink_below_30_is_refused_at_the_list
    with_outside do |outside|
      with_dest do |dest|
        Dir.mkdir_p(File.join(dest, "a"))
        File.symlink(outside, File.join(dest, "a", "link"))
        entries = [directory_entry("a"), file_entry("a/link/x")]
        owner, peer = scripted_pair(keep_dirlinks_options, dest, entries)
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{invalid path from sender: a/link/x}, error.message)
        assert_empty Dir.children(outside)
      end
    end
  end

  # A leader whose answer never comes when the round closes is also an entry
  # that did not land: its follower keeps the old bytes the sink held rather
  # than being linked to the stale leader copy (issue 85).
  def test_an_unanswered_leader_keeps_the_followers_old_destination_bytes
    with_dest do |dest|
      File.write(File.join(dest, "aaa.txt"), "oldA")
      File.write(File.join(dest, "zzz.txt"), "oldB")

      entries = [linked_entry("aaa.txt"), linked_entry("zzz.txt")]
      owner, peer = scripted_pair(
        receiver_options(hard_links: true), dest, entries)

      run_scripted(owner, peer)

      assert_equal 1, owner.errors
      assert_equal "oldA", File.read(File.join(dest, "aaa.txt"))
      assert_equal "oldB", File.read(File.join(dest, "zzz.txt")),
        "the follower was linked to stale bytes the sender did not supply"
    end
  end

  # A follower whose leader never arrived must not have its own path removed:
  # the link cannot be made, so the name stays as the sink had it. A peer with
  # -H could otherwise erase any path it cared to call a follower, since the
  # follower's data is never asked for.
  def test_a_follower_whose_leader_never_arrived_is_left_alone
    with_dest do |dest|
      victim = File.join(dest, "zzz.txt")
      File.write(victim, "kept")

      entries = [linked_entry("aaa.txt"), linked_entry("zzz.txt")]
      # --ignore-non-existing leaves the missing leader alone, so nothing
      # writes it and the group has no leader to link to.
      owner, peer = scripted_pair(receiver_options(hard_links: true,
        ignore_non_existing: true), dest, entries)
      run_scripted(owner, peer)

      assert_equal "kept", File.read(victim)
      refute File.symlink?(victim)
    end
  end

  # A relative holding directory is below the sink and can be a name the peer
  # supplied. A `.~tmp~` link to an outside directory must not receive the
  # staged copy (issue 83).
  def test_delay_updates_refuses_a_holding_directory_that_is_a_link
    with_outside do |outside|
      with_dest do |dest|
        entries = [
          OpenRsyncCrystalCore::FileEntry.new(
            OpenRsyncCrystalCore::Receiver::DELAY_DIR, mode: 0o120777_u32, link: outside),
          file_entry("payload"),
        ]
        owner, peer = scripted_pair(
          receiver_options(preserve_links: true, delay_updates: true), dest, entries, [1])
        spawn_scripted(peer)

        error = assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert_match(%r{payload: \.~tmp~ is not a directory inside the sink}, error.message)
        assert_empty Dir.children(outside)
        refute File.exists?(File.join(dest, "payload"))
      end
    end
  end

  # A transfer cut off mid-file settles its temp copy through the partial
  # directory too: a planted `.partials` link must not be written through, and
  # the temp file is dropped instead of landing outside the sink (issue 83).
  def test_an_interrupted_transfer_does_not_settle_through_a_holding_link
    with_outside do |outside|
      with_dest do |dest|
        File.symlink(outside, File.join(dest, ".partials"))
        options = receiver_options(preserve_links: true, partial_dir: ".partials")
        owner, peer_wire, peer_out = ends_of(options, dest, 0x1234_5678)
        peer = TruncatedAnswerSender.new(peer_wire, [file_entry("payload")],
          options.flist_options, peer_out)
        spawn_watching { peer.run }

        assert_raises(IO::Error) { owner.run }
        assert_empty Dir.children(outside)
        assert_equal [".partials"], Dir.children(dest).sort
      end
    end
  end

  # The partial copy a basis is offered from is confined to the destination's
  # own parent: a planted `.partials` link that resolves outside the sink must
  # not describe an outside file through block checksums (issue 83).
  def test_a_partial_basis_below_a_holding_link_is_not_offered
    with_outside do |outside|
      with_dest do |dest|
        secret = File.join(outside, "payload")
        File.write(secret, "SECR")
        File.symlink(outside, File.join(dest, ".partials"))
        options = receiver_options(preserve_links: true, partial_dir: ".partials")
        seed = 0x1234_5678
        owner, peer_wire, _peer_out = ends_of(options, dest, seed)
        peer = BasisObservingSender.new(peer_wire, [file_entry("payload")],
          options.flist_options, seed)
        done = spawn_watching { peer.run }
        owner.run
        if error = done.receive
          raise error
        end

        assert_equal 0, peer.blocks_offered,
          "the outside partial copy was offered as a basis"
        assert_equal "SECR", File.read(secret)
        assert_equal "data", File.read(File.join(dest, "payload"))
      end
    end
  end

  # A hard-link follower that replaces a symlink the sink holds is backed up
  # first, keeping the link as the backup (issue 111). The leader is already
  # in place here, so only the follower's link pass runs.
  def test_a_hard_link_follower_replacing_a_link_is_backed_up
    with_dest do |dest|
      leader = File.join(dest, "aaa.txt")
      File.write(leader, "data")
      File.chmod(leader, 0o644)
      seed_stamp(leader)
      target = File.join(dest, "target")
      File.write(target, "kept\n")
      follower = File.join(dest, "zzz.txt")
      File.symlink(target, follower)

      entries = [linked_entry("aaa.txt"), linked_entry("zzz.txt")]
      owner, peer = scripted_pair(
        receiver_options(hard_links: true, backup: true), dest, entries)
      run_scripted(owner, peer)

      assert_equal 0, owner.errors
      backup = File.join(dest, "zzz.txt~")
      assert File.symlink?(backup)
      assert_equal target, File.readlink(backup)
      refute File.symlink?(follower)
      assert_equal File.info(leader).@stat.st_ino, File.info(follower).@stat.st_ino
    end
  end

  # `apply_metadata` restates what the copy already holds: with `-p` on and
  # the sender's mode already the copy's, the chmod is skipped, so the
  # change time the setup left behind stands. The held mode carries the
  # file-type bits and the entry's does not, so the skip only fires when
  # both sides are compared under the same mask.
  def test_a_mode_the_copy_already_holds_is_not_chmodded_again
    with_dest do |dest|
      target = seed_copy(dest, 0o644)
      before = change_time(target)

      run_attribute_only(dest, receiver_options, file_entry("hello.txt", size: 5_i64, mode: 0o100644_u32))

      assert_equal 0o644, landed_mode(target)
      assert_equal before, change_time(target),
        "a chmod that changed nothing still moved the change time"
    end
  end

  # The other side of that skip: a mode the copy does not hold is still
  # applied. Setuid bits are part of the four-digit mask `-p` compares
  # under, so a copy that differs only there moves too.
  def test_a_mode_the_copy_does_not_hold_is_applied
    with_dest do |dest|
      target = seed_copy(dest, 0o644)

      run_attribute_only(dest, receiver_options, file_entry("hello.txt", size: 5_i64, mode: 0o104644_u32))

      assert_equal 0o4644, landed_mode(target),
        "a mode the copy did not hold was left alone"
    end
  end

  # Under `--fake-super` the mask narrows to `0777`, so a copy that already
  # holds the access bits is not chmodded for the special bits the run
  # cannot put on it anyway: they travel in the stored stat instead.
  def test_a_fake_super_mode_the_copy_already_holds_is_not_chmodded_again
    with_dest do |dest|
      target = seed_copy(dest, 0o644)
      options = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_times: true, preserve_perms: true, fake_super: true)
      entry = file_entry("hello.txt", size: 5_i64, mode: 0o104644_u32)

      run_attribute_only(dest, options, entry)

      # No ctime pin here: `apply_fake_stat` rewrites `rsync.%stat` whenever
      # the landed stat differs from the described one, which under
      # `--fake-super` is always (the copy's mode and ids are this
      # process's, the described ones the sender's), and that xattr write
      # moves the change time after the chmod decision. The mode itself is
      # the pin: the setuid bit stayed in the stored stat, not on the file.
      assert_equal 0o644, landed_mode(target),
        "the setuid bit landed on a fake-super copy"
      stored = OpenRsyncCrystalCore::Xattrs.read_stat(target)
      assert stored, "a fake-super copy keeps the stat it could not apply"
      assert_equal 0o104644_u32, stored.try(&.mode)
    end
  end

  # The chown twin of the chmod skip: `-g` asks for the group the copy
  # already holds, and restating it would move the change time for nothing.
  # Root would set it anyway, so the pin is only meaningful off root, as
  # the cannot-be-set test below is.
  def test_a_group_the_copy_already_holds_is_not_chowned_again
    skip "root can set any group" if LibC.getuid.zero?

    with_dest do |dest|
      skip "the sink group is not one this process holds" unless OpenRsyncCrystalCore::Permissions.in_group?(own_gid(dest))
      target = seed_copy(dest, 0o644)
      before = change_time(target)
      entry = file_entry("hello.txt", size: 5_i64).tap(&.gid = (own_gid(dest)))

      run_attribute_only(dest, receiver_options(preserve_gids: true), entry)

      assert_equal own_gid(dest), OpenRsyncCrystalCore::FileStat.of(target).gid
      assert_equal before, change_time(target),
        "a chown that changed nothing still moved the change time"
    end
  end

  # Without `-p` a name the sink already held keeps its own bits, which is
  # the eligibility guard above `dest_mode`: a copy it did not cover would
  # be re-moded to the sender's bits by the fallback below it.
  def test_without_preserve_perms_an_existing_copy_keeps_its_mode
    with_dest do |dest|
      target = seed_copy(dest, 0o600)
      before = change_time(target)
      options = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_times: true, preserve_gids: true)
      entry = file_entry("hello.txt", size: 5_i64, mode: 0o100755_u32).tap(&.gid = (own_gid(dest)))

      run_attribute_only(dest, options, entry)

      assert_equal 0o600, landed_mode(target),
        "a name the sink held took the sender's mode without -p"
      assert_equal before, change_time(target)
    end
  end

  # A non-root run cannot give a file away, and the reference treats that as a
  # warning rather than a failure: the bytes still land.
  def test_an_owner_that_cannot_be_set_is_not_fatal
    skip "root can set any owner" if LibC.getuid.zero?

    with_dest do |dest|
      owner, peer = pair(Behaviour::CorruptOnce, dest, gid: 4242_u32)
      run_pair(owner, peer)

      target = File.join(dest, "hello.txt")
      assert_equal "hello", File.read(target)
      assert_equal File.info(dest).group_id, File.info(target).group_id
    end
  end

  # A protocol-29 answer for an item this side is not receiving data for says so
  # in its change flags and carries nothing else. A peer that sent only those
  # would keep the collecting loop fed forever, so they are counted and the
  # transfer fails once the peer has sent more than the list can hold.
  def test_a_protocol_29_peer_that_only_reports_changes_is_stopped
    with_dest do |dest|
      options = receiver_options
      seed = 0x1234_5678
      ours_in, peer_out = IO.pipe
      peer_in, ours_out = IO.pipe
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)),
        local_version: 29)
      session.negotiate(29, seed)

      peer = OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer_in, peer_out))
      OpenRsyncCrystalCore::FileList.new(three_files).write(peer, options.flist_options(29))
      peer.write_int(0)

      receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: nil)
      done = spawn_watching { receiver.run }

      begin
        (three_files.size + 2).times do
          peer.write_int(0)
          peer.write_short(OpenRsyncCrystalCore::Sender::ITEM_IS_NEW)
        end
        peer.write_int(-1)
      rescue IO::Error
        # The receiver stopped reading once it had counted enough reports.
      end

      error = done.receive
      error = error.as(OpenRsyncCrystalCore::ProtocolError?)
      assert_match "reports without the files they answer", error.try(&.message).to_s
    end
  end

  # A batch of requests written whole and read afterwards fills both pipes of a
  # peer that answers as it reads: its answers park once they have nowhere to
  # go, it stops reading requests, and neither end moves again. The requests go
  # out from a fiber while their answers are read on this one, which is what
  # keeps a large batch moving. The pipes are narrowed so that a few hundred
  # small requests fill one the way a few thousand do over an ordinary pipe.
  def test_a_large_batch_of_requests_moves_while_its_answers_are_read
    with_dest do |dest|
      entries = (0...600).map { |i| file_entry("f#{i}.txt") }.to_a
      owner, peer = scripted_pair(receiver_options, dest, entries,
        (0...entries.size).to_a, pipe_size: 4096)
      answered = spawn_scripted(peer)
      received = spawn_watching { owner.run }
      select
      when error = received.receive
        raise error if error
      when timeout(30.seconds)
        flunk "the pull parked with its requests and the answers both in flight"
      end
      if error = answered.receive
        raise error
      end

      assert_equal entries.size, Dir.children(dest).size
    end
  end

  # The redo twin of the batch above: every first answer is corrupt, so every
  # file is asked for again in the second phase, and a redo written whole —
  # full-checksum block sums and all — before any of its answers is read parks
  # both ends over the same narrowed pipes. The redo goes out from a fiber
  # while its answers are read here, which is what keeps the batch moving.
  def test_a_large_redo_batch_moves_while_its_answers_are_read
    with_dest do |dest|
      entries = (0...600).map { |i| file_entry("f#{i}.txt", size: 8_i64) }.to_a
      contents = entries.map { "data".ljust(8, 'x').to_slice }
      seed = 0x1234_5678
      options = receiver_options
      receiver, peer_wire, _ = ends_of(options, dest, seed, pipe_size: 4096)
      peer = CorruptFirstSender.new(peer_wire, entries, options.flist_options, seed, contents)
      answered = spawn_watching { peer.run }
      received = spawn_watching { receiver.run }
      select
      when error = received.receive
        raise error if error
      when timeout(30.seconds)
        flunk "the pull parked with its redo requests and the answers both in flight"
      end
      if error = answered.receive
        raise error
      end

      assert_equal 0, receiver.errors
      assert_equal entries.size, Dir.children(dest).size
      entries.each_with_index do |entry, index|
        assert_equal String.new(contents[index]), File.read(File.join(dest, entry.name)),
          "redo file #{entry.name} did not land with its second answer's bytes"
      end
    end
  end

  # An entry named "." is the transfer root, which is the destination itself,
  # so a peer that sends it as anything but a directory could replace or
  # redirect the destination. It is refused while the list is read, before
  # anything is touched.
  def test_a_symlink_named_dot_does_not_repoint_a_destination_link
    with_dest do |real|
      with_outside do |outside|
        link = "#{real}-link"
        File.symlink(real, link)
        begin
          entries = [
            OpenRsyncCrystalCore::FileEntry.new(".", mtime: 1_700_000_000_u32,
              mode: 0o120777_u32, link: outside),
            file_entry("f"),
          ]
          owner, peer = scripted_pair(receiver_options(preserve_links: true), link, entries)
          spawn_scripted(peer)

          assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
          assert_equal real, File.readlink(link)
          assert_empty Dir.children(outside)
          assert_empty Dir.children(real)
        ensure
          File.delete(link) if File.symlink?(link)
        end
      end
    end
  end

  def test_a_file_named_dot_does_not_replace_an_empty_destination
    with_dest do |dest|
      owner, peer = scripted_pair(receiver_options, dest, [file_entry(".")])
      spawn_scripted(peer)

      assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert File.directory?(dest)
      assert_empty Dir.children(dest)
    end
  end

  def test_a_file_named_dot_does_not_remove_a_destination_under_force
    with_dest do |dest|
      File.write(File.join(dest, "keep"), "mine")
      options = OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_uids: false, force_delete: true)
      owner, peer = scripted_pair(options, dest, [file_entry(".")])
      spawn_scripted(peer)

      assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_equal "mine", File.read(File.join(dest, "keep"))
    end
  end

  def test_a_symlink_named_dot_is_a_protocol_error_on_a_plain_destination
    with_dest do |dest|
      with_outside do |outside|
        entry = OpenRsyncCrystalCore::FileEntry.new(".", mtime: 1_700_000_000_u32,
          mode: 0o120777_u32, link: outside)
        owner, peer = scripted_pair(receiver_options(preserve_links: true), dest, [entry])
        spawn_scripted(peer)

        assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
        assert File.directory?(dest) && !File.symlink?(dest)
        assert_empty Dir.children(outside)
      end
    end
  end

  # A typeless entry asks for a deletion of its name, and for "." that is the
  # destination itself.
  def test_a_deletion_request_named_dot_does_not_remove_the_destination
    with_dest do |dest|
      File.write(File.join(dest, "keep"), "mine")
      options = OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_uids: false, delete_missing_args: true,
        force_delete: true)
      missing = OpenRsyncCrystalCore::FileEntry.new(".", missing: true)
      owner, peer = scripted_pair(options, dest, [missing])
      spawn_scripted(peer)

      assert_raises(OpenRsyncCrystalCore::ProtocolError) { owner.run }
      assert_equal "mine", File.read(File.join(dest, "keep"))
    end
  end

  private def with_dest(&)
    dest = File.join(Dir.tempdir, "openrsync-receiver-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dest)
    begin
      yield dest
    ensure
      FileUtils.rm_rf(dest)
    end
  end

  # A directory outside the sink that a hostile list tries to write into.
  private def with_outside(&)
    outside = File.join(Dir.tempdir, "openrsync-outside-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(outside)
    begin
      yield outside
    ensure
      FileUtils.rm_rf(outside)
    end
  end

  private def far_block_pair(dest : String, entry : OpenRsyncCrystalCore::FileEntry,
                             basis : String, size : Int64, block_len : Int32,
                             index : Int32, content : Bytes)
    seed = 0x1234_5678
    options = receiver_options
    receiver, peer_wire, _ = ends_of(options, dest, seed)
    peer = FarBlockSender.new(peer_wire, entry, options.flist_options, seed,
      basis, size, block_len, index, content)
    {receiver, peer}
  end

  private def short_basis_pair(dest : String, entry : OpenRsyncCrystalCore::FileEntry,
                               block_len : Int32, index : Int32)
    seed = 0x1234_5678
    options = receiver_options
    receiver, peer_wire, _ = ends_of(options, dest, seed)
    peer = ShortBasisSender.new(peer_wire, entry, options.flist_options,
      block_len, index)
    {receiver, peer}
  end

  private def run_far(owner : OpenRsyncCrystalCore::Receiver,
                      peer : FarBlockSender) : Nil
    done = spawn_watching { peer.run }
    owner.run
    if error = done.receive
      raise error
    end
  end

  private def run_pair(owner : OpenRsyncCrystalCore::Receiver,
                       peer : FakeSender) : Nil
    done = spawn_peer(peer)
    owner.run
    if error = done.receive
      raise error
    end
  end

  private def run_scripted(owner : OpenRsyncCrystalCore::Receiver,
                           peer : ScriptedSender) : Nil
    done = spawn_scripted(peer)
    owner.run
    if error = done.receive
      raise error
    end
  end

  # Runs the fake peer in a fiber and hands back the channel its exception
  # arrives on. The refusing tests never wait on it: their peer is left
  # blocked on a request the receiver is not going to send.
  private def spawn_peer(peer : FakeSender) : Channel(Exception?)
    spawn_watching { peer.run }
  end

  private def spawn_scripted(peer : ScriptedSender) : Channel(Exception?)
    spawn_watching { peer.run }
  end

  private def spawn_watching(&block : ->) : Channel(Exception?)
    done = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        block.call
      rescue error
        exception = error
      end
      done.send(exception)
    end
    done
  end

  private def pair(behaviour : Behaviour, dest : String,
                   gid : UInt32 = 0_u32) : {OpenRsyncCrystalCore::Receiver, FakeSender}
    seed = 0x1234_5678
    options = receiver_options(preserve_gids: !gid.zero?)
    entry = OpenRsyncCrystalCore::FileEntry.new("hello.txt", size: 5_i64,
      mtime: 1_700_000_000_u32, mode: 0o100644_u32, gid: gid)

    receiver, peer_wire, _ = ends_of(options, dest, seed)
    peer = FakeSender.new(peer_wire, entry, options.flist_options, seed,
      "hello".to_slice, behaviour)
    {receiver, peer}
  end

  # A receiver and a peer that answers with whatever it is told to.
  # The protocol a scripted pair negotiates: below 30 a single list must name
  # every parent, so the link guard is reached at 30 and up, where it is the
  # only check of these shapes.
  private property scripted_protocol : Int32 = OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL

  private def scripted_pair(options : OpenRsyncCrystalCore::Options, dest : String,
                            entries : Array(OpenRsyncCrystalCore::FileEntry),
                            answers : Array(Int32) = [] of Int32,
                            hang_up : Bool = false,
                            pipe_size : Int32? = nil) : {OpenRsyncCrystalCore::Receiver, ScriptedSender}
    seed = 0x1234_5678
    receiver, peer_wire, peer_out = ends_of(options, dest, seed, pipe_size)
    peer = ScriptedSender.new(peer_wire, entries, options.flist_options(scripted_protocol), seed,
      answers, peer_out, hang_up)
    {receiver, peer}
  end

  # Both ends of one transfer over a pair of pipes: the receiver, the wire the
  # peer writes to, and the peer's output, which a test closes to end the
  # stream under the receiver. A *pipe_size* narrows both pipes, which is how a
  # test of pipe capacity fills one with a few hundred messages rather than the
  # few thousand an ordinary pipe holds.
  private def ends_of(options : OpenRsyncCrystalCore::Options, dest : String,
                      seed : Int32,
                      pipe_size : Int32? = nil) : {OpenRsyncCrystalCore::Receiver, OpenRsyncCrystalCore::Wire, IO}
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    narrow_pipe(ours_in, pipe_size)
    narrow_pipe(peer_in, pipe_size)
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)),
      local_version: scripted_protocol)
    session.negotiate(scripted_protocol, seed)

    {OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: nil),
     OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer_in, peer_out)), peer_out}
  end

  # `F_SETPIPE_SZ`: the kernel's own pipe capacity, asked of one end of a pipe
  # pair. Failing to narrow one is not a test failure: the transfer then runs
  # over ordinary pipes and still has to complete.
  private def narrow_pipe(io : IO, size : Int32?) : Nil
    return unless size

    LibC.fcntl(io.as(IO::FileDescriptor).fd, 1031, size)
  end

  # The options a receiving test runs with: everything a plain recursive
  # transfer preserves, and nothing that skips work.
  private def receiver_options(preserve_gids : Bool = false, preserve_links : Bool = false,
                               ignore_existing : Bool = false,
                               ignore_non_existing : Bool = false,
                               hard_links : Bool = false,
                               checksum : Bool = false,
                               backup : Bool = false,
                               delay_updates : Bool = false,
                               partial_dir : String? = nil) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, preserve_uids: false, preserve_gids: preserve_gids,
      preserve_links: preserve_links, ignore_existing: ignore_existing,
      ignore_non_existing: ignore_non_existing, hard_links: hard_links,
      checksum: checksum, backup: backup, delay_updates: delay_updates,
      partial_dir: partial_dir)
  end

  private def keep_dirlinks_options : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, preserve_uids: false, keep_dirlinks: true)
  end

  # Three regular files, the shortest list that makes a negative or a skipped
  # index ambiguous.
  private def three_files : Array(OpenRsyncCrystalCore::FileEntry)
    [file_entry("a.txt"), file_entry("b.txt"), file_entry("c.txt")]
  end

  private def file_entry(name : String, size : Int64 = 4_i64,
                         mode : UInt32 = 0o100644_u32) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(name, size: size, mtime: 1_700_000_000_u32,
      mode: mode)
  end

  # A regular file that shares a device and inode with its neighbour, so the
  # two are one hard-link group.
  private def linked_entry(name : String) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(name, size: 4_i64, mtime: 1_700_000_000_u32,
      mode: 0o100644_u32, device: 7_i64, inode: 11_i64)
  end

  private def directory_entry(name : String) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(name, mtime: 1_700_000_000_u32,
      mode: 0o040755_u32)
  end

  # The group of the directory the suite's temp names live in, which is a
  # group this process may always be given a file of its own in: the one id
  # a test can name both sides of the chown skip with.
  private def own_gid(dest : String) : UInt32
    OpenRsyncCrystalCore::FileStat.of(dest).gid
  end

  # The change time of a name, in nanoseconds, which is what a chmod or a
  # chown that changed nothing would still move.
  private def change_time(path : String) : Int64
    stat = LibC::Stat.new
    raise "could not stat #{path}" unless LibC.lstat(path, pointerof(stat)).zero?

    stat.st_ctim.tv_sec * 1_000_000_000_i64 + stat.st_ctim.tv_nsec
  end

  # The four-digit mode a landed name holds.
  private def landed_mode(path : String) : Int32
    stat = LibC::Stat.new
    raise "could not stat #{path}" unless LibC.lstat(path, pointerof(stat)).zero?

    (stat.st_mode & 0o7777).to_i32
  end

  # A copy of the file the peer will send, already holding the bytes and the
  # sender's stamp, so the run settles it as an attributes-only update and
  # never asks for data. Returns the copy's path.
  private def seed_copy(dest : String, mode : Int32) : String
    target = File.join(dest, "hello.txt")
    File.write(target, "hello")
    File.chmod(target, mode)
    seed_stamp(target)
    target
  end

  # The sender's stamp on a seeded copy, whose last write sets the change
  # time a ctime assertion measures from.
  private def seed_stamp(path : String) : Nil
    File.utime(Time.unix(1_700_000_000), Time.unix(1_700_000_000), path)
  end

  # One transfer of one entry the sink already holds in full: the receiver
  # applies its metadata and asks for nothing.
  private def run_attribute_only(dest : String, options : OpenRsyncCrystalCore::Options,
                                 entry : OpenRsyncCrystalCore::FileEntry) : Nil
    owner, peer = scripted_pair(options, dest, [entry])
    run_scripted(owner, peer)
    assert_equal 0, owner.errors, "the attributes-only update was reported as failed"
  end

  # A receiving server in a full dry run asks its sender about every new name,
  # and the sender echoes each request back. Those echoes have to be read while
  # the requests are still going out: left on the wire they fill the pipe to the
  # sender, which stops reading requests, so the server blocks writing one that
  # nothing reads (issue 202). Both pipes are narrowed to a page; the peer reads
  # ahead only as far as the pipe lets it, so 20,000 names (about 120 KB each
  # way, in memory, no files) are far more than the two pipes hold. The run has
  # its own deadline, so a regression fails here rather than hanging the suite.
  DRY_ECHO_NAMES = 20_000
  DRY_ECHO_PIPE  =   4096

  def test_a_dry_run_server_reads_echoes_while_its_requests_are_still_going_out
    with_dest do |dest|
      entries = (1..DRY_ECHO_NAMES).map do |number|
        OpenRsyncCrystalCore::FileEntry.new("n#{number.to_s.rjust(5, '0')}", size: 0_i64,
          mtime: 1_700_000_000_u32, mode: 0o100644_u32)
      end
      options = OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, dry_run: OpenRsyncCrystalCore::DryRun::Full)
      receiver, peer = dry_echo_pair(dest, options, entries)

      receiver_done = spawn_watching { receiver.run }
      peer_done = spawn_watching { peer.run }
      await_watched(receiver_done, "the dry-run server")
      await_watched(peer_done, "the dry-run sender")

      assert_equal DRY_ECHO_NAMES, peer.echoes, "the sender was not asked about every name"
      assert_equal 0_i64, receiver.errors
      assert_empty Dir.children(dest), "a dry run made something in the sink"
    end
  end

  # Both ends of a dry run of a receiving server at protocol 29, over pipes
  # narrowed to a page each.
  private def dry_echo_pair(dest : String, options : OpenRsyncCrystalCore::Options,
                            entries : Array(OpenRsyncCrystalCore::FileEntry)) : {OpenRsyncCrystalCore::Receiver, DryEchoSender}
    seed = 0x1234_5678
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    narrow_pipe(ours_in, DRY_ECHO_PIPE)
    narrow_pipe(peer_in, DRY_ECHO_PIPE)
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(ours_in, ours_out)), local_version: 29)
    session.negotiate(29, seed)

    receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest,
      sources: nil, server: true, dest: dest)
    peer = DryEchoSender.new(OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer_in, peer_out)),
      entries, options.flist_options(29))
    {receiver, peer}
  end

  # Waits for a fiber started by #spawn_watching, and fails rather than waiting
  # for ever on one that is stuck.
  private def await_watched(done : Channel(Exception?), what : String) : Nil
    error = select
    when value = done.receive
      value
    when timeout(20.seconds)
      flunk "#{what} never finished: its requests and the echoes it has not read are waiting on each other"
    end
    raise error if error
  end
end
