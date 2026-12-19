require "./spec_helper"
require "file_utils"

# `--inplace` on the receiving side: the command line that carries it, the
# combination stock rsync 3.5.0 refuses beside it, and what an in-place write
# does to the destination's own file — the inode it keeps, the link it will not
# follow, and the half-updated file an interrupted transfer leaves behind.
#
# The transfer against a stock peer is in interop_inplace_spec.
class InplaceTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The seed and the stamp every scripted transfer uses, so a spec that checks
  # the digest or the mtime as it landed is checking one number.
  SEED  =       0x1234_5678
  MTIME = 1_700_000_000_u32

  # The name the scripted peer sends, and the length of its one file.
  NAME = "data.bin"

  # How the scripted sender behaves.
  enum Behaviour
    # Answers the way a well-behaved sender does.
    Honest

    # The first answer's bytes are right but its digest is not, so the file is
    # asked for again in the redo phase.
    WrongDigest

    # The stream stops in the middle of the file: the peer got through half of
    # it and then hung up.
    Aborted
  end

  # The sending half of protocol 27 for one regular file: the list, one answer,
  # the two phase markers and the closing statistics.
  class ScriptedSender
    def initialize(@wire : Wire, @entry : FileEntry, @options : FileList::Options,
                   @content : Bytes, @seed : Int32, @behaviour : Behaviour,
                   @output : IO)
      @wrong_sent = false
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      FileList.new([@entry]).write(@wire, @options)
      # The I/O error count that follows the list below protocol 30.
      @wire.write_int(0)

      # Two phases, each closed by the peer's end marker: the request round and
      # the redo. Nothing else arrives, so the loop counts markers and answers
      # whatever is asked for in between.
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

      # The statistics a stock sender reports before the goodbye.
      3.times { @wire.write_long(0_i64) }
      raise "expected the end of the transfer" unless @wire.read_int == -1
    end

    private def answer(index : Int32) : Nil
      ack = read_offer

      @wire.write_int(index)
      @wire.write_bytes(ack.ack_bytes)
      case @behaviour
      when .aborted?
        # One literal run and then nothing: the stream ends where the next token
        # would be, which is what a transfer cut short looks like from the
        # receiving side.
        half = @content.size // 2
        @wire.write_int(half)
        @wire.write_bytes(@content[0, half])
        @wire.flush
        @output.close
      when .wrong_digest?
        @wire.write_int(@content.size)
        @wire.write_bytes(@content)
        @wire.write_int(0)
        if @wrong_sent
          @wire.write_bytes(Checksum.file(@content, @seed))
        else
          @wrong_sent = true
          @wire.write_bytes(Bytes.new(FileEntry::DIGEST_SIZE) { 0xff_u8 })
        end
      else
        @wire.write_int(@content.size)
        @wire.write_bytes(@content)
        @wire.write_int(0)
        @wire.write_bytes(Checksum.file(@content, @seed))
      end
    end

    # The basis the receiver offered: the prologue it is echoed, and the block
    # checksums that follow it are read and dropped. They have to come off the
    # wire even though this peer sends nothing but literals, or the next index
    # is read out of the middle of them.
    private def read_offer : BlkSet
      ack = BlkSet.from_ack(@wire.read_bytes(BlkSet::ACK_SIZE))
      ack.blksz.times do
        @wire.read_int
        @wire.read_bytes(ack.csum)
      end
      ack
    end
  end

  # A server command line carries the flag in either role, which is what a stock
  # client writes when it runs with `--inplace`: measured through a logging
  # stand-in for ssh, a pull asks its sender for
  # `--server --sender -logDtpre.iLsfxCIvu --inplace . src/`.
  def test_a_server_command_line_carries_inplace_in_either_role
    receiving = ServerArgv.parse(
      %w[--server -logDtpre.iLsfxCIvu --inplace . /tmp/dest/])
    assert receiving.options.inplace
    refute receiving.sender?

    sending = ServerArgv.parse(
      %w[--server --sender -logDtpre.iLsfxCIvu --inplace . /tmp/source/])
    assert sending.options.inplace
    assert sending.sender?
  end

  # The flag goes onto the peer's command line in both directions, which is
  # where stock rsync 3.5.0 puts it: it describes the transfer rather than one
  # end of it, and only the receiving end acts on it.
  def test_the_remote_command_line_carries_inplace_in_both_directions
    options = transfer_options(inplace: true)

    [27, 30, 31].each do |protocol|
      pull = ServerArgs.build(options, :receiver, sources: ["/source/"], protocol: protocol)
      push = ServerArgs.build(options, :sender, sink: "/dest/", protocol: protocol)

      assert_includes pull, "--inplace", "a pull at protocol #{protocol}"
      assert_includes push, "--inplace", "a push at protocol #{protocol}"
    end
  end

  # And the command line this side builds is one this side reads: the option
  # survives a build and a parse, so a peer of this port sees the same flag a
  # stock one is given.
  def test_the_built_command_line_reads_back_as_the_same_option
    options = transfer_options(inplace: true)

    pull = ServerArgs.build(options, :receiver, sources: ["/source/"])
    parsed = ServerArgv.parse(pull[1..])
    assert parsed.options.inplace
    assert parsed.sender?

    push = ServerArgs.build(options, :sender, sink: "/dest/")
    parsed = ServerArgv.parse(push[1..])
    assert parsed.options.inplace
    refute parsed.sender?
  end

  # `--partial-dir` names a place for a temporary copy, and an in-place write
  # has none: stock rsync 3.5.0 refuses the pair outright ("--inplace cannot be
  # used with --partial-dir", exit 1, below every protocol it speaks). All three
  # ways into a transfer refuse it here too: the argv builder, the file-list
  # gate both roles pass, and the server's own command line.
  def test_a_partial_directory_is_refused_beside_inplace
    options = transfer_options(inplace: true, partial_dir: ".parts")

    error = assert_raises(Error) do
      ServerArgs.build(options, :receiver, sources: ["/source/"])
    end
    assert_includes error.message.to_s, "--inplace cannot be used with --partial-dir"

    error = assert_raises(Error) { options.flist_options }
    assert_includes error.message.to_s, "--inplace cannot be used with --partial-dir"

    # Both spellings a stock client may use on the peer's command line.
    ["--partial-dir=.parts", "--partial-dir .parts"].each do |word|
      words = %w[--server --inplace] + word.split(' ') + %w[. /dest/]
      error = assert_raises(Error) { ServerArgv.parse(words) }
      assert_includes error.message.to_s, "--inplace cannot be used with --partial-dir"
    end
  end

  # The two options that name a temporary copy are *not* refused, because stock
  # rsync 3.5.0 does not refuse them: `--partial` is already true of an
  # interrupted in-place transfer, and `--temp-dir` has nothing to place. What
  # the receiving side then does with them is the interop spec's business.
  def test_partial_and_a_temporary_directory_are_accepted_beside_inplace
    options = transfer_options(inplace: true, partial: true, temp_dir: "/tmp")

    argv = ServerArgs.build(options, :sender, sink: "/dest/")
    assert_includes argv, "--inplace"
    assert_includes argv, "--partial"
    assert_includes argv, "--temp-dir"

    # The file-list gate both roles come through accepts the pair as well.
    options.flist_options
  end

  # The file that lands is the file that was there: an in-place update keeps the
  # inode, so every hard link and every open descriptor that named the
  # destination still names it. The destination is also as long as the sender
  # said, so a copy that was longer loses its tail.
  def test_an_in_place_write_keeps_the_destination_inode
    with_dest do |dest|
      target = File.join(dest, NAME)
      File.write(target, "a much longer copy that the transfer replaces\n")
      File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), target)
      before = FileIdentity.of(target)

      run_in_place_pull(dest, "hello".to_slice, Behaviour::Honest)

      assert_equal before, FileIdentity.of(target)
      assert_equal "hello", File.read(target)
      assert_equal MTIME.to_i64, File.info(target).modification_time.to_unix
    end
  end

  # A link at the destination is replaced, never written through. The temporary
  # file this port otherwise builds is created exclusively for exactly this
  # reason; an in-place write has no create, so the open is what refuses to
  # follow. Stock rsync 3.5.0 leaves the link's target alone too (measured with
  # `--inplace` over a link pointing out of the sink).
  def test_an_in_place_write_never_follows_a_link_at_the_destination
    outside = File.join(Dir.tempdir, "openrsync-inplace-outside-#{Random::Secure.hex(6)}")
    File.write(outside, "not the peer's to write\n")
    begin
      with_dest do |dest|
        target = File.join(dest, NAME)
        File.symlink(outside, target)

        run_in_place_pull(dest, "hello".to_slice, Behaviour::Honest)

        assert_equal "not the peer's to write\n", File.read(outside),
          "the peer's bytes went through the link"
        refute File.symlink?(target), "the link was left at the destination"
        assert_equal "hello", File.read(target)
      end
    ensure
      FileUtils.rm_rf(outside)
    end
  end

  # A name the sink holds as something other than a file cannot have bytes
  # written through it in place, and one of those shapes would not even open:
  # `open(O_WRONLY)` on a fifo waits for a reader nobody has started, so a peer
  # that lists a name the sink holds as a fifo could wedge the transfer. The
  # name is replaced instead, which is what stock rsync 3.5.0 does with the same
  # sink (measured: the fifo holds a regular file afterwards).
  def test_an_in_place_write_replaces_a_name_that_is_not_a_regular_file
    with_dest do |dest|
      target = File.join(dest, NAME)
      assert_equal 0, LibC.mkfifo(target, 0o600_u16)
      assert_equal File::Type::Pipe, File.info(target).type

      run_in_place_pull(dest, "hello".to_slice, Behaviour::Honest)

      assert_equal File::Type::File, File.info(target).type
      assert_equal "hello", File.read(target)
    end
  end

  # A transfer cut short leaves the destination half updated — that is what
  # writing in place costs, and the reason the temporary file exists — but it
  # must not pass for a file that arrived: the sender's stamp and length are
  # applied only to bytes that matched their digest, so the next run's quick
  # check still sees a file that does not match.
  def test_an_interrupted_in_place_write_is_not_mistaken_for_success
    with_dest do |dest|
      target = File.join(dest, NAME)
      File.write(target, "the copy that was there before\n")
      File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), target)
      before_size = File.info(target).size
      content = "0123456789abcdefghij".to_slice

      assert_raises(IO::EOFError) do
        run_in_place_pull(dest, content, Behaviour::Aborted)
      end

      assert_equal before_size, File.info(target).size,
        "the destination was resized by a transfer that never finished"
      assert File.read(target).starts_with?(String.new(content[0, content.size // 2])),
        "the bytes the peer got through are not in the destination"
      refute_equal MTIME.to_i64, File.info(target).modification_time.to_unix,
        "a half-written file was stamped like the sender's"
    end
  end

  # A file whose digest does not match is asked for again, and the second answer
  # is written into the same inode: the redo phase is a rewrite of the
  # destination, not a second copy of it.
  def test_a_file_that_fails_its_digest_is_rewritten_in_place
    with_dest do |dest|
      target = File.join(dest, NAME)
      File.write(target, "old\n")
      File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), target)
      before = FileIdentity.of(target)

      receiver = run_in_place_pull(dest, "hello".to_slice, Behaviour::WrongDigest)

      assert_equal "hello", File.read(target)
      assert_equal before, FileIdentity.of(target)
      assert_equal 1, receiver.stats.files_transferred
      assert_equal MTIME.to_i64, File.info(target).modification_time.to_unix
    end
  end

  # A dry run reads the data and changes nothing, in either mode: the
  # destination keeps its inode, its bytes and its stamp.
  def test_a_dry_run_leaves_the_destination_alone
    [DryRun::Full, DryRun::TransferOnly].each do |dry|
      with_dest do |dest|
        target = File.join(dest, NAME)
        File.write(target, "the copy that was there before\n")
        File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), target)
        before = FileIdentity.of(target)

        run_in_place_pull(dest, "hello".to_slice, Behaviour::Honest, dry_run: dry)

        assert_equal before, FileIdentity.of(target), "#{dry}"
        assert_equal "the copy that was there before\n", File.read(target)
        assert_equal 1_500_000_000_i64, File.info(target).modification_time.to_unix
      end
    end
  end

  private def with_dest(&)
    dest = File.join(Dir.tempdir, "openrsync-inplace-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dest)
    begin
      yield dest
    ensure
      FileUtils.rm_rf(dest)
    end
  end

  # The options a receiving spec runs with: what `-a` asks for, plus the option
  # under test.
  private def transfer_options(inplace : Bool = false, partial : Bool = false,
                               partial_dir : String? = nil, temp_dir : String? = nil,
                               dry_run : DryRun = DryRun::Disabled) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      inplace: inplace, partial: partial, partial_dir: partial_dir,
      temp_dir: temp_dir, dry_run: dry_run)
  end

  # One pull of one file from the scripted peer, answered into `dest`.
  private def run_in_place_pull(dest : String, content : Bytes,
                                behaviour : Behaviour,
                                dry_run : DryRun = DryRun::Disabled) : Receiver
    options = transfer_options(inplace: true, dry_run: dry_run)
    entry = FileEntry.new(NAME, size: content.size.to_i64, mtime: MTIME,
      mode: 0o100644_u32)
    receiver, peer_wire, peer_out = ends_of(options, dest)
    peer = ScriptedSender.new(peer_wire, entry, options.flist_options, content,
      SEED, behaviour, peer_out)

    done = spawn_peer(peer)
    begin
      receiver.run
    rescue error
      await_peer(done)
      raise error
    end
    if error = await_peer(done)
      raise error
    end

    receiver
  end

  # Waits for the peer's fiber, and fails rather than waiting for ever on a peer
  # that stopped talking: a stub that stalls has to surface as a failure, not as
  # a suite that never ends.
  private def await_peer(done : Channel(Exception?)) : Exception?
    select
    when exception = done.receive
      exception
    when timeout(10.seconds)
      raise "the scripted peer never finished: the receiving side stopped answering"
    end
  end

  # Both ends of one transfer over a pair of pipes: the receiver, the wire the
  # peer writes to, and the peer's own output, which closing ends the stream
  # under the receiver.
  private def ends_of(options : Options, dest : String) : {Receiver, Wire, IO}
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = Session.new(Wire.new(SpecDuplex.new(ours_in, ours_out)))
    session.negotiate(Session::DEFAULT_PROTOCOL, SEED)

    {Receiver.new(session, options, dest, sources: nil), Wire.new(SpecDuplex.new(peer_in, peer_out)),
     peer_out}
  end

  # Runs the scripted peer in a fiber and hands back the channel its exception
  # arrives on.
  private def spawn_peer(peer : ScriptedSender) : Channel(Exception?)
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
    done
  end
end
