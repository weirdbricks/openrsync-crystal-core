require "./spec_helper"
require "file_utils"

# `--delay-updates` and the redo phase: a file whose first answer failed its
# checksum is asked for again, and the copy that arrives the second time has to
# end up in place like every other staged file.
#
# The peer is scripted, because stock rsync only redoes a file when its data
# changes under it. This side renames what it staged twice, once before the redo
# and once after it, and these specs pin the second pass.
class ReceiverDelayRedoTest < Minitest::Test
  include OpenRsyncCrystalCore

  # What the peer does with the file named "a", the one that is redone.
  enum Behaviour
    # A wrong first answer, a right second one.
    RedoLands

    # A wrong first answer, and the redo is not answered at all.
    RedoSkipped

    # A wrong first answer and a wrong second one.
    RedoFailsAgain

    # Both files answer wrongly, twice.
    EveryFileFailsAgain

    # The redo is answered behind two reports without data, which is the most a
    # redo of one file may carry when no earlier request is owed an echo (one
    # per request of the redo, and one more).
    RedoBehindTwoReports

    # The same behind three, which no redo of one file has the right to.
    RedoBehindThreeReports
  end

  OLD = "old content of a"
  NEW = "new a"

  # The sending half of one transfer, cut down to the files "a" and "b" (or
  # "a" and its hard-linked follower "b").
  class Peer
    getter requests : Array(Int32)

    def initialize(@wire : Wire, @entries : Array(FileEntry), @options : FileList::Options,
                   @session : Session, @protocol : Int32, @behaviour : Behaviour)
      @requests = [] of Int32
      @attempts = Hash(Int32, Int32).new(0)
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      FileList.new(@entries).write(@wire, @options)
      @wire.write_int(0) if @protocol < 30

      markers = 0
      while markers < 2
        index = @wire.read_ndx(@protocol)
        if index == -1
          markers += 1
          @wire.write_ndx(-1, @protocol)
          next
        end
        answer(index)
      end

      if @protocol >= 29
        raise "expected the delay round" unless @wire.read_ndx(@protocol) == -1
        @wire.write_ndx(-1, @protocol)
      end
      if @protocol >= 29
        5.times { @wire.write_varlong30(0_i64, 3, @protocol) }
      else
        3.times { @wire.write_long(0_i64) }
      end
      if @protocol >= 31
        raise "expected the deletion round" unless @wire.read_ndx(@protocol) == -1
        @wire.write_ndx(-1, @protocol)
      end
      raise "expected the goodbye" unless @wire.read_ndx(@protocol) == -1
    end

    # Reads a request's change flags: a receiving server also names what needs
    # no data, with the flags its client prints, and such a request is no file
    # to answer.
    private def item_only? : Bool
      return false if @protocol < 29

      flags = @wire.read_short
      return false unless flags & Receiver::ITEM_TRANSFER == 0

      @wire.read_vstring if flags & 0x1000_u16 != 0
      true
    end

    # Reports with no data, written ahead of the redo's answer.
    private def write_reports(name : String, attempt : Int32) : Nil
      return unless name == "a" && attempt == 2

      count = @behaviour.redo_behind_two_reports? ? 2 : (@behaviour.redo_behind_three_reports? ? 3 : 0)
      count.times do
        @wire.write_ndx(1, @protocol)
        @wire.write_short(0_u16)
      end
    end

    private def answer(index : Int32) : Nil
      return if item_only?
      @requests << index
      ack = BlkSet.from_ack(@wire.read_bytes(BlkSet::ACK_SIZE))
      @wire.read_bytes(ack.blksz * (4 + ack.csum)) if ack.blksz.positive?

      @attempts[index] += 1
      name = @entries.sort_by(&.name)[index].name
      attempt = @attempts[index]
      right = name == "a" ? NEW : "bee"
      return if name == "a" && attempt == 2 && @behaviour.redo_skipped?

      wrong = name == "a" && (attempt == 1 || @behaviour.redo_fails_again?)
      wrong ||= @behaviour.every_file_fails_again?
      data = wrong ? (name == "a" ? "badd!" : "bad") : right

      write_reports(name, attempt)

      @wire.write_ndx(index, @protocol)
      @wire.write_short(Receiver::ITEM_TRANSFER) if @protocol >= 29
      @wire.write_bytes(ack.ack_bytes)
      @wire.write_int(data.bytesize)
      @wire.write_bytes(data.to_slice)
      @wire.write_int(0)
      @wire.write_bytes(Checksum.file(right.to_slice, @session.checksum_seed,
        @session.checksum_algorithm))
    end
  end

  {% for protocol in [27, 29, 31] %}
    def test_a_redone_file_lands_at_protocol_{{ protocol }}
      with_dest do |dest|
        receiver, peer = setup(dest, {{ protocol }}, Behaviour::RedoLands)
        run_pair(receiver, peer)

        assert_equal NEW, File.read(File.join(dest, "a"))
        assert_equal "bee", File.read(File.join(dest, "b"))
        assert_equal [0, 1, 0], peer.requests
        assert_equal 0, receiver.errors
        assert_empty Dir.glob(File.join(dest, "**", ".~tmp~"), match: :dot_files)
        assert_equal %w[a b], Dir.children(dest).sort
      end
    end

    def test_a_redo_the_peer_skips_leaves_the_old_file_at_protocol_{{ protocol }}
      with_dest do |dest|
        receiver, peer = setup(dest, {{ protocol }}, Behaviour::RedoSkipped)
        run_pair(receiver, peer)

        assert_equal OLD, File.read(File.join(dest, "a"))
        assert_equal "bee", File.read(File.join(dest, "b"))
        assert_equal 1, receiver.errors
        assert_equal %w[a b], Dir.children(dest).sort
      end
    end

    def test_a_redo_that_fails_again_is_counted_and_leaves_the_old_file_at_protocol_{{ protocol }}
      with_dest do |dest|
        receiver, peer = setup(dest, {{ protocol }}, Behaviour::RedoFailsAgain)
        run_pair(receiver, peer)

        assert_equal OLD, File.read(File.join(dest, "a"))
        assert_equal "bee", File.read(File.join(dest, "b"))
        assert_equal [0, 1, 0], peer.requests
        assert_equal 1, receiver.errors
        assert_equal %w[a b], Dir.children(dest).sort
      end
    end

    def test_every_file_that_fails_again_is_counted_at_protocol_{{ protocol }}
      with_dest do |dest|
        receiver, peer = setup(dest, {{ protocol }}, Behaviour::EveryFileFailsAgain)
        run_pair(receiver, peer)

        assert_equal OLD, File.read(File.join(dest, "a"))
        assert_equal "old b", File.read(File.join(dest, "b"))
        assert_equal [0, 1, 0, 1], peer.requests
        assert_equal 2, receiver.errors
        assert_equal %w[a b], Dir.children(dest).sort
      end
    end
  {% end %}

  # A read-only file written in place is opened up for the open alone: a file
  # whose bytes fail their digest twice is counted, and the mode it was found
  # with is the mode it keeps (a run that fails must not leave it writable).
  def test_a_read_only_file_is_not_left_writable_when_its_redo_fails
    with_dest do |dest|
      receiver, peer = setup(dest, 31, Behaviour::RedoFailsAgain, inplace: true)
      run_pair(receiver, peer)

      assert_equal 1, receiver.errors
      refute_equal OLD, File.read(File.join(dest, "a")), "the read-only file was never opened"
      assert_equal 0o444, File.info(File.join(dest, "a")).permissions.value & 0o7777
    end
  end

  # The reports without data a redo may carry are counted, because a peer could
  # stream them for ever instead of answering. One file asked for again may have
  # two (its own and the one more), and the third ends the run.
  def test_a_redo_behind_two_reports_lands
    with_dest do |dest|
      receiver, peer = setup(dest, 31, Behaviour::RedoBehindTwoReports)
      run_pair(receiver, peer)

      assert_equal NEW, File.read(File.join(dest, "a"))
      assert_equal 0, receiver.errors
    end
  end

  def test_a_redo_behind_three_reports_is_refused
    with_dest do |dest|
      receiver, peer = setup(dest, 31, Behaviour::RedoBehindThreeReports)
      spawn_watching { peer.run }
      error = assert_raises(ProtocolError) { receiver.run }
      assert_match "reports without the redo they answer", error.message.to_s
    end
  end

  # A follower is linked to its leader once the leader is final, so the link
  # has to be made to the redone copy and not the one it replaced.
  def test_a_follower_is_linked_to_the_redone_leader
    with_dest do |dest|
      File.write(File.join(dest, "b"), "unrelated old b")
      receiver, peer = setup(dest, 29, Behaviour::RedoLands, linked: true)
      run_pair(receiver, peer)

      assert_equal NEW, File.read(File.join(dest, "a"))
      assert_equal NEW, File.read(File.join(dest, "b"))
      assert_equal File.info(File.join(dest, "a")).@stat.st_ino,
        File.info(File.join(dest, "b")).@stat.st_ino
    end
  end

  # The backup of the name the redone file replaces is taken when it lands.
  def test_the_redone_file_replaces_the_old_one_through_the_backup
    with_dest do |dest|
      receiver, peer = setup(dest, 31, Behaviour::RedoLands, backup: true)
      run_pair(receiver, peer)

      assert_equal NEW, File.read(File.join(dest, "a"))
      assert_equal OLD, File.read(File.join(dest, "a~"))
    end
  end

  private def setup(dest : String, protocol : Int32, behaviour : Behaviour,
                    linked : Bool = false, backup : Bool = false,
                    inplace : Bool = false) : {Receiver, Peer}
    seed = 0x1234_5678
    File.write(File.join(dest, "a"), OLD)
    File.chmod(File.join(dest, "a"), 0o444) if inplace
    File.write(File.join(dest, "b"), "old b") unless linked || File.exists?(File.join(dest, "b"))
    options = Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      delay_updates: !inplace, inplace: inplace, hard_links: linked, backup: backup)
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = Session.new(Wire.new(SpecDuplex.new(ours_in, ours_out)),
      local_version: protocol)
    session.negotiate(protocol, seed)

    a = FileEntry.new("a", size: NEW.bytesize.to_i64, mtime: 1_700_000_000_u32,
      mode: 0o100644_u32)
    b = FileEntry.new("b", size: (linked ? NEW.bytesize : 3).to_i64,
      mtime: 1_700_000_000_u32, mode: 0o100644_u32)
    if linked
      [a, b].each do |entry|
        entry.device = 7_i64
        entry.inode = 99_i64
        entry.nlink = 2
        entry.hard_linked = true
      end
    end
    peer = Peer.new(Wire.new(SpecDuplex.new(peer_in, peer_out)), [a, b],
      options.flist_options(protocol), session, protocol, behaviour)
    {Receiver.new(session, options, dest, sources: nil), peer}
  end

  private def run_pair(receiver : Receiver, peer : Peer) : Nil
    done = spawn_watching { peer.run }
    receiver.run
    if error = done.receive
      raise error
    end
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

  private def with_dest(&)
    dest = File.join(Dir.tempdir, "openrsync-delay-redo-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dest)
    begin
      yield dest
    ensure
      FileUtils.rm_rf(dest)
    end
  end
end
