require "./spec_helper"
require "file_utils"

# A body that is not the length the list gave the file (issue 43): a log
# somebody is appending to is longer by the time it is read, one that is
# rotated is shorter. Stock rsync's receiver takes the bytes it is given and
# lets the whole-file digest decide whether they are the sender's, and so does
# this one; the listed length is neither an identity check nor a size anything
# is cut or reserved to.
#
# The peer is scripted, so the lengths are exact and the hostile shapes (a body
# of many megabytes under a one-byte entry, a block outside the basis, a size
# near the top of the range) can be sent. Against stock rsync itself the same
# changes are in `interop_changing_source_spec.cr`.
class ReceiverChangingTest < Minitest::Test
  include OpenRsyncCrystalCore

  SEED = 0x1234_5678

  # One token of an answer: a run of literal bytes or a block of the basis.
  alias Token = Bytes | Int32

  # The sending half of protocol 27 for one file: the list says `listed` bytes,
  # the answer is whatever `tokens` and `content` make it.
  class Peer
    getter requests : Int32 = 0

    def initialize(@wire : Wire, @name : String, @listed : Int64, @options : FileList::Options,
                   @tokens : Array(Token), @content : Bytes)
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      entry = FileEntry.new(@name, size: @listed, mtime: 1_700_000_000_u32, mode: 0o100644_u32)
      FileList.new([entry]).write(@wire, @options)
      @wire.write_int(0)

      markers = 0
      while markers < 2
        index = @wire.read_int
        if index == -1
          markers += 1
          @wire.write_int(-1)
          next
        end

        @requests += 1
        answer(index)
      end

      3.times { @wire.write_long(0_i64) }
      raise "expected the end of the transfer" unless @wire.read_int == -1
    end

    private def answer(index : Int32) : Nil
      ack = BlkSet.from_ack(@wire.read_bytes(BlkSet::ACK_SIZE))
      @wire.read_bytes(ack.blksz * (4 + ack.csum)) if ack.blksz.positive?

      @wire.write_int(index)
      @wire.write_bytes(ack.ack_bytes)
      # Every later request (a redo) gets the plain content.
      tokens = @requests == 1 ? @tokens : [@content] of Token
      tokens.each do |token|
        case token
        in Bytes
          @wire.write_int(token.size)
          @wire.write_bytes(token)
        in Int32
          @wire.write_int(BlkMatcher::Step.token_for(token))
        end
      end
      @wire.write_int(0)
      @wire.write_bytes(Checksum.file(@content, SEED))
    end
  end

  # === a longer body, a shorter one ===

  def test_a_body_longer_than_the_list_said_lands_as_it_is
    each_way do |name, options|
      with_dest do |dest|
        content = Bytes.new(6000) { |i| (65 + i % 26).to_u8 }
        receiver, peer = pair(dest, options, listed: 1000, content: content)

        run(receiver, peer)

        assert_equal 0, receiver.errors, name
        assert_equal String.new(content), File.read(File.join(dest, "log")), name
        assert_equal 1, peer.requests, "#{name}: asked for again"
      end
    end
  end

  def test_a_body_shorter_than_the_list_said_lands_as_it_is
    each_way do |name, options|
      with_dest do |dest|
        content = "short".to_slice
        receiver, peer = pair(dest, options, listed: 1000, content: content)

        run(receiver, peer)

        assert_equal 0, receiver.errors, name
        assert_equal "short", File.read(File.join(dest, "log")), name
        assert_equal 1, peer.requests, "#{name}: asked for again"
      end
    end
  end

  # A destination that is longer than the new body keeps no stale tail, with
  # the file rewritten in place or built beside it.
  def test_a_shorter_body_leaves_no_stale_tail_over_an_old_copy
    [Options.new(recursive: true, whole_file: true),
     Options.new(recursive: true, inplace: true),
     Options.new(recursive: true, inplace: true, preallocate: true),
     Options.new(recursive: true, preallocate: true)].each do |options|
      with_dest do |dest|
        File.write(File.join(dest, "log"), "OLD" * 2000)
        receiver, peer = pair(dest, options, listed: 6000, content: "new".to_slice)

        run(receiver, peer)

        assert_equal 0, receiver.errors
        assert_equal "new", File.read(File.join(dest, "log"))
      end
    end
  end

  # A trailing hole in a sparse file ends where the bytes end, not at the size
  # the list gave.
  def test_a_sparse_body_ends_where_its_bytes_end
    [3_i64, 90_000_i64].each do |listed|
      with_dest do |dest|
        content = Bytes.new(20_001)
        content[0] = 'x'.ord.to_u8
        receiver, peer = pair(dest, Options.new(recursive: true, sparse: true),
          listed: listed, content: content)

        run(receiver, peer)

        assert_equal 0, receiver.errors
        assert_equal 20_001, File.size(File.join(dest, "log"))
        assert_equal content, File.read(File.join(dest, "log")).to_slice
      end
    end
  end

  # === a body that is not the sender's ===

  # The digest is what judges the bytes: a body of the wrong length with the
  # wrong digest is asked for again and counted when it fails twice, as before.
  def test_a_changed_body_with_a_digest_that_does_not_match_is_redone
    with_dest do |dest|
      options = Options.new(recursive: true)
      receiver, peer = pair(dest, options, listed: 5, content: "right".to_slice,
        tokens: ["wrong and longer".to_slice] of Token)

      run(receiver, peer)

      assert_equal "right", File.read(File.join(dest, "log"))
      assert_equal 2, peer.requests
    end
  end

  # === a hostile peer ===

  # Nothing sizes memory from the entry: a body of many megabytes under a
  # one-byte entry streams to the disk and is judged by its digest.
  def test_a_huge_body_under_a_tiny_entry_streams_without_a_bound_on_the_entry
    with_dest do |dest|
      chunk = Bytes.new(Sender::MAX_LITERAL) { |i| (i & 0x7f).to_u8 }
      tokens = Array(Token).new(64) { chunk }
      whole = IO::Memory.new
      64.times { whole.write(chunk) }
      receiver, peer = pair(dest, Options.new(recursive: true), listed: 1_i64,
        content: whole.to_slice, tokens: tokens)

      run(receiver, peer)

      assert_equal 0, receiver.errors
      assert_equal 64 * chunk.size, File.size(File.join(dest, "log"))
    end
  end

  # A size at the top of the range is the entry's claim and nothing more: it is
  # neither added to a counter nor taken as a length to reserve.
  def test_a_size_at_the_top_of_the_range_does_not_overflow
    [Options.new(recursive: true), Options.new(recursive: true, preallocate: true),
     Options.new(recursive: true, inplace: true, preallocate: true)].each do |options|
      with_dest do |dest|
        receiver, peer = pair(dest, options, listed: Int64::MAX, content: "tiny".to_slice)

        run(receiver, peer)

        assert_equal "tiny", File.read(File.join(dest, "log"))
        assert_equal 0, receiver.errors
      end
    end
  end

  # A token that names a block the set never offered is still refused when the
  # entry is the wrong length, and the destination is left alone.
  def test_a_block_that_was_never_offered_is_refused_whatever_the_length
    with_dest do |dest|
      File.write(File.join(dest, "log"), "kept")
      receiver, peer = pair(dest, Options.new(recursive: true, inplace: true),
        listed: 1_i64, content: "ignored".to_slice, tokens: [7] of Token)
      done = spawn_peer(peer)

      assert_raises(ProtocolError) { receiver.run }
      done.close
      assert_equal "kept", File.read(File.join(dest, "log"))
    end
  end

  # An answer that is dropped (nowhere to write it) is read to its end, however
  # long it is: a file that grew under its own answer must not end the run.
  def test_a_dropped_answer_longer_than_its_entry_is_read_to_its_end
    with_dest do |dest|
      scratch = File.join(dest, "scratch")
      Dir.mkdir_p(scratch)
      File.chmod(scratch, 0o555)
      begin
        options = Options.new(recursive: true, temp_dir: scratch)
        content = Bytes.new(100_000, 7_u8)
        receiver, peer = pair(dest, options, listed: 10_i64, content: content,
          tokens: [content[0, 25_000], content[25_000, 25_000], content[50_000, 25_000], content[75_000..]] of Token)
        next if File.info(scratch).permissions.owner_write? # root writes anywhere

        run(receiver, peer)

        assert_equal 1, receiver.errors
        refute File.exists?(File.join(dest, "log"))
      ensure
        File.chmod(scratch, 0o755)
      end
    end
  end

  # === fixtures ===

  private def each_way(&)
    {"plain"               => Options.new(recursive: true),
     "whole file"          => Options.new(recursive: true, whole_file: true),
     "inplace"             => Options.new(recursive: true, inplace: true),
     "sparse"              => Options.new(recursive: true, sparse: true),
     "preallocate"         => Options.new(recursive: true, preallocate: true),
     "partial"             => Options.new(recursive: true, partial: true),
     "inplace+preallocate" => Options.new(recursive: true, inplace: true, preallocate: true),
    }.each { |name, options| yield name, options }
  end

  private def pair(dest : String, options : Options, listed : Int64, content : Bytes,
                   tokens : Array(Token)? = nil) : {Receiver, Peer}
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = Session.new(Wire.new(SpecDuplex.new(ours_in, ours_out)))
    session.negotiate(Session::DEFAULT_PROTOCOL, SEED)
    session.wire.timeout = 20.seconds
    peer = Peer.new(Wire.new(SpecDuplex.new(peer_in, peer_out)), "log", listed,
      options.flist_options, tokens || [content] of Token, content)
    {Receiver.new(session, options, dest, sources: nil), peer}
  end

  private def run(receiver : Receiver, peer : Peer) : Nil
    done = spawn_peer(peer)
    receiver.run
    if error = done.receive
      raise error
    end
  end

  private def spawn_peer(peer : Peer) : Channel(Exception?)
    done = Channel(Exception?).new(1)
    spawn do
      exception = nil
      begin
        peer.run
      rescue error
        exception = error
      end
      done.send(exception) unless done.closed?
    end
    done
  end

  private def with_dest(&)
    dest = File.join(Dir.tempdir, "openrsync-changing-unit-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dest)
    begin
      yield dest
    ensure
      Dir.glob("#{dest}/**/*", match: :dot_files).each do |path|
        File.chmod(path, 0o755) if File.directory?(path) && !File.symlink?(path)
      end
      FileUtils.rm_rf(dest)
    end
  end
end
