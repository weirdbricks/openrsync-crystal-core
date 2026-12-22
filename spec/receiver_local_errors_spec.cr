require "./spec_helper"
require "file_utils"

# One local failure about one entry: the receiver counts it, says so, and goes
# on, with the stream in step. The peer is scripted (the failing shapes against
# a stock rsync are in `interop_local_errors_spec.cr`), so what is pinned here
# is what stock cannot be made to show: that the answer of a file that could
# not be written is read to its end however long it is, and that the failures a
# guard owns still end the run.
class ReceiverLocalErrorsTest < Minitest::Test
  include OpenRsyncCrystalCore

  PROTOCOLS = [27, 31]

  # What a file's answer carries beyond its length.
  enum Excess
    # Exactly the bytes the entry describes.
    None

    # Far more than the entry describes.
    TooMuch
  end

  # The sending half of one transfer: a fixed list, every requested file
  # answered with its content, and the closing rounds.
  class Peer
    getter requests : Array(String)

    def initialize(@wire : Wire, @entries : Array(FileEntry), @contents : Hash(String, String),
                   @options : FileList::Options, @session : Session, @protocol : Int32,
                   @excess : Excess = Excess::None)
      @requests = [] of String
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      list = FileList.new(@entries)
      list.write(@wire, @options)
      @wire.write_int(0) if @protocol < 30

      # The index a request names is a place in the order the receiver sorts to.
      list.sort_by_name!(@protocol)
      sorted = list.entries
      markers = 0
      while markers < 2
        index = @wire.read_ndx(@protocol)
        if index == -1
          markers += 1
          @wire.write_ndx(-1, @protocol)
          next
        end
        answer(index, sorted[index])
      end

      if @protocol >= 29
        raise "expected the third phase" unless @wire.read_ndx(@protocol) == -1
        @wire.write_ndx(-1, @protocol)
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

    private def answer(index : Int32, entry : FileEntry) : Nil
      if @protocol >= 29
        flags = @wire.read_short
        # A receiving server also names what needs no data, with the flags its
        # client prints; such a request is no file to answer.
        if flags & Receiver::ITEM_TRANSFER == 0
          @wire.read_vstring if flags & 0x1000_u16 != 0
          return
        end
      end
      @requests << entry.name
      ack = BlkSet.from_ack(@wire.read_bytes(BlkSet::ACK_SIZE))
      @wire.read_bytes(ack.blksz * (4 + ack.csum)) if ack.blksz.positive?

      content = @contents[entry.name]
      @wire.write_ndx(index, @protocol)
      @wire.write_short(Receiver::ITEM_TRANSFER) if @protocol >= 29
      @wire.write_bytes(ack.ack_bytes)
      if @excess.too_much?
        # More literal runs than the entry's length could ever need.
        64.times do
          @wire.write_int(Receiver::MAX_LITERAL)
          @wire.write_bytes(Bytes.new(Receiver::MAX_LITERAL))
        end
      else
        @wire.write_int(content.bytesize)
        @wire.write_bytes(content.to_slice)
      end
      @wire.write_int(0)
      @wire.write_bytes(Checksum.file(content.to_slice, @session.checksum_seed,
        @session.checksum_algorithm))
    end
  end

  {% for protocol in PROTOCOLS %}
    # Every file fails to get a temporary copy. Each answer still has to be
    # read to its end: the peer finishes its rounds and says goodbye, which it
    # could not do against a receiver that stopped reading at the first.
    def test_unwritable_files_are_counted_and_their_answers_read_at_protocol_{{ protocol }}
      with_dest do |dest, scratch|
        receiver, peer = setup(dest, {{ protocol }}, scratch, files: %w[a b])
        run_pair(receiver, peer)

        assert_equal 2, receiver.errors
        assert_equal %w[a b], peer.requests.sort
        assert_equal 0, receiver.stats.files_transferred
        assert_empty Dir.children(dest)
        assert_equal 2, receiver.problems.size
        assert_match(/\Arsync: \[receiver\] mkstemp ".*" failed: /, receiver.problems.first)
      end
    end

    # A failure is reported once, and the later files still land: the one that
    # could not be written does not stop the one after it.
    def test_a_failed_file_does_not_stop_the_next_one_at_protocol_{{ protocol }}
      with_dest do |dest, _scratch|
        Dir.mkdir_p(File.join(dest, "blocked", "inner"))
        File.write(File.join(dest, "blocked", "inner", "x"), "x")
        receiver, peer = setup(dest, {{ protocol }}, nil, files: %w[blocked z],
          directories: [] of String)

        run_pair(receiver, peer)

        assert_equal 1, receiver.errors
        assert_equal "content of z", File.read(File.join(dest, "z"))
        assert File.directory?(File.join(dest, "blocked", "inner"))
        assert_match(/could not make way for/, receiver.problems.join)
      end
    end

    # The answer of a file this side cannot write is dropped as it arrives, however
    # long it is: a file that grew while its answer was being dropped is longer
    # than its entry, and that must not end the run (stock rsync takes it).
    def test_a_refused_answer_longer_than_the_entry_is_read_to_its_end_at_protocol_{{ protocol }}
      with_dest do |dest, scratch|
        receiver, peer = setup(dest, {{ protocol }}, scratch, files: %w[a],
          excess: Excess::TooMuch)
        run_pair(receiver, peer)

        assert_equal 1, receiver.errors
        assert_empty Dir.children(dest)
      end
    end

    # A directory that cannot be made is one failure with one line, and what is
    # below it is neither asked for nor counted again. Only from 30: below it
    # the parent must be listed, and the receiver makes a listed parent
    # writable while it works beneath it, which stock does too, so the
    # read-only failure is not reachable with a list stock accepts.
    {% if protocol >= 30 %}
    def test_a_failed_directory_skips_what_is_below_it_at_protocol_{{ protocol }}
      with_dest do |dest, _scratch|
        Dir.mkdir_p(File.join(dest, "ro"))
        File.chmod(File.join(dest, "ro"), 0o555)
        receiver, peer = setup(dest, {{ protocol }}, nil, files: %w[ro/sub/f z],
          directories: %w[ro/sub])

        run_pair(receiver, peer)

        assert_equal 1, receiver.errors
        assert_equal %w[z], peer.requests
        assert_match(/\Arsync: \[generator\] recv_generator: mkdir ".*\/ro\/sub" failed: /, receiver.problems.first)
        assert_includes receiver.problems.last, "Skipping any contents"
        refute File.exists?(File.join(dest, "ro", "sub"))
      end
    end
    {% end %}
  {% end %}

  # A name whose parent is a link out of the sink is a refusal, not a failed
  # entry: the run ends, and nothing is counted or written.
  def test_a_name_below_a_symlink_still_ends_the_run
    with_dest do |dest, scratch|
      File.symlink(scratch, File.join(dest, "out"))
      receiver, peer = setup(dest, 31, nil, files: %w[out/f])
      done = spawn_watching { peer.run }

      assert_raises(ProtocolError) { receiver.run }
      done.close
      assert_equal 0, receiver.errors
      assert_empty Dir.children(scratch)
    end
  end

  # The words go to the stream the caller gave, once per failure, and a name
  # with a control byte cannot start a second line.
  def test_the_words_are_bounded_and_carry_no_raw_control_bytes
    with_dest do |dest, scratch|
      receiver, peer = setup(dest, 31, scratch, files: ["a\nb"])
      stream = IO::Memory.new
      receiver.diagnostics = stream
      run_pair(receiver, peer)

      assert_equal 1, receiver.errors
      lines = stream.to_s.lines
      assert_equal 1, lines.size
      assert_includes lines.first, "a\\#012b"
    end
  end

  # --- fixtures -------------------------------------------------------------------

  # A receiver and its scripted peer. *scratch*, when given, is the unwritable
  # `--temp-dir`, which makes every file of the list fail.
  private def setup(dest : String, protocol : Int32, scratch : String?, files : Array(String),
                    directories : Array(String) = [] of String,
                    excess : Excess = Excess::None) : {Receiver, Peer}
    options = Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      temp_dir: scratch)
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = Session.new(Wire.new(SpecDuplex.new(ours_in, ours_out)),
      local_version: protocol)
    session.negotiate(protocol, 0x1234_5678)
    # A script that goes wrong ends in a failure and not in a hung suite.
    session.wire.timeout = 10.seconds

    entries = files.map do |name|
      FileEntry.new(name, size: "content of #{name.split('/').last}".bytesize.to_i64,
        mtime: 1_700_000_000_u32, mode: 0o100644_u32)
    end
    directories.each do |name|
      entries << FileEntry.new(name, size: 0_i64, mtime: 1_700_000_000_u32, mode: 0o040755_u32)
    end
    contents = {} of String => String
    files.each { |name| contents[name] = "content of #{name.split('/').last}" }
    peer = Peer.new(Wire.new(SpecDuplex.new(peer_in, peer_out)), entries, contents,
      options.flist_options(protocol), session, protocol, excess)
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
      done.send(exception) unless done.closed?
    end
    done
  end

  # A destination and a directory nobody can write in, both removed with their
  # modes restored.
  private def with_dest(&)
    root = File.join(Dir.tempdir, "openrsync-local-errors-unit-#{Random::Secure.hex(6)}")
    dest = File.join(root, "dest")
    scratch = File.join(root, "scratch")
    Dir.mkdir_p(dest)
    Dir.mkdir_p(scratch)
    File.chmod(scratch, 0o555)
    begin
      yield dest, scratch
    ensure
      Dir.glob("#{root}/**/*", match: :dot_files).each do |path|
        File.chmod(path, 0o755) if File.directory?(path) && !File.symlink?(path)
      end
      File.chmod(scratch, 0o755)
      FileUtils.rm_rf(root)
    end
  end
end
