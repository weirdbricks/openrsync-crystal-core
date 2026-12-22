require "./spec_helper"
require "file_utils"

# A pulling client holds every name the peer's list offers against what it
# asked for and against its own filter rules, and a name that fails either is a
# `ProtocolError` before anything is made: the check stock rsync makes
# ("rejecting unrequested file-list name" / "rejecting excluded file-list
# name"), whose absence let a hostile server add `.bashrc` to a pull of
# `wanted.txt` (the class of CVE-2022-29154).
#
# The peer is scripted, because a stock server never sends these lists. Each
# spec says what the sink held before and asserts it is held after: a refused
# name must leave nothing behind, not even the names that were fine.
class ReceiverRequestedNamesTest < Minitest::Test
  include OpenRsyncCrystalCore

  PROTOCOL =                31
  SEED     =       0x0bad_c0de
  MTIME    = 1_600_000_000_u32
  PATIENCE = 20.seconds

  # --- one list -------------------------------------------------------------

  def test_an_extra_file_beside_the_requested_one_is_refused
    in_sink do |dest|
      error = single(dest, ["wanted.txt"], [file("wanted.txt"), file(".bashrc")])

      refused(error, /unrequested.*\.bashrc/)
      assert_equal [] of String, tree(dest)
    end
  end

  def test_an_extra_file_does_not_overwrite_what_the_sink_holds
    in_sink do |dest|
      File.write(File.join(dest, ".bashrc"), "mine\n")
      before = tree(dest)

      error = single(dest, ["wanted.txt"], [file("wanted.txt"), file(".bashrc")])

      refused(error, /unrequested.*\.bashrc/)
      assert_equal before, tree(dest)
      assert_equal "mine\n", File.read(File.join(dest, ".bashrc"))
    end
  end

  def test_an_extra_top_level_directory_is_refused
    in_sink do |dest|
      error = single(dest, ["wanted.txt"],
        [file("wanted.txt"), directory("evil"), file("evil/x")], recursive: true)

      refused(error, /unrequested.*evil/)
      assert_equal [] of String, tree(dest)
    end
  end

  def test_an_extra_top_level_name_beside_a_requested_directory_is_refused
    in_sink do |dest|
      error = single(dest, ["wanted"],
        [directory("wanted"), file("wanted/x"), file("other")], recursive: true)

      refused(error, /unrequested.*other/)
      assert_equal [] of String, tree(dest)
    end
  end

  def test_a_child_of_an_implied_parent_is_refused_under_relative
    in_sink do |dest|
      error = single(dest, ["a/b"],
        [directory("a"), directory("a/b"), file("a/c")], recursive: true, relative: true)

      refused(error, /unrequested.*a\/c/)
      assert_equal [] of String, tree(dest)
    end
  end

  def test_an_entry_below_a_non_recursive_argument_is_refused
    in_sink do |dest|
      error = single(dest, ["wanted"], [directory("wanted"), file("wanted/inner")])

      refused(error, /unrequested.*wanted\/inner/)
      assert_equal [] of String, tree(dest)
    end
  end

  def test_an_excluded_name_is_refused
    in_sink do |dest|
      rules = Rules.new
      rules.add("- *.log")
      error = single(dest, ["src/"], [directory("."), file("a.txt"), file("debug.log")],
        recursive: true, rules: rules)

      refused(error, /excluded.*debug\.log/)
      assert_equal [] of String, tree(dest)
    end
  end

  def test_a_name_below_an_excluded_directory_is_refused
    in_sink do |dest|
      rules = Rules.new
      rules.add("- cache/")
      error = single(dest, ["src/"], [directory("."), file("keep"), directory("cache"), file("cache/x")],
        recursive: true, rules: rules)

      refused(error, /excluded.*cache/)
      assert_equal [] of String, tree(dest)
    end
  end

  def test_a_requested_list_that_honours_the_rules_goes_through
    in_sink do |dest|
      rules = Rules.new
      rules.add("- *.log")
      error = single(dest, ["src/"], [directory("."), file("a.txt")],
        recursive: true, rules: rules)

      assert_nil error
      assert File.file?(File.join(dest, "a.txt"))
    end
  end

  def test_an_excluded_implied_parent_is_refused_under_relative
    in_sink do |dest|
      rules = Rules.new
      rules.add("- /a/")
      error = single(dest, ["a/b/x"], [directory("a"), directory("a/b"), file("a/b/x")],
        recursive: true, relative: true, rules: rules)

      refused(error, /excluded file-list name: a$/)
      assert_equal [] of String, tree(dest)
    end
  end

  def test_an_implied_parent_the_rules_keep_goes_through_under_relative
    in_sink do |dest|
      rules = Rules.new
      rules.add("- *.log")
      error = single(dest, ["a/b/x"], [directory("a"), directory("a/b"), file("a/b/x")],
        recursive: true, relative: true, rules: rules)

      assert_nil error
      assert File.file?(File.join(dest, "a/b/x"))
    end
  end

  # --- chunks ---------------------------------------------------------------

  def test_a_first_chunk_with_an_extra_name_is_refused
    in_sink do |dest|
      error = chunked(dest, ["wanted"], [directory("wanted"), directory(".bashrc")],
        [] of FileEntry)

      refused(error, /unrequested.*\.bashrc/)
      assert_equal [] of String, tree(dest)
    end
  end

  def test_a_chunk_read_in_the_middle_of_the_exchange_is_held_to_the_arguments
    in_sink do |dest|
      File.write(File.join(dest, ".bashrc"), "mine\n")
      before = tree(dest)
      error = chunked(dest, ["d", "e"], [directory("d"), directory("e")],
        [file("d/x"), file(".bashrc")])

      refused(error, /unrequested.*\.bashrc/)
      # The directories the first chunk named were made; nothing the second
      # chunk held was, and the file it would have replaced is as it was.
      assert_equal before + ["d", "e"], tree(dest).sort
    end
  end

  def test_a_chunk_with_an_extra_directory_beside_requested_ones_is_refused
    in_sink do |dest|
      error = chunked(dest, ["d", "e"], [directory("d"), directory("e")],
        [file("d/x"), directory("evil")])

      refused(error, /unrequested.*evil/)
      assert_equal ["d", "e"], tree(dest).sort
    end
  end

  def test_a_chunk_with_a_child_of_an_implied_parent_is_refused_under_relative
    in_sink do |dest|
      # `a/b` and `c/d` are asked for, so `a` and `c` are implied parents and
      # `a/z` is not accounted for.
      error = chunked(dest, ["a/b", "c/d"],
        [directory("a"), directory("c")], [directory("a/b"), file("a/z")],
        relative: true)

      refused(error, /unrequested.*a\/z/)
      assert_equal ["a", "c"], tree(dest).sort
    end
  end

  def test_a_chunk_with_an_excluded_name_is_refused
    in_sink do |dest|
      rules = Rules.new
      rules.add("- *.log")
      error = chunked(dest, ["d", "e"], [directory("d"), directory("e")],
        [file("d/x"), file("d/debug.log")], rules: rules)

      refused(error, /excluded.*debug\.log/)
      assert_equal ["d", "e"], tree(dest).sort
    end
  end

  def test_a_chunk_with_an_excluded_implied_parent_is_refused
    in_sink do |dest|
      rules = Rules.new
      rules.add("- a/b/")
      error = chunked(dest, ["a/b/x", "c/d"], [directory("a"), directory("c")],
        [directory("a/b"), file("a/b/x")], relative: true, rules: rules)

      refused(error, /excluded file-list name: a\/b$/)
      assert_equal ["a", "c"], tree(dest).sort
    end
  end

  def test_a_chunk_below_an_excluded_directory_is_refused
    in_sink do |dest|
      rules = Rules.new
      rules.add("- cache/")
      error = chunked(dest, ["d", "e"], [directory("d"), directory("e")],
        [file("d/x"), file("d/cache/y")], rules: rules)

      refused(error, /excluded/)
      assert_equal ["d", "e"], tree(dest).sort
    end
  end

  # --- helpers --------------------------------------------------------------

  private def in_sink(& : String ->) : Nil
    root = File.join(Dir.tempdir, "openrsync-requested-#{Random::Secure.hex(4)}")
    dest = File.join(root, "dest")
    Dir.mkdir_p(dest)
    yield dest
  ensure
    FileUtils.rm_rf(root) if root
  end

  # Every name under the sink with its content, which is what "unchanged"
  # means.
  private def tree(dest : String) : Array(String)
    Dir.glob(File.join(dest, "**", "*"), match: :dot_files).sort.map do |path|
      name = path.lchop(dest).lchop('/')
      File.file?(path) ? "#{name}=#{File.read(path)}" : name
    end
  end

  private def refused(error : Exception?, pattern : Regex) : Nil
    unless error.is_a?(RefusedName)
      flunk "expected a RefusedName, got #{error.inspect}"
    end
    assert_equal Server::EXIT_UNSUPPORTED, error.exit_status
    assert_match(pattern, error.message.to_s)
  end

  private def options(recursive : Bool, relative : Bool) : Options
    Options.new(recursive: recursive, relative: relative, preserve_times: true,
      preserve_perms: true)
  end

  private def entry(name : String, mode : UInt32, size : Int64) : FileEntry
    FileEntry.new(name, size: size, mtime: MTIME, mode: mode)
  end

  private def file(name : String) : FileEntry
    entry(name, 0o100644_u32, 4_i64)
  end

  private def directory(name : String) : FileEntry
    entry(name, 0o040755_u32, 40_i64)
  end

  private def node(entry : FileEntry) : LocalTree::Node
    LocalTree::Node.new(entry, "/nowhere/#{entry.name}")
  end

  # A pull of one list: the peer writes it as soon as it has read the empty
  # filter list, and a receiver that accepts it asks for each file, which the
  # peer answers with its own four bytes.
  private def single(dest : String, sources : Array(String), entries : Array(FileEntry),
                     recursive : Bool = false, relative : Bool = false,
                     rules : Rules = Rules.new) : Exception?
    pull_options = options(recursive, relative)
    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = Session.new(Wire.new(SpecDuplex.new(ours_in, ours_out)))
    session.negotiate(Session::DEFAULT_PROTOCOL, SEED)
    receiver = Receiver.new(session, pull_options, dest, rules, sources: sources)
    done = run_in_fiber(receiver)

    peer = Wire.new(SpecDuplex.new(peer_in, peer_out))
    protocol = session.protocol
    spawn do
      Rules.new.read(peer, protocol)
      FileList.new(entries).write(peer, pull_options.flist_options)
      peer.write_int(0)
      peer.flush
      answer_requests(peer)
    rescue IO::Error
    end

    outcome(done, [ours_in, ours_out, peer_in, peer_out])
  end

  # What a sender does for a receiver that accepts the list: one answer per
  # request, then the markers and statistics a transfer ends with.
  private def answer_requests(peer : Wire) : Nil
    markers = 0
    while markers < 2
      index = peer.read_int
      if index == -1
        markers += 1
        peer.write_int(-1)
        peer.flush
        next
      end

      BlkSet.from_ack(peer.read_bytes(BlkSet::ACK_SIZE))
      peer.write_int(index)
      peer.write_bytes(BlkSet.new(0, 0, 0, 0).ack_bytes)
      peer.write_int(4)
      peer.write_bytes("data".to_slice)
      peer.write_int(0)
      peer.write_bytes(Checksum.file("data".to_slice, SEED))
      peer.flush
    end
    3.times { peer.write_long(0_i64) }
    peer.flush
  end

  # A chunked pull whose first chunk is *first* (the top of the walk, which
  # the sources named) and whose chunk for the directory `d` (or `a` under
  # --relative) is *second*, written in the middle of the exchange: the peer
  # answers the receiver's end-of-round marker with it.
  private def chunked(dest : String, sources : Array(String), first : Array(FileEntry),
                      second : Array(FileEntry), relative : Bool = false,
                      rules : Rules = Rules.new) : Exception?
    pull_options = options(true, relative)
    flist = pull_options.flist_options(PROTOCOL, true, false)
    io = IO::Memory.new
    writer = FlistWriter.new(Wire.new(io), flist, PROTOCOL)
    first.each(&.top_level=(true))
    writer.write(first.map { |top| node(top) }, nil)
    opening = io.to_slice.dup
    io.clear
    second_chunk = Bytes.empty
    unless second.empty?
      writer.write(second.map { |top| node(top) }, writer.directories[0])
      second_chunk = io.to_slice.dup
      io.clear
    end
    writer.eof!
    ending = io.to_slice.dup

    ours_in, peer_out = IO.pipe
    peer_in, ours_out = IO.pipe
    session = Session.new(Wire.new(SpecDuplex.new(ours_in, ours_out)),
      local_version: PROTOCOL, inc_recurse_requested: true)
    session.negotiate(PROTOCOL, SEED)
    session.negotiate_flags(CompatFlags::INC_RECURSE | CompatFlags::SAFE_FLIST)
    session.seed = SEED
    receiver = Receiver.new(session, pull_options, dest, rules, sources: sources)
    done = run_in_fiber(receiver)

    peer = Wire.new(SpecDuplex.new(peer_in, peer_out))
    spawn do
      Rules.new.read(peer, PROTOCOL)
      peer.write_bytes(opening)
      peer.flush
      # The receiver asks for no file of directories alone: its round is one
      # marker, and the next chunk rides in the answer to it.
      peer.read_ndx(PROTOCOL)
      peer.write_bytes(second_chunk)
      peer.write_ndx(Wire::NDX_DONE, PROTOCOL)
      peer.flush
      peer.write_bytes(ending)
      4.times { peer.write_ndx(Wire::NDX_DONE, PROTOCOL) }
      peer.flush
    rescue IO::Error
    end

    outcome(done, [ours_in, ours_out, peer_in, peer_out])
  end

  private def run_in_fiber(receiver : Receiver) : Channel(Exception?)
    done = Channel(Exception?).new(1)
    spawn do
      receiver.run
      done.send(nil)
    rescue error
      done.send(error)
    end
    done
  end

  private def outcome(done : Channel(Exception?), pipes : Array(IO)) : Exception?
    select
    when value = done.receive
      value
    when timeout(PATIENCE)
      raise "the receiver never finished"
    end
  ensure
    pipes.each { |pipe| pipe.close rescue nil }
  end
end
