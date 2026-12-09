require "./spec_helper"
require "file_utils"

# A chunked `--relative` push against a stock rsync receiving server.
#
# `--relative` keeps the whole named path, so every directory above an argument
# is *implied* rather than walked, and a chunked list can only put a name in the
# chunk of the directory it sits in: the receiving side compares each entry's
# parent with the directory its chunk belongs to and aborts the run on anything
# else (`flist.c`, "ABORTING due to invalid path from sender", which is what an
# entry of the first chunk that was not a name in the transfer root used to
# do here). The reference's answer, and this port's, is to give the first chunk
# the argument's first path component and every implied parent below it a chunk
# of its own — `send_implied_dirs()` with `inc_recurse`, which leaves the rest
# of the path as a relname of the directory above it.
#
# The peers are stock rsync 3.5.0 at protocols 30 and 31, which are the
# protocols a chunked list exists at; every count below was measured against
# the reference's own sender on the same tree (a pull of the same argument
# arrives in exactly as many chunks with exactly as many entries).
class InteropRelativeChunkedTest < Minitest::Test
  include OpenRsyncCrystalCore

  PROTOCOLS = [30, 31]

  # The tree the big case pushes: 40 directories of 30 files, which is past the
  # sender's lookahead (`FlistWriter::MIN_FILECNT_LOOKAHEAD`, rsync's own 1000),
  # so the list is really written while the receiver is asking for files.
  DIRS  = 40
  FILES = 30

  # The files it holds: thirty in each directory, and the one beside them.
  BIG_FILES = DIRS * FILES + 1

  # Every entry it holds: the three directories the argument's path names, the
  # file beside the forty directories, and the forty directories themselves with
  # the files inside them.
  BIG_ENTRIES = 3 + DIRS + BIG_FILES

  # The chunks it arrives in: one for each of those three directories — the
  # first chunk holds the outermost, which `--relative` implies for the
  # argument — one for the contents of the directory the argument names, and one
  # per directory below it.
  BIG_CHUNKS = 4 + DIRS

  # A tree past the lookahead, below a source path whose parents `--relative`
  # implies. `source/extra` is there for the missing-argument case, which needs
  # a parent of its own outside the subtree being pushed.
  private def with_big_tree(&)
    root = temp_root("relative chunked big")
    begin
      source = File.join(root, "source")
      DIRS.times do |dir|
        path = File.join(source, "src", "sub", "d#{dir}")
        Dir.mkdir_p(path)
        FILES.times { |file| File.write(File.join(path, "f#{file}.txt"), "content #{dir} #{file}\n") }
      end
      File.write(File.join(source, "src", "sub", "top.txt"), "top\n")
      Dir.mkdir_p(File.join(source, "extra"))
      stamp(root)
      yield root, source
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A small tree whose whole point is the shape of the path above it:
  # `source/src/sub/x.txt` is three levels below the transfer root.
  private def with_deep_tree(&)
    root = temp_root("relative chunked deep")
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(File.join(source, "src", "sub"))
      File.write(File.join(source, "src", "sub", "x.txt"), "x\n")
      Dir.mkdir_p(File.join(source, "extra"))
      stamp(root)
      yield root, source
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # The big case: a chunked `--relative` push of a directory three levels below
  # the root of the source path. Every implied parent gets a chunk of its own,
  # so the chunk count is the tree's directories plus the names above them, and
  # the receiver accepts every entry it is handed.
  def test_a_chunked_relative_push_places_the_implied_parents
    PROTOCOLS.each do |protocol|
      with_big_tree do |root, _source|
        dest = prepare(root, "dest-#{protocol}")
        sender = push(root, dest, ["source/src/sub/"], protocol)

        assert_equal expected(root, "source/src/sub"), tree(dest)
        assert_equal BIG_CHUNKS, sender.chunks_written,
          "one chunk for the implied parents, one per directory at #{protocol}"
        assert_equal BIG_ENTRIES, sender.stats.total_files,
          "the entry count at #{protocol}"
        assert_equal BIG_FILES, sender.stats.files_transferred,
          "the file count at #{protocol}"
      end
    end
  end

  # The same push with no chunks at all: one list carries the same entries, and
  # the tree it leaves is the same. This is the shape that always worked, and
  # the chunked one has to agree with it entry for entry.
  def test_a_relative_push_without_chunks_is_one_list
    PROTOCOLS.each do |protocol|
      with_big_tree do |root, _source|
        dest = prepare(root, "single-#{protocol}")
        assert ServerArgs.asks_for_inc_recurse?(options, protocol,
          TransferRole::Sender),
          "every ordinary push asks for the letter; the peer is asked without it here"

        sender = push(root, dest, ["source/src/sub/"], protocol, chunked: false)

        assert_equal expected(root, "source/src/sub"), tree(dest)
        assert_equal 1, sender.chunks_written
        assert_equal BIG_ENTRIES, sender.stats.total_files
        assert_equal BIG_FILES, sender.stats.files_transferred
      end
    end
  end

  # The directories the argument implies are entries of their own, so their
  # permissions travel: an implied parent is not a directory the sink makes up
  # for itself. (The entry carries `NO_CONTENT_DIR`, which is what tells a sink
  # under `--no-implied-dirs` to leave the attributes alone — rsync's
  # `FLAG_IMPLIED_DIR`, `send_implied_dirs()`.)
  def test_a_chunked_relative_push_carries_the_attributes_of_an_implied_parent
    PROTOCOLS.each do |protocol|
      with_deep_tree do |root, source|
        File.chmod(source, 0o710)
        File.chmod(File.join(source, "src"), 0o700)
        dest = prepare(root, "attrs-#{protocol}")

        push(root, dest, ["source/src/sub/x.txt"], protocol)

        assert_equal "710", perms(File.join(dest, "source")), "at #{protocol}"
        assert_equal "700", perms(File.join(dest, "source", "src")), "at #{protocol}"
        assert_equal "x\n", File.read(File.join(dest, "source", "src", "sub", "x.txt"))
      end
    end
  end

  # `--no-implied-dirs` asks the sink not to take the parents' attributes from
  # this side, but a chunked list still has to *name* them: there is nowhere
  # else to put a name below the transfer root. The reference sends them too
  # (`send_implied_dirs()` is not gated on the option while `inc_recurse` is
  # on), and the count is the same as without it.
  def test_a_chunked_relative_push_under_no_implied_dirs_still_names_the_parents
    PROTOCOLS.each do |protocol|
      with_big_tree do |root, _source|
        dest = prepare(root, "noimp-#{protocol}")
        sender = push(root, dest, ["source/src/sub/"], protocol,
          options(noimpdirs: true))

        assert_equal expected(root, "source/src/sub"), tree(dest)
        assert_equal BIG_CHUNKS, sender.chunks_written
        assert_equal BIG_ENTRIES, sender.stats.total_files
      end
    end
  end

  # A named source this side does not have travels as a typeless entry that asks
  # the receiving side to delete the name, and `--relative` gives it implied
  # parents like any other argument: the entry belongs to the chunk of the
  # directory it would have sat in, and the parents to the chunks above it.
  # Without them the peer has nothing to hang the deletion on.
  def test_a_chunked_relative_push_deletes_a_missing_argument_in_its_own_chunk
    PROTOCOLS.each do |protocol|
      with_big_tree do |root, _source|
        dest = prepare(root, "dma-#{protocol}")
        ghost = File.join(dest, "source", "extra", "ghost.txt")
        Dir.mkdir_p(File.dirname(ghost))
        File.write(ghost, "old\n")

        sender = push(root, dest, ["source/src/sub/", "source/extra/ghost.txt"],
          protocol, options(delete_missing_args: true))

        refute File.exists?(ghost),
          "the chunked push did not delete the name this side does not have"
        assert_equal BIG_CHUNKS + 1, sender.chunks_written,
          "the extra parent is a chunk of its own, and the deletion rides in it"
        assert_equal BIG_ENTRIES + 2, sender.stats.total_files,
          "the implied parent above the missing name, and the name itself"
      end
    end
  end

  # The single-argument shapes. One file three levels down is three chunks: the
  # implied `source`, the implied `source/src`, and the file in the chunk of its
  # own directory.
  def test_a_chunked_relative_push_of_one_file
    PROTOCOLS.each do |protocol|
      with_deep_tree do |root, _source|
        dest = prepare(root, "one-file-#{protocol}")
        sender = push(root, dest, ["source/src/sub/x.txt"], protocol)

        assert_equal expected(root, "source/src/sub"), tree(dest)
        assert_equal 4, sender.chunks_written,
          "three implied parents and the file in the chunk of its own directory"
        assert_equal 4, sender.stats.total_files
        assert_equal 1, sender.stats.files_transferred
      end
    end
  end

  # An empty directory named by the command line: its own chunk carries nothing,
  # and the walk is over after it. One named below an implied parent is the same
  # shape with the parent's chunk in front of it.
  def test_a_chunked_relative_push_of_an_empty_directory
    PROTOCOLS.each do |protocol|
      root = temp_root("relative chunked empty #{protocol}")
      begin
        source = File.join(root, "source")
        Dir.mkdir_p(File.join(source, "only"))
        stamp(root)

        top = prepare(root, "empty-top-#{protocol}")
        sender = push(source, top, ["only/"], protocol)
        assert_equal 2, sender.chunks_written
        assert_equal 1, sender.stats.total_files
        assert_equal ["only"], Dir.children(top)

        deep = prepare(root, "empty-deep-#{protocol}")
        sender = push(root, deep, ["source/only/"], protocol)
        assert_equal 3, sender.chunks_written,
          "the implied parent and the empty directory, each a chunk"
        assert_equal 2, sender.stats.total_files
        assert_equal ["source"], Dir.children(deep)
        assert_equal ["only"], Dir.children(File.join(deep, "source"))
      ensure
        FileUtils.rm_rf(root)
      end
    end
  end

  # The single-list half of the same defect: a `--relative` missing argument
  # travels with the directories it hangs off, which is what lets a stock
  # receiving side name the sink's copy at all. Without them it answers
  # "WARNING: parent dir is absent in the file list" and leaves the sink alone.
  # Measured against the reference: `rsync -R --delete-missing-args
  # --relative src/nope.txt host:dst/` deletes `dst/src/nope.txt`.
  def test_a_relative_missing_argument_carries_its_implied_parents
    (PROTOCOLS + [27]).each do |protocol|
      with_deep_tree do |root, _source|
        dest = prepare(root, "missing-#{protocol}")
        ghost = File.join(dest, "source", "src", "sub", "ghost.txt")
        Dir.mkdir_p(File.dirname(ghost))
        File.write(ghost, "old\n")

        sender = push(root, dest, ["source/src/sub/ghost.txt"], protocol,
          options(delete_missing_args: true), chunked: false)

        refute File.exists?(ghost),
          "the missing name was not deleted from under its relative path at #{protocol}"
        assert_equal 1, sender.chunks_written
        assert_equal 4, sender.stats.total_files,
          "three implied parents and the typeless entry at #{protocol}"
      end
    end
  end

  # A `--relative` name list (`--files-from`) is split into the same chunks a
  # walk would have produced, implied parents included, so the same tree arrives
  # the same way.
  def test_a_chunked_push_of_a_relative_name_list_splits_its_parents
    PROTOCOLS.each do |protocol|
      with_deep_tree do |root, _source|
        dest = prepare(root, "names-#{protocol}")
        names = FilesFrom.parse_all("src/sub/x.txt\n")

        sender = push(root, dest, ["source/"], protocol, options,
          names: names)

        assert_equal %w[src src/sub src/sub/x.txt], tree(dest).keys.to_a.sort!
        assert_equal "x\n", File.read(File.join(dest, "src", "sub", "x.txt"))
        assert_equal 3, sender.chunks_written
        assert_equal 3, sender.stats.total_files
      end
    end
  end

  # --- the harness ---------------------------------------------------------

  private def options(del : DeleteMode = DeleteMode::None,
                      delete_missing_args : Bool = false,
                      noimpdirs : Bool = false) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      relative: true, del: del, delete_missing_args: delete_missing_args,
      noimpdirs: noimpdirs)
  end

  # A push from *cwd* with stock rsync receiving, and a clean exit insisted on:
  # a peer that warns is a peer that did not get what it expected.
  private def push(cwd : String, dest : String, sources : Array(String),
                   protocol : Int32,
                   transfer : Options = options,
                   chunked : Bool = true,
                   names : Array(FilesFrom::Name)? = nil) : Sender
    asks = chunked && ServerArgs.asks_for_inc_recurse?(transfer, protocol,
      TransferRole::Sender)
    sender : Sender? = nil
    Dir.cd(cwd) do
      argv = ServerArgs.build(transfer, :sender, sources: sources, sink: dest,
        protocol: protocol, inc_recurse: asks)
      child = Transport::Child.new(argv)
      session = Session.new(Wire.new(child), local_version: protocol,
        inc_recurse_requested: asks)
      Handshake.client(session)
      sender = Sender.new(session, transfer, sources, names: names)
      begin
        sender.run
      ensure
        child.close_write
        stderr = child.stderr.gets_to_end
        status = child.wait(60.seconds)
        assert_equal 0, status, "rsync exited #{status}: #{stderr}"
        assert_equal "", stderr
      end
    end
    sender || raise "the push never built a sender"
  end

  private def temp_root(name : String) : String
    root = File.join(Dir.tempdir, "openrsync-relchunk-#{name.gsub(' ', '-')}-#{Random::Secure.hex(4)}")
    Dir.mkdir_p(root)
    root
  end

  # The transfer root of one case, empty and ready for the push.
  private def prepare(root : String, name : String) : String
    dest = File.join(root, name)
    Dir.mkdir_p(dest)
    dest
  end

  # An old stamp on everything, so a run that forgets one is visible even when
  # both lands fall in the same second.
  private def stamp(root : String) : Nil
    old = Time.unix(1_500_000_000)
    Dir.glob("#{root}/**/").each { |dir| File.utime(old, old, dir) }
    Dir.glob("#{root}/**/*").each do |path|
      File.utime(old, old, path) unless File.directory?(path)
    end
  end

  # What a `--relative` push of *argument* should leave behind: the paths the
  # argument names, plus the parents it implies.
  private def expected(root : String, argument : String) : Hash(String, String)
    tree(root).select do |name, _|
      name == argument || name.starts_with?("#{argument}/") ||
        argument.starts_with?("#{name}/")
    end
  end

  private def perms(path : String) : String
    (File.info(path).permissions.value & 0o777).to_s(8)
  end

  # Paths, kinds, permission bits, file contents and file mtimes.
  private def tree(root : String) : Hash(String, String)
    entries = {} of String => String
    prefix = root.ends_with?("/") ? root : "#{root}/"
    Dir.glob("#{prefix}**/*").sort!.each do |path|
      name = path[prefix.size..]
      entries[name] =
        if File.symlink?(path)
          "link:#{File.readlink(path)}"
        elsif File.directory?(path)
          "dir:#{perms(path)}"
        else
          info = File.info(path)
          "file:#{perms(path)}:#{info.modification_time.to_unix}:#{File.read(path)}"
        end
    end
    entries
  end
end
