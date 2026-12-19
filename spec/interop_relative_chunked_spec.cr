require "./spec_helper"
require "file_utils"

# A chunked `--relative` transfer against stock rsync 3.5.0, in both
# directions.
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
# An argument spelled `./name` reaches the transfer root itself that way, so an
# implied `.` travels in front of it; a `./` argument is the root, and its
# contents are the first chunk's.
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

  # --- a `./`-prefixed argument -------------------------------------------
  #
  # The reference names the transfer root as one of a `./`-prefixed argument's
  # own parents: `-R ./x` writes an implied `.` before `x`, marked
  # `XMIT_TOP_DIR|XMIT_NO_CONTENT_DIR`. Every count below was measured from
  # stock rsync 3.5.0's own sender on the same tree, at protocols 30 and 31, in
  # both directions.

  # A file directly in the transfer root: the implied `.` and the file, in the
  # root's own chunk. Measured: one chunk of two entries, and one file.
  def test_a_chunked_push_of_a_dot_slash_file_names_the_root
    PROTOCOLS.each do |protocol|
      with_dot_tree do |root, source|
        dest = prepare(root, "dot-file-#{protocol}")
        sender = push(source, dest, ["./x.txt"], protocol)

        assert_equal %w[x.txt], tree(dest).keys.to_a.sort!, "at #{protocol}"
        assert_equal 1, sender.chunks_written,
          "the root is the first chunk's own directory, not a chunk after it"
        assert_equal 2, sender.stats.total_files, "the root and the file"
        assert_equal 1, sender.stats.files_transferred
      end
    end
  end

  # A file one level down: the implied `.` and `sub` in the first chunk, the
  # file in the chunk of `sub`. Measured: two chunks of three entries.
  def test_a_chunked_push_of_a_dot_slash_path_names_the_root_and_the_parent
    PROTOCOLS.each do |protocol|
      with_dot_tree do |root, source|
        dest = prepare(root, "dot-deep-#{protocol}")
        sender = push(source, dest, ["./sub/y.txt"], protocol)

        assert_equal %w[sub sub/y.txt], tree(dest).keys.to_a.sort!
        assert_equal 2, sender.chunks_written, "at #{protocol}"
        assert_equal 3, sender.stats.total_files,
          "the root, the implied parent and the file"
      end
    end
  end

  # `./` is the transfer root itself, so it is one entry that keeps its
  # contents in the first chunk — not an implied one. Measured: two chunks of
  # four entries for this tree, the root's contents in the first chunk.
  def test_a_chunked_push_of_a_dot_slash_directory_keeps_the_root_s_contents
    PROTOCOLS.each do |protocol|
      with_dot_tree do |root, source|
        dest = prepare(root, "dot-root-#{protocol}")
        sender = push(source, dest, ["./"], protocol)

        assert_equal %w[plain.txt sub sub/y.txt x.txt], tree(dest).keys.to_a.sort!
        assert_equal 2, sender.chunks_written,
          "the root's chunk and the one its subdirectory heads"
        assert_equal 5, sender.stats.total_files,
          "the root and its contents at #{protocol}"
      end
    end
  end

  # A `./` argument beside a plain one shares the implied root and adds its own
  # name to the first chunk. Measured: one chunk of three entries.
  def test_a_chunked_push_mixes_a_dot_slash_argument_with_a_plain_one
    PROTOCOLS.each do |protocol|
      with_dot_tree do |root, source|
        dest = prepare(root, "dot-mixed-#{protocol}")
        sender = push(source, dest, ["./x.txt", "plain.txt"], protocol)

        assert_equal %w[plain.txt x.txt], tree(dest).keys.to_a.sort!
        assert_equal 1, sender.chunks_written, "at #{protocol}"
        assert_equal 3, sender.stats.total_files, "the root and both files"
        assert_equal 2, sender.stats.files_transferred
      end
    end
  end

  # `--no-implied-dirs` names the root anyway: a chunked list has nowhere else
  # to put a name below the transfer root, and the reference sends it too
  # (`send_implied_dirs()` is not gated on the option while `inc_recurse` is
  # on). The sink keeps its own attributes for it either way.
  def test_a_chunked_push_of_a_dot_slash_path_under_no_implied_dirs_still_names_the_root
    PROTOCOLS.each do |protocol|
      with_dot_tree do |root, source|
        dest = prepare(root, "dot-noimp-#{protocol}")
        sender = push(source, dest, ["./sub/y.txt"], protocol,
          options(noimpdirs: true))

        assert_equal %w[sub sub/y.txt], tree(dest).keys.to_a.sort!
        assert_equal 2, sender.chunks_written, "at #{protocol}"
        assert_equal 3, sender.stats.total_files,
          "the counts do not change with the option"
      end
    end
  end

  # A `./`-prefixed argument this side does not have: the implied root and the
  # implied parent travel ahead of the typeless entry, which rides in the chunk
  # of the directory it would have sat in. Measured: three entries, two chunks
  # when the list is chunked and one when it is not, and the sink's copy really
  # goes either way.
  def test_a_dot_slash_missing_argument_deletes_its_copy_in_both_list_shapes
    PROTOCOLS.each do |protocol|
      with_dot_tree do |root, source|
        chunked = prepare(root, "dot-missing-#{protocol}")
        ghost = File.join(chunked, "sub", "ghost.txt")
        Dir.mkdir_p(File.dirname(ghost))
        File.write(ghost, "old\n")

        sender = push(source, chunked, ["./sub/ghost.txt"], protocol,
          options(delete_missing_args: true))

        refute File.exists?(ghost), "the chunked push left the name at #{protocol}"
        assert_equal 2, sender.chunks_written
        assert_equal 3, sender.stats.total_files,
          "the implied root, the implied parent and the deletion"

        single = prepare(root, "dot-missing-single-#{protocol}")
        ghost = File.join(single, "sub", "ghost.txt")
        Dir.mkdir_p(File.dirname(ghost))
        File.write(ghost, "old\n")

        sender = push(source, single, ["./sub/ghost.txt"], protocol,
          options(delete_missing_args: true), chunked: false)

        refute File.exists?(ghost), "the single-list push left the name at #{protocol}"
        assert_equal 1, sender.chunks_written
        assert_equal 3, sender.stats.total_files, "the same entries in one list"
      end
    end
  end

  # The same list read the other way: stock rsync's sender against this side's
  # receiver. What arrives is the same entry, marked the same way, and the sink
  # ends up the same tree.
  def test_a_chunked_pull_of_a_dot_slash_argument_carries_the_implied_root
    PROTOCOLS.each do |protocol|
      with_dot_tree do |root, source|
        dest = prepare(root, "dot-pull-#{protocol}")
        receiver = pull(source, dest, ["./sub/y.txt"], protocol)

        assert_equal %w[sub sub/y.txt], tree(dest).keys.to_a.sort!
        assert_equal 2, receiver.chunks_received, "at #{protocol}"
        assert_equal 3, receiver.stats.total_files

        list = receiver.file_list || raise "the pull never read a list"
        entries = list.entries
        assert_equal %w[. sub sub/y.txt], entries.map(&.name).sort!
        root_entry = entries.find! { |entry| entry.name == "." }
        assert root_entry.implied_dir?,
          "the transfer root arrived without its implied mark"
        assert root_entry.top_level?, "an implied parent is a top dir"
        assert root_entry.directory?
      end
    end
  end

  # A `./` argument pulled from stock is the root's own entry, so it holds its
  # contents: two chunks of four entries, and the sink gets the whole tree.
  def test_a_chunked_pull_of_a_dot_slash_directory_keeps_the_root_s_contents
    PROTOCOLS.each do |protocol|
      with_dot_tree do |root, source|
        dest = prepare(root, "dot-pull-root-#{protocol}")
        receiver = pull(source, dest, ["./"], protocol)

        assert_equal %w[plain.txt sub sub/y.txt x.txt], tree(dest).keys.to_a.sort!
        assert_equal 2, receiver.chunks_received, "at #{protocol}"
        assert_equal 5, receiver.stats.total_files
        list = receiver.file_list || raise "the pull never read a list"
        root_entry = list.entries.find! { |entry| entry.name == "." }
        refute root_entry.implied_dir?, "the root holds its contents"
      end
    end
  end

  # The relative-root marker: the first `/./` in an argument names the
  # directory the transfer is rooted at, so everything above it stays behind and
  # nothing above it is implied. Measured, stock rsync 3.5.0 at protocols 27, 30
  # and 31: `-aR a/./b/c.txt DEST/` leaves exactly `b` and `b/c.txt` in DEST and
  # its `--stats` says "Number of files: 2 (reg: 1, dir: 1)" — `b` IS in the
  # list, as an implied parent, and heads a chunk of its own when the list is
  # chunked.
  def test_a_relative_root_marker_drops_the_path_above_it
    PROTOCOLS.each do |protocol|
      with_marker_tree do |root, source|
        dest = prepare(root, "marker-#{protocol}")
        sender = push(source, dest, ["a/./b/c.txt"], protocol)

        assert_equal %w[b b/c.txt], tree(dest).keys.to_a.sort!
        assert_equal 2, sender.chunks_written,
          "the implied b, then the file in b's chunk at #{protocol}"
        assert_equal 2, sender.stats.total_files
        assert_equal 1, sender.stats.files_transferred

        single = prepare(root, "marker-single-#{protocol}")
        flat = push(source, single, ["a/./b/c.txt"], protocol, chunked: false)
        assert_equal %w[b b/c.txt], tree(single).keys.to_a.sort!
        assert_equal 1, flat.chunks_written
        assert_equal 2, flat.stats.total_files, "the same entries in one list"

        pulled = prepare(root, "marker-pull-#{protocol}")
        receiver = pull(source, pulled, ["a/./b/c.txt"], protocol)
        assert_equal %w[b b/c.txt], tree(pulled).keys.to_a.sort!
        assert_equal 2, receiver.stats.total_files
      end
    end
  end

  # An argument spelled `.` with no trailing slash is the transfer root, so its
  # contents belong to the first chunk: measured, stock rsync 3.5.0 gives the
  # same list for `-R .` as for `-R ./` at 27, 30 and 31 — five entries over two
  # chunks for this tree, the root's own contents in the first. A *named*
  # directory keeps its contents for a chunk of its own, which is why the two
  # pushes below are called with a `.`-shaped argument only.
  def test_a_bare_dot_argument_is_the_transfer_root
    PROTOCOLS.each do |protocol|
      with_dot_tree do |root, source|
        dest = prepare(root, "dot-bare-#{protocol}")
        sender = push(source, dest, ["."], protocol)

        assert_equal %w[plain.txt sub sub/y.txt x.txt], tree(dest).keys.to_a.sort!
        assert_equal 2, sender.chunks_written, "at #{protocol}"
        assert_equal 5, sender.stats.total_files

        slash = prepare(root, "dot-slash-#{protocol}")
        other = push(source, slash, ["./"], protocol)
        assert_equal tree(dest), tree(slash), "`.` and `./` describe one sink"
        assert_equal 2, other.chunks_written
        assert_equal 5, other.stats.total_files

        pulled = prepare(root, "dot-bare-pull-#{protocol}")
        receiver = pull(source, pulled, ["."], protocol)
        assert_equal tree(dest), tree(pulled)
        assert_equal 5, receiver.stats.total_files
      end
    end
  end

  # A *single* list under `--relative --no-implied-dirs` names the parents from
  # protocol 30: below that a stock receiver refuses a name whose parent is not
  # in the list, which is why the reference's own sender omits them there.
  # Measured, stock rsync 3.5.0 against itself:
  # `-aR --no-implied-dirs --protocol=27 a/b/c.txt DEST/` aborts with exit 12
  # ("ABORTING due to invalid path from sender"), while the same run at 30 and
  # 31 exits 0, writes four entries — the three directories the path names and
  # the file — and creates `a`, `a/b` and `a/b/c.txt`. The mark is what carries
  # the option: the sink keeps its own attributes for those directories.
  def test_a_single_list_under_no_implied_dirs_names_the_parents_from_30
    PROTOCOLS.each do |protocol|
      with_deep_tree do |root, _source|
        dest = prepare(root, "single-noimp-#{protocol}")
        sender = push(root, dest, ["source/src/sub/x.txt"], protocol,
          options(noimpdirs: true), chunked: false)

        assert_equal expected(root, "source/src/sub/x.txt"), tree(dest)
        assert_equal 1, sender.chunks_written
        assert_equal 4, sender.stats.total_files,
          "source, source/src, source/src/sub and the file at #{protocol}"
        assert_equal 1, sender.stats.files_transferred
      end
    end
  end

  # An implied parent takes the sender's attributes when the option did not
  # disown it, which is what separates `--relative` from `--no-implied-dirs`:
  # the mark says "this list carries none of its content", not "leave the sink's
  # attributes alone". Measured on stock rsync 3.5.0 at 30 and 31: `-Rpt` gives
  # an implied parent the source's 0775 and 2020-01-02 stamp, where
  # `-Rpt --no-implied-dirs` leaves the sink's own 0755 and its 1999 stamp.
  def test_an_implied_parent_takes_the_senders_attributes_without_the_option
    PROTOCOLS.each do |protocol|
      with_stamped_tree do |root, source|
        dest = prepare(root, "implied-attrs-#{protocol}")
        old_sink(File.join(dest, "source", "src"))

        receiver = pull(root, dest, ["source/src/sub/x.txt"], protocol)

        assert_equal 4, receiver.stats.total_files, "at #{protocol}"
        assert_directory_matches(File.join(source, "src"),
          File.join(dest, "source", "src"), "an implied parent at #{protocol}")
      end
    end
  end

  # The same rule for the rest of a directory's metadata: an ACL and an attribute
  # set are as much the sender's as its mode and stamp. Measured, `rsync -dptAX`
  # at 30 puts both the source's default ACL and its `user.*` attributes on the
  # listed directory, and a `--relative` parent earns them the same way.
  def test_an_implied_parent_takes_the_senders_acl_and_attributes
    PROTOCOLS.each do |protocol|
      with_stamped_tree do |root, source|
        acl = [{ACL_TAG_USER_OBJ, 0o7_u8, ACL_ID_UNDEFINED},
               {ACL_TAG_GROUP_OBJ, 0o5_u8, ACL_ID_UNDEFINED},
               {ACL_TAG_OTHER, 0o5_u8, ACL_ID_UNDEFINED}]
        spec_set_acl(File.join(source, "src"), acl, default: true)
        # A value over 32 bytes travels only by asking for it: the list carries
        # its digest, so the report-only request is what a short value would not
        # need.
        spec_set_xattr(File.join(source, "src"), "user.tag", "c" * 64)

        dest = prepare(root, "implied-dfl-acl-#{protocol}")
        pull(root, dest, ["source/src/sub/x.txt"], protocol,
          options(acls: true, xattrs: true))

        landed = spec_xattr(File.join(dest, "source", "src"),
          "system.posix_acl_default")
        refute_nil landed, "the implied parent kept no default ACL at #{protocol}"
        assert_equal spec_xattr(File.join(source, "src"),
          "system.posix_acl_default"), landed, "at #{protocol}"
        assert_equal "c" * 64,
          spec_xattr_text(File.join(dest, "source", "src"), "user.tag"),
          "the implied parent kept no attribute set at #{protocol}"
      end
    end
  end

  # The same option on a missing argument: the parents are named from 30 and the
  # typeless entry rides below them, so the sink really loses its copy.
  # Measured, stock rsync 3.5.0 at 30 and 31 in one list: `.`, `sub` and
  # `sub/ghost.txt`, "Number of files: 3 (reg: 1, dir: 2)", and the sink's file
  # is gone.
  def test_a_single_list_deletes_a_missing_argument_below_named_parents
    PROTOCOLS.each do |protocol|
      with_dot_tree do |root, source|
        dest = prepare(root, "single-missing-noimp-#{protocol}")
        ghost = File.join(dest, "sub", "ghost.txt")
        Dir.mkdir_p(File.dirname(ghost))
        File.write(ghost, "old\n")

        sender = push(source, dest, ["./sub/ghost.txt"], protocol,
          options(delete_missing_args: true, noimpdirs: true), chunked: false)

        refute File.exists?(ghost), "the deletion did not happen at #{protocol}"
        assert_equal 1, sender.chunks_written
        assert_equal 3, sender.stats.total_files,
          "the implied root, the implied parent and the deletion"
      end
    end
  end

  # --- the harness ---------------------------------------------------------

  private def options(del : DeleteMode = DeleteMode::None,
                      delete_missing_args : Bool = false,
                      noimpdirs : Bool = false,
                      acls : Bool = false,
                      xattrs : Bool = false) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      relative: true, del: del, delete_missing_args: delete_missing_args,
      noimpdirs: noimpdirs, acls: acls, xattrs: xattrs)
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

  # The other direction: a pull into *dest* from a stock rsync sending server,
  # run in *cwd* so an argument can be spelled `./name`. The receiving side is
  # this port's own, so the list the reference wrote is read by the reader that
  # has to accept it.
  private def pull(cwd : String, dest : String, sources : Array(String),
                   protocol : Int32,
                   transfer : Options = options,
                   chunked : Bool = true) : Receiver
    asks = chunked && ServerArgs.asks_for_inc_recurse?(transfer, protocol,
      TransferRole::Receiver)
    receiver : Receiver? = nil
    Dir.cd(cwd) do
      argv = ServerArgs.build(transfer, :receiver, sources: sources,
        protocol: protocol, inc_recurse: asks)
      child = Transport::Child.new(argv)
      session = Session.new(Wire.new(child), local_version: protocol,
        inc_recurse_requested: asks)
      Handshake.client(session)
      receiver = Receiver.new(session, transfer, dest, sources: sources)
      begin
        receiver.run
      ensure
        child.close_write
        stderr = child.stderr.gets_to_end
        status = child.wait(60.seconds)
        assert_equal 0, status, "rsync exited #{status}: #{stderr}"
        assert_equal "", stderr
      end
    end
    receiver || raise "the pull never built a receiver"
  end

  private def temp_root(name : String) : String
    root = File.join(Dir.tempdir, "openrsync-relchunk-#{name.gsub(' ', '-')}-#{Random::Secure.hex(4)}")
    Dir.mkdir_p(root)
    root
  end

  # A tree whose argument can be spelled `./`: two files in the transfer root
  # and one below a directory of it, with *source* being the directory the
  # command line runs in.
  private def with_dot_tree(&)
    root = temp_root("dot")
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(File.join(source, "sub"))
      File.write(File.join(source, "x.txt"), "x\n")
      File.write(File.join(source, "plain.txt"), "plain\n")
      File.write(File.join(source, "sub", "y.txt"), "y\n")
      stamp(root)
      yield root, source
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A tree an argument can carry a relative-root marker in front of:
  # `a/b/c.txt` below the directory the command line runs in.
  private def with_marker_tree(&)
    root = temp_root("marker")
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(File.join(source, "a", "b"))
      File.write(File.join(source, "a", "b", "c.txt"), "hi\n")
      stamp(root)
      yield root, source
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A tree whose directories carry a mode and a stamp that are not a fresh
  # mkdir's, so a run that gave a directory the sender's attributes is visible in
  # both fields: `source/src/sub/x.txt` puts two implied parents below the root.
  private def with_stamped_tree(&)
    root = temp_root("implied attrs")
    begin
      source = File.join(root, "source")
      Dir.mkdir_p(File.join(source, "src", "sub"))
      File.write(File.join(source, "src", "sub", "x.txt"), "x\n")
      File.chmod(File.join(source, "src"), 0o775)
      File.chmod(File.join(source, "src", "sub"), 0o775)
      stamp = Time.unix(1_577_934_245)
      [File.join(source, "src"), File.join(source, "src", "sub")].each do |dir|
        File.utime(stamp, stamp, dir)
      end
      yield root, source
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A sink's copy of a directory the transfer will imply, with a mode and a stamp
  # that are neither a fresh mkdir's nor the sender's.
  private def old_sink(path : String) : Nil
    Dir.mkdir_p(path)
    File.chmod(path, 0o700)
    old = Time.unix(1_500_000_000)
    File.utime(old, old, path)
  end

  # The sender's mode and stamp on the sink's copy of one directory.
  private def assert_directory_matches(source : String, dest : String,
                                       what : String) : Nil
    assert_equal File.info(source).permissions.value & 0o777,
      File.info(dest).permissions.value & 0o777, "#{what} kept the sink's mode"
    assert_equal File.info(source).modification_time.to_unix,
      File.info(dest).modification_time.to_unix, "#{what} kept the sink's stamp"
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
