require "./spec_helper"
require "file_utils"

# The file-list-shape options: `--dirs` (`-d`), `--prune-empty-dirs` (`-m`),
# `--cvs-exclude` (`-C`), `--force`, `--list-only`, `--use-qsort` and the three
# answers to a named source that does not exist.
#
# Every number and every spelling here was measured against stock rsync 3.5.0
# first — its remote command line through a logging stand-in for ssh, its
# file list read back off the wire with this port's own reader, and the trees
# its runs leave behind. The measurements are quoted beside the assertion they
# pin, because most of them are the whole reason the code looks the way it
# does.
class WalkShapeTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The words this group of options can put on a peer's command line.
  SHAPE_WORDS = %w[-d -m -C --force --list-only --ignore-missing-args --delete-missing-args]

  @root : String = ""

  def setup
    @root = File.join(Dir.tempdir, "openrsync-walkshape-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(@root)
  end

  def teardown
    FileUtils.rm_rf(@root)
  end

  # --- `--dirs` -----------------------------------------------------------

  # `-d` on a directory named with a trailing slash lists its immediate
  # contents, and nothing below them. Measured: a stock sender asked for
  # `--server --sender -de… . src/` sends the root, its files and its
  # subdirectories, and no entry below any of those.
  def test_dirs_lists_one_level_of_a_dot_directory
    tree

    nodes = LocalTree.scan(["#{@root}/"], recursive: false, dirs: true)

    assert_equal [".", "a.txt", "empty", "filled", "gone", "sub"], names(nodes).sort!
    refute_includes names(nodes), "sub/deep"
    refute_includes names(nodes), "sub/b.txt"
  end

  # Every directory such a list carries is marked as one that holds no content,
  # which is what a protocol-30 list says with `NO_CONTENT_DIR`. Measured: the
  # subdirectories of a `-d` list arrive with that flag set at 30 and 31, and
  # the transfer root does not.
  def test_dirs_marks_its_directories_as_carrying_no_content
    tree

    nodes = LocalTree.scan(["#{@root}/"], recursive: false, dirs: true)

    root = nodes.find! { |node| node.entry.name == "." }
    refute root.entry.implied_dir?, "the transfer root holds its contents"
    %w[gone sub].each do |name|
      entry = nodes.find! { |node| node.entry.name == name }.entry
      assert entry.implied_dir?, "#{name} should be marked as having no content"
    end
  end

  # A directory named without a trailing slash contributes only itself, which is
  # rsync's own rule and the reason `rsync -d src dst/` leaves an empty
  # `dst/src`. Measured: the same command's list holds one entry, named after
  # the argument and marked as carrying no content.
  def test_dirs_leaves_a_directory_named_without_a_slash_empty
    tree

    nodes = LocalTree.scan([@root], recursive: false, dirs: true)

    assert_equal [File.basename(@root)], names(nodes)
    assert nodes.first.entry.implied_dir?
    refute nodes.first.entry.top_level?
  end

  # The mark is a 30+ form, so what the walk marks is only half of it: it has to
  # travel from protocol 30 and stay off the wire below, where the flag word is
  # one byte with no bit to spare. Measured on stock rsync 3.5.0's own sender,
  # `--server --sender -dpt . src/` writes `1e 01` for a subdirectory at 30 and
  # `1a` at 27, the high byte's `0x01` being `NO_CONTENT_DIR`, and never marks
  # the transfer root at any version.
  def test_dirs_write_the_mark_only_from_protocol_30
    tree

    nodes = LocalTree.scan(["#{@root}/"], recursive: false, dirs: true)

    {27, 28, 29}.each do |protocol|
      %w[empty filled gone sub].each do |name|
        flag = written_flag(nodes, name, protocol)
        assert_equal 0_u32, flag & FileList::NO_CONTENT_DIR,
          "#{name} carried the mark at #{protocol}"
      end
    end

    {30, 31, 32, 33}.each do |protocol|
      %w[empty filled gone sub].each do |name|
        flag = written_flag(nodes, name, protocol)
        assert_equal FileList::NO_CONTENT_DIR, flag & FileList::NO_CONTENT_DIR,
          "#{name} lost the mark at #{protocol}"
      end

      root = written_flag(nodes, ".", protocol)
      assert_equal 0_u32, root & FileList::NO_CONTENT_DIR,
        "the transfer root carried the mark at #{protocol}"
      assert_equal FileList::TOP_LEVEL, root & FileList::TOP_LEVEL,
        "the transfer root lost its top-dir bit at #{protocol}"
    end
  end

  # With neither `-r` nor `-d` the directory is skipped entirely, which is
  # rsync's "skipping directory" case: nothing of it is in the list, so nothing
  # of it is created.
  def test_a_directory_without_dirs_or_recursion_is_skipped
    tree

    nodes = LocalTree.scan(["#{@root}/"], recursive: false)

    assert_empty nodes
  end

  # `-r` wins over `-d`, as it does in rsync ("--recursive takes precedence"),
  # so a run that named both walks the whole tree.
  def test_recursion_wins_over_dirs
    tree

    nodes = LocalTree.scan(["#{@root}/"], recursive: true, dirs: true)

    assert_includes names(nodes), "sub/deep/c.txt"
    refute nodes.find! { |node| node.entry.name == "sub" }.entry.implied_dir?
  end

  # `-d` still honours the rules, and the names they hide are not listed and not
  # counted against the directories they would have been in.
  def test_dirs_still_honours_the_rules
    tree
    rules = Rules.new
    rules.add("- *.txt")

    nodes = LocalTree.scan(["#{@root}/"], recursive: false, dirs: true, rules: rules)

    assert_equal [".", "empty", "filled", "gone", "sub"], names(nodes).sort!
  end

  # Under --relative a named directory travels as its own name, so a trailing
  # `/.` is the only sign left that its contents are wanted, as a trailing `/`
  # is. Measured: stock rsync 3.5.0's `-dR sub/.` and `-dR sub/` both send
  # `sub`, `sub/b.txt` and `sub/deep`, and nothing below `sub/deep`.
  def test_dirs_relative_dot_suffix_lists_the_named_directorys_contents
    tree

    dot = Dir.cd(@root) { names(LocalTree.scan(["sub/."], recursive: false, dirs: true, relative: true)) }
    slash = Dir.cd(@root) { names(LocalTree.scan(["sub/"], recursive: false, dirs: true, relative: true)) }

    assert_equal ["sub", "sub/b.txt", "sub/deep"], dot.sort!
    assert_equal slash.sort!, dot.sort!
  end

  # The directory whose contents travel is not marked as one that holds none:
  # `--no-implied-dirs` reads that mark as "leave the sink's own attributes
  # alone", and a directory sent with its contents is the one the sink should
  # take the sender's attributes for. Its listed subdirectories keep the mark.
  def test_dirs_relative_dot_suffix_does_not_mark_the_directory_it_lists
    tree

    nodes = Dir.cd(@root) { LocalTree.scan(["sub/."], recursive: false, dirs: true, relative: true) }

    refute nodes.find! { |node| node.entry.name == "sub" }.entry.implied_dir?,
      "a directory whose contents travel was marked as holding none"
    assert nodes.find! { |node| node.entry.name == "sub/deep" }.entry.implied_dir?
  end

  # --- `--prune-empty-dirs` ----------------------------------------------

  # A directory with nothing below it is left out, and a chain of them goes as
  # a whole: "empty" holds "nested", which holds nothing, and both are gone —
  # measured, stock rsync 3.5.0's `-m` leaves neither in the tree it builds.
  def test_prune_empty_dirs_leaves_out_a_whole_chain
    tree

    nodes = LocalTree.scan(["#{@root}/"], recursive: true, prune_empty: true)

    names = names(nodes)
    assert_includes names, "sub/b.txt"
    assert_includes names, "sub/deep/c.txt"
    refute_includes names, "gone"
    refute_includes names, "empty"
    refute_includes names, "empty/nested"
  end

  # The transfer root survives: a run that pruned it would leave the caller's
  # own destination out of the list. Measured, a source of empty directories
  # alone still lists "." (`cd+++++++++ ./`) and makes the destination.
  def test_prune_empty_dirs_keeps_the_transfer_root
    Dir.mkdir_p(File.join(@root, "hollow", "deeper"))

    nodes = LocalTree.scan(["#{@root}/"], recursive: true, prune_empty: true)

    assert_equal ["."], names(nodes)
  end

  # The judgement is made after the rules have had their say: a directory whose
  # only content the rules hide is empty, so it prunes too.
  def test_prune_empty_dirs_is_judged_after_the_rules
    tree
    rules = Rules.new
    rules.add("- sub/**")

    nodes = LocalTree.scan(["#{@root}/"], recursive: true, prune_empty: true,
      rules: rules)

    refute_includes names(nodes), "sub"
  end

  # --- `--cvs-exclude` ----------------------------------------------------

  # The built-in list takes the names CVS users expect, and a `.cvsignore` file
  # in a directory adds to it for that directory, which is what the `:C` half of
  # the option is for. Measured against stock rsync 3.5.0 over the same tree:
  # `-C` drops `CVS/`, `*.o` and whatever `sub/.cvsignore` names, and keeps
  # everything else.
  def test_cvs_exclude_drops_the_builtin_names_and_the_dot_cvsignores
    Dir.mkdir_p(File.join(@root, "CVS"))
    File.write(File.join(@root, "CVS", "Entries"), "")
    File.write(File.join(@root, "kept.txt"), "kept\n")
    File.write(File.join(@root, "compiled.o"), "obj\n")
    File.write(File.join(@root, "backup~"), "tilde\n")
    Dir.mkdir_p(File.join(@root, "sub"))
    File.write(File.join(@root, "sub", ".cvsignore"), "local.txt\n")
    File.write(File.join(@root, "sub", "local.txt"), "local\n")
    File.write(File.join(@root, "sub", "kept.txt"), "kept\n")

    rules = Rules.new
    rules.add_cvs_exclude
    nodes = LocalTree.scan(["#{@root}/"], recursive: true, rules: rules)

    names = names(nodes)
    assert_includes names, "kept.txt"
    assert_includes names, "sub/kept.txt"
    refute_includes names, "compiled.o"
    refute_includes names, "backup~"
    refute_includes names, "CVS"
    refute_includes names, "sub/local.txt"
  end

  # The per-directory file is read where the walk enters the directory and
  # dropped where it leaves, so the same name is hidden in one directory and
  # kept in another only when the file says so.
  def test_a_dot_cvsignore_only_speaks_for_its_own_directory
    Dir.mkdir_p(File.join(@root, "one"))
    Dir.mkdir_p(File.join(@root, "two"))
    File.write(File.join(@root, "one", ".cvsignore"), "notes.txt\n")
    File.write(File.join(@root, "one", "notes.txt"), "hidden\n")
    File.write(File.join(@root, "two", "notes.txt"), "kept\n")

    rules = Rules.new
    rules.add_cvs_exclude
    nodes = LocalTree.scan(["#{@root}/"], recursive: true, rules: rules)

    names = names(nodes)
    assert_includes names, "two/notes.txt"
    refute_includes names, "one/notes.txt"
  end

  # --- the remote command line -------------------------------------------

  # Each option travels in rsync's own spelling and only in the direction rsync
  # writes it: `-d` in both, `-m` and `--force` only to a receiving peer (the
  # side that prunes its own list and makes way for a name), the two
  # missing-argument options where the side that acts on them is, and no word at
  # all for `--use-qsort`, which is a local choice about how to sort.
  #
  # Every one of these strings was read off a stock rsync 3.5.0 command line
  # through a logging stand-in for ssh.
  def test_the_remote_command_line_carries_each_option_once_and_where_it_belongs
    # Each row is a set of options, the word a push asks its receiver for and
    # the word a pull asks its sender for (nil when rsync writes none).
    [
      {Options.new(dirs: true), "-d", "-d"},
      {Options.new(dirs: true, recursive: true), nil, nil},
      {Options.new(prune_empty: true), "-m", nil},
      {Options.new(cvs_exclude: true), "-C", "-C"},
      {Options.new(force_delete: true), "--force", nil},
      {Options.new(list_only: true), "-d", "-d"},
      {Options.new(ignore_missing_args: true), nil, "--ignore-missing-args"},
      {Options.new(delete_missing_args: true), "--delete-missing-args", "--delete-missing-args"},
    ].each do |row|
      options, push, pull = row
      assert_equal push, shape_word(ServerArgs.build(options, :sender, sink: "dest")),
        "a push asked for the wrong word"
      assert_equal pull, shape_word(ServerArgs.build(options, :receiver, sources: ["src"])),
        "a pull asked for the wrong word"
    end
  end

  # A nonrecursive `--list-only` implies `-d`, so the peer lists a named
  # directory's immediate contents instead of skipping it. Measured on stock
  # rsync 3.5.0: `rsync --list-only src host:dst` asks the peer for
  # `--server -de.LsfxCIvu --list-only . dst`.
  def test_nonrecursive_list_only_carries_dirs
    [ServerArgs.build(Options.new(list_only: true), :sender, sink: "dest"),
     ServerArgs.build(Options.new(list_only: true), :receiver,
       sources: ["src/"])].each do |argv|
      assert_includes argv, "-d"
      assert_includes argv, "--list-only"
    end

    recursive = ServerArgs.build(Options.new(recursive: true, list_only: true),
      :sender, sink: "dest")
    refute_includes recursive, "-d"
  end

  # The one word of the remote command line that belongs to this group, or nil.
  private def shape_word(argv : Array(String)) : String?
    SHAPE_WORDS.find { |word| argv.includes?(word) }
  end

  # --- reading a peer's command line -------------------------------------

  # Every form a stock client writes is read back into the option it stands for.
  def test_the_peer_command_line_is_read_back
    assert parse("--server -d .").options.dirs, "-d"
    assert parse("--server --dirs .").options.dirs, "--dirs"
    # `-r` wins over `-d`, which is rsync's own rule: a stock client writes one
    # or the other, and one that wrote both means what rsync means by it.
    refute parse("--server -rd .").options.dirs
    refute parse("--server -r -d .").options.dirs

    assert parse("--server -r -m .").options.prune_empty, "-m"
    assert parse("--server -r --prune-empty-dirs .").options.prune_empty

    assert parse("--server -r -C .").options.cvs_exclude, "-C"
    assert parse("--server -r --cvs-exclude .").options.cvs_exclude

    assert parse("--server -r --force .").options.force_delete
    assert parse("--server -r --list-only .").options.list_only

    assert parse("--server -r --ignore-missing-args .").options.ignore_missing_args
    missing = parse("--server -r --delete-missing-args .").options
    assert missing.delete_missing_args
    # rsync's own rule: "takes the behavior of the (implied)
    # --ignore-missing-args option a step farther".
    assert missing.ignore_missing_args

    # `--use-qsort` changes nothing this side does with the list — it is always
    # in the protocol's own order — but it is read rather than dropped, because
    # it is one of the two things that rule a chunked list out in both roles
    # (`Options#inc_recurse?`): rsync's client writes it onto a server's command
    # line when the user asked for `--qsort`, and a server that announced
    # `CF_INC_RECURSE` under it would be chunking a list it was told to build
    # the other way.
    qsort = parse("--server -r --use-qsort .").options
    assert_equal Options.new(recursive: true, use_qsort: true), qsort
    refute qsort.inc_recurse?(31, TransferRole::Receiver)
  end

  # `-F` is not a spelling of `-C`: it adds a per-directory rule file of its
  # own, with an anchored form this port's dir-merge does not model, and it
  # never travels to the peer (measured: a stock client that passed it wrote
  # nothing extra on the remote command line).
  def test_a_per_directory_rule_file_option_is_still_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse("--server -r -F .")
    end
    assert_includes error.message.to_s, "-F"
  end

  # --- `--list-only`'s listing -------------------------------------------

  # The line stock rsync 3.5.0 prints for each kind of name, byte for byte: the
  # permission string, the size right-aligned in fourteen columns, the stamp as
  # `YYYY/MM/DD HH:MM:SS` and the name. A link prints by name alone (no
  # `-> target`), which is what `--list-only` does and `-l` on a terminal does
  # not.
  def test_the_listing_line_matches_the_reference
    assert_equal "-rw-r--r--              3 #{stamp_text} a.txt",
      line(FileEntry.new("a.txt", size: 3_i64, mtime: stamp,
        mode: FileEntry::FORMAT_FILE | 0o644_u32))
    assert_equal "drwxrwxr-x             60 #{stamp_text} other",
      line(FileEntry.new("other", size: 60_i64, mtime: stamp,
        mode: FileEntry::FORMAT_DIR | 0o775_u32))
    assert_equal "lrwxrwxrwx              5 #{stamp_text} alink",
      line(FileEntry.new("alink", size: 5_i64, mtime: stamp,
        mode: FileEntry::FORMAT_LINK | 0o777_u32))
    assert_equal "prw-r--r--              0 #{stamp_text} fifo",
      line(FileEntry.new("fifo", size: 0_i64, mtime: stamp,
        mode: FileEntry::FORMAT_FIFO | 0o644_u32))
    # The setuid, setgid and sticky bits are where `ls -l` puts them, and a
    # group without its execute bit gets the capital letter.
    assert_equal "-rwsr-Sr-t              1 #{stamp_text} odd",
      line(FileEntry.new("odd", size: 1_i64, mtime: stamp,
        mode: FileEntry::FORMAT_FILE | 0o7745_u32))
  end

  # A size of a thousand and up is grouped in threes from the right with
  # commas, which is what stock rsync 3.5.0 prints in that column (`measured:
  # `-rw-rw-r--      1,234,567`` for a 1,234,567-byte file, and `24,060` for a
  # directory of 1,200 entries). The column is fourteen wide either way.
  def test_a_listing_size_of_a_thousand_and_up_is_grouped
    assert_equal "-rw-rw-r--      1,234,567 #{stamp_text} big.bin",
      line(FileEntry.new("big.bin", size: 1_234_567_i64, mtime: stamp,
        mode: FileEntry::FORMAT_FILE | 0o664_u32))
    assert_equal "drwxrwxr-x         24,060 #{stamp_text} many",
      line(FileEntry.new("many", size: 24_060_i64, mtime: stamp,
        mode: FileEntry::FORMAT_DIR | 0o775_u32))
    assert_equal "-rw-r--r--          1,000 #{stamp_text} k",
      line(FileEntry.new("k", size: 1_000_i64, mtime: stamp,
        mode: FileEntry::FORMAT_FILE | 0o644_u32))
  end

  # A missing named source under `--delete-missing-args` is the one line that
  # does not fit that shape: rsync prints `*missing` in the same column and then
  # the name.
  def test_a_missing_argument_lists_as_missing
    entry = FileEntry.new("gone.txt", missing: true)

    assert_equal "*missing       gone.txt", line(entry)
  end

  # --- a named source that does not exist --------------------------------

  # Three answers to one question, each measured by the exit status stock rsync
  # 3.5.0 settles on for it: an error (23) when nothing says otherwise, silence
  # (0) under `--ignore-missing-args`, and a deletion on the receiving side (0)
  # under `--delete-missing-args`.
  def test_a_missing_source_travels_as_an_entry_with_no_file_type
    node = LocalTree.missing_node(File.join(@root, "nope.txt"))

    assert_equal "nope.txt", node.entry.name
    assert node.entry.mode_less?, "a missing argument carries no file type"
    assert node.entry.missing?
    refute node.entry.directory?
    refute node.entry.regular?
  end

  # An absent directory named as `gone/.` has the basename ".", which would
  # make the typeless entry a request to delete the transfer root. Stock rsync
  # sends nothing of it (its change_dir fails), so this side reports the name
  # as an error and sends nothing either.
  def test_a_missing_argument_that_folds_to_the_transfer_root_is_not_sent
    errors = [] of String
    nodes = LocalTree.missing_nodes(
      [File.join(@root, "gone", "."), File.join(@root, "nope.txt")], errors: errors)

    assert_equal ["nope.txt"], nodes.map(&.entry.name)
    assert_equal 1, errors.size
  end

  # The names are split with `lstat`, so a dangling symlink is a name the
  # transfer carries rather than a missing argument: rsync sends the link.
  def test_a_dangling_link_is_not_a_missing_argument
    File.symlink(File.join(@root, "nowhere"), File.join(@root, "dangling"))

    present, missing = LocalTree.split_missing(
      [File.join(@root, "dangling"), File.join(@root, "nope.txt")])

    assert_equal [File.join(@root, "dangling")], present
    assert_equal [File.join(@root, "nope.txt")], missing
  end

  # `--delete-missing-args` implies `--ignore-missing-args`, which is rsync's
  # own rule, and the implication lives in one predicate so both roles read the
  # same answer.
  def test_delete_missing_args_implies_ignore_missing_args
    assert Options.new(delete_missing_args: true).missing_args_ignored?
    assert Options.new(ignore_missing_args: true).missing_args_ignored?
    refute Options.new.missing_args_ignored?
  end

  # Without either option the walk records the failure, which is what a caller
  # turns into rsync's exit 23.
  def test_a_missing_source_without_either_option_is_an_error
    errors = [] of String

    LocalTree.scan([File.join(@root, "nope.txt")], recursive: true, errors: errors)

    assert_equal 1, errors.size
    assert_includes errors.first, "nope.txt"
  end

  # --- helpers ------------------------------------------------------------

  # A tree with one of everything the options have an opinion about: a file, a
  # directory with a subdirectory and a file in each, an empty directory, and an
  # empty chain of two.
  private def tree : Nil
    {
      "a.txt"           => "a\n",
      "sub/b.txt"       => "b\n",
      "sub/deep/c.txt"  => "c\n",
      "filled/keep.txt" => "keep\n",
    }.each do |name, content|
      path = File.join(@root, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, content)
    end
    Dir.mkdir_p(File.join(@root, "gone"))
    Dir.mkdir_p(File.join(@root, "empty", "nested"))
  end

  private def names(nodes : Array(LocalTree::Node)) : Array(String)
    nodes.map(&.entry.name)
  end

  # The flag word the walk's entry for *name* carries on the wire at *protocol*,
  # read back the way a peer reads it. One entry per list, because the word
  # alone is the question and the bits that abbreviate the entry before it would
  # only make the answer depend on the walk's order.
  private def written_flag(nodes : Array(LocalTree::Node), name : String,
                           protocol : Int32) : UInt32
    entry = nodes.find! { |node| node.entry.name == name }.entry
    options = FileList::Options.new(preserve_uids: false, preserve_gids: false,
      preserve_links: false, devices: false, specials: false, protocol: protocol)
    io = IO::Memory.new
    FileList.new([entry]).write(Wire.new(io), options)
    io.rewind

    FileList.read_flag(Wire.new(io), options)
  end

  private def parse(words : String) : ServerArgv::Invocation
    ServerArgv.parse(words.split(' '))
  end

  private def line(entry : FileEntry) : String
    io = IO::Memory.new
    Listing.write(io, entry)
    io.to_s.chomp
  end

  # The listing prints local time, so the date part of an expected line is
  # built here; what the literal assertions pin is the column layout, which is
  # measured off the reference, and the shape of the stamp is checked on its
  # own in #test_the_listing_stamp_is_the_long_form.
  private def stamp_text : String
    STAMP.to_local.to_s("%Y/%m/%d %H:%M:%S")
  end

  # The wire's own mtime for that stamp: whole seconds since the epoch.
  private def stamp : UInt32
    STAMP.to_unix.to_u32
  end

  # 2026-12-08 21:43:53 UTC, the stamp the captured listing lines carry.
  STAMP = Time.utc(2026, 12, 8, 21, 43, 53)

  def test_the_listing_stamp_is_the_long_form
    assert_match /^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}$/,
      Listing.stamp(FileEntry.new("a.txt", mtime: STAMP.to_unix.to_u32))
  end

  # Every kind of name the listing knows, and the special permission bits in
  # both their execute and non-execute spellings.
  def test_a_listing_names_every_kind_and_special_bit
    assert_equal "brw-r--r--", Listing.permissions(FileEntry::FORMAT_BLOCK | 0o644_u32)
    assert_equal "crw-r--r--", Listing.permissions(FileEntry::FORMAT_CHAR | 0o644_u32)
    assert_equal "srw-r--r--", Listing.permissions(FileEntry::FORMAT_SOCKET | 0o644_u32)
    assert_equal "prw-r--r--", Listing.permissions(FileEntry::FORMAT_FIFO | 0o644_u32)
    assert_equal "-rwsr-Sr-t", Listing.permissions(FileEntry::FORMAT_FILE | 0o7745_u32)
    assert_equal "-rwsrwsr-t", Listing.permissions(FileEntry::FORMAT_FILE | 0o7775_u32)
    assert_equal "----------", Listing.permissions(FileEntry::FORMAT_FILE)
    assert_equal "-", Listing.permissions(0_u32)[0, 1]
  end

  # Grouping is in threes from the right at every width, a size below a
  # thousand is itself, and a negative size keeps its sign ahead of the
  # grouped digits.
  def test_a_listing_size_groups_at_every_width
    assert_equal "0", Listing.grouped(0_i64)
    assert_equal "999", Listing.grouped(999_i64)
    assert_equal "1,000", Listing.grouped(1_000_i64)
    assert_equal "12,345,678", Listing.grouped(12_345_678_i64)
    assert_equal "1,234,567,890", Listing.grouped(1_234_567_890_i64)
    assert_equal "-1,234", Listing.grouped(-1_234_i64)
  end

  # A preserved link is the only line that names a target, and only with
  # `-l`: without it the name stands alone however the entry is described.
  def test_a_listing_names_a_link_target_only_when_links_are_preserved
    link = FileEntry.new("alink", size: 5_i64, mtime: stamp,
      mode: FileEntry::FORMAT_LINK | 0o777_u32, link: "a.txt")

    io = IO::Memory.new
    Listing.write(io, link, links: true)
    assert_includes io.to_s, "alink -> a.txt"

    io = IO::Memory.new
    Listing.write(io, link, links: false)
    refute_includes io.to_s, "->"
    assert_includes io.to_s, "alink"
  end

  # A list listing skips the copy a fold emptied: a repeat is one name in the
  # index space but not a second line.
  def test_a_listing_skips_the_copy_a_fold_emptied
    survivor = FileEntry.new("a.txt", size: 1_i64, mtime: stamp,
      mode: FileEntry::FORMAT_FILE | 0o644_u32)
    folded = FileEntry.new("a.txt", size: 9_i64, mtime: stamp,
      mode: FileEntry::FORMAT_FILE | 0o644_u32, folded: true)

    io = IO::Memory.new
    Listing.write(io, FileList.new([survivor, folded]))

    assert_equal 1, io.to_s.lines.size
    assert_includes io.to_s, "a.txt"
  end
end
