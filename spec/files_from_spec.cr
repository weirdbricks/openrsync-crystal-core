require "./spec_helper"

class FilesFromTest < Minitest::Test
  include OpenRsyncCrystalCore

  def test_plain_names_are_kept_in_order
    names = FilesFrom.parse_all("readme.txt\nsub/a b.txt\n")

    assert_equal ["readme.txt", "sub/a b.txt"], names.map(&.path)
    assert_equal [false, false], names.map(&.contents?)
  end

  def test_a_leading_slash_is_dropped
    assert_equal ["etc/hosts"], FilesFrom.parse_all("/etc/hosts").map(&.path)
  end

  def test_dot_dot_components_are_resolved
    assert_equal ["b"], FilesFrom.parse_all("a/../b").map(&.path)
  end

  # A `/./` is the relative-root marker an argument carries (`a/./b/f` sends
  # `b/f` under --relative): the part above it is the directory the transfer is
  # rooted at here, and only what follows it travels. The path on this side
  # keeps the whole of it.
  def test_a_relative_root_marker_splits_the_travelling_part
    name = FilesFrom.parse_all("a/./b/f").first

    assert_equal "a/b/f", name.path
    assert_equal "a", name.above
    assert_equal "b/f", name.travel
    refute name.implies_root?
    refute name.contents?
  end

  def test_a_leading_dot_slash_before_a_marker_is_folded_into_the_part_above
    name = FilesFrom.parse_all("./a/./x/../c").first

    assert_equal "a/c", name.path
    assert_equal "a", name.above
    assert_equal "c", name.travel
  end

  # Only the first marker counts: stock sends `b` and `b/f` for `a/./b/./f`.
  def test_only_the_first_relative_root_marker_counts
    name = FilesFrom.parse_all("a/./b/./f").first

    assert_equal "a", name.above
    assert_equal "b/f", name.travel
  end

  # A `.` after the marker that has more after it implies the transfer root, as
  # `./a` does; `a/./.` and `a/./` end in their `.` and imply nothing.
  def test_a_dot_after_the_marker_implies_the_root
    implied = FilesFrom.parse_all("a/././b/c").first

    assert implied.implies_root?
    assert_equal "a", implied.above
    assert_equal "b/c", implied.travel
    assert FilesFrom.parse_all("./a").first.implies_root?

    dot = FilesFrom.parse_all("a/./.").first
    refute dot.implies_root?
    assert_equal "a", dot.path
    assert dot.contents?
  end

  # A marker with nothing after it names the directory above it and asks for
  # its contents, as stock's `a/./` does: `b.txt` and `deep`, not `a`.
  def test_a_marker_with_nothing_after_it_asks_for_the_contents
    name = FilesFrom.parse_all("a/./").first

    assert_equal "a", name.path
    assert_equal "", name.travel
    assert name.contents?
  end

  # `a/b/.` asks for the contents of `a/b` as `a/b/` does, and so does a name
  # ending in `..`, which stock sends as the contents of the directory it folds
  # to (measured: `a/b/c/..` sends the contents of `a/b`).
  def test_a_name_ending_in_a_dot_or_dot_dot_asks_for_the_contents
    dot = FilesFrom.parse_all("a/b/.").first
    assert_equal "a/b", dot.path
    assert dot.contents?

    dot_dot = FilesFrom.parse_all("a/b/c/..").first
    assert_equal "a/b", dot_dot.path
    assert dot_dot.contents?

    refute FilesFrom.parse_all("a/b/c").first.contents?
  end

  # A `..` after the marker folds only what comes after it: stock's `a/./../x`
  # sends `x` under `a`, and `a/./b/../c` sends `c`.
  def test_a_dot_dot_after_the_marker_folds_only_what_follows_it
    name = FilesFrom.parse_all("a/./b/../c/.").first
    assert_equal "a/c", name.path
    assert_equal "c", name.travel
    assert name.contents?

    other = FilesFrom.parse_all("a/./../x").first
    assert_equal "a/x", other.relative_path
    assert_equal "x", other.travel
  end

  # Without --relative the path is the name as it folds on its own: stock's
  # local path for `a/./../x/./z` without `-R` is `x/z`, while with `-R` it is
  # `a/x/z` (measured: stock stats `a/x` under `-R`).
  def test_without_relative_a_dot_dot_folds_over_the_marker
    name = FilesFrom.parse_all("a/./../x/./z").first

    assert_equal "x/z", name.path
    assert_equal "a/x/z", name.relative_path
    assert_equal "x/z", name.travel
  end

  # rsync cleans a name with a depth of zero, which drops the `..` components
  # it cannot fold away instead of keeping them, so nothing climbs out.
  def test_surplus_dot_dot_components_are_dropped
    assert_equal ["foo"], FilesFrom.parse_all("../foo").map(&.path)
    assert_equal ["secret"], FilesFrom.parse_all("../../secret").map(&.path)
    assert_equal ["secret"], FilesFrom.parse_all("a/../../secret").map(&.path)
  end

  def test_empty_entries_and_comments_are_ignored
    names = FilesFrom.parse_all("\n# a comment\n; another\n\nkeep\nnot # a comment\n")

    assert_equal ["keep", "not # a comment"], names.map(&.path)
  end

  # spaces are part of a file name, as they are for rsync
  def test_entries_are_not_trimmed
    assert_equal ["  "], FilesFrom.parse_all("  \n").map(&.path)
  end

  def test_a_trailing_slash_asks_for_the_contents
    names = FilesFrom.parse_all("dir/\nfile\n")

    assert_equal ["dir", "file"], names.map(&.path)
    assert_equal [true, false], names.map(&.contents?)
  end

  def test_the_source_directory_itself_wants_its_contents
    assert_equal [""], FilesFrom.parse_all(".").map(&.path)
    assert FilesFrom.parse_all(".").first.contents?
    assert FilesFrom.parse_all("./").first.contents?
  end

  def test_carriage_returns_do_not_ride_along
    assert_equal ["a.txt", "b.txt"], FilesFrom.parse_all("a.txt\r\nb.txt\r\n").map(&.path)
  end

  # The trailing slash has to be tested after the CR is stripped: the raw
  # entry ends in '\r', which would hide the slash and drop the request for
  # the directory's contents.
  def test_a_crlf_directory_entry_still_asks_for_the_contents
    names = FilesFrom.parse_all("sub/dir/\r\n")

    assert_equal ["sub/dir"], names.map(&.path)
    assert names.first.contents?
  end

  def test_nul_separated_names
    names = FilesFrom.parse_all("a\0with newline\nhere\0", '\0')

    assert_equal ["a", "with newline\nhere"], names.map(&.path)
  end

  def test_a_reader_takes_the_delimiter_from_the_options
    options = Options.new(from0: true)
    names = FilesFrom.read(IO::Memory.new("a\0b\0"), options.from_delimiter)

    assert_equal ["a", "b"], names.map(&.path)
  end

  def test_a_name_list_is_read_from_a_file
    path = File.join(Dir.tempdir, "openrsync-names-#{Random::Secure.hex(6)}")
    File.write(path, "a.txt\nsub/\n")
    begin
      names = FilesFrom.read_file(path)
      assert_equal ["a.txt", "sub"], names.map(&.path)
      assert names.last.contents?
    ensure
      File.delete(path)
    end
  end

  def test_a_missing_name_list_is_an_error
    assert_raises(File::NotFoundError) do
      FilesFrom.read_file("/nonexistent/files-from")
    end
  end

  # ---- where the list lives ------------------------------------------------

  # rsync's three spellings, and the field that says which end opens the file.
  def test_a_plain_path_is_a_list_this_side_reads
    source = FilesFrom.parse_argument("list.txt")

    assert_equal FilesFrom::Origin::Local, source.origin
    assert_equal "list.txt", source.path
    assert_nil source.host
    refute source.remote?
  end

  # A `/` before the `:` is rsync's own rule for "this is a path, not a host",
  # which is the only way to name a local file that holds a colon.
  def test_a_colon_after_a_slash_is_part_of_the_path
    source = FilesFrom.parse_argument("./a:b")

    assert_equal FilesFrom::Origin::Local, source.origin
    assert_equal "./a:b", source.path
  end

  def test_the_short_prefix_names_the_far_end
    source = FilesFrom.parse_argument(":/var/lists/files")

    assert_equal FilesFrom::Origin::Remote, source.origin
    assert_equal "/var/lists/files", source.path
    assert_equal "", source.host
    assert source.remote?
  end

  def test_a_host_prefix_names_the_far_end
    source = FilesFrom.parse_argument("example.com:/var/lists/files")

    assert_equal FilesFrom::Origin::Remote, source.origin
    assert_equal "/var/lists/files", source.path
    assert_equal "example.com", source.host
  end

  def test_a_user_and_an_address_prefix_survive
    assert_equal "backup@example.com",
      FilesFrom.parse_argument("backup@example.com:/lists").host
    source = FilesFrom.parse_argument("[::1]:/lists")

    assert_equal "[::1]", source.host
    assert_equal "/lists", source.path
  end

  # A daemon URL and a daemon module name a transfer this port has no daemon
  # for, so they are refused by name rather than turned into a path.
  def test_the_daemon_spellings_are_refused
    ["rsync://host/module/list", "RSYNC://host/module/list", "host::module/list"].each do |argument|
      error = assert_raises(Error, "for #{argument}") do
        FilesFrom.parse_argument(argument)
      end
      assert_includes error.message.to_s, "daemon"
    end
  end

  # A remote name of `-` is rsync's own "Invalid --files-from remote filename":
  # the peer's standard input is not a file this side can open.
  def test_a_remote_list_cannot_be_standard_input
    error = assert_raises(Error) { FilesFrom.parse_argument(":-") }
    assert_includes error.message.to_s, "standard input"
  end

  def test_a_prefix_with_no_file_is_refused
    ["", ":", "example.com:"].each do |argument|
      assert_raises(Error, "for #{argument.inspect}") do
        FilesFrom.parse_argument(argument)
      end
    end
  end

  def test_a_control_byte_in_the_argument_is_refused
    error = assert_raises(Error) { FilesFrom.parse_argument(":/var/li\x01st") }
    assert_includes error.message.to_s, "control byte"
  end

  # ---- names off the connection -------------------------------------------

  # The list that travels over the wire is NUL separated and ended by an empty
  # name, whatever `--from0` says, and a name that is the transfer root travels
  # as `.` because an empty name is the terminator.
  def test_a_forwarded_list_round_trips_unframed
    names = [FilesFrom::Name.new("hello.txt", false),
             FilesFrom::Name.new("sub", true),
             FilesFrom::Name.new("", true)]

    read = forwarded(names, framed: false)

    assert_equal ["hello.txt", "sub", ""], read.map(&.path)
    assert_equal [false, true, true], read.map(&.contents?)
  end

  def test_a_forwarded_list_round_trips_framed
    names = [FilesFrom::Name.new("a.txt", false),
             FilesFrom::Name.new("sub/nested.txt", false)]

    assert_equal ["a.txt", "sub/nested.txt"], forwarded(names, framed: true).map(&.path)
  end

  # A list that arrives over the connection is not a list *file*: rsync clears
  # `RL_DUMP_COMMENTS` for it, so a name that starts with `#` is a name.
  def test_a_forwarded_name_may_look_like_a_comment
    read = forwarded([FilesFrom::Name.new("#not a comment", false)], framed: true)

    assert_equal ["#not a comment"], read.map(&.path)
  end

  # And a control byte is allowed in one, because the delimiter is a NUL: a
  # name with a newline survives the trip, which is the only way such a file
  # can travel.
  def test_a_forwarded_name_may_hold_a_newline
    read = forwarded([FilesFrom::Name.new("with\nnewline", false)], framed: true)

    assert_equal ["with\nnewline"], read.map(&.path)
  end

  # The `.` parts of a name a peer forwards are read the way a list file's are:
  # `a/./b` is `b` below the marker `a`, so a stock client's `-R a/./b/f` sends
  # `b/f` and not `a/b/f`. A `..` is still refused (see below).
  def test_a_dot_marker_in_a_forwarded_name_is_read_as_a_marker
    name = FilesFrom.parse_connection("a/./b")

    assert_equal "a/b", name.path
    assert_equal "a", name.above
    assert_equal "b", name.travel
    refute name.contents?
    refute name.implies_root?
    assert FilesFrom.parse_connection("./a").implies_root?
  end

  # What this side forwards keeps every marker: a list forwarded to a stock
  # server is read there as a stock client wrote it (`a/./b/f`, `a/././b/`,
  # `a/./`), and a peer that is this port reads the same names back.
  def test_a_forwarded_name_keeps_its_marker
    names = [FilesFrom::Name.new("a/b/f", false, false, "a", "b/f"),
             FilesFrom::Name.new("a/b", true, true, "a", "b"),
             FilesFrom::Name.new("a", true, false, "a", "")]

    read = forwarded(names, framed: true)

    assert_equal ["a/b/f", "a/b", "a"], read.map(&.path)
    assert_equal ["a", "a", "a"], read.map(&.above)
    assert_equal ["b/f", "b", ""], read.map(&.travel)
    assert_equal [false, true, false], read.map(&.implies_root?)
    assert_equal [false, true, true], read.map(&.contents?)
  end

  # The wire spelling of a name a list file holds (its marker, its implied
  # root, its trailing slash), as the peer that forwards it writes it.
  def test_a_forwarded_name_is_written_as_the_marker_spells_it
    names = [FilesFrom::Name.new("a/b/f", false, false, "a", "b/f"),
             FilesFrom::Name.new("a/b", true, true, "a", "b"),
             FilesFrom::Name.new("a", true, false, "a", ""),
             FilesFrom::Name.new("sub/x", false)]
    sink = IO::Memory.new
    FilesFrom.write_connection(Wire.new(sink), names)

    assert_equal ["a/./b/f", "a/././b/", "a/./", "sub/x"], sink.to_s.split('\0')[0, 4]
  end

  # Everything that would have to be rewritten to stay inside the transfer root
  # is refused instead: the bytes are the peer's, and a name this side silently
  # changed is a name the caller never asked for.
  def test_a_forwarded_name_that_leaves_the_root_is_refused
    {
      "../up"       => "backtracks",
      "a/../../up"  => "backtracks",
      "a/./../up"   => "backtracks",
      "a/./b/../.." => "backtracks",
      ".."          => "backtracks",
      "/.."         => "backtracks",
      "//../x"      => "backtracks",
      "a//../b"     => "backtracks",
      "/./../x"     => "backtracks",
      "/a/../a/f"   => "backtracks",
    }.each do |name, expected|
      error = assert_raises(ProtocolError, "for #{name.inspect}") do
        FilesFrom.parse_connection(name)
      end
      assert_includes error.message.to_s, expected, "for #{name.inspect}"
    end
  end

  # The name length and the total are bounded before anything is held, so a
  # peer cannot make this side allocate whatever it likes.
  def test_a_forwarded_name_longer_than_a_file_list_carries_is_refused
    name = "a" * (FilesFrom::MAX_NAME + 1)
    error = assert_raises(ProtocolError) { forwarded([FilesFrom::Name.new(name, false)], framed: true) }
    assert_includes error.message.to_s, "longer than a file list carries"
  end

  def test_a_forwarded_name_list_past_the_bound_is_refused
    names = Array.new(40) { |index| FilesFrom::Name.new("name#{index}.txt", false) }
    sink = IO::Memory.new
    FilesFrom.write_connection(Wire.new(sink), names)
    sink.rewind

    error = assert_raises(ProtocolError) do
      FilesFrom.read_connection(Wire.new(sink), limit: 64)
    end
    assert_includes error.message.to_s, "64 bytes"
  end

  # A list *file* is bounded by its size before it is read.
  def test_a_name_list_file_past_the_bound_is_refused
    path = File.join(Dir.tempdir, "openrsync-huge-list-#{Random::Secure.hex(4)}")
    File.open(path, "w") do |file|
      file.seek(FilesFrom::MAX_LIST.to_i64)
      file.write_byte(0x0a_u8)
    end
    begin
      error = assert_raises(Error) { FilesFrom.read_file(path) }
      assert_includes error.message.to_s, "larger than"
    ensure
      File.delete(path)
    end
  end

  # A tab, a control byte, an escape and a DEL are ordinary bytes of a name.
  def test_a_line_delimited_name_may_hold_a_tab_or_a_control_byte
    ["a\tb", "a\x01b", "a\x1bb", "a\x7fb", "\ta", "a\t"].each do |entry|
      names = FilesFrom.parse_all("#{entry}\nn\n")

      assert_equal [entry, "n"], names.map(&.path), "for #{entry.inspect}"
    end
  end

  # Stock ends an entry at a carriage return and at a NUL as well as a newline
  # (measured on 3.5.0), so such a line is two names, not a refused list.
  def test_a_line_delimited_list_splits_at_carriage_returns_and_nuls
    {
      "a\rb\n"         => ["a", "b"],
      "a\rb\rc\r"      => ["a", "b", "c"],
      "a\0b\n"         => ["a", "b"],
      "a\r\n\r\nb\r\n" => ["a", "b"],
      "\ra\n"          => ["a"],
    }.each do |text, expected|
      assert_equal expected, FilesFrom.parse_all(text).map(&.path), "for #{text.inspect}"
    end
  end

  # The piece after a carriage return is a line of its own for the comment test.
  def test_a_comment_after_a_carriage_return_is_a_comment
    assert_equal ["a"], FilesFrom.parse_all("a\r#b\n").map(&.path)
    assert_equal ["b"], FilesFrom.parse_all("#x\rb\n").map(&.path)
    assert_equal ["a"], FilesFrom.parse_all("a\r;b\n").map(&.path)
  end

  # A list the reading side forwards keeps its comment lines as names.
  def test_a_forwarded_list_keeps_its_comment_lines
    assert_equal ["#b", "a"], FilesFrom.parse_all("#b\na\n", '\n', false).map(&.path)
    assert_equal ["a"], FilesFrom.parse_all("a\n#b\n").map(&.path)
  end

  # The refusal shows the name, so it has to show it escaped: a control byte in
  # a too-long name must not reach the terminal raw.
  def test_a_too_long_line_delimited_name_is_shown_escaped
    name = "a\x1b" + "x" * FilesFrom::MAX_NAME
    error = assert_raises(Error) { FilesFrom.parse_all("#{name}\n") }

    assert_includes error.message.to_s, "name is too long"
    assert_includes error.message.to_s, "\\#033"
    refute_includes error.message.to_s, "\x1b"
  end

  # A name is bytes, and a byte that is not UTF-8 (`\xe9`) is part of it. The
  # split must not run a regular expression over the list (that raises on
  # invalid UTF-8), and every name must come out as the bytes that went in.
  def test_an_invalid_utf8_name_comes_out_byte_for_byte_in_a_line_list
    names = FilesFrom.parse_all("caf\xe9\nn\xff\n")
    assert_equal ["caf\xe9", "n\xff"], names.map(&.path)
    assert_equal "caf\xe9".to_slice, names.first.path.to_slice
  end

  def test_an_invalid_utf8_name_is_split_on_a_carriage_return_and_a_nul
    assert_equal ["caf\xe9", "b\xff"], FilesFrom.parse_all("caf\xe9\rb\xff\n").map(&.path)
    assert_equal ["caf\xe9", "b\xff"], FilesFrom.parse_all("caf\xe9\0b\xff\n").map(&.path)
  end

  def test_an_invalid_utf8_name_is_one_entry_under_from0
    names = FilesFrom.parse_all("caf\xe9\nx\xff\0n\0", '\0')
    assert_equal ["caf\xe9\nx\xff", "n"], names.map(&.path)
    assert_equal "caf\xe9\nx\xff".to_slice, names.first.path.to_slice
  end

  # The other tests on an entry must read its bytes too: the comment test, the
  # trailing slash, the `./` prefix and the length.
  def test_an_invalid_utf8_entry_is_read_by_its_bytes
    assert_equal ["b"], FilesFrom.parse_all("#caf\xe9\nb\n").map(&.path)
    assert_equal ["#caf\xe9", "\xe9"], FilesFrom.parse_all("#caf\xe9\n\xe9\n", '\n', false).map(&.path)
    names = FilesFrom.parse_all("caf\xe9/\n./\xe9\n")
    assert_equal ["caf\xe9", "\xe9"], names.map(&.path)
    assert names.first.contents?
    refute names.last.contents?
    assert names.last.implies_root?
  end

  def test_an_invalid_utf8_too_long_name_is_shown_escaped
    name = "\xe9" + "x" * FilesFrom::MAX_NAME
    error = assert_raises(Error) { FilesFrom.parse_all("#{name}\n") }

    assert_includes error.message.to_s, "name is too long"
    assert_includes error.message.to_s, "\\#351"
    refute_includes error.message.to_s, "\xe9"
  end

  def test_an_invalid_utf8_name_from_the_connection_is_kept_whole
    names = [FilesFrom::Name.new("caf\xe9", true)]
    read = forwarded(names, framed: false)
    assert_equal "caf\xe9".to_slice, read.first.path.to_slice
    assert read.first.contents?
    assert_equal "caf\xe9", FilesFrom.parse_connection("caf\xe9").path
  end

  def test_a_nul_delimited_name_may_hold_a_control_byte
    names = FilesFrom.parse_all("a\tb\0a\nb\0", '\0')

    assert_equal ["a\tb", "a\nb"], names.map(&.path)
  end

  def test_a_forwarded_root_and_directory_spellings
    assert_equal "", FilesFrom.parse_connection(".").path
    assert FilesFrom.parse_connection(".").contents?
    assert_equal "sub", FilesFrom.parse_connection("sub/").path
    assert FilesFrom.parse_connection("sub/").contents?
    assert_equal "a/b", FilesFrom.parse_connection("a/./b").path
    refute FilesFrom.parse_connection("a/b").contents?
  end

  def test_a_forwarded_empty_name_is_refused
    error = assert_raises(ProtocolError) { FilesFrom.parse_connection("") }
    assert_includes error.message.to_s, "empty"
  end

  # A forwarded name with extra slashes folds the way a list file's names fold,
  # and stays below the transfer root: `/etc/passwd` is `etc/passwd` under it,
  # and a name that folds to nothing (`/`, `//`) is the root's contents, as
  # stock's server reads it (issue 276).
  def test_a_forwarded_name_with_a_leading_or_doubled_slash_folds_below_the_root
    {
      "/etc/passwd" => {"etc/passwd", false},
      "//a/f"       => {"a/f", false},
      "a//f"        => {"a/f", false},
      "/a"          => {"a", false},
      "/a/"         => {"a", true},
      "a//"         => {"a", true},
      "/"           => {"", true},
      "//"          => {"", true},
    }.each do |name, (path, contents)|
      parsed = FilesFrom.parse_connection(name)
      assert_equal path, parsed.path, "for #{name.inspect}"
      assert_equal contents, parsed.contents?, "for #{name.inspect}"
      refute parsed.implies_root?, "for #{name.inspect}"
    end
  end

  # A marker with nothing above it asks for the root as an implied parent, as a
  # leading `./` does: stock lists `.` for `/./a/f` (issue 276). A marker with
  # something above it, or with nothing after it, does not.
  def test_a_forwarded_leading_marker_implies_the_root
    name = FilesFrom.parse_connection("/./a/f")
    assert_equal "a/f", name.path
    assert name.implies_root?
    assert FilesFrom.parse_connection("//./a/").implies_root?
    refute FilesFrom.parse_connection("/./").implies_root?
    refute FilesFrom.parse_connection("/a/./f").implies_root?
  end

  # A `..` is refused in whatever spelling it comes, before the fold, so a
  # slash that folds it away does not let it through.
  def test_a_forwarded_dotdot_is_refused_in_every_spelling
    ["/..", "//../x", "a//../b", "/./../x", "a/..//x"].each do |name|
      error = assert_raises(ProtocolError, "for #{name.inspect}") do
        FilesFrom.parse_connection(name)
      end
      assert_includes error.message.to_s, "backtracks", "for #{name.inspect}"
    end
  end

  # The length is checked on the bytes that arrived, before the fold: a leading
  # slash that would fold away does not make a longer name acceptable.
  def test_a_forwarded_name_longer_than_a_file_list_carries_is_refused_before_the_fold
    error = assert_raises(ProtocolError) do
      FilesFrom.parse_connection("/" + "a" * FilesFrom::MAX_NAME)
    end
    assert_includes error.message.to_s, "too long"
  end

  def test_a_user_at_an_address_prefix_survives
    source = FilesFrom.parse_argument("backup@[::1]:/lists")
    assert_equal "backup@[::1]", source.host
    assert_equal "/lists", source.path
    assert_equal FilesFrom::Origin::Remote, source.origin
  end

  def test_an_unclosed_bracket_is_a_local_path
    source = FilesFrom.parse_argument("[::1/lists")
    assert_equal FilesFrom::Origin::Local, source.origin
    assert_equal "[::1/lists", source.path
  end

  def test_a_parse_of_a_comment_or_blank_is_nil
    assert_nil FilesFrom.parse("# comment")
    assert_nil FilesFrom.parse("; comment")
    assert_nil FilesFrom.parse("")
  end

  def test_a_from0_name_keeps_its_carriage_return
    names = FilesFrom.parse_all("a\r\nb\0", '\0')
    assert_equal ["a\r\nb"], names.map(&.path)
  end

  # Stock ends a list entry at a carriage return too: "a\rb" is two names, and
  # the CR of a CRLF line leaves an empty piece that is no name at all.
  def test_a_lone_carriage_return_ends_a_list_entry
    assert_equal ["a", "b", "c", "\xe9"], FilesFrom.parse_all("a\rb\r\n\r\nc\r\xe9\n").map(&.path)
  end

  # Writes `names` as a forwarded list and reads them back, framed or raw.
  private def forwarded(names : Array(FilesFrom::Name),
                        framed : Bool) : Array(FilesFrom::Name)
    sink = IO::Memory.new
    writer = Wire.new(sink)
    writer.multiplex_writes = true if framed
    FilesFrom.write_connection(writer, names)
    writer.flush
    sink.rewind

    FilesFrom.read_connection(Wire.new(sink, multiplexed: framed))
  end
end
