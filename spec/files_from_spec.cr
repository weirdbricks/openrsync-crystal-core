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

  def test_dot_components_are_resolved
    assert_equal ["b"], FilesFrom.parse_all("a/../b").map(&.path)
    assert_equal ["a/c"], FilesFrom.parse_all("./a/./x/../c").map(&.path)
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
end
