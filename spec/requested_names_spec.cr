require "./spec_helper"
require "file_utils"

# The matcher behind a pull's check of the peer's names, asked without a
# transfer: which names an argument list accounts for, and which the client's
# own filter rules would have kept out of the list. Every shape here was
# measured against stock rsync 3.5.0's sender first (spec/interop_requested_
# names_spec.cr pulls the same shapes through a real one).
class RequestedNamesTest < Minitest::Test
  include OpenRsyncCrystalCore

  # --- without --relative -----------------------------------------------------

  def test_a_plain_argument_accounts_for_its_last_component_only
    names = matcher(["wanted.txt"])

    assert names.accepts?("wanted.txt")
    refute names.accepts?(".bashrc")
    refute names.accepts?("wanted.txt.bak")

    deep = matcher(["some/dir/wanted.txt"])
    assert deep.accepts?("wanted.txt")
    refute deep.accepts?("some/dir/wanted.txt")
    refute deep.accepts?("dir")
  end

  def test_several_arguments_each_account_for_their_own_name
    names = matcher(["a.txt", "dir/b.txt", "c"])

    assert names.accepts?("a.txt")
    assert names.accepts?("b.txt")
    assert names.accepts?("c")
    refute names.accepts?("d")
  end

  def test_nothing_below_a_requested_name_is_accounted_for_without_recursion
    names = matcher(["wanted"])

    assert names.accepts?("wanted")
    refute names.accepts?("wanted/inner")
  end

  def test_recursion_accounts_for_everything_below_a_requested_name
    names = matcher(["wanted"], recursive: true)

    assert names.accepts?("wanted", directory: true)
    assert names.accepts?("wanted/inner")
    assert names.accepts?("wanted/sub/deeper/x")
    refute names.accepts?("other")
    refute names.accepts?("other/wanted")
  end

  def test_dirs_accounts_for_the_requested_name_alone
    names = matcher(["wanted"], dirs: true)

    assert names.accepts?("wanted", directory: true)
    refute names.accepts?("wanted/inner")
  end

  def test_a_trailing_slash_asks_for_the_contents_at_the_root
    names = matcher(["dir/"], recursive: true)

    assert names.accepts?(".", directory: true)
    assert names.accepts?("anything")
    assert names.accepts?("sub/deeper")
  end

  def test_the_contents_of_a_directory_stop_one_level_down_with_dirs
    names = matcher(["dir/"], dirs: true)

    assert names.accepts?(".", directory: true)
    assert names.accepts?("child")
    assert names.accepts?("sub", directory: true)
    refute names.accepts?("sub/inner")
  end

  def test_a_directory_is_skipped_without_recursion_or_dirs
    names = matcher(["dir/"])

    refute names.accepts?(".", directory: true)
    refute names.accepts?("child")
  end

  def test_every_spelling_of_the_contents_allows_any_top_level_name
    ["dir/", "dir/.", ".", "", "dir/..", "a/b/..", "dir//", "/"].each do |argument|
      names = matcher([argument], recursive: true)

      assert names.accepts?("whatever"), "argument #{argument.inspect}"
      assert names.accepts?(".", directory: true), "argument #{argument.inspect}"
    end
  end

  def test_one_argument_for_contents_does_not_widen_a_second_in_dirs_mode
    names = matcher(["dir/", "x"], dirs: true)

    assert names.accepts?("y")
    refute names.accepts?("y/z")
  end

  def test_doubled_slashes_and_dot_components_are_folded_as_stock_does
    assert matcher(["dir//sub"]).accepts?("sub")
    assert matcher(["./dir"]).accepts?("dir")
    assert matcher(["dir/./sub"]).accepts?("sub")
    assert matcher(["dir/../d2"]).accepts?("d2")
    refute matcher(["dir/../d2"]).accepts?("dir")
    assert matcher(["dir//sub//"], recursive: true).accepts?("g")
  end

  def test_a_name_with_a_dot_component_is_never_accounted_for
    names = matcher(["wanted"], recursive: true)

    refute names.accepts?("./.bashrc")
    refute names.accepts?("wanted/./x")
    refute names.accepts?("./wanted")
    refute matcher(["dir/"], recursive: true).accepts?("./.bashrc")
  end

  def test_a_trailing_slash_on_a_directory_name_is_ignored
    names = matcher(["wanted"], recursive: true)

    assert names.accepts?("wanted/", directory: true)
    refute names.accepts?("other/", directory: true)
  end

  def test_the_root_is_accounted_for_only_by_an_argument_for_contents
    refute matcher(["wanted"], recursive: true).accepts?(".", directory: true)
    refute matcher(["dir/", "."]).accepts?(".", directory: true)
    assert matcher(["dir/"], recursive: true).accepts?(".", directory: true)
    refute matcher(["dir/"], recursive: true).accepts?(".", directory: false)
  end

  # --- wildcards, escapes, ~ -------------------------------------------------

  def test_wildcards_account_for_the_names_they_match
    names = matcher(["a*.txt"])

    assert names.accepts?("a1.txt")
    assert names.accepts?("a.txt")
    refute names.accepts?("b.txt")
    refute names.accepts?("a1.log")
  end

  def test_question_mark_and_bracket_expressions
    names = matcher(["?1.txt", "[bc].txt", "[!x]y"])

    assert names.accepts?("a1.txt")
    assert names.accepts?("b.txt")
    assert names.accepts?("c.txt")
    assert names.accepts?("ay")
    refute names.accepts?("d.txt")
    refute names.accepts?("xy")
  end

  def test_a_wildcard_in_a_middle_component_leaves_the_last_to_decide
    names = matcher(["*/f"])

    assert names.accepts?("f")
    refute names.accepts?("g")
    refute names.accepts?("d/f")
  end

  def test_a_wildcard_matches_hidden_names_too
    assert matcher(["*"]).accepts?(".hid")
    assert matcher([".h*"]).accepts?(".hid")
  end

  def test_a_wildcard_argument_with_a_directory_match_walks_it
    names = matcher(["d*"], recursive: true)

    assert names.accepts?("d2", directory: true)
    assert names.accepts?("dir/sub/g")
    refute names.accepts?("e")
  end

  def test_a_backslash_escapes_a_wildcard_character
    names = matcher(["st\\*r"])

    assert names.accepts?("st*r")
    refute names.accepts?("stxr")
  end

  def test_a_name_with_wildcard_characters_matches_itself
    names = matcher(["st*r", "a?b"])

    assert names.accepts?("st*r")
    assert names.accepts?("a?b")
    assert names.accepts?("stxr")
    refute names.accepts?("ab")
  end

  def test_a_bare_tilde_stands_for_one_name_this_side_cannot_know
    names = matcher(["~"], recursive: true)

    assert names.accepts?("alice", directory: true)
    assert names.accepts?("alice/.bashrc")
    refute names.accepts?("bob", directory: true)

    assert matcher(["~user"]).accepts?("whatever")
    two = matcher(["~", "~root"])
    assert two.accepts?("one")
    assert two.accepts?("two")
    refute two.accepts?("three")
  end

  # Issue #92: a wildcard argument that happens to open with `~` is a pattern,
  # not the uncertain bare `~`/`~user` home case. Stock under --secluded-args
  # expands `~*` to the names it matches, so `wanted` is not accounted for.
  def test_a_tilde_wildcard_matches_its_pattern_instead_of_claiming_a_slot
    star = matcher(["~*"], recursive: true)
    assert star.accepts?("~alice", directory: true)
    assert star.accepts?("~alice/file")
    refute star.accepts?("wanted", directory: true)
    refute star.accepts?("wanted/file")

    query = matcher(["~?"])
    assert query.accepts?("~a")
    refute query.accepts?("~alice")
    refute query.accepts?("wanted")

    brackets = matcher(["~[ab]"])
    assert brackets.accepts?("~a")
    assert brackets.accepts?("~b")
    refute brackets.accepts?("~c")
    refute brackets.accepts?("wanted")

    # A tilde with a wildcard in a later component is still an unknown home.
    relative = matcher(["~/~*"], relative: true)
    assert relative.accepts?("wanted")
  end

  def test_a_tilde_path_is_decided_by_its_last_component
    names = matcher(["~/wanted"])

    assert names.accepts?("wanted")
    refute names.accepts?("other")
    assert matcher(["~/"], recursive: true).accepts?("anything")
  end

  # --- --relative -------------------------------------------------------------

  def test_relative_accounts_for_the_whole_path_and_its_parents_as_directories
    names = matcher(["a/b"], relative: true, recursive: true)

    assert names.accepts?("a", directory: true)
    refute names.accepts?("a", directory: false)
    assert names.accepts?("a/b")
    assert names.accepts?("a/b/c/d")
    refute names.accepts?("a/c")
    refute names.accepts?("a/c", directory: true)
    refute names.accepts?("b")
    refute names.accepts?("c")
  end

  def test_relative_without_recursion_stops_at_the_argument
    names = matcher(["a/b/x"], relative: true)

    assert names.accepts?("a", directory: true)
    assert names.accepts?("a/b", directory: true)
    assert names.accepts?("a/b/x")
    refute names.accepts?("a/b/x/y")
    refute names.accepts?("a/b/y")
  end

  def test_a_slash_dot_slash_pivot_starts_the_path_after_it
    names = matcher(["a/./b/c"], relative: true, recursive: true)

    assert names.accepts?("b", directory: true)
    assert names.accepts?("b/c")
    assert names.accepts?("b/c/leaf")
    refute names.accepts?("a", directory: true)
    refute names.accepts?("a/b/c")

    last = matcher(["a/b/./c"], relative: true, recursive: true)
    assert last.accepts?("c", directory: true)
    refute last.accepts?("b", directory: true)
  end

  # Issue #128: a second `/./` leaves `./` behind after the first marker, so
  # the sender writes the root `.` along with the rest of the path. The
  # matcher used to split at the last marker and reject `.`.
  def test_repeated_slash_dot_slash_pivots_bring_the_root_along
    first = matcher(["a/././b/c"], relative: true, recursive: true)
    assert first.accepts?(".", directory: true)
    assert first.accepts?("b", directory: true)
    assert first.accepts?("b/c")
    assert first.accepts?("b/c/leaf")
    refute first.accepts?("a", directory: true)
    refute first.accepts?("a/b/c")

    second = matcher(["a/b/././c"], relative: true, recursive: true)
    assert second.accepts?(".", directory: true)
    assert second.accepts?("c", directory: true)
    assert second.accepts?("c/leaf")
    refute second.accepts?("b", directory: true)

    more = matcher(["a/./././b/c"], relative: true, recursive: true)
    assert more.accepts?(".", directory: true)
    assert more.accepts?("b/c")
    refute more.accepts?("c")

    leading = matcher(["./a/././b/c"], relative: true, recursive: true)
    assert leading.accepts?(".", directory: true)
    assert leading.accepts?("b/c")
  end

  def test_a_trailing_pivot_asks_for_the_contents_at_the_root
    names = matcher(["a/b/./"], relative: true, recursive: true)

    assert names.accepts?(".", directory: true)
    assert names.accepts?("x")
    assert names.accepts?("c/leaf")
  end

  def test_a_leading_dot_slash_brings_the_root_along
    names = matcher(["./a//b///c"], relative: true, recursive: true)

    assert names.accepts?(".", directory: true)
    assert names.accepts?("a", directory: true)
    assert names.accepts?("a/b", directory: true)
    assert names.accepts?("a/b/c")
    refute names.accepts?("a/d")
    refute matcher(["a/b"], relative: true).accepts?(".", directory: true)
  end

  def test_a_trailing_slash_dot_is_the_contents_of_the_directory
    names = matcher(["a/b/c/."], relative: true, recursive: true)

    assert names.accepts?("a", directory: true)
    assert names.accepts?("a/b/c", directory: true)
    assert names.accepts?("a/b/c/leaf")
    refute names.accepts?("x")
  end

  def test_leading_slashes_of_an_argument_are_dropped
    names = matcher(["/tmp/x/a/b"], relative: true)

    assert names.accepts?("tmp", directory: true)
    assert names.accepts?("tmp/x/a", directory: true)
    assert names.accepts?("tmp/x/a/b")
    refute names.accepts?("a/b")
  end

  def test_relative_dirs_reach_one_level_into_a_directory_asked_for_with_its_contents
    plain = matcher(["a/b"], relative: true, dirs: true)
    assert plain.accepts?("a/b", directory: true)
    refute plain.accepts?("a/b/x")

    contents = matcher(["a/b/"], relative: true, dirs: true)
    assert contents.accepts?("a/b/x")
    assert contents.accepts?("a/b/c", directory: true)
    refute contents.accepts?("a/b/c/leaf")
  end

  def test_relative_wildcards_match_component_by_component
    names = matcher(["a/*/x"], relative: true)

    assert names.accepts?("a", directory: true)
    assert names.accepts?("a/b", directory: true)
    assert names.accepts?("a/anything/x")
    refute names.accepts?("a/b", directory: false)
    refute names.accepts?("a/b/y")
    refute names.accepts?("a/b/c/x")
  end

  def test_relative_wildcard_at_the_end_walks_what_it_matches
    names = matcher(["a/b*"], relative: true, recursive: true)

    assert names.accepts?("a", directory: true)
    assert names.accepts?("a/bc/x/y")
    refute names.accepts?("a/c")
  end

  def test_relative_with_a_tilde_cannot_be_known
    names = matcher(["~/x"], relative: true)

    assert names.accepts?("home/me/x")
    assert names.accepts?("anything")
  end

  def test_relative_duplicates_merge
    names = matcher(["a/b", "a/b/", "a"], relative: true, dirs: true)

    assert names.accepts?("a/b/x")
    assert names.accepts?("a", directory: true)
    refute names.accepts?("a/other")
  end

  # --- --files-from ------------------------------------------------------------

  def test_listed_names_are_the_arguments_relative_to_the_source_directory
    list = [FilesFrom::Name.new("a/b/x", false), FilesFrom::Name.new("d2", false)]

    relative = matcher(["/src/"], relative: true, files_from: true, listed: list)
    assert relative.accepts?("a", directory: true)
    assert relative.accepts?("a/b", directory: true)
    assert relative.accepts?("a/b/x")
    assert relative.accepts?("d2", directory: true)
    refute relative.accepts?("x")
    refute relative.accepts?("a/b/y")
    refute relative.accepts?(".bashrc")

    flat = matcher(["/src/"], files_from: true, listed: list)
    assert flat.accepts?("x")
    assert flat.accepts?("d2", directory: true)
    refute flat.accepts?("a/b/x")
    refute flat.accepts?(".bashrc")
  end

  def test_a_listed_directory_walks_with_recursion_and_one_level_otherwise
    list = [FilesFrom::Name.new("ex", true), FilesFrom::Name.new("d2", false)]

    deep = matcher(["/src/"], relative: true, recursive: true, files_from: true, listed: list)
    assert deep.accepts?("ex/in/z")
    assert deep.accepts?("d2/h")

    shallow = matcher(["/src/"], relative: true, files_from: true, listed: list)
    assert shallow.accepts?("ex/k")
    assert shallow.accepts?("ex/in", directory: true)
    refute shallow.accepts?("ex/in/z")
    refute shallow.accepts?("d2/h")
  end

  def test_a_listed_directory_without_relative_brings_its_contents_to_the_root
    list = [FilesFrom::Name.new("ex", true)]

    names = matcher(["/src/"], files_from: true, listed: list)
    assert names.accepts?(".", directory: true)
    assert names.accepts?("k")
    assert names.accepts?("in", directory: true)
  end

  def test_the_source_directory_itself_in_a_list_asks_for_its_contents
    list = [FilesFrom::Name.new("", true)]

    names = matcher(["/src/"], relative: true, recursive: true, files_from: true, listed: list)
    assert names.accepts?(".", directory: true)
    assert names.accepts?("anything")
  end

  # Under --relative a listed name is held to the part below its marker, as an
  # argument is: `a/./b/x` accepts `b` (implied) and `b/x`, and not `a`.
  def test_a_listed_relative_root_marker_accepts_only_what_follows_it
    list = [FilesFrom::Name.new("a/b/x", false, false, "a", "b/x")]

    names = matcher(["/src/"], relative: true, files_from: true, listed: list)
    assert names.accepts?("b", directory: true)
    assert names.accepts?("b/x")
    refute names.accepts?("a", directory: true)
    refute names.accepts?("a/b/x")
  end

  # `a/././b/x` brings the transfer root along as an implied parent, as `./a`
  # does for a listed name.
  def test_a_listed_dot_after_the_marker_accepts_the_root
    list = [FilesFrom::Name.new("a/b/x", false, true, "a", "b/x")]

    names = matcher(["/src/"], relative: true, files_from: true, listed: list)
    assert names.accepts?(".", directory: true)
    assert names.accepts?("b", directory: true)
    assert names.accepts?("b/x")
  end

  # `a/./b/` asks for the contents of `b`, which sit at the top below the marker.
  def test_a_listed_contents_below_the_marker_are_accepted
    list = [FilesFrom::Name.new("a/b", true, false, "a", "b")]

    names = matcher(["/src/"], relative: true, files_from: true, listed: list)
    assert names.accepts?("b", directory: true)
    assert names.accepts?("b/x")
    refute names.accepts?("a", directory: true)
  end

  def test_a_listed_name_is_not_a_pattern
    list = [FilesFrom::Name.new("a*", false)]

    names = matcher(["/src/"], files_from: true, listed: list)
    assert names.accepts?("a*")
    refute names.accepts?("abc")
  end

  def test_a_list_on_the_far_host_leaves_the_arguments_unchecked
    names = matcher(["/src/"], relative: true, files_from: true)

    assert names.accepts?("anything", directory: false)
    assert names.accepts?("deep/er/name")
  end

  def test_a_list_on_the_far_host_still_holds_the_names_to_the_filters
    rules = Rules.new
    rules.add("- *.log")
    names = matcher(["/src/"], relative: true, files_from: true, rules: rules)

    assert names.accepts?("a/keep.txt")
    refute names.accepts?("a/debug.log")
    # A directory may be an implied parent, which stock's receiver refuses too.
    refute names.accepts?("a.log", directory: true)
  end

  # --- --delete-missing-args and --list-only ------------------------------------

  def test_a_typeless_entry_is_accounted_for_like_an_argument
    names = matcher(["gone", "dir/gone2"])

    assert names.accepts?("gone", typeless: true)
    assert names.accepts?("gone2", typeless: true)
    refute names.accepts?("other", typeless: true)
    refute matcher(["gone"], recursive: true).accepts?("gone/inner", typeless: true)
    refute matcher(["dir/"], recursive: true).accepts?("x", typeless: true)
    refute names.accepts?(".", typeless: true)

    relative = matcher(["a/gone"], relative: true)
    assert relative.accepts?("a/gone", typeless: true)
    refute relative.accepts?("a", typeless: true)
  end

  def test_list_only_reaches_one_level_like_dirs
    names = matcher(["dir/"], list_only: true)

    assert names.accepts?(".", directory: true)
    assert names.accepts?("f")
    refute names.accepts?("sub/g")
  end

  # --- the filter rules --------------------------------------------------------

  def test_an_excluded_name_is_refused
    rules = rules_of("- *.log")
    names = matcher(["dir/"], recursive: true, rules: rules)

    assert names.accepts?("a.txt")
    refute names.accepts?("debug.log")
    refute names.accepts?("sub/debug.log")
    assert names.accepts?("sub/keep")
  end

  # Issue #27: stock lets a leading `**/` match nothing, so the sender never
  # offers a top-level name such a rule hides and the check must refuse it.
  def test_a_leading_double_star_rule_refuses_top_level_names_too
    names = matcher(["dir/"], recursive: true, rules: rules_of("- **/secret*", "- **/*.key"))

    refute names.accepts?("secret.txt")
    refute names.accepts?("top.key")
    refute names.accepts?("sub/secret2")
    assert names.accepts?("keep.txt")

    dirs = matcher(["dir/"], recursive: true, rules: rules_of("- **/cache/"))
    refute dirs.accepts?("cache", directory: true)
    refute dirs.accepts?("cache/c")
    assert dirs.accepts?("cache", directory: false)
  end

  # What is selected is what stock selects, in both directions: a negated rule
  # holds back every name its pattern does not match, `f**r` reaches across
  # separators, and `fo?/***` leaves a file called `foo` alone.
  def test_the_check_refuses_what_stock_filters_out
    negated = matcher(["dir/"], recursive: true, rules: rules_of("+ */", "-! a*/*b"))
    refute negated.accepts?("a")
    refute negated.accepts?("B")
    assert negated.accepts?("a_d", directory: true)
    assert negated.accepts?("a_d/xb")

    across = matcher(["dir/"], recursive: true, rules: rules_of("- f**r"))
    refute across.accepts?("foo.bak/a/bar")
    assert across.accepts?("foo.bak/b")

    leading = matcher(["dir/"], recursive: true, rules: rules_of("- fo?/***"))
    assert leading.accepts?("foo")
    refute leading.accepts?("foo", directory: true)
    refute leading.accepts?("foo/x")
  end

  def test_an_explicitly_named_argument_is_filtered_too
    names = matcher(["a1.txt", "a2.txt"], rules: rules_of("- a1.txt"))

    refute names.accepts?("a1.txt")
    assert names.accepts?("a2.txt")
  end

  def test_a_name_below_an_excluded_directory_is_refused
    names = matcher(["dir/"], recursive: true, rules: rules_of("- cache/"))

    refute names.accepts?("cache", directory: true)
    refute names.accepts?("cache/x")
    refute names.accepts?("sub/cache/x/y")
    assert names.accepts?("cache", directory: false)
    assert names.accepts?("sub/other/x")
  end

  def test_the_requested_directory_itself_is_filtered_and_so_is_what_is_below_it
    names = matcher(["dir"], recursive: true, rules: rules_of("- dir"))

    refute names.accepts?("dir", directory: true)
    refute names.accepts?("dir/f")
  end

  def test_a_pattern_with_a_slash_sees_the_name_as_the_sender_does
    # The sender matches names relative to the transfer root, so under `ex/`
    # the name is `in` and a rule for `ex/in` does not apply.
    names = matcher(["ex/"], recursive: true, rules: rules_of("- ex/in"))

    assert names.accepts?("in", directory: true)
    anchored = matcher(["dir/"], recursive: true, rules: rules_of("- /top"))
    refute anchored.accepts?("top")
    assert anchored.accepts?("sub/top")
  end

  def test_includes_and_excludes_are_taken_in_order
    names = matcher(["dir/"], recursive: true, rules: rules_of("+ keep.log", "- *.log"))

    assert names.accepts?("keep.log")
    refute names.accepts?("other.log")

    reversed = matcher(["dir/"], recursive: true, rules: rules_of("- *.log", "+ keep.log"))
    refute reversed.accepts?("keep.log")
  end

  def test_an_include_that_keeps_a_directory_does_not_keep_what_is_below_it
    rules = rules_of("+ sub/", "+ g", "- *")
    names = matcher(["dir/"], recursive: true, rules: rules)

    assert names.accepts?("sub", directory: true)
    assert names.accepts?("sub/g")
    refute names.accepts?("sub/other")
    refute names.accepts?("f")
  end

  def test_the_transfer_root_is_never_filtered
    names = matcher(["dir/"], recursive: true, rules: rules_of("- *"))

    assert names.accepts?(".", directory: true)
    refute names.accepts?("f")
  end

  # A per-directory merge switches stock's name check off wherever it sits, and
  # when a later clear retired it (measured at 31): a name an exclude names is
  # taken whichever side of the merge the exclude is on.
  def test_a_per_directory_rule_anywhere_switches_the_name_check_off
    after = matcher(["dir/"], recursive: true, rules: rules_of(": .rules", "- *.log"))
    assert after.accepts?("debug.log")

    before = matcher(["dir/"], recursive: true, rules: rules_of("- *.log", ": .rules"))
    assert before.accepts?("debug.log")
    assert before.accepts?("a.txt")

    cleared = Rules.new
    cleared.add(": .rules")
    cleared.add("!")
    cleared.add("- *.log")
    assert matcher(["dir/"], recursive: true, rules: cleared).accepts?("debug.log")
  end

  # `-C` adds a per-directory merge, which switches stock's name check off
  # whatever comes before it: an exclude before `-C` does not refuse a name
  # (measured at 27 and 31, from stock's sender).
  def test_cvs_exclude_switches_the_name_check_off_whatever_comes_before
    rules = Rules.new
    rules.add("- mine")
    rules.add_cvs_exclude
    names = matcher(["dir/"], recursive: true, rules: rules)

    assert names.accepts?("mine")
    assert names.accepts?("thing.o")
  end

  # Stock's client asks no question about a name once the rules hold a
  # per-directory merge: wherever it sits, whatever its modifiers, and even
  # when a later clear retired it. A plain `merge` does not switch it off
  # (measured at 27 to 31, with `-C`, `:C`, `dir-merge`, `:r`, `:s`, `:-`,
  # `:n` and `!`).
  def test_a_per_directory_merge_anywhere_switches_the_name_check_off
    [
      ["- gone", "dir-merge .r"],
      ["dir-merge .r", "- gone"],
      ["- gone", ":r .r"],
      ["dir-merge .r", "!", "- gone"],
      ["- gone", "dir-merge .r", "!"],
    ].each do |lines|
      rules = Rules.new
      lines.each { |line| rules.add(line) }
      names = matcher(["gone"], rules: rules)
      names.check!(FileEntry.new("gone", mode: 0_u32))
    end

    dir = File.join(Dir.tempdir, "requested-merge-#{Random::Secure.hex(4)}")
    Dir.mkdir_p(dir)
    file = File.join(dir, "rules")
    File.write(file, "# none\n")
    names = matcher(["gone"], rules: rules_of("- gone", "merge #{file}"))
    error = assert_raises(RefusedName) { names.check!(FileEntry.new("gone", mode: 0_u32)) }
    assert_match(/excluded file-list name: gone$/, error.message.to_s)
  ensure
    FileUtils.rm_rf(dir) if dir
  end

  # The argument half of the check is not switched off by a per-directory
  # merge: a name no argument accounts for is refused with `-C` too, as a
  # hostile sender's `.bashrc` was (the class of CVE-2022-29154).
  def test_a_per_directory_merge_still_refuses_an_unrequested_name
    rules = Rules.new
    rules.add_cvs_exclude
    names = matcher(["wanted"], rules: rules)

    error = assert_raises(RefusedName) { names.check_name!(".bashrc", false) }
    assert_match(/unrequested file-list name: \.bashrc/, error.message.to_s)
  end

  def test_rules_a_sender_does_not_act_on_are_ignored
    rules = rules_of("P protected", "R risked", "-x xattr.*")
    names = matcher(["dir/"], recursive: true, rules: rules)

    assert names.accepts?("protected")
    assert names.accepts?("risked")
    assert names.accepts?("xattr.name")
  end

  def test_sender_side_rules_apply
    rules = rules_of("H hidden", "S shown", "- *")
    names = matcher(["dir/"], recursive: true, rules: rules)

    refute names.accepts?("hidden")
    assert names.accepts?("shown")
  end

  def test_perishable_rules_still_exclude_what_is_sent
    names = matcher(["dir/"], recursive: true, rules: rules_of("-p *.tmp"))

    refute names.accepts?("a.tmp")
  end

  # A typeless name is held to the rules as a name (stock's client refuses it
  # under `- gone`), and an implied parent is held as a directory.
  def test_typeless_entries_are_held_to_the_rules_and_implied_parents_are
    rules = rules_of("- a", "- gone")
    names = matcher(["a/b", "gone"], relative: true, rules: rules)

    refute names.accepts?("a", directory: true)
    assert names.accepts?("a/b")
    refute names.accepts?("gone", typeless: true)
    refute names.accepts?("gone")
  end

  def test_an_excluded_implied_parent_is_refused_under_relative
    names = matcher(["a/b/x"], relative: true, recursive: true, rules: rules_of("- /a/"))

    refute names.accepts?("a", directory: true)
    refute names.accepts?("a/b", directory: true)
  end

  def test_an_excluded_inner_implied_parent_is_refused_and_its_parent_is_not
    rules = rules_of("- b/")
    names = matcher(["a/b/x"], relative: true, recursive: true, rules: rules)

    assert names.accepts?("a", directory: true)
    refute names.accepts?("a/b", directory: true)
  end

  def test_the_argument_is_asked_about_from_its_own_depth_down_under_relative
    # The walk below `a/b` is held to the rules; `a` is an entry of its own,
    # asked about when it arrives, so the name below it is not checked again.
    names = matcher(["a/b"], relative: true, recursive: true, rules: rules_of("- a/"))

    assert names.accepts?("a/b")
    assert names.accepts?("a/b/c")
  end

  def test_a_directory_below_the_argument_is_asked_about_under_relative
    names = matcher(["a/b"], relative: true, recursive: true, rules: rules_of("- /a/b/c/"))

    assert names.accepts?("a/b/d")
    refute names.accepts?("a/b/c/x")
    refute names.accepts?("a/b/c", directory: true)
  end

  def test_no_rules_no_check
    names = matcher(["dir/"], recursive: true)

    assert names.accepts?("anything.log")
  end

  def test_filters_do_not_disturb_the_per_directory_state
    Dir.mkdir_p(File.join(Dir.tempdir, "requested-state"))
    dir = File.join(Dir.tempdir, "requested-state", Random::Secure.hex(4))
    Dir.mkdir_p(dir)
    File.write(File.join(dir, ".rules"), "- walked\n")
    rules = Rules.new
    rules.add("- *.log")
    rules.add(": .rules")
    rules.dir_push(dir)

    # The merge switches the name check off, so the `- *.log` before it is not
    # asked; what this test holds is the per-directory state either way.
    names = matcher(["dir/"], recursive: true, rules: rules)
    assert names.accepts?("a.log")
    assert names.accepts?("walked")

    assert_equal -1, rules.match("walked", false, Side::Sender)
    rules.dir_pop(dir)
    assert_equal 0, rules.match("walked", false, Side::Sender)
  ensure
    FileUtils.rm_rf(dir) if dir
  end

  # --- the switch --------------------------------------------------------------

  def test_nil_sources_trust_the_senders_names
    names = RequestedNames.new(nil, Options.new, rules_of("- *.log"))

    refute names.enabled?
    assert names.accepts?(".bashrc")
    assert names.accepts?("debug.log")
  end

  def test_an_empty_source_list_accounts_for_nothing
    refute matcher([] of String).accepts?("x")
  end

  def test_the_refusal_names_the_entry
    names = matcher(["wanted"], rules: rules_of("- *.log"))

    error = assert_raises(RefusedName) { names.check_name!(".bashrc", false) }
    assert_match(/unrequested file-list name: \.bashrc/, error.message.to_s)
    assert_equal Server::EXIT_UNSUPPORTED, error.exit_status

    other = matcher(["dir/"], recursive: true, rules: rules_of("- *.log"))
    error = assert_raises(RefusedName) { other.check_name!("debug.log", false) }
    assert_match(/excluded file-list name: debug\.log/, error.message.to_s)
    assert_equal 4, error.exit_status
  end

  def test_check_reads_an_entry
    names = matcher(["wanted"])

    names.check!(FileEntry.new("wanted", mode: 0o100644_u32))
    assert_raises(ProtocolError) { names.check!(FileEntry.new("x", mode: 0o100644_u32)) }
    names.check!(FileEntry.new("wanted", mode: 0_u32))
  end

  # A typeless name (a missing argument under --delete-missing-args) is held to
  # the rules as a name: stock's client refuses it when a `-`, `-s` or `H` rule
  # excludes it, and lets a `-r`, `P` or `R` rule through (measured at 27 and
  # 31, from stock's sender).
  def test_a_typeless_name_an_exclude_rule_names_is_refused
    ["- gone", "-s gone", "H gone"].each do |line|
      names = matcher(["gone"], rules: rules_of(line))
      error = assert_raises(RefusedName) { names.check!(FileEntry.new("gone", mode: 0_u32)) }
      assert_match(/excluded file-list name: gone$/, error.message.to_s, line)
    end

    ["-r gone", "P gone", "R gone"].each do |line|
      names = matcher(["gone"], rules: rules_of(line))
      names.check!(FileEntry.new("gone", mode: 0_u32))
    end
  end

  # Below the first chunk of an incremental list stock's client does not ask a
  # typeless name about the rules (measured at 30 and 31 with -r, from stock's
  # sender); the first chunk does. The check of a name in a segment is told so
  # by the chunk it arrived in.
  def test_a_typeless_name_in_an_incremental_segment_is_not_asked_about_the_rules
    names = matcher(["sub/gone"], relative: true, recursive: true, rules: rules_of("- gone"))
    typeless = FileEntry.new("sub/gone", mode: 0_u32)

    names.check!(typeless, segment: true)
    error = assert_raises(RefusedName) { names.check!(typeless) }
    assert_match(/excluded file-list name: sub\/gone$/, error.message.to_s)
  end

  # A listed contents name without --relative (`a/b/`) brings the transfer root
  # along as `.`, as stock sends it (issue 271), and only that one: a list of
  # files, or of bare directories, does not account for `.`.
  def test_a_listed_contents_name_without_relative_accepts_the_root
    names = matcher(["/src/"], files_from: true, listed: [FilesFrom::Name.new("a/b", true)])

    assert names.accepts?(".", directory: true)
    assert names.accepts?("f")
    refute names.accepts?(".")
  end

  def test_a_listed_file_or_bare_directory_does_not_account_for_the_root
    files = matcher(["/src/"], files_from: true, listed: [FilesFrom::Name.new("a/b/f", false)])
    refute files.accepts?(".", directory: true)

    bare = matcher(["/src/"], files_from: true, listed: [FilesFrom::Name.new("a/b", false)])
    refute bare.accepts?(".", directory: true)
  end

  # --- helpers -----------------------------------------------------------------

  private def rules_of(*lines : String) : Rules
    rules = Rules.new
    lines.each { |line| rules.add(line) }
    rules
  end

  private def matcher(sources : Array(String), recursive : Bool = false, dirs : Bool = false,
                      relative : Bool = false, files_from : Bool = false,
                      list_only : Bool = false, rules : Rules = Rules.new,
                      listed : Array(FilesFrom::Name)? = nil) : RequestedNames
    options = Options.new(recursive: recursive, dirs: dirs, relative: relative,
      files_from: files_from, list_only: list_only)
    RequestedNames.new(sources, options, rules, listed)
  end
end

class OpenRsyncCrystalCore::RequestedNames
  # Whether the check lets a name through, for the specs.
  def accepts?(name : String, directory : Bool = false, typeless : Bool = false) : Bool
    check_name!(name, directory, typeless)
    true
  rescue ProtocolError
    false
  end
end
