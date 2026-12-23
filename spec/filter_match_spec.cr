require "./spec_helper"
require "file_utils"

# What a filter rule selects, measured against stock rsync 3.5.0 (issues #27
# and #38). Each expected list below is what stock leaves out of the same tree
# for the same rules; spec/interop_filter_match_spec.cr runs stock again to
# prove it, and compares random rule sets besides.
class FilterMatchTest < Minitest::Test
  include OpenRsyncCrystalCore

  FILES = %w[a B foo foo.bak/a/bar/f foo.bak/b sub/secret2 sub/x/k secret.txt top.key
    cache/c a_d/b.c/z a_d/xb a_d/b b.c d.c/e.c/f.c d.c/e.c/g]

  @root : String = ""
  @everything : Array(String)?
  @scheduled = [] of String
  @held = [] of String

  def setup
    @root = File.join(Dir.tempdir, "openrsync-filter-match-#{Random::Secure.hex(6)}")
    FILES.each do |name|
      path = File.join(@root, "src", name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, "x")
    end
    Dir.mkdir_p(File.join(@root, "src", "secret_d"))
  end

  def teardown
    FileUtils.rm_rf(@root)
  end

  # --- #27: a leading `**/` also matches at the top ----------------------------

  def test_a_leading_double_star_matches_top_level_names
    assert_excluded %w[secret.txt secret_d sub/secret2], ["- **/secret*"], among: %w[secret.txt sub/secret2 secret_d foo]
    assert_excluded %w[top.key], ["- **/*.key"], among: %w[top.key secret.txt]
    assert_excluded %w[cache cache/c], ["- **/cache/"], among: %w[cache cache/c sub]
  end

  def test_a_leading_double_star_needs_something_after_it
    # `**/**/x` is `**/` then `**/x`, which wants a directory before the name.
    assert_excluded %w[sub/x sub/x/k], ["- **/**/x"], among: %w[sub/x sub/x/k sub]
    # What is left of `**/***` is `***`, which is a name rule and no directory rule.
    assert_excluded %w[B a foo], ["- **/***"], among: %w[B a foo]
  end

  # --- #38: negated and multi-part rules, `***`, `**` inside a name ------------

  def test_a_negated_rule_holds_back_names_too_short_for_its_pattern
    assert_equal %w[B a a_d/b.c/z b.c cache/c d.c/e.c/f.c d.c/e.c/g foo
      foo.bak/a/bar/f foo.bak/b secret.txt sub/secret2 sub/x/k top.key],
      excluded(["+ */", "-! a*/*b"])
    assert_equal %w[B a a_d/b a_d/b.c/z a_d/xb b.c cache/c d.c/e.c/f.c d.c/e.c/g foo
      foo.bak/a/bar/f foo.bak/b secret.txt sub/secret2 sub/x/k top.key],
      excluded(["+ */", "-! *.c/*.c/"])
    # With nothing to keep a directory open, everything goes.
    assert_equal sent(["-! a*/*b"]).size, 0
  end

  def test_a_double_star_inside_a_name_reaches_across_separators
    assert_excluded %w[foo.bak/a/bar foo.bak/a/bar/f], ["- f**r"],
      among: %w[foo.bak/a/bar foo.bak/a/bar/f foo.bak/b]
  end

  def test_a_directory_rule_with_triple_star_leaves_a_file_alone
    assert_excluded [] of String, ["- fo?/***"], among: %w[foo]
  end

  def test_a_triple_star_rule_for_directories_only
    assert_excluded %w[foo.bak/a foo.bak/a/bar foo.bak/a/bar/f], ["- a/***/"],
      among: %w[a foo.bak/a foo.bak/a/bar foo.bak/a/bar/f foo.bak/b]
  end

  def test_an_unclosed_bracket_selects_nothing
    assert_excluded [] of String, ["- [a"], among: %w[a B foo]
  end

  # A backslash is a quote only in a pattern that has a wildcard.
  def test_a_backslash_is_kept_by_a_pattern_with_no_wildcard
    File.write(File.join(@root, "src", "back\\slash"), "x")
    assert_excluded %w[back\\slash], ["- back\\slash"], among: %w[back\\slash a]
  end

  # --- the delete side ---------------------------------------------------------

  def test_a_protected_name_keeps_the_directories_above_it
    assert_equal %w[a a/b a/b/keep], survivors(["P keep"], false)
    assert_equal %w[a a/b a/b/keep], survivors(["P keep"], true)
    # A directory that cannot go is not scheduled, nor is the one above it.
    refute_includes @scheduled, "a"
    refute_includes @scheduled, "a/b"
    assert_equal %w[a a/b], @held.sort
    assert_includes @scheduled, "a/b/other"
    assert_includes @scheduled, "a/c"
  end

  def test_delete_excluded_removes_excluded_names_but_not_protected_ones
    assert_equal %w[keep.o keep.o/in x x.o x/y.o], survivors(["- *.o", "P keep.o"], false)
    assert_equal %w[keep.o keep.o/in], survivors(["- *.o", "P keep.o"], true)
    assert_equal %w[keep.o keep.o/in x x.o x/y.o], survivors(["- *.o"], false)
    assert_equal [] of String, survivors(["- *.o"], true)
  end

  # Issue 42: a rule that names both sides survives `--delete-excluded`, which
  # takes away what an exclude that names neither side hides.
  def test_delete_excluded_keeps_what_a_rule_naming_both_sides_hides
    kept = %w[keep.o keep.o/in x x.o x/y.o]
    assert_equal kept, survivors(["-rs *.o"], true)
    assert_equal kept, survivors(["-sr *.o"], true)
    assert_equal kept, survivors(["-rs *.o"], false)
    assert_equal [] of String, survivors(["-s *.o"], true)
    assert_equal [] of String, survivors(["+rs *.o"], true)
    assert_equal %w[keep.o keep.o/in x x.o x/y.o], survivors(["-r *.o"], true)
    assert_equal [] of String, survivors(["- *.o"], true)
    assert_equal %w[keep.o keep.o/in], survivors(["-rs *.o", "+rs keep.o"], true).select(&.starts_with?("keep"))
  end

  # What a sender writes to a receiver of `--delete-excluded`: the rules that
  # name a side and the per-directory directives a receiver may use, and none
  # of the plain excludes and includes it deletes by (measured against stock).
  def test_a_sender_under_delete_excluded_writes_what_stock_writes
    {"-rs *.o" => "-sr *.o", "+rs *.o" => "+sr *.o", "-r *.o" => "P *.o", "R *.o" => "R *.o",
     "- *.o" => "", "+ *.o" => "", "-s *.o" => "", ": .f" => ": .f", ":rs .f" => ":sr .f",
     ":r .f" => ":r .f", ":s .f" => "", ":- .f" => "", ":+ .f" => ""}.each do |line, sent|
      assert_equal sent, sent_by_sender(line, true), "#{line} under --delete-excluded"
    end
    assert_equal "- *.o", sent_by_sender("- *.o", false)
    assert_equal ":- .f", sent_by_sender(":- .f", false)
    assert_equal "", sent_by_sender(":s .f", false)
  end

  # The letters on a directive reach the rules its file holds, so `:r` makes
  # them protect rules, which hide nothing from a sender.
  def test_a_dir_merge_hands_its_side_letters_to_the_rules_in_its_file
    dir = File.join(@root, "merged")
    Dir.mkdir_p(dir)
    File.write(File.join(dir, ".f"), "- *.o\n")
    {":r .f" => {false, true}, ":s .f" => {true, false}, ":rs .f" => {true, true},
     ": .f" => {true, true}}.each do |line, (sender, receiver)|
      rules = Rules.new
      rules.add(line)
      rules.dir_push(dir)
      assert_equal sender, rules.match("x.o", false, Side::Sender) == -1, "#{line} for a sender"
      assert_equal receiver, rules.match("x.o", false, Side::Receiver) == -1, "#{line} for a receiver"
    end
  end

  def test_a_leading_double_star_hides_a_top_level_name_from_a_deletion
    assert_equal %w[x.o], survivors(["- **/x.o"], false, ignore: %w[a keep.o x plain])
  end

  # --- hostile patterns --------------------------------------------------------

  # A matcher that backtracks takes longer than the age of the universe on
  # these; the walk over pattern positions is the pattern times the name.
  def test_a_pattern_of_many_stars_against_a_near_miss_is_not_exponential
    name = "a" * 4000
    started = Time.instant
    refute RMatch.matches?("*a" * 100 + "b", name)
    refute RMatch.matches?("**a" * 100 + "b", name)
    refute RMatch.matches?("**/" + "*a" * 100 + "b", "a/" * 2000, floating: true)
    refute RMatch.matches?("[[:alpha:]]" * 500 + "b", name)
    assert (Time.instant - started) < 10.seconds
  end

  def test_a_hostile_rule_is_not_exponential_through_the_rule_list
    rules = rules_of("- " + "*a" * 60 + "b", "- **/" + "**/*a" * 30 + "b")
    path = ("a" * 20 + "/") * 40 + "a"
    started = Time.instant
    assert_equal 0, rules.match(path, false, Side::Sender)
    assert (Time.instant - started) < 10.seconds
  end

  # --- helpers -----------------------------------------------------------------

  private def rules_of(*lines : String) : Rules
    rules = Rules.new
    rules.base = File.join(@root, "src")
    lines.each { |line| rules.add(line) }
    rules
  end

  private def sent(lines : Array(String)) : Array(String)
    rules = Rules.new
    rules.base = File.join(@root, "src")
    lines.each { |line| rules.add(line) }
    nodes = LocalTree.scan([File.join(@root, "src") + "/"], recursive: true, rules: rules)
    names = nodes.map(&.entry.name.rchop('/')).reject(&.==("."))
    names.sort!
  end

  private def everything : Array(String)
    @everything ||= sent([] of String)
  end

  # What the rules keep out of the transfer.
  private def excluded(lines : Array(String)) : Array(String)
    (everything - sent(lines)).sort
  end

  # `among` limits the check to names the case is about.
  private def assert_excluded(expected : Array(String), lines : Array(String),
                              among : Array(String)) : Nil
    actual = excluded(lines).select { |name| among.includes?(name) }
    assert_equal expected.sort, actual, "rules #{lines.inspect}"
  end

  # The rules a client sender puts on the wire for one filter line.
  private def sent_by_sender(line : String, delete_excluded : Bool) : String
    rules = Rules.new
    rules.add(line)
    bytes = IO::Memory.new
    rules.write(Wire.new(bytes), Side::Sender, 31, delete_excluded)
    bytes.to_s.gsub(/[^ -~]+/, "|").strip('|')
  end

  # What is left in a sink after a deletion with an empty source, as `d/` holds
  # it after stock's `--delete` run on the same layout.
  private def survivors(lines : Array(String), delete_excluded : Bool,
                        ignore : Array(String) = [] of String) : Array(String)
    source = File.join(@root, "empty")
    sink = File.join(@root, "sink")
    FileUtils.rm_rf(sink)
    Dir.mkdir_p(source)
    %w[a/b/keep a/b/other a/c/f x.o x/y.o x/z keep.o/in plain].each do |name|
      path = File.join(sink, name)
      Dir.mkdir_p(File.dirname(path))
      File.write(path, "x")
    end

    rules = Rules.new
    rules.base = source
    lines.each { |line| rules.add(line) }
    options = Options.new(recursive: true, del: DeleteMode::Before, del_excl: delete_excluded)
    nodes = LocalTree.scan([source + "/"], recursive: true, rules: rules)
    list = FileList.new(nodes.map(&.entry))
    held, going = Delete.scan(sink, list, rules, options).partition(&.keeps?)
    @scheduled = going.map(&.name)
    @held = held.map(&.name)
    Delete.apply(Delete.scan(sink, list, rules, options), options)

    left = [] of String
    walk(sink, "", left)
    (left - ignore).sort
  end

  private def walk(dir : String, prefix : String, into : Array(String)) : Nil
    Dir.each_child(dir) do |child|
      name = prefix.empty? ? child : "#{prefix}/#{child}"
      into << name
      full = File.join(dir, child)
      walk(full, name, into) if File.directory?(full)
    end
  end
end
