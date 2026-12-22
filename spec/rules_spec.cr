require "./spec_helper"
require "file_utils"

class RulesTest < Minitest::Test
  include OpenRsyncCrystalCore

  @root : String = ""

  # The script and the output beside it were produced by driving openrsync's
  # own `rules.c` through the same commands, so the golden pins the matching
  # behaviour rule by rule. Each section starts from an empty rule list.
  #
  # Two lines depart from the C on purpose: `- **/deep` also selects a top-level
  # `deep`, as stock rsync 3.5.0 does (issue #27); the C needs a directory first.
  # The absolute section's `-/ /root/leaf` also selects `leaf` here and in stock
  # rsync 3.5.0, where the C's leading slash on the constructed subject never
  # matches its stripped pattern (issue #125).
  #
  # The fixture spells the files it reads under `/tmp`; the test rewrites that
  # prefix to a directory of its own so two runs, or two workers, never share
  # one. The files the script reads, with the contents the C saw.
  MERGE_FILES = {
    "rules-merge-excl.txt"   => "*.o\ntmp/\n",
    "rules-merge-inc.txt"    => "*.c\n",
    "rules-merge-cmds.txt"   => "- a\n+ b\n",
    "rules-tree/.excl"       => "*.log\n",
    "rules-tree/sub/.excl"   => "*.tmp\n",
    "rules-tree3/.excl"      => ": .extra\n- *.log\n",
    "rules-tree3/sub/.extra" => "- *.tmp\n",
  }

  # Directories the script walks into; the files above live in them.
  TREES = ["rules-tree/sub/deep", "rules-tree3/sub"]

  def setup
    root = File.join(Dir.tempdir, "openrsync-rules-#{Random::Secure.hex(6)}")
    @root = root
    MERGE_FILES.each do |path, contents|
      full = File.join(root, path)
      Dir.mkdir_p(File.dirname(full))
      File.write(full, contents)
    end
    TREES.each { |path| Dir.mkdir_p(File.join(root, path)) }
  end

  def teardown
    FileUtils.rm_rf(@root)
  end

  def test_matches_the_c_on_the_generated_script
    script = File.read(File.join(__DIR__, "fixtures", "rules_script.txt"))
    script = script.gsub("/tmp/rules", "#{@root}/rules")
    golden = File.read(File.join(__DIR__, "fixtures", "rules_match_golden.txt"))
    golden = golden.gsub("/tmp/rules", "#{@root}/rules")

    saved = {"HOME" => ENV["HOME"]?, "CVSIGNORE" => ENV["CVSIGNORE"]?}
    cwd = Dir.current
    begin
      assert_equal golden, replay(script)
    ensure
      Dir.cd(cwd)
      saved.each do |name, value|
        if value
          ENV[name] = value
        else
          ENV.delete(name)
        end
      end
    end
  end

  def test_a_rule_without_a_command_needs_a_default
    rules = Rules.new
    assert_raises(FilterError) { rules.add("*.c") }
    rules.add("*.c", RuleType::Exclude)
    assert_equal(-1, rules.match("a.c", false, Side::Sender))
    assert_equal 0, rules.match("a.h", false, Side::Sender)
  end

  def test_comments_and_blank_lines_in_a_rule_file_are_ignored
    rules = Rules.new
    rules.add_file("comments.rules", RuleType::Exclude,
      text: "# a comment\n; another\n\n  #not a comment\n")
    assert_equal ["  #not a comment"], rules.rules.map(&.pattern)
  end

  # Stock ends a rule-file line at a carriage return as well as a newline, so
  # a CRLF file holds the patterns without their CR, and a lone CR splits a line.
  def test_a_crlf_rule_file_holds_patterns_without_the_carriage_return
    rules = Rules.new
    rules.add_file("crlf.rules", RuleType::Exclude,
      text: "pcrlf\r\n\r\n# note\r\npspace \r\npend\rp\xe9\r\n")

    # The byte \xe9 is not UTF-8: the split compares bytes, so it passes through.
    assert_equal ["pcrlf", "pspace ", "pend", "p\xe9"], rules.rules.map(&.pattern)
    assert_equal(-1, rules.match("pcrlf", false, Side::Sender))
    assert_equal(-1, rules.match("pspace ", false, Side::Sender))
    assert_equal(-1, rules.match("pend", false, Side::Sender))
    assert_equal 0, rules.match("pcrlf\r", false, Side::Sender)
  end

  def test_a_lone_carriage_return_ends_a_rule_file_line
    rules = Rules.new
    rules.add_file("lone.rules", RuleType::Exclude, text: "plone\rq\n")

    assert_equal ["plone", "q"], rules.rules.map(&.pattern)
  end

  # Stock drops the rest of a line after a NUL, and reads the next line.
  def test_a_nul_drops_the_rest_of_a_rule_file_line
    rules = Rules.new
    rules.add_file("nul-in-line.rules", RuleType::Exclude, text: "pa\0qb\npc\n")

    assert_equal ["pa", "pc"], rules.rules.map(&.pattern)
  end

  # With `--from0` a rule file's bytes are the rules, so a CR is a byte of the
  # pattern and a LF is too.
  def test_a_from0_rule_file_keeps_the_carriage_return
    rules = Rules.new
    rules.add_file("nul.rules", RuleType::Exclude, delimiter: '\0',
      text: "pz\r\0plone\rq\0")

    assert_equal ["pz\r", "plone\rq"], rules.rules.map(&.pattern)
    assert_equal(-1, rules.match("pz\r", false, Side::Sender))
  end

  # A CR is kept by a pattern given on the command line, as it is by one that
  # arrives over the wire, since neither is read out of a file.
  def test_a_command_line_pattern_keeps_its_carriage_return
    rules = Rules.new
    rules.add("pcl\r", RuleType::Exclude)

    assert_equal ["pcl\r"], rules.rules.map(&.pattern)
    assert_equal(-1, rules.match("pcl\r", false, Side::Sender))
    assert_equal 0, rules.match("pcl", false, Side::Sender)
  end

  # Only a rule file has comments. A pattern on the command line (or received
  # from the peer) that begins with `#` or `;` is a pattern, as stock reads it,
  # and a bare filter with no command is refused the same way a bare word is.
  def test_a_command_line_pattern_may_begin_with_a_comment_character
    rules = Rules.new
    rules.add("# a comment", RuleType::Exclude)
    rules.add("; another", RuleType::Exclude)
    assert_equal ["# a comment", "; another"], rules.rules.map(&.pattern)
    assert_equal(-1, rules.match("# a comment", false, Side::Sender))

    assert_raises(FilterError) { Rules.new.add("#a") }
  end

  # The same holds on the wire: a received `- #x` is an exclude of "#x" at
  # protocol 27 and 31, and a received `P #x` is a protect of "#x".
  def test_a_received_pattern_may_begin_with_a_comment_character
    [27, 31].each do |protocol|
      rules = read_rule("- #keep#", protocol)
      assert_equal ["#keep#"], rules.rules.map(&.pattern), "exclude at #{protocol}"
      assert_equal [RuleType::Exclude], rules.rules.map(&.type)
    end

    rules = read_rule("P ;keep", 31)
    assert_equal [";keep"], rules.rules.map(&.pattern)
    assert_equal [RuleType::Protect], rules.rules.map(&.type)
  end

  # A word-split rule file has no comments: each word is a rule, even one that
  # begins with `#` (measured with `merge,-w` and with a `.cvsignore`).
  def test_a_word_split_rule_file_has_no_comments
    rules = Rules.new
    rules.add_file("words.rules", RuleType::Exclude,
      inherited: RuleModifier::MergeWordSplit, text: "#a ;b\n")
    assert_equal ["#a", ";b"], rules.rules.map(&.pattern)
  end

  def test_blank_lines_are_ignored
    rules = Rules.new
    rules.add("")
    assert_empty rules.rules
  end

  def test_word_split_lines_hold_several_rules
    rules = Rules.new
    rules.add("a.c b.c *.o", RuleType::Exclude,
      inherited: RuleModifier::MergeWordSplit)
    assert_equal %w[a.c b.c *.o], rules.rules.map(&.pattern)
    assert_equal(-1, rules.match("b.c", false, Side::Sender))
  end

  # A CVS list (a `:C` file, `-C`, CVSIGNORE) takes every word as a pattern, so
  # `- plain` is two patterns, and a word that is exactly `!` clears the rules
  # before it wherever it stands (measured with `:C` and with CVSIGNORE).
  def test_a_bare_bang_word_in_a_cvs_list_clears_wherever_it_stands
    rules = Rules.new
    rules.add_file("cvs", RuleType::Exclude,
      inherited: RuleModifier::MergeWordSplit | RuleModifier::MergeCvsCompat,
      text: "z ! plain\n")
    assert_equal 0, rules.match("z", false, Side::Sender)
    assert_equal(-1, rules.match("plain", false, Side::Sender))

    rules = Rules.new
    rules.add_file("cvs", RuleType::Exclude,
      inherited: RuleModifier::MergeWordSplit | RuleModifier::MergeCvsCompat,
      text: "- plain\n!plain\n")
    assert_equal(-1, rules.match("-", false, Side::Sender))
    assert_equal(-1, rules.match("plain", false, Side::Sender))
    assert_equal(-1, rules.match("!plain", false, Side::Sender))
    assert_equal 0, rules.match("core", false, Side::Sender)
  end

  # A `!` in CVSIGNORE clears the CVS list's own names before it, and nothing
  # the list does not hold: `--exclude=foo -C` keeps excluding `foo` with
  # CVSIGNORE='!' (measured with stock 3.5.0, and the same for a `:C` file's
  # per-directory rules, #201).
  def test_a_bang_in_cvsignore_clears_only_the_cvs_names
    saved = ENV["CVSIGNORE"]?
    begin
      ENV["CVSIGNORE"] = "plain !"
      rules = Rules.new
      rules.add("foo", RuleType::Exclude)
      rules.add_cvs_exclude(31, false)

      assert_equal(-1, rules.match("foo", false, Side::Sender))
      assert_equal 0, rules.match("core", false, Side::Sender)
      assert_equal 0, rules.match("plain", false, Side::Sender)
    ensure
      saved ? (ENV["CVSIGNORE"] = saved) : ENV.delete("CVSIGNORE")
    end
  end

  # A `-`/`+` merge reads the same words as patterns with no clear in them: a
  # `!` word is an exclude of the name `!` (measured with `.w-` and `:w-`).
  def test_a_bang_word_in_a_patterns_only_merge_is_a_pattern
    rules = Rules.new
    rules.add_file("words", RuleType::Exclude,
      inherited: RuleModifier::MergeWordSplit | RuleModifier::MergeExclude,
      text: "z ! plain\n")
    assert_equal(-1, rules.match("z", false, Side::Sender))
    assert_equal(-1, rules.match("!", false, Side::Sender))
    assert_equal(-1, rules.match("plain", false, Side::Sender))
  end

  # A word of a word-split file is a rule of its own, and stock refuses a word
  # it cannot read as one (#213, measured with `.w`): a merge-only letter is an
  # invalid modifier, a command whose word has no pattern is refused, and a `!`
  # takes no pattern. Only `_` joins a pattern to its command within the word.
  def test_a_word_split_word_refused_by_stock_is_refused
    ["-n -k\n", "- n\n", "+n\n", "n\n", "-!\n", "--\n", "-/n\n", "!_\n", "-a\n"].each do |text|
      assert_raises(FilterError, text.inspect) do
        Rules.new.add_file("words", inherited: RuleModifier::MergeWordSplit, text: text)
      end
    end
  end

  def test_a_word_split_word_takes_its_pattern_after_an_underscore
    rules = Rules.new
    rules.add_file("words", inherited: RuleModifier::MergeWordSplit,
      text: "-_k\n!\n-_z +_a\n")
    assert_equal 0, rules.match("k", false, Side::Sender)
    assert_equal(-1, rules.match("z", false, Side::Sender))
    assert_equal 1, rules.match("a", false, Side::Sender)
  end

  # A modifier stock refuses on the rule it is written on is refused on any
  # rule, not only a word (#218, measured with stock rsync 3.5.0): the
  # merge-only letters on an exclude or include, `C`, `s` and `r` as well on a
  # hide, show, protect or risk, any modifier on a clear, and `!` on a merge.
  # A command-line rule names its letter and position, as stock does.
  def test_a_modifier_stock_refuses_on_a_command_line_rule_is_refused_with_stocks_words
    {
      "-n k"    => "invalid modifier 'n' at position 1 in filter rule: -n k",
      "+w k"    => "invalid modifier 'w' at position 1 in filter rule: +w k",
      "-e k"    => "invalid modifier 'e' at position 1 in filter rule: -e k",
      "-- k"    => "invalid modifier '-' at position 1 in filter rule: -- k",
      "-/n k"   => "invalid modifier 'n' at position 2 in filter rule: -/n k",
      "HC k"    => "invalid modifier 'C' at position 1 in filter rule: HC k",
      "Hs k"    => "invalid modifier 's' at position 1 in filter rule: Hs k",
      "Pr k"    => "invalid modifier 'r' at position 1 in filter rule: Pr k",
      "R+ k"    => "invalid modifier '+' at position 1 in filter rule: R+ k",
      ":! .rsf" => "invalid modifier '!' at position 1 in filter rule: :! .rsf",
      "!n"      => "'!' rule has trailing characters: !n",
      "! k"     => "'!' rule has trailing characters: ! k",
    }.each do |line, message|
      error = assert_raises(FilterError, line) { Rules.new.add(line) }
      assert_equal message, error.message, line
    end
  end

  # The same refusals in a rule file name the file and the line, and a word of
  # a word-split file names the file alone, as stock's messages do.
  def test_a_modifier_stock_refuses_in_a_rule_file_names_the_file_and_line
    error = assert_raises(FilterError) do
      Rules.new.add_file("rules", text: "- a\n\n-n k\n")
    end
    assert_equal "invalid modifier in filter rule: <rule from rules line 3>", error.message

    error = assert_raises(FilterError) do
      Rules.new.add_file("words", inherited: RuleModifier::MergeWordSplit, text: "-n -k\n")
    end
    assert_equal "invalid modifier in filter rule: <rule from words>", error.message

    error = assert_raises(FilterError) { Rules.new.add_file("rules", text: "!n\n") }
    assert_equal "'!' rule has trailing characters: <rule from rules line 1>", error.message
  end

  # What stock accepts on each kind of rule stays accepted: the side letters on
  # an exclude or include, `C` on an exclude or include, and `/`, `!`, `p` and
  # `x` on the four sided types.
  def test_a_modifier_stock_accepts_on_a_rule_is_still_accepted
    ["-s k", "-r k", "-C", "+C k", "-x k", "-/ k", "-! k", "H/ k", "Hp k", "Hx k",
     "H! k", "Sp k", "Pp k", "Rx k", "!", ":n .rsf", ":e .rsf", ":C .rsf", ":- .rsf"].each do |line|
      Rules.new.add(line)
    end
  end

  def test_a_missing_merge_file_is_an_error
    rules = Rules.new
    assert_raises(FilterError) { rules.add("merge,- /nonexistent/rules") }
  end

  def test_a_missing_optional_rule_file_is_skipped
    rules = Rules.new
    rules.add_file("/nonexistent/rules", RuleType::Exclude, must_exist: false)
    assert_empty rules.rules
  end

  # A rule file named on the command line that cannot be read is a RuleFileError
  # with stock's words (#212), whatever the option that named it; a directory is
  # no rules, as stock reads it.
  def test_a_missing_command_line_rule_file_names_the_failure_as_stock_does
    error = assert_raises(Rules::RuleFileError) do
      Rules.new.add_file("#{@root}/gone", RuleType::Exclude)
    end
    assert_equal "failed to open exclude file #{@root}/gone: " \
                 "No such file or directory (2)", error.message
  end

  def test_a_dangling_merge_file_is_a_rule_file_error
    link = "#{@root}/dangling"
    File.symlink("#{@root}/nowhere", link)

    error = assert_raises(Rules::RuleFileError) { Rules.new.add("merge #{link}") }
    assert_match "failed to open exclude file #{link}: No such file or directory (2)",
      error.message.to_s
  end

  def test_an_unreadable_include_file_names_include_and_permission_denied
    return if root?

    path = "#{@root}/locked"
    File.write(path, "- x\n")
    File.chmod(path, 0o000)

    error = assert_raises(Rules::RuleFileError) do
      Rules.new.add_file(path, RuleType::Include)
    end
    assert_equal "failed to open include file #{path}: Permission denied (13)",
      error.message
  end

  def test_a_directory_named_as_a_rule_file_is_no_rules
    dir = "#{@root}/rules-dir"
    Dir.mkdir(dir)

    rules = Rules.new
    rules.add_file(dir, RuleType::Exclude)
    assert_empty rules.rules
  end

  def test_an_unreadable_optional_rule_file_is_no_rules
    return if root?

    path = "#{@root}/cvsignore"
    File.write(path, "- x\n")
    File.chmod(path, 0o000)

    rules = Rules.new
    rules.add_file(path, RuleType::Exclude, must_exist: false)
    assert_empty rules.rules
  end

  def test_rule_files_are_newline_separated_by_default
    assert_equal '\n', Options.new.from_delimiter
  end

  # `-0` (openrsync's `opts.from0`) says the rule files are NUL-separated,
  # so a pattern may hold a newline of its own.
  def test_from0_separates_rule_files_with_nul_bytes
    path = File.join(Dir.tempdir, "rules-from0-#{Random::Secure.hex(4)}")
    File.write(path, "- *.o\0+ keep.o\0- odd\nname\0")

    options = Options.new(from0: true)
    assert_equal '\0', options.from_delimiter

    rules = Rules.new
    rules.add_file(path, RuleType::Exclude, delimiter: options.from_delimiter)

    assert_equal ["*.o", "keep.o", "odd\nname"], rules.rules.map(&.pattern)
    assert_equal [RuleType::Exclude, RuleType::Include, RuleType::Exclude],
      rules.rules.map(&.type)
  ensure
    File.delete(path) if path && File.file?(path)
  end

  def test_base_resolves_absolute_rules
    rules = Rules.new
    rules.base = "/root"
    assert_equal "/root/", rules.base
    rules.add("-/ var")
    assert_equal(-1, rules.match("var", false, Side::Sender))
    assert_equal(-1, rules.match("srv/var", false, Side::Sender))
  end

  # Issue #125: the absolute path built from the base and the name has to join
  # with a separator and be compared without its leading slash, because the
  # pattern analysis strips the pattern's own leading slash. Stock rsync 3.5.0
  # excludes the file with either spelling of the base.
  def test_an_absolute_rule_matches_with_or_without_a_trailing_slash_on_its_base
    ["/root", "/root/"].each do |root|
      rules = Rules.new
      rules.base = root
      rules.add("-/ /root/leaf")

      assert_equal(-1, rules.match("leaf", false, Side::Sender), root)
      assert_equal 0, rules.match("other/leaf", false, Side::Sender), root
    end
  end

  # No caller sets the base by hand when walking a tree: the walk itself makes
  # each source its root, so a stock client's `-/ PATH` rule reaches the file.
  def test_a_tree_walk_sets_the_rule_base_to_its_source
    tree = File.join(@root, "absolute-walk")
    Dir.mkdir_p(File.join(tree, "sub"))
    File.write(File.join(tree, "a"), "a\n")
    File.write(File.join(tree, "sub", "b"), "b\n")

    rules = Rules.new
    rules.add("-/ #{tree}/a")
    rules.add("-/ #{tree}/sub/b")

    nodes = LocalTree.scan(["#{tree}/"], recursive: true, rules: rules)
    listed = nodes.map(&.entry.name)
    refute_includes listed, "a"
    refute_includes listed, "sub/b"
    assert_includes listed, "sub"
  end

  # Issue #88: a clear retires the rules before it for both roles' wire lists,
  # not only the receiving side's. Otherwise a sender forwards the retired
  # include and the peer lets through a name the later protect rule hides.
  def test_cleared_rules_are_not_sent_from_either_side
    ["+ old", "- old", "P old", "R old"].each do |first|
      kind = first.split(' ')[0]
      sent = Rules.new
      sent.add("#{kind} old")
      sent.add("!")
      sent.add("#{kind} new")

      sides = kind == "P" || kind == "R" ? [Side::Sender] : [Side::Sender, Side::Receiver]
      sides.each do |side|
        received = round_trip(sent, side, 29)
        assert_equal ["new"], received.rules.map(&.pattern), "#{first} on #{side}"
      end
    end

    sent = Rules.new
    ["+ vital", "!", "P vital"].each { |line| sent.add(line) }
    received = round_trip(sent, Side::Sender, 29)
    assert_equal(-1, received.match("vital", false, Side::Receiver))
  end

  # Issue #91: a per-directory rule file naming itself or another file that
  # leads back to it must not recurse forever. Stock rsync 3.5.0 exits 0 and
  # applies the rules once; a snapshot must not change that.
  def test_a_self_referential_dir_merge_file_is_not_followed_twice
    tree = File.join(@root, "cycle-self")
    Dir.mkdir_p(tree)
    File.write(File.join(tree, ".rsync-filter"), ": .rsync-filter\n- *.o\n")

    rules = Rules.new
    rules.add(": .rsync-filter")
    rules.dir_push(tree)

    assert_equal(-1, rules.match("a.o", false, Side::Sender))
    assert_equal 0, rules.match("a.c", false, Side::Sender)
  end

  def test_an_indirect_dir_merge_cycle_is_not_followed_again
    tree = File.join(@root, "cycle-indirect")
    Dir.mkdir_p(tree)
    File.write(File.join(tree, ".a"), ": .b\n- *.o\n")
    File.write(File.join(tree, ".b"), ": .a\n- *.tmp\n")

    rules = Rules.new
    rules.add(": .a")
    rules.dir_push(tree)

    assert_equal(-1, rules.match("a.o", false, Side::Sender))
    assert_equal(-1, rules.match("a.tmp", false, Side::Sender))
    assert_equal 0, rules.match("a.c", false, Side::Sender)
  end

  def test_a_snapshot_dir_merge_cycle_is_not_followed_again
    tree = File.join(@root, "cycle-snapshot")
    Dir.mkdir_p(tree)
    File.write(File.join(tree, ".rsync-filter"), ": .rsync-filter\n- *.o\n")

    rules = Rules.new
    rules.add(": .rsync-filter")
    rules.snapshot!
    rules.dir_push(tree)

    assert_equal(-1, rules.match("a.o", false, Side::Sender))
  end

  def test_a_relative_base_hangs_off_the_working_directory
    rules = Rules.new
    rules.base = "sub"
    assert_equal "#{Dir.current}/sub/", rules.base
    rules.base = "."
    assert_equal "#{Dir.current}/", rules.base
  end

  def test_rules_round_trip_over_the_wire
    lines = ["- *.c", "+ keep.c", "- /anchored", "- dir/", "- dir/***",
             "-s hide-me", "-! negated", "- foo/bar", "- [abc]x"]
    sent = Rules.new
    lines.each { |line| sent.add(line) }

    # A rule with a modifier only has a spelling a 29 peer reads back the
    # same way, so the whole round trip runs at the version that carries it.
    received = round_trip(sent, Side::Receiver, 29)

    assert_equal sent.rules.map(&.type), received.rules.map(&.type)
    assert_equal sent.rules.map(&.pattern), received.rules.map(&.pattern)
    assert_equal sent.rules.map(&.anchored?), received.rules.map(&.anchored?)
    assert_equal sent.rules.map(&.only_dir?), received.rules.map(&.only_dir?)
    assert_equal sent.rules.map(&.leading_dir?), received.rules.map(&.leading_dir?)
    assert_equal sent.rules.map(&.modifiers), received.rules.map(&.modifiers)
  end

  # A clear rule has no pattern, and the receiving parser ignores an empty
  # line, so the C loses it in transit and so do we.
  def test_a_clear_rule_does_not_survive_the_wire
    sent = Rules.new
    sent.add("!")
    assert_equal RuleType::Clear, sent.rules.first.type

    assert_empty round_trip(sent, Side::Receiver, 27).rules
  end

  # The text after the command on the wire is the pattern, whatever it opens
  # with: an exclude of `- foo` arrives as an exclude of `- foo`, an exclude
  # of `+ b` as an exclude of `+ b`, and an exclude of `!` as an exclude of the
  # name `!`, not a clear. Measured with stock 3.5.0 pulling at 29, 30 and 31
  # (`--filter='- - foo'` excludes the name `- foo`; `- !` keeps `z` out, #201).
  def test_a_pattern_that_opens_like_a_command_is_read_as_one
    sent = Rules.new
    ["- - foo", "- + b", "- !"].each { |line| sent.add(line) }
    assert_equal ["- foo", "+ b", "!"], sent.rules.map(&.pattern)

    received = round_trip(sent, Side::Receiver, 29)

    assert_equal ["- foo", "+ b", "!"], received.rules.map(&.pattern)
    assert_equal [RuleType::Exclude, RuleType::Exclude, RuleType::Exclude],
      received.rules.map(&.type)
  end

  def test_a_sender_only_forwards_the_rules_the_peer_acts_on
    sent = Rules.new
    ["- excluded", "+ included", "-s hidden", "-r protected", "+r risky",
     "-sr both"].each { |line| sent.add(line) }

    # The sided rules only have a spelling a protocol-29 peer understands;
    # below that stock rsync fails the transfer rather than send one.
    received = round_trip(sent, Side::Sender, 29)

    assert_equal %w[excluded included protected risky both],
      received.rules.map(&.pattern)
  end

  # A rule that carries a modifier, or one of the four sided types, needs the
  # modern grammar: a peer below 29 would read the whole spelling as a pattern
  # and filter something else. Stock rsync refuses the transfer here too
  # ("filter rules are too modern for remote rsync").
  def test_a_rule_a_protocol_27_peer_cannot_spell_is_refused
    {"-! negated" => Side::Receiver, "-! negated " => Side::Sender,
     "-p perishable" => Side::Sender}.each do |line, side|
      rules = Rules.new
      rules.add(line.strip)

      error = assert_raises(FilterError) { round_trip(rules, side, 27) }
      assert_match "too modern", error.message.to_s, "line #{line.inspect}"
    end
  end

  # What stock sends below 29 for a rule only its letters make sided: the plain
  # rule, from a receiving side (measured, a pull at 27: `-s`, `H`, `-rs` and
  # `-p` go as `*.o`) and nothing at all for one only the receiver acts on.
  def test_a_receiving_side_sends_a_protocol_27_sender_the_plain_rule
    {"-s *.o" => "- *.o", "H *.o" => "- *.o", "-rs *.o" => "- *.o", "+s *.o" => "+ *.o",
     "-p *.o" => "- *.o", "P *.o" => "", "-r *.o" => "", "+r *.o" => ""}.each do |line, expected|
      rules = Rules.new
      rules.add(line)
      bytes = IO::Memory.new
      rules.write(Wire.new(bytes), Side::Receiver, 27)
      assert_equal expected, bytes.to_s.gsub(/[^ -~]+/, "|").strip('|'), line
    end
  end

  # Below 29 the only prefixes are the old ones. A rule whose text opens like
  # a modern directive is a plain exclude there, because that is exactly how
  # the C's `XFLG_OLD_PREFIXES` branch parses it.
  def test_a_protocol_27_peer_reads_a_directive_as_a_pattern
    {"dir-merge .excl" => {RuleType::Exclude, "dir-merge .excl"},
     ": .excl"         => {RuleType::Exclude, ": .excl"},
     "- foo"           => {RuleType::Exclude, "foo"},
     "+ bar"           => {RuleType::Include, "bar"},
     "! trailing"      => {RuleType::Exclude, "! trailing"}}.each do |line, (type, pattern)|
      received = read_rule(line, 27)
      assert_equal 1, received.rules.size, "line #{line.inspect}"
      assert_equal pattern, received.rules.first.pattern, "line #{line.inspect}"
      assert_equal type, received.rules.first.type, "line #{line.inspect}"
    end

    # A bare "!" is the one modern-looking line the old grammar still knows,
    # and it clears the list it is read into rather than being stored.
    assert_empty read_rule("!", 27).rules
  end

  def test_delete_excluded_silences_a_sender
    sent = Rules.new
    ["- excluded", "+ included"].each { |line| sent.add(line) }

    received = round_trip(sent, Side::Sender, 27, delta_excluded: true)

    assert_empty received.rules
  end

  def test_a_dir_merge_directive_needs_protocol_29
    rules = Rules.new
    rules.add("dir-merge .excl")

    error = assert_raises(FilterError) { round_trip(rules, Side::Receiver, 27) }
    assert_match "protocol 29", error.message.to_s

    # Protocol 29 carries it and the peer reads it back as a directive.
    received = round_trip(rules, Side::Receiver, 29)
    assert_equal RuleType::DirMerge, received.rules.first.type
  end

  # A merge directive the receiver cannot read is the peer's problem, not
  # ours: the C exits on it, we report it as a protocol error. A path the peer
  # chose that is absolute, backtracking or "-" would make this side open a
  # file on its behalf, so it is refused before any read happens.
  def test_a_received_merge_rule_naming_a_local_file_is_refused
    ["merge,- /nonexistent/rules-from-peer",
     "merge,- ../../etc/passwd",
     "merge,- -",
     "dir-merge ../../etc/hostname",
     "dir-merge evil\0name"].each do |line|
      error = assert_raises(ProtocolError) { read_rule(line, 29) }
      assert_match "will not read", error.message.to_s, "line #{line.inspect}"
    end
  end

  # A plain merge names one rule file on the host that sent it, which the peer
  # already read into its own list; there is no counterpart here, so a
  # received one is refused rather than resolved against our working
  # directory. The file below is real and parseable, so the refusal is the
  # only reason the read is not performed.
  def test_a_received_plain_merge_rule_is_refused
    File.write(File.join(@root, "peer.rules"), "- *.tmp\n")

    Dir.cd(@root) do
      ["merge peer.rules", "merge,- peer.rules", ".,- peer.rules"].each do |line|
        error = assert_raises(ProtocolError) { read_rule(line, 29) }
        assert_match "will not read", error.message.to_s, "line #{line.inspect}"
      end
    end
  end

  # A merge file the local caller names is the user's own, so it still loads,
  # and a bad line in it comes back with stock's words, which name the file and
  # the line so the file can be fixed (#218). Only a received rule drops that.
  def test_a_local_merge_file_still_loads_and_keeps_its_detailed_error
    rules = Rules.new
    rules.add("merge,- #{@root}/rules-merge-excl.txt")
    assert_equal(-1, rules.match("a.o", false, Side::Sender))

    File.write(File.join(@root, "broken.rules"), "! NOT-A-CLEAR-RULE\n")
    error = assert_raises(FilterError) { Rules.new.add("merge #{@root}/broken.rules") }
    assert_equal "'!' rule has trailing characters: " \
                 "<rule from #{@root}/broken.rules line 1>", error.message.to_s
  end

  # The parser's own error quotes the offending line, which for a received
  # rule may be file content. The protocol error it becomes must not repeat
  # it into a log.
  def test_a_received_rule_that_does_not_parse_does_not_leak_its_line
    error = assert_raises(ProtocolError) { read_rule("! SECRETRULECONTENT", 29) }

    assert_match "cannot parse", error.message.to_s
    refute_includes error.message.to_s, "SECRETRULECONTENT"
  end

  # A dir-merge file has to stay under the directory being walked; a pattern
  # that climbs out would have the sender open any file the rule names.
  def test_a_dir_merge_file_cannot_leave_the_walked_directory
    walked = File.join(@root, "rules-tree")
    rules = Rules.new
    rules.add("dir-merge ../../etc/hostname")

    error = assert_raises(FilterError) { rules.dir_push("#{walked}/", 0) }
    assert_match "escapes", error.message.to_s
  end

  # A name can stay inside the walked directory as a spelling and leave it as
  # a link: `link/.rules` resolves through a linked directory, and a plain
  # `.rules` can be a link itself. Both are refused, and a link that stays
  # inside the tree still loads, so a shared rule file is not ruled out.
  def test_a_dir_merge_file_cannot_escape_through_a_symlink
    outside = File.join(@root, "outside")
    Dir.mkdir_p(outside)
    File.write(File.join(outside, ".excl"), "*.o\n")
    File.symlink(outside, File.join(@root, "rules-tree", "elsewhere"))
    File.symlink(File.join(outside, ".excl"), File.join(@root, "rules-tree", "peer.excl"))

    ["dir-merge elsewhere/.excl", "dir-merge peer.excl"].each do |line|
      rules = Rules.new
      rules.add(line)
      error = assert_raises(FilterError) { rules.dir_push("#{@root}/rules-tree/") }
      assert_match "escapes", error.message.to_s, "line #{line.inspect}"
    end

    File.symlink("sub/.excl", File.join(@root, "rules-tree", "inside.excl"))
    rules = Rules.new
    rules.add("dir-merge,- inside.excl")
    rules.dir_push("#{@root}/rules-tree/")
    assert_equal(-1, rules.match("b.tmp", false, Side::Sender))
  end

  # A dir-merge pattern with a separator is legal: it names a file inside the
  # directory the walk reaches, and that directory decides what the name
  # resolves to. The refusal is left to the walk, which is the first point
  # that knows the directory and can tell a link from a child.
  def test_a_received_dir_merge_may_name_a_file_in_a_subdirectory
    rules = read_rule("dir-merge elsewhere/.excl", 29)
    assert_equal RuleType::DirMerge, rules.rules.first.type
    assert_equal "elsewhere/.excl", rules.rules.first.pattern

    outside = File.join(@root, "outside")
    Dir.mkdir_p(outside)
    File.write(File.join(outside, ".excl"), "*.o\n")
    File.symlink(outside, File.join(@root, "rules-tree", "elsewhere"))

    error = assert_raises(FilterError) { rules.dir_push("#{@root}/rules-tree/") }
    assert_match "escapes", error.message.to_s
  end

  # "-" is a pattern in every rule but a merge, where it is our own standard
  # input; an exclude of a file literally called "-" is just a rule.
  def test_a_received_exclude_of_a_dash_is_a_pattern_not_a_read
    rules = read_rule("- -")

    assert_equal ["-"], rules.rules.map(&.pattern)
    assert_equal(-1, rules.match("-", false, Side::Sender))
  end

  def test_a_rule_frame_longer_than_the_buffer_is_refused
    io = IO::Memory.new
    wire = Wire.new(io)
    wire.write_int(Rules::MAX_RULE + 1)
    io.rewind

    assert_raises(ProtocolError) { Rules.new.read(Wire.new(io)) }
  end

  def test_wire_spelling_of_commands_modifiers_and_markers
    rule = FilterRule.build(RuleType::Hide, "x", RuleModifier::None,
      RuleModifier::Sending)
    assert_equal "Hs ", rule.wire_command

    negated = FilterRule.build(RuleType::Exclude, "x", RuleModifier::Negate)
    assert_equal "-! ", negated.wire_command

    anchored = FilterRule.build(RuleType::Exclude, "/a/b", RuleModifier::None)
    assert_equal "- /", anchored.wire_command
    assert_equal "a/b", anchored.pattern

    only_dir = FilterRule.build(RuleType::Exclude, "d/", RuleModifier::None)
    assert_equal "- ", only_dir.wire_command
    assert_equal "/", only_dir.wire_postfix

    leading = FilterRule.build(RuleType::Exclude, "d/***", RuleModifier::None)
    assert_equal "/***", leading.wire_postfix
  end

  # The letters a directive arrives with are the ones its file is read by (#50).
  def test_a_received_directive_keeps_its_letters
    {":- .f"  => {RuleModifier::MergeExclude, "- *.o\n"},
     ":-n .f" => {RuleModifier::MergeExclude | RuleModifier::MergeNoInherit, "x"},
     ":+w .f" => {RuleModifier::MergeInclude | RuleModifier::MergeWordSplit, "x"},
     ":e .f"  => {RuleModifier::MergeExcludeFile, "x"}}.each do |line, (letters, _)|
      received = read_rule(line, 31).rules.first
      assert received.type.dir_merge?, line
      assert_equal letters, received.modifiers & FilterRule::MERGE_MASK, line
    end
  end

  def test_a_file_a_dash_directive_reads_holds_patterns_only
    Dir.mkdir_p(File.join(Dir.tempdir, "openrsync-rules-patterns"))
    dir = File.join(Dir.tempdir, "openrsync-rules-patterns", Random::Secure.hex(4))
    Dir.mkdir_p(dir)
    File.write(File.join(dir, ".f"), "- *.o\n*.a\n")
    rules = read_rule(":- .f", 31)
    rules.dir_push(dir)
    # `- *.o` is a pattern spelled with a dash and a space, and `*.a` a pattern.
    assert_equal 0, rules.match("x.o", false, Side::Receiver)
    assert_equal -1, rules.match("x.a", false, Side::Receiver)
    assert_equal -1, rules.match("- x.o", false, Side::Receiver)
    rules.dir_pop(dir)
  ensure
    FileUtils.rm_rf(File.join(Dir.tempdir, "openrsync-rules-patterns"))
  end

  # A sender at 27 sends the plain rule for `-r`, `P`, `+r`, `R` and `-rs` and is
  # refused them only under --delete-excluded; `-p` is refused; a per-directory
  # rule is refused unless it is not to travel (measured against stock 3.5.0).
  def test_a_sender_at_protocol_27_sends_the_plain_rule_for_a_receiver_only_one
    {"-r *.o" => "- *.o", "P *.o" => "- *.o", "+r *.o" => "+ *.o", "R *.o" => "+ *.o",
     "-rs *.o" => "- *.o"}.each do |line, expected|
      rules = Rules.new
      rules.add(line)
      bytes = IO::Memory.new
      rules.write(Wire.new(bytes), Side::Sender, 27, false)
      assert_equal expected, bytes.to_s.gsub(/[^ -~]+/, "|").strip('|'), line
      assert_raises(FilterError) { rules.write(Wire.new(IO::Memory.new), Side::Sender, 27, true) }
    end
    rules = Rules.new
    rules.add("-s *.o")
    bytes = IO::Memory.new
    rules.write(Wire.new(bytes), Side::Sender, 27, true)
    assert_equal "", bytes.to_s.gsub(/[^ -~]+/, "|").strip('|')

    ["-p *.o", ": .f", ":- .f"].each do |line|
      rules = Rules.new
      rules.add(line)
      assert_raises(FilterError) { rules.write(Wire.new(IO::Memory.new), Side::Sender, 27, false) }
    end
    # `:- .f` does not travel under --delete-excluded and `: .f` still does.
    rules = Rules.new
    rules.add(":- .f")
    rules.write(Wire.new(IO::Memory.new), Side::Sender, 27, true)
    rules = Rules.new
    rules.add(": .f")
    assert_raises(FilterError) { rules.write(Wire.new(IO::Memory.new), Side::Sender, 27, true) }
  end

  def test_the_cvs_rules_of_a_sender_at_protocol_27_are_the_names_alone
    [true, false].each do |del_excl|
      rules = Rules.new
      rules.add_cvs_exclude(27, true)
      bytes = IO::Memory.new
      rules.write(Wire.new(bytes), Side::Sender, 27, del_excl)
      sent = bytes.to_s.gsub(/[^ -~]+/, "|").strip('|')
      assert_equal del_excl ? "" : true, del_excl ? sent : sent.starts_with?("- RCS|- SCCS")
    end
  end

  # The built-in `-C` list is stock 3.5.0's: `.nse_depinfo` with an underscore
  # and the three VCS directories after `.svn/` (read off its own wire).
  def test_the_cvs_list_is_the_one_stock_expands
    rules = Rules.new
    rules.add_cvs_exclude(27)
    names = rules.rules.map(&.pattern)
    assert_includes names, ".nse_depinfo"
    refute_includes names, ".nse.depinfo"
    [".git", ".hg", ".bzr", ".svn"].each { |name| assert_includes names, name }
  end

  # Under `--delete-excluded` a client receiver keeps the built-in `-C` names,
  # which stock does (#193), while a receiving server's own list and the names
  # a peer sent are unsided, so they do not protect; a rule the user gave stays
  # unsided on any side, and a name a perishable rule would protect inside a
  # directory being deleted is not protected at 30 and above.
  def test_a_client_receiver_keeps_the_cvs_names_under_delete_excluded
    client = Rules.new
    client.add_cvs_exclude(31, true, protects_deletions: true)
    assert_equal -1, client.match("core", false, Side::Receiver, false, protections_only: true)
    assert_equal -1, client.match(".git", true, Side::Receiver, false, protections_only: true)
    assert_equal 0, client.match("core", false, Side::Receiver, true, protections_only: true)

    server = Rules.new
    server.add_cvs_exclude(31, true)
    assert_equal 0, server.match("core", false, Side::Receiver, false, protections_only: true)

    peer = Rules.new
    peer.add("- core")
    assert_equal 0, peer.match("core", false, Side::Receiver, false, protections_only: true)

    own = Rules.new
    own.add("- mine")
    own.add_cvs_exclude(31, true, protects_deletions: true)
    assert_equal 0, own.match("mine", false, Side::Receiver, false, protections_only: true)
    assert_equal -1, own.match("core", false, Side::Receiver, false, protections_only: true)

    old = Rules.new
    old.add_cvs_exclude(29, true, protects_deletions: true)
    assert_equal -1, old.match("core", false, Side::Receiver, true, protections_only: true)
  end

  # `--filter=-C` reaches a sending server as the rule `-C` with no pattern,
  # where `--cvs-exclude` sends its `C` letter instead. The rule expands where
  # it arrives to the built-in names alone: a rule `-C` has no per-directory
  # `.cvsignore` half, which stock measures at 29, 30 and 31 (#200).
  def test_a_received_cvs_rule_expands_to_the_built_in_names_alone
    [29, 30, 31].each do |protocol|
      rules = read_rule("-C ", protocol)

      assert_equal -1, rules.match("core", false, Side::Sender)
      assert_equal -1, rules.match("x.o", false, Side::Sender)
      assert_equal -1, rules.match("CVS", true, Side::Sender)
      assert_equal 0, rules.match("kept.txt", false, Side::Sender)
      assert_equal 0, rules.match("local.txt", false, Side::Sender),
        "a received -C has no .cvsignore half at protocol #{protocol}"
      refute rules.rules.any?(&.type.dir_merge?)
    end
  end

  # The rule's place in the list is the peer's: a `+ core` sent before the `-C`
  # keeps `core`, and one sent after it does not, as stock's server judges them.
  def test_a_received_cvs_rule_is_judged_where_the_peer_put_it
    io = IO::Memory.new
    wire = Wire.new(io)
    ["+ core", "-C "].each do |line|
      wire.write_int(line.bytesize)
      wire.write_bytes(line.to_slice)
    end
    wire.write_int(0)
    io.rewind

    rules = Rules.new
    rules.read(Wire.new(io), 31)
    assert_equal 1, rules.match("core", false, Side::Sender)
    assert_equal -1, rules.match("x.o", false, Side::Sender)

    after = read_rule("-C ", 31)
    after.add("+ core")
    assert_equal -1, after.match("core", false, Side::Sender)
  end

  # A `.w-` merge that a stock client expands reaches a sending server as the
  # exclude `- !`, the name `!`, not a clear (issue #201: the clear emptied
  # the list and let `z` through, and stock's receiver then refused it). A
  # pattern that starts with `- ` or `+ ` is a pattern too (`- - foo`).
  def test_a_received_bang_pattern_is_an_exclude_not_a_clear
    io = IO::Memory.new
    wire = Wire.new(io)
    ["- z", "- !", "- - foo", "+ + bar"].each do |line|
      wire.write_int(line.bytesize)
      wire.write_bytes(line.to_slice)
    end
    wire.write_int(0)
    io.rewind

    rules = Rules.new
    rules.read(Wire.new(io), 31)
    assert_equal ["z", "!", "- foo", "+ bar"], rules.rules.map(&.pattern)
    assert_equal [RuleType::Exclude, RuleType::Exclude, RuleType::Exclude, RuleType::Include],
      rules.rules.map(&.type)
    assert_equal(-1, rules.match("z", false, Side::Sender))
    assert_equal(-1, rules.match("!", false, Side::Sender))
    assert_equal(-1, rules.match("- foo", false, Side::Sender))
  end

  private def round_trip(rules : Rules, side : Side, protocol : Int32,
                         delta_excluded : Bool = false) : Rules
    io = IO::Memory.new
    rules.write(Wire.new(io), side, protocol, delta_excluded)
    io.rewind

    received = Rules.new
    received.read(Wire.new(io), protocol)
    received
  end

  # Feeds one rule to a receiving list, the way the peer would frame it, and
  # hands the list back.
  private def read_rule(line : String, protocol : Int32 = Session::DEFAULT_PROTOCOL) : Rules
    io = IO::Memory.new
    wire = Wire.new(io)
    payload = line.to_slice
    wire.write_int(payload.size)
    wire.write_bytes(payload)
    wire.write_int(0)
    io.rewind

    rules = Rules.new
    rules.read(Wire.new(io), protocol)
    rules
  end

  private def replay(script : String) : String
    output = String::Builder.new
    rules = Rules.new

    script.each_line do |raw|
      line = raw.chomp
      if line.starts_with?("#SECTION ")
        rules = Rules.new
        output << line << '\n'
        next
      end

      command = line[0]?
      argument = line.bytesize > 2 ? line.byte_slice(2) : ""

      case command
      when 'B'
        rules.base = argument
      when 'E'
        name, value = argument.split('=', 2)
        ENV[name] = value
      when 'U'
        ENV.delete(argument)
      when 'W'
        Dir.cd(argument)
      when 'P'
        replay_dir_push(rules, argument, output)
      when 'Q'
        replay_dir_pop(rules, argument, output)
      when 'R'
        replay_rule(rules, argument, output)
      when 'M'
        replay_match(rules, argument, output)
      end
    end

    output.to_s
  end

  private def replay_dir_push(rules : Rules, query : String,
                              output : String::Builder) : Nil
    path, strip_dir = query.split('|')
    rules.dir_push(path, strip_dir.to_i)
    output << "PUSH|" << query << '\n'
  end

  private def replay_dir_pop(rules : Rules, query : String,
                             output : String::Builder) : Nil
    path, strip_dir = query.split('|')
    rules.dir_pop(path, strip_dir.to_i)
    output << "POP|" << query << '\n'
  end

  # A merge file is read in place when the list is parsed, so a receiving side
  # (a client pulling) sends the rules the file holds and never the directive:
  # stock does the same, and a directive sent on is read from the peer's own
  # disk, and below 29 it cannot be spelled at all (#198).
  def test_a_receiving_side_sends_the_rules_of_a_merge_file_not_the_directive
    file = File.join(@root, "merge-198")
    File.write(file, "- n\n")
    [27, 28, 29, 30].each do |protocol|
      rules = Rules.new
      rules.add(". #{file}")

      received = round_trip(rules, Side::Receiver, protocol)

      assert_equal [{"n", RuleType::Exclude}],
        received.rules.map { |rule| {rule.pattern, rule.type} }, "protocol #{protocol}"
    end
  end

  # `-C` has no spelling below 29, so a receiving side leaves its marker off and
  # sends the built-in names it stands for as plain excludes, as stock's client
  # does for a pull at 27 and 28 (#198).
  def test_a_receiving_side_sends_the_cvs_names_and_no_marker_below_29
    [27, 28].each do |protocol|
      rules = Rules.new
      rules.add("-C")

      received = round_trip(rules, Side::Receiver, protocol)
      patterns = received.rules.map(&.pattern)

      assert_includes patterns, "core", "protocol #{protocol}"
      assert received.rules.all?(&.type.exclude?), "protocol #{protocol}"
    end
  end

  private def replay_rule(rules : Rules, rule : String, output : String::Builder) : Nil
    rules.add(rule)
    output << "RULE_OK|" << rule << '\n'
  rescue FilterError
    output << "RULE_FAIL|" << rule << '\n'
  end

  private def replay_match(rules : Rules, query : String, output : String::Builder) : Nil
    path, is_dir, sender, perishing = query.split('|')
    side = sender == "1" ? Side::Sender : Side::Receiver
    result = rules.match(path, is_dir == "1", side, perishing == "1")

    output << "MATCH|" << path << '|' << is_dir << '|' << sender << '|' <<
      perishing << '|' << result << '\n'
  end

  # `-C` and `+C` take no pattern: stock reads the word after them and drops
  # it, so `-C k` is the CVS list alone and `k` is not excluded, and `+C k`
  # includes that list (#220, measured with stock rsync 3.5.0 on the command
  # line, in a merge file and in a per-directory file, at 29 and 31).
  def test_the_word_after_c_is_dropped_and_the_cvs_list_applies
    rules = Rules.new
    rules.add("-C k")
    refute_equal(-1, rules.match("k", false, Side::Sender))
    assert_equal(-1, rules.match("core", false, Side::Sender))

    rules = Rules.new
    rules.add_file("rules", text: "-C k\n")
    refute_equal(-1, rules.match("k", false, Side::Sender))
    assert_equal(-1, rules.match("core", false, Side::Sender))

    rules = Rules.new
    rules.add("+C k")
    rules.add("- *")
    assert_equal(-1, rules.match("k", false, Side::Sender))
    refute_equal(-1, rules.match("core", false, Side::Sender))
    assert_equal(-1, rules.match("j", false, Side::Sender))
  end

  # Stock refuses a letter after a command that it does not know and names
  # it, as it does a refused modifier (#220). `-C,` is "invalid modifier ','",
  # and `exclude,k` names the letter at its own position.
  def test_a_letter_stock_does_not_know_after_a_command_is_refused_with_its_words
    {
      "-C,"       => "invalid modifier ',' at position 2 in filter rule: -C,",
      "-C,k"      => "invalid modifier ',' at position 2 in filter rule: -C,k",
      "-,k"       => "invalid modifier 'k' at position 2 in filter rule: -,k",
      "-k k"      => "invalid modifier 'k' at position 1 in filter rule: -k k",
      "exclude,k" => "invalid modifier 'k' at position 8 in filter rule: exclude,k",
    }.each do |line, message|
      error = assert_raises(FilterError, line) { Rules.new.add(line) }
      assert_equal message, error.message, line
    end

    error = assert_raises(FilterError) { Rules.new.add_file("rules", text: "-C,\n") }
    assert_equal "invalid modifier in filter rule: <rule from rules line 1>", error.message
  end

  private def root? : Bool
    LibC.geteuid.zero?
  end
end
