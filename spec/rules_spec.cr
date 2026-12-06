require "./spec_helper"

class RulesTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The script and the output beside it were produced by driving openrsync's
  # own `rules.c` through the same commands, so the golden pins the matching
  # behaviour rule by rule. Each section starts from an empty rule list.
  def test_matches_the_c_on_the_generated_script
    script = File.read(File.join(__DIR__, "fixtures", "rules_script.txt"))
    golden = File.read(File.join(__DIR__, "fixtures", "rules_match_golden.txt"))

    assert_equal golden, replay(script)
  end

  def test_a_merge_directive_is_refused_for_now
    rules = Rules.new
    error = assert_raises(FilterError) { rules.add("dir-merge .exclude") }
    assert_match "merge directives", error.message.to_s
  end

  def test_a_rule_without_a_command_needs_a_default
    rules = Rules.new
    assert_raises(FilterError) { rules.add("*.c") }
    rules.add("*.c", RuleType::Exclude)
    assert_equal(-1, rules.match("a.c", false, Side::Sender))
    assert_equal 0, rules.match("a.h", false, Side::Sender)
  end

  def test_comments_and_blank_lines_are_ignored
    rules = Rules.new
    rules.add("# a comment")
    rules.add("; another")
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

  def test_base_resolves_absolute_rules
    rules = Rules.new
    rules.base = "/root"
    assert_equal "/root", rules.base
    rules.add("-/ var")
    assert_equal(-1, rules.match("var", false, Side::Sender))
    assert_equal(-1, rules.match("srv/var", false, Side::Sender))
  end

  def test_a_relative_base_hangs_off_the_working_directory
    rules = Rules.new
    rules.base = "sub"
    assert_equal "#{Dir.current}/sub/", rules.base
    rules.base = "."
    assert_equal "#{Dir.current}/", rules.base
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

      case line[0]?
      when 'B'
        rules.base = line.byte_slice(2)
      when 'R'
        replay_rule(rules, line.byte_slice(2), output)
      when 'M'
        replay_match(rules, line.byte_slice(2), output)
      end
    end

    output.to_s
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
end
