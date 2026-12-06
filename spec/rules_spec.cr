require "./spec_helper"

class RulesTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The script and the output beside it were produced by driving openrsync's
  # own `rules.c` through the same commands, so the golden pins the matching
  # behaviour rule by rule. Each section starts from an empty rule list.
  # The files the script reads, with the contents the C saw.
  MERGE_FILES = {
    "/tmp/rules-merge-excl.txt"   => "*.o\ntmp/\n",
    "/tmp/rules-merge-inc.txt"    => "*.c\n",
    "/tmp/rules-merge-cmds.txt"   => "- a\n+ b\n",
    "/tmp/rules-tree/.excl"       => "*.log\n",
    "/tmp/rules-tree/sub/.excl"   => "*.tmp\n",
    "/tmp/rules-tree3/.excl"      => ": .extra\n- *.log\n",
    "/tmp/rules-tree3/sub/.extra" => "- *.tmp\n",
  }

  # Directories the script walks into; the files above live in them.
  TREES = ["/tmp/rules-tree/sub/deep", "/tmp/rules-tree3/sub"]

  def setup
    MERGE_FILES.each do |path, contents|
      Dir.mkdir_p(File.dirname(path))
      File.write(path, contents)
    end
    TREES.each { |path| Dir.mkdir_p(path) }
  end

  def test_matches_the_c_on_the_generated_script
    setup
    script = File.read(File.join(__DIR__, "fixtures", "rules_script.txt"))
    golden = File.read(File.join(__DIR__, "fixtures", "rules_match_golden.txt"))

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

  def test_a_missing_merge_file_is_an_error
    rules = Rules.new
    assert_raises(FilterError) { rules.add("merge,- /nonexistent/rules") }
  end

  def test_a_missing_optional_rule_file_is_skipped
    rules = Rules.new
    rules.add_file("/nonexistent/rules", RuleType::Exclude, must_exist: false)
    assert_empty rules.rules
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
