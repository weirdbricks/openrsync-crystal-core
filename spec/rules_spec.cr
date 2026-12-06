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

  def test_rule_files_are_newline_separated_by_default
    assert_equal '\n', Options.new.rule_delimiter
  end

  # `-0` (openrsync's `opts.from0`) says the rule files are NUL-separated,
  # so a pattern may hold a newline of its own.
  def test_from0_separates_rule_files_with_nul_bytes
    path = File.join(Dir.tempdir, "rules-from0-#{Random::Secure.hex(4)}")
    File.write(path, "- *.o\0+ keep.o\0- odd\nname\0")

    options = Options.new(from0: true)
    assert_equal '\0', options.rule_delimiter

    rules = Rules.new
    rules.add_file(path, RuleType::Exclude, delimiter: options.rule_delimiter)

    assert_equal ["*.o", "keep.o", "odd\nname"], rules.rules.map(&.pattern)
    assert_equal [RuleType::Exclude, RuleType::Include, RuleType::Exclude],
      rules.rules.map(&.type)
  ensure
    File.delete(path) if path && File.file?(path)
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

  def test_rules_round_trip_over_the_wire
    lines = ["- *.c", "+ keep.c", "- /anchored", "- dir/", "- dir/***",
             "-s hide-me", "+r risk-me", "-! negated", "- foo/bar", "- [abc]x"]
    sent = Rules.new
    lines.each { |line| sent.add(line) }

    received = round_trip(sent, Side::Receiver, 27)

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

  def test_a_sender_only_forwards_the_rules_the_peer_acts_on
    sent = Rules.new
    ["- excluded", "+ included", "-s hidden", "-r protected", "+r risky",
     "-sr both"].each { |line| sent.add(line) }

    received = round_trip(sent, Side::Sender, 27)

    assert_equal %w[excluded included protected risky both],
      received.rules.map(&.pattern)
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
  # ours: the C exits on it, we report it as a protocol error.
  def test_a_rule_the_peer_cannot_mean_is_a_protocol_error
    io = IO::Memory.new
    wire = Wire.new(io)
    payload = "merge,- /nonexistent/rules-from-peer".to_slice
    wire.write_int(payload.size)
    wire.write_bytes(payload)
    wire.write_int(0)
    io.rewind

    error = assert_raises(ProtocolError) { Rules.new.read(Wire.new(io)) }
    assert_match "bad rule", error.message.to_s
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

  private def round_trip(rules : Rules, side : Side, protocol : Int32,
                         delta_excluded : Bool = false) : Rules
    io = IO::Memory.new
    rules.write(Wire.new(io), side, protocol, delta_excluded)
    io.rewind

    received = Rules.new
    received.read(Wire.new(io))
    received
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
