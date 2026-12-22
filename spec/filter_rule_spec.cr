require "./spec_helper"

# The expected values here were produced by compiling openrsync's `rules.c`
# and dumping the fields of each `struct rule` it builds.
class FilterRuleTest < Minitest::Test
  include OpenRsyncCrystalCore

  def test_parses_the_command_field
    assert_equal({RuleType::Exclude, RuleModifier::None},
      FilterRule.parse_command("-".to_slice))
    assert_equal({RuleType::Exclude, RuleModifier::Sending},
      FilterRule.parse_command("-s".to_slice))
    assert_equal({RuleType::Exclude, RuleModifier::Sending | RuleModifier::Receiving},
      FilterRule.parse_command("-sr".to_slice))
    assert_equal({RuleType::Exclude, RuleModifier::Negate},
      FilterRule.parse_command("-!".to_slice))
    assert_equal({RuleType::Include, RuleModifier::None},
      FilterRule.parse_command("+".to_slice))
    assert_equal({RuleType::Clear, RuleModifier::None},
      FilterRule.parse_command("!".to_slice))
    assert_equal({RuleType::Clear, RuleModifier::None},
      FilterRule.parse_command("clear".to_slice))
    assert_equal({RuleType::DirMerge, RuleModifier::MergeNoInherit | RuleModifier::MergeExclude},
      FilterRule.parse_command("dir-merge,n-".to_slice))
    assert_equal({RuleType::DirMerge, RuleModifier::MergeNoInherit | RuleModifier::MergeExclude},
      FilterRule.parse_command("dir-merge,-n".to_slice))
    assert_equal({RuleType::Protect, RuleModifier::Perishable},
      FilterRule.parse_command("protect,p".to_slice))
  end

  def test_long_names_match_on_a_prefix
    assert_equal(RuleType::Exclude,
      FilterRule.parse_command("excl".to_slice)[0])
    assert_equal(RuleType::DirMerge,
      FilterRule.parse_command("dir-m".to_slice)[0])
    # A bare "e" is the first letter of "exclude", so the C reads it as one.
    assert_equal({RuleType::Exclude, RuleModifier::None},
      FilterRule.parse_command("e".to_slice))
  end

  def test_rejects_unknown_commands_and_modifiers
    assert_equal(RuleType::None, FilterRule.parse_command("".to_slice)[0])
    assert_equal(RuleType::None, FilterRule.parse_command("bogus".to_slice)[0])
    assert_equal(RuleType::None, FilterRule.parse_command("-z".to_slice)[0])
    assert_equal(RuleType::None, FilterRule.parse_command("hide,z".to_slice)[0])
  end

  def test_parse_modifiers_reports_what_it_could_not_consume
    assert_equal({RuleModifier::Sending | RuleModifier::Receiving | RuleModifier::Perishable, 0},
      FilterRule.parse_modifiers("srp".to_slice))
    assert_equal({RuleModifier::Sending, 1},
      FilterRule.parse_modifiers("sz".to_slice))
    assert_equal({RuleModifier::None, 0},
      FilterRule.parse_modifiers("".to_slice))
  end

  # `x` is stock rsync's xattr modifier and has no openrsync counterpart, so it
  # is the one letter openrsync's `parse_command` reads as part of a pattern and
  # this port reads as a modifier. Every other letter keeps openrsync's answer,
  # which is why the two expectations above name `z` instead.
  def test_the_x_modifier_is_rsyncs
    assert_equal({RuleType::Exclude, RuleModifier::Xattr},
      FilterRule.parse_command("-x".to_slice))
    assert_equal({RuleType::Exclude, RuleModifier::Negate | RuleModifier::Xattr},
      FilterRule.parse_command("-x!".to_slice))
    assert_equal({RuleType::Protect, RuleModifier::Xattr | RuleModifier::Perishable},
      FilterRule.parse_command("Pxp".to_slice))
    # A long command spells its modifiers after a comma, as the reference does.
    assert_equal({RuleType::Include, RuleModifier::Xattr},
      FilterRule.parse_command("include,x".to_slice))
    assert_equal({RuleModifier::Sending | RuleModifier::Xattr | RuleModifier::Perishable, 0},
      FilterRule.parse_modifiers("sxp".to_slice))
  end

  def test_restrict_modifiers_drops_what_a_rule_cannot_use
    assert_equal(RuleModifier::CvsExclude | RuleModifier::Sending,
      FilterRule.restrict_modifiers(RuleType::Exclude,
        RuleModifier::CvsExclude | RuleModifier::Sending))
    assert_equal(RuleModifier::None,
      FilterRule.restrict_modifiers(RuleType::Exclude, RuleModifier::MergeExclude))
    assert_equal(RuleModifier::None,
      FilterRule.restrict_modifiers(RuleType::Clear, RuleModifier::Sending))
  end

  def test_a_merge_directive_cannot_both_exclude_and_include
    assert_nil FilterRule.restrict_modifiers(RuleType::DirMerge,
      RuleModifier::MergeExclude | RuleModifier::MergeInclude)
    assert_equal(RuleModifier::MergeExclude | RuleModifier::MergeNoInherit,
      FilterRule.restrict_modifiers(RuleType::DirMerge,
        RuleModifier::MergeExclude | RuleModifier::MergeNoInherit))
  end

  # A comma separates the modifiers only after a long name or right after a
  # one-letter command: stock refuses `-C,` with "invalid modifier ','", and
  # takes `exclude,C` and `-,` as the command with its modifiers (#220).
  def test_a_comma_is_a_separator_only_after_the_command
    assert_equal({RuleType::None, RuleModifier::None},
      FilterRule.parse_command("-C,".to_slice))
    assert_equal 2, FilterRule.unknown_modifier_index("-C,".to_slice)
    assert_equal 8, FilterRule.unknown_modifier_index("exclude,k".to_slice)
    assert_equal 1, FilterRule.unknown_modifier_index("-k".to_slice)
    assert_nil FilterRule.unknown_modifier_index("-C".to_slice)
    assert_equal({RuleType::Exclude, RuleModifier::CvsExclude | RuleModifier::MergeCvsCompat},
      FilterRule.parse_command("exclude,C".to_slice))
  end

  def test_pattern_is_required_except_for_clear_and_cvs_exclude
    assert FilterRule.pattern_valid?(RuleType::Clear, RuleModifier::None, "")
    refute FilterRule.pattern_valid?(RuleType::Clear, RuleModifier::None, "x")
    refute FilterRule.pattern_valid?(RuleType::Exclude, RuleModifier::None, "")
    assert FilterRule.pattern_valid?(RuleType::Exclude, RuleModifier::None, "x")
    assert FilterRule.pattern_valid?(RuleType::Exclude, RuleModifier::CvsExclude, "")
  end

  def test_send_and_receive_modifiers_respell_the_rule
    assert_equal({RuleType::Hide, RuleModifier::None},
      FilterRule.promote(RuleType::Exclude, RuleModifier::Sending))
    assert_equal({RuleType::Protect, RuleModifier::None},
      FilterRule.promote(RuleType::Exclude, RuleModifier::Receiving))
    assert_equal({RuleType::Exclude, RuleModifier::Sending | RuleModifier::Receiving},
      FilterRule.promote(RuleType::Exclude,
        RuleModifier::Sending | RuleModifier::Receiving))
    assert_equal({RuleType::Show, RuleModifier::None},
      FilterRule.promote(RuleType::Include, RuleModifier::Sending))
    assert_equal({RuleType::Risk, RuleModifier::None},
      FilterRule.promote(RuleType::Include, RuleModifier::Receiving))
    assert_equal({RuleType::Include, RuleModifier::Sending | RuleModifier::Receiving},
      FilterRule.promote(RuleType::Include,
        RuleModifier::Sending | RuleModifier::Receiving))
  end

  # A rule that names both sides is not the rule that names neither (issue 42):
  # stock sends it as `-sr` and `--delete-excluded` leaves it alone.
  def test_a_rule_naming_both_sides_keeps_both_letters_and_spells_them_on_the_wire
    type, modifiers = FilterRule.promote(RuleType::Exclude,
      RuleModifier::Sending | RuleModifier::Receiving)
    rule = FilterRule.build(type, "*.o", modifiers)
    assert_equal "-sr ", rule.wire_command
  end

  def test_promotion_strips_direction_modifiers_and_keeps_real_ones
    assert_equal({RuleType::Hide, RuleModifier::None},
      FilterRule.promote(RuleType::Hide, RuleModifier::Receiving))
    assert_equal({RuleType::Hide, RuleModifier::Perishable},
      FilterRule.promote(RuleType::Hide, RuleModifier::Perishable))
    assert_equal({RuleType::Risk, RuleModifier::Perishable},
      FilterRule.promote(RuleType::Risk,
        RuleModifier::Sending | RuleModifier::Perishable))
    assert_equal({RuleType::Clear, RuleModifier::None},
      FilterRule.promote(RuleType::Clear, RuleModifier::Negate))
  end

  def test_merge_directives_keep_their_modifiers
    modifiers = RuleModifier::MergeNoInherit | RuleModifier::MergeExclude
    assert_equal({RuleType::DirMerge, modifiers},
      FilterRule.promote(RuleType::DirMerge, modifiers))
  end

  def test_analyses_patterns_the_way_the_c_does
    assert_analysis("foo", pattern: "foo", file_only: true)
    assert_analysis("/foo", pattern: "foo", anchored: true)
    assert_analysis("bar/", pattern: "bar", only_dir: true, file_only: true)
    assert_analysis("bar/***", pattern: "bar", leading_dir: true)
    assert_analysis("a/b", pattern: "a/b", file_only: false, num_segments: 2)
    # A `**` reaches across separators, so these are rules about the whole path
    # even with no separator of their own (the C counts them as names).
    assert_analysis("**", pattern: "**", no_wild: false, num_segments: -1)
    assert_analysis("a/**/b", pattern: "a/**/b", no_wild: false, num_segments: -1)
    assert_analysis("[a]", pattern: "[a]", file_only: true, no_wild: false)
    assert_analysis("/***", pattern: "***", anchored: true, no_wild: false,
      num_segments: -1)
    # Stock treats this as the directory `a` and the directories below it.
    assert_analysis("a/***/", pattern: "a", only_dir: true, leading_dir: true)
    assert_analysis("//x", pattern: "/x", anchored: true, file_only: false,
      num_segments: 2)
    assert_analysis("x**y", pattern: "x**y", no_wild: false, num_segments: -1)
    assert_analysis("/", pattern: "", anchored: true, file_only: false)
    assert_analysis("", pattern: "", file_only: true)
  end

  def test_only_a_merge_directive_skips_pattern_analysis
    rule = FilterRule.build(RuleType::Merge, "a/b/***", RuleModifier::MergeExclude)
    assert_equal "a/b/***", rule.pattern
    refute rule.anchored?
    refute rule.leading_dir?
    assert_equal 1, rule.num_segments

    # A dir-merge names a file through a pattern, so it is analysed and its
    # modifiers are cut down to the merge ones.
    rule = FilterRule.build(RuleType::DirMerge, ".excl",
      RuleModifier::MergeExclude | RuleModifier::Perishable)
    assert_equal ".excl", rule.pattern
    assert rule.file_only?
    assert_equal RuleModifier::MergeExclude, rule.modifiers
    assert_equal RuleModifier::MergeExclude | RuleModifier::Perishable,
      rule.original_modifiers
  end

  def test_every_type_spells_its_letter_on_the_wire
    {
      RuleType::Exclude  => "- ",
      RuleType::Include  => "+ ",
      RuleType::Clear    => "! ",
      RuleType::Merge    => ". ",
      RuleType::DirMerge => ": ",
      RuleType::Show     => "S ",
      RuleType::Hide     => "H ",
      RuleType::Protect  => "P ",
      RuleType::Risk     => "R ",
    }.each do |type, expected|
      assert_equal expected, FilterRule.build(type, "x", RuleModifier::None).wire_command,
        type.to_s
    end
  end

  def test_an_unknown_type_is_refused_on_the_wire
    rule = FilterRule.build(RuleType::None, "x", RuleModifier::None)
    assert_raises(FilterError) { rule.wire_command }
  end

  def test_a_dir_merge_with_cvs_compat_spells_only_c
    mods = RuleModifier::MergeCvsCompat | RuleModifier::MergeNoInherit |
           RuleModifier::MergeExclude
    rule = FilterRule.build(RuleType::DirMerge, ".cvsignore", mods, mods)
    assert_equal ":C ", rule.wire_command
  end

  def test_modifier_letters_round_trip_through_parse
    set = RuleModifier::Sending | RuleModifier::Receiving |
          RuleModifier::Perishable | RuleModifier::Negate |
          RuleModifier::Xattr | RuleModifier::CvsExclude
    letters = FilterRule.modifier_letters(set)
    parsed, remaining = FilterRule.parse_modifiers(letters.to_slice)
    assert_equal 0, remaining
    assert_equal set | RuleModifier::MergeCvsCompat, parsed
    assert_equal "", FilterRule.modifier_letters(RuleModifier::None)
  end

  def test_a_plain_pattern_has_no_wire_postfix
    rule = FilterRule.build(RuleType::Exclude, "foo", RuleModifier::None)
    assert_equal "", rule.wire_postfix
  end

  def test_pattern_validity_for_the_remaining_types
    assert FilterRule.pattern_valid?(RuleType::Include, RuleModifier::None, "x")
    refute FilterRule.pattern_valid?(RuleType::Include, RuleModifier::None, "")
    assert FilterRule.pattern_valid?(RuleType::Include, RuleModifier::CvsExclude, "")
    refute FilterRule.pattern_valid?(RuleType::Include, RuleModifier::CvsExclude, "x")
    refute FilterRule.pattern_valid?(RuleType::Exclude, RuleModifier::CvsExclude, "x")
    assert FilterRule.pattern_valid?(RuleType::Merge, RuleModifier::None, "f")
    assert FilterRule.pattern_valid?(RuleType::DirMerge, RuleModifier::None, ".excl")
  end

  def test_promote_with_no_modifiers_is_identity
    assert_equal({RuleType::Exclude, RuleModifier::None},
      FilterRule.promote(RuleType::Exclude, RuleModifier::None))
    assert_equal({RuleType::Include, RuleModifier::None},
      FilterRule.promote(RuleType::Include, RuleModifier::None))
  end

  private def assert_analysis(input : String, **expected)
    rule = FilterRule.build(RuleType::Exclude, input, RuleModifier::None)
    name = input.inspect

    no_wild = expected[:no_wild]?
    no_wild = true if no_wild.nil?

    assert_equal expected[:pattern]?, rule.pattern, "pattern of #{name}"
    assert_equal expected[:anchored]? || false, rule.anchored?, "anchored of #{name}"
    assert_equal expected[:file_only]? || false, rule.file_only?, "file_only of #{name}"
    assert_equal no_wild, rule.no_wild?, "no_wild of #{name}"
    assert_equal expected[:only_dir]? || false, rule.only_dir?, "only_dir of #{name}"
    assert_equal expected[:leading_dir]? || false, rule.leading_dir?, "leading_dir of #{name}"
    assert_equal expected[:num_segments]? || 1, rule.num_segments, "num_segments of #{name}"
  end
end
