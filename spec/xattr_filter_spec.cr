require "./spec_helper"
require "file_utils"

# The `x` rule modifier: stock rsync's way of filtering extended-attribute
# *names*, which has no openrsync counterpart. Everything here follows what
# rsync 3.5.0 does, measured rather than assumed (`xattrs.c`, `exclude.c`):
#
# * a rule carrying `x` answers about attribute names and about nothing else,
#   and a rule without it answers about paths and about nothing else — the two
#   halves never see each other (`rule_matches`: `if (!(name_flags &
#   NAME_IS_XATTR) ^ !(ex->rflags & FILTRULE_XATTR)) return 0`);
# * the first such rule switches the built-in namespace filtering off for the
#   whole process (`saw_xattr_filter`), which is why
#   `--filter='-x system.*'` is the documented way to say what the default
#   already says;
# * the same rules decide what a side lists, what it writes and what it may
#   remove, because `rsync_xal_get`, `receive_xattr` and `rsync_xal_set` all ask
#   the one question.
#
# The grammar, the wire spelling and the refusals are pinned here; the peer is
# `spec/interop_xattr_filter_spec.cr`.
class XattrFilterGrammarTest < Minitest::Test
  include OpenRsyncCrystalCore

  private def rules(*lines : String) : Rules
    list = Rules.new
    lines.each { |line| list.add(line) }
    list
  end

  private def only(list : Rules) : FilterRule
    assert_equal 1, list.rules.size
    list.rules.first
  end

  def test_an_x_rule_is_an_xattr_rule
    rule = only(rules("-x system.*"))

    assert_equal RuleType::Exclude, rule.type
    assert rule.original_modifiers.xattr?
    assert rule.modifiers.xattr?
    assert_equal "system.*", rule.pattern
  end

  def test_a_negated_x_rule_keeps_the_negation
    rule = only(rules("-x! user.*"))

    assert_equal RuleType::Exclude, rule.type
    assert rule.original_modifiers.negate?
    assert rule.original_modifiers.xattr?
    assert_equal "user.*", rule.pattern
  end

  # A one-sided rule is respelled as the type that means the same thing, which
  # is openrsync's `rule_modified` and so is what this port writes on the wire:
  # `-xr *` travels as `Px *`. Stock rsync writes `-xr *` for the same rule and
  # reads either (measured: `--filter='Px *'` hides every attribute name on the
  # receiving side and nothing on the sending side), so the two ends agree
  # whichever spelling arrives.
  def test_a_receiver_only_x_rule_is_a_protect_rule
    rule = only(rules("-xr *"))

    assert_equal RuleType::Protect, rule.type
    assert rule.original_modifiers.xattr?
    refute rule.original_modifiers.sending?
  end

  def test_a_sender_only_x_rule_is_a_hide_rule
    rule = only(rules("-xs user.tag"))

    assert_equal RuleType::Hide, rule.type
    assert rule.original_modifiers.xattr?
    refute rule.original_modifiers.receiving?
  end

  # The wire spelling is stock rsync's `get_rule_prefix()`: the type letter,
  # then the modifiers in its own order, then one space. Both spellings below
  # were captured from rsync 3.5.0's own client stream (a pull at protocol 31
  # sends its rules framed, `-x! user.*` as the ten bytes `-!x user.*`, and a
  # push with `--delete` sends `-xr *` as five).
  def test_the_wire_spelling_carries_the_x_modifier
    assert_equal "-x system.*",
      String.build { |io| rule_letters(io, rules("-x system.*")) }
    assert_equal "-!x user.*",
      String.build { |io| rule_letters(io, rules("-x! user.*")) }
    # A one-sided rule travels as the promoted letter (see the protect/hide
    # specs above): rsync writes "-xr *" here and reads "Px *" the same way.
    assert_equal "Px *",
      String.build { |io| rule_letters(io, rules("-xr *")) }
    assert_equal "Hx user.tag",
      String.build { |io| rule_letters(io, rules("-xs user.tag")) }
  end

  private def rule_letters(io : IO, list : Rules) : Nil
    rule = only(list)
    io << rule.wire_command
    io << rule.pattern
    io << rule.wire_postfix
  end

  def test_an_x_rule_survives_a_protocol_30_round_trip
    # No `-xr *` here: a rule about the receiving side alone is not sent by a
    # receiving side (#52); the sending side's round trip is the next test's.
    sent = rules("-x system.*", "-x! user.*", "-xs user.tag", "-x user.test*")
    received = round_trip(sent)

    assert_equal sent.rules.map(&.pattern), received.rules.map(&.pattern)
    assert_equal sent.rules.map(&.type), received.rules.map(&.type)
    sent.rules.zip(received.rules) do |before, after|
      assert after.original_modifiers.xattr?, "#{before.pattern} lost its x modifier"
      assert_equal before.original_modifiers.sending?, after.original_modifiers.sending?
      assert_equal before.original_modifiers.receiving?, after.original_modifiers.receiving?
      assert_equal before.original_modifiers.negate?, after.original_modifiers.negate?
    end
  end

  private def round_trip(sent : Rules, side : Side = Side::Receiver,
                         protocol : Int32 = 30) : Rules
    io = IO::Memory.new
    wire = Wire.new(io)
    sent.write(wire, side, protocol)
    io.rewind

    received = Rules.new
    received.read(Wire.new(io), protocol)
    received
  end

  # Below protocol 29 the only prefixes are the old ones, which have no room for
  # a modifier, so an x rule cannot travel at all. Stock rsync fails the same
  # transfer ("filter rules are too modern for remote rsync") and exits 2.
  def test_an_x_rule_needs_a_protocol_29_peer
    error = assert_raises(FilterError) { round_trip(rules("-x system.*"), protocol: 28) }

    assert_match "too modern", error.message.to_s
  end

  def test_an_x_rule_with_no_pattern_is_refused
    error = assert_raises(FilterError) { rules("-x") }

    assert_match "xattr rule needs a pattern", error.message.to_s
  end

  def test_a_negated_x_rule_with_no_pattern_is_refused
    error = assert_raises(FilterError) { rules("-x!") }

    assert_match "xattr rule needs a pattern", error.message.to_s
  end

  # A letter that only changes how a *rule file* is read has no meaning on a
  # rule about attribute names, and masking it away would silently drop half of
  # what the caller wrote. Stock rsync refuses the same shape ("invalid
  # modifier 'e' at position 2 in filter rule: -xe foo").
  def test_a_merge_modifier_on_an_x_rule_is_refused
    {"-xe foo" => "\"e\"", "-xn foo" => "\"n\"", "-xw foo" => "\"w\"",
     "-x- foo" => "\"-\"", "-x+ foo" => "\"+\""}.each do |line, letter|
      error = assert_raises(FilterError) { rules(line) }

      assert_match "merge modifier", error.message.to_s, "line #{line.inspect}"
      assert_includes error.message.to_s, letter, "line #{line.inspect}"
      assert_includes error.message.to_s, line, "line #{line.inspect}"
    end
  end

  # A control byte in a pattern is reported with the byte's number rather than
  # with the line it came from, so a rule that fails to parse cannot replay a
  # byte a terminal acts on. Stock rsync 3.5.0 accepts such a pattern; this is
  # this port's own refusal (see AGENTS.md).
  def test_a_control_byte_in_an_x_pattern_is_refused
    error = assert_raises(FilterError) { rules("-x user.\u{1}tag") }

    assert_match "control byte 0x01", error.message.to_s
    refute_includes error.message.to_s, "\u{1}"
  end

  # The refusal belongs to the x grammar: a path rule keeps openrsync's
  # leniency, which is what the reference's own patterns (tabs and newlines in
  # a `:C` list, a `\n` from a rule file) rely on.
  def test_a_control_byte_stays_allowed_in_a_path_rule
    rule = only(rules("- user.\u{1}tag"))

    assert_equal "user.\u{1}tag", rule.pattern
    refute rule.original_modifiers.xattr?
  end

  # The two halves of the grammar never meet: an x rule decides nothing about a
  # path, and a path rule decides nothing about an attribute name.
  def test_an_x_rule_never_affects_a_path
    list = rules("-x user.b")

    assert_equal 0, list.match("user.b", false, Side::Sender)
    assert_equal 0, list.match("dir/user.b", false, Side::Receiver)
    assert list.xattr_excluded?("user.b", Side::Sender)
  end

  def test_a_path_rule_never_affects_an_attribute
    list = rules("- user.b", "+ user.keep", "-r user.protected")

    refute list.xattr_excluded?("user.b", Side::Sender)
    refute list.xattr_excluded?("user.keep", Side::Receiver)
    refute list.xattr_excluded?("user.protected", Side::Receiver)
    assert_equal(-1, list.match("user.b", false, Side::Sender))
  end

  # Half a megabyte of `-x` rules and not one of them can hide a file: the
  # promise above is about the walk, not about the pattern.
  def test_an_x_file_rule_always_matches_and_still_hides_no_file
    list = rules("-x *")

    assert_equal 0, list.match("anything", false, Side::Sender)
    assert list.xattr_excluded?("user.anything", Side::Receiver)
  end

  def test_a_clear_rule_retires_an_x_rule
    list = rules("-x system.*", "!")

    refute list.xattr_excluded?("system.posix_acl_access", Side::Sender)
    # The flag is set where the rule was parsed, so it survives the clear: the
    # reference keeps `saw_xattr_filter` for the whole process.
    assert list.saw_xattr_filter?
  end

  # `saw_xattr_filter` is set by any rule carrying `x`, and by nothing else.
  def test_the_flag_is_set_by_an_x_rule_and_only_by_one
    refute Rules.new.saw_xattr_filter?
    refute rules("- user.b", "+ user.c", "-r user.d").saw_xattr_filter?
    assert rules("-xr *").saw_xattr_filter?
    # A rule that decides nothing here, or that a clear rule retires, still
    # counts: the reference sets the flag in its parser, not in its matcher.
    assert rules("-xs user.tag").saw_xattr_filter?
  end

  # A single-instance merge file can be pointed at with the modifier, which
  # sets the flag for the whole transfer but is not inherited by the rules the
  # file holds: measured on 3.5.0, where `--filter='.x- <file>'` whose file
  # holds `user.b` filters the *file* of that name and leaves the attribute
  # alone.
  def test_a_merge_directive_can_carry_x
    with_rule_file("user.b\n") do |path|
      list = rules(".x- #{path}")

      assert list.saw_xattr_filter?
      refute list.xattr_excluded?("user.b", Side::Sender)
      assert_equal(-1, list.match("user.b", false, Side::Sender))
    end
  end

  # A per-directory rule file that writes its own x rule raises the flag for the
  # whole transfer even when its directive does not carry one, because the lists
  # a directory pulls in share the one state object (`RulesState`) and rsync's
  # flag is a fact about the transfer rather than about a list.
  def test_a_dir_merge_rule_file_raises_the_flag_for_the_transfer
    root = File.join(Dir.tempdir, "openrsync-xfilter-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      File.write(File.join(root, ".rules"), "-x system.*\n")
      list = Rules.new
      list.add(": .rules")
      refute list.saw_xattr_filter?, "no x rule has been parsed yet"

      list.dir_push(root)
      assert list.saw_xattr_filter?, "the file's x rule should have raised the flag"
      assert list.xattr_excluded?("system.posix_acl_access", Side::Sender)
      refute list.match("system.posix_acl_access", false, Side::Sender) < 0,
        "an x rule must not hide a path"

      list.dir_pop(root)
      # The file is gone from the list, so nothing is hidden any more; the flag
      # stays set, as the reference's does.
      refute list.xattr_excluded?("system.posix_acl_access", Side::Sender)
      assert list.saw_xattr_filter?
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def with_rule_file(contents : String, &) : Nil
    path = File.join(Dir.tempdir, "openrsync-xfilter-#{Random::Secure.hex(6)}")
    File.write(path, contents)
    begin
      yield path
    ensure
      File.delete(path) if File.exists?(path)
    end
  end
end

# What the rules decide, name by name, for the three idioms the manual names.
class XattrFilterMatchTest < Minitest::Test
  include OpenRsyncCrystalCore

  private def rules(*lines : String) : Rules
    list = Rules.new
    lines.each { |line| list.add(line) }
    list
  end

  # `--filter='-x system.*'` skips the system namespace.
  def test_a_system_rule_hides_the_system_namespace
    list = rules("-x system.*")

    assert list.xattr_excluded?("system.posix_acl_access", Side::Sender)
    assert list.xattr_excluded?("system.posix_acl_default", Side::Receiver)
    refute list.xattr_excluded?("user.tag", Side::Sender)
    refute list.xattr_excluded?("trusted.tag", Side::Receiver)
  end

  # `--filter='-x! user.*'` is a negated-user match: everything that is not a
  # `user.` name is hidden.
  def test_a_negated_user_rule_hides_every_other_namespace
    list = rules("-x! user.*")

    refute list.xattr_excluded?("user.tag", Side::Sender)
    assert list.xattr_excluded?("system.posix_acl_access", Side::Sender)
    assert list.xattr_excluded?("trusted.tag", Side::Sender)
    assert list.xattr_excluded?("security.selinux", Side::Receiver)
  end

  # `--filter='-xr *'` excludes every name on the receiving side, which is both
  # halves of the receiving answer: nothing is applied and nothing is removed.
  def test_a_receiver_only_wildcard_hides_every_name_on_the_receiver
    list = rules("-xr *")

    assert list.xattr_excluded?("user.tag", Side::Receiver)
    assert list.xattr_excluded?("system.posix_acl_access", Side::Receiver)
    refute list.xattr_excluded?("user.tag", Side::Sender)
  end

  def test_a_sender_only_rule_hides_nothing_from_a_receiver
    list = rules("-xs user.tag")

    assert list.xattr_excluded?("user.tag", Side::Sender)
    refute list.xattr_excluded?("user.tag", Side::Receiver)
  end

  # A wildcard rule is one wildcard: the pattern language is the path language,
  # `*` not spanning a separator and `**` therefore not either, since an
  # attribute name has none.
  def test_a_wildcard_rule_hides_the_names_it_names
    list = rules("-x user.test*")

    assert list.xattr_excluded?("user.test1", Side::Sender)
    assert list.xattr_excluded?("user.test2", Side::Sender)
    refute list.xattr_excluded?("user.other", Side::Sender)
    refute list.xattr_excluded?("user.tes", Side::Sender)
  end

  def test_a_first_match_decides
    list = rules("+x user.keep", "-x user.*")

    refute list.xattr_excluded?("user.keep", Side::Sender)
    assert list.xattr_excluded?("user.other", Side::Sender)
  end

  # The default a rule switches off: with no x rule the built-in namespace
  # filtering stands, and one rule — any rule — takes it over.
  def test_one_rule_switches_the_built_in_default_off
    refute Xattrs::Policy.new.owns_namespace?
    refute Xattrs::Policy.new(rules: rules("- user.tag")).owns_namespace?
    assert Xattrs::Policy.new(rules: rules("-x user.tag")).owns_namespace?

    # A sending side is asked through the same state.
    assert Xattrs::Policy.new(rules: rules("-xr *"), side: Side::Sender).owns_namespace?
  end

  # Without the switch a `system.*` name is never one this side writes, and a
  # `user.*` name is, which is the default the manual describes.
  def test_the_policy_hides_a_name_the_rules_hide
    policy = Xattrs::Policy.new(rules: rules("-x user.secret"))

    refute policy.manages?("user.secret")
    refute policy.removable?("user.secret")
    assert policy.manages?("user.tag")
    assert policy.removable?("user.tag")
  end

  # A receiver-only rule protects without hiding anything from a sender, so a
  # name it protects can still arrive — it just never leaves.
  def test_a_protected_name_is_still_the_senders_to_send
    list = rules("-xr user.keep")
    policy = Xattrs::Policy.new(rules: list)

    refute list.xattr_excluded?("user.keep", Side::Sender)
    refute policy.removable?("user.keep")
  end

  # A rule can narrow what is removed and never widen it: a `system.*` name is
  # not the sink's to lose, whatever was asked for. Stock rsync's own
  # switch-off would let a root receiver remove one.
  def test_no_rule_makes_a_system_name_removable
    [false, true].each do |root|
      policy = Xattrs::Policy.new(root: root, rules: rules("-x user.*"))

      refute policy.removable?("system.posix_acl_access")
      refute Xattrs::Policy.new(root: root, rules: rules("-x system.*"))
        .removable?("system.posix_acl_access")
    end
  end
end

# The same rules against a real file system: what a sending side lists, and what
# a receiving side writes and removes.
class XattrFilterFileSystemTest < Minitest::Test
  include OpenRsyncCrystalCore

  private def rules(*lines : String) : Rules
    list = Rules.new
    lines.each { |line| list.add(line) }
    list
  end

  private def with_file(&)
    path = File.join(Dir.tempdir, "openrsync-xfilter-#{Random::Secure.hex(6)}")
    File.write(path, "data\n")
    begin
      yield path
    ensure
      File.delete(path) if File.exists?(path)
    end
  end

  # The sending side lists what the rules allow, and nothing else.
  def test_a_hidden_name_is_not_listed
    with_file do |path|
      spec_set_xattr(path, "user.tag", "one")
      spec_set_xattr(path, "user.other", "two")

      listed = Xattrs.collect(path, rules: rules("-x user.tag"))
      assert_equal ["user.other"], listed.map(&.name)

      both = Xattrs.collect(path, rules: rules("-x user.gone"))
      assert_equal ["user.other", "user.tag"], both.map(&.name)
    end
  end

  def test_a_negated_rule_lists_only_the_user_namespace
    with_file do |path|
      spec_set_xattr(path, "user.tag", "one")
      spec_set_xattr(path, "system.posix_acl_access", ACL_BLOB)

      listed = Xattrs.collect(path, rules: rules("-x! user.*"))

      assert_equal ["user.tag"], listed.map(&.name)
    end
  end

  # Two paths that differ only in a name the rules hide collect to the same set,
  # which is what keeps the file list's set cache honest: the name is dropped
  # before the block is built and the set numbered.
  def test_a_hidden_name_leaves_the_same_set_to_cache
    with_file do |first|
      with_file do |second|
        spec_set_xattr(first, "user.tag", "one")
        spec_set_xattr(first, "user.secret", "s1")
        spec_set_xattr(second, "user.tag", "one")
        spec_set_xattr(second, "user.secret", "s2")

        list = rules("-x user.secret")
        assert_equal Xattrs.collect(first, rules: list), Xattrs.collect(second, rules: list)
      end
    end
  end

  # A receiving side writes only what the rules allow, and leaves a hidden name
  # where it was: it is neither applied nor taken away.
  def test_a_hidden_name_is_neither_applied_nor_removed
    with_file do |path|
      spec_set_xattr(path, "user.keep", "mine")
      spec_set_xattr(path, "user.stale", "gone")

      failures = Xattrs.apply_path(path,
        [Xattr.value("user.keep", "mine".to_slice),
         Xattr.value("user.stale", "theirs".to_slice)],
        Xattrs::Policy.new(rules: rules("-x user.stale")))

      assert_equal 0, failures
      assert_equal "mine", spec_xattr_text(path, "user.keep")
      assert_equal "gone", spec_xattr_text(path, "user.stale"),
        "a hidden name must keep the sink's value"
    end
  end

  # A receiver-only rule hides its names from both halves of the receiving
  # answer, so what the sink holds stays: measured on 3.5.0, where a source
  # `user.a` of `SRC` and a sink's `DST` under `-f'-xr user.a'` leave `DST` in
  # place. The name is dropped when the set is read — rsync's `receive_xattr`
  # does the same in the receiving process — and it is protected from removal.
  def test_a_receiver_only_rule_leaves_the_sinks_copy
    with_file do |path|
      spec_set_xattr(path, "user.keep", "mine")

      failures = Xattrs.apply_path(path,
        [Xattr.value("user.keep", "theirs".to_slice)],
        Xattrs::Policy.new(rules: rules("-xr user.keep")))

      assert_equal 0, failures
      assert_equal "mine", spec_xattr_text(path, "user.keep")
    end
  end

  # `--filter='-xr *'` stops any attribute from being deleted, and — because the
  # receiver drops what it is shown nothing of — any from being written either.
  # Measured on stock rsync 3.5.0: the sink keeps exactly what it had.
  def test_a_receiver_only_wildcard_changes_nothing
    with_file do |path|
      spec_set_xattr(path, "user.keep", "mine")
      spec_set_xattr(path, "user.stale", "gone")

      failures = Xattrs.apply_path(path,
        [Xattr.value("user.keep", "theirs".to_slice),
         Xattr.value("user.fresh", "new".to_slice)],
        Xattrs::Policy.new(rules: rules("-xr *")))

      assert_equal 0, failures
      assert_equal({"user.keep" => "mine", "user.stale" => "gone"},
        spec_xattrs(path).transform_values { |value| String.new(value) })
    end
  end

  # `-x system.*` keeps the system namespace out of the set the sink keeps,
  # while the names it is shown are applied and the sink's own extra names go.
  def test_a_system_rule_leaves_the_sink_system_names_alone
    with_file do |path|
      spec_set_xattr(path, "system.posix_acl_access", ACL_BLOB)
      spec_set_xattr(path, "user.stale", "gone")

      failures = Xattrs.apply_path(path,
        [Xattr.value("user.tag", "one".to_slice)],
        Xattrs::Policy.new(rules: rules("-x system.*")))

      assert_equal 0, failures
      assert_equal ["system.posix_acl_access", "user.tag"], spec_xattrs(path).keys.sort!
    end
  end

  # A `system.*` name a stock sender lists because the caller owns the
  # namespaces is read rather than refused, and then kept out of what a
  # non-root side writes: refusing it would fail a transfer the reference
  # completes, and writing it is not this side's to do.
  def test_a_system_name_is_read_once_the_caller_owns_the_namespace
    with_stream("system.posix_acl_access", "v") do |wire, cache|
      policy = Xattrs::Policy.new(rules: rules("-x user.tag"))

      assert_equal ["system.posix_acl_access"],
        Xattrs.read(wire, cache, policy).map(&.name)
    end
  end

  # Without an x rule the same name is the back door `-X` refuses to open.
  def test_a_system_name_is_refused_when_no_rule_owns_the_namespace
    with_stream("system.posix_acl_access", "v") do |wire, cache|
      error = assert_raises(ProtocolError) do
        Xattrs.read(wire, cache, Xattrs::Policy.new(rules: rules("- user.tag")))
      end

      assert_match "access control list", error.message.to_s
    end
  end

  # One literal set with one name in it, as a peer would write it.
  private def with_stream(name : String, value : String, &) : Nil
    io = IO::Memory.new
    wire = Wire.new(io)
    wire.write_varint(0)
    wire.write_varint(1)
    wire.write_varint(name.bytesize + 1)
    wire.write_varint(value.bytesize)
    wire.write_bytes(name.to_slice)
    wire.write_byte(0_u8)
    wire.write_bytes(value.to_slice)

    yield Wire.new(IO::Memory.new(io.to_slice)), Xattrs::Cache.new
  end

  # A POSIX access control list as the kernel stores one: the version, then
  # user-object, a named user, group-object, mask and other. It is the one
  # `system.*` name an unprivileged process can put on its own file here, which
  # is why it is the fixture for that namespace.
  ACL_BLOB = Bytes.new(4 + 5 * 8).tap do |bytes|
    IO::ByteFormat::LittleEndian.encode(2_u32, bytes[0, 4])
    [{0x01_u16, 6_u8, 0xffff_ffff_u32}, {0x02_u16, 4_u8, 1000_u32},
     {0x04_u16, 6_u8, 0xffff_ffff_u32}, {0x10_u16, 4_u8, 0xffff_ffff_u32},
     {0x20_u16, 4_u8, 0xffff_ffff_u32}].each_with_index do |(tag, perm, id), index|
      offset = 4 + index * 8
      IO::ByteFormat::LittleEndian.encode(tag, bytes[offset, 2])
      IO::ByteFormat::LittleEndian.encode(perm.to_u16, bytes[offset + 2, 2])
      IO::ByteFormat::LittleEndian.encode(id, bytes[offset + 4, 4])
    end
  end
end
