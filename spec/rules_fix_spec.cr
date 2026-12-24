require "./spec_helper"
require "file_utils"

# Fixes to the reported defects: progress lines for files reported once, the
# 'C' modifier on merge directives, the protocol-29 pre-flight for dir-merge,
# the refused compression flag, the skips that keep one bad source from
# ending a scan, and the hostile-peer bounds on a received rule list.
class RulesFixTest < Minitest::Test
  include OpenRsyncCrystalCore

  @root : String = ""

  def setup
    @root = File.join(Dir.tempdir, "openrsync-rulesfix-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(@root)
    File.write(File.join(@root, "empty.rules"), "")
  end

  def teardown
    FileUtils.rm_rf(@root)
  end

  # The roles report a file once, at its end, so every update is both the
  # first and the last of its file; each file has to print its line, with a
  # rate that describes that file alone.
  def test_a_file_reported_once_still_prints_its_progress_line
    io = IO::Memory.new
    clock = FakeClock.new
    progress = Progress.new(io, 0.5.seconds, -> { clock.now })

    [1000, 2000, 3000].each_with_index do |size, index|
      clock.advance(1.second)
      progress.update(size.to_i64, size.to_i64, true, 2 - index, 3_i64)
    end

    lines = io.to_s.lines
    assert_equal 3, lines.size
    assert_equal [
      "\r          1,000 100%    0.00kB/s    0:00:00 (xfr#1, to-chk=2/3)",
      "\r          2,000 100%    0.00kB/s    0:00:00 (xfr#2, to-chk=1/3)",
      "\r          3,000 100%    0.00kB/s    0:00:00 (xfr#3, to-chk=0/3)",
    ], lines
  end

  # A file reported in one update has no time of its own yet, so its rate is
  # zero and its clock reads 00:00; the sane line is the one that says so,
  # not a rate carried over from the file before it.
  def test_a_progress_line_of_a_single_update_carries_a_sane_rate
    io = IO::Memory.new
    clock = FakeClock.new
    progress = Progress.new(io, 0.5.seconds, -> { clock.now })

    clock.advance(1.second)
    progress.update(4096_i64, 4096_i64, true, 0_i64, 1_i64)

    assert_equal "\r          4,096 100%    0.00kB/s    0:00:00 (xfr#1, to-chk=0/1)\n",
      io.to_s
  end

  def test_a_progress_line_between_files_waits_for_the_interval
    io = IO::Memory.new
    clock = FakeClock.new
    progress = Progress.new(io, 0.5.seconds, -> { clock.now })

    progress.update(0_i64, 1000_i64, false, 1_i64)
    assert_equal "", io.to_s
  end

  def test_dir_merge_with_c_keeps_the_cvs_compat_modifier
    rules = Rules.new
    rules.add("dir-merge,C .cvsignore")

    rule = rules.rules.first
    assert_equal RuleType::DirMerge, rule.type
    assert_equal ".cvsignore", rule.pattern
    assert rule.original_modifiers.merge_cvs_compat?
    refute rule.original_modifiers.cvs_exclude?
  end

  def test_a_bare_dir_merge_c_defaults_to_the_cvsignore_name
    rules = Rules.new
    rules.add("dir-merge,C")

    rule = rules.rules.first
    assert_equal RuleType::DirMerge, rule.type
    assert_equal ".cvsignore", rule.pattern
    assert rule.modifiers.merge_cvs_compat?
  end

  def test_dir_merge_with_c_turns_on_inherit_word_split_and_exclude
    rules = Rules.new
    rules.add(":C .cvsignore")

    rule = rules.rules.first
    assert_equal RuleType::DirMerge, rule.type
    assert_equal ".cvsignore", rule.pattern
    assert rule.modifiers.merge_no_inherit?
    assert rule.modifiers.merge_word_split?
    assert rule.modifiers.merge_exclude?
    assert rule.modifiers.merge_cvs_compat?
  end

  def test_a_merge_with_c_does_not_add_the_cvsignore_rules
    rules = Rules.new
    rules.add("merge,C #{@root}/empty.rules")

    assert_equal ["#{@root}/empty.rules"], rules.rules.select(&.type.merge?)
      .map(&.pattern)
    # Only the merge directive itself is in the list; the CVS ignore names
    # would have been appended after it.
    assert_equal 1, rules.rules.size
  end

  # A dir-merge directive the sender would never put on the wire below
  # protocol 29 still fails the transfer: the sender's copy is dropped from
  # the wire quietly, so the check has to cover the whole list.
  def test_a_sender_with_a_dir_merge_refuses_protocol_27_and_writes_nothing
    rules = Rules.new
    rules.add("dir-merge .excl")
    rules.add("- *.o")

    io = IO::Memory.new
    error = assert_raises(FilterError) { rules.write(Wire.new(io), Side::Sender, 27) }
    assert_match "protocol 29", error.message.to_s
    assert_equal 0, io.to_s.bytesize
  end

  def test_a_sender_without_a_dir_merge_still_writes_protocol_27
    rules = Rules.new
    rules.add("- *.o")

    io = IO::Memory.new
    rules.write(Wire.new(io), Side::Sender, 27)
    refute_equal 0, io.to_s.bytesize
  end

  # With no `v` capability named, `-z` is the legacy zlib stream (issue 287).
  def test_compression_reaches_the_command_line
    args = ServerArgs.build(Options.new(compress: true), :sender,
      sources: ["src"], sink: "dst")
    assert args.any?(&.matches?(/\A-[a-zA-Z]*z/)), args.inspect
  end

  def test_a_missing_top_level_source_skips_and_the_rest_still_transfers
    good = File.join(@root, "good")
    Dir.mkdir_p(good)
    File.write(File.join(good, "file.txt"), "x\n")

    errors = [] of String
    nodes = LocalTree.scan(["/nonexistent/openrsync-source", good], true,
      errors: errors)

    assert nodes.any? { |node| node.entry.name == "good/file.txt" }
    assert_equal 1, errors.size
    assert_match "/nonexistent/openrsync-source", errors.first
  end

  def test_a_missing_files_from_name_skips_and_the_rest_still_transfers
    root = @root
    Dir.mkdir_p(File.join(root, "sub"))
    File.write(File.join(root, "sub", "kept.txt"), "x\n")

    names = FilesFrom.parse_all("gone.txt\nsub/kept.txt\n")
    nodes = LocalTree.from_list(root, names, false)

    assert nodes.any? { |node| node.entry.name == "sub/kept.txt" }
  end

  def test_a_from0_name_keeps_its_carriage_return
    path = File.join(@root, "names")
    File.write(path, "we\rrd\0plain\0")

    names = FilesFrom.read_file(path, '\0')

    assert_equal ["we\rrd", "plain"], names.map(&.path)
  end

  def test_a_crlf_line_list_still_strips_the_carriage_return
    path = File.join(@root, "names-crlf")
    File.write(path, "a.txt\r\nb.txt\r\n")

    names = FilesFrom.read_file(path)

    assert_equal ["a.txt", "b.txt"], names.map(&.path)
  end

  def test_a_rule_at_the_buffer_bound_is_refused_like_the_c
    io = IO::Memory.new
    wire = Wire.new(io)
    wire.write_int(Rules::MAX_RULE)
    io.rewind

    assert_raises(ProtocolError) { Rules.new.read(Wire.new(io)) }
  end

  def test_a_rule_count_past_the_cap_is_refused
    io = IO::Memory.new
    wire = Wire.new(io)
    (Rules::MAX_RULES + 1).times do
      wire.write_int(3)
      wire.write_bytes("- x".to_slice)
    end
    wire.write_int(0)
    io.rewind

    assert_raises(ProtocolError) { Rules.new.read(Wire.new(io)) }
  end

  def test_a_dir_merge_rule_file_that_cannot_be_statted_is_an_error
    plain = File.join(@root, "plain")
    File.write(plain, "not a directory\n")

    rules = Rules.new
    rules.add("dir-merge .cvsignore")

    error = assert_raises(FilterError) { rules.dir_push(plain, 0) }
    assert_match "cannot read rules", error.message.to_s
  end

  # A per-directory rule file that cannot be read is no rules for a sending
  # walk, as stock rsync reads it: the walk goes on, and the file itself is what
  # fails to send (#211). A delete scan keeps the refusal, so the directory it
  # sits in is kept whole.
  def test_an_unreadable_dir_merge_file_is_no_rules_for_a_sending_walk
    tree = File.join(@root, "unreadable-rules")
    Dir.mkdir_p(tree)
    File.write(File.join(tree, ".excl"), "*.o\n")
    File.chmod(File.join(tree, ".excl"), 0o000)

    rules = Rules.new
    rules.add("dir-merge .excl")
    rules.dir_push(tree, 0, sending: true)
    assert_equal 0, rules.match("a.o", false, Side::Sender)
    rules.dir_pop(tree)

    scan = Rules.new
    scan.add("dir-merge .excl")
    assert_raises(FilterError) { scan.dir_push(tree) }
  end

  # A --relative source named with a trailing slash walks under the same
  # wire prefix as one without, and its per-directory rule file still loads
  # and still matches the names the walk sends.
  def test_the_dir_push_strip_survives_a_relative_trailing_slash
    tree = File.join(@root, "a", "b")
    Dir.mkdir_p(tree)
    File.write(File.join(tree, ".excl"), "*.o\n")
    File.write(File.join(tree, "x.o"), "o\n")
    File.write(File.join(tree, "x.c"), "c\n")

    rules = Rules.new
    rules.add("dir-merge,- .excl")

    nodes = LocalTree.scan([File.join(tree) + "/"], true, rules, relative: true)
    names = nodes.map(&.entry.name)

    # A --relative source keeps its whole path, folded of the leading slash.
    refute names.any?(&.ends_with?("/x.o"))
    assert names.any?(&.ends_with?("/x.c"))
  end

  # A clock the test moves by hand, so a rate and a duration are exact.
  private class FakeClock
    getter now : Time::Instant

    def initialize
      @now = Time.instant
    end

    def advance(span : Time::Span) : Nil
      @now += span
    end
  end
end
