require "./spec_helper"
require "file_utils"
require "../src/openrsync_crystal_core/blocks"

# Issue 270: the lines stock 3.5.0 prints and the server left out. These are
# the unit halves; the measured comparisons against stock are in AGENTS.md.
class Issue270Test < Minitest::Test
  include OpenRsyncCrystalCore

  @root : String = ""
  @sink : String = ""

  def setup
    @root = File.join(Dir.tempdir, "openrsync-issue270-#{Random::Secure.hex(6)}")
    @sink = File.join(@root, "sink")
    Dir.mkdir_p(@sink)
  end

  def teardown
    FileUtils.rm_rf(@root)
  end

  # A directory holding a protected name is kept, and the scan says so once
  # for it, as a `keeps` candidate that is not a removal.
  def test_a_kept_directory_is_a_candidate_that_is_not_removed
    Dir.mkdir_p(File.join(@sink, "old"))
    File.write(File.join(@sink, "old", "keep"), "keep\n")
    File.write(File.join(@sink, "old", "zz"), "stale\n")
    File.write(File.join(@sink, "stale"), "stale\n")
    options = Options.new(recursive: true, del: DeleteMode::Before)

    candidates = Delete.scan(@sink, list, protecting("keep"), options)
    kept = candidates.select(&.keeps?)

    assert_equal ["old"], kept.map(&.name)
    assert kept.first.directory?
    assert_includes candidates.map(&.name), "old/zz"
    assert_includes candidates.map(&.name), "stale"
  end

  # The message is said through `kept` and counts against nothing: the
  # directory stays, and the cap and the skip count are as they were.
  def test_the_kept_message_does_not_count_against_the_cap
    Dir.mkdir_p(File.join(@sink, "old"))
    File.write(File.join(@sink, "old", "keep"), "keep\n")
    File.write(File.join(@sink, "stale"), "stale\n")
    options = Options.new(recursive: true, del: DeleteMode::Before, max_delete: 0_i64)
    candidates = Delete.scan(@sink, list, protecting("keep"), options)
    said = [] of String

    counts = Delete.apply(candidates, options, kept: ->(c : Delete::Candidate) { said << c.name; nil })

    assert_equal ["old"], said
    assert_equal 0, counts.total
    assert_equal 1, counts.skipped
    assert File.exists?(File.join(@sink, "old", "keep"))
  end

  # A directory the protected name does not reach is removed as before and
  # is never said.
  def test_an_emptied_directory_is_not_said_as_kept
    Dir.mkdir_p(File.join(@sink, "gone"))
    File.write(File.join(@sink, "gone", "junk"), "stale\n")
    options = Options.new(recursive: true, del: DeleteMode::Before)
    candidates = Delete.scan(@sink, list, Rules.new, options)
    said = [] of String

    Delete.apply(candidates, options, kept: ->(c : Delete::Candidate) { said << c.name; nil })

    assert_empty said
    refute File.exists?(File.join(@sink, "gone"))
  end

  # `--info=NAME2` and `-vv` are the levels the uptodate lines ask for; a
  # bare `name` is level 1 and `ALL` applies to every name.
  def test_info_levels_are_read_per_name
    assert_equal 2, Options.new(info: "name2").info_level("NAME")
    assert_equal 1, Options.new(info: "name").info_level("NAME")
    assert_equal 3, Options.new(info: "all3").info_level("NAME")
    assert_equal 0, Options.new(info: "progress2").info_level("NAME")
    assert_equal 0, Options.new.info_level("NAME")
  end

  def test_itemizing_is_read_from_the_out_format
    assert Options.new(out_format: "%i %n").itemizing?
    refute Options.new(out_format: "%n").itemizing?
    refute Options.new.itemizing?
  end

  # An identical file matches each of its blocks once, and the window at
  # each block is a hash hit with no false alarm.
  def test_identical_data_counts_each_block_as_a_match
    data = Bytes.new(2048) { |i| ((i * 7 + 3) & 0xff).to_u8 }
    matcher = BlkMatcher.new(block_set(data, 700), data, 0x01020304)

    matcher.steps

    assert_equal 3, matcher.blocks_matched
    assert_equal 3, matcher.hash_hits
    assert_equal 0, matcher.false_alarms
  end

  # Data with no block in common matches nothing, and each hash hit it does
  # get is a false alarm, the strong checksum refusing it.
  def test_unrelated_data_matches_nothing
    basis = Bytes.new(2048) { |i| ((i * 7 + 3) & 0xff).to_u8 }
    other = Bytes.new(2048) { |i| ((i * 13 + 5) & 0xff).to_u8 }
    matcher = BlkMatcher.new(block_set(basis, 700), other, 0x01020304)

    matcher.steps

    assert_equal 0, matcher.blocks_matched
    assert_equal matcher.hash_hits, matcher.false_alarms
  end

  # A protect rule for `name`, as `-f 'P name'` gives it.
  private def protecting(name : String) : Rules
    rules = Rules.new
    rules.add("P #{name}")
    rules
  end

  private def list : FileList
    FileList.new([FileEntry.new(".", mode: FileEntry::FORMAT_DIR, top_level: true)])
  end

  # The block set the receiver builds for a basis, as blocks_spec builds it.
  private def block_set(data : Bytes, len : Int32, csum = 16) : BlkSet
    blksz = data.size // len
    rem = data.size % len
    blksz += 1 unless rem.zero?
    blks = Array(Blk).new(blksz)
    offs = 0_i64
    blksz.times do |i|
      length = (i == blksz - 1 && !rem.zero?) ? rem : len
      piece = data[offs.to_i32, length]
      blks << Blk.new(offs, i, length, Checksum.fast(piece),
        Checksum.block(piece, 0x01020304)[0, csum])
      offs += length
    end
    BlkSet.new(blksz, len, csum, rem, blks, offs)
  end
end
