require "./spec_helper"
require "file_utils"

# Gaps this slice's audit found outside the files it may extend: the fuzzy
# basis search and the batch-file header, neither of which has a hermetic
# spec (both are covered only end to end against stock rsync). Wired into
# all_spec by the reviewer.
class GapsReceiverTest < Minitest::Test
  include OpenRsyncCrystalCore

  # `--fuzzy` below protocol 29 is refused outright: a 27 peer would read
  # the basis checksums as part of the prologue. No option, no scan.
  def test_fuzzy_below_protocol_29_is_refused_and_no_option_scans_nothing
    assert_nil FuzzyBasis.for(Options.new, nil, 27)

    error = assert_raises(Error) do
      FuzzyBasis.for(Options.new(fuzzy: 1), nil, 27)
    end
    assert_match(/--fuzzy needs protocol 29/, error.message.to_s)

    assert FuzzyBasis.for(Options.new(fuzzy: 1), nil, 29)
    assert FuzzyBasis.for(Options.new(fuzzy: 2), nil, 29)
  end

  # The fast path: a candidate of exactly the arriving file's size and
  # stamp wins outright, whatever it is called and however far its name is.
  def test_a_same_size_and_stamp_candidate_wins_whatever_its_name
    with_fuzzy_tree do |sink, _basis|
      wanted = entry("payload.bin", 5_i64)
      assert_equal File.join(sink, "zzz-unrelated-name.bin"), FuzzyBasis.new([] of String).find(wanted, File.join(sink, "payload.bin"))
    end
  end

  # Without that match the nearest name by weighted distance wins, and a
  # name past the ceiling is no basis at all.
  def test_the_nearest_name_wins_and_a_far_name_is_no_basis
    with_fuzzy_tree do |sink, _basis|
      wanted = entry("payload.bin", 6_i64, mtime: 1_600_000_000_u32)
      assert_equal File.join(sink, "payloadx.bin"), FuzzyBasis.new([] of String).find(wanted, File.join(sink, "payload.bin"))

      far = entry("a-very-different-name-entirely.dat", 9_i64, mtime: 1_600_000_000_u32)
      assert_nil FuzzyBasis.new([] of String).find(far, File.join(sink, "a-very-different-name-entirely.dat"))
    end
  end

  # A directory, an empty file and a link are never candidates, even when
  # they are the only names near enough to count.
  def test_directories_empty_files_and_links_are_never_candidates
    with_tree do |sink|
      Dir.mkdir(File.join(sink, "payload.bin"))
      File.write(File.join(sink, "payload-empty.bin"), "")
      outside = File.join(sink, "..", "outside-#{Random::Secure.hex(4)}")
      File.write(outside, "data")
      File.symlink(outside, File.join(sink, "payload-link.bin"))
      begin
        wanted = entry("payload.bin", 4_i64, mtime: 1_600_000_000_u32)
        assert_nil FuzzyBasis.new([] of String).find(wanted, File.join(sink, "payload.bin"))
      ensure
        FileUtils.rm_rf(outside)
      end
    end
  end

  # A repeated `-y` searches the basis directories too, in the order
  # given: a copy only the basis holds is found there and nowhere else.
  def test_a_repeated_option_searches_the_basis_directories
    with_fuzzy_tree do |sink, basis|
      wanted = entry("sub/payload.bin", 6_i64, mtime: 1_600_000_000_u32)
      single = FuzzyBasis.new([] of String)
      assert_nil single.find(wanted, File.join(sink, "sub", "payload.bin"))

      repeated = FuzzyBasis.for(Options.new(fuzzy: 2), basis_dirs(basis), 29)
      found = repeated.try { |fuzzy| fuzzy.find(wanted, File.join(sink, "sub", "payload.bin")) }
      assert_equal File.join(basis, "sub", "payload.bin"), found
    end
  end

  # The suffix is the part of a name the ranking weights ten times, past
  # the backup markers: `.bak`/`.old` are skipped. A trailing `~` alone
  # is stripped, so `report.txt~1~` settles on `.txt~1`.
  def test_the_suffix_looks_past_backup_markers
    assert_equal ".txt", FuzzyBasis.suffix("report.txt.bak")
    assert_equal ".txt", FuzzyBasis.suffix("report.txt.old")
    assert_equal ".bin", FuzzyBasis.suffix("payload.bin.bak")
    assert_equal ".txt~1", FuzzyBasis.suffix("report.txt~1~")
    assert_equal "", FuzzyBasis.suffix("README")
    assert_equal "", FuzzyBasis.suffix(".hidden")
  end

  # The weighted distance: identical names cost nothing, a name past the
  # length ceiling gives up, and an empty side costs every byte of the
  # other at its own value.
  def test_the_weighted_distance
    assert_equal 0_i64, FuzzyBasis.distance("same.txt", "same.txt")
    assert_equal FuzzyBasis::GIVEN_UP, FuzzyBasis.distance("a", "a" * 40)
    assert FuzzyBasis.distance("", "ab") > 0
    assert FuzzyBasis.distance("ab", "") > 0
    assert FuzzyBasis.distance("payload.bin", "payload2.bin") < FuzzyBasis.distance("payload.bin", "payloadx.bin")
  end

  # A batch-file name is the caller's, but it still reaches a path call
  # and a diagnostic: empty, overlong and control-bearing names refused.
  def test_a_batch_name_is_validated
    Batch.validate_name!("run.batch")

    error = assert_raises(Error) { Batch.validate_name!("") }
    assert_match(/empty/, error.message.to_s)

    error = assert_raises(Error) { Batch.validate_name!("a" * (Batch::MAX_NAME + 1)) }
    assert_match(/more than/, error.message.to_s)

    error = assert_raises(Error) { Batch.validate_name!("bad\tname") }
    assert_match(/control byte/, error.message.to_s)
  end

  # A header too short to hold the flags, the protocol and the seed is
  # refused before any field is read out of it.
  def test_a_short_batch_file_is_refused_before_its_header_is_read
    with_tree do |root|
      path = File.join(root, "short.batch")
      File.write(path, "tiny")

      error = assert_raises(Error) { Batch::Reader.open(path) }
      assert_match(/at least #{Batch::MIN_HEADER} bytes/, error.message.to_s)
    end
  end

  # A directory where a batch file should be is not a regular file.
  def test_a_directory_is_not_a_batch_file
    with_tree do |root|
      error = assert_raises(Error) { Batch::Reader.open(root) }
      assert_match(/not a regular file/, error.message.to_s)
    end
  end

  # A protocol this port does not speak is refused by number, before the
  # stream behind the header is ever read.
  def test_a_batch_at_an_unknown_protocol_is_refused
    with_tree do |root|
      path = File.join(root, "future.batch")
      io = IO::Memory.new
      wire = Wire.new(io)
      wire.write_int(0)
      wire.write_int(99)
      wire.write_int(0)
      File.write(path, io.to_slice)

      error = assert_raises(Error) { Batch::Reader.open(path) }
      assert_match(/protocol 99 is not one/, error.message.to_s)
    end
  end

  # A compatibility-flags word with the high bit set is malformed, and reaches
  # the caller through the library's error contract rather than as an
  # OverflowError from converting it to UInt32.
  def test_a_batch_with_negative_compatibility_flags_is_refused
    with_tree do |root|
      path = File.join(root, "negative.batch")
      io = IO::Memory.new
      wire = Wire.new(io)
      wire.write_int(0)
      wire.write_int(31)
      wire.write_bytes(Bytes[0xf0_u8, 0xff, 0xff, 0xff, 0xff])
      wire.write_int(0)
      File.write(path, io.to_slice)

      error = assert_raises(Error) { Batch::Reader.open(path) }
      assert_match(/compatibility flags -1 are negative/, error.message.to_s)
    end
  end

  # Below protocol 30 a recording cannot be replayed here: its answers
  # carry no change-flag word to tell a report from a request.
  def test_a_pre_30_batch_is_refused_as_unreplayable
    with_tree do |root|
      path = File.join(root, "old.batch")
      io = IO::Memory.new
      wire = Wire.new(io)
      wire.write_int(0)
      wire.write_int(27)
      wire.write_int(0)
      File.write(path, io.to_slice)

      error = assert_raises(Error) { Batch::Reader.open(path) }
      assert_match(/below protocol 30 does not replay/, error.message.to_s)
    end
  end

  private def entry(name : String, size : Int64, mtime : UInt32 = 1_700_000_000_u32) : FileEntry
    FileEntry.new(name, size: size, mtime: mtime, mode: 0o100644_u32)
  end

  private def basis_dirs(dir : String) : BasisDirs
    BasisDirs.new([dir], BaseMode::Compare, ".")
  end

  private def with_tree(&)
    root = File.join(Dir.tempdir, "openrsync-gaps-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      yield root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A sink holding the candidates the fuzzy tests rank, and a basis
  # directory holding one of them under a subdirectory.
  private def with_fuzzy_tree(&)
    with_tree do |root|
      sink = File.join(root, "sink")
      basis = File.join(root, "basis")
      Dir.mkdir_p(File.join(sink, "sub"))
      Dir.mkdir_p(File.join(basis, "sub"))
      File.write(File.join(sink, "zzz-unrelated-name.bin"), "12345")
      stamp(File.join(sink, "zzz-unrelated-name.bin"), 1_700_000_000)
      File.write(File.join(sink, "payloadx.bin"), "123456")
      stamp(File.join(sink, "payloadx.bin"), 1_600_000_000)
      File.write(File.join(basis, "sub", "payload.bin"), "123456")
      stamp(File.join(basis, "sub", "payload.bin"), 1_600_000_000)
      yield sink, basis
    end
  end

  private def stamp(path : String, unix : Int32) : Nil
    File.utime(Time.unix(unix.to_i64), Time.unix(unix.to_i64), path)
  end
end
