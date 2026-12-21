require "./spec_helper"
require "file_utils"

# `--mkpath` and `--fuzzy` against stock rsync 3.5.0, in both roles, plus the
# rules that never reach the wire: the ranking a fuzzy scan uses, the guards a
# candidate has to pass and the refusals of the two options.
#
# Everything numeric here was measured from the reference itself. The fuzzy
# scores come from its own `--debug=FUZZY2`, which prints the score of every
# candidate and the name it settled on, and the assertions below pin both the
# numbers and the choice, so a change to the ranking shows up as a changed
# score rather than as a transfer that quietly stops matching anything.
#
# The fixtures are built so a delta has work to do: `payload.bin` is 200 KiB of
# bytes that repeat nowhere, so a block matches only where a copy holds the same
# bytes. A "near" copy replaces a hundred bytes in the middle and carries an
# older stamp, which is what makes the quick check fail and the copy good only
# as a delta basis.
class MkpathFuzzyTest < Minitest::Test
  # The protocols the two options are exercised at. Neither changes between 30
  # and 31, so these two are what pins "it is not a version accident".
  PROTOCOLS = [30, 31]

  # The file a delta is measured on, and how much of a "near" copy is replaced.
  PAYLOAD_SIZE   = 200_000
  CHANGED_BYTES  =     100
  CHANGED_OFFSET = 100_000

  # How long a stub peer is given before its silence is a failure.
  PEER_DEADLINE = 60.seconds

  # The stamps the fixtures carry, in whole seconds so a protocol-31 list
  # describes exactly what the file holds. The source is the newer one, so every
  # copy of it is out of date and has to be transferred.
  STAMP     = Time.unix(1_600_000_000)
  OLD_STAMP = Time.unix(1_500_000_000)

  # A stock client reaches this shard through `--rsync-path` and a stand-in for
  # ssh that joins the remote words and hands them to a shell.
  # `spec/support/rsync_server.cr` is this library's own server entry point, so
  # what the client talks to is the code under test.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  @@server : String?
  @@payload : Bytes?
  @@other_payload : Bytes?
  @@near_payload : Bytes?

  # --- the client role: this side receives ---------------------------------

  # `--mkpath` makes the destination a pull was given. The client's receiver
  # resolves its own sink, so the option is this side's own business: nothing
  # of it travels to the peer, and the directory it makes is the one the caller
  # named.
  def test_mkpath_makes_a_missing_destination_on_a_pull
    PROTOCOLS.each do |protocol|
      with_source do |source, root|
        dest = File.join(root, "dest", "a", "b", "c")

        pull(source, dest, pull_options(mkpath: true), protocol)

        assert_equal "hello\n", File.read(File.join(dest, "hello.txt")),
          "a pull into a missing destination did not land under the path it named"
        assert_equal payload, File.read(File.join(dest, "payload.bin")).to_slice
      end
    end
  end

  # Without the option the same pull changes nothing: no destination, no file,
  # and the failure is raised rather than swallowed. Stock rsync refuses the run
  # at the destination (its receiver's exit is 11, measured on the push side
  # below); this role has no exit status of its own, so the refusal is the error
  # the caller sees.
  def test_a_missing_destination_is_refused_without_mkpath
    PROTOCOLS.each do |protocol|
      with_source do |source, root|
        dest = File.join(root, "dest", "a", "b", "c")

        assert_raises do
          pull(source, dest, pull_options, protocol)
        end
        refute File.exists?(File.join(root, "dest")),
          "a pull without --mkpath made the destination it was refused"
      end
    end
  end

  # A near name in the destination's own directory is the delta basis: the
  # receiving side offers its block checksums and the sender matches them, so
  # only the bytes that differ cross.
  def test_fuzzy_gives_a_pull_a_basis_under_a_near_name
    PROTOCOLS.each do |protocol|
      with_source do |source, root|
        dest = File.join(root, "dest")
        Dir.mkdir(dest)
        candidate = File.join(dest, "payload.bin.bak")
        File.write(candidate, near_payload)
        File.utime(OLD_STAMP, OLD_STAMP, candidate)
        before = snapshot(dest)

        stats = pull(source, dest, pull_options(fuzzy: 1), protocol)

        assert_equal payload, File.read(File.join(dest, "payload.bin")).to_slice,
          "the file did not arrive at its own name"
        assert stats.matched > PAYLOAD_SIZE // 2,
          "the sender matched #{stats.matched} bytes, so the near name was not offered as a basis"
        assert stats.unmatched <= CHANGED_BYTES + 65_536,
          "#{stats.unmatched} bytes crossed for a #{CHANGED_BYTES}-byte change"
        # A fuzzy basis is only ever read: the candidate keeps its identity, its
        # link count, its stamp and its bytes.
        assert_equal before, snapshot(dest).select { |name, _| name == "payload.bin.bak" },
          "the fuzzy basis was written to"
      end
    end
  end

  # A repeated `--fuzzy` searches the caller's alternate basis directories as
  # well, and one `--fuzzy` never does: the same directory, holding only a near
  # name and no copy of the arriving name, is a basis with the option given
  # twice and nothing with it given once. Both halves are stock rsync's own
  # behaviour, measured.
  def test_a_second_fuzzy_option_searches_the_basis_directories
    PROTOCOLS.each do |protocol|
      with_source do |source, root|
        basis = File.join(root, "basis")
        Dir.mkdir(basis)
        File.write(File.join(basis, "payload.bin.bak"), near_payload)
        File.utime(OLD_STAMP, OLD_STAMP, File.join(basis, "payload.bin.bak"))
        before = snapshot(basis)

        dest = File.join(root, "twice")
        Dir.mkdir(dest)
        stats = pull(source, dest, pull_options(fuzzy: 2, basis: basis), protocol)
        assert stats.matched > PAYLOAD_SIZE // 2,
          "a repeated --fuzzy found no basis in the caller's directory " \
          "(#{stats.matched} bytes matched)"
        assert_equal before, snapshot(basis), "the basis directory was written to"

        dest = File.join(root, "once")
        Dir.mkdir(dest)
        stats = pull(source, dest, pull_options(fuzzy: 1, basis: basis), protocol)
        assert_equal 0, stats.matched,
          "one --fuzzy searched the caller's basis directory, which it does not do"
        assert_equal payload, File.read(File.join(dest, "payload.bin")).to_slice
      end
    end
  end

  # The ranking is on the *name*, not on the contents: a directory holding an
  # unrelated file whose name is one byte from the arriving one and a
  # near-identical copy under a farther name gives the first as the basis, and
  # the whole file therefore crosses. Measured from stock rsync 3.5.0, whose
  # `--debug=FUZZY2` scores `payloaZ.bin` at 1.00010 and disqualifies
  # `payload.bin.bak` outright.
  def test_fuzzy_ranks_the_name_over_the_contents
    PROTOCOLS.each do |protocol|
      with_source do |source, root|
        dest = File.join(root, "dest")
        Dir.mkdir(dest)
        File.write(File.join(dest, "payloaZ.bin"), other_payload)
        File.write(File.join(dest, "payload.bin.bak"), near_payload)
        {"payloaZ.bin", "payload.bin.bak"}.each do |name|
          File.utime(OLD_STAMP, OLD_STAMP, File.join(dest, name))
        end

        stats = pull(source, dest, pull_options(fuzzy: 1), protocol)

        assert_equal payload, File.read(File.join(dest, "payload.bin")).to_slice
        assert_equal 0, stats.matched,
          "the near-identical copy was used as the basis, so the ranking " \
          "preferred the contents over the name"
        assert stats.unmatched >= PAYLOAD_SIZE,
          "#{stats.unmatched} bytes crossed of a #{PAYLOAD_SIZE}-byte file, so " \
          "part of it matched a candidate the ranking should not have chosen"
      end
    end
  end

  # A link, a directory and an empty file are never candidates: the scan reads
  # a name's own entry, and none of the three is a regular file with contents.
  # A destination holding only those therefore gets no basis at all.
  def test_fuzzy_refuses_a_link_a_directory_and_an_empty_file
    PROTOCOLS.each do |protocol|
      with_source do |source, root|
        dest = File.join(root, "dest")
        Dir.mkdir(dest)
        # The near copy is real, but it lives outside the destination and is
        # reached through a link: a name in the destination that resolves
        # somewhere else is not a copy this side may describe to its sender.
        File.write(File.join(root, "outside.bin"), near_payload)
        File.utime(OLD_STAMP, OLD_STAMP, File.join(root, "outside.bin"))
        File.symlink(File.join(root, "outside.bin"), File.join(dest, "payload.bin.bak"))
        Dir.mkdir(File.join(dest, "payload.bin.d"))
        File.write(File.join(dest, "payload.bin.old"), "")
        File.utime(OLD_STAMP, OLD_STAMP, File.join(dest, "payload.bin.old"))

        stats = pull(source, dest, pull_options(fuzzy: 1), protocol)

        assert_equal payload, File.read(File.join(dest, "payload.bin")).to_slice
        assert_equal 0, stats.matched,
          "a link, a directory or an empty file was offered as a delta basis"
        assert File.symlink?(File.join(dest, "payload.bin.bak")),
          "the candidate link was replaced"
      end
    end
  end

  # --- the server role: a stock client drives this side ---------------------

  # A stock client pushes into a path that is not there. `--mkpath` travels on
  # the command line it builds for its receiver (`--server -yre.iLsfxCIvu
  # --mkpath . dest/`, measured through a logging stand-in for ssh), and this
  # side's receiving server is what makes the path.
  def test_mkpath_on_a_push_from_a_stock_client
    PROTOCOLS.each do |protocol|
      with_source do |source, root|
        dest = File.join(root, "dest", "a", "b", "c")

        output = run_rsync(push_argv(source, dest, protocol, ["--mkpath"]))

        assert_equal 0, output.status.exit_code,
          "the push failed: #{output.diagnostics}"
        assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
        assert_equal payload, File.read(File.join(dest, "payload.bin")).to_slice
      end
    end
  end

  # Without it the same push is refused at the destination, and the client's own
  # exit status is rsync's: 11 (`RERR_FILEIO`, "mkdir … failed") from protocol
  # 31, where the code travels as `MSG_ERROR_EXIT`, and 12 (`RERR_STREAMIO`,
  # "connection unexpectedly closed") below it, where the receiver dies before
  # the client can be told why. Both are what a stock-to-stock run of the same
  # command settles on, measured. Nothing is left behind either way.
  def test_a_push_without_mkpath_is_refused_by_the_destination
    {30 => 12, 31 => 11}.each do |protocol, expected|
      with_source do |source, root|
        dest = File.join(root, "dest", "a", "b", "c")

        output = run_rsync(push_argv(source, dest, protocol))

        assert_equal expected, output.status.exit_code,
          "a push into a missing destination settled on " \
          "#{output.status.exit_code} rather than #{expected} at protocol " \
          "#{protocol}: #{output.diagnostics}"
        refute File.exists?(File.join(root, "dest")),
          "a refused push left a destination behind"
      end
    end
  end

  # With one entry and no trailing slash the destination *is* the file, so only
  # the directories above it are made: `--mkpath` of `host:a/b/c` makes `a/b`
  # and leaves `c` to the transfer. Stock rsync's own rule for the same
  # argument, and the difference a spec can see.
  def test_mkpath_makes_only_the_parents_of_a_single_file
    with_source do |_source, root|
      single = File.join(root, "single")
      Dir.mkdir(single)
      File.write(File.join(single, "hello.txt"), "hello\n")
      File.utime(STAMP, STAMP, File.join(single, "hello.txt"))
      File.utime(STAMP, STAMP, single)
      dest = File.join(root, "dest", "a", "b", "c")

      output = run_rsync(["-t", "--mkpath", "--protocol=30", "-e", stand_in,
                          "--rsync-path=#{server_binary}",
                          "#{single}/hello.txt", "host:#{dest}"])

      assert_equal 0, output.status.exit_code, output.diagnostics
      assert File.file?(dest), "the single file did not take the name it was given"
      assert_equal "hello\n", File.read(dest)
      assert File.directory?(File.dirname(dest)), "the file's own directory was not made"
    end
  end

  # `-y` reaches the peer's command line the same way, and the peer's receiving
  # side is what offers the basis: the client's own `--stats` says the data
  # matched rather than crossed.
  def test_fuzzy_on_a_push_from_a_stock_client
    PROTOCOLS.each do |protocol|
      with_source do |source, root|
        dest = File.join(root, "dest")
        Dir.mkdir(dest)
        candidate = File.join(dest, "payload.bin.bak")
        File.write(candidate, near_payload)
        File.utime(OLD_STAMP, OLD_STAMP, candidate)
        before = snapshot(dest)

        output = run_rsync(push_argv(source, dest, protocol, ["-y"]))

        assert_equal 0, output.status.exit_code, output.diagnostics
        assert_equal payload, File.read(File.join(dest, "payload.bin")).to_slice
        assert stat(output.stdout, "Matched data") > PAYLOAD_SIZE // 2,
          "the client says its sender matched #{stat(output.stdout, "Matched data")} " \
          "bytes, so the server offered no fuzzy basis"
        assert stat(output.stdout, "Literal data") <= CHANGED_BYTES + 65_536,
          "the client sent #{stat(output.stdout, "Literal data")} literal bytes"
        assert_equal before, snapshot(dest).select { |name, _| name == "payload.bin.bak" },
          "the fuzzy basis was written to"
      end
    end
  end

  # --- the ranking itself ---------------------------------------------------

  # The scores stock rsync 3.5.0 printed for a directory of near-miss names
  # against `abcdefghij`, through its own `--debug=FUZZY2`. The integer part is
  # whole edits and the fraction is hundred-thousandths of one, which is how
  # `FuzzyBasis::UNIT` is spelled out.
  MEASURED_SCORES = {
    "bcdefghij"   => "1.00000",
    "Xabcdefghij" => "1.00000",
    "cdefghij"    => "2.00000",
    "defghij"     => "3.00000",
    "hij"         => "7.00000",
    "ij"          => "8.00000",
    "j"           => "9.00000",
    "ZZZZZZZZZZ"  => "10.00115",
    "a"           => "9.00918",
    "ab"          => "8.00820",
    "abc"         => "7.00721",
    "abcd"        => "6.00621",
    "abcde"       => "5.00520",
    "abcdefg"     => "3.00315",
    "abcdefgh"    => "2.00211",
    "abcdefghi"   => "1.00106",
    "abcdefghijZ" => "1.00090",
    "abcdefghijk" => "1.00107",
    "Xcdefghij"   => "2.00010",
    "bcdefghZ"    => "3.00121",
    "bcdefghijZ"  => "2.00090",
    "cdefgh"      => "4.00211",
    "bcdefgh"     => "3.00211",
  }

  def test_the_fuzzy_distance_matches_the_scores_stock_rsync_printed
    MEASURED_SCORES.each do |name, score|
      assert_equal score, format_score(OpenRsyncCrystalCore::FuzzyBasis.distance(name, "abcdefghij")),
        "the score for #{name} drifted from stock rsync 3.5.0's own"
    end
  end

  # The distance has a ceiling: a pair whose lengths alone are further apart
  # than the best score found so far is given up on, which is what makes a scan
  # of a directory with many names cheap. The marker it returns is the
  # reference's, and it is above every real score.
  def test_the_fuzzy_distance_gives_up_beyond_its_ceiling
    given_up = OpenRsyncCrystalCore::FuzzyBasis::GIVEN_UP
    assert_equal given_up,
      OpenRsyncCrystalCore::FuzzyBasis.distance("cdefghij", "abcdefghij", 1 * OpenRsyncCrystalCore::FuzzyBasis::UNIT),
      "a candidate two edits further away than the ceiling was still scored"
    assert_equal "65535.00001", format_score(given_up)
    # And the same pair is scored when nothing better has been found yet: the
    # ceiling is the caller's, not a property of the pair.
    assert_equal "2.00000",
      format_score(OpenRsyncCrystalCore::FuzzyBasis.distance("cdefghij", "abcdefghij"))
  end

  # The suffix of a name is the part the ranking weights ten times, and the
  # markers rsync's own `--suffix` writes are looked past. Each of these was
  # read off the reference's scores for the names it produced.
  def test_the_fuzzy_suffix_ignores_backup_markers
    {
      "report.txt"      => ".txt",
      "report.txt.bak"  => ".txt",
      "report.txt.old"  => ".txt",
      "report.txt.orig" => ".txt",
      "payload.bin.bak" => ".bin",
      "payload.bix"     => ".bix",
      "foo.orig"        => "",
      "x.1"             => ".1",
      "foo.txt.1"       => ".txt",
      ".bashrc"         => "",
      ".a.b.bak"        => ".b",
      "foo~"            => "",
      "foo.~1~"         => "",
      "README"          => "",
    }.each do |name, suffix|
      assert_equal suffix, OpenRsyncCrystalCore::FuzzyBasis.suffix(name),
        "the suffix of #{name} drifted"
    end
  end

  # --- the scan and its guards ---------------------------------------------

  # A candidate of exactly the arriving file's size and stamp is the basis
  # whatever it is called, which is the reference's first rule and the reason a
  # plain `-y` finds a basis for a file that merely moved.
  def test_a_size_and_stamp_match_wins_whatever_the_name
    with_directory do |dest|
      File.write(File.join(dest, "zzz.dat"), other_payload)
      File.utime(STAMP, STAMP, File.join(dest, "zzz.dat"))
      File.write(File.join(dest, "payloaZ.bin"), other_payload)
      File.utime(OLD_STAMP, OLD_STAMP, File.join(dest, "payloaZ.bin"))

      found = fuzzy_scan.find(entry("payload.bin", PAYLOAD_SIZE, STAMP.to_unix),
        File.join(dest, "payload.bin"))

      assert_equal File.join(dest, "zzz.dat"), found,
        "a name-and-stamp match did not beat a closer name"
    end
  end

  # The same score on two candidates leaves the later name of the two, which is
  # what a scan in byte order and a "no worse than the best" rule give: stock
  # rsync scores `payloab.bin` and `payloaf.bin` alike (1.00002) and picks the
  # second, measured through `--debug=FUZZY2`.
  def test_a_tie_goes_to_the_later_name_of_the_scan
    with_directory do |dest|
      File.write(File.join(dest, "payloab.bin"), other_payload)
      File.write(File.join(dest, "payloaf.bin"), payload.dup.reverse!)
      {"payloab.bin", "payloaf.bin"}.each do |name|
        File.utime(OLD_STAMP, OLD_STAMP, File.join(dest, name))
      end

      found = fuzzy_scan.find(entry("payload.bin", PAYLOAD_SIZE, STAMP.to_unix),
        File.join(dest, "payload.bin"))

      assert_equal File.join(dest, "payloaf.bin"), found,
        "equally scored candidates were decided the other way round"
    end
  end

  # The two names' suffixes are weighted ten times, which is what decides a
  # pair like this one: `payload.bin.bak` shares the whole suffix `.bin` with
  # the arriving name and `payload.bix` does not, so the copy under the backup
  # marker is the basis even though the other name is one letter from the
  # wanted one. Measured: stock rsync 3.5.0 scores them 4.00348 and 11.00110.
  def test_the_suffix_weighting_decides_between_two_names
    with_directory do |dest|
      File.write(File.join(dest, "payload.bin.bak"), near_payload)
      File.write(File.join(dest, "payload.bix"), other_payload)
      {"payload.bin.bak", "payload.bix"}.each do |name|
        File.utime(OLD_STAMP, OLD_STAMP, File.join(dest, name))
      end

      found = fuzzy_scan.find(entry("payload.bin", PAYLOAD_SIZE, STAMP.to_unix),
        File.join(dest, "payload.bin"))

      assert_equal File.join(dest, "payload.bin.bak"), found,
        "the suffix weighting did not decide between the two names"
    end
  end

  # What a scan refuses, one name at a time: a directory, a symbolic link, an
  # empty file and a fifo are never copies of anything, so none of them is
  # offered to a sender.
  def test_a_scan_refuses_everything_that_is_not_a_regular_file_with_contents
    with_directory do |dest|
      Dir.mkdir(File.join(dest, "payload.bin.d"))
      File.symlink(File.join(dest, "payload.bin.d"), File.join(dest, "payload.bin.link"))
      File.write(File.join(dest, "payload.bin.empty"), "")

      assert_nil fuzzy_scan.find(entry("payload.bin", PAYLOAD_SIZE, STAMP.to_unix),
        File.join(dest, "payload.bin")),
        "a directory, a link or an empty file became a delta basis"

      # And the names are not merely ignored until a real one turns up: one that
      # is added last is the one the scan must answer with.
      File.write(File.join(dest, "payload.bin.bak"), near_payload)
      File.utime(OLD_STAMP, OLD_STAMP, File.join(dest, "payload.bin.bak"))
      assert_equal File.join(dest, "payload.bin.bak"),
        fuzzy_scan.find(entry("payload.bin", PAYLOAD_SIZE, STAMP.to_unix),
          File.join(dest, "payload.bin"))
    end
  end

  # A candidate that resolves somewhere else is no copy at all, even when a link
  # planted in a directory has the name a scan would otherwise like: what the
  # peer is told about, and what this side reads, stays inside the directory the
  # name appears to be in.
  def test_a_candidate_that_resolves_outside_its_directory_is_no_candidate
    with_directory do |dest|
      outside = File.join(File.dirname(dest), "outside.bin")
      File.write(outside, near_payload)
      File.utime(OLD_STAMP, OLD_STAMP, outside)
      File.symlink("../../outside.bin", File.join(dest, "payload.bin.bak"))

      assert_nil fuzzy_scan.find(entry("payload.bin", PAYLOAD_SIZE, STAMP.to_unix),
        File.join(dest, "payload.bin")),
        "a link out of the directory was offered as a delta basis"
    end
  end

  # A directory the scan cannot read is the ordinary case — a transfer making
  # its way down a tree — and answers with nothing rather than an error.
  def test_a_scan_of_a_directory_that_is_not_there_finds_nothing
    with_directory do |dest|
      absent = File.join(dest, "not", "there")

      assert_nil fuzzy_scan.find(entry("payload.bin", PAYLOAD_SIZE, STAMP.to_unix),
        File.join(absent, "payload.bin")),
        "a scan of a missing directory answered with a candidate"
    end
  end

  # The scan covers the arriving file's own directory first and the caller's
  # basis directories after it, at the same relative path — and only with the
  # second option, which is where a repeated `-y` and a single one differ.
  def test_the_scan_of_the_basis_directories_needs_the_second_option
    root = temporary_directory
    dest = File.join(root, "dest")
    basis = File.join(root, "basis")
    begin
      Dir.mkdir(dest)
      Dir.mkdir_p(File.join(basis, "sub"))
      File.write(File.join(basis, "sub", "payload.bin.bak"), near_payload)
      File.utime(OLD_STAMP, OLD_STAMP, File.join(basis, "sub", "payload.bin.bak"))

      # The destination's own directory is not there yet, which is the ordinary
      # state of a transfer that is still making its way down the tree.
      wanted = entry("sub/payload.bin", PAYLOAD_SIZE, STAMP.to_unix)
      path = File.join(dest, "sub", "payload.bin")

      single = OpenRsyncCrystalCore::FuzzyBasis.for(pull_options(fuzzy: 1),
        basis_dirs(basis, dest), 30)
      scanned_once = single.try(&.find(wanted, path)) || :none
      assert_equal :none, scanned_once,
        "one --fuzzy searched the caller's basis directory"

      repeated = OpenRsyncCrystalCore::FuzzyBasis.for(pull_options(fuzzy: 2),
        basis_dirs(basis, dest), 30)
      assert_equal File.join(basis, "sub", "payload.bin.bak"),
        repeated.try(&.find(wanted, path)),
        "a repeated --fuzzy did not search the basis directory at the same relative path"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A near name in a deep directory is still a basis: the arriving entry's
  # name carries the relative directories above it, while a scanned candidate
  # is only its own basename, so the two are ranked by basename. Mixing the
  # basename with the full relative pathname made the prefix look like edits
  # and pushed a good candidate past the ceiling (issue 127).
  def test_a_deep_directory_candidate_is_ranked_by_its_basename
    with_directory do |dest|
      deep = File.join(dest, "a", "very", "deep", "directory", "path")
      Dir.mkdir_p(deep)
      candidate = File.join(deep, "payload.bin.bak")
      File.write(candidate, near_payload)
      File.utime(OLD_STAMP, OLD_STAMP, candidate)

      found = fuzzy_scan.find(
        entry("a/very/deep/directory/path/payload.bin", PAYLOAD_SIZE, STAMP.to_unix),
        File.join(deep, "payload.bin"))

      assert_equal candidate, found,
        "a good candidate in a deep directory was ranked against the full pathname"
    end
  end

  # --- the two options on a command line -----------------------------------

  # A stock client's receiving command line carries both, and this side reads
  # them: `-y` counts, `-yy` counts twice, `--fuzzy` is the same count, and the
  # negations clear it. `--mkpath` is a plain switch.
  def test_the_server_reads_both_options_from_a_receiving_command_line
    options = parse(["--server", "-r", "--mkpath", ".", "dest/"]).options
    assert options.mkpath, "--mkpath was not read"
    assert_equal 0, options.fuzzy, "-y arrived from nowhere"

    assert_equal 1, parse(["--server", "-ry", ".", "dest/"]).options.fuzzy
    assert_equal 2, parse(["--server", "-ryy", ".", "dest/"]).options.fuzzy
    assert_equal 2, parse(["--server", "-r", "-y", "-y", ".", "dest/"]).options.fuzzy
    assert_equal 1, parse(["--server", "-r", "--fuzzy", ".", "dest/"]).options.fuzzy
    assert_equal 0, parse(["--server", "-r", "-y", "--no-fuzzy", ".", "dest/"]).options.fuzzy
    assert_equal 0, parse(["--server", "-r", "-y", "--no-y", ".", "dest/"]).options.fuzzy
    assert_equal 1, parse(["--server", "-r", "--no-fuzzy", "--fuzzy", ".", "dest/"]).options.fuzzy
    refute parse(["--server", "-r", "--mkpath", "--no-mkpath", ".", "dest/"]).options.mkpath
  end

  # The directory form of `--fuzzy` does not exist: stock rsync refuses an
  # argument ("--fuzzy=/tmp/x: option does not take an argument"), and the
  # directory is the repeated option beside `--compare-dest` and its siblings.
  def test_the_server_refuses_an_argument_to_fuzzy
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse(["--server", "-r", "--fuzzy=/tmp/x", ".", "dest/"])
    end
    assert_includes error.message.to_s, "--fuzzy"
    assert_includes error.message.to_s, "takes no value"
  end

  # Both options are the receiving side's, so a push asks its peer for them and
  # a pull keeps them: rsync writes them onto a receiving peer's command line
  # only (`--server -yre.iLsfxCIvu --mkpath . dest/`, measured through a
  # logging stand-in for ssh), and a sending peer that was asked for either
  # would have no destination to make and no basis to look for.
  def test_both_options_travel_only_to_a_receiving_peer
    options = OpenRsyncCrystalCore::Options.new(recursive: true, mkpath: true, fuzzy: 2)

    push = OpenRsyncCrystalCore::ServerArgs.build(options, :sender,
      sink: "dest/", protocol: 30)
    assert_includes push, "--mkpath"
    assert_equal 2, push.count("-y"), "the count of -y did not survive the trip: #{push}"

    pull = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["src/"], protocol: 30)
    refute_includes pull, "--mkpath"
    refute_includes pull, "-y"
  end

  # `--fuzzy` needs protocol 29, which is stock rsync's own rule, and it refuses
  # in both directions because the check sits in its handshake. This side
  # refuses before a peer is spawned, and again where the session settles on a
  # version the peer answered with.
  def test_fuzzy_is_refused_below_protocol_29
    options = OpenRsyncCrystalCore::Options.new(recursive: true, fuzzy: 1)

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
        sources: ["src/"], protocol: 27)
    end
    assert_includes error.message.to_s, "--fuzzy"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::FuzzyBasis.for(options, nil, 27)
    end
    assert_includes error.message.to_s, "--fuzzy"

    assert_nil OpenRsyncCrystalCore::FuzzyBasis.for(
      OpenRsyncCrystalCore::Options.new(fuzzy: 0), nil, 27),
      "a run that asked for no scan was refused anyway"
  end

  # `--mkpath` needs no protocol: the same command line is accepted at 27, where
  # the only thing it changes is a directory this side makes.
  def test_mkpath_needs_no_protocol
    argv = OpenRsyncCrystalCore::ServerArgs.build(
      OpenRsyncCrystalCore::Options.new(recursive: true, mkpath: true), :sender,
      sink: "dest/", protocol: 27)
    assert_includes argv, "--mkpath"
  end

  # --- the harness ---------------------------------------------------------

  # One pull from a stock rsync sender, with this side's receiver answering.
  # `sink` is the destination the caller resolved — for `--mkpath` that is a
  # path nothing has made yet.
  private def pull(source : String, sink : String,
                   options : OpenRsyncCrystalCore::Options,
                   protocol : Int32) : OpenRsyncCrystalCore::TransferStats
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["#{source}/"], protocol: protocol)
    stats = nil
    run_client(argv, protocol) do |session|
      receiver = OpenRsyncCrystalCore::Receiver.new(session, options, sink, sources: ["#{source}/"])
      receiver.run
      stats = receiver.stats
    end
    stats || raise "the receiver never ran"
  end

  # A run that fails partway has to leave nothing behind either, so the child is
  # shut down and reaped whether the block finished or raised: a transfer this
  # side refuses mid-stream otherwise leaves the peer waiting on a pipe.
  private def run_client(argv : Array(String), protocol : Int32, &) : Nil
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    failure : Exception? = nil
    begin
      session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
        local_version: protocol)
      # A peer that stops talking has to surface as a failure rather than as a
      # spec that never returns: stock rsync always answers, and one that does
      # not is a bug here, not something to wait out.
      session.wire.timeout = PEER_DEADLINE
      OpenRsyncCrystalCore::Handshake.client(session)
      yield session
    rescue error : Exception
      failure = error
    ensure
      stderr = finish(child)
      raise failure if failure
      raise OpenRsyncCrystalCore::Error.new("the sender complained: #{stderr}") unless stderr.empty?
    end
  end

  # Tears the peer down without ever waiting on it for long: the write end goes
  # first so it sees the end of the transfer, its diagnostics are read with a
  # deadline of their own, and `Transport::Child#close` then closes the three
  # pipes and reaps the process — killing it after its own deadline if it will
  # not go. A peer that answers nothing therefore ends the spec as a failure or
  # an empty diagnostic rather than as a wait with no end.
  private def finish(child : OpenRsyncCrystalCore::Transport::Child) : String
    child.close_write
    channel = Channel(String).new(1)
    spawn do
      channel.send(child.stderr.gets_to_end)
    rescue
      channel.close
    end

    stderr = select
    when text = channel.receive?
      text || ""
    when timeout(PEER_DEADLINE)
      child.terminate
      ""
    end
    child.close
    stderr
  end

  # What a run of stock rsync settled on. A refused run is as interesting as a
  # successful one here, so the status is returned rather than asserted.
  private record Outcome, status : Process::Status, stdout : String, diagnostics : String

  private def run_rsync(argv : Array(String)) : Outcome
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("rsync", argv, output: output, error: diagnostics)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    status = select
    when result = finished.receive
      result
    when timeout(2.minutes)
      process.terminate(graceful: false)
      raise OpenRsyncCrystalCore::Error.new("rsync did not finish: #{argv}")
    end

    Outcome.new(status, output.to_s, diagnostics.to_s)
  end

  # A stock client pushing one tree at this side's server role. The flags under
  # test come before the rest because rsync's own parser does not care where a
  # flag sits, and keeping them first is what makes the command line readable in
  # a failure.
  private def push_argv(source : String, dest : String, protocol : Int32,
                        extra : Array(String) = [] of String) : Array(String)
    ["-a", "--stats"] + extra + ["--protocol=#{protocol}", "-e", stand_in,
                                 "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"]
  end

  # The options a receiving run of this side is given: what `-a` asks for, plus
  # whichever of the two options is under test.
  private def pull_options(mkpath : Bool = false, fuzzy : Int32 = 0,
                           basis : String? = nil) : OpenRsyncCrystalCore::Options
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, preserve_links: true, mkpath: mkpath, fuzzy: fuzzy,
      alt_base_mode: basis ? OpenRsyncCrystalCore::BaseMode::Compare : OpenRsyncCrystalCore::BaseMode::Off,
      basedir: basis ? [basis] : [] of String)
  end

  # The alternate basis directories a scan was given, for the unit level.
  private def basis_dirs(basis : String, sink : String) : OpenRsyncCrystalCore::BasisDirs
    OpenRsyncCrystalCore::BasisDirs.new([basis], OpenRsyncCrystalCore::BaseMode::Compare, sink)
  end

  # One `--fuzzy` over a directory, with no basis directories behind it. The
  # directory comes from the destination path a caller scans for, so the scan
  # itself needs nothing but the options.
  private def fuzzy_scan : OpenRsyncCrystalCore::FuzzyBasis
    scan = OpenRsyncCrystalCore::FuzzyBasis.for(pull_options(fuzzy: 1), nil, 31)
    scan || raise "no fuzzy scan was built"
  end

  private def entry(name : String, size : Int64, mtime : Int64) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new(name, size: size,
      mtime: (mtime & 0xffff_ffff_i64).to_u32,
      mode: OpenRsyncCrystalCore::FileEntry::FORMAT_FILE | 0o644_u32)
  end

  # A score as rsync prints it: whole edits, then five digits of the fraction.
  private def format_score(score : Int64) : String
    "#{score >> 16}.#{(score & 0xFFFF).to_s.rjust(5, '0')}"
  end

  private def parse(words : Array(String)) : OpenRsyncCrystalCore::ServerArgv::Invocation
    OpenRsyncCrystalCore::ServerArgv.parse(words)
  end

  # A source tree of one file in the root and one in a directory, with stamps a
  # protocol-31 list describes exactly.
  private def with_source(&)
    root = temporary_directory
    source = File.join(root, "source")
    begin
      Dir.mkdir_p(File.join(source, "sub"))
      File.write(File.join(source, "hello.txt"), "hello\n")
      File.write(File.join(source, "payload.bin"), payload)
      File.write(File.join(source, "sub", "nested.txt"), "nested line\n" * 500)
      %w[hello.txt payload.bin sub/nested.txt sub].each do |name|
        File.utime(STAMP, STAMP, File.join(source, name))
      end
      File.utime(STAMP, STAMP, source)
      yield source, root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # A directory of its own, removed when the test ends.
  private def with_directory(&)
    root = temporary_directory
    dest = File.join(root, "dest")
    begin
      Dir.mkdir(dest)
      yield dest, root
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def temporary_directory : String
    root = File.join(Dir.tempdir, "openrsync-mkpath-fuzzy-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    at_exit { FileUtils.rm_rf(root) }
    root
  end

  # 200 KiB of bytes that repeat nowhere, so a block matches only where a copy
  # holds the same bytes.
  private def payload : Bytes
    @@payload ||= lcg(PAYLOAD_SIZE, 0x2545_f491_4f6c_dd1d_u64)
  end

  # The same file with a run of it replaced: the blocks around the run still
  # match, so a delta built on it has work to do and only a little crosses.
  private def near_payload : Bytes
    @@near_payload ||= begin
      bytes = payload.dup
      bytes[CHANGED_OFFSET, CHANGED_BYTES].fill(0x5a_u8)
      bytes
    end
  end

  # A file of the same size that shares nothing with it, for a candidate whose
  # name a scan likes and whose contents it cannot use.
  private def other_payload : Bytes
    @@other_payload ||= lcg(PAYLOAD_SIZE, 0x9e37_79b9_7f4a_7c15_u64)
  end

  private def lcg(size : Int32, seed : UInt64) : Bytes
    bytes = Bytes.new(size)
    state = seed
    bytes.size.times do |index|
      state = state &* 6_364_136_223_846_793_005_u64 &+ 1_442_695_040_888_963_407_u64
      bytes[index] = ((state >> 33) & 0xff).to_u8
    end
    bytes
  end

  # What a directory holds, in the terms "nothing wrote to it" is measured in:
  # every name's own identity, link count, mode, stamp and content.
  private def snapshot(dir : String) : Hash(String, String)
    entries = {} of String => String
    prefix = "#{dir}/"
    Dir.glob("#{prefix}**/*", match: File::MatchOptions.glob_default |
                                     File::MatchOptions::DotFiles).sort!.each do |path|
      relative = path[prefix.size..]
      info = File.info(path, follow_symlinks: false)
      device, inode = OpenRsyncCrystalCore::FileIdentity.of(path)
      body =
        if info.symlink?
          "link:#{File.readlink(path)}"
        elsif info.directory?
          "dir"
        else
          "file:#{File.read(path)}"
        end
      entries[relative] = "#{device}:#{inode}:#{OpenRsyncCrystalCore::FileIdentity.links(path)}:" \
                          "#{info.permissions.value & 0o7777}:#{info.modification_time.to_unix}:#{body}"
    end
    entries
  end

  # One of rsync's `--stats` numbers, with the thousands separators it prints.
  private def stat(output : String, label : String) : Int64
    matched = output.match(/#{label}: ([\d,]+) bytes/)
    return 0_i64 unless matched

    matched[1].gsub(",", "").to_i64
  end

  private def stand_in : String
    build_script("stand-in", STAND_IN)
  end

  private def server_binary : String
    @@server ||= begin
      root = File.join(Dir.tempdir, "openrsync-mkpath-fuzzy-bin-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      binary = File.join(root, "rsync-server")
      source = File.expand_path("support/rsync_server.cr", __DIR__)
      output = IO::Memory.new
      status = Process.run("crystal", ["build", "--no-debug", source, "-o", binary],
        output: output, error: output, chdir: File.expand_path("..", __DIR__))
      raise "could not build #{source}:\n#{output}" unless status.success?

      at_exit { FileUtils.rm_rf(root) }
      binary
    end
  end

  private def build_script(name : String, body : String) : String
    root = File.join(Dir.tempdir, "openrsync-mkpath-fuzzy-#{name}-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    program = File.join(root, name)
    File.write(program, body)
    File.chmod(program, 0o755)
    at_exit { FileUtils.rm_rf(root) }
    program
  end
end
