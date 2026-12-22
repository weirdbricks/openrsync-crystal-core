require "./spec_helper"
require "file_utils"

# `--temp-dir`, `--partial` and `--partial-dir`: the two command lines that
# carry them and the paths the receiving side derives from them.
#
# The derivations are pinned here because they are the whole safety argument.
# A name from the wire is spent as one component inside a directory the caller
# named, so nothing a peer sends can make a temporary or partial copy land
# outside it; the transfers themselves, against stock rsync, are in
# interop_tempdir_spec.
class TempPartialTest < Minitest::Test
  alias Options = OpenRsyncCrystalCore::Options
  alias Receiver = OpenRsyncCrystalCore::Receiver
  alias ServerArgs = OpenRsyncCrystalCore::ServerArgs
  alias ServerArgv = OpenRsyncCrystalCore::ServerArgv

  # A stock client's push with all three, in the words rsync 3.5.0 writes: the
  # value of each directory is a word of its own, and `--partial` is not
  # written beside `--partial-dir` because naming the directory is the stronger
  # request.
  def test_a_push_carries_every_partial_option_of_the_receiving_peer
    argv = ServerArgs.build(Options.new(partial: true, partial_dir: ".rsync-partial"),
      :sender, sink: "dest/", host: "example.com")

    assert_equal %w[rsync --server --partial --partial-dir .rsync-partial . dest/],
      argv[3..]

    argv = ServerArgs.build(Options.new(temp_dir: "/var/tmp"), :sender,
      sink: "dest/", host: "example.com")

    assert_equal %w[rsync --server --temp-dir /var/tmp . dest/], argv[3..]
  end

  # A pull's peer is the sender, which writes none of them: the scratch copy
  # and the partial copy are the receiving side's own business.
  def test_a_pull_carries_none_of_them
    options = Options.new(partial: true, partial_dir: ".rsync-partial",
      temp_dir: "/var/tmp")
    argv = ServerArgs.build(options, :receiver, sources: ["src/"], host: "example.com")

    refute argv.includes?("--partial")
    refute argv.includes?("--partial-dir")
    refute argv.includes?("--temp-dir")
  end

  # The same guard every other option value gets: a word the remote command
  # line would read as one of its own options never reaches it.
  def test_a_partial_directory_that_looks_like_an_option_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new(partial_dir: "-p"), :sender, host: "example.com")
    end
    assert_includes error.message.to_s, "partial directory"
    assert_includes error.message.to_s, "starts with '-'"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      ServerArgs.build(Options.new(partial_dir: ".pp\nrm"), :sender, host: "example.com")
    end
    assert_includes error.message.to_s, "control byte"
  end

  # `--partial-dir` implies `--partial`, so a caller that named only the
  # directory still gets the behaviour, and the builder still writes one word.
  def test_a_partial_directory_implies_keeping_partials
    assert Options.new(partial: true).keeps_partial?
    assert Options.new(partial_dir: ".pp").keeps_partial?
    refute Options.new.keeps_partial?
  end

  # Both spellings a client may use, and both directories: rsync writes the
  # value as a word of its own, and its own parser accepts either form, so a
  # peer that attached it with `=` has to be read the same way.
  def test_the_server_reads_both_spellings_of_both_directories
    {
      %w[--partial-dir .pp --temp-dir /var/tmp]           => {".pp", "/var/tmp"},
      %w[--partial-dir=.pp --temp-dir=/var/tmp]           => {".pp", "/var/tmp"},
      %w[--temp-dir /var/tmp --partial-dir .pp]           => {".pp", "/var/tmp"},
      %w[--partial --partial-dir .pp --temp-dir /var/tmp] => {".pp", "/var/tmp"},
    }.each do |words, expected|
      invocation = OpenRsyncCrystalCore::ServerArgv.parse(
        ["--server", "-logDtpr", *words, ".", "dest/"])

      assert_equal expected[0], invocation.options.partial_dir, "for #{words}"
      assert_equal expected[1], invocation.options.temp_dir, "for #{words}"
      # The value never becomes a path of its own.
      assert_equal ["dest/"], invocation.paths, "for #{words}"
      refute invocation.sender?
    end
  end

  def test_a_partial_directory_with_no_value_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(["--server", "-r", "--temp-dir"])
    end
    assert_includes error.message.to_s, "--temp-dir needs a value"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(["--server", "-r", "--partial-dir=", ".", "dest/"])
    end
    assert_includes error.message.to_s, "--partial-dir needs a value"
  end

  def test_a_control_byte_in_a_directory_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(
        ["--server", "-r", "--temp-dir", "/var/tmp\nrm", ".", "dest/"])
    end
    assert_includes error.message.to_s, "control byte"
    refute error.message.to_s.includes?('\n')
  end

  # `rsync`'s own `server_options()` spells the option long, so a cluster
  # carrying `-T` is refused rather than half-read: the value it takes would
  # otherwise be read as a path of the transfer.
  def test_the_short_spelling_is_refused_rather_than_half_read
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(
        ["--server", "-rT", "/var/tmp", ".", "dest/"])
    end
    assert_includes error.message.to_s, "unknown option -T"
  end

  # The two directories a receiving file is built in and kept in. Only the last
  # component of a received name is spent, so a name can never add a directory
  # of its own.
  def test_the_temporary_copy_lands_in_the_named_directory
    assert_equal "/var/tmp/f.txt.openrsync.abcdef",
      Receiver.temp_name("/var/tmp", "/sink/sub/f.txt", "sub/f.txt", "openrsync.abcdef")
    assert_equal "/sink/sub/f.txt.openrsync.abcdef",
      Receiver.temp_name(nil, "/sink/sub/f.txt", "sub/f.txt", "openrsync.abcdef")
  end

  # A name near NAME_MAX has its temporary name shortened, not dropped: the
  # suffix stays whole, so the create is still exclusive, and the name fits a
  # filesystem's limit (issue 235). A name that fits is left as it is.
  def test_a_long_name_gets_a_temporary_name_that_fits_name_max
    name = "#{"n" * 254}Z"
    temp = Receiver.temp_name(nil, "/sink/#{name}", name, "openrsync.abcdef")
    assert_equal "/sink", File.dirname(temp)
    assert_equal 255, File.basename(temp).bytesize
    assert File.basename(temp).starts_with?("n" * 238)
    assert File.basename(temp).ends_with?(".openrsync.abcdef")

    short = "n" * 200
    assert_equal "/sink/#{short}.openrsync.abcdef",
      Receiver.temp_name(nil, "/sink/#{short}", short, "openrsync.abcdef")
  end

  # The same under `--temp-dir`, where the directory is the caller's and only
  # the name is shortened.
  def test_a_long_name_under_temp_dir_fits_name_max
    name = "n" * 255
    temp = Receiver.temp_name("/var/tmp", "/sink/#{name}", name, "openrsync.abcdef")
    assert_equal "/var/tmp", File.dirname(temp)
    assert_equal 255, File.basename(temp).bytesize
  end

  # A cut that would split a UTF-8 character moves back to the character's
  # start, and a name that is not UTF-8 is cut where the room ends (the bytes
  # are the name, not text; names are never matched as characters).
  def test_the_cut_of_a_temporary_name_keeps_whole_characters
    multibyte = "a" + "é" * 130
    cut = Receiver.fit_name(multibyte, 238)
    assert_equal 237, cut.bytesize
    assert cut.valid_encoding?
    assert_equal "a" + "é" * 118, cut

    raw = String.new(Bytes.new(239) { |index| index < 236 ? 0x6e_u8 : 0xe9_u8 })
    assert_equal 238, Receiver.fit_name(raw, 238).bytesize
  end

  # A relative partial directory belongs to the destination file's own
  # directory, which is rsync's rule and what makes one directory per directory
  # of the transfer; an absolute one is used as it stands.
  def test_a_partial_directory_hangs_off_the_file_or_stands_on_its_own
    assert_equal "/sink/sub/.pp/f.txt",
      Receiver.partial_name(".pp", "/sink/sub/f.txt", "sub/f.txt")
    assert_equal "/sink/.a/b/f.txt",
      Receiver.partial_name(".a/b", "/sink/f.txt", "f.txt")
    assert_equal "/var/partials/f.txt",
      Receiver.partial_name("/var/partials", "/sink/sub/f.txt", "sub/f.txt")
    assert_nil Receiver.partial_name(nil, "/sink/f.txt", "f.txt")
  end

  def test_a_name_that_could_climb_out_of_the_directory_is_refused
    assert_equal "f.txt", Receiver.file_component("a/b/f.txt", "/sink/a/b/f.txt")

    {".." => "/sink/..", "." => "/sink/."}.each do |name, path|
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        Receiver.file_component(name, path)
      end
      assert_match(/is not a name to build a file under/, error.message)
    end
  end

  # A directory this side writes in is checked once: an empty value names
  # nowhere, a control byte would reach a path call as something other than a
  # path, and a `..` would take the name this side adds out of the directory
  # the caller chose.
  def test_a_work_directory_is_folded_and_bounded
    assert_equal "/var/tmp", Receiver.work_dir("--temp-dir", "/var/tmp/")
    assert_equal ".pp", Receiver.work_dir("--partial-dir", ".pp")
    assert_equal "sub/.pp", Receiver.work_dir("--partial-dir", "sub/.pp")
    assert_nil Receiver.work_dir("--temp-dir", nil)

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      Receiver.work_dir("--partial-dir", "../elsewhere")
    end
    assert_includes error.message.to_s, "climbs out"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      Receiver.work_dir("--temp-dir", "/var/tmp/../../etc")
    end
    assert_includes error.message.to_s, "climbs out"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      Receiver.work_dir("--temp-dir", "")
    end
    assert_includes error.message.to_s, "is not a directory"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      Receiver.work_dir("--temp-dir", "/")
    end
    assert_includes error.message.to_s, "is not a directory"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      Receiver.work_dir("--temp-dir", "/var/tmp\nrm")
    end
    assert_includes error.message.to_s, "control byte"
  end

  # A temporary directory that is not there is a wrong arrangement, not
  # something to invent: rsync fails on it too, one file at a time.
  def test_a_temporary_directory_that_is_not_there_is_refused_before_the_transfer
    missing = File.join(Dir.tempdir, "openrsync-no-such-dir-#{Random::Secure.hex(6)}")

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      Receiver.new(session, Options.new(temp_dir: missing), Dir.tempdir, sources: nil)
    end
    assert_includes error.message.to_s, "--temp-dir"
    assert_includes error.message.to_s, "is not a directory"
  end

  # The same refusal through the reader's constructor, for the value a peer can
  # put on a server command line.
  def test_a_partial_directory_that_climbs_out_is_refused_by_the_receiver
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      Receiver.new(session, Options.new(partial_dir: "../elsewhere"), Dir.tempdir, sources: nil)
    end
    assert_includes error.message.to_s, "--partial-dir"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      Receiver.new(session, Options.new(partial_dir: ""), Dir.tempdir, sources: nil)
    end
    assert_includes error.message.to_s, "--partial-dir"
  end

  # A receiver that reads nothing: both checks above happen in its
  # constructor, before the first byte of a file list.
  private def session : OpenRsyncCrystalCore::Session
    OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new),
      local_version: OpenRsyncCrystalCore::Session::DEFAULT_PROTOCOL)
  end
end
