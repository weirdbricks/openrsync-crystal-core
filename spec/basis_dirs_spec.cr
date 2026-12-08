require "./spec_helper"
require "file_utils"

# The alternate basis directories, as options and as a search.
#
# Three things are pinned here that a transfer cannot show: the argv forms a
# stock client writes and this side reads back, the fact that the list is kept
# in the order it was given (it is the search order), and the guard that keeps a
# name the peer sent from reaching outside one of the directories the caller
# named. The behaviour of a real transfer is in `interop_basis_dest_spec`.
class BasisDirsTest < Minitest::Test
  def test_a_stock_clients_two_word_form_is_read_in_order
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(
      ["--server", "-logDtpre.iLsfxCIvu", ".", "--link-dest", "/old",
       "--link-dest", "/older", "dest/"])

    assert_equal ["dest/"], invocation.paths
    assert_equal OpenRsyncCrystalCore::BaseMode::Link, invocation.options.alt_base_mode
    assert_equal ["/old", "/older"], invocation.options.basedir
  end

  # rsync's own parser accepts either shape for any of the three, so a client
  # that spells the value with `=` is read the same way.
  def test_the_attached_form_is_read_as_the_same_option
    %w[compare-dest copy-dest link-dest].each do |name|
      invocation = OpenRsyncCrystalCore::ServerArgv.parse(
        ["--server", "-r", ".", "--#{name}=/old", "dest/"])

      assert_equal ["/old"], invocation.options.basedir, "for --#{name}"
      assert_equal "--#{name}", invocation.options.alt_base_mode.label,
        "for --#{name}"
    end
  end

  def test_the_three_families_name_their_own_mode
    {
      "compare-dest" => OpenRsyncCrystalCore::BaseMode::Compare,
      "copy-dest"    => OpenRsyncCrystalCore::BaseMode::Copy,
      "link-dest"    => OpenRsyncCrystalCore::BaseMode::Link,
    }.each do |name, mode|
      invocation = parse_words("--server -r --#{name} /old . dest/")

      assert_equal mode, invocation.options.alt_base_mode
    end
  end

  # One list is one search order for one meaning, so a second family is refused
  # the way stock rsync refuses it rather than silently reinterpreting the
  # directories that are already there.
  def test_a_second_family_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -r --link-dest /old --copy-dest /older . dest/")
    end
    assert_includes error.message.to_s, "--copy-dest"
    assert_includes error.message.to_s, "--link-dest"
  end

  # `--link-dest` takes the word after it, exactly as rsync's own parser does,
  # so a command line that ends with it has nothing to give it, and one that
  # says `--link-dest=` names an empty directory: neither is a search this side
  # can run.
  def test_a_family_without_a_directory_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(
        ["--server", "-r", ".", "dest/", "--link-dest"])
    end
    assert_includes error.message.to_s, "--link-dest"

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -r --link-dest= . dest/")
    end
    assert_includes error.message.to_s, "--link-dest"
  end

  # A basis directory is the receiving side's: the sender holds no destination
  # to look one up in, and stock rsync never writes one onto its command line.
  def test_a_sending_side_refuses_a_basis_directory
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server --sender -r --link-dest /old . src/")
    end
    assert_includes error.message.to_s, "sending side"
  end

  def test_a_control_byte_in_a_directory_is_refused
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      parse_words("--server -r --link-dest=/o\nld . dest/")
    end
    assert_includes error.message.to_s, "control byte"
  end

  # The builder writes one word per directory, in the order it was given, and
  # only for a push: a pull's directories are this side's own business, which is
  # why stock rsync leaves them off the command line it hands a sender.
  def test_the_builder_keeps_the_order_and_sends_them_only_to_a_receiver
    options = OpenRsyncCrystalCore::Options.new(recursive: true,
      preserve_times: true, preserve_perms: true, preserve_links: true,
      alt_base_mode: OpenRsyncCrystalCore::BaseMode::Link,
      basedir: %w[/first /second])

    push = OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: "dst/")
    assert_equal %w[--link-dest=/first --link-dest=/second],
      push.select(&.starts_with?("--link-dest"))

    pull = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver, sources: ["src/"])
    assert_empty pull.select(&.starts_with?("--link-dest"))
  end

  def test_an_absolute_directory_is_used_as_it_stands
    with_basis do |root, basis|
      dirs = OpenRsyncCrystalCore::BasisDirs.new([basis],
        OpenRsyncCrystalCore::BaseMode::Link, File.join(root, "dest"))

      assert_equal [basis], dirs.dirs
    end
  end

  # rsync's rule: "If DIR is a relative path, it is relative to the destination
  # directory."
  def test_a_relative_directory_hangs_off_the_destination
    with_basis do |root, basis|
      dest = File.join(root, "dest")
      Dir.mkdir_p(dest)
      File.rename(basis, File.join(dest, "basis"))

      dirs = OpenRsyncCrystalCore::BasisDirs.new(["basis"],
        OpenRsyncCrystalCore::BaseMode::Link, dest)

      assert_equal [File.join(dest, "basis")], dirs.dirs
    end
  end

  def test_a_directory_that_is_not_there_is_refused
    with_basis do |root, _basis|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::BasisDirs.new([File.join(root, "nope")],
          OpenRsyncCrystalCore::BaseMode::Link, root)
      end
      assert_includes error.message.to_s, "--link-dest"
      assert_includes error.message.to_s, "not a directory"
    end
  end

  def test_a_directory_list_without_a_family_is_refused
    with_basis do |root, basis|
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::BasisDirs.new([basis],
          OpenRsyncCrystalCore::BaseMode::Off, root)
      end
      assert_includes error.message.to_s, "--compare-dest"
    end
  end

  def test_no_directories_is_no_search
    options = OpenRsyncCrystalCore::Options.new

    assert_nil OpenRsyncCrystalCore::BasisDirs.for(options, "/tmp")
  end

  # The first directory that holds the name wins, whatever the later ones hold:
  # the list is a search order, not a preference set.
  def test_the_first_directory_holding_the_name_is_the_copy
    with_basis do |root, basis|
      other = File.join(root, "other")
      Dir.mkdir_p(other)
      File.write(File.join(basis, "a.txt"), "one\n")
      File.write(File.join(other, "a.txt"), "two\n")

      dirs = OpenRsyncCrystalCore::BasisDirs.new([other, basis],
        OpenRsyncCrystalCore::BaseMode::Compare, root)

      assert_equal File.join(other, "a.txt"), dirs.first_copy("a.txt")
      # A copy that does not agree does not stop the search: the next directory
      # is asked, which is what makes a match found anywhere in the list count.
      matched = dirs.match("a.txt") { |path| File.read(path) == "one\n" }
      assert_equal File.join(basis, "a.txt"), matched
    end
  end

  def test_a_directory_without_the_name_is_no_copy
    with_basis do |root, basis|
      dirs = OpenRsyncCrystalCore::BasisDirs.new([basis],
        OpenRsyncCrystalCore::BaseMode::Compare, root)

      assert_nil dirs.first_copy("missing.txt")
    end
  end

  # A name the peer sent is spent inside the caller's directory and nowhere
  # else, however it is spelled.
  def test_a_name_that_could_climb_out_is_no_copy
    with_basis do |root, basis|
      File.write(File.join(root, "outside.txt"), "secret\n")
      dirs = OpenRsyncCrystalCore::BasisDirs.new([basis],
        OpenRsyncCrystalCore::BaseMode::Compare, root)

      ["../outside.txt", "/etc/passwd", "a//b", "./a", "", "."].each do |name|
        assert_nil dirs.first_copy(name), "for #{name.inspect}"
      end
    end
  end

  # A link planted inside the directory is not a way to describe a file outside
  # it: neither as the name itself nor as a component above it.
  def test_a_link_inside_the_directory_is_not_a_copy
    with_basis do |root, basis|
      File.write(File.join(root, "outside.txt"), "secret\n")
      File.symlink(File.join(root, "outside.txt"), File.join(basis, "linked.txt"))
      File.symlink(root, File.join(basis, "up"))
      dirs = OpenRsyncCrystalCore::BasisDirs.new([basis],
        OpenRsyncCrystalCore::BaseMode::Compare, root)

      assert_nil dirs.first_copy("linked.txt")
      assert_nil dirs.first_copy("up/outside.txt")
      # The link itself is what a symlink entry is measured against, and reading
      # its target never follows it.
      assert_equal File.join(basis, "linked.txt"),
        dirs.first_copy("linked.txt", OpenRsyncCrystalCore::BasisDirs::Kind::Symlink)
    end
  end

  private def parse_words(words : String)
    OpenRsyncCrystalCore::ServerArgv.parse(words.split(' '))
  end

  # One source tree, a basis directory holding a copy of it and a destination
  # directory, all under a root of their own.
  private def with_basis(&)
    root = File.join(Dir.tempdir, "openrsync-basis-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    basis = File.join(root, "basis")
    Dir.mkdir_p(basis)
    Dir.mkdir_p(File.join(root, "dest"))
    begin
      yield root, basis
    ensure
      FileUtils.rm_rf(root)
    end
  end
end
