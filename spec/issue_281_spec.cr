require "./spec_helper"
require "./support/shape_runner"
require "file_utils"

# Issue 281: the mode a fifo takes when `-p` is off, against a stock rsync
# 3.5.0. A name the destination holds lends its mode to the fifo that takes its
# place, as it does to a regular file: a fifo over a 0600 file is 0600, over a
# 0444 file 0444, and an existing fifo keeps its own mode. A symbolic link and
# an empty directory lend nothing, so the fifo gets the sender's mode under the
# umask, as a new name does. With `-p` the sender's mode lands, as it did before.
class Issue281Test < Minitest::Test
  include ShapeRunner

  # A receiver whose private mode decisions the spec calls.
  class SpecialModeProbe < OpenRsyncCrystalCore::Receiver
    def creation_mode_for(entry : OpenRsyncCrystalCore::FileEntry, sink : UInt32?) : UInt32
      entry.sink_mode = sink
      special_mode(entry)
    end

    def lent_mode_for(info : File::Info?) : UInt32?
      held_special_mode(info)
    end
  end

  def test_a_fifo_takes_the_mode_of_the_name_it_replaces
    run_shapes(replaced_shapes)
  end

  def test_a_fifo_with_perms_takes_the_senders_mode
    run_shapes(perms_shapes)
  end

  # The node is made with the mode it is left with (or fewer bits), so a fifo
  # over a 0600 file is never open to more users than 0600 for the moment
  # before its chmod.
  def test_a_fifo_is_created_with_the_mode_it_is_left_with
    with_probe do |probe, _dir|
      fifo = fifo_entry(0o644)
      assert_equal 0o600_u32, probe.creation_mode_for(fifo, 0o600_u32)
      assert_equal 0o444_u32, probe.creation_mode_for(fifo, 0o444_u32)
      assert_equal 0o644_u32 & OpenRsyncCrystalCore::Permissions.default_perms,
        probe.creation_mode_for(fifo, nil)
    end
  end

  def test_a_fifo_with_perms_is_created_with_the_senders_mode
    with_probe(preserve_perms: true) do |probe, _dir|
      assert_equal 0o644_u32, probe.creation_mode_for(fifo_entry(0o644), 0o600_u32)
    end
  end

  def test_only_a_regular_file_a_fifo_or_a_node_lends_its_mode
    with_probe do |probe, dir|
      fifo = File.join(dir, "fifo")
      LibC.mkfifo(fifo, 0o640)
      file = File.join(dir, "file")
      File.write(file, "x")
      File.chmod(file, 0o600)
      link = File.join(dir, "link")
      File.symlink("nowhere", link)
      directory = File.join(dir, "dir")
      Dir.mkdir(directory)

      assert_equal 0o640_u32, permissions(probe.lent_mode_for(File.info?(fifo, follow_symlinks: false)))
      assert_equal 0o600_u32, permissions(probe.lent_mode_for(File.info?(file, follow_symlinks: false)))
      assert_nil probe.lent_mode_for(File.info?(link, follow_symlinks: false))
      assert_nil probe.lent_mode_for(File.info?(directory, follow_symlinks: false))
      assert_nil probe.lent_mode_for(nil)
    end
  end

  def test_under_fake_super_no_mode_is_lent
    with_probe(fake_super: true) do |probe, dir|
      fifo = File.join(dir, "fifo")
      LibC.mkfifo(fifo, 0o640)

      assert_nil probe.lent_mode_for(File.info?(fifo, follow_symlinks: false))
    end
  end

  # The source holds fifos n1 (0644), n2 (0666) and n3 (0600). The destination
  # holds the kind of name each shape describes at each of them. Stock is the
  # reference for every shape. A symbolic link is not among them: stock gives
  # the fifo the link's 0777, which this port never takes (AGENTS.md, "Known,
  # and not to be filed again"), so #test_only_a_regular_file_a_fifo_or_a_node_lends_its_mode
  # pins what it does lend instead.
  private def replaced_shapes : Array(Shape)
    list = [] of Shape
    kinds = {
      "a regular file of 0600" => ->(path : String) { put(path, "old\n", old: true); File.chmod(path, 0o600); nil },
      "a regular file of 0444" => ->(path : String) { put(path, "old\n", old: true); File.chmod(path, 0o444); nil },
      "a regular file of 0755" => ->(path : String) { put(path, "old\n", old: true); File.chmod(path, 0o755); nil },
      "a fifo of 0600"         => ->(path : String) { LibC.mkfifo(path, 0o600); nil },
      "a fifo of 0644"         => ->(path : String) { LibC.mkfifo(path, 0o644); nil },
      "an empty directory"     => ->(path : String) { Dir.mkdir(path); nil },
    }
    kinds.each do |kind, make|
      list << fifo_shape("a fifo over #{kind}, without -p", make, -1)
    end
    list << fifo_shape("a fifo over a regular file of 0600, without -p, with umask 077",
      kinds["a regular file of 0600"], 0o077)
    list << fifo_shape("a fifo over a fifo of 0644, without -p, with umask 002",
      kinds["a fifo of 0644"], 0o002)
    list
  end

  private def fifo_shape(label : String, make : Proc(String, Nil), umask : Int32) : Shape
    Shape.new(label,
      ->(s : String, d : String, _x : String) {
        {"n1" => 0o644, "n2" => 0o666, "n3" => 0o600}.each do |name, mode|
          LibC.mkfifo(File.join(s, name), 0o600)
          File.chmod(File.join(s, name), mode)
          make.call(File.join(d, name))
        end
      },
      ["-rtD"], ["@SRC@/"], ->(_x : String) { Options.new(recursive: true, preserve_times: true, specials: true, devices: true) },
      status: 0, umask: umask, protocols: [31, 27])
  end

  # With `-p` the sender's mode lands whatever the name held, as stock does.
  private def perms_shapes : Array(Shape)
    list = [] of Shape
    {
      "a regular file of 0600" => ->(path : String) { put(path, "old\n", old: true); File.chmod(path, 0o600); nil },
      "a fifo of 0600"         => ->(path : String) { LibC.mkfifo(path, 0o600); nil },
    }.each do |kind, make|
      list << Shape.new("a fifo over #{kind}, with -p",
        ->(s : String, d : String, _x : String) {
          {"n1" => 0o644, "n2" => 0o666}.each do |name, mode|
            LibC.mkfifo(File.join(s, name), 0o600)
            File.chmod(File.join(s, name), mode)
            make.call(File.join(d, name))
          end
        },
        ["-rtpD"], ["@SRC@/"], ->(_x : String) { base(specials: true, devices: true) },
        status: 0, protocols: [31, 27])
    end
    list
  end

  # The permission bits of a mode that carries the file's type as well.
  private def permissions(mode : UInt32?) : UInt32
    (mode || 0_u32) & 0o7777_u32
  end

  private def fifo_entry(mode : UInt32) : OpenRsyncCrystalCore::FileEntry
    OpenRsyncCrystalCore::FileEntry.new("pipe",
      mode: OpenRsyncCrystalCore::FileEntry::FORMAT_FIFO | mode)
  end

  # A probe over a scratch directory, which is removed afterwards.
  private def with_probe(preserve_perms : Bool = false, fake_super : Bool = false, &)
    dir = File.join(Dir.tempdir, "openrsync-issue-281-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dir)
    begin
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new))
      options = OpenRsyncCrystalCore::Options.new(recursive: true,
        preserve_times: true, preserve_perms: preserve_perms, fake_super: fake_super,
        specials: true, devices: true)
      yield SpecialModeProbe.new(session, options, dir, sources: nil), dir
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end
