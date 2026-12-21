require "./spec_helper"
require "file_utils"

# `--super`: the receiving side is told to attempt the work a super-user does,
# even when it is not one, and to report the work it cannot do.
#
# It changes three decisions, all of them measured against stock rsync 3.5.0 as
# a non-root user: whether an owner is set at all, what happens when the chown
# is refused (the file's remaining metadata is dropped and the run ends on 23),
# and whether a device node is attempted. It travels to a *receiving* peer only.
class SuperTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The option travels to a receiving peer and nowhere else: the side that has
  # to attempt the work is the peer of a push.
  def test_the_option_travels_to_a_receiving_peer_only
    push = ServerArgs.build(Options.new(recursive: true, super_user: true),
      :sender, sink: "dst")
    assert_includes push, "--super"

    pull = ServerArgs.build(Options.new(recursive: true, super_user: true),
      :receiver, sources: ["src/"])
    refute_includes pull, "--super"

    plain = ServerArgs.build(Options.new(recursive: true), :sender, sink: "dst")
    refute_includes plain, "--super"
  end

  def test_the_option_is_read_in_both_roles_and_can_be_turned_off
    assert ServerArgv.parse(["--server", "-r", "--super", ".", "dst/"]).options.super_user
    assert ServerArgv.parse(["--server", "--sender", "-r", "--super", ".", "src/"])
      .options.super_user
    refute ServerArgv.parse(["--server", "-r", ".", "dst/"]).options.super_user
    refute ServerArgv.parse(["--server", "-r", "--super", "--no-super", ".", "dst/"])
      .options.super_user
  end

  # The two halves of the same idea cannot both be meant. They are one value in
  # rsync's own parser, so a command line carrying both means whichever came
  # last — which is not something this side keeps.
  def test_the_option_conflicts_with_fake_super
    error = assert_raises(Error) do
      ServerArgv.parse(["--server", "-r", "--super", "--fake-super", ".", "dst/"])
    end
    assert_match(/--super conflicts with --fake-super/, error.message)

    error = assert_raises(Error) do
      Options.new(recursive: true, super_user: true, fake_super: true).flist_options
    end
    assert_match(/--super and --fake-super/, error.message)

    # `--no-super` beside it is not a conflict: it is how the pair is undone.
    ServerArgv.parse(["--server", "-r", "--super", "--no-super", "--fake-super", ".", "dst/"])
  end

  # A uid is only attempted by a super-user or with `--super`; a gid by a
  # super-user, with `--super`, or when the process is already a member of it.
  # Without the option a non-root receiver never reports a failure the reference
  # would not report — the reference *skips* a group it cannot set.
  def test_which_ids_are_attempted
    options = Options.new(recursive: true, preserve_uids: true, preserve_gids: true)

    # This suite does not run as root, so without `--super` neither id is
    # attempted: `super_work?` is exactly "the process is root, or it was told".
    assert_equal LibC.getuid.zero?, options.super_work?

    supervised = Options.new(recursive: true, preserve_uids: true,
      preserve_gids: true, super_user: true)
    assert supervised.super_work?

    assert Permissions.in_group?(own_group), "the process should be in its own group"
    refute Permissions.in_group?(0xffff_fffe_u32),
      "a group nobody is a member of was reported as one of ours"
  end

  # `getgroups(2)` takes a C `int` count, not a `size_t`: the declaration in
  # `permissions.cr` used `SizeT`, which only happens to work on x86-64 because
  # the low word of the register is read.
  def test_getgroups_is_declared_with_a_c_int_count
    assert {{ LibC.methods.find { |entry| entry.name == "getgroups" }.stringify.includes?("size : Int") }},
      "LibC.getgroups must take a C int count"
  end

  # The group this process runs as, which is one it may give a file to.
  private def own_group : UInt32
    output = IO::Memory.new
    Process.run("id", ["-g"], output: output)
    output.to_s.strip.to_u32
  end
end
