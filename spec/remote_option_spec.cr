require "./spec_helper"

# `-M`/`--remote-option`, as a rule: each word is written to the peer's command
# line in the order it was given, after the switches and before the paths, and
# one word stays one word through the remote shell. Measured against stock
# rsync 3.5.0 with a stand-in that logs its argv: `-M--debug=NONE` and
# `-M'--log-file=x y'` arrive as `--debug=NONE` and `--log-file=x\ y`, and a
# word with a `;` in it is never run by the far shell.
class RemoteOptionTest < Minitest::Test
  include OpenRsyncCrystalCore

  def test_each_remote_option_goes_on_the_command_line_in_order
    options = Options.new(recursive: true, remote_options: ["--debug=NONE", "--super"])
    argv = ServerArgs.build(options, :sender, sink: "/dest", protocol: 31)

    first = argv.index("--debug=NONE") || -1
    refute_equal(-1, first, argv.inspect)
    assert_equal "--super", argv[first + 1], argv.inspect
    assert argv.index("--super").as(Int32) < argv.index(".").as(Int32),
      "a remote option was written after the paths: #{argv.inspect}"
  end

  def test_a_remote_option_with_a_space_or_a_shell_character_stays_one_word
    options = Options.new(recursive: true, remote_options: ["--log-file=x y", "--foo;touch z"])
    argv = ServerArgs.build(options, :sender, sink: "dest/", host: "host", protocol: 31)

    assert_includes argv, "'--log-file=x y'"
    assert_includes argv, "'--foo;touch z'"
  end

  def test_no_remote_option_adds_nothing
    argv = ServerArgs.build(Options.new(recursive: true), :sender, sink: "/dest", protocol: 31)
    assert argv.none?(&.starts_with?("--debug")), argv.inspect
  end
end
