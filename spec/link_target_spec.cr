require "./spec_helper"

class LinkTargetTest < Minitest::Test
  include OpenRsyncCrystalCore

  def test_absolute_and_blank_targets_are_unsafe
    assert LinkTarget.unsafe?("/etc/passwd", "link")
    assert LinkTarget.unsafe?("", "link")
    assert LinkTarget.unsafe?(nil, "link")
  end

  def test_a_target_below_the_link_is_safe
    refute LinkTarget.unsafe?("hello.txt", "link")
    refute LinkTarget.unsafe?("sub/hello.txt", "link")
    refute LinkTarget.unsafe?("./hello.txt", "link")
  end

  def test_a_step_up_from_the_transfer_root_is_unsafe
    assert LinkTarget.unsafe?("../secret", "link")
    assert LinkTarget.unsafe?("../../secret", "sub/link")
  end

  # A step up is fine when the link itself sits deep enough for it to land
  # back inside the tree.
  def test_a_step_up_from_a_subdirectory_is_safe
    refute LinkTarget.unsafe?("../hello.txt", "sub/link")
    refute LinkTarget.unsafe?("../../hello.txt", "sub/deep/link")
    assert LinkTarget.unsafe?("../../../hello.txt", "sub/deep/link")
  end

  # The walk refuses a `..` once a real component has been seen, even where
  # the arithmetic would stay inside: a component could be a symlink.
  def test_a_non_leading_step_up_is_unsafe
    assert LinkTarget.unsafe?("sub/../hello.txt", "link")
    assert LinkTarget.unsafe?("sub/deep/../../hello.txt", "sub/link")
  end
end
