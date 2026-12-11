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

  # Only a component followed by a slash is a directory: the link's own last
  # component never counts toward what a leading `..` may climb.
  def test_the_links_own_name_is_not_a_directory_depth
    assert LinkTarget.unsafe?("../secret", "link")
    refute LinkTarget.unsafe?("../secret", "sub/link")
    refute LinkTarget.unsafe?("../../secret", "sub/deep/link")
  end

  # A target that is nothing but steps up, or that climbs exactly to the
  # transfer root and no further, stays on the safe side of the line.
  def test_a_target_that_only_climbs_to_the_root_is_safe
    refute LinkTarget.unsafe?("..", "sub/link")
    refute LinkTarget.unsafe?("../", "sub/link")
    refute LinkTarget.unsafe?("../../", "sub/deep/link")
    assert LinkTarget.unsafe?("..", "link")
  end

  # Empty components are noise the depth counter skips, in the link's path
  # and in the target alike.
  def test_doubled_slashes_do_not_change_the_depth
    refute LinkTarget.unsafe?("../hello.txt", "sub//link")
    refute LinkTarget.unsafe?("sub//hello.txt", "link")
    assert LinkTarget.unsafe?("..//secret", "link")
  end
end
