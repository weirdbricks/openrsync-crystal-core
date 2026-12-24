require "./spec_helper"

class ItemizedTest < Minitest::Test
  FILE = 0o100644_u32
  DIR  = 0o040755_u32
  LINK = 0o120777_u32

  def test_a_new_file_is_all_pluses
    flags = OpenRsyncCrystalCore::Itemized.new(new_file: true, transfer: true)

    assert_equal ">f+++++++++", flags.render(FILE)
    assert flags.changed?(FILE)
  end

  def test_a_new_directory_is_a_local_change
    flags = OpenRsyncCrystalCore::Itemized.new(new_file: true, local_change: true)

    assert_equal "cd+++++++++", flags.render(DIR)
  end

  def test_a_new_link_names_its_type
    flags = OpenRsyncCrystalCore::Itemized.new(new_file: true, local_change: true)

    assert_equal "cL+++++++++", flags.render(LINK)
  end

  # Nothing moved and nothing changed: the report slots go blank, and the line
  # is not worth printing.
  def test_an_unchanged_item_says_nothing
    flags = OpenRsyncCrystalCore::Itemized.new

    assert_equal ".f         ", flags.render(FILE)
    assert_equal ".d         ", flags.render(DIR)
    refute flags.changed?(FILE)
  end

  def test_each_attribute_has_its_own_letter
    flags = OpenRsyncCrystalCore::Itemized.new(transfer: true, checksum: true,
      size: true, time: true, perms: true, owner: true, group: true)

    assert_equal ">fcstpog...", flags.render(FILE)
  end

  # The last two attribute slots are the ACL and the extended-attribute set,
  # which only the receiving side can report: it is the one that compares the
  # sink's `system.posix_acl_*` bytes and attribute names against what the
  # sender described. An attributes-only update of either prints a line where
  # every other slot is blank, which is what makes the report worth printing.
  def test_an_acl_and_an_attribute_set_have_the_last_two_slots
    acl = OpenRsyncCrystalCore::Itemized.new(acl: true)
    assert_equal ".f.......a.", acl.render(FILE)
    assert acl.changed?(FILE)

    xattr = OpenRsyncCrystalCore::Itemized.new(xattr: true)
    assert_equal ".f........x", xattr.render(FILE)
    assert xattr.changed?(FILE), "an attribute-only update has to print its line"

    both = OpenRsyncCrystalCore::Itemized.new(acl: true, xattr: true, transfer: true,
      checksum: true, size: true, time: true, perms: true, owner: true, group: true)
    assert_equal ">fcstpog.ax", both.render(FILE)
  end

  # A time that only moved because the transfer does not keep times is
  # reported as T, not t.
  def test_a_time_that_cannot_be_set_is_capitalised
    flags = OpenRsyncCrystalCore::Itemized.new(time: true, preserving_times: false)

    assert_equal ".f..T......", flags.render(FILE)
  end

  # The same slot is a plain t when the transfer does keep times: the letter
  # is the whole difference between "this is put right" and "this is left".
  def test_a_time_the_transfer_keeps_is_lowercase
    flags = OpenRsyncCrystalCore::Itemized.new(time: true)

    assert_equal ".f..t......", flags.render(FILE)
    assert flags.changed?(FILE)
  end

  # An access-time move fills the `u` slot and nothing else, and an
  # attributes-only line is worth printing for it alone. The slot is
  # rsync's own `-U` report, which no other test here names.
  def test_an_access_time_has_its_own_slot
    flags = OpenRsyncCrystalCore::Itemized.new(atime: true)

    assert_equal ".f......u..", flags.render(FILE)
    assert flags.changed?(FILE), "an access-time-only update has to print its line"
  end

  # Two actions at once: the hard-link letter wins over the transfer one,
  # which is the order stock rsync prints a repeated-name file its own
  # receiver made a link of.
  def test_a_hard_link_outranks_a_transfer
    flags = OpenRsyncCrystalCore::Itemized.new(hard_link: true, local_change: true,
      transfer: true)

    assert_equal "hf         ", flags.render(FILE)
  end

  # A local change of a regular file is the one `c` action whose unchanged
  # slots still blank: a file made locally with nothing moved prints
  # `.f`-shaped blanks under `c`, while a directory or link of the same
  # shape keeps its dots. That asymmetry is the C's own.
  def test_a_local_change_of_a_file_blanks_when_unchanged
    flags = OpenRsyncCrystalCore::Itemized.new(local_change: true)

    assert_equal "cf         ", flags.render(FILE)
    assert flags.changed?(FILE), "the local-change action itself is the change"
    assert_equal "cd.........", flags.render(DIR)
    assert flags.changed?(DIR)
  end

  # A transferred file whose attributes all stayed put still prints its
  # line: the `>` action is the change, and the blanking rule does not
  # apply to it.
  def test_a_transfer_with_no_attribute_change_still_reports
    flags = OpenRsyncCrystalCore::Itemized.new(transfer: true)

    assert_equal ">f.........", flags.render(FILE)
    assert flags.changed?(FILE)
  end

  # A time on a file the transfer does not keep times for is `T` even when
  # the mode is a directory's: the preserving check comes first, so a
  # directory under `preserve_times: false` is not downgraded to `t`.
  def test_a_non_preserved_time_is_capitalised_for_a_directory_too
    flags = OpenRsyncCrystalCore::Itemized.new(time: true, preserving_times: false)

    assert_equal ".d..T......", flags.render(DIR)
  end

  def test_a_link_reports_its_time_like_any_other_name
    kept = OpenRsyncCrystalCore::Itemized.new(time: true)
    assert_equal ".L..t......", kept.render(LINK)

    unkept = OpenRsyncCrystalCore::Itemized.new(time: true, preserving_times: false)
    assert_equal ".L..T......", unkept.render(LINK)
  end

  # A format without `%i` names a directory whose attributes moved, and any other
  # name only when its data, its link or its hard link did (measured with stock).
  def test_a_format_without_i_names_a_directory_on_any_attribute_but_a_file_on_a_change
    assert OpenRsyncCrystalCore::Itemized.new(perms: true).named_without_itemize?(DIR)
    refute OpenRsyncCrystalCore::Itemized.new(perms: true).named_without_itemize?(FILE)
    refute OpenRsyncCrystalCore::Itemized.new(time: true).named_without_itemize?(LINK)
    assert OpenRsyncCrystalCore::Itemized.new(local_change: true, checksum: true).named_without_itemize?(LINK)
    assert OpenRsyncCrystalCore::Itemized.new(new_file: true, local_change: true).named_without_itemize?(LINK)
    assert OpenRsyncCrystalCore::Itemized.new(transfer: true, time: true).named_without_itemize?(FILE)
    assert OpenRsyncCrystalCore::Itemized.new(hard_link: true, perms: true).named_without_itemize?(FILE)
  end

  def test_only_a_linked_follower_keeps_a_line_for_its_attributes
    refute OpenRsyncCrystalCore::Itemized.new(hard_link: true).attributes_changed?
    assert OpenRsyncCrystalCore::Itemized.new(hard_link: true, perms: true).attributes_changed?
  end

  def test_a_hard_link_is_its_own_action
    flags = OpenRsyncCrystalCore::Itemized.new(hard_link: true, transfer: true)

    assert_equal "hf         ", flags.render(FILE)
  end

  # rsync prints D for both kinds of device and S for both kinds of special
  # file, so the four type bits collapse to two letters. A device is made
  # here rather than received, which is the local-change action.
  def test_devices_and_specials_have_the_letters_rsync_prints
    flags = OpenRsyncCrystalCore::Itemized.new(new_file: true, local_change: true)

    assert_equal "cD+++++++++", flags.render(0o020644_u32)
    assert_equal "cD+++++++++", flags.render(0o060644_u32)
    assert_equal "cS+++++++++", flags.render(0o010644_u32)
    assert_equal "cS+++++++++", flags.render(0o140755_u32)
  end

  # A device is not a link, so its time slot stays the ordinary lowercase t.
  def test_a_device_reports_a_time_it_can_set
    flags = OpenRsyncCrystalCore::Itemized.new(time: true)

    assert_equal ".D..t......", flags.render(0o020644_u32)
  end

  # A push's sender prints the item the peer's flags describe as sent, and a
  # flag set the peer did not send at all (below protocol 29) as `?` slots.
  def test_a_sent_item_is_marked_with_a_less_than
    flags = OpenRsyncCrystalCore::Itemized.new(new_file: true, transfer: true, sent: true)

    assert_equal "<f+++++++++", flags.render(FILE)
  end

  def test_an_unknown_item_fills_its_slots_with_question_marks
    flags = OpenRsyncCrystalCore::Itemized.new(unknown: true, transfer: true, sent: true)

    assert_equal "<f?????????", flags.render(FILE)
  end

  # The peer's change flags are read back to the same slots they were set in:
  # a new name, a transfer, a size and time change, and an attribute only.
  def test_the_peers_flags_decode_to_their_slots
    bits = 0x2000_u16 | 0x8000_u16 | 0x0004_u16 | 0x0008_u16
    flags = OpenRsyncCrystalCore::Itemized.from_wire(bits, hard_link: false, sent: true, preserving_times: true)

    assert_equal "<f+++++++++", flags.render(FILE)

    changed = OpenRsyncCrystalCore::Itemized.from_wire(0x0010_u16, hard_link: false, sent: true, preserving_times: true)

    assert_equal ".f...p.....", changed.render(FILE)
  end

  # A hard link's own local-change bit is not a change of the link, so it does
  # not turn the item into a local change (`hf`, not `cL`), and a follower is
  # named `h` whoever sends it (stock: `hf+++++++++ NAME => LEADER`).
  def test_a_hard_link_follower_ignores_the_local_change_bit
    bits = 0x2000_u16 | 0x4000_u16
    flags = OpenRsyncCrystalCore::Itemized.from_wire(bits, hard_link: true, sent: true, preserving_times: true)

    assert_equal "hf+++++++++", flags.render(FILE)
  end
end
