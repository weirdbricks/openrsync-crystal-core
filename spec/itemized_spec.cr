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

  def test_a_missing_item_is_question_marked
    flags = OpenRsyncCrystalCore::Itemized.new(missing_data: true)

    assert_equal ".f?????????", flags.render(FILE)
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

  # A time that only moved because the transfer does not keep times is
  # reported as T, not t.
  def test_a_time_that_cannot_be_set_is_capitalised
    flags = OpenRsyncCrystalCore::Itemized.new(time: true, preserving_times: false)

    assert_equal ".f..T......", flags.render(FILE)
  end

  # A symlink's own timestamp cannot be set either, so it is always T.
  def test_a_link_reports_its_time_as_unsupported
    flags = OpenRsyncCrystalCore::Itemized.new(time: true)

    assert_equal ".L..T......", flags.render(LINK)
  end

  def test_sending_uses_the_other_arrow
    flags = OpenRsyncCrystalCore::Itemized.new(transfer: true, receiving: false)

    assert_equal "<f.........", flags.render(FILE)
  end

  def test_a_hard_link_is_its_own_action
    flags = OpenRsyncCrystalCore::Itemized.new(hard_link: true, transfer: true)

    assert_equal "hf         ", flags.render(FILE)
  end
end
