require "./spec_helper"

# `--chmod=SPEC`, as a rule: the mode each entry gets from the edit, and which
# specs are refused. Every row below was measured against stock rsync 3.5.0
# with `rsync -rp --chmod=SPEC` between two local trees (the modes are the
# source's; the umask is the one named in each test). The transfer itself is
# checked against stock in `spec/interop_chmod_spec.cr`.
class ChmodTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The file type bits a regular file and a directory carry on the list.
  FILE = 0o100000_u32
  DIR  = 0o040000_u32

  # A symbolic piece with no class is masked by the umask, as chmod(1) does;
  # an explicit class is not.
  def test_a_piece_with_no_class_is_masked_by_the_umask
    assert_equal 0o664, edit("+w", 0o644, umask: 0o002)
    assert_equal 0o620, edit("+w", 0o600, umask: 0o002)
    assert_equal 0o644, edit("+w", 0o644, umask: 0o022)
    assert_equal 0o755, edit("+x", 0o644, umask: 0o022)
    assert_equal 0o664, edit("g+w", 0o644, umask: 0o022),
      "an explicit class was masked by the umask"
  end

  def test_explicit_classes_and_their_operators
    assert_equal 0o700, edit("u+x", 0o600)
    assert_equal 0o644, edit("g-w", 0o664)
    assert_equal 0o744, edit("u-x,u+x", 0o644)
    assert_equal 0o644, edit("u+x,u-x", 0o644)
    assert_equal 0o600, edit("g=", 0o600)
    assert_equal 0o640, edit("o=", 0o644)
    assert_equal 0o644, edit("=rw", 0o600)
  end

  # `D` and `F` leave the other kind alone.
  def test_the_directory_and_file_prefixes_select_the_kind
    assert_equal 0o600, edit("Dg-w", 0o600), "a file was edited by D"
    assert_equal 0o755, edit("D+x", 0o644, dir: true)
    assert_equal 0o644, edit("D+x", 0o644)
    assert_equal 0o711, edit("F+x", 0o700)
    assert_equal 0o700, edit("F+x", 0o700, dir: true), "a directory was edited by F"
    assert_equal 0o700, edit("D0700", 0o644, dir: true)
    assert_equal 0o644, edit("D0700", 0o644)
  end

  # Octal replaces every permission and special bit, and no umask applies.
  def test_an_octal_mode_replaces_the_mode
    assert_equal 0o755, edit("0755", 0o600)
    assert_equal 0o777, edit("0777", 0o644, umask: 0o077)
    assert_equal 0o12, edit("12", 0o777)
    assert_equal 0o4755, edit("4755", 0o1777)
  end

  # `X` adds execute to a directory, and to a file whose own mode already has
  # one. It reads the entry's mode from before the whole spec.
  def test_capital_x_follows_the_entry_not_the_edits_before_it
    assert_equal 0o600, edit("+X", 0o600)
    assert_equal 0o711, edit("+X", 0o700)
    assert_equal 0o711, edit("+X", 0o600, dir: true)
    assert_equal 0o755, edit("F=rw,+X", 0o755), "X read the mode the earlier piece left"
    assert_equal 0o644, edit("F=rw,+X", 0o644)
  end

  # `s` is setuid for `u` and `o`, setgid for `g`, and setuid alone with no class.
  def test_the_setuid_and_setgid_bits_follow_their_class
    assert_equal 0o4644, edit("u+s", 0o644)
    assert_equal 0o2644, edit("g+s", 0o644)
    assert_equal 0o4644, edit("o+s", 0o644)
    assert_equal 0o4644, edit("+s", 0o644)
    assert_equal 0o6644, edit("a+s", 0o644)
    assert_equal 0o2644, edit("go+s", 0o644)
    assert_equal 0o2644, edit("-s", 0o6644)
    assert_equal 0o4644, edit("g-s", 0o6644)
    assert_equal 0o2644, edit("o-s", 0o6644)
    assert_equal 0o644, edit("a-s", 0o6644)
  end

  # `t` is the sticky bit whatever the class, and a `=` without `s` or `t` leaves
  # the special bits alone.
  def test_the_sticky_bit_and_the_equals_operator
    assert_equal 0o1644, edit("a+t", 0o644)
    assert_equal 0o1644, edit("o+t", 0o644)
    assert_equal 0o644, edit("-t", 0o1644)
    assert_equal 0o3750, edit("o=t", 0o2755), "=t did not set the sticky bit"
    assert_equal 0o6000, edit("F=", 0o6644), "= cleared the special bits"
    assert_equal 0o3044, edit("u=t", 0o6644), "u=t did not clear the setuid bit it owns"
    assert_equal 0o1604, edit("g=t", 0o2644)
  end

  # A copy from another class (`u=g`) is the whole permission list, and it clears
  # the special bit each class it names owns.
  def test_a_copy_from_another_class
    assert_equal 0o444, edit("u=g", 0o644)
    assert_equal 0o2444, edit("u=g", 0o6644)
    assert_equal 0o4664, edit("g=u", 0o6644)
    assert_equal 0o644, edit("o=g", 0o644)
    assert_equal 0o646, edit("o+u", 0o644)
  end

  # Pieces apply in order, each to the mode the one before left.
  def test_pieces_apply_in_order
    assert_equal 0o700, edit("F-x,u+x", 0o600), "the second piece lost the first"
    assert_equal 0o744, edit("u+x,g-w", 0o644)
    assert_equal 0o255, edit("0755,u-g", 0o600)
  end

  # A symbolic link keeps the mode its target gives it.
  def test_a_symbolic_link_keeps_its_mode
    spec = ChmodSpec.parse("u+x,a=rwx", 0o022_u32)
    assert_equal 0o120777, spec.tweak(0o120777, false, true)
    assert_equal 0o100777, spec.tweak(0o100644, false, false)
  end

  # Each spec stock refuses (measured with `rsync -n --chmod=SPEC`) is refused
  # here with stock's own words, and each one stock takes is taken.
  def test_the_grammar_is_stocks
    ["Q", "u", "D", "F", "DD", "a", "x", "X", "s", "t", "u+x,", ",u+x", "u+x+w", "u+q", "10000", "08", "0o644", "+ugo", "Ds", "Dt", "u+r;", "Fz", "u+x=", "=u+x", "uu", "0x7", "u=ugo", "u=gr", "u=uu", "ug=ug"].each do |bad|
      error = assert_raises(OpenRsyncCrystalCore::Error) { ChmodSpec.parse(bad, 0o022_u32) }
      assert_equal "Invalid argument passed to --chmod (#{bad})", error.message
    end
    assert_raises(OpenRsyncCrystalCore::Error) { ChmodSpec.parse("", 0o022_u32) }

    ["u+", "+", "=", "-", "u=g", "g=u", "D-u", "Fu+x", "0", "7777", "12", "00000001", "D0755", "F0644", "Du+x,Fg-w", "0755,u+x", "u+xX", "u+rwxXst", "ug=g", "a=rwx", "u=rwxs"].each do |good|
      ChmodSpec.parse(good, 0o022_u32)
    end
  end

  private def edit(spec : String, mode : UInt32, *, umask : UInt32 = 0o022_u32,
                   dir : Bool = false) : UInt32
    kind = dir ? DIR : FILE
    ChmodSpec.parse(spec, umask).apply(kind | mode, dir) & 0o7777_u32
  end
end
