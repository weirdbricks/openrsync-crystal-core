require "./spec_helper"
require "system/user"
require "system/group"

# `--usermap` / `--groupmap`: rsync's `map_*` tables, their grammar, the order
# they are tried in, and the spellings they travel in.
#
# The rules were measured against stock rsync 3.5.0 driven with `--super`, where
# a mapping to an id this process cannot set makes the chown fail and a mapping
# to its own id does not — which is what makes "the first match won" and "this
# pattern matched" observable without being root. The measurements are in the
# comment on each test; `spec/interop_id_map_spec.cr` drives the same rules
# through a real transfer.
class IdMapTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The process's own two ids, which is what a mapping to "me" resolves to.
  OWN_UID = LibC.getuid.to_u32
  OWN_GID = OWN_UID # this suite runs with one id for both, and a group map
  # only needs a group the process may set
  OWN_NAME  = System::User.find_by?(id: OWN_UID.to_s).try(&.username).to_s
  OWN_GROUP = group_name(OWN_GID)

  # Four shapes of `FROM`, and the first match winning. Measured with
  # `--super`: `*:me` leaves the file alone, everything else maps to another id
  # and the chown is attempted.
  def test_the_first_match_wins_and_every_shape_is_a_rule
    me = id_map("*:#{OWN_NAME}")
    assert_equal OWN_UID, me.map(1000_u32, "someone")
    assert_equal OWN_UID, me.map(4242_u32, "")

    exact = id_map("#{OWN_UID}:#{OWN_NAME}")
    assert_equal OWN_UID, exact.map(OWN_UID, "")
    assert_nil exact.map(OWN_UID + 1, "")

    range = id_map("0-2000:#{OWN_NAME}")
    assert_equal OWN_UID, range.map(1000_u32, "")
    assert_nil id_map("2000-3000:#{OWN_NAME}").map(1000_u32, "")

    name = id_map("#{OWN_NAME}:#{OWN_NAME}")
    assert_equal OWN_UID, name.map(4242_u32, OWN_NAME)
    assert_nil name.map(4242_u32, "other")

    first = id_map("*:root,#{OWN_UID}:#{OWN_NAME}")
    assert_equal 0_u32, first.map(OWN_UID, ""), "the later rule won"

    later = id_map("#{OWN_UID}:#{OWN_NAME},*:root")
    assert_equal OWN_UID, later.map(OWN_UID, ""), "the earlier rule did not win"
  end

  # A wildcard only ever matches a *name*, so an id the sender could not name is
  # matched by `*` (its name is empty) or by an empty `FROM` — and an empty
  # `FROM` matches nothing else. Measured: `--usermap=:root` leaves a named id
  # alone, and with `--numeric-ids` (no names at all) it maps everything.
  def test_an_empty_from_matches_only_a_nameless_id
    empty = id_map(":root")
    assert_equal 0_u32, empty.map(4242_u32, "")
    assert_nil empty.map(4242_u32, "someone")

    star = id_map("*:root")
    assert_equal 0_u32, star.map(4242_u32, "")
    assert_equal 0_u32, star.map(4242_u32, "someone")
  end

  # The four refusals the reference has, each with its own reason: a pair with
  # no colon, a pair with nothing after it, and a `FROM` that opens like a
  # number without being one.
  def test_the_reference_refusals_are_refused_here
    {
      "wayne"             => "no colon",
      "wayne:"            => "no name after the colon",
      "10x:root"          => "invalid number",
      "10-:root"          => "invalid number",
      "1-2-3:root"        => "invalid number",
      "99999999999:root"  => "invalid number",
      "wayne:99999999999" => "out of range",
    }.each do |spec, expected|
      error = assert_raises(Error) { id_map(spec) }
      assert_includes error.message, expected, "for #{spec}"
    end
  end

  # A `TO` value this host cannot resolve is refused by name. The reference
  # prints "Unknown --usermap name on receiver" and silently drops that pair,
  # which is a transfer that differs from the one that was asked for.
  def test_an_unknown_target_is_refused
    error = assert_raises(Error) { id_map("wayne:nosuchuser") }
    assert_includes error.message, "not known on this host"

    error = assert_raises(Error) { id_map("#{OWN_NAME}:nosuchgroup", usernames: false) }
    assert_includes error.message, "not known on this host"
  end

  # A range whose high value is zero is the single id the reference reads it as
  # (`node->u.max_id` of zero means "no range"), which is why `5-0` is not an
  # empty range.
  def test_a_range_ending_in_zero_is_a_single_id
    map = id_map("5-0:#{OWN_NAME}")

    assert_equal OWN_UID, map.map(5_u32, "")
    assert_nil map.map(4_u32, "")
  end

  # Both options travel to a *receiving* peer only, with the value attached, in
  # rsync's own spelling; a pull keeps them here.
  def test_both_maps_travel_to_a_receiving_peer_only
    options = Options.new(recursive: true, usermap: "*:#{OWN_NAME}",
      groupmap: "*:#{OWN_GROUP}")

    push = ServerArgs.build(options, :sender, sink: "dst")
    assert_includes push, "--usermap=*:#{OWN_NAME}"
    assert_includes push, "--groupmap=*:#{OWN_GROUP}"
    assert_includes push, "-o", "the user map implies -o"
    assert_includes push, "-g", "the group map implies -g"

    pull = ServerArgs.build(options, :receiver, sources: ["src/"])
    refute pull.any?(&.starts_with?("--usermap")), "a pull wrote a map to its peer"
    refute pull.any?(&.starts_with?("--groupmap"))
  end

  # Both are read back as written, and the implication holds there too.
  def test_both_maps_are_read_back
    invocation = ServerArgv.parse(["--server", "-r",
                                   "--usermap=*:#{OWN_NAME}",
                                   "--groupmap=*:#{OWN_GROUP}", ".", "dst/"])
    options = invocation.options

    assert_equal "*:#{OWN_NAME}", options.usermap
    assert_equal "*:#{OWN_GROUP}", options.groupmap
    assert options.preserve_uids?, "the user map implies -o on the reading side too"
    assert options.preserve_gids?
    assert options.user_map.try(&.map(4242_u32, ""))
  end

  # `--chown` is the same two maps in one word, and this side does not carry it:
  # the refusal says what to write instead.
  def test_chown_is_refused_by_name
    error = assert_raises(Error) do
      ServerArgv.parse(["--server", "-r", "--chown=root:root", ".", "dst/"])
    end
    assert_includes error.message, "--usermap=*:USER"
  end

  # A range's ends are inside it and one step outside either is not, and a
  # range written backwards matches nothing at all.
  def test_a_range_includes_its_ends_and_nothing_outside
    range = id_map("10-20:#{OWN_NAME}")

    assert_nil range.map(9_u32, "")
    assert_equal OWN_UID, range.map(10_u32, "")
    assert_equal OWN_UID, range.map(20_u32, "")
    assert_nil range.map(21_u32, "")
    assert_nil id_map("20-10:#{OWN_NAME}").map(15_u32, "")
  end

  # A pattern only ever matches the name an id was given, never the number:
  # a numeric-looking id with a name the pattern wants maps, and the same id
  # nameless does not, however the digits line up with the pattern.
  def test_a_wildcard_matches_the_name_and_never_the_number
    pattern = id_map("*2?:#{OWN_NAME}")

    assert_equal OWN_UID, pattern.map(4242_u32, "a23")
    assert_nil pattern.map(23_u32, "someone")
  end

  # The remaining spellings the reference refuses, each for its own reason:
  # a second colon, an empty pair, a stray dash in a number, and a single
  # colon with nothing on either side of it.
  def test_the_other_malformed_spellings_are_refused
    {
      "a:b:c"            => "not known on this host",
      "1,,2:root"        => "no colon",
      ":"                => "no name after the colon",
      "5-:root"          => "invalid number",
      "wayne:root,naked" => "no colon",
    }.each do |spec, expected|
      error = assert_raises(Error) { id_map(spec) }
      assert_includes error.message, expected, "for #{spec}"
    end
  end

  # The name the process's own group has here, read the way the library reads
  # it.
  private def self.group_name(id : UInt32) : String
    System::Group.find_by(id: id.to_s).try(&.name).to_s
  end

  private def id_map(spec : String, usernames : Bool = true) : IdMap
    IdMap.parse(spec, usernames: usernames)
  end
end
