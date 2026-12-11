require "./spec_helper"
require "file_utils"

# `--atimes` / `-U` on the wire: the file-list field, the bit that abbreviates
# it, and the refusals.
#
# The fixture is stock rsync 3.5.0's own `-rltU --numeric-ids` list for a tree
# of a directory, a symlink and two files, captured at protocol 28 with the
# multiplex header stripped. Both files carry one access time and the symlink
# another, so the capture pins the abbreviation as well as the field: the second
# file's entry sets `XMIT_SAME_ATIME` and spends no bytes on a value.
class AtimesTest < Minitest::Test
  include OpenRsyncCrystalCore

  FIXTURES = "#{__DIR__}/fixtures/atimes"

  # The stamps the captured tree carried, in the order the entries arrive.
  DIRECTORY_ATIME =          0_u32
  LINK_ATIME      = 1577854802_u32
  FILE_ATIME      = 1577854801_u32

  # Stock rsync 3.5.0's list decodes, and the access times are what was on disk:
  # the directory carries none at all, the symlink its own, and both files the
  # one value — the repeat arriving as the flag rather than as bytes.
  def test_a_captured_stock_list_carries_access_times
    list = decode(fixture("p28-list"), options(28))

    assert_equal %w[. l.txt b.txt a.txt], list.entries.map(&.name)
    assert_equal DIRECTORY_ATIME, list.entries[0].atime
    assert_equal LINK_ATIME, list.entries[1].atime
    assert_equal FILE_ATIME, list.entries[2].atime
    assert_equal FILE_ATIME, list.entries[3].atime
  end

  # The same values again after a round trip through this side's encoder, which
  # is what proves the writer puts the field where the reference's reader looks
  # for it.
  def test_access_times_survive_a_round_trip
    list = decode(fixture("p28-list"), options(28))
    reencoded = encode(list, options(28))

    assert_equal list.entries.map(&.atime), decode(reencoded, options(28)).entries.map(&.atime)
    assert_equal 0_u32, decode(reencoded, options(28)).entries[0].atime
  end

  # A value that repeats the last one that went out spends no bytes at all, and
  # one that differs spends exactly its own four.
  def test_a_repeated_access_time_spends_no_bytes_on_the_value
    stamp = varlong(1_000_u32)
    other = varlong(2_000_u32)

    distinct = encode(list_of([file("a", 1_000_u32), file("b", 2_000_u32)]), options(28))
    repeated = encode(list_of([file("a", 1_000_u32), file("b", 1_000_u32)]), options(28))

    assert_equal 1, occurrences(distinct, stamp)
    assert_equal 1, occurrences(distinct, other)
    assert_equal 1, occurrences(repeated, stamp)
    assert_equal 0, occurrences(repeated, other)
    assert repeated.size < distinct.size, "the repeat cost bytes"
  end

  # A directory in the middle of a list does not reset the abbreviation: it
  # carries no access time of its own, so the last value that went out is still
  # the one the next file is compared against. That is the reference's own
  # static, and a reader that compared against the *previous entry* instead
  # would spend four bytes here.
  def test_a_directory_between_two_files_does_not_reset_the_value
    stamp = varlong(1_000_u32)
    spaced = encode(list_of([file("a", 1_000_u32), directory("d"),
                             file("b", 1_000_u32)]), options(28))

    assert_equal 1, occurrences(spaced, stamp)
  end

  # A directory spends nothing on an access time however the option is set: its
  # entry is the same bytes with the option on as with it off.
  def test_a_directory_carries_no_access_time
    directory_only = list_of([directory("d")])

    assert_equal encode(directory_only, options(28, atimes: false)),
      encode(directory_only, options(28))
  end

  # Without the option the field does not travel at all, which is the whole of
  # what a peer that did not ask for it sees.
  def test_the_option_alone_puts_the_field_on_the_wire
    plain = encode(list_of([file("a", 1_000_u32)]), options(28, atimes: false))
    carried = encode(list_of([file("a", 1_000_u32)]), options(28))

    assert_equal 4, carried.size - plain.size
    assert_equal 0_u32, decode(plain, options(28, atimes: false)).entries[0].atime
  end

  # A value that does not fit the 32-bit field is refused rather than truncated
  # into a time in the wrong century, the same rule the modification time
  # follows. A peer can only reach this with a hand-built list: the writer here
  # cannot produce one.
  def test_an_out_of_range_access_time_is_refused
    io = IO::Memory.new
    wire = Wire.new(io)
    wire.write_byte(FileList::NAME_LONG.to_u8) # one byte of flags, nothing else
    wire.write_int(1)                          # the name's length
    wire.write_byte('a'.ord.to_u8)             # the name
    wire.write_varlong30(0, 3, 28)             # the size
    wire.write_uint(0_u32)                     # the modification time
    wire.write_uint(0o100644_u32)              # the mode
    wire.write_varlong(1_i64 << 32, 4)         # the access time, past a 32-bit clock
    wire.write_byte(0_u8)                      # the end of the list

    error = assert_raises(ProtocolError) do
      FileList.read(Wire.new(IO::Memory.new(io.to_slice)), options(28))
    end
    assert_match(/access time 4294967296 is out of range/, error.message)
  end

  # `Timestamps.atime` is the `lstat` read the receiver's `-i` `u` slot
  # asks: the link's own stamp without following, the target's with it,
  # and a stamp outside the 32-bit clock wrapping the way the reference's
  # `time_t` narrowing does rather than raising over one file.
  def test_the_access_time_read_wraps_out_of_range_stamps
    root = File.join(Dir.tempdir, "openrsync-atimes-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    begin
      target = File.join(root, "target.txt")
      link = File.join(root, "link.txt")
      File.write(target, "x")
      File.symlink("target.txt", link)
      File.utime(Time.unix(1_500_000_000), Time.unix(1_500_000_000), target)
      # The link's own stamp: `File.utime` follows, so this is `utimensat`
      # with `AT_SYMLINK_NOFOLLOW` through the bindings the library uses.
      times = uninitialized LibC::Timespec[2]
      times[0] = LibC::Timespec.new(tv_sec: 1_600_000_000_i64, tv_nsec: 0)
      times[1] = LibC::Timespec.new(tv_sec: 1_600_000_000_i64, tv_nsec: 0)
      LibC.utimensat(LibC::AT_FDCWD, link, times, LibC::AT_SYMLINK_NOFOLLOW)

      assert_equal 1_600_000_000_u32, Timestamps.atime(link)
      assert_equal 1_500_000_000_u32, Timestamps.atime(link, follow: true)

      File.utime(Time.unix(-1), Time.unix(-1), target)
      assert_equal 0xffff_ffff_u32, Timestamps.atime(target),
        "a pre-epoch stamp should wrap, not raise"
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def fixture(name : String) : Bytes
    File.read("#{FIXTURES}/#{name}.hex").strip.delete(" \n").hexbytes
  end

  private def options(protocol : Int32, atimes : Bool = true) : FileList::Options
    FileList::Options.new(
      preserve_uids: false,
      preserve_gids: false,
      preserve_links: true,
      devices: false,
      specials: false,
      protocol: protocol,
      numeric_ids: NidsMode::Full,
      preserve_atimes: atimes,
    )
  end

  private def file(name : String, atime : UInt32) : FileEntry
    FileEntry.new(name, size: 3_i64, mtime: 1_651_741_505_u32, atime: atime,
      mode: 0o100644_u32)
  end

  private def directory(name : String) : FileEntry
    FileEntry.new(name, size: 100_i64, mtime: 1_651_741_505_u32, mode: 0o40755_u32)
  end

  private def list_of(entries : Array(FileEntry)) : FileList
    FileList.new(entries)
  end

  private def encode(list : FileList, options : FileList::Options) : Bytes
    io = IO::Memory.new
    list.write(Wire.new(io), options)
    io.to_slice.dup
  end

  private def decode(bytes : Bytes, options : FileList::Options) : FileList
    FileList.read(Wire.new(IO::Memory.new(bytes)), options)
  end

  # The bytes one value takes as the four-byte-minimum varlong an access time is
  # written as, taken from the writer itself so the spec and the encoder cannot
  # drift.
  private def varlong(value : UInt32) : Bytes
    io = IO::Memory.new
    Wire.new(io).write_varlong(value.to_i64, 4)
    io.to_slice.dup
  end

  private def occurrences(bytes : Bytes, pattern : Bytes) : Int32
    count = 0
    (0..(bytes.size - pattern.size)).each do |offset|
      count += 1 if bytes[offset, pattern.size] == pattern
    end
    count
  end
end
