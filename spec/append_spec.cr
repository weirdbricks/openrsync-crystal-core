require "./spec_helper"

# `--append` and `--append-verify`: the mode, its argv spelling, the prologue it
# offers in place of a block list, and the combinations it refuses.
#
# The wire shape behind all of it was measured off stock rsync 3.5.0: an append
# request is one block prologue followed by no block checksum at all, so the
# destination's length travels as the geometry `count * blength - (remainder ?
# blength - remainder : 0)` and both ends rebuild it from there.
class AppendSpecTest < Minitest::Test
  include OpenRsyncCrystalCore

  # A stock client writes `--append` once for the trusting form and twice for
  # the verifying one; rsync's own server counts the words.
  def test_a_server_command_line_counts_the_append_words
    one = OpenRsyncCrystalCore::ServerArgv.parse(
      %w[--server -logDtpre.iLsfxCIvu --append . /tmp/dst/])
    two = OpenRsyncCrystalCore::ServerArgv.parse(
      %w[--server -logDtpre.iLsfxCIvu --append --append . /tmp/dst/])
    named = OpenRsyncCrystalCore::ServerArgv.parse(
      %w[--server -logDtpre.iLsfxCIvu --append-verify . /tmp/dst/])
    none = OpenRsyncCrystalCore::ServerArgv.parse(
      %w[--server -logDtpre.iLsfxCIvu . /tmp/dst/])

    assert_equal AppendMode::Append, one.options.append
    assert_equal AppendMode::Verify, two.options.append
    assert_equal AppendMode::Verify, named.options.append
    assert_equal AppendMode::Off, none.options.append
    assert one.options.appending?
    refute none.options.appending?
  end

  # A value on the switch is a command line this side would have to invent a
  # meaning for.
  def test_a_value_on_append_is_refused
    error = assert_raises(Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(
        %w[--server -logDtpre.iLsfxCIvu --append=yes . /tmp/dst/])
    end

    assert_includes error.message.to_s, "--append takes no value"
  end

  # And the builder writes what rsync writes: the words, never the named
  # spelling, and never `--inplace` beside them (an append *is* an in-place
  # write, and rsync's own builder writes one or the other).
  def test_the_builder_writes_the_append_words_instead_of_inplace
    append = ServerArgs.build(options(AppendMode::Append), :sender,
      sink: "dst/", host: "host", protocol: 31)
    verify = ServerArgs.build(options(AppendMode::Verify), :sender,
      sink: "dst/", host: "host", protocol: 31)

    assert_equal 1, append.count("--append")
    assert_equal 2, verify.count("--append")
    [append, verify].each do |argv|
      refute_includes argv, "--append-verify"
      refute_includes argv, "--inplace"
    end
  end

  # The prologue an append offers describes the destination's own length and
  # carries no block behind it, and the length it describes is the one the
  # sender rebuilds from the geometry.
  def test_the_append_head_describes_the_destinations_length
    [0_i64, 1_i64, 21_i64, 700_i64, 1_400_i64, 10_000_i64, 1_048_576_i64].each do |size|
      set = BlkSet.append_head(size, protocol: 31)

      assert_equal size, set.append_prefix, "for #{size} bytes"
      assert_empty set.blks
      assert_equal size, BlkSet.prefix_length(set.blksz, set.len, set.rem),
        "the prologue does not describe #{size} bytes"
      assert_equal size, set.size
    end
  end

  # A destination whose length is a multiple of the block length has no
  # remainder, and the whole of its last block counts: the formula both ends
  # apply has to say so, or the sender starts one block too far back.
  def test_a_length_that_is_a_multiple_of_the_block_length_keeps_its_last_block
    set = BlkSet.append_head(1_400_i64, protocol: 31)

    assert_equal 0, set.rem
    assert_equal 2, set.blksz
    assert_equal 1_400, BlkSet.prefix_length(set.blksz, set.len, set.rem)
  end

  # The sender's reader takes the prologue and nothing else: no block checksum
  # follows an append request, so a reader that waited for one would hang.
  def test_an_append_request_reads_no_block_checksums
    set = BlkSet.append_head(10_000_i64, protocol: 31)
    stream = Wire.new(IO::Memory.new(set.ack_bytes))

    reader = BlkSetReader.new(stream, "grow.txt", 16, append: true)

    assert_equal 10_000, reader.read.append_prefix
    assert_equal 0, stream.total_read - BlkSet::ACK_SIZE
  end

  # And a plain request still reads every block, so the flag is not a
  # relaxation of the ordinary form.
  def test_a_plain_request_still_reads_its_block_checksums
    bytes = BlkSet.new(1, 4, 2, 0,
      [Blk.new(0_i64, 0, 4, 0_u32, Bytes[1_u8, 2_u8])]).ack_bytes
    stream = Wire.new(IO::Memory.new(bytes + Bytes[0_u8, 0_u8, 0_u8, 0_u8] +
                                     Bytes[9_u8, 9_u8]))

    set = BlkSetReader.new(stream, "grow.txt", 16).read

    assert_equal 1, set.blksz
    assert_equal 0, set.append_prefix
    assert_equal 1, set.blks.size
  end

  # The pairs stock rsync refuses are refused by name, before a peer is
  # spawned: an append has no temporary file for either option to name.
  def test_the_combinations_an_append_cannot_be_given_are_refused
    error = assert_raises(Error) do
      options(AppendMode::Append, partial_dir: ".parts").refuse_inplace_conflicts!
    end
    assert_includes error.message.to_s, "--append cannot be used with --partial-dir"

    error = assert_raises(Error) do
      options(AppendMode::Append, whole_file: true).refuse_inplace_conflicts!
    end
    assert_includes error.message.to_s, "--append cannot be used with --whole-file"

    # `--inplace` beside it is not refused: an append already is one.
    options(AppendMode::Append, inplace: true).refuse_inplace_conflicts!
  end

  # A verifying append asks for a chunked list like any other run, in both roles.
  # Its redo used to be the reason it could not: it was asked after the last
  # chunk had retired, where the peer no longer holds the index. It is now asked
  # inside the round of the chunk the file belongs to, while that chunk is still
  # the one the peer is serving (`Receiver#close_chunk_round`), which is what
  # stock rsync's own generator does.
  def test_a_verifying_append_chunks_like_any_other_run
    assert options(AppendMode::Verify).inc_recurse?(31, TransferRole::Receiver)
    assert options(AppendMode::Verify).inc_recurse?(31, TransferRole::Sender)
    assert options(AppendMode::Append).inc_recurse?(31, TransferRole::Receiver)
    assert options(AppendMode::Off).inc_recurse?(31, TransferRole::Receiver)
    # Below protocol 30 there are no chunks to ask for at all.
    refute options(AppendMode::Verify).inc_recurse?(27, TransferRole::Receiver)
  end

  # A prologue with no blocks and a nonzero remainder would rebuild a
  # negative prefix (`0 * blength - (blength - remainder)`), which used to
  # reach `seek` as a negative offset and raise IO::Error. It is refused as a
  # malformed prologue instead.
  def test_an_append_prologue_with_no_blocks_and_a_remainder_is_refused
    io = IO::Memory.new
    {0, 4, 2, 1}.each { |value| io.write_bytes(value, IO::ByteFormat::LittleEndian) }
    reader = BlkSetReader.new(
      Wire.new(IO::Memory.new(io.to_slice)), "grow.txt", 16, append: true)

    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /remainder/) do
      reader.read
    end
    assert_raises_message(OpenRsyncCrystalCore::ProtocolError, /remainder/) do
      BlkSet.prefix_length(0, 4, 1)
    end
  end

  private def options(mode : AppendMode, partial_dir : String? = nil,
                      whole_file : Bool = false, inplace : Bool = false) : Options
    Options.new(recursive: true, preserve_times: true, append: mode,
      partial_dir: partial_dir, whole_file: whole_file, inplace: inplace)
  end
end
