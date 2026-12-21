require "./spec_helper"

class WireTransientTest < Minitest::Test
  private def framed(*frames : Tuple(OpenRsyncCrystalCore::IOTag, Bytes)) : OpenRsyncCrystalCore::Wire
    io = IO::Memory.new
    frames.each do |tag, payload|
      OpenRsyncCrystalCore::Mplex.write(io, tag, payload)
    end
    io.rewind
    OpenRsyncCrystalCore::Wire.new(io, multiplexed: true)
  end

  private def success_payload(index : Int32) : Bytes
    payload = Bytes.new(OpenRsyncCrystalCore::Wire::CONFIRMATION_SIZE)
    IO::ByteFormat::LittleEndian.encode(index, payload)
    payload
  end

  def test_an_info_frame_met_by_read_transient_is_stashed
    reader = framed(
      {OpenRsyncCrystalCore::IOTag::Info, "note".to_slice},
      {OpenRsyncCrystalCore::IOTag::Data, "payload".to_slice},
    )

    assert_nil reader.read_transient(7)
    assert_equal 1, reader.peer_messages.size
    assert_equal OpenRsyncCrystalCore::IOTag::Info, reader.peer_messages[0].tag
    assert_equal "note", String.new(reader.peer_messages[0].payload)
    assert reader.confirmed.empty?
    assert_equal "payload", String.new(reader.read_bytes(7))
  end

  def test_a_success_frame_met_by_read_transient_is_confirmed
    reader = framed(
      {OpenRsyncCrystalCore::IOTag::Success, success_payload(7)},
      {OpenRsyncCrystalCore::IOTag::Data, "payload".to_slice},
    )
    reader.confirmable = 1

    assert_nil reader.read_transient(7)
    assert_equal 1, reader.confirmed.size
    assert_equal 7, reader.confirmed[0].index
    assert_nil reader.confirmed[0].device
    assert_nil reader.confirmed[0].inode
    assert reader.peer_messages.empty?
    assert_equal "payload", String.new(reader.read_bytes(7))
  end

  def test_a_short_success_frame_met_by_read_transient_is_refused
    reader = framed(
      {OpenRsyncCrystalCore::IOTag::Success, "bad".to_slice},
    )

    assert_raises(OpenRsyncCrystalCore::ProtocolError) { reader.read_transient(1) }
  end

  def test_transient_bytes_are_still_answered_when_the_frame_is_data
    reader = framed(
      {OpenRsyncCrystalCore::IOTag::Data, "payload".to_slice},
    )

    view = reader.read_transient(7)
    assert_equal "payload", String.new(view.try(&.dup) || Bytes.empty)
  end

  def test_a_data_read_after_a_stashed_frame_is_not_lost
    reader = framed(
      {OpenRsyncCrystalCore::IOTag::Warning, "careful".to_slice},
      {OpenRsyncCrystalCore::IOTag::Data, "hello".to_slice},
    )

    assert_nil reader.read_transient(5)
    assert_equal 1, reader.peer_messages.size
    assert_equal "hello", String.new(reader.read_bytes(5))
  end

  def test_read_transient_on_an_unframed_wire_answers_nil_and_reads_nothing
    io = IO::Memory.new
    io.write("hello".to_slice)
    io.rewind
    reader = OpenRsyncCrystalCore::Wire.new(io)

    assert_nil reader.read_transient(5)
    assert reader.peer_messages.empty?
    assert reader.confirmed.empty?
    assert_equal "hello", String.new(reader.read_bytes(5))
  end

  def test_read_transient_through_the_reader_fiber_stashes_a_non_data_frame
    reader_io, writer_io = IO.pipe
    wire = OpenRsyncCrystalCore::Wire.new(reader_io, multiplexed: true)
    wire.start_reader

    spawn do
      OpenRsyncCrystalCore::Mplex.write(writer_io, OpenRsyncCrystalCore::IOTag::Info, "queued".to_slice)
      OpenRsyncCrystalCore::Mplex.write(writer_io, OpenRsyncCrystalCore::IOTag::Data, "payload".to_slice)
      writer_io.close
    end

    assert_nil wire.read_transient(7)
    assert_equal 1, wire.peer_messages.size
    assert_equal "queued", String.new(wire.peer_messages[0].payload)
    assert_equal "payload", String.new(wire.read_bytes(7))
  ensure
    writer_io.try(&.close)
    reader_io.try(&.close)
  end
end
