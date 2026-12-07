require "./spec_helper"
require "file_utils"

# The redo phase only runs when a file arrives with the wrong bytes, which no
# honest peer ever sends, so the peer here is a fake one that answers the
# first request with corrupt data and the second with the file itself.
class RedoTest < Minitest::Test
  # A pair of one-way pipes wearing the face of one socket.
  class Duplex < IO
    def initialize(@reader : IO, @writer : IO)
    end

    def read(slice : Bytes) : Int32
      @reader.read(slice)
    end

    def write(slice : Bytes) : Nil
      @writer.write(slice)
    end

    def close : Nil
      @reader.close
      @writer.close
    end
  end

  # The sending half of protocol 27, cut down to one file and two attempts:
  # the first answer carries the wrong bytes, the second the file asked for.
  class FakeSender
    # The indexes the receiver asked for, in order.
    getter requests : Array(Int32)

    def initialize(@wire : OpenRsyncCrystalCore::Wire, @entry : OpenRsyncCrystalCore::FileEntry,
                   @options : OpenRsyncCrystalCore::FileList::Options, @seed : Int32,
                   @wrong : Bytes, @right : Bytes)
      @requests = [] of Int32
      @attempts = 0
    end

    def run : Nil
      raise "expected an empty rule list" unless @wire.read_int.zero?

      OpenRsyncCrystalCore::FileList.new([@entry]).write(@wire, @options)
      @wire.write_int(0)

      markers = 0
      while markers < 2
        index = @wire.read_int
        if index == -1
          markers += 1
          @wire.write_int(-1)
          next
        end

        @requests << index
        answer(index)
      end

      # The statistics stock rsync's sender reports before the transfer ends.
      3.times { @wire.write_long(0_i64) }
      raise "expected the end of the transfer" unless @wire.read_int == -1
    end

    private def answer(index : Int32) : Nil
      ack = OpenRsyncCrystalCore::BlkSet.from_ack(
        @wire.read_bytes(OpenRsyncCrystalCore::BlkSet::ACK_SIZE))
      raise "the receiver offered a basis it does not have" unless ack.blksz.zero?

      @attempts += 1
      data = @attempts == 1 ? @wrong : @right

      @wire.write_int(index)
      @wire.write_bytes(ack.ack_bytes)
      @wire.write_int(data.size)
      @wire.write_bytes(data)
      @wire.write_int(0)
      @wire.write_bytes(OpenRsyncCrystalCore::Checksum.file(@right, @seed))
    end
  end

  def test_a_file_that_fails_its_checksum_is_asked_for_again
    dest = File.join(Dir.tempdir, "openrsync-redo-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(dest)

    begin
      options = OpenRsyncCrystalCore::Options.new(
        recursive: true, preserve_times: true, preserve_perms: true,
        preserve_uids: false, preserve_gids: false, preserve_links: false)
      entry = OpenRsyncCrystalCore::FileEntry.new("hello.txt", size: 5_i64,
        mtime: 1_700_000_000_u32, mode: 0o100644_u32)
      seed = 0x1234_5678

      ours_in, peer_out = IO.pipe
      peer_in, ours_out = IO.pipe
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(Duplex.new(ours_in, ours_out)))
      session.negotiate(OpenRsyncCrystalCore::Session::PROTOCOL, seed)

      sender = FakeSender.new(OpenRsyncCrystalCore::Wire.new(Duplex.new(peer_in, peer_out)),
        entry, options.flist_options, seed, "badd!".to_slice, "hello".to_slice)

      done = Channel(Exception?).new(1)
      spawn do
        exception = nil
        begin
          sender.run
        rescue error
          exception = error
        end
        done.send(exception)
      end

      OpenRsyncCrystalCore::Receiver.new(session, options, dest).run
      if error = done.receive
        raise error
      end

      assert_equal "hello", File.read(File.join(dest, "hello.txt"))
      assert_equal [0, 0], sender.requests, "the file was not asked for twice"
    ensure
      FileUtils.rm_rf(dest)
    end
  end
end
