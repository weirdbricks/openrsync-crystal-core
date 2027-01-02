require "./spec_helper"
require "file_utils"

# The compile-time `-Dno_zlib` build: no zlib binding is required and the
# deflate methods are absent from the menu. These tests run only in that
# build (`crystal run -Dno_zlib spec/no_zlib_spec.cr`); the default suite has
# no tests in this file.
{% if flag?(:no_zlib) %}
  class NoZlibBuildTest < Minitest::Test
    def test_the_offered_menu_drops_both_deflate_methods
      assert_equal "zstd lz4", OpenRsyncCrystalCore::Handshake::COMPRESSION_MENU
    end

    def test_a_session_refuses_a_named_or_settled_deflate_method
      assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        OpenRsyncCrystalCore::Session.new(
          OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 30,
          compression_choice: OpenRsyncCrystalCore::Compression::Zlib)
      end

      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 30)
      assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        session.compression = OpenRsyncCrystalCore::Compression::Zlibx
      end
      assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        session.settle_compression(OpenRsyncCrystalCore::Compression::Zlib)
      end

      session.settle_compression(OpenRsyncCrystalCore::Compression::Zstd)
      assert session.compress?
      assert_equal OpenRsyncCrystalCore::Compression::Zstd, session.compression
    end

    def test_the_name_lists_never_settle_on_a_deflate_method
      flags = OpenRsyncCrystalCore::CompatFlags::VARINT_FLIST_FLAGS |
              OpenRsyncCrystalCore::CompatFlags::SYMLINK_TIMES |
              OpenRsyncCrystalCore::CompatFlags::SYMLINK_ICONV |
              OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST |
              OpenRsyncCrystalCore::CompatFlags::AVOID_XATTR_OPTIM |
              OpenRsyncCrystalCore::CompatFlags::CHKSUM_SEED_FIX

      peer = IO::Memory.new
      wire = OpenRsyncCrystalCore::Wire.new(peer)
      wire.write_int(32)
      wire.write_varint(flags.to_i32)
      wire.write_vstring("xxh128")
      wire.write_vstring("zlib zlibx")
      wire.write_int(0x0102_0304)
      peer.rewind

      output = IO::Memory.new
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)),
        local_version: 30, wants_compression: true)
      assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        OpenRsyncCrystalCore::Handshake.client(session)
      end

      peer = IO::Memory.new
      wire = OpenRsyncCrystalCore::Wire.new(peer)
      wire.write_int(32)
      wire.write_varint(flags.to_i32)
      wire.write_vstring("xxh128")
      wire.write_vstring("zlib zstd")
      wire.write_int(0x0102_0304)
      peer.rewind

      output = IO::Memory.new
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)),
        local_version: 30, wants_compression: true)
      OpenRsyncCrystalCore::Handshake.client(session)
      assert_equal OpenRsyncCrystalCore::Compression::Zstd, session.compression

      output.rewind
      reader = OpenRsyncCrystalCore::Wire.new(output)
      assert_equal 30, reader.read_int
      assert_equal OpenRsyncCrystalCore::Handshake::CHECKSUM_MENU,
        String.new(reader.read_vstring)
      assert_equal "zstd lz4", String.new(reader.read_vstring)
    end

    def test_server_argv_refuses_the_deflate_spellings
      %w[zlib zlibx].each do |choice|
        assert_raises(OpenRsyncCrystalCore::ProtocolError) do
          OpenRsyncCrystalCore::ServerArgv.parse(
            "--server -r --compress-choice=#{choice} . dest/".split(' '))
        end
      end

      %w[--old-compress --new-compress -z -zz].each do |flag|
        assert_raises(OpenRsyncCrystalCore::ProtocolError) do
          OpenRsyncCrystalCore::ServerArgv.parse(
            "--server -r #{flag} . dest/".split(' '))
        end
      end

      zstd = OpenRsyncCrystalCore::ServerArgv.parse(
        "--server -r --compress-choice=zstd . dest/".split(' '))
      assert_equal OpenRsyncCrystalCore::Compression::Zstd, zstd.compression

      lz4 = OpenRsyncCrystalCore::ServerArgv.parse(
        "--server -r --compress-choice=lz4 . dest/".split(' '))
      assert_equal OpenRsyncCrystalCore::Compression::Lz4, lz4.compression
    end

    def test_server_args_refuses_an_explicit_deflate_choice
      options = OpenRsyncCrystalCore::Options.new(
        compress_choice: OpenRsyncCrystalCore::Compression::Zlib)
      assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: "dest/")
      end
    end

    def test_lz4_still_round_trips_without_zlib
      io = IO::Memory.new
      writer = OpenRsyncCrystalCore::Lz4TokenWriter.new(
        OpenRsyncCrystalCore::Wire.new(io))
      writer.literal("hello ".to_slice)
      writer.token(0)
      writer.end_file
      writer.close

      io.rewind
      reader = OpenRsyncCrystalCore::TokenReader.new(
        OpenRsyncCrystalCore::Wire.new(io),
        OpenRsyncCrystalCore::TokenReader::Encoding::Lz4)
      first = reader.read
      assert first.literal?
      assert_equal "hello ", String.new(first.bytes)
      second = reader.read
      assert second.block?
      assert_equal 0, second.index
      assert reader.read.end?
      reader.close
    end

    def test_batch_recording_refuses_compression_and_replays_no_compressed_record
      root = File.join(Dir.tempdir, "openrsync-nozlib-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      begin
        assert_raises(OpenRsyncCrystalCore::Error) do
          OpenRsyncCrystalCore::Options.new(
            write_batch: File.join(root, "batch"),
            compress: true).refuse_batch_conflicts!
        end
        assert_raises(OpenRsyncCrystalCore::Error) do
          OpenRsyncCrystalCore::Options.new(
            write_batch: File.join(root, "batch"),
            compress_choice: OpenRsyncCrystalCore::Compression::Zstd).refuse_batch_conflicts!
        end

        path = File.join(root, "compressed-batch")
        File.open(path, "wb") do |file|
          wire = OpenRsyncCrystalCore::Wire.new(file)
          wire.write_int(OpenRsyncCrystalCore::Batch.bit(
            OpenRsyncCrystalCore::Batch::StreamFlag::Compress))
          wire.write_int(30)
          wire.write_varint(0)
          wire.write_int(0)
        end
        assert_raises(OpenRsyncCrystalCore::Error) do
          OpenRsyncCrystalCore::Batch.replay(
            path, OpenRsyncCrystalCore::Options.new, File.join(root, "dest"))
        end

        plain_path = File.join(root, "plain-batch")
        plain = OpenRsyncCrystalCore::Options.new(write_batch: plain_path)
        session = OpenRsyncCrystalCore::Session.new(
          OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 30)
        writer = OpenRsyncCrystalCore::Batch::Writer.for(plain, session, sender: true)
        refute_nil writer
        writer.not_nil!.close(nil, nil)
      ensure
        FileUtils.rm_rf(root)
      end
    end
  end
{% end %}
