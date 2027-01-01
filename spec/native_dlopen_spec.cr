require "./spec_helper"

# Review finding CP-4: peer input must not drive a `dlopen` of native code.
#
# The default build never loads a native codec library. The xxhash digests run
# through the pure-Crystal `XXHash` states, and the `lz4` method is left out of
# the offered methods, so a peer's name list cannot make this side load
# `libxxhash.so.0` or `liblz4.so.1` and run attacker-chosen bytes through
# native code. Native acceleration is opt-in: a build compiled with
# `-Dallow_native_dlopen` keeps the old probing, which the specs here assert
# nothing about (the opt-in build is exercised by CI on a host with both
# libraries, running `libxxhash_spec.cr` and `compress_spec.cr`).
#
# `-Dwith_flint` is the pure-Crystal lz4 build and is unaffected: Flint needs
# no shared library, so `Lz4.available?` stays true there.
class NativeDlopenDefaultTest < Minitest::Test
  {% unless flag?(:allow_native_dlopen) %}
    # Nothing is probed: the digests answer the library's questions with
    # "not here" without loading anything, lz4 included unless the build asked
    # for the pure-Crystal Flint backend.
    def test_the_default_build_probes_no_native_codec_library
      refute OpenRsyncCrystalCore::LibXxhash.available?,
        "libxxhash must not be probed without -Dallow_native_dlopen"
      {% unless flag?(:with_flint) %}
      refute OpenRsyncCrystalCore::Lz4.available?,
        "liblz4 must not be probed without -Dallow_native_dlopen"
      {% end %}
    end

    # The digest streams a transfer runs are the pure-Crystal states, so no
    # peer-supplied byte is ever hashed in native code.
    def test_digest_streams_are_pure_crystal_by_default
      refute OpenRsyncCrystalCore::LibXxhash.xxh64_stream(0_u64)
        .is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH64)
      refute OpenRsyncCrystalCore::LibXxhash.xxh3_stream(0_u64, 64)
        .is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH3)
      refute OpenRsyncCrystalCore::LibXxhash.xxh3_stream(0_u64, 128)
        .is_a?(OpenRsyncCrystalCore::LibXxhash::NativeXXH3)
    end

    {% unless flag?(:with_flint) %}
    # The repro, on the client side: a session that wants compression and named
    # no method (`--rsync-path` mode) meets a hostile far end whose menu omits
    # zstd and leads with lz4. Before the fix the session settled on `Lz4` and
    # loaded liblz4 to decompress the peer's bytes; it settles on `zlib`, and
    # the menu this side writes back carries no lz4 either.
    def test_a_client_over_a_hostile_peer_menu_never_settles_on_native_lz4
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
      wire.write_vstring("lz4 zlib")
      wire.write_int(0x0102_0304)
      peer.rewind

      output = IO::Memory.new
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)),
        local_version: 30, wants_compression: true)
      OpenRsyncCrystalCore::Handshake.client(session)

      assert_equal OpenRsyncCrystalCore::Compression::Zlib, session.compression
      refute OpenRsyncCrystalCore::Lz4.available?,
        "settling the compression must not have loaded liblz4"

      # What this side wrote: the version, its checksum menu and its offered
      # compression menu. The peer is told lz4 is not on offer.
      output.rewind
      reader = OpenRsyncCrystalCore::Wire.new(output)
      assert_equal 30, reader.read_int
      assert_equal OpenRsyncCrystalCore::Handshake::CHECKSUM_MENU,
        String.new(reader.read_vstring)
      menu = String.new(reader.read_vstring)
      refute menu.split.includes?("lz4"), "offered menu is #{menu.inspect}"
    end

    # The same question from the server role, over the same shared
    # `pick_compression`/`offered_menu`: a client whose menu leads with lz4 is
    # answered with zlib, and the server's own menu carries no lz4.
    def test_a_server_over_a_hostile_peer_menu_never_settles_on_native_lz4
      peer = IO::Memory.new
      wire = OpenRsyncCrystalCore::Wire.new(peer)
      wire.write_int(32)
      wire.write_vstring("xxh128")
      wire.write_vstring("lz4 zlib")
      peer.rewind

      output = IO::Memory.new
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)),
        local_version: 30, wants_compression: true)
      OpenRsyncCrystalCore::Handshake.server(session, 1, ".ifxLCv")

      assert_equal OpenRsyncCrystalCore::Compression::Zlib, session.compression
      refute OpenRsyncCrystalCore::Lz4.available?,
        "settling the compression must not have loaded liblz4"

      output.rewind
      reader = OpenRsyncCrystalCore::Wire.new(output)
      assert_equal 30, reader.read_int
      _flags = reader.read_varint
      assert_equal OpenRsyncCrystalCore::Handshake::CHECKSUM_MENU,
        String.new(reader.read_vstring)
      menu = String.new(reader.read_vstring)
      refute menu.split.includes?("lz4"), "offered menu is #{menu.inspect}"
    end

    # A named `lz4` choice is refused rather than loaded: the method needs the
    # library, and the default build never looks for it.
    def test_a_named_lz4_choice_is_refused_without_the_opt_in
      error = assert_raises(OpenRsyncCrystalCore::Error) do
        OpenRsyncCrystalCore::ServerArgv.parse(
          "--server -r --compress-choice=lz4 . dest/".split(' '))
      end
      assert_includes error.message.to_s, "liblz4"
    end
    {% end %}
  {% end %}
end
