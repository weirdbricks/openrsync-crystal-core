require "./spec_helper"
require "file_utils"

# Review finding CP-4: peer input must not drive a `dlopen` of native code.
#
# The default build never loads a native codec library. The xxhash digests run
# through the pure-Crystal `XXHash` states, so a peer's name list cannot make
# this side load `libxxhash.so.0` and run attacker-chosen bytes through native
# code. Native acceleration is opt-in: a build compiled with
# `-Dallow_native_dlopen` keeps the old probing, which the specs here assert
# nothing about (the opt-in build is exercised by CI on a host with the
# library, running `libxxhash_spec.cr`, `compress_spec.cr` and this file).
#
# The `lz4` method runs through the pure-Crystal Flint shard in every build:
# no shared library is loaded, so `Lz4.available?` is always true.
class NativeDlopenDefaultTest < Minitest::Test
  {% unless flag?(:allow_native_dlopen) %}
    # Nothing is probed: the digests answer the library's questions with
    # "not here" without loading anything, and lz4 is always the pure-Crystal
    # Flint backend.
    def test_the_default_build_probes_no_native_codec_library
      refute OpenRsyncCrystalCore::LibXxhash.available?,
        "libxxhash must not be probed without -Dallow_native_dlopen"
      assert OpenRsyncCrystalCore::Lz4.available?,
        "the lz4 method uses the pure-Crystal Flint backend"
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

    # The repro, on the client side: a session that wants compression and named
    # no method (`--rsync-path` mode) meets a hostile far end whose menu omits
    # zstd and leads with lz4. Before the fix the session settled on `Lz4` and
    # loaded liblz4 to decompress the peer's bytes; it now settles on `Lz4`
    # through the pure-Crystal Flint backend, and the menu this side writes
    # back still offers lz4.
    def test_a_client_over_a_hostile_peer_menu_settles_on_pure_crystal_lz4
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

      assert_equal OpenRsyncCrystalCore::Compression::Lz4, session.compression
      assert OpenRsyncCrystalCore::Lz4.available?,
        "settling the compression uses the pure-Crystal Flint backend"

      # What this side wrote: the version, its checksum menu and its offered
      # compression menu. The peer is told lz4 is on offer.
      output.rewind
      reader = OpenRsyncCrystalCore::Wire.new(output)
      assert_equal 30, reader.read_int
      assert_equal OpenRsyncCrystalCore::Handshake::CHECKSUM_MENU,
        String.new(reader.read_vstring)
      menu = String.new(reader.read_vstring)
      assert menu.split.includes?("lz4"), "offered menu is #{menu.inspect}"
    end

    # The same question from the server role, over the same shared
    # `pick_compression`/`offered_menu`: a client whose menu leads with lz4 is
    # answered with lz4 through Flint, and the server's own menu offers lz4.
    def test_a_server_over_a_hostile_peer_menu_settles_on_pure_crystal_lz4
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

      assert_equal OpenRsyncCrystalCore::Compression::Lz4, session.compression
      assert OpenRsyncCrystalCore::Lz4.available?,
        "settling the compression uses the pure-Crystal Flint backend"

      output.rewind
      reader = OpenRsyncCrystalCore::Wire.new(output)
      assert_equal 30, reader.read_int
      _flags = reader.read_varint
      assert_equal OpenRsyncCrystalCore::Handshake::CHECKSUM_MENU,
        String.new(reader.read_vstring)
      menu = String.new(reader.read_vstring)
      assert menu.split.includes?("lz4"), "offered menu is #{menu.inspect}"
    end

    # A named `lz4` choice is writable without any native library: the method
    # uses the pure-Crystal Flint backend.
    def test_a_named_lz4_choice_needs_no_native_library
      invocation = OpenRsyncCrystalCore::ServerArgv.parse(
        "--server -r --compress-choice=lz4 . dest/".split(' '))

      assert_equal OpenRsyncCrystalCore::Compression::Lz4, invocation.compression
      assert OpenRsyncCrystalCore::Lz4.available?
    end
  {% end %}
end

# Review finding DP-3: the opt-in native probe loads its library from
# absolute trusted system paths only, so a library planted in a directory on
# the process's library search path (`LD_LIBRARY_PATH`, `ld.so.cache`, the
# default dirs) is never loaded, and the attested, digest-pinned binaries do
# not execute whatever the host provides at runtime. The candidate list is
# unit-tested on every build — it is what `dlopen` is handed, environment or
# no environment.
class NativeLibraryPathTest < Minitest::Test
  def test_the_candidate_paths_are_absolute_and_versioned
    OpenRsyncCrystalCore::NativeLibrary.candidate_paths("libxxhash.so.0").each do |path|
      assert path.starts_with?('/'), "candidate #{path.inspect} is not absolute"
      assert_equal "libxxhash.so.0", File.basename(path)
      trusted = OpenRsyncCrystalCore::NativeLibrary::TRUSTED_LIBRARY_DIRS.any? do |dir|
        path.starts_with?("#{dir}/")
      end
      assert trusted, "candidate #{path.inspect} is outside the trusted dirs"
    end
  end

  # The unversioned soname widens the planting surface, so it is not a
  # candidate at all: asking for one is refused rather than quietly narrowed.
  def test_an_unversioned_soname_is_refused_rather_than_offered
    assert_raises(ArgumentError) do
      OpenRsyncCrystalCore::NativeLibrary.candidate_paths("libxxhash.so")
    end
  end

  def test_the_soname_the_probe_asks_for_carries_a_version
    assert_match(/\.[0-9]+\z/, OpenRsyncCrystalCore::LibXxhash::SONAME)
  end
end

# The opt-in probe, exercised as a child process: `LD_LIBRARY_PATH` is read at
# process start, so the planting test cannot run inside the spec process.
# The probe is built here with `-Dallow_native_dlopen` — the same flag CI's
# opt-in job compiles the suite with — and reports the absolute path it
# resolved, or ABSENT.
class NativeDlopenOptInTest < Minitest::Test
  {% if flag?(:allow_native_dlopen) %}
    @@probe : String?

    private def probe_binary : String
      @@probe ||= begin
        root = File.join(Dir.tempdir, "openrsync-dp3-probe-#{Random::Secure.hex(6)}")
        Dir.mkdir_p(root)
        binary = File.join(root, "probe")
        source = File.expand_path("support/native_dlopen_probe.cr", __DIR__)
        output = IO::Memory.new
        status = Process.run("crystal",
          ["build", "--no-debug", "-Dallow_native_dlopen", source, "-o", binary],
          output: output, error: output, chdir: File.expand_path("..", __DIR__))
        raise "could not build #{source}:\n#{output}" unless status.success?

        at_exit { FileUtils.rm_rf(root) }
        binary
      end
    end

    private def run_probe(search_path : String?) : String
      env = ENV.to_h
      env.delete("LD_LIBRARY_PATH")
      env["LD_LIBRARY_PATH"] = search_path unless search_path.nil?
      output = IO::Memory.new
      status = Process.run(probe_binary, output: output, error: output, env: env)
      raise "the probe exited #{status.exit_code}:\n#{output}" unless status.success?

      output.to_s.strip
    end

    # The loader works through the absolute system paths on this host, and
    # what it resolves is one of them; a host without the library says ABSENT
    # and the planting test still runs.
    def test_the_probe_resolves_the_library_from_an_absolute_trusted_path
      resolved = run_probe(nil)
      skip "libxxhash is not installed on this host" if resolved == "ABSENT"

      assert resolved.starts_with?('/'), "resolved #{resolved.inspect} is not absolute"
      trusted = OpenRsyncCrystalCore::NativeLibrary::TRUSTED_LIBRARY_DIRS.any? do |dir|
        resolved.starts_with?("#{dir}/")
      end
      assert trusted, "resolved #{resolved.inspect} is outside the trusted dirs"
    end

    # A library planted in a writable directory on `LD_LIBRARY_PATH` is not
    # loaded. With the library present on this host the plant is a copy of
    # it, so a loader that searched the path would resolve the plant and
    # report a path under the temp directory; with the library absent, a
    # plant that would load anywhere is not picked up either.
    def test_a_library_planted_on_ld_library_path_is_not_loaded
      baseline = run_probe(nil)
      plant = File.join(Dir.tempdir, "openrsync-dp3-plant-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(plant)
      at_exit { FileUtils.rm_rf(plant) }

      planted = File.join(plant, "libxxhash.so.0")
      if baseline == "ABSENT"
        File.write(planted, "not a library")
        assert_equal "ABSENT", run_probe(plant)
      else
        File.write(planted, File.read(baseline))
        assert_equal baseline, run_probe(plant),
          "the plant on LD_LIBRARY_PATH was loaded instead of the system library"
      end
    end
  {% end %}
end
