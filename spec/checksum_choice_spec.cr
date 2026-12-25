require "./spec_helper"

# The negotiated checksum: the xxhash digests themselves, the lengths that
# follow from them, and the option that names one on either command line.
#
# The vectors below are the reference xxHash values for this port's own pattern
# (<c>byte i is (i * 37 + 11) &amp; 0xff</c>), taken from the library rsync
# itself links rather than from this port, so a mistake in the port cannot pin
# itself. The lengths are the wire contract: `xxh64` and `xxh3` are eight bytes
# and everything else is sixteen, and a field sized from the wrong one shifts
# every field after it.
class ChecksumChoiceTest < Minitest::Test
  # The seed the reference vectors were taken with.
  SEED = 0x9747B28C_u64

  # A seed that fits a positive `int`, which is the shape rsync's own
  # handshake seed has, for the checks that go through `Checksum` rather than
  # the digest classes.
  INT_SEED = 0x1234_5678_i32

  # length, xxh64, xxh3 and xxh128 (low then high), all with SEED.
  SEEDED = <<-TABLE
       0 495a197c8d074e3d 7986f543d945cf37 6b22c592bd4d48e82bfdc2b430c0d4d5
       1 87e408a2ee4bf817 9361fb5e32cd24ab 9361fb5e32cd24abbabe6549a1b9784b
       2 ba102c0e9263c4be d977bf4acc7143ea d977bf4acc7143ea518fbd0e613b8217
       3 728ce9b40011126c 90819cf87967c51d 90819cf87967c51d034144db7898998f
       4 44bf3dfdcb004e01 7bd77737781a5876 6c67f52471e18c3f01c6a2740d725d49
       5 32321ca2f285e32a e5901ae9b7419722 4b39dd37fc15896247750750b7e77fee
       8 21d5302c93738808 157caeac5f58216f 147bbed9b31fcc9653426428a1b19b32
       9 d38c714e77c73765 aa60b01ffb3d2673 ca78e3fa436036d2fb21fb8b2b076ec6
      15 5ee590e010fa7adb 36786cd3fd432355 f70d7d1b1c549ae1ab42f38ee0e5cc40
      16 5ab49118bbad8d4c 582f47964079db80 8be6e3f0effd358cbcdc8a436be11039
      17 6213c706938f062b 82f358019398fcd6 0996d0916f400b08085192b5ba90c3e9
      31 259c0ea48b23f51b 964655f292262b7e deccbc6b7a1c21b8ac60d588e3b31953
      32 90d07e993e7d5089 6de9f410f5747d5f 9545af9e9f4861c623529af5a856420f
      33 a29c58bc0b82fffd f76e1020b7806b2f d49e5b7e59a2a70ba02f5f0683f68f35
      63 f8186f209c8f0411 4529dc18753bcba8 2186469e0451740251988b62fd51367e
      64 b09586362955ba0e d9768ee4d9f3864c bb29d02f75e7c43b4ff5600b59354d26
      65 381d79679e7e7c8a d3d341029ad1e3e1 6e719e94a0a211596c74b31fd62e2532
      96 f0b1518675a7e30f 3d55c8f79e25f8f4 f4cc1d0764f22e871176ed5a18a257fe
     127 5c2ea02de027b63d 1de74db7fdf0307b 2e50dfcbb1cead789da54d8faa74597c
     128 c8de72137d083bc9 b73b584d2d7a5844 245518761fce03e36f3cea907cd87cca
     129 09344adf55a22aa6 3cdeed358e62ffa0 fe70d14bfdf7add225423d0ea838a1bd
     160 4e2ae59991a2b9c7 7c0527a5b328c1d6 022397c25c621f9ca2558ce4fef20a4a
     222 e2e86d8cad580de8 da53a9206233b4e8 9b7ebb0b351536d1e1497361d535febd
     239 23f4625a1e059895 d91fa01e6a2900ab e3ea84b1a77ff5607f7267fdfa2f4891
     240 109d478e76f546c1 0220b1373c891b9f e37c0d87ed128c8356a1202bfdd2d9b5
     241 411f01a6893e5a51 225017415a380cc7 225017415a380cc7d405a3db179c7c28
     256 8dc64df1706399d7 edfea6fcba754f1d edfea6fcba754f1df93d3ac49c136b9a
     300 6a9d2e5384b3c56d 1afa25cbf92a63f3 1afa25cbf92a63f3db4331fbf9846efd
     511 f228be359090b343 2ed40b4db974d741 2ed40b4db974d741b8139684736cbcd6
    1023 74779486403fdc6e 397b3f571ede216e 397b3f571ede216e17e85a424385299f
    1024 528050e76b4d5b71 ab28ad258b329fc1 ab28ad258b329fc1f8a14a99e9743722
    4096 b1a64f6265ab1a10 03cec274439bfade 03cec274439bfadeb1ca7cfa1caee29b
    TABLE

  # length, xxh3 and xxh128 (low then high), unseeded: the form a transferred
  # file's digest takes, since rsync's `sum_init()` passes these digests a zero.
  UNSEEDED = <<-TABLE
       0 2d06800538d394c2 6001c324468d497f99aa06d3014798d8
       1 4a4139caf4136257 4a4139caf4136257885f487031a56968
       2 571a2ebb238829bb 571a2ebb238829bb6949c57b72d09b06
       3 505118c313121c0e 505118c313121c0ed2f76a3b5388f28b
       4 3f6889ef166b4ad1 ad17cf6483bb4f31b89f1314ee265fbd
       5 8b9a336a5cca24f5 d3d5f34ad2b0f7287c206d6d38ca1eb8
       8 93f1200f9be82671 2f685e863b34edb1acabfc73a36cbcfb
       9 05b2fd4d97edcdae 4d47bbb9821d4d08428f8225bc32ed20
      15 c01ae71cb4542755 ef77bbb8b791acae3b858e31801887b1
      16 2e4359e2a04a5e32 af8b52bc8abd84af465d964535f22d7a
      17 f60c53684bbc489d 261ec05370486e62e0b749d9e42a6e14
      31 a2ee08c196bd0790 efcf769250ead5eba48ddde1988ba3af
      32 664864df0876efc6 3744a5456b09b5e99c925523a19f3639
      33 aa998d6131d956aa 0b29275e96e57a7fc2a0ecece9e84330
      63 450f06b1f364ef74 4b6981a8dc2a2e404d82d8675e292d3e
      64 8e7464ffdf82c775 da39cd24c80e650aed537e7017e31eff
      65 8e3ac0373892cc0a 7104c285fbec785b5c522e1ae7a1213a
      96 dd8813a25295a5d5 f738dbf9d827a4935fd323872e47fae5
     127 8b855ef51727776b 29733dd613bc5ceb8901d2fa6252bab8
     128 5c6ab7b5b2360539 fc7e5a4d38ed3773b0adb160b0d7e62e
     129 45fabbd183de7649 fd5fb995ce889f09ca19d202aba3e00a
     160 46209d72c7d8e02f 4650f4e318f262bd54c031747340b13b
     222 20bbb17158c2208a 247acae6cb349b9fe90e532bdda9a672
     239 a1e83bcb725e5fbd 6c1a6638922d46052a38d33d38e50957
     240 c0796428068cd12e e3382cc94800396560776a21568c1469
     241 859dc8ab6dd85c7c 859dc8ab6dd85c7c8fe4da37d29ec7b9
     256 2998c04a18028d12 2998c04a18028d12fd0449abda861768
     300 7cd908f5507d97b3 7cd908f5507d97b32e54aecc77ad4b30
     511 1597d5f6d366c99b 1597d5f6d366c99b85c2717a465b4dca
    1023 f35d4c7d308f7a40 f35d4c7d308f7a403b5e9e39b9d449be
    1024 7df7f049c0c1ad73 7df7f049c0c1ad7302e7aa1347147456
    4096 95e9755b36d83075 95e9755b36d8307502f5e20636c84421
    TABLE

  # The lengths cover every path XXH3 has: 1-3, 4-8 and 9-16 bytes, then 17-128,
  # 129-240, and the accumulator loop above 240 with its blocks and stripes.
  def test_xxh64_matches_the_reference_vectors
    SEEDED.each_line do |line|
      size, expected = line.split
      assert_equal expected, hex64(OpenRsyncCrystalCore::XXHash::XXH64.digest(pattern(size.to_i), SEED)),
        "xxh64, #{size} bytes"
    end
  end

  def test_xxh3_matches_the_reference_vectors
    SEEDED.each_line do |line|
      size, _, expected = line.split
      assert_equal expected, hex64(OpenRsyncCrystalCore::XXHash::XXH3.digest64(pattern(size.to_i), SEED)),
        "xxh3, #{size} bytes"
    end
  end

  def test_xxh128_matches_the_reference_vectors
    SEEDED.each_line do |line|
      size, _, _, expected = line.split
      assert_equal expected, hex128(OpenRsyncCrystalCore::XXHash::XXH3.digest128(pattern(size.to_i), SEED)),
        "xxh128, #{size} bytes"
    end
  end

  def test_the_seedless_xxh3_forms_match_the_reference_vectors
    UNSEEDED.each_line do |line|
      size, expected64, expected128 = line.split
      data = pattern(size.to_i)
      assert_equal expected64, hex64(OpenRsyncCrystalCore::XXHash::XXH3.digest64(data)),
        "xxh3, #{size} bytes, unseeded"
      assert_equal expected128, hex128(OpenRsyncCrystalCore::XXHash::XXH3.digest128(data)),
        "xxh128, #{size} bytes, unseeded"
    end
  end

  # The streaming state is what a transfer uses, and it has to agree with the
  # one-shot form however the input is cut up: the internal buffer, the stripe
  # boundary and the last stripe all move with the chunk sizes.
  def test_streaming_agrees_with_one_shot_at_every_chunk_size
    data = pattern(5000)
    [1, 2, 3, 7, 32, 63, 64, 65, 127, 128, 129, 200, 240, 241, 255, 256, 257, 1024, 4999].each do |step|
      xxh64 = OpenRsyncCrystalCore::XXHash::XXH64.new(SEED)
      xxh3 = OpenRsyncCrystalCore::XXHash::XXH3.new(SEED)
      offset = 0
      while offset < data.size
        count = Math.min(step, data.size - offset)
        xxh64.update(data[offset, count])
        xxh3.update(data[offset, count])
        offset += count
      end
      assert_equal OpenRsyncCrystalCore::XXHash::XXH64.digest(data, SEED), xxh64.final,
        "xxh64 in #{step}-byte pieces"
      assert_equal OpenRsyncCrystalCore::XXHash::XXH3.digest64(data, SEED), xxh3.digest64,
        "xxh3 in #{step}-byte pieces"
      assert_equal OpenRsyncCrystalCore::XXHash::XXH3.digest128(data, SEED), xxh3.digest128,
        "xxh128 in #{step}-byte pieces"
    end
  end

  # The digest width is the wire contract, so it is pinned per name: a wrong
  # one moves the digest field of every file-list entry.
  def test_each_algorithm_has_the_length_the_wire_expects
    expected = {
      OpenRsyncCrystalCore::Checksum::Algorithm::MD4    => 16,
      OpenRsyncCrystalCore::Checksum::Algorithm::MD5    => 16,
      OpenRsyncCrystalCore::Checksum::Algorithm::XXH64  => 8,
      OpenRsyncCrystalCore::Checksum::Algorithm::XXH3   => 8,
      OpenRsyncCrystalCore::Checksum::Algorithm::XXH128 => 16,
    }
    expected.each do |algorithm, length|
      assert_equal length, algorithm.length, algorithm.name
      assert_equal length, OpenRsyncCrystalCore::Checksum.stream(algorithm).final.size,
        "#{algorithm.name} stream"
      assert_equal length, OpenRsyncCrystalCore::Checksum.file(pattern(64), INT_SEED, algorithm).size,
        "#{algorithm.name} one-shot"
    end
  end

  # The names are rsync's own, which is what travels in the lists and on the
  # command line; `xxhash` is the alias its parser accepts but its list never
  # writes.
  def test_the_names_are_rsyncs_own
    assert_equal "md4", OpenRsyncCrystalCore::Checksum::Algorithm::MD4.name
    assert_equal "md5", OpenRsyncCrystalCore::Checksum::Algorithm::MD5.name
    assert_equal "xxh64", OpenRsyncCrystalCore::Checksum::Algorithm::XXH64.name
    assert_equal "xxh3", OpenRsyncCrystalCore::Checksum::Algorithm::XXH3.name
    assert_equal "xxh128", OpenRsyncCrystalCore::Checksum::Algorithm::XXH128.name

    %w[md4 md5 xxh64 xxh3 xxh128].each do |name|
      assert OpenRsyncCrystalCore::Checksum::Algorithm.parse(name),
        "#{name} did not parse"
    end
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::XXH64,
      OpenRsyncCrystalCore::Checksum::Algorithm.parse("XXHASH")
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::XXH128,
      OpenRsyncCrystalCore::Checksum::Algorithm.parse("XXH128")
    assert_nil OpenRsyncCrystalCore::Checksum::Algorithm.parse("sha1")
    assert_nil OpenRsyncCrystalCore::Checksum::Algorithm.parse("auto")
    assert_nil OpenRsyncCrystalCore::Checksum::Algorithm.parse("")
  end

  # A protocol's own default, which is what a peer that never trades name lists
  # settles on.
  def test_the_protocol_default_is_md5_from_30_and_md4_below
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::MD4,
      OpenRsyncCrystalCore::Checksum::Algorithm.for(29)
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::MD5,
      OpenRsyncCrystalCore::Checksum::Algorithm.for(30)
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::MD5,
      OpenRsyncCrystalCore::Checksum::Algorithm.for(31)
  end

  # A block checksum of an xxhash digest is one *seeded hash* of the block: the
  # seed is the hash's own, not four bytes hashed in before or after the data,
  # which is what MD4 and MD5 do and what the two ends would disagree about.
  def test_an_xxhash_block_checksum_is_the_seeded_hash_of_the_block
    data = pattern(700)
    [OpenRsyncCrystalCore::Checksum::Algorithm::XXH64,
     OpenRsyncCrystalCore::Checksum::Algorithm::XXH3,
     OpenRsyncCrystalCore::Checksum::Algorithm::XXH128].each do |algorithm|
      seeded = OpenRsyncCrystalCore::Checksum.block(data, INT_SEED, algorithm, true)
      # `seed_first` says nothing to this family: the seed is in the hash, so
      # both orders have to give the same bytes.
      assert_equal seeded, OpenRsyncCrystalCore::Checksum.block(data, INT_SEED, algorithm, false),
        "#{algorithm.name} changed with the seed order"

      # The bytes are the hash of the block with the seed as its own.
      expected = case algorithm
                 when .xxh64? then wire_hex(OpenRsyncCrystalCore::XXHash::XXH64.digest(data, INT_SEED.to_u64))
                 when .xxh3?  then wire_hex(OpenRsyncCrystalCore::XXHash::XXH3.digest64(data, INT_SEED.to_u64))
                 else              wire_hex(OpenRsyncCrystalCore::XXHash::XXH3.digest128(data, INT_SEED.to_u64))
                 end
      assert_equal expected, seeded.hexstring, "#{algorithm.name} block sum"
      refute_equal OpenRsyncCrystalCore::Checksum.block(data, nil, algorithm, true), seeded,
        "#{algorithm.name} ignored the seed"
    end
  end

  # A negative seed sign-extends into the 64-bit hash seed, exactly as rsync's
  # `int`-to-`uint64` conversion does when it hands the library its own.
  def test_a_negative_seed_sign_extends
    data = pattern(200)
    # The same 64-bit seed, written both ways.
    negative = OpenRsyncCrystalCore::Checksum.block(data, -2, OpenRsyncCrystalCore::Checksum::Algorithm::XXH64)
    assert_equal wire_hex(OpenRsyncCrystalCore::XXHash::XXH64.digest(data, 0xfffffffffffffffe_u64)),
      negative.hexstring
    assert_equal 0_u64, OpenRsyncCrystalCore::Checksum.hash_seed(nil)
    assert_equal UInt64::MAX, OpenRsyncCrystalCore::Checksum.hash_seed(-1)
  end

  # A file list writes and reads the digest at the session's width, so a round
  # trip at each algorithm is what proves the field is sized from the algorithm
  # rather than from the constant.
  def test_a_file_list_carries_the_digest_at_the_negotiated_width
    [
      OpenRsyncCrystalCore::Checksum::Algorithm::XXH64,
      OpenRsyncCrystalCore::Checksum::Algorithm::XXH3,
      OpenRsyncCrystalCore::Checksum::Algorithm::XXH128,
    ].each do |algorithm|
      length = algorithm.length
      entry = OpenRsyncCrystalCore::FileEntry.new("file.bin",
        size: 700_i64, mtime: 1_700_000_000_u32, mode: 0o100644_u32,
        digest: OpenRsyncCrystalCore::Checksum.file(pattern(700), nil, algorithm))
      options = OpenRsyncCrystalCore::FileList::Options.new(protocol: 30,
        checksum: true, checksum_length: length)
      list = OpenRsyncCrystalCore::FileList.new([entry])

      output = IO::Memory.new
      list.write(OpenRsyncCrystalCore::Wire.new(output), options)

      assert_equal length, entry.digest.size, algorithm.name
      read = OpenRsyncCrystalCore::FileList.read(
        OpenRsyncCrystalCore::Wire.new(IO::Memory.new(output.to_slice)), options)
      assert_equal 1, read.entries.size
      assert_equal entry.digest, read.entries.first.digest,
        "#{algorithm.name} digest did not survive the list"
    end
  end

  # An entry whose digest does not fit the session's width is refused rather
  # than written short: the field would shift everything after it.
  def test_a_digest_of_the_wrong_width_is_refused
    entry = OpenRsyncCrystalCore::FileEntry.new("file.bin", size: 1_i64,
      mode: 0o100644_u32, digest: pattern(8))
    options = OpenRsyncCrystalCore::FileList::Options.new(protocol: 30,
      checksum: true, checksum_length: 16)
    assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      OpenRsyncCrystalCore::FileList.digest_field(entry, options)
    end
    # The all-zero digest a directory carries below protocol 28 is not a real
    # digest, and is written at the session's width.
    zero = OpenRsyncCrystalCore::FileEntry.new("dir", mode: 0o040755_u32)
    assert_equal 8, OpenRsyncCrystalCore::FileList.digest_field(zero,
      OpenRsyncCrystalCore::FileList::Options.new(protocol: 27, checksum: true,
        checksum_length: 8)).size
  end

  # The session's digest is the settled one, its length follows it, and a named
  # choice is not negotiated.
  def test_a_session_reports_the_settled_algorithm
    session = session_for(31)
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::MD5, session.checksum_algorithm
    assert session.negotiates_checksum?

    session.settle_checksum(OpenRsyncCrystalCore::Checksum::Algorithm::XXH64)
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::XXH64, session.checksum_algorithm
    assert_equal 8, session.checksum_length
    # The xxhash family's file digest never carries the handshake's seed.
    session.seed = 0x1234_5678
    assert_nil session.checksum_seed
    # Its block checksums still do, as the hash's own seed.
    assert_equal 0x1234_5678, session.block_seed

    named = session_for(31, OpenRsyncCrystalCore::Checksum::Algorithm::XXH128)
    refute named.negotiates_checksum?
    assert_equal 16, named.checksum_length
  end

  # A peer that shares no name with this side describes a digest neither end can
  # compute the other's way, so the handshake stops rather than transferring
  # bytes that will fail every check.
  def test_a_peer_with_no_common_checksum_is_refused
    error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      negotiated_handshake("sha1 none")
    end
    assert_includes error.message.to_s, "share no checksum"
    assert_includes error.message.to_s, "sha1"
  end

  # The pick is the first name in *this* side's list that the peer also offered,
  # which is what makes two lists in rsync's table order converge on the
  # strongest mutual name.
  def test_the_strongest_shared_name_wins
    {"xxh128 xxh3 xxh64 md5 md4 sha1 none" => OpenRsyncCrystalCore::Checksum::Algorithm::XXH128,
     "xxh3 xxh64 md5 md4"                  => OpenRsyncCrystalCore::Checksum::Algorithm::XXH3,
     "xxh64 md5 md4"                       => OpenRsyncCrystalCore::Checksum::Algorithm::XXH64,
     "md5 md4"                             => OpenRsyncCrystalCore::Checksum::Algorithm::MD5,
     "md4"                                 => OpenRsyncCrystalCore::Checksum::Algorithm::MD4,
     "xxhash md4"                          => OpenRsyncCrystalCore::Checksum::Algorithm::XXH64,
    }.each do |menu, expected|
      session = negotiated_handshake(menu)
      assert_equal expected, session.checksum_algorithm, menu
      assert_equal expected.length, session.checksum_length, menu
    end
  end

  # A named digest skips the checksum list entirely, the way rsync's own
  # `--checksum-choice` does: both ends already know, and a list left unread
  # would be read as the seed.
  def test_a_named_digest_sends_no_list
    peer = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(peer)
    wire.write_int(31)
    wire.write_varint((OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST |
                       OpenRsyncCrystalCore::CompatFlags::VARINT_FLIST_FLAGS).to_i32)
    wire.write_int(0x4321)
    peer.rewind

    output = IO::Memory.new
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)), local_version: 31,
      checksum_choice: OpenRsyncCrystalCore::Checksum::Algorithm::XXH3)
    OpenRsyncCrystalCore::Handshake.client(session)

    # The version and nothing else: the peer wrote no list, so this side read
    # none, and the seed it read afterwards comes off the wire unread here.
    assert_equal 4, output.to_slice.size
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::XXH3, session.checksum_algorithm
    peer.close
  end

  # The remote command line: a named digest travels as two words, the way
  # rsync's own `server_options()` writes it, because both ends have to skip the
  # same name list. With nothing left to trade the `v` letter stays off, and the
  # peer skips its list for the same reason this side does.
  def test_the_argv_forwards_a_named_checksum_choice
    options = OpenRsyncCrystalCore::Options.new(recursive: true,
      checksum_choice: OpenRsyncCrystalCore::Checksum::Algorithm::XXH64)
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: "/dest",
      protocol: 31)
    index = argv.index("--checksum-choice") || -1
    refute_equal(-1, index, "no --checksum-choice on #{argv.inspect}")
    assert_equal "xxh64", argv[index + 1]
    capabilities = argv.find!(&.starts_with?("-e."))
    refute capabilities.includes?('v'), capabilities
  end

  # `--checksum-seed` travels as one word in either direction, and a run that
  # names none sends none.
  def test_the_argv_forwards_a_named_checksum_seed
    options = OpenRsyncCrystalCore::Options.new(recursive: true, checksum_seed: -1)
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: "/dest",
      protocol: 31)
    assert_includes argv, "--checksum-seed=-1"

    argv = OpenRsyncCrystalCore::ServerArgs.build(OpenRsyncCrystalCore::Options.new(recursive: true),
      :receiver, sources: ["/src/"], protocol: 31)
    assert argv.none?(&.starts_with?("--checksum-seed")), argv.inspect
  end

  # A named digest beside compression still asks for the lists, since the
  # compression one has to be traded.
  def test_the_argv_asks_for_the_lists_when_compressing
    options = OpenRsyncCrystalCore::Options.new(recursive: true, compress: true,
      checksum_choice: OpenRsyncCrystalCore::Checksum::Algorithm::XXH64)
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: "/dest",
      protocol: 31)
    capabilities = argv.find!(&.starts_with?("-e."))
    assert capabilities.includes?('v'), capabilities
  end

  # Without a name the client has a digest to agree on, so `v` still travels: it
  # is what makes the peer announce `CF_VARINT_FLIST_FLAGS` and trade the lists.
  def test_the_default_argv_still_asks_for_the_name_lists
    options = OpenRsyncCrystalCore::Options.new(recursive: true)
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender, sink: "/dest",
      protocol: 31)
    assert_nil argv.index("--checksum-choice")
    capabilities = argv.find!(&.starts_with?("-e."))
    assert capabilities.includes?('v'), capabilities
  end

  # The server role reads the name a client forwarded, in either spelling rsync
  # accepts, and refuses a name it has no digest for rather than falling back to
  # the protocol default.
  def test_the_server_argv_reads_the_checksum_choice
    invocation = OpenRsyncCrystalCore::ServerArgv.parse(
      %w[--server --sender -logDtpre.iLsfxCIvu . /src])
    assert_nil invocation.options.checksum_choice

    %w[xxh64 xxh3 xxh128 md4 md5].each do |name|
      worded = OpenRsyncCrystalCore::ServerArgv.parse(
        ["--server", "--sender", "-logDtpre.iLsfxCIvu", "--checksum-choice", name,
         ".", "/src"])
      assert_equal name, worded.options.checksum_choice.try(&.name), name

      attached = OpenRsyncCrystalCore::ServerArgv.parse(
        ["--server", "--sender", "-logDtpre.iLsfxCIvu", "--checksum-choice=#{name}",
         ".", "/src"])
      assert_equal name, attached.options.checksum_choice.try(&.name), name
    end

    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(
        %w[--server --sender -logDtpre.iLsfxCIvu --checksum-choice sha1 . /src])
    end
    assert_includes error.message.to_s, "sha1"

    # `auto` names no digest: the choice is cleared and the `v` name lists
    # pick one instead (issue 296).
    auto = OpenRsyncCrystalCore::ServerArgv.parse(
      %w[--server --sender -logDtpre.iLsfxCIvu --checksum-choice md5
        --checksum-choice auto . /src])
    assert_nil auto.options.checksum_choice
  end

  private def pattern(size : Int32) : Bytes
    Bytes.new(size) { |i| ((i * 37 + 11) & 0xff).to_u8 }
  end

  # A `{low, high}` digest pair as the hex the wire carries.
  private def hex128(value : Tuple(UInt64, UInt64)) : String
    hex64(value[0]) + hex64(value[1])
  end

  private def hex64(value : UInt64) : String
    value.to_s(16).rjust(16, '0')
  end

  # The bytes rsync puts on the wire for a digest, as hex: `SIVAL64` writes the
  # value little-endian, so a 64-bit digest travels reversed against the hex
  # the reference implementation prints, and a 128-bit one as its low half and
  # then its high half, each reversed.
  private def wire_hex(value : UInt64) : String
    bytes = Bytes.new(8)
    IO::ByteFormat::LittleEndian.encode(value, bytes)
    bytes.hexstring
  end

  private def wire_hex(value : Tuple(UInt64, UInt64)) : String
    wire_hex(value[0]) + wire_hex(value[1])
  end

  private def session_for(protocol : Int32,
                          choice : OpenRsyncCrystalCore::Checksum::Algorithm? = nil)
    OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(IO::Memory.new, IO::Memory.new)),
      local_version: protocol, checksum_choice: choice)
  end

  def test_the_name_parser_is_exact_apart_from_case
    assert_equal OpenRsyncCrystalCore::Checksum::Algorithm::MD4,
      OpenRsyncCrystalCore::Checksum::Algorithm.parse("Md4")
    assert_nil OpenRsyncCrystalCore::Checksum::Algorithm.parse(" md5")
    assert_nil OpenRsyncCrystalCore::Checksum::Algorithm.parse("md5 ")
    assert_nil OpenRsyncCrystalCore::Checksum::Algorithm.parse("xxh64x")
    assert_nil OpenRsyncCrystalCore::Checksum::Algorithm.parse("xxhash64")
  end

  def test_the_pure_wire_forms
    data = pattern(300)
    xxh64 = OpenRsyncCrystalCore::XXHash::XXH64.new(SEED)
    xxh64.update(data)
    assert_equal wire_hex(OpenRsyncCrystalCore::XXHash::XXH64.digest(data, SEED)),
      xxh64.final_bytes.hexstring

    xxh3 = OpenRsyncCrystalCore::XXHash::XXH3.new(SEED)
    xxh3.update(data)
    assert_equal wire_hex(OpenRsyncCrystalCore::XXHash::XXH3.digest64(data, SEED)),
      xxh3.digest64_bytes.hexstring
    assert_equal wire_hex(OpenRsyncCrystalCore::XXHash::XXH3.digest128(data, SEED)),
      xxh3.digest128_bytes.hexstring
  end

  def test_a_zero_seed_runs_the_default_secret
    assert_equal OpenRsyncCrystalCore::XXHash::SECRET,
      OpenRsyncCrystalCore::XXHash.custom_secret(0_u64)
    refute_equal OpenRsyncCrystalCore::XXHash::SECRET,
      OpenRsyncCrystalCore::XXHash.custom_secret(1_u64)
    assert_equal 192, OpenRsyncCrystalCore::XXHash.custom_secret(1_u64).size
  end

  # A client handshake against a scripted protocol-30 server that offers
  # `menu` as its checksum list, so the negotiation runs for real.
  private def negotiated_handshake(menu : String) : OpenRsyncCrystalCore::Session
    peer = IO::Memory.new
    wire = OpenRsyncCrystalCore::Wire.new(peer)
    wire.write_int(31)
    wire.write_varint((OpenRsyncCrystalCore::CompatFlags::SAFE_FLIST |
                       OpenRsyncCrystalCore::CompatFlags::VARINT_FLIST_FLAGS).to_i32)
    wire.write_vstring(menu)
    wire.write_int(0x1234_5678)
    peer.rewind

    output = IO::Memory.new
    session = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(SpecDuplex.new(peer, output)), local_version: 31)
    OpenRsyncCrystalCore::Handshake.client(session)
    peer.close
    session
  end
end
