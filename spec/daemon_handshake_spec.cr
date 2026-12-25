require "./spec_helper"
require "socket"

# Hermetic specs for `Handshake.daemon_client`: a fake daemon on the other
# end of a socketpair speaks the measured stock 3.5.0 order, and each spec
# pins one branch of it (the `v` lists, a named checksum, bare and named
# compression, below protocol 30, and the `@ERROR:` refusals). The shapes
# here are the ones measured against stock's own daemon with a fake client;
# the interop spec drives the same code against the real daemon.
class DaemonHandshakeTest < Minitest::Test
  SEED = 0x6b_37_33_34

  # The flags a stock daemon answers for `e.iLsfxC` (no `v`, no `I`, no `u`).
  FLAGS_NO_V = 62_u32

  # The flags for `e.iLsfxCIvu` minus the two bits this session refuses
  # (`INC_RECURSE` unasked and `ID0_NAMES` live): a daemon session honours
  # the inplace-partial bit the `I` letter asks for, so 254 is what a daemon
  # client that asked for `i` but did not build for chunks would be told.
  FLAGS_STOCK = 254_u32

  def test_a_p30_daemon_exchanges_version_and_checksum_lists
    with_daemon(server_banner(32), p30_flags(FLAGS_STOCK | compat_v_clear)) do |daemon_io, session, words_seen|
      handshake(session, words: daemon_words_for(session))
      assert_equal 32, session.remote_version
      assert_equal 31, session.protocol
      assert_equal SEED, session.seed
      assert session.varint_flist_flags?
      assert_equal Checksum::Algorithm::XXH128, session.checksum_algorithm
      assert session.wire.multiplex_reads?
      assert session.wire.multiplex_writes?
      assert_includes words_seen.to_s, "--server"
      assert_includes words_seen.to_s, "testmod/file.txt"
    end
  end

  def test_a_p30_daemon_without_v_takes_a_version_byte_and_no_lists
    with_daemon(server_banner(32), p30_flags(FLAGS_NO_V)) do |daemon_io, session, _|
      handshake(session, words: daemon_words_for(session))
      assert_equal SEED, session.seed
      refute session.varint_flist_flags?
      assert_equal OpenRsyncCrystalCore::Compression::None, session.compression
    end
  end

  def test_a_p30_daemon_with_bare_compression_trades_both_lists
    with_daemon(server_banner(32), p30_flags_z) do |daemon_io, session, _|
      session = compressing_session(session)
      handshake(session, words: daemon_words_for(session))
      assert_equal SEED, session.seed
      assert session.compress?
    end
  end

  def test_a_named_checksum_skips_the_version_and_the_list
    with_daemon(server_banner(32), p30_flags_cc) do |daemon_io, session, _|
      named = OpenRsyncCrystalCore::Session.new(session.wire, local_version: 31,
        checksum_choice: Checksum::Algorithm::MD5)
      handshake(named, words: daemon_words_for(named))
      assert_equal SEED, named.seed
      assert_equal Checksum::Algorithm::MD5, named.checksum_algorithm
    end
  end

  def test_a_below_30_daemon_takes_line_words_and_answers_with_the_seed
    with_daemon(server_banner(32), p27_seed) do |daemon_io, session, words_seen|
      session = OpenRsyncCrystalCore::Session.new(session.wire, local_version: 27)
      handshake(session, words: daemon_words_for(session))
      assert_equal 27, session.protocol
      assert_equal SEED, session.seed
      assert session.wire.multiplex_reads?
      refute session.wire.multiplex_writes?
      assert_includes words_seen.to_s, "--server\n"
      refute_includes words_seen.to_s, "testmod/file.txt\x00"
    end
  end

  def test_an_unknown_module_is_a_protocol_error_with_the_daemons_text
    with_daemon(server_banner(32), error_answer("Unknown module 'nope'")) do |daemon_io, session, _|
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        handshake(session, module_name: "nope", words: daemon_words_for(session, module_name: "nope"))
      end
      assert_includes error.message.to_s, "Unknown module 'nope'"
      refute session.wire.multiplex_reads?
    end
  end

  def test_a_malformed_banner_is_refused
    with_daemon("hello neighbour\n", ->(_io : IO, _seen : IO::Memory) { }) do |daemon_io, session, _|
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        handshake(session, words: daemon_words_for(session))
      end
      assert_includes error.message.to_s, "malformed daemon banner"
    end
  end

  def test_a_malformed_answer_is_refused
    with_daemon(server_banner(32), ->(io : IO, _seen : IO::Memory) { io.write("maybe later\n".to_slice); io.flush }) do |daemon_io, session, _|
      error = assert_raises(OpenRsyncCrystalCore::ProtocolError) do
        handshake(session, words: daemon_words_for(session))
      end
      assert_includes error.message.to_s, "malformed daemon answer"
    end
  end

  def test_the_inplace_partial_bit_is_honoured_only_for_a_daemon_session
    plain = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 31)
    assert_raises(OpenRsyncCrystalCore::ProtocolError) do
      plain.negotiate_flags(OpenRsyncCrystalCore::CompatFlags::INPLACE_PARTIAL_DIR)
    end

    daemon = OpenRsyncCrystalCore::Session.new(
      OpenRsyncCrystalCore::Wire.new(IO::Memory.new), local_version: 31)
    daemon.daemon = true
    daemon.negotiate_flags(OpenRsyncCrystalCore::CompatFlags::INPLACE_PARTIAL_DIR)
    assert_equal OpenRsyncCrystalCore::CompatFlags::INPLACE_PARTIAL_DIR, daemon.compat_flags
  end

  def test_daemon_words_drop_the_program_and_prefix_the_module
    options = OpenRsyncCrystalCore::Options.new(recursive: true)
    words = OpenRsyncCrystalCore::ServerArgs.daemon_words(options, :receiver,
      module_name: "testmod", sources: ["file.txt"], protocol: 31)
    assert_equal "--server", words[0]
    assert_includes words, "testmod/file.txt"
    refute_includes words, "rsync"
  end

  def test_daemon_words_prefix_the_module_root
    options = OpenRsyncCrystalCore::Options.new(recursive: true)
    words = OpenRsyncCrystalCore::ServerArgs.daemon_words(options, :receiver,
      module_name: "testmod", sources: [""], protocol: 31)
    assert_includes words, "testmod/"
  end

  private def compat_v_clear : UInt32
    FLAGS_STOCK
  end

  private def server_banner(version : Int32) : String
    "@RSYNCD: #{version}.0 #{OpenRsyncCrystalCore::Handshake::DAEMON_DIGESTS}\n"
  end

  private def handshake(session : OpenRsyncCrystalCore::Session, *,
                        module_name : String = "testmod",
                        words : Array(String)) : Nil
    OpenRsyncCrystalCore::Handshake.daemon_client(session, module: module_name, words: words)
  end

  private def daemon_words_for(session : OpenRsyncCrystalCore::Session,
                               module_name : String = "testmod") : Array(String)
    ["--server", "--sender", "-tre.iLsfxCIvu", ".", "#{module_name}/file.txt"]
  end

  private def compressing_session(session : OpenRsyncCrystalCore::Session) : OpenRsyncCrystalCore::Session
    OpenRsyncCrystalCore::Session.new(session.wire, local_version: 31, wants_compression: true)
  end

  # Runs the fake daemon in a fiber over one end of a socketpair, yields the
  # client session, and joins the daemon when the block returns. `script`
  # speaks the daemon side after the banner; the banner itself is written
  # first so the client can answer it.
  private def with_daemon(banner : String, script : Proc(IO, IO::Memory, Nil), &)
    client_io, daemon_io = UNIXSocket.pair
    client_io.read_timeout = 5.seconds
    daemon_io.read_timeout = 5.seconds
    wire = OpenRsyncCrystalCore::Wire.new(client_io)
    session = OpenRsyncCrystalCore::Session.new(wire, local_version: 31)
    words_seen = IO::Memory.new
    daemon = spawn do
      begin
        daemon_io.write(banner.to_slice)
        daemon_io.flush
        script.call(daemon_io, words_seen)
      rescue ex
        words_seen.write("DAEMON ERROR #{ex.class}: #{ex.message}\n".to_slice)
      end
    end
    yield daemon_io, session, words_seen
    daemon_io.close
    client_io.close
    sleep 50.milliseconds
    daemon
  end

  private def read_line(io : IO) : String
    builder = IO::Memory.new
    loop do
      byte = io.read_byte
      break unless byte
      break if byte == '\n'.ord.to_u8
      builder.write_byte(byte)
    end
    builder.to_s
  end

  private def read_words(io : IO, nul : Bool, seen : IO::Memory) : Array(String)
    words = [] of String
    terminator = nul ? 0_u8 : '\n'.ord.to_u8
    loop do
      builder = IO::Memory.new
      loop do
        byte = io.read_byte
        raise "daemon script: EOF in words" unless byte
        break if byte == terminator
        builder.write_byte(byte)
      end
      word = builder.to_s
      seen.write(word.to_slice)
      seen.write_byte(terminator)
      break if word.empty?
      words << word
    end
    words
  end

  private def varint_bytes(value : Int32) : Bytes
    return Bytes[value.to_u8] if value < 0x80

    Bytes[0x80_u8 | ((value >> 8) & 0x3f).to_u8, (value & 0xff).to_u8]
  end

  private def write_vstring(io : IO, text : String) : Nil
    io.write_byte(text.bytesize.to_u8)
    io.write(text.to_slice)
  end

  private def read_vstring(io : IO) : String
    first = io.read_byte
    raise "daemon script: EOF in vstring" unless first
    length = first.to_i32
    length = ((length & ~0x80) << 8) + io.read_byte.not_nil!.to_i32 if (length & 0x80) != 0
    return "" if length.zero?

    buffer = Bytes.new(length)
    io.read_fully(buffer)
    String.new(buffer)
  end

  private def write_seed(io : IO) : Nil
    buffer = Bytes.new(4)
    IO::ByteFormat::LittleEndian.encode(SEED, buffer)
    io.write(buffer)
  end

  # A p30 daemon script: reads the client's banner and module line, answers
  # OK, reads the server words, sends `flags`, then follows the branch the
  # flags describe. Returns a script proc.
  private def p30_flags(flags : UInt32) : Proc(IO, IO::Memory, Nil)
    ->(io : IO, seen : IO::Memory) {
      read_line(io)
      read_line(io)
      io.write("@RSYNCD: OK\n".to_slice)
      io.flush
      read_words(io, true, seen)
      io.write(varint_bytes(flags.to_i32))
      io.flush
      if flags & OpenRsyncCrystalCore::CompatFlags::VARINT_FLIST_FLAGS != 0
        read_vstring(io)
        write_vstring(io, "xxh128 xxh3 xxh64 md5 md4 sha1 none")
        if flags & 0x10000 != 0
          read_vstring(io)
          write_vstring(io, "zstd lz4 zlibx zlib none")
        end
      else
        version = read_varint(io)
        raise "expected a version varint, got #{version}" unless version == 31 || version >= 27
      end
      write_seed(io)
      io.flush
    }
  end

  private def p30_flags_z : Proc(IO, IO::Memory, Nil)
    base = p30_flags(FLAGS_STOCK)
    ->(io : IO, seen : IO::Memory) {
      read_line(io)
      read_line(io)
      io.write("@RSYNCD: OK\n".to_slice)
      io.flush
      read_words(io, true, seen)
      io.write(varint_bytes(FLAGS_STOCK.to_i32))
      io.flush
      read_vstring(io)
      write_vstring(io, "xxh128 xxh3 xxh64 md5 md4 sha1 none")
      read_vstring(io)
      write_vstring(io, "zstd lz4 zlibx zlib none")
      write_seed(io)
      io.flush
    }
  end

  private def p30_flags_cc : Proc(IO, IO::Memory, Nil)
    ->(io : IO, seen : IO::Memory) {
      read_line(io)
      read_line(io)
      io.write("@RSYNCD: OK\n".to_slice)
      io.flush
      read_words(io, true, seen)
      io.write(varint_bytes(FLAGS_STOCK.to_i32))
      io.flush
      write_seed(io)
      io.flush
    }
  end

  private def p27_seed : Proc(IO, IO::Memory, Nil)
    ->(io : IO, seen : IO::Memory) {
      read_line(io)
      read_line(io)
      io.write("@RSYNCD: OK\n".to_slice)
      io.flush
      read_words(io, false, seen)
      write_seed(io)
      io.flush
    }
  end

  private def error_answer(text : String) : Proc(IO, IO::Memory, Nil)
    ->(io : IO, seen : IO::Memory) {
      read_line(io)
      read_line(io)
      io.write("@ERROR: #{text}\n".to_slice)
      io.flush
    }
  end

  private def read_varint(io : IO) : Int32
    first = io.read_byte
    raise "daemon script: EOF in varint" unless first
    extra = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
             0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
             1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
             2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 5, 6][first >> 2]
    return first.to_i32 if extra.zero?

    buffer = Bytes.new(extra)
    io.read_fully(buffer)
    value = 0_i32
    extra.times { |i| value |= buffer[i].to_i32 << (8 * i) }
    value | ((first & ((1_u8 << (8 - extra)) - 1)).to_i32 << (8 * extra))
  end
end
