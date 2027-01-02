# Copyright (c) Kristaps Dzonsons <kristaps@bsd.lv>
# Copyright (c) 2024, Klara, Inc.
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

module OpenRsyncCrystalCore
  # The compatibility flags a protocol-30 server announces, ported from the
  # `CF_*` set in rsync's `compat.c`. Each one names a wire difference the
  # client must honour when it is set. A server derives them from the letters
  # the client puts in its `-e` capability string, except for the two symlink
  # ones, which it sets whether or not the client asked.
  module CompatFlags
    # Incremental recursion: the file list arrives in chunks during the
    # transfer phase, each introduced by `Wire::NDX_FLIST_OFFSET - dir_ndx` and
    # closed by its own end-of-list marker. It changes the framing of the whole
    # connection, so it is announced only to a peer that asked for it with the
    # `i` letter, and a session that did not ask refuses the flag rather than
    # misreading the stream. Both directions ask: a pull reads the chunks a
    # sending peer writes, and a push writes the chunks a receiving peer reads.
    INC_RECURSE         = 1_u32 << 0
    SYMLINK_TIMES       = 1_u32 << 1
    SYMLINK_ICONV       = 1_u32 << 2
    SAFE_FLIST          = 1_u32 << 3
    AVOID_XATTR_OPTIM   = 1_u32 << 4
    CHKSUM_SEED_FIX     = 1_u32 << 5
    INPLACE_PARTIAL_DIR = 1_u32 << 6
    VARINT_FLIST_FLAGS  = 1_u32 << 7
    ID0_NAMES           = 1_u32 << 8

    # The letters this port puts in `-e` at protocol 30 for a transfer that
    # does not ask for incremental recursion: `f` for the safe end-of-file-list
    # marker, `x` for the xattr hard-link optimization it does not want, and
    # `C` for the checksum seed order it computes. Every other letter names a
    # feature this port does not implement, and leaving it out is what keeps
    # the peer from announcing it. The `i` that asks for a chunked list is not
    # in this set: `Session.capability_string` sends it when the caller asks
    # for one, in either direction.
    CAPABILITIES = "fxC"

    # The flag the `i` letter asks the peer to announce.
    INCREMENTAL = INC_RECURSE

    # The letter of a client's `-e` capability string that asks for the
    # negotiated checksum and compression name strings, and with them the
    # byte-reduced file-list flag word. A server announces
    # `VARINT_FLIST_FLAGS` only when the letter asks, because the flag is what
    # makes the client exchange the lists (measured against stock rsync
    # 3.5.0's server at protocol 31: with `v` the lists follow the flags
    # word, before the seed; without it the seed follows at once).
    NEGOTIATE_LETTER = 'v'

    # Whether a client's `-e` string asked for the name lists.
    def self.asks_negotiate_names?(capabilities : String) : Bool
      capabilities.includes?(NEGOTIATE_LETTER)
    end

    # The letter of a client's `-e` capability string that asks for a chunked
    # file list, and the one predicate both halves of this side's answer read.
    # A server derives the session's own request from it (`Session#inc_recurse?`
    # is what then lets the flag be honoured) *and* announces the matching flag
    # from it, so a client that never asked cannot be handed a chunked stream by
    # either half of the decision.
    INC_RECURSE_LETTER = 'i'

    # Whether a client's `-e` string asked for incremental recursion. It is
    # rsync's own test on the server side (`set_allow_inc_recurse()` narrows
    # `allow_inc_recurse` to zero when `am_server` and the client's letters hold
    # no `i`), which is why the letter rather than the options is what a server
    # reads.
    def self.asks_inc_recurse?(capabilities : String) : Bool
      capabilities.includes?(INC_RECURSE_LETTER)
    end

    # The flags a peer may announce and this port can honour in any role. The
    # two symlink flags are tolerated because a stock server sets them
    # regardless of the client's letters and neither changes a byte this side
    # reads. The varint flag word is honoured because asking for compression
    # asks for it, since the negotiated strings and that flag word are the same
    # `v` capability. Incremental recursion is deliberately absent: it moves
    # the whole list into the transfer phase, so only a session that asked for
    # it — and was therefore built to read or write chunks — may honour it
    # (`Session#supported_flags`). Anything else would change the format of
    # something this port parses.
    SUPPORTED = SYMLINK_TIMES | SYMLINK_ICONV | SAFE_FLIST |
                AVOID_XATTR_OPTIM | CHKSUM_SEED_FIX | VARINT_FLIST_FLAGS
  end

  # The negotiated parameters of one transfer: the stream both sides share and
  # what the handshake settled on, ported from the preamble of openrsync
  # `client.c` and `server.c` plus `setup_protocol()` in rsync's `compat.c`.
  class Session
    # Protocol version a caller gets when it does not pick one. Newer protocols
    # are opt-in: every feature they add is gated on what #negotiate settled
    # on, and the default stays the version this port was written for.
    DEFAULT_PROTOCOL = 27

    # The oldest and newest protocol this port can speak, and so the range a
    # caller may ask for. The floor is the version every code path here was
    # written against; the ceiling is where the next phase begins.
    SUPPORTED_MIN = 27
    SUPPORTED_MAX = 33

    # rsync's own `DEFAULT_MAX_ALLOC` (`options.c`): the ceiling on one
    # allocation, one gibibyte unless `--max-alloc` says otherwise. It lives
    # here because the ceiling is a property of the connection — the lengths
    # that reach it are the peer's — and both roles read it from the same place
    # rather than each defaulting to its own number.
    DEFAULT_MAX_ALLOC = 1024_i64 * 1024_i64 * 1024_i64

    # Bounds a peer's announced version must land in. The floor is the oldest
    # protocol rsync itself accepts. The ceiling exists because the handshake
    # reads the peer's version as a raw little-endian int, so a non-rsync
    # banner, such as an HTTP error page, decodes as a huge number that would
    # otherwise pass negotiation and only fail much later in framing.
    MIN_PROTOCOL = 20
    MAX_PROTOCOL = 64

    # The typed stream to the peer.
    getter wire : Wire

    # Protocol version we announced.
    getter local_version : Int32

    # The version both sides settled on: the lower of the two announcements,
    # as rsync itself negotiates. Every wire difference between 27 and 33 is
    # gated on this.
    getter protocol : Int32

    # Protocol version the peer announced.
    getter remote_version : Int32

    # Checksum seed chosen by the server, mixed into every strong checksum.
    getter seed : Int32

    # The compatibility flags the server announced, or zero below protocol 30
    # where the handshake carries none.
    getter compat_flags : UInt32

    # The compression method the negotiation settled on. A caller only ever
    # gets a method other than `None` when it asked for compression and the
    # peer offered that method by name, when it named one explicitly, or when a
    # level that means "off" for the method has not taken it away again.
    getter compression : Compression = Compression::None

    # The method the caller named with `--compress-choice`, or nil when the
    # name lists are to pick one. rsync passes an explicit choice to the peer
    # on its command line and then skips both compression lists, so an explicit
    # choice is never negotiated.
    getter compression_choice : Compression? = nil

    # The level asked for with `--compress-level`, or nil when none was named.
    # The request is kept as asked because rsync forwards the number itself to
    # the peer, and because what it means depends on the agreed method.
    getter compression_level_request : Int32? = nil

    # The level the compressor writes at, settled by
    # `CompressionLevel.resolve` once the method is known. A compressing
    # session always has one; a plain one never reads it.
    getter compression_level : Int32 = Compressed::DEFAULT_LEVEL

    # The number of zstd compression workers the local compressor uses, one by
    # default so the output stays byte-identical to the single-threaded stream.
    getter compression_workers : Int32 = 1

    def compress_workers : Int32
      @compression_workers
    end

    def workers : Int32
      @compression_workers
    end

    # Whether this side asked for compression, which decides whether a
    # compression list travels in the handshake at all.
    getter? wants_compression : Bool = false

    # Whether this side asked for incremental recursion, which is what lets a
    # chunked file list be read *or* written. It is the caller's request and not
    # a role: whichever side asked honours the flag, and a session that did not
    # ask refuses it when a peer announces it anyway. A client sets it from its
    # own options; a server sets it from the client's `i` letter together with
    # its own command line (`Server#announces_inc_recurse?`), because that is
    # also the answer the handshake announces.
    getter? inc_recurse_requested : Bool = false

    # Whether the receiving side reports each file it lands, which is what
    # `--remove-source-files` asks for and the only reason a message ever
    # travels the receiving way (`MSG_SUCCESS`).
    #
    # It changes the framing below protocol 30: a *client* normally writes raw
    # and a *server* normally reads raw, and a peer that has to report per-file
    # success frames its writes at every version instead (rsync's
    # `need_messages_from_generator`, which its client sets from the option
    # alone). So this is the one thing besides the protocol version that decides
    # whose writes are framed, and both halves read it from the same field.
    getter? generator_messages : Bool = false

    # Whether this side will exchange the negotiated name strings (`v`), set by
    # the server role when the client's capability string asked for it (see
    # `Handshake.server`). A client session never sets it: the client settles
    # from the peer's flags alone. The field and the flag it announces are the
    # two halves of one answer, read together in `negotiate_strings`.
    getter? negotiates_names : Bool = false

    setter negotiates_names

    # The strong checksum the caller named with `--checksum-choice`, or nil when
    # the name lists are to pick one. rsync passes an explicit choice to the peer
    # on its command line and then skips the checksum list on both ends, so an
    # explicit choice is never negotiated.
    getter checksum_choice : Checksum::Algorithm? = nil

    # The strong checksum the session settled on, or nil while it is only
    # whatever the protocol dictates. It is set by the negotiation when the two
    # ends traded name lists, and by the server role from the command line a
    # client forwarded.
    @checksum : Checksum::Algorithm?

    # The zstd codec state, created on first use and shared by every file of
    # the transfer: rsync's zstd stream is one frame across files, so it cannot
    # be recreated per file the way the zlib one is reset.
    @zstd_encoder : ZstdEncoder?
    @zstd_decoder : ZstdDecoder?

    # Whether this session was built to read a *recorded* stream rather than a
    # live peer, which is the one case where a flag a live server is refused for
    # is honoured: a stock recorder sets the id-0-name flag on every batch it
    # writes with `-o` or `-g`, and the one byte it changes is a terminator the
    # list reader has to know about.
    getter? batch : Bool = false

    # Whether this session records its transfer into a batch file, which pins
    # the two methods a batch cannot negotiate: rsync's own writer settles on
    # `md5` (or `md4` below 30) and `zlib` whatever the caller asked for
    # (`compat.c`: `getenv_nstr()` hands a batch writer those two lists), because
    # the file has no field to record a method in. A recording that negotiated
    # anything else would replay its digests and its literals against a method
    # the reader cannot learn.
    getter? recording : Bool = false

    # Whether this session was built for a daemon-mode client handshake
    # (`Handshake.daemon_client`), which tolerates the inplace-partial flag a
    # stock daemon announces from the client's `I` letter: see
    # `Session#supported_flags`. Set only by that handshake, never by a
    # caller building a session for the ssh-shaped exchange.
    getter? daemon : Bool = false

    setter daemon

    # The checksum list a recording offers: one name, which is the digest the
    # protocol itself dictates. Both ends take the first name they share, so a
    # peer whose menu is longer settles on this one.
    def recorded_checksum_menu : String
      Checksum::Algorithm.for(@protocol).name
    end

    # The compression list a recording offers, for the same reason.
    RECORDED_COMPRESSION_MENU = "zlib"

    def initialize(@wire : Wire, @local_version : Int32 = DEFAULT_PROTOCOL,
                   wants_compression : Bool = false,
                   @compression_choice : Compression? = nil,
                   @compression_level_request : Int32? = nil,
                   @compression_workers : Int32 = 1,
                   compress_workers : Int32? = nil,
                   workers : Int32? = nil,
                   @inc_recurse_requested : Bool = false,
                   @checksum_choice : Checksum::Algorithm? = nil,
                   @batch : Bool = false,
                   @recording : Bool = false,
                   @generator_messages : Bool = false)
      @compression_workers = compress_workers if compress_workers
      @compression_workers = workers if workers
      if @compression_workers < 1
        raise ArgumentError.new(
          "compression workers must be 1 or more, got #{@compression_workers}")
      end

      if @inc_recurse_requested && @local_version < 30
        raise ArgumentError.new(
          "incremental recursion needs protocol 30 or higher, asked for #{@local_version}")
      end

      unless SUPPORTED_MIN <= @local_version <= SUPPORTED_MAX
        raise ArgumentError.new(
          "protocol #{@local_version} is not one this port speaks " \
          "(#{SUPPORTED_MIN}..#{SUPPORTED_MAX})")
      end

      requested = wants_compression
      if choice = @compression_choice
        {% if flag?(:no_zlib) %}
          if choice.zlib? || choice.zlibx?
            raise ProtocolError.new("#{NO_ZLIB_MESSAGE}, so it cannot write the #{choice} compression method")
          end
        {% end %}
        # An explicit `--compress-choice=none` turns compression off, even
        # beside `-z` or a level, which is what stock rsync's parser settles on.
        requested = !choice.none?
      elsif !@compression_level_request.nil?
        requested = true
      end
      @wants_compression = requested

      @protocol = @local_version
      @remote_version = 0
      @seed = 0
      @compat_flags = 0_u32
      # A name the caller gave is the digest from the first byte: it travels on
      # the peer's command line, so no list can change it.
      @checksum = @checksum_choice
    end

    # The zstd compressor, created on first use and owned by the session. It
    # takes the session's resolved level, so `--compress-level` reaches the one
    # codec whose level is set on the context rather than at each file.
    def zstd_encoder : ZstdEncoder
      @zstd_encoder ||= ZstdEncoder.new(@wire, @compression_level, @compression_workers)
    end

    # The zstd decompressor, created on first use and owned by the session.
    def zstd_decoder : ZstdDecoder
      @zstd_decoder ||= ZstdDecoder.new
    end

    # Asks the run on this session to end now: `Wire#stop`, which see. A
    # program that drives a `Receiver` or a `Sender` itself (a pulling or
    # pushing client) calls this from its own signal trap; the role's `run`
    # then raises `Stopped` after cleaning up as it does for a closed connection.
    def stop : Nil
      @wire.stop
    end

    # Releases the zstd codec state. A caller that owns the session has to call
    # this once the transfer is over.
    def close : Nil
      @zstd_encoder.try(&.close)
      @zstd_decoder.try(&.close)
      @zstd_encoder = nil
      @zstd_decoder = nil
    end

    # Records what the peer announced and settles on the version both sides
    # will speak. A peer newer than us only loses the features above our own
    # version; one older than the oldest this port speaks cannot be talked to
    # at all, since nothing here knows that layout.
    # Whether the receiving side closes its transfer with the round that
    # carries the deletion counts, which protocol 31 added to the phase list.
    def delete_phase? : Bool
      @protocol >= 31
    end

    # Whether the receiver reports the blocks it touched, the one message
    # protocol 33 added (`MSG_BLOCK_STATS`).
    def block_stats? : Bool
      @protocol >= 33
    end

    # Whether a file list may carry the nanoseconds of a modification time,
    # which protocol 31 added (`XMIT_MOD_NSEC`).
    def nanosecond_times? : Bool
      @protocol >= 31
    end

    def negotiate(remote_version : Int32, seed : Int32 = 0) : Nil
      if remote_version < MIN_PROTOCOL || remote_version > MAX_PROTOCOL
        raise ProtocolError.new(
          "remote protocol #{remote_version} is not an rsync protocol " \
          "(expected #{MIN_PROTOCOL}..#{MAX_PROTOCOL})")
      end

      negotiated = Math.min(@local_version, remote_version)
      if negotiated < SUPPORTED_MIN
        raise ProtocolError.new(
          "remote protocol #{remote_version} is older than the oldest this " \
          "port speaks (#{SUPPORTED_MIN})")
      end
      @remote_version = remote_version
      @protocol = negotiated
      @seed = seed
    end

    # Whether the file list travels in chunks during the transfer, which is
    # true only when this side asked for it *and* the peer announced it. Which
    # half of that this side then performs depends on the direction: a
    # receiving side reads the chunks, a sending side writes them. A peer that
    # chunks without the flag is refused where a chunk first appears, so there
    # is no third answer.
    def inc_recurse? : Bool
      @inc_recurse_requested && @protocol >= 30 &&
        !(@compat_flags & CompatFlags::INC_RECURSE).zero?
    end

    # The flags a peer may announce in this session. Incremental recursion is
    # added only when this side asked for it, since honouring it means moving
    # the whole file list into the transfer phase; on every other session the
    # flag still names a stream layout this side would misread and is refused.
    private def supported_flags : UInt32
      flags = CompatFlags::SUPPORTED
      flags |= CompatFlags::INCREMENTAL if @inc_recurse_requested
      flags |= CompatFlags::ID0_NAMES if @batch
      flags |= CompatFlags::INPLACE_PARTIAL_DIR if @daemon
      flags
    end

    # Whether an id list ends with the name of id 0 instead of a bare zero,
    # which protocol 30 added and a stock recorder always asks for.
    def id0_names? : Bool
      !(@compat_flags & CompatFlags::ID0_NAMES).zero?
    end

    # Records the compatibility flags a protocol-30 server announced. A flag
    # this port cannot honour is a wire format it would misread, so it is
    # refused rather than ignored: the server only sets one of those because
    # the client advertised the matching letter, and this port advertises none
    # of them.
    def negotiate_flags(flags : UInt32) : Nil
      unless @protocol >= 30
        raise ProtocolError.new(
          "a protocol-#{@protocol} peer announced compatibility flags")
      end

      unsupported = flags & ~supported_flags
      unless unsupported.zero?
        raise ProtocolError.new(
          "peer announced compatibility flags 0x#{unsupported.to_s(16)} " \
          "this port cannot honour")
      end

      @compat_flags = flags
    end

    # Sets the seed once the handshake has carried it. At protocol 30 the seed
    # follows the compatibility flags rather than the version number.
    def seed=(@seed : Int32) : Int32
      @seed
    end

    # The strong checksum this session speaks: the one the two ends settled on,
    # or the one the protocol dictates when neither named a preference.
    def checksum_algorithm : Checksum::Algorithm
      @checksum || Checksum::Algorithm.for(@protocol)
    end

    # The number of bytes one strong checksum of this session holds, which is
    # what every wire field that carries one is sized at. It is 16 for MD4, MD5
    # and `xxh128` and 8 for `xxh64` and `xxh3`.
    def checksum_length : Int32
      checksum_algorithm.length
    end

    # Whether this side has a checksum method to agree on, which is what asks
    # the peer for its list: a name given with `--checksum-choice` travels on
    # the peer's command line instead, so neither end writes a list and there is
    # nothing to pick between.
    def negotiates_checksum? : Bool
      @checksum_choice.nil?
    end

    # Records the strong checksum the two ends settled on. A session that names
    # one sends and reads no list, which is how an explicit choice - or the
    # choice the server role read off the client's command line - reaches every
    # transfer path.
    def settle_checksum(algorithm : Checksum::Algorithm) : Checksum::Algorithm
      @checksum = algorithm
    end

    # Whether the seed is hashed after a file's data rather than before it,
    # which is a capability both sides announce rather than a protocol rule.
    def proper_seed_order? : Bool
      !(@compat_flags & CompatFlags::CHKSUM_SEED_FIX).zero?
    end

    # The seed a transfer's strong checksums mix in, or nil.
    #
    # rsync's `sum_init()` hashes the seed into a transferred file's digest for
    # exactly one form: the MD4 that a protocol below 30 implies when neither end
    # names a digest (`CSUM_MD4_OLD`). Every other digest it can settle on at 27
    # and above is seedless - MD5 hashes no seed there, the xxhash family takes
    # the seed as its own hash seed rather than as message bytes, and a named
    # `--checksum-choice=md4` is the modern MD4, which carries none either. That
    # is also why a protocol-30 peer with `CF_CHKSUM_SEED_FIX` needs no seed
    # here: rsync 3.5's own sender showed a file's digest to be its bare hash,
    # with no seed in front or behind.
    def checksum_seed : Int32?
      return unless checksum_algorithm.md4?
      # A digest either end named is the modern one, whatever the protocol is.
      return if @checksum || @checksum_choice
      return if proper_seed_order?

      @seed
    end

    # The seed a block checksum mixes in. Blocks always carry it, unlike the
    # file digest a fixed protocol-30 peer computes seedless.
    def block_seed : Int32?
      @seed
    end

    # Whether a block checksum hashes the seed before the block. That is the
    # order a protocol-30 peer with `CF_CHKSUM_SEED_FIX` uses, and only MD5
    # follows it: rsync's `get_checksum2()` appends the seed to an MD4 block
    # whatever the flag says, and an xxhash digest takes it as its own seed.
    def block_seed_first? : Bool
      proper_seed_order? && checksum_algorithm.seed_order_matters?
    end

    # Whether the file list closes with the end-of-list marker that can carry
    # an I/O error count, instead of a bare zero. It is a capability below
    # protocol 31 and a rule from it: rsync's `use_safe_inc_flist` reads
    # `CF_SAFE_FLIST || protocol_version >= 31`, so a peer at 31 or above
    # writes that marker whether or not either side asked.
    def safe_flist? : Bool
      @protocol >= 31 || !(@compat_flags & CompatFlags::SAFE_FLIST).zero?
    end

    # Whether both sides speak the byte-reduced file-list flag word. It only
    # travels when a side advertises the `v` capability, which this port does
    # when it has a compression method to negotiate, so a peer that sets it is
    # telling this side to expect the negotiated strings that go with it.
    def varint_flist_flags? : Bool
      !(@compat_flags & CompatFlags::VARINT_FLIST_FLAGS).zero?
    end

    # Records the compression method the negotiation agreed on, and the level
    # it writes at. The level can turn compression off -- a zlib level of zero
    # is rsync's way of asking for no compression at all -- so the method is
    # settled here rather than only stored: the receiving side has to know
    # whether the tokens that follow are plain or compressed, and it decides
    # that from the same number the peer was told.
    def compression=(method : Compression) : Compression
      {% if flag?(:no_zlib) %}
        if method.zlib? || method.zlibx?
          raise ProtocolError.new("#{NO_ZLIB_MESSAGE}, so it cannot write the #{method} compression method")
        end
      {% end %}
      if method.none?
        @compression = method
        @wants_compression = false
        return method
      end

      level = CompressionLevel.resolve(method, @compression_level_request)
      if level.nil?
        @compression = Compression::None
      else
        @compression = method
        @compression_level = level
      end

      @compression
    end

    # Settles the compression a command line asked for, with nothing
    # negotiated. The server role falls back to this when the client did not
    # ask for `v` (or below protocol 30): a peer that passed `-z` has already
    # settled on the legacy `zlib` stream that flag names, and an explicit
    # `--compress-choice` names its method to both sides without a list at
    # all. The level goes through the
    # same `CompressionLevel.resolve` a negotiated one does, which is what lets
    # a zlib level of zero leave a plain transfer standing on both ends.
    def settle_compression(method : Compression, level : Int32? = nil,
                           workers : Int32? = nil) : Compression
      if workers
        raise ArgumentError.new(
          "compression workers must be 1 or more, got #{workers}") if workers < 1
      end
      @compression_level_request = level
      @compression_workers = workers if workers
      if method.none?
        @wants_compression = false
        @compression = method
        return method
      end

      @wants_compression = true
      self.compression = method
    end

    # Whether the transfer compresses its token stream.
    def compress? : Bool
      !@compression.none?
    end

    # The `-e` capability string for the remote command line, or nil below
    # protocol 30 where rsync does not send one. `v` asks for the negotiated
    # strings that carry the checksum and compression names, so it travels
    # whenever this side has a name to agree on: a checksum method the caller
    # did not name, or any compression at all. `i` asks for a chunked file list,
    # in either direction: a peer that answers `CF_INC_RECURSE` moves the list
    # into the transfer phase, so a pull reads the chunks and a push writes
    # them.
    def self.capability_string(protocol : Int32, negotiate : Bool = false,
                               inc_recurse : Bool = false) : String?
      return if protocol < 30

      letters = String.build do |io|
        io << 'i' if inc_recurse
        io << CompatFlags::CAPABILITIES
        io << 'v' if negotiate
      end
      "e.#{letters}"
    end
  end

  # The opening exchange of every rsync connection, ported from the preamble
  # of openrsync `client.c` and `server.c` plus the protocol-30 additions in
  # rsync's `setup_protocol()`.
  #
  # The client states its version and the server answers with its own version.
  # From protocol 30 the server then announces its compatibility flags as a
  # byte-reduced integer, and the checksum seed follows; below 30 the seed
  # comes straight after the versions. Only then does framing start, and only
  # the server frames its writes at this protocol, so a client reads framed
  # messages but writes raw ones.
  module Handshake
    extend self

    # Client side: announces our version, then learns the peer's version, its
    # compatibility flags, the negotiated method names (when this side asked for
    # compression) and the seed.
    #
    # `arguments` is `--secluded-args`' word list, and it goes out **before the
    # version banner**: measured against a stock rsync 3.5.0 client, the
    # connection opens with `rsync\0.\0<path>\0\0` and only then the version,
    # so a server reads its arguments before it reads anything else. The words
    # travel raw even at protocol 30, because framing has not been turned on
    # yet on either side. `ServerArgs.protected_arguments` is what builds them,
    # and the two calls belong together: a client that asks for secluded
    # arguments and writes none leaves its peer waiting.
    def client(session : Session, *, arguments : Array(String)? = nil) : Nil
      write_arguments(session.wire, arguments) if arguments
      session.wire.write_int(session.local_version)
      remote_version = session.wire.read_int
      session.negotiate(remote_version)

      if session.protocol >= 30
        value = session.wire.read_varint
        if value < 0
          raise ProtocolError.new("peer announced a negative compatibility flags word #{value}")
        end
        session.negotiate_flags(value.to_u32)
        # A peer that does not announce `v` exchanges no name lists, so a
        # compression nobody named settles on the legacy `zlib` stream, as a
        # stock client does. A named method travels on the command line instead.
        if !session.varint_flist_flags? && session.compression_choice.nil?
          settle_legacy_compression(session)
        end
        negotiate_strings(session)
      else
        settle_legacy_compression(session)
      end

      session.seed = session.wire.read_int
      finish_client_framing(session)
      # The draining fiber is *not* started here. Who reads what, and when,
      # depends on the role the caller is about to run, and one of those reads
      # is raw: a push whose `--files-from` list lives on the far end reads the
      # names off the connection below protocol 31 (`FilesFrom.read_connection`
      # under `Wire#raw_reads`), which a fiber already parked in `Mplex.read`
      # would eat as a frame header. `Sender#run` and `Receiver#run` start the
      # fiber at the point their own framed reads begin, which is after that
      # window; `Server` does the same for its two roles.
    end

    # The digest names a daemon banner carries, in stock rsync's own order.
    DAEMON_DIGESTS = "sha512 sha256 sha1 md5 md4"

    # Client side of a daemon-mode connection (`rsync://` / `host::module`),
    # owning the whole exchange a stock daemon expects before the ssh-shaped
    # preamble starts. Measured against stock rsync 3.5.0's daemon at
    # protocols 27, 29, 30, 31 and 32, in both directions:
    #
    # 1. The daemon sends `@RSYNCD: <version> <DAEMON_DIGESTS>\n`; this side
    #    answers its own banner (`@RSYNCD: <local_version>.0 <DAEMON_DIGESTS>\n`)
    #    and then the module name as one line. The version in the banner is
    #    what the negotiated version settles on, exactly as the ssh preamble's
    #    peer version is.
    # 2. The daemon answers `@RSYNCD: OK\n`, or an `@ERROR:` line, which is a
    #    `ProtocolError` carrying the daemon's own text (an unknown module is
    #    the common case).
    # 3. This side sends the server command as `words`: one word per
    #    NUL-terminated entry, ended by an empty word — `--server`, the flag
    #    word, `.`, and each path prefixed with `module/` (`testmod/file.txt`,
    #    or `testmod/` for the module root). There is no `rsync` program word:
    #    the daemon parses the words itself. Below protocol 30 the same words
    #    go out LF-terminated, ended by an empty line, and the daemon's first
    #    reply is already the checksum seed.
    # 4. From protocol 30 the daemon sends its compatibility flags as a
    #    varint. What this side sends next depends on its own session, which
    #    is the daemon's shape of the ssh exchange and was measured branch by
    #    branch (see `daemon_p30_client`); then the seed, an int32,
    #    follows and framing starts exactly as in `client`.
    #
    # `words` comes from `ServerArgs.build` with the program/ssh prefix
    # dropped and each remote path prefixed with the module (see
    # `ServerArgs.daemon_words`), and `module:` is the module named in the
    # banner exchange. A caller that hands `words` starting with the program
    # name, or a module the paths do not name, gets a daemon refusal rather
    # than a silent fix-up: this method writes what it is given.
    def daemon_client(session : Session, *, module module_name : String,
                      words : Array(String)) : Nil
      session.daemon = true
      wire = session.wire
      validate_daemon_word!("module", module_name)
      remote_version = daemon_banner_version(read_daemon_line(wire))
      session.negotiate(remote_version)
      wire.write_bytes("@RSYNCD: #{session.local_version}.0 #{DAEMON_DIGESTS}\n".to_slice)
      wire.write_bytes("#{module_name}\n".to_slice)
      wire.flush
      daemon_answer(read_daemon_line(wire))
      write_daemon_words(wire, words, session.protocol >= 30)
      if session.protocol >= 30
        daemon_p30_client(session)
      else
        settle_legacy_compression(session)
        session.seed = wire.read_int
      end
      finish_client_framing(session)
    end

    # Protocol 30 and above in daemon mode, after the server words: the
    # daemon's flags varint, this side's version/list exchange, and the seed.
    #
    # The exchange was measured against stock rsync 3.5.0's daemon with a
    # fake client, branch by branch:
    #
    # - `--checksum-choice` set: no version byte and no checksum list on
    #   either side; the seed follows the flags at once, unless compression
    #   still has a list to trade (next bullet).
    # - `v` announced (`VARINT_FLIST_FLAGS`): this side writes its checksum
    #   list as one vstring (no version byte: the banner already carried the
    #   version, and a stock client's first byte after the flags is that
    #   vstring's length — measured against the daemon, an extra version
    #   varint ahead of the list is read as the length and stalls the
    #   exchange); the daemon answers with its own vstring. With bare
    #   compression the same pair follows for the compression names. A named
    #   compression method travels in the words and skips its list on both
    #   sides.
    # - No `v`: a lone version varint, then the seed. The daemon sends no
    #   lists, and a bare `-z` settles on the legacy stream locally.
    #
    # Each pair is written before it is read, as in `client`, so neither side
    # waits on the other's write. The live `ID0_NAMES`/`INPLACE_PARTIAL_DIR`
    # bits a daemon derives from the client's `I`/`u` letters are handled by
    # `Session#supported_flags` (the former refused, the latter honoured for
    # a daemon session only).
    private def daemon_p30_client(session : Session) : Nil
      wire = session.wire
      value = wire.read_varint
      if value < 0
        raise ProtocolError.new("peer announced a negative compatibility flags word #{value}")
      end
      session.negotiate_flags(value.to_u32)
      if session.checksum_choice
        if session.varint_flist_flags? && session.wants_compression? &&
           session.compression_choice.nil?
          wire.write_vstring(offered_menu)
          compressions = offered(wire, "compression")
          method = pick_compression(compressions)
          unless method
            raise ProtocolError.new(
              "peer offers no compression method this port writes " \
              "(it offered #{compressions.inspect})")
          end
          session.compression = method
        end
      elsif session.varint_flist_flags?
        wire.write_vstring(CHECKSUM_MENU)
        settle_checksum(session)
        if session.wants_compression? && session.compression_choice.nil?
          wire.write_vstring(offered_menu)
          compressions = offered(wire, "compression")
          method = pick_compression(compressions)
          unless method
            raise ProtocolError.new(
              "peer offers no compression method this port writes " \
              "(it offered #{compressions.inspect})")
          end
          session.compression = method
        end
      else
        wire.write_varint(session.local_version)
        settle_legacy_compression(session)
      end
      session.seed = wire.read_int
    end

    # The framing a client handshake ends with, shared by `client` and
    # `daemon_client`: multiplexed reads from the peer, and multiplexed
    # writes from protocol 30 (or at any version when this side reports
    # per-file success). The draining fiber is started later by the role,
    # for the reason `client` gives.
    private def finish_client_framing(session : Session) : Nil
      session.wire.multiplex_reads = true
      if session.protocol >= 30 || session.generator_messages?
        session.wire.multiplex_writes = true
      end
    end

    # One LF-terminated line from a daemon, bounded so a hostile peer cannot
    # make this side buffer without limit while looking for the newline. The
    # longest honest line is the banner, well under a kilobyte.
    private def read_daemon_line(wire : Wire) : String
      bytes = IO::Memory.new
      loop do
        byte = wire.read_byte
        break if byte == '\n'.ord.to_u8
        if bytes.size >= 1024
          raise ProtocolError.new("daemon line is longer than 1024 bytes")
        end
        bytes.write_byte(byte)
      end
      String.new(bytes.to_slice)
    end

    # The protocol version a daemon banner announces: `@RSYNCD: 32.0 ...`.
    # Anything that is not that shape is refused rather than guessed at,
    # because the digits are what the whole transfer then settles on.
    private def daemon_banner_version(line : String) : Int32
      match = line.match(/\A@RSYNCD: (\d+)\.0(?: .*|)\z/)
      unless match
        raise ProtocolError.new("malformed daemon banner: #{line.inspect}")
      end
      negotiate_daemon_version = match[1].to_i?
      unless negotiate_daemon_version
        raise ProtocolError.new("malformed daemon banner: #{line.inspect}")
      end
      negotiate_daemon_version
    end

    # The daemon's answer to the module line: `@RSYNCD: OK`, or an `@ERROR:`
    # refusal whose text becomes the protocol error, exactly as a stock
    # client surfaces it. Anything else is a malformed banner.
    private def daemon_answer(line : String) : Nil
      return if line == "@RSYNCD: OK"
      if line.starts_with?("@ERROR:")
        raise ProtocolError.new(line[7..].lstrip)
      end
      raise ProtocolError.new("malformed daemon answer: #{line.inspect}")
    end

    # The server words of a daemon exchange: each word terminated, then an
    # empty word. From protocol 30 the terminator is NUL; below it the daemon
    # reads LF-terminated lines (measured against stock rsync 3.5.0: NUL
    # words below 30 are read as one long line and the daemon waits).
    private def write_daemon_words(wire : Wire, words : Array(String),
                                   nul_terminated : Bool) : Nil
      terminator = nul_terminated ? 0_u8 : '\n'.ord.to_u8
      words.each do |word|
        validate_daemon_word!("server word", word)
        wire.write_bytes(word.to_slice)
        wire.write_byte(terminator)
      end
      wire.write_byte(terminator)
      wire.flush
    end

    # A module name or server word travels as one daemon line/word, so a
    # terminator byte or a control byte in it would split or smuggle a
    # second word. Refused where it is handed over, before a byte is sent.
    private def validate_daemon_word!(what : String, word : String) : Nil
      if word.empty?
        raise Error.new("a daemon #{what} is empty")
      end
      if word.each_byte.any? { |byte| byte < 0x20 || byte == 0x7f }
        raise Error.new("a daemon #{what} holds a control byte: #{word.inspect}")
      end
    end

    # Below protocol 30 nothing is negotiated: there is no flag word and no name
    # list. The method is the one the command line named, and a bare `-z` is
    # the legacy `zlib` stream, which is what a stock peer at that version reads
    # when it is given the same flag. From protocol 30 the client comes here too
    # when the peer does not announce `v` (see `client`). The level goes through
    # the same `CompressionLevel.resolve` a negotiated one does.
    private def settle_legacy_compression(session : Session) : Nil
      return unless session.wants_compression?

      {% if flag?(:no_zlib) %}
        method = session.compression_choice
        if method.nil?
          raise ProtocolError.new("#{NO_ZLIB_MESSAGE}, so it cannot fall back to the legacy zlib stream")
        end
        session.settle_compression(method, session.compression_level_request)
      {% else %}
        method = session.compression_choice || Compression::Zlib
        session.settle_compression(method, session.compression_level_request)
      {% end %}
    end

    # The secluded-arguments stream: one word per NUL, ended by an empty word,
    # exactly as rsync's `send_protected_args()` writes it. `words` is
    # `ServerArgs.protected_arguments`, which carries no terminator of its own.
    private def write_arguments(wire : Wire, words : Array(String)) : Nil
      words.each do |word|
        # An empty word would end the list, and a control byte has no business
        # in a word a shell never sees either.
        raise Error.new("a secluded argument is empty") if word.empty?
        if word.each_byte.any? { |byte| byte < 0x20 || byte == 0x7f }
          raise Error.new("a secluded argument holds a control byte: #{word.inspect}")
        end

        wire.write_bytes(word.to_slice)
        wire.write_byte(0_u8)
      end
      wire.write_byte(0_u8)
      wire.flush
    end

    # Server side: reads the client's version, then answers with ours. From
    # protocol 30 the flags follow the versions and the seed comes last.
    # `seed` comes from the caller so a transfer can be replayed, and
    # `capabilities` is the `-e` string the client put on this side's command
    # line: the letters in it are what asks for the protocol-30 flags.
    def server(session : Session, seed : Int32,
               capabilities : String = CompatFlags::CAPABILITIES) : Nil
      remote_version = session.wire.read_int
      session.wire.write_int(session.local_version)
      session.negotiate(remote_version)

      if session.protocol >= 30
        session.negotiates_names = CompatFlags.asks_negotiate_names?(capabilities)
        flags = server_flags(session, capabilities)
        session.negotiate_flags(flags)
        session.wire.write_varint(flags.to_i32)
        negotiate_strings(session)
      else
        # Below protocol 30 there is no flag word and no name list, but a
        # method the command line named outright still has to be applied:
        # `apply_explicit_compression` is a no-op without a choice, and
        # `Server#apply_compression` settles the bare `-z` after us.
        apply_explicit_compression(session)
      end

      session.wire.write_int(seed)
      session.seed = seed
      session.wire.multiplex_writes = true
      # Symmetric to the client: from protocol 30 the peer frames its writes
      # too, so this side reads frames from here on. Below 30 it only does so
      # when it has to report per-file success, which is the same field the
      # client set from its own command line — and only a *sending* server is
      # told so, because a receiving one's peer is a stock client that writes
      # raw until 30.
      if session.protocol >= 30 || session.generator_messages?
        session.wire.multiplex_reads = true
      end
    end

    # What a server of this port announces at protocol 30, which is rsync's
    # own formula over the letters the client sent: the two symlink flags
    # unconditionally, because this port sets a link's own stamp, the safe
    # end-of-file-list marker, the xattr optimization it does not want, and
    # the checksum seed order it computes. `VARINT_FLIST_FLAGS` follows the
    # `v` letter, because that letter is what asks for the name lists the
    # flag word travels with (and what turns the file-list flag word itself
    # into one byte-reduced integer, which both roles already read). Every
    # other letter names a format this port would misread, so the matching
    # flag is never announced and the peer leaves that format alone: no id-0
    # names and no inplace-partial handling.
    #
    # `CF_INC_RECURSE` is the one flag whose *two* halves have to agree, and
    # both read the same predicate. The client's `i` letter is the whole
    # question (`CompatFlags.asks_inc_recurse?`, rsync's own test in
    # `set_allow_inc_recurse()`), and the session was built from that answer,
    # so a session that never asked still refuses the flag in
    # `Session#supported_flags` and is answered with one whole list. When the
    # two do agree this side then speaks the chunked framing in whichever role
    # the command line named: a sending server writes the chunks (`Sender`), a
    # receiving server reads them (`Receiver`).
    private def server_flags(session : Session, capabilities : String) : UInt32
      flags = CompatFlags::SYMLINK_TIMES | CompatFlags::SYMLINK_ICONV
      flags |= CompatFlags::SAFE_FLIST if capabilities.includes?('f')
      flags |= CompatFlags::AVOID_XATTR_OPTIM if capabilities.includes?('x')
      flags |= CompatFlags::CHKSUM_SEED_FIX if capabilities.includes?('C')
      if CompatFlags.asks_negotiate_names?(capabilities) && session.negotiates_names?
        flags |= CompatFlags::VARINT_FLIST_FLAGS
      end
      if session.inc_recurse_requested? && CompatFlags.asks_inc_recurse?(capabilities)
        flags |= CompatFlags::INCREMENTAL
      end
      flags
    end

    # The checksum names this side offers, strongest first, in the order rsync's
    # own table lists them. The order is the whole protocol: both ends pick the
    # first name in *their own* list that the peer also offered, so two lists
    # in different orders settle on different digests and the transfer
    # desynchronises at the first checksum. rsync's table also carries `sha1`
    # and `none`, which this port has no digest for and never offers, and
    # `xxhash`, an alias for `xxh64` that its own list never writes.
    CHECKSUM_MENU = "xxh128 xxh3 xxh64 md5 md4"

    # The compression names this side offers, most preferred first, in the
    # order rsync lists its own. zstd and lz4 come from pure-Crystal shards;
    # zlibx and zlib are left out of a build compiled with `-Dno_zlib`.
    {% if flag?(:no_zlib) %}
      COMPRESSION_MENU = "zstd lz4"
    {% else %}
      COMPRESSION_MENU = "zstd lz4 zlibx zlib"
    {% end %}

    # The checksum and compression names, ported from `negotiate_the_strings()`:
    # each side writes its own list first and then reads the peer's, so neither
    # waits on the other's write. The lists only travel when the peer announced
    # the varint flag word, which is what the `v` capability turns on.
    #
    # Which of the two lists this side writes depends on what it has to agree
    # on: a named `--checksum-choice` or `--compress-choice` skips its list,
    # because rsync forwards the name on the peer's command line and both ends
    # then already know. Reading follows the same rule, since the peer skipped
    # the same list for the same reason.
    private def negotiate_strings(session : Session) : Nil
      # An explicit `--compress-choice` travels on the peer's command line and
      # needs no name list, so it is applied whatever the peer announced: this
      # port's own server never announces the varint flag word, and the two
      # ends still have to agree on the named stream.
      apply_explicit_compression(session)

      return unless session.varint_flist_flags?

      wire = session.wire
      if session.negotiates_checksum?
        wire.write_vstring(session.recording? ? session.recorded_checksum_menu : CHECKSUM_MENU)
      end
      negotiated = session.wants_compression? && session.compression_choice.nil?
      if negotiated
        wire.write_vstring(session.recording? ? Session::RECORDED_COMPRESSION_MENU : offered_menu)
      end

      return settle_recorded_methods(session, negotiated) if session.recording?

      settle_checksum(session) if session.negotiates_checksum?

      return unless session.compression_choice.nil?
      return unless session.wants_compression?

      compressions = offered(wire, "compression")
      method = pick_compression(compressions)
      unless method
        raise ProtocolError.new(
          "peer offers no compression method this port writes " \
          "(it offered #{compressions.inspect})")
      end

      session.compression = method
    end

    # Applies a named compression method before any name list is read or
    # written, since the peer's command line already named it to both ends.
    # The server calls it below protocol 30 too, where no list follows.
    private def apply_explicit_compression(session : Session) : Nil
      if choice = session.compression_choice
        session.compression = choice
      end
    end

    # The methods a recording runs with, which are pinned rather than
    # negotiated: the two lists above hold one name each, so the peer settles on
    # that name, and this side has to settle on it too rather than on its own
    # first preference. The peer's lists are still read, because they are on the
    # wire whatever this side does with them.
    private def settle_recorded_methods(session : Session, negotiating : Bool) : Nil
      wire = session.wire
      offered(wire, "checksum") if session.negotiates_checksum?
      offered(wire, "compression") if negotiating
      if session.negotiates_checksum?
        session.settle_checksum(Checksum::Algorithm.for(session.protocol))
      end
      session.settle_compression(Compression::Zlib) if negotiating
    end

    # Reads the peer's checksum list and settles on the first name in this
    # side's menu that also appears in it, which is rsync's rule for both
    # directions: each end picks its own most-preferred name the other offered,
    # so two lists in the table's order converge. A peer that shares no name
    # with this side describes a digest neither can compute the other's way, so
    # the run stops before a byte of file data is written.
    private def settle_checksum(session : Session) : Nil
      checksums = offered(session.wire, "checksum")
      CHECKSUM_MENU.split(/\s+/).each do |name|
        next unless offers?(checksums, name)

        algorithm = Checksum::Algorithm.parse(name)
        next unless algorithm

        session.settle_checksum(algorithm)
        return
      end

      raise ProtocolError.new(
        "peer and this port share no checksum (this side offers " \
        "#{CHECKSUM_MENU.inspect}, the peer offered #{checksums.inspect})")
    end

    # rsync's rule: both sides take the first name in the *client's* list that
    # the peer also offered, which for this port is its own menu order. A name
    # this side cannot write is never offered, so it can never be picked.
    private def pick_compression(peer : String) : Compression?
      offered_menu.split(/\s+/).each do |name|
        next unless names?(peer, name)

        case name
        when "zstd"  then return Compression::Zstd
        when "lz4"   then return Compression::Lz4
        when "zlibx" then return Compression::Zlibx
        when "zlib"  then return Compression::Zlib
        end
      end

      nil
    end

    # The menu this side offers: every method is always writable, since zstd
    # and lz4 are pure-Crystal shards.
    private def offered_menu : String
      COMPRESSION_MENU
    end

    # The peer's list of names, as text. A list longer than the format carries
    # is refused by `Wire`, so this cannot grow without bound.
    private def offered(wire : Wire, what : String) : String
      menu = String.new(wire.read_vstring)
      raise ProtocolError.new("peer offered an empty #{what} list") if menu.empty?

      menu
    end

    private def names?(menu : String, name : String) : Bool
      menu.split(/\s+/).includes?(name)
    end

    # Whether the peer's list offers `name`. rsync resolves its own aliases
    # while it parses a list, so `xxhash` counts as `xxh64`: its own lists
    # write the primary name, but a peer that writes the alias is offering the
    # same digest and refusing it would settle on a weaker one than both ends
    # can compute.
    private def offers?(menu : String, name : String) : Bool
      return true if names?(menu, name)
      return names?(menu, "xxhash") if name == "xxh64"

      false
    end
  end
end
