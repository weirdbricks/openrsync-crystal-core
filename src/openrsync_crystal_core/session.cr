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
    INC_RECURSE         = 1_u32 << 0
    SYMLINK_TIMES       = 1_u32 << 1
    SYMLINK_ICONV       = 1_u32 << 2
    SAFE_FLIST          = 1_u32 << 3
    AVOID_XATTR_OPTIM   = 1_u32 << 4
    CHKSUM_SEED_FIX     = 1_u32 << 5
    INPLACE_PARTIAL_DIR = 1_u32 << 6
    VARINT_FLIST_FLAGS  = 1_u32 << 7
    ID0_NAMES           = 1_u32 << 8

    # The letters this port puts in `-e` at protocol 30: `f` for the safe
    # end-of-file-list marker, `x` for the xattr hard-link optimization it does
    # not want, and `C` for the checksum seed order it computes. Every other
    # letter names a feature this port does not implement, and leaving it out
    # is what keeps the peer from announcing it.
    CAPABILITIES = "fxC"

    # The flags a peer may announce and this port can honour. The two symlink
    # flags are tolerated because a stock server sets them regardless of the
    # client's letters and neither changes a byte this side reads. Anything
    # else would change the format of something this port parses.
    SUPPORTED = SYMLINK_TIMES | SYMLINK_ICONV | SAFE_FLIST |
                AVOID_XATTR_OPTIM | CHKSUM_SEED_FIX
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

    def initialize(@wire : Wire, @local_version : Int32 = DEFAULT_PROTOCOL)
      unless SUPPORTED_MIN <= @local_version <= SUPPORTED_MAX
        raise ArgumentError.new(
          "protocol #{@local_version} is not one this port speaks " \
          "(#{SUPPORTED_MIN}..#{SUPPORTED_MAX})")
      end

      @protocol = @local_version
      @remote_version = 0
      @seed = 0
      @compat_flags = 0_u32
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

      unsupported = flags & ~CompatFlags::SUPPORTED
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

    # The strong checksum this session speaks.
    def checksum_algorithm : Checksum::Algorithm
      Checksum::Algorithm.for(@protocol)
    end

    # Whether the seed is hashed after a file's data rather than before it,
    # which is a capability both sides announce rather than a protocol rule.
    def proper_seed_order? : Bool
      !(@compat_flags & CompatFlags::CHKSUM_SEED_FIX).zero?
    end

    # The seed a transfer's strong checksums mix in, or nil. Below protocol 30
    # it is the handshake's seed, hashed before the data as the MD4
    # implementation always did. A protocol-30 peer that announced
    # `CF_CHKSUM_SEED_FIX` drops it entirely: rsync 3.5's own sender showed a
    # file's digest to be its bare hash there, with no seed in front or behind.
    # Without the flag the old order stays.
    def checksum_seed : Int32?
      proper_seed_order? ? nil : @seed
    end

    # The seed a block checksum mixes in. Blocks always carry it, unlike the
    # file digest a fixed protocol-30 peer computes seedless.
    def block_seed : Int32?
      @seed
    end

    # Whether a block checksum hashes the seed before the block. That is the
    # order a protocol-30 peer with `CF_CHKSUM_SEED_FIX` uses; below 30 the
    # seed follows the block.
    def block_seed_first? : Bool
      proper_seed_order?
    end

    # Whether the file list closes with the end-of-list marker that can carry
    # an I/O error count, instead of a bare zero. It is a capability below
    # protocol 31 and a rule from it: rsync's `use_safe_inc_flist` reads
    # `CF_SAFE_FLIST || protocol_version >= 31`, so a peer at 31 or above
    # writes that marker whether or not either side asked.
    def safe_flist? : Bool
      @protocol >= 31 || !(@compat_flags & CompatFlags::SAFE_FLIST).zero?
    end

    # Whether both sides speak the byte-reduced file-list flag word. This port
    # never advertises it, so it is only ever false here; the accessor exists
    # so the encoder asks the session instead of assuming.
    def varint_flist_flags? : Bool
      !(@compat_flags & CompatFlags::VARINT_FLIST_FLAGS).zero?
    end

    # The `-e` capability string for the remote command line, or nil below
    # protocol 30 where rsync does not send one.
    def self.capability_string(protocol : Int32) : String?
      return if protocol < 30

      "e.#{CompatFlags::CAPABILITIES}"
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
    # compatibility flags and the seed.
    def client(session : Session) : Nil
      session.wire.write_int(session.local_version)
      remote_version = session.wire.read_int
      session.negotiate(remote_version)

      if session.protocol >= 30
        flags = session.wire.read_varint.to_u32
        session.negotiate_flags(flags)
        refuse_negotiated_strings(session)
      end

      session.seed = session.wire.read_int
      session.wire.multiplex_reads = true
      # From protocol 30 the client frames what it writes as well: the peer's
      # receiving side turns multiplexed reads on before it reads the filter
      # list, so a raw write there would be read as a frame header.
      session.wire.multiplex_writes = true if session.protocol >= 30
      # From here on the peer frames everything it writes, so a fiber can
      # drain it while this side is busy with a file.
      session.wire.start_reader
    end

    # Server side: reads the client's version, then answers with ours. From
    # protocol 30 the flags follow the versions and the seed comes last.
    # `seed` comes from the caller so a transfer can be replayed.
    def server(session : Session, seed : Int32) : Nil
      remote_version = session.wire.read_int
      session.wire.write_int(session.local_version)
      session.negotiate(remote_version)

      if session.protocol >= 30
        flags = server_flags
        session.negotiate_flags(flags)
        session.wire.write_varint(flags.to_i32)
      end

      session.wire.write_int(seed)
      session.seed = seed
      session.wire.multiplex_writes = true
      # Symmetric to the client: from protocol 30 the peer frames its writes
      # too, so this side reads frames from here on.
      session.wire.multiplex_reads = true if session.protocol >= 30
    end

    # What a server of this port announces at protocol 30: the seed order it
    # computes and the safe end-of-list marker it writes, since either side may
    # be the one sending a file list.
    private def server_flags : UInt32
      CompatFlags::CHKSUM_SEED_FIX | CompatFlags::SAFE_FLIST
    end

    # The negotiated checksum and compression strings only travel when the
    # server announced the byte-reduced file-list flags, which it does only if
    # the client advertised `v`. This port never does, so seeing the flag would
    # mean the peer is about to send a string this side cannot parse.
    private def refuse_negotiated_strings(session : Session) : Nil
      return unless session.varint_flist_flags?

      raise ProtocolError.new(
        "peer opened checksum negotiation this port did not ask for")
    end
  end
end
