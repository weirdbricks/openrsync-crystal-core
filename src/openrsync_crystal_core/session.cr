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
  # The negotiated parameters of one transfer: the stream both sides share and
  # what the handshake settled on, ported from the preamble of openrsync
  # `client.c` and `server.c`.
  class Session
    # Protocol version this port speaks. The reference rsync negotiates down
    # to the older side; this port does not: #negotiate refuses a peer older
    # than itself, so every transfer speaks this version.
    PROTOCOL = 27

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

    # Protocol version the peer announced.
    getter remote_version : Int32

    # Checksum seed chosen by the server, mixed into every strong checksum.
    getter seed : Int32

    def initialize(@wire : Wire, @local_version : Int32 = PROTOCOL)
      @remote_version = 0
      @seed = 0
    end

    # The version both sides will speak, once the handshake is done: negotiate
    # refuses a peer older than us, so this is always the version we
    # announced, whatever newer one the peer offered.
    def protocol : Int32
      @local_version
    end

    # Records what the peer announced. A peer older than us cannot be talked
    # to: every frame we send assumes our own version's layout.
    def negotiate(remote_version : Int32, seed : Int32) : Nil
      if remote_version < MIN_PROTOCOL || remote_version > MAX_PROTOCOL
        raise ProtocolError.new(
          "remote protocol #{remote_version} is not an rsync protocol " \
          "(expected #{MIN_PROTOCOL}..#{MAX_PROTOCOL})")
      end
      if remote_version < @local_version
        raise ProtocolError.new(
          "remote protocol #{remote_version} is older than our own #{@local_version}")
      end

      @remote_version = remote_version
      @seed = seed
    end
  end

  # The opening exchange of every rsync connection, ported from the preamble
  # of openrsync `client.c` and `server.c`.
  #
  # The client states its version and the server answers with its own version
  # and the checksum seed. Only then does framing start, and only the server
  # frames its writes at this protocol, so a client reads framed messages but
  # writes raw ones.
  module Handshake
    extend self

    # Client side: announces our version, then learns the peer's version and
    # the seed.
    def client(session : Session) : Nil
      session.wire.write_int(session.local_version)
      remote_version = session.wire.read_int
      seed = session.wire.read_int

      session.negotiate(remote_version, seed)
      session.wire.multiplex_reads = true
      # From here on the peer frames everything it writes, so a fiber can
      # drain it while this side is busy with a file.
      session.wire.start_reader
    end

    # Server side: reads the client's version, then answers with ours and the
    # seed. `seed` comes from the caller so a transfer can be replayed.
    def server(session : Session, seed : Int32) : Nil
      remote_version = session.wire.read_int
      session.wire.write_int(session.local_version)
      session.wire.write_int(seed)

      session.negotiate(remote_version, seed)
      session.wire.multiplex_writes = true
    end
  end
end
