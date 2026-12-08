module OpenRsyncCrystalCore
  # Message tags carried in the high byte of a multiplexed header, as in
  # openrsync's `enum iotag`. The wire byte is the member value plus
  # `Mplex::OFFSET`.
  enum IOTag
    # Ordinary protocol data.
    Data = 0

    # Transfer failure from the peer.
    ErrorXfer = 1

    # Informational message.
    Info = 2

    # Error from the peer (protocol 30+).
    Error = 3

    # Warning from the peer (protocol 30+).
    Warning = 4

    # A file has to be redone (rsync's `MSG_REDO`). Stock rsync sends this in
    # normal operation when a receiver's basis proved unusable, so a peer that
    # stops at an undefined tag would kill an otherwise healthy transfer.
    Redo = 9

    # Generic input/output error on the peer (rsync's `MSG_IO_ERROR`), again
    # sent in normal operation rather than only on a protocol violation.
    IOError = 22

    # Statistics the receiving side sends its generator, which stock rsync
    # emits at the end of every transfer. Nothing here acts on the numbers, but
    # the tag has to be known or a healthy peer's message reads as a protocol
    # failure.
    Stats = 10

    # The block-level statistics a protocol-33 receiver sends its sender
    # (`MSG_BLOCK_STATS`), one 64-bit count of 4 KiB blocks touched.
    BlockStats = 11

    # A do-nothing message, rsync's `MSG_NOOP`: the keep-alive a protocol-30
    # peer sends while it has nothing else to say.
    Noop = 42

    # The error exit a peer announces from protocol 31 on, so both sides agree
    # on the code (`MSG_ERROR_EXIT`).
    ErrorExit = 86

    # Success message.
    Success = 100

    # File deleted on the peer.
    Deleted = 101

    # Peer did not send the file.
    NoSend = 102
  end
end
