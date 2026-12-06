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

    # Success message.
    Success = 100

    # File deleted on the peer.
    Deleted = 101

    # Peer did not send the file.
    NoSend = 102
  end
end
