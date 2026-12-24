module OpenRsyncCrystalCore
  # Base class for every error this shard raises, so callers can rescue the
  # whole library with one clause.
  class Error < Exception
  end

  # Raised when a peer sends something the protocol does not allow.
  class ProtocolError < Error
  end

  # Raised when a pulling client refuses a name the peer offered, because no
  # argument asked for it or this side's own filter rules exclude it (the
  # CVE-2022-29154 checks, see `RequestedNames`). Stock's client exits with
  # RERR_UNSUPPORTED (4) for these, not RERR_PROTOCOL (2), so a caller maps it
  # with `exit_status`, which the server role uses too.
  class RefusedName < ProtocolError
    # RERR_UNSUPPORTED, the status stock's client settles on for a refused name.
    def exit_status : Int32
      Server::EXIT_UNSUPPORTED
    end
  end

  # Raised when a directory the destination needs cannot be made, or a name the
  # destination was given cannot be reached: a missing parent, a component that
  # is not a directory, a directory the file system refuses. The status is
  # rsync's RERR_FILEIO (11), which `exit_status` names for a caller. It wraps a
  # `File::Error`, which is an `IO::Error`, and that is why it is an `Error` of
  # its own: a transport that classifies stream failures would otherwise take it
  # for the peer going away.
  class LocalFileError < Error
    def exit_status : Int32
      Server::EXIT_FILEIO
    end
  end

  # Raised when more than one entry arrives for a destination that is an
  # existing file that is not a directory. Stock refuses that before it asks
  # the peer for any data: `ERROR: destination must be a directory when copying
  # more than 1 file`, with RERR_FILESELECT (3). It is not a protocol error, the
  # peer did nothing wrong, so it is an `Error` of its own.
  class DestinationNotDirectory < Error
    def exit_status : Int32
      Server::EXIT_FILESELECT
    end
  end

  # Raised when the read side of the wire fails: a stream deadline fired or
  # the stream itself broke. The `cause` is the underlying IO failure, so a
  # caller can tell a deadline it set from a peer that went away.
  class StreamError < Error
  end

  # Raised from the wire once a run was asked to stop (`Wire#stop`,
  # `Session#stop`, `Server#stop`), in place of whatever the stream would have
  # said. It is a `StreamError`: a stopped run ends the way one whose
  # connection closed does, through the same error path, so a temporary file
  # is kept or removed exactly as it is then. A caller that wants to tell the
  # two apart rescues this class first.
  class Stopped < StreamError
  end

  # Raised when a filter rule cannot be understood.
  class FilterError < Error
  end

  # Raised when a source file cannot be read to the end it was listed with: it
  # shrank under the walk, or a read failed. The sender treats it as one entry
  # it could not send rather than as the end of the transfer, so the peer is
  # told to ask for that file again.
  class SourceShrank < Error
  end

  # Raised when a copy this side holds ended before the length it measured: it
  # shrank while its block sums were being built. The copy is no basis, and
  # the file is asked for without one.
  class BasisShrank < Error
  end

  # Raised when the file system refuses the bytes of a received file (a full
  # disk, a quota, a device error). It is a `File::Error` so the server role
  # answers it with rsync's exit 11, and a class of its own so the receiver's
  # handlers for "this one entry could not be written" can tell it from those:
  # a write that failed ends the run, as in rsync ("write failed on ...").
  class WriteFailure < File::Error
  end

  # Raised when a streaming digest is used after it has been finalized.
  class FinalizedError < Error
  end
end
