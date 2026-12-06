module OpenRsyncCrystalCore
  # Base class for every error this shard raises, so callers can rescue the
  # whole library with one clause.
  class Error < Exception
  end

  # Raised when a streaming digest is used after it has been finalized.
  class FinalizedError < Error
  end
end
