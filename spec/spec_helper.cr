require "minitest/autorun"
require "../src/openrsync_crystal_core"

# Shorthands for the specs; the library keeps everything under one namespace.
alias Checksum = OpenRsyncCrystalCore::Checksum
alias MD4 = OpenRsyncCrystalCore::MD4
alias RollingChecksum = OpenRsyncCrystalCore::RollingChecksum

# A duplex stream over two one-way IOs, standing in for a socket. A spec that
# drives a peer in a fiber puts one of these on each end of a pair of pipes.
class SpecDuplex < IO
  def initialize(@input : IO, @output : IO)
  end

  def read(slice : Bytes) : Int32
    @input.read(slice)
  end

  def write(slice : Bytes) : Nil
    @output.write(slice)
  end

  def close : Nil
    @input.close
    @output.close
  end
end
