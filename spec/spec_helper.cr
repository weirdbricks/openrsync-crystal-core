require "minitest/autorun"
require "../src/openrsync_crystal_core"

# Shorthands for the specs; the library keeps everything under one namespace.
alias Checksum = OpenRsyncCrystalCore::Checksum
alias MD4 = OpenRsyncCrystalCore::MD4
alias RollingChecksum = OpenRsyncCrystalCore::RollingChecksum
