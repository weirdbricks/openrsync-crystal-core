# A child process for the DP-3 specs (`spec/native_dlopen_spec.cr`): reports
# the absolute path the libxxhash probe resolved on this process, or the word
# ABSENT when the host does not carry the library. The spec builds this with
# `-Dallow_native_dlopen` and runs it with a planted `LD_LIBRARY_PATH`, which
# the spec process itself cannot change after it started.
#
# It requires only the files the probe touches, so the build is small.
require "../../src/openrsync_crystal_core/errors"
require "../../src/openrsync_crystal_core/xxhash"
require "../../src/openrsync_crystal_core/native_library"
require "../../src/openrsync_crystal_core/libxxhash"

path = OpenRsyncCrystalCore::LibXxhash.resolved_path
puts path || "ABSENT"
