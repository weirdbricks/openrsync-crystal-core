require "./openrsync_crystal_core/errors"
require "./openrsync_crystal_core/io_tag"
require "./openrsync_crystal_core/checksum"
require "./openrsync_crystal_core/rolling_checksum"
require "./openrsync_crystal_core/mplex"
require "./openrsync_crystal_core/wire"
require "./openrsync_crystal_core/blocks"
require "./openrsync_crystal_core/file_list"
require "./openrsync_crystal_core/session"
require "./openrsync_crystal_core/server_args"
require "./openrsync_crystal_core/md4"

# Independent Crystal port of the kristapsdz/openrsync protocol core.
#
# Nothing here talks to a transport: every entry point works on an `IO`, so
# the same code drives an ssh child, an SSM session, or a local `rsync
# --server` in tests.
module OpenRsyncCrystalCore
  VERSION = "0.1.0"
end
