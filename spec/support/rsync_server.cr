# The peer a stock rsync client talks to in the interop specs: this shard's
# server entry point as a program.
#
# The specs build this file into a temporary directory and hand the client its
# path through `--rsync-path`, so what they exercise is the library's own
# server role and not a second implementation of one. Nothing here may do more
# than pass the command line on and exit with the status the server settled
# on.
require "../../src/openrsync_crystal_core"

exit OpenRsyncCrystalCore::Server.run(ARGV)
