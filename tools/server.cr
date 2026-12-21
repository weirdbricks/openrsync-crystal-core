# Runs this port as the remote server, the way `rsync --server` is run.
require "../src/openrsync_crystal_core"

exit OpenRsyncCrystalCore::Server.new(ARGV, STDIN, STDOUT, STDERR).run
