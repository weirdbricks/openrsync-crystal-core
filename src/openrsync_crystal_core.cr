require "./openrsync_crystal_core/errors"
require "./openrsync_crystal_core/io_tag"
require "./openrsync_crystal_core/checksum"
require "./openrsync_crystal_core/rolling_checksum"
require "./openrsync_crystal_core/mplex"
require "./openrsync_crystal_core/chunks"
require "./openrsync_crystal_core/wire"
require "./openrsync_crystal_core/compress"
require "./openrsync_crystal_core/stats"
require "./openrsync_crystal_core/itemized"
require "./openrsync_crystal_core/rmatch"
require "./openrsync_crystal_core/filter_rule"
require "./openrsync_crystal_core/rules"
require "./openrsync_crystal_core/blocks"
require "./openrsync_crystal_core/file_list"
require "./openrsync_crystal_core/idents"
require "./openrsync_crystal_core/files_from"
require "./openrsync_crystal_core/session"
require "./openrsync_crystal_core/server_args"
require "./openrsync_crystal_core/transport"
require "./openrsync_crystal_core/delete"
require "./openrsync_crystal_core/hard_links"
require "./openrsync_crystal_core/link_target"
require "./openrsync_crystal_core/sparse_writer"
require "./openrsync_crystal_core/receiver"
require "./openrsync_crystal_core/receiver_intake"
require "./openrsync_crystal_core/receiver_itemize"
require "./openrsync_crystal_core/sender"
require "./openrsync_crystal_core/transfer_options"
require "./openrsync_crystal_core/file_identity"
require "./openrsync_crystal_core/local_tree"
require "./openrsync_crystal_core/block_builder"
require "./openrsync_crystal_core/md4"

# Independent Crystal port of the kristapsdz/openrsync protocol core.
#
# Every protocol entry point works on an `IO`, so the same code drives an ssh
# child, an SSM session, or a local `rsync --server` in tests; the only
# process handling here is Transport, which builds none of the command lines.
module OpenRsyncCrystalCore
  VERSION = "0.1.0"
end
