# Single entry point for the spec suite.
#
# minitest registers tests in-process and runs them from an `at_exit` hook, so
# one file has to require every spec: add a require here when adding a spec.
require "./spec_helper"
require "./md4_spec"
require "./checksum_spec"
require "./rolling_checksum_spec"
require "./mplex_spec"
require "./wire_spec"
require "./file_list_spec"
require "./files_from_spec"
require "./local_tree_spec"
require "./file_identity_spec"
require "./delete_spec"
require "./hard_links_spec"
require "./session_spec"
require "./blocks_spec"
require "./server_args_spec"
require "./transport_spec"
require "./rmatch_spec"
require "./filter_rule_spec"
require "./rules_spec"
require "./interop_spec"
