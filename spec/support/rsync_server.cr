# The peer a stock rsync client talks to in the interop specs: this shard's
# server entry point as a program.
#
# The specs build this file into a temporary directory and hand the client its
# path through `--rsync-path`, so what they exercise is the library's own
# server role and not a second implementation of one. Nothing here may do more
# than pass the command line on and exit with the status the server settled on,
# apart from the one report a spec has no other way to read: the counters the
# role kept, written to the file `OPENRSYNC_SERVER_STATS` names.
require "../../src/openrsync_crystal_core"

server = OpenRsyncCrystalCore::Server.new(ARGV, STDIN, STDOUT, STDERR)
status = server.run

# A spec that wants to see *how* the list crossed — a chunked transfer and a
# single one look the same from the client's side — asks for the numbers here.
# Every line is `name=value`, so a spec reads the one it wants.
if path = ENV["OPENRSYNC_SERVER_STATS"]?
  begin
    File.open(path, "w") do |io|
      if sender = server.sender
        io.puts "role=sender"
        io.puts "chunks=#{sender.chunks_written}"
        io.puts "entries=#{sender.stats.total_files}"
        io.puts "files=#{sender.stats.files_transferred}"
        io.puts "matched=#{sender.stats.matched}"
        io.puts "unmatched=#{sender.stats.unmatched}"
        io.puts "list_bytes=#{sender.stats.file_list_size}"
        io.puts "build_ms=#{sender.stats.file_list_build_ms}"
      elsif receiver = server.receiver
        io.puts "role=receiver"
        io.puts "chunks=#{receiver.chunks_received}"
        io.puts "entries=#{receiver.stats.total_files}"
        io.puts "files=#{receiver.stats.files_transferred}"
        io.puts "list_bytes=#{receiver.stats.file_list_size}"
      else
        io.puts "role=none"
      end
    end
  rescue error : IO::Error
    # A report nobody can write is not a transfer that failed.
    STDERR.puts "could not write #{path}: #{error.message}"
  end
end

exit status
