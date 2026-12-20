# A stand-in for `ssh` that cuts the peer's answer short: it runs the command
# it is given (the host argument is dropped, as the other stand-ins do), passes
# the client's bytes to it and the first `OPENRSYNC_CUT` bytes of its output
# back, then kills it. The pulling side then sees a connection that ended in
# the middle of a file, which is how the specs leave a partial file or a
# holding directory behind.
cut = (ENV["OPENRSYNC_CUT"]? || "1500000").to_i

command = ARGV[1..].join(' ')
child = Process.new("/bin/sh", ["-c", command], input: Process::Redirect::Pipe,
  output: Process::Redirect::Pipe, error: Process::Redirect::Inherit)

spawn do
  IO.copy(STDIN, child.input)
rescue IO::Error
ensure
  child.input.close rescue nil
end

buffer = Bytes.new(65_536)
sent = 0
while sent < cut
  count = child.output.read(buffer[0, Math.min(buffer.size, cut - sent)])
  break if count == 0

  STDOUT.write(buffer[0, count])
  STDOUT.flush
  sent += count
end
child.terminate rescue nil
exit 0
