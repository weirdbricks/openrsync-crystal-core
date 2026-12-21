# Fake ssh: drop ssh's own options and the host, run the rest through sh.
args = ARGV.dup
while word = args.first?
  break unless word.starts_with?('-')
  args.shift
  break if word == "--"
  args.shift if word.in?("-l", "-p", "-o", "-i", "-F")
end
args.shift
Process.exec("/bin/sh", ["-c", args.join(' ')])
