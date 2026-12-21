# Runs a fixed list of option sets (cases.txt), each twice (a second run should
# be quiet), by stock and by the port. The mode says which half is the port:
# `srv` is a stock client with the port's server, `cli` is the port's CLI with a
# stock server.
#
#   cases tree               builds the master tree, once
#   cases srv|cli PART OF    runs every OF-th case from PART (0-based) and
#                            writes $FUZZ_ROOT/cases-MODE-PART.txt
#
# In cases.txt `@` stands for the work directory and, inside a filter or a
# format, `_` stands for a space.
require "digest/md5"

ROOT = ENV["FUZZ_ROOT"]? || abort "set FUZZ_ROOT to a scratch directory"
BIN  = File.dirname(Process.executable_path || abort "no path to this program")
DIR  = "#{ROOT}/c"

CASES = {{ read_file("#{__DIR__}/cases.txt") }}.lines.map(&.strip).reject(&.empty?)
NOW   = Time.utc.to_unix

def sh(cmd : String) : Nil
  Process.run("/bin/sh", ["-c", "umask 022; " + cmd], output: STDERR, error: STDERR)
end

def build(d : String) : Nil
  sh <<-SH
    mkdir -p #{d}/src/sub/deep/er #{d}/src/empty #{d}/src/ro #{d}/src/dir2/n #{d}/dst #{d}/alt/sub #{d}/alt2 #{d}/tmp; cd #{d}/src
    echo hello >a.txt; echo 'int x;' >x.c; echo y >sub/x.c; echo z >sub/deep/x.c; echo w >sub/deep/er/w.txt; echo up >UPPER; echo q >'a?b'; echo q >axb
    seq 1 9000 >big; seq 1 300 >mid; head -c 1000 big >k1; head -c 1024 big >k1b; head -c 1025 big >k1c; : >zero; dd if=/dev/zero of=sparse bs=1k count=200 2>/dev/null; echo end >>sparse
    ln -s a.txt link; ln -s /etc/passwd abs; ln -s ../.. sub/up; ln -s nowhere dangling; ln -s sub dirlink
    ln big sub/bighard; ln mid sub/deep/midhard; ln mid ro/midhard; mkfifo pipe; echo o >sub/core; echo o >sub/t.o; echo '*.txt' >sub/.cvsignore
    printf -- '- *.c\n+ keep\n' >sub/.rules; printf 'w.txt axb\n' >.words; printf -- '- er\n' >sub/deep/.rsync-filter; printf -- '- UPPER\n' >.rsync-filter
    chmod 600 mid; chmod 755 x.c;  echo n >dir2/n/n; echo r >ro/r
    find . -exec touch -h -d '2020-02-02 02:02:02.5' {} +; chmod 555 ro
    cd ..; cp -a src/. alt/; echo changed >alt/x.c; cp -a src/a.txt alt2/; chmod 755 alt/ro
    cp -a src/. dst/; chmod 755 dst/ro; cd dst; rm -rf dir2 sub/deep/x.c UPPER; echo old >x.c; touch -d 2030-01-01 k1; seq 1 8000 >big; echo extra >extra.c; mkdir gone; echo g >gone/g.c; echo g >gone/g; chmod 640 zero; rm link; ln -s zero link; echo hellq >k1b; mkdir axb.d; rm axb; mkdir axb; touch -d '2020-02-02 02:02:05' mid; ln a.txt extrahard
    cd ..; printf 'sub/deep/x.c\nx.c\n./a.txt\n/sub/x.c\ndir2/\nempty\nnope\nsub/../k1\n' >list; printf 'sub/deep/x.c\\0x.c\\0' >list0; printf -- '- k1*\n# c\n; d\n\n+ *.txt\n- sub/deep/\n' >rules
    touch -h -d '2021-01-01' dst
    SH
end

# What the tree under *root* holds, a line for each name.
def snap(root : String, rel = "", acc = [] of String, ino = {} of UInt64 => String) : Array(String)
  Dir.children(root).sort!.each do |child|
    path, name = "#{root}/#{child}", "#{rel}#{child}"
    LibC.lstat(path, out st)
    acc << describe(path, name, st, ino)
    readable_dir = st.st_mode & 0o170000 == 0o040000 && st.st_mode & 0o500 == 0o500
    snap(path, name + "/", acc, ino) if readable_dir
  end
  acc
end

def describe(path : String, name : String, st : LibC::Stat, ino : Hash(UInt64, String)) : String
  t = (st.st_mtim.tv_sec - NOW).abs < 86_400 ? "now" : "#{st.st_mtim.tv_sec}.#{st.st_mtim.tv_nsec}"
  line = "#{name} #{st.st_mode.to_s(8)} #{t} g#{st.st_gid}"
  case st.st_mode & 0o170000
  when 0o100000 then line + describe_file(path, name, st, ino)
  when 0o120000 then line + " -> #{File.readlink(path)}"
  else               line
  end
end

def describe_file(path : String, name : String, st : LibC::Stat, ino : Hash(UInt64, String)) : String
  # A batch or a log holds times and versions of its own.
  return " (content not compared)" if name.starts_with?("batch") || name.starts_with?("log")
  data = File.read(path) rescue "?"
  line = " #{st.st_size} #{Digest::MD5.hexdigest(data)[0, 6]}"
  line += " =#{ino[st.st_ino.to_u64] ||= name}" if st.st_nlink > 1
  line += " sparse" if st.st_size > 100_000 && st.st_blocks < 100
  line
end

def clean(text : String) : Array(String)
  text.scrub.lines.reject(&.matches?(/^(sent|total size|sending|receiving|opening|building|created|delta-|total:|skipping non-regular|cannot delete non-empty|done|\(new\)|\s*$)/)).sort!
end

record Ran, code : Int32, output : Array(String), errors : String, tree : Array(String)

# The client's words up to the sources: the case's own, and `-i` where the
# client can report it.
def client_words(opts : String, push : Bool, port : String, work : String) : Array(String)
  words = opts.split(" ").map do |word|
    word = word.gsub("@/", "#{work}/")
    word.matches?(/filter=|format=/) ? word.gsub("_", " ") : word
  end
  own_output = opts.includes?("list-only") || opts.includes?("out-format") || opts.includes?("-q")
  words << "-i" unless own_output || (port == "cli" && push)
  (port == "cli" ? ["#{BIN}/port-cli", "--protocol=31"] : ["rsync"]) + words
end

# Runs one case twice on a fresh copy of the master tree.
def one(opts : String, push : Bool, port : String, tag : String) : Array(Ran)
  work = "#{DIR}/#{tag}/w"
  server = port == "srv" ? "#{BIN}/port-server" : "rsync"
  srcs = ["src/"]
  srcs += ["src/gone", "src/extra.c"] if opts.includes?("missing-args")
  srcs = srcs.map { |src| "h:#{work}/#{src}" } unless push
  dst = push ? "h:#{work}/dst/" : "dst/"
  argv = ["-k", "1", "9"] + client_words(opts, push, port, work) +
         ["-e", "#{BIN}/lsh", "--rsync-path=#{server}"] + srcs + [dst]
  sh "chmod -R u+rwX #{DIR}/#{tag} 2>/dev/null; rm -rf #{DIR}/#{tag}; mkdir -p #{DIR}/#{tag}; cp -a #{DIR}/master #{work}"
  Array.new(2) do
    output, errors = IO::Memory.new, IO::Memory.new
    status = Process.run("timeout", argv, chdir: work, output: output, error: errors, env: {"LC_ALL" => "C.UTF-8"})
    Ran.new(status.normal_exit? ? status.exit_code : -1, clean(output.to_s), errors.to_s.scrub, snap(work))
  end
end

def differences(stock : Ran, port : Ran, with_output : Bool) : Array(String)
  found = [] of String
  found << "exit #{stock.code}/#{port.code}" if stock.code != port.code
  (stock.tree - port.tree).first(4).each { |line| found << "  stock #{line}" }
  (port.tree - stock.tree).first(4).each { |line| found << "  port  #{line}" }
  if with_output
    (stock.output - port.output).first(4).each { |line| found << "  -out #{line[0, 160]}" }
    (port.output - stock.output).first(4).each { |line| found << "  +out #{line[0, 160]}" }
  end
  found
end

def last_errors(ran : Ran) : String
  ran.errors.lines.last(2).join(" | ")[0, 260]
end

def compare(io : IO, opts : String, push : Bool, mode : String, tag : String) : Nil
  # Both run at the same path, one after the other, so messages compare.
  stock = one(opts, push, "none", tag)
  port = one(opts, push, mode, tag)
  if port[0].errors.includes?("Try 'openrsync-crystal-cli --help'") && stock[0].code == 0
    io.puts "UNSUPPORTED(cli) #{opts}: #{port[0].errors.lines.first?.to_s[0, 150]}" if push
    return
  end
  2.times do |turn|
    found = differences(stock[turn], port[turn], mode == "srv" || !push)
    next if found.empty?
    io.puts "### #{push ? "push" : "pull"} run#{turn + 1} #{opts}", found.join('\n')
    io.puts "  err stock #{last_errors(stock[turn])}" unless stock[turn].errors.empty?
    io.puts "  err port  #{last_errors(port[turn])}" unless port[turn].errors.empty?
    break
  end
end

Dir.mkdir_p(DIR)
if ARGV == ["tree"]
  build("#{DIR}/master")
  exit
end
abort "usage: cases tree | cases srv|cli PART OF" unless ARGV.size == 3 && ARGV[0].in?("srv", "cli")
abort "run `cases tree` first" unless Dir.exists?("#{DIR}/master")
mode = ARGV[0]
part, parts = ARGV[1].to_i, ARGV[2].to_i
report = String.build do |io|
  CASES.each_with_index do |opts, i|
    next unless i % parts == part
    [true, false].each { |push| compare(io, opts, push, mode, "#{mode}#{part}") }
  end
end
File.write("#{ROOT}/cases-#{mode}-#{part}.txt", report)
puts "#{ROOT}/cases-#{mode}-#{part}.txt: #{report.lines.count(&.starts_with?("###"))} differences"
