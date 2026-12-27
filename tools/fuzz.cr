# Compares the port with stock rsync on random trees and options.
#
#   fuzz srv|cli SEED SECONDS        runs seeds from SEED on, drops options that
#                                    a difference does not need, and groups them
#                                    in $FUZZ_ROOT/out-MODE-SEED.txt
#   fuzz srv|cli SEED show [OPT...]  one case, tree kept; OPTs replace its options
#
# `srv` is a stock client with the port's server, `cli` is the port's CLI with a
# stock server. A seed stands for a tree and options only as long as the order
# of the random draws stays as it is. WORKERS (5) cases run at a time.
require "json"
require "digest/md5"

lib LibC
  fun mkfifo(path : Char*, mode : ModeT) : Int
  fun lsetxattr(path : Char*, name : Char*, value : Void*, size : SizeT, flags : Int) : Int
  fun llistxattr(path : Char*, list : Char*, size : SizeT) : SSizeT
  fun lgetxattr(path : Char*, name : Char*, value : Void*, size : SizeT) : SSizeT
  fun umask(mask : ModeT) : ModeT
end

abort "usage: fuzz srv|cli SEED SECONDS | fuzz srv|cli SEED show [OPT...]" unless ARGV.size >= 3 && ARGV[0].in?("srv", "cli")
ROOT  = ENV["FUZZ_ROOT"]? || abort "set FUZZ_ROOT to a scratch directory"
BIN   = File.dirname(Process.executable_path || abort "no path to this program")
MODE  = ARGV[0]
STOCK = MODE == "srv"
T0    = 1_700_000_000_i64
NAMES = ["a", "b", "c", "d", "e f", "x.txt", "y.o", "core", "é", "z~", ".hid", "[k]", "*s", "-dash", "a.b", "B", "back\\s", "#h", "foo.bak", "t1", "t2"]

class Rnd
  def initialize(seed : Int32)
    @r = Random::PCG32.new(seed.to_u64)
  end

  getter r

  def p(x : Float64) : Bool
    @r.rand < x
  end

  def pick(a)
    a[@r.rand(a.size)]
  end

  def int(a : Int32, b : Int32) : Int32
    @r.rand(a..b)
  end

  def shuffle(a)
    a.shuffle(@r)
  end
end

def dir?(p : String) : Bool
  !!File.info?(p, follow_symlinks: false).try(&.directory?)
end

def exists?(p : String) : Bool
  !!File.info?(p, follow_symlinks: false)
end

def stamp(p : String, s : Int64, ns : Int64 = 0_i64)
  t = StaticArray(LibC::Timespec, 2).new { v = LibC::Timespec.new; v.tv_sec = s; v.tv_nsec = ns; v }
  LibC.utimensat(-100, p, t, 0x100)
end

def rm(p : String)
  if dir?(p)
    unlock(p)
    Dir.children(p).each { |name| rm(File.join(p, name)) }
    Dir.delete(p)
  elsif exists?(p)
    File.delete(p)
  end
end

def unlock(p : String)
  File.chmod(p, 0o755)
  Dir.children(p).each { |name| q = File.join(p, name); unlock(q) if dir?(q) }
end

def walk(p : String, acc = [] of String) : Array(String)
  Dir.children(p).sort!.each { |name| q = File.join(p, name); acc << q; walk(q, acc) if dir?(q) }
  acc
end

def content(r : Rnd) : Bytes
  k = r.r.rand
  return Bytes.empty if k < 0.12
  return Bytes.new(r.int(1, 60)) { "abc\n".to_slice[r.r.rand(4)] } if k < 0.6
  return r.r.random_bytes(r.int(600, 5000)) if k < 0.75
  return Bytes.new(r.int(1, 70000)) if k < 0.85
  unit = r.r.random_bytes(700)
  Bytes.new(r.int(700, 80000)) { |i| unit[i % 700] }
end

def make(r : Rnd, root : String, depth = 0, files = [] of String)
  Dir.mkdir_p(root)
  r.shuffle(NAMES).first(r.int(1, depth < 2 ? 6 : 3)).each do |name|
    p = File.join(root, name)
    k = r.r.rand
    if k < 0.33 && depth < 3
      make(r, p, depth + 1, files)
    elsif k < 0.45
      File.symlink(r.pick(["a", "../b", "/etc/passwd", "nope", "c/d", "c", "../../x"]), p)
    elsif k < 0.49
      LibC.mkfifo(p, 0o644)
    elsif k < 0.58 && !files.empty?
      File.link(r.pick(files), p)
    else
      File.write(p, content(r))
      files << p
      File.chmod(p, r.pick([0o644, 0o600, 0o755, 0o444, 0o664, 0o700, 0o640, 0o666]))
      if r.p(0.08)
        v = Bytes.new(r.pick([1, 40, 100]), 118_u8)
        LibC.lsetxattr(p, "user.t", v.to_unsafe.as(Void*), v.size, 0)
      end
    end
  end
end

def dress(r : Rnd, root : String)
  walk(root).reverse_each do |path|
    s = T0 + r.pick([0, 0, 1, 2, 100, -5000])
    ns = r.pick([0_i64, 0_i64, 123456789_i64])
    File.chmod(path, r.pick([0o755, 0o755, 0o755, 0o700, 0o775, 0o750, 0o711])) if dir?(path)
    stamp(path, s, ns)
  end
  stamp(root, T0 + 5)
end

def cp(a : String, b : String)
  Process.run("cp", ["-a", a, b])
end

# Whether a directory between *root* and *path* is a symlink.
def through_link?(root : String, path : String) : Bool
  parent = root
  path[root.size + 1..].split('/')[..-2].any? do |name|
    parent = File.join(parent, name)
    File.symlink?(parent)
  end
end

def mutate(r : Rnd, src : String, dst : String)
  cp("#{src}/.", dst)
  unlock(dst)
  r.shuffle(walk(dst)).each do |path|
    # A parent may be a link by now, and removing through `..` takes the link.
    next if through_link?(dst, path) || !exists?(path)
    change(r, path)
  end
  r.int(0, 4).times do
    d = r.pick([dst] + walk(dst).select { |path| dir?(path) })
    p = File.join(d, r.pick(NAMES + ["extra", "ex2"]))
    next if exists?(p)
    r.p(0.3) ? (Dir.mkdir(p); File.write("#{p}/core", "q")) : File.write(p, "extra")
  end
end

# Leaves one name of the copy as it is, or removes, replaces or alters it.
def change(r : Rnd, p : String)
  k = r.r.rand
  if k < 0.36
    replace(r, p, k)
  elsif k < 0.45
    flip_bit(r, p)
  elsif k < 0.5
    File.chmod(p, r.pick([0o755, 0o700])) unless File.symlink?(p)
  elsif k < 0.55
    stamp(p, T0 + 1000)
  end
end

def replace(r : Rnd, p : String, k : Float64)
  rm(p)
  if k < 0.2
    # Gone.
  elsif k < 0.28
    File.write(p, content(r))
    stamp(p, T0 + r.pick([0, 50, -50]))
  elsif k < 0.32
    File.symlink(r.pick(["a", "b", ".."]), p)
  else
    Dir.mkdir(p)
    File.write("#{p}/in", "x")
  end
end

# Same size and time, other content: what only `-c` or `-I` sees.
def flip_bit(r : Rnd, p : String)
  info = File.info(p, follow_symlinks: false)
  return unless info.file?
  File.chmod(p, 0o644)
  b = File.read(p).to_slice.dup
  b[r.r.rand(b.size)] ^= 1 unless b.empty?
  File.write(p, b)
  stamp(p, info.modification_time.to_unix, info.modification_time.nanosecond.to_i64)
end

def attrs(p : String) : String
  buf = Bytes.new(4096)
  n = LibC.llistxattr(p, buf.to_unsafe.as(LibC::Char*), buf.size)
  return "" if n <= 0
  String.new(buf[0, n]).split('\0', remove_empty: true).sort!.join(',') do |a|
    v = Bytes.new(4096)
    m = LibC.lgetxattr(p, a, v.to_unsafe.as(Void*), v.size)
    "#{a}=#{m < 0 ? "?" : Digest::MD5.hexdigest(v[0, m])[0, 6]}"
  end
end

def snap(root : String) : Hash(String, String)
  first = {} of UInt64 => String
  seen = {} of String => String
  ([root] + walk(root)).each do |path|
    LibC.lstat(path, out st)
    rel = path == root ? "." : path[root.size + 1..]
    t = st.st_mtim.tv_sec > T0 + 1_000_000 ? "now" : "#{st.st_mtim.tv_sec - T0}.#{st.st_mtim.tv_nsec}"
    s = "#{st.st_mode.to_s(8)} #{t}"
    case st.st_mode & 0o170000
    when 0o100000
      sum = File.open(path) { |file| Digest::MD5.hexdigest(file.gets_to_end)[0, 8] } rescue "unreadable"
      s += " size=#{st.st_size} #{sum}"
      s += " link=#{first[st.st_ino.to_u64] ||= rel}" if st.st_nlink > 1
    when 0o120000 then s += " -> #{File.readlink(path)}"
    end
    x = attrs(path)
    s += " {#{x}}" unless x.empty?
    seen[rel] = s
  end
  seen
end

def options(r : Rnd) : Array(String)
  o = [r.pick(["-a", "-a", "-a", "-a", "-rl", "-rlt", "-rlptgoD", "-rltg", "-rl", "-rlpt", "-dlt"])]
  table = [{"-H", 0.25}, {"-X", 0.15}, {"-A", 0.08}, {"-c", 0.12}, {"-u", 0.1}, {"-I", 0.07}, {"-W", 0.1}, {"-S", 0.12}, {"-R", 0.12},
           {"-m", 0.12}, {"-O", 0.08}, {"-J", 0.06}, {"-K", 0.08}, {"-L", 0.05}, {"-k", 0.06}, {"-x", 0.03}, {"-C", 0.08}, {"--size-only", 0.06},
           {"--ignore-existing", 0.06}, {"--inplace", 0.12}, {"--copy-unsafe-links", 0.04}, {"--numeric-ids", 0.05},
           {"--no-implied-dirs", 0.04}, {"--fake-super", 0.06}, {"--checksum-choice=md5", 0.05},
           {"--max-size=3000", 0.05}, {"--min-size=10", 0.05}, {"--partial-dir=.pd", 0.05}, {"-n", 0.06}, {"--block-size=512", 0.06},
           {"--force", 0.06}, {"--preallocate", 0.03}, {"--fsync", 0.02}, {"--ignore-errors", 0.03}, {"--ignore-missing-args", 0.02},
           {"--delete-missing-args", 0.02}, {"--no-whole-file", 0.4}]
  if STOCK
    table += [{"-E", 0.06}, {"--existing", 0.05}, {"-y", 0.08}, {"--no-inc-recursive", 0.12}, {"-z", 0.12}, {"--munge-links", 0.04}, {"--chmod=u+w,go-r", 0.05},
              {"--delay-updates", 0.06}, {"--modify-window=1", 0.06}, {"--no-g", 0.05}, {"--no-p", 0.08}, {"--append", 0.03},
              {"--append-verify", 0.03}, {"--mkpath", 0.02}]
  else
    table += [{"--inc-recursive", 0.4}]
  end
  table.each { |(flag, probability)| o << flag if r.p(probability) }
  o << r.pick(["--delete", "--delete", "--delete-before", "--delete-during", "--delete-after", "--delete-delay", "--delete-excluded"]) if r.p(0.5)
  o << "--max-delete=#{r.int(0, 4)}" if r.p(0.05)
  if r.p(0.15)
    o << "-b"
    o << "--backup-dir=#{r.pick([".bk", "../bk", "bk/in"])}" if r.p(0.5)
    o << "--suffix=.sav" if r.p(0.4)
  end
  r.pick([0, 0, 0, 1, 1, 2, 3]).times do
    pat = r.pick(["*.o", "a", "/a", "b/", "*/c", "**/d", "x*", "c/**", "/b/***", "a/", ".*", "[a-c]", "z?", "/*/a", "back\\\\s", "\\*s", "*.txt", "core", "a/**/b", "t[12]", "/e f/"])
    o << r.pick(["--exclude=", "--include=", "--filter=P ", "--filter=H ", "--filter=S ", "--filter=R ", "--filter=-! ", "--filter=-p ", "--filter=-s ", "--filter=-r "]) + pat
  end

  o << r.pick(["--compare-dest", "--link-dest", "--copy-dest"]) + "=@/alt" if r.p(0.1)
  o << "--protocol=#{r.pick(STOCK ? [28, 29, 30, 31, 32, 32, 32] : [30, 30, 31, 31, 31, 32])}"
  o
end

record Ran, code : String, text : String, err : String

def run(argv : Array(String), cwd : String, home : String) : Ran
  so, se = IO::Memory.new, IO::Memory.new
  st = Process.run("timeout", ["-k", "1", "4"] + argv, chdir: cwd, env: {"LC_ALL" => "C.UTF-8", "HOME" => home}, output: so, error: se)
  code = st.normal_exit? ? st.exit_code.to_s : "signal"
  Ran.new(code == "124" ? "HANG" : code, so.to_s.scrub, se.to_s.scrub)
end

record Result, kinds : Array(String), opts : Array(String), srcs : Array(String), push : Bool, detail : String, err : String, unsupported : Bool

# The three trees a case starts from: the source, what the destination holds
# already and a basis directory.
def plant(r : Rnd, w : String) : Nil
  rm(w)
  Dir.mkdir_p("#{w}/m/src")
  make(r, "#{w}/m/src")
  dress(r, "#{w}/m/src")
  Dir.mkdir("#{w}/m/dst")
  mutate(r, "#{w}/m/src", "#{w}/m/dst") if r.p(0.75)
  Dir.mkdir("#{w}/m/alt")
  mutate(r, "#{w}/m/src", "#{w}/m/alt")
  stamp("#{w}/m/dst", T0 + 7)
end

def sources(r : Rnd, src : String, o : Array(String)) : Array(String)
  k = r.r.rand
  list = if k < 0.55
           ["src/"]
         elsif k < 0.7
           ["src"]
         elsif k < 0.8
           ["src/."]
         else
           named_sources(r, src, o)
         end
  list << "src/gone" if o.any?(&.ends_with?("missing-args"))
  list
end

def named_sources(r : Rnd, src : String, o : Array(String)) : Array(String)
  names = r.shuffle(Dir.children(src).sort!).first(r.int(1, 3))
  list = names.map { |name| "src/#{name}#{dir?("#{src}/#{name}") && r.p(0.3) ? "/" : ""}" }
  list = list.map(&.sub("src/", "src/./")) if o.includes?("-R") && r.p(0.6)
  list << "src/zz-missing" if r.p(0.1)
  list
end

# The command for one side of the comparison, with the trees in *d*.
def command(port : Bool, d : String, o : Array(String), srcs : Array(String), push : Bool) : Array(String)
  argv = [port && !STOCK ? "#{BIN}/port-cli" : "rsync"]
  argv << "--protocol=31" unless STOCK
  argv.concat(o.map(&.sub("=@/", "=#{d}/")))
  argv << "-i" if STOCK || !push
  argv << "-e" << "#{BIN}/lsh" << "--rsync-path=#{port && STOCK ? "#{BIN}/port-server" : "rsync"}"
  push ? argv + srcs + ["h:#{d}/dst/"] : argv + srcs.map { |src| "h:#{d}/#{src}" } + ["dst/"]
end

def attempt(seed : Int32, tag : String, given : Array(String)? = nil, keep = false) : Result
  r = Rnd.new(seed)
  w = "#{ROOT}/w/#{MODE}#{seed}#{tag}"
  plant(r, w)
  o = options(r)
  srcs = sources(r, "#{w}/m/src", o)
  push = r.p(0.5)
  o = given if given
  ran = [false, true].map do |port|
    # Both run at the same path, one after the other, so messages compare.
    d = "#{w}/x"
    rm(d)
    cp("#{w}/m", d)
    side = {run(command(port, d, o, srcs, push), d, w), snap(d)}
    if !port && side[0].code == "HANG" && !keep
      rm(w)
      return Result.new([] of String, o, srcs, push, "", "", false)
    end
    File.rename(d, "#{w}/#{port ? "port" : "ref"}") if keep
    side
  end
  rm(w) unless keep
  judge(ran[0], ran[1], o, srcs, push)
end

def judge(stock : {Ran, Hash(String, String)}, port : {Ran, Hash(String, String)},
          o : Array(String), srcs : Array(String), push : Bool) : Result
  a, b = stock[0], port[0]
  kinds = [] of String
  detail = String.build do |io|
    kinds << "exit #{a.code}/#{b.code}" if a.code != b.code
    kinds << "tree" if tree_differs?(io, stock[1], port[1])
    reports = STOCK || !push
    kinds << "itemize" if reports && o.none?(&.includes?("-dest=")) && output_differs?(io, a, b)
    io << "  stderr stock: " << a.err.strip.lines.last(4).join(" | ")[0, 400] << "\n"
    io << "  stderr port:  " << b.err.strip.lines.last(4).join(" | ")[0, 400] << "\n"
  end
  unsupported = b.err.matches?(/crystal-cli: --(protocol|inc)/) ||
                (a.code == "0" && b.err.matches?(/usage:|unknown option|refusing|cannot report yet|not supported/i))
  Result.new(kinds, o, srcs, push, detail, b.err, unsupported)
end

def tree_differs?(io : IO, stock : Hash(String, String), port : Hash(String, String)) : Bool
  keys = (stock.keys | port.keys).select { |key| stock[key]? != port[key]? }.sort!
  keys.first(6).each { |key| io << "  " << key << "\n     stock " << stock[key]? << "\n     port  " << port[key]? << "\n" }
  !keys.empty?
end

# Compares what the clients reported, without the lines known to differ.
def output_differs?(io : IO, stock : Ran, port : Ran) : Bool
  la, lb = {stock, port}.map do |ran|
    ran.text.lines.reject(&.matches?(/^[<>h]f.*(=>|\+$)|^skipping (directory \\.|non-regular)|^\.[dfL]\.\.[tT]\.{6} |^cannot delete non-empty/)).sort!
  end
  return false if la == lb
  (la - lb).first(6).each { |line| io << "  -stock " << line << "\n" }
  (lb - la).first(6).each { |line| io << "  +port  " << line << "\n" }
  true
end

LIMIT = Time.instant + ((ARGV[2].to_i? || 0) + 15).seconds

class Tally
  getter skipped = Hash(String, Int32).new(0)
  getter groups = Hash(String, Array({Int32, Result})).new { |hash, key| hash[key] = [] of {Int32, Result} }
  property runs = 0

  def one(s : Int32) : Nil
    x = attempt(s, "")
    @runs += 1
    return if x.kinds.empty?
    if x.unsupported
      @skipped[x.err.strip.lines.last?.to_s.gsub(/\d+/, "N")[0, 110]] += 1
      return
    end
    # Drop options one by one while the same kinds of difference stay.
    opts = x.opts
    x.opts.each do |word|
      break if Time.instant > LIMIT
      less = opts.reject(word)
      y = attempt(s, "", less)
      if !y.unsupported && y.kinds == x.kinds
        opts, x = less, y
      end
    end
    key = "#{x.kinds.join(",")} #{x.push ? "push" : "pull"} #{opts.map(&.sub(/^(--(exclude|include|filter)=.).*/, "\\1")).sort!.join(' ')}"
    @groups[key] << {s, x}
  rescue e
    @skipped["HARNESS #{e.message}"[0, 160]] += 1
  end
end

LibC.umask(0o022)
if ARGV[2] == "show"
  shown = attempt(ARGV[1].to_i, "k", ARGV.size > 3 ? ARGV[3..] : nil, keep: true)
  puts "#{shown.kinds} push=#{shown.push} srcs=#{shown.srcs} opts=#{shown.opts}", shown.detail, "#{ROOT}/w/#{MODE}#{ARGV[1]}k"
  exit
end

deadline = Time.instant + ARGV[2].to_i.seconds
tally = Tally.new
seeds = Atomic(Int32).new(ARGV[1].to_i)
done = Channel(Nil).new
workers = (ENV["WORKERS"]? || "5").to_i
workers.times do
  spawn do
    while Time.instant < deadline
      tally.one(seeds.add(1))
    end
    done.send(nil)
  end
end
workers.times { done.receive }
groups = tally.groups
runs = tally.runs
skipped = tally.skipped
total = groups.sum { |_, v| v.size }
File.open("#{ROOT}/out-#{MODE}-#{ARGV[1]}.txt", "w") do |file|
  groups.to_a.sort_by! { |_, v| -v.size }.each do |key, v|
    s, x = v.min_by { |_, y| y.detail.size }
    file.puts "#{v.size}x #{key}  seed=#{s} srcs=#{x.srcs} opts=#{x.opts}", x.detail
  end
end
puts "#{MODE} from #{ARGV[1]}: #{runs} runs, #{total} differences in #{groups.size} groups; skipped #{skipped}"
