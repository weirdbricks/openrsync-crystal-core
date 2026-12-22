# Splits the spec suite into shards by spec file, for the parallel `specs` job
# in CI. Each shard is one binary built from its own entry file.
#
#   crystal run tools/spec_shards.cr -- check N
#       the spec files on disk against the requires of spec/all_spec.cr, and
#       the N shards against both: each spec file in exactly one shard
#   crystal run tools/spec_shards.cr -- entry I N [OUT]
#       the entry file of shard I (0 to N-1), printed unless OUT is given
#   crystal run tools/spec_shards.cr -- probe [OUT]
#       a program that lists every test as class, name and file, and exits
#       before minitest runs any of them
#   crystal run tools/spec_shards.cr -- times LISTING JUNIT...
#       the seconds per spec file, printed in the format of tools/spec_times.txt,
#       from a probe listing and the JUnit reports of the shard runs
#
# A file's shard comes from tools/spec_times.txt: the slowest files go first,
# each to the shard with the least time so far. A file the list does not name
# gets the median time of the list, so adding a spec needs no edit here. An
# entry for a file that is gone is ignored.
#
# The entry files require the spec files by a path relative to their own
# directory, so they can be written anywhere (CI writes them under $RUNNER_TEMP).
# They are not part of the repo.

SPEC_DIR = File.expand_path("../spec", __DIR__)
ALL_SPEC = File.join(SPEC_DIR, "all_spec.cr")
TIMES    = File.join(__DIR__, "spec_times.txt")

def die(message : String, status : Int32 = 1) : NoReturn
  STDERR.puts "spec_shards: #{message}"
  exit status
end

def usage(message : String? = nil) : NoReturn
  STDERR.puts "spec_shards: #{message}" if message
  STDERR.puts "usage: spec_shards check N | entry I N [OUT] | probe [OUT] | times LISTING JUNIT..."
  exit 2
end

# The shard count given on the command line, which must be at least 1.
def shard_count(arg : String?) : Int32
  count = arg.try(&.to_i?)
  usage "the shard count must be a number of 1 or more" unless count && count >= 1
  count
end

# The requires of all_spec.cr in order, as {prelude, specs}: the prelude is every
# require that is not a spec file (spec_helper, in practice), and specs are the
# "./NAME_spec" targets. Both keep the file's order.
def read_requires : {Array(String), Array(String)}
  prelude = [] of String
  specs = [] of String
  seen = Set(String).new
  File.read_lines(ALL_SPEC).each_with_index do |line, index|
    next unless line.starts_with?("require")
    match = line.match(/\Arequire "([^"]+)"\s*\z/)
    die "#{ALL_SPEC}:#{index + 1}: expected require \"TARGET\", got #{line.inspect}" unless match
    target = match[1]
    die "#{ALL_SPEC}:#{index + 1}: #{target} is required twice" unless seen.add?(target)
    if target.starts_with?("./") && target.ends_with?("_spec")
      specs << target
    else
      prelude << target
    end
  end
  {prelude, specs}
end

# The spec files on disk, as "./NAME_spec" targets (relative to spec/).
def spec_files_on_disk : Array(String)
  Dir.glob(File.join(SPEC_DIR, "**", "*_spec.cr"))
    .map { |path| "./" + path.lchop("#{SPEC_DIR}/").rchop(".cr") }
    .reject { |target| target == "./all_spec" }
    .sort!
end

# The file a target names, relative to spec/ with its extension: "./a_spec" is "a_spec.cr".
def relative_file(target : String) : String
  target.lchop("./") + ".cr"
end

# The file a target names, with its extension, as a path.
def spec_path(target : String) : String
  File.join(SPEC_DIR, relative_file(target))
end

# How a generated file in directory `from` requires a target: relative to that
# directory, since the compiler does not take absolute paths here. A target that
# is not a spec file (a shard library name) is kept as it is.
def require_path(target : String, from : String) : String
  return target unless target.starts_with?("./")
  to_spec = Path[SPEC_DIR].relative_to(Path[File.expand_path(from)]).to_s
  to_spec = "./" + to_spec unless to_spec.starts_with?(".")
  File.join(to_spec, target.lchop("./"))
end

# Fails unless all_spec.cr and the spec files on disk name the same spec files,
# and every prelude target that is a file exists. Returns {prelude, specs}.
def validated_requires : {Array(String), Array(String)}
  prelude, specs = read_requires
  on_disk = spec_files_on_disk
  missing = on_disk - specs
  die "not required by #{ALL_SPEC}: #{missing.join(", ")}" unless missing.empty?
  absent = specs - on_disk
  die "#{ALL_SPEC} requires files that do not exist: #{absent.join(", ")}" unless absent.empty?
  prelude.each do |target|
    next unless target.starts_with?("./")
    die "#{ALL_SPEC} requires #{target}, which does not exist" unless File.exists?(spec_path(target))
  end
  {prelude, specs}
end

def median(values : Array(Float64)) : Float64
  return 1.0 if values.empty?
  sorted = values.sort
  middle = sorted.size // 2
  sorted.size.odd? ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2
end

# tools/spec_times.txt: "FILE SECONDS" lines, FILE relative to spec/ with its extension.
def read_times : Hash(String, Float64)
  times = {} of String => Float64
  return times unless File.exists?(TIMES)
  File.read_lines(TIMES).each_with_index do |line, index|
    text = line.strip
    next if text.empty? || text.starts_with?("#")
    fields = text.split
    seconds = fields.size == 2 ? fields[1].to_f? : nil
    die "#{TIMES}:#{index + 1}: expected 'FILE SECONDS', got #{text.inspect}" unless seconds
    die "#{TIMES}:#{index + 1}: #{fields[0]} is listed twice" if times.has_key?(fields[0])
    times[fields[0]] = seconds
  end
  times
end

# Assigns the spec targets to `shards` groups: slowest first, each to the group
# with the least time so far (the lowest index on a tie). Returns the groups,
# each in all_spec.cr order, and the expected seconds of each group, plus the
# files that took the median because the times list does not name them.
def plan(specs : Array(String), shards : Int32) : {Array(Array(String)), Array(Float64), Array(String)}
  times = read_times
  position = {} of String => Int32
  specs.each_with_index { |spec, index| position[spec] = index }
  known = specs.compact_map { |spec| times[relative_file(spec)]? }
  fallback = median(known)
  unlisted = specs.reject { |spec| times.has_key?(relative_file(spec)) }
  weight = {} of String => Float64
  specs.each { |spec| weight[spec] = times[relative_file(spec)]? || fallback }

  groups = Array.new(shards) { [] of String }
  loads = Array.new(shards, 0.0)
  specs.sort_by { |spec| {-weight[spec], position[spec]} }.each do |spec|
    shard = (0...shards).min_by { |index| {loads[index], index} }
    groups[shard] << spec
    loads[shard] += weight[spec]
  end
  groups.each { |group| group.sort_by! { |spec| position[spec] } }
  {groups, loads, unlisted}
end

# The entry file for a shard: the prelude, then the shard's spec files.
def program(header : String, from : String, prelude : Array(String), specs : Array(String), tail : String = "") : String
  String.build do |io|
    io << header << "\n"
    (prelude + specs).each { |target| io << "require " << require_path(target, from).inspect << "\n" }
    io << tail
  end
end

def entry_text(index : Int32, shards : Int32, prelude : Array(String), group : Array(String), from : String) : String
  program("# Generated by tools/spec_shards.cr: shard #{index} of #{shards}. Not part of the repo: do not commit.", from, prelude, group)
end

# Lists every test, then ends the process without its at_exit hooks: the
# hook of minitest/autorun would run the whole suite, and exit would call it.
PROBE_TAIL = <<-'CR'
  Minitest::Runnable.runnables.each do |suite|
    suite.collect_tests.each do |test|
      puts [test[0].name, test[1], test[3][0]].join("\t")
    end
  end
  STDOUT.flush
  LibC._exit(0)
  CR

def check(shards : Int32) : Nil
  prelude, specs = validated_requires
  groups, loads, unlisted = plan(specs, shards)

  # Every shard's entry file, as generated, must require its own files and no
  # others: each spec file appears in exactly one of them.
  counts = Hash(String, Int32).new(0)
  groups.each_with_index do |group, index|
    text = entry_text(index, shards, prelude, group, Dir.current)
    specs.each do |spec|
      counts[spec] += 1 if text.includes?("require #{require_path(spec, Dir.current).inspect}\n")
    end
    die "shard #{index} does not match its file list" unless text.lines.count(&.starts_with?("require ")) == prelude.size + group.size
  end
  bad = specs.reject { |spec| counts[spec]? == 1 }
  die "not in exactly one shard: #{bad.join(", ")}" unless bad.empty?

  puts "files: #{counts.size} of #{specs.size}"
  groups.each_with_index do |group, index|
    puts "shard #{index}: #{group.size} files, expected #{"%.1f" % loads[index]} s"
  end
  unless unlisted.empty?
    puts "#{unlisted.size} files are not in #{File.basename(TIMES)}; they take the median time"
  end
  stale = read_times.keys.reject { |file| specs.any? { |spec| relative_file(spec) == file } }
  STDERR.puts "note: #{File.basename(TIMES)} names #{stale.join(", ")}, which is not a spec file; ignored" unless stale.empty?
end

def entry(index : Int32, shards : Int32, dest : String?) : Nil
  prelude, specs = validated_requires
  groups, _, _ = plan(specs, shards)
  text = entry_text(index, shards, prelude, groups[index], dest ? File.dirname(dest) : Dir.current)
  if dest
    File.write(dest, text)
  else
    print text
  end
end

def probe(dest : String?) : Nil
  prelude, specs = validated_requires
  text = program("# Generated by tools/spec_shards.cr: lists every test. Not part of the repo.", dest ? File.dirname(dest) : Dir.current, prelude, specs, PROBE_TAIL)
  if dest
    File.write(dest, text)
  else
    print text
  end
end

def unescape(text : String) : String
  text.gsub("&lt;", "<").gsub("&gt;", ">").gsub("&quot;", "\"").gsub("&apos;", "'").gsub("&amp;", "&")
end

# The spec file that declares each test class, "class NAME" at the start of a line.
def class_files : Hash(String, String)
  owners = {} of String => String
  Dir.glob(File.join(SPEC_DIR, "**", "*.cr")).sort.each do |path|
    File.read_lines(path).each do |line|
      next unless match = line.match(/\Aclass ([A-Za-z0-9_:]+)\b/)
      die "class #{match[1]} is declared in #{owners[match[1]]} and in #{path}" if owners.has_key?(match[1])
      owners[match[1]] = path.lchop("#{SPEC_DIR}/")
    end
  end
  owners
end

# The seconds of each spec file: the probe's listing gives every test's class
# (and, for an `it`, its file), the JUnit reports of the runs give its time.
# Every test has to appear in exactly one report.
def times(listing : String?, reports : Array(String)) : Nil
  usage "times takes a listing and at least one JUnit report" if listing.nil? || reports.empty?
  owners = class_files
  files = {} of String => String
  File.each_line(listing) do |line|
    cls, name, path = line.split('\t')
    usage "#{listing}: not a probe listing: #{line.inspect}" unless path
    key = "#{cls}\t#{name}"
    die "#{cls}##{name} is listed twice" if files.has_key?(key)
    # A test with a declaration location (an `it`) is attributed by it; the
    # others (a plain `def test_*`) by the file that declares their class.
    if path.empty?
      file = owners[cls]? || die("#{cls} is not declared in #{SPEC_DIR}")
    else
      die "#{cls}##{name} is declared outside spec/: #{path}" unless path.starts_with?("#{SPEC_DIR}/")
      file = path.lchop("#{SPEC_DIR}/")
    end
    files[key] = file
  end

  seconds = {} of String => Float64
  reports.each do |report|
    File.read(report).scan(/<testcase classname="([^"]*)" name="([^"]*)" time="([^"]*)"/) do |match|
      key = "#{unescape(match[1])}\t#{unescape(match[2])}"
      die "#{report}: #{key.sub('\t', "#")} is not in the listing" unless files.has_key?(key)
      die "#{key.sub('\t', "#")} is reported twice" if seconds.has_key?(key)
      seconds[key] = match[3].to_f
    end
  end
  missing = files.keys - seconds.keys
  die "#{missing.size} tests are in no report, e.g. #{missing.first.sub('\t', "#")}" unless missing.empty?

  per_file = Hash(String, Float64).new(0.0)
  files.each { |key, file| per_file[file] += seconds[key] }
  STDERR.puts "#{files.size} tests in #{per_file.size} files, #{"%.1f" % seconds.values.sum} s in all"
  puts "# Seconds per spec file, from one run of the suite: see AGENTS.md, Commands."
  per_file.keys.sort!.each { |file| puts "#{file} #{"%.3f" % per_file[file]}" }
end

case ARGV[0]?
when "check"
  usage "check takes N" unless ARGV.size == 2
  check(shard_count(ARGV[1]?))
when "entry"
  usage "entry takes I and N, and an optional OUT" unless ARGV.size.in?(3, 4)
  shards = shard_count(ARGV[2]?)
  index = ARGV[1].to_i?
  usage "shard I must be from 0 to #{shards - 1}" unless index && index.in?(0...shards)
  entry(index, shards, ARGV[3]?)
when "probe"
  usage "probe takes an optional OUT" unless ARGV.size.in?(1, 2)
  probe(ARGV[1]?)
when "times"
  times(ARGV[1]?, ARGV[2..]? || [] of String)
else
  usage
end
