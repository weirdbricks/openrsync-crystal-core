require "./spec_helper"
require "file_utils"

# Filter rules against stock rsync 3.5.0 (issues #27 and #38): the same rules
# over the same tree must select the same files, for what a sender offers and
# for what a receiver deletes. Besides the rows of the issues, a fixed seed
# draws random rule sets (wildcards, `**`, `***`, brackets, negation, anchors,
# trailing slashes) and compares every one with the stock run; a seed that
# finds a difference prints the rules, so the failure can be replayed by hand.
#
# Stock runs as the real binary. A machine without one skips these specs.
class InteropFilterMatchTest < Minitest::Test
  include OpenRsyncCrystalCore

  VOCAB = ["a", "b", "c", "foo", "bar", "f", "fr", "for", "fo", "foo.bak", "a.c", "b.c", "x.c",
           "B", "A", "ab", "aab", "abb", "secret", "secret.txt", "top.key", "cache", ".hid", ".git",
           "a*b", "q?", "[x]", "a b", "cc", "d", "bk.key", "x.key", "-a", "a]"]

  TOKENS = ["[c-a]", "[b-a]", "[a-c-e]", "[\\]]", "[!]]", "[x-]", "[a\\-c]", "[[:upper:]]",
            "[[:alnum:]_]", "\\a", "[", "[a", "[[:foo:]]", "*", "*", "?", "**", "**", "***", "[ab]",
            "[!a]", "[a-c]", "[[:alpha:]]", "[^b]", "[a-]", "\\*", "\\?", "\\[", "[*]", "[?]",
            "[[:digit:]]", "[!/]", "[]]"]

  # The rows of the two issues, plus the shapes next to them.
  ROWS = [
    ["- **/secret*"], ["- **/*.key"], ["- **/cache/"], ["-! a*/*b"], ["-! *.c/*.c/"],
    ["- f**r"], ["- fo?/***"], ["- a/***/"], ["- **/**/x"], ["- **/***"], ["- **/*"],
    ["+ */", "-! a*/*b"], ["+ */", "-! *.c/*.c/"], ["+ *", "-! d.c/*"], ["- [a"], ["- a*/*b"],
    ["- /**/secret*"], ["- **/d.c/***"], ["+ **/e.c/", "- **/d.c/***"], ["- ***/x"],
  ]

  FILES = %w[a B foo foo.bak/a/bar/f foo.bak/b sub/secret2 sub/x/k secret.txt top.key
    cache/c a_d/b.c/z a_d/xb a_d/b b.c d.c/e.c/f.c d.c/e.c/g secret_d/ fob/g x.key]

  @root : String = ""

  def setup
    skip "rsync is not installed" unless Process.find_executable("rsync")
    @root = File.join(Dir.tempdir, "openrsync-filter-interop-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(@root)
  end

  def teardown
    FileUtils.rm_rf(@root) unless @root.empty?
  end

  def test_the_rows_of_the_issues_select_what_stock_selects
    source = File.join(@root, "rows")
    FILES.each { |name| make(source, name) }

    ROWS.each do |lines|
      assert_same_offer source, lines
    end
  end

  def test_random_rule_sets_offer_what_stock_offers
    each_random_case("offer", 7, 110) { |source, lines, _| assert_same_offer source, lines }
  end

  def test_random_rule_sets_offer_what_stock_offers_with_relative_paths
    each_random_case("relative", 8, 40) do |source, lines, rng|
      dirs = paths_of(source).select { |path| File.directory?(File.join(source, path)) }
      next if dirs.empty?

      assert_same_offer source, lines, relative_from: dirs.sample(rng)
    end
  end

  # A word-split merge file (`.w`) is a rule per word. Stock refuses a file
  # with a word that is not a rule (#213), and the port's parser must refuse
  # the same files and accept the rest.
  WORD_FILES = ["-n -k\n", "- n\n", "n\n", "-!\n", "--\n", "!_\n", "-_k\n!\n", "!\n"]

  def test_a_word_split_merge_file_is_refused_where_stock_refuses
    source = File.join(@root, "words_src")
    Dir.mkdir_p(source)
    File.write(File.join(source, "a"), "x")
    WORD_FILES.each_with_index do |text, index|
      words = File.join(@root, "words#{index}")
      File.write(words, text)
      dest = File.join(@root, "words_dst#{index}")
      Dir.mkdir_p(dest)

      err = IO::Memory.new
      status = Process.run("rsync", ["-a", "--filter=.w #{words}", "#{source}/", "#{dest}/"],
        output: Process::Redirect::Close, error: err)
      port_refuses = begin
        Rules.new.add_file(words, inherited: RuleModifier::MergeWordSplit)
        false
      rescue FilterError
        true
      end
      assert_equal !status.success?, port_refuses, "#{text.inspect}: stock #{status.exit_code} #{err}"
    end
  end

  # A command-line rule with a modifier is refused by the port's parser where
  # stock refuses it, and accepted where stock accepts it (#218): one rule per
  # type and modifier that the refusal table turns on. `-C k`, `+C` and `-C_k`
  # are accepted by both: stock drops the word after the C (#220). `-C,` and
  # `exclude,k` are refused by both.
  RULE_LINES = ["-n k", "+w k", "-e k", "-- k", "-+ k", "-/n k", "+C k", "+C", "-C k",
                "-C_k", "-C,", "-C,k", "exclude,k", "-s k", "-r k",
                "-x k", "-! k", "HC k", "Hs k", "Hr k", "H/ k", "Hp k", "Sx k", "Pr k",
                "R+ k", "Rp k", "!n", "! k", ":! .rsf", ":n .rsf", ":C .rsf", ":s .rsf"]

  def test_a_command_line_rule_modifier_is_refused_where_stock_refuses
    source = File.join(@root, "rules_src")
    Dir.mkdir_p(source)
    File.write(File.join(source, "a"), "x")
    RULE_LINES.each_with_index do |rule, index|
      dest = File.join(@root, "rules_dst#{index}")
      Dir.mkdir_p(dest)

      err = IO::Memory.new
      status = Process.run("rsync", ["-a", "--filter=#{rule}", "#{source}/", "#{dest}/"],
        output: Process::Redirect::Close, error: err)
      port_refuses = begin
        Rules.new.add(rule)
        false
      rescue FilterError
        true
      end
      assert_equal !status.success?, port_refuses, "#{rule.inspect}: stock #{status.exit_code} #{err}"
    end
  end

  # With `--delete` the sink loses what the source lacks unless a rule protects
  # it, and `--delete-excluded` also takes what an exclude hides.
  def test_random_rule_sets_delete_what_stock_deletes
    each_random_case("delete", 9, 60, kinds: ["-", "-", "+", "P", "R", "P"]) do |source, lines, rng|
      assert_same_deletion source, lines, rng.rand < 0.4, rng
    end
  end

  # --- the offer --------------------------------------------------------------

  private def assert_same_offer(source : String, lines : Array(String),
                                relative_from : String? = nil) : Nil
    args = ["-r"]
    lines.each { |line| args << "-f" << line }
    rules = Rules.new
    rules.base = source
    lines.each { |line| rules.add(line) }

    if relative_from
      args << "-R" << "--list-only" << "#{source}/./#{relative_from}"
      nodes = LocalTree.scan(["#{source}/./#{relative_from}"], recursive: true, rules: rules,
        relative: true)
    else
      args << "--list-only" << "#{source}/"
      nodes = LocalTree.scan(["#{source}/"], recursive: true, rules: rules)
    end
    stock = stock_listing(args)
    ours = nodes.map(&.entry.name.rchop('/')).to_set.tap(&.delete("."))
    assert_equal stock.to_a.sort, ours.to_a.sort, "rules #{lines.inspect}#{relative_from ? " -R #{relative_from}" : ""}"

    # A pull refuses what its own rules say the sender would not have offered,
    # so the check must call exactly these names clear.
    return if relative_from

    assert_equal stock.to_a.sort, clear_names(rules, source).to_a.sort,
      "sender_excludes? for #{lines.inspect}"
  end

  private def stock_listing(args : Array(String)) : Set(String)
    listing = IO::Memory.new
    err = IO::Memory.new
    status = Process.run("rsync", args, output: listing, error: err)
    raise "stock rsync failed #{status.exit_code}: #{err}" unless status.success?

    names = Set(String).new
    listing.to_s.each_line do |line|
      if match = line.match(/^\S+\s+\S+\s+\S+\s+\S+\s(.*)$/)
        names << match[1]
      end
    end
    names.delete(".")
    names
  end

  private def clear_names(rules : Rules, dir : String, prefix : String = "",
                          into : Set(String) = Set(String).new) : Set(String)
    Dir.each_child(dir) do |child|
      full = File.join(dir, child)
      name = prefix.empty? ? child : "#{prefix}/#{child}"
      directory = File.directory?(full)
      next if rules.sender_excludes?(name, directory)

      into << name
      clear_names(rules, full, name, into) if directory
    end
    into
  end

  # --- the deletion -----------------------------------------------------------

  private def assert_same_deletion(source : String, lines : Array(String),
                                   delete_excluded : Bool, rng : Random) : Nil
    sink = File.join(@root, "sink-#{Random::Secure.hex(4)}")
    fill(rng, sink, 0)
    drop_kind_clashes(source, sink)
    stock_sink = sink + "-stock"
    FileUtils.cp_r(sink, stock_sink)

    # `--existing --ignore-existing` transfers nothing, so only the deletion
    # is left to compare.
    args = ["-r", "--existing", "--ignore-existing", "--delete"]
    args << "--delete-excluded" if delete_excluded
    lines.each { |line| args << "-f" << line }
    args << "#{source}/" << "#{stock_sink}/"
    err = IO::Memory.new
    status = Process.run("rsync", args, output: Process::Redirect::Close, error: err)
    flunk "stock rsync failed #{status.exit_code}: #{err}" unless status.success?

    rules = Rules.new
    rules.base = source
    lines.each { |line| rules.add(line) }
    options = Options.new(recursive: true, del: DeleteMode::Before, del_excl: delete_excluded)
    nodes = LocalTree.scan(["#{source}/"], recursive: true, rules: rules)
    candidates = Delete.scan(sink, FileList.new(nodes.map(&.entry)), rules, options)
    Delete.apply(candidates, options)

    assert_equal paths_of(stock_sink).sort, paths_of(sink).sort,
      "rules #{lines.inspect} delete_excluded=#{delete_excluded}"
  end

  # A name that is a file on one side and a directory on the other makes stock
  # skip deletions with an error, which is not what is compared here.
  private def drop_kind_clashes(source : String, sink : String) : Nil
    paths_of(source).each do |path|
      target = File.join(sink, path)
      next unless File.exists?(target)

      FileUtils.rm_rf(target) if File.directory?(target) != File.directory?(File.join(source, path))
    end
  end

  # --- random cases -----------------------------------------------------------

  private def each_random_case(label : String, seed : Int32, count : Int32,
                               kinds : Array(String) = ["-", "-", "+"], &) : Nil
    trees = (0...6).map do |index|
      dir = File.join(@root, "#{label}-tree#{index}")
      fill(Random.new(seed.to_i64 * 100 + index), dir, 0)
      dir
    end

    count.times do |index|
      rng = Random.new(seed.to_i64 * 1_000_003 + index)
      source = trees.sample(rng)
      known = paths_of(source)
      lines = (0...rng.rand(1..5)).map { random_rule(rng, kinds, known) }
      yield source, lines, rng
    end
  end

  private def make(root : String, name : String) : Nil
    path = File.join(root, name)
    if name.ends_with?('/')
      Dir.mkdir_p(path)
    else
      Dir.mkdir_p(File.dirname(path))
      File.write(path, "x")
    end
  end

  private def fill(rng : Random, dir : String, depth : Int32) : Nil
    Dir.mkdir_p(dir)
    VOCAB.sample(rng.rand(1..5), rng).each do |name|
      path = File.join(dir, name)
      if depth < 3 && rng.rand < 0.45
        fill(rng, path, depth + 1)
      else
        File.write(path, "x")
      end
    end
  end

  private def paths_of(dir : String, prefix : String = "") : Array(String)
    found = [] of String
    Dir.each_child(dir) do |child|
      name = prefix.empty? ? child : "#{prefix}/#{child}"
      found << name
      found.concat(paths_of(File.join(dir, child), name)) if File.directory?(File.join(dir, child))
    end
    found
  end

  private def random_rule(rng : Random, kinds : Array(String), known : Array(String)) : String
    modifiers = ""
    modifiers += "!" if rng.rand < 0.15
    modifiers += "p" if rng.rand < 0.03
    pattern = rng.rand < 0.6 && !known.empty? ? derived_pattern(rng, known) : free_pattern(rng)
    "#{kinds.sample(rng)}#{modifiers} #{pattern}"
  end

  private def segment(rng : Random) : String
    roll = rng.rand
    return "**" if roll < 0.1
    return "***" if roll < 0.13
    return "*" if roll < 0.2

    String.build do |io|
      rng.rand(1..3).times do
        if rng.rand < 0.5
          io << VOCAB.sample(rng).gsub(/[ \]\[]/, "")
        else
          io << TOKENS.sample(rng)
        end
      end
    end
  end

  private def free_pattern(rng : Random) : String
    pattern = (0...rng.rand(1..4)).map { segment(rng) }.join("/")
    pattern = "/" + pattern if rng.rand < 0.3
    roll = rng.rand
    pattern += "/" if roll < 0.15
    pattern += "/***" if roll > 0.9
    pattern += "/**" if roll > 0.85 && roll <= 0.9
    pattern
  end

  # A pattern made from a real path with parts of it worn down to wildcards.
  private def derived_pattern(rng : Random, known : Array(String)) : String
    parts = known.sample(rng).split('/')
    parts = parts[rng.rand(parts.size)..] if rng.rand < 0.5
    parts = parts.map { |part| wear(rng, part) }
    parts.insert(rng.rand(parts.size + 1), "**") if rng.rand < 0.2
    parts.unshift("**") if rng.rand < 0.2
    pattern = parts.join("/")
    pattern = "/" + pattern if rng.rand < 0.25
    roll = rng.rand
    pattern += "/" if roll < 0.15
    pattern += "/***" if roll > 0.85
    pattern += "/**" if roll > 0.8 && roll <= 0.85
    pattern
  end

  private def wear(rng : Random, part : String) : String
    roll = rng.rand
    if roll < 0.25
      part
    elsif roll < 0.45
      "*"
    elsif roll < 0.55
      "**"
    elsif roll < 0.7
      chars = part.chars
      chars[rng.rand(chars.size)] = rng.rand < 0.5 ? '?' : '*'
      chars.join
    elsif roll < 0.8
      "*" + part[rng.rand(part.size)..]
    elsif roll < 0.9
      part[0, rng.rand(1..part.size)] + "*"
    else
      TOKENS.sample(rng)
    end
  end
end
