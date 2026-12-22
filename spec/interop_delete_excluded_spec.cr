require "./spec_helper"
require "file_utils"

# `--delete-excluded` and the sided filter rules against a *stock rsync 3.5.0*
# (issue 42). A rule that names both sides (`-rs *.o`) is not the rule that
# names neither: with `--delete-excluded` stock keeps what it matches in the
# sink, where a plain exclude takes it away. This port used to drop the two
# letters while parsing, so it deleted `y.o`, `a/x.o` and `gone/z.o`, a
# non-empty `gone/` among them.
#
# Every case is run stock-to-stock first, and then in each role this port can
# take: a receiving server (a stock client pushes), a sending server (a stock
# client pulls), a pulling client (stock sends) and a pushing client (stock
# receives). The trees left in the sink have to be the one stock leaves.
class InteropDeleteExcludedTest < Minitest::Test
  include OpenRsyncCrystalCore

  DEADLINE = 60.seconds

  # The sink holds `y.o`, `a/x.o`, `gone/z.o`, `gone/w.txt` and `old.txt`, none
  # of which the source has; the source holds `keep.txt`, `a/m.txt` and `s.o`.
  record Case, label : String, filters : Array(String), file : String? = nil,
    protocols : Array(Int32) = [29, 31], skip : Array(Symbol) = [] of Symbol,
    delete : String = "--delete", cvs : Bool = false, remote : Bool = false,
    push : Bool = false, source_file : String? = nil, chunked : Bool = false,
    lenient : Bool = false

  ROWS = [
    "-rs *.o", "-sr *.o", "+rs *.o", "-r *.o", "-s *.o", "- *.o", "+ *.o", "P *.o", "H *.o",
    "R *.o", "+r *.o", "S *.o", "-rs gone/", "-rs gone/***", "-rs /y.o", "-rs! keep.txt",
  ]

  def test_a_rule_naming_both_sides_is_kept_by_a_delete_excluded_run_as_stock_keeps_it
    cases = ROWS.map { |rule| Case.new("--filter=#{rule}", [rule]) }
    # A rule about the receiving side alone is not sent to a sender on a pull
    # (#52), with `--delete` or without.
    ["P *.o", "-r *.o", "R *.o", "+r *.o", "-rs *.o", "H *.o", "-s *.o"].each do |rule|
      cases << Case.new("--filter=#{rule} without --delete", [rule], delete: "")
    end
    cases << Case.new("-rs *.o after +rs y.o", ["+rs y.o", "-rs *.o"])
    cases << Case.new("+rs y.o after -rs *.o", ["-rs *.o", "+rs y.o"])
    cases << Case.new("-rs *.o then - y.o", ["-rs *.o", "- y.o"])
    cases << Case.new("-r *.o then -s *.o", ["-r *.o", "-s *.o"])
    # A rule naming both sides is the plain rule at 27 without
    # --delete-excluded and goes as one (#54).
    cases << Case.new("-rs at protocol 27", ["-rs *.o"], protocols: [27])
    cases << Case.new("+rs at protocol 27", ["+rs y.o", "- *.o"], protocols: [27])
    cases << Case.new("plain exclude at protocol 27", ["- *.o"], protocols: [27, 29, 31])
    cases << Case.new("plain include and exclude at protocol 27", ["+ y.o", "- *.o"],
      protocols: [27, 29, 31])
    at_27, rest = cases.partition { |item| item.protocols == [27] && item.label.includes?("rs at") }
    compare(rest, [true, false])
    compare(at_27, [false])
  end

  # With --delete-excluded a rule naming both sides is not the plain rule, and
  # protocol 27 cannot spell it: stock refuses it as a sender (#54).
  def test_a_rule_naming_both_sides_is_refused_at_protocol_27_only_with_delete_excluded
    ["-rs *.o", "+rs *.o"].each do |line|
      rules = Rules.new
      rules.add(line)
      bytes = IO::Memory.new
      rules.write(Wire.new(bytes), Side::Sender, 27, false)
      assert_equal line[0] == '-' ? "- *.o" : "+ *.o", bytes.to_s.gsub(/[^ -~]+/, "|").strip('|')
      assert_raises(FilterError) { rules.write(Wire.new(IO::Memory.new), Side::Sender, 27, true) }
      # A receiving side sends the sender the plain rule either way.
      bytes = IO::Memory.new
      rules.write(Wire.new(bytes), Side::Receiver, 27, true)
      assert_equal line[0] == '-' ? "- *.o" : "+ *.o", bytes.to_s.gsub(/[^ -~]+/, "|").strip('|')
    end
  end

  # A rule file the sink holds protects what it names from `--delete` (#49): the
  # delete scan used to load none, so a receiving server and a pulling client
  # took `y.o`, `a/x.o` and `gone/z.o`, and `gone/` with them. Every timing but
  # `--delete-delay`, where stock itself removes a directory the list does not
  # name without the files of the directories above it.
  def test_a_rule_file_in_the_sink_protects_what_it_names_under_every_delete_timing
    cases = [] of Case
    %w[--delete --delete-before --delete-after].each do |flag|
      [": .f", ":r .f", ":rs .f", ":e .f"].each do |directive|
        cases << Case.new("#{directive} .f holding '- *.o' with #{flag}", [directive], "- *.o\n", delete: flag)
      end
    end
    compare(cases, [false])
  end

  # The letters of a `-`/`+` directive reach the lines of the file when the rule
  # arrives over the wire (#50): a sending server read `:- .f` as `: .f`, so a
  # bare `*.o` ended the run and `- *.o` was taken as a rule where stock reads a
  # pattern. `:n` was lost the same way, and so was `:e`.
  def test_a_directive_keeps_its_letters_for_the_file_it_reads
    cases = [] of Case
    {"*.o\n" => 0, "- *.o\n" => 1, "+ s.o\n- *.o\n" => 2}.each_key do |text|
      [":- .f", ":+ .f", ":-n .f", ":-w .f", ":-e .f", ":-s .f", ":-r .f", ":-rs .f",
       ":+r .f"].each do |directive|
        cases << Case.new("#{directive} holding #{text.inspect}", [directive], text)
      end
    end
    [":n .f", ":e .f", ":nr .f"].each do |directive|
      cases << Case.new("#{directive} holding a prefixed line", [directive], "- *.o\n")
    end
    compare(cases, [false])
  end

  # `-C` when this port sends (#51): a stock client pulling from it writes an
  # empty filter list, so the sending server expands the CVS rules itself.
  def test_cvs_exclude_hides_the_names_a_stock_sender_hides
    cases = [] of Case
    [[] of String, ["+ s.o"], ["- keep.txt"]].each do |filters|
      ["--delete", ""].each do |delete|
        cases << Case.new("-C with #{filters} #{delete}", filters, protocols: [29, 30, 31],
          delete: delete, cvs: true)
      end
    end
    compare(cases, [false])
  end

  # `--filter=-C PATTERN` and `--filter=+C PATTERN` (#220): stock drops the word
  # after the C, so `-C k` runs the CVS list alone and `+C k` includes that list,
  # pushed and pulled, with and without --delete-excluded. The `-C` cases run
  # without --delete: a directory the source lacks is removed whole by stock,
  # and this port's CLI keeps its excluded names (a difference `-C` alone has).
  def test_a_word_after_filter_c_is_dropped_as_stock_drops_it
    cases = [Case.new("--filter=-C k", ["-C k"], protocols: [29, 31], delete: ""),
             Case.new("--filter=-C_k", ["-C_k"], protocols: [29, 31], delete: ""),
             Case.new("--filter=+C k", ["+C k"], protocols: [29, 31])]
    compare(cases, [false, true])
  end

  # Protocol 27 cannot be run stock-to-stock locally (`-C` is "too modern" there),
  # so the reference is a stock client pulling from a stock server.
  def test_cvs_exclude_at_protocol_27_hides_the_names_a_stock_sender_hides
    cases = [[] of String, ["+ s.o"], ["- keep.txt"]].map do |filters|
      Case.new("-C with #{filters}", filters, protocols: [27], delete: "", cvs: true, remote: true)
    end
    compare(cases, [false], roles: [:stock_pull_ours])
  end

  # A pull keeps the built-in `-C` names under `--delete-excluded` (#193): the
  # client that receives holds them as protections, where a receiving server
  # does not (a push deletes them, as stock does).
  def test_cvs_exclude_keeps_the_built_in_names_of_a_pull_under_delete_excluded
    pulls = [[] of String, ["+ s.o"], ["- keep.txt"]].map do |filters|
      Case.new("-C with #{filters}", filters, protocols: [29, 30, 31],
        delete: "", cvs: true, remote: true)
    end
    compare(pulls, [true], roles: [:ours_pull, :stock_pull_ours])

    pushes = [[] of String, ["+ s.o"], ["- keep.txt"]].map do |filters|
      Case.new("push -C with #{filters}", filters, protocols: [29, 30, 31],
        delete: "", cvs: true, remote: true, push: true)
    end
    compare(pushes, [true], roles: [:ours_push, :stock_push_ours])
  end

  # The names a sink's own `.cvsignore` lists are kept by a plain `--delete` at
  # every protocol, 27 included: a receiving client holds the per-directory
  # half locally, and a receiving server does too (#193).
  def test_cvs_exclude_keeps_what_the_sinks_cvsignore_names_at_every_protocol
    pulls = [Case.new("-C with the sink's .cvsignore", [] of String, protocols: [27, 29, 31],
      delete: "--delete", cvs: true, remote: true)]
    compare(pulls, [false], roles: [:ours_pull, :stock_pull_ours])

    pushes = [Case.new("push -C with the sink's .cvsignore", [] of String, protocols: [27, 29, 31],
      delete: "--delete", cvs: true, remote: true, push: true)]
    compare(pushes, [false], roles: [:ours_push, :stock_push_ours])
  end

  # A receiving server judges the rules the client sent before the built-in
  # `-C` names, as stock does: a client's `+ y.o` (a risk for the sink's `y.o`,
  # which the source lacks and `*.o` names) is what decides it, so `y.o` goes (#193).
  def test_an_include_a_push_sends_is_judged_before_the_cvs_names
    cases = [Case.new("push -C with + y.o", ["+ y.o"], protocols: [27, 29, 31],
      delete: "--delete", cvs: true, remote: true, push: true)]
    compare(cases, [false], roles: [:ours_push, :stock_push_ours])
  end

  # A push at protocol 27 (#54 and review): a stock sender sends the plain rule
  # for what only letters make sided, expands `-C` itself, and sends nothing for
  # a per-directory rule that does not travel. The reference is stock pushing to
  # a stock server, since protocol 27 cannot run locally with `-C`.
  def test_a_push_at_protocol_27_sends_what_a_stock_sender_sends
    cases = [] of Case
    [[] of String, ["-r *.o"], ["P *.o"], ["+r *.o", "- *.o"], ["R *.o", "- *.o"], ["-s *.o"],
     ["H *.o"]].each do |filters|
      cases << Case.new("push 27 #{filters}", filters, protocols: [27], remote: true, push: true,
        cvs: filters.empty?)
    end
    cases << Case.new("push 27 -C --delete-excluded", [] of String, protocols: [27], remote: true,
      push: true, cvs: true)
    cases << Case.new(":- .f with --delete-excluded", [":- .f"], "*.o\n", protocols: [27],
      remote: true, push: true)
    compare(cases.reject(&.label.includes?("--delete-excluded")), [false], roles: [:ours_push])
    compare(cases.select(&.label.includes?("--delete-excluded")), [true], roles: [:ours_push])
  end

  # The rule file the run replaces still counts as the sink had it (#49): stock
  # judges `--delete` and `--delete-before` by the file the sink held, and a
  # chunked run (a receiving server, a pulling client at 30 and above) scans
  # after the files have been written. Where stock deletes what the new file no
  # longer protects (`--delete-after`, and `--delete-delay` for an unlisted
  # directory) this port keeps more; it never keeps less.
  def test_a_rule_file_the_run_replaces_still_protects_what_it_did
    cases = [] of Case
    {"--delete" => false, "--delete-before" => false, "--delete-after" => true,
     "--delete-delay" => true}.each do |flag, lenient|
      [false, true].each do |chunked|
        {": .f" => ["- *.txx\n", "replaced"], ":n .f" => ["- *.txx\n", "replaced, no inherit"],
         ": .f " => ["", "removed"]}.each do |directive, (source, label)|
          cases << Case.new("#{directive.strip} #{label} #{flag}#{chunked ? " chunked" : ""}", [directive.strip],
            "- *.o\n", protocols: [29, 30, 31], delete: flag, source_file: source,
            chunked: chunked, lenient: lenient)
        end
      end
    end
    compare(cases, [false], roles: [:stock_push_ours, :ours_pull])
  end

  # What a merge directive's own letters do to the rules its file holds, and a
  # rule that names both sides inside the file.
  def test_a_merge_file_hands_its_side_letters_to_the_rules_it_holds
    cases = [] of Case
    {"- *.o\n"        => [":rs", ":sr", ":r", ":s", ":"],
     "-rs *.o\n"      => [":"],
     "+ s.o\n- *.o\n" => [":rs", ":r"]}.each do |text, directives|
      directives.each do |directive|
        cases << Case.new("#{directive} .f holding #{text.inspect}", ["#{directive} .f"], text)
      end
    end
    compare(cases, [true], roles: [:ours_push, :stock_pull_ours])
  end

  def test_the_rules_this_port_sends_to_a_stock_receiver_are_the_ones_stock_sends
    [29, 31].each do |protocol|
      [true, false].each do |del_excl|
        sent = {} of String => String
        ["-rs *.o", "-r *.o", "P *.o", "- *.o", "+rs *.o", "-s *.o"].each do |line|
          rules = Rules.new
          rules.add(line)
          bytes = IO::Memory.new
          rules.write(Wire.new(bytes), Side::Sender, protocol, del_excl)
          sent[line] = bytes.to_s.gsub(/[^ -~]+/, "|").strip('|')
        end
        assert_equal expected_wire(del_excl), sent, "protocol #{protocol} del_excl=#{del_excl}"
      end
    end
  end

  # What a pulling client writes to the sender is what stock writes (#52): a
  # rule about the receiving side alone is left off, a sender-only rule is
  # spelled `-s`/`+s`, and under `--delete-excluded` so is an unsided one.
  def test_the_rules_a_receiving_side_writes_are_the_ones_a_stock_client_writes
    plain = {"- *.o" => "- *.o", "+ *.o" => "+ *.o", "-s *.o" => "-s *.o", "+s *.o" => "+s *.o",
             "-r *.o" => "", "+r *.o" => "", "-rs *.o" => "-sr *.o", "H *.o" => "-s *.o",
             "S *.o" => "+s *.o", "P *.o" => "", "R *.o" => "", "!" => "", ": .f" => ": .f",
             ":s .f" => ":s .f", ":r .f" => "", ":- .f" => ":- .f", "- gone/" => "- gone/"}
    [29, 30, 31].each do |protocol|
      [true, false].each do |del_excl|
        plain.each do |line, expected|
          expected = expected.sub(/\A([-+])/, "\\1s") if del_excl && line.in?("- *.o", "+ *.o", "- gone/")
          rules = Rules.new
          rules.add(line)
          bytes = IO::Memory.new
          rules.write(Wire.new(bytes), Side::Receiver, protocol, del_excl)
          sent = bytes.to_s.gsub(/[^ -~]+/, "|").strip('|')
          assert_equal expected, sent, "#{line} protocol #{protocol} del_excl=#{del_excl}"
        end
      end
    end
    # A clear drops what came before it, and nothing of either is sent.
    rules = Rules.new
    ["- a", "!", "- b"].each { |line| rules.add(line) }
    bytes = IO::Memory.new
    rules.write(Wire.new(bytes), Side::Receiver, 31)
    assert_equal "- b", bytes.to_s.gsub(/[^ -~]+/, "|").strip('|')
  end

  # `-C` is left to the sender on a pull, as stock leaves it, and the built-in
  # names are perishable from protocol 30 (#53) and not before.
  def test_a_receiving_side_does_not_write_the_cvs_rules_and_a_sender_writes_the_names
    [29, 30, 31].each do |protocol|
      rules = Rules.new
      rules.add_cvs_exclude(protocol)
      bytes = IO::Memory.new
      rules.write(Wire.new(bytes), Side::Receiver, protocol)
      assert_equal "", bytes.to_s.gsub(/[^ -~]+/, "|").strip('|')

      bytes = IO::Memory.new
      rules.write(Wire.new(bytes), Side::Sender, protocol)
      sent = bytes.to_s.gsub(/[^ -~]+/, "|").strip('|').split('|')
      assert_equal ":C .cvsignore", sent.first
      assert_equal protocol >= 30 ? "-p RCS" : "- RCS", sent[1]
      refute_includes sent, "-C "
    end
  end

  # --- the runs -----------------------------------------------------------------

  private def expected_wire(del_excl : Bool) : Hash(String, String)
    # Read off a stock 3.5.0 client sending the same rules to a receiving
    # server: `-sr` travels as written, and an unsided rule is not sent at all
    # under `--delete-excluded`. (Stock spells a protect rule `-r` where this
    # port writes `P`; a receiver reads either.)
    {"-rs *.o" => "-sr *.o", "-r *.o" => "P *.o", "P *.o" => "P *.o",
     "+rs *.o" => "+sr *.o", "-s *.o" => "", "- *.o" => del_excl ? "" : "- *.o"}
  end

  private def compare(cases : Array(Case), del_excl_modes : Array(Bool),
                      roles : Array(Symbol) = [:stock_push_ours, :stock_pull_ours, :ours_pull, :ours_push]) : Nil
    skip "rsync is not installed" unless Process.find_executable("rsync")
    problems = [] of String
    cases.each do |item|
      item.protocols.each do |protocol|
        del_excl_modes.each do |del_excl|
          words = [item.delete, (del_excl ? "--delete-excluded" : "")].reject(&.empty?)
          control = run(:control, item, words, del_excl, protocol)
          roles.each do |role|
            next if item.skip.includes?(role)

            got = run(role, item, words, del_excl, protocol)
            next if got == control
            # Where this port keeps more than stock does (a rule file the run
            # replaced under --delete-after or --delete-delay), nothing stock
            # keeps may be gone.
            next if item.lenient && (control.keys - got.keys).empty?

            problems << "#{role} #{item.label} #{words.join(' ')} protocol #{protocol}\n" \
                        "  stock #{control.keys.sort!}\n  ours  #{got.keys.sort!}"
          end
        end
      end
    end
    assert_empty problems, problems.join("\n")
  end

  private def run(role : Symbol, item : Case, words : Array(String), del_excl : Bool,
                  protocol : Int32) : Hash(String, String)
    with_trees(item.file, item.cvs, item.source_file) do |source, dest|
      filters = item.filters.map { |line| "--filter=#{line}" }
      base = ["-a", "--protocol=#{protocol}", *words, *filters]
      base << "-C" if item.cvs
      case role
      when :control
        if item.remote && item.push
          stock([*base, "-e", stand_in, "--rsync-path=/usr/bin/rsync", "#{source}/", "host:#{dest}/"])
        elsif item.remote
          stock([*base, "-e", stand_in, "--rsync-path=/usr/bin/rsync", "host:#{source}/", "#{dest}/"])
        else
          stock([*base, "#{source}/", "#{dest}/"])
        end
      when :stock_push_ours
        stock([*base, "-e", stand_in, "--rsync-path=#{server_binary}", "#{source}/", "host:#{dest}/"])
      when :stock_pull_ours
        stock([*base, "-e", stand_in, "--rsync-path=#{server_binary}", "host:#{source}/", "#{dest}/"])
      else
        client(role, item, del_excl, words, source, dest, protocol)
      end
      tree(dest)
    end
  end

  private def stock(argv : Array(String)) : Nil
    output = IO::Memory.new
    status = Process.run("timeout", [DEADLINE.total_seconds.to_i.to_s, "rsync", *argv],
      output: output, error: output)
    assert_equal 0, status.exit_code, "rsync #{argv.join(' ')}: #{output}"
  end

  # This port's client against a stock peer.
  private def client(role : Symbol, item : Case, del_excl : Bool, words : Array(String),
                     source : String, dest : String, protocol : Int32) : Nil
    options = Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      del: delete_mode(words.first?),
      del_excl: del_excl, cvs_exclude: item.cvs)
    rules = Rules.new
    rules.base = source
    item.filters.each { |line| rules.add(line) }
    push = role == :ours_push
    inc = item.chunked && options.inc_recurse?(protocol, TransferRole::Receiver)
    argv = if push
             ServerArgs.build(options, :sender, sources: ["#{source}/"], sink: dest, protocol: protocol)
           else
             ServerArgs.build(options, :receiver, sources: ["#{source}/"], protocol: protocol, inc_recurse: inc)
           end
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol, inc_recurse_requested: inc)
      session.wire.timeout = DEADLINE
      Handshake.client(session)
      if push
        Sender.new(session, options, ["#{source}/"], rules).run
      else
        Receiver.new(session, options, dest, rules, sources: ["#{source}/"]).run
      end
    ensure
      child.close_write rescue nil
      child.wait(DEADLINE) rescue nil
    end
  end

  private def delete_mode(flag : String?) : DeleteMode
    case flag
    when "--delete-before" then DeleteMode::Before
    when "--delete-after"  then DeleteMode::After
    when "--delete"        then DeleteMode::Unspecified
    else                        DeleteMode::None
    end
  end

  private def tree(root : String) : Hash(String, String)
    entries = {} of String => String
    prefix = "#{root}/"
    Dir.glob("#{prefix}**/*", match: File::MatchOptions::DotFiles).sort!.each do |path|
      info = File.info(path, follow_symlinks: false)
      entries[path[prefix.size..]] = info.directory? ? "dir" : "file:#{File.read(path)}"
    end
    entries
  end

  private def with_trees(file : String?, cvs : Bool = false, source_file : String? = nil, &)
    root = File.join(Dir.tempdir, "openrsync-delete-excluded-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      {"keep.txt" => "keep\n", "a/m.txt" => "m\n", "s.o" => "s\n"}.each { |name, text| put(source, name, text) }
      {"y.o" => "x\n", "a/x.o" => "x\n", "gone/z.o" => "x\n", "gone/w.txt" => "x\n",
       "old.txt" => "x\n"}.each { |name, text| put(dest, name, text) }
      if cvs
        {"core" => "c\n", "t.tmp~" => "t\n", "sub/.git/head" => "h\n", "sub/n.txt" => "n\n",
         "z.keep" => "z\n", ".cvsignore" => "z.keep\n", "sub/.cvsignore" => "n.txt\n"}.each do |name, text|
          put(source, name, text)
        end
        put(dest, "core", "old\n")
        # The sink's own `.cvsignore` names what a plain `--delete` keeps (#193).
        put(dest, ".cvsignore", "dz.keep\n")
        put(dest, "dz.keep", "d\n")
      end
      if file
        replacement = source_file || file
        put(source, ".f", replacement) unless replacement.empty?
        put(dest, ".f", file)
      end
      stamp(source)
      stamp(dest)
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def put(root : String, name : String, text : String) : Nil
    path = File.join(root, name)
    Dir.mkdir_p(File.dirname(path))
    File.write(path, text)
  end

  private def stamp(root : String) : Nil
    old = Time.unix(1_500_000_000)
    Dir.glob("#{root}/**/*", match: File::MatchOptions::DotFiles).each { |path| File.utime(old, old, path) }
    File.utime(old, old, root)
  end

  @@stand_in : String?
  @@server : String?

  private def stand_in : String
    @@stand_in ||= begin
      path = File.join(Dir.tempdir, "openrsync-delete-excluded-stand-in-#{Random::Secure.hex(6)}")
      File.write(path, "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n")
      File.chmod(path, 0o755)
      at_exit { File.delete(path) rescue nil }
      path
    end
  end

  private def server_binary : String
    @@server ||= begin
      root = File.join(Dir.tempdir, "openrsync-delete-excluded-bin-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      binary = File.join(root, "rsync-server")
      output = IO::Memory.new
      status = Process.run("crystal", ["build", "--no-debug",
                                       File.expand_path("support/rsync_server.cr", __DIR__), "-o", binary],
        output: output, error: output, chdir: File.expand_path("..", __DIR__))
      raise "could not build the server:\n#{output}" unless status.success?

      at_exit { FileUtils.rm_rf(root) }
      binary
    end
  end
end
