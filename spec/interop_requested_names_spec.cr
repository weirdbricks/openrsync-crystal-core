require "./spec_helper"
require "file_utils"

# The check a pull makes of the peer's names, against senders that are not
# hostile: stock rsync 3.5.0 and this port's own server. Every shape here has
# to come through with exactly the tree a run that trusts the peer
# (`sources: nil`) leaves, at protocols 27, 30 and 31, and chunked where the
# protocol allows it, so a refusal of anything a legitimate sender writes shows
# up as a failure with the shape's name on it.
#
# The remote end is a stand-in for ssh that runs the rest of the command
# through `sh -c`, so the words the real argument builder writes (and how it
# quotes them) are the words the far end reads.
class InteropRequestedNamesTest < Minitest::Test
  # A buffered stream whose push lets other fibers run before the buffer is
  # marked empty, as a write to a full pipe does.
  private class GivingWay < IO
    def initialize(@child : OpenRsyncCrystalCore::Transport::Child)
      @held = IO::Memory.new
    end

    def read(slice : Bytes) : Int32
      @child.read(slice)
    end

    def write(slice : Bytes) : Nil
      @held.write(slice)
    end

    def flush : Nil
      return if @held.empty?

      @child.write(@held.to_slice)
      @child.flush
      5.times { Fiber.yield }
      @held.clear
    end

    def read_timeout=(value : Time::Span?) : Time::Span?
      @child.read_timeout = value
    end

    def close : Nil
      @child.close
    end
  end

  include OpenRsyncCrystalCore

  FAKE_HOST = "requested-names-host"

  # The words a stock sender is told, in the order `--secluded-args` and the
  # plain command line both give them.
  STAND_IN = "#!/bin/sh\nshift\nexec /bin/sh -c \"$*\"\n"

  FILES = {
    "a1.txt"       => "one\n",
    "a2.txt"       => "two\n",
    "b.txt"        => "bee\n",
    ".hid"         => "hidden\n",
    "we ird.txt"   => "space\n",
    "st*r"         => "star\n",
    "dir/f"        => "f\n",
    "dir/f.o"      => "object\n",
    "dir/.myrules" => "- f.o\n",
    "dir/sub/g"    => "g\n",
    "d2/h"         => "h\n",
    "ex/k"         => "k\n",
    "ex/in/z"      => "z\n",
    "a/b/x"        => "x\n",
    "a/b/c/leaf"   => "leaf\n",
  }

  PROTOCOLS = [27, 30, 31]

  # The shapes whose correct outcome is an empty destination: rsync skips a
  # directory it was not asked to walk, and an expansion that matches nothing
  # leaves nothing.
  EMPTY = ["directories without -r", "no match", "filter: exclude a directory arg",
           "filter: include and exclude -R"]

  # --- plain arguments ----------------------------------------------------------

  def test_arguments_without_relative
    {
      "several arguments"      => {["a1.txt", "dir/f", "d2", "ex/k"], f(recursive: true)},
      "trailing slash"         => {["dir/"], f(recursive: true)},
      "dot"                    => {["."], f(recursive: true)},
      "empty argument"         => {[""], f(recursive: true)},
      "dir/."                  => {["dir/."], f(recursive: true)},
      "dir/sub/.."             => {["dir/sub/.."], f(recursive: true)},
      "doubled slashes"        => {["dir//sub//"], f(recursive: true)},
      "normalised paths"       => {["./dir", "dir//sub", "dir/./sub", "dir/../d2"], f(recursive: true)},
      "files without -r"       => {["a1.txt", "b.txt", "dir/f"], f},
      "directories without -r" => {["dir/", "dir", "."], f},
      "-d with contents"       => {["dir/"], f(dirs: true)},
      "-d with a name"         => {["dir", "a/b"], f(dirs: true)},
      "odd names"              => {["we ird.txt", ".hid", "st*r"], f(recursive: true)},
      "a directory and a file" => {["d2", "b.txt"], f(recursive: true)},
    }.each do |label, (sources, flags)|
      verify(label, sources, **flags)
    end
  end

  def test_wildcards_are_expanded_by_the_remote_rsync_under_secluded_args
    {
      "star suffix"       => ["a*.txt"],
      "directories"       => ["d*"],
      "directories slash" => ["d*/"],
      "query and class"   => ["?1.txt", "[ab].txt"],
      "inside a dir"      => ["dir/*"],
      "middle component"  => ["*/f"],
      "escaped star"      => ["st\\*r"],
      "literal star name" => ["st*r"],
      "no match"          => ["nomatch*"],
      "everything"        => ["*"],
    }.each do |label, sources|
      verify(label, sources, secluded: true, recursive: true)
    end
  end

  # Without --secluded-args the remote shell expands a wildcard in a source, as
  # it does for stock, so the names it finds come back and are held to the
  # pattern like any other: a directory's children, a `*/`, a pattern that
  # matches nothing.
  def test_wildcards_the_remote_shell_expands_are_accepted
    {
      "star suffix"       => ["a*.txt"],
      "directories"       => ["d*"],
      "directories slash" => ["d*/"],
      "query and class"   => ["?1.txt", "[ab].txt"],
      "inside a dir"      => ["dir/*"],
      "middle component"  => ["*/f"],
      "two components"    => ["d*/h"],
      "dir then sub"      => ["dir*/sub"],
      "literal star name" => ["st*r"],
      "escaped star"      => ["st\\*r"],
      "no match"          => ["nomatch*"],
      "everything"        => ["*"],
    }.each do |label, sources|
      verify(label, sources, recursive: true)
    end
  end

  def test_wildcards_the_remote_shell_expands_come_through
    # The words reach the far shell unquoted, as an `--old-args` run's would.
    [27, 31].each do |protocol|
      with_trees do |source, dest, control|
        words = ["a*.txt", "dir/s*"]
        options = options_for(recursive: true)
        pull(source, control, options, words, protocol, false, raw: true, check: false)
        pull(source, dest, options, words, protocol, false, raw: true, check: true)

        assert_equal tree(control), tree(dest), "raw shell words at protocol #{protocol}"
        assert File.exists?(File.join(dest, "a1.txt"))
        assert File.exists?(File.join(dest, "sub", "g"))
      end
    end
  end

  # --- --relative ----------------------------------------------------------------

  def test_relative_arguments
    shapes = {
      "a path"                => ["a/b"],
      "a file"                => ["a/b/x"],
      "a pivot"               => ["a/./b/c"],
      "a late pivot"          => ["a/b/./c"],
      "a trailing pivot"      => ["a/b/./"],
      "a leading dot"         => ["./a/b"],
      "a trailing dot"        => ["a/b/c/."],
      "two paths"             => ["dir/f", "a/b/c/leaf"],
      "doubled slashes"       => ["a//b///c"],
      "dot"                   => ["."],
      "a trailing slash"      => ["a/b/"],
      "files and directories" => ["b.txt", "dir/sub", "ex/in/z"],
    }
    shapes.each do |label, sources|
      verify("-R #{label}", sources, relative: true, recursive: true)
      verify("-R #{label} without -r", sources, relative: true)
      verify("-R #{label} with -d", sources, relative: true, dirs: true)
      # Below 30 stock's own sender leaves the parents out and its receiver
      # refuses that list, so only 30 and up can carry it.
      verify("-R #{label} without implied dirs", sources, relative: true,
        recursive: true, noimpdirs: true, from: 30)
    end
  end

  def test_relative_absolute_arguments
    with_trees do |source, _, _|
      [{27, false}, {31, false}, {31, true}].each do |(protocol, chunked)|
        absolute = ["#{source}/a/b/c", "#{source}/dir/f"]
        verify_in(source, "-R absolute", absolute, protocol, chunked, relative: true, recursive: true)
      end
    end
  end

  def test_relative_wildcards
    {
      "middle"     => ["a/*/x"],
      "last"       => ["a/b/c*"],
      "star"       => ["a/*"],
      "first"      => ["*/b"],
      "everything" => ["*/*/*"],
    }.each do |label, sources|
      verify("-R #{label}", sources, relative: true, recursive: true, secluded: true)
      verify("-R #{label} without -r", sources, relative: true, secluded: true)
    end
  end

  # --- --files-from --------------------------------------------------------------

  def test_a_list_this_side_holds
    names = FilesFrom.parse_all("a/b/x\ndir/f\nd2\nex/\n")
    [true, false].each do |relative|
      verify("local list relative=#{relative}", ["SRC/"], relative: relative,
        recursive: true, files_from: true, listed: names)
      verify("local list relative=#{relative} without -r", ["SRC/"], relative: relative,
        files_from: true, listed: names)
      verify("local list relative=#{relative} with -d", ["SRC/"], relative: relative,
        dirs: true, files_from: true, listed: names)
    end

    root = FilesFrom.parse_all("dir/\n./\n")
    verify("the source directory itself", ["SRC/"], relative: true, recursive: true,
      files_from: true, listed: root)
    verify("the source directory itself without -R", ["SRC/"], recursive: true,
      files_from: true, listed: root)
  end

  # The names are written by one fiber while another reads the list, and a read
  # pushes buffered writes out. A stream that gives way in the middle of a push
  # is what a loaded machine does to a pipe: the filter list then went out twice
  # and the peer, which read it as the end of the names, sent nothing.
  def test_names_survive_a_push_that_gives_way
    names = FilesFrom.parse_all("a/b/x\ndir/f\n")
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, _|
        options = options_for(files_from: true, relative: true)
        argv = ServerArgs.build(options, :receiver, sources: ["#{source}/"], protocol: protocol)
        child = Transport::Child.new(argv)
        begin
          session = Session.new(Wire.new(GivingWay.new(child)), local_version: protocol)
          session.wire.timeout = 60.seconds
          Handshake.client(session)
          Receiver.new(session, options, dest, Rules.new, names, sources: ["#{source}/"]).run
        ensure
          child.close_write rescue nil
          child.wait(60.seconds) rescue nil
        end

        assert_equal "x\n", File.read(File.join(dest, "a/b/x")), "at protocol #{protocol}"
        assert_equal "f\n", File.read(File.join(dest, "dir/f")), "at protocol #{protocol}"
      end
    end
  end

  def test_a_list_on_the_far_host
    [true, false].each do |relative|
      verify("remote list relative=#{relative}", ["SRC/"], relative: relative,
        recursive: true, remote_list: "a/b/x\ndir/f\nd2\nex/\n")
      verify("remote list relative=#{relative} without -r", ["SRC/"], relative: relative,
        remote_list: "a/b/x\ndir/f\nd2\nex/\n")
    end
  end

  def test_a_remote_list_is_still_held_to_the_filters
    verify("remote list with an exclude", ["SRC/"], relative: true, recursive: true,
      remote_list: "dir/f\ndir/f.o\nd2\n", rules: ["- *.o"])
  end

  # Stock's receiver refuses an implied parent that its own rules exclude, so
  # this side must too, from the list and from a list on the far host.
  def test_an_excluded_implied_parent_is_refused_as_stock_refuses_it
    [27, 31].each do |protocol|
      with_trees do |source, dest, control|
        options = options_for(recursive: true, relative: true)
        rules = ["- /a/"]
        pull(source, control, options, ["a/b/x"], protocol, false, rules: rules, check: false)
        assert File.file?(File.join(control, "a/b/x")), "trusting the peer at protocol #{protocol}"

        error = assert_raises(ProtocolError) do
          pull(source, dest, options, ["a/b/x"], protocol, false, rules: rules, check: true)
        end
        assert_match(/excluded file-list name: a$/, error.message.to_s)
        refute File.exists?(File.join(dest, "a/b/x"))
      end
    end
  end

  def test_an_excluded_implied_parent_in_a_remote_list_is_refused
    [27, 31].each do |protocol|
      with_trees do |source, dest, control|
        list_file = File.join(File.dirname(source), "list")
        File.write(list_file, "a/b/x\n")
        options = options_for(recursive: true, relative: true).copy_with(
          files_from: true, files_from_source: FilesFrom.parse_argument(":#{list_file}"))
        rules = ["- /a/"]
        pull(source, control, options, ["#{source}/"], protocol, false, rules: rules, check: false)
        assert File.file?(File.join(control, "a/b/x")), "trusting the peer at protocol #{protocol}"

        error = assert_raises(ProtocolError) do
          pull(source, dest, options, ["#{source}/"], protocol, false, rules: rules, check: true)
        end
        assert_match(/excluded file-list name: a$/, error.message.to_s)
        refute File.exists?(File.join(dest, "a/b/x"))
      end
    end
  end

  # --- missing arguments and listings --------------------------------------------

  def test_missing_arguments
    verify("deleted missing", ["nothere", "a1.txt", "dir/nothere2"], recursive: true,
      delete_missing_args: true)
    verify("deleted missing -R", ["x/nothere", "a/b/x", "dir/nothere2"], recursive: true,
      relative: true, delete_missing_args: true)
    verify("ignored missing", ["nothere", "a1.txt"], recursive: true, ignore_missing_args: true)
  end

  # Stock's client refuses a missing argument that its own exclude rule names,
  # before it deletes anything for it, at 27 and 31 (measured against stock's
  # sender: `-`, `-s` and `H` refuse, with and without --delete-excluded).
  def test_a_missing_argument_an_exclude_rule_names_is_refused
    [27, 31].each do |protocol|
      with_trees do |source, dest, control|
        File.write(File.join(dest, "vanished.txt"), "old\n")
        File.write(File.join(control, "vanished.txt"), "old\n")
        options = options_for(recursive: true, delete_missing_args: true)
        rules = ["- vanished.txt"]
        pull(source, control, options, ["a1.txt", "vanished.txt"], protocol, false,
          rules: rules, check: false)
        # With the check off the name is not refused; a plain exclude still
        # protects it from deletion without --delete-excluded (#232).
        assert File.file?(File.join(control, "vanished.txt")), "trusting the peer at #{protocol}"

        error = assert_raises(ProtocolError) do
          pull(source, dest, options, ["a1.txt", "vanished.txt"], protocol, false,
            rules: rules, check: true)
        end
        assert_match(/excluded file-list name: vanished\.txt$/, error.message.to_s)
        assert File.file?(File.join(dest, "vanished.txt")), "the refused pull deleted at #{protocol}"
      end
    end
  end

  # `-C` adds a per-directory merge (`.cvsignore`), which switches stock's
  # client's name check off, so the same missing argument is taken with `-C`
  # as with `:C` written as a rule (measured against stock's sender at 27 and 31).
  def test_a_missing_argument_an_exclude_rule_names_is_taken_under_cvs_exclude
    [27, 31].each do |protocol|
      with_trees do |source, dest, control|
        File.write(File.join(dest, "vanished.txt"), "old\n")
        File.write(File.join(control, "vanished.txt"), "old\n")
        options = options_for(recursive: true, delete_missing_args: true, cvs_exclude: true)
        rules = ["- vanished.txt"]
        pull(source, control, options, ["a1.txt", "vanished.txt"], protocol, false,
          rules: rules, check: false)
        pull(source, dest, options, ["a1.txt", "vanished.txt"], protocol, false,
          rules: rules, check: true)
        assert File.file?(File.join(dest, "a1.txt")), "the pull with -C stopped at #{protocol}"
        assert File.file?(File.join(dest, "vanished.txt")), "the pull with -C deleted at #{protocol}"
      end
    end
  end

  def test_listings
    {
      "contents"  => ["dir/"],
      "a name"    => ["dir"],
      "dot"       => ["."],
      "two files" => ["a/b/x", "dir/f"],
    }.each do |label, sources|
      verify("--list-only #{label}", sources, list_only: true)
      verify("--list-only #{label} -r", sources, list_only: true, recursive: true)
      verify("--list-only #{label} -R", sources, list_only: true, relative: true)
    end
  end

  # --- filters -------------------------------------------------------------------

  def test_filters
    {
      "exclude by suffix"       => {["dir/"], ["- *.o"]},
      "exclude a directory"     => {["dir/"], ["- sub/"]},
      "exclude a file argument" => {["dir/f", "a1.txt"], ["- f"]},
      "exclude a directory arg" => {["dir", "d2"], ["- dir"]},
      "include and exclude"     => {["dir/"], ["+ sub/", "+ g", "- *"]},
      "include first"           => {["dir/"], ["+ f.o", "- *.o"]},
      "anchored"                => {["."], ["- /dir", "- /a"]},
      "a slash pattern"         => {["ex/"], ["- ex/in"]},
      "a directory pattern"     => {["."], ["- in/"]},
      "hide"                    => {["dir/"], ["H f.o"]},
      "protect"                 => {["dir/"], ["P f"]},
      "risk"                    => {["dir/"], ["R f"]},
      "perishable"              => {["dir/"], ["-p f.o"]},
      "a per-directory file"    => {["dir/"], [": .myrules"]},
      "a rule before it"        => {["dir/"], ["- f", ": .myrules"]},
      "a rule after it"         => {["dir/"], [": .myrules", "- f"]},
      "a leading **/ file"      => {["."], ["- **/a1.*"]},
      "a leading **/ directory" => {["."], ["- **/in/", "- **/d2/"]},
      "a negated rule"          => {["."], ["+ */", "-! d*/*"]},
      "** inside a name"        => {["."], ["- a**x"]},
      "*** for a directory"     => {["."], ["- ex/***/"]},
    }.each do |label, (sources, lines)|
      verify("filter: #{label}", sources, rules: lines, recursive: true)
      verify("filter: #{label} -R", sources, rules: lines, recursive: true, relative: true)
    end
  end

  def test_filter_options
    verify("--delete-excluded", ["dir/"], rules: ["- *.o"], recursive: true, del_excl: true)
    verify("-C", ["dir/"], recursive: true, cvs_exclude: true)
    verify("-C with a name", ["dir"], recursive: true, cvs_exclude: true, rules: ["- f"])
    verify("-m", ["."], recursive: true, prune_empty: true)
    verify("-m with a filter", ["."], recursive: true, prune_empty: true, rules: ["- *.txt"])
  end

  # --- this port's own server ---------------------------------------------------

  def test_this_ports_own_server_as_the_sender
    [27, 30, 31].each do |protocol|
      [false, true].each do |chunked|
        next if chunked && protocol < 30

        {
          "contents" => {["dir/"], f(recursive: true)},
          "names"    => {["a1.txt", "d2", "dir/f"], f(recursive: true)},
          "relative" => {["a/b", "dir/sub/g"], f(recursive: true, relative: true)},
          "no -r"    => {["a1.txt", "b.txt"], f},
        }.each do |label, (sources, flags)|
          with_trees do |source, dest, control|
            options = options_for(**flags).copy_with(rsync_path: server_binary)
            pull(source, control, options, sources, protocol, chunked, check: false, local: true)
            pull(source, dest, options, sources, protocol, chunked, check: true, local: true)

            assert_equal tree(control), tree(dest), "own server #{label} at #{protocol} chunked=#{chunked}"
            refute_empty tree(dest), "own server #{label} at #{protocol}"
          end
        end
      end
    end
  end

  # A caller whose sources disagree with what it asked the peer for is refused
  # the first name the peer sends, which is the check doing its work against a
  # real sender.
  def test_a_pull_is_refused_what_its_sources_do_not_name
    [27, 31].each do |protocol|
      with_trees do |source, dest, _|
        error = assert_raises(ProtocolError) do
          pull(source, dest, options_for(recursive: true), ["a1.txt", "b.txt"], protocol, false,
            told: ["a1.txt"])
        end

        assert_match(/unrequested file-list name: b\.txt/, error.message.to_s)
        refute File.exists?(File.join(dest, "b.txt"))
      end
    end
  end

  # --- helpers --------------------------------------------------------------------

  # The flags a table row names, in one type so a row can be splatted.
  private def f(recursive : Bool = false, dirs : Bool = false, relative : Bool = false)
    {recursive: recursive, dirs: dirs, relative: relative}
  end

  # Runs one shape at every protocol and list shape, once trusting the peer and
  # once holding it to the arguments, and insists on the same tree.
  private def verify(label : String, sources : Array(String), secluded : Bool = false,
                     listed : Array(FilesFrom::Name)? = nil, remote_list : String? = nil,
                     rules : Array(String) = [] of String, from : Int32 = 27, **flags) : Nil
    PROTOCOLS.each do |protocol|
      next if protocol < from

      [false, true].each do |chunked|
        next if chunked && protocol < 30

        with_trees do |source, dest, control|
          words = sources.map(&.gsub("SRC", source))
          options = options_for(**flags)
          if remote_list
            list_file = File.join(File.dirname(source), "list")
            File.write(list_file, remote_list)
            options = options.copy_with(files_from: true,
              files_from_source: FilesFrom.parse_argument(":#{list_file}"))
          elsif listed
            options = options.copy_with(files_from: true)
          end

          begin
            begin
              pull(source, control, options, words, protocol, chunked, secluded: secluded,
                listed: listed, rules: rules, check: false)
            rescue FilterError
              # A rule too modern for protocol 27 is not this spec's subject.
              next
            end
            pull(source, dest, options, words, protocol, chunked, secluded: secluded,
              listed: listed, rules: rules, check: true)
          rescue error
            flunk "#{label} at protocol #{protocol} chunked=#{chunked}: #{error.class}: #{error.message}"
          end

          assert_equal tree(control), tree(dest),
            "#{label} at protocol #{protocol} chunked=#{chunked}"
          # A shape that moved nothing would prove nothing, unless it is one
          # that is meant to.
          walks = flags[:recursive]? || flags[:dirs]? || files_list?(options)
          refute_empty tree(dest), "#{label} moved nothing" if walks && !EMPTY.includes?(label)
        end
      end
    end
  end

  # One shape against a fixture the caller already made, with absolute
  # arguments.
  private def verify_in(source : String, label : String, sources : Array(String),
                        protocol : Int32, chunked : Bool, **flags) : Nil
    options = options_for(**flags)
    dests = {false, true}.map do |check|
      dest = File.join(File.dirname(source), "dest-#{check}")
      Dir.mkdir_p(dest)
      pull(source, dest, options, sources, protocol, chunked, check: check)
      dest
    end
    assert_equal tree(dests[0]), tree(dests[1]), "#{label} at protocol #{protocol}"
    refute_empty tree(dests[1])
  end

  private def files_list?(options : Options) : Bool
    options.files_from
  end

  private def options_for(recursive : Bool = false, dirs : Bool = false,
                          relative : Bool = false, noimpdirs : Bool = false,
                          files_from : Bool = false, list_only : Bool = false,
                          delete_missing_args : Bool = false,
                          ignore_missing_args : Bool = false, del_excl : Bool = false,
                          cvs_exclude : Bool = false, prune_empty : Bool = false) : Options
    Options.new(recursive: recursive, dirs: dirs, relative: relative,
      noimpdirs: noimpdirs, files_from: files_from, list_only: list_only,
      delete_missing_args: delete_missing_args, ignore_missing_args: ignore_missing_args,
      del_excl: del_excl, cvs_exclude: cvs_exclude, prune_empty: prune_empty,
      preserve_times: true, preserve_perms: true, preserve_links: true,
      ssh_prog: stand_in)
  end

  # One pull from a sending peer, run in the fixture's own directory so that
  # relative arguments mean what they do on a remote host.
  private def pull(source : String, dest : String, options : Options, sources : Array(String),
                   protocol : Int32, chunked : Bool, secluded : Bool = false,
                   listed : Array(FilesFrom::Name)? = nil, rules : Array(String) = [] of String,
                   check : Bool = true, raw : Bool = false, local : Bool = false,
                   told : Array(String)? = nil) : Nil
    asks = chunked && ServerArgs.asks_for_inc_recurse?(options, protocol, TransferRole::Receiver)
    argv = if raw
             raw_argv(options, sources, protocol, asks)
           else
             ServerArgs.build(options, :receiver, sources: sources, protocol: protocol,
               inc_recurse: asks, protect_args: secluded, host: local ? nil : FAKE_HOST)
           end
    rule_set = Rules.new
    rules.each { |line| rule_set.add(line) }
    listing = options.list_only ? IO::Memory.new : nil

    Dir.cd(source) do
      child = Transport::Child.new(argv)
      begin
        session = Session.new(Wire.new(child), local_version: protocol,
          inc_recurse_requested: asks)
        session.wire.timeout = 60.seconds
        arguments = secluded ? ServerArgs.protected_arguments(options, :receiver, sources: sources) : nil
        Handshake.client(session, arguments: arguments)
        receiver = Receiver.new(session, options, dest, rule_set, listed,
          sources: check ? (told || sources) : nil)
        receiver.listing_io = listing if listing
        receiver.run
      ensure
        child.close_write rescue nil
        child.wait(60.seconds) rescue nil
      end
    end
    File.write(File.join(dest, ".listing"), listing.to_s) if listing
  end

  # The command a shell that expands the words itself would run: the options
  # as the builder writes them, then the words as typed.
  private def raw_argv(options : Options, sources : Array(String), protocol : Int32,
                       asks : Bool) : Array(String)
    argv = ServerArgs.build(options, :receiver, sources: ["PLACEHOLDER"], protocol: protocol,
      inc_recurse: asks)
    head = argv[0...-1].join(' ')
    ["/bin/sh", "-c", "exec #{head} #{sources.join(' ')}"]
  end

  # The tree under a directory, directories and file contents both, with a
  # listing a `--list-only` run printed when there is one (minus its dates).
  private def tree(root : String) : Hash(String, String)
    entries = {} of String => String
    prefix = root.ends_with?("/") ? root : "#{root}/"
    Dir.glob("#{prefix}**/*", match: :dot_files).sort!.each do |path|
      relative = path[prefix.size..]
      entries[relative] =
        if File.symlink?(path)
          "link"
        elsif File.directory?(path)
          "dir"
        elsif relative == ".listing"
          File.read(path).lines.map(&.sub(/\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d/, "")).join("\n")
        else
          File.read(path)
        end
    end
    entries
  end

  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-requested-#{Random::Secure.hex(5)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    control = File.join(root, "control")
    begin
      FILES.each do |name, content|
        path = File.join(source, name)
        Dir.mkdir_p(File.dirname(path))
        File.write(path, content)
      end
      Dir.mkdir_p(File.join(source, "empty", "inner"))
      Dir.mkdir_p(dest)
      Dir.mkdir_p(control)
      yield source, dest, control
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def stand_in : String
    @stand_in ||= begin
      path = File.join(Dir.tempdir, "openrsync-requested-ssh-#{Random::Secure.hex(4)}")
      File.write(path, STAND_IN)
      File.chmod(path, 0o755)
      at_exit { File.delete?(path) }
      path
    end
  end

  @@server : String?
  @stand_in : String?

  private def server_binary : String
    @@server ||= begin
      root = File.join(Dir.tempdir, "openrsync-requested-bin-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      binary = File.join(root, "rsync-server")
      source = File.expand_path("support/rsync_server.cr", __DIR__)
      output = IO::Memory.new
      status = Process.run("crystal", ["build", "--no-debug", source, "-o", binary],
        output: output, error: output, chdir: File.expand_path("..", __DIR__))
      raise "could not build #{source}:\n#{output}" unless status.success?

      at_exit { FileUtils.rm_rf(root) }
      binary
    end
  end
end
