require "./spec_helper"
require "./interop_local_errors_spec"

# A destination name that holds another kind of thing than the source's (issues
# 65, 66 and 69), against a stock rsync 3.5.0: the tree, the status and the source
# have to be stock's, with this port as the pulling client and as the receiving
# server, with one list and with a chunked one, at protocols 27 and 31 (the
# shapes about the effect of one option at 31 alone).
#
# Stock replaces a link, a file or a special over a directory when the run
# deletes (`--force` or any delete timing) and keeps the directory otherwise;
# a dry run says what a real one would; and `--update` keeps only a newer
# regular file.
class InteropTypeChangeTest < Minitest::Test
  include ShapeRunner

  ALL = [27, 31]
  # The shapes about one option's effect run at the newest protocol alone.
  NEWEST = [31]

  # The setups, in the shell: `@S@` is the source, `@T@` the destination and
  # `@X@` the side directory. The stamps are fixed so a replaced name is told
  # from a kept one.
  FILE   = "echo 1 > @S@/x; touch -d @1000000000 @S@/x"
  LINK   = "ln -s a @S@/x"
  FIFO   = "mkfifo @S@/x"
  EMPTY  = "mkdir @T@/x"
  FULL   = "mkdir @T@/x; echo 1 > @T@/x/y; touch -d @1000000000 @T@/x/y"
  DEEP   = "mkdir -p @T@/x/sub @T@/x/emp; echo 1 > @T@/x/sub/y; echo 1 > @T@/x/z; ln -s ../../source @T@/x/l"
  NEWER  = "echo 2 > @T@/x; touch -d @1500000000 @T@/x"
  OLDER  = "echo 2 > @T@/x; touch -d @500000000 @T@/x"
  SYMLNK = "ln -s z @T@/x; touch -h -d @1500000000 @T@/x"
  DFIFO  = "mkfifo @T@/x; touch -d @1500000000 @T@/x"

  def test_a_name_replaces_a_directory_stock_replaces
    list = [] of Shape
    {"a file" => FILE, "a link" => LINK, "a fifo" => FIFO}.each do |kind, source|
      [NONE, ["--delete"], ["--delete-before"], ["--delete-after"], ["--delete-delay"],
       ["--delete-excluded"], ["--force"], ["--force", "--backup"], ["--delete", "--backup"],
       ["--delete", "--backup-dir=@AUX@"]].each do |words|
        list << shape("#{kind} over a directory with a file", source, FULL, words, protocols: ALL)
      end
      list << shape("#{kind} over an empty directory", source, EMPTY, NONE, protocols: ALL)
    end
    {"a file" => FILE, "a link" => LINK}.each do |kind, source|
      [["--force"], ["--delete"], ["--delete", "--max-delete=1"], ["--force", "--max-delete=2"],
       ["--delete", "--max-delete=0"]].each do |words|
        list << shape("#{kind} over a deep directory", source, DEEP, words)
      end
    end
    run_shapes(list)
  end

  # Only under a delete timing: a receiving server is sent no rules for `--force`
  # alone, so stock's own server removes what stock's local run keeps.
  def test_a_protected_name_keeps_the_directory
    list = [] of Shape
    {"a file" => FILE, "a link" => LINK}.each do |kind, source|
      {"P x/y", "- x/y"}.each do |rule|
        list << shape("#{kind} over a directory, #{rule}", source, FULL,
          ["--delete", "-f", rule.tr(" ", "_")], [rule])
      end
      list << shape("#{kind} over a deep directory, a protected file", source, DEEP,
        ["--delete", "-f", "P_x/sub/y"], ["P x/sub/y"])
      list << shape("#{kind} over a directory, a rule and --delete-excluded", source, FULL,
        ["--delete-excluded", "-f", "-_x/y"], ["- x/y"])
    end
    run_shapes(list)
  end

  # A link `--ignore-existing` keeps at a directory's name takes the directory's
  # time itself, and what it points to is not touched (issue 76).
  def test_the_target_of_a_kept_link_keeps_its_time
    list = [] of Shape
    source = "mkdir @S@/x; touch -d @1000000000 @S@/x"
    target = "mkdir @T@/out; touch -d @1200000000 @T@/out"
    {"a directory" => "#{target}; ln -s out @T@/x", "nothing" => "ln -s nowhere @T@/x",
     "a file" => "echo 1 > @T@/f; touch -d @1200000000 @T@/f; ln -s f @T@/x"}.each do |what, dest|
      list << shape("a directory over a kept link to #{what}", source, dest,
        ["--ignore-existing"], protocols: ALL, times: true)
    end
    run_shapes(list)
  end

  # What a basis directory's copy replaces or takes away: a link or a fifo is
  # backed up, a regular file is not (issue 78).
  def test_a_basis_match_over_something_held
    list = [] of Shape
    basis = "cp -p @S@/x @X@/x"
    {"a link to itself" => "ln -s x @T@/x", "a link" => SYMLNK, "a fifo" => DFIFO,
     "an older file" => OLDER}.each do |held, dest|
      {"--compare-dest", "--link-dest"}.each do |option|
        [NONE, ["--backup"]].each do |more|
          list << shape("a file over #{held}, #{option}", "#{FILE}; #{basis}", dest,
            ["#{option}=@AUX@", *more])
        end
      end
    end
    run_shapes(list)
  end

  # `--checksum` outranks `--size-only`, in the sink and in a basis directory
  # (issue 79).
  def test_checksum_outranks_size_only
    list = [] of Shape
    source = "echo SRC > @S@/x; touch -d @1000000000 @S@/x"
    {"a same-size file" => "echo TTT > @T@/x; touch -d @1000000000 @T@/x",
     "the same file"    => "echo SRC > @T@/x"}.each do |held, dest|
      list << shape("a file over #{held}", source, dest, ["-c", "--size-only"], protocols: ALL)
    end
    {"--compare-dest", "--link-dest", "--copy-dest"}.each do |option|
      {"other content" => "LLL", "the same content" => "SRC"}.each do |what, text|
        list << shape("a basis copy with #{what}, #{option}",
          "#{source}; echo #{text} > @X@/x; touch -d @1000000000 @X@/x", "",
          ["-c", "--size-only", "#{option}=@AUX@"])
      end
    end
    run_shapes(list)
  end

  # `--size-only` takes a basis copy of the source's size as the same file, but
  # only where the sink holds no name of its own: a name it holds is judged by
  # its own size, and a basis copy that is not the file in every attribute does
  # not stand in for it (issue 80). A `--compare-dest` copy of another stamp over
  # an absent name is stock's one loss of data, kept apart in AGENTS.md.
  def test_size_only_leaves_a_basis_copy_to_a_name_the_sink_lacks
    list = [] of Shape
    source = "echo SRC > @S@/x; touch -d @1000000000 @S@/x"
    {"--link-dest", "--copy-dest", "--compare-dest"}.each do |option|
      {"the same stamp" => 1000000000, "another stamp" => 1100000000}.each do |what, stamp|
        {"a copy of another size"  => "echo TTTTT > @T@/x; touch -d @1200000000 @T@/x",
         "a copy of the same size" => "echo TTT > @T@/x; touch -d @1200000000 @T@/x",
         "the same file"           => "echo SRC > @T@/x; touch -d @1200000000 @T@/x"}.each do |held, dest|
          list << shape("a basis copy of #{what}, #{option}, over #{held}",
            "#{source}; echo LLL > @X@/x; touch -d @#{stamp} @X@/x", dest,
            ["--size-only", "#{option}=@AUX@"])
        end
      end
      list << shape("a basis copy of the same stamp, #{option}, over no file",
        "#{source}; echo LLL > @X@/x; touch -d @1000000000 @X@/x", "",
        ["--size-only", "#{option}=@AUX@"])
    end
    run_shapes(list)
  end

  # Under `--size-only` a directory, a link or a fifo at the name is no file,
  # so a basis copy stands in there as it does for an absent name (issue 81).
  def test_size_only_takes_a_non_file_at_the_name_for_no_file
    list = [] of Shape
    source = "echo SRC > @S@/x; touch -d @1000000000 @S@/x"
    {"--link-dest", "--copy-dest"}.each do |option|
      {"a link" => "echo OTH > @T@/o; ln -s o @T@/x", "a dangling link" => "ln -s nowhere @T@/x",
       "a link to a directory" => "mkdir @T@/d; echo 1 > @T@/d/k; ln -s d @T@/x",
       "a fifo" => "mkfifo @T@/x", "an empty directory" => "mkdir @T@/x"}.each do |held, dest|
        [NONE, ["--delete"], ["--backup"]].each do |more|
          list << shape("a basis copy of another stamp, #{option}, over #{held}",
            "#{source}; echo LLL > @X@/x; touch -d @1100000000 @X@/x", dest,
            ["--size-only", "#{option}=@AUX@", *more], protocols: ALL)
        end
      end
    end
    run_shapes(list)
  end

  # `--update` keeps a newer regular file and nothing else (issue 69).
  def test_update_keeps_only_a_newer_regular_file
    list = [] of Shape
    {"a newer file" => NEWER, "an older file" => OLDER, "a newer link" => SYMLNK,
     "a newer fifo" => DFIFO, "a newer empty directory" => EMPTY}.each do |held, dest|
      [["-u"], ["-u", "-n"], ["-u", "--inplace"]].each do |words|
        list << shape("a file over #{held}", FILE, dest, words, protocols: ALL)
      end
    end
    run_shapes(list)
  end

  def test_the_options_that_leave_a_name_alone_leave_its_directory
    list = [] of Shape
    [["--existing", "--force"], ["--ignore-existing", "--force"], ["--max-size=0", "--force"]].each do |words|
      list << shape("a file over a full directory", FILE, FULL, words)
    end
    run_shapes(list)
  end

  # A directory the source holds where the sink holds a file, a link or a
  # special: a dry run lists what it would do instead of ending (issue 66).
  def test_a_dry_run_goes_on_where_a_directory_replaces_something
    list = [] of Shape
    {"a file" => "echo 1 > @T@/x", "a link" => "ln -s z @T@/x",
     "a link to a directory" => "mkdir @T@/d; echo 1 > @T@/d/y; ln -s d @T@/x",
     "a fifo" => "mkfifo @T@/x"}.each do |held, dest|
      {""                     => "mkdir @S@/x; echo 1 > @S@/x/y; echo 1 > @S@/z",
       " with a subdirectory" => "mkdir -p @S@/x/s; echo 1 > @S@/x/s/y; echo 1 > @S@/z"}.each do |what, source|
        [["-n"], ["-n", "--delete"]].each do |words|
          list << shape("a directory#{what} over #{held}", source, dest, words, protocols: ALL)
        end
      end
    end
    run_shapes(list)
  end

  def test_a_dry_run_reports_the_failure_a_real_run_has
    list = [] of Shape
    {"a file" => FILE, "a link" => LINK, "a fifo" => FIFO}.each do |kind, source|
      [["-n"], ["-n", "--delete"], ["-n", "--force"], ["-n", "--delete", "--max-delete=1"]].each do |words|
        list << shape("#{kind} over a directory, a dry run", source, FULL, words)
      end
    end
    list << shape("a file over a deep directory, a dry run", FILE, DEEP, ["-n", "--delete", "--backup"])
    run_shapes(list)
  end

  # `--ignore-existing` keeps what stands where the source has a directory, and
  # every name below the directory fails (stock ends in 23 when there is one).
  def test_ignore_existing_keeps_what_a_directory_would_replace
    list = [] of Shape
    {"a file" => "echo 2 > @T@/x", "a link" => "ln -s z @T@/x", "a fifo" => "mkfifo @T@/x"}.each do |held, dest|
      {"an empty directory" => "mkdir @S@/x", "a directory with a file" => "mkdir @S@/x; echo 1 > @S@/x/y",
       "a directory with a directory" => "mkdir -p @S@/x/s; echo 1 > @S@/x/s/y"}.each do |what, source|
        [["--ignore-existing"], ["--ignore-existing", "--backup"], ["--ignore-existing", "-n"]].each do |words|
          list << shape("#{what} over #{held}", source, dest, words, protocols: ALL)
        end
      end
    end
    list << shape("a directory over a directory", "mkdir @S@/x", "mkdir @T@/x", ["--ignore-existing"])
    run_shapes(list)
  end

  NONE = [] of String

  private def shape(label : String, source : String, dest : String, words : Array(String),
                    rules : Array(String) = NONE, status : Int32 = AGREE,
                    protocols : Array(Int32) = NEWEST, times : Bool = false) : Shape
    all = ["-a", *words]
    # What this port's own options are: the words without the dry run, which
    # is an option of its own, and without the filter lines, which are rules.
    own = [] of String
    skip = false
    words.each do |word|
      if skip
        skip = false
      elsif word == "-f"
        skip = true
      elsif word != "-n"
        own << word
      end
    end
    Shape.new("#{label} #{words.join(' ')}",
      ->(s : String, d : String, x : String) {
        Dir.mkdir_p(x)
        [source, dest].each do |command|
          command = command.gsub("@S@", s).gsub("@T@", d).gsub("@X@", x)
          assert Process.run("sh", ["-c", command], output: Process::Redirect::Close,
            error: Process::Redirect::Close).success?, "#{label}: #{command}"
        end
      },
      all, ["@SRC@/"],
      ->(x : String) {
        argv = own.map(&.gsub("@AUX@", x))
        ServerArgv.parse(["--server", "-rlptgoD", *argv, ".", "dest"]).options.copy_with(
          dry_run: words.includes?("-n") ? DryRun::Full : DryRun::Disabled)
      },
      status: status, filters: rules, times: times, protocols: protocols)
  end
end
