# Copyright (c) 2021 Claudio Jeker <claudio@openbsd.org>
# Copyright (c) 2024 Klara, Inc.
# Copyright (c) Kristaps Dzonsons <kristaps@bsd.lv>
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

module OpenRsyncCrystalCore
  # Which end of the transfer is asking, openrsync's `enum fmode`.
  enum Side
    Sender
    Receiver
  end

  # A list of filter rules, ported from openrsync's `struct ruleset` and from
  # the matching half of `rules.c`: `parse_rule_impl`, `rules_match`,
  # `rule_match_action_xfer`, `rule_actionable` and `rules_base`.
  #
  # Rules only decide about paths the file list already holds: a rule can hide
  # an entry from the sender, protect one on the receiver, or delete-scan past
  # one. Like the C, the list is global to a transfer and answers -1 for a rule
  # that hides, protects or excludes, 1 for one that shows, risks or includes,
  # and 0 when no rule touches the path.
  class Rules
    private SPACE   = ' '.ord.to_u8
    private TAB     = '\t'.ord.to_u8
    private UNDERSC = '_'.ord.to_u8
    private HASH    = '#'.ord.to_u8
    private SEMI    = ';'.ord.to_u8
    private SLASH   = '/'.ord.to_u8
    private STAR    = '*'.ord.to_u8

    # The rules in the order they were added.
    getter rules : Array(FilterRule)

    # The root absolute rules resolve against.
    getter base : String

    # Offset in #base where the working directory ended, kept the way the C
    # keeps `rule_base_cwdend` so a later relative root reuses it.
    @cwd_end : Int32?

    # The clears in the list, each as the first rule it retires and the index
    # of the clear itself. A clear retires the rules before it from its start:
    # a clear written by the user starts at 0, and one a CVS list writes starts
    # where that list's names begin, so the `!` of CVSIGNORE leaves the
    # directives and rules before the `-C` alone, as stock does (#201).
    @clears : Array({Int32, Int32})

    # Where the names of the CVS list being added begin; a clear it writes
    # retires from here.
    @cvs_list_start : Int32 = 0

    # The indices of the rules a built-in CVS list gave (`-C`'s names, which
    # the sender's hiding message calls "[global CVS]").
    @cvs_global : Set(Int32) = Set(Int32).new

    # Where the sender's hiding message goes, when the run says its names (-vv):
    # called with the name, whether it is a directory and the pattern that hides
    # it. Nil otherwise, so a run without -vv does no extra work.
    property hiding_notice : Proc(String, Bool, String, Nil)? = nil

    # The names a walk of the current `--files-from` list has told as hidden,
    # with their kind; nil outside such a list (see #notice_hiding).
    property listed_hidden : Set({String, Bool})? = nil

    # The wire names of the `--relative` arguments given as absolute paths (with
    # no `/./` marker). Stock's hiding notice says such a name with its leading
    # slash, as the path was given (`/a/b/f.o`), while the names it sends and
    # matches have none; #notice_hiding puts the slash back for these only.
    @absolute_roots = Set(String).new

    # Whether an argument is an absolute `--relative` source with no `/./` marker.
    def self.absolute_relative?(source : String, relative : Bool) : Bool
      relative && source.starts_with?('/') && !source.includes?("/./")
    end

    # Notes the wire name of such an argument (see #absolute_roots).
    def note_absolute_root(name : String) : Nil
      @absolute_roots << name
    end

    # The name as the hiding notice says it.
    private def notice_name(name : String) : String
      root = @absolute_roots.find { |candidate| name == candidate || name.starts_with?("#{candidate}/") }
      root ? "/#{name}" : name
    end

    # The lists each dir-merge rule has pulled in so far, by rule index, in
    # the order the directories were walked.
    @chains : Hash(Int32, Array(MergeRule))

    # Where the rules `-C` stands for begin in the list, and which of them is
    # the `-C` exclude that carries the built-in names: a stock client never
    # writes the marker, and a pulling client writes none of them for
    # `--cvs-exclude` (the `C` on the command line has the sender expand for
    # itself); for `--filter=-C` it writes the rule `-C`, which `Rules#read`
    # expands on the sending side (#200).
    @cvs_start : Int32?
    @cvs_marker : Int32?
    @cvs_directive : Int32?

    # Whether the command line gave this list's `--filter=-C` before its
    # `--protocol`. Stock's client refuses that rule when it sends its list below
    # protocol 30 (`Sender#send_rules`), and accepts the same rule given after the
    # protocol, so the order decides it. The rule text does not carry the order:
    # the caller that parsed the command line sets this.
    property? cvs_before_protocol : Bool = false

    # Where the built-in names begin (the marker's own index, or the first name
    # below protocol 29), and whether this list is a client receiver's own. A
    # client receiver keeps those names under `--delete-excluded` (#193); the
    # names a peer sent, and a receiving server's own, are unsided and do not.
    @cvs_names : Int32?
    @cvs_protects : Bool = false

    # Whether the built-in names are added as perishable rules, which stock does
    # from protocol 30: they then do not protect a name inside a directory that
    # is being deleted.
    @cvs_perishable : Bool = false

    # Whether this list is the contents of a per-directory rule file, which is
    # read with bounds: a regular file of a sane size and nothing else (see
    # #read_rule_file).
    protected property? bounded : Bool = false

    # The name of the per-directory merge rule a bounded list was read for (".rf"),
    # which the protecting messages name for a rule that came from it.
    protected property merge_file : String? = nil

    # Depth shared by every list this one merges in, openrsync's
    # `rule_dir_depth`.
    @state : RulesState

    def initialize(@state : RulesState = RulesState.new)
      @rules = [] of FilterRule
      @clears = [] of {Int32, Int32}
      @base = ""
      @cwd_end = nil
      @chains = {} of Int32 => Array(MergeRule)
    end

    # Sets the transfer root that rules with the absolute modifier resolve
    # against, ported from `rules_base`. A relative root resolves against the
    # working directory.
    def base=(root : String) : Nil
      if root.starts_with?('/')
        @base = root.ends_with?('/') ? root : "#{root}/"
        @cwd_end = nil
        return
      end

      cwd_end = @cwd_end
      if cwd_end.nil?
        @base = Dir.current
        cwd_end = @cwd_end = @base.bytesize
      end

      @base = @base.byte_slice(0, cwd_end) + "/"
      return if root == "."

      @base += root
      @base += "/" unless root.ends_with?('/')
    end

    # Adds every rule a line describes, ported from `parse_rule_impl`. With
    # `default_type` set, lines that carry no command are that kind of rule,
    # which is how an exclude file is read. `inherited` carries the modifiers
    # of the dir-merge directive that points at the line, including word
    # splitting, where each blank-separated word is a rule of its own.
    #
    # A line is never a comment here: a pattern given on the command line or
    # received from the peer may begin with `#` or `;`. The whole-line comments
    # of a rule file are skipped by #add_file, which is the only caller that
    # reads lines out of a file.
    #
    # With `literal` the whole line is one pattern of `default_type`, with no
    # command and no word split: a pattern a peer sent is already split off its
    # command, so `- !` on the wire is the name `!`, not a clear (#201).
    #
    # `origin` names the rule file the line came from, which a refusal reports
    # as stock does; a line on the command line has none.
    def add(line : String, default_type : RuleType = RuleType::None,
            inherited : RuleModifier = RuleModifier::None,
            delimiter : Char = '\n', literal : Bool = false,
            origin : RuleOrigin? = nil) : Nil
      word_split = !literal && inherited.merge_word_split?
      # A CVS list (`:C`, `-C`, CVSIGNORE) is word-split and takes every word
      # as a pattern: `- plain` is the patterns `-` and `plain`. Only its bare
      # `!` word is a command, the clear. A `-` or `+` directive is the same
      # except that its `!` is a pattern.
      cvs_words = word_split && inherited.merge_cvs_compat?
      # A file a `-` or `+` directive reads holds patterns and nothing else
      # (measured: with `:- .f`, a line `- *.o` is the pattern "- *.o", where
      # an `--exclude-from` file would read it as an exclude of `*.o`).
      patterns_only = literal || cvs_words || inherited.merge_exclude? ||
                      inherited.merge_include?
      inherited &= ~FilterRule::MERGE_MASK

      pos = 0
      while pos < line.bytesize
        pos = skip_blanks(line, pos) if word_split
        return if pos >= line.bytesize

        rule, pos = parse_one(line, pos, default_type, inherited, word_split,
          patterns_only, cvs_words, origin)
        if rule.type.clear?
          @clears << {cvs_words ? @cvs_list_start : 0, @rules.size}
        end
        @state.saw_xattr_filter = true if rule.original_modifiers.xattr?
        keep_rule(rule, cvs_words)

        # A directive changes what the rest of the list holds, and does so
        # after itself so that its own rules come in place.
        apply_directive(rule, delimiter)
      end
    end

    # Adds the rules a file holds, ported from `parse_file_impl`. A missing
    # file is only an error when `must_exist` is set, which is what lets a
    # dir-merge directive point at a name most directories do not have.
    def add_file(file : String, default_type : RuleType = RuleType::None,
                 inherited : RuleModifier = RuleModifier::None,
                 must_exist : Bool = true, delimiter : Char = '\n',
                 text : String? = nil) : Nil
      key = rule_file_key(file)
      return if rule_file_blocked?(key)

      @state.active << key
      begin
        contents =
          if text
            text
          elsif file == "-"
            STDIN.gets_to_end
          elsif bounded?
            return unless must_exist || File.exists?(file)

            read_rule_file(file)
          else
            read_command_line_file(file, default_type, must_exist) || return
          end

        number = 0
        FilesFrom.each_entry(contents, delimiter, nul_ends: false) do |line|
          number += 1
          next if comment_line?(line, inherited)

          add(line, default_type, inherited, delimiter,
            origin: RuleOrigin.new(file, number))
        end
      ensure
        @state.active.pop?
      end
    end

    # The text of a rule file named on the command line, or nil when there is
    # nothing to read. A directory is no rules, and so is any failure to open a
    # file that is optional (`~/.cvsignore`), as stock rsync reads them. Any
    # other failure is a RuleFileError with stock's words (#212), so no
    # File::Error leaves the rule code.
    private def read_command_line_file(file : String, default_type : RuleType,
                                       must_exist : Bool) : String?
      return if File.directory?(file)

      File.read(file)
    rescue error : IO::Error
      return unless must_exist

      kind = default_type == RuleType::Include ? "include" : "exclude"
      reason = error.os_error.try { |errno| "#{errno.message} (#{errno.value})" }
      raise RuleFileError.new("failed to open #{kind} file #{file}: #{reason || error.message}")
    end

    # Largest chain of nested rule files followed before a rule file is
    # refused, matching stock rsync's MAX_MERGE_DEPTH. A cycle is already cut
    # by the active-file set; this bounds a chain of distinct files too.
    MAX_MERGE_DEPTH = 32

    # Canonical name of a rule file for cycle detection: the resolved path
    # when it exists, and the expanded spelling otherwise.
    private def rule_file_key(file : String) : String
      File.realpath(file)
    rescue File::Error
      File.expand_path(file)
    end

    # Whether a rule file is already being read or walked (a cycle), or the
    # nesting past the depth bound; a cycle is skipped and a chain that deep is
    # refused.
    private def rule_file_blocked?(key : String) : Bool
      return true if @state.active.includes?(key)

      if @state.active.size >= MAX_MERGE_DEPTH
        raise FilterError.new("rule files are nested deeper than " \
                              "#{MAX_MERGE_DEPTH} levels")
      end

      false
    end

    # A per-directory rule file this side cannot open or stat: a mode with no
    # read bit, a name that leads nowhere it can read, or one behind a directory
    # it cannot search. A sending walk takes it as no rules, as stock rsync
    # does (#211); a delete scan keeps the refusal, so the directory stays whole.
    class UnreadableRuleFile < FilterError
    end

    # A rule file named on the command line (`--exclude-from`, `--include-from`,
    # `--filter=. FILE`, `merge FILE`) that cannot be opened or read. Stock
    # rsync stops the run with RERR_FILEIO (11): a caller maps this error to
    # that status with Server::EXIT_FILEIO. Its message is stock's words.
    class RuleFileError < FilterError
    end

    # Where a line of a rule file was read: the file, and the line's number in
    # it (counted from 1, every line counted, as stock counts them).
    record RuleOrigin, file : String, line : Int32

    # Largest per-directory rule file read: bigger is refused rather than read
    # whole, since the file lives in a tree a peer may have written.
    MAX_RULE_FILE = 8 << 20

    # The text of a per-directory rule file. Only a regular file is opened (a
    # FIFO would hang the open and a device never ends), at most MAX_RULE_FILE
    # bytes of it, and whatever else goes wrong is a FilterError that does not
    # carry the file's contents.
    private def read_rule_file(file : String) : String
      snapshot = @state.bypass? ? nil : @state.snapshot
      if snapshot
        raise FilterError.new("rule file #{file} cannot be used") if @state.failed.includes?(file)
        if snapshot.has_key?(file)
          return snapshot[file] || raise FilterError.new("rule file #{file} is gone")
        end
      end

      remember(file, snapshot) { read_rule_text(file) }
    end

    private def read_rule_text(file : String) : String
      # Looked at before it is opened, because opening a FIFO waits for a
      # writer. The window between the two is the one `confined_rule_file`
      # already documents.
      info = File.info(file)
      unless info.file? && info.size <= MAX_RULE_FILE
        raise FilterError.new("rule file #{file} is not a regular file of a usable size")
      end

      File.open(file, &.gets_to_end)
    rescue error : File::Error
      raise UnreadableRuleFile.new("cannot read rules from #{file}: #{error.message}")
    end

    # Largest total of rule-file text a snapshot keeps; a file that would pass it
    # cannot be used, which keeps its directory.
    MAX_SNAPSHOT = 64_i64 << 20

    # Runs a read and, while a snapshot is on, keeps what it found (or that it
    # could not be used) under `key`, so every later look at the same file sees
    # the same thing whatever the transfer did to it in between.
    private def remember(key : String, snapshot : Hash(String, String?)?, & : -> String) : String
      text = yield
      if snapshot
        if @state.snapshot_bytes + text.bytesize > MAX_SNAPSHOT
          @state.failed << key
          raise FilterError.new("rule files are too big to keep")
        end
        @state.snapshot_bytes += text.bytesize
        snapshot[key] = text
      end
      text
    rescue error : FilterError
      @state.failed << key if snapshot
      raise error
    end

    # Starts remembering the rule files as they are the first time a scan looks
    # at them (#49). Stock judges `--delete-before`, `--delete` and
    # `--delete-delay` by the files the sink held before the transfer touched
    # them, so a file the run replaces, removes or hard-links over still counts
    # as it was; with this on, so does it here, for every timing and for the
    # chunked runs that scan after the transfer has written. A file that was not
    # there stays absent. Costs nothing unless a list has a per-directory rule.
    def snapshot! : Nil
      @state.snapshot ||= {} of String => String?
    end

    # Runs the block reading rule files from the disk as they are now, whatever
    # the snapshot holds and without adding to it (`--delete-after` judges by the
    # files the transfer left).
    def fresh(& : -> T) : T forall T
      before = @state.bypass?
      @state.bypass = true
      begin
        yield
      ensure
        @state.bypass = before
      end
    end

    # The ignore list CVS users expect, which the `C` modifier turns on.
    CVSIGNORE = "RCS SCCS CVS CVS.adm RCSLOG cvslog.* tags TAGS " \
                ".make.state .nse_depinfo *~ #* .#* ,* _$* *$ *.old *.bak " \
                "*.BAK *.orig *.rej .del-* *.a *.olb *.o *.obj *.so *.exe " \
                "*.Z *.elc *.ln core .svn/ .git/ .hg/ .bzr/ "

    # Acts on a directive after it has joined the list, ported from the tail
    # of `parse_rule_impl`: the `e` modifier reads the pattern as a rule of
    # its own, a merge reads its file in place, and the CVS modifier appends
    # the ignore list.
    private def apply_directive(rule : FilterRule, delimiter : Char) : Nil
      directive = rule.type.merge? || rule.type.dir_merge?
      if directive
        if rule.original_modifiers.merge_exclude_file?
          add(rule.pattern, RuleType::Exclude, delimiter: delimiter)
        end
        load_merge(rule, delimiter) if rule.type.merge?
      elsif rule.original_modifiers.cvs_exclude?
        # `+C` names the same list as includes, where `-C` names it as excludes.
        # A `+C` the peer sent sided (`+s` under --delete-excluded) is promoted
        # to a show or risk, which keeps its side.
        include_type = rule.type.include? || rule.type.show? || rule.type.risk?
        add_cvsignore_rules(include_type ? rule.type : RuleType::Exclude)
      end
    end

    # Reads a merge file into this list, ported from `ruleset_do_merge`.
    #
    # The `x` modifier is left behind: stock rsync inherits a directive's
    # modifiers into the rules its file holds through `FILTRULES_FROM_CONTAINER`,
    # which does not list `FILTRULE_XATTR`, so a file a `.x` (or `:x`) directive
    # reads holds path rules whatever the directive says. Measured: with
    # `--filter='.x- <file>'` whose file holds `user.b`, the file's *name* is
    # filtered and its attribute of the same name is not. What the directive's
    # `x` does do is switch the built-in namespace filtering off, which is why
    # the flag is set where the rule is parsed rather than where it matches.
    private def load_merge(rule : FilterRule, delimiter : Char) : Nil
      load_file(rule.pattern, rule.original_modifiers & ~RuleModifier::Xattr,
        delimiter)
    end

    # Reads a rules file whose exclude or include modifier says what a line
    # without a command means.
    def load_file(file : String, modifiers : RuleModifier,
                  delimiter : Char, text : String? = nil) : Nil
      default_type = if modifiers.merge_exclude?
                       RuleType::Exclude
                     elsif modifiers.merge_include?
                       RuleType::Include
                     else
                       RuleType::None
                     end

      add_file(file, default_type, modifiers, delimiter: delimiter, text: text)
    end

    # Appends the two rules `-C`/`--cvs-exclude` stands for, in rsync's own
    # order: first a dir-merge of each directory's own `.cvsignore` (spelled
    # `:C`, which is the CVS compat modifier that turns on `n`, `w` and `-`),
    # then the exclude that carries the built-in list (`-C`, which
    # `add_cvsignore_rules` expands). Stock rsync 3.5.0 writes the `C` letter
    # onto the peer's command line but never these rules, so both ends end up
    # with the same list without the file names travelling: the `:C` directive
    # is what names the file, and each side reads its own tree's copy.
    #
    # The two are appended in the order rsync's own parser appends them
    # (`options.c`, after the user's rules), so a later `-f` still wins over
    # them, which is the order the reference documents.
    #
    # `protects_deletions` is set by a client receiver (a pull): stock keeps the
    # names this adds when the run is `--delete-excluded`, measured at 27, 29,
    # 30 and 31, whereas the same list on a receiving server (a push) and in a
    # local transfer is deleted like any other exclude. The per-directory half
    # is not protected either way.
    def add_cvs_exclude(protocol : Int32 = Session::SUPPORTED_MAX,
                        per_directory : Bool = protocol >= 29,
                        protects_deletions : Bool = false) : Nil
      @cvs_start = @rules.size
      @cvs_protects = protects_deletions
      # Perishable from protocol 30, and only the names: the per-directory
      # file is an ordinary rule file (measured: stock's `-p` is on each name
      # of its list at 30 and 31 and on none at 29).
      @cvs_perishable = protocol >= 30
      if per_directory
        @cvs_directive = @rules.size
        add(":C")
        @cvs_marker = @rules.size
        @cvs_names = @rules.size
        add("-C")
      else
        @cvs_names = @rules.size
        add_cvsignore_list
      end
      @cvs_perishable = false
    end

    # Whether the rule at `index` is one of the names `-C` adds to a list a
    # client receiver holds, which stock keeps under `--delete-excluded`.
    protected def protected_cvs_name?(index : Int32) : Bool
      names = @cvs_names
      @cvs_protects && !names.nil? && index >= names
    end

    # The built-in CVS ignore list with the two places a transfer may add to it,
    # as ordinary excludes. This is the half of `-C` that is not a rule file, and
    # it is what a protocol below 29 can carry.
    def add_cvsignore_list(type : RuleType = RuleType::Exclude) : Nil
      add_cvsignore_rules(type)
    end

    # Appends the CVS ignore list: the built-in names, then `~/.cvsignore`,
    # then `$CVSIGNORE`, ported from `add_cvsignore_rules`.
    #
    # The one file this reads is ours, not the peer's: `~/.cvsignore` is a
    # fixed name under the home directory of the account running the
    # transfer, so the `C` modifier can only ask for the file the reference
    # would read as well. There is no part of a rule that reaches this path,
    # and a home without the file is normal, so a missing one is not an error.
    private def add_cvsignore_rules(type : RuleType) : Nil
      @cvs_list_start = @rules.size
      words = RuleModifier::MergeWordSplit | RuleModifier::MergeCvsCompat
      words |= RuleModifier::Perishable if @cvs_perishable
      add(CVSIGNORE, type, words)

      home = ENV["HOME"]?
      unless home.nil? || home.empty?
        add_file("#{home}/.cvsignore", type, words, must_exist: false)
      end

      cvsignore = ENV["CVSIGNORE"]?
      unless cvsignore.nil? || cvsignore.empty?
        add(cvsignore, type, words)
      end
    end

    # Appends a parsed rule; one a built-in CVS list gave is marked as such.
    private def keep_rule(rule : FilterRule, cvs_words : Bool) : Nil
      @cvs_global << @rules.size if cvs_words
      @rules << rule
    end

    # Parses the rule that starts at `pos`, returning it and where the next
    # one begins.
    private def parse_one(line : String, pos : Int32, default_type : RuleType,
                          inherited : RuleModifier, word_split : Bool,
                          patterns_only : Bool = false,
                          cvs_words : Bool = false,
                          origin : RuleOrigin? = nil) : Tuple(FilterRule, Int32)
      field = field_end(line, pos)
      type, modifiers, pattern_start =
        parse_command_at(line, pos, field, default_type, patterns_only, cvs_words,
          word_split, origin)
      refuse_modifiers(line, pos, field, type, modifiers, word_split, patterns_only,
        origin)

      # 'C' sets both spellings of the CVS modifier; the kind of rule decides
      # which one stays, ported from the untangling in `parse_rule_impl`.
      modifiers = if type.merge? || type.dir_merge?
                    modifiers & ~RuleModifier::CvsExclude
                  else
                    modifiers & ~RuleModifier::MergeCvsCompat
                  end

      pattern_end = word_split ? blank_start(line, pattern_start) : line.bytesize
      pattern = line.byte_slice(pattern_start, pattern_end - pattern_start)
      refuse_xattr_pattern(pattern) if modifiers.xattr?

      restricted = FilterRule.restrict_modifiers(type, modifiers)
      raise FilterError.new("bad modifiers for #{type} in #{line.inspect}") unless restricted
      modifiers = restricted

      pattern = FilterRule.kept_pattern(type, modifiers, pattern)

      # A dir-merge,C with no pattern reads the file CVS users expect.
      pattern = ".cvsignore" if pattern.empty? && type.dir_merge? &&
                                modifiers.merge_cvs_compat?
      unless FilterRule.pattern_valid?(type, modifiers, pattern)
        raise FilterError.new(xattr_pattern_error(type, modifiers, pattern, line))
      end

      # The CVS compat modifier turns on 'n', 'w' and '-'.
      if type.dir_merge? && modifiers.merge_cvs_compat?
        modifiers |= RuleModifier::MergeNoInherit |
                     RuleModifier::MergeWordSplit |
                     RuleModifier::MergeExclude
      end

      type, modifiers = FilterRule.promote(type, modifiers | inherited)
      {FilterRule.build(type, pattern, modifiers), pattern_end}
    end

    # The pattern refusal a rule is reported with. An xattr rule says what it is
    # missing, because "bad pattern" of a rule about attribute names reads like
    # a complaint about a path.
    private def xattr_pattern_error(type : RuleType, modifiers : RuleModifier,
                                    pattern : String, line : String) : String
      if modifiers.xattr? && pattern.empty?
        return "an xattr rule needs a pattern, since it names attribute names: #{line.inspect}"
      end

      "bad pattern for #{type} in #{line.inspect}"
    end

    # Refuses a control byte in an xattr rule's pattern, naming the byte.
    #
    # A pattern is matched byte for byte, so this is not about what can match:
    # it is about what a rule that fails to parse is reported with. Every
    # refusal here carries the offending line, and a pattern holding a byte a
    # terminal acts on would be replayed with it. Stock rsync 3.5.0 accepts such
    # a pattern; this port answers with the byte's number instead, which is what
    # a caller needs to find it. Attribute names may not hold a NUL either,
    # which the reader refuses on its own (see `Xattrs.read_name`).
    private def refuse_xattr_pattern(pattern : String) : Nil
      pattern.each_byte do |byte|
        next unless byte < 0x20 || byte == 0x7f

        shown = byte.to_s(16).rjust(2, '0')
        raise FilterError.new(
          "an xattr rule's pattern holds the control byte 0x#{shown}, " \
          "which no attribute name is written with")
      end
    end

    # Refuses a modifier stock refuses on the rule it is written on, and a clear
    # with anything after its `!`, with stock's words (measured with stock rsync
    # 3.5.0 on each rule type; see FilterRule.refused_modifiers). A command-line
    # rule names its letter and position; a rule read from a file names the file
    # and line, and a word of a word-split file names the file alone, as stock
    # does. A list whose lines are patterns is never parsed for a command.
    private def refuse_modifiers(line : String, pos : Int32, field : Int32,
                                 type : RuleType, modifiers : RuleModifier,
                                 word_split : Bool, patterns_only : Bool,
                                 origin : RuleOrigin?) : Nil
      return if patterns_only

      if type.clear?
        end_of_rule = word_split ? blank_start(line, pos) : line.bytesize
        return if modifiers == RuleModifier::None && field >= end_of_rule

        raise FilterError.new("'!' rule has trailing characters: #{rule_text(line, word_split, origin)}")
      end

      refused = FilterRule.refused_modifiers(type) & modifiers
      return if refused == RuleModifier::None

      if origin
        raise FilterError.new("invalid modifier in filter rule: #{rule_text(line, word_split, origin)}")
      end

      start = modifier_start(line, pos, field)
      index = FilterRule.refused_index(line.to_slice[start, field - start], refused)
      return unless index

      at = start + index
      raise FilterError.new(
        "invalid modifier '#{line.byte_at(at).chr}' at position #{at} in filter rule: #{line}")
    end

    # Where the modifiers of the command at `pos` begin: after its comma, or
    # after the one-letter command when there is no comma.
    private def modifier_start(line : String, pos : Int32, field : Int32) : Int32
      comma = (pos...field).find { |index| line.byte_at(index) == ','.ord }
      comma ? comma + 1 : pos + 1
    end

    # The rule as stock names it in a refusal: the rule file it came from, or the
    # line itself on the command line.
    private def rule_text(line : String, word_split : Bool, origin : RuleOrigin?) : String
      return line unless origin

      word_split ? "<rule from #{origin.file}>" : "<rule from #{origin.file} line #{origin.line}>"
    end

    # The command of the rule at `pos`: in a CVS list a bare `!` word is the
    # clear, and every other word goes through `parse_prefix`.
    private def parse_command_at(line : String, pos : Int32, field : Int32,
                                 default_type : RuleType, patterns_only : Bool,
                                 cvs_words : Bool,
                                 word_split : Bool = false,
                                 origin : RuleOrigin? = nil) : Tuple(RuleType, RuleModifier, Int32)
      if cvs_words && bare_bang?(line, pos)
        {RuleType::Clear, RuleModifier::None, pos + 1}
      else
        parse_prefix(line, pos, field, default_type, patterns_only, word_split, origin)
      end
    end

    # Splits the command off the rule at `pos`, falling back to the default
    # type when the line carries none.
    private def parse_prefix(line : String, pos : Int32, field : Int32,
                             default_type : RuleType,
                             patterns_only : Bool = false,
                             word_split : Bool = false,
                             origin : RuleOrigin? = nil) : Tuple(RuleType, RuleModifier, Int32)
      type = RuleType::None
      modifiers = RuleModifier::None
      tail = line.byte_slice(pos)
      if !patterns_only && (default_type.none? || tail.starts_with?("- ") ||
         tail.starts_with?("+ ") || tail == "!")
        type, modifiers = FilterRule.parse_command(line.to_slice[pos, field - pos])
      end

      unless type.none?
        return {type, modifiers,
                command_pattern_start(line, pos, field, word_split)}
      end

      # A line with no command is only a rule when a default was given.
      if default_type.none?
        refuse_unknown_modifier(line, pos, field, word_split, origin)
        raise FilterError.new("no rule command in #{line.inspect}")
      end
      {default_type, modifiers, pos}
    end

    # Refuses a letter after a command that stock does not know, with stock's
    # words (`-k k` is "invalid modifier 'k' at position 1"). A rule read from a
    # file names the file and line, and a word of a word-split file the file
    # alone, as `refuse_modifiers` does. Returns when the field has no such letter.
    private def refuse_unknown_modifier(line : String, pos : Int32, field : Int32,
                                        word_split : Bool, origin : RuleOrigin?) : Nil
      index = FilterRule.unknown_modifier_index(line.to_slice[pos, field - pos])
      return unless index

      if origin
        raise FilterError.new("invalid modifier in filter rule: #{rule_text(line, word_split, origin)}")
      end

      at = pos + index
      raise FilterError.new(
        "invalid modifier '#{line.byte_at(at).chr}' at position #{at} in filter rule: #{line}")
    end

    # Where the pattern of a rule with a command starts: after its one
    # separator, if there is one. In a word-split list a blank ends the word, so
    # a command followed by one has no pattern: stock reads `- n` as the word
    # `-` and refuses it. `_` joins a pattern to its command in the same word
    # (`-_a`). A clear takes no pattern, which `refuse_modifiers` checks.
    private def command_pattern_start(line : String, pos : Int32, field : Int32,
                                      word_split : Bool) : Int32
      return field if field >= line.bytesize
      return field + 1 unless word_split
      return field if blank?(line.byte_at(field))
      field + 1
    end

    # Whether the rules hold a directory against `--prune-empty-dirs`. A protect
    # rule or a receiving-side exclude (`-r`) that matches it keeps it, as stock
    # keeps an empty directory a rule protects (measured, rsync 3.5.0). A rule
    # only the sending side acts on says nothing here, and nor does one a
    # per-directory merge file carries: stock never has that file's rules on the
    # receiving side (a `P` in a `.pf` in the source does not keep the directory).
    # Asked after the walk has popped its per-directory lists.
    def protects_empty_dir?(path : String) : Bool
      match(path, true, Side::Receiver) == -1
    end

    # The pattern of the rule that decides a path's verdict as a protection (-1),
    # as the messages name it (`protecting file NAME because of pattern P`). It is
    # #evaluate's own walk, returning the rule's text instead of the verdict, so
    # the verdict path is unchanged. A rule read from a per-directory file is
    # named the way stock names it. nil when no rule protects the path.
    def protecting_pattern(path : String, is_dir : Bool, side : Side,
                           perishing : Bool = false, protections_only : Bool = false) : String?
      deciding_pattern(path, is_dir, side, perishing, protections_only, hiding: false)
    end

    # The pattern of the rule that hides a path from the sender (`hiding file NAME
    # because of pattern P`, stock's sender message). Like #protecting_pattern it
    # is a message-only walk; a name a built-in CVS list hides carries stock's
    # "[global CVS]". nil when the sender's rules do not hide the path.
    def hiding_pattern(path : String, is_dir : Bool, perishing : Bool = false) : String?
      deciding_pattern(path, is_dir, Side::Sender, perishing, false, hiding: true)
    end

    # Tells the hiding notice, when one is set, that the sender's rules hide
    # *name* and why. The verdict is #match's, so nothing here changes it.
    #
    # With *once*, and while a `--files-from` list is read (#listed_hidden), a
    # name a walk of the list hides is told once: stock tells a directory's
    # contents once when the list reaches the directory twice.
    def notice_hiding(name : String, is_dir : Bool, once : Bool = false) : Nil
      notice = @hiding_notice
      return unless notice
      return if once && (told = @listed_hidden) && !told.add?({name, is_dir})

      pattern = hiding_pattern(name, is_dir)
      notice.call(notice_name(name), is_dir, pattern) if pattern
    end

    private def deciding_pattern(path : String, is_dir : Bool, side : Side,
                                 perishing : Bool, protections_only : Bool,
                                 hiding : Bool) : String?
      return if is_dir && (path == "." || path == "./")

      context = MatchContext.new(path, is_dir, side, perishing)
      decided : String? = nil
      walk(nil, post_order: false) do |ruleset, rule, index|
        next Iteration::Skip if ruleset.cleared?(index)
        next Iteration::HaltChain if rule.type.clear?
        next Iteration::Continue unless weighed?(ruleset, rule, index, side, perishing, protections_only)

        result = match_action(rule, context)
        next Iteration::Continue if result == 0
        decided = protection_text(ruleset, rule, index, hiding) if result == -1
        Iteration::Halt
      end
      decided
    end

    # Whether #evaluate and #protecting_pattern weigh a rule at all for a path.
    private def weighed?(ruleset : Rules, rule : FilterRule, index : Int32, side : Side,
                         perishing : Bool, protections_only : Bool) : Bool
      return false unless rule.original_modifiers.xattr? == false
      return false unless actionable?(rule, side, perishing)

      !(protections_only && unsided_rule?(rule) && !ruleset.protected_cvs_name?(index))
    end

    # What the protecting message names for a rule that protects: stock's text for
    # a rule read from a per-directory file, else the rule as it was written.
    private def protection_text(ruleset : Rules, rule : FilterRule, index : Int32,
                                hiding : Bool) : String
      merge = ruleset.merge_file
      return "<rule from a file read earlier> [per-dir #{merge}]" if merge
      return "#{rule.written_pattern} [global CVS]" if hiding && ruleset.global_cvs?(index)

      rule.written_pattern
    end

    # Whether the rule at `index` came from a built-in CVS list (see #cvs_global).
    protected def global_cvs?(index : Int32) : Bool
      @cvs_global.includes?(index)
    end

    # Evaluates the rules against one path, ported from `rules_match`. `side`
    # says whether we are the sender, which decides whose rules apply;
    # `perishing` marks a path inside a directory being deleted, which
    # perishable rules ignore.
    #
    # `protections_only` is `--delete-excluded` on the receiving side: it
    # takes the names an exclude hides out of what a deletion leaves alone,
    # while a protect rule keeps protecting (measured against stock rsync
    # 3.5.0, where `-f 'P keep/***'` still saves `keep` under it).
    def match(path : String, is_dir : Bool, side : Side,
              perishing : Bool = false, protections_only : Bool = false) : Int32
      # The transfer root itself is never filtered.
      return 0 if is_dir && (path == "." || path == "./")

      evaluate(path, is_dir, side, perishing, xattr: false, protections_only: protections_only)
    end

    # Whether a rule carrying the `x` modifier hides the extended-attribute
    # `name` on `side`, which is the question rsync's `xattrs.c` asks at every
    # place it lists or removes a name (`name_is_excluded(name, NAME_IS_XATTR,
    # ALL_FILTERS)`): on the sending side it decides what the file list carries,
    # and on the receiving side both what is applied and what may be taken away.
    # The exclusion list and the deletion policy are one set of rules, seen from
    # two sides.
    #
    # Only an `x` rule answers about an attribute name and only an attribute
    # name is offered to one, which is rsync's own test in `rule_matches`; a
    # rule without the modifier therefore cannot affect an attribute and an `x`
    # rule cannot affect a path (see #match).
    #
    # `side` is the side the answer is wanted for, and a rule promoted to a
    # one-sided type answers only there: `-xr *` is a protect rule and so
    # protects names from removal while hiding nothing from a sender.
    def xattr_excluded?(name : String, side : Side) : Bool
      return false if name.empty? || !saw_xattr_filter?

      evaluate(name, false, side, false, xattr: true) < 0
    end

    # Whether the caller has supplied any rule at all carrying the `x`
    # modifier, which is rsync's `saw_xattr_filter`: one such rule switches off
    # the built-in namespace filtering a transfer otherwise applies, leaving the
    # namespaces to the caller (`Xattrs::Policy`).
    #
    # The flag is set where a rule is parsed, not where it matches, so a rule a
    # merge directive carries, a one-sided rule that decides nothing here and a
    # rule that a clear rule later retires all count — which is what the
    # reference does with the same flag. The lists a dir-merge pulls in share the
    # state that holds it, so a file can raise it for the whole transfer.
    def saw_xattr_filter? : Bool
      @state.saw_xattr_filter?
    end

    # The walk both questions share. `xattr` says which kind of rule may answer:
    # only one carrying the `x` modifier for an attribute name, and only one
    # without it for a path. A rule of the other kind is passed over without
    # stopping the walk, and a directive's merged lists are still walked, since
    # an `x` there decides nothing but the rules its file holds may.
    private def evaluate(subject : String, is_dir : Bool, side : Side,
                         perishing : Bool, xattr : Bool,
                         protections_only : Bool = false) : Int32
      context = MatchContext.new(subject, is_dir, side, perishing)
      result = 0

      walk(nil, post_order: false) do |ruleset, rule, index|
        # A clear rule retires the rules before it and stops the list it sits
        # in from being merged any further; it never decides anything itself.
        next Iteration::Skip if ruleset.cleared?(index)
        next Iteration::HaltChain if rule.type.clear?
        next Iteration::Continue unless rule.original_modifiers.xattr? == xattr
        next Iteration::Continue unless actionable?(rule, side, perishing)
        next Iteration::Continue if protections_only && unsided_rule?(rule) &&
                                    !ruleset.protected_cvs_name?(index)

        result = match_action(rule, context)
        result == 0 ? Iteration::Continue : Iteration::Halt
      end

      result
    end

    # An include or exclude that did not name both sides, the kind
    # `--delete-excluded` stops honouring on the receiving side. One that
    # wrote `-rs` stays, as stock keeps it (measured against rsync 3.5.0).
    private def unsided_rule?(rule : FilterRule) : Bool
      return false unless rule.type.exclude? || rule.type.include?

      (rule.modifiers & FilterRule::SEND_RECV_MASK) != FilterRule::SEND_RECV_MASK
    end

    # Loads the rule file each dir-merge directive names inside `path`, ported
    # from `rules_dir_push`. A directive anywhere in the merged lists counts,
    # so a file can add a directive of its own for deeper directories.
    #
    # A sending walk treats a directory named like the rule file as a directory
    # with no rules of its own, which is what stock rsync does (#157), and asks
    # for that with `ignore_directory`; a delete scan keeps the refusal of a
    # rule file that is not a regular file. `sending` marks that walk too: a rule
    # file it cannot read is no rules for it, as stock reads it (#211).
    def dir_push(path : String, strip_dir : Int32 = 0,
                 delimiter : Char = '\n', *,
                 ignore_directory : Bool = false,
                 sending : Bool = false) : Nil
      @state.depth += 1

      begin
        walk(RuleType::DirMerge, post_order: false) do |ruleset, rule, index|
          next Iteration::Skip if ruleset.cleared?(index)

          ruleset.dir_push_rule(rule, index, path, strip_dir, delimiter,
            ignore_directory, sending)
          Iteration::Continue
        end
      rescue error
        # A push that fails part way leaves nothing behind: the caller never
        # gets to pop a directory it was not let into.
        dir_pop(path, strip_dir)
        raise error
      end
    end

    # Whether any dir-merge directive is in the list, which is whether
    # #dir_push can ever load anything.
    def per_directory? : Bool
      @rules.any?(&.type.dir_merge?)
    end

    # Drops the rule files `path` contributed, ported from `rules_dir_pop`.
    # Directories are pushed and popped in order, so the head of a chain is
    # the list this directory loaded.
    def dir_pop(path : String, strip_dir : Int32 = 0) : Nil
      stripped = path.byte_slice(strip_dir)

      walk(RuleType::DirMerge, post_order: true) do |ruleset, _, index|
        ruleset.dir_pop_rule(index, stripped)
        Iteration::Continue
      end

      @state.depth -= 1
    end

    # Largest rule the peer may send us, matching the C's buffer: the C
    # refuses a length at the bound itself, since its line buffer keeps a
    # byte for the NUL terminator.
    MAX_RULE = 8191

    # Most rules one received list may hold. A list has no count on the wire:
    # the peer sends rules until the terminating zero length, so nothing but
    # a ceiling here bounds how long a hostile peer can keep this loop
    # appending. openrsync has no such bound; this one is far above any real
    # transfer's list.
    MAX_RULES = 1 << 16

    # Sends the rules the peer can use, ported from `send_rules` and
    # `check_send_rules`: each rule is a length and its spelling, and a zero
    # length ends the list. A dir-merge directive needs protocol 29 because
    # older peers would not know how to read it, and one that would not be
    # sent at all still fails the transfer: on this side the sender's copy of
    # such a directive is quietly dropped from the wire, so the check runs
    # over the whole list before anything is written. A sender that pushes names
    # the in-place copy suffix in `copy_suffix` and gets the copy rule appended
    # after its own rules (`#copy_protection_line`).
    def write(wire : Wire, side : Side, protocol : Int32,
              delta_excluded : Bool = false, copy_suffix : String? = nil) : Nil
      lines = wire_lines(side, protocol, delta_excluded, copy_suffix)
      if protocol < 29
        # What would be sent is what is judged: a per-directory rule that does
        # not travel (the `:C` of `-C`, or `:-` under --delete-excluded) is
        # nobody's refusal.
        if lines.any? { |_, rule| rule.type.dir_merge? }
          raise FilterError.new("dir-merge rules need protocol 29, peer speaks #{protocol}")
        end

        lines.each do |_, rule|
          next unless too_modern?(rule, side, delta_excluded)

          raise FilterError.new(
            "filter rules are too modern for protocol #{protocol}")
        end
      end

      wire.coalesced_writes do
        lines.each do |command, rule|
          postfix = rule.wire_postfix
          wire.write_int(command.bytesize + rule.pattern.bytesize + postfix.bytesize)
          wire.write_bytes(command.to_slice)
          wire.write_bytes(rule.pattern.to_slice)
          wire.write_bytes(postfix.to_slice) unless postfix.empty?
        end

        wire.write_int(0)
      end
    end

    # The rules a list puts on the wire, each with its spelling.
    #
    # A receiving side sends the sender only what the sender acts on, and
    # spells it the way a stock client does (measured at 29 and 31, with and
    # without `--delete` and `--delete-excluded`): a rule about the receiving
    # side alone (`P`, `R`, `-r`, `+r`, `:r`) is not sent at all, a clear rule
    # and what it cleared are not sent, a sender-only rule is spelled `-s` or
    # `+s`, and under `--delete-excluded` an exclude or include that names no
    # side is spelled the same way, because this side is not to protect by it.
    private def wire_lines(side : Side, protocol : Int32,
                           delta_excluded : Bool,
                           copy_suffix : String?) : Array({String, FilterRule})
      lines = [] of {String, FilterRule}
      @rules.each_with_index do |rule, index|
        next if cleared?(index)
        next unless transferable?(rule, side, delta_excluded)

        command = wire_spelling(rule, index, side, protocol, delta_excluded)
        lines << {command, rule} if command
      end
      lines << copy_protection_line(protocol, copy_suffix) if side.sender? && copy_suffix
      lines
    end

    # The rule a sender appends for the copies a stock client keeps beside
    # each name (`P *<suffix>`, see `Sender#copy_protection`): `-r` from protocol
    # 29, which is a protect (an exclude the receiver alone acts on), and below
    # it a plain exclude, `- ` with the pattern. Stock writes that exclude as
    # the bare pattern, which an old peer reads the same way; the port's own
    # plain excludes are spelled `- ` too. It has no modifiers below 29, since
    # `too_modern?` would refuse the receiving letter there.
    private def copy_protection_line(protocol : Int32, suffix : String) : {String, FilterRule}
      modifiers = protocol >= 29 ? RuleModifier::Receiving : RuleModifier::None
      rule = FilterRule.build(RuleType::Exclude, "*#{suffix}", modifiers)
      {rule.wire_command(protocol >= 30), rule}
    end

    # Whether a rule has no spelling below protocol 29, so the list leaves it off.
    # A clear rule takes the whole line to say "forget what came before", and the
    # only prefixes below 29 are the two old ones; stock never sends one either,
    # since its parser clears the list it holds instead of storing a rule. The
    # `-C` rule of `--filter=-C` carries the C letter, which no pre-29 spelling
    # has: the built-in names it stands for are already in the list as plain
    # excludes (`apply_directive` expanded them), and those go as they are (#198).
    private def unspellable_below_29?(rule : FilterRule, protocol : Int32) : Bool
      return false if protocol >= 29

      rule.type.clear? ||
        ((rule.type.exclude? || rule.type.include?) && rule.original_modifiers.cvs_exclude?)
    end

    # How one rule is written, or nil when it is not.
    private def wire_spelling(rule : FilterRule, index : Int32, side : Side,
                              protocol : Int32, delta_excluded : Bool) : String?
      return if unspellable_below_29?(rule, protocol)
      return if index == @cvs_marker
      # Below 29 the per-directory half stays on this side (stock's sender
      # applies the `.cvsignore` files it finds and sends the names only).
      return if protocol < 29 && index == @cvs_directive

      return if side.receiver? && receiver_skips?(rule, index)

      if protocol < 29 && (plain = plain_spelling(rule, side))
        return plain
      end

      # The perishable letter needs a protocol-30 peer (measured: a stock
      # client leaves it off at 29).
      return rule.wire_command(protocol >= 30) unless side.receiver?

      rule.wire_command_for_sender(protocol >= 29, delta_excluded, protocol >= 30)
    end

    # What an old peer is sent for a rule it cannot spell, when stock sends the
    # plain rule instead (measured at 27): a rule naming both sides in either
    # direction (see #too_modern? for when it is refused), and any exclude,
    # include, hide or show a receiving side sends, whose letters only say who
    # acts on it.
    private def plain_spelling(rule : FilterRule, side : Side) : String?
      return unless plain_able?(rule, side)

      exclusion = rule.type.exclude? || rule.type.hide? || rule.type.protect?
      (exclusion ? "- " : "+ ") + (rule.anchored? ? "/" : "")
    end

    # Whether only letters make the rule more than a plain one for this side.
    private def plain_able?(rule : FilterRule, side : Side) : Bool
      return false if rule.type.clear? || rule.type.merge? || rule.type.dir_merge?

      letters = FilterRule::SEND_RECV_MASK
      # A pulling client sends `-p` as the plain rule; a pushing one is refused.
      letters |= RuleModifier::Perishable if side.receiver?
      return false unless (rule.original_modifiers & ~letters) == RuleModifier::None

      side.receiver? || both_sides?(rule) || rule.type.protect? || rule.type.risk?
    end

    # An exclude or include that names the sending and the receiving side.
    private def both_sides?(rule : FilterRule) : Bool
      (rule.type.exclude? || rule.type.include?) &&
        (rule.original_modifiers & FilterRule::SEND_RECV_MASK) == FilterRule::SEND_RECV_MASK
    end

    # What a receiving side leaves off its list: a clear rule itself, one only
    # the receiving side acts on, and the rules `-C` stands for (the sender
    # expands those itself). Retired rules are already skipped by `wire_lines`.
    private def receiver_skips?(rule : FilterRule, index : Int32) : Bool
      return true if rule.type.clear? || receiver_only?(rule)

      start = @cvs_start
      !start.nil? && index >= start
    end

    # Whether only the receiving side can act on the rule: a protect or risk
    # rule, or a per-directory file for the receiver alone.
    private def receiver_only?(rule : FilterRule) : Bool
      return true if rule.type.protect? || rule.type.risk?

      original = rule.original_modifiers
      rule.type.dir_merge? && original.receiving? && !original.sending?
    end

    # Reads the peer's rule list, ported from `recv_rules`. A rule the parser
    # cannot make sense of is the peer's fault, so it is a protocol error
    # rather than a local one.
    #
    # `protocol` picks the grammar, as `recv_filter_list` does with its
    # `XFLG_OLD_PREFIXES`: a protocol-29 peer spells a rule with a modern
    # prefix letter and modifiers after it, and everything older knows only
    # `- `, `+ ` and a bare `!`.
    #
    # A received list is untrusted input, and one directive in it would make
    # this side open a file of the peer's choosing. A plain `merge` names a
    # single rule file on the host that sent it: the peer read that file into
    # its own list, and there is no counterpart here, so the name would only
    # resolve against our working directory and read a file the peer picked.
    # It is refused outright, which costs nothing: stock rsync expands a merge
    # file on the side that named it and forwards the rules it held, so only
    # an openrsync peer sends this directive at all, and only to a sender it
    # expects to read the same file. A `dir-merge` stays, because a
    # per-directory rule file sits in the tree being walked on both ends, and
    # `dir_push_rule` confines the name to the directory being walked; a
    # pattern with a `..` component and "-" (which `add_file` maps to our own
    # standard input) are refused before anything is read, while a leading '/'
    # anchor marker is read as a per-directory rule (#155). A
    # directive the sender believes is active but that this side silently
    # dropped would leave the two ends filtering differently, so it is better
    # to fail the transfer than to pretend. The path a local caller supplies
    # (`-f`, `--exclude-from`, a rule file's own directive) is left alone,
    # because naming a local file there is the whole point.
    #
    # The parser's own error carries the offending line, which may be the
    # contents of a rule file; a received rule's failure is reported without
    # it so file content never reaches a log. With the merge directive turned
    # away, no line this loop parses comes from a file: every one is a frame
    # the peer wrote, and a per-directory file is read later, by the walk that
    # reaches its directory, and never as a protocol error.
    def read(wire : Wire, protocol : Int32 = Session::DEFAULT_PROTOCOL) : Nil
      count = 0
      loop do
        length = wire.read_size
        return if length == 0
        raise ProtocolError.new("received rule of #{length} bytes is too long") if length >= MAX_RULE
        raise ProtocolError.new("peer sent too many rules") if count >= MAX_RULES

        received = String.new(wire.read_bytes(length))
        type, modifiers, pattern = protocol >= 29 ? split_transfer_line(received) : split_legacy_line(received)
        refuse_peer_read(type, pattern)

        begin
          # A directive keeps its own letters (`n`, `-`, `+`, `e`, `w`), which
          # the rules its file holds inherit; `add` would drop them as a
          # directive's modifiers, so the frame is parsed as a rule of its own.
          if type.dir_merge? && protocol >= 29
            add(received, delimiter: '\0')
          elsif FilterRule.cvs_list?(type, modifiers) && pattern.empty?
            # The `-C` (or `+C`) a stock client sends for `--filter=-C`: for
            # `--cvs-exclude` it sends its `C` letter instead, and this side
            # expands that after the list. It has no pattern, so `add` would
            # add nothing. It takes the built-in names alone, where the peer
            # put it: a rule `-C` has no per-directory `.cvsignore` half, as
            # `apply_directive` says and stock measures (#200).
            add_cvsignore_list(type)
          else
            add(pattern, type, modifiers, delimiter: '\0', literal: true)
          end
        rescue FilterError
          raise ProtocolError.new("peer sent a rule this side cannot parse")
        rescue File::Error
          raise ProtocolError.new("peer sent a rule this side cannot read")
        end
        count += 1
      end
    end

    # Rejects a received directive that would read a local file at the peer's
    # request. A plain `merge` that names a file is refused whatever the name
    # says: the file it names is the peer's, and opening it here would be a
    # local read the peer chose. One with no name is not a directive at all,
    # since the parser adds nothing for an empty line, and a protocol-27 peer
    # spells an exclude of a file literally called `merge` as that bare word,
    # so the empty frame is left to the parser. A `dir-merge` names a file
    # inside each directory the walk here enters, so only the shapes that
    # leave that directory or hijack the read are turned away: the three the
    # C checks, plus a NUL, which no path call here accepts and which would
    # otherwise end the walk with an exception instead of a refusal.
    private def refuse_peer_read(type : RuleType, pattern : String) : Nil
      if type.merge?
        return if pattern.empty?
        raise ProtocolError.new("peer sent a merge rule this side will not read")
      end
      return unless type.dir_merge?

      # A leading slash in a dir-merge pattern is the anchor marker a stock
      # client writes for `-F` (`: /.rsync-filter`), not a path leaving the
      # directory; the name after it is still confined by `dir_push_rule`.
      # This side treats it as a per-directory rule without the parent scan
      # stock does, rather than refusing the whole run (#155).
      escapes = pattern == "-" ||
                pattern.includes?('\0') || pattern.split('/').includes?("..")
      raise ProtocolError.new("peer sent a dir-merge rule this side will not read") if escapes
    end

    # Splits a received rule into its command, modifiers and pattern, ported
    # from `rule_xfer_type`. A rule whose command does not parse is an
    # exclude, which is how older peers send one.
    private def split_transfer_line(line : String) : Tuple(RuleType, RuleModifier, String)
      field = field_end(line, 0)
      type, modifiers = FilterRule.parse_command(line.to_slice[0, field])
      return {RuleType::Exclude, RuleModifier::None, line} if type.none?

      # The C steps over the command and one separator unconditionally.
      pattern = line.bytesize > field ? line.byte_slice(field + 1) : ""
      {type, modifiers, pattern}
    end

    # Splits a rule a peer below protocol 29 sent, where the only prefixes are
    # the two old ones and a bare `!` (rsync's `XFLG_OLD_PREFIXES`). Anything
    # else is an exclude whose pattern is the whole line, including a line
    # that starts with `!` and then more text: the C drops the clear-list flag
    # for that shape and keeps the text as the pattern.
    private def split_legacy_line(line : String) : Tuple(RuleType, RuleModifier, String)
      if line.starts_with?("- ")
        {RuleType::Exclude, RuleModifier::None, line.byte_slice(2)}
      elsif line.starts_with?("+ ")
        {RuleType::Include, RuleModifier::None, line.byte_slice(2)}
      elsif line == "!"
        {RuleType::Clear, RuleModifier::None, ""}
      else
        {RuleType::Exclude, RuleModifier::None, line}
      end
    end

    # The shapes whose spelling needs a protocol-29 peer: a merge directive,
    # the four sided types (a modern peer spells those as an include or
    # exclude plus a side modifier) and any modifier at all, since the
    # one-character prefix an older peer accepts has no room for one. Stock
    # rsync fails the transfer here too rather than sending a spelling the
    # peer would read as a pattern.
    private def too_modern?(rule : FilterRule, side : Side, delta_excluded : Bool) : Bool
      return true if rule.type.merge?
      # A rule that only letters make sided goes as the plain rule (see
      # #plain_spelling), and a sender is refused it only under
      # --delete-excluded, where the two differ (measured: stock sends `*.o` for
      # `-rs`, `-r` and `P` at 27 and exits 2 with the option).
      return side.sender? && delta_excluded if plain_spelling(rule, side)
      return true if rule.original_modifiers != RuleModifier::None

      case rule.type
      when RuleType::Show, RuleType::Hide, RuleType::Protect, RuleType::Risk
        true
      else
        false
      end
    end

    # Whether the peer can use this rule, from `rule_should_xfer`. A sender
    # only forwards rules the receiver acts on, and with --delete-excluded it
    # drops the include and exclude rules that name no side, since the peer
    # deletes what they hide, but keeps the rules that name a side (`-rs`, `P`,
    # `R`) and the directives, which the peer still needs to tell the names it
    # must delete from the ones it must keep.
    private def transferable?(rule : FilterRule, side : Side,
                              delta_excluded : Bool) : Bool
      if side.sender? && delta_excluded && unsided_rule?(rule)
        return false
      end

      if side.sender?
        return per_directory_for_receiver?(rule, delta_excluded) if rule.type.dir_merge?

        return {RuleType::Include, RuleType::Exclude, RuleType::Protect,
                RuleType::Risk}.includes?(rule.type)
      end

      # A merge directive is never sent: this side read its file in place when
      # it parsed the list, and stock's client does the same, so the peer gets
      # only the rules the file holds. A directive sent on would be read from
      # the peer's own disk (measured: this port pulling at 29 and 30 with
      # `. rules` whose file is only on the client, the stock sender fails
      # "failed to open exclude file"), and below protocol 29 it cannot be
      # spelled at all (#198).
      !rule.type.merge?
    end

    # Whether a sender hands a receiver this per-directory directive: the
    # receiver reads the same file in its own tree, to know what it must keep.
    # A directive that names only the sending side is of no use to it, and
    # under `--delete-excluded` neither is one whose file holds plain excludes
    # or includes (`:-`, `:+`, `:C`), which that receiver would only delete by.
    # Measured against stock rsync 3.5.0, whose sender writes `: .f`, `:r .f`
    # and `:sr .f` and not `:s .f` or, with `--delete-excluded`, `:- .f`.
    private def per_directory_for_receiver?(rule : FilterRule, delta_excluded : Bool) : Bool
      original = rule.original_modifiers
      return false if original.sending? && !original.receiving?

      !(delta_excluded && (rule.modifiers.merge_exclude? || rule.modifiers.merge_include?))
    end

    # Whether the sending side would have left `path` out of the list, judged
    # from this list alone: what a client receiver asks of every name a peer's
    # sender offers (stock rsync's "rejecting excluded file-list name").
    #
    # It reads the rules this side holds and nothing else, in order, and it
    # keeps to the rules a sender acts on (`actionable?` for the sending side:
    # receiver-only protect and risk rules say nothing about what is sent, and
    # an `x` rule is about attribute names). A dir-merge directive ends the
    # judgment with "not excluded": the sender reads that file in the source
    # tree, which this side cannot, and a rule of it may have included the name
    # before any rule after the directive was reached. Nothing here touches the
    # per-directory lists a walk pushes and pops (#dir_push), so a delete scan
    # that is running at the same time is undisturbed, and the lists it has
    # pushed are not consulted either.
    def sender_excludes?(path : String, is_dir : Bool) : Bool
      return false if is_dir && (path == "." || path == "./")

      context = MatchContext.new(path, is_dir, Side::Sender, false)
      @rules.each_with_index do |rule, index|
        next if cleared?(index)
        return false if rule.type.dir_merge?
        next if rule.type.clear? || rule.original_modifiers.xattr?
        next unless actionable?(rule, Side::Sender, false)

        result = match_action(rule, context)
        return result < 0 unless result == 0
      end

      false
    end

    # Whether #sender_excludes? can ever answer yes, which is whether the
    # client asks any name a sender offers about these rules. Stock's client
    # asks none once the list holds a per-directory merge (`:`, `dir-merge`,
    # and `-C`, which adds one): wherever it sits, whatever its modifiers, and
    # even when a later clear rule retired it. Measured at 29 to 31 for the
    # written rules and at 27 to 31 for `-C` (stock refuses a written
    # per-directory merge below 29). A plain `merge` does not count. Without
    # one, some rule a sender acts on must be in the list.
    def sender_excludes_any? : Bool
      return false if @rules.any?(&.type.dir_merge?)

      @rules.each_with_index do |rule, index|
        next if cleared?(index)
        next if rule.type.clear? || rule.original_modifiers.xattr?
        return true if actionable?(rule, Side::Sender, false)
      end

      false
    end

    # Whether the rule at `index` was retired by a later clear rule. Protected
    # because the walk calls it through another instance's merged lists.
    protected def cleared?(index : Int32) : Bool
      @clears.any? { |start, stop| index >= start && index < stop }
    end

    # Loads one dir-merge file for the directory being walked. A directory
    # without the file is normal, so a missing name is not an error.
    #
    # The file has to sit inside the directory being walked. A pattern with a
    # `..` that climbs out would otherwise have the sender open any file the
    # rule names, so the expanded path is checked against the expanded
    # directory with a separator on the prefix (a bare `starts_with?` would
    # let `/a` match `/ab`), and the same test is repeated once symlinks are
    # resolved, because a name that stays inside as a spelling can leave as a
    # link. See #confined_rule_file.
    protected def dir_push_rule(rule : FilterRule, index : Int32, path : String,
                                strip_dir : Int32, delimiter : Char,
                                ignore_directory : Bool = false,
                                sending : Bool = false) : Nil
      key = File.expand_path(File.join(path, rule.pattern))
      canonical = rule_file_key(key)
      return if rule_file_blocked?(canonical)

      snapshot = @state.bypass? ? nil : @state.snapshot
      found = dir_rule_file(path, rule.pattern, key, snapshot, ignore_directory, sending)
      return unless found

      file, text = found
      merged = Rules.new(@state)
      merged.bounded = true
      merged.merge_file = rule.pattern
      chain = MergeRule.new(merged, path.byte_slice(strip_dir), @state.depth,
        !rule.modifiers.merge_no_inherit?, canonical)
      chains = @chains[index] ||= [] of MergeRule
      chains.unshift(chain)

      # The side letters are not among the modifiers a directive keeps in
      # `modifiers`, but the rules its file holds inherit them (`:rs`).
      merged.load_file(file, rule.modifiers | (rule.original_modifiers & FilterRule::SEND_RECV_MASK),
        delimiter, text)
    end

    # The file a directive names in `path` and its text, or nil when there is no
    # file to load: it is absent, it is a directory a sending walk takes as no
    # rules, or a sending walk cannot read it (#211). Every other refusal is a
    # FilterError, which a delete scan keeps.
    private def dir_rule_file(path : String, pattern : String, key : String,
                              snapshot : Hash(String, String?)?,
                              ignore_directory : Bool, sending : Bool) : Tuple(String, String)?
      if snapshot
        if @state.failed.includes?(key)
          return if sending

          raise FilterError.new("rule file #{key} cannot be used")
        end
        if snapshot.has_key?(key)
          # Seen before: the file as it was, which is nothing when it was not there.
          text = snapshot[key]
          return text ? {key, text} : nil
        end
      end

      file = confined_rule_file(path, pattern)
      return unless rule_file_present?(file, key, snapshot, ignore_directory)

      {file, snapshot ? remember(key, snapshot) { read_rule_text(file) } : read_rule_text(file)}
    rescue error : FilterError
      @state.failed << key if snapshot
      raise error unless sending && error.is_a?(UnreadableRuleFile)

      nil
    end

    # A directory without the rule file is normal; anything else stat reports is
    # the caller's problem, as `rule_dir_push` has it in the C. A file that is
    # not there is remembered as such while a snapshot is on. A sending walk
    # takes a directory named like the rule file as no rules of its own, as
    # stock rsync does (#157), by asking `rule_file_present?` to report it
    # absent.
    private def rule_file_present?(file : String, key : String,
                                   snapshot : Hash(String, String?)?,
                                   ignore_directory : Bool = false) : Bool
      info = File.info(file)
      return false if ignore_directory && info.directory?

      true
    rescue error : File::NotFoundError
      unless error.os_error == Errno::ENOENT
        raise UnreadableRuleFile.new("cannot read rules from #{file}: #{error.message}")
      end

      snapshot[key] = nil if snapshot
      false
    rescue error : File::Error
      raise UnreadableRuleFile.new("cannot read rules from #{file}: #{error.message}")
    end

    # Resolves a dir-merge pattern against the directory being walked and
    # refuses one that lands outside it.
    #
    # Two tests, because either alone can be fooled. The spellings are
    # compared first, with a trailing separator on the directory so a sibling
    # whose name shares a prefix cannot pass for a child; that catches a
    # pattern that climbs out with `..`, but it cannot see a symlink.
    # `link/.rules` stays inside as text while `link` points anywhere, and a
    # name with no separator at all can be a link out just as well. So the
    # paths are resolved and the file has to be inside the directory as the
    # filesystem sees it, which is the same test `Receiver#guard_parents!`
    # makes for a received name. A link that stays inside the directory still
    # loads, so a shared rule file beside the tree is only refused when it is
    # reached from outside the directory being walked.
    #
    # A name that does not resolve is handed back unchanged: nothing can be
    # opened through it, and the caller's existence check decides. The window
    # between this test and the open stays open because both name paths;
    # closing it needs openat2() with RESOLVE_BENEATH, which this port does
    # not have.
    private def confined_rule_file(path : String, pattern : String) : String
      expanded = File.expand_path(File.join(path, pattern))
      base = File.expand_path(path)
      unless inside?(expanded, base)
        raise FilterError.new("dir-merge rule escapes the directory being walked")
      end

      # Nothing can be opened through a name that does not resolve, so it is
      # handed back for the caller's existence check.
      return expanded unless File.exists?(expanded)

      resolved = resolved_path?(expanded)
      real_base = resolved_path?(base)
      return expanded if resolved.nil? || real_base.nil?
      return resolved if inside?(resolved, real_base)

      raise FilterError.new("dir-merge rule escapes the directory being walked")
    end

    # The path with every link resolved, or nil when it cannot be resolved at
    # all.
    private def resolved_path?(path : String) : String?
      File.realpath(path)
    rescue File::Error
      nil
    end

    # Whether `path` is `base` itself or below it, compared with a separator
    # on the prefix so a sibling sharing a name prefix cannot pass for a
    # child. The root is its own prefix and holds everything.
    private def inside?(path : String, base : String) : Bool
      prefix = base.ends_with?(File::SEPARATOR) ? base : "#{base}#{File::SEPARATOR}"
      path.starts_with?(prefix)
    end

    # Drops the newest list a directive pulled in for `path`. Directories are
    # popped in the order they were walked, so it is always the chain head.
    protected def dir_pop_rule(index : Int32, path : String) : Nil
      chains = @chains[index]?
      return unless chains

      head = chains.first?
      chains.shift if head && head.path == path
    end

    # Walks this list and the lists its dir-merge directives pulled in, in the
    # order the C's `rule_iter_impl` visits them. `filter` restricts the walk
    # to one kind of rule, which is how a directory push and pop reach the
    # directives; `post_order` visits a directive only after its own lists,
    # which is the order a directory pop needs.
    #
    # Protected, not private: the walk crosses into merged lists of the same
    # class, and a private method cannot be called through another instance.
    protected def walk(filter : RuleType?, post_order : Bool,
                       &block : Rules, FilterRule, Int32 -> Iteration) : Iteration
      state = WalkState.new

      @rules.each_with_index do |rule, index|
        next unless filter.nil? || rule.type == filter

        action = visit(rule, index, filter, post_order, state, &block)
        return action unless action.continue?
      end

      state.halt_chain? ? Iteration::HaltChain : Iteration::Continue
    end

    # Visits one rule: the pre-order call, the lists it merges in, then the
    # post-order call. Returns Halt only when the whole walk is over.
    private def visit(rule : FilterRule, index : Int32,
                      filter : RuleType?, post_order : Bool, state : WalkState,
                      &block : Rules, FilterRule, Int32 -> Iteration) : Iteration
      unless post_order && rule.type.dir_merge?
        action = block.call(self, rule, index)
        return Iteration::Halt if action.halt?
        # A skipped rule does not get its lists walked either.
        return Iteration::Continue if action.skip?
        state.halt_chain = true if action.halt_chain?
      end

      if rule.type.dir_merge?
        chain_action = walk_chains(index, filter, post_order, &block)
        return chain_action if chain_action.halt?
        # A list that ended its chain only stops this directive's other
        # lists from being walked.
        state.halt_chain = true if chain_action.halt_chain?
      end

      return Iteration::Continue unless post_order

      post = block.call(self, rule, index)
      state.halt_chain = true if post.halt_chain?
      post.halt? ? Iteration::Halt : Iteration::Continue
    end

    # Visits the lists one directive has pulled in, newest first. A list that
    # opts out of inheritance is skipped once the walk is deeper than the
    # directory it was loaded for.
    private def walk_chains(index : Int32, filter : RuleType?,
                            post_order : Bool,
                            &block : Rules, FilterRule, Int32 -> Iteration) : Iteration
      chains = @chains[index]?
      return Iteration::Continue unless chains

      chains.each do |chain|
        next if !chain.inherited && @state.depth > chain.depth
        next if @state.active.includes?(chain.key)

        @state.active << chain.key
        action = begin
          chain.ruleset.walk(filter, post_order, &block)
        ensure
          @state.active.pop?
        end
        # A clear rule inside a merged list ends that list's chain, but the
        # list that merged it in carries on.
        return Iteration::Continue if action.halt_chain?
        return action unless action.continue?
      end

      Iteration::Continue
    end

    # Whether the rule can decide anything on this side, from
    # `rule_actionable`.
    private def actionable?(rule : FilterRule, side : Side,
                            perishing : Bool) : Bool
      return false if rule.modifiers.perishable? && perishing

      case rule.type
      when RuleType::Exclude
        !rule.modifiers.cvs_exclude?
      when RuleType::Include
        !rule.modifiers.cvs_exclude?
      when RuleType::Hide, RuleType::Show
        side.sender?
      when RuleType::Protect, RuleType::Risk
        side.receiver?
      else
        false
      end
    end

    # -1 for a rule that hides, protects or excludes, 1 for one that shows,
    # risks or includes.
    private def verdict(rule : FilterRule) : Int32
      case rule.type
      when RuleType::Hide, RuleType::Protect, RuleType::Exclude
        -1
      else
        1
      end
    end

    # Evaluates one rule against the path, from `rule_match_action_xfer`, with
    # the matching measured against stock rsync rather than ported.
    private def match_action(rule : FilterRule, context : MatchContext) : Int32
      if rule.only_dir? && !context.dir?
        # A directory-only rule says nothing about a file, unless it is
        # negated, in which case the type mismatch makes it apply.
        return rule.modifiers.negate? ? verdict(rule) : 0
      end

      path = context.path
      path = context.absolute(base) if rule.modifiers.absolute?

      # A negated rule applies to whatever its pattern does not match, which
      # includes a path too short for the pattern to fit.
      pattern_matches?(rule, path, context) != rule.modifiers.negate? ? verdict(rule) : 0
    end

    # Whether the pattern selects the path, ignoring negation.
    #
    # A pattern with no separator and no `**` is compared with the last
    # component alone; any other is compared with the whole path, from its
    # start when anchored and otherwise from any directory boundary, so that
    # `a/b` selects `x/a/b`. A rule for a directory's contents (`dir/***`)
    # selects the directory itself only when it is one, as `fo?/***` leaves a
    # file called `foo` alone.
    private def pattern_matches?(rule : FilterRule, path : String,
                                 context : MatchContext) : Bool
      if rule.file_only?
        return context.basename == rule.pattern if rule.no_wild? && !rule.leading_dir?

        return RMatch.matches?(rule.pattern, context.basename, literal: rule.no_wild?)
      end

      pattern = rule.pattern.to_slice
      return true if path_matches?(rule, pattern, rule.leading_dir?, path, context)
      return false if rule.anchored?

      # An unanchored pattern's leading `**/` may also match nothing, so
      # `**/secret*` selects `secret.txt` at the top. It is taken off once and
      # the rest is read as a pattern of its own: `**/**/x` does not select
      # `x`, and what is left of `**/***` is `***`, which has no `/***` to
      # make it a rule for a directory and so selects a file too.
      prefix = deep_prefix_size(pattern)
      if prefix > 0 && prefix < pattern.size
        path_matches?(rule, pattern + prefix, rule.leading_dir?, path, context)
      elsif rule.leading_dir? && prefix == 0 && deep_run_size(pattern) == pattern.size
        path_matches?(rule, pattern, false, path, context)
      else
        false
      end
    end

    # One reading of the pattern against the path. An anchored pattern is
    # compared with the whole path. An unanchored one with a `**`, or one for
    # a directory's contents, may begin at any directory boundary. Any other
    # is compared with as many trailing components of the path as it has
    # separators plus one, counting every `/` byte it holds, including one
    # inside a bracket expression (which is why `[!/]` and `a/[!/]` select
    # nothing, measured against stock rsync 3.5.0).
    private def path_matches?(rule : FilterRule, pattern : Bytes, leading_dir : Bool,
                              path : String, context : MatchContext) : Bool
      subject = path.to_slice
      floating = false
      unless rule.anchored?
        if rule.num_segments > 0 && !leading_dir
          subject = tail_components(subject, rule.num_segments)
          return false unless subject
        else
          floating = true
        end
      end

      RMatch.matches?(pattern, subject, leading_dir, floating: floating,
        whole: !leading_dir || context.dir?, literal: rule.no_wild?)
    end

    # The last `count` components of `path`, or nil when it has fewer.
    private def tail_components(path : Bytes, count : Int32) : Bytes?
      slashes = 0
      index = path.size
      while index > 0
        index -= 1
        next unless path[index] == SLASH

        slashes += 1
        return path + (index + 1) if slashes == count
      end

      slashes == count - 1 ? path : nil
    end

    # How many bytes of `**/` (any run of two or more stars, then a separator)
    # the pattern opens with, or 0.
    private def deep_prefix_size(pattern : Bytes) : Int32
      stars = deep_run_size(pattern)
      stars > 0 && stars < pattern.size && pattern[stars] == SLASH ? stars + 1 : 0
    end

    # How many bytes of a run of two or more stars the pattern opens with, or
    # 0.
    private def deep_run_size(pattern : Bytes) : Int32
      stars = 0
      while stars < pattern.size && pattern[stars] == STAR
        stars += 1
      end
      stars >= 2 ? stars : 0
    end

    private def skip_blanks(line : String, pos : Int32) : Int32
      while pos < line.bytesize && blank?(line.byte_at(pos))
        pos += 1
      end
      pos
    end

    # Offset of the end of the command field, `strcspn(line, " _")`.
    private def field_end(line : String, pos : Int32) : Int32
      while pos < line.bytesize
        byte = line.byte_at(pos)
        break if byte == SPACE || byte == UNDERSC
        pos += 1
      end
      pos
    end

    # Whether the word at `pos` is exactly `!`, the clear of a CVS list. A
    # `!` with more text after it (`!foo`) is a pattern.
    private def bare_bang?(line : String, pos : Int32) : Bool
      return false if pos >= line.bytesize || line.byte_at(pos) != '!'.ord
      pos + 1 == line.bytesize || blank?(line.byte_at(pos + 1))
    end

    # Offset of the next blank, which ends a word-split rule.
    private def blank_start(line : String, pos : Int32) : Int32
      while pos < line.bytesize && !blank?(line.byte_at(pos))
        pos += 1
      end
      pos
    end

    private def comment?(byte : UInt8) : Bool
      byte == HASH || byte == SEMI
    end

    # Whether a line of a rule file is a whole-line comment, as stock's
    # `parse_filter_file` reads it. A word-split line is not one: stock reads
    # its words as rules, so `#a` there is the pattern "#a" (measured with
    # `merge,-w` and with a `.cvsignore`, which is word-split too).
    private def comment_line?(line : String, inherited : RuleModifier) : Bool
      return false if inherited.merge_word_split?
      !line.empty? && comment?(line.byte_at(0))
    end

    # `isspace` as the C locale sees it.
    private def blank?(byte : UInt8) : Bool
      byte == 0x20 || (0x09 <= byte <= 0x0d)
    end
  end

  # What a walk over the rules should do next, from `enum rule_iter_action`.
  private enum Iteration
    # Keep walking.
    Continue
    # A rule decided the answer; stop the whole walk.
    Halt
    # Stop walking this list, the parent list may still have rules.
    HaltChain
    # Skip the rest of this rule, including any list it merges in.
    Skip
  end

  # The C's local `haltchain` during a walk.
  private class WalkState
    property? halt_chain : Bool = false
  end

  # One directory's worth of rules merged into a dir-merge directive, from
  # `struct merge_rule`.
  private record MergeRule, ruleset : Rules, path : String, depth : Int32,
    inherited : Bool, key : String

  # What every list in one tree of merged rules shares, openrsync's
  # `rule_dir_depth` and stock rsync's `saw_xattr_filter`.
  #
  # The xattr flag lives here rather than on one list because it is a fact about
  # the transfer, not about a list: rsync keeps it as a file-scope variable, set
  # by its parser and read by `xattrs.c`. A dir-merge file that holds an `x`
  # rule therefore switches the built-in namespace filtering off for the whole
  # transfer, exactly as the reference does.
  private class RulesState
    property depth : Int32 = 0
    property? saw_xattr_filter : Bool = false

    # The rule files as the first look found them, by the path they were looked
    # for at (nil is a file that was not there), once #Rules#snapshot! turned it
    # on; `failed` are the ones that could not be used. See #Rules#snapshot!.
    property snapshot : Hash(String, String?)? = nil
    getter failed : Set(String) = Set(String).new
    property snapshot_bytes : Int64 = 0_i64
    property? bypass : Bool = false
    # Rule files being read or walked right now, outermost first, by canonical
    # path: a cycle names one already here and is not followed again.
    getter active : Array(String) = [] of String
  end

  # The path under test with the pieces every rule needs, from `struct
  # rule_match_ctx`.
  private class MatchContext
    getter path : String
    getter basename : String
    getter? dir : Bool
    getter? perishing : Bool
    getter side : Side

    # The path resolved against the transfer root, empty until a rule with
    # the absolute modifier asks for it; the C keys off the same empty string.
    getter abspath : String = ""

    def initialize(@path : String, @dir : Bool, @side : Side, @perishing : Bool)
      slash = @path.rindex('/')
      @basename = slash ? @path[slash + 1..] : @path
    end

    # Resolves the path against the transfer root, remembering it.
    def absolute(base : String) : String
      @abspath = resolve(base) if @abspath.empty?
      @abspath
    end

    private def resolve(base : String) : String
      resolved = path.starts_with?('/') ? path : base + path
      resolved.starts_with?('/') ? resolved.byte_slice(1) : resolved
    end
  end
end
