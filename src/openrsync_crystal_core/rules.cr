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

    # The rules in the order they were added.
    getter rules : Array(FilterRule)

    # The root absolute rules resolve against.
    getter base : String

    # Offset in #base where the working directory ended, kept the way the C
    # keeps `rule_base_cwdend` so a later relative root reuses it.
    @cwd_end : Int32?

    # Index of the newest clear rule, or -1 when the list has none.
    @clear_index : Int32

    def initialize
      @rules = [] of FilterRule
      @clear_index = -1
      @base = ""
      @cwd_end = nil
    end

    # Sets the transfer root that rules with the absolute modifier resolve
    # against, ported from `rules_base`. A relative root resolves against the
    # working directory.
    def base=(root : String) : Nil
      if root.starts_with?('/')
        @base = root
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
    def add(line : String, default_type : RuleType = RuleType::None,
            inherited : RuleModifier = RuleModifier::None,
            delimiter : Char = '\n') : Nil
      word_split = inherited.merge_word_split?
      inherited &= ~FilterRule::MERGE_MASK

      pos = 0
      while pos < line.bytesize
        pos = skip_blanks(line, pos) if word_split
        return if pos >= line.bytesize
        return if !word_split && comment?(line.byte_at(pos))

        rule, pos = parse_one(line, pos, default_type, inherited, word_split)
        @clear_index = @rules.size if rule.type.clear?
        @rules << rule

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
                 must_exist : Bool = true, delimiter : Char = '\n') : Nil
      contents =
        if file == "-"
          STDIN.gets_to_end
        else
          begin
            File.read(file)
          rescue error : File::NotFoundError
            return unless must_exist
            raise FilterError.new("cannot read rules from #{file}: #{error.message}")
          end
        end

      contents.split(delimiter).each do |line|
        add(line, default_type, inherited, delimiter)
      end
    end

    # The ignore list CVS users expect, which the `C` modifier turns on.
    CVSIGNORE = "RCS SCCS CVS CVS.adm RCSLOG cvslog.* tags TAGS " \
                ".make.state .nse.depinfo *~ #* .#* ,* _$* *$ *.old *.bak " \
                "*.BAK *.orig *.rej .del-* *.a *.olb *.o *.obj *.so *.exe " \
                "*.Z *.elc *.ln core .svn/ "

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
        add_cvsignore_rules
      end
    end

    # Reads a merge file into this list, ported from `ruleset_do_merge`. Its
    # exclude or include modifier says what a line without a command means.
    private def load_merge(rule : FilterRule, delimiter : Char) : Nil
      modifiers = rule.original_modifiers
      default_type = if modifiers.merge_exclude?
                       RuleType::Exclude
                     elsif modifiers.merge_include?
                       RuleType::Include
                     else
                       RuleType::None
                     end

      add_file(rule.pattern, default_type, modifiers, delimiter: delimiter)
    end

    # Appends the CVS ignore list: the built-in names, then `~/.cvsignore`,
    # then `$CVSIGNORE`, ported from `add_cvsignore_rules`.
    private def add_cvsignore_rules : Nil
      add(CVSIGNORE, RuleType::Exclude, RuleModifier::MergeWordSplit)

      home = ENV["HOME"]?
      unless home.nil? || home.empty?
        add_file("#{home}/.cvsignore", RuleType::Exclude,
          RuleModifier::MergeWordSplit, must_exist: false)
      end

      cvsignore = ENV["CVSIGNORE"]?
      unless cvsignore.nil? || cvsignore.empty?
        add(cvsignore, RuleType::Exclude, RuleModifier::MergeWordSplit)
      end
    end

    # Parses the rule that starts at `pos`, returning it and where the next
    # one begins.
    private def parse_one(line : String, pos : Int32, default_type : RuleType,
                          inherited : RuleModifier,
                          word_split : Bool) : Tuple(FilterRule, Int32)
      field = field_end(line, pos)
      type, modifiers, pattern_start =
        parse_prefix(line, pos, field, default_type)

      if type.dir_merge?
        raise FilterError.new("dir-merge directives are not supported yet: #{line.inspect}")
      end

      modifiers &= ~RuleModifier::MergeCvsCompat
      restricted = FilterRule.restrict_modifiers(type, modifiers)
      raise FilterError.new("bad modifiers for #{type} in #{line.inspect}") unless restricted
      modifiers = restricted

      pattern_end = word_split ? blank_start(line, pattern_start) : line.bytesize
      pattern = line.byte_slice(pattern_start, pattern_end - pattern_start)
      unless FilterRule.pattern_valid?(type, modifiers, pattern)
        raise FilterError.new("bad pattern for #{type} in #{line.inspect}")
      end

      type, modifiers = FilterRule.promote(type, modifiers | inherited)
      {FilterRule.build(type, pattern, modifiers), pattern_end}
    end

    # Splits the command off the rule at `pos`, falling back to the default
    # type when the line carries none.
    private def parse_prefix(line : String, pos : Int32, field : Int32,
                             default_type : RuleType) : Tuple(RuleType, RuleModifier, Int32)
      type = RuleType::None
      modifiers = RuleModifier::None
      tail = line.byte_slice(pos)
      if default_type.none? || tail.starts_with?("- ") ||
         tail.starts_with?("+ ") || tail == "!"
        type, modifiers = FilterRule.parse_command(line.to_slice[pos, field - pos])
      end

      unless type.none?
        # The pattern starts after one separator, if there is one.
        return {type, modifiers, field < line.bytesize ? field + 1 : field}
      end

      # A line with no command is only a rule when a default was given.
      raise FilterError.new("no rule command in #{line.inspect}") if default_type.none?
      {default_type, modifiers, pos}
    end

    # Evaluates the rules against one path, ported from `rules_match`. `side`
    # says whether we are the sender, which decides whose rules apply;
    # `perishing` marks a path inside a directory being deleted, which
    # perishable rules ignore.
    def match(path : String, is_dir : Bool, side : Side,
              perishing : Bool = false) : Int32
      # The transfer root itself is never filtered.
      return 0 if is_dir && (path == "." || path == "./")

      context = MatchContext.new(path, is_dir, side, perishing)
      @rules.each_with_index do |rule, index|
        # A clear rule only retires the rules before it; it never decides
        # anything itself, which #actionable? reports.
        next if cleared?(index) || !actionable?(rule, side, perishing)

        result = match_action(rule, context)
        return result if result != 0
      end

      0
    end

    private def cleared?(index : Int32) : Bool
      @clear_index >= 0 && index < @clear_index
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
        true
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

    # Evaluates one rule against the path, ported from
    # `rule_match_action_xfer`.
    private def match_action(rule : FilterRule, context : MatchContext) : Int32
      if rule.only_dir? && !context.dir?
        # A directory-only rule says nothing about a file, unless it is
        # negated, in which case the type mismatch makes it apply.
        return rule.modifiers.negate? ? verdict(rule) : 0
      end

      path = context.path
      path = context.absolute(base) if rule.modifiers.absolute?

      return literal_action(rule, path, context) if rule.no_wild?
      return leading_dir_action(rule, path) if rule.leading_dir? && !rule.anchored?

      subject = wild_subject(rule, path, context)
      return 0 unless subject

      matched = RMatch.matches?(rule.pattern, subject, rule.leading_dir?)
      matched != rule.modifiers.negate? ? verdict(rule) : 0
    end

    # The half of `rule_match_action_xfer` for patterns with no wildcard,
    # where the C compares literally instead of walking the pattern.
    private def literal_action(rule : FilterRule, path : String,
                               context : MatchContext) : Int32
      if rule.file_only?
        return verdict(rule) if pattern_matched?(rule, context.basename)
      elsif rule.leading_dir?
        return verdict(rule) if literal_leading_dir?(rule, path)
      elsif rule.anchored?
        return verdict(rule) if pattern_matched?(rule, path)
      else
        return verdict(rule) if literal_tail?(rule, path)
      end

      0
    end

    # A comparison of the whole subject, with the negate modifier deciding
    # which way round it goes.
    private def pattern_matched?(rule : FilterRule, subject : String) : Bool
      (subject == rule.pattern) != rule.modifiers.negate?
    end

    # A literal `/***` pattern matches from one directory boundary to the
    # next, anywhere in the path unless the rule is anchored.
    private def literal_leading_dir?(rule : FilterRule, path : String) : Bool
      pattern = rule.pattern
      at = path.byte_index(pattern)
      return false unless at
      return false if rule.anchored? && at != 0
      return false unless at == 0 || path.byte_at(at - 1) == SLASH

      after = at + pattern.bytesize
      after == path.bytesize || path.byte_at(after) == SLASH
    end

    # A literal pattern with a separator matches the tail of the path, from a
    # directory boundary.
    private def literal_tail?(rule : FilterRule, path : String) : Bool
      pattern = rule.pattern
      length = path.bytesize
      return false if length < pattern.bytesize

      offset = length - pattern.bytesize
      return false unless pattern_matched?(rule, path.byte_slice(offset))
      offset == 0 || path.byte_at(offset - 1) == SLASH
    end

    # The pattern is matched from the last directory boundary unless it is
    # anchored, in which case the whole path is the subject.
    private def wild_subject(rule : FilterRule, path : String,
                             context : MatchContext) : String?
      return context.basename if rule.file_only?
      return path if rule.anchored? || rule.num_segments == -1

      segments = 1
      path.each_byte { |byte| segments += 1 if byte == SLASH }
      return if segments < rule.num_segments

      skip_segments(path, segments - rule.num_segments)
    end

    # The tail of `path` that starts after `count` separators.
    private def skip_segments(path : String, count : Int32) : String
      index = 0
      remaining = count
      while index < path.bytesize && remaining > 0
        remaining -= 1 if path.byte_at(index) == SLASH
        index += 1
      end
      path.byte_slice(index)
    end

    # A literal `/***` rule with a wildcard walks backwards from the end of
    # the path, trying every directory boundary far enough from the tail.
    private def leading_dir_action(rule : FilterRule, path : String) : Int32
      segments = rule.num_segments - 1
      index = path.bytesize - 1

      while index >= 0
        if path.byte_at(index) == SLASH || index == 0
          if segments > 0
            segments -= 1
          else
            start = path.byte_at(index) == SLASH ? index + 1 : index
            subject = path.byte_slice(start)
            return verdict(rule) if RMatch.matches?(rule.pattern, subject, leading_dir: true)
          end
        end
        index -= 1
      end

      0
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

    # `isspace` as the C locale sees it.
    private def blank?(byte : UInt8) : Bool
      byte == 0x20 || (0x09 <= byte <= 0x0d)
    end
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
      return path if path.starts_with?('/')
      base + path
    end
  end
end
