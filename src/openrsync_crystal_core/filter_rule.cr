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
  # The kinds of rule a filter list can hold, ported from `enum rule_type`.
  enum RuleType
    None
    Exclude
    Include
    Clear
    Merge
    DirMerge
    Show
    Hide
    Protect
    Risk
  end

  # Rule modifiers, ported from the C's `MOD_*` mask. The order matters: it
  # fixes each flag's bit, so a set of flags can be masked the way the C
  # masks its `unsigned int`.
  #
  # `Xattr` is stock rsync's `x`, which has no openrsync counterpart: it turns
  # a rule into one about extended-attribute *names* rather than paths, and the
  # first such rule switches off the built-in namespace filtering a transfer
  # otherwise applies (see `Xattrs::Policy`). It is spelled on the wire by
  # `FilterRule#wire_command` like every other modifier, which is why it needs a
  # protocol-29 peer and no older one (`Rules#too_modern?`).
  @[Flags]
  enum RuleModifier : UInt32
    Absolute
    Negate
    CvsExclude
    Sending
    Receiving
    Perishable
    MergeExclude
    MergeInclude
    MergeCvsCompat
    MergeExcludeFile
    MergeNoInherit
    MergeWordSplit
    Xattr
  end

  # One filter rule, ported from `struct rule` in `rules.h`, plus the parsing
  # the C spreads over `parse_command`, `parse_modifiers`, `parse_pattern`,
  # `modifiers_valid`, `pattern_valid` and `rule_modified`.
  struct FilterRule
    # Modifiers that mean "this side only", stripped once the promotion in
    # #promote has run.
    SEND_RECV_MASK = RuleModifier::Sending | RuleModifier::Receiving

    # Modifiers that only a merge directive understands, and so only a
    # directive may wear: stock rsync refuses one of these on a rule of its own
    # ("invalid modifier") because a letter that changes how a *rule file* is
    # read has no meaning on a single rule.
    MERGE_ONLY = RuleModifier::MergeExclude | RuleModifier::MergeInclude |
                 RuleModifier::MergeExcludeFile | RuleModifier::MergeNoInherit |
                 RuleModifier::MergeWordSplit

    # Modifiers that only a merge directive understands.
    MERGE_MASK = MERGE_ONLY | RuleModifier::MergeCvsCompat

    # The modifiers stock refuses on an exclude or include: the merge-only
    # letters. Measured with stock rsync 3.5.0 on every command: `-n`, `-w`,
    # `-e`, `--` and `-+` are "invalid modifier", while `-C`, `-s`, `-r`, `-p`,
    # `-x`, `-/` and `-!` are accepted.
    EXCLUDE_REFUSED = MERGE_ONLY

    # The modifiers stock refuses on a hide, show, protect or risk, which take
    # no `C` and no side letter: the merge-only letters, `C`, `s` and `r`. Their
    # accepted modifiers are `/`, `!`, `p` and `x` (measured the same way).
    SIDED_REFUSED = MERGE_ONLY | RuleModifier::CvsExclude |
                    RuleModifier::MergeCvsCompat | SEND_RECV_MASK

    # Every modifier the parser knows.
    VALID_MASK = RuleModifier::Absolute | RuleModifier::Negate |
                 RuleModifier::CvsExclude | SEND_RECV_MASK |
                 RuleModifier::Perishable | MERGE_MASK | RuleModifier::Xattr

    private COMMA = ','.ord.to_u8
    private SLASH = '/'.ord.to_u8
    private STAR  = '*'.ord.to_u8
    private QUERY = '?'.ord.to_u8
    private LBRK  = '['.ord.to_u8

    # A command as it appears in a rule: its long and short spellings.
    private record Command, type : RuleType, short : UInt8, long : String

    # In the order the C probes them: a long name first, then the short one.
    private COMMANDS = [
      Command.new(RuleType::Exclude, '-'.ord.to_u8, "exclude"),
      Command.new(RuleType::Include, '+'.ord.to_u8, "include"),
      Command.new(RuleType::Clear, '!'.ord.to_u8, "clear"),
      Command.new(RuleType::Merge, '.'.ord.to_u8, "merge"),
      Command.new(RuleType::DirMerge, ':'.ord.to_u8, "dir-merge"),
      Command.new(RuleType::Show, 'S'.ord.to_u8, "show"),
      Command.new(RuleType::Hide, 'H'.ord.to_u8, "hide"),
      Command.new(RuleType::Protect, 'P'.ord.to_u8, "protect"),
      Command.new(RuleType::Risk, 'R'.ord.to_u8, "risk"),
    ]

    # 'C' sets both the exclude and the merge spelling of the same modifier;
    # the parser unset the one that does not apply to the rule's type.
    #
    # The order is stock rsync's own `get_rule_prefix()`, which is what makes a
    # rule this port writes the same bytes the reference writes for it: the
    # type letter, then these, then a space, then the pattern. Measured off
    # 3.5.0, where `--filter='-xr *'` travels as the five bytes `-xr *` and
    # `--filter='-x! user.*'` as `-!x user.*`.
    #
    # The order is part of the wire format in a second way: rsync's parser
    # accepts `-` and `+` only where its builder writes them, which is why they
    # follow `n` and `w` and never appear beside `C` ("invalid modifier '-' at
    # position 2 in filter rule: :C-nw .cvsignore" — measured, from stock rsync
    # 3.5.0 reading a `-C` rule this port used to spell that way).
    private MODIFIERS = {
      '/'.ord.to_u8 => RuleModifier::Absolute,
      '!'.ord.to_u8 => RuleModifier::Negate,
      'C'.ord.to_u8 => RuleModifier::CvsExclude | RuleModifier::MergeCvsCompat,
      'n'.ord.to_u8 => RuleModifier::MergeNoInherit,
      'w'.ord.to_u8 => RuleModifier::MergeWordSplit,
      '-'.ord.to_u8 => RuleModifier::MergeExclude,
      '+'.ord.to_u8 => RuleModifier::MergeInclude,
      'e'.ord.to_u8 => RuleModifier::MergeExcludeFile,
      'x'.ord.to_u8 => RuleModifier::Xattr,
      's'.ord.to_u8 => RuleModifier::Sending,
      'r'.ord.to_u8 => RuleModifier::Receiving,
      'p'.ord.to_u8 => RuleModifier::Perishable,
    }

    # The letters a set of modifiers is spelled with, in wire order, for the
    # refusal that has to name what it turned away.
    def self.modifier_letters(set : RuleModifier) : String
      String.build do |io|
        MODIFIERS.each do |letter, modifier|
          io << letter.chr if (set & modifier) != RuleModifier::None
        end
      end
    end

    # The modifiers stock refuses on a rule of `type`. A merge directive refuses
    # only `!`, and a clear refuses every modifier, which the parser checks as a
    # trailing character rather than as a modifier.
    def self.refused_modifiers(type : RuleType) : RuleModifier
      case type
      when RuleType::Exclude, RuleType::Include
        EXCLUDE_REFUSED
      when RuleType::Hide, RuleType::Show, RuleType::Protect, RuleType::Risk
        SIDED_REFUSED
      when RuleType::Merge, RuleType::DirMerge
        RuleModifier::Negate
      else
        RuleModifier::None
      end
    end

    # The index within `modifiers` of the first letter that is in `refused`, or
    # nil. `modifiers` is the text of a rule's modifiers, after its command.
    def self.refused_index(modifiers : Bytes, refused : RuleModifier) : Int32?
      modifiers.each_with_index do |byte, index|
        parsed = MODIFIERS[byte]?
        return index if parsed && (parsed & refused) != RuleModifier::None
      end
      nil
    end

    # The rule's kind.
    getter type : RuleType

    # The modifiers in effect, after promotion and masking.
    getter modifiers : RuleModifier

    # The modifiers as parsed, which is what travels to the peer.
    getter original_modifiers : RuleModifier

    # The pattern, stripped of the markers #analyze turns into flags.
    getter pattern : String

    # The pattern was written with a leading '/', so it matches from the
    # transfer root rather than at any depth.
    getter? anchored : Bool

    # The pattern has a single segment and is not anchored, so it matches the
    # basename alone.
    getter? file_only : Bool

    # The pattern holds no wildcard, so it is compared literally.
    getter? no_wild : Bool

    # The pattern was written with a trailing '/', so it only matches
    # directories.
    getter? only_dir : Bool

    # The pattern was written with a trailing `/***`, so it matches the
    # directory and everything below it.
    getter? leading_dir : Bool

    # How many path segments the pattern covers, or -1 when a '**' lets it
    # cover any number.
    getter num_segments : Int32

    def initialize(@type : RuleType, @modifiers : RuleModifier,
                   @original_modifiers : RuleModifier, @pattern : String,
                   @anchored : Bool, @file_only : Bool, @no_wild : Bool,
                   @only_dir : Bool, @leading_dir : Bool,
                   @num_segments : Int32)
    end

    # Builds a rule the way the C's `parse_rule_impl` fills in a `struct
    # rule`: a merge directive keeps its path verbatim, anything else has its
    # pattern analysed.
    def self.build(type : RuleType, pattern : String,
                   modifiers : RuleModifier,
                   original_modifiers : RuleModifier = modifiers) : self
      # Only a merge directive keeps its path as written: a dir-merge names a
      # file through a pattern like any other rule, so it is analysed too.
      analysis = type.merge? ? Analysis.verbatim(pattern) : analyse(pattern)
      effective = (type.merge? || type.dir_merge?) ? modifiers & MERGE_MASK : modifiers

      analysis.with(type, effective, original_modifiers)
    end

    # Splits the first field of a rule into its command and modifiers,
    # ported from `parse_command` and `parse_modifiers`. The returned
    # modifiers are meaningless when the type is `None`.
    def self.parse_command(command : Bytes) : Tuple(RuleType, RuleModifier)
      split = command_modifiers(command)
      return {RuleType::None, RuleModifier::None} unless split
      type, modifiers_start = split
      return {type, RuleModifier::None} unless modifiers_start

      modifiers, remaining = parse_modifiers(
        command[modifiers_start, command.size - modifiers_start])
      return {RuleType::None, RuleModifier::None} if remaining != 0
      {type, modifiers}
    end

    # The index within `command` of the first letter after its command that
    # stock does not know, or nil. Such a rule has no command here, and stock
    # names the letter in its refusal: `-k`, `-C,` and `exclude,k` have one.
    def self.unknown_modifier_index(command : Bytes) : Int32?
      split = command_modifiers(command)
      return unless split

      modifiers_start = split[1]
      return unless modifiers_start

      (modifiers_start...command.size).find { |index| MODIFIERS[command[index]]?.nil? }
    end

    # The type of the command at the start of `command`, and where its
    # modifiers begin (nil when it has none), or nil when no command matches.
    # A comma introduces modifiers after a long name, and right after the
    # one-letter command (`-,k`). Anywhere else it is a modifier stock refuses
    # (`-C,` is "invalid modifier ','"), so it is not split off here. Without a
    # comma, only the short spelling may be followed by modifiers directly, so
    # "excl" stays a bare "exclude".
    private def self.command_modifiers(command : Bytes) : Tuple(RuleType, Int32?)?
      length = command.size
      return if length == 0

      comma = command.index(COMMA)
      found = find_command(command, comma || length)
      return unless found

      comma = nil if found[1] && comma && comma != 1
      modifiers_start = comma ? comma + 1 : nil
      modifiers_start = 1 if modifiers_start.nil? && found[1] && length > 1
      {found[0].type, modifiers_start}
    end

    # Finds the command a rule starts with, probing the long name before the
    # short one, as the C does. Returns the command and whether it matched on
    # its short spelling.
    private def self.find_command(command : Bytes,
                                  length : Int32) : Tuple(Command, Bool)?
      index = 0
      while index < COMMANDS.size
        candidate = COMMANDS[index]
        return {candidate, false} if long_prefix?(candidate.long, command, length)
        return {candidate, true} if candidate.short == command[0]
        index += 1
      end
      nil
    end

    # Consumes the modifiers at the front of `command`. Returns them and how
    # many bytes were left unconsumed, which the caller treats as an error.
    def self.parse_modifiers(command : Bytes) : Tuple(RuleModifier, Int32)
      modifiers = RuleModifier::None
      index = 0
      while index < command.size
        parsed = MODIFIERS[command[index]]?
        break unless parsed
        modifiers |= parsed
        index += 1
      end
      {modifiers, command.size - index}
    end

    # The command a rule travels as on the wire, without its pattern: the
    # type's letter, the modifiers in the order the C's table spells them, a
    # space, and the '/' an anchored pattern was stripped of. Ported from
    # `send_command`.
    def wire_command(perishable : Bool = true) : String
      String.build do |io|
        io << type_letter
        # The CVS compat modifier is the whole modifier string: it *implies*
        # `-nw` on both ends, and rsync's own parser refuses a dir-merge that
        # spells them out beside it ("invalid modifier 'C' at position 2 in
        # filter rule: :-Cnw .cvsignore", measured against stock rsync 3.5.0).
        if type.dir_merge? && original_modifiers.merge_cvs_compat?
          io << 'C'
        else
          io << wire_modifiers(perishable ? original_modifiers : original_modifiers & ~RuleModifier::Perishable)
        end
        io << ' '
        io << '/' if anchored?
      end
    end

    # The command a receiving side sends a sender for this rule, which is what a
    # stock client writes: a hide or a show is the exclude or include with the
    # `s` letter, and with `--delete-excluded` so is an exclude or include that
    # names no side (the sender hides by it, this side does not protect by it).
    # Below protocol 29 there is no room for a letter, so the plain command stays.
    def wire_command_for_sender(letters : Bool, delta_excluded : Bool,
                                perishable : Bool = true) : String
      return wire_command(perishable) unless letters

      sided = case type
              when RuleType::Hide, RuleType::Show then true
              when RuleType::Exclude, RuleType::Include
                delta_excluded && (original_modifiers & SEND_RECV_MASK) == RuleModifier::None
              else false
              end
      return wire_command(perishable) unless sided

      letter = type.hide? || type.exclude? ? '-' : '+'
      String.build do |io|
        io << letter
        io << wire_modifiers((perishable ? original_modifiers : original_modifiers & ~RuleModifier::Perishable) | RuleModifier::Sending)
        io << ' '
        io << '/' if anchored?
      end
    end

    # The pattern as the rule was written, which is what stock names in its
    # messages (`because of pattern /keep`, `pattern keepdir/`): the anchor and
    # the markers #analyse stripped are put back in stock's order.
    def written_pattern : String
      (anchored? ? "/" : "") + pattern + (leading_dir? ? "/***" : "") + (only_dir? ? "/" : "")
    end

    # The suffix a pattern carries on the wire, from `postfix_command`: a
    # directory-only pattern lost its '/', a leading one its `/***`.
    def wire_postfix : String
      (leading_dir? ? "/***" : "") + (only_dir? ? "/" : "")
    end

    private def type_letter : Char
      case type
      when RuleType::Exclude  then '-'
      when RuleType::Include  then '+'
      when RuleType::Clear    then '!'
      when RuleType::Merge    then '.'
      when RuleType::DirMerge then ':'
      when RuleType::Show     then 'S'
      when RuleType::Hide     then 'H'
      when RuleType::Protect  then 'P'
      when RuleType::Risk     then 'R'
      else                         raise FilterError.new("unknown rule type #{type}")
      end
    end

    private def wire_modifiers(set : RuleModifier) : String
      String.build do |io|
        MODIFIERS.each do |letter, modifier|
          io << letter.chr if (set & modifier) != RuleModifier::None
        end
      end
    end

    # Drops modifiers that do not apply to `type`, the way `modifiers_valid`
    # does. Returns nil for the one combination the C rejects: a merge
    # directive asking to both exclude and include.
    def self.restrict_modifiers(type : RuleType,
                                modifiers : RuleModifier) : RuleModifier?
      valid = case type
              when RuleType::Merge, RuleType::DirMerge
                both = RuleModifier::MergeExclude | RuleModifier::MergeInclude
                return if (modifiers & both) == both
                VALID_MASK
              when RuleType::Exclude, RuleType::Include, RuleType::Show,
                   RuleType::Hide, RuleType::Risk, RuleType::Protect
                VALID_MASK & ~MERGE_MASK
              else
                RuleModifier::None
              end
      modifiers & valid
    end

    # Whether a rule is a CVS list the way `-C` or `+C` names one: an exclude or
    # an include with the C modifier, which takes no pattern.
    def self.cvs_list?(type : RuleType, modifiers : RuleModifier) : Bool
      (type.exclude? || type.include?) && modifiers.cvs_exclude?
    end

    # The pattern a rule keeps. `-C` and `+C` drop the word after them: stock
    # reads it and does not use it (measured with stock rsync 3.5.0 on the
    # command line, in a merge file and in a per-directory file).
    def self.kept_pattern(type : RuleType, modifiers : RuleModifier,
                          pattern : String) : String
      cvs_list?(type, modifiers) ? "" : pattern
    end

    # Whether the pattern suits the rule, ported from `pattern_valid`: a clear
    # rule and a CVS exclude or include take no pattern, every other rule needs
    # one. Stock reads and drops the word after `-C` or `+C` (see `Rules#add`).
    def self.pattern_valid?(type : RuleType, modifiers : RuleModifier,
                            pattern : String) : Bool
      needs_empty = case type
                    when RuleType::Clear
                      true
                    when RuleType::Exclude, RuleType::Include
                      modifiers.cvs_exclude?
                    else
                      false
                    end
      pattern.empty? == needs_empty
    end

    # Applies the send/receive modifiers, which respell an exclude as a hide
    # or protect (and an include as a show or risk), then strips every
    # modifier the peer does not need. Ported from `rule_modified`.
    def self.promote(type : RuleType,
                     modifiers : RuleModifier) : Tuple(RuleType, RuleModifier)
      return {type, modifiers} if modifiers == RuleModifier::None

      case type
      when RuleType::Exclude
        {promote_direction(type, modifiers, RuleType::Hide, RuleType::Protect),
         unsided(modifiers)}
      when RuleType::Hide, RuleType::Protect
        {type, modifiers & ~SEND_RECV_MASK}
      when RuleType::Include
        {promote_direction(type, modifiers, RuleType::Show, RuleType::Risk),
         unsided(modifiers)}
      when RuleType::Show, RuleType::Risk
        {type, modifiers & ~SEND_RECV_MASK}
      when RuleType::Merge, RuleType::DirMerge
        # Merge directives travel with their modifiers intact: the other side
        # needs them to merge the same way.
        {type, modifiers}
      else
        {type, RuleModifier::None}
      end
    end

    # The modifiers once a rule has been respelled. A rule that named both
    # sides keeps `s` and `r`, which is not the rule that named neither: stock
    # rsync sends it to the peer as `-sr`, and `--delete-excluded` leaves it
    # alone on the receiving side, where it takes an unsided exclude away.
    private def self.unsided(modifiers : RuleModifier) : RuleModifier
      return modifiers if (modifiers & SEND_RECV_MASK) == SEND_RECV_MASK

      modifiers & ~SEND_RECV_MASK
    end

    # Both directions set means no respelling; otherwise the sending
    # spelling is preferred, as in the C's else-if chain.
    private def self.promote_direction(type : RuleType, modifiers : RuleModifier,
                                       sending : RuleType,
                                       receiving : RuleType) : RuleType
      return type if (modifiers & SEND_RECV_MASK) == SEND_RECV_MASK
      return sending if modifiers.sending?
      return receiving if modifiers.receiving?
      type
    end

    private def self.long_prefix?(long : String, command : Bytes,
                                  length : Int32) : Bool
      return false if length > long.bytesize
      long.to_slice[0, length] == command[0, length]
    end

    # The strip of a pattern that is left once its markers are gone, plus the
    # flags those markers stood for.
    private record Analysis, pattern : String, anchored : Bool, file_only : Bool,
      no_wild : Bool, only_dir : Bool, leading_dir : Bool, num_segments : Int32 do
      # The analysis of a pattern that is not matched against paths at all,
      # such as the path of a merge directive.
      def self.verbatim(pattern : String) : Analysis
        new(pattern, false, false, false, false, false, 1)
      end

      def with(type : RuleType, modifiers : RuleModifier,
               original_modifiers : RuleModifier) : FilterRule
        FilterRule.new(type, modifiers, original_modifiers, pattern, anchored,
          file_only, no_wild, only_dir, leading_dir, num_segments)
      end
    end

    # The pattern left once its markers are stripped, plus the flags the
    # markers stood for.
    private record Markers, bytes : Bytes, anchored : Bool, only_dir : Bool,
      leading_dir : Bool

    # Analyses a pattern the way `parse_pattern` does: a leading '/' anchors
    # it, a trailing '/' makes it directory-only, a trailing `/***` makes it
    # lead into the directory, and the remaining shape decides between
    # basename, tail and full-path matching.
    private def self.analyse(pattern : String) : Analysis
      markers = strip_markers(pattern.to_slice)
      bytes = markers.bytes

      num_segments = 1
      bytes.each { |b| num_segments += 1 if b == SLASH }

      # A `**` reaches across separators, so a pattern holding one is a rule
      # about the whole path even when it has no separator of its own
      # (`f**r` selects `foo.bak/a/bar`; stock rsync does).
      file_only = num_segments == 1 && !markers.anchored && !markers.leading_dir &&
                  !contains_double_star?(bytes)

      no_wild = !bytes.any? { |b| b == STAR || b == QUERY || b == LBRK }
      # `**` defeats the segment count: the pattern can span any depth.
      num_segments = -1 if !no_wild && contains_double_star?(bytes)

      Analysis.new(String.new(bytes), markers.anchored, file_only, no_wild,
        markers.only_dir, markers.leading_dir, num_segments)
    end

    private def self.strip_markers(pattern : Bytes) : Markers
      anchored = !pattern.empty? && pattern[0] == SLASH
      bytes = anchored ? pattern[1, pattern.size - 1] : pattern

      only_dir = false
      if bytes.size > 1 && bytes[bytes.size - 1] == SLASH
        only_dir = true
        bytes = bytes[0, bytes.size - 1]
      end

      # Both can hold at once: `a/***/` is the directory `a` and the
      # directories below it.
      leading_dir = false
      if bytes.size > 4 &&
         bytes[bytes.size - 4, 4] == "/***".to_slice
        leading_dir = true
        bytes = bytes[0, bytes.size - 4]
      end

      Markers.new(bytes, anchored, only_dir, leading_dir)
    end

    private def self.contains_double_star?(bytes : Bytes) : Bool
      return false if bytes.size < 2
      (0..bytes.size - 2).any? { |i| bytes[i] == STAR && bytes[i + 1] == STAR }
    end
  end
end
