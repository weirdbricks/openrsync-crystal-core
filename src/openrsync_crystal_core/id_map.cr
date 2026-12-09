require "system/user"
require "system/group"

module OpenRsyncCrystalCore
  # rsync's `--usermap` and `--groupmap` tables: the ids a receiving side is
  # told to rewrite, ported from `parse_name_map()` and `recv_add_id()` in
  # rsync's `uidlist.c`.
  #
  # The spelling is a comma-separated list of `FROM:TO` pairs, and the **first
  # match wins**. A `FROM` value is one of four shapes, which is the whole
  # grammar:
  #
  # * a numeric id — `1000:root`;
  # * an inclusive range of ids — `0-99:nobody`;
  # * a name, matched exactly — `wayne:admin`;
  # * a name pattern, matched with the filter rules' own wildcards —
  #   `*:normal`. A wildcard only ever matches a *name*, never an id, which is
  #   why an id the sender could not name is matched by `*` alone (its name is
  #   the empty string) or by an empty `FROM` (`:nobody`).
  #
  # A `TO` value is an id or a name resolved on *this* host, and it is what the
  # entry's owner becomes.
  #
  # Every rule here was measured against stock rsync 3.5.0 with `--super`, where
  # a mapping to an id this process cannot set fails the chown and a mapping to
  # its own id does not: that is what makes "the first match won" and "this
  # pattern matched" observable without being root
  # (`spec/id_map_spec.cr` and `spec/interop_id_map_spec.cr`).
  class IdMap
    # Which of the four shapes a rule's `FROM` value has.
    enum Kind
      # One numeric id.
      Single

      # An inclusive range of ids, `low` to `high`.
      Range

      # A name, compared exactly.
      Name

      # A name pattern, compared with `RMatch`.
      Wildcard
    end

    # One `FROM:TO` pair: what it matches and what the match maps to.
    record Rule,
      kind : Kind,
      low : UInt32 = 0_u32,
      high : UInt32 = 0_u32,
      pattern : String = "",
      target : UInt32 = 0_u32

    # The rules, in the order they were written, which is the order they are
    # tried in.
    getter rules : Array(Rule)

    # Whether this is a user map, which only decides how a diagnostic names it.
    getter? usernames : Bool

    # The spelling this map was written with, for a diagnostic.
    getter label : String

    # A pattern's wildcard characters, the set rsync's own parser looks for
    # before it decides a `FROM` value is a pattern rather than a name.
    WILDCARDS = "*[?"

    def initialize(@rules : Array(Rule), @usernames : Bool, @label : String)
    end

    # The map a `--usermap` or `--groupmap` value describes, or nil when it
    # names nothing at all.
    #
    # Everything the reference refuses is refused here with the same reason:
    # a pair with no colon, a pair with nothing after it, and a numeric `FROM`
    # value that is not a number or a range. A `TO` value this host cannot
    # resolve is refused too — the reference prints "Unknown --usermap name on
    # receiver" and silently drops that pair, which is a transfer that differs
    # from the one that was asked for.
    def self.parse(spec : String, usernames : Bool) : IdMap
      label = usernames ? "--usermap" : "--groupmap"
      rules = [] of Rule

      spec.split(',', remove_empty: false).each do |pair|
        from, separator, to = pair.partition(':')
        if separator.empty?
          raise Error.new("no colon in #{label}: #{pair.inspect}")
        end
        if to.empty?
          raise Error.new("no name after the colon in #{label}: #{pair.inspect}")
        end

        rules << rule(from, to, usernames, label)
      end

      IdMap.new(rules, usernames, label)
    end

    # One pair.
    private def self.rule(from : String, to : String, usernames : Bool,
                          label : String) : Rule
      target = resolve(to, usernames, label)

      # A `FROM` value that opens with a digit is a number or a range, and
      # anything else in it is refused rather than read as a name: that is what
      # keeps `10x:root` from silently matching a user called "10x".
      if from.each_char.first?.try(&.ascii_number?)
        low, high = number_range(from, label)
        return Rule.new(Kind::Range, low: low, high: high, target: target) if high != low

        return Rule.new(Kind::Single, low: low, target: target)
      end

      if from.each_char.any? { |char| WILDCARDS.includes?(char) }
        return Rule.new(Kind::Wildcard, pattern: from, target: target)
      end

      Rule.new(Kind::Name, pattern: from, target: target)
    end

    # A numeric `FROM` value: one id, or `LOW-HIGH`. The reference reads a high
    # value of zero as "no range", so `5-0` is the single id 5, and it refuses a
    # stray character, a trailing dash and a second dash.
    private def self.number_range(from : String, label : String) : {UInt32, UInt32}
      parts = from.split('-', remove_empty: false)
      if parts.size > 2
        raise Error.new("invalid number in #{label}: #{from.inspect}")
      end

      low = number(parts[0], label, from)
      return {low, low} if parts.size == 1

      high = number(parts[1], label, from)
      {low, high.zero? ? low : high}
    end

    private def self.number(value : String, label : String, from : String) : UInt32
      parsed = value.to_u64?
      if parsed.nil? || parsed > UInt32::MAX
        raise Error.new("invalid number in #{label}: #{from.inspect}")
      end

      parsed.to_u32
    end

    # A `TO` value: a numeric id as it stands, or a name this host knows. A name
    # it does not know is refused rather than dropped.
    private def self.resolve(value : String, usernames : Bool, label : String) : UInt32
      if parsed = value.to_u64?
        if parsed > UInt32::MAX
          raise Error.new("#{label} target #{value.inspect} is out of range")
        end
        return parsed.to_u32
      end

      found = if usernames
                System::User.find_by?(name: value).try(&.id)
              else
                System::Group.find_by?(name: value).try(&.id)
              end
      unless id = found
        raise Error.new("#{label} target #{value.inspect} is not known on this host")
      end

      id.to_u32
    end

    # The id `id` maps to, given the name the sender gave it (empty when it gave
    # none), or nil when no rule matches.
    def map(id : UInt32, name : String) : UInt32?
      @rules.each do |rule|
        case rule.kind
        when Kind::Wildcard
          return rule.target if wildcard_matches?(rule.pattern, name)
        when Kind::Name
          return rule.target if rule.pattern == name
        when Kind::Range
          return rule.target if rule.low <= id && id <= rule.high
        when Kind::Single
          return rule.target if rule.low == id
        end
      end

      nil
    end

    # Whether a pattern matches a name, including the empty name an id the
    # sender could not name has.
    #
    # `RMatch` is the filter rules' matcher, where the subject is a path and a
    # path is never empty, so it answers false for one; rsync's own `wildmatch`
    # answers true for `*` against the empty string, which is exactly how the
    # man page says a nameless id is matched. A pattern can only match nothing
    # when it is nothing but wildcards, so that is the one case spelled out
    # here.
    private def wildcard_matches?(pattern : String, name : String) : Bool
      return pattern.each_char.all?('*') if name.empty?

      RMatch.matches?(pattern, name)
    end
  end
end
