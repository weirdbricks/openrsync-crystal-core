# Copyright (c) 2021 Claudio Jeker <claudio@openbsd.org>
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
#
# Copyright (c) 1989, 1993, 1994
#	The Regents of the University of California.  All rights reserved.
#
# This code is derived from software contributed to Berkeley by
# Guido van Rossum.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
# 3. Neither the name of the University nor the names of its contributors
#    may be used to endorse or promote products derived from this software
#    without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
# OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
# HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
# OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
# SUCH DAMAGE.

module OpenRsyncCrystalCore
  # Filename matching for filter rules, ported from `rmatch.c`: shell
  # wildcards, bracket expressions with POSIX character classes, and the
  # rsync extension `**`, which spans directory separators.
  module RMatch
    # Bracket-expression verdicts, as the C spells them.
    RANGE_MATCH   =  1
    RANGE_NOMATCH =  0
    RANGE_ERROR   = -1

    # Whether `path` matches `pattern`. With `leading_dir`, a pattern that has
    # been fully consumed also matches a path whose remainder is a single
    # separator, which is how a rule for a directory applies below itself.
    def self.matches?(pattern : String, path : String, leading_dir : Bool = false) : Bool
      matches?(pattern.to_slice, path.to_slice, leading_dir)
    end

    def self.matches?(pattern : Bytes, path : Bytes, leading_dir : Bool) : Bool
      Walker.new(pattern, path).run(leading_dir)
    end

    # The ASCII tests behind the POSIX bracket-expression classes, which is
    # what `ctype.h` resolves to in the C locale the protocol works in.
    def self.alnum?(c : UInt8) : Bool
      alpha?(c) || digit?(c)
    end

    def self.alpha?(c : UInt8) : Bool
      lower?(c) || upper?(c)
    end

    def self.blank?(c : UInt8) : Bool
      c == 0x20 || c == 0x09
    end

    def self.cntrl?(c : UInt8) : Bool
      c < 0x20 || c == 0x7f
    end

    def self.digit?(c : UInt8) : Bool
      0x30 <= c <= 0x39
    end

    def self.graph?(c : UInt8) : Bool
      0x21 <= c <= 0x7e
    end

    def self.lower?(c : UInt8) : Bool
      0x61 <= c <= 0x7a
    end

    def self.print?(c : UInt8) : Bool
      0x20 <= c <= 0x7e
    end

    def self.punct?(c : UInt8) : Bool
      graph?(c) && !alnum?(c)
    end

    def self.space?(c : UInt8) : Bool
      c == 0x20 || (0x09 <= c <= 0x0d)
    end

    def self.upper?(c : UInt8) : Bool
      0x41 <= c <= 0x5a
    end

    def self.xdigit?(c : UInt8) : Bool
      digit?(c) || (0x61 <= c <= 0x66) || (0x41 <= c <= 0x46)
    end

    # Port of the C's pointer walk. The C reads NUL past the end of a pattern
    # or a path and jumps back into its loops with `goto`; here the offsets
    # live on the walker and the jump is #retry_from_mismatch, which the
    # caller re-enters #inner with.
    private class Walker
      # The three ways openrsync's inner loops finish.
      private enum Outcome
        # The loop ran to its end.
        Done
        # The pattern matched the whole path.
        Match
        # The pattern cannot match.
        Fail
      end

      # What the C finds at the end of a pattern or a path.
      NUL   = 0_u8
      STAR  = '*'.ord.to_u8
      QUERY = '?'.ord.to_u8
      LBRK  = '['.ord.to_u8
      RBRK  = ']'.ord.to_u8
      SLASH = '/'.ord.to_u8
      BSLAS = '\\'.ord.to_u8
      BANG  = '!'.ord.to_u8
      CARET = '^'.ord.to_u8
      DASH  = '-'.ord.to_u8
      COLON = ':'.ord.to_u8

      # The filler byte that #measure_prefix throws away when it advances its
      # own copy of the pattern.
      FILLER = 0x20_u8

      CLASSES = {
        "alnum"  => ->(c : UInt8) { RMatch.alnum?(c) },
        "alpha"  => ->(c : UInt8) { RMatch.alpha?(c) },
        "blank"  => ->(c : UInt8) { RMatch.blank?(c) },
        "cntrl"  => ->(c : UInt8) { RMatch.cntrl?(c) },
        "digit"  => ->(c : UInt8) { RMatch.digit?(c) },
        "graph"  => ->(c : UInt8) { RMatch.graph?(c) },
        "lower"  => ->(c : UInt8) { RMatch.lower?(c) },
        "print"  => ->(c : UInt8) { RMatch.print?(c) },
        "punct"  => ->(c : UInt8) { RMatch.punct?(c) },
        "space"  => ->(c : UInt8) { RMatch.space?(c) },
        "upper"  => ->(c : UInt8) { RMatch.upper?(c) },
        "xdigit" => ->(c : UInt8) { RMatch.xdigit?(c) },
      }

      def initialize(@pattern : Bytes, @path : Bytes)
        @pi = 0
        @si = 0
        @segend = 0
        @segnext = 0
        @mismatch = -1
        @wild = false
        @starstar = false
      end

      def run(leading_dir : Bool) : Bool
        while at(@pattern, @pi) != NUL && at(@path, @si) != NUL
          skip_separator
          @segend = segment_end(@si)

          case pattern_loop
          when Outcome::Match then return true
          when Outcome::Fail  then return false
          end

          # A stale '**' can still match by moving to the next segment, which
          # re-enters the string loop at the C's `failed_match` label.
          loop do
            break unless trailing_mismatch?
            return false unless retry_from_mismatch && @si < @segend
            return false if inner == Outcome::Fail
          end
        end

        whole_match?(leading_dir)
      end

      private def skip_separator : Nil
        @pi += 1 if escaped_separator?(@pi)
        return unless at(@path, @si) == SLASH && at(@pattern, @pi) == SLASH
        @si += 1
        @pi += 1
      end

      # Whether a completed segment match left bytes that no pattern element
      # accounts for.
      private def trailing_mismatch? : Bool
        leftover?(@path, @si) || leftover?(@pattern, @pi)
      end

      private def leftover?(bytes : Bytes, index : Int32) : Bool
        at(bytes, index) != NUL && at(bytes, index) != SLASH
      end

      private def whole_match?(leading_dir : Bool) : Bool
        return true if at(@pattern, @pi) == NUL && at(@path, @si) == NUL
        leading_dir && at(@pattern, @pi) == NUL && at(@path, @si) == SLASH
      end

      # The `while (*pattern)` loop: collapse wildcards, then match one path
      # segment before moving to the next.
      private def pattern_loop : Outcome
        while at(@pattern, @pi) != NUL
          verdict = collapse_wildcards
          return verdict if verdict
          return Outcome::Match if @starstar && at(@pattern, @pi) == NUL

          remember_starstar
          return Outcome::Fail if inner == Outcome::Fail
          break if @si >= @segend && at(@pattern, @pi) != STAR
        end

        Outcome::Done
      end

      private def remember_starstar : Nil
        return unless @starstar
        @segnext = @segend
        @mismatch = @pi
      end

      # Collapses a run of '*' and '?'. Returns a verdict when the run already
      # decides the match, nil when the caller must keep going.
      private def collapse_wildcards : Outcome?
        @wild = false
        @starstar = false

        while wildcard?
          if at(@pattern, @pi) == STAR
            absorb_star
          elsif @starstar
            # `**?` keeps its '?': it may still have to cross segments.
            break
          elsif consume_one?
            @si += 1
          else
            return Outcome::Fail
          end
          @pi += 1
        end
      end

      private def wildcard? : Bool
        at(@pattern, @pi) == STAR || at(@pattern, @pi) == QUERY
      end

      private def consume_one? : Bool
        @si < @segend && at(@path, @si) != SLASH
      end

      private def absorb_star : Nil
        if at(@pattern, @pi + 1) == STAR
          @starstar = true
          @pi += 1
        end
        @wild = true
      end

      # The `while (string < segend)` loop.
      private def inner : Outcome
        loop do
          return Outcome::Done if @si >= @segend

          matched = matchsub(@pi, @si, @segend, @wild)
          if matched
            @pi, @si = matched
            return Outcome::Done
          end

          return Outcome::Fail unless retry_from_mismatch && @si < @segend
        end
      end

      # The `failed_match` label: retry from the last '**' in the next
      # segment. Rewinds the walk and returns whether the string loop has
      # anything left to try.
      private def retry_from_mismatch : Bool
        return false if @mismatch < 0

        @pi = @mismatch
        @wild = true
        @si = @segnext
        @si += 1 if at(@path, @si) == SLASH
        @segend = segment_end(@si)
        @segnext = @segend
        true
      end

      # Substring match inside one path segment. Returns the advanced
      # `{pattern, path}` offsets, or nil when the pattern cannot match here.
      private def matchsub(pi : Int32, si : Int32, segend : Int32,
                           wild : Bool) : Tuple(Int32, Int32)?
        measured = measure_prefix(pi, si, segend, wild)
        return unless measured

        si, wild, matchlen = measured
        start = si
        pattern_start = pi

        while literal_element?(pi)
          pi += 1 if escaped_separator?(pi)
          if at(@pattern, pi) == SLASH
            return if si < segend
            break
          end
          return if si >= segend

          input = at(@path, si)
          si += 1
          matched, pi = matchchar(pi, input)
          next if matched
          return unless wild

          # Slide the floating match one byte and try again.
          start += 1
          si = start
          pi = pattern_start
          return if si > segend - matchlen
        end

        {pi, si}
      end

      private def literal_element?(pi : Int32) : Bool
        at(@pattern, pi) != NUL && at(@pattern, pi) != STAR
      end

      private def escaped_separator?(pi : Int32) : Bool
        at(@pattern, pi) == BSLAS && at(@pattern, pi + 1) == SLASH
      end

      # Measures how many path bytes the literal prefix must consume. A single
      # '*' makes the match float: when the prefix hits a separator or the
      # pattern runs out, the match is pinned to the end of the segment
      # instead of its start.
      private def measure_prefix(pi : Int32, si : Int32, segend : Int32,
                                 wild : Bool) : Tuple(Int32, Bool, Int32)?
        scan = pi
        matchlen = 0

        while literal_element?(scan)
          if at(@pattern, scan) == SLASH || escaped_separator?(scan)
            if wild
              return if si > segend - matchlen
              si = segend - matchlen
              wild = false
            end
            break
          end
          # Skip one pattern element by matching it against a filler byte.
          _, scan = matchchar(scan, FILLER)
          matchlen += 1
        end

        return if si > segend - matchlen

        if at(@pattern, scan) == NUL && wild
          si = segend - matchlen
          wild = false
        end

        {si, wild, matchlen}
      end

      # Matches one pattern element against one path byte. Returns whether the
      # element matched and the offset of the next element.
      private def matchchar(pi : Int32, input : UInt8) : Tuple(Bool, Int32)
        c = at(@pattern, pi)
        pi += 1

        return {input != NUL && input != SLASH, pi} if c == QUERY

        if c == LBRK
          return {false, pi} if input == NUL || input == SLASH
          result, pi = rangematch(pi, input)
          matched = case result
                    when RANGE_MATCH   then true
                    when RANGE_NOMATCH then false
                    else                    c == input
                    end
          return {matched, pi}
        end

        if c == BSLAS
          c = at(@pattern, pi)
          pi += 1
          if c == NUL
            c = BSLAS
            pi -= 1
          end
        end

        {c == input, pi}
      end

      # Matches a bracket expression, `pi` pointing just past the '['. Returns
      # the verdict and the offset past the closing ']'.
      private def rangematch(pi : Int32, input : UInt8) : Tuple(Int32, Int32)
        start = pi
        # A leading '^' is unspecified by POSIX; openrsync treats it like '!'.
        negate = negated?(pi)
        pi += 1 if negate
        ok = false

        c = at(@pattern, pi)
        pi += 1
        loop do
          if c == LBRK
            result, pi = classmatch(pi, input)
            if result != RANGE_ERROR
              ok = true if result == RANGE_MATCH
              c, pi = next_element(pi)
              break if c == RBRK
              next
            end
          end

          c, pi = resolve_escape(c, pi)
          return {RANGE_ERROR, start} if c == NUL
          # A bracket expression never matches past a separator.
          return {RANGE_NOMATCH, start} if c == SLASH

          member = bracket_member(c, pi, input)
          return {RANGE_ERROR, start} unless member
          ok = true if member[0]
          c, pi = next_element(member[1])
          break if c == RBRK
        end

        {ok == negate ? RANGE_NOMATCH : RANGE_MATCH, pi}
      end

      # Steps over a backslash, yielding the byte it quotes.
      private def resolve_escape(c : UInt8, pi : Int32) : Tuple(UInt8, Int32)
        return {c, pi} unless c == BSLAS
        {at(@pattern, pi), pi + 1}
      end

      private def negated?(pi : Int32) : Bool
        at(@pattern, pi) == BANG || at(@pattern, pi) == CARET
      end

      # Reads one element of a bracket expression, which is also its
      # terminator when it is a ']'.
      private def next_element(pi : Int32) : Tuple(UInt8, Int32)
        {at(@pattern, pi), pi + 1}
      end

      # A literal or range member of a bracket expression. Returns whether it
      # matched and the offset after it, or nil when a range escape is cut
      # short, which the caller treats as literal text.
      private def bracket_member(c : UInt8, pi : Int32,
                                 input : UInt8) : Tuple(Bool, Int32)?
        second = at(@pattern, pi + 1)
        unless at(@pattern, pi) == DASH && second != NUL && second != RBRK
          return {c == input, pi}
        end

        pi += 2
        if second == BSLAS
          second = at(@pattern, pi)
          pi += 1
        end
        return if second == NUL
        {c <= input && input <= second, pi}
      end

      # Matches a `[:class:]` name, `pi` pointing just past the '['. An
      # unknown name is not a usable error: the C treats it as literal text.
      private def classmatch(pi : Int32, input : UInt8) : Tuple(Int32, Int32)
        start = pi
        return {RANGE_ERROR, start} unless at(@pattern, pi) == COLON

        colon = class_end(pi + 1)
        return {RANGE_ERROR, start} if colon < 0
        return {RANGE_ERROR, start} unless at(@pattern, colon + 1) == RBRK

        checker = CLASSES[String.new(@pattern[pi + 1, colon - pi - 1])]?
        return {RANGE_ERROR, start} unless checker
        {checker.call(input) ? RANGE_MATCH : RANGE_NOMATCH, colon + 2}
      end

      # Offset of the ':' that closes a `[:class:]` name, or -1 when there is
      # none before the end of the pattern.
      private def class_end(from : Int32) : Int32
        index = from
        while at(@pattern, index) != NUL
          return index if at(@pattern, index) == COLON
          index += 1
        end
        -1
      end

      # Offset of the next separator at or after `from`, or the end of the
      # path.
      private def segment_end(from : Int32) : Int32
        index = from
        while index < @path.size && @path[index] != SLASH
          index += 1
        end
        index
      end

      private def at(bytes : Bytes, index : Int32) : UInt8
        index >= 0 && index < bytes.size ? bytes[index] : NUL
      end
    end
  end
end
