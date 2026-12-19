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
  # Filename matching for filter rules: shell wildcards, bracket expressions
  # with POSIX character classes, and the rsync extension `**`, which spans
  # directory separators.
  #
  # The matcher began as `rmatch.c`, whose segment-by-segment walk disagrees
  # with stock rsync on `**` inside a name, on `***`, and on a bracket
  # expression it cannot read. What a rule selects is measured against stock
  # rsync 3.5.0 (spec/interop_filter_match_spec.cr), so the walk was replaced
  # by one that follows the documented meaning of each element instead:
  #
  # - `*` and `?` and a bracket expression stand for bytes other than `/`;
  #   `**` and `***` stand for any run of bytes, `/` included.
  # - a bracket expression is `[`, an optional `!` or `^`, members (a byte, a
  #   `lo-hi` range, a `[:class:]` or a backslash-quoted byte; a `]` that
  #   comes first is a member) and a closing `]`. One that never closes, or
  #   names a class that does not exist, matches nothing at all.
  # - a backslash quotes the next byte, but only when the pattern has a wildcard
  #   (`literal` turns every byte into itself, which is what a pattern with no
  #   wildcard is).
  #
  # The match is a walk over the set of pattern positions the bytes so far can
  # have reached, so its cost is the pattern's length times the path's, however
  # hostile the pattern: nothing backtracks, and `a*a*a*a*b` or `**a**a**b`
  # against a long name is as cheap as a plain one.
  module RMatch
    # Whether `path` matches `pattern`. With `leading_dir`, a pattern that has
    # been consumed also matches a path that goes on from a separator, which is
    # how a rule for a directory applies below itself; `whole` says whether the
    # whole path counts too, which a rule for a directory only lets a
    # directory have. With `floating` the pattern may begin at any directory
    # boundary of the path instead of only at its start.
    def self.matches?(pattern : String, path : String, leading_dir : Bool = false,
                      floating : Bool = false, whole : Bool = true,
                      literal : Bool = false) : Bool
      matches?(pattern.to_slice, path.to_slice, leading_dir, floating, whole, literal)
    end

    def self.matches?(pattern : Bytes, path : Bytes, leading_dir : Bool,
                      floating : Bool = false, whole : Bool = true,
                      literal : Bool = false) : Bool
      Walker.new(pattern, literal).run(path, leading_dir, floating, whole)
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

    # The set-of-positions walk. The pattern is compiled once into elements,
    # and each path byte moves every position that is alive to the positions
    # it can reach.
    private class Walker
      private enum Kind : UInt8
        # One given byte.
        Byte
        # Any one byte but `/`: `?`.
        Any
        # One byte of a set, never `/`.
        Set
        # Any run of bytes but `/`, possibly none: `*`.
        Star
        # Any run of bytes, possibly none: `**`.
        Deep
        # Nothing at all: a bracket expression that cannot be read.
        Never
      end

      private record Element, kind : Kind, byte : UInt8 = 0_u8, set : Bytes = Bytes.empty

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

      def initialize(@pattern : Bytes, literal : Bool)
        @elements = [] of Element
        @index = 0
        literal ? compile_literal : compile
      end

      # Whether the elements match `path`. `alive[k]` says that the first `k`
      # elements can have consumed the bytes read so far.
      def run(path : Bytes, leading_dir : Bool, floating : Bool, whole : Bool) : Bool
        size = @elements.size
        alive = Bytes.new(size + 1)
        reached = Bytes.new(size + 1)
        position = 0

        loop do
          # A pattern begins at the start of the path and, floating, after
          # every separator.
          alive[0] = 1_u8 if position == 0 || (floating && path[position - 1] == SLASH)
          close(alive)

          return true if alive[size] == 1 && complete?(path, position, leading_dir, whole)
          return false if position >= path.size
          return false unless step(alive, reached, path[position]) || floating

          alive, reached = reached, alive
          position += 1
        end
      end

      # Whether a pattern that has been consumed at `position` is a match.
      private def complete?(path : Bytes, position : Int32, leading_dir : Bool,
                            whole : Bool) : Bool
        return whole if position == path.size
        leading_dir && path[position] == SLASH
      end

      # A position holding a run element may also be left without consuming
      # anything, which is what lets `*` match nothing.
      private def close(alive : Bytes) : Nil
        @elements.each_with_index do |element, index|
          next unless alive[index] == 1
          alive[index + 1] = 1_u8 if element.kind.star? || element.kind.deep?
        end
      end

      # Moves every live position over one byte into `reached`. Returns false
      # when none survives.
      private def step(alive : Bytes, reached : Bytes, byte : UInt8) : Bool
        reached.fill(0_u8)
        any = false
        @elements.each_with_index do |element, index|
          next unless alive[index] == 1

          target = advance(element, index, byte)
          next if target < 0

          reached[target] = 1_u8
          any = true
        end
        any
      end

      # The position `element` leaves a walk at after `byte`, or -1.
      private def advance(element : Element, index : Int32, byte : UInt8) : Int32
        case element.kind
        in Kind::Byte  then element.byte == byte ? index + 1 : -1
        in Kind::Any   then byte != SLASH ? index + 1 : -1
        in Kind::Set   then byte != SLASH && element.set[byte] == 1 ? index + 1 : -1
        in Kind::Star  then byte != SLASH ? index : -1
        in Kind::Deep  then index
        in Kind::Never then -1
        end
      end

      # A pattern with no wildcard is compared as written, backslashes too.
      private def compile_literal : Nil
        @pattern.each { |byte| @elements << Element.new(Kind::Byte, byte) }
      end

      private def compile : Nil
        while @index < @pattern.size
          byte = @pattern[@index]
          @index += 1

          case byte
          when STAR
            run_length = 1
            while @index < @pattern.size && @pattern[@index] == STAR
              @index += 1
              run_length += 1
            end
            @elements << Element.new(run_length > 1 ? Kind::Deep : Kind::Star)
          when QUERY
            @elements << Element.new(Kind::Any)
          when LBRK
            @elements << bracket
          when BSLAS
            quoted = @index < @pattern.size ? @pattern[@index] : BSLAS
            @index += 1 if @index < @pattern.size
            @elements << Element.new(Kind::Byte, quoted)
          else
            @elements << Element.new(Kind::Byte, byte)
          end
        end
      end

      # Reads a bracket expression, `@index` just past the '['. One that
      # cannot be read ends the pattern, since nothing can match it.
      private def bracket : Element
        set = Bytes.new(256)
        # A leading '^' is unspecified by POSIX; rsync treats it like '!'.
        negate = at(@index) == BANG || at(@index) == CARET
        @index += 1 if negate
        first = true

        loop do
          return unreadable if @index >= @pattern.size

          byte = @pattern[@index]
          if byte == RBRK && !first
            @index += 1
            break
          end
          first = false

          if byte == LBRK && at(@index + 1) == COLON && (stop = class_stop)
            return unreadable unless add_class(set, stop)
          else
            add_member(set)
          end
        end

        set.map! { |member| member ^ 1_u8 } if negate
        Element.new(Kind::Set, set: set)
      end

      private def unreadable : Element
        @index = @pattern.size
        Element.new(Kind::Never)
      end

      # The offset of the `:` that closes a `[:class:]` opening at `@index`,
      # or nil when it does not close.
      private def class_stop : Int32?
        index = @index + 2
        while index + 1 < @pattern.size
          return index if @pattern[index] == COLON && @pattern[index + 1] == RBRK
          index += 1
        end
        nil
      end

      private def add_class(set : Bytes, stop : Int32) : Bool
        checker = CLASSES[String.new(@pattern[@index + 2, stop - @index - 2])]?
        return false unless checker

        256.times { |byte| set[byte] = 1_u8 if checker.call(byte.to_u8) }
        @index = stop + 2
        true
      end

      # One byte or one `low-high` range of a bracket expression.
      private def add_member(set : Bytes) : Nil
        low = member_byte
        if at(@index) == DASH && @index + 1 < @pattern.size && @pattern[@index + 1] != RBRK
          @index += 1
          high = member_byte
          # A range that runs backwards holds only its first byte, as stock does.
          high = low if high < low
          (low..high).each { |byte| set[byte] = 1_u8 }
        else
          set[low] = 1_u8
        end
      end

      # The next byte of a bracket expression, a backslash quoting the one
      # after it.
      private def member_byte : UInt8
        byte = @pattern[@index]
        @index += 1
        return byte unless byte == BSLAS && @index < @pattern.size

        quoted = @pattern[@index]
        @index += 1
        quoted
      end

      private def at(index : Int32) : UInt8
        index < @pattern.size ? @pattern[index] : 0_u8
      end
    end
  end
end
