module OpenRsyncCrystalCore
  # rsync's size arguments, ported from `parse_size_arg()` in its `options.c`.
  #
  # The grammar has to be reproduced rather than approximated, because it
  # decides both what a peer's `--max-alloc=100M` means and whether the command
  # line is refused:
  #
  # * digits with an optional fraction (`1.5`), then one suffix letter from
  #   `b k m g t p` in either case;
  # * then either `b`/`B` for a decimal multiplier (1000), or `ib`/`iB` for a
  #   binary one (1024), or nothing at all, which is also binary;
  # * then an optional `+1` or `-1`, adjusting the result by one byte.
  #
  # The one option this port reads through it is `--max-alloc`, whose default
  # suffix is bytes, whose minimum is rsync's own one mebibyte, and whose zero
  # means "no limit" — which is also how rsync spells the largest value a build
  # can hold.
  module SizeArg
    extend self

    # The smallest `--max-alloc` rsync accepts, from its own call
    # (`parse_size_arg(max_alloc_arg, 'B', "max-alloc", 1024*1024, -1, True)`).
    MIN_MAX_ALLOC = 1024_i64 * 1024_i64

    # How rsync's `do_big_num(limit, 3, NULL)` spells that minimum in its own
    # refusal: three significant digits and a binary suffix.
    MIN_MAX_ALLOC_TEXT = "1.00M"

    # `--max-alloc`: the resolved ceiling in bytes, with 0 for rsync's "no
    # limit". Raises `Error` with rsync's own wording for a value it refuses,
    # which is what a caller of the command line sees.
    def parse_max_alloc(value : String) : Int64
      parse_size(value, "max-alloc", MIN_MAX_ALLOC)
    end

    # One size argument, `option` being the name rsync's diagnostic uses:
    # `--max-alloc=abc is invalid`, `--max-alloc=1 is too small (min: 1.00M or
    # 0 for unlimited)`, `--max-alloc=999999999999999999999 is too large`.
    def parse_size(value : String, option : String, min_value : Int64,
                   default_suffix : Char = 'b') : Int64
      chars = value.chars
      index = scan_number(chars, 0)
      power, index = suffix(chars, index, option, value, default_suffix)
      mult, index = multiplier(chars, index, option, value)
      resolved = scaled(number_of(chars, option, value), power, mult, option, value)
      resolved, index = adjusted(chars, index, resolved)
      refuse_junk!(chars, index, option, value)
      refuse_range!(resolved, min_value, option, value)
    end

    # Where the number at the front of the argument ends. rsync walks it with
    # `isDigit()` and then an optional fraction, which is what makes `1.5M` a
    # size rather than a name.
    private def scan_number(chars : Array(Char), from : Int32) : Int32
      index = from
      while index < chars.size && chars[index].ascii_number?
        index += 1
      end
      if index < chars.size && chars[index] == '.'
        index += 1
        while index < chars.size && chars[index].ascii_number?
          index += 1
        end
      end
      index
    end

    # The suffix letter's power of 1024 and the index after it. A `+` or `-`
    # where a suffix would go is rsync's own branch: the default suffix applies
    # (`--max-alloc` reads bytes) and the sign is left for the adjustment.
    private def suffix(chars : Array(Char), index : Int32, option : String,
                       value : String, default_suffix : Char) : {Int32, Int32}
      default_power = power_of(default_suffix) || raise ArgumentError.new(
        "unknown default suffix #{default_suffix.inspect}")
      return {default_power, index} if index >= chars.size
      return {default_power, index} if chars[index] == '+' || chars[index] == '-'

      power = power_of(chars[index]) || raise invalid(option, value)
      {power, index + 1}
    end

    # The multiplier a suffix is worth, and the index after its own spelling:
    # `b` for decimal, nothing or `ib` for binary.
    private def multiplier(chars : Array(Char), index : Int32, option : String,
                           value : String) : {Int64, Int32}
      if index < chars.size && (chars[index] == 'b' || chars[index] == 'B')
        return {1000_i64, index + 1}
      end
      return {1024_i64, index} if index >= chars.size
      return {1024_i64, index} if chars[index] == '+' || chars[index] == '-'

      if index + 1 < chars.size &&
         (chars[index] == 'i' || chars[index] == 'I') &&
         (chars[index + 1] == 'b' || chars[index + 1] == 'B')
        return {1024_i64, index + 2}
      end

      raise invalid(option, value)
    end

    # A suffix's power of 1024, or nil for a letter rsync has no suffix for.
    private def power_of(char : Char) : Int32?
      case char
      when 'b', 'B' then 0
      when 'k', 'K' then 1
      when 'm', 'M' then 2
      when 'g', 'G' then 3
      when 't', 'T' then 4
      when 'p', 'P' then 5
      end
    end

    # The number the argument starts with, as a double, which is what
    # `strtod(size_arg, NULL)` reads: an optional sign, then digits with an
    # optional fraction. rsync hands `strtod` the whole argument and lets it
    # stop where it likes, which is why `-5` is a number there rather than junk.
    private def number_of(chars : Array(Char), option : String,
                          value : String) : Float64
      stop = 0
      stop += 1 if stop < chars.size && (chars[stop] == '+' || chars[stop] == '-')
      while stop < chars.size && (chars[stop].ascii_number? || chars[stop] == '.')
        stop += 1
      end

      text = String.build { |io| chars[0, stop].each { |char| io << char } }
      text.to_f? || raise invalid(option, value)
    end

    # The number in the unit the suffix names, refused before it overflows. A
    # suffix past `t` (a tebibyte) is where a 64-bit ceiling runs out.
    private def scaled(number : Float64, power : Int32, mult : Int64,
                       option : String, value : String) : Int64
      raise too_large(option, value) if number < 0

      scale = 1_i64
      power.times do
        scale *= mult
        raise too_large(option, value) if scale <= 0
      end
      raise too_large(option, value) if number >= Int64::MAX.to_f / scale

      (number * scale).to_i64
    end

    # rsync's `+1`/`-1` adjustment, which it only honours when a size really
    # came before it (`arg != size_arg`).
    private def adjusted(chars : Array(Char), index : Int32,
                         resolved : Int64) : {Int64, Int32}
      return {resolved, index} unless index > 0 && index + 1 < chars.size
      return {resolved, index} unless chars[index] == '+' || chars[index] == '-'
      return {resolved, index} unless chars[index + 1] == '1'

      {resolved + (chars[index] == '+' ? 1 : -1), index + 2}
    end

    private def refuse_junk!(chars : Array(Char), index : Int32, option : String,
                             value : String) : Nil
      raise invalid(option, value) unless index >= chars.size
    end

    # What is left of the value once the size is read. Zero is the caller's "no
    # limit", which rsync's own minimum check lets through (`unlimited_0`).
    private def refuse_range!(resolved : Int64, min_value : Int64, option : String,
                              value : String) : Int64
      raise too_large(option, value) if resolved < 0
      raise too_small(option, value, min_value) if resolved < min_value && resolved != 0

      resolved
    end

    private def invalid(option : String, value : String) : Error
      Error.new("--#{option}=#{value} is invalid")
    end

    private def too_large(option : String, value : String) : Error
      Error.new("--#{option}=#{value} is too large")
    end

    private def too_small(option : String, value : String, min_value : Int64) : Error
      Error.new("--#{option}=#{value} is too small " \
                "(min: #{big_num(min_value)} or 0 for unlimited)")
    end

    # rsync's `do_big_num(n, 3, NULL)` for a minimum: a plain count below a
    # KiB, else three significant digits and a binary suffix (`512`, `1.00M`).
    private def big_num(value : Int64) : String
      return value.to_s if value < 1024

      scaled = value.to_f
      unit = 0
      while scaled >= 1024 && unit < 5
        scaled /= 1024
        unit += 1
      end
      digits = scaled < 10 ? 2 : (scaled < 100 ? 1 : 0)
      "%.#{digits}f%s" % {scaled, "KMGTP"[unit - 1]}
    end
  end
end
