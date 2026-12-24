module OpenRsyncCrystalCore
  # `--chmod=SPEC`: a list of permission edits applied to the mode of every
  # entry of the transfer, once, where the list is built and where it is read.
  #
  # The edit is the client's own. Stock rsync never sends the option to its
  # server (measured: the remote command line of a push and of a pull carries
  # no `--chmod`), so the sending side changes the modes it writes into the list
  # and the receiving side changes the modes it reads out of it, and nothing
  # else changes. A symbolic link keeps the mode its target gives it, and an
  # entry the sender could not describe (`missing`) is left alone.
  #
  # The grammar is read the way stock's parser reads it (measured against
  # rsync 3.5.0): a comma-separated list where each piece is
  #
  # * an optional `D` (directories only) or `F` (non-directories only);
  # * either an octal mode of at most `7777` (`0755`, `12`), which replaces every
  #   permission and special bit, or
  # * symbolic: an optional set of `u`, `g`, `o`, `a`, then one of `+`, `-`, `=`,
  #   then any of `r`, `w`, `x`, `X`, `s`, `t` or a class to copy from (`u=g`).
  #
  # A piece with no class applies to every class, and then the process's umask
  # masks the read, write and execute bits it would set, as chmod(1) does. An
  # explicit class is not masked. `X` adds execute where the entry is a
  # directory or already has an execute bit. `s` is setuid for `u` and `o` and
  # setgid for `g`, and with no class it is setuid only; `t` is the sticky bit
  # whatever the class. A `=` that copies a class clears the special bit of
  # each class it names (setuid for `u`, setgid for `g`, sticky for `o`).
  #
  # Pieces apply in order, each to the mode the one before it left.
  class ChmodSpec
    # The octal form's ceiling: every permission and special bit.
    MAX_OCTAL = 0o7777_u32

    # What one piece asks for. `only` is nil for every entry, `true` for
    # directories (`D`) and `false` for non-directories (`F`). `who` is the set
    # of classes named, as bits: `4` user, `2` group, `1` other; `explicit` says
    # whether any class was named at all.
    struct Piece
      getter only : Bool?
      getter octal : UInt32?
      getter who : UInt32
      getter? explicit : Bool
      getter op : Char
      getter perms : Array(Char)
      getter umask : UInt32

      def initialize(@only : Bool?, @octal : UInt32?, @who : UInt32,
                     @explicit : Bool, @op : Char, @perms : Array(Char),
                     @umask : UInt32)
      end

      # The mode after this piece, from the mode before it. `directory` says
      # what kind of entry it is, for `D`, `F` and `X`.
      def apply(mode : UInt32, directory : Bool, origin : UInt32) : UInt32
        return mode if @only == true && !directory
        return mode if @only == false && directory

        if value = @octal
          return (mode & ~MAX_OCTAL) | value
        end

        start = mode
        bits = read_bits(start, directory, origin)
        {6, 3, 0}.each do |shift|
          next unless member?(shift)

          value = bits
          value &= ~((@umask >> shift) & 7_u32) unless @explicit
          mode = edit_class(mode, shift, value)
        end

        edit_specials(mode)
      end

      # The class is in the named set. With no class named, every class is.
      private def member?(shift : Int32) : Bool
        return true unless @explicit

        !(@who & (1_u32 << (shift // 3))).zero?
      end

      # The read, write and execute bits the permission letters ask for, with
      # `X` reads the entry's own mode from before the whole spec (`origin`), and
      # the copy letters the mode at the start of the piece.
      private def read_bits(start : UInt32, directory : Bool, origin : UInt32) : UInt32
        bits = 0_u32
        @perms.each do |letter|
          bits |= case letter
                  when 'r' then 4_u32
                  when 'w' then 2_u32
                  when 'x' then 1_u32
                  when 'X' then (directory || !(origin & 0o111_u32).zero?) ? 1_u32 : 0_u32
                  when 'u' then (start >> 6) & 7_u32
                  when 'g' then (start >> 3) & 7_u32
                  when 'o' then start & 7_u32
                  else          0_u32
                  end
        end
        bits
      end

      private def edit_class(mode : UInt32, shift : Int32, value : UInt32) : UInt32
        field = value << shift
        case @op
        when '+' then mode | field
        when '-' then mode & ~field
        else          (mode & ~(7_u32 << shift)) | field
        end
      end

      # The special bits: a copy clears the ones its named classes own, then
      # `s` and `t` set or clear theirs. Setuid belongs to `u` and to `o` when
      # no group is named, and setgid to `g`; sticky is `t`, whatever the class.
      private def edit_specials(mode : UInt32) : UInt32
        mode = clear_owned_specials(mode) if @op == '=' && (copy? || @perms.includes?('t'))
        if @perms.includes?('s')
          mode = edit_bit(mode, 0o4000_u32) if setuid?
          mode = edit_bit(mode, 0o2000_u32) if setgid?
        end
        mode = edit_bit(mode, 0o1000_u32) if @perms.includes?('t')
        mode
      end

      private def clear_owned_specials(mode : UInt32) : UInt32
        mode &= ~0o4000_u32 if owns?(4_u32)
        mode &= ~0o2000_u32 if owns?(2_u32)
        mode &= ~0o1000_u32 if owns?(1_u32)
        mode
      end

      # The class bit is named in the explicit set.
      private def owns?(bit : UInt32) : Bool
        @explicit && !(@who & bit).zero?
      end

      private def setuid? : Bool
        !@explicit || owns?(4_u32) || !owns?(2_u32)
      end

      private def setgid? : Bool
        owns?(2_u32)
      end

      private def edit_bit(mode : UInt32, bit : UInt32) : UInt32
        case @op
        when '-' then mode & ~bit
        else          mode | bit
        end
      end

      private def copy? : Bool
        @perms.any?(&.in?('u', 'g', 'o'))
      end
    end

    getter pieces : Array(Piece)
    getter text : String

    def initialize(@text : String, @pieces : Array(Piece))
    end

    # Reads `text` as stock's parser does. `umask` is the one a symbolic piece
    # with no class is masked by. Raises `Error` with stock's words for a piece
    # it cannot read.
    def self.parse(text : String, umask : UInt32 = Permissions.current_umask) : ChmodSpec
      refuse!(text) if text.empty?
      pieces = text.split(',', remove_empty: false).map do |word|
        parse_piece(word, umask) || refuse!(text)
      end
      new(text, pieces)
    end

    # The mode after every piece, in order.
    def apply(mode : UInt32, directory : Bool) : UInt32
      @pieces.reduce(mode) { |current, piece| piece.apply(current, directory, mode) }
    end

    # The edits of `self` followed by those of `other`: stock reads each
    # `--chmod` on its own and applies them in the order they were given.
    def +(other : ChmodSpec) : ChmodSpec
      ChmodSpec.new("#{@text},#{other.text}", @pieces + other.pieces)
    end

    # The mode an entry of this kind gets on the list. A symbolic link keeps the
    # mode its target gives it, so it is left as it is.
    def tweak(mode : UInt32, directory : Bool, symlink : Bool) : UInt32
      return mode if symlink

      apply(mode, directory)
    end

    private def self.refuse!(text : String) : NoReturn
      raise Error.new("Invalid argument passed to --chmod (#{text})")
    end

    # One piece, or nil when it is not a piece of the grammar.
    private def self.parse_piece(word : String, umask : UInt32) : Piece?
      only = kind_of(word)
      rest = only.nil? ? word : word[1..]
      return if rest.empty?
      return parse_octal(rest, only, umask) if rest.each_char.all?(&.in?('0'..'7'))

      parse_symbolic(rest, only, umask)
    end

    # `D` or `F` in front selects the kind of entry; nil selects both.
    private def self.kind_of(word : String) : Bool?
      case word[0]?
      when 'D' then true
      when 'F' then false
      end
    end

    private def self.parse_octal(rest : String, only : Bool?, umask : UInt32) : Piece?
      value = rest.to_u32?(8)
      return if value.nil? || value > MAX_OCTAL

      Piece.new(only, value, 0_u32, false, '=', [] of Char, umask)
    end

    private def self.parse_symbolic(rest : String, only : Bool?, umask : UInt32) : Piece?
      who, explicit, index = read_who(rest)
      return unless index < rest.size && rest[index].in?('+', '-', '=')

      op = rest[index]
      perms = rest[(index + 1)..].chars
      return unless valid_perms?(perms)

      Piece.new(only, nil, who, explicit, op, perms, umask)
    end

    # The classes named at the front of a symbolic piece, as bits, then whether
    # any was named and where the operator starts.
    private def self.read_who(rest : String) : {UInt32, Bool, Int32}
      who = 0_u32
      explicit = false
      index = 0
      while index < rest.size && rest[index].in?('u', 'g', 'o', 'a')
        explicit = true
        who |= class_bit(rest[index])
        index += 1
      end
      {who, explicit, index}
    end

    private def self.class_bit(letter : Char) : UInt32
      case letter
      when 'u' then 4_u32
      when 'g' then 2_u32
      when 'o' then 1_u32
      else          7_u32
      end
    end

    private def self.valid_perms?(perms : Array(Char)) : Bool
      return false unless perms.all?(&.in?('r', 'w', 'x', 'X', 's', 't', 'u', 'g', 'o'))

      # A copy from a class (`u=g`) is the whole of the permission list.
      !(perms.size > 1 && perms.any?(&.in?('u', 'g', 'o')))
    end
  end
end
