# Copyright (c) 2019 Kristaps Dzonsons <kristaps@bsd.lv>
# Copyright (c) 2024, Klara, Inc.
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
  # The change string `rsync -i` puts before a name, ported from the `'i'`
  # branch of `log_format_type()` in openrsync `log.c`.
  #
  # Eleven slots, read as `YXcstpoguax`:
  #
  # * `Y` what happened to the item: `>` received, `c` changed locally, `h` a
  #   hard link, or `.` for nothing but attributes. `<` marks an item sent
  #   rather than received: a push's sender prints the peer's flags that way.
  # * `X` the file type: `f`, `d`, `L`, `D` or `S`.
  # * then one letter per attribute that moved: checksum, size, time, perms,
  #   owner, group, access time, access control lists and extended attributes.
  #   The access-time slot is rsync's `u`, which `--atimes` fills.
  #
  # A brand new item fills every attribute slot with `+`, and an item whose
  # attributes are all unchanged leaves those slots blank, so the line stays
  # readable.
  #
  # Deliberate divergence: openrsync's downloader hardcodes
  # `IT_TRANSFER | IT_MISSING_DATA` for every item it transfers ("this tool
  # currently doesn't support itemisation"), so its `-i` prints `>f?????????`
  # for all of them. This port fills the flags in from what it actually
  # compared, which is what stock rsync does.
  struct Itemized
    # Slots after the first two, the ones that report a changed attribute.
    SLOTS = 9

    # The item was created on this side.
    getter? new_file : Bool

    # The item changed without its data moving, as making a directory does.
    getter? local_change : Bool

    # The item is a hard link to another name.
    getter? hard_link : Bool

    # The item's data came from (or went to) the peer.
    getter? transfer : Bool

    # The whole-file checksum differs.
    getter? checksum : Bool

    # The length differs.
    getter? size : Bool

    # The modification time differs.
    getter? time : Bool

    # The permission bits differ.
    getter? perms : Bool

    # The owning user differs.
    getter? owner : Bool

    # The owning group differs.
    getter? group : Bool

    # The access time differs.
    getter? atime : Bool

    # The access control list differs.
    getter? acl : Bool

    # The extended attribute set differs.
    getter? xattr : Bool

    # Whether the transfer keeps modification times; when it does not, a time
    # that moved is reported as `T` rather than `t`.
    getter? preserving_times : Bool

    # The item's data goes out from this side (`<`), as a sender's line says;
    # a receiver's is `>`.
    getter? sent : Bool
    # The peer named no change flags for the item (below protocol 29), so every
    # attribute slot is `?`, as stock prints it.
    getter? unknown : Bool

    def initialize(@new_file : Bool = false, @local_change : Bool = false,
                   @hard_link : Bool = false, @transfer : Bool = false,
                   @checksum : Bool = false, @size : Bool = false,
                   @time : Bool = false, @perms : Bool = false,
                   @owner : Bool = false, @group : Bool = false,
                   @atime : Bool = false,
                   @acl : Bool = false, @xattr : Bool = false,
                   @preserving_times : Bool = true,
                   @sent : Bool = false, @unknown : Bool = false)
    end

    # What a peer's change flags say of a name, read back from #wire_flags. A
    # hard link's flags carry the local-change bit too, so the caller says which
    # it is from what it knows of the name. `sent` is whether this side is the
    # one sending the data.
    def self.from_wire(bits : UInt16, *, hard_link : Bool, sent : Bool,
                       preserving_times : Bool) : Itemized
      new(new_file: (bits & 0x2000_u16) != 0,
        local_change: (bits & 0x4000_u16) != 0 && !hard_link,
        hard_link: hard_link,
        transfer: (bits & 0x8000_u16) != 0,
        checksum: (bits & 0x0002_u16) != 0,
        size: (bits & 0x0004_u16) != 0,
        time: (bits & 0x0008_u16) != 0,
        perms: (bits & 0x0010_u16) != 0,
        owner: (bits & 0x0020_u16) != 0,
        group: (bits & 0x0040_u16) != 0,
        atime: (bits & 0x0001_u16) != 0,
        acl: (bits & 0x0080_u16) != 0,
        xattr: (bits & 0x0100_u16) != 0,
        preserving_times: preserving_times,
        sent: sent)
    end

    # The change flags a generator puts after an index so its sender can print
    # the same line (the `ITEM_*` bits, measured against stock rsync 3.5.0): the
    # attribute that moved sets its own bit, a new name `IS_NEW`, a name made
    # locally `LOCAL_CHANGE`, one whose data travels `TRANSFER`. A hard link
    # is a local change that names its leader after the flags, which the caller
    # adds (`XNAME_FOLLOWS`).
    def wire_flags : UInt16
      bits = {
        {@atime, 0x0001_u16}, {@checksum, 0x0002_u16}, {@size, 0x0004_u16},
        {@time, 0x0008_u16}, {@perms, 0x0010_u16}, {@owner, 0x0020_u16},
        {@group, 0x0040_u16}, {@acl, 0x0080_u16}, {@xattr, 0x0100_u16},
        {@new_file, 0x2000_u16}, {@local_change || @hard_link, 0x4000_u16},
        {@transfer, 0x8000_u16},
      }
      bits.sum(0_u16) { |(enabled, bit)| enabled ? bit : 0_u16 }
    end

    # The eleven characters, for an item of `mode`.
    def render(mode : UInt32) : String
      chars = Array(Char).new(2 + SLOTS, '.')
      chars[0] = action
      chars[1] = type(mode)

      if @new_file
        (2...(2 + SLOTS)).each { |index| chars[index] = '+' }
      elsif @unknown
        (2...(2 + SLOTS)).each { |index| chars[index] = '?' }
      else
        chars[2] = mark(@checksum, 'c')
        chars[3] = mark(@size, 's')
        chars[4] = time_mark(mode)
        chars[5] = mark(@perms, 'p')
        chars[6] = mark(@owner, 'o')
        chars[7] = mark(@group, 'g')
        chars[8] = mark(@atime, 'u')
        chars[9] = mark(@acl, 'a')
        chars[10] = mark(@xattr, 'x')
        blank_if_unchanged(chars)
      end

      String.build { |io| chars.each { |char| io << char } }
    end

    # Whether any attribute slot says a change, which is what a hard link that
    # the sink already holds can still say about its own name.
    def attributes_changed? : Bool
      checksum? || size? || time? || perms? || owner? || group? || atime? ||
        acl? || xattr?
    end

    # Whether a line of this name is written when its format leaves out `%i`
    # (`--out-format=%n`, `--log-file-format=%n`). Measured with stock 3.5.0: a
    # directory is named when any of its attributes moved, while any other name
    # is named only when its data, its link or its hard link changed, so one
    # whose permissions or time alone moved is not.
    def named_without_itemize?(mode : UInt32) : Bool
      return changed?(mode) if mode & FileEntry::FORMAT_MASK == FileEntry::FORMAT_DIR

      @new_file || action != '.'
    end

    # Whether the string says anything beyond "nothing happened": the line is
    # not worth printing otherwise. The type slot is not a change, so it does
    # not count.
    def changed?(mode : UInt32) : Bool
      text = render(mode)
      (0...(2 + SLOTS)).any? do |index|
        next false if index == 1

        char = text[index]
        char != '.' && char != ' '
      end
    end

    private def action : Char
      return 'h' if @hard_link
      return 'c' if @local_change
      return '.' unless @transfer

      @sent ? '<' : '>'
    end

    private def type(mode : UInt32) : Char
      format = mode & FileEntry::FORMAT_MASK
      case format
      when FileEntry::FORMAT_DIR    then 'd'
      when FileEntry::FORMAT_LINK   then 'L'
      when FileEntry::FORMAT_BLOCK  then 'D'
      when FileEntry::FORMAT_CHAR   then 'D'
      when FileEntry::FORMAT_SOCKET then 'S'
      when FileEntry::FORMAT_FIFO   then 'S'
      else                               'f'
      end
    end

    private def mark(set : Bool, letter : Char) : Char
      set ? letter : '.'
    end

    private def time_mark(mode : UInt32) : Char
      return '.' unless @time
      return 'T' unless @preserving_times

      't'
    end

    # An item that did not move and whose attributes did not move either
    # leaves those slots blank, which is what the C does for a `.` action.
    private def blank_if_unchanged(chars : Array(Char)) : Nil
      return unless chars[0] == '.' || chars[0] == 'h' || (chars[0] == 'c' && chars[1] == 'f')

      (2...(2 + SLOTS)).each do |index|
        return unless chars[index] == '.'
      end

      (2...(2 + SLOTS)).each { |index| chars[index] = ' ' }
    end
  end
end
