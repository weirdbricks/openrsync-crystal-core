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
  # The listing `--list-only` prints, measured off stock rsync 3.5.0.
  #
  # One line per entry, in the order the list holds them (a pull prints them in
  # the order the walk found them, before any sorting), as
  #
  #     drwxrwxr-x             60 2026/12/08 21:43:53 other
  #     -rw-r--r--              3 2026/12/08 21:43:53 a.txt
  #     lrwxrwxrwx              5 2026/12/08 21:48:08 alink -> a.txt
  #     -rw-rw-r--      1,234,567 2026/12/08 21:48:08 big.bin
  #
  # which is rsync's `list_file_entry()`: the ten permission characters, one
  # space, the size right-aligned in fourteen columns, one space, the
  # modification time as `YYYY/MM/DD HH:MM:SS` and then the name. A size is the
  # entry's own — a directory's, a link's target length, zero for a fifo — and
  # a link is printed with its target, `alink -> a.txt`, only when the run
  # preserves links: measured at 27, 30 and 31, stock rsync 3.5.0 names the
  # target under `-l` and prints the name alone without it. The size is grouped
  # in threes from the right with commas, which is what `do_big_num()` prints:
  # measured, a 1,234,567-byte file is `      1,234,567`. The timestamp is always
  # the long form, whatever the file's age: measured, a 2010 stamp prints with
  # its seconds like any other.
  #
  # A missing named source under `--delete-missing-args` is the one line that
  # does not fit that shape: rsync prints `*missing` left-aligned in the same
  # fourteen columns and then the name.
  module Listing
    extend self

    # Width of the size column, in rsync's own `list_file_entry()`.
    COLUMN = 14

    # What a `--delete-missing-args` entry is labelled with.
    MISSING_LABEL = "*missing"

    # Prints every entry of *list* to *io*, skipping the copy a fold emptied:
    # a repeat the peer named twice keeps its place in the list the transfer
    # indexes into but is not a second name, and stock's own listing prints the
    # entry once (measured: `-aR dir/ dir/file` is two lines there against a
    # "Number of files: 4").
    def write(io : IO, list : FileList, links : Bool = false) : Nil
      list.entries.each do |entry|
        write(io, entry, links) unless entry.folded? || entry.pruned?
      end
    end

    # Prints one entry.
    #
    # *links* is `-l`: the reference names a symbolic link's target only when it
    # is preserving links, printing `hello.link -> f.txt`, and prints the name
    # alone otherwise — a run without `-l` still lists the link, with the link's
    # own mode and size (measured at 27, 30 and 31). An entry a *followed* link
    # describes is its target's, so it has no target of its own to name.
    def write(io : IO, entry : FileEntry, links : Bool = false) : Nil
      return if entry.folded? || entry.pruned?

      if entry.missing? || entry.mode_less?
        io.puts "#{MISSING_LABEL.ljust(COLUMN)} #{entry.name}"
        return
      end

      io.puts "#{permissions(entry.mode)} #{grouped(entry.size).rjust(COLUMN)} " \
              "#{stamp(entry)} #{name(entry, links)}"
    end

    # The name a line ends with: the entry's own, and the target a preserved
    # link adds to it.
    private def name(entry : FileEntry, links : Bool) : String
      return entry.name unless links && entry.symlink?

      target = entry.link
      return entry.name if target.nil?

      "#{entry.name} -> #{target}"
    end

    # A size in the listing's own form: its digits grouped in threes from the
    # right, which is what the reference prints for anything of a thousand
    # bytes and up (`do_big_num()`).
    def grouped(size : Int64) : String
      digits = size.abs.to_s
      return size.to_s if digits.size <= 3

      groups = [] of String
      index = digits.size
      while index > 3
        groups.unshift(digits[index - 3, 3])
        index -= 3
      end
      groups.unshift(digits[0, index])
      text = groups.join(',')
      size.negative? ? "-#{text}" : text
    end

    # The ten characters a listing prints for a mode: the kind of name and its
    # permission bits, with the set-user-id, set-group-id and sticky bits where
    # `ls -l` puts them.
    def permissions(mode : UInt32) : String
      String.build(10) do |text|
        text << kind(mode)
        owner = (mode >> 6) & 0o7
        group = (mode >> 3) & 0o7
        other = mode & 0o7
        triad(text, owner, mode & 0o4000 != 0, 's')
        triad(text, group, mode & 0o2000 != 0, 's')
        triad(text, other, mode & 0o1000 != 0, 't')
      end
    end

    # One three-character group of permission bits, with the special bit it
    # stands beside: `s`/`t` when the group's execute bit is set as well and
    # the capital when it is not.
    private def triad(text : String::Builder, bits : UInt32,
                      special : Bool, mark : Char) : Nil
      text << ((bits & 0o4) == 0 ? '-' : 'r')
      text << ((bits & 0o2) == 0 ? '-' : 'w')
      if special
        text << ((bits & 0o1) == 0 ? mark.upcase : mark)
      else
        text << ((bits & 0o1) == 0 ? '-' : 'x')
      end
    end

    # The first character of a listing line.
    private def kind(mode : UInt32) : Char
      case mode & FileEntry::FORMAT_MASK
      when FileEntry::FORMAT_DIR    then 'd'
      when FileEntry::FORMAT_LINK   then 'l'
      when FileEntry::FORMAT_CHAR   then 'c'
      when FileEntry::FORMAT_BLOCK  then 'b'
      when FileEntry::FORMAT_FIFO   then 'p'
      when FileEntry::FORMAT_SOCKET then 's'
      else                               '-'
      end
    end

    # The stamp, in the one form rsync's listing prints.
    def stamp(entry : FileEntry) : String
      Timestamps.render(entry.mtime)
    end
  end
end
