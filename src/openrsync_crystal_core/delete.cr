# Copyright (c) Kristaps Dzonsons <kristaps@bsd.lv>
# Copyright (c) 2019 Florian Obser <florian@openbsd.org>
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
  # What the receiving side removes under `--delete`, ported from openrsync's
  # `flist_gen_dels()` and `flist_del()` (`flist.c`).
  #
  # The sender's file list says what the sink should hold. Everything else
  # below the directories that list marks as top level is scanned out of the
  # sink and scheduled: a directory is only scheduled once nothing inside it
  # survived, so a protected entry keeps its parents alive.
  module Delete
    extend self

    # One path set for deletion: its transfer-relative name, where it lives
    # in the sink, and whether it is a directory.
    struct Candidate
      getter name : String
      getter path : String
      getter? directory : Bool

      def initialize(@name : String, @path : String, @directory : Bool)
      end
    end

    # Collects what the sink holds and the sender did not offer.
    #
    # Only a recursive transfer scans: openrsync asks for `--recursive` or
    # `--dirs`, and this port has no `--dirs` option.
    #
    # `walk_device` is the filesystem the walk stays on under `-x`, and is
    # read from the sink when it is nil; taking it as an argument lets a test
    # stand in for a mount boundary it cannot create.
    def scan(root : String, list : FileList, rules : Rules,
             options : Options, walk_device : Int64? = nil) : Array(Candidate)
      candidates = [] of Candidate
      return candidates unless options.recursive

      wanted = Set(String).new
      list.entries.each { |entry| wanted << normalise(entry.name) }

      tops = list.entries.select { |entry| entry.directory? && entry.top_level? }
        .map(&.name)
      return candidates if tops.empty?

      # A "." top directory already covers everything below it, and walking
      # the others as well would scan those trees twice; openrsync skips them
      # for the same reason.
      tops = ["."] if tops.includes?(".")

      # openrsync walks with FTS_XDEV: another filesystem is not ours to
      # clean out, so a directory mounted below the sink is left whole.
      device = walk_device
      device = FileIdentity.of(root).first if device.nil? && options.one_file_system > 0

      tops.each do |top|
        path = top == "." ? root : File.join(root, top)
        next unless File.directory?(path)

        scan_directory(candidates, path, top == "." ? "" : top,
          wanted, rules, options, perishing: false, device: device)
      end

      candidates
    end

    # Walks one directory of the sink, appending what should go, and reports
    # whether anything in it survived: a directory still holding something is
    # never scheduled.
    private def scan_directory(candidates : Array(Candidate), path : String,
                               prefix : String, wanted : Set(String), rules : Rules,
                               options : Options, perishing : Bool,
                               device : Int64?) : Bool
      survivors = false

      Dir.children(path).each do |child|
        name = prefix.empty? ? child : "#{prefix}/#{child}"
        child_path = File.join(path, child)
        info = File.info(child_path, follow_symlinks: false)
        directory = info.directory?

        if wanted.includes?(name)
          survivors = true
          # A directory the sender offered still has to be searched: what it
          # holds may be gone from the sender.
          if directory
            scan_directory(candidates, child_path, name, wanted, rules, options,
              perishing, device)
          end
          next
        end

        # A rule that hides a path also keeps it from being deleted, unless
        # --delete-excluded says the excluded files go too. A directory the
        # rules hide is not walked into.
        if !options.del_excl && rules.match(name, directory, Side::Receiver, perishing) == -1
          survivors = true
          next
        end

        unless directory
          candidates << Candidate.new(name, child_path, false)
          next
        end

        # A directory on another filesystem is left alone under `-x`: what it
        # holds belongs to a tree this transfer does not own.
        if device && FileIdentity.of(child_path).first != device
          survivors = true
          next
        end

        if scan_directory(candidates, child_path, name, wanted, rules, options,
             perishing: true, device: device)
          survivors = true
        else
          candidates << Candidate.new(name, child_path, true)
        end
      end

      survivors
    end

    # Deletes the candidates. They are collected children first, so a
    # directory is emptied before it is removed itself.
    #
    # `--max-delete` caps the run: zero means no cap, a positive number is the
    # cap, and a negative one deletes nothing, as in `flist_del()`. A dry run
    # removes nothing at all.
    #
    # `report` is where `-i` marks a name it removed with a star, ported from
    # `flist_gen_dels()`; nil reports nothing.
    def apply(candidates : Array(Candidate), options : Options,
              report : IO? = nil) : Nil
      limit = options.max_delete
      return if limit < 0
      return unless options.dry_run.disabled?

      count = 0
      candidates.each do |candidate|
        break if limit > 0 && count.to_i64 >= limit
        next unless remove(candidate)

        count += 1
        report_deletion(report, candidate)
      end
    end

    # The `-i` line for a removed name, with the trailing slash a directory
    # carries.
    private def report_deletion(report : IO?, candidate : Candidate) : Nil
      return unless report

      suffix = candidate.directory? ? "/" : ""
      report.puts "*deleting #{candidate.name}#{suffix}"
    end

    # Removes one candidate and reports whether it really went away.
    private def remove(candidate : Candidate) : Bool
      if candidate.directory?
        # A protected entry inside kept the directory alive, which is not an
        # error: openrsync warns "not empty, cannot delete" and moves on.
        return false unless Dir.empty?(candidate.path)

        Dir.delete(candidate.path)
      else
        File.delete(candidate.path)
      end
      true
    rescue File::NotFoundError
      false
    end

    # The name a scan compares against, without the leading "./" a list may
    # carry.
    private def normalise(name : String) : String
      stripped = name
      while stripped.starts_with?("./")
        stripped = stripped.byte_slice(2)
      end
      stripped
    end
  end
end
