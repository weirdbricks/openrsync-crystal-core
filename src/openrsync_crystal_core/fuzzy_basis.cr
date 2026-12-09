module OpenRsyncCrystalCore
  # The fuzzy delta basis a receiving side falls back on when the destination
  # holds no copy of an arriving file: `--fuzzy`, rsync's `-y`.
  #
  # openrsync has nothing of the kind — its command-line parser refuses the
  # option and its receiver only ever looks at the destination's own copy — so
  # nothing here is ported. Every rule below was measured from stock rsync
  # 3.5.0 through its own `--debug=FUZZY2` output, which prints the score of
  # every candidate and the name it settled on, on the trees
  # `spec/interop_mkpath_fuzzy_spec.cr` builds:
  #
  # * the scan looks where the arriving file is going: its own directory, and —
  #   with the option given twice — each `--compare-dest`, `--copy-dest` or
  #   `--link-dest` directory at the same relative path. One `-y` never leaves
  #   the destination's own directory, and a repeated option with no basis
  #   directory named searches the same one directory again;
  # * before any name is compared, a candidate of exactly the arriving file's
  #   size and modification time wins outright, whatever it is called;
  # * otherwise the candidate whose *name* is closest to the arriving one wins,
  #   by the weighted edit distance below, with the two names' filename
  #   suffixes (`.txt`) weighted ten times;
  # * a name more than twenty-five edits away is no basis at all, and neither
  #   is one whose length alone puts it that far from the best candidate found
  #   so far. That ceiling is what keeps a scan of a directory with many names
  #   cheap, and it is why the same candidate scores differently depending on
  #   what the scan saw before it;
  # * a directory, a symbolic link, an empty file and anything that is not a
  #   regular file are never candidates. The link rule is the one this port
  #   takes further than the reference: rsync's scan reads a link's own entry
  #   and its regular-file test rejects it, while this side also refuses a
  #   candidate that resolves anywhere but inside the directory it appears to
  #   be in — the same rule `BasisDirs` applies to a copy in a caller's
  #   directory, and what keeps a planted link from describing a file outside
  #   the transfer to the sender.
  #
  # A fuzzy basis is only ever *read*. It is the file a delta is described
  # against, never a copy that settles a transfer, so nothing here writes to a
  # candidate: the arriving file is still built at the destination's own name,
  # through the usual temporary file and rename. What the candidate buys is the
  # delta — the receiving side offers its block checksums where it would
  # otherwise offer none, and the sender matches against them.
  class FuzzyBasis
    # The fixed-point unit the scores are measured in. One edit costs a unit
    # plus the byte values it moves, so a name that shares a run of letters
    # with the one wanted beats a name that is merely as long. rsync prints a
    # score as `<units>.<sixteenths of a unit>`, which is how the numbers the
    # specs pin were captured.
    UNIT = 1_i64 << 16

    # The furthest a name may be from the one wanted and still be a basis:
    # twenty-five whole edits, rsync's own ceiling on the search.
    FAR = 25_i64 * UNIT

    # What a candidate scores when the ranking gives up on it. It is the marker
    # rsync returns, which is above every real distance so the candidate can
    # never be chosen, and above `FAR` so it never lowers the ceiling either.
    GIVEN_UP = 0xFFFF_i64 * UNIT + 1

    # One name of a scanned directory, as the size check and the ranking need
    # it: what it is called, where it is, how big it is, when it was stamped,
    # and the directory it was found in once that is resolved — which is what
    # the last check before a read compares against.
    private record Candidate, name : String, path : String, root : String,
      size : Int64, mtime : UInt32

    # The directories a repeated `--fuzzy` adds to the search, already resolved
    # by `BasisDirs`, in the order the caller gave them.
    getter extras : Array(String)

    # The directory the cached scan belongs to, and what that scan found. rsync
    # keeps one directory list per searched directory and rebuilds them
    # whenever the arriving file's own directory changes, which is the same
    # bound: a transfer walks its directories, so one scan is reused for every
    # name in a directory and no more than one directory is held at a time.
    @scanned : String?
    @scanned_lists : Array(Array(Candidate))

    # The fuzzy scan a receiving run is to make, or nil when it asked for none.
    #
    # `basis` is the caller's alternate basis directories, which only a
    # repeated option searches; `protocol` is what the session settled on,
    # because rsync refuses the option outright below 29 — the block checksums
    # of a basis need the change-flag word protocol 29 put in a request, and a
    # 27 peer would read them as part of the prologue.
    def self.for(options : Options, basis : BasisDirs?, protocol : Int32) : FuzzyBasis?
      count = options.fuzzy
      return if count < 1

      if protocol < 29
        raise Error.new("--fuzzy needs protocol 29 or higher, and this run " \
                        "speaks #{protocol}")
      end

      new(count > 1 && basis ? basis.dirs : [] of String)
    end

    def initialize(@extras : Array(String))
      @scanned = nil
      @scanned_lists = [] of Array(Candidate)
    end

    # The copy this side may offer its sender as the basis of one arriving
    # file, or nil when nothing near enough is there. `path` is where the file
    # is going, which is what picks the directory scanned; the entry's own name
    # is what a candidate's name is measured against.
    def find(entry : FileEntry, path : String) : String?
      directory = File.dirname(path)
      lists = scan(directory, File.dirname(entry.name))

      # The fast path of the reference: a file of exactly the arriving file's
      # size and stamp is a basis whatever it is called, because a delta
      # against it costs nothing to describe.
      lists.each do |candidates|
        candidates.each do |candidate|
          next unless candidate.size == entry.size
          next unless candidate.mtime == entry.mtime

          return candidate.path if usable?(candidate)
        end
      end

      nearest(lists, entry.name)
    end

    # The candidate whose name is closest to `name`, or nil when every one of
    # them is further away than the ceiling allows.
    private def nearest(lists : Array(Array(Candidate)), name : String) : String?
      wanted_suffix = FuzzyBasis.suffix(name)
      # rsync's own order is what decides a tie: the later name of two equally
      # distant ones wins, because the search takes a candidate that is no
      # worse than the best so far. The names of a directory are compared in
      # byte order, so the order the scan reports them in is the order the
      # reference compares them in.
      lowest = FAR
      best : Candidate? = nil
      lists.each do |candidates|
        candidates.each do |candidate|
          distance = FuzzyBasis.distance(candidate.name, name, lowest)
          # The suffix is what the two names say about the files' contents, so
          # it is weighted ten times — unless the candidate was already given
          # up on, which is what the marker check stands for.
          if distance < GIVEN_UP
            distance += FuzzyBasis.distance(FuzzyBasis.suffix(candidate.name),
              wanted_suffix, GIVEN_UP) * 10
          end
          next unless distance <= lowest

          lowest = distance
          best = candidate
        end
      end

      return unless found = best
      # The scan is a snapshot, so the winner is held to the same rule it was
      # found under: a name that is now a link, no longer a file, or that
      # resolves outside the directory it appears to be in is no basis to
      # describe to the peer, whatever its score was.
      return unless usable?(found)

      found.path
    end

    # Whether a candidate may still be read as the copy it was scanned as.
    private def usable?(candidate : Candidate) : Bool
      info = File.info?(candidate.path, follow_symlinks: false)
      return false if info.nil? || !info.file? || info.size.zero?

      resolves_inside?(candidate.path, candidate.root)
    end

    # The names of every directory searched for one arriving file, in the order
    # they are searched, each in byte order.
    private def scan(directory : String, relative : String) : Array(Array(Candidate))
      # The arriving file's own directory is what the whole scan hangs off: the
      # basis directories are joined to the entry's relative directory, so one
      # key covers both and the cache is rebuilt exactly when the reference
      # rebuilds its own lists.
      cached = @scanned
      return @scanned_lists if cached == directory

      roots = [directory]
      @extras.each do |extra|
        roots << (relative == "." ? extra : File.join(extra, relative))
      end

      @scanned = directory
      @scanned_lists = roots.map { |root| candidates(root) }
    end

    # The names one directory holds that a scan may use, or nothing when it
    # holds none or cannot be read: a directory that is not there is the
    # ordinary case for a transfer that is making it.
    private def candidates(root : String) : Array(Candidate)
      resolved = File.realpath(root)
      found = [] of Candidate
      Dir.children(root).sort!.each do |name|
        path = File.join(root, name)
        info = File.info?(path, follow_symlinks: false)
        # A regular file only: a directory a scan meets is not a copy of
        # anything, a link's contents belong to wherever it points, and an
        # empty file describes no block at all.
        next if info.nil? || !info.file? || info.size.zero?
        # And a name that resolves outside the directory it appears to be in is
        # not a copy this side may describe to its peer at all, which is the
        # check `BasisDirs` makes for the caller's directories.
        next unless resolves_inside?(path, resolved)

        found << Candidate.new(name: name, path: path, root: resolved,
          size: info.size, mtime: mtime_of(info))
      end
      found
    rescue File::Error
      [] of Candidate
    end

    # A file's stamp in the seconds the file list carries, so a candidate is
    # compared with an entry the way the quick check compares them.
    private def mtime_of(info : File::Info) : UInt32
      (info.modification_time.to_unix & 0xffff_ffff_i64).to_u32
    end

    # Whether `path` really lies in `dir` once both are resolved. `dir` is
    # already a real path, so the comparison is one prefix test, and a path
    # that cannot be resolved at all is no candidate.
    private def resolves_inside?(path : String, dir : String) : Bool
      resolved = File.realpath(path)
      return resolved.starts_with?("/") if dir == "/"

      resolved == dir || resolved.starts_with?("#{dir}/")
    rescue File::Error
      false
    end

    # rsync's weighted edit distance between two names, in `UNIT`s: a
    # substitution costs a unit plus the distance between the two bytes, and an
    # insertion or a deletion a unit plus the byte's own value, so `payload2.bin`
    # scores better against `payload.bin` than `payloadx.bin` does.
    #
    # `limit` is the caller's ceiling. A pair whose lengths alone are further
    # apart than that cannot score under it, which is the shortcut that makes a
    # scan of a directory with many names cheap; a pair that is given up on
    # comes back as `GIVEN_UP`.
    def self.distance(one : String, other : String, limit : Int64 = FAR) : Int64
      first = one.to_slice
      second = other.to_slice
      return GIVEN_UP if (first.size - second.size).abs.to_i64 * UNIT > limit

      # Nothing left to align: every byte of the longer name is an edit at its
      # own value, which is rsync's answer for a name with no suffix at all.
      if first.empty? || second.empty?
        whole = first.empty? ? second : first
        total = 0_i64
        whole.each { |byte| total += byte.to_i64 }
        return whole.size.to_i64 * UNIT + total
      end

      # One row of the matrix, which is all a name's length needs: a name is
      # bounded by `FileList::MAX_PATH`, so the row is bounded too. Every count
      # is widened before it is multiplied, because a Crystal `Int32 * Int64`
      # stays an `Int32`.
      row = Array(Int64).new(second.size, 0_i64)
      second.each_with_index { |_, index| row[index] = (index + 1).to_i64 * UNIT }
      first.each_with_index do |left_byte, row_index|
        diagonal = row_index.to_i64 * UNIT
        above = (row_index + 1).to_i64 * UNIT
        second.each_with_index do |top_byte, column|
          left = row[column]
          difference = left_byte.to_i64 - top_byte.to_i64
          substitute = diagonal + (difference.zero? ? 0_i64 : UNIT + difference.abs)
          insert = left + UNIT + left_byte
          delete = above + UNIT + top_byte
          above = substitute < insert ? substitute : insert
          above = delete if delete < above
          row[column] = above
          diagonal = left
        end
      end
      row[second.size - 1]
    end

    # The most significant suffix of a name, which is the part of it the
    # ranking weights ten times: `.txt` says more about what two files hold
    # than the letters in front of it do.
    #
    # A backup marker is looked past, so `report.txt.old` and `report.txt.bak`
    # both have the suffix `.txt`; so is the `~`-numbered form rsync's own
    # `--suffix` writes. A leading dot is part of the name rather than a
    # suffix, and a suffix that is all digits is a version number, which is
    # only worth having when nothing better turns up.
    #
    # What comes back is the *piece* the search settled on rather than
    # everything from that dot onwards, which is the reference's own reading of
    # the same name: `payload.bin.bak` skips `.bak`, settles on the dot before
    # `bin`, and is compared as `.bin`. Measured — stock rsync 3.5.0 scores that
    # name against `payload.bin` at 4.00348, the score of the two whole names
    # and nothing more.
    def self.suffix(name : String) : String
      start = 0
      while start < name.size && name[start] == '.'
        start += 1
      end

      body = name[start..]
      tilde = body.size > 1 && body.ends_with?('~')
      body = body[0...-1] if tilde

      suffix = ""
      length = body.size
      while length > 1
        dot = length - 1
        while dot > 0 && body[dot] != '.'
          dot -= 1
        end
        break if dot.zero?

        piece = length - dot
        length = dot
        found = body[dot, piece]
        next if marker_suffix?(found, tilde)

        suffix = found
        break if piece == 1
        # A version number may not be the suffix that matters, so the search
        # carries on; what it found stays the answer if nothing else turns up.
        next if body[(dot + 1), piece - 1].each_char.all?(&.ascii_number?)

        return suffix
      end
      suffix
    end

    # Whether a dot-piece is a backup marker rather than a suffix of its own:
    # the three names rsync's own `--suffix` writes, and the `~`-numbered form
    # it writes when the name is taken.
    private def self.marker_suffix?(piece : String, tilde : Bool) : Bool
      return true if piece == ".bak" || piece == ".old" || piece == ".orig"
      return false unless tilde && piece.size > 2 && piece[1] == '~'

      piece[2].ascii_number?
    end
  end
end
