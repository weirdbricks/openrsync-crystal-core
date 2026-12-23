module OpenRsyncCrystalCore
  # What a pulling client asked the peer's sender for, held as the question
  # "may this name be in the file list": the check stock rsync makes of every
  # name a remote sender offers ("rejecting unrequested file-list name" and
  # "rejecting excluded file-list name"), and the one whose absence let a
  # hostile server add `.bashrc` to a pull of `wanted.txt` (the class of
  # CVE-2022-29154).
  #
  # Two questions are asked of every entry, before anything is created, listed,
  # deleted or requested for it:
  #
  # 1. **Does an argument account for the name?** The sender turns each argument
  #    into top-level names, and nothing else may appear at the top of the list.
  #    Measured against stock rsync 3.5.0 (see AGENTS.md, "The names a pull may
  #    receive"):
  #    * without `--relative` an argument sends its last component — `a/b/c` is
  #      `c`, with `c`'s whole subtree under `-r` — and an argument that names a
  #      directory's *contents* (`dir/`, `dir/.`, `.`, `..`, empty) sends the
  #      directory's children as top-level names, plus `.`;
  #    * with `--relative` the whole path counts after the first `/./`, its
  #      parents are sent as directories only, and `./x` (or a repeated `/./`
  #      that leaves `./` behind, as in `a/././b`) adds `.`;
  #    * a directory is walked below its own name under `-r`, and one level
  #      deep under `-d` when its contents were asked for; with neither option
  #      a directory argument is skipped, and so is everything below it;
  #    * `--files-from` names this side holds are the arguments, relative to
  #      the source directory, and imply `-d`; a list that lives on the far
  #      host cannot be known, so this question is not asked for it;
  #    * a name written with wildcards (`*`, `?`, `[`) or a backslash is also
  #      expanded by the remote rsync under `--secluded-args`, so it accounts
  #      for every name its pattern matches, and for itself.
  # 2. **Would this side's own filter rules have kept the sender from sending
  #    it?** Only the rules a sender acts on count (`Rules#sender_excludes?`),
  #    for the name and for the directories it sits in below the argument. An
  #    implied parent is asked about too, as a directory: the sender writes it
  #    whatever the rules say, and stock's receiver refuses it when they exclude
  #    it (measured at protocols 27 to 31). A typeless entry
  #    (`--delete-missing-args`) is asked about as a name, the same as any
  #    other: stock refuses `-`, `-s` and `H` rules for it, and not `-r`, `P`
  #    or `R` (measured at 27 to 31). The one exception is a typeless entry in
  #    an incremental segment below the first chunk, which stock's client does
  #    not ask about (measured at 30 and 31 with `-r`, from stock's sender).
  #    Its own parents are entries of the list and are asked about as such.
  #    None of this is asked when the rules hold a per-directory merge, `-C`
  #    included: stock's client skips the question then (`Rules#sender_excludes_any?`).
  #
  # Every figure is worked out once, from the arguments, when the object is
  # built: a name is then looked up rather than matched, and a run of names
  # under one argument or in one directory costs a comparison each.
  class RequestedNames
    # What #argument_start answers for a name no argument accounts for, and for
    # an implied parent, which is held to the filter rules as a directory.
    REFUSED = -1
    IMPLIED = Int32::MAX

    # One component of an argument: text that may be a pattern. A pattern still
    # matches itself, because a name with a wildcard character in it is a name
    # too (and a missing argument is sent under its own spelling).
    private struct Part
      getter text : String

      def initialize(@text : String, literal : Bool = false)
        @wild = !literal && @text.each_byte.any? do |byte|
          byte == '*'.ord || byte == '?'.ord || byte == '['.ord || byte == '\\'.ord
        end
      end

      def matches?(component : Bytes) : Bool
        text = @text.to_slice
        return true if component.size == text.size &&
                       component.to_unsafe.memcmp(text.to_unsafe, text.size) == 0

        # A name is never empty, so a pattern that could match nothing at all
        # (`*`) does not make an empty one acceptable.
        @wild && !component.empty? && RMatch.matches?(text, component, false)
      end

      def wild? : Bool
        @wild
      end
    end

    # A relative-mode argument without wildcards: how deep it is, and whether
    # its contents were asked for too.
    private record Exact, depth : Int32, contents : Bool

    # A relative-mode argument with wildcards in it.
    private record WildArg, parts : Array(Part), contents : Bool

    @enabled : Bool
    @check_arguments : Bool
    @relative : Bool
    @recursive : Bool
    @walks : Bool
    @filtering : Bool

    # Whether some argument asks for the contents of a directory at the
    # transfer root, which lets any top-level name through (as far as the walk
    # goes), and whether the root `.` itself may appear.
    @allow_all = false
    @dot_ok = false
    # `--relative` with a `~`: the path the remote expands it to is not known
    # to this side, so nothing about those names can be.
    @any = false

    # The last component of every plain argument, and the ones with wildcards.
    @tops = Set(String).new
    @top_patterns = [] of Part

    # How many top-level names a bare `~` or `~user` argument stands for (one
    # each), and the ones already claimed. Claimed from whichever fiber reads
    # the list, so under a lock.
    @tilde_slots = 0
    @tilde_names = [] of String
    @tilde_lock = Mutex.new

    # The relative-mode arguments: by their whole path, the parents of those
    # (accepted as directories only), and the ones with wildcards.
    @exact = Hash(String, Exact).new
    @implied = Set(String).new
    @wild_args = [] of WildArg

    # The top-level name last found among the arguments, and the argument
    # last found above a name: a sorted list runs under one of each for a long
    # time, and these turn that into a prefix comparison.
    @last_top : String?
    @last_below : Tuple(String, Exact)?

    # The directory last found clear of every rule, and where the check of its
    # ancestors began.
    @clean_parent : Tuple(String, Int32)?

    # *sources* are the arguments as the caller gave them to the transport, the
    # path part only; nil asks for no check at all (see `Receiver#initialize`).
    # *names* is the `--files-from` list this side holds, if it does.
    def initialize(sources : Array(String)?, options : Options, @rules : Rules,
                   names : Array(FilesFrom::Name)? = nil)
      @enabled = !sources.nil?
      @relative = options.relative
      @recursive = options.recursive
      @walks = options.recursive || options.dirs || options.files_from || options.list_only
      @check_arguments = !(options.files_from && names.nil?)
      @filtering = @enabled && rules.sender_excludes_any?
      @last_top = nil
      @last_below = nil
      @clean_parent = nil
      return unless sources && @check_arguments

      if names
        names.each { |name| add_listed(name) }
      else
        sources.each { |source| add_source(source) }
      end
    end

    # Whether any check runs at all.
    def enabled? : Bool
      @enabled
    end

    # Refuses an entry that no argument accounts for, or that the filter rules
    # would have excluded, with a `RefusedName` (a `ProtocolError`) that names it.
    # *segment* is whether the entry arrived in an incremental segment below the
    # first chunk (see `FileChunks#read_one`), which is where stock's client
    # does not ask a typeless entry about the rules (see #check_filters!).
    def check!(entry : FileEntry, segment : Bool = false) : Nil
      return unless @enabled

      check_name!(entry.name, entry.directory?, entry.mode_less?, segment)
    end

    # The same question for a name and what is known of it, so that it can be
    # asked without a transfer.
    def check_name!(name : String, directory : Bool, typeless : Bool = false,
                    segment : Bool = false) : Nil
      return unless @enabled

      start = @check_arguments ? argument_start(name, directory, typeless) : unknown_start
      if start == REFUSED
        raise RefusedName.new("rejecting unrequested file-list name: #{name}")
      end

      check_filters!(name, directory, typeless, start, segment) if @filtering
    end

    # --- the arguments ------------------------------------------------------

    private def add_source(source : String) : Nil
      text = source.empty? ? "." : source
      @relative ? add_relative(text) : add_last_component(text)
    end

    # One name of a `--files-from` list: a path below the source directory, and
    # whether it asked for the directory's contents too. Nothing in it is a
    # pattern, since no one expands what a list holds. Under `--relative` the
    # names a peer sends are the ones below the entry's relative-root marker
    # (`travel`), as they are for an argument (`add_relative`).
    private def add_listed(name : FilesFrom::Name) : Nil
      path = name.path
      @dot_ok = true if name.implies_root?
      if @relative
        travel = name.travel
        parts = travel.split('/', remove_empty: true).map { |text| Part.new(text, literal: true) }
        add_parts(parts, name.contents? || travel.empty?)
      elsif path.empty? || name.contents?
        allow_everything
      else
        @tops << path.split('/').last
      end
    end

    # Whether the leading component of a `~` argument carries wildcard syntax,
    # which makes it a pattern rather than an uncertain home directory.
    private def tilde_wild?(text : String) : Bool
      first = text.split('/', 2).first
      Part.new(first).wild?
    end

    private def allow_everything : Nil
      @allow_all = true
      @dot_ok = true
    end

    # Without `--relative` only the last component of an argument is sent.
    private def add_last_component(text : String) : Nil
      if text.ends_with?('/')
        allow_everything
        return
      end

      last = text.rpartition('/')[2]
      if last == "." || last == ".."
        allow_everything
      elsif !text.includes?('/') && text.starts_with?('~') && !tilde_wild?(last)
        # `~` and `~user` expand to a directory whose name this side cannot
        # know: one top-level name, whatever it is. A wildcard pattern such as
        # `~*` is not a tilde expansion and has to match its pattern instead.
        @tilde_slots += 1
      else
        part = Part.new(last)
        @tops << last
        @top_patterns << part if part.wild?
      end
    end

    # With `--relative` the path counts from the first `/./` (or a leading
    # `./`, which also brings the root `.` along as an implied parent), with
    # doubled slashes folded and leading slashes dropped. A repeated `/./`
    # leaves a leading `./` after the first one (`a/././b` leaves `./b`),
    # which asks for the root too, exactly as the sender's own split does.
    private def add_relative(text : String) : Nil
      if text.starts_with?('~') && !tilde_wild?(text)
        @any = true
        return
      end

      text = text.lstrip('/')
      contents = text.ends_with?('/')
      if pivot = text.index("/./")
        rest = text[(pivot + 3)..]
        if rest.starts_with?("./")
          rest = rest[2..]
          @dot_ok = true
        end
      elsif text.starts_with?("./")
        rest = text[2..]
        @dot_ok = true
      else
        rest = text
      end
      components = rest.split('/', remove_empty: true)
      if components.last? == "."
        components.pop
        contents = true
      end
      components.reject! { |component| component == "." }

      if components.empty?
        allow_everything
        return
      end

      add_parts(components.map { |component| Part.new(component) }, contents)
    end

    private def add_parts(parts : Array(Part), contents : Bool) : Nil
      if parts.empty?
        allow_everything
      elsif parts.none?(&.wild?)
        path = parts.join('/', &.text)
        existing = @exact[path]?
        @exact[path] = Exact.new(parts.size, contents || (existing ? existing.contents : false))
        (1...parts.size).each { |count| @implied << parts[0, count].join('/', &.text) }
      else
        @wild_args << WildArg.new(parts, contents)
      end
    end

    # --- the question -------------------------------------------------------

    # The depth below which the filter rules are asked about the directories a
    # name sits in (the argument's own depth, since a sender filters the
    # argument itself and what it walks, and no parent above it), `IMPLIED` for
    # an implied parent, or `REFUSED`.
    private def argument_start(name : String, directory : Bool, typeless : Bool) : Int32
      size = name.bytesize
      bytes = name.to_unsafe
      size -= 1 if size > 1 && bytes[size - 1] == '/'.ord
      return root_start(directory, typeless) if size == 1 && bytes[0] == '.'.ord

      count = component_count(bytes, size)
      return REFUSED if count < 0
      return count if @any

      @relative ? relative_start(name, size, count, directory, typeless) : top_start(name, bytes, size, count, typeless)
    end

    # The transfer root, which only an argument for a directory's contents (or
    # a leading `./` under `--relative`) brings, and only as a directory.
    private def root_start(directory : Bool, typeless : Bool) : Int32
      return REFUSED if !directory || typeless || !@dot_ok

      @allow_all && !@walks ? REFUSED : 1
    end

    # The number of components, or -1 when one of them is a `.` (the sender
    # never writes one: `.` stands only for the root, on its own).
    private def component_count(bytes : Pointer(UInt8), size : Int32) : Int32
      count = 1
      from = 0
      index = 0
      while index <= size
        if index == size || bytes[index] == '/'.ord
          return -1 if index - from == 1 && bytes[from] == '.'.ord
          count += 1 unless index == size
          from = index + 1
        end
        index += 1
      end
      count
    end

    private def top_start(name : String, bytes : Pointer(UInt8), size : Int32,
                          count : Int32, typeless : Bool) : Int32
      return REFUSED if count > 1 && !@recursive
      return REFUSED if count > 1 && typeless

      top_size = 0
      while top_size < size && bytes[top_size] != '/'.ord
        top_size += 1
      end
      if @allow_all && @walks && !typeless
        return 1
      end

      top_known?(name, bytes, top_size) ? 1 : REFUSED
    end

    private def top_known?(name : String, bytes : Pointer(UInt8), top_size : Int32) : Bool
      if last = @last_top
        return true if last.bytesize == top_size && bytes.memcmp(last.to_unsafe, top_size) == 0
      end

      top = name.byte_slice(0, top_size)
      known = @tops.includes?(top) || tilde_claimed?(top)
      unless known
        component = top.to_slice
        known = @top_patterns.any?(&.matches?(component))
      end
      @last_top = top if known
      known
    end

    private def tilde_claimed?(top : String) : Bool
      return false if @tilde_slots.zero?

      @tilde_lock.synchronize do
        return true if @tilde_names.includes?(top)
        return false if @tilde_names.size >= @tilde_slots

        @tilde_names << top
        true
      end
    end

    private def relative_start(name : String, size : Int32, count : Int32,
                               directory : Bool, typeless : Bool) : Int32
      key = size == name.bytesize ? name : name.byte_slice(0, size)
      return IMPLIED if directory && !typeless && @implied.includes?(key)

      best = (exact = @exact[key]?) ? exact.depth : REFUSED
      unless typeless || count < 2
        below = below_depth(key, size, count)
        best = below if below > best
      end

      best = wild_best(key, count, directory, typeless, best)
      reaches_root?(count, typeless) && best < 0 ? 0 : best
    end

    # The best verdict of the arguments with wildcards, starting from *best*.
    private def wild_best(key : String, count : Int32, directory : Bool,
                          typeless : Bool, best : Int32) : Int32
      @wild_args.each do |arg|
        verdict = wild_start(arg, key, count, directory, typeless)
        return IMPLIED if verdict == IMPLIED

        best = verdict if verdict > best
      end
      best
    end

    # Whether an argument for a directory's contents lets a name of *count*
    # components through: any depth under `-r`, the children under `-d`.
    private def reaches_root?(count : Int32, typeless : Bool) : Bool
      @allow_all && @walks && !typeless && (@recursive || count == 1)
    end

    # The depth of the deepest argument above the name that the walk reaches
    # the name through, or REFUSED.
    private def below_depth(key : String, size : Int32, count : Int32) : Int32
      return REFUSED if @exact.empty?

      if cached = @last_below
        prefix, info = cached
        if size > prefix.bytesize && key.byte_at(prefix.bytesize) == '/'.ord &&
           key.to_unsafe.memcmp(prefix.to_unsafe, prefix.bytesize) == 0 &&
           reaches?(info, count)
          return info.depth
        end
      end

      best = REFUSED
      index = 0
      while index < size
        if key.byte_at(index) == '/'.ord
          prefix = key.byte_slice(0, index)
          if (info = @exact[prefix]?) && reaches?(info, count)
            best = info.depth
            @last_below = {prefix, info}
          end
        end
        index += 1
      end
      best
    end

    # Whether a walk that starts at the argument gets as deep as a name of
    # *count* components: `-r` goes all the way down, `-d` one level below an
    # argument that asked for a directory's contents.
    private def reaches?(info : Exact, count : Int32) : Bool
      @recursive || (@walks && info.contents && count == info.depth + 1)
    end

    private def wild_start(arg : WildArg, key : String, count : Int32,
                           directory : Bool, typeless : Bool) : Int32
      parts = arg.parts
      depth = parts.size
      return REFUSED unless components_match?(parts, key.to_slice, Math.min(count, depth))

      if count < depth
        directory && !typeless ? IMPLIED : REFUSED
      elsif count == depth
        depth
      elsif !typeless && (@recursive || (@walks && arg.contents && count == depth + 1))
        depth
      else
        REFUSED
      end
    end

    # Whether the first *limit* components of the name match the argument's.
    private def components_match?(parts : Array(Part), bytes : Bytes, limit : Int32) : Bool
      from = 0
      limit.times do |index|
        stop = from
        while stop < bytes.size && bytes[stop] != '/'.ord
          stop += 1
        end
        return false unless parts[index].matches?(bytes[from, stop - from])

        from = stop + 1
      end
      true
    end

    # What the filter check uses when the arguments are not known: the name
    # alone. Its parents are entries of the list too, and are asked about as
    # such.
    private def unknown_start : Int32
      @relative ? Int32::MAX - 1 : 1
    end

    # --- the filter rules ---------------------------------------------------

    private def check_filters!(name : String, directory : Bool, typeless : Bool,
                               start : Int32, segment : Bool) : Nil
      return if name == "."

      path = name.ends_with?('/') ? name.rchop('/') : name
      if typeless
        # A typeless entry is a name the sender writes whatever the rules say,
        # and stock's client refuses it as a name when they exclude it (the
        # rules are measured at 27 to 31). Its parents are entries of the list,
        # asked about on their own. The exception: a typeless entry that came
        # in an incremental segment below the first chunk is not asked about at
        # all, as stock's client does not ask about one from stock's own sender
        # (measured at 30 and 31 with `-r`). Entries in the first chunk are.
        return if segment
      else
        # An implied parent is a directory the sender writes whatever the rules
        # say, and stock's receiver refuses it when they exclude it, so it is
        # held to the rules from the top down, as an argument's walk is not.
        start = 1 if start == IMPLIED
        check_parents!(path, start)
      end
      return unless @rules.sender_excludes?(path, directory)

      raise RefusedName.new("rejecting excluded file-list name: #{name}")
    end

    # Nothing is sent below a directory the rules exclude, so the directories
    # a name sits in are asked about too, from the argument down. The one
    # directory last found clear is remembered: a sorted list stays in it.
    private def check_parents!(path : String, start : Int32) : Nil
      last_slash = path.rindex('/')
      return unless last_slash

      if clean = @clean_parent
        parent, from = clean
        return if from == start && parent.bytesize == last_slash &&
                  path.to_unsafe.memcmp(parent.to_unsafe, last_slash) == 0
      end

      depth = 1
      index = 0
      while index <= last_slash
        if path.byte_at(index) == '/'.ord
          if depth >= start
            ancestor = path.byte_slice(0, index)
            if @rules.sender_excludes?(ancestor, true)
              raise RefusedName.new("rejecting excluded file-list name: #{path} (below the excluded #{ancestor})")
            end
          end
          depth += 1
        end
        index += 1
      end
      @clean_parent = {path.byte_slice(0, last_slash), start}
    end
  end
end
