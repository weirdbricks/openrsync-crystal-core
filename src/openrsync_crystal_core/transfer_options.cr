module OpenRsyncCrystalCore
  # The file-list view of the transfer options.
  struct Options
    # What shapes the file list on the wire. Both ends derive this from their
    # own options, so a flag that changes the list has to be on both command
    # lines or the entries desynchronise. `protocol` comes from the session
    # rather than the options: it is what the handshake settled on, and every
    # layout difference between 27 and 30 hangs off it. `safe_flist` is the
    # negotiated capability for the closing word that can carry an I/O error
    # count, and `varint_flags` the negotiated shape of the flag word itself.
    # `checksum_length` is the settled algorithm's digest width, which sizes
    # every entry's digest field (`Checksum::Algorithm#length`).
    def flist_options(protocol : Int32 = Session::DEFAULT_PROTOCOL,
                      safe_flist : Bool = false,
                      varint_flags : Bool = false,
                      checksum_length : Int32 = FileEntry::DIGEST_SIZE,
                      rules : Rules? = nil,
                      id0_names : Bool = false) : FileList::Options
      # Both roles come through here before they touch a file list, so the two
      # combinations a transfer cannot mean are settled here rather than in
      # each of them.
      #
      # A doubled `-X` copies rsync's own attribute names, and the roles read
      # `xattrs` to decide whether a set travels at all: a run that asked for
      # only the doubling would carry nothing.
      if copy_all_xattrs && !xattrs
        raise Error.new("copying rsync's own attribute names needs -X as well")
      end
      # And the two halves of the same idea contradict each other, which is
      # what stock rsync says too ("--fake-super conflicts with -XX"): one
      # keeps privileged metadata in attributes, the other copies attributes
      # as the sender's data.
      if copy_all_xattrs && fake_super
        raise Error.new("--fake-super conflicts with -XX: one keeps metadata " \
                        "in attributes, the other copies attributes as data")
      end
      # `--super` and `--fake-super` are one value in rsync's own parser
      # (`am_root`: 2 and -1), so a command line carrying both means whichever
      # of the two came last — and this side keeps no order to read that from.
      # Refusing says so instead of quietly picking one and transferring
      # something the caller did not ask for.
      if super_user && fake_super
        raise Error.new("--super and --fake-super describe opposite receiving " \
                        "sides: one applies privileged metadata, the other keeps " \
                        "it in attributes, and stock rsync picks whichever it " \
                        "read last")
      end

      # The same reason, for the pair that decides where a received file is
      # built: `--inplace` spends the destination itself, so an option naming a
      # place for a temporary copy contradicts it.
      refuse_inplace_conflicts!
      refuse_batch_conflicts!
      validate_compression_workers!

      FileList::Options.new(
        preserve_uids: preserve_uids?,
        preserve_gids: preserve_gids?,
        preserve_links: preserve_links,
        devices: devices,
        specials: specials,
        hard_links: hard_links,
        checksum: checksum,
        relative: relative,
        numeric_ids: nids_mode,
        protocol: protocol,
        safe_flist: safe_flist,
        varint_flags: varint_flags,
        preserve_xattrs: carries_attributes?,
        preserve_acls: acls,
        preserve_atimes: preserve_atimes?,
        user_map: user_map,
        group_map: group_map,
        checksum_length: checksum_length,
        chmod: chmod,
        xattr_policy: xattr_policy(rules),
        # Only a recorded stream carries the id-0 name form: a live peer that
        # announces the flag is refused, because this side never asked for it.
        id0_names: id0_names,
      )
    end

    # The receiving side's view of whose attribute names it may write and
    # remove: `Xattrs::Policy` is the built-in namespace default, and the
    # caller's own filter rules are what can take it over — one rule carrying
    # the `x` modifier switches the default off for the whole process, which is
    # why the policy the *list reader* uses has to be built from the same rules
    # the roles hold (`Xattrs::Policy#owns_namespace?`). A sending side asks its
    # rules directly instead (`Xattrs.collect`), because the only question there
    # is what may be listed.
    def xattr_policy(rules : Rules? = nil,
                     side : Side = Side::Receiver) : Xattrs::Policy
      Xattrs::Policy.new(root: LibC.geteuid.zero?, acls: acls,
        copy_all: copy_all_xattrs, rules: rules, side: side)
    end

    # Whether any extended-attribute traffic happens at all: `-X`, or the
    # doubled form that copies rsync's own names too. The roles ask this
    # rather than `xattrs` wherever a set has to travel, because the doubling
    # is not a separate feature but the same one taken further.
    def carries_attributes? : Bool
      xattrs || copy_all_xattrs
    end

    # Whether a directory the command line names is walked one level down:
    # `--dirs`, or `--list-only`, which implies it when recursion is off.
    # Stock rsync's `--list-only` lists a named directory's immediate contents
    # and writes `-d` onto the remote command line for it.
    def lists_dirs? : Bool
      dirs || list_only
    end

    # Whether the receiving side keeps a copy of what it replaces or removes.
    #
    # `--backup-dir` implies `--backup`, which is what rsync's own parser
    # settles on and what the specimens in `spec/interop_backup_spec.cr` show:
    # naming only the directory backs files up. The two are one decision, so
    # nothing else has to ask about both.
    def backups? : Bool
      backup || !backup_dir.nil?
    end

    # The suffix a copy carries. A caller that named none gets `~` beside the
    # original and nothing inside a `--backup-dir`, which is rsync 3.5.0's own
    # default for each form; `backup_suffix_given` is about how the remote
    # command line is spelled and not about this.
    def backup_suffix_effective : String
      backup_suffix || (backup_dir ? "" : Backup::DEFAULT_SUFFIX)
    end

    # How the sending walk treats symlinks, from the switches that shape it.
    def link_following : LocalTree::Follow
      LocalTree::Follow.new(links: copy_links, dir_links: copy_dirlinks,
        unsafe_links: copy_unsafe_links)
    end

    # Whether the receiving side keeps what a file had got through when the
    # transfer of it is cut short. `--partial-dir` implies `--partial` (rsync's
    # own manual says so and its parser settles the same way), so the two are
    # one decision and nothing else has to ask about both. Where the copy goes
    # is `partial_dir`'s business, not this method's.
    def keeps_partial? : Bool
      partial || !partial_dir.nil?
    end

    # Whether the receiving side looks for a delta basis under a name near the
    # destination's own when the destination holds no copy of an arriving file.
    # The count is rsync's `fuzzy_basis`: one `-y` searches the destination's
    # own directory, and a second adds the caller's alternate basis
    # directories. A repeated option with no such directory named searches the
    # same one directory, which is why the count alone is what `FuzzyBasis`
    # needs.
    def fuzzy? : Bool
      fuzzy > 0
    end

    # Refuses the combinations an in-place transfer cannot be given, by name and
    # with the reason.
    #
    # Stock rsync 3.5.0 refuses two of its options beside `--inplace`, and both
    # refusals are about the same thing: they name a place for a *temporary*
    # file, and an in-place write has no temporary file to put there. Measured
    # on the command line rather than taken from its table (each exits 1 before
    # anything is transferred, "rsync: --inplace cannot be used with …"):
    #
    # * `--partial-dir` is refused outright, below every protocol this port
    #   speaks, even with `--partial` beside it;
    # * `--delay-updates` is refused too, and for the same reason: it is
    #   spelled as a hold-to-the-end `--partial-dir` (`.~tmp~`, which rsync's
    #   own parser settles on), so it names a temporary copy an in-place write
    #   does not have.
    #
    # `--partial` and `--temp-dir` are *not* refused: rsync reads the first as
    # already true (an interrupted in-place transfer leaves the file at its own
    # name) and ignores the second, and this port does the same by having
    # nothing to place either way. `--backup` is not refused either, but it does
    # change what the delta is read from, which `Receiver#receive_in_place`
    # honours.
    #
    # `--append` is judged here too, because it *is* an in-place write: rsync's
    # parser sets `inplace = 1` for it (`options.c`, before the checks below),
    # so it inherits both refusals and adds one of its own — `--whole-file`,
    # which would throw away the block list the prefix is measured against
    # ("--append cannot be used with --whole-file", measured: exit 1). The two
    # sides of the append pair are refused together as well, since one trusts
    # the prefix and the other verifies it.
    #
    # Both roles come through `#flist_options`, so calling this from there is
    # what keeps a client and a server refusing the same command lines; the two
    # command-line parsers call it as well so the refusal arrives before a peer
    # is spawned, which is where rsync makes it.
    def refuse_inplace_conflicts! : Nil
      if appending?
        if whole_file
          raise Error.new("--append cannot be used with --whole-file: the " \
                          "destination's own bytes are what the update is " \
                          "measured against")
        end
        if delay_updates
          raise Error.new("--append cannot be used with --delay-updates: an " \
                          "appended write has no copy to hold back, since the " \
                          "bytes it writes are the destination's own")
        end
        if partial_dir
          raise Error.new("--append cannot be used with --partial-dir: an " \
                          "appended write has no temporary file to keep a part " \
                          "of, and the destination's own bytes are the part " \
                          "that is kept")
        end
      end

      if inplace && delay_updates
        raise Error.new("--inplace cannot be used with --delay-updates: an " \
                        "in-place write has no copy to hold back and rename")
      end

      return unless inplace
      return if partial_dir.nil?

      raise Error.new("--inplace cannot be used with --partial-dir: an in-place " \
                      "write has no temporary file to keep a part of, and the " \
                      "destination's own bytes are the part that is kept")
    end

    # Refuses the batch combinations that cannot mean anything, by name and with
    # the reason. Stock rsync refuses the first two from its own parser
    # ("--write-batch and --read-batch can not be used together", "--read-batch
    # cannot be used with --files-from"), and the third is this port's own: a
    # batch records one stream, and the method is not part of the record.
    def refuse_batch_conflicts! : Nil
      if recording? && replaying?
        raise Error.new("--write-batch and --read-batch cannot be used together: " \
                        "one records a transfer and the other replays one")
      end
      if replaying? && files_from
        raise Error.new("--read-batch cannot be used with --files-from: the " \
                        "recording already holds the list the transfer used")
      end
      return unless recording?
      {% if flag?(:no_zlib) %}
        if compression?
          raise Error.new("--write-batch records the legacy zlib stream, and #{NO_ZLIB_MESSAGE}")
        end
      {% end %}
      choice = compress_choice
      return if choice.nil? || choice.none? || choice.zlib?

      raise Error.new("--write-batch records the legacy zlib stream, which is the " \
                      "one method a replay can settle on without being told; a " \
                      "named method would be recorded as a stream this side " \
                      "cannot read back")
    end

    # Whether this run grows the destination rather than rebuilding it.
    def appending? : Bool
      append.appending?
    end

    # Whether this run records a transfer into a batch file.
    def recording? : Bool
      !write_batch.nil? || !only_write_batch.nil?
    end

    # The batch file this run writes, or nil.
    def batch_file : String?
      write_batch || only_write_batch
    end

    # Whether this run replays a recording instead of talking to a peer.
    def replaying? : Bool
      !read_batch.nil?
    end

    # The directory a delayed update holds its files in: the caller's
    # `--partial-dir` when one was named, and the `.~tmp~` rsync's own parser
    # settles on otherwise (`options.c`: `if (delay_updates && !partial_dir)
    # partial_dir = tmp_partialdir;`).
    def delay_holding_dir : String?
      return unless delay_updates

      partial_dir || Receiver::DELAY_DIR
    end

    private def nids_mode : NidsMode
      case numeric_ids
      when NumericIds::Full    then NidsMode::Full
      when NumericIds::Stealth then NidsMode::Stealth
      else                          NidsMode::Off
      end
    end

    # What separates the entries of a rule file, ported from the
    # `opts.from0 ? '\0' : '\n'` argument every `parse_file_rule()` call in
    # openrsync `main.c` passes. The same switch delimits a `--files-from`
    # name list.
    #
    # openrsync reads the flag where the option is parsed, so `-0` only
    # affects `-f` and `--exclude-from` that come after it on the command
    # line. Here the delimiter is read from the finished options, which is
    # what rsync's own `--from0` does; the difference only shows up for a
    # rule file named before the flag.
    def from_delimiter : Char
      from0 ? '\0' : '\n'
    end
  end
end
