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
    def flist_options(protocol : Int32 = Session::DEFAULT_PROTOCOL,
                      safe_flist : Bool = false,
                      varint_flags : Bool = false) : FileList::Options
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

      FileList::Options.new(
        preserve_uids: preserve_uids,
        preserve_gids: preserve_gids,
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
      )
    end

    # Whether any extended-attribute traffic happens at all: `-X`, or the
    # doubled form that copies rsync's own names too. The roles ask this
    # rather than `xattrs` wherever a set has to travel, because the doubling
    # is not a separate feature but the same one taken further.
    def carries_attributes? : Bool
      xattrs || copy_all_xattrs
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
