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
        preserve_xattrs: xattrs,
        preserve_acls: acls,
      )
    end

    # How the sending walk treats symlinks, from the switches that shape it.
    def link_following : LocalTree::Follow
      LocalTree::Follow.new(links: copy_links, dir_links: copy_dirlinks,
        unsafe_links: copy_unsafe_links)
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
