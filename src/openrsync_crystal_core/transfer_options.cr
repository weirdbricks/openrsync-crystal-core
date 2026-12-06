module OpenRsyncCrystalCore
  # The file-list view of the transfer options.
  struct Options
    # What shapes the file list on the wire. Both ends derive this from their
    # own options, so a flag that changes the list has to be on both command
    # lines or the entries desynchronise.
    def flist_options : FileList::Options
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
      )
    end

    private def nids_mode : NidsMode
      case numeric_ids
      when NumericIds::Full    then NidsMode::Full
      when NumericIds::Stealth then NidsMode::Stealth
      else                          NidsMode::Off
      end
    end
  end
end
