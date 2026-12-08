module OpenRsyncCrystalCore
  # The hard-link groups a received file list describes, ported from
  # openrsync's `struct hardlinks`, `build_for_hardlinks()` and `find_hl()`
  # (`receiver.c` and the hard-link branch of `check_file()` in
  # `uploader.c`).
  #
  # A group is the set of names that share a device and an inode. The first
  # name of the group, in the order the list is sorted into, leads: its data
  # is transferred as usual and the rest are linked to it once the transfer
  # is done, so the peer never sends the same bytes twice.
  class HardLinks
    # The name each follower links to, by follower name.
    getter followers : Hash(String, String)

    # Builds the groups of a list that has already been sorted, since the
    # leader is the first name of its group.
    def self.build(list : FileList) : HardLinks
      groups = {} of {Int64, Int64} => Array(String)
      followers = {} of String => String

      list.entries.each do |entry|
        # From protocol 30 the group is not derived: the list names each
        # follower's first entry, and the reader resolved it to a name.
        if leader = entry.hard_link_leader
          followers[entry.name] = leader unless entry.name == leader
          next
        end

        next unless entry.regular?
        # Below 30 the identity travels for every regular file, so a pair of
        # zeros means the peer said nothing about grouping.
        next if entry.device.zero? && entry.inode.zero?

        (groups[{entry.device, entry.inode}] ||= [] of String) << entry.name
      end

      groups.each_value do |names|
        leader = names.first
        # A name is never its own follower. The list a conforming sender
        # writes has no duplicate names, so this only catches a list put
        # together here, but a self-link would unlink the leader's own path
        # before trying to link it to itself.
        names[1..].each { |name| followers[name] = leader unless name == leader }
      end

      new(followers)
    end

    def initialize(@followers : Hash(String, String))
    end

    # Whether this name only needs a link to its leader.
    def follows?(name : String) : Bool
      @followers.has_key?(name)
    end
  end
end
