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

    # The members of each group (every file of it that is not a directory) in
    # list order, by the name the list gave the group's leader, and the groups
    # the receiver does not elect a leader for: one that holds a symlink or a
    # special, whose leader is the first name the list gives, as stock's is.
    getter members : Hash(String, Array(FileEntry))
    getter irregular : Set(String)

    # The members by name, built by #member on the first ask.
    @index : Hash(String, FileEntry)? = nil

    # Builds the groups of a list that has already been sorted, since the
    # leader is the first name of its group.
    def self.build(list : FileList) : HardLinks
      groups = {} of {Int64, Int64} => Array(String)
      followers = {} of String => String
      # The group leaders protocol 30 marked without an identity: a chunk can
      # arrive with the leader alone, before any follower names it, and the
      # election has to remember that group for the chunks that follow
      # (issue 154).
      marked_leaders = Set(String).new
      # The names this list emptied and keeps no copy of. A copy a fold
      # emptied is never created, so a follower of such a name (a file a
      # directory took the name from) is not linked. A leader this list never
      # saw (an earlier chunk) is not in the set, so its follower stays linked.
      kept = list.entries.select { |entry| !entry.directory? && !entry.folded? }.map(&.name).to_set
      emptied = list.entries.select(&.folded?).map(&.name).to_set - kept

      list.entries.each do |entry|
        next if entry.folded?

        record_group_member(entry, groups, followers, marked_leaders, emptied)
      end

      groups.each_value do |names|
        leader = names.first
        # A name is never its own follower. The list a conforming sender
        # writes has no duplicate names, so this only catches a list put
        # together here, but a self-link would unlink the leader's own path
        # before trying to link it to itself.
        names[1..].each { |name| followers[name] = leader unless name == leader }
      end

      members = {} of String => Array(FileEntry)
      irregular = Set(String).new
      leaders = followers.values.to_set
      marked_leaders.each { |name| leaders << name }
      list.entries.each do |entry|
        next if entry.folded? || entry.directory?

        key = followers[entry.name]? || (leaders.includes?(entry.name) ? entry.name : nil)
        next unless key

        (members[key] ||= [] of FileEntry) << entry
        irregular << key unless entry.regular?
      end

      new(followers, members, irregular)
    end

    # Files one entry into the grouping tables `build` carries through the
    # list: a follower names its leader, a protocol-30 group leader with no
    # identity is marked by its own name, and below 30 a device and inode pair
    # is the group key.
    private def self.record_group_member(entry : FileEntry,
                                         groups : Hash({Int64, Int64}, Array(String)),
                                         followers : Hash(String, String),
                                         marked_leaders : Set(String),
                                         emptied : Set(String)) : Nil
      # From protocol 30 the group is not derived: the list names each
      # follower's first entry, and the reader resolved it to a name. A name
      # this list emptied leaves the follower alone.
      if leader = entry.hard_link_leader
        followers[entry.name] = leader unless emptied.includes?(leader) || entry.name == leader
        return
      end

      return if entry.directory?
      # Protocol 30 marks a group's first entry with HARDLINKED alone and
      # sends no identity with it.
      if entry.hard_linked? && entry.device.zero? && entry.inode.zero?
        marked_leaders << entry.name
        return
      end
      # Below 30 the identity travels for a regular file (and from 28 for a link
      # or a special that is flagged), so a pair of zeros means the peer said
      # nothing about grouping.
      return if entry.device.zero? && entry.inode.zero?

      (groups[{entry.device, entry.inode}] ||= [] of String) << entry.name
    end

    def initialize(@followers : Hash(String, String),
                   @members : Hash(String, Array(FileEntry)) = {} of String => Array(FileEntry),
                   @irregular : Set(String) = Set(String).new)
    end

    # The list entry of a name in one of the groups, whichever leader the group
    # has now: #elect keeps the members under the list's own leader.
    # Built on the first ask, so a run that never asks pays nothing.
    def member(name : String) : FileEntry?
      index = @index ||= members_by_name
      index[name]?
    end

    private def members_by_name : Hash(String, FileEntry)
      index = {} of String => FileEntry
      @members.each_value { |entries| entries.each { |entry| index[entry.name] = entry } }
      index
    end

    # The same groups with the leader the receiver elects for each. A group of
    # regular files is elected by the block: stock links a group to the first
    # name the sink already holds and transfers the last name only when it holds
    # none, whichever name the sender called the leader. A group that holds a
    # link or a special is led by the first name of the list instead, as stock
    # leads it (measured): the leader the sender marked on the wire is not what
    # the receiver uses, since the sender's order of those names may differ.
    # *chosen* remembers the election by the group's key, so a later chunk's
    # members of the same group follow it; the block is asked once per regular
    # group that has none yet and may answer nil when no member is to be linked.
    def elect(chosen : Hash(String, String), & : Array(FileEntry) -> String?) : HardLinks
      followers = {} of String => String

      @members.each do |key, entries|
        leader = chosen[key]? || (@irregular.includes?(key) ? entries.first.name : yield(entries))
        next unless leader

        chosen[key] = leader
        entries.each { |entry| followers[entry.name] = leader unless entry.name == leader }
      end

      HardLinks.new(followers, @members, @irregular)
    end

    # Whether this name only needs a link to its leader.
    def follows?(name : String) : Bool
      @followers.has_key?(name)
    end
  end
end
