require "system/user"
require "system/group"

module OpenRsyncCrystalCore
  # The uid and gid name lists that follow the file list, ported from
  # openrsync `ids.c`.
  #
  # Every entry carries its owner numerically. The lists that trail the file
  # list say what those numbers were called on the sending host, so the
  # receiver can look the same names up locally and use its own numbers
  # instead. An id that did not resolve, and root, are simply left out: the
  # peer then keeps the number it was given.
  module Idents
    extend self

    # Longest name the wire can carry, since its length is a single byte.
    MAX_NAME = 255

    # The ids `entries` use, in list order, each with the name it resolves to
    # here. This is openrsync's `idents_add()` run over every entry: id zero
    # is skipped, a repeat is skipped, and an id whose name cannot be found is
    # left out rather than guessed at.
    #
    # With `acls` the ids the entries' access control lists name are collected
    # too, right after the owner of the entry that carries them, which is where
    # stock rsync registers them (`send_ida_entries` calls `add_uid`/`add_gid`
    # as it writes each list). An ACL grants a user by number, so the list is
    # the only way a peer can look that number up and use its own.
    def collect(entries : Enumerable(FileEntry), is_gid : Bool = false,
                acls : Bool = false) : Array(FileList::Ident)
      idents = [] of FileList::Ident
      seen = Set(UInt32).new

      entries.each do |entry|
        id = is_gid ? entry.gid : entry.uid
        collect_one(idents, seen, id, is_gid)
        collect_acl_idents(entry, idents, seen, is_gid) if acls
      end

      idents
    end

    # Rewrites the owner of every entry from the names the peer sent, ported
    # from `idents_remap()` and the two `idents_assign_*()` functions. An id
    # zero (root or wheel), an empty name and a name this host does not know
    # all keep their number; anything else takes the local id.
    #
    # With `acls` the same map rewrites the ids the entries' access control
    # lists name, which is the reference's `match_acl_ids()`: a named entry
    # that keeps the sender's number would grant a different user here. Both
    # lists are remapped through the one pass, each for its own kind of entry.
    def assign(entries : Enumerable(FileEntry), idents : Array(FileList::Ident),
               is_gid : Bool = false, acls : Bool = false,
               map : IdMap? = nil, names_sent : Bool = true) : Nil
      # The name each listed id was given, which is what a `--usermap` rule
      # matches when it is a name or a pattern. An id the sender did not list —
      # and every id at all under `--numeric-ids` — has the empty name, which is
      # exactly what makes `*` and an empty `FROM` match it.
      listed = {} of UInt32 => String
      idents.each { |ident| listed[ident.id] = ident.name }
      # The sender never names id zero, so the reference assumes "root" for it
      # (`parse_name_map()`'s last step) unless no names travel at all. Without
      # that, `--usermap=*:nobody` would leave root's files alone.
      listed[0] ||= ROOT_NAME if names_sent
      return if listed.empty? && map.nil?

      # One resolution per distinct id, remembered: an entry and an ACL entry
      # naming the same id must not be moved twice.
      local = {} of UInt32 => UInt32
      resolve = ->(id : UInt32) { local[id] ||= resolve_local(id, listed, map, is_gid) }

      # An ACL is shared by every entry that presented the same one, so it is
      # remapped the first time it is reached and never again: two passes over
      # a chain of ids would move an id twice.
      seen = Set(UInt64).new
      entries.each do |entry|
        assign_owner(entry, resolve, is_gid)
        assign_acl_ids(entry, resolve, is_gid, seen) if acls
      end
    end

    # The name the sender's id zero is assumed to carry, rsync's own guess.
    ROOT_NAME = "root"

    # What one sender-side id becomes here: the map first (rsync's
    # `recv_add_id()`), then the name looked up on this host, then the number
    # the sender sent. An id zero and an id with no name keep their number,
    # because there is nothing to look up.
    private def resolve_local(id : UInt32, listed : Hash(UInt32, String),
                              map : IdMap?, is_gid : Bool) : UInt32
      name = listed[id]? || ""
      mapped = map.try(&.map(id, name))
      return mapped if mapped
      return id if id.zero? || name.empty?

      lookup_id(name, is_gid) || id
    end

    # The name an owner's id carries here, or nil when this host has none. A
    # chunked list carries the name inline — there are no id lists to look an
    # owner up in — so the sending side asks once per id it writes. An id with
    # no name, and a name the wire cannot carry, answers nil: no name travels
    # and the peer keeps the number, which is what an id left out of an id list
    # leaves it with too.
    def name_of(id : UInt32, is_gid : Bool = false) : String?
      lookup_name(id, is_gid)
    rescue Error
      nil
    end

    # The local id an owner's *name* has, or nil when this host does not know
    # it. This is the one lookup a chunked list needs: incremental recursion
    # has no id lists, so each entry carries its owner's name inline and the
    # receiving side resolves it here, exactly as `assign` resolves a whole
    # list's worth from the maps #collect builds.
    def resolve_name(name : String, is_gid : Bool = false) : UInt32?
      raise Error.new("#{name}: identifier name is too long") if name.bytesize > MAX_NAME

      lookup_id(name, is_gid)
    end

    # One id added to a list, if it is not there already and resolves to a
    # name here.
    private def collect_one(idents : Array(FileList::Ident), seen : Set(UInt32),
                            id : UInt32, is_gid : Bool) : Nil
      return if id.zero?
      return unless seen.add?(id)

      name = lookup_name(id, is_gid)
      idents << FileList::Ident.new(id, name) if name
    end

    # The ids of one entry's two ACLs, in the order the lists name them.
    private def collect_acl_idents(entry : FileEntry, idents : Array(FileList::Ident),
                                   seen : Set(UInt32), is_gid : Bool) : Nil
      {entry.access_acl, entry.default_acl}.each do |acl|
        next unless acl

        acl.names.each do |named|
          next unless named.user? != is_gid

          collect_one(idents, seen, named.id, is_gid)
        end
      end
    end

    # One entry's owner, rewritten from the map. Root is not spared: a map that
    # names id zero is how a caller asks for it (`--usermap=0:nobody`), and the
    # reference applies it there too.
    private def assign_owner(entry : FileEntry, resolve : UInt32 -> UInt32,
                             is_gid : Bool) : Nil
      id = is_gid ? entry.gid : entry.uid
      mapped = resolve.call(id)
      return if mapped == id

      if is_gid
        entry.gid = mapped
      else
        entry.uid = mapped
      end
    end

    # The ids of one entry's ACLs, rewritten from the same map. An id with no
    # name in the list keeps its number, exactly as an owner does.
    private def assign_acl_ids(entry : FileEntry, resolve : UInt32 -> UInt32,
                               is_gid : Bool, seen : Set(UInt64)) : Nil
      {entry.access_acl, entry.default_acl}.each do |acl|
        next unless acl
        next unless seen.add?(acl.object_id)

        acl.names.each do |named|
          next unless named.user? != is_gid

          named.id = resolve.call(named.id)
        end
      end
    end

    @@id_names : Hash({UInt32, Bool}, String?)?
    @@name_ids : Hash({String, Bool}, UInt32?)?

    # The name `id` carries on this host, or nil when it has none. A name the
    # wire cannot carry is an error, as `idents_add()` makes it. The answer is
    # cached, misses included: a host's user and group tables do not change
    # during a run, and a tree of 5000 files carries the same handful of
    # owners, so an uncached reader pays two `getpwnam_r`-class lookups per
    # file.
    private def lookup_name(id : UInt32, is_gid : Bool) : String?
      cache = (@@id_names ||= {} of {UInt32, Bool} => String?)
      key = {id, is_gid}
      return cache[key] if cache.has_key?(key)

      name = if is_gid
               System::Group.find_by?(id: id.to_s).try(&.name)
             else
               System::User.find_by?(id: id.to_s).try(&.username)
             end
      return cache[key] = nil unless name

      raise Error.new("#{id}: identifier name is empty") if name.empty?
      raise Error.new("#{id}: identifier name is too long: #{name}") if name.bytesize > MAX_NAME

      cache[key] = name
    end

    # The local id `name` has, or nil when this host does not know it. The
    # miss is cached beside the hit, since the negative answer is the
    # expensive one.
    private def lookup_id(name : String, is_gid : Bool) : UInt32?
      return if name.empty?

      cache = (@@name_ids ||= {} of {String, Bool} => UInt32?)
      key = {name, is_gid}
      return cache[key] if cache.has_key?(key)

      found = if is_gid
                System::Group.find_by?(name: name).try(&.id)
              else
                System::User.find_by?(name: name).try(&.id)
              end
      cache[key] = found.try(&.to_u32?)
    end
  end
end
