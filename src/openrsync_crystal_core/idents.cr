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
    def collect(entries : Enumerable(FileEntry), is_gid : Bool = false) : Array(FileList::Ident)
      idents = [] of FileList::Ident
      seen = Set(UInt32).new

      entries.each do |entry|
        id = is_gid ? entry.gid : entry.uid
        next if id.zero?
        next unless seen.add?(id)

        name = lookup_name(id, is_gid)
        idents << FileList::Ident.new(id, name) if name
      end

      idents
    end

    # Rewrites the owner of every entry from the names the peer sent, ported
    # from `idents_remap()` and the two `idents_assign_*()` functions. An id
    # zero (root or wheel), an empty name and a name this host does not know
    # all keep their number; anything else takes the local id.
    def assign(entries : Enumerable(FileEntry), idents : Array(FileList::Ident),
               is_gid : Bool = false) : Nil
      return if idents.empty?

      local = {} of UInt32 => UInt32
      idents.each do |ident|
        local[ident.id] = lookup_id(ident.name, is_gid) || ident.id
      end

      entries.each do |entry|
        id = is_gid ? entry.gid : entry.uid
        next if id.zero?

        mapped = local[id]?
        next unless mapped

        if is_gid
          entry.gid = mapped
        else
          entry.uid = mapped
        end
      end
    end

    # The name `id` carries on this host, or nil when it has none. A name the
    # wire cannot carry is an error, as `idents_add()` makes it.
    private def lookup_name(id : UInt32, is_gid : Bool) : String?
      name = if is_gid
               System::Group.find_by?(id: id.to_s).try(&.name)
             else
               System::User.find_by?(id: id.to_s).try(&.username)
             end
      return unless name

      raise Error.new("#{id}: identifier name is empty") if name.empty?
      raise Error.new("#{id}: identifier name is too long: #{name}") if name.bytesize > MAX_NAME

      name
    end

    # The local id `name` has, or nil when this host does not know it.
    private def lookup_id(name : String, is_gid : Bool) : UInt32?
      return if name.empty?

      found = if is_gid
                System::Group.find_by?(name: name).try(&.id)
              else
                System::User.find_by?(name: name).try(&.id)
              end
      found.try(&.to_u32?)
    end
  end
end
