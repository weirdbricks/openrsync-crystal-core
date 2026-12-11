require "minitest/autorun"
require "../src/openrsync_crystal_core"

# Shorthands for the specs; the library keeps everything under one namespace.
alias Checksum = OpenRsyncCrystalCore::Checksum
alias MD4 = OpenRsyncCrystalCore::MD4
alias RollingChecksum = OpenRsyncCrystalCore::RollingChecksum
alias Wire = OpenRsyncCrystalCore::Wire

# A duplex stream over two one-way IOs, standing in for a socket. A spec that
# drives a peer in a fiber puts one of these on each end of a pair of pipes.
# Extended attributes on a path, through the bindings the library declares.
# Crystal's stdlib has no calls for them, and a spec that set one by hand would
# be testing its own encoder: these are the four the transfer paths use, called
# the same way.
def spec_xattrs(path : String) : Hash(String, Bytes)
  names = Bytes.new(LibC.llistxattr(path, nil, 0).to_i32)
  read = LibC.llistxattr(path, names.to_unsafe.as(LibC::Char*), names.size.to_u64)
  return {} of String => Bytes if read <= 0

  attributes = {} of String => Bytes
  start = 0
  names[0, read].each_with_index do |byte, index|
    next unless byte.zero?
    next if index == start

    name = String.new(names[start, index - start])
    value = spec_xattr(path, name)
    attributes[name] = value if value
    start = index + 1
  end
  attributes
end

def spec_xattr(path : String, name : String) : Bytes?
  size = LibC.lgetxattr(path, name, nil, 0)
  return if size.negative?

  value = Bytes.new(size)
  read = LibC.lgetxattr(path, name, value.to_unsafe.as(Void*), size.to_u64)
  return if read.negative?

  value[0, read]
end

# One attribute's value as text, nil when the name is not set. A spec compares
# this rather than unwrapping a value it just asserted the presence of.
def spec_xattr_text(path : String, name : String) : String?
  spec_xattr(path, name).try { |value| String.new(value) }
end

# The kernel's POSIX ACL entry tags and the id an object entry carries, written
# out rather than read from the library: they are the ABI numbers a real
# `system.posix_acl_*` attribute holds, and a spec that built its fixtures from
# the port's own constants would only prove they agree with themselves.
ACL_TAG_USER_OBJ  =        0x01_u16
ACL_TAG_USER      =        0x02_u16
ACL_TAG_GROUP_OBJ =        0x04_u16
ACL_TAG_GROUP     =        0x08_u16
ACL_TAG_MASK      =        0x10_u16
ACL_TAG_OTHER     =        0x20_u16
ACL_ID_UNDEFINED  = 0xffff_ffff_u32

# Sets a raw POSIX ACL on a path, in the kernel's own layout, so a spec builds
# its tree with the bytes a real ACL has instead of through the encoder it is
# about to test.
def spec_set_acl(path : String, entries : Array(Tuple(UInt16, UInt8, UInt32)),
                 default : Bool = false) : Nil
  bytes = Bytes.new(4 + entries.size * 8)
  IO::ByteFormat::LittleEndian.encode(2_u32, bytes[0, 4])
  entries.each_with_index do |(tag, perm, id), index|
    offset = 4 + index * 8
    IO::ByteFormat::LittleEndian.encode(tag, bytes[offset, 2])
    IO::ByteFormat::LittleEndian.encode(perm.to_u16, bytes[offset + 2, 2])
    IO::ByteFormat::LittleEndian.encode(id, bytes[offset + 4, 4])
  end
  spec_set_xattr(path, default ? "system.posix_acl_default" : "system.posix_acl_access", bytes)
end

def spec_set_xattr(path : String, name : String, value : String | Bytes) : Nil
  bytes = value.is_a?(String) ? value.to_slice : value
  status = LibC.lsetxattr(path, name, bytes.to_unsafe.as(Void*), bytes.size.to_u64, 0)
  return if status.zero?

  raise "could not set #{name} on #{path}: errno #{Errno.value}"
end

class SpecDuplex < IO
  def initialize(@input : IO, @output : IO)
  end

  def read(slice : Bytes) : Int32
    @input.read(slice)
  end

  def write(slice : Bytes) : Nil
    @output.write(slice)
  end

  def close : Nil
    @input.close
    @output.close
  end
end
