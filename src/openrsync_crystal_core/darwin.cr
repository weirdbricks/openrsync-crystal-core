# What Darwin names, numbers or declares differently from Linux. Every value
# here is for macOS only; the Linux build reads none of it.

# Crystal's x86_64 macOS bindings lack these two, though the libc has both
# (macOS 10.13 and later); its arm64 bindings declare them already.
{% if flag?(:darwin) && flag?(:x86_64) %}
  lib LibC
    fun utimensat(fd : Int, path : Char*, times : Timespec[2], flag : Int) : Int
    fun futimens(fd : Int, times : Timespec[2]) : Int
  end
{% end %}

{% if flag?(:darwin) %}
  # macOS has one call per operation, taking `XATTR_NOFOLLOW` where Linux has
  # an `l` form, and a resource-fork `position` that is zero for every other
  # attribute (`sys/xattr.h`).
  lib LibC
    fun listxattr(path : Char*, list : Char*, size : SizeT, options : Int) : SSizeT
    fun getxattr(path : Char*, name : Char*, value : Void*, size : SizeT, position : UInt32, options : Int) : SSizeT
    fun setxattr(path : Char*, name : Char*, value : Void*, size : SizeT, position : UInt32, options : Int) : Int
    fun removexattr(path : Char*, name : Char*, options : Int) : Int
    fun darwin_flistxattr = flistxattr(fd : Int, list : Char*, size : SizeT, options : Int) : SSizeT
    fun darwin_fgetxattr = fgetxattr(fd : Int, name : Char*, value : Void*, size : SizeT, position : UInt32, options : Int) : SSizeT
    fun darwin_fsetxattr = fsetxattr(fd : Int, name : Char*, value : Void*, size : SizeT, position : UInt32, options : Int) : Int
    fun darwin_fremovexattr = fremovexattr(fd : Int, name : Char*, options : Int) : Int
  end
{% end %}
