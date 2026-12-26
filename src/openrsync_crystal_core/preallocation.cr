# Crystal binds none of `fallocate(2)`, so the one call this port makes is
# declared here.
# macOS has no `fallocate(2)`; a reservation there is refused like one a Linux
# filesystem does not support, and the file is written without it.
{% unless flag?(:darwin) %}
  lib LibC
    # `fallocate(fd, mode, offset, len)`. `mode` is `FALLOC_FL_*`; a filesystem
    # that does not support the call or the mode refuses it with `EOPNOTSUPP`,
    # `ENOSYS` or `EINVAL`, which is what the caller below expects.
    fun fallocate(fd : Int, mode : Int, offset : Int64, length : Int64) : Int
  end
{% end %}

module OpenRsyncCrystalCore
  # `--preallocate`: reserves space for a file the receiving side is about to
  # write, so a large file is laid out in one run of blocks instead of being
  # extended as the bytes arrive.
  #
  # The behaviour is stock rsync 3.5.0's, read off its `do_fallocate()`
  # (`syscall.c`) and measured with `strace` on a `--preallocate` run:
  #
  # * the mode is `FALLOC_FL_KEEP_SIZE`, so the file's length stays where it is
  #   until data is written. Measured: a 100000-byte file gives
  #   `fallocate(3, FALLOC_FL_KEEP_SIZE, 0, 99999)`, and a 3-byte one
  #   `fallocate(3, FALLOC_FL_KEEP_SIZE, 0, 4)`;
  # * the length asked for **never equals the file's real length**, which is
  #   what the odd/even adjustment below is for: a reservation of exactly the
  #   final size would make a later `ftruncate()` to that size a no-op. rsync's
  #   own comment says "make the length not match the desired length";
  # * a filesystem that refuses the call is not fatal. Measured with a
  #   `LD_PRELOAD` shim that fails `fallocate()` with `EOPNOTSUPP`: rsync
  #   prints `rsync: [receiver] do_fallocate "<path>": Operation not supported
  #   (95)` and writes the file anyway, exit status 0.
  #
  # Where rsync only warns, this port then tries the *extending* form of the
  # call (`mode` 0, which is the form rsync itself uses when `--sparse` also
  # asks for holes to be punched) and trims the file back to the length it had.
  # That is the one place this port does more than the reference, and it is
  # deliberate: a warning has no sink here, so a reservation that silently did
  # nothing would be a cost paid for nothing. A file whose allocation still
  # cannot be reserved is written normally — the reservation is an optimisation
  # of the file's layout and never a reason to lose the transfer.
  module Preallocation
    extend self

    # `FALLOC_FL_KEEP_SIZE`, from `linux/falloc.h`: reserve the blocks without
    # moving the end of the file.
    KEEP_SIZE = 0x01

    # The length to reserve for a file of `size` bytes: one byte off, so it can
    # never be mistaken for the file's final length (`do_fallocate()` does the
    # same with its `length++`/`length--` pair).
    def reservation_length(size : Int64) : Int64
      return 0_i64 if size <= 0

      # A size the peer claimed can be the top of the range: odd, but with no
      # successor, so it is reserved one short like an even size.
      return size - 1 if size == Int64::MAX

      size.odd? ? size + 1 : size - 1
    end

    # Reserves `size` bytes of the file behind `fd`, and returns whether the
    # filesystem took the request. `current` is the file's length now, which is
    # what the extending fallback trims back to; it is only used when the
    # `KEEP_SIZE` form is refused. `name` is only for the error a failed
    # rollback raises. The two syscalls are injectable so a spec can exercise
    # the fallback and its rollback without an OS shim.
    def reserve(fd : Int32, size : Int64, current : Int64 = 0_i64,
                name : String = "the destination",
                fallocate : Proc(Int32, Int32, Int64, Int64, Int32)? = nil,
                ftruncate : Proc(Int32, Int64, Int32)? = nil) : Bool
      length = reservation_length(size)
      return false if length <= 0

      allocate = fallocate || ->(target : Int32, mode : Int32, offset : Int64, span : Int64) {
        {% if flag?(:darwin) %}
          -1
        {% else %}
          LibC.fallocate(target, mode, offset, span)
        {% end %}
      }
      trim = ftruncate || ->(target : Int32, target_length : Int64) {
        LibC.ftruncate(target, target_length)
      }

      return true if allocate.call(fd, KEEP_SIZE, 0_i64, length).zero?

      # The filesystem will not reserve space behind the end of the file. The
      # extending form is the next best thing: the blocks are really allocated,
      # at the price of moving the end of the file, which is put back where it
      # was so nothing about the length changes before the data arrives.
      return false unless allocate.call(fd, 0, 0_i64, length).zero?

      loop do
        return true if trim.call(fd, current).zero?
        next if Errno.value == Errno::EINTR

        raise WriteFailure.new(
          "cannot restore the length to #{current} bytes after reserving space " \
          "(errno #{Errno.value})",
          file: name)
      end
    end
  end
end
