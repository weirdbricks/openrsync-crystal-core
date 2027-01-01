module OpenRsyncCrystalCore
  # Review finding DP-3: how the opt-in native probes pick the libraries they
  # load. A bare soname would go through the process's library search path —
  # `LD_LIBRARY_PATH`, `ld.so.cache`, the default directories — so a library
  # planted in a writable directory ahead of the system ones would be loaded
  # and run inside this process, and the attested, digest-pinned "static"
  # binaries would silently execute whatever the host provides. So the probes
  # load a library from an absolute path inside a trusted system directory
  # only: the candidates below, joined with the *versioned* soname, in this
  # fixed order. `dlopen` of a path that contains a slash never consults
  # `LD_LIBRARY_PATH` for that file, and an unversioned soname is never a
  # candidate at all — asking for one is refused rather than quietly widened.
  #
  # The multiarch directories are the tuple names Debian and Ubuntu's runtime
  # packages install into; a directory that does not exist on this host simply
  # fails to open and the next candidate is tried. Nothing here comes from the
  # environment, and no candidate is a user-writable directory.
  module NativeLibrary
    extend self

    # Absolute system library directories, the trusted roots only.
    TRUSTED_LIBRARY_DIRS = [
      "/lib",
      "/usr/lib",
      "/lib/x86_64-linux-gnu",
      "/usr/lib/x86_64-linux-gnu",
      "/lib/aarch64-linux-gnu",
      "/usr/lib/aarch64-linux-gnu",
      "/lib/arm-linux-gnueabihf",
      "/usr/lib/arm-linux-gnueabihf",
      "/lib/arm-linux-gnueabi",
      "/usr/lib/arm-linux-gnueabi",
      "/lib/i386-linux-gnu",
      "/usr/lib/i386-linux-gnu",
      "/lib/i686-linux-gnu",
      "/usr/lib/i686-linux-gnu",
      "/lib/riscv64-linux-gnu",
      "/usr/lib/riscv64-linux-gnu",
      "/lib/powerpc64le-linux-gnu",
      "/usr/lib/powerpc64le-linux-gnu",
      "/lib/powerpc64-linux-gnu",
      "/usr/lib/powerpc64-linux-gnu",
      "/lib/s390x-linux-gnu",
      "/usr/lib/s390x-linux-gnu",
      "/lib/loongarch64-linux-gnu",
      "/usr/lib/loongarch64-linux-gnu",
      "/lib/mips64el-linux-gnuabi64",
      "/usr/lib/mips64el-linux-gnuabi64",
    ]

    # A soname is a candidate only with the version it carries, which is what
    # keeps the unversioned `libfoo.so` spelling — the wider planting surface
    # DP-3 drops — out of every candidate list; `versioned?` below is the test.
    VERSIONED_SONAME = /\.[0-9]+\z/

    # The absolute paths `dlopen` may be handed for this soname, in order.
    def candidate_paths(soname : String) : Array(String)
      unless versioned?(soname)
        raise ArgumentError.new(
          "a native library candidate needs a versioned soname, not #{soname.inspect}")
      end

      TRUSTED_LIBRARY_DIRS.map { |dir| "#{dir}/#{soname}" }
    end

    # Dlopens the first candidate that loads, with `RTLD_NOW` as before.
    # Returns the handle and the absolute path it was opened from, or nil when
    # no candidate is there; the path is what the caller verifies the loaded
    # symbols against and records.
    def open(soname : String) : {Pointer(Void), String}?
      candidate_paths(soname).each do |path|
        handle = LibC.dlopen(path, LibC::RTLD_NOW)
        return {handle, path} unless handle.null?
      end
      nil
    end

    # The file `dladdr` says carries `address`, by basename, or nil when the
    # address cannot be traced or the object reports no file. The probes hold
    # an entry point against it: the symbol must really live in the versioned
    # soname file the trusted path named, so a candidate that loads but carries
    # the entries from somewhere else is refused rather than used.
    def carrier_file(address : Pointer(Void)) : String?
      info = LibC::DlInfo.new
      if LibC.dladdr(address, pointerof(info)) != 0 && !info.dli_fname.null?
        File.basename(String.new(info.dli_fname))
      end
    end

    private def versioned?(soname : String) : Bool
      !soname.empty? && !soname.includes?('/') && !(soname =~ VERSIONED_SONAME).nil?
    end
  end
end
