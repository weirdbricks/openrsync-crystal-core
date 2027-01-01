module OpenRsyncCrystalCore
  # The libxxhash calls the xxhash digests can be taken from, resolved when
  # the library is first asked for.
  #
  # rsync links Cyan4973's xxHash library for `xxh64`, `xxh3` and `xxh128`;
  # this port keeps the pure-Crystal digests (`XXHash`) as the only backend a
  # default build runs, because loading a shared library on peer input is not
  # something the threat model carries. A build that wants the native speed
  # compiles with `-Dallow_native_dlopen`, which restores the run-time probe of
  # the library the way `Lz4` in `compress.cr` takes liblz4; a host without the
  # library still builds and still speaks every digest, at the pure-Crystal
  # speed. The probe loads the versioned soname from absolute trusted system
  # paths only (`NativeLibrary`, review finding DP-3): never through the
  # process's `LD_LIBRARY_PATH` search, and never an unversioned `libxxhash.so`.
  #
  # The streaming entries are the ones that matter: one stream carries a
  # whole file, hashed in whatever pieces the transfer reads it in. Their
  # digests are the same values the pure-Crystal code produces, seeded
  # included, which is what lets either implementation stand in for the
  # other without a digest byte changing.
  module LibXxhash
    extend self

    # The shared library rsync's builds carry the digests with: the versioned
    # soname its own binaries link against, which is also what a runtime
    # package installs. DP-3 keeps it the only candidate, and loaded from an
    # absolute trusted system path (`NativeLibrary`).
    SONAME = "libxxhash.so.0"

    # `XXH128_hash_t`, the 128-bit digest both XXH3-128 forms return: low
    # half first, as the library lays it out.
    struct Hash128
      property low64 : UInt64
      property high64 : UInt64

      def initialize(@low64 : UInt64 = 0_u64, @high64 : UInt64 = 0_u64)
      end
    end

    alias CreateState = () -> Pointer(Void)
    alias FreeState = (Pointer(Void)) -> Int32
    alias Reset64 = (Pointer(Void), UInt64) -> Int32
    alias Reset3Seed = (Pointer(Void), UInt64) -> Int32
    alias Update = (Pointer(Void), UInt8*, LibC::SizeT) -> Int32
    alias Digest64 = (Pointer(Void)) -> UInt64
    alias Digest128 = (Pointer(Void)) -> Hash128

    @@xxh64_create : CreateState?
    @@xxh64_free : FreeState?
    @@xxh64_reset : Reset64?
    @@xxh64_update : Update?
    @@xxh64_digest : Digest64?
    @@xxh3_create : CreateState?
    @@xxh3_free : FreeState?
    @@xxh3_64_reset : Reset3Seed?
    @@xxh3_64_update : Update?
    @@xxh3_64_digest : Digest64?
    @@xxh3_128_reset : Reset3Seed?
    @@xxh3_128_update : Update?
    @@xxh3_128_digest : Digest128?
    @@loaded : Bool = false
    @@resolved_path : String? = nil

    # Whether the streaming digests are here, loading the library the first
    # time it is asked for. The stream constructors take the native path only
    # when this is.
    def available? : Bool
      load
      !@@xxh64_create.nil? && !@@xxh3_create.nil?
    end

    # The absolute trusted path the library was resolved from, once it has
    # been asked for, or nil when it is not here (or this build never looks).
    # The specs read it to say which candidate loaded.
    def resolved_path : String?
      load
      @@resolved_path
    end

    # A streaming XXH64 from the library, reset to `seed`, or the pure-Crystal
    # state when the library (or any entry it needs) is not there.
    def xxh64_stream(seed : UInt64) : XXHash::XXH64 | NativeXXH64
      load
      create = @@xxh64_create
      reset = @@xxh64_reset
      return XXHash::XXH64.new(seed) if create.nil? || reset.nil?

      state = create.call
      return XXHash::XXH64.new(seed) if state.null?

      reset.call(state, seed)
      NativeXXH64.new(state)
    end

    # A streaming XXH3 from the library, in the 64-bit or the 128-bit form
    # `bits` names, reset to `seed`, or the pure-Crystal state when the
    # library is not there.
    def xxh3_stream(seed : UInt64, bits : Int32) : XXHash::XXH3 | NativeXXH3
      load
      create = @@xxh3_create
      return XXHash::XXH3.new(seed) if create.nil?

      if bits == 128
        reset = @@xxh3_128_reset
        return XXHash::XXH3.new(seed) if reset.nil?

        state = create.call
        return XXHash::XXH3.new(seed) if state.null?

        reset.call(state, seed)
        NativeXXH3.new(state, 128)
      else
        reset = @@xxh3_64_reset
        return XXHash::XXH3.new(seed) if reset.nil?

        state = create.call
        return XXHash::XXH3.new(seed) if state.null?

        reset.call(state, seed)
        NativeXXH3.new(state, 64)
      end
    end

    # One streaming XXH64 the library carries. The state is the library's;
    # this holds it until `#final` frees it.
    class NativeXXH64
      @state : Pointer(Void)

      def initialize(@state : Pointer(Void))
      end

      def update(data : Bytes) : Nil
        raise FinalizedError.new("xxh64 digest is already finalized") if @state.null?
        return if data.empty?

        entry = LibXxhash.xxh64_update
        raise Error.new("the xxh64 digest needs libxxhash, which could not be loaded") if entry.nil?

        entry.call(@state, data.to_unsafe, data.size.to_u64)
      end

      # Re-seeds this state in place, through the entry for the form it was
      # created in. A state that has been finalized or freed has no library
      # storage left, so it is refused like `#update` rather than dereferenced.
      def reset(seed : UInt64) : Nil
        raise FinalizedError.new("xxh64 digest is already finalized") if @state.null?

        entry = LibXxhash.xxh64_reset
        raise Error.new("the xxh64 digest needs libxxhash, which could not be loaded") if entry.nil?

        status = entry.call(@state, seed)
        raise Error.new("the xxh64 digest could not be reset") unless status == 0
      end

      def final : UInt64
        raise FinalizedError.new("xxh64 digest is already finalized") if @state.null?

        begin
          entry = LibXxhash.xxh64_digest
          raise Error.new("the xxh64 digest needs libxxhash, which could not be loaded") if entry.nil?

          entry.call(@state)
        ensure
          free
        end
      end

      # Whether `#final` (or an explicit release) has already given the
      # library state back, so no digest or update may reach it again.
      def finalized? : Bool
        @state.null?
      end

      # Releases the library's state. A stream that is dropped without a
      # final digest frees it here instead.
      def free : Nil
        return if @state.null?

        entry = LibXxhash.xxh64_free
        entry.call(@state) if entry
        @state = Pointer(Void).null
      end

      # Returns the library's state when this wrapper is collected without a
      # final digest or an explicit `#free`.
      def finalize : Nil
        free
      end
    end

    # One streaming XXH3 the library carries, in whichever form it was reset
    # for: the 128-bit reset state also answers the 64-bit digest, but the
    # two are reset through their own entries so each matches the form the
    # pure-Crystal state is in.
    class NativeXXH3
      @state : Pointer(Void)

      def initialize(@state : Pointer(Void), @bits : Int32)
      end

      def update(data : Bytes) : Nil
        raise FinalizedError.new("#{@bits == 128 ? "xxh128" : "xxh3"} digest is already finalized") if @state.null?
        return if data.empty?

        entry = @bits == 128 ? LibXxhash.xxh3_128_update : LibXxhash.xxh3_64_update
        raise Error.new("the xxh3 digest needs libxxhash, which could not be loaded") if entry.nil?

        entry.call(@state, data.to_unsafe, data.size.to_u64)
      end

      # Re-seeds this state in place, through the entry for the form it was
      # created in. A state that has been freed has no library storage left,
      # so it is refused like `#update` rather than handed a null pointer.
      def reset(seed : UInt64) : Nil
        raise FinalizedError.new("#{@bits == 128 ? "xxh128" : "xxh3"} digest is already finalized") if @state.null?

        entry = @bits == 128 ? LibXxhash.xxh3_128_reset : LibXxhash.xxh3_64_reset
        raise Error.new("the xxh3 digest needs libxxhash, which could not be loaded") if entry.nil?

        status = entry.call(@state, seed)
        raise Error.new("the xxh3 digest could not be reset") unless status == 0
      end

      def digest64 : UInt64
        raise FinalizedError.new("xxh3 digest is already finalized") if @state.null?

        entry = LibXxhash.xxh3_64_digest
        raise Error.new("the xxh3 digest needs libxxhash, which could not be loaded") if entry.nil?

        entry.call(@state)
      end

      def digest128 : {UInt64, UInt64}
        raise FinalizedError.new("xxh128 digest is already finalized") if @state.null?

        entry = LibXxhash.xxh3_128_digest
        raise Error.new("the xxh128 digest needs libxxhash, which could not be loaded") if entry.nil?

        value = entry.call(@state)
        {value.low64, value.high64}
      end

      # Whether the library state has already been released, so no digest
      # or update may reach it again.
      def finalized? : Bool
        @state.null?
      end

      # Releases the library's state. A stream that is dropped without a
      # final digest frees it here instead.
      def free : Nil
        return if @state.null?

        entry = LibXxhash.xxh3_free
        entry.call(@state) if entry
        @state = Pointer(Void).null
      end

      # Returns the library's state when this wrapper is collected without a
      # final digest or an explicit `#free`.
      def finalize : Nil
        free
      end
    end

    # The resolved entry points, for the native stream wrappers above. Each
    # is nil when the library is not there, which the constructors have
    # already ruled out by the time a wrapper holding a state exists.
    def xxh64_update : Update?
      @@xxh64_update
    end

    def xxh64_digest : Digest64?
      @@xxh64_digest
    end

    def xxh64_free : FreeState?
      @@xxh64_free
    end

    def xxh3_64_update : Update?
      @@xxh3_64_update
    end

    def xxh3_64_digest : Digest64?
      @@xxh3_64_digest
    end

    def xxh3_128_update : Update?
      @@xxh3_128_update
    end

    def xxh3_128_digest : Digest128?
      @@xxh3_128_digest
    end

    def xxh3_free : FreeState?
      @@xxh3_free
    end

    def xxh64_reset : Reset64?
      @@xxh64_reset
    end

    def xxh3_64_reset : Reset3Seed?
      @@xxh3_64_reset
    end

    def xxh3_128_reset : Reset3Seed?
      @@xxh3_128_reset
    end

    # Resolves the streaming entry points once. A library that is not there
    # leaves them all nil, and every caller takes the pure-Crystal path
    # instead rather than guessing.
    private def load : Nil
      return if @@loaded

      @@loaded = true
      # The whole of the native-codecs gate: a build that does not define
      # `allow_native_dlopen` never looks for the library, so no peer input can
      # drive a `dlopen` of native code. `lib_xxhash_absent` does the same on a
      # build that does ask, which is how the pure-Crystal fallback is
      # exercised on a host that has it installed.
      {% if flag?(:lib_xxhash_absent) || !flag?(:allow_native_dlopen) %}
        return
      {% end %}
      opened = NativeLibrary.open(SONAME)
      return if opened.nil?

      handle, path = opened
      null = Pointer(Void).null
      # DP-3's version check: the entry must really live in the versioned
      # soname file the trusted path named. A candidate that loads but carries
      # the entries from somewhere else — or one whose first entry is missing,
      # which cannot be checked — is refused, and every caller takes the
      # pure-Crystal path.
      if address = LibC.dlsym(handle, "XXH64_createState")
        return unless NativeLibrary.carrier_file(address) == File.basename(path)
        @@xxh64_create = CreateState.new(address, null)
      else
        return
      end
      if address = LibC.dlsym(handle, "XXH64_freeState")
        @@xxh64_free = FreeState.new(address, null)
      end
      if address = LibC.dlsym(handle, "XXH64_reset")
        @@xxh64_reset = Reset64.new(address, null)
      end
      if address = LibC.dlsym(handle, "XXH64_update")
        @@xxh64_update = Update.new(address, null)
      end
      if address = LibC.dlsym(handle, "XXH64_digest")
        @@xxh64_digest = Digest64.new(address, null)
      end
      if address = LibC.dlsym(handle, "XXH3_createState")
        @@xxh3_create = CreateState.new(address, null)
      end
      if address = LibC.dlsym(handle, "XXH3_freeState")
        @@xxh3_free = FreeState.new(address, null)
      end
      if address = LibC.dlsym(handle, "XXH3_64bits_reset_withSeed")
        @@xxh3_64_reset = Reset3Seed.new(address, null)
      end
      if address = LibC.dlsym(handle, "XXH3_64bits_update")
        @@xxh3_64_update = Update.new(address, null)
      end
      if address = LibC.dlsym(handle, "XXH3_64bits_digest")
        @@xxh3_64_digest = Digest64.new(address, null)
      end
      if address = LibC.dlsym(handle, "XXH3_128bits_reset_withSeed")
        @@xxh3_128_reset = Reset3Seed.new(address, null)
      end
      if address = LibC.dlsym(handle, "XXH3_128bits_update")
        @@xxh3_128_update = Update.new(address, null)
      end
      if address = LibC.dlsym(handle, "XXH3_128bits_digest")
        @@xxh3_128_digest = Digest128.new(address, null)
      end
      @@resolved_path = path
    end
  end
end
