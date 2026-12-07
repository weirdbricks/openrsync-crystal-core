module OpenRsyncCrystalCore
  # Whether a symlink target stays inside the tree, ported from
  # `is_unsafe_link()` and `count_dir_depth()` in openrsync `copy.c`.
  #
  # The test is textual, exactly as the C's is: it counts directory
  # components instead of resolving anything, so it never touches the
  # filesystem and cannot be fooled by a symlink planted along the way.
  module LinkTarget
    extend self

    # Whether `target` may climb out of its tree, given the path of the link
    # itself and the transfer root it has to stay under (`nil` when there is
    # none, which is what `--safe-links` uses).
    #
    # A blank or absolute target is unsafe outright. So is any `..` that is
    # not among the leading components, because a component before it could
    # be a symlink that turns the step into an escape.
    def unsafe?(target : String?, source : String, root : String? = nil) : Bool
      return true if target.nil? || target.empty? || target.starts_with?('/')

      from = source
      unless root.nil?
        return true unless from.starts_with?(root)

        from = from.byte_slice(root.bytesize)
        from = from.byte_slice(1) if from.starts_with?('/')
      end

      source_depth = depth(from, 0, strict: false)
      return true if source_depth < 0

      depth(target, source_depth, strict: true) < 0
    end

    # The directory depth `path` ends at, starting from `dirdepth`, ported
    # from `count_dir_depth()`. Only components followed by a slash count, so
    # the last name of a path that does not end in one is not a directory.
    # Negative means the path climbs above where it started, which the caller
    # treats as unsafe.
    private def depth(path : String, dirdepth : Int32, strict : Bool) : Int32
      current = dirdepth
      leading = true
      components = path.split('/')
      trailing = path.ends_with?('/')

      components.each_with_index do |component, index|
        next if component.empty?

        final = index == components.size - 1 && !trailing

        if component == ".."
          return -1 if strict && !leading

          current -= 1
        elsif component == "."
          leading = false
          next
        elsif final
          next
        else
          current += 1
          leading = false
        end

        return -1 if strict && current < 0
      end

      current
    end
  end
end
