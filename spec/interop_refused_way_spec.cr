require "./spec_helper"
require "./support/shape_runner"

# What a run prints and counts for a name whose way a removal may refuse, against
# a stock rsync 3.5.0: a hard link whose regular leader's name is a directory
# (a refused leader takes its followers' lines and count with it), a regular
# file over a directory the run may or may not clear, and the deletions a run
# makes to clear a way under `--force` alone (the count a receiving server
# sends). Each shape runs with this port as the pulling client and as the
# receiving server, at protocols 27, 30 and 31, with one list.
class InteropRefusedWayTest < Minitest::Test
  include ShapeRunner

  def test_a_follower_of_a_refused_regular_leader_earns_no_line_or_count
    run_shapes(leader_shapes)
  end

  def test_a_regular_file_refused_at_its_name_earns_no_line
    run_shapes(regular_shapes)
  end

  def test_a_forced_removal_is_counted_without_delete
    run_shapes(forced_shapes)
  end

  # The names after a cleared one keep their place: its line waits for its
  # request, and theirs wait behind it. The directory is empty, as the place of
  # a `*deleting` line is another matter (AGENTS.md, issue 258).
  def test_the_lines_after_a_cleared_name_keep_the_lists_order
    run_shapes([Shape.new("a regular file where an empty directory is, among others, deleted, itemized",
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "a"), "aaa\n")
        put(File.join(s, "n"), "nnn\n")
        put(File.join(s, "z"), "zzz\n")
        Dir.mkdir(File.join(d, "n"))
      },
      ["-rlti", "--delete", "--stats"], ["@SRC@/"],
      ->(_x : String) { base(del: DeleteMode::Unspecified) },
      status: 0, protocols: [29, 30, 31], itemized: true, root: true, chunked: false, lines_only: true, in_order: true)])
  end

  # A follower whose own name holds a directory the run cannot clear is refused
  # at its link, and stock prints no line for it and counts nothing (issue 257).
  def test_a_follower_over_a_directory_it_cannot_clear_earns_no_line_or_count
    run_shapes(follower_way_shapes)
  end

  # Under `-n` a follower over a name of another kind is compared with what that
  # name holds, and is not counted as created (issue 257).
  def test_a_dry_run_follower_over_another_kind_is_compared_and_not_counted
    run_shapes(dry_follower_shapes)
  end

  private def follower_way_shapes : Array(Shape)
    list = [] of Shape
    [false, true].each do |pushing|
      # The follower `a` holds a non-empty directory and is linked to the leader
      # `b`, a regular file.
      dir_follower = ->(s : String, d : String, _x : String) {
        put(File.join(s, "a"), "aaa\n")
        File.link(File.join(s, "a"), File.join(s, "b"))
        put(File.join(d, "a", "inner"))
      }

      list << Shape.new("a hard link over a non-empty directory, deleted with a backup, itemized",
        dir_follower, ["-aiH", "--delete", "-b", "--stats"], ["@SRC@/"],
        ->(_x : String) { base(hard_links: true, del: DeleteMode::Unspecified, backup: true) },
        protocols: [29, 30, 31], itemized: true, links: true, chunked: false, push_lines: pushing, lines_only: true, stats: true)

      list << Shape.new("a hard link over a non-empty directory, deleted with --max-delete=0, itemized",
        dir_follower, ["-aiH", "--delete", "--max-delete=0", "--stats"], ["@SRC@/"],
        ->(_x : String) { base(hard_links: true, del: DeleteMode::Unspecified, max_delete: 0_i64) },
        protocols: [29, 30, 31], itemized: true, links: true, chunked: false, push_lines: pushing, lines_only: true, stats: true)

      list << Shape.new("a symlink group over a non-empty directory, deleted with a backup, itemized",
        ->(s : String, d : String, _x : String) {
          File.symlink("target", File.join(s, "a"))
          File.link(File.join(s, "a"), File.join(s, "b"))
          put(File.join(d, "a", "inner"))
        },
        ["-aiH", "--delete", "-b", "--stats"], ["@SRC@/"],
        ->(_x : String) { base(hard_links: true, del: DeleteMode::Unspecified, backup: true) },
        protocols: [29, 30, 31], itemized: true, links: true, chunked: false, push_lines: pushing, lines_only: true, stats: true)
    end
    list
  end

  private def dry_follower_shapes : Array(Shape)
    list = [] of Shape
    [false, true].each do |pushing|
      [
        {"a symlink", ->(d : String) { File.symlink("elsewhere", File.join(d, "a")) }},
        {"a fifo", ->(d : String) { LibC.mkfifo(File.join(d, "a"), 0o644) }},
        {"an empty directory", ->(d : String) { Dir.mkdir(File.join(d, "a")) }},
      ].each do |kind, hold|
        list << Shape.new("a hard link over #{kind}, dry run with a deletion, itemized",
          ->(s : String, d : String, _x : String) {
            put(File.join(s, "a"), "aaa\n")
            File.link(File.join(s, "a"), File.join(s, "b"))
            hold.call(d)
          },
          ["-aiH", "--delete", "-n", "--stats"], ["@SRC@/"],
          ->(_x : String) { base(hard_links: true, del: DeleteMode::Unspecified, dry_run: DryRun::Full) },
          status: 0, protocols: [29, 30, 31], itemized: true, links: true, chunked: false, push_lines: pushing, lines_only: true, stats: true)
      end
    end
    list
  end

  private def leader_shapes : Array(Shape)
    list = [] of Shape
    [false, true].each do |pushing|
      # The leader is the last name of the group (`b`, the one holding a
      # directory), so the follower `a` is listed first and is linked to `b`.
      hard_group = ->(s : String, d : String, _x : String) {
        put(File.join(s, "a"), "aaa\n")
        File.link(File.join(s, "a"), File.join(s, "b"))
        put(File.join(d, "b", "inner"))
      }

      list << Shape.new("a hard link to a regular leader where a non-empty directory is, deleted with a backup, itemized",
        hard_group, ["-aiH", "--delete", "-b", "--stats"], ["@SRC@/"],
        ->(_x : String) { base(hard_links: true, del: DeleteMode::Unspecified, backup: true) },
        itemized: true, links: true, chunked: false, push_lines: pushing, lines_only: true, stats: true)

      list << Shape.new("a hard link to a regular leader where a non-empty directory is, deleted with --max-delete=0, itemized",
        hard_group, ["-aiH", "--delete", "--max-delete=0", "--stats"], ["@SRC@/"],
        ->(_x : String) { base(hard_links: true, del: DeleteMode::Unspecified, max_delete: 0_i64) },
        itemized: true, links: true, chunked: false, push_lines: pushing, lines_only: true, stats: true)

      list << Shape.new("a hard link to a regular leader where a non-empty directory is, forced with a backup, itemized",
        hard_group, ["-aiH", "--force", "-b", "--stats"], ["@SRC@/"],
        ->(_x : String) { base(hard_links: true, force_delete: true, backup: true) },
        itemized: true, links: true, chunked: false, push_lines: pushing, lines_only: true, stats: true)

      list << Shape.new("a hard link to a regular leader where a non-empty directory is, deleted, itemized",
        hard_group, ["-aiH", "--delete", "--stats"], ["@SRC@/"],
        ->(_x : String) { base(hard_links: true, del: DeleteMode::Unspecified) },
        status: 0, protocols: [30, 31], itemized: true, links: true, chunked: false, push_lines: pushing, lines_only: true, stats: true)
    end
    list
  end

  private def regular_shapes : Array(Shape)
    list = [] of Shape
    [false, true].each do |pushing|
      list << Shape.new("a regular file where a non-empty directory is, deleted with a backup, itemized",
        ->(s : String, d : String, _x : String) {
          put(File.join(s, "a"), "aaa\n")
          put(File.join(d, "a", "inner"))
        },
        ["-rlti", "--delete", "-b", "--stats"], ["@SRC@/"],
        ->(_x : String) { base(del: DeleteMode::Unspecified, backup: true) },
        itemized: true, root: true, push_lines: pushing, messages: true, stats: true)

      list << Shape.new("a regular file where a non-empty directory is, deleted, itemized",
        ->(s : String, d : String, _x : String) {
          put(File.join(s, "a"), "aaa\n")
          put(File.join(d, "a", "inner"))
        },
        ["-rlti", "--delete", "--stats"], ["@SRC@/"],
        ->(_x : String) { base(del: DeleteMode::Unspecified) },
        status: 0, protocols: [30, 31], itemized: true, root: true, push_lines: pushing, messages: true, stats: true)
    end
    list
  end

  private def forced_shapes : Array(Shape)
    list = [] of Shape
    [false, true].each do |pushing|
      list << Shape.new("a symlink where a non-empty directory is, forced, itemized",
        ->(s : String, d : String, _x : String) {
          File.symlink("target", File.join(s, "a_link"))
          put(File.join(d, "a_link", "inner"))
        },
        ["-rlti", "--force", "--stats"], ["@SRC@/"],
        ->(_x : String) { base(force_delete: true) },
        status: 0, protocols: [30, 31], itemized: true, root: true, push_lines: pushing, lines_only: true, stats: true)

      list << Shape.new("a fifo where a non-empty directory is, forced with a backup, itemized",
        ->(s : String, d : String, _x : String) {
          LibC.mkfifo(File.join(s, "ff"), 0o644)
          put(File.join(d, "ff", "inner"))
        },
        ["-rltDi", "--force", "-b", "--stats"], ["@SRC@/"],
        ->(_x : String) { base(specials: true, force_delete: true, backup: true) },
        itemized: true, root: true, push_lines: pushing, lines_only: true, stats: true)

      list << Shape.new("a regular file where a non-empty directory is, forced, itemized",
        ->(s : String, d : String, _x : String) {
          put(File.join(s, "a"), "aaa\n")
          put(File.join(d, "a", "inner"))
        },
        ["-rlti", "--force", "--stats"], ["@SRC@/"],
        ->(_x : String) { base(force_delete: true) },
        status: 0, protocols: [30, 31], itemized: true, root: true, push_lines: pushing, lines_only: true, stats: true)
    end
    list
  end
end
