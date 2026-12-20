require "./spec_helper"
require "./interop_local_errors_spec"

# The destination the caller names may be a link to a directory (issue 55).
# `rsync -a --delete src/ dest/` writes through it and deletes what the list
# does not name below it, in every timing; this port used to write through the
# link and keep everything its scan was meant to remove. Every shape is run
# stock-to-stock first, then with this port as the pulling client and as the
# receiving server, one list and a chunked one, at protocols 27, 30 and 31; the
# tree behind the link and the status have to agree.
class InteropLinkRootTest < Minitest::Test
  include ShapeRunner

  def test_delete_goes_through_the_destination_link
    run_shapes(shapes)
  end

  # The options this port runs with are read from the words stock is given, as
  # a receiving server would read them.
  private def parsed(words : Array(String), aux : String) : Options
    expanded = words.reject(&.starts_with?("--filter")).map do |word|
      word.starts_with?("--") ? word.gsub("@AUX@", aux) : word.sub(/\A-a/, "-rlptgoD")
    end
    ServerArgv.parse(["--server", *expanded, ".", "dest"]).options
  end

  # How the destination name reaches the directory behind it.
  private def linked(kind : Symbol, more : Proc(String, String, String, Nil)? = nil) : Proc(String, String, String, Nil)
    ->(s : String, d : String, x : String) {
      put(File.join(s, "a"), "aaa\n")
      put(File.join(s, "sub", "b"), "bbb\n")
      root = File.dirname(d)
      real = File.join(root, "real")
      Dir.mkdir_p(File.join(real, "x"))
      put(File.join(real, "x", "q"), "q\n")
      put(File.join(real, "z"), "z\n")
      put(File.join(real, "sub", "old"), "old\n")
      Dir.delete(d)
      case kind
      when :plain
        File.rename(real, d)
      when :abs
        File.symlink(real, d)
      when :relative
        File.symlink("real", d)
      when :chain
        File.symlink(real, File.join(root, "hop"))
        File.symlink("hop", d)
      end
      more.try(&.call(s, d, x))
    }
  end

  private def shape(label : String, words : Array(String), kind : Symbol = :abs,
                    more : Proc(String, String, String, Nil)? = nil, **extra) : Shape
    Shape.new(label, linked(kind, more), words, ["@SRC@/"],
      ->(x : String) { parsed(words, x) }, **{status: 0, bare: true}.merge(extra))
  end

  private def shapes : Array(Shape)
    list = [] of Shape
    {"--delete", "--delete-before", "--delete-during", "--delete-after", "--delete-delay",
     "--delete --max-delete=0", "--delete --max-delete=4", "--delete -n", "--delete -x", "--delete -K",
     "--delete --backup", "--delete --backup-dir=@AUX@", "--delete --delete-excluded"}.each do |extra|
      words = ["-a", *extra.split(' ')]
      {:abs, :relative, :chain}.each do |kind|
        list << shape("#{extra} through a #{kind} link", words, kind,
          status: extra.includes?("max-delete=0") ? TREE_ONLY : 0)
      end
    end
    list << shape("--delete into a directory named dest/ behind a link", ["-a", "--delete"], :abs,
      bare: false)
    # The rule file in the sink is read through the link too, so what it
    # protects stays (a pulling client, a receiving server, one list and chunks).
    ruled = ->(_s : String, d : String, _x : String) {
      real = File.realpath(d)
      put(File.join(real, ".f"), "- keepme\n")
      put(File.join(real, "keepme"), "mine\n")
    }
    ["--delete", "--delete-after", "--delete-delay"].each do |timing|
      {:abs, :plain}.each do |kind|
        list << shape("#{timing} with a rule file, #{kind} destination",
          ["-a", timing, "--filter=: .f"], kind, ruled, filters: [": .f"],
          protocols: [29, 30, 31])
      end
    end
    # A link inside the destination is still not followed.
    inner = ->(_s : String, d : String, _x : String) {
      File.symlink(File.join(File.dirname(d), "outside"), File.join(File.dirname(d), "real", "lnk"))
      put(File.join(File.dirname(d), "outside", "keep"), "keep\n")
    }
    list << shape("--delete does not follow a link below the root", ["-a", "--delete"], :abs, inner)
    list
  end
end
