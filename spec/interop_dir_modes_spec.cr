require "./spec_helper"
require "./interop_local_errors_spec"

# The directories this side makes with a mode of its own (issue 57), against a
# stock rsync 3.5.0: the parents `--relative --no-implied-dirs` leaves to the
# receiver, the path `--mkpath` makes and the `--backup-dir` tree get 0777 less
# the umask, and the holding directories of `--partial-dir` and
# `--delay-updates` are 0700 whatever the umask, so a private directory is
# never more open than stock leaves it.
class InteropDirModesTest < Minitest::Test
  include ShapeRunner

  UMASKS = [0o000, 0o002, 0o022, 0o077]

  def test_implied_parents_take_the_umask
    run_shapes(UMASKS.map { |umask| implied(umask) })
  end

  def test_mkpath_takes_the_umask
    run_shapes(UMASKS.map { |umask| mkpath(umask) })
  end

  def test_the_backup_directory_takes_the_umask
    run_shapes(UMASKS.map { |umask| backup(umask) })
  end

  # A directory the list names without its content (`-d`, or a name a
  # `--files-from` list gives) is marked `NO_CONTENT_DIR` alone, and that is not
  # an implied parent: under `--no-implied-dirs` it still takes the sender's mode
  # and time (issue 179). Only a stock sender marks it this way here, so the
  # shapes run stock on the sending side.
  def test_a_named_directory_without_content_takes_the_senders_attributes
    run_shapes([named_directory("a named directory under an implied parent",
      ["@SRC@/./p/n"], [30, 31]),
                named_directory("named directories with the parent named too",
                  ["@SRC@/./p", "@SRC@/./p/n"], [27, 30, 31]),
                named_directory("the lines of a named directory under an implied parent",
                  ["@SRC@/./p/n"], [30, 31], itemized: true)])
  end

  # `itemized` compares the lines a pulling client prints: an implied parent
  # under `--no-implied-dirs` keeps the sink's attributes, so it prints none.
  private def named_directory(label : String, sources : Array(String),
                              protocols : Array(Int32), itemized : Bool = false) : Shape
    words = ["-dpt", "-R", "--no-implied-dirs"]
    words << "-i" if itemized
    Shape.new(label,
      ->(s : String, _d : String, _x : String) {
        put(File.join(s, "p", "n", "f"), "fff\n")
        File.chmod(File.join(s, "p"), 0o750)
        File.chmod(File.join(s, "p", "n"), 0o700)
        File.utime(Time.unix(946_684_800), Time.unix(946_684_800), File.join(s, "p"))
        File.utime(Time.unix(978_307_200), Time.unix(978_307_200), File.join(s, "p", "n"))
      },
      words, sources,
      ->(_x : String) { base(recursive: false, dirs: true, relative: true, noimpdirs: true) },
      status: 0, protocols: protocols, times: true, itemized: itemized)
  end

  # A pull cut off in the middle of a file leaves the holding directory behind
  # in stock, and its mode is what is compared.
  def test_holding_directories_are_private
    problems = [] of String
    [27, 30, 31].each do |protocol|
      UMASKS.each do |umask|
        {"--partial-dir=.pd", "--delay-updates"}.each do |option|
          stock = cut_run(false, option, protocol, umask)
          ours = cut_run(true, option, protocol, umask)
          # Where the run stopped decides which holding directories exist (and
          # what the directories above them were given before it did), so what
          # is compared is the mode of each holding directory both runs made.
          shared = stock.keys & ours.keys
          if shared.empty? || shared.any? { |name| stock[name] != ours[name] }
            problems << "#{option} at protocol #{protocol}, umask #{umask.to_s(8)}\n  stock #{stock}\n  ours  #{ours}"
          end
        end
      end
    end
    assert_empty problems, problems.join("\n")
  end

  # A source directory the sender could not read (no search or no read for its
  # owner) is made with the owner's `rwx` when its sent mode gives the owner
  # write, and with the sent mode when it does not (issue 214). A destination
  # that already holds the directory gets the same mode under `-a`.
  def test_an_unreadable_source_directory_keeps_the_owners_rwx_where_it_may_write
    run_shapes([0o644, 0o600, 0o311, 0o200, 0o400, 0o000].map { |mode| unreadable_source(mode) } +
               [unreadable_source(0o600, held: 0o755), unreadable_source(0o644, perms: false)])
  end

  # A readable directory is put back as sent once its contents are written, and
  # an unreadable one inside it keeps its own owner bits.
  def test_a_readable_directory_holding_an_unreadable_one_keeps_its_mode
    run_shapes([Shape.new("a readable 500 directory holding an unreadable 600 one",
      ->(s : String, _d : String, _x : String) {
        put(File.join(s, "x", "z", "f"), "fff\n")
        File.chmod(File.join(s, "x", "z"), 0o600)
        File.chmod(File.join(s, "x"), 0o500)
      },
      ["-a"], ["@SRC@/"], ->(_x : String) { base }, status: 23)])
  end

  private def unreadable_source(mode : Int32, held : Int32? = nil, perms : Bool = true) : Shape
    label = "an unreadable source directory at #{mode.to_s(8)}" \
            "#{held ? ", held at #{held.to_s(8)}" : ""}#{perms ? "" : ", without -p"}"
    Shape.new(label,
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "a"), "aaa\n")
        put(File.join(s, "x", "f"), "fff\n")
        File.chmod(File.join(s, "x"), mode)
        if held
          Dir.mkdir_p(File.join(d, "x"))
          File.chmod(File.join(d, "x"), held)
        end
      },
      perms ? ["-a"] : ["-rt"], ["@SRC@/"], ->(_x : String) { base(preserve_perms: perms) },
      status: 23)
  end

  private def implied(umask : Int32) : Shape
    Shape.new("--no-implied-dirs parents under umask #{umask.to_s(8)}",
      ->(s : String, _d : String, _x : String) {
        put(File.join(s, "a"), "aaa\n")
        put(File.join(s, "sub", "deeper", "b"), "bbb\n")
        File.chmod(File.join(s, "sub"), 0o700)
      },
      ["-aR", "--no-implied-dirs"], ["@SRC@/./a", "@SRC@/./sub/deeper/b"],
      ->(_x : String) { base.copy_with(relative: true, noimpdirs: true) },
      status: 0, umask: umask, protocols: [30, 31])
  end

  private def mkpath(umask : Int32) : Shape
    Shape.new("--mkpath under umask #{umask.to_s(8)}",
      ->(s : String, _d : String, _x : String) {
        put(File.join(s, "a"), "aaa\n")
      },
      ["-a", "--mkpath"], ["@SRC@/"],
      ->(_x : String) { base.copy_with(mkpath: true) },
      status: 0, umask: umask, tail: "m/n/")
  end

  private def backup(umask : Int32) : Shape
    Shape.new("--backup-dir under umask #{umask.to_s(8)}",
      ->(s : String, d : String, _x : String) {
        put(File.join(s, "sub", "deeper", "b"), "new\nmore\n")
        put(File.join(d, "sub", "deeper", "b"), "old\n", old: true)
        File.chmod(File.join(d, "sub"), 0o750)
      },
      ["-a", "--backup", "--backup-dir=bk"], ["@SRC@/"],
      ->(_x : String) { base.copy_with(backup: true, backup_dir: "bk") },
      status: 0, umask: umask)
  end

  # The holding directories (and their modes) a pull leaves in a destination
  # when the peer's answer ends in the middle of the big file.
  private def cut_run(ours : Bool, option : String, protocol : Int32, umask : Int32) : Hash(String, String)
    root = File.join(Dir.tempdir, "openrsync-dir-modes-#{Random::Secure.hex(5)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(File.join(source, "sub"))
      Dir.mkdir_p(dest)
      put(File.join(source, "a"), "aaa\n")
      File.write(File.join(source, "sub", "b"), Random.new(7).random_bytes(3_000_000))
      File.write(File.join(source, "z"), "zed\n")
      previous = LibC.umask(umask)
      begin
        ENV["OPENRSYNC_CUT"] = "1500000"
        words = ["-a", option]
        if ours
          cut_pull(ServerArgv.parse(["--server", "-rlptgoD", option, ".", "dest"]).options,
            ["#{source}/"], dest, protocol)
        else
          timeout = Process.run("timeout", ["60", "rsync", "--protocol=#{protocol}", *words,
                                            "-e", cutter, "host:#{source}/", "#{dest}/"], output: Process::Redirect::Close,
            error: Process::Redirect::Close)
          timeout.exit_code
        end
      ensure
        ENV.delete("OPENRSYNC_CUT")
        LibC.umask(previous)
      end
      directories(dest)
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def directories(dest : String) : Hash(String, String)
    tree(dest).select do |name, text|
      text.starts_with?("dir ") && {".pd", ".~tmp~"}.includes?(File.basename(name))
    end
  end

  private def cut_pull(options : Options, sources : Array(String), dest : String, protocol : Int32) : Nil
    options = options.copy_with(ssh_prog: cutter)
    argv = ServerArgs.build(options, :receiver, sources: sources, protocol: protocol,
      inc_recurse: false, host: "host")
    child = Transport::Child.new(argv)
    begin
      session = Session.new(Wire.new(child), local_version: protocol)
      session.wire.timeout = 60.seconds
      Handshake.client(session)
      Receiver.new(session, options, dest, Rules.new, nil, sources: sources).run
    rescue Error | IO::Error | File::Error
      # The cut is the point: the run ends where the peer's answer does.
    ensure
      child.close_write rescue nil
      child.wait(60.seconds) rescue nil
    end
  end

  @@cutter : String?

  private def cutter : String
    @@cutter ||= begin
      root = File.join(Dir.tempdir, "openrsync-cut-ssh-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(root)
      binary = File.join(root, "cut-ssh")
      output = IO::Memory.new
      status = Process.run("crystal", ["build", "--no-debug", File.expand_path("support/cut_ssh.cr", __DIR__),
                                       "-o", binary], output: output, error: output)
      raise "could not build the cutting stand-in:\n#{output}" unless status.success?

      at_exit { FileUtils.rm_rf(root) }
      binary
    end
  end
end
