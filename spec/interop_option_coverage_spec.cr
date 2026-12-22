require "./spec_helper"
require "file_utils"

# Options that had no interop spec (issue 41): `--max-size`, `--min-size`,
# `-B`, `-x`, `--ignore-errors`, `-J`, `--super` and `-XX`.
#
# Each case is run stock-to-stock to get the tree and the exit status a correct
# run has, and then through this port in the four ways it can meet a stock
# peer: a stock client pulling from this port's server, a stock client pushing
# to it, and this port's own client (the `Receiver` and the `Sender`) against a
# stock server. All four are held to the same tree and the same status. Every
# run has a deadline, so a hang fails the case that caused it.
#
# What an ordinary user cannot do is left to what an ordinary user has: the
# second file system `-x` needs is `/dev/shm` against `/dev`, and a case that
# needs root or a mount that is not there skips.
class InteropOptionCoverageTest < Minitest::Test
  include OpenRsyncCrystalCore

  DEADLINE  = 60.seconds
  PROTOCOLS = [27, 31]
  OLD       = Time.unix(1_500_000_000)

  # What a case is: the words stock is given, the same thing as this port's
  # options, a function that lays out the source and sink, and the source
  # argument when it is not the tree.
  private record Case, name : String, words : Array(String), options : Options,
    setup : Proc(String, String, Nil), rules : Array(String) = [] of String,
    source_arg : String? = nil, counts : Bool = false,
    protocols : Array(Int32) = PROTOCOLS

  private record Result, status : Int32, tree : Hash(String, String), diagnostics : String,
    matched : {Int64, Int64}? = nil

  @@stand_in : String?
  @@server : String?
  @stats_path : String?

  def test_max_size_limits_what_is_sent
    run_case(Case.new("max-size", ["--max-size=1K"], base(max_size: 1024_i64), ->(s : String, d : String) {
      lay_out_sizes(s, d)
    }))
  end

  def test_min_size_limits_what_is_sent
    run_case(Case.new("min-size", ["--min-size=1K"], base(min_size: 1024_i64), ->(s : String, d : String) {
      lay_out_sizes(s, d)
    }))
  end

  def test_a_block_size_gives_stocks_delta
    run_case(Case.new("block-size", ["--no-whole-file", "-B", "700"], base(block_size: 700_i64),
      ->(s : String, d : String) { lay_out_delta(s, d) }, counts: true))
  end

  def test_the_default_block_size_gives_stocks_delta
    run_case(Case.new("default block size", ["--no-whole-file"], base,
      ->(s : String, d : String) { lay_out_delta(s, d) }, counts: true))
  end

  def test_one_file_system_does_not_enter_another
    return skip("/dev/shm is not a separate file system here") unless separate_mount?

    run_case(Case.new("one-file-system", ["-x", "--include=/shm/", "--exclude=/*"],
      base(one_file_system: 1), ->(_s : String, _d : String) { }, rules: ["+ /shm/", "- /*"],
      source_arg: "/dev/"))
  end

  # The mount point /dev/shm is sent with no content, so a sink's copy of it
  # keeps what it holds under --delete (stock does so at protocol 30 and up;
  # at 27 stock itself deletes, and this port must match whatever stock does).
  def test_one_file_system_keeps_a_mount_points_contents_under_delete
    return skip("/dev/shm is not a separate file system here") unless separate_mount?

    run_case(Case.new("one-file-system delete", ["-x", "--delete", "--include=/shm/", "--exclude=/*"],
      base(one_file_system: 1, del: DeleteMode::During), ->(_s : String, d : String) {
      Dir.mkdir_p(File.join(d, "shm"))
      junk = File.join(d, "shm", "junk")
      File.write(junk, "junk\n")
      File.utime(OLD, OLD, junk)
    }, rules: ["+ /shm/", "- /*"], source_arg: "/dev/"))
  end

  def test_ignore_errors_deletes_beside_an_unreadable_file
    return skip("root reads every file") if root?

    run_case(Case.new("ignore-errors", ["--delete", "--ignore-errors"],
      base(del: DeleteMode::During, ignore_errors: true), ->(s : String, d : String) {
      lay_out_unreadable(s, d)
    }))
  end

  def test_an_unreadable_file_keeps_the_sinks_strays_without_ignore_errors
    return skip("root reads every file") if root?

    run_case(Case.new("delete beside an error", ["--delete"], base(del: DeleteMode::During),
      ->(s : String, d : String) { lay_out_unreadable(s, d) }))
  end

  def test_omit_link_times_leaves_the_stamp_of_a_link_alone
    run_case(Case.new("omit-link-times", ["-J"], base(omit_link_times: true),
      ->(s : String, d : String) { lay_out_links(s, d) }))
  end

  def test_link_times_are_kept_without_omit_link_times
    run_case(Case.new("link times", [] of String, base, ->(s : String, d : String) {
      lay_out_links(s, d)
    }))
  end

  def test_super_user_changes_nothing_a_user_could_not_already_do
    run_case(Case.new("super", ["--super"], base(super_user: true),
      ->(s : String, d : String) { lay_out_sizes(s, d) }))
  end

  def test_super_user_asks_for_a_device_an_ordinary_user_cannot_make
    return skip("root can make the device") if root?
    return skip("no /dev/null") unless File.exists?("/dev/null")

    run_case(Case.new("super device", ["--super", "-D"], base(super_user: true, devices: true),
      ->(_s : String, _d : String) { }, source_arg: "/dev/null"))
  end

  def test_copy_all_xattrs_carries_the_names_rsync_keeps_for_itself
    return skip("no user attributes here") unless user_xattrs?

    run_case(Case.new("-XX", ["-XX"], base(xattrs: true, copy_all_xattrs: true),
      ->(s : String, d : String) { lay_out_xattrs(s, d) }, protocols: [31]))
  end

  def test_a_single_xattr_switch_leaves_them_behind
    return skip("no user attributes here") unless user_xattrs?

    run_case(Case.new("-X", ["-X"], base(xattrs: true),
      ->(s : String, d : String) { lay_out_xattrs(s, d) }, protocols: [31]))
  end

  # === the harness ===

  private def base(**changes) : Options
    Options.new(**{recursive: true, preserve_times: true, preserve_perms: true,
                   preserve_links: true}.merge(changes))
  end

  private def run_case(kase : Case) : Nil
    kase.protocols.each do |protocol|
      reference = stock_local(kase, protocol)
      what = "#{kase.name} at protocol #{protocol}"

      pulled = stock_client(kase, protocol, :pull)
      assert_same reference, pulled, "#{what}: a stock client pulling from our server"
      if (expected = reference.matched) && (got = pulled.matched)
        assert_equal expected, got, "#{what}: matched and literal data of our server's sender"
      end

      pushed = stock_client(kase, protocol, :push)
      assert_same reference, pushed, "#{what}: a stock client pushing to our server"

      ours_pull = our_client(kase, protocol, :pull)
      assert_same reference, ours_pull, "#{what}: our receiver against a stock sender"

      ours_push = our_client(kase, protocol, :push)
      assert_same reference, ours_push, "#{what}: our sender against a stock receiver"
      if (expected = reference.matched) && (got = ours_push.matched)
        assert_equal expected, got, "#{what}: matched and literal data of our sender"
      end
    end
  end

  private def assert_same(reference : Result, other : Result, what : String) : Nil
    assert_equal reference.status, other.status, "#{what}: exit status\n#{other.diagnostics}"
    assert_equal reference.tree, other.tree, "#{what}: the destination differs"
  end

  private def sources_for(kase : Case, source : String) : Array(String)
    [kase.source_arg || "#{source}/"]
  end

  private def stock_local(kase : Case, protocol : Int32) : Result
    with_pair(kase) do |source, dest|
      argv = ["-rlpt", "--protocol=#{protocol}"] + kase.words +
             (kase.counts ? ["--stats"] : [] of String) + sources_for(kase, source) + ["#{dest}/"]
      status, output, diagnostics = run_stock(argv)
      Result.new(status, tree(dest), diagnostics, kase.counts ? stats_of(output) : nil)
    end
  end

  # A stock client against this port's server, in the direction named.
  private def stock_client(kase : Case, protocol : Int32, direction : Symbol) : Result
    with_pair(kase) do |source, dest|
      path = File.join(Dir.tempdir, "openrsync-option-stats-#{Random::Secure.hex(6)}")
      @stats_path = path
      argv = ["-rlpt", "--protocol=#{protocol}"] + kase.words +
             ["-e", stand_in, "--rsync-path=#{server_binary}"]
      sources = sources_for(kase, source)
      if direction == :pull
        argv.concat(sources.map { |name| "host:#{name}" })
        argv << "#{dest}/"
      else
        argv.concat(sources)
        argv << "host:#{dest}/"
      end
      status, _output, diagnostics = run_stock(argv, {"OPENRSYNC_SERVER_STATS" => path})
      counts = nil
      if kase.counts && direction == :pull && File.exists?(path)
        values = {} of String => String
        File.read_lines(path).each do |line|
          key, _, value = line.partition('=')
          values[key] = value
        end
        counts = {values["matched"].to_i64, values["unmatched"].to_i64}
      end
      File.delete(path) rescue nil
      Result.new(status, tree(dest), diagnostics, counts)
    end
  end

  # This port's client against a stock server. Its status is the one a caller
  # would settle on: the peer's when that failed, 23 when this side counted a
  # file it could not move.
  private def our_client(kase : Case, protocol : Int32, direction : Symbol) : Result
    with_pair(kase) do |source, dest|
      sources = sources_for(kase, source)
      rules = Rules.new
      kase.rules.each { |line| rules.add(line) }
      argv = if direction == :pull
               ServerArgs.build(kase.options, :receiver, sources: sources, protocol: protocol)
             else
               ServerArgs.build(kase.options, :sender, sources: sources, sink: "#{dest}/",
                 protocol: protocol)
             end
      child = Transport::Child.new(argv)
      session = Session.new(Wire.new(child), local_version: protocol)
      done = Channel({Int64, {Int64, Int64}?} | Exception).new(1)
      spawn do
        Handshake.client(session)
        if direction == :pull
          receiver = Receiver.new(session, kase.options, dest, rules, sources: sources)
          receiver.run
          done.send({receiver.errors, nil})
        else
          sender = Sender.new(session, kase.options, sources, rules)
          sender.run
          done.send({sender.errors, {sender.stats.matched, sender.stats.unmatched}})
        end
      rescue error
        done.send(error)
      end

      outcome = select
      when value = done.receive
        value
      when timeout(DEADLINE)
        child.terminate
        flunk "#{kase.name}: our #{direction} at #{protocol} did not finish"
      end
      raise outcome if outcome.is_a?(Exception)

      child.close_write
      diagnostics = child.stderr.gets_to_end
      peer = child.wait(DEADLINE)
      errors, counts = outcome
      status = peer != 0 ? peer : (errors > 0 ? 23 : 0)
      Result.new(status, tree(dest), diagnostics, kase.counts ? counts : nil)
    end
  end

  private def run_stock(argv : Array(String), env = {} of String => String) : {Int32, String, String}
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("timeout", ["55", "rsync"] + argv, output: output,
      error: diagnostics, env: env)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    select
    when status = finished.receive
      {status.exit_code, output.to_s, diagnostics.to_s}
    when timeout(DEADLINE)
      process.terminate(graceful: false)
      flunk "rsync did not finish: #{argv}"
    end
  end

  private def stats_of(output : String) : {Int64, Int64}?
    matched = output.match(/Matched data: ([\d,]+) bytes/)
    literal = output.match(/Literal data: ([\d,]+) bytes/)
    return unless matched && literal

    {matched[1].delete(',').to_i64, literal[1].delete(',').to_i64}
  end

  # === trees ===

  private def with_pair(kase : Case, &)
    root = File.join(Dir.tempdir, "openrsync-option-#{Random::Secure.hex(6)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      Dir.mkdir_p(source)
      Dir.mkdir_p(dest)
      kase.setup.call(source, dest)
      yield source, dest
    ensure
      open_up(root)
      FileUtils.rm_rf(root)
    end
  end

  private def write(root : String, name : String, content : String | Bytes) : Nil
    path = File.join(root, name)
    Dir.mkdir_p(File.dirname(path))
    File.write(path, content)
    File.utime(OLD, OLD, path)
  end

  # Files either side of 1 KiB, one nested, and a stale big one in the sink
  # that a size limit must leave alone.
  private def lay_out_sizes(source : String, dest : String) : Nil
    write(source, "small", "s" * 10)
    write(source, "edge", "e" * 1024)
    write(source, "over", "o" * 1025)
    write(source, "big", "b" * 5000)
    write(source, "dir/small2", "t" * 500)
    write(source, "dir/big2", "c" * 4000)
    write(dest, "big", "stale")
    write(dest, "small", "stale")
  end

  # A 300 KB file the sink holds a changed copy of, so there is a delta to
  # size and match.
  private def lay_out_delta(source : String, dest : String) : Nil
    rng = Random.new(41)
    content = rng.random_bytes(300_000)
    write(source, "f", content)
    old = content.dup
    old[100_000, 3_000].copy_from(rng.random_bytes(3_000))
    write(dest, "f", old)
    File.utime(OLD, OLD, File.join(dest, "f"))
  end

  private def lay_out_unreadable(source : String, dest : String) : Nil
    write(source, "a/ok", "ok\n")
    write(source, "a/locked", "locked\n")
    write(source, "top", "top\n")
    File.chmod(File.join(source, "a", "locked"), 0o000)
    write(dest, "a/stray", "stray\n")
    write(dest, "stray", "stray\n")
    write(dest, "a/locked", "old copy\n")
  end

  private def lay_out_links(source : String, dest : String) : Nil
    write(source, "target", "target\n")
    File.symlink("target", File.join(source, "link"))
    status = Process.run("touch", ["-h", "-d", "@#{OLD.to_unix}", File.join(source, "link")])
    raise "touch -h failed" unless status.success?
  end

  private def lay_out_xattrs(source : String, dest : String) : Nil
    write(source, "f", "content\n")
    path = File.join(source, "f")
    spec_set_xattr(path, "user.plain", "value")
    spec_set_xattr(path, "user.rsync.%stat", "100644 0,0 0:0")
    spec_set_xattr(path, "user.rsync.%aacl", "keep")
  end

  # Names, kinds, contents, the times and modes of files, a link's target and
  # whether its own time is the source's, and the user attributes of a file.
  private def tree(root : String) : Hash(String, String)
    entries = {} of String => String
    prefix = "#{root}/"
    Dir.glob("#{prefix}**/*", match: File::MatchOptions::DotFiles).sort!.each do |path|
      name = path[prefix.size..]
      info = File.info(path, follow_symlinks: false)
      entries[name] =
        if info.symlink?
          "link:#{File.readlink(path)}:old=#{info.modification_time.to_unix == OLD.to_unix}"
        elsif info.directory?
          "dir"
        elsif info.file?
          xattrs = spec_xattrs(path).select { |key, _| key.starts_with?("user.") }
          "file:#{info.permissions.value & 0o7777}:#{info.modification_time.to_unix}:" \
          "#{File.read(path).hash}:#{xattrs.to_a.sort_by(&.first).map { |k, v| "#{k}=#{String.new(v)}" }}"
        else
          "other:#{info.type}"
        end
    end
    entries
  end

  private def open_up(root : String) : Nil
    return unless File.exists?(root)

    stack = [root]
    until stack.empty?
      path = stack.pop
      info = File.info?(path, follow_symlinks: false)
      next unless info
      next if info.symlink?

      File.chmod(path, info.permissions.value | 0o700) rescue nil
      next unless info.directory?

      Dir.children(path).each { |child| stack << File.join(path, child) } rescue nil
    end
  end

  private def root? : Bool
    LibC.geteuid.zero?
  end

  private def separate_mount? : Bool
    return false unless File.directory?("/dev/shm")

    File.info("/dev/shm").same_file?(File.info("/dev")) == false &&
      mount_device("/dev/shm") != mount_device("/dev")
  end

  private def mount_device(path : String) : String
    output = IO::Memory.new
    Process.run("stat", ["-c", "%d", path], output: output)
    output.to_s.strip
  end

  private def user_xattrs? : Bool
    probe = File.join(Dir.tempdir, "openrsync-option-xattr-#{Random::Secure.hex(6)}")
    File.write(probe, "x")
    LibC.lsetxattr(probe, "user.probe", "1".to_unsafe.as(Void*), 1_u64, 0).zero?
  ensure
    File.delete(probe) if probe
  end

  # === the peer ===

  private def stand_in : String
    @@stand_in ||= begin
      path = File.join(Dir.tempdir, "openrsync-option-stand-in-#{Random::Secure.hex(6)}")
      File.write(path, "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n")
      File.chmod(path, 0o755)
      at_exit { File.delete(path) rescue nil }
      path
    end
  end

  private def server_binary : String
    @@server ||= build_server
  end

  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-option-bin-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    binary = File.join(root, "rsync-server")
    source = File.expand_path("support/rsync_server.cr", __DIR__)
    output = IO::Memory.new
    status = Process.run("crystal", ["build", "--no-debug", source, "-o", binary],
      output: output, error: output, chdir: File.expand_path("..", __DIR__))
    raise "could not build #{source}:\n#{output}" unless status.success?

    at_exit { FileUtils.rm_rf(root) }
    binary
  end
end
