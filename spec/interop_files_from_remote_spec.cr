require "./spec_helper"
require "file_utils"

# `--files-from` whose list lives on the *far* end of the transfer, against
# stock rsync 3.5.0 in both directions and at every protocol this port speaks.
#
# The shapes rsync has, all measured through a logging stand-in for the remote
# shell before any of this was written:
#
# * `--files-from=:FILE` — the `:` shortcut, "the far end of the transfer".
#   Both ends are handed `--files-from FILE` on the *peer's* own command line:
#   for a pull the remote sender opens it and builds the list from it, and for
#   a push the remote receiving server opens it and forwards the names back to
#   the client's sender, which is the side that builds a push's list.
# * `--files-from=HOST:FILE` — the same, with the far end named. A prefix that
#   names any other host is refused (exit 1), exactly as stock rsync refuses
#   it, and so is a remote list on a transfer that has no far end.
#
# The "far end" here is a stand-in shell that drops the host name and runs the
# rest of the command locally (#fake_shell), so the real remote command line
# and the real pipes are exercised without a second machine.
class InteropFilesFromRemoteTest < Minitest::Test
  include OpenRsyncCrystalCore

  # The host the stand-in shell answers to, so a list can name its far end.
  FAKE_HOST = "filesfrom-host"

  NESTED_TEXT = "nested line\n" * 500
  DEEP_TEXT   = "deeper\n" * 40

  # A pull whose sending peer reads its own list: nothing about the names
  # crosses the connection, so the three protocols differ only in the list's
  # own encoding.
  def test_a_pull_reads_the_list_the_remote_host_names
    [27, 30, 31].each do |protocol|
      with_trees do |source, dest, list|
        pull(source, dest, options(FilesFrom.parse_argument(":#{list}")), protocol)

        assert_equal selected_tree(source), trees(dest), "at protocol #{protocol}"
      end
    end
  end

  # A push whose receiving peer reads the list and forwards the names back:
  # below protocol 31 they arrive unframed, from 31 inside data frames.
  def test_a_push_reads_the_list_the_remote_host_names
    [27, 30, 31].each do |protocol|
      with_trees do |source, dest, list|
        push(source, dest, options(FilesFrom.parse_argument(":#{list}")), protocol)

        assert_equal selected_tree(source), trees(dest), "at protocol #{protocol}"
      end
    end
  end

  # `--files-from=HOST:FILE` is the same transfer as the `:` shortcut when HOST
  # is the far end, so the run has to come out identically.
  def test_a_list_naming_the_transfer_host_is_the_same_transfer
    [27, 31].each do |protocol|
      with_trees do |source, dest, list|
        transfer = options(FilesFrom.parse_argument("#{FAKE_HOST}:#{list}"))
        push(source, dest, transfer, protocol)

        assert_equal selected_tree(source), trees(dest), "at protocol #{protocol}"
      end
    end
  end

  # Stock rsync compares the prefix with the remote shell's machine and
  # nothing else (`main.c`: "--files-from hostname is not the same as the
  # transfer hostname", exit 1), so a prefix naming any other host is refused
  # before a peer is spawned — including one naming this side's own host.
  def test_a_list_naming_another_host_is_refused
    with_trees do |source, dest, list|
      [FAKE_HOST + "x", "localhost", "[::1]"].each do |host|
        transfer = options(FilesFrom.parse_argument("#{host}:#{list}"))
        error = assert_raises(Error) do
          ServerArgs.build(transfer, :sender, sources: ["#{source}/"], sink: dest,
            host: FAKE_HOST, protocol: 30)
        end
        assert_includes error.message.to_s, "not the same as the transfer hostname"
      end
    end
  end

  # A remote list on a transfer that has no far end names a file nowhere, which
  # is rsync's own "--files-from cannot be remote when the transfer is local".
  def test_a_remote_list_of_a_local_transfer_is_refused
    with_trees do |source, dest, list|
      transfer = options(FilesFrom.parse_argument(":#{list}"))
      error = assert_raises(Error) do
        ServerArgs.build(transfer, :sender, sources: ["#{source}/"], sink: dest,
          protocol: 30)
      end
      assert_includes error.message.to_s, "cannot be remote when the transfer is local"
    end
  end

  # `--from0` decides the delimiters of the file the peer reads. A name holding
  # a newline therefore survives only when the flag is given.
  def test_a_remote_list_of_from0_names
    with_trees do |source, dest, _|
      File.write(File.join(source, "with\nnewline.txt"), "odd\n")
      list = write_list("hello.txt\0sub/deep/\0with\nnewline.txt\0")

      transfer = options(FilesFrom.parse_argument(":#{list}"), from0: true)
      push(source, dest, transfer, 30)

      assert_equal "odd\n", File.read(File.join(dest, "with\nnewline.txt"))
      assert File.directory?(File.join(dest, "sub", "deep"))
    end
  end

  # A relative path is resolved against the peer's working directory, which for
  # this stand-in shell is the spec process's own.
  def test_a_relative_remote_list_is_resolved_against_the_peer
    with_trees do |source, dest, _|
      name = "openrsync-relative-list-#{Random::Secure.hex(4)}.txt"
      File.write(name, "hello.txt\n")
      begin
        transfer = options(FilesFrom.parse_argument(":#{name}"))
        push(source, dest, transfer, 30)

        assert_equal ["hello.txt"], tree_names(dest)
      ensure
        File.delete(name)
      end
    end
  end

  # Directories, files, a repeated name and the implied parents a nested name
  # needs: rsync deduplicates the repeats and adds the directories a listed
  # name hangs off.
  def test_a_remote_list_of_directories_files_repeats_and_implied_parents
    with_trees do |source, dest, _|
      list = write_list("sub/\nsub/deep/more.txt\nsub/deep/more.txt\nhello.txt\nsub/\n")

      push(source, dest, options(FilesFrom.parse_argument(":#{list}")), 31)

      # `sub/` asks for that directory's contents as well, so its own subtree
      # comes along; the repeated names are listed once.
      assert_equal ["hello.txt", "sub", "sub/deep", "sub/deep/more.txt", "sub/nested.txt"],
        tree_names(dest)
      assert_equal DEEP_TEXT, File.read(File.join(dest, "sub", "deep", "more.txt"))
    end
  end

  # The same shape pulled, so both ends of it are covered: here the stock
  # sender reads the file and adds the implied parents itself.
  def test_a_pull_of_a_remote_list_with_implied_parents
    with_trees do |source, dest, _|
      list = write_list("sub/deep/more.txt\n")

      pull(source, dest, options(FilesFrom.parse_argument(":#{list}")), 30)

      assert_equal ["sub", "sub/deep", "sub/deep/more.txt"], tree_names(dest)
      assert_equal DEEP_TEXT, File.read(File.join(dest, "sub", "deep", "more.txt"))
    end
  end

  # An empty list is a transfer of nothing, and a clean run: stock rsync exits
  # 0 and writes no name at all.
  def test_an_empty_remote_list_transfers_nothing
    with_trees do |source, dest, _|
      list = write_list("")

      push(source, dest, options(FilesFrom.parse_argument(":#{list}")), 30)

      assert_empty Dir.children(dest)
    end
  end

  # And it is a clean run from the receiving end too, which is rsync's own rule
  # for the *client* half: `client_run()` runs its transfer only
  # `if (flist->used > 0)`, because the peer's `do_server_sender()` returns on
  # the same condition and serves no round afterwards. Measured against stock
  # rsync 3.5.0 at 27, 30 and 31, chunked and in one piece: exit 0, empty
  # stderr, an untouched sink, where this side used to write a round into the
  # peer's closed end and report a `Broken pipe`.
  def test_a_pull_of_an_empty_remote_list_finishes_cleanly
    [27, 30, 31].each do |protocol|
      [false, true].each do |chunked|
        with_trees do |source, dest, _|
          list = write_list("")

          receiver = pull(source, dest, options(FilesFrom.parse_argument(":#{list}")),
            protocol, inc_recurse: chunked)

          assert_empty Dir.children(dest), "at #{protocol}, chunked=#{chunked}"
          assert_equal 0, receiver.stats.total_files
          assert_equal 0, receiver.errors
        end
      end
    end
  end

  # The same empty list under `--list-only`: both listing shapes read the empty
  # list and stop without writing a round the peer will not answer. Measured
  # against stock rsync 3.5.0 at 27 (one piece) and 31 (chunked), which exit 0.
  def test_a_listing_of_an_empty_remote_list_finishes_cleanly
    [27, 30, 31].each do |protocol|
      [false, true].each do |chunked|
        next if chunked && protocol < 30

        with_trees do |source, dest, _|
          list = write_list("")
          transfer = options(FilesFrom.parse_argument(":#{list}")).copy_with(list_only: true)
          receiver = pull(source, dest, transfer, protocol, inc_recurse: chunked)

          assert_empty Dir.children(dest), "at #{protocol}, chunked=#{chunked}"
          assert_equal 0, receiver.stats.total_files
          assert_equal 0, receiver.errors
        end
      end
    end
  end

  # ---- names a transfer root cannot hold ----------------------------------

  # A name that arrives over the connection is refused when it would have to be
  # rewritten to stay inside the transfer root. Stock rsync folds it instead
  # (`sanitize_path()` at depth zero turns `../hello.txt` into `hello.txt`,
  # measured); this port refuses, because the bytes are the peer's and a name
  # this side silently rewrote is a name the caller never asked for.
  def test_a_forwarded_name_that_backtracks_is_refused
    with_trees do |source, dest, _|
      list = write_list("../hello.txt\n")
      @refused = true
      error = assert_raises(ProtocolError) do
        push(source, dest, options(FilesFrom.parse_argument(":#{list}")), 30)
      end
      assert_includes error.message.to_s, "backtracks out of the transfer root"
    end
  end

  # A forwarded absolute name is read below the transfer root, as stock's server
  # reads it (issue 276): `/hello.txt` is `hello.txt` of the source, and `//sub/`
  # is the contents of `sub`.
  def test_a_forwarded_absolute_name_is_read_below_the_root
    with_trees do |source, dest, _|
      list = write_list("/hello.txt\n//sub/\n")
      push(source, dest, options(FilesFrom.parse_argument(":#{list}")), 31)

      assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
      assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
      assert File.exists?(File.join(dest, "sub", "deep", "more.txt"))
    end
  end

  # A list *file* is cleaned the way rsync cleans it, so the same names are
  # accepted from a file as from any other list this side reads itself.
  def test_a_list_file_may_name_dot_dot_and_absolute_paths
    names = FilesFrom.parse_all("../hello.txt\n/sub/nested.txt\n")

    assert_equal ["hello.txt", "sub/nested.txt"], names.map(&.path)
  end

  # ---- a list the peer cannot open ----------------------------------------

  # Stock rsync's server exits 1 here ("failed to open files-from file"), and a
  # client below protocol 31 sees only a closed stream.
  def test_a_missing_remote_list_stops_the_run
    with_trees do |source, dest, _|
      missing = File.join(File.dirname(source), "no-such-list")
      @refused = true
      # The server exits 1 before it writes a single name, so this side reads a
      # stream that ends: the same shape stock rsync's own client meets.
      assert_raises(Exception) do
        push(source, dest, options(FilesFrom.parse_argument(":#{missing}")), 31)
      end
    end
  end

  # ---- incremental recursion ----------------------------------------------

  # A chunked push with a remote list: the names arrive first — they are what
  # the first chunk is built from — and only then does the first chunk go out.
  # From there it is the ordinary chunked push of a list in hand, split one
  # chunk per directory.
  def test_a_chunked_push_reads_the_forwarded_names_before_its_first_chunk
    with_trees do |source, dest, list|
      transfer = options(FilesFrom.parse_argument(":#{list}"))
      sender = push(source, dest, transfer, 31, inc_recurse: true)

      assert_equal selected_tree(source), trees(dest)
      assert sender.chunks_written > 1, "expected the list to be split into chunks"
    end
  end

  # And a chunked pull: no name crosses the connection at all, so the chunks
  # are the ordinary ones a stock sender writes.
  def test_a_chunked_pull_of_a_remote_list
    with_trees do |source, dest, list|
      transfer = options(FilesFrom.parse_argument(":#{list}"))
      receiver = pull(source, dest, transfer, 31, inc_recurse: true)

      assert_equal selected_tree(source), trees(dest)
      assert receiver.chunks_received.positive?
    end
  end

  # A list this side holds is forwarded to the remote sender instead, NUL
  # separated and ended by an empty name — raw below protocol 31 and inside a
  # data frame from it, which is the mirror of the push case above.
  def test_a_local_list_is_forwarded_at_every_protocol
    [27, 30, 31].each do |protocol|
      with_trees do |source, dest, _|
        names = FilesFrom.parse_all("hello.txt\nsub/\n")
        transfer = options(nil, listed: true)
        argv = ServerArgs.build(transfer, :receiver, sources: ["#{source}/"],
          host: FAKE_HOST, protocol: protocol)
        child = Transport::Child.new(argv)
        begin
          receiver = Receiver.new(handshake(child, protocol, false), transfer, dest, names: names, sources: ["#{source}/"])
          receiver.run
        ensure
          finish(child, "at protocol #{protocol}:")
        end

        assert_equal selected_tree(source), trees(dest), "at protocol #{protocol}"
      end
    end
  end

  # A delete transfer on top of a forwarded list: the sender's rules go out
  # first, and only then does it start reading the names, which is the order
  # both ends depend on.
  #
  # What is deleted follows the list, as it does for stock rsync: a directory
  # the list asked for has its extraneous names removed, and one it never
  # named — the transfer root here, which `-R` keeps out of the list — is left
  # alone.
  def test_a_push_with_a_remote_list_and_deletes
    with_trees do |source, dest, list|
      File.write(File.join(dest, "stale.txt"), "old\n")
      Dir.mkdir_p(File.join(dest, "sub"))
      File.write(File.join(dest, "sub", "gone.txt"), "old\n")
      transfer = Options.new(recursive: true, preserve_times: true,
        preserve_perms: true, preserve_links: true, relative: true,
        files_from: true, files_from_source: FilesFrom.parse_argument(":#{list}"),
        del: DeleteMode::Before, ssh_prog: fake_shell)

      push(source, dest, transfer, 31)

      refute File.exists?(File.join(dest, "sub", "gone.txt")),
        "a directory the list named should have lost its extraneous name"
      assert File.exists?(File.join(dest, "stale.txt")),
        "a name outside every listed directory is not the list's to delete"
    end
  end

  # ---- helpers ------------------------------------------------------------

  # The options a caller that follows rsync's own implication passes:
  # `--files-from` implies `-R` (`relative`), and `-r` is explicit because `-a`
  # alone stops implying it once a list is in play (`options.c`: `if (recurse
  # == 1) recurse = 0`, which leaves an explicit `-r` standing).
  private def options(source : FilesFrom::Source?,
                      from0 : Bool = false,
                      listed : Bool = false) : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      preserve_links: true, relative: true, from0: from0,
      files_from: listed || !source.nil?, files_from_source: source,
      ssh_prog: fake_shell)
  end

  # The remote shell stand-in: it drops the host name and runs the rest of the
  # command here, so the far end is a real rsync process over real pipes.
  private def fake_shell : String
    @fake_shell ||= begin
      path = File.join(Dir.tempdir, "openrsync-fakessh-#{Random::Secure.hex(4)}")
      File.write(path, "#!/bin/sh\nshift\nexec \"$@\"\n")
      File.chmod(path, 0o755)
      path
    end
  end

  private def push(source : String, dest : String, transfer : Options,
                   protocol : Int32, inc_recurse : Bool = false) : Sender
    asks = inc_recurse && ServerArgs.asks_for_inc_recurse?(transfer, protocol,
      TransferRole::Sender)
    argv = ServerArgs.build(transfer, :sender, sources: ["#{source}/"], sink: dest,
      host: FAKE_HOST, protocol: protocol, inc_recurse: asks)
    child = Transport::Child.new(argv)
    begin
      session = handshake(child, protocol, asks)
      sender = Sender.new(session, transfer, ["#{source}/"])
      sender.run
      sender
    ensure
      finish(child)
    end
  end

  private def pull(source : String, dest : String, transfer : Options,
                   protocol : Int32, inc_recurse : Bool = false) : Receiver
    asks = inc_recurse && ServerArgs.asks_for_inc_recurse?(transfer, protocol,
      TransferRole::Receiver)
    argv = ServerArgs.build(transfer, :receiver, sources: ["#{source}/"],
      host: FAKE_HOST, protocol: protocol, inc_recurse: asks)
    child = Transport::Child.new(argv)
    begin
      session = handshake(child, protocol, asks)
      receiver = Receiver.new(session, transfer, dest, sources: ["#{source}/"])
      receiver.run
      receiver
    ensure
      finish(child)
    end
  end

  private def handshake(child : Transport::Child, protocol : Int32,
                        asks : Bool) : Session
    session = Session.new(Wire.new(child), local_version: protocol,
      inc_recurse_requested: asks)
    Handshake.client(session)
    session
  end

  # Closes the peer's input and insists it exited cleanly with nothing to say.
  # A spec that expects the run to be refused sets `@refused`, because then the
  # peer is expected to fail too and the original exception is the diagnosis.
  private def finish(child : Transport::Child, label : String = "") : Nil
    child.close_write
    stderr = child.stderr.gets_to_end
    status = child.wait(60.seconds)
    return if @refused

    assert_equal 0, status, "#{label} rsync exited #{status}: #{stderr}"
    assert_equal "", stderr
  end

  private def write_list(text : String) : String
    root = @root
    raise "no fixture tree" unless root

    path = File.join(root, "list-#{Random::Secure.hex(3)}")
    File.write(path, text)
    path
  end

  # The fixture tree, a destination, and a list naming part of it.
  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-filesfrom-#{Random::Secure.hex(5)}")
    Dir.mkdir_p(root)
    @root = root
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      {
        "hello.txt"         => "hello\n",
        "empty.txt"         => "",
        "sub/nested.txt"    => NESTED_TEXT,
        "sub/deep/more.txt" => DEEP_TEXT,
      }.each do |name, content|
        path = File.join(source, name)
        Dir.mkdir_p(File.dirname(path))
        File.write(path, content)
      end
      File.symlink("hello.txt", File.join(source, "hello.link"))
      old = Time.unix(1_600_000_000)
      %w[. sub sub/deep].each { |dir| File.utime(old, old, File.join(source, dir)) }
      Dir.mkdir_p(dest)
      yield source, dest, write_list("hello.txt\nsub/\n")
    ensure
      FileUtils.rm_rf(root)
      @root = nil
    end
  end

  # What the default list asks for: `hello.txt` and everything under `sub/`.
  private def selected_tree(source : String) : Hash(String, String)
    trees(source).select do |name, _|
      name == "hello.txt" || name == "sub" || name.starts_with?("sub/")
    end
  end

  private def tree_names(root : String) : Array(String)
    names = trees(root).keys
    names.sort!
  end

  private def trees(root : String) : Hash(String, String)
    entries = {} of String => String
    prefix = root.ends_with?("/") ? root : "#{root}/"
    Dir.glob("#{prefix}**/*").sort!.each do |path|
      relative = path[prefix.size..]
      entries[relative] =
        if File.symlink?(path)
          "link:#{File.readlink(path)}"
        elsif File.directory?(path)
          "dir:#{(File.info(path).permissions.value & 0o777).to_s(8)}"
        else
          info = File.info(path)
          "file:#{(info.permissions.value & 0o777).to_s(8)}:#{info.modification_time.to_unix}:#{File.read(path)}"
        end
    end
    entries
  end

  # ---- a listing a chunked push prints for itself -------------------------

  # A chunked push prints its own `--list-only` listing now, and the lines are
  # the ones a receiving peer would print: the same tree, listed by this side's
  # own *receiver* from a stock sender, line for line and in the same order.
  #
  # Stock rsync's client prints nothing itself on a push — its receiving peer
  # prints, and those lines cross back over the message channel, where this core
  # keeps them bounded in `Wire#peer_messages` and no role turns one into a line
  # (which is why the CLI refuses `-i` on a push). So `Sender#listing_io` is the
  # only way a caller of a push sees its listing, and the peer's relayed copy is
  # the peer's own business rather than a second copy of this side's lines.
  def test_a_chunked_push_prints_the_listing_a_receiver_would
    [30, 31].each do |protocol|
      with_listing_trees do |source, dest|
        expected = captured_listing(source, dest, protocol)
        actual = pushed_listing(source, dest, protocol)

        refute_empty expected, "the reference listing printed nothing"
        assert_equal expected, actual,
          "the push's own listing differs from the one this side's receiver reads"
        assert_empty Dir.children(dest), "a listing created something at the destination"
      end
    end
  end

  # The tree the listing order has something to say about: a root file and two
  # directories, one of them with a directory below it, so a listing that
  # printed the chunks as they were written would put both directories ahead of
  # either directory's contents. No symlink: stock prints a link's target in
  # `--list-only` and this port's `Listing` prints its name alone, a divergence
  # of its own and not this test's subject.
  private def with_listing_trees(&)
    root = File.join(Dir.tempdir, "openrsync-listing-push-#{Random::Secure.hex(5)}")
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    begin
      {
        "root.txt"         => "root\n",
        "aaa/x.txt"        => "x\n",
        "aaa/nested/n.txt" => "n\n",
        "bbb/y.txt"        => "y\n",
      }.each do |name, content|
        path = File.join(source, name)
        Dir.mkdir_p(File.dirname(path))
        File.write(path, content)
      end
      old = Time.unix(1_600_000_000)
      %w[. aaa aaa/nested bbb].each { |dir| File.utime(old, old, File.join(source, dir)) }
      Dir.mkdir_p(dest)
      yield source, dest
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # `--list-only` with nothing else: both directions ask the stock peer for a
  # chunked list, so the only difference between the two runs is which role
  # this side plays.
  private def listing_options : Options
    Options.new(recursive: true, preserve_times: true, preserve_perms: true,
      list_only: true, ssh_prog: fake_shell)
  end

  # Stock rsync's own listing of the tree, captured through this side's
  # *receiving* role: a client receiver reads the chunks and prints them.
  private def captured_listing(source : String, dest : String,
                               protocol : Int32) : Array(String)
    transfer = listing_options
    asks = ServerArgs.asks_for_inc_recurse?(transfer, protocol,
      TransferRole::Receiver)
    argv = ServerArgs.build(transfer, :receiver, sources: ["#{source}/"],
      host: FAKE_HOST, protocol: protocol, inc_recurse: asks)
    child = Transport::Child.new(argv)
    listing = IO::Memory.new
    begin
      receiver = Receiver.new(handshake(child, protocol, asks), transfer, dest, sources: ["#{source}/"])
      receiver.listing_io = listing
      receiver.run
      assert receiver.chunks_received > 1, "the listing was not chunked"
    ensure
      finish(child, "at protocol #{protocol}:")
    end
    listing.to_s.lines.map(&.chomp)
  end

  # The same tree pushed, with the sender printing what it sends: a receiving
  # server creates nothing under `--list-only`, so the sink's own emptiness is
  # part of what the run proves.
  private def pushed_listing(source : String, dest : String,
                             protocol : Int32) : Array(String)
    transfer = listing_options
    asks = ServerArgs.asks_for_inc_recurse?(transfer, protocol,
      TransferRole::Sender)
    argv = ServerArgs.build(transfer, :sender, sources: ["#{source}/"], sink: dest,
      host: FAKE_HOST, protocol: protocol, inc_recurse: asks)
    child = Transport::Child.new(argv)
    listing = IO::Memory.new
    begin
      sender = Sender.new(handshake(child, protocol, asks), transfer,
        ["#{source}/"])
      sender.listing_io = listing
      sender.run
      assert sender.chunks_written > 1, "the push wrote its list as one chunk"
    ensure
      finish(child, "at protocol #{protocol}:")
    end
    listing.to_s.lines.map(&.chomp)
  end

  @root : String?
  @fake_shell : String?
  @refused : Bool = false
end

# The other half: a *stock rsync client* driving this port's server role with a
# list that lives on the server's own host, which is the arrangement
# `--files-from=:FILE` makes of a push (the receiving server forwards the
# names) and of a pull (the sending server reads them itself).
#
# The client reaches this shard the way it reaches a real peer: `--rsync-path`
# names a program, and a stand-in for ssh joins the remote words and hands them
# to a shell.
class ServerInteropFilesFromRemoteTest < Minitest::Test
  include OpenRsyncCrystalCore

  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  PROTOCOLS = [27, 30, 31]

  # A file big enough to span more than one literal run of a sender's chunking.
  NESTED_TEXT = "nested line\n" * 500

  @@server : String?

  def test_a_stock_client_pushes_with_a_list_on_this_host
    PROTOCOLS.each { |protocol| assert_stock_push(protocol) }
  end

  def test_a_stock_client_pulls_with_a_list_on_this_host
    PROTOCOLS.each { |protocol| assert_stock_pull(protocol) }
  end

  # The list file is this host's, so this side reads it — and cleans it the way
  # rsync cleans a list it reads, which is why a `..` entry still transfers the
  # file it names inside the source.
  def test_a_stock_client_pull_cleans_the_list_this_host_holds
    with_trees do |source, dest, program|
      list = File.join(File.dirname(source), "cleaned-list")
      File.write(list, "../hello.txt\n/sub/nested.txt\n")

      run_rsync(["-a", "-r", "--protocol=31", "-e", program,
                 "--rsync-path=#{server_binary}", "--files-from=:#{list}",
                 "host:#{source}/", "#{dest}/"])

      assert_equal ["hello.txt", "sub", "sub/nested.txt"], tree_names(dest)
    end
  end

  # A list the client holds and a pull with --no-relative: the names lose their
  # place, so this sender lists only their last components. Its parents must
  # not be sent, because stock's client refuses a name it did not ask for. The
  # same list with rsync's default of -R (which `--files-from` implies) keeps
  # the parents, as it always did.
  def test_a_stock_client_pull_of_a_no_relative_list_gets_no_parents
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, program|
        list = File.join(File.dirname(source), "no-relative-list")
        File.write(list, "sub/deep/more.txt\nsub/nested.txt\nhello.txt\n")

        run_rsync(["-r", "-t", "--no-inc-recursive", "--no-relative",
                   "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "--files-from=#{list}",
                   "host:#{source}/", "#{dest}/"])

        assert_equal ["hello.txt", "more.txt", "nested.txt"], tree_names(dest),
          "at protocol #{protocol}"
        assert_equal NESTED_TEXT, File.read(File.join(dest, "nested.txt"))
      end

      with_trees do |source, dest, program|
        list = File.join(File.dirname(source), "relative-list")
        File.write(list, "sub/deep/more.txt\nsub/nested.txt\nhello.txt\n")

        run_rsync(["-r", "-t", "--no-inc-recursive", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "--files-from=#{list}",
                   "host:#{source}/", "#{dest}/"])

        assert_equal ["hello.txt", "sub", "sub/deep", "sub/deep/more.txt", "sub/nested.txt"],
          tree_names(dest), "at protocol #{protocol}"
      end
    end
  end

  # A remote list that names a file this source does not have, under a
  # directory it does name (issue 240). With --delete-missing-args the sender
  # sends the name as a typeless entry, so the stock client deletes the copy it
  # holds, at every protocol and with and without the incremental walk. Without
  # the option the copy stays and the run is exit 23, and with
  # --ignore-missing-args it stays with exit 0.
  def test_a_stock_client_pull_deletes_a_missing_nested_name_the_list_names
    [{27, false}, {30, false}, {31, true}, {31, false}].each do |protocol, inc_recurse|
      inc = inc_recurse ? "--inc-recursive" : "--no-inc-recursive"
      with_trees do |source, dest, program|
        list = File.join(File.dirname(source), "missing-nested-list")
        File.write(list, "sub/nested.txt\nsub/gone\n")
        Dir.mkdir_p(File.join(dest, "sub"))
        File.write(File.join(dest, "sub", "gone"), "old\n")

        run_rsync(["-r", "-t", inc, "--delete-missing-args", "--protocol=#{protocol}",
                   "-e", program, "--rsync-path=#{server_binary}",
                   "--files-from=:#{list}", "host:#{source}/", "#{dest}/"])

        refute File.exists?(File.join(dest, "sub", "gone")),
          "at protocol #{protocol} #{inc}"
        assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
      end
    end
  end

  # The same list without --delete-missing-args keeps the copy and is exit 23;
  # with --ignore-missing-args it is exit 0, still keeping the copy.
  def test_a_missing_nested_name_without_delete_keeps_the_copy
    with_trees do |source, dest, program|
      list = File.join(File.dirname(source), "missing-nested-kept")
      File.write(list, "sub/nested.txt\nsub/gone\n")
      Dir.mkdir_p(File.join(dest, "sub"))
      File.write(File.join(dest, "sub", "gone"), "old\n")
      base = ["-r", "-t", "--no-inc-recursive", "--protocol=31", "-e", program,
              "--rsync-path=#{server_binary}", "--files-from=:#{list}",
              "host:#{source}/", "#{dest}/"]

      assert_equal 23, run_rsync_expecting_failure(base)
      assert File.exists?(File.join(dest, "sub", "gone"))

      run_rsync(["--ignore-missing-args"] + base)
      assert File.exists?(File.join(dest, "sub", "gone"))
    end
  end

  # A list that reaches one directory twice (issue 273): a name with its
  # contents and a name below it. The directory's contents go out once, so the
  # stock client at 30 and up does not refuse the list ("refusing flist for
  # cleared dir_ndx"), and the tree is the one a single walk makes.
  def test_a_stock_client_pull_of_a_list_that_reaches_a_directory_twice
    [{30, "--inc-recursive"}, {31, "--inc-recursive"}, {31, "--no-inc-recursive"}].each do |protocol, inc|
      ["sub\nsub/deep\n", "sub/deep\nsub\n"].each do |text|
        with_trees do |source, dest, program|
          list = File.join(File.dirname(source), "twice-list")
          File.write(list, text)

          run_rsync(["-r", "-t", inc, "--protocol=#{protocol}", "-e", program,
                     "--rsync-path=#{server_binary}", "--files-from=#{list}",
                     "host:#{source}/", "#{dest}/"])

          assert_equal ["sub", "sub/deep", "sub/deep/more.txt", "sub/nested.txt"],
            tree_names(dest), "at protocol #{protocol} #{inc} for #{text.inspect}"
        end
      end
    end
  end

  # A list that names a file the source does not have is exit 23, but it does
  # not stop the stock client's deletions (issue 274): the copy the list does
  # not name goes, as it does under stock's own sender.
  def test_a_stock_client_pull_deletes_past_a_missing_listed_name
    [27, 30, 31].each do |protocol|
      with_trees do |source, dest, program|
        list = File.join(File.dirname(source), "missing-listed")
        File.write(list, ".\ngone\n")
        File.write(File.join(dest, "extra.txt"), "old\n")

        status = run_rsync_expecting_failure(["-r", "-t", "--delete", "--protocol=#{protocol}",
                                              "-e", program, "--rsync-path=#{server_binary}",
                                              "--files-from=#{list}", "host:#{source}/", "#{dest}/"])

        assert_equal 23, status, "at protocol #{protocol}"
        refute File.exists?(File.join(dest, "extra.txt")), "at protocol #{protocol}"
        assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
      end
    end
  end

  # A name a stock client forwards with a leading slash, a doubled slash or both
  # is read below the transfer root, as stock's server reads it (issue 276). The
  # absolute path of a file outside the root names nothing under the root: it is
  # not sent, and the run ends with stock's exit 23.
  def test_a_stock_client_pull_reads_forwarded_names_with_extra_slashes_below_the_root
    [27, 30, 31].each do |protocol|
      with_trees do |source, dest, program|
        outside = File.join(File.dirname(source), "outside-secret")
        File.write(outside, "secret\n")
        list = File.join(File.dirname(source), "slash-list")
        File.write(list, "/hello.txt\n//sub/nested.txt\nsub//deep/\n#{outside}\n")

        status = run_rsync_expecting_failure(["-a", "--protocol=#{protocol}", "-e", program,
                                              "--rsync-path=#{server_binary}",
                                              "--files-from=#{list}", "host:#{source}/", "#{dest}/"])

        assert_equal 23, status, "at protocol #{protocol}"
        assert_equal "hello\n", File.read(File.join(dest, "hello.txt")), "at protocol #{protocol}"
        assert File.exists?(File.join(dest, "sub", "nested.txt")), "at protocol #{protocol}"
        assert File.exists?(File.join(dest, "sub", "deep", "more.txt")), "at protocol #{protocol}"
        refute File.exists?(File.join(dest, outside.lstrip('/'))), "at protocol #{protocol}"
      end
    end
  end

  # A stock client that asks for a chunked list is answered with one whole
  # list, because this server never announces `CF_INC_RECURSE` — and it still
  # forwards the names it was told to read.
  def test_a_stock_client_push_asking_for_chunks_still_gets_its_names
    [30, 31].each do |protocol|
      with_trees do |source, dest, program|
        list = File.join(File.dirname(source), "chunk-list")
        File.write(list, "hello.txt\nsub/\n")

        run_rsync(["-a", "-r", "--protocol=#{protocol}", "-e", program,
                   "--rsync-path=#{server_binary}", "--files-from=:#{list}",
                   "#{source}/", "host:#{dest}/"])

        assert_equal ["hello.txt", "sub", "sub/deep", "sub/deep/more.txt",
                      "sub/nested.txt"], tree_names(dest), "at protocol #{protocol}"
      end
    end
  end

  # A list the server cannot open is a command line it will not act on: rsync's
  # server exits 1 and the client reports a broken stream.
  def test_a_missing_list_on_this_host_fails_the_run
    with_trees do |source, dest, program|
      missing = File.join(File.dirname(source), "no-such-list")

      status = run_rsync_expecting_failure(["-a", "-r", "--protocol=31", "-e", program,
                                            "--rsync-path=#{server_binary}", "--files-from=:#{missing}",
                                            "#{source}/", "host:#{dest}/"])

      refute_equal 0, status, "the client should have failed the run"
      assert_empty Dir.children(dest)
    end
  end

  private def assert_stock_push(protocol : Int32) : Nil
    with_trees do |source, dest, program|
      list = File.join(File.dirname(source), "push-list")
      File.write(list, "hello.txt\nsub/\n")

      run_rsync(["-a", "-r", "--protocol=#{protocol}", "-e", program,
                 "--rsync-path=#{server_binary}", "--files-from=:#{list}",
                 "#{source}/", "host:#{dest}/"])

      assert_equal selected_names, tree_names(dest), "at protocol #{protocol}"
      assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
      assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
    end
  end

  private def assert_stock_pull(protocol : Int32) : Nil
    with_trees do |source, dest, program|
      list = File.join(File.dirname(source), "pull-list")
      File.write(list, "hello.txt\nsub/\n")

      run_rsync(["-a", "-r", "--protocol=#{protocol}", "-e", program,
                 "--rsync-path=#{server_binary}", "--files-from=:#{list}",
                 "host:#{source}/", "#{dest}/"])

      assert_equal selected_names, tree_names(dest), "at protocol #{protocol}"
      assert_equal "hello\n", File.read(File.join(dest, "hello.txt"))
      assert_equal NESTED_TEXT, File.read(File.join(dest, "sub", "nested.txt"))
    end
  end

  private def selected_names : Array(String)
    ["hello.txt", "sub", "sub/deep", "sub/deep/more.txt", "sub/nested.txt"]
  end

  private def tree_names(root : String) : Array(String)
    names = [] of String
    prefix = root.ends_with?("/") ? root : "#{root}/"
    Dir.glob("#{prefix}**/*").each { |path| names << path[prefix.size..] }
    names.sort
  end

  # This shard's server role as a program, built once per run: the client is
  # then talking to the library and not to a second implementation of it.
  private def server_binary : String
    @@server ||= build_server
  end

  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-filesfrom-bin-#{Random::Secure.hex(6)}")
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

  # A tree to transfer, a destination, and the stand-in shell.
  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-filesfrom-srv-#{Random::Secure.hex(5)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    program = File.join(root, "shell")
    File.write(program, STAND_IN)
    File.chmod(program, 0o755)
    begin
      {
        "hello.txt"         => "hello\n",
        "sub/nested.txt"    => NESTED_TEXT,
        "sub/deep/more.txt" => "deeper\n",
      }.each do |name, content|
        path = File.join(source, name)
        Dir.mkdir_p(File.dirname(path))
        File.write(path, content)
      end
      Dir.mkdir_p(dest)
      yield source, dest, program
    ensure
      FileUtils.rm_rf(root)
    end
  end

  # Runs stock rsync as a client and insists on a clean exit with nothing on
  # its diagnostics.
  private def run_rsync(argv : Array(String)) : String
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    status = Process.run("rsync", argv, output: output, error: diagnostics)
    unless status.success?
      raise Error.new("rsync exited #{status.exit_code}: #{output}\n#{diagnostics}")
    end
    assert_equal "", diagnostics.to_s, "the client complained on stderr"
    output.to_s
  end

  # The same, for a run that is expected to fail.
  private def run_rsync_expecting_failure(argv : Array(String)) : Int32
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    status = Process.run("rsync", argv, output: output, error: diagnostics)
    status.exit_code
  end
end
