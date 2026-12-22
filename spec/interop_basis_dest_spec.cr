require "./spec_helper"
require "file_utils"
require "socket"

# The alternate basis directories against stock rsync 3.5.0, in both roles.
#
# What is pinned here is what a unit spec cannot show: that a matching copy in
# `--compare-dest` leaves the destination without the name, that `--copy-dest`
# copies it without a byte crossing and `--link-dest` links it (same inode, same
# device, one more link count), that a copy which differs becomes the basis of a
# delta rather than being transferred whole, that `--delete` sees neither copy,
# and that a directory the caller named is never written to by either role.
#
# The fixtures are built so a delta has something to find: `payload.bin` is a
# mebibyte of pseudo-random bytes, so a block matches only where the copy holds
# the same bytes. A "changed" copy replaces a run in the middle and carries an
# older stamp, which is what makes the quick check fail and the transfer happen.
class InteropBasisDestTest < Minitest::Test
  # The protocols the directories are exercised at: below 30 nothing about them
  # changes, and above 31 nothing does either.
  PROTOCOLS = [30, 31]

  # The file a delta is measured on, and how much of it a "changed" copy
  # replaces. Both are big enough that the block list has real work to do and
  # small enough to keep the suite quick.
  PAYLOAD_SIZE   = 1_048_576
  CHANGED_BYTES  =     4_096
  CHANGED_OFFSET =   500_000

  # The stamp every fixture file carries, in whole seconds so that a protocol-31
  # list describes exactly what the file holds. A copy that is meant to agree
  # carries it too.
  STAMP = Time.unix(1_600_000_000)

  # The other stamp, for a copy that is meant to look stale.
  OLD_STAMP = Time.unix(1_500_000_000)

  # A stock client reaches this shard the way it reaches a real peer, through
  # `--rsync-path` and a stand-in for ssh that joins the remote words and hands
  # them to a shell. `spec/support/rsync_server.cr` is this library's own server
  # entry point, so what the client talks to is the code under test.
  STAND_IN = "#!/bin/sh\nhost=\"$1\"; shift\nexec /bin/sh -c \"$*\"\n"

  @@server : String?
  @@payload : Bytes?
  @@changed_payload : Bytes?

  # A copy that agrees with the sender's file leaves the destination without the
  # name at all: no data, no copy, no link, and nothing of the sender's in the
  # sink.
  def test_compare_dest_leaves_a_matching_file_absent
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis)
        before = snapshot(basis)

        stats = pull(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Compare,
          basis), protocol)

        refute File.exists?(File.join(dest, "payload.bin")),
          "a file the basis already held was written into the sink"
        assert_equal "hello\n", File.read(File.join(dest, "hello.txt")),
          "a file no basis held was not transferred"
        assert_equal 0, stats.matched,
          "the sender matched data the basis was supposed to answer for"
        assert stats.peer_sent < PAYLOAD_SIZE // 2,
          "the peer sent #{stats.peer_sent} bytes for files the basis already held"
        assert_equal before, snapshot(basis), "the basis directory was changed"
      end
    end
  end

  # A copy that differs is not transferred whole: it is the basis of a delta, so
  # only the part that differs crosses, and the destination still ends up with
  # the sender's bytes rather than the copy's.
  def test_compare_dest_builds_a_delta_from_a_changed_copy
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis, changed: true)
        before = snapshot(basis)

        stats = pull(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Compare,
          basis), protocol)

        target = File.join(dest, "payload.bin")
        assert File.file?(target), "the sink did not get the file the basis only partly held"
        assert_equal payload, File.read(target).to_slice
        assert stats.matched > PAYLOAD_SIZE // 2,
          "the sender matched #{stats.matched} bytes, so the copy was not the delta's basis"
        assert stats.unmatched > 0, "no literal data crossed, so nothing differed"
        assert stats.unmatched <= CHANGED_BYTES + 65_536,
          "#{stats.unmatched} bytes crossed for a #{CHANGED_BYTES}-byte change"
        assert_equal before, snapshot(basis), "the delta was written into the basis directory"
      end
    end
  end

  # `--copy-dest` puts a copy in the destination: a file of its own, sharing
  # nothing with the basis, and nothing of the sender's data crossing for it.
  def test_copy_dest_copies_a_matching_file_locally
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis)
        before = snapshot(basis)

        stats = pull(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Copy,
          basis), protocol)

        target = File.join(dest, "payload.bin")
        assert File.file?(target), "the copy never reached the sink"
        assert_equal payload, File.read(target).to_slice
        refute_same_file File.join(basis, "payload.bin"), target
        assert_equal 1, OpenRsyncCrystalCore::FileIdentity.links(target),
          "the copy is a link, not a copy"
        assert_equal 0, stats.matched,
          "the sender matched data the basis was supposed to answer for"
        assert stats.peer_sent < PAYLOAD_SIZE // 2,
          "the peer sent #{stats.peer_sent} bytes for a file copied from the basis"
        assert_equal before, snapshot(basis), "the basis directory was changed"
      end
    end
  end

  def test_copy_dest_builds_a_delta_from_a_changed_copy
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis, changed: true)
        before = snapshot(basis)

        stats = pull(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Copy,
          basis), protocol)

        target = File.join(dest, "payload.bin")
        assert_equal payload, File.read(target).to_slice
        assert stats.matched > PAYLOAD_SIZE // 2,
          "the sender matched #{stats.matched} bytes, so the copy was not the delta's basis"
        assert stats.unmatched > 0, "no literal data crossed, so nothing differed"
        assert_equal before, snapshot(basis), "the delta was written into the basis directory"
      end
    end
  end

  # `--link-dest` makes the destination a second name for the basis file: same
  # inode, same device, one more link count, and not a byte of data on the wire.
  def test_link_dest_links_a_matching_file
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis)
        before = snapshot(basis)

        stats = pull(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Link,
          basis), protocol)

        target = File.join(dest, "payload.bin")
        copy = File.join(basis, "payload.bin")
        assert File.file?(target), "the link never reached the sink"
        assert_same_file copy, target
        assert_equal 2, OpenRsyncCrystalCore::FileIdentity.links(copy),
          "the copy gained no link"
        assert_equal payload, File.read(target).to_slice
        assert_equal 0, stats.matched,
          "the sender matched data the basis was supposed to answer for"
        assert stats.peer_sent < PAYLOAD_SIZE // 2,
          "the peer sent #{stats.peer_sent} bytes for a file linked from the basis"
        # The only thing that changed about the basis is the link count, which
        # is what linking means: nothing was written to it.
        assert_equal before.merge({"payload.bin" => linked(before["payload.bin"])}),
          snapshot(basis)
      end
    end
  end

  # A copy that differs cannot be linked: the destination would hold the wrong
  # bytes, so it is transferred with the copy as the delta's basis instead, and
  # the basis keeps its single link and its own contents.
  def test_link_dest_transfers_when_the_copy_differs
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis, changed: true)
        before = snapshot(basis)

        stats = pull(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Link,
          basis), protocol)

        target = File.join(dest, "payload.bin")
        assert_equal payload, File.read(target).to_slice
        refute_same_file File.join(basis, "payload.bin"), target
        assert stats.matched > PAYLOAD_SIZE // 2,
          "the sender matched #{stats.matched} bytes, so the copy was not the delta's basis"
        assert_equal before, snapshot(basis), "the basis directory was changed"
      end
    end
  end

  # The metadata of a linked file has to agree, because a hard link cannot be
  # given one without changing the copy too. A copy that agrees in content and
  # stamp but not in permissions is copied instead of linked - stock rsync's own
  # answer, measured with a basis file of mode 0600 against a source of 0644.
  def test_link_dest_copies_when_the_permissions_disagree
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis)
        File.chmod(File.join(basis, "payload.bin"), 0o600)
        before = snapshot(basis)

        pull(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Link, basis),
          protocol)

        target = File.join(dest, "payload.bin")
        refute_same_file File.join(basis, "payload.bin"), target,
          "a copy whose permissions differ was linked"
        assert_equal payload, File.read(target).to_slice
        assert_equal 0o644, File.info(target).permissions.value & 0o777,
          "the copy the sink was given does not carry the sender's mode"
        assert_equal before, snapshot(basis), "the basis directory was changed"
      end
    end
  end

  # A stale copy of its own does not stop the sink from being linked to the
  # basis: the directory's copy is what the run compares against.
  def test_link_dest_replaces_a_stale_destination_copy_with_a_link
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis)
        stale = File.join(dest, "payload.bin")
        File.write(stale, Bytes.new(PAYLOAD_SIZE, 0x21_u8))
        File.utime(OLD_STAMP, OLD_STAMP, stale)

        pull(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Link, basis),
          protocol)

        assert_same_file File.join(basis, "payload.bin"), stale
        assert_equal payload, File.read(stale).to_slice
      end
    end
  end

  # `--delete` sees the sink, not the caller's directories: a name only the
  # basis holds is not one the sink holds, so it is neither created nor deleted,
  # and the sink's own extra name still goes.
  def test_delete_leaves_the_basis_directories_alone
    {
      OpenRsyncCrystalCore::BaseMode::Compare => false,
      OpenRsyncCrystalCore::BaseMode::Copy    => true,
      OpenRsyncCrystalCore::BaseMode::Link    => true,
    }.each do |mode, lands|
      PROTOCOLS.each do |protocol|
        with_trees do |source, dest, basis|
          copy_into_basis(source, basis)
          before = snapshot(basis)
          File.write(File.join(dest, "stale.txt"), "extra\n")

          stats = pull(source, dest, basis_options(mode, basis, delete: true), protocol)

          refute File.exists?(File.join(dest, "stale.txt")),
            "--delete missed the sink's own extra name under #{mode}"
          assert_equal 1, stats.deleted_files, "for #{mode}"
          assert_equal lands, File.exists?(File.join(dest, "payload.bin")),
            "a file only the basis holds was #{lands ? "not made" : "made"} under #{mode}"
          if lands
            # A copy or a link is what the run made; only a link shows up in the
            # directory the caller named.
            expected = mode.link? ? before.merge({"payload.bin" => linked(before["payload.bin"])}) : before
            assert_equal expected, snapshot(basis), "the delete run changed the basis"
          else
            assert_equal before, snapshot(basis), "the delete run changed the basis"
          end
        end
      end
    end
  end

  # `--checksum` makes the content decisive, but it does not make the stamp
  # irrelevant: a copy that agrees in content and not in its stamp is still
  # transferred (a delta that matches every block, so nothing literal crosses),
  # and one that agrees in both is left absent. Both are stock rsync 3.5.0's own
  # answers, measured; the other direction - the same stamp and other content -
  # is a transfer rather than "up to date".
  def test_checksum_decides_the_content_but_not_the_stamp
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis)

        stats = pull(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Compare,
          basis, checksum: true), protocol)

        refute File.exists?(File.join(dest, "payload.bin")),
          "a copy that agrees in content and stamp was written into the sink"
        assert_equal 0, stats.matched,
          "the sender matched data the basis was supposed to answer for"
      end

      with_trees do |source, dest, basis|
        copy_into_basis(source, basis)
        File.utime(OLD_STAMP, OLD_STAMP, File.join(basis, "payload.bin"))

        stats = pull(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Compare,
          basis, checksum: true), protocol)

        assert File.file?(File.join(dest, "payload.bin")),
          "a copy whose stamp differs was left absent under --checksum"
        assert_equal payload, File.read(File.join(dest, "payload.bin")).to_slice
        assert stats.matched > PAYLOAD_SIZE // 2,
          "the delta did not match the blocks of a copy that agrees in content"
      end

      with_trees do |source, dest, basis|
        copy_into_basis(source, basis)
        File.write(File.join(basis, "payload.bin"), changed_payload)
        stamp(File.join(basis, "payload.bin"))
        before = snapshot(basis)

        stats = pull(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Compare,
          basis, checksum: true), protocol)

        assert File.file?(File.join(dest, "payload.bin")),
          "a copy with other content was called up to date under --checksum"
        assert_equal payload, File.read(File.join(dest, "payload.bin")).to_slice
        assert stats.unmatched > 0, "no data crossed for content that differs"
        assert_equal before, snapshot(basis), "the basis directory was changed"
      end
    end
  end

  # `-i` says nothing about a file an alternate basis directory answered for:
  # nothing of the sender's reaches the sink for one, and stock rsync 3.5.0
  # prints no line for it under any of the three families, even the two that
  # leave a copy or a link behind.
  def test_itemize_prints_nothing_for_a_file_the_basis_answered_for
    {
      OpenRsyncCrystalCore::BaseMode::Compare,
      OpenRsyncCrystalCore::BaseMode::Copy,
      OpenRsyncCrystalCore::BaseMode::Link,
    }.each do |mode|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis)

        lines = pull_itemized(source, dest, basis_options(mode, basis), 31)

        refute lines.any?(&.ends_with?("payload.bin")),
          "the itemized report claimed a file the basis answered for: #{lines}"
        assert lines.any?(&.ends_with?("hello.txt")),
          "the itemized report left out a file that was transferred: #{lines}"
      end
    end
  end

  # A fifo or a socket in a basis directory is a copy of the node the sender
  # describes when it is the same kind of node with the attributes this run
  # preserves (issue 188). It has no contents to compare: `--compare-dest` leaves
  # the name absent and `--link-dest` hard-links the node, as stock rsync 3.5.0
  # does at 27, 29, 30 and 31 (measured). A node of another kind, or one whose
  # mode differs under `-p`, is made anew.
  NODE_PROTOCOLS = [27, 29, 30, 31]

  def test_compare_and_link_dest_settle_a_node_the_basis_holds
    {"pipe" => "fifo", "sock" => "socket"}.each do |name, kind|
      NODE_PROTOCOLS.each do |protocol|
        {OpenRsyncCrystalCore::BaseMode::Compare, OpenRsyncCrystalCore::BaseMode::Link}.each do |mode|
          with_trees do |source, dest, basis|
            make_node(File.join(source, name), kind, 0o644)
            make_node(File.join(basis, name), kind, 0o644)

            pull(source, dest, basis_options(mode, basis, specials: true), protocol)

            target = File.join(dest, name)
            case mode
            when OpenRsyncCrystalCore::BaseMode::Compare
              assert_nil node_type(target),
                "#{kind} at #{name} the basis held was made in the sink under #{mode} at #{protocol}"
            else
              assert_equal kind_type(kind), node_type(target),
                "#{kind} at #{name} was not linked under #{mode} at #{protocol}"
              assert_same_file File.join(basis, name), target
              assert_equal 2, OpenRsyncCrystalCore::FileIdentity.links(target)
            end
            assert_equal kind_type(kind), node_type(File.join(basis, name)),
              "the basis node was changed under #{mode} at #{protocol}"
          end
        end
      end
    end
  end

  # A node that the basis holds with another kind, or with a mode `-p` does not
  # accept, is not a copy: the sink gets the node the sender describes, made
  # anew and not linked to the basis one.
  def test_a_node_the_basis_holds_as_another_kind_or_mode_is_made_anew
    [
      {"pipe", "socket", 0o644},
      {"sock", "fifo", 0o644},
      {"pipe", "fifo", 0o600},
    ].each do |name, basis_kind, basis_mode|
      NODE_PROTOCOLS.each do |protocol|
        with_trees do |source, dest, basis|
          source_kind = name == "pipe" ? "fifo" : "socket"
          make_node(File.join(source, name), source_kind, 0o644)
          make_node(File.join(basis, name), basis_kind, basis_mode)

          pull(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Link, basis,
            specials: true), protocol)

          target = File.join(dest, name)
          assert_equal kind_type(source_kind), node_type(target),
            "#{source_kind} at #{name} was not made at #{protocol}"
          refute_same_file File.join(basis, name), target
        end
      end
    end
  end

  # A basis entry that is a link is never followed: a node it points at outside
  # the basis directory is not a copy, so nothing is linked to it and nothing is
  # written through it.
  def test_a_node_reached_through_a_basis_link_is_not_a_copy
    [OpenRsyncCrystalCore::BaseMode::Compare, OpenRsyncCrystalCore::BaseMode::Link].each do |mode|
      PROTOCOLS.each do |protocol|
        with_trees do |source, dest, basis|
          outside = File.join(File.dirname(basis), "outside")
          Dir.mkdir_p(outside)
          make_node(File.join(source, "pipe"), "fifo", 0o644)
          make_node(File.join(outside, "pipe"), "fifo", 0o644)
          File.symlink(File.join(outside, "pipe"), File.join(basis, "pipe"))
          stamp(File.join(outside, "pipe"))

          pull(source, dest, basis_options(mode, basis, specials: true), protocol)

          target = File.join(dest, "pipe")
          assert_equal File::Type::Pipe, node_type(target),
            "the node was not made in the sink under #{mode} at #{protocol}"
          refute_same_file File.join(outside, "pipe"), target
          assert_equal File::Type::Pipe, node_type(File.join(outside, "pipe")),
            "the node outside the basis directory was changed"
          assert File.symlink?(File.join(basis, "pipe")), "the basis link was changed"
        end
      end
    end
  end

  # What `-i` prints for a node the basis settles: nothing, under either family
  # that settles it, as stock rsync 3.5.0 prints nothing (measured). A node that
  # is made anew is itemized as any new node is.
  def test_itemize_prints_nothing_for_a_node_the_basis_answered_for
    {OpenRsyncCrystalCore::BaseMode::Compare, OpenRsyncCrystalCore::BaseMode::Link}.each do |mode|
      with_trees do |source, dest, basis|
        make_node(File.join(source, "pipe"), "fifo", 0o644)
        make_node(File.join(basis, "pipe"), "fifo", 0o644)

        lines = pull_itemized(source, dest, basis_options(mode, basis, specials: true), 31)

        refute lines.any?(&.ends_with?(" pipe")),
          "the itemized report claimed a node the basis answered for: #{lines}"
      end
    end
  end

  # A node the basis holds that does not settle its name is made anew, and `-i`
  # reports the difference from that basis node the way stock rsync 3.5.0 does
  # (measured): a local change with the checksum slot, and the mode or the stamp
  # when they disagree. A basis of another kind is compared the same way.
  def test_itemize_names_a_node_made_over_a_basis_node_by_what_differs
    {
      {0o600, 1_600_000_000_i64, "cSc..p..... pipe"},
      {0o644, 1_500_000_000_i64, "cSc.t...... pipe"},
    }.each do |basis_mode, basis_time, line|
      with_trees do |source, dest, basis|
        make_node(File.join(source, "pipe"), "fifo", 0o644)
        make_node(File.join(basis, "pipe"), "fifo", basis_mode)
        File.utime(Time.unix(basis_time), Time.unix(basis_time), File.join(basis, "pipe"))

        lines = pull_itemized(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Compare,
          basis, specials: true), 31)

        assert_includes lines, line, "mode #{basis_mode} time #{basis_time}: stock's line for the node was not made: #{lines}"
      end
    end
  end

  # A dry run decides what it would do and changes nothing: no copy, no link,
  # and nothing written into the directory the caller named.
  def test_a_dry_run_links_and_copies_nothing
    [OpenRsyncCrystalCore::BaseMode::Link, OpenRsyncCrystalCore::BaseMode::Copy].each do |mode|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis)
        before = snapshot(basis)

        pull(source, dest, basis_options(mode, basis, dry_run: true), 31)

        refute File.exists?(File.join(dest, "payload.bin")),
          "a dry run wrote #{mode} into the sink"
        assert_equal before, snapshot(basis), "a dry run changed the basis directory"
      end
    end
  end

  # A symlink is compared, copied and linked the same way a file is: its target
  # is the whole of what the entry describes, and a link can be hard-linked.
  def test_a_matching_link_is_compared_copied_and_linked
    {
      OpenRsyncCrystalCore::BaseMode::Compare => :absent,
      OpenRsyncCrystalCore::BaseMode::Copy    => :copied,
      OpenRsyncCrystalCore::BaseMode::Link    => :linked,
    }.each do |mode, outcome|
      PROTOCOLS.each do |protocol|
        with_trees do |source, dest, basis|
          copy_into_basis(source, basis)
          stamp_link(File.join(basis, "link"))

          pull(source, dest, basis_options(mode, basis), protocol)

          target = File.join(dest, "link")
          case outcome
          when :absent
            refute File.symlink?(target),
              "a link the basis already held was made in the sink under #{mode}"
          when :copied
            assert File.symlink?(target), "the link was not made under #{mode}"
            assert_equal "hello.txt", File.readlink(target)
            refute_same_file File.join(basis, "link"), target
          when :linked
            assert_same_file File.join(basis, "link"), target
            assert_equal 2, OpenRsyncCrystalCore::FileIdentity.links(target),
              "the link gained no second name"
          end
          assert_equal "hello.txt", File.readlink(File.join(basis, "link")),
            "the basis link was changed"
        end
      end
    end
  end

  # Three families at once is not a search order with three meanings: it is a
  # command line stock rsync refuses, and this side refuses it too.
  def test_a_second_family_is_refused_by_the_command_line_reader
    error = assert_raises(OpenRsyncCrystalCore::Error) do
      OpenRsyncCrystalCore::ServerArgv.parse(
        ["--server", "-r", "--link-dest", "/old", "--copy-dest", "/older", ".", "dest/"])
    end
    assert_includes error.message.to_s, "--copy-dest"
  end

  # A directory that is not there is not a refusal. Stock rsync prints one line
  # for it, makes the transfer without it and exits 0, and so does this side as
  # the receiver: the line is in its problems, and the file arrives whole since
  # no copy stands in for it.
  def test_a_pull_with_a_basis_directory_that_is_not_there_is_a_notice
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        missing = File.join(File.dirname(basis), "nope")

        problems = pull_problems(source, dest,
          basis_options(OpenRsyncCrystalCore::BaseMode::Link, missing), protocol)

        assert_equal ["--link-dest arg does not exist: #{missing}"], problems,
          "for protocol #{protocol}"
        assert_equal payload, File.read(File.join(dest, "payload.bin")).to_slice,
          "the transfer did not go on without the directory (protocol #{protocol})"
      end
    end
  end

  # The same run with this side as the server: stock rsync as the client prints
  # the line on its stderr, where the server's message to it lands, and the
  # transfer is made the same way.
  def test_a_push_with_a_basis_directory_that_is_not_there_is_a_notice
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        missing = File.join(File.dirname(basis), "nope")

        _, diagnostics = run_rsync_streams(["-a", "--stats", "--link-dest", missing,
                                            "--protocol=#{protocol}", "-e", stand_in,
                                            "--rsync-path=#{server_binary}",
                                            "#{source}/", "host:#{dest}/"])

        assert_equal "--link-dest arg does not exist: #{missing}\n", diagnostics,
          "for protocol #{protocol}"
        assert_equal payload, File.read(File.join(dest, "payload.bin")).to_slice,
          "the transfer did not go on without the directory (protocol #{protocol})"
      end
    end
  end

  # A name the peer sent is spent inside the caller's directory and nowhere
  # else: a link planted there does not become a way to describe a file outside
  # it, and the transfer simply gets no basis from it.
  def test_a_link_planted_in_the_basis_directory_is_not_a_basis
    with_trees do |source, dest, basis|
      secret = File.join(File.dirname(basis), "secret.bin")
      File.write(secret, Bytes.new(PAYLOAD_SIZE, 0x33_u8))
      File.symlink(secret, File.join(basis, "payload.bin"))

      stats = pull(source, dest, basis_options(OpenRsyncCrystalCore::BaseMode::Compare,
        basis), 31)

      assert File.file?(File.join(dest, "payload.bin")),
        "the file was left absent for a basis that was only a link"
      assert_equal payload, File.read(File.join(dest, "payload.bin")).to_slice
      assert_equal 0, stats.matched, "the planted link was offered to the peer as a basis"
    end
  end

  # The client role's other direction: this side pushes and a stock rsync
  # receives, so the directories travel on the peer's command line and the
  # peer's own generator is what links. That the link really happens is what
  # proves the forwarding put them there.
  def test_a_push_to_a_stock_receiver_links_from_the_basis_directory
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis)
        before = snapshot(basis)
        options = basis_options(OpenRsyncCrystalCore::BaseMode::Link, basis)
        argv = OpenRsyncCrystalCore::ServerArgs.build(options, :sender,
          sink: dest, protocol: protocol)

        run_client(argv, protocol) do |session|
          OpenRsyncCrystalCore::Sender.new(session, options, ["#{source}/"]).run
        end

        target = File.join(dest, "payload.bin")
        assert File.file?(target), "the peer never received the file"
        assert_same_file File.join(basis, "payload.bin"), target
        assert_equal payload, File.read(target).to_slice
        assert_equal before.merge({"payload.bin" => linked(before["payload.bin"])}),
          snapshot(basis), "the basis directory was changed"
      end
    end
  end

  # The server role: a stock client pushes with `--link-dest` on the command
  # line it builds, and this side's receiving server honours it. The client's own
  # statistics are what says the data did not cross.
  def test_a_push_from_a_stock_client_links_from_the_basis_directory
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis)
        before = snapshot(basis)

        output = run_rsync(["-a", "--stats", "--link-dest", basis,
                            "--protocol=#{protocol}", "-e", stand_in,
                            "--rsync-path=#{server_binary}",
                            "#{source}/", "host:#{dest}/"])

        target = File.join(dest, "payload.bin")
        assert_same_file File.join(basis, "payload.bin"), target
        assert_equal 2, OpenRsyncCrystalCore::FileIdentity.links(File.join(basis, "payload.bin"))
        assert_equal 0, stat(output, "Matched data"),
          "the client says its sender matched data the basis answered for"
        assert stat(output, "Literal data") < PAYLOAD_SIZE // 2,
          "the client says it sent #{stat(output, "Literal data")} bytes for a " \
          "file the server linked"
        assert_equal before.merge({"payload.bin" => linked(before["payload.bin"])}),
          snapshot(basis), "the basis directory was changed"
      end
    end
  end

  # And the same server role under `--compare-dest`, where the sink is left
  # without the names the basis already holds.
  def test_a_push_from_a_stock_client_leaves_a_compared_file_absent
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis)
        before = snapshot(basis)

        output = run_rsync(["-a", "--stats", "--compare-dest", basis,
                            "--protocol=#{protocol}", "-e", stand_in,
                            "--rsync-path=#{server_binary}",
                            "#{source}/", "host:#{dest}/"])

        refute File.exists?(File.join(dest, "payload.bin")),
          "a file the basis already held was written into the sink"
        assert_equal 0, stat(output, "Matched data"),
          "the client says its sender matched data the basis answered for"
        assert_equal before, snapshot(basis), "the basis directory was changed"
      end
    end
  end

  # A push is the direction where the client's own sender does the work, so a
  # copy that differs is measured from what its sender reports: the data that
  # matched a block of the basis never crossed.
  def test_a_push_from_a_stock_client_deltas_against_the_basis_directory
    PROTOCOLS.each do |protocol|
      with_trees do |source, dest, basis|
        copy_into_basis(source, basis, changed: true)
        before = snapshot(basis)

        output = run_rsync(["-a", "--stats", "--link-dest", basis,
                            "--protocol=#{protocol}", "-e", stand_in,
                            "--rsync-path=#{server_binary}",
                            "#{source}/", "host:#{dest}/"])

        target = File.join(dest, "payload.bin")
        assert File.file?(target), "the sink did not get the file"
        assert_equal payload, File.read(target).to_slice
        assert stat(output, "Matched data") > PAYLOAD_SIZE // 2,
          "the client's sender matched #{stat(output, "Matched data")} bytes, so " \
          "the server offered it no basis from the directory"
        assert_equal before, snapshot(basis), "the basis directory was changed"
      end
    end
  end

  # --- the harness -------------------------------------------------------------

  # The options a receiving run is given: what `-a` asks for, plus the directory
  # family under test.
  private def basis_options(mode : OpenRsyncCrystalCore::BaseMode, *dirs : String,
                            delete : Bool = false, checksum : Bool = false,
                            dry_run : Bool = false, specials : Bool = false)
    OpenRsyncCrystalCore::Options.new(recursive: true, preserve_times: true,
      preserve_perms: true, preserve_links: true, specials: specials, alt_base_mode: mode,
      basedir: dirs.to_a, checksum: checksum,
      dry_run: dry_run ? OpenRsyncCrystalCore::DryRun::Full : OpenRsyncCrystalCore::DryRun::Disabled,
      del: delete ? OpenRsyncCrystalCore::DeleteMode::Before : OpenRsyncCrystalCore::DeleteMode::None)
  end

  # One pull whose problems are returned: the lines this side reports about the
  # run that are not errors, such as a basis directory that is not there.
  private def pull_problems(source : String, dest : String,
                            options : OpenRsyncCrystalCore::Options,
                            protocol : Int32) : Array(String)
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["#{source}/"], protocol: protocol)
    problems = [] of String
    run_client(argv, protocol) do |session|
      receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"])
      receiver.run
      problems = receiver.problems
    end
    problems
  end

  # One pull whose itemized report is captured, for the lines it prints.
  private def pull_itemized(source : String, dest : String,
                            options : OpenRsyncCrystalCore::Options,
                            protocol : Int32) : Array(String)
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["#{source}/"], protocol: protocol)
    report = IO::Memory.new
    run_client(argv, protocol) do |session|
      receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"])
      receiver.itemize_io = report
      receiver.run
    end
    report.to_s.lines
  end

  # One pull from a stock rsync sender, with this side's receiver answering.
  private def pull(source : String, dest : String,
                   options : OpenRsyncCrystalCore::Options,
                   protocol : Int32) : OpenRsyncCrystalCore::TransferStats
    argv = OpenRsyncCrystalCore::ServerArgs.build(options, :receiver,
      sources: ["#{source}/"], protocol: protocol)
    stats = nil
    run_client(argv, protocol) do |session|
      receiver = OpenRsyncCrystalCore::Receiver.new(session, options, dest, sources: ["#{source}/"])
      receiver.run
      stats = receiver.stats
    end
    stats || raise "the receiver never ran"
  end

  private def run_client(argv : Array(String), protocol : Int32, &) : Nil
    child = OpenRsyncCrystalCore::Transport::Child.new(argv)
    session = OpenRsyncCrystalCore::Session.new(OpenRsyncCrystalCore::Wire.new(child),
      local_version: protocol)
    OpenRsyncCrystalCore::Handshake.client(session)
    yield session
    child.close_write
    # Read the peer's diagnostics to EOF first: it closes them as it exits, and
    # waiting first would close the stream under us.
    stderr = child.stderr.gets_to_end
    status = child.wait(30.seconds)
    assert_equal 0, status, "rsync exited #{status}: #{stderr}"
    assert_equal "", stderr
  end

  # Runs stock rsync as a client and insists on a clean exit. The output is
  # returned because `--stats` is how a spec sees that a delta happened.
  private def run_rsync(argv : Array(String)) : String
    output, diagnostics = run_rsync_streams(argv)
    assert_equal "", diagnostics, "the client complained on stderr"
    output
  end

  # Runs stock rsync as a client and returns what it printed on each stream,
  # for a run that is expected to say something on stderr.
  private def run_rsync_streams(argv : Array(String)) : {String, String}
    output = IO::Memory.new
    diagnostics = IO::Memory.new
    process = Process.new("rsync", argv, output: output, error: diagnostics)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    status = select
    when result = finished.receive
      result
    when timeout(2.minutes)
      process.terminate(graceful: false)
      raise OpenRsyncCrystalCore::Error.new("rsync did not finish: #{argv}")
    end

    unless status.success?
      raise OpenRsyncCrystalCore::Error.new(
        "rsync exited #{status.exit_code}: #{output}\n#{diagnostics}")
    end
    {output.to_s, diagnostics.to_s}
  end

  # One of rsync's `--stats` numbers, with the thousands separators it prints.
  private def stat(output : String, label : String) : Int64
    matched = output.match(/#{label}: ([\d,]+) bytes/)
    return 0_i64 unless matched

    matched[1].gsub(",", "").to_i64
  end

  private def stand_in : String
    root = File.join(Dir.tempdir, "openrsync-basis-standin-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    program = File.join(root, "stand-in")
    File.write(program, STAND_IN)
    File.chmod(program, 0o755)
    at_exit { FileUtils.rm_rf(root) }
    program
  end

  private def server_binary : String
    @@server ||= build_server
  end

  private def build_server : String
    root = File.join(Dir.tempdir, "openrsync-server-bin-#{Random::Secure.hex(6)}")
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

  # A source, a destination and a directory for the basis, all under a root of
  # their own.
  private def with_trees(&)
    root = File.join(Dir.tempdir, "openrsync-basis-#{Random::Secure.hex(6)}")
    Dir.mkdir_p(root)
    source = File.join(root, "source")
    dest = File.join(root, "dest")
    basis = File.join(root, "basis")
    begin
      build_source(source)
      Dir.mkdir_p(dest)
      Dir.mkdir_p(basis)
      yield source, dest, basis
    ensure
      FileUtils.rm_rf(root)
    end
  end

  private def build_source(root : String) : Nil
    Dir.mkdir_p(File.join(root, "sub"))
    File.write(File.join(root, "hello.txt"), "hello\n")
    File.write(File.join(root, "payload.bin"), payload)
    File.write(File.join(root, "sub", "nested.txt"), "nested line\n" * 500)
    File.symlink("hello.txt", File.join(root, "link"))
    stamp(File.join(root, "hello.txt"))
    stamp(File.join(root, "payload.bin"))
    stamp(File.join(root, "sub", "nested.txt"))
    stamp_link(File.join(root, "link"))
    stamp(File.join(root, "sub"))
    stamp(root)
  end

  # The basis directory a run measures: a copy of the one file these specs are
  # about, and a link whose stamp is older than the source's, so it never
  # matches and the ordinary path makes it. `changed: true` replaces the run in
  # the middle of the copy as well, which is what makes the quick check fail and
  # the copy good only as a delta basis.
  private def copy_into_basis(source : String, basis : String, changed : Bool = false) : Nil
    File.symlink("hello.txt", File.join(basis, "link"))

    if changed
      File.write(File.join(basis, "payload.bin"), changed_payload)
      File.utime(OLD_STAMP, OLD_STAMP, File.join(basis, "payload.bin"))
    else
      File.copy(File.join(source, "payload.bin"), File.join(basis, "payload.bin"))
      stamp(File.join(basis, "payload.bin"))
    end

    stamp_link(File.join(basis, "link"), OLD_STAMP)
    stamp(basis)
  end

  private def stamp(path : String, at : Time = STAMP) : Nil
    File.utime(at, at, path)
  end

  # Stamps a link's own stamp rather than its target's: `File.utime` follows a
  # link, so the same call the receiving side makes is what gives the fixture a
  # link with a stamp of its own.
  private def stamp_link(path : String, at : Time = STAMP) : Nil
    times = uninitialized LibC::Timespec[2]
    times[0] = LibC::Timespec.new(tv_sec: at.to_unix, tv_nsec: at.nanosecond)
    times[1] = times[0]
    LibC.utimensat(LibC::AT_FDCWD, path, times, LibC::AT_SYMLINK_NOFOLLOW)
  end

  # A mebibyte of bytes that repeat nowhere, so a block matches only where a
  # copy holds the same bytes.
  private def payload : Bytes
    @@payload ||= begin
      bytes = Bytes.new(PAYLOAD_SIZE)
      seed = 0x2545_f491_4f6c_dd1d_u64
      bytes.size.times do |index|
        seed = seed &* 6364136223846793005_u64 &+ 1442695040888963407_u64
        bytes[index] = ((seed >> 33) & 0xff).to_u8
      end
      bytes
    end
  end

  # The same file with a run of it replaced, which is what a "changed" copy
  # holds: the blocks around the run still match, so a delta has work to do.
  private def changed_payload : Bytes
    @@changed_payload ||= begin
      bytes = payload.dup
      bytes[CHANGED_OFFSET, CHANGED_BYTES].fill(0x5a_u8)
      bytes
    end
  end

  # What a directory holds, in the terms "nothing wrote to it" is measured in:
  # every name's own identity, link count, mode, stamp and content.
  private def snapshot(dir : String) : Hash(String, String)
    entries = {} of String => String
    prefix = "#{dir}/"
    Dir.glob("#{prefix}**/*", match: File::MatchOptions.glob_default |
                                     File::MatchOptions::DotFiles).sort!.each do |path|
      relative = path[prefix.size..]
      info = File.info(path, follow_symlinks: false)
      device, inode = OpenRsyncCrystalCore::FileIdentity.of(path)
      body =
        if info.symlink?
          "link:#{File.readlink(path)}"
        elsif info.directory?
          "dir"
        else
          "file:#{File.read(path)}"
        end
      entries[relative] = "#{device}:#{inode}:#{OpenRsyncCrystalCore::FileIdentity.links(path)}:" \
                          "#{info.permissions.value & 0o7777}:#{info.modification_time.to_unix}:#{body}"
    end
    entries
  end

  # A snapshot entry with one more link count, which is the only change a link
  # into the directory is allowed to make.
  private def linked(entry : String) : String
    device, inode, count, rest = entry.split(':', 4)
    "#{device}:#{inode}:#{count.to_i + 1}:#{rest}"
  end

  # A fifo or a socket at `path`, with the mode given. A socket is made by
  # binding one and closing it, which leaves the node in place.
  private def make_node(path : String, kind : String, mode : Int32) : Nil
    if kind == "fifo"
      assert_equal 0, LibC.mkfifo(path, mode.to_u16)
    else
      UNIXServer.new(path).close(delete: false)
    end
    File.chmod(path, mode)
    stamp(path)
  end

  # The type of the node at `path`, without following a link, or nil when
  # nothing is there.
  private def node_type(path : String) : File::Type?
    File.info?(path, follow_symlinks: false).try(&.type)
  end

  private def kind_type(kind : String) : File::Type
    kind == "fifo" ? File::Type::Pipe : File::Type::Socket
  end

  private def assert_same_file(expected : String, actual : String) : Nil
    assert_equal OpenRsyncCrystalCore::FileIdentity.of(expected),
      OpenRsyncCrystalCore::FileIdentity.of(actual),
      "#{actual} is not the same file as #{expected}"
  end

  private def refute_same_file(unexpected : String, actual : String,
                               message : String? = nil) : Nil
    refute OpenRsyncCrystalCore::FileIdentity.of(unexpected) ==
           OpenRsyncCrystalCore::FileIdentity.of(actual),
      message || "#{actual} is the same file as #{unexpected}"
  end
end
