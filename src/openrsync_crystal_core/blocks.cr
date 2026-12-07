# Copyright (c) 2019 Kristaps Dzonsons <kristaps@bsd.lv>
# Copyright (c) 2024, Klara, Inc.
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

module OpenRsyncCrystalCore
  # One block of the list the receiver sends to describe the file it already
  # has, ported from `struct blk`: the piece's offset and length in the
  # receiver's file plus the two checksums the sender compares against.
  class Blk
    # Offset of the block in the receiver's file.
    getter offs : Int64

    # Index of the block within its set.
    getter idx : Int32

    # Length of the block: the set's block length, except for a short final
    # block.
    getter len : Int32

    # The fast checksum, which travels on the wire as a plain 32-bit integer.
    getter chksum_short : UInt32

    # The strong (MD4) checksum, truncated to the set's checksum length.
    getter chksum_long : Bytes

    def initialize(@offs : Int64, @idx : Int32, @len : Int32,
                   @chksum_short : UInt32, @chksum_long : Bytes)
    end
  end

  # The receiver's block list for a single file: how the copy it already has
  # is cut up, and the checksums of every piece. Ported from
  # `struct blkset`, which is what `blk_recv()` fills in and what the
  # sender's matcher consumes.
  #
  # There is no append mode: a set built from an ack carries no blocks only
  # because the list has not been read yet, so the C's branches for "no blocks
  # because we are appending" have no counterpart.
  class BlkSet
    # Length of the block prologue and ack, in bytes: block count, block
    # length, checksum length, remainder, each a 32-bit integer.
    ACK_SIZE = 16

    # Longest strong checksum the protocol allows (`CSUM_LENGTH_PHASE2`).
    # The digest itself is 16 bytes, so this is also its full length.
    MAX_CSUM = 16

    # Number of blocks.
    getter blksz : Int32

    # Bytes per block, except the last.
    getter len : Int32

    # Bytes of strong checksum kept for each block.
    getter csum : Int32

    # Length of the last block when it is shorter than #len, else zero.
    getter rem : Int32

    # The blocks, in order. Empty for the prologue-only set that
    # `.from_ack` and `.read_ack` produce, and shorter than #blksz for the
    # partially read set `BlkSetReader#block_set` hands out, exactly as the C's
    # list starts as a bare `calloc`ed header and fills in block by block.
    getter blks : Array(Blk)

    # Total size of the data the blocks describe.
    getter size : Int64

    def initialize(@blksz : Int32, @len : Int32, @csum : Int32, @rem : Int32,
                   @blks : Array(Blk) = [] of Blk, size : Int64? = nil)
      raise ArgumentError.new("negative block count #{@blksz}") if @blksz < 0
      raise ArgumentError.new("negative block length #{@len}") if @len < 0
      raise ArgumentError.new("negative remainder #{@rem}") if @rem < 0
      unless 0 <= @csum <= MAX_CSUM
        raise ArgumentError.new("checksum length #{@csum} is out of range")
      end
      @blks.each_with_index do |blk, i|
        unless blk.idx == i
          raise ArgumentError.new("block #{i} is labelled #{blk.idx}")
        end
        raise ArgumentError.new("block #{i} is empty") unless blk.len > 0
        unless blk.chksum_long.size == @csum
          raise ArgumentError.new("block #{i} has a #{blk.chksum_long.size}-byte checksum, " \
                                  "set says #{@csum}")
        end
      end

      @size = size || @blks.sum(0_i64, &.len.to_i64)
    end

    # Builds the 16-byte prologue the sender prefixes a file's data with:
    # block count, block length, checksum length, remainder. Ported from
    # `blk_recv_ack()`, which names the same layout from the sender's side.
    #
    # The C version also takes the file index, but only to keep the signature
    # symmetrical with its call site; it never looks at it, so neither do we.
    def ack_bytes : Bytes
      int_bytes(@blksz) + int_bytes(@len) + int_bytes(@csum) + int_bytes(@rem)
    end

    # Reads the same 16 bytes back off the wire. Ported from `blk_send_ack()`
    # and keeps its checks: block count and length must be non-negative, a
    # non-zero block length must exceed the remainder, and the checksum length
    # must fit in a digest.
    def self.read_ack(wire : Wire) : self
      from_ack(wire.read_bytes(ACK_SIZE))
    rescue IO::EOFError
      raise ProtocolError.new("hangup awaiting block ack")
    end

    # Decodes a 16-byte block ack, as #read_ack would have read it.
    def self.from_ack(bytes : Bytes) : self
      unless bytes.size == ACK_SIZE
        raise ProtocolError.new("block ack is #{bytes.size} bytes, expected #{ACK_SIZE}")
      end

      blksz = unpack_size(bytes, 0)
      len = unpack_size(bytes, 4)
      csum = unpack_size(bytes, 8)
      rem = unpack_size(bytes, 12)

      if len != 0 && rem >= len
        raise ProtocolError.new("block remainder #{rem} is not shorter than block size #{len}")
      end
      if csum > MAX_CSUM
        raise ProtocolError.new("checksum length #{csum} is longer than #{MAX_CSUM} bytes")
      end

      new(blksz, len, csum, rem)
    end

    # Decodes one 32-bit size out of a buffer, rejecting negatives exactly as
    # `io_unbuffer_size()` does.
    private def self.unpack_size(bytes : Bytes, pos : Int32) : Int32
      value = IO::ByteFormat::LittleEndian.decode(Int32, bytes[pos, 4])
      raise ProtocolError.new("negative block ack value #{value}") if value < 0

      value
    end

    private def int_bytes(value : Int32) : Bytes
      unsigned = value.unsafe_as(UInt32)
      Bytes.new(4) { |i| ((unsigned >> (8 * i)) & 0xff).to_u8 }
    end
  end

  # Reads one file's block list: the prologue (block count, block length,
  # checksum length, remainder) followed by each block's fast checksum as a
  # 32-bit integer and its strong checksum as #BlkSet#csum raw bytes.
  #
  # This is the reading half of `blk_recv()`, which the sender runs over the
  # list the receiver sends. The C version is re-entrant because `iobuf` hands
  # it a non-blocking view of a socket and it has to give up mid-message;
  # `Wire` blocks instead, so the steps below always complete and the end of
  # the list is the block count rather than "no data right now". No `iobuf`
  # also means no re-packing and no allocation hint taken from the peer: the
  # block array grows as blocks arrive, so a peer claiming four billion
  # blocks costs nothing until it actually sends them.
  class BlkSetReader
    # Where the reader is in the list: the C's `enum send_dl_state` restricted
    # to the states `blk_recv()` uses.
    enum State
      # The prologue has not been read yet.
      Meta
      # Past the prologue, reading blocks.
      Blocks
      # Every block has been read.
      Done
    end

    # Current state.
    getter state : State

    # Name used in error messages.
    getter path : String

    # Number of blocks the prologue declared, valid once #read_meta has run.
    getter blksz : Int32

    # Block length from the prologue.
    getter len : Int32

    # Strong checksum length from the prologue.
    getter csum : Int32

    # Remainder from the prologue.
    getter rem : Int32

    # Blocks read so far.
    getter blks : Array(Blk)

    # Offset of the next block in the receiver's file.
    getter offs : Int64

    @wire : Wire
    @idx : Int32

    def initialize(@wire : Wire, @path = "")
      @state = State::Meta
      @blksz = 0
      @len = 0
      @csum = 0
      @rem = 0
      @blks = [] of Blk
      @offs = 0_i64
      @idx = 0
    end

    # Reads and validates the prologue. Idempotent once it has run.
    def read_meta : Nil
      return unless @state.meta?

      read_prologue
      @state = State::Blocks
      @idx = 0
    end

    # Reads the next block, or returns nil when the list is complete. This is
    # one turn of the C's `for (j = *blkidx; j < s->blksz; j++)` loop.
    def read_block : Blk?
      read_meta
      if @idx >= @blksz
        @state = State::Done
        return
      end

      blk = read_one
      @blks << blk
      @idx += 1
      @state = State::Done if @idx == @blksz
      blk
    end

    # Reads every remaining block.
    def read_blocks : Nil
      until @state.done?
        read_block
      end
    end

    # Reads the whole list and returns it.
    def read : BlkSet
      read_meta
      read_blocks
      block_set
    end

    # The set as read so far. The C hands back its partially filled set from
    # every call, with the total size only set once the list is complete.
    def block_set : BlkSet
      BlkSet.new(@blksz, @len, @csum, @rem, @blks.dup,
        @state.done? ? @offs : 0_i64)
    end

    private def read_prologue : Nil
      @blksz = @wire.read_size
      @len = @wire.read_size
      @csum = @wire.read_size
      @rem = @wire.read_size

      if !@rem.zero? && @rem >= @len
        raise ProtocolError.new("#{@path}: block remainder #{@rem} is greater " \
                                "than block size #{@len}")
      end
      if @blksz > 0 && @len.zero?
        raise ProtocolError.new("#{@path}: #{@blksz} blocks of zero length")
      end
      if @csum > BlkSet::MAX_CSUM
        raise ProtocolError.new("#{@path}: checksum length #{@csum} is longer " \
                                "than #{BlkSet::MAX_CSUM} bytes")
      end
    rescue IO::EOFError
      raise ProtocolError.new("#{@path}: hangup awaiting block prologue")
    end

    private def read_one : Blk
      fast = @wire.read_int.unsafe_as(UInt32)
      strong = @wire.read_bytes(@csum)
      length = (@idx == @blksz - 1 && !@rem.zero?) ? @rem : @len
      blk = Blk.new(@offs, @idx, length, fast, strong)
      @offs += length
      blk
    rescue IO::EOFError
      raise ProtocolError.new("#{@path}: hangup awaiting block information")
    end
  end

  # The sender's delta matcher: given the file it wants to send and the block
  # list the receiver built from the copy it already has, walk the file and
  # describe what to send. Ported from `blk_match()` and its helper
  # `blk_find()`; the mmap that the C reads through is an in-memory #Bytes
  # image here, so a file cannot be truncated underneath us and the C's
  # `BLK_IOFAIL` path has no counterpart.
  #
  # The output is a sequence of #Step, one per C call: the literal bytes
  # before the next match, then that match's token. `-(idx + 1)` means "the
  # receiver already has block `idx`" and a zero token ends the file.
  class BlkMatcher
    # One `blk_match()` result: the literal run to send and the block token
    # that follows it. Either may be empty: the C sends a zero-length data
    # segment when a match sits exactly where the previous one ended, and the
    # final step is a zero-length literal with the end-of-file token.
    struct Step
      # Bytes of the sender's file to send first. May be empty.
      getter literal : Bytes

      # `-(idx + 1)` for a matched block, `0` at end of file.
      getter token : Int32

      def initialize(@literal : Bytes, @token : Int32)
      end

      # Index of the block this step matches, or nil for the end of file.
      def index : Int32?
        idx = -(token + 1)
        idx >= 0 ? idx : nil
      end

      # Whether this is the end-of-file token.
      def terminator? : Bool
        token.zero?
      end

      # The token that tells the receiver to copy block `idx` out of its own
      # file.
      def self.token_for(idx : Int32) : Int32
        -(idx + 1)
      end
    end

    # Offset in the sender's file the walk has reached.
    getter offs : Int32

    # Bytes the walk has sent as literals, the C's `st->dirty`.
    getter dirty : Int64

    # Bytes accounted for, literals plus matched blocks, `st->total`.
    getter total : Int64

    # Bytes covered by matches, the C's `sess->total_matched`.
    getter matched : Int64

    @data : Bytes
    @blocks : BlkSet
    @seed : Int32
    @path : String
    @lengths : Set({UInt32, Int32})
    @digests : Hash({UInt32, Int32, UInt128}, Blk)
    @seed_bytes : Bytes
    @rolling : RollingChecksum
    @hint : Int32
    @done : Bool

    # Prepares the two lookups the C keeps in `struct blktab`: the set of
    # (fast checksum, length) pairs that have any candidate, and a map from a
    # candidate's strong checksum to the earliest block carrying it.
    #
    # Keying on the length as well as the fast checksum means a window whose
    # length matches no block costs nothing, and hashing only happens when
    # some block of that length shares the fast sum. The digest map then makes
    # the strong comparison a single lookup instead of a scan: a hostile block
    # list can make thousands of blocks share one fast sum, and the C (and the
    # old port) walked every one of them for every offset. The earliest block
    # wins, exactly as the in-index-order scan did.
    def initialize(@blocks : BlkSet, @data : Bytes, @seed : Int32,
                   @path = "")
      if @blocks.blksz > 0 && @blocks.blks.size != @blocks.blksz
        raise ArgumentError.new("#{@path}: block set has #{@blocks.blks.size} " \
                                "of #{@blocks.blksz} blocks")
      end
      @offs = 0
      @dirty = 0_i64
      @total = 0_i64
      @matched = 0_i64
      @lengths = Set({UInt32, Int32}).new
      @digests = Hash({UInt32, Int32, UInt128}, Blk).new
      @seed_bytes = Checksum.seed_bytes(@seed)
      @blocks.blks.each do |blk|
        @lengths.add({blk.chksum_short, blk.len})
        key = {blk.chksum_short, blk.len, digest_key(blk.chksum_long, @blocks.csum)}
        @digests[key] = blk unless @digests.has_key?(key)
      end
      @rolling = RollingChecksum.new
      @hint = 0
      @done = false
    end

    # Whether the walk has reached end of file.
    def done? : Bool
      @done
    end

    # Produces the next operation, as one call to the C's `blk_match()`
    # produces one (data segment, token) pair.
    def next_step : Step
      raise Error.new("#{@path}: block matching is finished") if @done

      if @data.size > 0 && @blocks.blksz > 0
        match_step
      else
        whole_file_step
      end
    end

    # Runs the whole file through the matcher.
    def steps : Array(Step)
      result = [] of Step
      loop do
        step = next_step
        result << step
        break if step.terminator?
      end
      result
    end

    # An empty file, or a receiver with no blocks: everything is a literal.
    private def whole_file_step : Step
      @dirty = @data.size.to_i64
      @total = @data.size.to_i64
      @done = true
      Step.new(@data, 0)
    end

    private def match_step : Step
      # Stop searching at the length of the file minus the size of the last
      # block: an incremental hash inside the last block is pointless, since
      # if it does not match there, it does not match.
      stop = @data.size + 1 - @blocks.blks.last.len
      last = @offs
      i = 0

      while @offs < stop
        blk = find(i.zero?)
        if blk.nil?
          @offs += 1
          i += 1
          next
        end

        size = @offs - last
        @dirty += size
        @total += size
        @total += blk.len
        @matched += blk.len
        @offs += blk.len
        @hint = blk.idx + 1
        return Step.new(@data[last, size], Step.token_for(blk.idx))
      end

      # Flush what is left and stop.
      size = @data.size - last
      @dirty += size
      @total += size
      @done = true
      Step.new(@data[last, size], 0)
    end

    # Looks for a block matching the window at the current offset, sliding the
    # rolling checksum one byte when nothing matches. Returns the block, or nil
    # after sliding.
    private def find(recompute : Bool) : Blk?
      remain = @data.size - @offs
      size = Math.min(remain, @blocks.len)

      if recompute
        # `hash_fast()`, and the same sums #RollingChecksum needs to carry the
        # window forward.
        @rolling = RollingChecksum.of(@data[@offs, size])
      end
      sum = @rolling.value

      if blk = matched_block(size, sum)
        return blk
      end

      # Nothing matched: drop the first byte of the window and, if there is
      # one, pull in the next byte.
      tail = @offs + size < @data.size
      @rolling.slide(@data[@offs], tail ? @data[@offs + size] : nil, size)
      nil
    end

    # Checks one window against the hint and then the table, hashing it at
    # most once. Only a window whose fast sum and length reach some block is
    # hashed at all; the digest then either matches the hint (which keeps the
    # C's precedence) or names an existing candidate, and either way the walk
    # stays linear in the file even when the block list is hostile.
    private def matched_block(size : Int32, sum : UInt32) : Blk?
      hint = @hint < @blocks.blksz ? @blocks.blks[@hint] : nil
      hint_possible = false
      if hint
        hint_possible = hint.chksum_short == sum && hint.len == size
      end
      return unless hint_possible || @lengths.includes?({sum, size})

      digest = window_digest(size)
      return hint if hint && hint_possible && strong_match?(digest, hint)

      @digests[{sum, size, digest_key(digest, @blocks.csum)}]?
    end

    # The seed-suffixed strong digest of the window at #offs. Built directly
    # from the cached seed bytes so the hot path does not allocate a fresh
    # seed buffer per call; the result is identical to `Checksum.block`.
    private def window_digest(size : Int32) : Bytes
      md4 = MD4.new
      md4.update(@data[@offs, size])
      md4.update(@seed_bytes)
      md4.final
    end

    # Packs the first `csum` bytes of a strong checksum into one map key.
    # Only those bytes are compared, so a short checksum must not let its
    # untouched tail split two otherwise equal keys.
    private def digest_key(digest : Bytes, csum : Int32) : UInt128
      key = 0_u128
      csum.times do |i|
        key |= digest[i].to_u128 << (8 * i)
      end
      key
    end

    # Whether the strong checksum of the window is the one the block carries,
    # compared over the set's checksum length.
    private def strong_match?(digest : Bytes, blk : Blk) : Bool
      digest[0, @blocks.csum] == blk.chksum_long
    end
  end
end
