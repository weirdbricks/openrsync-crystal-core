# Copyright (c) Kristaps Dzonsons <kristaps@bsd.lv>
# Copyright (c) 2019 Florian Obser <florian@openbsd.org>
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
  # The intake half of `Receiver`: what an answer's tokens are read through
  # and where their bytes go. Split out of receiver.cr to keep that file
  # walkable; this reopens the same class, so everything here is as private
  # to `Receiver` as it was before the split.
  class Receiver
    # The copy an answer's block tokens copy from: the destination file as it
    # stood when the answer arrived, read one block at a time.
    #
    # The C reads the basis through an mmap and this port used to read the
    # whole file into one `Bytes`, which refuses anything at or above 2 GiB.
    # A token names exactly one block, so one block is all that has to be
    # held, and the buffer below is reused for every token of the file. Its
    # size comes from the prologue, which BlkSet checks against
    # MAX_BLOCK_LEN before anything is allocated from it.
    private class Basis
      # Length of the copy, as it was when the answer arrived.
      getter size : Int64

      @reader : Chunks::Reader?
      @buffer : Bytes

      # Whether the copy stopped being the file the sums were built from: a
      # block the answer names lies inside what this side announced, but not
      # inside what can be read now. Nothing more is read from it, and the
      # file's answer is only consumed (see `Receiver#write_tokens`).
      getter? stale = false

      # *offered* is the length of the copy the block sums described, which
      # this side measured when it asked: a block the copy cannot serve is the
      # peer's claim and a protocol error, unless the copy is now shorter than
      # that and the block was inside it, which is a copy that changed under
      # the run. Without it every block outside the copy is the peer's.
      def initialize(path : String, blocks : BlkSet, noatime : Bool = false,
                     vetted : Bool? = nil, @offered : Int64? = nil)
        # A set whose blocks claim no length can be parsed off the wire (the
        # C's ack reader accepts it), but no block of it can be served: the
        # remainder would read past a buffer sized to zero. Refuse it here,
        # before anything reads the basis, rather than where the ack is
        # parsed, which the goldens keep lenient.
        if blocks.blksz > 0 && blocks.len.zero?
          raise ProtocolError.new("#{path}: #{blocks.blksz} offered blocks of zero length")
        end

        # A symlink is not a copy to build on: the transfer replaces it, and
        # following it would let a link in the sink steer this read outside.
        # A caller that just proved the name is a plain file says so with
        # *vetted*, which is what saves the second look; anything else is
        # looked up here, one `lstat` answering both halves.
        copy = vetted.nil? ? File.info?(path, follow_symlinks: false).try(&.file?) || false : vetted
        reader = if blocks.blksz.zero? || !copy
                   nil
                 else
                   open_reader(path, noatime)
                 end

        @reader = reader
        @size = reader ? reader.size : 0_i64
        @buffer = Bytes.new(Math.max(blocks.len, 1))
      end

      # The copy, or nothing when it is gone: a name that vanished between the
      # request and its answer is a copy that changed, not a failed run.
      private def open_reader(path : String, noatime : Bool) : Chunks::Reader?
        Chunks::Reader.new(path, noatime)
      rescue File::Error
        nil
      end

      # Block `index` of the set, read out of the basis, or nil once the copy
      # has changed under the answer. A block the copy cannot fill is the peer's
      # claim and a protocol error, exactly as it was when the basis was one
      # image, unless the copy is now shorter than what this side offered and
      # the block lies inside that offer: that copy shrank, vanished or was
      # replaced by a link since the sums were built, and the basis is `stale?`,
      # which the caller turns into a file to ask for again.
      def block(blocks : BlkSet, index : Int32, name : String) : Bytes?
        length = index == blocks.blksz - 1 && blocks.rem > 0 ? blocks.rem : blocks.len
        offset = index.to_i64 * blocks.len
        return if @stale

        reader = @reader
        cut = false
        if reader && offset + length <= @size
          read = reader.read(offset, @buffer[0, length])
          return @buffer[0, length] if read >= length

          cut = true
        end

        offered = @offered
        unless offered && (cut || @size < offered) && offset + length <= offered
          raise ProtocolError.new("#{name}: block #{index} lies outside the local copy")
        end

        @stale = true
        nil
      end

      def close : Nil
        @reader.try(&.close)
      end
    end

    # The sink a dry run's bytes go to, and the one an answer this side cannot
    # write is read into: they are thrown away as they arrive. Nothing bounds
    # the length by what the list said (see #write_tokens): a file that grows
    # while it is sent is longer than its entry, and its answer has to be read
    # to the end all the same.
    private class Discard
      def write(chunk : Bytes) : Nil
      end

      def finish : Nil
      end
    end

    # Reads the token stream into `writer`, capitalising on the blocks the
    # receiver already has. A literal is so many bytes of the file, a block
    # reference points at one of the blocks just echoed.
    #
    # A literal run is bounded by what a sender may write, so a token of its
    # own choosing cannot make this side allocate a buffer before a byte of
    # payload arrives, and cannot do it again for every token that follows.
    # The block reference is the mirror case: `Int32::MIN` has no negation, and
    # computing the index from it would raise an overflow where the token
    # deserves the protocol error. A block token is copied out of the basis one
    # block at a time, so the memory it costs is the block the prologue named.
    #
    # A compressed transfer reads the same tokens through `TokenReader`, which
    # inflates the literal runs and decodes the reference flags; the sequence
    # of items and what each one costs is the same either way.
    # The token reader for the method the session settled on, one per
    # transfer: a compressed stream's decompressor is reset between files (the
    # reader's own file boundary), so a reader per file would pay its setup for
    # every file of a tree. The run's `ensure` releases it.
    private def token_reader : TokenReader
      @token_reader ||= TokenReader.build(@session, @session.wire)
    end

    private def write_tokens(writer : SparseWriter | Discard, blocks : BlkSet, basis : Basis,
                             digest : Checksum::Stream, name : String) : Nil
      tokens = token_reader

      loop do
        item = tokens.read
        break if item.end?

        chunk =
          if item.literal?
            # The plain reader has already refused a declared run longer
            # than a sender writes; a compressed one is bounded by what the
            # inflater produced rather than by anything the peer declared.
            bytes = item.bytes
            @stats.unmatched += bytes.size
            bytes
          else
            index = item.index
            unless index < blocks.blksz
              raise ProtocolError.new("#{name}: token refers to a block that was never offered")
            end

            block = basis.block(blocks, index, name)
            if block.nil?
              # The copy changed under the answer. The tokens are still read
              # to their end, so the stream stays in step, but nothing is
              # written and the file is asked for again. The legacy `zlib`
              # stream cannot be read past the block it needs, which is all
              # that stays an error.
              if tokens.rebuilds_history?
                raise ProtocolError.new("#{name}: block #{index} lies outside the local copy")
              end
              next
            end
            # The legacy `zlib` stream compressed this block into its own
            # dictionary without sending it, so the history this side
            # inflates against has to be rebuilt from the copy it is about to
            # write from. Every other method does nothing here.
            tokens.see_token(block)
            @stats.matched += block.size
            block
          end

        next if basis.stale?

        digest.update(chunk)
        Chunks.each_piece(chunk) { |piece| writer.write(piece) }
      end
    end
  end
end
