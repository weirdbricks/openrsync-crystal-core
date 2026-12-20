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

      def initialize(path : String, blocks : BlkSet, noatime : Bool = false,
                     vetted : Bool? = nil)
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
                   Chunks::Reader.new(path, noatime)
                 end

        @reader = reader
        @size = reader ? reader.size : 0_i64
        @buffer = Bytes.new(Math.max(blocks.len, 1))
      end

      # Block `index` of the set, read out of the basis. A block that reaches
      # past the end of the file - or a file that shrank under the transfer -
      # is a protocol error, exactly as it was when the basis was one image.
      def block(blocks : BlkSet, index : Int32, name : String) : Bytes
        length = index == blocks.blksz - 1 && blocks.rem > 0 ? blocks.rem : blocks.len
        offset = index.to_i64 * blocks.len

        reader = @reader
        if reader.nil? || offset + length > @size
          raise ProtocolError.new("#{name}: block #{index} lies outside the local copy")
        end

        read = reader.read(offset, @buffer[0, length])
        if read < length
          raise ProtocolError.new("#{name}: block #{index} lies outside the local copy")
        end

        @buffer[0, length]
      end

      def close : Nil
        @reader.try(&.close)
      end
    end

    # The sink a dry run's bytes go to: they are counted and thrown away.
    #
    # A *limit* says how many bytes the entry may carry: an answer longer than
    # that is a peer that would be read for ever, and is refused. A dry run has
    # no limit of its own to give.
    private class Discard
      def initialize(@limit : Int64? = nil)
        @seen = 0_i64
      end

      def write(chunk : Bytes) : Nil
        limit = @limit
        return unless limit

        @seen += chunk.size
        if @seen > limit
          raise ProtocolError.new("the answer carries more than the #{limit} bytes the list gave the file")
        end
      end

      def finish(size : Int64) : Nil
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
            # The legacy `zlib` stream compressed this block into its own
            # dictionary without sending it, so the history this side
            # inflates against has to be rebuilt from the copy it is about to
            # write from. Every other method does nothing here.
            tokens.see_token(block)
            @stats.matched += block.size
            block
          end

        digest.update(chunk)
        Chunks.each_piece(chunk) { |piece| writer.write(piece) }
      end
    end
  end
end
