require "./spec_helper"
require "file_utils"

class StandaloneTest < Minitest::Test
  def test_the_wire_alias_is_the_library_wire
    assert_equal OpenRsyncCrystalCore::Wire, Wire
    assert_equal OpenRsyncCrystalCore::Wire::NDX_DONE, Wire::NDX_DONE
  end

  def test_the_wire_alias_round_trips_an_index
    io = IO::Memory.new
    Wire.new(io).write_ndx(Wire::NDX_DONE, 31)
    io.rewind
    assert_equal Wire::NDX_DONE, Wire.new(io).read_ndx(31)
    assert Wire.flist_chunk?(Wire::NDX_FLIST_OFFSET)
  end

  def test_every_spec_file_compiles_on_its_own
    spec_dir = __DIR__
    specs = Dir.glob(File.join(spec_dir, "*_spec.cr")).map { |path| File.basename(path) }
    specs.delete("standalone_spec.cr")
    specs.delete("all_spec.cr")
    refute_empty specs

    failures = [] of String
    queue = Channel(String).new(specs.size)
    specs.each { |name| queue.send(name) }
    queue.close
    mutex = Mutex.new
    finished = Channel(Bool).new(4)
    4.times do
      spawn do
        while name = queue.receive?
          unless compiles_alone?(File.join(spec_dir, name))
            mutex.synchronize { failures << name }
          end
        end
        finished.send(true)
      end
    end
    4.times do
      select
      when finished.receive
      when timeout(10.minutes)
        raise "the standalone compiles did not finish"
      end
    end
    assert_equal [] of String, failures, "specs that do not compile alone: #{failures.join(", ")}"
  end

  private def compiles_alone?(path : String) : Bool
    binary = File.join(Dir.tempdir, "openrsync-standalone-#{Random::Secure.hex(6)}")
    command = ["crystal", "build", "--no-codegen", path, "-o", binary]
    lock = File.join(ENV["HOME"]? || Dir.tempdir, ".cache", "agent-compile.lock")
    if File.directory?(File.dirname(lock)) && Process.run("flock", ["-n", lock, "true"]).success?
      command = ["flock", lock] + command
    end
    output = IO::Memory.new
    finished = Channel(Bool).new(1)
    spawn do
      status = Process.run(command.first, command[1..], output: output, error: output,
        chdir: File.expand_path("..", __DIR__))
      finished.send(status.success?)
    end
    result = select
    when ok = finished.receive
      ok
    when timeout(60.seconds)
      false
    end
    result
  ensure
    FileUtils.rm_rf(binary) if binary
  end
end
