#!/usr/bin/env ruby
# Run after make build. The test uses a private daemon and a fake GitHub CLI.
require "fileutils"
require "json"
require "open3"
require "tmpdir"

if File.basename($PROGRAM_NAME) == "gh"
  File.open(ENV.fetch("CALLS"), "a") { |file| file.puts ARGV.first }
  abort "simulated lookup failure" if ENV["LOOKUP_FAILURE"]
  case ARGV.first
  when "repo"
    puts "main"
  when "api"
    puts ARGV.fetch(3).include?("/protected/")
  else
    abort "unexpected gh command"
  end
  exit
end

BINARY = File.expand_path("../dist/agent-gate", __dir__)
VALIDATOR = File.expand_path("../examples/validators/git-pr-protection.sh", __dir__)

def run(*args)
  output, error, status = Open3.capture3(*args)
  raise "#{args.first} failed: #{error}" unless status.success?
  output.strip
end

def check(path, expected)
  output = run(VALIDATOR, "--ttl-ms", "3600000", "--respect-ignore", path)
  raise "expected #{expected} for #{path}, got #{output}" unless JSON.parse(output).fetch("pr_protected") == expected
end

def calls(expected)
  actual = File.readlines(ENV.fetch("CALLS")).map(&:strip)
  raise "unexpected GitHub calls: #{actual}" unless actual == expected
end

def verify(repo)
  target = File.join(repo, "note")
  key = "github.com/team/protected"
  kv = [BINARY, "kv"]
  run("git", "init", "-q", "-b", "main", repo)
  git = ["git", "-C", repo]
  run(*git, "remote", "add", "origin", "https://github.com/team/protected.git")
  Array.new(4) { Thread.new { check(target, true) } }.each(&:value)
  ttl = Integer(run(*kv, "pttl", "github-protection", key))
  raise "unexpected lifetime #{ttl}" unless (3_540_000..3_600_000).cover?(ttl)
  run(*git, "remote", "set-url", "origin", "git@github.com:TEAM/Protected.git")
  check(File.join(repo, "other"), true)
  File.write(File.join(repo, ".gitignore"), "note\n")
  check(target, false)
  File.write(File.join(repo, ".gitignore"), "")
  check(target, true)
  run(*git, "config", "goodkind.directWorkPath", repo)
  check(target, false)
  run(*git, "config", "--unset", "goodkind.directWorkPath")
  check(target, true)
  calls(%w[repo api])

  run(*git, "remote", "set-url", "origin", "https://github.com/team/other.git")
  check(target, false)
  check(target, false)
  calls(%w[repo api repo api])

  run(*git, "remote", "set-url", "origin", "git@github.com:team/protected.git")
  run(*kv, "expire", "github-protection", key, "0")
  _, _, status = Open3.capture3({"LOOKUP_FAILURE"=>"1"}, VALIDATOR, "--ttl-ms", "3600000", target)
  raise "expected lookup failure" if status.success?
  raise "cached failure" unless run(*kv, "get", "github-protection", key) == "(nil)"
  check(target, true)
  calls(%w[repo api repo api repo repo api])
end

Dir.mktmpdir("gate") do |dir|
  %w[CONFIG STATE CACHE].each { |key| ENV["XDG_#{key}_HOME"] = dir }
  ENV["XDG_RUNTIME_DIR"] = dir
  ENV["HOME"] = dir
  ENV["GIT_CONFIG_NOSYSTEM"] = "1"
  ENV["GIT_CONFIG_GLOBAL"] = File::NULL
  ENV["CALLS"] = File.join(dir, "calls")
  ENV["PATH"] = [dir, File.dirname(BINARY), ENV.fetch("PATH")].join(":")
  File.symlink(File.expand_path(__FILE__), File.join(dir, "gh"))
  FileUtils.mkdir_p(File.join(dir, "agent-gate"))
  File.write(File.join(dir, "agent-gate/config.toml"), "[audit]\nenabled = false\n")
  pid = spawn(BINARY, "daemon")
  begin
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 10
    until File.socket?(File.join(dir, "agent-gate/daemon.sock"))
      raise "daemon failed to start" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      Thread.pass
    end
    verify(File.join(dir, "repo"))
    puts "Repository cache and local exemption checks passed."
  ensure
    Process.kill("TERM", pid)
    Process.wait(pid)
  end
end
