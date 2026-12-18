# frozen_string_literal: true

require "rake/testtask"

Rake::TestTask.new(:test) { it.pattern = "test/*_test.rb" }

desc "lake build and the axioms check"
task :lean do
  sh "cd lean && #{ENV.fetch('IAMREACH_LAKE', File.expand_path('~/.elan/bin/lake'))} build"
  sh "scripts/check-axioms.sh"
end

desc "Time the Lean check and --denies (BENCH_PRINCIPALS, default 20; fails over BENCH_MAX_SECONDS, " \
     "default 12, or BENCH_DENIES_MAX_SECONDS, default 1)"
task :bench, %i[principals max_seconds denies_max_seconds] do |_, args|
  n = args[:principals] || ENV.fetch("BENCH_PRINCIPALS", "20")
  max = args[:max_seconds] || ENV.fetch("BENCH_MAX_SECONDS", "12")
  denies_max = args[:denies_max_seconds] || ENV.fetch("BENCH_DENIES_MAX_SECONDS", "1")
  ruby "scripts/bench.rb", n, "--max", max, "--denies", "--denies-max", denies_max
end

task default: %i[test lean]
