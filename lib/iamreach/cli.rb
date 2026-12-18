# frozen_string_literal: true

require "optparse"
require "tmpdir"

module Iamreach
  # iamreach PLAN_JSON|TF_DIR --config SETTINGS_YAML [--no-lean] [--out DIR] [--lang en|ja] [--managed-dir DIR]
  # iamreach fetch-managed [--managed-dir DIR] [POLICY_NAME...]
  class CLI
    def self.run(argv, out: $stdout) = new.run(argv, out:)

    def run(argv, out: $stdout)
      return fetch_managed(argv.drop(1), out:) if argv.first == "fetch-managed"

      opts = { lean: true, lang: :en, managed_dir: ManagedPolicies.default_dir, vars: {} }
      parser = OptionParser.new do |o|
        o.banner = "usage: iamreach PLAN_JSON|TF_DIR --config SETTINGS_YAML [--no-lean] [--out DIR] [--lang en|ja] [--managed-dir DIR] [--denies]\n" \
                   "       iamreach fetch-managed [--managed-dir DIR] [POLICY_NAME...]"
        o.on("--config PATH") { opts[:config] = it }
        o.on("--[no-]lean", "check \"not reachable\" results in Lean (default on)") { opts[:lean] = it }
        o.on("--out DIR", "where to write the Lean files") { opts[:out] = it }
        o.on("--lang LANG", LANGS, "report language: en (default) or ja") { opts[:lang] = it }
        o.on("--var NAME=VALUE", "a root module variable, for .tf input (VALUE is a string)") do
          k, v = it.split("=", 2)
          opts[:vars][k] = v
        end
        o.on("--var-file PATH", "a .tfvars file, for .tf input") { opts[:vars] = HCL::Loader.read_tfvars(it).merge(opts[:vars]) }
        o.on("--denies", "classify each Deny statement (takes one search per Deny and start)") { opts[:denies] = true }
        o.on("--managed-dir DIR", "AWS managed policies fetched with fetch-managed (default #{ManagedPolicies.default_dir})") { opts[:managed_dir] = it }
      end
      plan = parser.parse(argv).first
      abort parser.banner unless plan && opts[:config]

      config = Config.load(opts[:config])
      managed = ManagedPolicies.new(opts[:managed_dir])
      model = config.apply(read_input(plan, config, managed, opts[:vars]))
      search = Search.new(model)
      report = Report.new(model, search, lang: opts[:lang])
      results = model.starts.map { search.run(it) }

      dir = opts[:out] || Dir.mktmpdir("iamreach")
      lean = opts[:lean] && LeanCheck.available?
      out.puts report.lean_missing(LeanCheck.lake) if opts[:lean] && !lean
      outcomes = {}
      closed = results.reject(&:reachable?)
      if lean && !closed.empty?
        LeanCheck.build!
        outcomes, wall = LeanCheck.check_all(model, closed, dir)
      end

      failed = false
      results.each do |r|
        out.puts
        if r.reachable?
          out.puts report.reachable(r)
        else
          outcome = outcomes[r.start]
          failed ||= outcome && !outcome.ok
          out.puts report.closed(r, outcome)
        end
      end
      out.puts
      out.puts report.assumptions(results)
      out.puts "\n#{report.denies(DenyClassifier.new(model).run)}" if opts[:denies]
      out.puts "\n#{report.lean_summary(closed.size, wall, dir)}" if wall
      return 3 if failed

      results.any?(&:reachable?) ? 1 : 0
    end

    # A plan JSON file, or a directory of .tf files (read without terraform).
    def read_input(path, config, managed, vars = {})
      if File.directory?(path)
        hcl = HCL::Loader.load(path, account: config.account, region: config.region, vars:)
        hcl.annotate(PlanReader.read(hcl.plan, account: config.account, region: config.region, managed:, org: config.org))
      else
        PlanReader.read(File.read(path), account: config.account, region: config.region, managed:, org: config.org)
      end
    end

    def fetch_managed(argv, out:)
      dir = ManagedPolicies.default_dir
      names = OptionParser.new do |o|
        o.banner = "usage: iamreach fetch-managed [--managed-dir DIR] [POLICY_NAME...]\n" \
                   "Fetches AWS managed policies from the AWS Managed Policy Reference (default: a common set).\n" \
                   "The content is AWS's; its use is subject to AWS's terms."
        o.on("--managed-dir DIR") { dir = it }
      end.parse(argv)
      FetchManaged.new(dir:, out:).run(names)
      0
    end
  end
end
