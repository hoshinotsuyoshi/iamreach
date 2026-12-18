# frozen_string_literal: true

require "fileutils"
require "json"
require "open3"

module Iamreach
  # Writes the model and a closed set as a Lean file and has the kernel check it with
  # `decide +kernel` (never `native_decide`). Also checks `#print axioms`.
  class LeanCheck
    LEAN_DIR = File.expand_path("../../lean", __dir__)
    ALLOWED_AXIOMS = %w[propext Quot.sound Classical.choice].freeze
    Outcome = Data.define(:ok, :seconds, :axioms, :output, :file)

    def self.lake = ENV["IAMREACH_LAKE"] || File.expand_path("~/.elan/bin/lake")
    def self.available? = File.executable?(lake)

    # `cs!"..."` (lean/Iamreach/Str.lean) turns the literal into a code-point list.
    def self.str(s) = "cs!#{s.to_json}"
    def self.strs(a) = "[#{a.map { str(it) }.join(', ')}]"
    def self.nats(a) = "[#{a.join(', ')}]"

    def self.cond(c) = "{ op := .#{c.op}, key := #{str(c.key)}, values := #{strs(c.values)}, ifExists := #{c.if_exists} }"
    def self.conds(s) = "[#{s.conds.map { cond(it) }.join(', ')}]"
    def self.stmt(s) = "{ actions := #{strs(s.actions)}, resources := #{strs(s.resources)}, conds := #{conds(s)} }"
    def self.rstmt(s) = "{ principals := #{strs(s.principals)}, actions := #{strs(s.actions)}, resources := #{strs(s.resources)}, conds := #{conds(s)} }"
    def self.tags(t) = "[#{Array(t).map { |k, v| "(#{str(k)}, #{value(v)})" }.join(', ')}]"
    # A condition value; AnyValue ends with Lean's `anyMark`.
    def self.value(v) = v.is_a?(AnyValue) ? "(#{str(v.pre)} ++ [anyMark])" : str(v)
    def self.list(a) = "[#{a.join(', ')}]"

    def self.policy(allow, deny) = "{ allow := #{list(allow.map { stmt(it) })}, deny := #{list(deny.map { stmt(it) })} }"

    def self.res_policy(rp)
      "{ allow := #{list(rp.allow.map { rstmt(it) })}, viaAccount := #{list(rp.via_account.map { stmt(it) })}, " \
        "deny := #{list(rp.deny.map { rstmt(it) })} }"
    end

    def self.opt(x) = x.nil? ? "none" : "some #{x}"

    # One `def` per principal / function / secret / bucket / key keeps each term small for
    # the elaborator.
    def self.model_source(model)
      defs = model.principals.each_with_index.map do |p, i|
        <<~LEAN
          /-- #{i}: #{p.label.gsub('-/', '- /')} -/
          noncomputable def p#{i} : Principal where
            arn := #{str(p.arn)}
            isRole := #{p.role?}
            synthetic := #{p.synthetic?}
            write := #{opt(p.write)}
            boost := #{opt(p.boost)}
            admin := #{p.admin}
            tags := #{tags(p.tags)}
            web := #{tags(p.web)}
            scp := #{p.scp}
            lambdaTrust := #{p.lambda_trust}
            cfnTrust := #{p.trusts?('cloudformation.amazonaws.com')}
            codebuildTrust := #{p.trusts?('codebuild.amazonaws.com')}
            ec2Trust := #{p.trusts?('ec2.amazonaws.com')}
            policy := #{policy(p.allow, p.deny)}
            boundary := #{p.boundary ? "some #{policy(p.boundary.allow, p.boundary.deny)}" : 'none'}
            trust := #{res_policy(p.trust)}
        LEAN
      end
      defs += model.fns.each_with_index.map do |f, i|
        "noncomputable def f#{i} : Fn := { arn := #{str(f.arn)}, role := #{f.role}, env := #{opt(f.env)}, tags := #{tags(f.tags)} }\n"
      end
      defs += model.keys.each_with_index.map do |k, i|
        "/-- #{k.name.gsub('-/', '- /')} -/\nnoncomputable def k#{i} : Key where\n  arn := #{str(k.arn)}\n  tags := #{tags(k.tags)}\n  policy := #{res_policy(k.policy)}\n"
      end
      defs += model.secrets.each_with_index.map do |x, i|
        "noncomputable def s#{i} : Secret := { arn := #{str(x.arn)}, key := #{opt(x.key)}, datum := #{x.datum}, tags := #{tags(x.tags)} }\n"
      end
      defs += model.buckets.each_with_index.map do |b, i|
        "noncomputable def b#{i} : Bucket where\n  arn := #{str(b.arn)}\n  key := #{opt(b.key)}\n  datum := #{b.datum}\n  tags := #{tags(b.tags)}\n  policy := #{res_policy(b.policy)}\n"
      end
      defs += model.scps.each_with_index.map { |l, i| "noncomputable def scp#{i} : Policy := #{policy(l.allow, l.deny)}\n" }
      defs += model.projects.each_with_index.map { |x, i| "noncomputable def j#{i} : Project := { arn := #{str(x.arn)}, role := #{x.role} }\n" }
      defs += model.stacks.each_with_index.map { |x, i| "noncomputable def st#{i} : Stack := { arn := #{str(x.arn)}, role := #{x.role} }\n" }
      defs += model.policies.each_with_index.map { |x, i| "noncomputable def cp#{i} : CPolicy := { arn := #{str(x.arn)}, attached := #{nats(x.attached)} }\n" }
      defs += model.groups.each_with_index.map { |x, i| "noncomputable def g#{i} : Group := { arn := #{str(x.arn)}, members := #{nats(x.members)}, member := #{x.member} }\n" }
      defs += model.task_defs.each_with_index.map { |x, i| "noncomputable def td#{i} : TaskDef := { arn := #{str(x.arn)}, env := #{opt(x.env)} }\n" }
      names = ->(prefix, a) { "[#{a.each_index.map { "#{prefix}#{it}" }.join(', ')}]" }
      protect = model.protect_data.map { |d, al| "(#{d}, #{nats(al)})" }
      <<~LEAN
        import Iamreach
        open Iamreach

        #{defs.join("\n")}
        noncomputable def model : Model where
          principals := #{names.('p', model.principals)}
          fns := #{names.('f', model.fns)}
          secrets := #{names.('s', model.secrets)}
          buckets := #{names.('b', model.buckets)}
          keys := #{names.('k', model.keys)}
          scps := #{names.('scp', model.scps)}
          projects := #{names.('j', model.projects)}
          stacks := #{names.('st', model.stacks)}
          policies := #{names.('cp', model.policies)}
          taskDefs := #{names.('td', model.task_defs)}
          newRole := #{opt(model.new_role)}
          rolePrefix := #{str(model.role_prefix)}
          groups := #{names.('g', model.groups)}
          stackPrefix := #{str(model.stack_prefix)}
          projectPrefix := #{str(model.project_prefix)}
          instancePrefix := #{str(model.instance_prefix)}
          fnPrefix := #{str(model.fn_prefix)}
          account := #{str(model.account)}
          now := #{str(model.now)}
          protectData := [#{protect.join(', ')}]
          adminAllowed := #{nats(model.admin_allowed)}
      LEAN
    end

    # Closed sets per theorem in `check_all`. Sharing the moves between starts saves time, but
    # the kernel's caches grow with the theorem: 10, 20 and 40 sets cost about 1.3 s each (for
    # 200 principals), 70 sets in one theorem took 216 s and 16 GB.
    CHUNK = 10

    # The closed sets in theorems of CHUNK sets each (`closedAll`, the moves in the outer loop),
    # then one `safe_<start>` theorem per start taken from its chunk.
    # => [source, {start => [first line, last line, line of the chunk's theorem]}]
    def self.check_all_source(model, results)
      src = model_source(model) + "\nset_option profiler true\nset_option profiler.threshold 0\n"
      ranges = {}
      results.each_slice(CHUNK).with_index do |chunk, j|
        certs = chunk.map { "(#{it.start}, #{nats(it.principals)}, #{nats(it.data)})" }
        src += <<~LEAN

          noncomputable def certs#{j} : List Cert := [#{certs.join(', ')}]

          theorem all_safe#{j} : closedAll model certs#{j} = true := by decide +kernel
        LEAN
        shared = src.count("\n")
        chunk.each_with_index do |r, i|
          first = src.count("\n") + 1
          src += <<~LEAN

            theorem safe_#{r.start} : ¬ Unsafe model #{r.start} :=
              sound_all all_safe#{j} #{i} (#{r.start}, #{nats(r.principals)}, #{nats(r.data)}) rfl
            #print axioms safe_#{r.start}
          LEAN
          ranges[r.start] = [first, src.count("\n"), shared]
        end
      end
      [src, ranges]
    end

    # One theorem per closed set, so a set that does not check is told apart from the others.
    # => [source, {start => [first line, last line]}]
    def self.check_source(model, results)
      src = model_source(model) + "\nset_option profiler true\nset_option profiler.threshold 0\n"
      ranges = {}
      results.each do |r|
        first = src.count("\n") + 1
        src += <<~LEAN

          theorem safe_#{r.start} : ¬ Unsafe model #{r.start} :=
            sound (cp := #{nats(r.principals)}) (cd := #{nats(r.data)}) (by decide +kernel)
          #print axioms safe_#{r.start}
        LEAN
        ranges[r.start] = [first, src.count("\n")]
      end
      [src, ranges]
    end

    def self.build!
      out, st = Open3.capture2e(lake, "build", chdir: LEAN_DIR)
      raise "lake build failed:\n#{out}" unless st.success?
    end

    # With json: true, stdout holds only the JSON messages (the profiler's plain-text
    # summaries go to stderr, and mixing the two can split a JSON line).
    def self.run_file(file, json: false)
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      cmd = [lake, "env", "lean", *("--json" if json), file]
      if json
        out, err, st = Open3.capture3(*cmd, chdir: LEAN_DIR)
        out += err unless st.success? || err.empty?
      else
        out, st = Open3.capture2e(*cmd, chdir: LEAN_DIR)
      end
      secs = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
      [st.success?, secs, out]
    end

    def self.seconds(text)
      text.scan(/type checking took ([\d.]+)(ms|s)/).sum { |n, u| u == "ms" ? n.to_f / 1000 : n.to_f }
    end

    # Lean processes run at once in `check_all` (IAMREACH_LEAN_JOBS, default 1). Each takes
    # about 5 GB for 200 principals.
    def self.jobs = [Integer(ENV.fetch("IAMREACH_LEAN_JOBS", "1")), 1].max

    # CHUNK closed sets per theorem, the chunks shared out between `jobs` Lean runs at once.
    # When a chunk fails, one more run with one theorem per set of the failed chunks finds the
    # sets that do not check.
    # => [{start => Outcome}, wall-clock seconds of the runs]
    # Outcome#seconds is the kernel time ("type checking") of the theorem that covered the start.
    def self.check_all(model, results, dir)
      return [{}, 0.0] if results.empty?

      dir = File.expand_path(dir) # Lean runs in LEAN_DIR, so a relative --out would point elsewhere
      FileUtils.mkdir_p(dir)
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      groups = results.each_slice(CHUNK).each_with_index.group_by { |_, i| i % jobs }.values
                      .map { |g| g.flat_map(&:first) }
      outcomes = groups.each_with_index.map do |group, k|
        Thread.new { run_check(File.join(dir, groups.size == 1 ? "Check.lean" : "Check#{k}.lean"), *check_all_source(model, group)).first }
      end.map(&:value).reduce(:merge)
      wall = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
      bad = results.reject { outcomes.fetch(it.start).ok }
      return [outcomes, wall] if bad.empty?

      each, wall2 = run_check(File.join(dir, "CheckEach.lean"), *check_source(model, bad))
      [outcomes.merge(each), wall + wall2]
    end

    # The messages of a start are those in its lines, and those of the line `shared` (its
    # chunk's theorem) when there is one.
    def self.run_check(file, src, ranges)
      File.write(file, src)
      _, wall, out = run_file(file, json: true)
      msgs = out.lines.filter_map { JSON.parse(it) if it.start_with?("{") }
      outcomes = ranges.to_h do |start, (first, last, line)|
        shared = line ? msgs.select { it.dig("pos", "line") == line } : []
        mine = msgs.select { (first..last).cover?(it.dig("pos", "line")) }
        errors = (shared + mine).select { it["severity"] == "error" }
        ax = mine.map { it["data"] }.grep(/'safe_#{start}' (depends on axioms|does not depend)/).first
        axioms = ax && (ax[/\[(.*)\]/, 1]&.split(",")&.map(&:strip) || [])
        ok = errors.empty? && !axioms.nil? && (axioms - ALLOWED_AXIOMS).empty?
        text = errors.map { "#{it.dig('pos', 'line')}: #{it['data']}" }.join("\n")
        text = msgs.select { it["severity"] == "error" }.map { it["data"] }.join("\n") if !ok && text.empty?
        [start, Outcome.new(ok, seconds((shared + mine).map { it["data"] }.join), axioms, text, file)]
      end
      [outcomes, wall]
    end

    def self.check(model, result, dir) = check_all(model, [result], dir).first.fetch(result.start)
  end
end
