# Times the Lean check on a made-up account with N service roles, each with a Lambda
# function and a secret, plus one administrator role. With --each, also times one Lean run
# per principal.
#   ruby scripts/bench.rb 100 [--each] [--denies] [--max SECONDS] [--denies-max SECONDS]
# With --max, exits 1 when the Lean check takes longer than SECONDS (or a check fails).
# With --denies-max (and --denies), exits 1 when --denies takes longer than SECONDS.
# IAMREACH_LEAN_JOBS runs that many Lean processes at once.
require_relative "../lib/iamreach"
require "json"
require "tmpdir"

n = Integer(ARGV[0] || 10)
res = []
trust_root = '{"Statement":[{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}]}'
trust_l = '{"Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
n.times do |i|
  res << { "address" => "aws_iam_role.r#{i}", "mode" => "managed", "type" => "aws_iam_role", "name" => "r#{i}",
           "values" => { "name" => "svc-#{i}-task", "assume_role_policy" => i.even? ? trust_l : trust_root } }
  pol = { "Statement" => [{ "Effect" => "Allow", "Action" => ["lambda:Get*", "lambda:List*", "secretsmanager:Describe*"], "Resource" => "arn:aws:lambda:ap-northeast-1:111122223333:function:svc-#{i}-*" },
                          { "Effect" => "Allow", "Action" => "secretsmanager:GetSecretValue", "Resource" => "arn:aws:secretsmanager:ap-northeast-1:111122223333:secret:svc-#{i}/*" },
                          { "Effect" => "Deny", "Action" => ["iam:*", "sts:*"], "Resource" => "*" }] }
  res << { "address" => "aws_iam_role_policy.p#{i}", "mode" => "managed", "type" => "aws_iam_role_policy", "name" => "p#{i}",
           "values" => { "role" => "svc-#{i}-task", "policy" => JSON.dump(pol) } }
  res << { "address" => "aws_lambda_function.f#{i}", "mode" => "managed", "type" => "aws_lambda_function", "name" => "f#{i}",
           "values" => { "function_name" => "svc-#{i}-fn", "role" => "arn:aws:iam::111122223333:role/svc-#{i}-task", "environment" => [{ "variables" => { "A" => "b" } }] } }
  res << { "address" => "aws_secretsmanager_secret.s#{i}", "mode" => "managed", "type" => "aws_secretsmanager_secret", "name" => "s#{i}", "values" => { "name" => "svc-#{i}/db" } }
end
res << { "address" => "aws_iam_role.admin", "mode" => "managed", "type" => "aws_iam_role", "name" => "admin", "values" => { "name" => "admin", "assume_role_policy" => trust_root, "managed_policy_arns" => ["arn:aws:iam::aws:policy/AdministratorAccess"] } }
m = Iamreach::PlanReader.read({ "planned_values" => { "root_module" => { "resources" => res } } }, account: "111122223333", region: "ap-northeast-1")
admin = m.principal_index("admin")
m.admin_allowed = [admin]
m.protect_data = m.secrets.each_with_index.map { |x, i| [x.datum, [admin, m.principal_index("svc-#{i}-task")]] }
s = Iamreach::Search.new(m)
t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
results = m.targets.map { s.run(it) }
search = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
Iamreach::LeanCheck.build!
dir = Dir.mktmpdir("iamreach-bench")
outcomes, wall = Iamreach::LeanCheck.check_all(m, results, dir)
ks = outcomes.values.map(&:seconds)
printf("principals=%d moves=%d ruby search=%.2fs | Lean (%d at once): %.1fs, all ok=%s, longest theorem %.1fs\n",
       m.principals.size, s.moves.size, search, Iamreach::LeanCheck.jobs, wall, outcomes.values.all?(&:ok), ks.max)
if (i = ARGV.index("--max"))
  max = Float(ARGV.fetch(i + 1))
  abort("FAIL: the Lean checks did not all pass") unless outcomes.values.all?(&:ok)
  abort(format("FAIL: the Lean check took %.1fs, over the limit of %.1fs", wall, max)) if wall > max
  printf("within the limit of %.1fs\n", max)
end
if ARGV.include?("--denies")
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  entries = Iamreach::DenyClassifier.new(m).run
  took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
  printf("--denies: %d Deny statements in %.1fs (%s)\n", entries.size, took,
         entries.group_by(&:klass).transform_values(&:size).inspect)
  if (i = ARGV.index("--denies-max"))
    max = Float(ARGV.fetch(i + 1))
    abort(format("FAIL: --denies took %.1fs, over the limit of %.1fs", took, max)) if took > max
    printf("--denies within the limit of %.1fs\n", max)
  end
end
if ARGV.include?("--each")
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  each_ok = results.all? { Iamreach::LeanCheck.check(m, it, File.join(dir, "each")).ok }
  printf("one run per principal: %.1fs, all ok=%s\n", Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0, each_ok)
end
