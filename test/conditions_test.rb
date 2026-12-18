# frozen_string_literal: true

require_relative "test_helper"

# Conditions (made-up account and names).
class ConditionsTest < Minitest::Test
  include FixtureHelper

  A = "111122223333"

  def setup = ENV["IAMREACH_NOW"] = "2026-12-13T00:00:00Z"
  def teardown = ENV.delete("IAMREACH_NOW")

  def res(type, name, values) = { "address" => "#{type}.#{name}", "mode" => "managed", "type" => type, "name" => name, "values" => values }
  def doc(*st) = JSON.generate({ "Statement" => st })
  def allow(actions, resources = "*", cond = nil) = { "Effect" => "Allow", "Action" => actions, "Resource" => resources, "Condition" => cond }.compact
  def trust(principal, cond = nil) = doc({ "Effect" => "Allow", "Action" => ["sts:AssumeRole", "sts:AssumeRoleWithWebIdentity"], "Principal" => principal, "Condition" => cond }.compact)

  def role(name, policy, trust_doc: trust({ "AWS" => "arn:aws:iam::#{A}:user/example-operator" }), tags: nil)
    [res("aws_iam_role", name, { "name" => name, "assume_role_policy" => trust_doc, "tags" => tags }.compact),
     res("aws_iam_role_policy", name, { "role" => name, "policy" => policy })]
  end

  def model
    resources = [
      *role("old-token", doc(allow("iam:CreatePolicyVersion", "*", { "DateLessThan" => { "aws:TokenIssueTime" => "2020-01-01T00:00:01Z" } }))),
      *role("new-token", doc(allow("iam:CreatePolicyVersion", "*", { "DateGreaterThan" => { "aws:TokenIssueTime" => "2020-01-01T00:00:01Z" } }))),
      res("aws_iam_policy", "shared", { "name" => "example-shared", "path" => "/", "policy" => doc(allow("logs:PutLogEvents")) }),
      res("aws_iam_role_policy_attachment", "a1", { "role" => "old-token", "policy_arn" => "arn:aws:iam::#{A}:policy/example-shared" }),
      res("aws_iam_role_policy_attachment", "a2", { "role" => "new-token", "policy_arn" => "arn:aws:iam::#{A}:policy/example-shared" }),
      *role("fn-admin", doc(allow("*")), trust_doc: trust({ "Service" => ["lambda.amazonaws.com", "ec2.amazonaws.com"] })),
      *role("passer", doc(allow(["lambda:CreateFunction", "ec2:RunInstances"]),
                          allow("iam:PassRole", "*", { "StringEquals" => { "iam:PassedToService" => "ec2.amazonaws.com" } }))),
      *role("tagged", doc(allow("secretsmanager:GetSecretValue", "*", { "StringEquals" => { "aws:ResourceTag/env" => "dev" } })),
            tags: { "Team" => "ops" }),
      res("aws_secretsmanager_secret", "prod", { "name" => "example-prod", "tags" => { "env" => "prod" } }),
      res("aws_secretsmanager_secret", "dev", { "name" => "example-dev", "tags" => { "env" => "dev" } }),
      *role("ops-only", doc(allow("secretsmanager:GetSecretValue", "*", { "StringEquals" => { "aws:PrincipalTag/Team" => "ops" } }))),
      *role("ip-denied", doc(allow("secretsmanager:GetSecretValue"),
                             { "Effect" => "Deny", "Action" => "*", "Resource" => "*", "Condition" => { "NotIpAddress" => { "aws:SourceIp" => "192.0.2.0/24" } } })),
      *role("deploy", doc(allow("s3:ListBucket")),
            trust_doc: trust({ "Federated" => "arn:aws:iam::#{A}:oidc-provider/token.actions.githubusercontent.com" },
                             { "StringLike" => { "token.actions.githubusercontent.com:sub" => "repo:example-org/example-app:ref:refs/heads/main" } }))
    ]
    m = Iamreach::PlanReader.read({ "planned_values" => { "root_module" => { "resources" => resources } } }, account: A, region: "us-east-1")
    m.protect_data = m.secrets.map { [it.datum, []] }
    m
  end

  def run_from(m, name) = Iamreach::Search.new(m).run(m.principal_index(name))
  def admin?(r) = r.violations.any? { it.item.first == :principal }

  def test_time_conditions
    m = model
    refute admin?(run_from(m, "old-token")), "a token issued before 2020 cannot be had now"
    assert admin?(run_from(m, "new-token"))
  end

  def test_passed_to_service
    r = run_from(model, "passer")
    assert_equal [%i[runInstancesPassRole]], r.violations.select { it.item.first == :principal }.map { |v| v.path.map { it.move.kind } }.uniq.first(1)
    m = model
    s = Iamreach::Search.new(m)
    fn = Iamreach::Search::Move.new(:createFnPassRole, m.principal_index("fn-admin"))
    refute s.enabled?(m.principal_index("passer"), {}, fn), "PassRole is only for ec2.amazonaws.com"
  end

  def test_resource_and_principal_tags
    m = model
    dev = m.secrets.find { it.name == "example-dev" }.datum
    prod = m.secrets.find { it.name == "example-prod" }.datum
    assert_equal [dev], run_from(m, "tagged").data
    assert_empty run_from(m, "ops-only").data, "ops-only has no Team=ops tag"
    m.principals[m.principal_index("ops-only")].tags = [["team", "ops"]]
    assert_equal [dev, prod].sort, Iamreach::Search.new(m).run(m.principal_index("ops-only")).data.sort
  end

  def test_unevaluated_deny_is_left_out_and_listed
    m = model
    assert_equal 2, run_from(m, "ip-denied").data.size
    assert(m.assumptions.any? { it.subject.to_s.include?("aws_iam_role_policy.ip-denied") && it.source.what.to_s.include?("NotIpAddress aws:SourceIp") })
  end

  def test_federated_trust_is_a_way_in_from_outside
    m = model
    assert_equal 1, m.external.size
    assert_includes m.external.first[1].en, "repo:example-org/example-app:ref:refs/heads/main"
  end

  def test_lean_evaluates_the_conditions
    skip_without_lean
    m = model
    rs = %w[old-token tagged ops-only].map { run_from(m, it) }
    refute rs[0].reachable?
    assert rs[1].reachable?, "tagged reads the dev secret"
    Iamreach::LeanCheck.build!
    Dir.mktmpdir do |dir|
      outcomes, = Iamreach::LeanCheck.check_all(m, rs, dir)
      rs.each do |r|
        expected = !r.reachable?
        assert_equal expected, outcomes[r.start].ok, "#{m.principals[r.start].name}: #{outcomes[r.start].output}"
      end
      # tagged can read the dev secret: a closed set without it must not check
      t = rs[1]
      refute Iamreach::LeanCheck.check(m, t.with(data: []), dir).ok
    end
  end
end
