# frozen_string_literal: true

require_relative "test_helper"

# Permission sets, SCPs, boundaries, bucket and key policies (test/fixtures/org).
class OrgTest < Minitest::Test
  include FixtureHelper

  def setup
    @m = load_fixture("org")
    @s = Iamreach::Search.new(@m)
  end

  def run_from(name) = @s.run(idx(@m, name))

  def test_permission_set_is_a_principal
    op = @m.principals.find { it.kind == :permission_set }
    assert_equal "ExampleOperator", op.name
    assert_match %r{:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_ExampleOperator_}, op.arn
    assert_includes op.allow.flat_map(&:actions), "s3:get*" # ExampleReadOnly
    assert_includes op.allow.flat_map(&:actions), "iam:createrole" # inline
    assert_equal ["lambda:*", "s3:*", "secretsmanager:*", "kms:*", "sts:assumerole"], op.boundary.allow.first.actions
    assert_empty op.trust.allow
    assert_empty op.trust.via_account
  end

  def test_scp_on_the_root_is_one_level
    assert_equal 1, @m.scps.size
    assert_equal ["secretsmanager:getsecretvalue"], @m.scps.first.deny.first.actions
  end

  def test_bucket_policy_alone_is_enough
    r = run_from("app-prod-reader")
    assert_equal [[:datum, @m.buckets.first.datum]], r.violations.map(&:item)
    assert_equal [:getObject], r.violations.first.path.map { it.move.kind }
  end

  def test_key_policy_stops_identity_allow
    refute run_from("app-prod-auditor").reachable?
    refute run_from("ExampleOperator").reachable?
  end

  def test_scp_stops_the_secret_and_without_it_the_operator_reads_it
    refute_includes run_from("app-prod-task").data, @m.secrets.first.datum
    @m.scps = []
    r = Iamreach::Search.new(@m).run(idx(@m, "ExampleOperator"))
    assert_equal [[:datum, @m.secrets.first.datum]], r.violations.map(&:item)
  end

  def test_boundary_limits_identity_policy
    op = @m.principals[idx(@m, "ExampleOperator")]
    op.allow << Iamreach::Stmt.new(actions: ["lambda:updatefunctioncode"], resources: ["*"], origin: "test")
    assert Iamreach::Search.new(@m).run(op_i = idx(@m, "ExampleOperator")).principals.include?(idx(@m, "app-prod-task"))
    op.boundary = Iamreach::PolicyPair.new(allow: [Iamreach::Stmt.new(actions: ["s3:*"], resources: ["*"], origin: "test")], deny: [])
    refute Iamreach::Search.new(@m).run(op_i).principals.include?(idx(@m, "app-prod-task"))
  end

  def test_without_the_ou_path_root_scps_apply_and_ou_scps_do_not
    plan = JSON.parse(File.read(File.join(FIXTURES, "org", "plan.json")))
    plan["planned_values"]["root_module"]["resources"] << {
      "address" => "aws_organizations_policy_attachment.ou", "mode" => "managed", "type" => "aws_organizations_policy_attachment",
      "name" => "ou", "values" => { "target_id" => "ou-ab12-11111111", "policy_id" => "p-example1" }
    }
    plan["planned_values"]["root_module"]["resources"].find { it["type"] == "aws_organizations_policy" }["values"]["id"] = "p-example1"
    m = Iamreach::PlanReader.read(plan, account: "111122223333", region: "ap-northeast-1")
    assert_equal 1, m.scps.size, "the root SCP applies"
    assert(m.assumptions.any? { it.subject.to_s.include?("aws_organizations_policy_attachment.ou") && it.source.kind == :conservative })
    refute(m.assumptions.any? { it.subject.to_s.include?("aws_organizations_policy_attachment.root") })
  end

  def test_management_account_has_no_scps
    plan = File.read(File.join(FIXTURES, "org", "plan.json"))
    m = Iamreach::PlanReader.read(plan, account: "111122223333", region: "ap-northeast-1", org: { "path" => ["r-ab12"], "management_account" => true })
    assert_empty m.scps
    refute m.principals.first.scp
  end

  def test_permission_set_without_assignment_is_taken_as_assigned
    plan = JSON.parse(File.read(File.join(FIXTURES, "org", "plan.json")))
    plan["planned_values"]["root_module"]["resources"].reject! { it["type"] == "aws_ssoadmin_account_assignment" }
    m = Iamreach::PlanReader.read(plan, account: "111122223333", region: "ap-northeast-1")
    assert(m.principals.any? { it.kind == :permission_set })
    assert(m.assumptions.any? { it.source.what.to_s.include?("no account assignment") })
  end
end
