# frozen_string_literal: true

require_relative "test_helper"

class PlanReaderTest < Minitest::Test
  include FixtureHelper

  def test_reads_roles_in_child_modules_and_references
    m = load_fixture("reach")
    assert_equal %w[app-prod-readonly app-prod-admin app-prod-task], m.targets.map { m.principals[it].name }
    task = m.principals[idx(m, "app-prod-task")]
    assert_equal "arn:aws:iam::111122223333:role/app-prod-task", task.arn
    assert task.lambda_trust
    # policy_arn was unknown at plan time; found through configuration references
    assert_equal ["secretsmanager:getsecretvalue"], task.allow.flat_map(&:actions)
    fn = m.fns.first
    assert_equal idx(m, "app-prod-task"), fn.role, "role resolved through references"
    refute_nil fn.env
    assert m.principals[idx(m, "app-prod-admin")].admin
    refute m.principals[idx(m, "app-prod-readonly")].admin
    assert_empty m.warnings
  end

  def not_read(model) = model.assumptions.filter_map { [it.subject.en, it.source.text(:en), it.source.text(:ja)] if it.subject.en.include?("not read") }

  def test_types_not_read_are_listed_with_counts
    plan = JSON.parse(File.read(File.join(FIXTURES, "safe", "plan.json")))
    extra = [["aws_glue_job", "etl", 3], ["aws_ssm_document", "setup", 1], ["random_id", "suffix", 2], ["null_resource", "wait", 1]]
    extra.each do |type, name, n|
      n.times { |i| plan["planned_values"]["root_module"]["resources"] << { "address" => "#{type}.#{name}[#{i}]", "mode" => "managed", "type" => type, "name" => name, "values" => {} } }
    end
    plan["planned_values"]["root_module"]["resources"] << { "address" => "data.aws_glue_job.x", "mode" => "data", "type" => "aws_glue_job", "name" => "x", "values" => {} }
    config = Iamreach::Config.load(File.join(FIXTURES, "safe", "iamreach.yml"))
    rows = not_read(Iamreach::PlanReader.read(plan, account: config.account, region: config.region))
    assert_equal ["AWS resource types not read", "resources of other providers not read"], rows.map(&:first)
    assert_match(/\Aaws_glue_job \(3\), aws_ssm_document \(1\): /, rows[0][1])
    assert_match(/\Aaws_glue_job \(3\)、aws_ssm_document \(1\): これらの権限/, rows[0][2])
    assert_match(/\Arandom_id \(2\), null_resource \(1\): /, rows[1][1])
  end

  def test_no_line_when_every_type_is_read
    assert_empty not_read(load_fixture("reach"))
  end

  def test_many_types_are_cut_short
    res = (1..12).map { { "address" => "aws_t#{it}.a", "mode" => "managed", "type" => "aws_t#{format('%02d', it)}", "name" => "a", "values" => {} } }
    rows = not_read(Iamreach::PlanReader.read({ "planned_values" => { "root_module" => { "resources" => res } } }, account: "111122223333", region: "ap-northeast-1"))
    assert_includes rows[0][1], "aws_t10 (1) and 2 more types (2): "
    assert_includes rows[0][2], "aws_t10 (1) ほか 2 種類 (2 個): "
  end

  def test_types_not_read_from_tf
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "main.tf"), <<~TF)
        resource "aws_iam_instance_profile" "app" {
          count = 2
          name  = "app-${count.index}"
          role  = "app"
        }
        resource "random_id" "suffix" {
          byte_length = 4
        }
      TF
      hcl = Iamreach::HCL::Loader.load(dir, account: "111122223333", region: "ap-northeast-1")
      rows = not_read(Iamreach::PlanReader.read(hcl.plan, account: "111122223333", region: "ap-northeast-1"))
      assert_equal ["aws_iam_instance_profile (2)", "random_id (1)"], rows.map { it[1].split(":").first }
    end
  end

  def test_unknowns_and_managed_policies
    m = load_fixture("safe")
    assert(m.warnings.any? { it.to_s.include?("environment is not known") })
    refute_nil m.fns.first.env, "unknown environment counts as having variables"
    assert(m.assumptions.any? { it.subject.to_s.include?("AWSBillingReadOnlyAccess") && it.source.kind == :unverified })
    s3 = m.assumptions.find { it.subject.to_s.include?("ExampleReadOnly") }
    assert_equal :doc, s3.source.kind
    assert_equal "AWS managed policy v3 (default version), retrieved 2026-12-13", s3.source.what.to_s
    assert_equal "https://example.com/managed-policy/ExampleReadOnly.html", s3.source.url
    assert_includes m.principals[idx(m, "app-prod-readonly")].allow.flat_map(&:actions), "s3:get*"
    assert m.principals[idx(m, "app-prod-admin")].admin
    assert_equal [["arn:aws:iam::111122223333:user/break-glass"]], m.principals[idx(m, "app-prod-admin")].trust.allow.map(&:principals)
    refute_empty m.principals[idx(m, "app-prod-readonly")].trust.via_account
  end

  def test_managed_policies_not_fetched_are_unverified
    m = load_fixture("safe", managed: Iamreach::ManagedPolicies.empty)
    a = m.assumptions.find { it.subject.to_s.include?("ExampleReadOnly") }
    assert_equal :unverified, a.source.kind
    assert_includes a.source.what.to_s, "iamreach fetch-managed"
  end

  def test_conservative_rewrites
    m = Iamreach::Model.new(account: "111122223333", region: "ap-northeast-1")
    doc = { "Statement" => [
      { "Effect" => "Allow", "NotAction" => "iam:*", "Resource" => "*" },
      { "Effect" => "Deny", "Action" => "*", "Resource" => "*", "Condition" => { "Bool" => { "aws:SecureTransport" => "false" } } },
      { "Effect" => "Deny", "Action" => "s3:*", "NotResource" => "arn:aws:s3:::example-app-data/*" },
      { "Effect" => "Allow", "Action" => "s3:GetObject", "Resource" => "arn:aws:s3:::example-app-data/${aws:username}/*" }
    ] }
    pp = Iamreach::PolicyDoc.read(doc, "p", m)
    allow = pp.allow
    deny = pp.deny
    assert_equal [["*"], ["s3:getobject"]], allow.map(&:actions)
    assert_equal ["arn:aws:s3:::example-app-data/*/*"], allow.last.resources
    assert_empty deny
    assert_equal 4, m.assumptions.size
    assert(m.assumptions.all? { it.source.kind == :conservative })
  end

  def test_unknown_policy_is_allow_everything
    plan = { "planned_values" => { "root_module" => { "resources" => [
      { "address" => "aws_iam_user.u", "mode" => "managed", "type" => "aws_iam_user", "name" => "u", "values" => { "name" => "u1" } },
      { "address" => "aws_iam_user_policy.p", "mode" => "managed", "type" => "aws_iam_user_policy", "name" => "p",
        "values" => { "user" => "u1" } }
    ] } }, "resource_changes" => [{ "address" => "aws_iam_user_policy.p", "change" => { "after_unknown" => { "policy" => true } } }] }
    m = Iamreach::PlanReader.read(plan, account: "111122223333", region: "ap-northeast-1")
    assert m.principals.first.admin
    assert(m.warnings.any? { it.to_s.include?("policy is not known") })
  end
end

class GroupsAndAdminTest < Minitest::Test
  def res(type, name, values) = { "address" => "#{type}.#{name}", "mode" => "managed", "type" => type, "name" => name, "values" => values }
  def pol(effect) = JSON.generate({ "Statement" => [{ "Effect" => effect, "Action" => "*", "Resource" => "*" }] })

  def model
    plan = { "planned_values" => { "root_module" => { "resources" => [
      res("aws_iam_user", "ops", { "name" => "example-ops" }),
      res("aws_iam_user", "dev", { "name" => "example-dev" }),
      res("aws_iam_group", "admins", { "name" => "example-admins" }),
      res("aws_iam_group_policy", "admins", { "group" => "example-admins", "policy" => pol("Allow") }),
      res("aws_iam_group_membership", "admins", { "group" => "example-admins", "users" => ["example-ops"] }),
      res("aws_iam_user_policy", "dev_allow", { "user" => "example-dev", "policy" => pol("Allow") }),
      res("aws_iam_user_policy", "dev_deny", { "user" => "example-dev", "policy" => pol("Deny") })
    ] } } }
    Iamreach::PlanReader.read(plan, account: "111122223333", region: "ap-northeast-1")
  end

  def test_group_policies_go_to_members
    m = model
    ops = m.principals[m.principal_index("example-ops")]
    assert ops.admin
    refute(m.principals.any? { it.kind == :group }, "groups are not principals")
  end

  def test_allow_all_with_deny_all_is_not_admin
    m = model
    refute m.principals[m.principal_index("example-dev")].admin
  end
end
