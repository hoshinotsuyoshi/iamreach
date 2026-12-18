# frozen_string_literal: true

require_relative "test_helper"

# Login profiles, groups, CreateStack / CreateProject / RunInstances with PassRole,
# SetDefaultPolicyVersion (made-up account).
class MoreMovesTest < Minitest::Test
  include FixtureHelper

  A = "111122223333"

  def res(type, name, values) = { "address" => "#{type}.#{name}", "mode" => "managed", "type" => type, "name" => name, "values" => values }
  def doc(actions, resources = "*") = JSON.generate({ "Statement" => [{ "Effect" => "Allow", "Action" => actions, "Resource" => resources }] })
  def trust(service) = JSON.generate({ "Statement" => [{ "Effect" => "Allow", "Action" => "sts:AssumeRole", "Principal" => { "Service" => service } }] })
  def trust_nobody = JSON.generate({ "Statement" => [{ "Effect" => "Allow", "Action" => "sts:AssumeRole", "Principal" => { "AWS" => "arn:aws:iam::#{A}:user/example-operator" } }] })

  def user(name, actions, resources = "*")
    [res("aws_iam_user", name, { "name" => name }), res("aws_iam_user_policy", name, { "user" => name, "policy" => doc(actions, resources) })]
  end

  def model
    resources = [
      *user("login-maker", "iam:CreateLoginProfile", "arn:aws:iam::#{A}:user/example-admin"),
      *user("login-changer", "iam:UpdateLoginProfile", "arn:aws:iam::#{A}:user/example-admin"),
      res("aws_iam_user", "example_admin", { "name" => "example-admin" }),
      res("aws_iam_user_policy", "example_admin", { "user" => "example-admin", "policy" => doc("*") }),
      res("aws_iam_group", "admins", { "name" => "example-admins" }),
      res("aws_iam_group_policy", "admins", { "group" => "example-admins", "policy" => doc("*") }),
      res("aws_iam_group", "readers", { "name" => "example-readers" }),
      res("aws_iam_group_policy", "readers", { "group" => "example-readers", "policy" => doc("s3:GetObject") }),
      res("aws_iam_group_membership", "readers", { "group" => "example-readers", "users" => ["group-writer"] }),
      *user("joiner", "iam:AddUserToGroup", "arn:aws:iam::#{A}:group/example-admins"),
      *user("weak-joiner", "iam:AddUserToGroup", "arn:aws:iam::#{A}:group/example-readers"),
      *user("group-writer", "iam:PutGroupPolicy", "arn:aws:iam::#{A}:group/example-readers"),
      res("aws_iam_role", "cfn", { "name" => "example-cfn", "assume_role_policy" => trust("cloudformation.amazonaws.com") }),
      res("aws_iam_role_policy", "cfn", { "role" => "example-cfn", "policy" => doc("*") }),
      res("aws_iam_role", "build", { "name" => "example-build", "assume_role_policy" => trust("codebuild.amazonaws.com") }),
      res("aws_iam_role_policy", "build", { "role" => "example-build", "policy" => doc("*") }),
      res("aws_iam_role", "ec2", { "name" => "example-ec2", "assume_role_policy" => trust("ec2.amazonaws.com") }),
      res("aws_iam_role_policy", "ec2", { "role" => "example-ec2", "policy" => doc("*") }),
      *user("stacker", ["cloudformation:CreateStack", "iam:PassRole"]),
      *user("builder", ["codebuild:CreateProject", "iam:PassRole"]),
      *user("starter", ["codebuild:CreateProject", "iam:PassRole", "codebuild:StartBuild"]),
      *user("launcher", ["ec2:RunInstances", "iam:PassRole"], ["arn:aws:ec2:*:*:instance/*", "arn:aws:iam::#{A}:role/example-ec2"]),
      res("aws_iam_policy", "shared", { "name" => "example-shared", "path" => "/", "policy" => doc("logs:PutLogEvents") }),
      res("aws_iam_user_policy_attachment", "shared", { "user" => "versioner", "policy_arn" => "arn:aws:iam::#{A}:policy/example-shared" }),
      *user("versioner", "iam:SetDefaultPolicyVersion", "arn:aws:iam::#{A}:policy/example-shared")
    ]
    Iamreach::PlanReader.read({ "planned_values" => { "root_module" => { "resources" => resources } } }, account: A, region: "us-east-1")
  end

  def admin_path(m, name)
    r = Iamreach::Search.new(m).run(m.principal_index(name))
    v = r.violations.select { it.item.first == :principal }.min_by { it.path.size }
    v&.path&.map { it.move.kind }
  end

  def test_each_move
    m = model
    assert_equal %i[createLoginProfile], admin_path(m, "login-maker")
    assert_equal %i[updateLoginProfile], admin_path(m, "login-changer")
    assert_equal %i[addUserToGroup], admin_path(m, "joiner")
    assert_nil admin_path(m, "weak-joiner"), "joining a group that only reads S3 is not admin"
    assert_equal %i[putGroupPolicy useWritten], admin_path(m, "group-writer")
    assert_equal %i[createStackPassRole], admin_path(m, "stacker")
    assert_nil admin_path(m, "builder"), "CreateProject without StartBuild does not run"
    assert_equal %i[createProjectPassRole], admin_path(m, "starter")
    assert_equal %i[runInstancesPassRole], admin_path(m, "launcher")
    assert_equal %i[setDefaultPolicyVersion useWritten], admin_path(m, "versioner")
  end

  def test_lean_checks_the_ones_that_do_not_reach
    skip_without_lean
    m = model
    s = Iamreach::Search.new(m)
    rs = %w[weak-joiner builder].map { s.run(m.principal_index(it)) }
    Iamreach::LeanCheck.build!
    Dir.mktmpdir do |dir|
      outcomes, = Iamreach::LeanCheck.check_all(m, rs, dir)
      rs.each { assert outcomes[it.start].ok, outcomes[it.start].output }
    end
  end
end
