# frozen_string_literal: true

require_relative "test_helper"

# The moves added for CodeBuild, CloudFormation, IAM writes, new roles and ECS
# (test/fixtures/moves).
class MovesTest < Minitest::Test
  include FixtureHelper

  def setup
    @m = load_fixture("moves")
  end

  def run_from(name, m = @m) = Iamreach::Search.new(m).run(idx(m, name))
  def kinds(v) = v.path.map { it.move.kind }
  def secret = [:datum, @m.secrets.first.datum]
  def for_item(r, item) = r.violations.find { it.item == item }

  def test_codebuild_start_build_with_the_projects_role
    assert_equal %i[startBuild getSecretValue], kinds(for_item(run_from("app-prod-ci"), secret))
  end

  def test_cloudformation_update_stack_uses_the_stacks_role
    r = run_from("app-prod-cfnops")
    assert_equal %i[updateStack getSecretValue], kinds(for_item(r, secret))
    assert_equal %i[updateStack], kinds(for_item(r, [:principal, idx(@m, "app-prod-cfn")]))
  end

  def test_create_access_key_for_a_user
    assert_equal %i[createAccessKey getSecretValue], kinds(for_item(run_from("app-prod-keys"), secret))
  end

  def test_writing_your_own_policy
    r = run_from("app-prod-ops")
    boosted = @m.principals[idx(@m, "app-prod-ops")].boost
    assert_equal %i[putRolePolicy useWritten], kinds(for_item(r, [:principal, boosted]))
  end

  def test_describe_task_definition
    r = run_from("app-prod-viewer")
    assert_equal [[:datum, @m.task_defs.first.env]], r.violations.map(&:item)
  end

  def test_scp_stops_create_role_and_without_it_the_new_role_is_reached
    refute run_from("app-prod-dev").reachable?
    @m.scps = []
    r = run_from("app-prod-dev")
    assert_equal %i[createRole], kinds(for_item(r, [:principal, @m.new_role]))
  end

  def test_policy_version_needs_control_of_an_attached_principal
    r = run_from("app-prod-policyadmin")
    refute r.reachable?, "it can write app-prod-ci's policy but cannot become app-prod-ci"
    assert_includes r.data, @m.principals[idx(@m, "app-prod-ci")].write
    @m.policies.first.attached << idx(@m, "app-prod-policyadmin")
    boosted = @m.principals[idx(@m, "app-prod-policyadmin")].boost
    assert_equal %i[createPolicyVersion useWritten], kinds(for_item(run_from("app-prod-policyadmin"), [:principal, boosted]))
  end

  def test_list_functions_needs_resource_star
    m = load_fixture("reach")
    ro = m.principals[idx(m, "app-prod-readonly")]
    ro.allow.clear
    ro.allow << Iamreach::Stmt.new(actions: ["lambda:list*"], resources: ["arn:aws:lambda:*:*:function:*"], origin: "test")
    refute run_from("app-prod-readonly", m).reachable?, "ListFunctions has no resource type; a function ARN does not allow it"
    ro.allow << Iamreach::Stmt.new(actions: ["lambda:listfunctions"], resources: ["*"], origin: "test")
    r = run_from("app-prod-readonly", m)
    assert_equal [%i[listFunctions]], r.violations.map { kinds(it) }
  end

  def test_admin_violations_are_shortened_in_the_report
    text = Iamreach::Report.new(@m, nil).reachable(run_from("app-prod-ops"))
    assert_match(/and \d+ more administrator-equivalent: /, text)
  end
end
