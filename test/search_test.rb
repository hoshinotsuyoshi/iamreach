# frozen_string_literal: true

require_relative "test_helper"

class SearchTest < Minitest::Test
  include FixtureHelper

  def test_readonly_rewrites_lambda_and_reads_secret
    m = load_fixture("reach")
    r = Iamreach::Search.new(m).run(idx(m, "app-prod-readonly"))
    assert r.reachable?
    secret = r.violations.find { it.item == [:datum, m.secrets.first.datum] }
    assert_equal %i[updateFnCode getSecretValue], secret.path.map { it.move.kind }
    assert_equal idx(m, "app-prod-task"), secret.path.last.by
    text = Iamreach::Report.new(m, nil).reachable(r)
    assert_includes text, "lambda:UpdateFunctionCode on function app-prod-api"
  end

  def test_allowed_principals_are_not_violations
    m = load_fixture("reach")
    s = Iamreach::Search.new(m)
    refute s.run(idx(m, "app-prod-task")).reachable?
    admin = s.run(idx(m, "app-prod-admin"))
    refute admin.reachable?, "admin is allowed, and so allowed everything"
    assert_equal m.principals.size, admin.principals.size
  end

  def test_explicit_deny_stops_it
    m = load_fixture("deny")
    r = Iamreach::Search.new(m).run(idx(m, "app-prod-readonly"))
    refute r.reachable?
    assert_equal [idx(m, "app-prod-readonly")], r.principals
  end

  def test_safe_fixture_has_nothing_reachable
    m = load_fixture("safe")
    s = Iamreach::Search.new(m)
    m.targets.each { refute s.run(it).reachable?, m.principals[it].label }
  end

  def test_a_managed_policy_with_lambda_get_reads_environment_variables
    m = load_fixture("safe", plan: with_managed("safe", ["arn:aws:iam::aws:policy/ExampleLambdaRead"]))
    r = Iamreach::Search.new(m).run(idx(m, "app-prod-readonly"))
    assert_equal [%i[getFnConfig]], r.violations.map { it.path.map { it.move.kind } }
  end

  # Runs only when the user has fetched ReadOnlyAccess (`iamreach fetch-managed ReadOnlyAccess`).
  def test_fetched_read_only_access_reads_environment_variables
    managed = Iamreach::ManagedPolicies.new
    skip "ReadOnlyAccess not fetched" unless managed["arn:aws:iam::aws:policy/ReadOnlyAccess"]
    m = load_fixture("safe", plan: with_managed("safe", ["arn:aws:iam::aws:policy/ReadOnlyAccess"]), managed:)
    r = Iamreach::Search.new(m).run(idx(m, "app-prod-readonly"))
    assert_equal [%i[getFnConfig]], r.violations.map { it.path.map { it.move.kind } }
  end

  def test_admin_start_that_is_not_allowed
    m = load_fixture("reach")
    m.admin_allowed = []
    r = Iamreach::Search.new(m).run(idx(m, "app-prod-admin"))
    v = r.violations.find { it.item == [:principal, idx(m, "app-prod-admin")] }
    assert_empty v.path
  end

  def test_create_function_needs_pass_role_and_lambda_trust
    m = load_fixture("safe")
    ci = m.principals[idx(m, "ci-deployer")]
    ci.allow << Iamreach::Stmt.new(actions: ["lambda:createfunction"], resources: ["arn:aws:lambda:*:*:function:ci-*"], origin: "test")
    r = Iamreach::Search.new(m).run(idx(m, "ci-deployer"))
    assert r.reachable?
    assert_equal %i[createFnPassRole getSecretValue], r.violations.first.path.map { it.move.kind }
    ci.deny << Iamreach::Stmt.new(actions: ["lambda:*"], resources: ["arn:aws:lambda:*"], origin: "test")
    refute Iamreach::Search.new(m).run(idx(m, "ci-deployer")).reachable?
  end
end
