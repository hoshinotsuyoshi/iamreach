# frozen_string_literal: true

require_relative "test_helper"

# Outside starts: federated identities (GitHub OIDC ...) searched like principals.
class ExternalTest < Minitest::Test
  include FixtureHelper

  def reached(name)
    m = load_fixture(name)
    s = Iamreach::Search.new(m)
    m.starts.to_h { [m.principals[it].name, s.run(it)] }
  end

  def test_declared_and_undeclared_starts
    r = reached("oidc")
    m = load_fixture("oidc")
    names = ->(res) { res.principals.map { m.principals[it].name } }
    assert_equal %w[app-main-ci app-branches undeclared-1], m.principals.select { it.kind == :external }.map(&:name)
    refute r["app-main-ci"].reachable?, "app-main-ci may read db-password"
    assert_equal %w[app-task deploy-any deploy-main deploy-nosub app-main-ci].sort, names.(r["app-main-ci"]).sort
    refute_includes names.(r["app-main-ci"]), "idp-reader"
    assert r["app-branches"].reachable?, "refs/heads/* includes main"
    assert r["undeclared-1"].reachable?
    assert_equal %w[idp-reader undeclared-1].sort, names.(r["undeclared-1"]).sort
  end

  def test_warnings_and_assumptions
    m = load_fixture("oidc")
    assert_equal ["aws_iam_role.deploy_nosub"], m.warnings.select { it.en.include?("no condition on \"sub\"") }.map { it.en[/\A\S+/] }
    assert(m.assumptions.any? { it.subject.en == "outside start app-branches" && it.source.kind == :unverified })
  end

  def test_marked_values
    c = ->(op, *values) { Iamreach::Cond.new(op:, key: "k", values:, if_exists: false) }
    any = [["k", Iamreach::AnyValue.new("repo:o/a:ref:refs/heads/")]]
    h = ->(cond, deny = false) { Iamreach::Search.holds?(cond, any, deny) }
    assert h.(c.(:eq, "repo:o/a:ref:refs/heads/main"))
    refute h.(c.(:eq, "repo:o/b:ref:refs/heads/main"))
    assert h.(c.(:like, "repo:o/a:*"))
    refute h.(c.(:like, "repo:o/a:pull_request"))
    refute h.(c.(:eq, "repo:o/a:ref:refs/heads/main"), true), "a Deny counts only when every value meets it"
    assert h.(c.(:like, "repo:o/a:*"), true)
    assert h.(c.(:neq, "repo:o/b:x"), true)
  end

  def test_star_only_at_the_end
    config = Iamreach::Config.new("account_id" => "111122223333", "region" => "ap-northeast-1",
                                  "external" => [{ "name" => "x", "github" => "o/a", "sub" => "repo:o/*:ref:main" }])
    assert_raises(Iamreach::Config::Error) { config.apply(load_fixture("safe")) }
  end

  def test_report_in_japanese
    out = StringIO.new
    Iamreach::CLI.run([File.join(FIXTURES, "oidc", "plan.json"), "--config", File.join(FIXTURES, "oidc", "iamreach.yml"), "--no-lean", "--lang", "ja"], out:)
    assert_includes out.string, "届く: 外の起点 app-branches (sub が repo:example-org/example-app:ref:refs/heads/* の GitHub の workflow)から"
    assert_includes out.string, "sts:AssumeRoleWithWebIdentity で deploy-main ロールを引き受ける"
  end
end
