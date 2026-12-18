# frozen_string_literal: true

require_relative "test_helper"
require "stringio"

class CLITest < Minitest::Test
  include FixtureHelper

  def run_cli(name, *extra)
    out = StringIO.new
    code = Iamreach::CLI.run([File.join(FIXTURES, name, "plan.json"), "--config", File.join(FIXTURES, name, "iamreach.yml"),
                              "--managed-dir", MANAGED, *extra], out:)
    [code, out.string]
  end

  def test_reach_exit_code_and_steps
    code, out = run_cli("reach", "--no-lean")
    assert_equal 1, code
    assert_includes out, "REACHABLE from role app-prod-readonly"
    assert_includes out, "2. As role app-prod-task, call secretsmanager:GetSecretValue on secret db-password"
    assert_includes out, "Assumptions:"
  end

  def test_japanese_report
    code, out = run_cli("reach", "--no-lean", "--lang", "ja")
    assert_equal 1, code
    assert_includes out, "届く: app-prod-readonly ロールから"
    assert_includes out, "1. app-prod-readonly ロールとして、関数 app-prod-api のコードを lambda:UpdateFunctionCode で差し替える。" \
                         "新しいコードは app-prod-task ロールで動き、環境変数も見える。"
    assert_includes out, "2. app-prod-task ロールとして、秘密 db-password の値を secretsmanager:GetSecretValue で読む。"
    assert_includes out, "前提:"
    refute_match(/REACHABLE|not reachable|Assumptions|statement|is not known/, out)
  end

  def test_japanese_assumptions_and_warnings
    _, out = run_cli("safe", "--no-lean", "--lang", "ja")
    assert_includes out, "app-prod-readonly ロールの arn:aws:iam::aws:policy/AWSBillingReadOnlyAccess"
    assert_includes out, "ExampleReadOnly (aws_iam_role.readonly) — AWS 管理ポリシー v3 (既定の版)、2026-12-13 に取得 https://example.com/"
    assert_includes out, "environment が plan で決まらない"
    assert_includes out, "の信頼ポリシーの文 0 — 条件 Bool aws:MultiFactorAuthPresent: 評価できないので満たせるとした"
  end

  def test_safe_with_lean
    skip_without_lean
    Dir.mktmpdir do |dir|
      code, out = run_cli("safe", "--out", dir)
      assert_equal 0, code, out
      assert_equal 5, out.scan("Lean: checked").size
      assert_includes out, "Lean: 5 closed sets checked"
    end
  end
end
