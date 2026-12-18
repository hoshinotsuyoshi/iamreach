# frozen_string_literal: true

require_relative "test_helper"

# examples/db-password: the read-only role reaches the database password through CodeBuild and
# Lambda; the fixed version does not.
class ExamplesTest < Minitest::Test
  DIR = File.expand_path("../examples/db-password", __dir__)

  def run_cli(version, *extra)
    out = StringIO.new
    code = Iamreach::CLI.run([File.join(DIR, version), "--config", File.join(DIR, "iamreach.yml"), *extra], out:)
    [code, out.string]
  end

  def test_db_password_is_reached_through_codebuild_and_lambda
    code, out = run_cli("vulnerable", "--no-lean")
    assert_equal 1, code
    assert_includes out, "REACHABLE from role dev-readonly"
    assert_includes out, "1. As role dev-readonly, call lambda:GetFunctionConfiguration on function app-api and read its environment variables."
    assert_includes out, "1. As role dev-readonly, call codebuild:StartBuild on project app-migrate with buildspecOverride."
    assert_includes out, "2. As role app-migrate, call secretsmanager:GetSecretValue on secret app-db-password"
  end

  def test_fixed_is_not_reached_and_lean_checks_it
    lean = Iamreach::LeanCheck.available?
    Dir.mktmpdir do |tmp|
      # a relative --out, while Lean runs in another directory
      code, out = Dir.chdir(tmp) { run_cli("fixed", *(lean ? ["--out", "lean-out"] : ["--no-lean"])) }
      assert_equal 0, code, out
      assert_includes out, "not reachable from role dev-readonly"
      assert_includes out, "function app-api has no environment variables; nothing to protect"
      assert_equal 3, out.scan("Lean: checked").size if lean
    end
  end
end
