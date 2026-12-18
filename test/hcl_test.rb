# frozen_string_literal: true

require_relative "test_helper"

class HCLTest < Minitest::Test
  include FixtureHelper
  H = Iamreach::HCL

  # Evaluates `expr` in a module made of `src` (written to a temporary directory).
  def ev(expr, src = "")
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "main.tf"), "#{src}\nlocals {\n  __x = #{expr}\n}\n")
      loader = H::Loader.new(dir, account: "111122223333", region: "ap-northeast-1")
      mod = H::Mod.new(loader, dir, "")
      mod.local("__x", mod.scope)
    end
  end

  def test_literals_templates_and_operators
    assert_equal "a-b", ev('"a-${"b"}"')
    assert_equal [1, 2], ev("[1, 2]")
    assert_equal({ "k" => "v" }, ev('{ k = "v" }'))
    assert_equal(-2, ev("false ? 1 : -2"))
    assert_equal "yes", ev('<<-EOT
      %{ if 1 == 1 }yes%{ else }no%{ endif }
    EOT
    ').strip
    assert_equal "x,y", ev('join(",", [for s in ["X", "Y"] : lower(s)])')
    assert_equal({ "a" => [1, 2] }, ev('{ for p in [["a", 1], ["a", 2]] : p[0] => p[1]... }'))
    assert_equal ["arn:aws:iam::111122223333:role/r"], ev("aws_iam_role.r[*].arn", 'resource "aws_iam_role" "r" { name = "r" }')
  end

  def test_unknown_values
    assert H.unknown?(ev("var.nope", 'variable "nope" {}'))
    v = ev('"arn:aws:s3:::${var.nope}/*"', 'variable "nope" {}')
    assert_equal ["arn:aws:s3:::", :unknown, "/*"], v.parts
    assert H.unknown?(ev("var.nope ? 1 : 2", 'variable "nope" {}'))
    assert H.unknown?(ev('templatefile("x", {})'))
    assert_includes ev("jsonencode({ Resource = var.nope })", 'variable "nope" {}'), H::MARK
  end

  def test_count_for_each_and_computed_arns
    src = <<~TF
      resource "aws_iam_role" "c" {
        count = 2
        name  = "c-${count.index}"
      }
      resource "aws_iam_role" "e" {
        for_each = toset(["a", "b"])
        name     = "e-${each.key}"
        path     = "/svc/"
      }
      resource "aws_secretsmanager_secret" "s" { name = "db" }
    TF
    assert_equal "c-1", ev("aws_iam_role.c[1].name", src)
    assert_equal "arn:aws:iam::111122223333:role/svc/e-b", ev('aws_iam_role.e["b"].arn', src)
    assert_equal ["arn:aws:secretsmanager:ap-northeast-1:111122223333:secret:db-", :unknown], ev("aws_secretsmanager_secret.s.arn", src).parts
  end

  def test_policy_document
    src = <<~TF
      variable "who" {}
      data "aws_iam_policy_document" "d" {
        statement {
          actions   = ["s3:GetObject"]
          resources = ["arn:aws:s3:::b/*"]
          principals {
            type        = "AWS"
            identifiers = [var.who]
          }
        }
        dynamic "statement" {
          for_each = ["kms:Decrypt"]
          content {
            effect    = "Deny"
            actions   = [statement.value]
            resources = ["*"]
          }
        }
      }
    TF
    doc = JSON.parse(ev("data.aws_iam_policy_document.d.json", src))
    assert_equal [{ "Effect" => "Allow", "Action" => ["s3:GetObject"], "Resource" => ["arn:aws:s3:::b/*"], "Principal" => { "AWS" => [H::MARK] } },
                  { "Effect" => "Deny", "Action" => ["kms:Decrypt"], "Resource" => ["*"] }], doc["Statement"]
  end

  def test_unknown_values_in_policies_help_the_attacker
    m = Iamreach::Model.new(account: "111122223333", region: "ap-northeast-1")
    doc = { "Statement" => [
      { "Effect" => "Allow", "Action" => "s3:GetObject", "Resource" => "arn:aws:s3:::#{H::MARK}/*" },
      { "Effect" => "Deny", "Action" => "s3:GetObject", "Resource" => H::MARK }
    ] }
    pp = Iamreach::PolicyDoc.read(doc, "p", m)
    assert_equal ["arn:aws:s3:::*/*"], pp.allow.first.resources
    assert_empty pp.deny
  end

  def test_var_and_var_file
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "main.tf"), <<~TF)
        variable "who" {}
        variable "path" { default = "/" }
        resource "aws_iam_role" "r" {
          name = "r"
          path = var.path
          assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = var.who } }] })
        }
      TF
      File.write(File.join(dir, "x.tfvars"), %(path = "/svc/"\n))
      vars = H::Loader.read_tfvars(File.join(dir, "x.tfvars")).merge("who" => "arn:aws:iam::111122223333:user/example")
      plan = H::Loader.load(dir, account: "111122223333", region: "ap-northeast-1", vars:).plan
      v = plan.dig("planned_values", "root_module", "resources", 0, "values")
      assert_equal "/svc/", v["path"]
      assert_includes v["assume_role_policy"], "arn:aws:iam::111122223333:user/example"
    end
  end

  def test_modules_with_local_paths_only
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "main.tf"), <<~TF)
        module "remote" {
          source = "example/thing/aws"
        }
      TF
      loader = H::Loader.load(dir, account: "111122223333", region: "ap-northeast-1")
      assert(loader.notes.any? { |s, src| s.to_s.include?("module.remote") && src.kind == :unverified })
    end
  end

  # The same fixtures as plan JSON and as .tf files give the same results.
  def outcome(m)
    s = Iamreach::Search.new(m)
    m.targets.reject { m.principals[it].kind == :unknown }.to_h do |i|
      r = s.run(i)
      [m.principals[i].label, [r.violations.map { |v| v.item.first == :datum ? m.data[v.item.last].label : m.principals[v.item.last].label }.sort,
                               r.principals.map { m.principals[it].label }.sort]]
    end
  end

  def test_plan_json_and_tf_agree
    %w[reach org moves].each do |name|
      config = Iamreach::Config.load(File.join(FIXTURES, name, "iamreach.yml"))
      managed = Iamreach::ManagedPolicies.new(MANAGED)
      hcl = H::Loader.load(File.join(FIXTURES, name, "tf"), account: config.account, region: config.region)
      from_tf = config.apply(Iamreach::PlanReader.read(hcl.plan, account: config.account, region: config.region, managed:, org: config.org))
      from_plan = load_fixture(name)
      assert_equal outcome(from_plan), outcome(from_tf), name
    end
  end

  def test_tf_input_through_lean
    skip_without_lean
    Dir.mktmpdir do |dir|
      out = StringIO.new
      code = Iamreach::CLI.run([File.join(FIXTURES, "org", "tf"), "--config", File.join(FIXTURES, "org", "iamreach.yml"),
                                "--managed-dir", MANAGED, "--out", dir], out:)
      assert_equal 1, code
      assert_equal 3, out.string.scan("Lean: checked").size, out.string
      assert_includes out.string, "Terraform files read without terraform"
    end
  end
end
