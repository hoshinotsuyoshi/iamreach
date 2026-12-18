# frozen_string_literal: true

require "minitest/autorun"
require "tmpdir"
require "stringio"
require_relative "../lib/iamreach"

module FixtureHelper
  FIXTURES = File.expand_path("fixtures", __dir__)

  # Made-up AWS managed policies (never real AWS content).
  MANAGED = File.join(FIXTURES, "managed")

  def load_fixture(name, plan: nil, managed: Iamreach::ManagedPolicies.new(MANAGED))
    config = Iamreach::Config.load(File.join(FIXTURES, name, "iamreach.yml"))
    plan ||= File.read(File.join(FIXTURES, name, "plan.json"))
    config.apply(Iamreach::PlanReader.read(plan, account: config.account, region: config.region, managed:, org: config.org))
  end

  def with_managed(name, arns)
    plan = JSON.parse(File.read(File.join(FIXTURES, name, "plan.json")))
    plan["planned_values"]["root_module"]["resources"][0]["values"]["managed_policy_arns"] = arns
    plan
  end

  def idx(model, name) = model.principal_index(name)

  def skip_without_lean
    skip "lake not found" unless Iamreach::LeanCheck.available?
  end
end
