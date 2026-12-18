# frozen_string_literal: true

require_relative "lib/iamreach/version"

Gem::Specification.new do |s|
  s.name = "iamreach"
  s.version = Iamreach::VERSION
  s.summary = "What can one taken-over AWS principal reach? Checked from a Terraform plan, with Lean."
  s.authors = ["hoshinotsuyoshi"]
  s.license = "Apache-2.0"
  s.required_ruby_version = ">= 3.4"
  s.files = Dir["lib/**/*.rb", "exe/*", "lean/**/*.{lean,toml}", "lean/lean-toolchain", "scripts/*", "README.md", "LICENSE"]
  s.bindir = "exe"
  s.executables = ["iamreach"]
  s.metadata["allowed_push_host"] = "https://example.invalid" # not published
end
