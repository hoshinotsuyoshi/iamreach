# frozen_string_literal: true

require_relative "hcl/values"
require_relative "hcl/parser"
require_relative "hcl/evaluator"
require_relative "hcl/functions"
require_relative "hcl/policy_document"
require_relative "hcl/mod"

module Iamreach
  module HCL
    # Reads a directory of Terraform files (no terraform command) into the shape of
    # `terraform show -json` that PlanReader reads.
    class Loader
      attr_reader :account, :region, :notes, :warnings

      # vars: values of the root module's variables ({name => Ruby value})
      def self.load(dir, account:, region:, vars: {}) = new(dir, account:, region:, vars:).tap(&:run)

      # A .tfvars file => {name => value} (literal values only; anything else is unknown).
      def self.read_tfvars(path)
        Parser.parse(File.read(path), path).items.grep(Attr).to_h do |a|
          [a.name, Eval.call(a.expr, Scope.new(mod: nil, count: nil, each: nil, names: {}, refs: []))]
        rescue StandardError
          [a.name, UNKNOWN]
        end
      end

      attr_reader :vars

      def initialize(dir, account:, region:, vars: {})
        @dir = File.expand_path(dir)
        @vars = vars
        @account = account
        @region = region
        @notes = []
        @warnings = []
      end

      attr_reader :plan

      def note(subject, source) = (@notes << [subject, source] unless @notes.include?([subject, source]))
      def warn(msg) = (@warnings << msg unless @warnings.include?(msg))

      def run
        raise ArgumentError, "no .tf files in #{@dir}" if Dir[File.join(@dir, "*.tf")].empty?

        planned, changes, config = Mod.new(self, @dir, "").plan
        @plan = { "format_version" => "1.2", "planned_values" => { "root_module" => planned },
                  "resource_changes" => changes, "configuration" => { "root_module" => config } }
        note(L.new("Terraform files read without terraform", "terraform を使わずに読んだ .tf"),
             Catalog.unverified(L.new("iamreach evaluates the HCL itself (variables from their defaults or --var / --var-file, no state); values Terraform computes are unknown, except ARNs that follow from names",
                                      "iamreach が HCL を自分で評価した (variable は既定値か --var / --var-file の値、state は読まない)。Terraform が計算する値は決まらないとした。名前から決まる ARN は除く")))
        self
      end

      # Puts the notes and warnings into a model made from this plan.
      def annotate(model)
        @notes.each { |s, src| model.assume(s, src) }
        @warnings.each { model.warn(it) }
        model
      end
    end
  end
end
