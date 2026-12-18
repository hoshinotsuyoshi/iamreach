# frozen_string_literal: true

require "json"

module Iamreach
  module HCL
    # data "aws_iam_policy_document": builds the JSON the provider would make. Values that
    # are not known become HCL::MARK; a statement list that is not known makes the whole
    # document unknown.
    class PolicyDocument
      def initialize(mod, inst)
        @mod = mod
        @inst = inst
      end

      def json
        raw = @mod.raw_body(@inst.block.body, @mod.inst_scope(@inst))
        statements = []
        %w[source_policy_documents override_policy_documents].each do |k|
          docs = raw[k]
          next if docs.nil?
          return UNKNOWN if HCL.deep_unknown?(docs)

          docs.each do |d|
            st = JSON.parse(d)["Statement"]
            st = [st] unless st.is_a?(Array)
            k.start_with?("source") ? statements.unshift(*st) : statements.concat(st)
          end
        end
        blocks = raw["statement"]
        return UNKNOWN if HCL.unknown?(blocks)

        statements += Array(blocks).map { statement(it) }
        doc = { "Version" => raw["version"].is_a?(String) ? raw["version"] : "2012-10-17", "Statement" => statements }
        doc["Id"] = raw["policy_id"] if raw["policy_id"].is_a?(String)
        JSON.generate(doc)
      end

      def list(v)
        return [MARK] if HCL.unknown?(v)

        Array(v).map { HCL.marked(it) }
      end

      def principals(blocks)
        return { "AWS" => [MARK] } if HCL.unknown?(blocks)

        out = {}
        Array(blocks).each do |b|
          type = HCL.marked(b["type"])
          ids = list(b["identifiers"])
          return "*" if type == "*" && ids == ["*"]

          (out[type] ||= []).concat(ids)
        end
        out
      end

      def statement(b)
        s = {}
        s["Sid"] = b["sid"] if b["sid"].is_a?(String)
        s["Effect"] = HCL.unknown?(b["effect"]) ? MARK : (b["effect"] || "Allow")
        { "actions" => "Action", "not_actions" => "NotAction", "resources" => "Resource", "not_resources" => "NotResource" }.each do |k, j|
          s[j] = list(b[k]) if b.key?(k)
        end
        s["Principal"] = principals(b["principals"]) if b.key?("principals")
        s["NotPrincipal"] = principals(b["not_principals"]) if b.key?("not_principals")
        if b.key?("condition")
          conds = b["condition"]
          s["Condition"] = if HCL.unknown?(conds)
                             { MARK => { MARK => [MARK] } }
                           else
                             conds.each_with_object({}) { |c, h| ((h[HCL.marked(c['test'])] ||= {})[HCL.marked(c['variable'])] = list(c["values"])) }
                           end
        end
        s
      end
    end
  end
end
