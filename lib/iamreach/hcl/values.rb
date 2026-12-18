# frozen_string_literal: true

module Iamreach
  module HCL
    # A value that cannot be known without Terraform (computed at apply time, a variable
    # with no default, an unsupported function...).
    class UnknownValue
      def inspect = "(unknown)"
      def to_s = "(unknown)"
    end
    UNKNOWN = UnknownValue.new.freeze

    # A string with unknown parts: parts are Strings and :unknown.
    Partial = Data.define(:parts) do
      def to_s = parts.map { it == :unknown ? "*" : it }.join
    end

    # Where a policy needs a value that is not known: the policy reader treats it like a
    # wildcard in an Allow, and leaves the statement out in a Deny.
    MARK = "${iamreach:unknown}"

    module_function

    def unknown?(v) = v.equal?(UNKNOWN)

    def deep_unknown?(v)
      case v
      when UnknownValue, Partial then true
      when Array then v.any? { deep_unknown?(it) }
      when Hash then v.values.any? { deep_unknown?(it) }
      else false
      end
    end

    # For JSON documents (jsonencode, policy documents): unknown parts become MARK.
    def marked(v)
      case v
      when UnknownValue then MARK
      when Partial then v.parts.map { it == :unknown ? MARK : it }.join
      when Array then v.map { marked(it) }
      when Hash then v.transform_values { marked(it) }
      else v
      end
    end
  end
end
