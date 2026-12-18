# frozen_string_literal: true

require "json"

module Iamreach
  module HCL
    # Terraform functions that iamreach evaluates. Any other function gives UNKNOWN.
    module Functions
      module_function

      # Functions that keep unknown values inside their result instead of becoming unknown.
      STRUCTURAL = %w[jsonencode concat merge flatten tolist toset tomap compact distinct coalesce try].freeze

      def call(name, arg_exprs, expand, sc)
        if name == "try" || name == "can"
          return try_or_can(name, arg_exprs, sc)
        end

        args = arg_exprs.map { Eval.call(it, sc) }
        if expand
          last = args.pop
          return UNKNOWN unless last.is_a?(Array)

          args.concat(last)
        end
        return UNKNOWN unless respond_to?("fn_#{name}", true)
        return UNKNOWN if !STRUCTURAL.include?(name) && args.any? { HCL.deep_unknown?(it) }

        send("fn_#{name}", *args)
      rescue StandardError
        UNKNOWN
      end

      def try_or_can(name, exprs, sc)
        exprs.each do |e|
          v = Eval.call(e, sc)
          return name == "can" ? true : v
        rescue StandardError
          next
        end
        name == "can" ? false : UNKNOWN
      end

      def fn_jsonencode(v)
        return UNKNOWN if HCL.unknown?(v)

        JSON.generate(HCL.marked(v))
      end

      def fn_jsondecode(s) = JSON.parse(s)
      def fn_merge(*hs) = hs.any? { HCL.unknown?(it) } ? UNKNOWN : hs.compact.reduce({}, :merge)
      def fn_concat(*ls) = ls.any? { HCL.unknown?(it) } ? UNKNOWN : ls.flatten(1)
      def fn_flatten(l) = HCL.unknown?(l) ? UNKNOWN : l.flatten
      def fn_tolist(l) = HCL.unknown?(l) ? UNKNOWN : l.to_a
      def fn_toset(l) = HCL.unknown?(l) ? UNKNOWN : l.to_a.uniq
      def fn_tomap(h) = h
      def fn_tostring(v) = v.to_s
      def fn_tonumber(v) = v.to_s.include?(".") ? v.to_f : v.to_i
      def fn_compact(l) = HCL.unknown?(l) ? UNKNOWN : l.reject { it.nil? || it == "" }
      def fn_distinct(l) = HCL.unknown?(l) ? UNKNOWN : l.uniq
      def fn_coalesce(*vs) = vs.find { !it.nil? && it != "" } || UNKNOWN
      def fn_length(v) = v.size
      def fn_keys(h) = h.keys.sort
      def fn_values(h) = h.sort.map(&:last)
      def fn_lookup(h, k, default = UNKNOWN) = h.fetch(k.to_s, default)
      def fn_contains(l, v) = l.include?(v)
      def fn_element(l, i) = l[i % l.size]
      def fn_join(sep, l) = l.join(sep)
      def fn_split(sep, s) = s.split(sep, -1)
      def fn_lower(s) = s.downcase
      def fn_upper(s) = s.upcase
      def fn_trimspace(s) = s.strip
      def fn_trimprefix(s, p) = s.delete_prefix(p)
      def fn_trimsuffix(s, p) = s.delete_suffix(p)
      def fn_startswith(s, p) = s.start_with?(p)
      def fn_endswith(s, p) = s.end_with?(p)
      def fn_substr(s, off, len) = len.negative? ? s[off..] : s[off, len]
      def fn_zipmap(ks, vs) = ks.zip(vs).to_h
      def fn_formatlist(f, *ls) = ls.first.each_index.map { |i| fn_format(f, *ls.map { it[i] }) }

      def fn_replace(s, from, to)
        if from.start_with?("/") && from.end_with?("/") && from.size > 1
          s.gsub(Regexp.new(from[1..-2]), to.gsub(/\$(\d)/, '\\\\\1'))
        else
          s.gsub(from, to)
        end
      end

      def fn_format(f, *args)
        i = -1
        f.gsub(/%(%|[-+ 0#]*\d*(?:\.\d+)?[sdqvtf])/) do
          spec = Regexp.last_match(1)
          next "%" if spec == "%"

          i += 1
          a = args[i]
          case spec[-1]
          when "q" then JSON.generate(a.to_s)
          when "v", "s", "t" then a.to_s
          else Kernel.format("%#{spec}", a)
          end
        end
      end
    end
  end
end
