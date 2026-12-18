# frozen_string_literal: true

require "json"

module Iamreach
  module HCL
    # Evaluation scope: the module, the instance keys (count / each), extra names (for
    # expressions, dynamic iterators) and the reference collector of the current attribute.
    Scope = Data.define(:mod, :count, :each, :names, :refs) do
      def with(**kw) = Scope.new(**to_h.merge(kw))
      def bind(name, value) = with(names: names.merge(name => value))
    end

    Each = Data.define(:key, :value)

    # Namespaces reached by the first word of a reference.
    NS = Data.define(:kind, :mod, :name)       # kind: :var :local :module :data :data_type :type :path :terraform :count :each
    # One instance of a resource or data block.
    Inst = Data.define(:mod, :block, :kind, :type, :name, :key)

    class EvalError < StandardError; end

    # Evaluates expressions. Unknown values propagate (HCL::UNKNOWN / HCL::Partial).
    module Eval
      module_function

      def call(e, sc)
        case e
        when Lit then e.value
        when Template then template(e.parts, sc)
        when Tuple then e.items.map { call(it, sc) }
        when Obj
          e.pairs.each_with_object({}) do |(k, v), h|
            key = call(k, sc)
            return UNKNOWN if HCL.deep_unknown?(key)

            h[key.to_s] = call(v, sc)
          end
        when Var then var(e.name, sc)
        when GetAttr then get_attr(call(e.obj, sc), e.name, sc)
        when Index
          k = call(e.key, sc)
          index(call(e.obj, sc), k, sc)
        when Splat then splat(call(e.obj, sc), e.rest, sc)
        when SplatItem then sc.names.fetch(:__splat)
        when Call then Functions.call(e.name, e.args, e.expand, sc)
        when Cond
          c = call(e.cond, sc)
          return UNKNOWN if HCL.deep_unknown?(c)

          c ? call(e.a, sc) : call(e.b, sc)
        when BinOp then binop(e.op, call(e.a, sc), call(e.b, sc))
        when UnOp
          v = call(e.a, sc)
          return UNKNOWN if HCL.deep_unknown?(v)

          e.op == "!" ? !v : -v
        when ForExpr then for_expr(e, sc)
        else raise EvalError, "cannot evaluate #{e.class}"
        end
      end

      def template(parts, sc)
        out = []
        parts.each do |p|
          case p
          when String then out << p
          when Interp then push(out, call(p.expr, sc))
          when IfDir
            c = call(p.cond, sc)
            return UNKNOWN if HCL.deep_unknown?(c)

            push(out, template(c ? p.then_parts : p.else_parts, sc))
          when ForDir
            coll = call(p.coll, sc)
            return UNKNOWN if HCL.deep_unknown?(coll)

            pairs(coll).each do |k, v|
              s2 = sc.bind(p.val, v)
              s2 = s2.bind(p.key, k) if p.key
              push(out, template(p.parts, s2))
            end
          end
        end
        out.include?(:unknown) ? Partial.new(out.slice_when { |a, b| a == :unknown || b == :unknown }.map { it.first == :unknown ? :unknown : it.join }) : out.join
      end

      def push(out, v)
        case v
        when UnknownValue then out << :unknown
        when Partial then out.concat(v.parts)
        when nil then nil
        when Hash, Array, Inst, NS then out << :unknown
        else out << v.to_s
        end
      end

      def pairs(coll)
        case coll
        when Array then coll.each_with_index.map { |v, i| [i, v] }
        when Hash then coll.to_a
        else []
        end
      end

      def var(name, sc)
        return sc.names[name] if sc.names.key?(name)

        case name
        when "var", "local", "module", "data", "path", "terraform" then NS.new(name.to_sym, sc.mod, nil)
        when "count" then sc.count.nil? ? UNKNOWN : { "index" => sc.count }
        when "each" then sc.each.nil? ? UNKNOWN : { "key" => sc.each.key, "value" => sc.each.value }
        when "self" then UNKNOWN
        else NS.new(:type, sc.mod, name)
        end
      end

      def get_attr(v, name, sc)
        case v
        when NS then ns_attr(v, name, sc)
        when Inst then sc.mod.inst_attr(v, name, sc)
        when Hash then v.fetch(name) { UNKNOWN }
        else UNKNOWN
        end
      end

      def ns_attr(ns, name, sc)
        m = ns.mod
        case ns.kind
        when :var then m.var(name)
        when :local then m.local(name, sc)
        when :module then m.module_outputs(name, sc)
        when :data then NS.new(:data_type, m, name)
        when :data_type then m.instances("data", ns.name, name, sc)
        when :type then m.instances("resource", ns.name, name, sc)
        when :path then name == "module" || name == "root" ? m.dir : UNKNOWN
        when :terraform then name == "workspace" ? "default" : UNKNOWN
        end
      end

      def index(v, k, sc)
        return UNKNOWN if HCL.deep_unknown?(k) || HCL.unknown?(v)

        case v
        when Array then k.is_a?(Integer) ? v.fetch(k) { UNKNOWN } : UNKNOWN
        when Hash then v.fetch(k.to_s) { UNKNOWN }
        when Inst, NS then get_attr(v, k.to_s, sc)
        else UNKNOWN
        end
      end

      def splat(v, rest, sc)
        return UNKNOWN if HCL.unknown?(v)

        list = case v
               when nil then []
               when Array then v
               when Hash then v.values
               else [v]
               end
        list.map { call(rest, sc.bind(:__splat, it)) }
      end

      def binop(op, a, b)
        return UNKNOWN if HCL.deep_unknown?(a) || HCL.deep_unknown?(b)

        case op
        when "==" then a == b
        when "!=" then a != b
        when "&&" then a && b
        when "||" then a || b
        when "<" then a < b
        when ">" then a > b
        when "<=" then a <= b
        when ">=" then a >= b
        when "+" then a + b
        when "-" then a - b
        when "*" then a * b
        when "/" then a.fdiv(b)
        when "%" then a % b
        end
      rescue StandardError
        UNKNOWN
      end

      def for_expr(e, sc)
        coll = call(e.coll, sc)
        return UNKNOWN if HCL.unknown?(coll)

        rows = pairs(coll).filter_map do |k, v|
          s2 = sc.bind(e.val, v)
          s2 = s2.bind(e.key, k) if e.key
          if e.cond
            c = call(e.cond, s2)
            return UNKNOWN if HCL.deep_unknown?(c)
            next unless c
          end
          [e.object ? call(e.kexpr, s2) : nil, call(e.vexpr, s2)]
        end
        return rows.map(&:last) unless e.object
        return UNKNOWN if rows.any? { HCL.deep_unknown?(it.first) }

        if e.group
          rows.group_by { it.first.to_s }.transform_values { it.map(&:last) }
        else
          rows.to_h { [it.first.to_s, it.last] }
        end
      end
    end
  end
end
