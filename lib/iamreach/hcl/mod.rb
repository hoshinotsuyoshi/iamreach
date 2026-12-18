# frozen_string_literal: true

require "json"

module Iamreach
  module HCL
    # One Terraform module (a directory of .tf files) being evaluated.
    class Mod
      META = %w[count for_each provider depends_on lifecycle provisioner connection].freeze
      ARN_TYPES = %w[aws_iam_role aws_iam_user].freeze

      attr_reader :dir, :prefix, :loader, :children

      def initialize(loader, dir, prefix, inputs: {}, parent: nil)
        @loader = loader
        @dir = dir
        @prefix = prefix
        @inputs = inputs
        @parent = parent
        @resources = {}
        @data = {}
        @locals = {}
        @variables = {}
        @outputs = {}
        @module_blocks = {}
        @memo = {}
        @busy = {}
        @children = {}
        Dir[File.join(dir, "*.tf")].sort.each { |f| read(Parser.parse(File.read(f), f)) }
      end

      def read(body)
        body.items.each do |b|
          next unless b.is_a?(Block)

          case b.type
          when "resource" then @resources["#{b.labels[0]}.#{b.labels[1]}"] = b
          when "data" then @data["#{b.labels[0]}.#{b.labels[1]}"] = b
          when "locals" then b.body.items.each { @locals[it.name] = it.expr if it.is_a?(Attr) }
          when "variable" then @variables[b.labels[0]] = b
          when "output" then @outputs[b.labels[0]] = attr_expr(b.body, "value")
          when "module" then @module_blocks[b.labels[0]] = b
          end
        end
      end

      def attr_expr(body, name) = body.items.find { it.is_a?(Attr) && it.name == name }&.expr

      def scope(refs = []) = Scope.new(mod: self, count: nil, each: nil, names: {}, refs:)

      def memo(key)
        return @memo[key] if @memo.key?(key)
        return UNKNOWN if @busy[key] # a cycle

        @busy[key] = true
        @memo[key] = yield
      ensure
        @busy.delete(key)
      end

      def account = loader.account
      def region = loader.region

      # --- names --------------------------------------------------------------------------

      def var(name)
        memo([:var, name]) do
          if @parent.nil? && loader.vars.key?(name)
            loader.vars[name]
          elsif (e = @inputs[name])
            Eval.call(e, @parent.scope)
          elsif (b = @variables[name]) && (d = attr_expr(b.body, "default"))
            Eval.call(d, scope)
          else
            loader.warn(L.new("#{prefix}var.#{name} has no default and no value; it is not known",
                              "#{prefix}var.#{name} に既定値も値も無い。値は決まらないとした"))
            UNKNOWN
          end
        end
      end

      def local(name, sc)
        v, refs = memo([:local, name]) do
          r = []
          e = @locals[name]
          [e ? Eval.call(e, scope(r)) : UNKNOWN, r]
        end
        sc.refs.concat(refs)
        v
      end

      def module_outputs(name, sc)
        sc.refs << "module.#{name}"
        child = child_module(name) or return UNKNOWN
        memo([:outputs, name]) { child.outputs }
      end

      def outputs = @outputs.transform_values { Eval.call(it, scope) }

      def child_module(name)
        return @children[name] if @children.key?(name)

        b = @module_blocks[name] or return nil
        src = Eval.call(attr_expr(b.body, "source"), scope)
        @children[name] =
          if src.is_a?(String) && (src.start_with?("./") || src.start_with?("../"))
            if attr_expr(b.body, "count") || attr_expr(b.body, "for_each")
              loader.note(L.new("#{prefix}module.#{name}", "#{prefix}module.#{name}"),
                          Catalog.conservative(L.new("count / for_each on a module is read as one instance",
                                                     "module の count / for_each は 1 つの実体として読んだ")))
            end
            inputs = b.body.items.select { it.is_a?(Attr) && !%w[source version providers count for_each depends_on].include?(it.name) }
                                 .to_h { [it.name, it.expr] }
            Mod.new(loader, File.expand_path(src, dir), "#{prefix}module.#{name}.", inputs:, parent: self)
          else
            loader.note(L.new("#{prefix}module.#{name} (#{src})", "#{prefix}module.#{name} (#{src})"),
                        Catalog.unverified(L.new("a module that is not a local path is not read; its resources are not in the model",
                                                 "ローカルのパスでない module は読んでいない。その中の資源はモデルに無い")))
            nil
          end
      end

      def module_names = @module_blocks.keys

      # --- instances ----------------------------------------------------------------------

      # [mode, keys]: mode :single, :count, :each or :star (count / for_each not known)
      def expand(block)
        memo([:expand, block.object_id]) do
          if (c = attr_expr(block.body, "count"))
            n = Eval.call(c, scope)
            n.is_a?(Integer) ? [:count, (0...n).to_a] : star(block)
          elsif (f = attr_expr(block.body, "for_each"))
            coll = Eval.call(f, scope)
            case coll
            when Hash then [:each, coll.to_a] if coll.keys.none? { HCL.deep_unknown?(it) }
            when Array then [:each, coll.map { [it, it] }] if coll.none? { HCL.deep_unknown?(it) }
            end || star(block)
          else
            [:single, [nil]]
          end
        end
      end

      def star(block)
        loader.warn(L.new("#{prefix}#{block.labels.join('.')}: count / for_each is not known; read as one instance whose count.index / each are not known",
                          "#{prefix}#{block.labels.join('.')}: count / for_each が決まらない。count.index / each が決まらない 1 つの実体として読んだ"))
        [:star, [nil]]
      end

      def inst_scope(inst)
        mode, = expand(inst.block)
        case mode
        when :count then scope.with(count: inst.key)
        when :each then scope.with(each: Each.new(inst.key[0], inst.key[1]))
        when :star then scope.with(count: UNKNOWN, each: Each.new(UNKNOWN, UNKNOWN))
        else scope
        end
      end

      def instances(kind, type, name, sc)
        key = "#{type}.#{name}"
        sc.refs << (kind == "data" ? "data.#{key}" : key)
        block = (kind == "data" ? @data : @resources)[key] or return UNKNOWN
        mode, keys = expand(block)
        mk = ->(k) { Inst.new(self, block, kind, type, name, k) }
        case mode
        when :single then mk.(nil)
        when :count then keys.map { mk.(it) }
        when :each then keys.to_h { [it[0].to_s, mk.(it)] }
        else UNKNOWN
        end
      end

      def inst_attr(inst, name, sc)
        sc.refs << "#{inst.kind == 'data' ? 'data.' : ''}#{inst.type}.#{inst.name}.#{name}"
        v, refs = memo([:attr, inst.block.object_id, inst.key, name]) do
          r = []
          e = attr_expr(inst.block.body, name)
          [e && !META.include?(name) ? Eval.call(e, inst_scope(inst).with(refs: r)) : computed(inst, name), r]
        end
        sc.refs.concat(refs)
        v
      end

      def known(inst, name)
        e = attr_expr(inst.block.body, name)
        e ? Eval.call(e, inst_scope(inst)) : nil
      end

      # Attributes that Terraform computes, where the value follows from the configuration.
      def computed(inst, name)
        return data_attr(inst, name) if inst.kind == "data"

        n = known(inst, inst.type == "aws_s3_bucket" ? "bucket" : "name")
        return UNKNOWN unless n.is_a?(String)

        path = known(inst, "path")
        path = "/" unless path.is_a?(String)
        case [inst.type, name]
        in [("aws_iam_role" | "aws_iam_user"), "arn"] then "arn:aws:iam::#{account}:#{inst.type.delete_prefix('aws_iam_')}#{path}#{n}"
        in [("aws_iam_role" | "aws_iam_user" | "aws_s3_bucket"), "id"] then n
        in ["aws_iam_policy", ("arn" | "id")] then "arn:aws:iam::#{account}:policy#{path}#{n}"
        in ["aws_s3_bucket", "arn"] then "arn:aws:s3:::#{n}"
        in ["aws_lambda_function", _] then function_attr(inst, name)
        in ["aws_secretsmanager_secret", ("arn" | "id")] then Partial.new(["arn:aws:secretsmanager:#{region}:#{account}:secret:#{n}-", :unknown])
        in ["aws_codebuild_project", "arn"] then "arn:aws:codebuild:#{region}:#{account}:project/#{n}"
        else UNKNOWN
        end
      end

      def function_attr(inst, name)
        n = known(inst, "function_name")
        return UNKNOWN unless n.is_a?(String)

        case name
        when "arn" then "arn:aws:lambda:#{region}:#{account}:function:#{n}"
        when "id" then n
        else UNKNOWN
        end
      end

      def data_attr(inst, name)
        case [inst.type, name]
        in ["aws_caller_identity", "account_id"] then account
        in ["aws_region", ("name" | "region" | "id")] then region
        in ["aws_partition", "partition"] then "aws"
        in ["aws_iam_policy_document", ("json" | "minified_json")] then PolicyDocument.new(self, inst).json
        else UNKNOWN
        end
      end

      # --- planned values -----------------------------------------------------------------

      # Values of a block body with unknowns kept (for policy documents).
      def raw_body(body, sc)
        out = {}
        body.items.each do |it|
          case it
          when Attr then out[it.name] = Eval.call(it.expr, sc) unless META.include?(it.name)
          when Block
            next if META.include?(it.type)

            if it.type == "dynamic"
              label = it.labels[0]
              blocks = dynamic_blocks(it, sc)
              out[label] = blocks.equal?(UNKNOWN) ? UNKNOWN : (out[label].is_a?(Array) ? out[label] : []) + blocks.map { |b, s| raw_body(b, s) }
            else
              (out[it.type] = out[it.type].is_a?(Array) ? out[it.type] : []) << raw_body(it.body, sc) unless out[it.type].equal?(UNKNOWN)
            end
          end
        end
        out
      end

      # [[content body, scope]] or UNKNOWN
      def dynamic_blocks(block, sc)
        coll = Eval.call(attr_expr(block.body, "for_each"), sc)
        return UNKNOWN if HCL.unknown?(coll) || (coll.is_a?(Array) && coll.any? { HCL.unknown?(it) })

        it_name = (e = attr_expr(block.body, "iterator")).is_a?(Var) ? e.name : block.labels[0]
        content = block.body.items.find { it.is_a?(Block) && it.type == "content" } or return []
        Eval.pairs(coll).map { |k, v| [content.body, sc.bind(it_name, { "key" => k, "value" => v })] }
      end

      # [values, after_unknown, references by attribute path]
      def planned(body, sc, path = nil)
        values = {}
        unknown = {}
        refs = {}
        put = ->(type, sub) do
          values[type] = values[type].is_a?(Array) ? values[type] : []
          unknown[type] = unknown[type].is_a?(Array) ? unknown[type] : []
          values[type] << sub[0]
          unknown[type] << sub[1]
          sub[2].each { |k, v| (refs[k] ||= []).concat(v) }
        end
        body.items.each do |it|
          case it
          when Attr
            next if META.include?(it.name)

            r = []
            v = Eval.call(it.expr, sc.with(refs: r))
            refs[[path, it.name].compact.join(".")] = r.uniq
            if HCL.deep_unknown?(v) || v.is_a?(Inst) || v.is_a?(NS)
              unknown[it.name] = true
            else
              values[it.name] = plain(v)
            end
          when Block
            next if META.include?(it.type)

            if it.type == "dynamic"
              label = it.labels[0]
              blocks = dynamic_blocks(it, sc)
              if blocks.equal?(UNKNOWN)
                unknown[label] = true
              else
                blocks.each { |b, s| put.(label, planned(b, s, [path, label].compact.join("."))) }
              end
            else
              put.(it.type, planned(it.body, sc, [path, it.type].compact.join(".")))
            end
          end
        end
        [values, unknown, refs]
      end

      def plain(v)
        case v
        when Array then v.map { plain(it) }
        when Hash then v.transform_values { plain(it) }
        else v
        end
      end

      def address_key(mode, key)
        case mode
        when :count then "[#{key}]"
        when :each then "[#{JSON.generate(key[0].to_s)}]"
        when :star then "[*]"
        else ""
        end
      end

      # => [planned module, resource changes, configuration module]
      def plan
        resources = []
        changes = []
        config = []
        @resources.each_value do |b|
          type, name = b.labels
          mode, keys = expand(b)
          exprs = {}
          keys.each do |k|
            inst = Inst.new(self, b, "resource", type, name, k)
            values, unknown, refs = planned(b.body, inst_scope(inst))
            address = "#{prefix}#{type}.#{name}#{address_key(mode, k)}"
            resources << { "address" => address, "mode" => "managed", "type" => type, "name" => name, "values" => values }
            changes << { "address" => address, "change" => { "after_unknown" => unknown } }
            refs.each { |p, r| (exprs[p] ||= []).concat(r) }
          end
          config << { "address" => "#{type}.#{name}", "type" => type, "name" => name,
                      "expressions" => exprs.transform_values { { "references" => it.uniq } } }
        end
        child_planned = []
        calls = {}
        module_names.each do |n|
          child = child_module(n) or next
          cp, cc, cm = child.plan
          child_planned << cp.merge("address" => "#{prefix}module.#{n}")
          changes.concat(cc)
          calls[n] = { "module" => cm }
        end
        [{ "resources" => resources, "child_modules" => child_planned }, changes, { "resources" => config, "module_calls" => calls }]
      end
    end
  end
end
