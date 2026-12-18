# frozen_string_literal: true

require "json"
require "time"

module Iamreach
  # Reads IAM policy documents (JSON) into Allow / Deny statements with only Action and
  # Resource (and Principal, for resource policies). Parts the model does not handle are
  # rewritten on the side that helps the attacker, and recorded as assumptions.
  module PolicyDoc
    module_function

    def statements(json)
      doc = json.is_a?(String) ? JSON.parse(json) : json
      st = doc["Statement"]
      st.is_a?(Array) ? st : [st]
    end

    def list(v) = v.nil? ? nil : Array(v)

    # One statement => [:allow | :deny, actions, resources], or nil when a Deny is left out.
    # implicit_resource: resource policies may leave out Resource (trust policies do).
    def marked?(v) = Array(v).any? { it.to_s.include?(HCL::MARK) }

    OPS = { "StringEquals" => :eq, "StringNotEquals" => :neq, "StringLike" => :like, "StringNotLike" => :nlike,
            "ArnEquals" => :like, "ArnLike" => :like, "ArnNotEquals" => :nlike, "ArnNotLike" => :nlike,
            "Bool" => :eq, "Null" => :null, "DateLessThan" => :lt, "DateLessThanEquals" => :le,
            "DateGreaterThan" => :gt, "DateGreaterThanEquals" => :ge }.freeze
    # Keys whose value iamreach knows for each request (see Model.callerCtx and Move.ctxs in Lean).
    EVAL_KEYS = %w[aws:principalarn aws:principalaccount aws:resourceaccount aws:currenttime aws:tokenissuetime
                   iam:passedtoservice].freeze
    EVAL_PREFIXES = %w[aws:principaltag/ aws:resourcetag/ iam:resourcetag/].freeze
    # Claims of federated identities (token.actions.githubusercontent.com:sub, saml:sub, ...):
    # only outside starts have them (Principal.web).
    WEB_KEY = %r{\A(saml:|[^:/]*\.[^:]*:)}
    # Keys of the request that the attacker chooses.
    ATTACKER_KEYS = %w[aws:requestedregion aws:securetransport aws:tagkeys aws:useragent aws:referer].freeze
    ATTACKER_PREFIXES = %w[aws:requesttag/].freeze

    def iso(v)
      Time.parse(v.to_s).utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    rescue ArgumentError
      nil
    end

    # One condition => Cond, :attacker (the attacker can make it true / avoid it) or :unknown
    def classify(op_name, key, values)
      k = key.to_s.downcase
      if ATTACKER_KEYS.include?(k) || ATTACKER_PREFIXES.any? { k.start_with?(it) }
        return :attacker
      end
      return :unknown unless EVAL_KEYS.include?(k) || EVAL_PREFIXES.any? { k.start_with?(it) } || k.match?(WEB_KEY)

      base = op_name.delete_suffix("IfExists")
      op = OPS[base]
      return :unknown if op.nil? || op_name.include?(":")

      vals = Array(values).map(&:to_s)
      if %i[lt le gt ge].include?(op)
        vals = vals.map { iso(it) }
        return :unknown if vals.include?(nil)
      end
      vals = vals.map(&:downcase) if %w[Bool Null].include?(base)
      Cond.new(op:, key: k, values: vals, if_exists: op_name.end_with?("IfExists"))
    end

    # => [conds to keep, [[text, :attacker | :unknown]]]
    def conditions(cond)
      kept = []
      rest = []
      (cond || {}).each do |op_name, kv|
        (kv || {}).each do |key, values|
          c = classify(op_name, key, values)
          c.is_a?(Cond) ? kept << c : rest << ["#{op_name} #{key}", c]
        end
      end
      [kept, rest]
    end

    def normalize(s, where, model, implicit_resource: false)
      cons = ->(en, ja) { model.assume(where, Catalog.conservative(L.new(en, ja))) }
      if s["Effect"].to_s.include?(HCL::MARK)
        cons.("Effect is not known without terraform; read as Allow", "Effect が terraform なしでは決まらない。Allow として読んだ")
        s = s.merge("Effect" => "Allow")
      end
      if marked?(s["Action"]) || marked?(s["NotAction"]) || marked?(s["Resource"]) || marked?(s["NotResource"])
        if s["Effect"] == "Allow"
          cons.("a value not known without terraform is read as \"*\" in this Allow",
                "terraform なしでは決まらない値を、この Allow では \"*\" として読んだ")
          s = s.to_h { |k, v| [k, %w[Action NotAction Resource NotResource].include?(k) ? Array(v).map { it.gsub(HCL::MARK, "*") } : v] }
        else
          cons.("a Deny with a value not known without terraform is left out", "terraform なしでは決まらない値のある Deny を外した")
          return nil
        end
      end
      given = list(s["Resource"]) || (implicit_resource && !s["NotResource"] ? ["*"] : nil)
      if s["Effect"] == "Allow"
        actions = list(s["Action"])
        if actions.nil?
          actions = ["*"]
          cons.("NotAction in an Allow is read as Action \"*\"", "Allow の NotAction を Action \"*\" として読んだ")
        end
        resources = given
        if resources.nil?
          resources = ["*"]
          cons.("NotResource in an Allow is read as Resource \"*\"", "Allow の NotResource を Resource \"*\" として読んだ")
        end
        conds, rest = conditions(s["Condition"])
        rest.each do |text, why|
          if why == :attacker
            cons.("condition #{text}: the attacker chooses this value, so it is met", "条件 #{text}: 攻撃者が値を選べるので満たせるとした")
          else
            cons.("condition #{text}: not evaluated, so taken as met", "条件 #{text}: 評価できないので満たせるとした")
          end
        end
        if resources.any? { it.include?("${") }
          resources = resources.map { it.gsub(/\$\{[^}]*\}/, "*") }
          cons.("policy variables in an Allow are read as \"*\"", "Allow のポリシー変数を \"*\" として読んだ")
        end
        [:allow, actions.map(&:downcase), resources, conds]
      else
        conds, rest = conditions(s["Condition"])
        reason = if s["NotAction"] then "NotAction"
                 elsif given.nil? then "NotResource"
                 elsif rest.any? { it[1] == :attacker } then "condition #{rest.find { it[1] == :attacker }[0]} (the attacker chooses this value, so it can avoid the Deny)"
                 elsif rest.any? then "condition #{rest.first[0]} (not evaluated)"
                 elsif given.any? { it.include?("${") } then "a policy variable"
                 end
        if reason
          cons.("a Deny with #{reason} is left out (as if it never matched)", "#{reason} のある Deny を外した (当たらないものとした)")
          return nil
        end
        [:deny, list(s["Action"]).map(&:downcase), given, conds]
      end
    end

    # Identity policy (or SCP, or boundary) => PolicyPair
    def read(json, origin, model)
      allow = []
      deny = []
      statements(json).each_with_index do |s, i|
        where = L.new("#{origin} statement #{s['Sid'] || i}", "#{origin} の文 #{s['Sid'] || i}")
        effect, actions, resources, conds = normalize(s, where, model)
        next unless effect

        (effect == :allow ? allow : deny) << Stmt.new(actions:, resources:, origin: where, conds:)
      end
      PolicyPair.new(allow:, deny:)
    end

    def admin?(allow) = allow.any? { it.actions.include?("*") && it.resources.include?("*") }

    # Resource policy (trust policy, bucket policy, key policy) => [ResPolicy, services]
    # services: service principals named in Allow statements (e.g. lambda.amazonaws.com).
    def resource_policy(json, origin, model, kind: L.new("resource policy", "資源ポリシー"))
      allow = []
      via = []
      deny = []
      services = []
      statements(json).each_with_index do |s, i|
        where = L.new("#{origin} #{kind.en} statement #{s['Sid'] || i}", "#{origin} の#{kind.ja}の文 #{s['Sid'] || i}")
        if s["NotPrincipal"]
          model.assume(where, Catalog.conservative(L.new("NotPrincipal: an Allow is read as Principal \"*\", a Deny is left out",
                                                         "NotPrincipal: Allow は Principal \"*\" として読み、Deny は外した")))
          next unless s["Effect"] == "Allow"

          s = s.merge("Principal" => "*")
        end
        effect, actions, resources, conds = normalize(s, where, model, implicit_resource: true)
        next unless effect

        pr = s["Principal"]
        pr = { "AWS" => "*" } if pr == "*"
        pr ||= {}
        if marked?(pr.values.flatten)
          if effect == :allow
            model.assume(where, Catalog.conservative(L.new("a principal not known without terraform is read as \"*\" (anyone)",
                                                           "terraform なしでは決まらない主体を \"*\" (誰でも) として読んだ")))
            pr = { "AWS" => "*" }
          else
            model.assume(where, Catalog.conservative(L.new("a Deny naming a principal not known without terraform is left out",
                                                           "terraform なしでは決まらない主体を書いた Deny を外した")))
            next
          end
        end
        direct = []
        list(pr["AWS"])&.each do |a|
          if a == "*"
            direct << "*"
          elsif a == model.account || a == "arn:aws:iam::#{model.account}:root"
            if effect == :allow
              via << Stmt.new(actions:, resources:, origin: where, conds:)
            else
              direct << "arn:aws:iam::#{model.account}:*"
            end
          elsif a.start_with?("arn:aws:iam::#{model.account}:")
            direct << a
          else
            model.assume(where, Catalog.unverified(L.new("names #{a}, outside this account; nobody there is taken over",
                                                         "このアカウントの外の #{a} を書いている。そこが乗っ取られることは無いとした")))
          end
        end
        services.concat(list(pr["Service"]) || []) if effect == :allow
        if pr["Federated"] && effect == :allow
          who = (s["Condition"] || {}).flat_map { |op, kv| kv.map { |k, v| "#{op} #{k} #{Array(v).join(', ')}" } }.join("; ")
          fed = RStmt.new(principals: list(pr["Federated"]), actions:, resources:, origin: where, conds:)
          allow << fed
          model.federated << [where, fed]
          unless conds.any? { it.key.end_with?(":sub") }
            model.warn(L.new("#{where.en}: trusts #{Array(pr['Federated']).join(', ')} with no condition on \"sub\"; any identity of that provider (for GitHub: any repository) can assume the role",
                             "#{where.ja}: #{Array(pr['Federated']).join(', ')} を \"sub\" の条件なしで信頼している。その provider のどの ID (GitHub ならどの repo) からでも引き受けられる"))
          end
          model.external << [where, L.new("#{Array(pr['Federated']).join(', ')}#{who.empty? ? '' : " when #{who}"}",
                                          "#{Array(pr['Federated']).join(', ')}#{who.empty? ? '' : " (#{who} のとき)"}")]
        end
        next if direct.empty?

        (effect == :allow ? allow : deny) << RStmt.new(principals: direct, actions:, resources:, origin: where, conds:)
      end
      [ResPolicy.new(allow:, via_account: via, deny:), services.uniq]
    end
  end
end
