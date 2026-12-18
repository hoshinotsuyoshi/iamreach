# frozen_string_literal: true

require "yaml"

module Iamreach
  # The settings file:
  #
  #   account_id: "111122223333"
  #   region: ap-northeast-1
  #   protect:
  #     - secret: db-password          # a aws_secretsmanager_secret (by name)
  #       allowed: [app-prod-task]     # principals (role / user names) that may reach it
  #     - lambda_env: app-prod-api     # environment variables of a function
  #       allowed: [app-prod-task]
  #     - s3_bucket: example-app-data  # objects in a bucket
  #       allowed: [app-prod-task]
  #     - ecs_task_env: example-app      # environment variables of an ECS task definition family
  #       allowed: []
  #   admin:
  #     allowed: [break-glass]         # may be administrator-equivalent (and so reach everything)
  #   external:                        # outside starts (federated identities), searched like principals
  #     - name: app-main-ci            # usable in protect / allowed
  #       github: example-org/example-app
  #       sub: repo:example-org/example-app:ref:refs/heads/main   # a trailing "*": any value under it
  #       aud: sts.amazonaws.com       # the default
  #     - name: other-idp
  #       provider: arn:aws:iam::111122223333:oidc-provider/idp.example.com
  #       claims: { "idp.example.com:sub": "user-1" }
  #   Federated trusts that no declared start meets are searched too, as "any identity the
  #   condition allows".
  #   organization:                    # for SCPs (optional)
  #     path: [r-ab12, ou-ab12-11111111] # root and OUs above this account
  #     management_account: false      # SCPs do not apply to the management account
  #
  # Administrator-equivalent is always protected.
  class Config
    class Error < StandardError; end

    attr_reader :account, :region

    def self.load(path) = new(YAML.safe_load_file(path))

    def initialize(h)
      @h = h || {}
      @account = @h.fetch("account_id") { raise Error, "account_id is required" }.to_s
      @region = @h.fetch("region") { raise Error, "region is required" }.to_s
    end

    def org = @h["organization"] || {}

    GITHUB = "token.actions.githubusercontent.com"

    def claim(v)
      v = v.to_s
      raise Error, "a \"*\" is allowed only at the end of a claim: #{v}" if v.chomp("*").include?("*")

      v.end_with?("*") ? AnyValue.new(v.chomp("*")) : v
    end

    def add_externals(model)
      declared = Array(@h["external"]).map do |e|
        name = e["name"] or raise Error, "external needs a name: #{e.inspect}"
        if (repo = e["github"])
          arn = "arn:aws:iam::#{@account}:oidc-provider/#{GITHUB}"
          sub = e["sub"] || "repo:#{repo}:*"
          web = [["#{GITHUB}:sub", claim(sub)], ["#{GITHUB}:aud", claim(e["aud"] || "sts.amazonaws.com")]]
          label = L.new("GitHub workflows with sub #{sub}", "sub が #{sub} の GitHub の workflow")
        else
          arn = e["provider"] or raise Error, "external needs github or provider: #{e.inspect}"
          web = (e["claims"] || {}).map { |k, v| [k.downcase, claim(v)] }
          label = L.new("#{arn} with #{web.map { "#{it[0]}=#{it[1]}" }.join(', ')}", "#{arn} (#{web.map { "#{it[0]}=#{it[1]}" }.join('、')})")
        end
        i = model.add_external(name:, arn:, web:, label:)
        model.assume(L.new("outside start #{name}", "外の起点 #{name}"),
                     Catalog.unverified(L.new("whoever can run code as #{label.en} (for GitHub: push to that ref, or open a pull request when the sub allows it) acts as it; GitHub rulesets and branch protection are not read (a ruleset on the default branch and a trust that names refs/heads/main by name can drift apart when the branch is renamed)",
                                              "#{label.ja}としてコードを動かせる人 (GitHub ならその ref に push できる人、sub が許せば pull request を作れる人) はこの起点として動けるとした。GitHub の ruleset やブランチの保護は読んでいない (ruleset がデフォルトブランチを守り、信頼が refs/heads/main を名前で書いていると、ブランチの改名で食い違いうる)")))
        model.principals[i]
      end
      model.federated.each do |where, st|
        next if declared.any? { |x| st.principals.any? { Glob.match?(it, x.arn) } && st.conds.all? { Search.holds?(it, x.web) } }

        web = st.conds.map(&:key).uniq.map { [it, AnyValue.new("")] }
        label = L.new("any identity that #{where.en} allows", "#{where.ja}が許すどの ID でも")
        model.add_external(name: "undeclared-#{model.principals.count { it.kind == :external } - declared.size + 1}", arn: st.principals.first, web:, label:)
      end
    end

    def apply(model)
      add_externals(model)
      idx = ->(name) { model.principal_index(name) or raise Error, "unknown principal in settings: #{name}" }
      model.admin_allowed = Array(@h.dig("admin", "allowed")).map(&idx)
      model.protect_data = Array(@h["protect"]).map do |item|
        allowed = Array(item["allowed"]).map(&idx) | model.admin_allowed
        datum =
          if (n = item["secret"])
            (model.secrets.find { it.name == n } or raise Error, "no secret #{n} in the plan").datum
          elsif (n = item["s3_bucket"])
            (model.buckets.find { it.name == n } or raise Error, "no bucket #{n} in the plan").datum
          elsif (n = item["ecs_task_env"])
            td = model.task_defs.find { it.name == n } or raise Error, "no task definition #{n} in the plan"
            td.env or next(model.warn(L.new("task definition #{n} has no environment variables; nothing to protect",
                                            "タスク定義 #{n} には環境変数が無い。守るものは無い")))
          elsif (n = item["lambda_env"])
            fn = model.fns.find { it.name == n } or raise Error, "no function #{n} in the plan"
            fn.env or next(model.warn(L.new("function #{n} has no environment variables; nothing to protect",
                                                    "関数 #{n} には環境変数が無い。守るものは無い")))
          else
            raise Error, "protect item needs secret, lambda_env, s3_bucket or ecs_task_env: #{item.inspect}"
          end
        [datum, allowed.sort]
      end.compact
      model
    end
  end
end
