# frozen_string_literal: true

require "json"

module Iamreach
  # Reads `terraform show -json` output (planned_values, plus resource_changes for
  # after_unknown and configuration for references) into a Model.
  class PlanReader
    Res = Struct.new(:address, :type, :name, :module_addr, :values, :unknown, :refs, keyword_init: true) do
      def unknown?(attr) = unknown[attr] == true || (unknown[attr].is_a?(Array) || unknown[attr].is_a?(Hash)) && deep_true?(unknown[attr])
      def deep_true?(v) = v == true || (v.is_a?(Array) && v.any? { deep_true?(it) }) || (v.is_a?(Hash) && v.values.any? { deep_true?(it) })
      # Terraform address without the instance key, e.g. module.api.aws_iam_role.task
      def config_key = "#{module_addr}#{type}.#{name}"
    end

    # The resource types read (every other managed resource is counted and listed as an assumption).
    TYPES = %w[aws_iam_role aws_iam_user aws_iam_role_policy aws_iam_user_policy aws_iam_policy
               aws_iam_role_policy_attachment aws_iam_user_policy_attachment
               aws_lambda_function aws_secretsmanager_secret
               aws_kms_key aws_s3_bucket aws_s3_bucket_policy aws_s3_bucket_server_side_encryption_configuration
               aws_ssoadmin_permission_set aws_ssoadmin_permission_set_inline_policy
               aws_ssoadmin_managed_policy_attachment aws_ssoadmin_customer_managed_policy_attachment
               aws_ssoadmin_permissions_boundary_attachment aws_ssoadmin_account_assignment
               aws_organizations_policy aws_organizations_policy_attachment
               aws_codebuild_project aws_cloudformation_stack aws_ecs_task_definition
               aws_iam_group aws_iam_group_policy aws_iam_group_policy_attachment aws_iam_group_membership
               aws_iam_user_group_membership].freeze
    ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"
    # Providers whose resources are AWS resources.
    AWS_PREFIXES = %w[aws_ awscc_].freeze
    # Types named in one "not read" line; the rest are counted.
    LIST_TYPES = 10

    # managed: the AWS managed policies the user fetched (none by default)
    def self.read(json, account:, region:, managed: ManagedPolicies.empty, org: {}) = new(json, account:, region:, managed:, org:).model

    attr_reader :model

    # org: { path: [root id, OU ids...], management_account: bool } (settings file)
    def initialize(json, account:, region:, managed: ManagedPolicies.empty, org: {})
      @managed = managed
      @org = org
      @plan = json.is_a?(String) ? JSON.parse(json) : json
      @model = Model.new(account:, region:)
      @unknown = (@plan["resource_changes"] || []).to_h { [it["address"], it.dig("change", "after_unknown") || {}] }
      @refs = {}
      collect_refs(@plan.dig("configuration", "root_module") || {}, "")
      @res = []
      @not_read = Hash.new(0)
      collect(@plan.dig("planned_values", "root_module") || {})
      build
      note_not_read
    end

    private

    def collect_refs(mod, prefix)
      (mod["resources"] || []).each do |r|
        refs = {}
        flatten_refs(r["expressions"] || {}, nil, refs)
        @refs["#{prefix}#{r['address']}"] = refs
      end
      (mod["module_calls"] || {}).each { |name, call| collect_refs(call["module"] || {}, "#{prefix}module.#{name}.") }
    end

    # Nested blocks become dotted keys: rule.apply_server_side_encryption_by_default.kms_master_key_id
    def flatten_refs(expr, path, out)
      case expr
      when Array then expr.each { flatten_refs(it, path, out) }
      when Hash
        if expr.key?("references") || expr.key?("constant_value")
          (out[path] ||= []).concat(expr["references"] || []) if path
        else
          expr.each { |k, v| flatten_refs(v, path ? "#{path}.#{k}" : k, out) }
        end
      end
    end

    def collect(mod)
      (mod["resources"] || []).each do |r|
        next unless r["mode"] == "managed"
        unless TYPES.include?(r["type"])
          @not_read[r["type"]] += 1
          next
        end

        addr = r["address"]
        module_addr = addr.sub(/#{Regexp.escape(r['type'])}\.#{Regexp.escape(r['name'])}(\[.*\])?\z/, "")
        res = Res.new(address: addr, type: r["type"], name: r["name"], module_addr:, values: r["values"] || {},
                      unknown: @unknown[addr] || {}, refs: {})
        res.refs = @refs[res.config_key] || {}
        @res << res
      end
      (mod["child_modules"] || []).each { collect(it) }
    end

    def of(type) = @res.select { it.type == type }

    # ["aws_glue_job (3), aws_ssm_document (1)", the same in Japanese], the most common first,
    # at most LIST_TYPES types.
    def type_counts(counts)
      top = counts.sort_by { |t, n| [-n, t] }
      items = top.first(LIST_TYPES).map { |t, n| "#{t} (#{n})" }
      rest = top.drop(LIST_TYPES)
      en = items.join(", ")
      ja = items.join("、")
      return [en, ja] if rest.empty?

      ["#{en} and #{rest.size} more types (#{rest.sum(&:last)})", "#{ja} ほか #{rest.size} 種類 (#{rest.sum(&:last)} 個)"]
    end

    # AWS resources iamreach does not read can carry permissions (instance profiles, SSM
    # documents, Glue jobs ...); other providers' resources are listed on one line of their own.
    def note_not_read
      aws, other = @not_read.partition { |t, _| AWS_PREFIXES.any? { t.start_with?(it) } }.map(&:to_h)
      unless aws.empty?
        en, ja = type_counts(aws)
        model.assume(L.new("AWS resource types not read", "読んでいない AWS の資源の型"),
                     Catalog.unverified(L.new("#{en}: their permissions and what they run are not in the model",
                                              "#{ja}: これらの権限や、これらが動かすものはモデルに入っていない")))
      end
      return if other.empty?

      en, ja = type_counts(other)
      model.assume(L.new("resources of other providers not read", "読んでいないほかの provider の資源"),
                   Catalog.unverified(L.new("#{en}: taken as not changing AWS permissions",
                                            "#{ja}: AWS の権限を変えないとした")))
    end

    # Resources of `type` that `res.attr` refers to in the configuration (same module).
    def referenced(res, attr, type)
      (res.refs[attr] || []).filter_map do |ref|
        next unless ref.start_with?("#{type}.")

        key = "#{res.module_addr}#{ref.split('.')[0, 2].join('.')}"
        @res.select { it.config_key == key }
      end.flatten.uniq
    end

    def name_of(res, attr = "name")
      v = res.values[attr]
      return v if v.is_a?(String) && !res.unknown?(attr)

      fallback = res.values["name_prefix"] ? "#{res.values['name_prefix']}*" : res.address
      model.warn(L.new("#{res.address}: #{attr} is not known at plan time; using \"#{fallback}\"",
                       "#{res.address}: #{attr} が plan で決まらない。\"#{fallback}\" として扱った"))
      fallback
    end

    def build
      @by_address = {}
      of("aws_iam_role").each { add_principal(it, :role) }
      of("aws_iam_user").each { add_principal(it, :user) }
      @policies = of("aws_iam_policy").to_h { [customer_arn(it.values["path"], name_of(it)), it] }
      @attached = Hash.new { |h, k| h[k] = [] } # aws_iam_policy address => principals
      of("aws_iam_role").each { inline_from_role(it) }
      of("aws_iam_role_policy").each { inline(it, "role", "aws_iam_role") }
      of("aws_iam_user_policy").each { inline(it, "user", "aws_iam_user") }
      of("aws_iam_role_policy_attachment").each { attach(it, "role", "aws_iam_role") }
      of("aws_iam_user_policy_attachment").each { attach(it, "user", "aws_iam_user") }
      read_groups
      (of("aws_iam_role") + of("aws_iam_user")).each { boundary_of(it) }
      read_permission_sets
      # Administrator-equivalent: Allow "*" on "*" with no Deny and no boundary.
      model.principals.each { it.admin ||= PolicyDoc.admin?(it.allow) && it.deny.empty? && it.boundary.nil? }
      read_scps
      of("aws_lambda_function").each { add_fn(it) }
      of("aws_kms_key").each { add_key(it) }
      of("aws_secretsmanager_secret").each { add_secret(it) }
      read_buckets
      of("aws_codebuild_project").each { add_project(it) }
      of("aws_cloudformation_stack").each { add_stack(it) }
      of("aws_ecs_task_definition").each { add_task_def(it) }
      @policies.each_value { add_cpolicy(it) }
      add_synthetic
    end

    # [[lower-cased key, value]]; tags not known at plan time are left out
    def tags_of(r)
      t = r.values["tags"]
      t.is_a?(Hash) && !r.unknown?("tags") ? t.map { |k, v| [k.to_s.downcase, v.to_s] } : []
    end

    def customer_arn(path, name) = "arn:aws:iam::#{model.account}:policy#{path || '/'}#{name}"

    def new_principal(name:, kind:, arn:, address:, trust: ResPolicy.empty, lambda_trust: false)
      Principal.new(name:, kind:, arn:, address:, allow: [], deny: [], boundary: nil, scp: !@org["management_account"],
                    trust:, lambda_trust:, admin: false, managed: [], base: nil, write: nil, boost: nil, unread: [], services: [], tags: [])
    end

    SERVICES = %w[lambda.amazonaws.com cloudformation.amazonaws.com codebuild.amazonaws.com ec2.amazonaws.com].freeze

    def add_principal(r, kind)
      name = name_of(r)
      arn = "arn:aws:iam::#{model.account}:#{kind}#{r.values['path'] || '/'}#{name}"
      trust = ResPolicy.empty
      services = []
      if kind == :role
        if r.unknown?("assume_role_policy") || !r.values["assume_role_policy"].is_a?(String)
          model.warn(L.new("#{r.address}: assume_role_policy is not known at plan time; trusting anyone",
                           "#{r.address}: assume_role_policy が plan で決まらない。誰でも引き受けられるとした"))
          trust = ResPolicy.anyone(r.address)
          services = SERVICES
        else
          trust, services = PolicyDoc.resource_policy(r.values["assume_role_policy"], r.address, model,
                                                      kind: L.new("trust policy", "信頼ポリシー"))
        end
      end
      p = new_principal(name:, kind:, arn:, address: r.address, trust:, lambda_trust: services.include?("lambda.amazonaws.com"))
      p.services = services
      p.tags = tags_of(r)
      model.principals << p
      @by_address[r.address] = p
    end

    # A policy document => PolicyPair. Unknown at plan time: Allow "*" on "*".
    def pair(json, origin, unknown)
      if unknown || !json.is_a?(String)
        model.warn(L.new("#{origin}: policy is not known at plan time; reading it as Allow \"*\" on \"*\"",
                         "#{origin}: ポリシーが plan で決まらない。\"*\" に \"*\" を Allow するとした"))
        return PolicyPair.new(allow: [Stmt.new(actions: ["*"], resources: ["*"], origin:)], deny: [])
      end
      PolicyDoc.read(json, origin, model)
    end

    def add_policy(p, json, origin, unknown)
      pp = pair(json, origin, unknown)
      p.allow.concat(pp.allow)
      p.deny.concat(pp.deny)
    end

    def inline_from_role(r)
      (r.values["inline_policy"] || []).each_with_index do |ip, i|
        next if ip["policy"].nil? || ip["policy"].empty?

        add_policy(@by_address[r.address], ip["policy"], "#{r.address} inline_policy #{ip['name'] || i}", r.unknown?("inline_policy"))
      end
      (r.values["managed_policy_arns"] || []).each { attach_arn(@by_address[r.address], it, r.address) }
    end

    # The principals that `res.attr` (a role or user name) points at.
    def targets(res, attr, type)
      v = res.values[attr]
      if v.is_a?(String) && !res.unknown?(attr)
        found = model.principals.select { it.kind.to_s == type.delete_prefix("aws_iam_") && it.name == v }
        return found unless found.empty?
      end
      found = referenced(res, attr, type).map { @by_address[it.address] }
      return found unless found.empty?

      model.warn(L.new("#{res.address}: #{attr} does not name a #{type} in the plan; ignored",
                       "#{res.address}: #{attr} が plan の中の #{type} を指していない。無視した"))
      []
    end

    def inline(r, attr, type)
      targets(r, attr, type).each { add_policy(it, r.values["policy"], r.address, r.unknown?("policy")) }
    end

    def attach(r, attr, type)
      targets(r, attr, type).each { |p| attach_ref(p, r, "policy_arn") }
    end

    # res.attr is a policy ARN, maybe unknown at plan time and given by a reference.
    def attach_ref(p, res, attr)
      arn = res.values[attr]
      return attach_arn(p, arn, res.address) if arn.is_a?(String) && !res.unknown?(attr)

      pols = referenced(res, attr, "aws_iam_policy")
      if pols.empty?
        model.warn(L.new("#{res.address}: #{attr} is not known at plan time; reading it as Allow \"*\" on \"*\"",
                         "#{res.address}: #{attr} が plan で決まらない。\"*\" に \"*\" を Allow するとした"))
        p.allow << Stmt.new(actions: ["*"], resources: ["*"], origin: res.address)
      end
      pols.each do |pol|
        @attached[pol.address] << p
        add_policy(p, pol.values["policy"], pol.address, pol.unknown?("policy"))
      end
    end

    # The policy at `arn` as a PolicyPair, or nil when its content is not available.
    def policy_at(arn, p, origin)
      if (pol = @policies[arn])
        pair(pol.values["policy"], pol.address, pol.unknown?("policy"))
      elsif (mp = @managed[arn])
        model.assume(L.new("#{arn} on #{p.label} (#{origin})", "#{p.label(:ja)}の #{arn} (#{origin})"),
                     Catalog.doc(mp["url"], L.new("AWS managed policy #{mp['version']} (default version), retrieved #{mp['retrieved']}",
                                                  "AWS 管理ポリシー #{mp['version']} (既定の版)、#{mp['retrieved']} に取得")))
        PolicyDoc.read(JSON.generate(mp["document"]), "#{mp['name']} #{mp['version']}", model)
      elsif arn == ADMIN_POLICY
        PolicyPair.new(allow: [Stmt.new(actions: ["*"], resources: ["*"], origin: "#{origin} (AdministratorAccess)")], deny: [])
      end
    end

    def not_read(arn, p, origin, what)
      kind = arn.start_with?("arn:aws:iam::aws:") ? L.new("AWS managed policy", "AWS 管理ポリシー") : L.new("policy outside the plan", "plan の外のポリシー")
      model.assume(L.new("#{arn} on #{p.label} (#{origin})", "#{p.label(:ja)}の #{arn} (#{origin})"), what.(kind))
    end

    def attach_arn(p, arn, origin)
      p.managed << arn
      @attached[@policies[arn].address] << p if @policies[arn]
      if (pp = policy_at(arn, p, origin))
        p.allow.concat(pp.allow)
        p.deny.concat(pp.deny)
      else
        p.unread << arn
        not_read(arn, p, origin, lambda { |kind|
          Catalog.unverified(L.new("#{kind.en}: contents not read (not fetched with `iamreach fetch-managed`); taken to allow none of the moves",
                                   "#{kind.ja}: 中身を読んでいない (iamreach fetch-managed で取得していない)。どの move も許さないとした"))
        })
      end
    end

    def set_boundary(p, arn, origin)
      if (pp = policy_at(arn, p, origin))
        p.boundary = pp
      else
        not_read(arn, p, origin, lambda { |kind|
          Catalog.conservative(L.new("#{kind.en} as permissions boundary: not read; taken as no boundary",
                                     "permissions boundary の#{kind.ja}: 読んでいない。boundary が無いとした"))
        })
      end
    end

    def boundary_of(r)
      p = @by_address[r.address]
      v = r.values["permissions_boundary"]
      if v.is_a?(String) && !v.empty? && !r.unknown?("permissions_boundary")
        set_boundary(p, v, r.address)
      elsif (pol = referenced(r, "permissions_boundary", "aws_iam_policy").first)
        p.boundary = pair(pol.values["policy"], pol.address, pol.unknown?("policy"))
      elsif r.unknown?("permissions_boundary")
        model.assume(L.new("#{r.address} permissions_boundary", "#{r.address} の permissions_boundary"),
                     Catalog.conservative(L.new("not known at plan time; taken as no boundary", "plan で決まらない。boundary が無いとした")))
      end
    end

    # --- IAM groups: their policies go to the member users ---------------------------------

    def read_groups
      groups = of("aws_iam_group").to_h do |r|
        name = name_of(r)
        [r.address, new_principal(name:, kind: :group, arn: "arn:aws:iam::#{model.account}:group#{r.values['path'] || '/'}#{name}", address: r.address)]
      end
      return if groups.empty?

      by_name = groups.values.to_h { [it.name, it] }
      group_of = lambda do |res, attr|
        v = res.values[attr]
        if v.is_a?(String) && !res.unknown?(attr) && by_name[v] then [by_name[v]]
        else referenced(res, attr, "aws_iam_group").filter_map { groups[it.address] }
        end
      end
      of("aws_iam_group_policy").each { |r| group_of.(r, "group").each { add_policy(it, r.values["policy"], r.address, r.unknown?("policy")) } }
      of("aws_iam_group_policy_attachment").each { |r| group_of.(r, "group").each { |g| attach_ref(g, r, "policy_arn") } }
      members = Hash.new { |h, k| h[k] = [] }
      user = ->(name) { model.principals.find { it.kind == :user && it.name == name } }
      of("aws_iam_group_membership").each do |r|
        users = r.unknown?("users") ? nil : Array(r.values["users"]).filter_map { user.(it) }
        users = referenced(r, "users", "aws_iam_user").map { @by_address[it.address] } if users.nil? || users.empty?
        group_of.(r, "group").each { |g| members[g].concat(users) }
      end
      of("aws_iam_user_group_membership").each do |r|
        us = targets(r, "user", "aws_iam_user")
        gs = r.unknown?("groups") ? referenced(r, "groups", "aws_iam_group").filter_map { groups[it.address] } : Array(r.values["groups"]).filter_map { by_name[it] }
        gs.each { |g| members[g].concat(us) }
      end
      groups.each_value do |g|
        ms = members[g].uniq
        ms.each do |u|
          u.allow.concat(g.allow)
          u.deny.concat(g.deny)
          u.managed.concat(g.managed)
          u.unread.concat(g.unread)
        end
        # "the attacker's user after joining the group": only the group's policies
        joined = new_principal(name: g.name, kind: :group_member, arn: "arn:aws:iam::#{model.account}:user/?joined-#{g.name}", address: g.address)
        joined.allow.concat(g.allow)
        joined.deny.concat(g.deny)
        joined.unread.concat(g.unread)
        model.principals << joined
        @attached.each_value { |list| list.map! { it.equal?(g) ? ms + [joined] : it }.flatten! }
        model.groups << Group.new(name: g.name, arn: g.arn, address: g.address, members: ms.map { model.principals.index(it) },
                                  member: model.principals.size - 1)
      end
    end

    # --- IAM Identity Center permission sets ---------------------------------------------

    # Resources whose res.attr (a permission set ARN) points at permission set `ps`.
    def for_set?(res, ps)
      v = res.values["permission_set_arn"]
      if v.is_a?(String) && !res.unknown?("permission_set_arn")
        ps.values["arn"] == v
      else
        referenced(res, "permission_set_arn", "aws_ssoadmin_permission_set").include?(ps)
      end
    end

    def read_permission_sets
      of("aws_ssoadmin_permission_set").each do |ps|
        assigned = of("aws_ssoadmin_account_assignment").select { for_set?(it, ps) }
        accounts = assigned.map { it.unknown?("target_id") ? :unknown : it.values["target_id"] }
        if assigned.empty?
          model.assume(L.new("permission set #{name_of(ps)}", "許可セット #{name_of(ps)}"),
                       Catalog.conservative(L.new("no account assignment in the plan; taken as assigned to this account",
                                                  "plan に割り当てが無い。このアカウントに割り当てられているとした")))
        elsif !accounts.include?(model.account) && !accounts.include?(:unknown)
          model.assume(L.new("permission set #{name_of(ps)}", "許可セット #{name_of(ps)}"),
                       Catalog.unverified(L.new("assigned only to other accounts (#{accounts.join(', ')}); not modelled",
                                                "ほかのアカウント (#{accounts.join(', ')}) にだけ割り当てられている。扱っていない")))
          next
        end
        add_permission_set(ps)
      end
    end

    SSO_SUFFIX = "_0123456789abcdef"

    def add_permission_set(ps)
      name = name_of(ps)
      arn = "arn:aws:iam::#{model.account}:role/aws-reserved/sso.amazonaws.com/#{model.region}/AWSReservedSSO_#{name}#{SSO_SUFFIX}"
      model.assume(L.new("ARNs of permission set roles", "許可セットのロールの ARN"),
                   Catalog.unverified(L.new("the role is role/aws-reserved/sso.amazonaws.com/<region>/AWSReservedSSO_<name>_<16 hex>; checked with \"#{SSO_SUFFIX}\"",
                                            "ロールは role/aws-reserved/sso.amazonaws.com/<リージョン>/AWSReservedSSO_<名前>_<16 桁>。\"#{SSO_SUFFIX}\" で照合した")))
      p = new_principal(name:, kind: :permission_set, arn:, address: ps.address)
      model.principals << p
      @by_address[ps.address] = p
      of("aws_ssoadmin_permission_set_inline_policy").select { for_set?(it, ps) }.each do |r|
        add_policy(p, r.values["inline_policy"], r.address, r.unknown?("inline_policy"))
      end
      of("aws_ssoadmin_managed_policy_attachment").select { for_set?(it, ps) }.each do |r|
        attach_arn(p, r.values["managed_policy_arn"], r.address)
      end
      of("aws_ssoadmin_customer_managed_policy_attachment").select { for_set?(it, ps) }.each do |r|
        ref = (r.values["customer_managed_policy_reference"] || []).first || {}
        attach_arn(p, customer_arn(ref["path"], ref["name"]), r.address)
      end
      of("aws_ssoadmin_permissions_boundary_attachment").select { for_set?(it, ps) }.each do |r|
        b = (r.values["permissions_boundary"] || []).first || {}
        ref = (b["customer_managed_policy_reference"] || []).first
        set_boundary(p, b["managed_policy_arn"] || customer_arn(ref&.dig("path"), ref&.dig("name")), r.address)
      end
    end

    # --- SCPs -----------------------------------------------------------------------------

    def read_scps
      scps = of("aws_organizations_policy").reject { (it.values["type"] || "SERVICE_CONTROL_POLICY") != "SERVICE_CONTROL_POLICY" }
      return if scps.empty?

      if @org["management_account"]
        model.assume(L.new("SCPs", "SCP"), Catalog.doc("https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html",
                                                       L.new("SCPs do not apply to the management account", "SCP は管理アカウントには効かない")))
        return
      end
      path = Array(@org["path"])
      attachments = of("aws_organizations_policy_attachment")
      # Without the path, only the root (r-...) and the account itself are known to be above.
      roots = attachments.filter_map { it.values["target_id"] if !it.unknown?("target_id") && it.values["target_id"].to_s.start_with?("r-") }
      levels = (path.empty? ? roots.uniq : path) + [model.account]
      by_level = Hash.new { |h, k| h[k] = [] }
      attachments.each do |a|
        pol = referenced(a, "policy_id", "aws_organizations_policy").first ||
              scps.find { a.values["policy_id"] && it.values["id"] == a.values["policy_id"] }
        next unless pol && scps.include?(pol)

        target = a.unknown?("target_id") ? :unknown : a.values["target_id"]
        if levels.include?(target)
          by_level[target] << pol
        else
          model.assume(L.new("#{a.address} (SCP #{name_of(pol)} on #{target})", "#{a.address} (#{target} の SCP #{name_of(pol)})"),
                       Catalog.conservative(L.new(path.empty? ? "target is neither the root nor this account, and the OU path is not set (organization.path); taken as not applying" : "target is not on this account's path; taken as not applying",
                                                  path.empty? ? "対象が root でもこのアカウントでもなく、OU の道筋 (organization.path) も設定に無い。効かないとした" : "対象がこのアカウントの道筋に無い。効かないとした")))
        end
      end
      model.assume(L.new("FullAWSAccess", "FullAWSAccess"),
                   Catalog.conservative(L.new("every level is taken to also have FullAWSAccess (Allow \"*\"), so allow-list SCPs do not limit anything",
                                              "どの段にも FullAWSAccess (\"*\" の Allow) が付いているとした。許可リスト型の SCP は何も制限しない")))
      model.scps = levels.filter_map do |lvl|
        pols = by_level[lvl]
        next if pols.empty?

        deny = pols.flat_map { pair(it.values["content"], "SCP #{name_of(it)}", it.unknown?("content")).deny }
        PolicyPair.new(allow: [Stmt.new(actions: ["*"], resources: ["*"], origin: "FullAWSAccess")], deny:)
      end
    end

    # --- Lambda, KMS, Secrets Manager, S3 -------------------------------------------------

    # Principal number of the role that res.attr (a role ARN) names; an unknown
    # administrator role when it is not in the plan. name: of the function / project / stack.
    def role_for(res, attr, name)
      v = res.values[attr]
      role = if v.is_a?(String) && !res.unknown?(attr)
               model.principals.index { it.kind == :role && it.arn == v }
             elsif (ref = referenced(res, attr, "aws_iam_role").first)
               model.principals.index(@by_address[ref.address])
             end
      return role if role

      model.warn(L.new("#{res.address}: #{attr} is not a role in the plan; using an unknown administrator role",
                       "#{res.address}: #{attr} が plan の中のロールを指していない。管理者相当の不明なロールとした"))
      p = new_principal(name:, kind: :unknown, arn: "arn:aws:iam::#{model.account}:role/?unknown-#{name}", address: res.address)
      p.allow << Stmt.new(actions: ["*"], resources: ["*"], origin: res.address)
      p.admin = true
      model.principals << p
      model.principals.size - 1
    end

    def add_fn(r)
      name = name_of(r, "function_name")
      arn = "#{model.fn_prefix}#{name}"
      role = role_for(r, "role", name)
      env = nil
      vars = r.values["environment"]
      if r.unknown?("environment")
        model.warn(L.new("#{r.address}: environment is not known at plan time; assuming it has variables",
                         "#{r.address}: environment が plan で決まらない。環境変数があるとした"))
        env = model.add_datum(:lambda_env, name)
      elsif vars.is_a?(Array) && vars.any? { (it["variables"] || {}).any? }
        env = model.add_datum(:lambda_env, name)
      end
      model.fns << Fn.new(name:, arn:, address: r.address, role:, env:, tags: tags_of(r))
    end

    DEFAULT_KEY_POLICY = "https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html"

    def add_key(r)
      arn = "arn:aws:kms:#{model.region}:#{model.account}:key/#{r.address}"
      json = r.values["policy"]
      policy =
        if r.unknown?("policy")
          model.warn(L.new("#{r.address}: policy is not known at plan time; anyone may use the key",
                           "#{r.address}: policy が plan で決まらない。誰でも鍵を使えるとした"))
          ResPolicy.anyone(r.address)
        elsif json.is_a?(String) && !json.empty?
          PolicyDoc.resource_policy(json, r.address, model, kind: L.new("key policy", "キーポリシー")).first
        else
          model.assume(L.new("#{r.address} key policy", "#{r.address} のキーポリシー"),
                       Catalog.doc(DEFAULT_KEY_POLICY, L.new("no policy given: the default key policy lets the account's IAM policies allow use",
                                                             "policy の指定なし: 既定のキーポリシーで、アカウントの IAM ポリシーが使用を許せる")))
          ResPolicy.new(allow: [], via_account: [Stmt.new(actions: ["kms:*"], resources: ["*"], origin: "#{r.address} default key policy")], deny: [])
        end
      model.assume(L.new("ARNs of KMS keys", "KMS キーの ARN"),
                   Catalog.unverified(L.new("the key ID is not known at plan time; checked with key/<Terraform address>",
                                            "キー ID は plan で決まらない。key/<Terraform のアドレス> で照合した")))
      model.keys << Key.new(name: r.address, arn:, address: r.address, policy:, tags: tags_of(r))
    end

    # Key number for res.attr (a key ID / ARN, usually a reference), or nil.
    def key_of(res, attr, top = attr)
      ref = referenced(res, attr, "aws_kms_key").first
      return model.keys.index { it.address == ref.address } if ref

      v = attr.split(".").reduce(res.values) { |h, k| h.is_a?(Array) ? h.first&.dig(k) : h&.dig(k) }
      if res.unknown?(top) || (v.is_a?(String) && !v.empty?)
        model.assume(L.new("#{res.address} #{attr}", "#{res.address} の #{attr}"),
                     Catalog.conservative(L.new("a KMS key not in the plan; kms:Decrypt is not required",
                                                "plan に無い KMS キー。kms:Decrypt は要らないとした")))
      end
      nil
    end

    SECRET_SUFFIX = "-AbCdEf"

    def add_secret(r)
      name = name_of(r)
      arn = "arn:aws:secretsmanager:#{model.region}:#{model.account}:secret:#{name}#{SECRET_SUFFIX}"
      model.assume(L.new("ARNs of secrets", "秘密の ARN"),
                   Catalog.unverified(L.new("Secrets Manager adds 6 random characters to the name; checked with \"#{SECRET_SUFFIX}\", so a policy that names one exact suffix may be misread",
                                            "Secrets Manager は名前の後ろに 6 文字を足す。\"#{SECRET_SUFFIX}\" で照合したので、末尾を 1 つに決めて書いたポリシーは読み違えうる")))
      model.secrets << Secret.new(name:, arn:, address: r.address, key: key_of(r, "kms_key_id"), datum: model.add_datum(:secret, name),
                                  tags: tags_of(r))
    end

    # The bucket (by name) that res.bucket points at; created when missing.
    def bucket_for(res)
      ref = referenced(res, "bucket", "aws_s3_bucket").first
      name = if ref then name_of(ref, "bucket")
             elsif res.values["bucket"].is_a?(String) && !res.unknown?("bucket") then res.values["bucket"]
             end
      return nil unless name

      model.buckets.find { it.name == name } || add_bucket(name, ref&.address || res.address)
    end

    def add_bucket(name, address)
      b = Bucket.new(name:, arn: "arn:aws:s3:::#{name}", address:, policy: ResPolicy.empty, key: nil, datum: model.add_datum(:s3_bucket, name), tags: [])
      model.buckets << b
      b
    end

    def read_buckets
      of("aws_s3_bucket").each { bucket_for_self(it) }
      of("aws_s3_bucket_policy").each do |r|
        b = bucket_for(r) or next(model.warn(L.new("#{r.address}: bucket is not known; ignored", "#{r.address}: bucket が分からない。無視した")))
        b.policy =
          if r.unknown?("policy") || !r.values["policy"].is_a?(String)
            model.warn(L.new("#{r.address}: policy is not known at plan time; anyone may read", "#{r.address}: policy が plan で決まらない。誰でも読めるとした"))
            ResPolicy.anyone(r.address)
          else
            PolicyDoc.resource_policy(r.values["policy"], r.address, model, kind: L.new("bucket policy", "バケットポリシー")).first
          end
      end
      of("aws_s3_bucket_server_side_encryption_configuration").each do |r|
        b = bucket_for(r) or next
        rule = (r.values["rule"] || []).first&.dig("apply_server_side_encryption_by_default")&.first || {}
        next unless r.unknown?("rule") || rule["sse_algorithm"].to_s.start_with?("aws:kms")

        b.key = key_of(r, "rule.apply_server_side_encryption_by_default.kms_master_key_id", "rule")
      end
    end

    def bucket_for_self(r)
      name = name_of(r, "bucket")
      b = model.buckets.find { it.name == name } || add_bucket(name, r.address)
      b.tags = tags_of(r)
      b
    end

    # --- CodeBuild, CloudFormation, ECS ---------------------------------------------------

    def add_project(r)
      name = name_of(r)
      model.projects << Project.new(name:, arn: "arn:aws:codebuild:#{model.region}:#{model.account}:project/#{name}",
                                    address: r.address, role: role_for(r, "service_role", name))
    end

    STACK_ID = "00000000-0000-0000-0000-000000000000"

    def add_stack(r)
      name = name_of(r)
      v = r.values["iam_role_arn"]
      return if (v.nil? || v == "") && !r.unknown?("iam_role_arn") && referenced(r, "iam_role_arn", "aws_iam_role").empty?

      model.assume(L.new("ARNs of CloudFormation stacks", "CloudFormation のスタックの ARN"),
                   Catalog.unverified(L.new("the stack ID is not known at plan time; checked with \"#{STACK_ID}\"",
                                            "スタック ID は plan で決まらない。\"#{STACK_ID}\" で照合した")))
      model.stacks << Stack.new(name:, arn: "arn:aws:cloudformation:#{model.region}:#{model.account}:stack/#{name}/#{STACK_ID}",
                                address: r.address, role: role_for(r, "iam_role_arn", name))
    end

    def add_task_def(r)
      family = name_of(r, "family")
      env =
        if r.unknown?("container_definitions") || !r.values["container_definitions"].is_a?(String)
          model.warn(L.new("#{r.address}: container_definitions is not known at plan time; assuming environment variables",
                           "#{r.address}: container_definitions が plan で決まらない。環境変数があるとした"))
          model.add_datum(:ecs_task_env, family)
        elsif JSON.parse(r.values["container_definitions"]).any? { (it["environment"] || []).any? }
          model.add_datum(:ecs_task_env, family)
        end
      model.task_defs << TaskDef.new(name: family, arn: "arn:aws:ecs:#{model.region}:#{model.account}:task-definition/#{family}",
                                     address: r.address, env:)
    end

    def add_cpolicy(r)
      model.policies << CPolicy.new(name: name_of(r), arn: customer_arn(r.values["path"], name_of(r)), address: r.address,
                                    attached: @attached[r.address].map { model.principals.index(it) }.uniq)
    end

    # --- principals the attacker can make -------------------------------------------------

    NEW_ROLE = "iamreach-new-role"

    def add_synthetic
      (model.targets + model.groups.map(&:member)).each do |i|
        t = model.principals[i]
        t.write = model.add_datum(:policy_write, L.new(t.label, t.label(:ja)))
        b = new_principal(name: t.name, kind: :boosted, arn: t.arn, address: t.address, trust: t.trust, lambda_trust: t.lambda_trust)
        b.allow << Stmt.new(actions: ["*"], resources: ["*"], origin: "written by the attacker")
        b.boundary = t.boundary
        b.scp = t.scp
        b.admin = t.boundary.nil?
        b.base = i
        b.base_role = t.role?
        b.base_label = L.new(t.label, t.label(:ja))
        b.services = t.services
        b.tags = t.tags
        model.principals << b
        t.boost = model.principals.size - 1
      end
      n = new_principal(name: NEW_ROLE, kind: :new_role, arn: "#{model.role_prefix}#{NEW_ROLE}", address: "(new)")
      n.allow << Stmt.new(actions: ["*"], resources: ["*"], origin: "written by the attacker")
      n.admin = true
      model.principals << n
      model.new_role = model.principals.size - 1
    end
  end
end
