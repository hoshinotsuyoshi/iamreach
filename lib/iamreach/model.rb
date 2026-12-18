# frozen_string_literal: true

module Iamreach
  # op: :eq :neq :like :nlike :lt :le :gt :ge :null; key lower-cased (same as Lean's Cond)
  Cond = Data.define(:op, :key, :values, :if_exists)
  Stmt = Data.define(:actions, :resources, :origin, :conds) do
    def initialize(actions:, resources:, origin:, conds: []) = super
  end
  PolicyPair = Data.define(:allow, :deny) do
    def self.empty = new(allow: [], deny: [])
  end
  # A statement of a resource policy; principals are ARNs (or "*").
  RStmt = Data.define(:principals, :actions, :resources, :origin, :conds) do
    def initialize(principals:, actions:, resources:, origin:, conds: []) = super
  end
  # via_account: Allow statements that name the account (the caller's own policies must also allow)
  ResPolicy = Data.define(:allow, :via_account, :deny) do
    def self.empty = new(allow: [], via_account: [], deny: [])
    def self.anyone(origin) = new(allow: [RStmt.new(["*"], ["*"], ["*"], origin)], via_account: [], deny: [])
  end
  # kind: :role, :user, :permission_set (its AWSReservedSSO_ role), :unknown (a role we
  # could not identify; treated as administrator; name is the function's name),
  # :boosted (a principal after the attacker wrote its policies; base = its index) or
  # :new_role (a role the attacker creates).
  # boundary: PolicyPair or nil. scp: SCPs apply. write: datum "its policies can be written".
  # boost: index of its :boosted twin.
  Principal = Struct.new(:name, :kind, :arn, :address, :allow, :deny, :boundary, :scp, :trust, :lambda_trust,
                         :admin, :managed, :base, :write, :boost, :unread, :services, :tags, :web, keyword_init: true) do
    def synthetic? = %i[boosted new_role group_member external].include?(kind)
    def trusts?(service) = Array(services).include?(service)
    # set on :boosted principals: whether the base is a role, and the base's label (L)
    attr_accessor :base_role, :base_label
    # set on :external principals (outside starts): what they are (L)
    attr_accessor :ext_label

    def role?
      case kind
      when :boosted then base_role
      when :user, :group_member, :external then false
      else true
      end
    end
    def label(lang = :en)
      case [kind, lang]
      in [:unknown, :ja] then "関数 #{name} の不明なロール"
      in [:unknown, _] then "unknown role of function #{name}"
      in [:permission_set, :ja] then "許可セット #{name} のロール"
      in [:permission_set, _] then "permission set #{name}"
      in [:boosted, :ja] then "#{base_label.ja} (攻撃者がポリシーを書いた後)"
      in [:boosted, _] then "#{base_label.en} (after the attacker wrote its policies)"
      in [:new_role, :ja] then "攻撃者が作った新しいロール"
      in [:new_role, _] then "a new role the attacker creates"
      in [:group_member, :ja] then "グループ #{name} に入った攻撃者のユーザー"
      in [:group_member, _] then "the attacker's user after joining group #{name}"
      in [:external, :ja] then "外の起点 #{name} (#{ext_label.ja})"
      in [:external, _] then "outside start #{name} (#{ext_label.en})"
      in [:role, :ja] then "#{name} ロール"
      in [:user, :ja] then "#{name} ユーザー"
      else "#{kind} #{name}"
      end
    end
  end
  Fn = Struct.new(:name, :arn, :address, :role, :env, :tags, keyword_init: true)
  Secret = Struct.new(:name, :arn, :address, :key, :datum, :tags, keyword_init: true)
  Key = Struct.new(:name, :arn, :address, :policy, :tags, keyword_init: true)
  Bucket = Struct.new(:name, :arn, :address, :policy, :key, :datum, :tags, keyword_init: true)
  Project = Struct.new(:name, :arn, :address, :role, keyword_init: true)
  Stack = Struct.new(:name, :arn, :address, :role, keyword_init: true)
  # A customer managed policy (in the plan) and the principals it is attached to.
  CPolicy = Struct.new(:name, :arn, :address, :attached, keyword_init: true)
  TaskDef = Struct.new(:name, :arn, :address, :env, keyword_init: true)
  # members: member users' indices; member: index of the principal "a user who joined it"
  Group = Struct.new(:name, :arn, :address, :members, :member, keyword_init: true)
  # kind: :secret, :lambda_env, :s3_bucket, :ecs_task_env, or :policy_write (internal: the
  # policies of a principal can be written; name is the principal's label)
  Datum = Data.define(:kind, :name) do
    def label(lang = :en)
      case [kind, lang]
      in [:secret, :ja] then "秘密 #{name}"
      in [:secret, _] then "secret #{name}"
      in [:lambda_env, :ja] then "関数 #{name} の環境変数"
      in [:lambda_env, _] then "environment variables of function #{name}"
      in [:s3_bucket, :ja] then "バケット #{name} の中身"
      in [:s3_bucket, _] then "objects in bucket #{name}"
      in [:ecs_task_env, :ja] then "タスク定義 #{name} の環境変数"
      in [:ecs_task_env, _] then "environment variables of task definition #{name}"
      in [:policy_write, :ja] then "#{name.ja}のポリシーを書けること"
      in [:policy_write, _] then "the ability to write the policies of #{name.en}"
      end
    end
  end
  Assumption = Data.define(:subject, :source)
  # A condition value the attacker picks: any value that starts with `pre` (an outside start
  # declared with a trailing "*"). Lean: a value ending with `anyMark`.
  AnyValue = Data.define(:pre) do
    def to_s = "#{pre}*"
  end

  # Everything read from the plan, numbered. Indices are what Lean sees.
  class Model
    attr_reader :account, :region, :principals, :fns, :secrets, :buckets, :keys, :projects, :stacks, :policies,
                :task_defs, :groups, :data, :warnings, :assumptions
    attr_accessor :new_role
    # When the check is made; the attack is taken to happen then or later.
    attr_accessor :now
    # [[role label (L), text (L)]]: ways in from outside (federated trusts)
    attr_reader :external
    attr_accessor :scps # [PolicyPair], one per level
    attr_accessor :protect_data, :admin_allowed

    def initialize(account:, region:)
      @account = account
      @region = region
      @principals = []
      @fns = []
      @secrets = []
      @buckets = []
      @keys = []
      @projects = []
      @stacks = []
      @policies = []
      @task_defs = []
      @groups = []
      @now = ENV["IAMREACH_NOW"] || Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ")
      @external = []
      @federated = []
      @new_role = nil
      @scps = []
      @data = []
      @warnings = []
      @assumptions = []
      @protect_data = [] # [[datum index, [principal indices]]]
      @admin_allowed = []
    end

    def fn_prefix = "arn:aws:lambda:#{region}:#{account}:function:"
    def role_prefix = "arn:aws:iam::#{account}:role/"
    def stack_prefix = "arn:aws:cloudformation:#{region}:#{account}:stack/"
    def project_prefix = "arn:aws:codebuild:#{region}:#{account}:project/"
    def instance_prefix = "arn:aws:ec2:#{region}:#{account}:instance/"
    def targets = principals.each_index.reject { principals[it].synthetic? }

    # Where searches start: the principals of the account, and the outside starts.
    def starts = targets.reject { principals[it].kind == :unknown } + principals.each_index.select { principals[it].kind == :external }

    # [[where (L), RStmt]]: Allow statements of trust policies that name federated principals
    attr_reader :federated

    def add_external(name:, arn:, web:, label:)
      web = [["iamreach:outside", "true"]] if web.empty? # the moves of outside starts need a non-empty web
      p = Principal.new(name:, kind: :external, arn:, address: nil, allow: [], deny: [], boundary: nil, scp: false,
                        trust: ResPolicy.empty, lambda_trust: false, admin: false, managed: [], write: nil, boost: nil,
                        unread: [], services: [], tags: [], web:)
      p.ext_label = label
      principals << p
      principals.size - 1
    end

    def add_datum(kind, name)
      @data << Datum.new(kind, name)
      @data.size - 1
    end

    def principal_index(name)
      principals.index { it.name == name && it.kind != :unknown }
    end

    # Returns nil, so that `x or next(model.warn(...))` in a map leaves nothing behind.
    def warn(msg)
      @warnings << msg unless @warnings.include?(msg)
      nil
    end

    def assume(subject, source)
      a = Assumption.new(subject, source)
      @assumptions << a unless @assumptions.include?(a)
    end
  end
end
