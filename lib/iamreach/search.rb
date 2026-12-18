# frozen_string_literal: true

module Iamreach
  # Finds everything one taken-over principal reaches. Mirrors `allMoves`, `enabled`,
  # `Move.gains`, `Move.datas` and `Move.needs` in lean/Iamreach/Moves.lean and
  # `Model.permits` in lean/Iamreach/Model.lean.
  #
  # The search works on numbers: strings are Glob ids, and the statements, conditions, resource
  # policies and requests of a model are turned into Arrays of them once (Table). A move is its
  # index in `moves`, a step is one Integer (principal * number of moves + move), and the moves
  # a principal can make are worked out once for all moves (row).
  class Search
    Move = Data.define(:kind, :target)
    Step = Data.define(:by, :move)
    Result = Data.define(:start, :principals, :data, :violations) do
      def reachable? = !violations.empty?
    end
    # item: [:principal, i] or [:datum, i]; path: [Step]
    Violation = Data.define(:item, :path)
    # res: [:exact, arn] | [:any, prefix]; mode: :identity | :additive | :required
    Req = Data.define(:action, :res, :mode, :rp, :ctx)
    Ask = Data.define(:res, :mode, :rp)

    PRINCIPAL_MOVES = %i[assumeRole createFnPassRole createAccessKey updateTrust putRolePolicy attachRolePolicy
                         putUserPolicy attachUserPolicy createLoginProfile updateLoginProfile createStackPassRole
                         createProjectPassRole runInstancesPassRole assumeWeb].freeze

    TRUE = Glob.id("true")
    FALSE = Glob.id("false")

    # What the search reads, as numbers (Glob ids, and indices into the Arrays here). Made once
    # per model and shared by the searches that reuse one another.
    #   stmts[i]: [actions, resources, principals (nil for an identity policy statement), conds]
    #   cond: [op, key, values, if_exists]
    #   ctx: [[key, value, any]] (value nil when absent; any: the value is a prefix, an AnyValue)
    #   principals[i]: { arn:, allow:, deny:, boundary: [allow, deny] or nil, scp:, ctx:, unread: }
    #   rps[i]: [allow, via_account, deny]; scps: [[allow, deny]] (statement indices)
    #   reqs[move]: [[action, exact, res, mode, rp, ctx, unverified]]
    class Table
      attr_reader :moves, :stmts, :principals, :rps, :scps, :reqs, :gains, :datas, :needs

      def initialize(search)
        @stmt_ids = {}.compare_by_identity
        @rp_ids = {}.compare_by_identity
        @stmts = []
        @rps = []
        model = search.model
        @scps = model.scps.map { [stmts_of(it.allow), stmts_of(it.deny)] }
        @principals = model.principals.map do |p|
          { arn: Glob.id(p.arn), allow: stmts_of(p.allow), deny: stmts_of(p.deny),
            boundary: p.boundary && [stmts_of(p.boundary.allow), stmts_of(p.boundary.deny)], scp: p.scp,
            ctx: Search.ctx_ids(search.caller_ctx(p)), unread: !p.unread.to_a.empty? }
        end
        @moves = search.moves
        @index = @moves.each_with_index.to_h
        @reqs = @moves.map do |m|
          search.api_reqs(m).map do |r, unverified|
            [Glob.id(r.action), r.res[0] == :exact, Glob.id(r.res[1]), r.mode, rp_id(r.rp), Search.ctx_ids(r.ctx), unverified]
          end
        end
        @gains = @moves.map { search.gains(it) }
        @datas = @moves.map { search.datas(it) }
        @needs = @moves.map { search.needs(it) }
      end

      def index(move) = @index.fetch(move)

      # The index of a statement object (by identity), or nil when no policy here holds it.
      def stmt_id(st) = @stmt_ids[st]

      private

      def stmts_of(list) = list.map { stmt(it) }

      def stmt(st)
        @stmt_ids[st] ||= begin
          prs = st.respond_to?(:principals) ? st.principals.map { Glob.id(it) } : nil
          @stmts << [st.actions.map { Glob.id(it) }, st.resources.map { Glob.id(it) }, prs, st.conds.map { Search.cond_ids(it) }]
          @stmts.size - 1
        end
      end

      def rp_id(rp)
        @rp_ids[rp] ||= (@rps << [stmts_of(rp.allow), stmts_of(rp.via_account), stmts_of(rp.deny)]).size - 1
      end
    end

    attr_reader :model

    # Variants used by DenyClassifier (not by the Lean check):
    # skip: Deny statements (Stmt / RStmt objects) to leave out
    # widen: every Allow statement's resources read as "*"
    # weak: unverified API requirements left out, and unread policies read as Allow "*"
    # reuse, dirty: take base_enabled?(p, m) from the Search `reuse` (same widen / weak) unless
    # m is in dirty.call(p) (the moves in whose requests made by p the skipped statements can count)
    def initialize(model, skip: nil, widen: false, weak: false, reuse: nil, dirty: nil)
      @model = model
      @rows = {}
      @possible = {}
      @reuse = reuse
      @dirty = dirty
      @skip = skip
      @widen = widen
      @weak = weak
    end

    def table = @table ||= @reuse ? @reuse.table : Table.new(self)

    def moves
      m = model
      @moves ||= m.targets.flat_map { |i| PRINCIPAL_MOVES.map { Move.new(it, i) } } +
                 m.principals.each_index.map { Move.new(:useWritten, it) } +
                 m.groups.each_index.flat_map { |i| %i[addUserToGroup putGroupPolicy attachGroupPolicy].map { Move.new(it, i) } } +
                 m.fns.each_index.flat_map { |i| %i[updateFnCode getFnConfig getFunction].map { Move.new(it, i) } } +
                 m.secrets.each_index.map { Move.new(:getSecretValue, it) } +
                 m.buckets.each_index.map { Move.new(:getObject, it) } +
                 m.projects.each_index.flat_map { |i| %i[startBuild updateProject].map { Move.new(it, i) } } +
                 m.stacks.each_index.map { Move.new(:updateStack, it) } +
                 m.policies.each_index.flat_map { |i| %i[createPolicyVersion setDefaultPolicyVersion].map { Move.new(it, i) } } +
                 m.task_defs.each_index.map { Move.new(:describeTaskDef, it) } +
                 [Move.new(:createRole, 0), Move.new(:listFunctions, 0)]
    end

    SELF_TRUST = ResPolicy.new(allow: [RStmt.new(["*"], ["*"], ["*"], "self")], via_account: [], deny: [])

    def ask(arn) = Ask.new([:exact, arn], :identity, ResPolicy.empty)
    def decrypt_asks(k) = k.nil? ? [] : [Ask.new([:exact, model.keys[k].arn], :required, model.keys[k].policy)]
    def pr(i) = model.principals[i]

    def asks(m)
      t = m.target
      case m.kind
      when :assumeRole, :assumeWeb then [Ask.new([:exact, pr(t).arn], :required, pr(t).trust)]
      when :createFnPassRole then [Ask.new([:any, model.fn_prefix], :identity, ResPolicy.empty), ask(pr(t).arn)]
      when :updateFnCode, :getFnConfig, :getFunction then [ask(model.fns[t].arn)]
      when :getSecretValue then [ask(model.secrets[t].arn)] + decrypt_asks(model.secrets[t].key)
      when :getObject
        b = model.buckets[t]
        [Ask.new([:any, "#{b.arn}/"], :additive, b.policy)] + decrypt_asks(b.key)
      when :startBuild, :updateProject then [ask(model.projects[t].arn)]
      when :updateStack then [ask(model.stacks[t].arn)]
      when :createAccessKey, :putRolePolicy, :attachRolePolicy, :putUserPolicy, :attachUserPolicy,
           :createLoginProfile, :updateLoginProfile then [ask(pr(t).arn)]
      when :addUserToGroup, :putGroupPolicy, :attachGroupPolicy then [ask(model.groups[t].arn)]
      when :createStackPassRole then [Ask.new([:any, model.stack_prefix], :identity, ResPolicy.empty), ask(pr(t).arn)]
      when :createProjectPassRole
        [Ask.new([:any, model.project_prefix], :identity, ResPolicy.empty), ask(pr(t).arn),
         Ask.new([:any, model.project_prefix], :identity, ResPolicy.empty)]
      when :runInstancesPassRole then [Ask.new([:any, model.instance_prefix], :identity, ResPolicy.empty), ask(pr(t).arn)]
      when :setDefaultPolicyVersion then [ask(model.policies[t].arn)]
      when :updateTrust then [ask(pr(t).arn), Ask.new([:exact, pr(t).arn], :required, SELF_TRUST)]
      when :createPolicyVersion then [ask(model.policies[t].arn)]
      when :useWritten then []
      when :createRole
        pre = [:any, model.role_prefix]
        [Ask.new(pre, :identity, ResPolicy.empty), Ask.new(pre, :identity, ResPolicy.empty), Ask.new(pre, :required, SELF_TRUST)]
      when :listFunctions, :describeTaskDef then [ask("*")]
      end
    end

    def res_tags(tags) = Array(tags).flat_map { |k, v| [["aws:resourcetag/#{k}", v], ["iam:resourcetag/#{k}", v]] }
    def passed(svc, tags) = [["iam:passedtoservice", svc]] + res_tags(tags)
    def key_tags(k) = k.nil? ? [] : [res_tags(model.keys[k].tags)]

    # Mirrors Move.ctxs.
    def ctxs(m)
      t = m.target
      case m.kind
      when :assumeRole, :assumeWeb then [res_tags(pr(t).tags)]
      when :createFnPassRole then [[], passed("lambda.amazonaws.com", pr(t).tags)]
      when :createStackPassRole then [[], passed("cloudformation.amazonaws.com", pr(t).tags)]
      when :createProjectPassRole then [[], passed("codebuild.amazonaws.com", pr(t).tags), []]
      when :runInstancesPassRole then [[], passed("ec2.amazonaws.com", pr(t).tags)]
      when :updateFnCode, :getFnConfig, :getFunction then [res_tags(model.fns[t].tags)]
      when :getSecretValue then [res_tags(model.secrets[t].tags)] + key_tags(model.secrets[t].key)
      when :getObject then [res_tags(model.buckets[t].tags)] + key_tags(model.buckets[t].key)
      when :createAccessKey, :putRolePolicy, :attachRolePolicy, :putUserPolicy, :attachUserPolicy,
           :createLoginProfile, :updateLoginProfile then [res_tags(pr(t).tags)]
      when :updateTrust then [res_tags(pr(t).tags), res_tags(pr(t).tags)]
      else []
      end
    end

    # [[Req, unverified]]: the requests of m, all API calls.
    def api_reqs(m)
      cs = ctxs(m)
      Catalog::KINDS.fetch(m.kind).apis.zip(asks(m)).each_with_index.filter_map do |(api, a), i|
        [Req.new(api.action.downcase, a.res, a.mode, a.rp, cs[i] || []), api.src.kind == :unverified] if a
      end
    end

    def reqs(m) = api_reqs(m).filter_map { |r, unverified| r unless @weak && unverified }

    # Mirrors Model.callerCtx.
    def caller_ctx(p)
      [["aws:principalarn", p.arn], ["aws:principalaccount", model.account], ["aws:resourceaccount", model.account],
       ["aws:currenttime", model.now]] + (p.role? ? [["aws:tokenissuetime", model.now]] : []) +
        Array(p.tags).map { |k, v| ["aws:principaltag/#{k}", v] } + Array(p.web)
    end

    def self.cond_ids(c) = [c.op, Glob.id(c.key), c.values.map { Glob.id(it) }, c.if_exists]

    def self.ctx_ids(ctx)
      ctx.map do |k, v|
        case v
        when AnyValue then [Glob.id(k), Glob.id(v.pre), true]
        when nil then [Glob.id(k), nil, false]
        else [Glob.id(k), Glob.id(v), false]
        end
      end
    end

    def self.starts_with?(v, pre) = Glob.str(v).start_with?(Glob.str(pre))

    # Mirrors Cond.holdsAny: some value under `pre` meets the condition (an Allow), or every one
    # does (a Deny).
    def self.holds_any?(op, values, pre, deny)
      if deny
        case op
        when :like then values.any? { Glob.all_id?(it, pre) }
        when :neq then values.none? { starts_with?(it, pre) }
        when :nlike then values.none? { Glob.some_id?(it, pre) }
        when :null then values.include?(FALSE)
        else false
        end
      else
        case op
        when :eq then values.any? { starts_with?(it, pre) }
        when :like then values.any? { Glob.some_id?(it, pre) }
        when :null then values.include?(FALSE)
        else true
        end
      end
    end

    # Mirrors Cond.holds. c: cond_ids; the value is looked up in pctx, then in rctx.
    def self.holds_ids?(c, pctx, rctx, deny)
      op, key, values, if_exists = c
      e = pctx.find { it[0] == key } || rctx.find { it[0] == key }
      v = e && e[1]
      return holds_any?(op, values, v, deny) if e && e[2]

      if v.nil?
        return values.include?(TRUE) if op == :null
        return true if op == :neq || op == :nlike

        return if_exists
      end
      case op
      when :eq then values.include?(v)
      when :neq then !values.include?(v)
      when :like then values.any? { Glob.match_id?(it, v) }
      when :nlike then values.none? { Glob.match_id?(it, v) }
      when :lt then values.any? { Glob.str(v) < Glob.str(it) }
      when :le then values.any? { !(Glob.str(it) < Glob.str(v)) }
      when :gt then values.any? { Glob.str(it) < Glob.str(v) }
      when :ge then values.any? { !(Glob.str(v) < Glob.str(it)) }
      when :null then values.include?(FALSE)
      end
    end

    # c: a Cond; ctx: [[key, value]]
    def self.holds?(c, ctx, deny = false) = holds_ids?(cond_ids(c), ctx_ids(ctx), [], deny)

    # Does a statement with these actions and resources (Glob ids) cover the request?
    def self.covers?(actions, resources, action, exact, res, deny)
      return false unless actions.any? { Glob.match_id?(it, action) }

      if exact then resources.any? { Glob.match_id?(it, res) }
      elsif deny then resources.any? { Glob.all_id?(it, res) }
      else resources.any? { Glob.some_id?(it, res) }
      end
    end

    def self.stmt_hits?(st, action, res, deny:)
      covers?(st.actions.map { Glob.id(it) }, st.resources.map { Glob.id(it) }, Glob.id(action), res[0] == :exact, Glob.id(res[1]), deny)
    end

    # Moves with a request (all API calls, as without `weak`) that the statement `st` matches as a Deny.
    def moves_denied_by(st)
      t = table
      acts = st.actions.map { Glob.id(it) }
      ress = st.resources.map { Glob.id(it) }
      t.moves.each_index.select { |i| t.reqs[i].any? { |r| Search.covers?(acts, ress, r[0], r[1], r[2], true) } }.map { t.moves[it] }
    end

    # st: statement index; req: [action, exact, res, mode, rp, ctx, unverified]
    def hits?(st, req, pctx, deny)
      return false if deny && skip_ids&.include?(st)

      actions, resources, _, conds = table.stmts[st]
      hit = if @widen && !deny then actions.any? { Glob.match_id?(it, req[0]) }
            else Search.covers?(actions, resources, req[0], req[1], req[2], deny)
            end
      hit && conds.all? { Search.holds_ids?(it, pctx, req[5], deny) }
    end

    def allows?(stmts, req, pctx) = stmts.any? { hits?(it, req, pctx, false) }
    def denies?(stmts, req, pctx) = stmts.any? { hits?(it, req, pctx, true) }
    def who?(st, arn) = table.stmts[st][2].any? { Glob.match_id?(it, arn) }

    # Mirrors Model.permits. p: principal index; req: as in hits?. The grant is looked at first:
    # the parts have no side effects, so the order does not change the answer.
    def permits?(p, req)
      t = table
      pp = t.principals[p]
      pctx = pp[:ctx]
      rp = t.rps[req[4]]
      grant = case req[3]
              when :identity then mine?(pp, req)
              when :additive then mine?(pp, req) || direct?(pp, req, rp)
              when :required then direct?(pp, req, rp) || (allows?(rp[1], req, pctx) && mine?(pp, req))
              end
      return false unless grant
      return false if pp[:scp] && !t.scps.all? { allows?(it[0], req, pctx) && !denies?(it[1], req, pctx) }
      return false if denies?(pp[:deny], req, pctx)
      return false if pp[:boundary] && denies?(pp[:boundary][1], req, pctx)

      rp[2].none? { who?(it, pp[:arn]) && hits?(it, req, pctx, true) }
    end

    # Mirrors Move.extra.
    def extra?(p, m)
      t = m.target
      case m.kind
      when :assumeRole, :updateTrust, :putRolePolicy, :attachRolePolicy then pr(t).role?
      when :createFnPassRole then pr(t).role? && pr(t).lambda_trust
      when :createAccessKey, :putUserPolicy, :attachUserPolicy, :createLoginProfile, :updateLoginProfile then !pr(t).role?
      when :addUserToGroup then !pr(p).role?
      when :createStackPassRole then pr(t).role? && pr(t).trusts?("cloudformation.amazonaws.com")
      when :createProjectPassRole then pr(t).role? && pr(t).trusts?("codebuild.amazonaws.com")
      when :runInstancesPassRole then pr(t).role? && pr(t).trusts?("ec2.amazonaws.com")
      when :useWritten then p == t
      when :assumeWeb then pr(t).role? && !Array(pr(p).web).empty?
      when :createRole then !model.new_role.nil?
      else true
      end
    end

    def needs(m) = m.kind == :useWritten ? [pr(m.target).write].compact : []

    # row(p)[i]: p can make move i, without the needed data (they are checked separately).
    def row(p)
      @rows[p] ||= if @reuse
                     r = @reuse.row(p).dup
                     @dirty.call(p).each { r[table.index(it)] = base_enabled_at?(p, table.index(it)) }
                     r
                   else
                     Array.new(table.moves.size) { base_enabled_at?(p, it) }
                   end
    end

    def base_enabled?(p, m) = row(p)[table.index(m)]
    def enabled?(p, ds, m) = needs(m).all? { ds.key?(it) } && base_enabled?(p, m)

    def gains(m)
      t = m.target
      case m.kind
      when :assumeRole, :createFnPassRole, :createAccessKey, :updateTrust, :createLoginProfile, :updateLoginProfile,
           :createStackPassRole, :createProjectPassRole, :runInstancesPassRole, :assumeWeb then [t]
      when :addUserToGroup then [model.groups[t].member]
      when :updateFnCode then [model.fns[t].role]
      when :startBuild, :updateProject then [model.projects[t].role]
      when :updateStack then [model.stacks[t].role]
      when :useWritten then [pr(t).boost].compact
      when :createRole then [model.new_role].compact
      else []
      end
    end

    def datas(m)
      t = m.target
      case m.kind
      when :updateFnCode, :getFnConfig, :getFunction then [model.fns[t].env].compact
      when :listFunctions then model.fns.filter_map(&:env)
      when :describeTaskDef then [model.task_defs[t].env].compact
      when :getSecretValue then [model.secrets[t].datum]
      when :getObject then [model.buckets[t].datum]
      when :putRolePolicy, :attachRolePolicy, :putUserPolicy, :attachUserPolicy then [pr(t).write].compact
      when :createPolicyVersion, :setDefaultPolicyVersion then model.policies[t].attached.filter_map { pr(it).write }
      when :putGroupPolicy, :attachGroupPolicy then ([model.groups[t].member] + model.groups[t].members).filter_map { pr(it).write }
      else []
      end
    end

    def data_bad?(start, d) = model.protect_data.any? { |dd, al| dd == d && !al.include?(start) }
    def admin_bad?(start, q) = pr(q).admin && !model.admin_allowed.include?(start)

    # In rounds, so each recorded step is on a shortest path.
    def run(start)
      t = table
      nm = t.moves.size
      ps = { start => nil }
      ds = {}
      loop do
        new_ps = {}
        new_ds = {}
        ps.each_key do |p|
          possible(p).each do |i|
            next unless t.needs[i].all? { ds.key?(it) }

            step = p * nm + i
            t.gains[i].each { |q| new_ps[q] ||= step unless ps.key?(q) }
            t.datas[i].each { |d| new_ds[d] ||= step unless ds.key?(d) }
          end
        end
        break if new_ps.empty? && new_ds.empty?

        ps.merge!(new_ps)
        ds.merge!(new_ds)
      end
      violations = ds.keys.select { data_bad?(start, it) }.map { Violation.new([:datum, it], path(ps, ds, ds[it])) } +
                   ps.keys.select { admin_bad?(start, it) }.map { Violation.new([:principal, it], path(ps, ds, ps[it])) }
      Result.new(start, ps.keys.sort, ds.keys.sort, violations)
    end

    private

    def skip_ids = @skip && (@skip_ids ||= @skip.filter_map { table.stmt_id(it) }.to_set)

    def mine?(pp, req)
      (allows?(pp[:allow], req, pp[:ctx]) || (@weak && pp[:unread])) &&
        (pp[:boundary].nil? || allows?(pp[:boundary][0], req, pp[:ctx]))
    end

    def direct?(pp, req, rp) = rp[0].any? { who?(it, pp[:arn]) && hits?(it, req, pp[:ctx], false) }

    def base_enabled_at?(p, i)
      extra?(p, table.moves[i]) && table.reqs[i].all? { |r| (@weak && r[6]) || permits?(p, r) }
    end

    # The indices of the moves p can make, without the needed data.
    def possible(p) = @possible[p] ||= row(p).each_index.select { row(p)[it] }

    # The steps that lead to `step`, in an order that can be followed.
    def path(ps, ds, step)
      nm = table.moves.size
      out = []
      walk = lambda do |s|
        next if s.nil? || out.include?(s)

        walk.(ps[s / nm])
        table.needs[s % nm].each { walk.(ds[it]) }
        out << s unless out.include?(s)
      end
      walk.(step)
      out.map { Step.new(it / nm, table.moves[it % nm]) }
    end
  end
end
