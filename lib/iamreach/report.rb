# frozen_string_literal: true

module Iamreach
  # Plain-words output, in English (:en) or Japanese (:ja).
  class Report
    def initialize(model, search, lang: :en)
      @model = model
      @search = search
      @lang = lang
    end

    def ja? = @lang == :ja
    def pr(i) = @model.principals[i].label(@lang)

    def item(it)
      kind, i = it
      return @model.data[i].label(@lang) if kind == :datum

      ja? ? "#{pr(i)} (管理者相当)" : "#{pr(i)} (administrator-equivalent)"
    end

    def step_text(step)
      who = pr(step.by)
      m = step.move
      case m.kind
      when :assumeRole
        if ja? then "#{who}として、sts:AssumeRole で #{pr(m.target)}を引き受ける (信頼ポリシーが許している)。"
        else "As #{who}, call sts:AssumeRole on #{pr(m.target)} (its trust policy allows it)."
        end
      when :assumeWeb
        if ja? then "#{who}として、sts:AssumeRoleWithWebIdentity で #{pr(m.target)}を引き受ける (信頼ポリシーがこの ID を許している)。"
        else "As #{who}, call sts:AssumeRoleWithWebIdentity on #{pr(m.target)} (its trust policy allows this identity)."
        end
      when :createFnPassRole
        if ja? then "#{who}として、iam:PassRole と lambda:CreateFunction で #{pr(m.target)}で動く関数を新しく作り、動かす。"
        else "As #{who}, call lambda:CreateFunction with iam:PassRole to make a new function that runs as #{pr(m.target)}, and run it."
        end
      when :updateFnCode
        fn = @model.fns[m.target]
        if ja?
          "#{who}として、関数 #{fn.name} のコードを lambda:UpdateFunctionCode で差し替える。" \
            "新しいコードは #{pr(fn.role)}#{fn.env ? 'で動き、環境変数も見える' : 'で動く'}。"
        else
          "As #{who}, call lambda:UpdateFunctionCode on function #{fn.name} to replace its code. " \
            "The new code runs as #{pr(fn.role)}#{fn.env ? ' and sees its environment variables' : ''}."
        end
      when :getFnConfig
        name = @model.fns[m.target].name
        if ja? then "#{who}として、関数 #{name} の環境変数を lambda:GetFunctionConfiguration で読む。"
        else "As #{who}, call lambda:GetFunctionConfiguration on function #{name} and read its environment variables."
        end
      when :getSecretValue
        x = @model.secrets[m.target]
        if ja? then "#{who}として、秘密 #{x.name} の値を secretsmanager:GetSecretValue#{x.key ? ' (と kms:Decrypt)' : ''} で読む。"
        else "As #{who}, call secretsmanager:GetSecretValue#{x.key ? ' (with kms:Decrypt)' : ''} on secret #{x.name} and read its value."
        end
      when :getFunction
        name = @model.fns[m.target].name
        if ja? then "#{who}として、関数 #{name} の設定と環境変数を lambda:GetFunction で読む。"
        else "As #{who}, call lambda:GetFunction on function #{name} and read its environment variables."
        end
      when :listFunctions
        if ja? then "#{who}として、lambda:ListFunctions で全部の関数の設定と環境変数を読む。"
        else "As #{who}, call lambda:ListFunctions and read the environment variables of every function."
        end
      when :describeTaskDef
        name = @model.task_defs[m.target].name
        if ja? then "#{who}として、タスク定義 #{name} の環境変数を ecs:DescribeTaskDefinition で読む。"
        else "As #{who}, call ecs:DescribeTaskDefinition on task definition #{name} and read its environment variables."
        end
      when :startBuild
        j = @model.projects[m.target]
        if ja? then "#{who}として、CodeBuild のプロジェクト #{j.name} を codebuild:StartBuild で buildspecOverride を付けて起動する。差し替えた手順は #{pr(j.role)}で動く。"
        else "As #{who}, call codebuild:StartBuild on project #{j.name} with buildspecOverride. The overriding commands run as #{pr(j.role)}."
        end
      when :updateProject
        j = @model.projects[m.target]
        if ja? then "#{who}として、CodeBuild のプロジェクト #{j.name} の buildspec を codebuild:UpdateProject で書き換える。次のビルドで、その手順が #{pr(j.role)}で動く。"
        else "As #{who}, call codebuild:UpdateProject on project #{j.name} to replace its buildspec. The next build runs it as #{pr(j.role)}."
        end
      when :updateStack
        st = @model.stacks[m.target]
        if ja? then "#{who}として、スタック #{st.name} を cloudformation:UpdateStack で RoleARN を省いて更新する。テンプレートの資源は #{pr(st.role)}が作る。"
        else "As #{who}, call cloudformation:UpdateStack on stack #{st.name} without RoleARN. #{pr(st.role).sub(/\A./, &:upcase)} creates the resources of the new template."
        end
      when :createAccessKey
        if ja? then "#{who}として、iam:CreateAccessKey で #{pr(m.target)}のアクセスキーを作る。"
        else "As #{who}, call iam:CreateAccessKey for #{pr(m.target)} and use the new key."
        end
      when :updateTrust
        if ja? then "#{who}として、iam:UpdateAssumeRolePolicy で #{pr(m.target)}の信頼ポリシーを自分を許すように書き換え、sts:AssumeRole で引き受ける。"
        else "As #{who}, call iam:UpdateAssumeRolePolicy on #{pr(m.target)} to trust yourself, then sts:AssumeRole into it."
        end
      when :putRolePolicy, :attachRolePolicy, :putUserPolicy, :attachUserPolicy
        api = Catalog::KINDS[m.kind].apis.first.action
        if ja? then "#{who}として、#{api} で #{pr(m.target)}に何でも許すポリシーを付ける。"
        else "As #{who}, call #{api} on #{pr(m.target)} to give it a policy that allows everything."
        end
      when :createPolicyVersion
        pol = @model.policies[m.target]
        names = pol.attached.map { pr(it) }.join(", ")
        if ja? then "#{who}として、iam:CreatePolicyVersion でポリシー #{pol.name} に何でも許す既定の版を作る (付いている主体: #{names})。"
        else "As #{who}, call iam:CreatePolicyVersion on policy #{pol.name} to make a default version that allows everything (attached to #{names})."
        end
      when :useWritten
        if ja? then "#{who}として、書いたポリシーの権限を使う。"
        else "As #{who}, use the permissions of the policy that was written."
        end
      when :createRole
        if ja? then "#{who}として、iam:CreateRole と iam:PutRolePolicy で自分を信頼し何でも許す新しいロールを作り、sts:AssumeRole で引き受ける。"
        else "As #{who}, call iam:CreateRole and iam:PutRolePolicy to make a new role that trusts you and allows everything, then sts:AssumeRole into it."
        end
      when :createLoginProfile, :updateLoginProfile
        api = Catalog::KINDS[m.kind].apis.first.action
        if ja? then "#{who}として、#{api} で #{pr(m.target)}のコンソールのパスワードを作り (変え)、サインインする。"
        else "As #{who}, call #{api} for #{pr(m.target)} and sign in to the console with the new password."
        end
      when :addUserToGroup
        g = @model.groups[m.target]
        if ja? then "#{who}として、iam:AddUserToGroup で自分をグループ #{g.name} に入れ、そのポリシーを得る。"
        else "As #{who}, call iam:AddUserToGroup to join group #{g.name} and get its policies."
        end
      when :putGroupPolicy, :attachGroupPolicy
        g = @model.groups[m.target]
        api = Catalog::KINDS[m.kind].apis.first.action
        if ja? then "#{who}として、#{api} でグループ #{g.name} に何でも許すポリシーを付ける。"
        else "As #{who}, call #{api} on group #{g.name} to give its members a policy that allows everything."
        end
      when :createStackPassRole
        if ja? then "#{who}として、cloudformation:CreateStack と iam:PassRole で #{pr(m.target)}で動くスタックを作る。"
        else "As #{who}, call cloudformation:CreateStack with iam:PassRole to make a stack that runs as #{pr(m.target)}."
        end
      when :createProjectPassRole
        if ja? then "#{who}として、codebuild:CreateProject と iam:PassRole で #{pr(m.target)}で動くプロジェクトを作り、codebuild:StartBuild で起動する。"
        else "As #{who}, call codebuild:CreateProject with iam:PassRole for #{pr(m.target)}, then codebuild:StartBuild."
        end
      when :runInstancesPassRole
        if ja? then "#{who}として、ec2:RunInstances と iam:PassRole で #{pr(m.target)}で動くインスタンスを起動する。"
        else "As #{who}, call ec2:RunInstances with iam:PassRole to start an instance that runs as #{pr(m.target)}."
        end
      when :setDefaultPolicyVersion
        pol = @model.policies[m.target]
        if ja? then "#{who}として、iam:SetDefaultPolicyVersion でポリシー #{pol.name} の前の版を既定にする。"
        else "As #{who}, call iam:SetDefaultPolicyVersion on policy #{pol.name} to make an earlier version the default."
        end
      when :getObject
        b = @model.buckets[m.target]
        if ja? then "#{who}として、バケット #{b.name} のオブジェクトを s3:GetObject#{b.key ? ' (と kms:Decrypt)' : ''} で読む。"
        else "As #{who}, call s3:GetObject#{b.key ? ' (with kms:Decrypt)' : ''} on the objects in bucket #{b.name} and read them."
        end
      end
    end

    # Administrator-equivalent principals: only the one with the shortest path gets steps.
    def shown(result)
      data, admins = result.violations.partition { it.item.first == :datum }
      admins = admins.sort_by { [it.path.size, it.item.last] }
      [data + admins.first(1), admins.drop(1)]
    end

    def reachable(result)
      lines = [ja? ? "届く: #{pr(result.start)}から" : "REACHABLE from #{pr(result.start)}:"]
      steps, more = shown(result)
      steps.each do |v|
        lines << "  #{item(v.item)}"
        if v.path.empty?
          lines << (ja? ? "    (この主体自体が管理者相当)" : "    (the principal itself is administrator-equivalent)")
        else
          v.path.each_with_index { |s, i| lines << "    #{i + 1}. #{step_text(s)}" }
        end
      end
      unless more.empty?
        names = more.map { pr(it.item.last) }.join(", ")
        lines << (ja? ? "  ほかに管理者相当になれる主体 #{more.size} 個: #{names}" : "  and #{more.size} more administrator-equivalent: #{names}")
      end
      lines.join("\n")
    end

    def closed(result, outcome)
      ps = result.principals.map { pr(it) }.join(", ")
      ds = result.data.map { @model.data[it].label(@lang) }.join(", ")
      lines = if ja?
                ["届かない: #{pr(result.start)}から", "  閉じた集合 (攻撃者が手に入れうるもの): 主体 [#{ps}]、中身 [#{ds}]"]
              else
                ["not reachable from #{pr(result.start)}", "  closed set: principals [#{ps}]; data [#{ds}]"]
              end
      if outcome.nil?
        lines << (ja? ? "  Lean: 検算していない" : "  Lean: not run")
      elsif outcome.ok
        lines << format(ja? ? "  Lean: 検算した (公理: %s)" : "  Lean: checked (axioms: %s)", outcome.axioms.join(", "))
      else
        lines << (ja? ? "  Lean: 検算に失敗 (#{outcome.file})" : "  Lean: CHECK FAILED (#{outcome.file})")
        lines << outcome.output.lines.first(20).map { "    #{it}" }.join.chomp
      end
      lines.join("\n")
    end

    def lean_summary(count, wall, dir)
      format(ja? ? "Lean: 閉じた集合 %d 個を検算、%.2f 秒 (%s)" : "Lean: %d closed sets checked, %.2f s (%s)", count, wall, dir)
    end

    def lean_missing(lake)
      ja? ? "(#{lake} に Lean が無い。検算を飛ばす)" : "(Lean not found at #{lake}; skipping the check)"
    end

    DENY_TITLES = {
      needed: L.new("needed now (taking it out lets something protected be reached)",
                    "今の Allow のままで要る (外すと守りたいものに届く)"),
      if_widened: L.new("needed if Allows widen (every Allow's resources read as \"*\")",
                        "Allow を広げると要る (Allow の資源をすべて \"*\" と読むと、外せば届く)"),
      if_broken: L.new("needed if the unverified assumptions fail",
                       "確かめていない前提が崩れると要る"),
      in_move: L.new("in a move, but not effective alone", "move には出るが、単独では効かない"),
      outside: L.new("in no move (outside the model)", "どの move にも出ない (モデルの外)")
    }.freeze

    def denies(entries)
      out = [ja? ? "Deny の分類 (1 つずつ外して探し直した。Lean では検算していない):" : "Deny statements (each taken out in turn and searched again; not checked in Lean):"]
      Iamreach::DenyClassifier::CLASSES.each do |k|
        sel = entries.select { it.klass == k }
        next if sel.empty?

        out << "  #{DENY_TITLES[k][@lang]}:"
        sel.each do |e|
          out << "    - #{Iamreach.t(e.stmt.origin, @lang)} (#{Iamreach.t(e.owner, @lang)}): #{e.stmt.actions.join(', ')} on #{e.stmt.resources.join(', ')}"
        end
      end
      out << (ja? ? "  (Deny の文はない)" : "  (no Deny statements)") if entries.empty?
      out.join("\n")
    end

    KIND_TITLES = {
      unverified: L.new("unverified", "確かめていない (unverified)"),
      conservative: L.new("conservative", "攻撃者に有利な側に置いた (conservative)"),
      doc: L.new("doc", "ドキュメントで確かめた (doc)")
    }.freeze

    # What the "not reachable" results rely on.
    def assumptions(_results)
      rows = Catalog::GLOBAL_ASSUMPTIONS.dup
      Catalog::KINDS.each_value do |k|
        k.apis.each { rows << [L.new("#{k.id}: #{it.action} is required", "#{k.id}: #{it.action} が要る"), it.src] }
        rows << [L.new("#{k.id}: what it yields", "#{k.id}: 手に入るもの"), k.effect]
      end
      rows << [L.new("time of the attack", "攻撃の時刻"),
               Catalog.conservative(L.new("aws:CurrentTime and aws:TokenIssueTime are #{@model.now} (the time of the check); the attack is taken to happen then",
                                          "aws:CurrentTime と aws:TokenIssueTime は #{@model.now} (調べた時刻) とした。攻撃はその時刻に起きるとした"))]
      rows += @model.assumptions.map { [it.subject, it.source] }
      out = [ja? ? "前提:" : "Assumptions:"]
      %i[unverified conservative doc].each do |kind|
        sel = rows.select { it[1].kind == kind }
        next if sel.empty?

        out << "  #{KIND_TITLES[kind][@lang]}:"
        sel.each { |s, src| out << "    - #{Iamreach.t(s, @lang)} — #{src.text(@lang)}" }
      end
      unless @model.external.empty?
        out << (ja? ? "外の起点になる信頼 (federated。上で外の起点として探した):" : "Trusts of outside identities (federated; searched above as outside starts):")
        @model.external.each { |where, text| out << "  - #{Iamreach.t(where, @lang)}: #{Iamreach.t(text, @lang)}" }
      end
      unless @model.warnings.empty?
        out << (ja? ? "警告 (plan で値が決まらないもの。攻撃者に有利な側で読んだ):" : "Warnings (values not known at plan time, read on the attacker's side):")
        @model.warnings.each { out << "  - #{Iamreach.t(it, @lang)}" }
      end
      out.join("\n")
    end
  end
end
