# frozen_string_literal: true

module Iamreach
  # The moves. Mirrors MoveKind.apis / MoveKind.effectSrc in lean/Iamreach/Moves.lean
  # (test/lean_test.rb compares the two).
  module Catalog
    # what: String or L
    Source = Data.define(:kind, :url, :what) do
      def text(lang = :en) = [Iamreach.t(what, lang), url].compact.join(" ")
    end
    Api = Data.define(:action, :src)
    Kind = Data.define(:id, :apis, :effect)

    def self.sar_url(page) = "https://docs.aws.amazon.com/service-authorization/latest/reference/list_#{page}.html"
    SAR_STS = sar_url("awssecuritytokenservice")
    SAR_LAMBDA = sar_url("awslambda")
    SAR_SECRETS = sar_url("awssecretsmanager")
    SAR_S3 = sar_url("amazons3")
    SAR_IAM = sar_url("awsidentityandaccessmanagementiam")
    SAR_CODEBUILD = sar_url("awscodebuild")
    SAR_CFN = sar_url("awscloudformation")
    SAR_ECS = sar_url("amazonelasticcontainerservice")
    SAR_EC2 = sar_url("amazonec2")

    def self.doc(url, what) = Source.new(kind: :doc, url:, what:)
    def self.conservative(what) = Source.new(kind: :conservative, url: nil, what:)
    def self.unverified(what) = Source.new(kind: :unverified, url: nil, what:)
    def self.sar(action, type) = L.new("SAR: #{action}, resource type #{type}", "SAR: #{action}、リソースの種類 #{type}")
    def self.sar_api(url, action, type) = Api.new(action, doc(url, sar(action, type)))
    def self.sar_any(url, action) = Api.new(action, doc(url, L.new("SAR: #{action}, no resource type (Resource \"*\")", "SAR: #{action}、リソースの種類なし (Resource \"*\")")))

    ASSUME = sar_api(SAR_STS, "sts:AssumeRole", "role")
    WRITE_EFFECT = L.new("the written policy can allow anything, and can replace inline Deny statements (managed Deny statements too, as if they were detached)",
                         "書いたポリシーは何でも許せ、インラインの Deny を置き換えられる (管理ポリシーの Deny も外せるとした)")

    def self.decrypt(en, ja) = Api.new("kms:Decrypt", unverified(L.new(en, ja)))
    def self.kind(id, apis, effect) = Kind.new(id:, apis:, effect:)

    def self.pass_role(op) = Api.new("iam:PassRole", doc(SAR_IAM, L.new("SAR: iam:PassRole, resource type role; the SAR API table of #{op} lists iam:PassRole",
                                                                         "SAR: iam:PassRole、リソースの種類 role。SAR の #{op} の API の表に iam:PassRole が載っている")))
    LOGIN_EFFECT = L.new("with the console password the attacker signs in as the user (no MFA required)",
                         "コンソールのパスワードで、攻撃者がそのユーザーとしてサインインできる (MFA は求められないとした)")
    GROUP_WRITE_EFFECT = L.new("the written policy can allow anything for every member (and for a user who joins later)",
                               "書いたポリシーは、メンバー全員 (後から入るユーザーも) に何でも許せる")

    KINDS = [
      kind(:assumeRole, [ASSUME],
           conservative(L.new("a trust policy that names the caller's ARN is enough even without an Allow in the caller's own policy",
                              "信頼ポリシーが呼び出す側の ARN を書いていれば、呼び出す側のポリシーに Allow が無くても引き受けられるとした"))),
      kind(:createFnPassRole,
           [sar_api(SAR_LAMBDA, "lambda:CreateFunction", "function"),
            Api.new("iam:PassRole", unverified(L.new("CreateFunction with a role needs iam:PassRole on that role (the SAR API table does not list it)",
                                                      "ロールを付けた CreateFunction には、そのロールへの iam:PassRole が要る (SAR の API の表には載っていない)")))],
           conservative(L.new("the new function can be invoked by the attacker and runs with the passed role",
                              "新しい関数は攻撃者が起動でき、渡したロールで動くとした"))),
      kind(:updateFnCode, [sar_api(SAR_LAMBDA, "lambda:UpdateFunctionCode", "function")],
           conservative(L.new("the new code gets run (by an existing trigger) without lambda:InvokeFunction, with the function's role and environment variables",
                              "差し替えたコードは lambda:InvokeFunction なしで (既存のきっかけで) 動き、関数のロールと環境変数を使えるとした"))),
      kind(:getFnConfig, [sar_api(SAR_LAMBDA, "lambda:GetFunctionConfiguration", "function")],
           doc("https://docs.aws.amazon.com/lambda/latest/api/API_FunctionConfiguration.html",
               L.new("FunctionConfiguration includes Environment.Variables", "FunctionConfiguration に Environment.Variables が含まれる"))),
      kind(:getSecretValue,
           [sar_api(SAR_SECRETS, "secretsmanager:GetSecretValue", "Secret"),
            decrypt("a secret encrypted with a customer managed key also needs kms:Decrypt on that key (the SAR API table lists only secretsmanager:GetSecretValue)",
                    "カスタマー管理キーで暗号化した秘密には、そのキーへの kms:Decrypt も要る (SAR の API の表には secretsmanager:GetSecretValue だけ)")],
           doc("https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html",
               L.new("GetSecretValue returns SecretString / SecretBinary", "GetSecretValue は SecretString / SecretBinary を返す"))),
      kind(:getObject,
           [sar_api(SAR_S3, "s3:GetObject", "object"),
            decrypt("an object under SSE-KMS also needs kms:Decrypt on the key", "SSE-KMS のオブジェクトには、そのキーへの kms:Decrypt も要る")],
           doc("https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html",
               L.new("GetObject returns the object data", "GetObject はオブジェクトの中身を返す"))),
      kind(:startBuild, [sar_api(SAR_CODEBUILD, "codebuild:StartBuild", "project")],
           conservative(L.new("the build runs the overriding buildspec with the project's service role; iam:PassRole (listed in the SAR API table for StartBuild) is taken as not needed when the role is not changed",
                              "ビルドは差し替えた buildspec をプロジェクトのサービスロールで動かす。iam:PassRole (SAR の API の表で StartBuild に載っている) は、ロールを変えないなら要らないとした"))),
      kind(:updateProject, [sar_api(SAR_CODEBUILD, "codebuild:UpdateProject", "project")],
           conservative(L.new("a build gets started by an existing trigger (webhook, schedule) without codebuild:StartBuild; iam:PassRole (listed in the SAR API table) is taken as not needed when the role is not changed",
                              "ビルドは既存のきっかけ (webhook・スケジュール) で codebuild:StartBuild なしに始まるとした。iam:PassRole (SAR の API の表に載っている) は、ロールを変えないなら要らないとした"))),
      kind(:updateStack, [sar_api(SAR_CFN, "cloudformation:UpdateStack", "stack")],
           conservative(L.new("without RoleARN the stack's previously associated role makes the resources; iam:PassRole (listed in the SAR API table) is taken as not needed then",
                              "RoleARN を省くと、スタックに前から付いたロールが資源を作る。そのとき iam:PassRole (SAR の API の表に載っている) は要らないとした"))),
      kind(:createAccessKey, [sar_api(SAR_IAM, "iam:CreateAccessKey", "user")],
           doc("https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html",
               L.new("CreateAccessKey returns the secret access key of the user", "CreateAccessKey はユーザーのシークレットアクセスキーを返す"))),
      kind(:updateTrust, [sar_api(SAR_IAM, "iam:UpdateAssumeRolePolicy", "role"), ASSUME],
           conservative(L.new("the new trust policy names the attacker, so sts:AssumeRole needs no Allow in the attacker's own policy",
                              "新しい信頼ポリシーが攻撃者を書くので、sts:AssumeRole に攻撃者のポリシーの Allow は要らないとした"))),
      kind(:putRolePolicy, [sar_api(SAR_IAM, "iam:PutRolePolicy", "role")], conservative(WRITE_EFFECT)),
      kind(:attachRolePolicy, [sar_api(SAR_IAM, "iam:AttachRolePolicy", "role")], conservative(WRITE_EFFECT)),
      kind(:putUserPolicy, [sar_api(SAR_IAM, "iam:PutUserPolicy", "user")], conservative(WRITE_EFFECT)),
      kind(:attachUserPolicy, [sar_api(SAR_IAM, "iam:AttachUserPolicy", "user")], conservative(WRITE_EFFECT)),
      kind(:createPolicyVersion, [sar_api(SAR_IAM, "iam:CreatePolicyVersion", "policy")], conservative(WRITE_EFFECT)),
      kind(:useWritten, [],
           conservative(L.new("a principal with a written policy has every permission its permissions boundary and SCPs leave",
                              "ポリシーを書かれた主体は、permissions boundary と SCP が残すすべての権限を持つとした"))),
      kind(:createRole,
           [sar_api(SAR_IAM, "iam:CreateRole", "role"), sar_api(SAR_IAM, "iam:PutRolePolicy", "role"), ASSUME],
           conservative(L.new("the new role trusts the attacker and allows everything; Deny statements of the attacker's own policies do not apply to it; no permissions boundary is required",
                              "新しいロールは攻撃者を信頼し、何でも許す。攻撃者のポリシーの Deny はそのロールに効かない。permissions boundary を付ける決まりは無いとした"))),
      kind(:getFunction, [sar_api(SAR_LAMBDA, "lambda:GetFunction", "function")],
           doc("https://docs.aws.amazon.com/lambda/latest/api/API_GetFunction.html",
               L.new("GetFunction returns Configuration (FunctionConfiguration, with Environment.Variables)",
                     "GetFunction は Configuration (FunctionConfiguration。Environment.Variables を含む) を返す"))),
      kind(:listFunctions, [sar_any(SAR_LAMBDA, "lambda:ListFunctions")],
           conservative(L.new("the listed FunctionConfiguration includes Environment.Variables", "一覧の FunctionConfiguration に Environment.Variables が含まれるとした"))),
      kind(:describeTaskDef, [sar_any(SAR_ECS, "ecs:DescribeTaskDefinition")],
           doc("https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DescribeTaskDefinition.html",
               L.new("the task definition includes containerDefinitions with environment", "タスク定義は environment を持つ containerDefinitions を含む"))),
      kind(:createLoginProfile, [sar_api(SAR_IAM, "iam:CreateLoginProfile", "user")], conservative(LOGIN_EFFECT)),
      kind(:updateLoginProfile, [sar_api(SAR_IAM, "iam:UpdateLoginProfile", "user")], conservative(LOGIN_EFFECT)),
      kind(:addUserToGroup, [sar_api(SAR_IAM, "iam:AddUserToGroup", "group")],
           conservative(L.new("after joining, the attacker has the group's policies; modelled as a separate principal with only the group's policies, so the user's own Deny statements and boundary do not apply to it",
                              "入った後、攻撃者はグループのポリシーを持つ。グループのポリシーだけを持つ別の主体として扱うので、ユーザー自身の Deny と boundary はそこに効かない"))),
      kind(:putGroupPolicy, [sar_api(SAR_IAM, "iam:PutGroupPolicy", "group")], conservative(GROUP_WRITE_EFFECT)),
      kind(:attachGroupPolicy, [sar_api(SAR_IAM, "iam:AttachGroupPolicy", "group")], conservative(GROUP_WRITE_EFFECT)),
      kind(:createStackPassRole, [sar_api(SAR_CFN, "cloudformation:CreateStack", "stack"), pass_role("CreateStack")],
           conservative(L.new("the template can make resources (a function, a user with keys) that act with the passed role",
                              "テンプレートで、渡したロールで動く資源 (関数・キー付きのユーザー) を作れる"))),
      kind(:createProjectPassRole,
           [sar_api(SAR_CODEBUILD, "codebuild:CreateProject", "project"), pass_role("CreateProject"), sar_api(SAR_CODEBUILD, "codebuild:StartBuild", "project")],
           conservative(L.new("the build runs the attacker's buildspec with the passed role", "ビルドは攻撃者の buildspec を渡したロールで動かす"))),
      kind(:runInstancesPassRole,
           [Api.new("ec2:RunInstances", conservative(L.new("SAR: ec2:RunInstances is authorized on several resource types (instance, image, subnet, ...); only the instance is checked, which can only allow more",
                                                           "SAR: ec2:RunInstances は複数のリソースの種類 (instance・image・subnet など) で認可される。instance だけで照合するので、許す側にしか外れない"))),
            pass_role("RunInstances")],
           conservative(L.new("the instance runs the attacker's user data with the passed role (an instance profile for it exists, or can be made)",
                              "インスタンスは攻撃者の user data を渡したロールで動かす (そのロールのインスタンスプロファイルがある、または作れるとした)"))),
      kind(:setDefaultPolicyVersion, [sar_api(SAR_IAM, "iam:SetDefaultPolicyVersion", "policy")],
           conservative(L.new("an earlier version of the policy (not in the plan) may allow anything", "ポリシーの前の版 (plan に無い) は何でも許しうるとした"))),
      kind(:assumeWeb, [sar_api(SAR_STS, "sts:AssumeRoleWithWebIdentity", "role")],
           conservative(L.new("whoever can run code as the outside identity (e.g. push to the branch a workflow runs on) gets a token with these claims and assumes the role",
                              "外の ID としてコードを動かせる人 (例: workflow が動くブランチに push できる人) は、その claim のトークンを得てロールを引き受けられるとした")))
    ].to_h { [it.id, it] }.freeze

    # Things every "not reachable" result relies on, whatever the input.
    GLOBAL_ASSUMPTIONS = [
      [L.new("the move catalog", "move の一覧"),
       unverified(L.new("no API outside these moves gives a principal or protected data (e.g. iam:PutRolePermissionsBoundary, ssm:SendCommand, ec2:RunInstances with a role are not in it yet)",
                        "この一覧の move の外の API で、主体や守りたいものが手に入ることは無い (例: iam:PutRolePermissionsBoundary・ssm:SendCommand・ロール付きの ec2:RunInstances はまだ一覧に無い)"))],
      [L.new("policy evaluation", "ポリシーの評価"),
       doc("https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html",
           L.new("an explicit Deny overrides any Allow; without an Allow the request is denied",
                 "明示的な Deny はどの Allow にも勝つ。Allow が無ければ拒否される"))],
      [L.new("`*` in ARNs", "ARN の `*`"),
       conservative(L.new("`*` matches across `:` and `/`; the docs say it does not cross `:` inside an ARN segment",
                          "`*` は `:` や `/` をまたいで当たるとした。ドキュメントでは ARN の区切りの中の `*` は `:` をまたがない"))],
      [L.new("conditions",
             "条件 (Condition)"),
       doc("https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html",
           L.new("a key missing from the request makes a condition false, except for negated operators (true), ...IfExists and Null; evaluated keys: aws:PrincipalArn, aws:PrincipalAccount, aws:ResourceAccount, aws:CurrentTime, aws:TokenIssueTime (role sessions), iam:PassedToService, aws:PrincipalTag/*, aws:ResourceTag/*, iam:ResourceTag/*; others are read on the attacker's side and listed",
                 "リクエストに無いキーの条件は偽。ただし否定の演算子は真、...IfExists と Null は別。評価するキー: aws:PrincipalArn・aws:PrincipalAccount・aws:ResourceAccount・aws:CurrentTime・aws:TokenIssueTime (ロールのセッションだけ)・iam:PassedToService・aws:PrincipalTag/*・aws:ResourceTag/*・iam:ResourceTag/*。ほかは攻撃者に有利な側で読み、一覧に出す"))],
      [L.new("not modelled: RCPs, session policies",
             "扱っていない: RCP・セッションポリシー"),
       conservative(L.new("each of these can only deny more, so leaving them out only helps the attacker",
                          "どれも拒否を増やすだけなので、外すと攻撃者に有利になるだけ"))],
      [L.new("same-account resource policies", "同じアカウントの資源ポリシー"),
       doc("https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html",
           L.new("an Allow in a resource policy that names the caller is enough within the account; role trust policies and KMS key policies must allow the caller or the account",
                 "アカウントの中では、呼び出す側を書いた資源ポリシーの Allow だけで足りる。ロールの信頼ポリシーと KMS のキーポリシーは、呼び出す側かアカウントを許していなければならない"))],
      [L.new("SCPs and permissions boundaries", "SCP と permissions boundary"),
       doc("https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html",
           L.new("every SCP level and the boundary must allow, and their Deny statements apply", "SCP のどの段も boundary も許していなければならず、それらの Deny も効く"))],
      [L.new("permissions boundaries and resource policies", "permissions boundary と資源ポリシー"),
       conservative(L.new("a resource policy that names the caller is taken as not limited by the caller's boundary",
                          "呼び出す側を書いた資源ポリシーの Allow は、boundary に制限されないとした"))],
      [L.new("not modelled: resource policies of secrets and Lambda functions",
             "扱っていない: 秘密と Lambda の関数の資源ポリシー"),
       unverified(L.new("no resource policy grants a principal more than its own policies",
                        "主体に自分のポリシー以上を許すリソースポリシーは無い"))],
      [L.new("not modelled: other AWS accounts",
             "扱っていない: ほかの AWS アカウント"),
       unverified(L.new("nobody in another account controls a principal of this account (federated identities are searched as outside starts)",
                        "ほかのアカウントの誰かが、このアカウントの主体を使えることは無い (federated の ID は外の起点として探す)"))],
      [L.new("resources outside the plan", "plan の外のリソース"),
       unverified(L.new("roles, users, policies, functions and secrets created outside this Terraform plan do not exist",
                        "この Terraform の plan の外で作ったロール・ユーザー・ポリシー・関数・秘密は無い"))]
    ].freeze
  end
end
