import Iamreach.Model

/-!
# Moves

A move is one action of the attacker: the API calls that are needed together for one goal.
Each API call carries a `Source`; so does the effect of each move (`MoveKind.effectSrc`, an
exhaustive match, so a new move without a source does not type-check).

`SAR` is the Service Authorization Reference (the action and resource tables, retrieved
2026-12-13).
-/

namespace Iamreach

inductive MoveKind
  /-- `sts:AssumeRole` into a role whose trust policy allows it. -/
  | assumeRole
  /-- `lambda:CreateFunction` + `iam:PassRole`: a new function running as a role that trusts Lambda. -/
  | createFnPassRole
  /-- `lambda:UpdateFunctionCode` on an existing function: run code as its role. -/
  | updateFnCode
  /-- `lambda:GetFunctionConfiguration`: read the environment variables of a function. -/
  | getFnConfig
  /-- `secretsmanager:GetSecretValue` (+ `kms:Decrypt` for a customer managed key): read a secret. -/
  | getSecretValue
  /-- `s3:GetObject` (+ `kms:Decrypt` for SSE-KMS): read the objects of a bucket. -/
  | getObject
  /-- `codebuild:StartBuild` with `buildspecOverride`: run commands as the project's role. -/
  | startBuild
  /-- `codebuild:UpdateProject`: change the buildspec; the next build runs as the project's role. -/
  | updateProject
  /-- `cloudformation:UpdateStack` without `RoleARN`: the stack's role makes the resources. -/
  | updateStack
  /-- `iam:CreateAccessKey`: keys for a user. -/
  | createAccessKey
  /-- `iam:UpdateAssumeRolePolicy` + `sts:AssumeRole`: trust yourself, then assume the role. -/
  | updateTrust
  /-- `iam:PutRolePolicy`: write an inline policy of a role. -/
  | putRolePolicy
  /-- `iam:AttachRolePolicy`: attach a managed policy (e.g. AdministratorAccess) to a role. -/
  | attachRolePolicy
  /-- `iam:PutUserPolicy`: write an inline policy of a user. -/
  | putUserPolicy
  /-- `iam:AttachUserPolicy`: attach a managed policy to a user. -/
  | attachUserPolicy
  /-- `iam:CreatePolicyVersion`: a new default version of a customer managed policy. -/
  | createPolicyVersion
  /-- No API call: a principal whose policies the attacker wrote, used by the attacker. -/
  | useWritten
  /-- `iam:CreateRole` + `iam:PutRolePolicy` + `sts:AssumeRole`: a new role of your own. -/
  | createRole
  /-- `lambda:GetFunction`: read the environment variables of a function. -/
  | getFunction
  /-- `lambda:ListFunctions`: read the environment variables of every function. -/
  | listFunctions
  /-- `ecs:DescribeTaskDefinition`: read the containers' environment variables. -/
  | describeTaskDef
  /-- `iam:CreateLoginProfile`: a console password for a user. -/
  | createLoginProfile
  /-- `iam:UpdateLoginProfile`: a new console password for a user. -/
  | updateLoginProfile
  /-- `iam:AddUserToGroup`: the attacker's user joins a group and gets its policies. -/
  | addUserToGroup
  /-- `iam:PutGroupPolicy`: write an inline policy of a group (its members get it). -/
  | putGroupPolicy
  /-- `iam:AttachGroupPolicy`: attach a managed policy to a group. -/
  | attachGroupPolicy
  /-- `cloudformation:CreateStack` + `iam:PassRole`: a new stack that runs as a role. -/
  | createStackPassRole
  /-- `codebuild:CreateProject` + `iam:PassRole` + `codebuild:StartBuild`: a new project that runs as a role. -/
  | createProjectPassRole
  /-- `ec2:RunInstances` + `iam:PassRole`: a new instance that runs as a role. -/
  | runInstancesPassRole
  /-- `iam:SetDefaultPolicyVersion`: make an earlier version of a customer managed policy the default. -/
  | setDefaultPolicyVersion
  /-- `sts:AssumeRoleWithWebIdentity`: an outside start (a federated identity) assumes a role
      whose trust policy allows it. -/
  | assumeWeb
  deriving DecidableEq, Repr

def MoveKind.all : List MoveKind :=
  [.assumeRole, .createFnPassRole, .updateFnCode, .getFnConfig, .getSecretValue, .getObject,
   .startBuild, .updateProject, .updateStack, .createAccessKey, .updateTrust, .putRolePolicy,
   .attachRolePolicy, .putUserPolicy, .attachUserPolicy, .createPolicyVersion, .useWritten,
   .createRole, .getFunction, .listFunctions, .describeTaskDef, .createLoginProfile, .updateLoginProfile,
   .addUserToGroup, .putGroupPolicy, .attachGroupPolicy, .createStackPassRole, .createProjectPassRole,
   .runInstancesPassRole, .setDefaultPolicyVersion, .assumeWeb]

theorem MoveKind.mem_all (k : MoveKind) : k ∈ MoveKind.all := by
  cases k <;> simp [MoveKind.all]

structure Api where
  action : Str
  /-- Printable name (the kernel never looks at it). -/
  name : String
  src : Source

def sarUrl (page : String) : String := s!"https://docs.aws.amazon.com/service-authorization/latest/reference/list_{page}.html"
def sarSts := sarUrl "awssecuritytokenservice"
def sarLambda := sarUrl "awslambda"
def sarSecrets := sarUrl "awssecretsmanager"
def sarS3 := sarUrl "amazons3"
def sarKms := sarUrl "awskeymanagementservice"
def sarIam := sarUrl "awsidentityandaccessmanagementiam"
def sarCodeBuild := sarUrl "awscodebuild"
def sarCfn := sarUrl "awscloudformation"
def sarEcs := sarUrl "amazonelasticcontainerservice"
def sarEc2 := sarUrl "amazonec2"

/-- iam:PassRole where the SAR API table of the operation lists it. -/
def passRoleApi (op : String) : Api :=
  { action := act!"iam:PassRole", name := "iam:PassRole",
    src := .doc sarIam s!"SAR: iam:PassRole, resource type role; the SAR API table of {op} lists iam:PassRole" }

def decryptApi (what : String) : Api :=
  { action := act!"kms:Decrypt", name := "kms:Decrypt", src := .unverified what }

def assumeApi : Api :=
  { action := act!"sts:AssumeRole", name := "sts:AssumeRole", src := .doc sarSts "SAR: sts:AssumeRole, resource type role" }

/-- The API calls of each move, in the order of `Move.asks`. -/
def MoveKind.apis : MoveKind → List Api
  | .assumeRole => [assumeApi]
  | .createFnPassRole =>
    [{ action := act!"lambda:CreateFunction", name := "lambda:CreateFunction",
       src := .doc sarLambda "SAR: lambda:CreateFunction, resource type function" },
     { action := act!"iam:PassRole", name := "iam:PassRole",
       src := .unverified "CreateFunction with a role needs iam:PassRole on that role (the SAR API table does not list it)" }]
  | .updateFnCode =>
    [{ action := act!"lambda:UpdateFunctionCode", name := "lambda:UpdateFunctionCode",
       src := .doc sarLambda "SAR: lambda:UpdateFunctionCode, resource type function" }]
  | .getFnConfig =>
    [{ action := act!"lambda:GetFunctionConfiguration", name := "lambda:GetFunctionConfiguration",
       src := .doc sarLambda "SAR: lambda:GetFunctionConfiguration, resource type function" }]
  | .getSecretValue =>
    [{ action := act!"secretsmanager:GetSecretValue", name := "secretsmanager:GetSecretValue",
       src := .doc sarSecrets "SAR: secretsmanager:GetSecretValue, resource type Secret" },
     decryptApi "a secret encrypted with a customer managed key also needs kms:Decrypt on that key (the SAR API table lists only secretsmanager:GetSecretValue)"]
  | .getObject =>
    [{ action := act!"s3:GetObject", name := "s3:GetObject",
       src := .doc sarS3 "SAR: s3:GetObject, resource type object" },
     decryptApi "an object under SSE-KMS also needs kms:Decrypt on the key"]
  | .startBuild =>
    [{ action := act!"codebuild:StartBuild", name := "codebuild:StartBuild",
       src := .doc sarCodeBuild "SAR: codebuild:StartBuild, resource type project" }]
  | .updateProject =>
    [{ action := act!"codebuild:UpdateProject", name := "codebuild:UpdateProject",
       src := .doc sarCodeBuild "SAR: codebuild:UpdateProject, resource type project" }]
  | .updateStack =>
    [{ action := act!"cloudformation:UpdateStack", name := "cloudformation:UpdateStack",
       src := .doc sarCfn "SAR: cloudformation:UpdateStack, resource type stack" }]
  | .createAccessKey =>
    [{ action := act!"iam:CreateAccessKey", name := "iam:CreateAccessKey",
       src := .doc sarIam "SAR: iam:CreateAccessKey, resource type user" }]
  | .updateTrust =>
    [{ action := act!"iam:UpdateAssumeRolePolicy", name := "iam:UpdateAssumeRolePolicy",
       src := .doc sarIam "SAR: iam:UpdateAssumeRolePolicy, resource type role" }, assumeApi]
  | .putRolePolicy =>
    [{ action := act!"iam:PutRolePolicy", name := "iam:PutRolePolicy",
       src := .doc sarIam "SAR: iam:PutRolePolicy, resource type role" }]
  | .attachRolePolicy =>
    [{ action := act!"iam:AttachRolePolicy", name := "iam:AttachRolePolicy",
       src := .doc sarIam "SAR: iam:AttachRolePolicy, resource type role" }]
  | .putUserPolicy =>
    [{ action := act!"iam:PutUserPolicy", name := "iam:PutUserPolicy",
       src := .doc sarIam "SAR: iam:PutUserPolicy, resource type user" }]
  | .attachUserPolicy =>
    [{ action := act!"iam:AttachUserPolicy", name := "iam:AttachUserPolicy",
       src := .doc sarIam "SAR: iam:AttachUserPolicy, resource type user" }]
  | .createPolicyVersion =>
    [{ action := act!"iam:CreatePolicyVersion", name := "iam:CreatePolicyVersion",
       src := .doc sarIam "SAR: iam:CreatePolicyVersion, resource type policy" }]
  | .useWritten => []
  | .createRole =>
    [{ action := act!"iam:CreateRole", name := "iam:CreateRole",
       src := .doc sarIam "SAR: iam:CreateRole, resource type role" },
     { action := act!"iam:PutRolePolicy", name := "iam:PutRolePolicy",
       src := .doc sarIam "SAR: iam:PutRolePolicy, resource type role" }, assumeApi]
  | .getFunction =>
    [{ action := act!"lambda:GetFunction", name := "lambda:GetFunction",
       src := .doc sarLambda "SAR: lambda:GetFunction, resource type function" }]
  | .listFunctions =>
    [{ action := act!"lambda:ListFunctions", name := "lambda:ListFunctions",
       src := .doc sarLambda "SAR: lambda:ListFunctions, no resource type (Resource \"*\")" }]
  | .describeTaskDef =>
    [{ action := act!"ecs:DescribeTaskDefinition", name := "ecs:DescribeTaskDefinition",
       src := .doc sarEcs "SAR: ecs:DescribeTaskDefinition, no resource type (Resource \"*\")" }]
  | .createLoginProfile =>
    [{ action := act!"iam:CreateLoginProfile", name := "iam:CreateLoginProfile",
       src := .doc sarIam "SAR: iam:CreateLoginProfile, resource type user" }]
  | .updateLoginProfile =>
    [{ action := act!"iam:UpdateLoginProfile", name := "iam:UpdateLoginProfile",
       src := .doc sarIam "SAR: iam:UpdateLoginProfile, resource type user" }]
  | .addUserToGroup =>
    [{ action := act!"iam:AddUserToGroup", name := "iam:AddUserToGroup",
       src := .doc sarIam "SAR: iam:AddUserToGroup, resource type group" }]
  | .putGroupPolicy =>
    [{ action := act!"iam:PutGroupPolicy", name := "iam:PutGroupPolicy",
       src := .doc sarIam "SAR: iam:PutGroupPolicy, resource type group" }]
  | .attachGroupPolicy =>
    [{ action := act!"iam:AttachGroupPolicy", name := "iam:AttachGroupPolicy",
       src := .doc sarIam "SAR: iam:AttachGroupPolicy, resource type group" }]
  | .createStackPassRole =>
    [{ action := act!"cloudformation:CreateStack", name := "cloudformation:CreateStack",
       src := .doc sarCfn "SAR: cloudformation:CreateStack, resource type stack" }, passRoleApi "CreateStack"]
  | .createProjectPassRole =>
    [{ action := act!"codebuild:CreateProject", name := "codebuild:CreateProject",
       src := .doc sarCodeBuild "SAR: codebuild:CreateProject, resource type project" }, passRoleApi "CreateProject",
     { action := act!"codebuild:StartBuild", name := "codebuild:StartBuild",
       src := .doc sarCodeBuild "SAR: codebuild:StartBuild, resource type project" }]
  | .runInstancesPassRole =>
    [{ action := act!"ec2:RunInstances", name := "ec2:RunInstances",
       src := .conservative "SAR: ec2:RunInstances is authorized on several resource types (instance, image, subnet, ...); only the instance is checked, which can only allow more" },
     passRoleApi "RunInstances"]
  | .setDefaultPolicyVersion =>
    [{ action := act!"iam:SetDefaultPolicyVersion", name := "iam:SetDefaultPolicyVersion",
       src := .doc sarIam "SAR: iam:SetDefaultPolicyVersion, resource type policy" }]
  | .assumeWeb =>
    [{ action := act!"sts:AssumeRoleWithWebIdentity", name := "sts:AssumeRoleWithWebIdentity",
       src := .doc sarSts "SAR: sts:AssumeRoleWithWebIdentity, resource type role" }]

/-- What the move yields, and why we believe it. -/
def MoveKind.effectSrc : MoveKind → Source
  | .assumeRole => .conservative
      "a trust policy that names the caller's ARN is enough even without an Allow in the caller's own policy"
  | .createFnPassRole => .conservative
      "the new function can be invoked by the attacker and runs with the passed role"
  | .updateFnCode => .conservative
      "the new code gets run (by an existing trigger) without lambda:InvokeFunction, with the function's role and environment variables"
  | .getFnConfig => .doc "https://docs.aws.amazon.com/lambda/latest/api/API_FunctionConfiguration.html"
      "FunctionConfiguration includes Environment.Variables"
  | .getSecretValue => .doc "https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html"
      "GetSecretValue returns SecretString / SecretBinary"
  | .getObject => .doc "https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html"
      "GetObject returns the object data"
  | .startBuild => .conservative
      "the build runs the overriding buildspec with the project's service role; iam:PassRole (listed in the SAR API table for StartBuild) is taken as not needed when the role is not changed"
  | .updateProject => .conservative
      "a build gets started by an existing trigger (webhook, schedule) without codebuild:StartBuild; iam:PassRole (listed in the SAR API table) is taken as not needed when the role is not changed"
  | .updateStack => .conservative
      "without RoleARN the stack's previously associated role makes the resources; iam:PassRole (listed in the SAR API table) is taken as not needed then"
  | .createAccessKey => .doc "https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html"
      "CreateAccessKey returns the secret access key of the user"
  | .updateTrust => .conservative
      "the new trust policy names the attacker, so sts:AssumeRole needs no Allow in the attacker's own policy"
  | .putRolePolicy | .attachRolePolicy | .putUserPolicy | .attachUserPolicy | .createPolicyVersion => .conservative
      "the written policy can allow anything, and can replace inline Deny statements (managed Deny statements too, as if they were detached)"
  | .useWritten => .conservative
      "a principal with a written policy has every permission its permissions boundary and SCPs leave"
  | .createRole => .conservative
      "the new role trusts the attacker and allows everything; Deny statements of the attacker's own policies do not apply to it; no permissions boundary is required"
  | .getFunction => .doc "https://docs.aws.amazon.com/lambda/latest/api/API_GetFunction.html"
      "GetFunction returns Configuration (FunctionConfiguration, with Environment.Variables)"
  | .listFunctions => .conservative
      "the listed FunctionConfiguration includes Environment.Variables"
  | .describeTaskDef => .doc "https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DescribeTaskDefinition.html"
      "the task definition includes containerDefinitions with environment"
  | .createLoginProfile | .updateLoginProfile => .conservative
      "with the console password the attacker signs in as the user (no MFA required)"
  | .addUserToGroup => .conservative
      "after joining, the attacker has the group's policies; modelled as a separate principal with only the group's policies, so the user's own Deny statements and boundary do not apply to it"
  | .putGroupPolicy | .attachGroupPolicy => .conservative
      "the written policy can allow anything for every member (and for a user who joins later)"
  | .createStackPassRole => .conservative
      "the template can make resources (a function, a user with keys) that act with the passed role"
  | .createProjectPassRole => .conservative
      "the build runs the attacker's buildspec with the passed role"
  | .runInstancesPassRole => .conservative
      "the instance runs the attacker's user data with the passed role (an instance profile for it exists, or can be made)"
  | .setDefaultPolicyVersion => .conservative
      "an earlier version of the policy (not in the plan) may allow anything"
  | .assumeWeb => .conservative
      "whoever can run code as the outside identity (e.g. push to the branch a workflow runs on) gets a token with these claims and assumes the role"

structure Move where
  kind : MoveKind
  /-- Principal, function, secret, bucket, project, stack, policy or task definition number, by kind. -/
  target : Nat
  deriving DecidableEq, Repr

def Model.fn (M : Model) (i : Nat) : Fn := (nth M.fns i).getD default
def Model.secret (M : Model) (i : Nat) : Secret := (nth M.secrets i).getD default
def Model.bucket (M : Model) (i : Nat) : Bucket := (nth M.buckets i).getD default
def Model.key (M : Model) (i : Nat) : Key := (nth M.keys i).getD default
def Model.project (M : Model) (i : Nat) : Project := (nth M.projects i).getD default
def Model.stack (M : Model) (i : Nat) : Stack := (nth M.stacks i).getD default
def Model.policy (M : Model) (i : Nat) : CPolicy := (nth M.policies i).getD default
def Model.taskDef (M : Model) (i : Nat) : TaskDef := (nth M.taskDefs i).getD default
def Model.group (M : Model) (i : Nat) : Group := (nth M.groups i).getD default

/-- The resource side of one API call. -/
structure Ask where
  res : Res
  mode : Mode
  rp : ResPolicy

def ask (a : Str) : Ask := ⟨.exact a, .identity, .empty⟩

/-- A trust policy the attacker wrote: it names the attacker. -/
def selfTrust : ResPolicy := ⟨[⟨[cs!"*"], [cs!"*"], [cs!"*"], []⟩], [], []⟩

def Model.decryptAsk (M : Model) : Option Nat → List Ask
  | some k => [⟨.exact (M.key k).arn, .required, (M.key k).policy⟩]
  | none => []

/-- One entry per API call in `MoveKind.apis`; a shorter list leaves out the last calls
    (`kms:Decrypt` when there is no key). -/
def Move.asks (M : Model) : Move → List Ask
  | ⟨.assumeRole, r⟩ => [⟨.exact (M.pr r).arn, .required, (M.pr r).trust⟩]
  | ⟨.createFnPassRole, r⟩ => [⟨.anyName M.fnPrefix, .identity, .empty⟩, ask (M.pr r).arn]
  | ⟨.updateFnCode, f⟩ => [ask (M.fn f).arn]
  | ⟨.getFnConfig, f⟩ => [ask (M.fn f).arn]
  | ⟨.getSecretValue, s⟩ => ask (M.secret s).arn :: M.decryptAsk (M.secret s).key
  | ⟨.getObject, b⟩ =>
    ⟨.anyName ((M.bucket b).arn ++ cs!"/"), .additive, (M.bucket b).policy⟩ :: M.decryptAsk (M.bucket b).key
  | ⟨.startBuild, j⟩ => [ask (M.project j).arn]
  | ⟨.updateProject, j⟩ => [ask (M.project j).arn]
  | ⟨.updateStack, j⟩ => [ask (M.stack j).arn]
  | ⟨.createAccessKey, u⟩ => [ask (M.pr u).arn]
  | ⟨.updateTrust, r⟩ => [ask (M.pr r).arn, ⟨.exact (M.pr r).arn, .required, selfTrust⟩]
  | ⟨.putRolePolicy, r⟩ => [ask (M.pr r).arn]
  | ⟨.attachRolePolicy, r⟩ => [ask (M.pr r).arn]
  | ⟨.putUserPolicy, u⟩ => [ask (M.pr u).arn]
  | ⟨.attachUserPolicy, u⟩ => [ask (M.pr u).arn]
  | ⟨.createPolicyVersion, j⟩ => [ask (M.policy j).arn]
  | ⟨.useWritten, _⟩ => []
  | ⟨.createRole, _⟩ =>
    [⟨.anyName M.rolePrefix, .identity, .empty⟩, ⟨.anyName M.rolePrefix, .identity, .empty⟩,
     ⟨.anyName M.rolePrefix, .required, selfTrust⟩]
  | ⟨.getFunction, f⟩ => [ask (M.fn f).arn]
  | ⟨.listFunctions, _⟩ => [ask cs!"*"]
  | ⟨.describeTaskDef, _⟩ => [ask cs!"*"]
  | ⟨.createLoginProfile, u⟩ => [ask (M.pr u).arn]
  | ⟨.updateLoginProfile, u⟩ => [ask (M.pr u).arn]
  | ⟨.addUserToGroup, g⟩ => [ask (M.group g).arn]
  | ⟨.putGroupPolicy, g⟩ => [ask (M.group g).arn]
  | ⟨.attachGroupPolicy, g⟩ => [ask (M.group g).arn]
  | ⟨.createStackPassRole, r⟩ => [⟨.anyName M.stackPrefix, .identity, .empty⟩, ask (M.pr r).arn]
  | ⟨.createProjectPassRole, r⟩ =>
    [⟨.anyName M.projectPrefix, .identity, .empty⟩, ask (M.pr r).arn, ⟨.anyName M.projectPrefix, .identity, .empty⟩]
  | ⟨.runInstancesPassRole, r⟩ => [⟨.anyName M.instancePrefix, .identity, .empty⟩, ask (M.pr r).arn]
  | ⟨.setDefaultPolicyVersion, j⟩ => [ask (M.policy j).arn]
  | ⟨.assumeWeb, r⟩ => [⟨.exact (M.pr r).arn, .required, (M.pr r).trust⟩]

/-- `aws:ResourceTag/...` and `iam:ResourceTag/...` keys of a resource. -/
def resTags (tags : List (Str × Str)) : List (Str × Str) :=
  tags.flatMap fun (k, v) => [(cs!"aws:resourcetag/" ++ k, v), (cs!"iam:resourcetag/" ++ k, v)]

def passed (svc : Str) (tags : List (Str × Str)) : List (Str × Str) :=
  (cs!"iam:passedtoservice", svc) :: resTags tags

def Model.keyTags (M : Model) : Option Nat → List (List (Str × Str))
  | some k => [resTags (M.key k).tags]
  | none => []

/-- Condition keys of each API call, in the order of `MoveKind.apis` (missing = none). -/
def Move.ctxs (M : Model) : Move → List (List (Str × Str))
  | ⟨.assumeRole, r⟩ | ⟨.assumeWeb, r⟩ => [resTags (M.pr r).tags]
  | ⟨.createFnPassRole, r⟩ => [[], passed cs!"lambda.amazonaws.com" (M.pr r).tags]
  | ⟨.createStackPassRole, r⟩ => [[], passed cs!"cloudformation.amazonaws.com" (M.pr r).tags]
  | ⟨.createProjectPassRole, r⟩ => [[], passed cs!"codebuild.amazonaws.com" (M.pr r).tags, []]
  | ⟨.runInstancesPassRole, r⟩ => [[], passed cs!"ec2.amazonaws.com" (M.pr r).tags]
  | ⟨.updateFnCode, f⟩ | ⟨.getFnConfig, f⟩ | ⟨.getFunction, f⟩ => [resTags (M.fn f).tags]
  | ⟨.getSecretValue, x⟩ => resTags (M.secret x).tags :: M.keyTags (M.secret x).key
  | ⟨.getObject, b⟩ => resTags (M.bucket b).tags :: M.keyTags (M.bucket b).key
  | ⟨.createAccessKey, q⟩ | ⟨.putRolePolicy, q⟩ | ⟨.attachRolePolicy, q⟩ | ⟨.putUserPolicy, q⟩
  | ⟨.attachUserPolicy, q⟩ | ⟨.createLoginProfile, q⟩ | ⟨.updateLoginProfile, q⟩ => [resTags (M.pr q).tags]
  | ⟨.updateTrust, q⟩ => [resTags (M.pr q).tags, resTags (M.pr q).tags]
  | _ => []

def reqsAux : List Api → List Ask → List (List (Str × Str)) → List Req
  | a :: as, k :: ks, cs =>
    { action := a.action, res := k.res, mode := k.mode, rp := k.rp, ctx := cs.headD [], src := a.src } ::
      reqsAux as ks cs.tail
  | _, _, _ => []

def Move.reqs (M : Model) (m : Move) : List Req := reqsAux m.kind.apis (m.asks M) (m.ctxs M)

/-- Principals the attacker controls after the move. -/
def Move.gains (M : Model) : Move → List Nat
  | ⟨.assumeRole, r⟩ => [r]
  | ⟨.createFnPassRole, r⟩ => [r]
  | ⟨.updateFnCode, f⟩ => [(M.fn f).role]
  | ⟨.startBuild, j⟩ => [(M.project j).role]
  | ⟨.updateProject, j⟩ => [(M.project j).role]
  | ⟨.updateStack, j⟩ => [(M.stack j).role]
  | ⟨.createAccessKey, u⟩ => [u]
  | ⟨.updateTrust, r⟩ => [r]
  | ⟨.useWritten, p⟩ => (M.pr p).boost.toList
  | ⟨.createRole, _⟩ => M.newRole.toList
  | ⟨.createLoginProfile, u⟩ => [u]
  | ⟨.updateLoginProfile, u⟩ => [u]
  | ⟨.addUserToGroup, g⟩ => [(M.group g).member]
  | ⟨.createStackPassRole, r⟩ => [r]
  | ⟨.createProjectPassRole, r⟩ => [r]
  | ⟨.runInstancesPassRole, r⟩ => [r]
  | ⟨.assumeWeb, r⟩ => [r]
  | _ => []

/-- Data the attacker gets with the move. -/
def Move.datas (M : Model) : Move → List Nat
  | ⟨.updateFnCode, f⟩ => (M.fn f).env.toList
  | ⟨.getFnConfig, f⟩ => (M.fn f).env.toList
  | ⟨.getFunction, f⟩ => (M.fn f).env.toList
  | ⟨.listFunctions, _⟩ => M.fns.flatMap (·.env.toList)
  | ⟨.describeTaskDef, t⟩ => (M.taskDef t).env.toList
  | ⟨.getSecretValue, s⟩ => [(M.secret s).datum]
  | ⟨.getObject, b⟩ => [(M.bucket b).datum]
  | ⟨.putRolePolicy, r⟩ => (M.pr r).write.toList
  | ⟨.attachRolePolicy, r⟩ => (M.pr r).write.toList
  | ⟨.putUserPolicy, u⟩ => (M.pr u).write.toList
  | ⟨.attachUserPolicy, u⟩ => (M.pr u).write.toList
  | ⟨.createPolicyVersion, j⟩ => (M.policy j).attached.flatMap fun q => (M.pr q).write.toList
  | ⟨.setDefaultPolicyVersion, j⟩ => (M.policy j).attached.flatMap fun q => (M.pr q).write.toList
  | ⟨.putGroupPolicy, g⟩ => ((M.group g).member :: (M.group g).members).flatMap fun q => (M.pr q).write.toList
  | ⟨.attachGroupPolicy, g⟩ => ((M.group g).member :: (M.group g).members).flatMap fun q => (M.pr q).write.toList
  | _ => []

/-- Data the attacker must already have. -/
def Move.needs (M : Model) : Move → List Nat
  | ⟨.useWritten, p⟩ => (M.pr p).write.toList
  | _ => []

/-- Principals that a move may name (not the ones the model made up). -/
def Model.targets (M : Model) : List Nat :=
  (List.range M.principals.length).filter fun i => !(M.pr i).synthetic

/-- Every move against every target in the model. -/
def allMoves (M : Model) : List Move :=
  M.targets.flatMap (fun i =>
    [⟨.assumeRole, i⟩, ⟨.createFnPassRole, i⟩, ⟨.createAccessKey, i⟩, ⟨.updateTrust, i⟩,
     ⟨.putRolePolicy, i⟩, ⟨.attachRolePolicy, i⟩, ⟨.putUserPolicy, i⟩, ⟨.attachUserPolicy, i⟩,
     ⟨.createLoginProfile, i⟩, ⟨.updateLoginProfile, i⟩, ⟨.createStackPassRole, i⟩,
     ⟨.createProjectPassRole, i⟩, ⟨.runInstancesPassRole, i⟩, ⟨.assumeWeb, i⟩]) ++
  (List.range M.principals.length).map (fun i => ⟨.useWritten, i⟩) ++
  (List.range M.groups.length).flatMap (fun i => [⟨.addUserToGroup, i⟩, ⟨.putGroupPolicy, i⟩, ⟨.attachGroupPolicy, i⟩]) ++
  (List.range M.fns.length).flatMap (fun i => [⟨.updateFnCode, i⟩, ⟨.getFnConfig, i⟩, ⟨.getFunction, i⟩]) ++
  (List.range M.secrets.length).map (fun i => ⟨.getSecretValue, i⟩) ++
  (List.range M.buckets.length).map (fun i => ⟨.getObject, i⟩) ++
  (List.range M.projects.length).flatMap (fun i => [⟨.startBuild, i⟩, ⟨.updateProject, i⟩]) ++
  (List.range M.stacks.length).map (fun i => ⟨.updateStack, i⟩) ++
  (List.range M.policies.length).flatMap (fun i => [⟨.createPolicyVersion, i⟩, ⟨.setDefaultPolicyVersion, i⟩]) ++
  (List.range M.taskDefs.length).map (fun i => ⟨.describeTaskDef, i⟩) ++
  [⟨.createRole, 0⟩, ⟨.listFunctions, 0⟩]

/-- Conditions of a move other than its API calls and needed data. -/
def Move.extra (M : Model) (p : Nat) : Move → Bool
  | ⟨.assumeRole, r⟩ => (M.pr r).isRole
  | ⟨.createFnPassRole, r⟩ => (M.pr r).isRole && (M.pr r).lambdaTrust
  | ⟨.createAccessKey, u⟩ => !(M.pr u).isRole
  | ⟨.updateTrust, r⟩ => (M.pr r).isRole
  | ⟨.putRolePolicy, r⟩ => (M.pr r).isRole
  | ⟨.attachRolePolicy, r⟩ => (M.pr r).isRole
  | ⟨.putUserPolicy, u⟩ => !(M.pr u).isRole
  | ⟨.attachUserPolicy, u⟩ => !(M.pr u).isRole
  | ⟨.useWritten, q⟩ => Nat.beq p q
  | ⟨.createRole, _⟩ => M.newRole.isSome
  | ⟨.createLoginProfile, u⟩ => !(M.pr u).isRole
  | ⟨.updateLoginProfile, u⟩ => !(M.pr u).isRole
  | ⟨.addUserToGroup, _⟩ => !(M.pr p).isRole
  | ⟨.createStackPassRole, r⟩ => (M.pr r).isRole && (M.pr r).cfnTrust
  | ⟨.createProjectPassRole, r⟩ => (M.pr r).isRole && (M.pr r).codebuildTrust
  | ⟨.runInstancesPassRole, r⟩ => (M.pr r).isRole && (M.pr r).ec2Trust
  | ⟨.assumeWeb, r⟩ => (M.pr r).isRole && !(M.pr p).web.isEmpty
  | _ => true

/-- Can principal `p`, holding data `ds`, make move `m`? -/
def enabled (M : Model) (p : Nat) (ds : List Nat) (m : Move) : Bool :=
  m.extra M p && (m.needs M).all ds.contains && (m.reqs M).all (M.permits (M.pr p))

theorem enabled_mono {M : Model} {p : Nat} {ds cd : List Nat} {m : Move}
    (h : enabled M p ds m = true) (hs : ∀ d ∈ ds, d ∈ cd) : enabled M p cd m = true := by
  simp only [enabled, Bool.and_eq_true, List.all_eq_true, List.contains_iff_mem] at h ⊢
  exact ⟨⟨h.1.1, fun d hd => hs d (h.1.2 d hd)⟩, h.2⟩

end Iamreach
