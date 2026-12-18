import Iamreach.Policy

/-!
# The account model (generated facts fill this in)

Principals, Lambda functions, secrets, buckets and KMS keys are numbered by the Ruby side;
the kernel only sees numbers and code-point lists.
-/

namespace Iamreach

structure Principal where
  arn : Str
  isRole : Bool
  /-- Identity policies (inline, attached, permission set). -/
  policy : Policy
  /-- Permissions boundary. -/
  boundary : Option Policy
  /-- SCPs apply to it. -/
  scp : Bool
  /-- Trust policy (roles). -/
  trust : ResPolicy
  /-- The trust policy allows `lambda.amazonaws.com`. -/
  lambdaTrust : Bool
  /-- The trust policy allows `cloudformation.amazonaws.com`. -/
  cfnTrust : Bool
  /-- The trust policy allows `codebuild.amazonaws.com`. -/
  codebuildTrust : Bool
  /-- The trust policy allows `ec2.amazonaws.com`. -/
  ec2Trust : Bool
  /-- Tags (lower-cased keys). -/
  tags : List (Str × Str)
  /-- Administrator-equivalent (decided by the Ruby side: an Allow of `*` on `*`, or an
      unknown value treated as such). -/
  admin : Bool
  /-- Made by the model (the same principal after its policies are rewritten, or a new
      role); never the target of a move. -/
  synthetic : Bool
  /-- Datum number of "the attacker can write this principal's policies". -/
  write : Option Nat
  /-- Principal number of this principal with policies the attacker wrote. -/
  boost : Option Nat
  /-- An outside start (a federated identity, e.g. a GitHub workflow): its claims as condition
      keys (`token.actions.githubusercontent.com:sub` ...). Empty for every other principal. -/
  web : List (Str × Str)
  deriving Repr, Inhabited

structure Fn where
  arn : Str
  /-- Principal number of the execution role. -/
  role : Nat
  /-- Datum number of the environment variables, if the function has any. -/
  env : Option Nat
  tags : List (Str × Str)
  deriving Repr, Inhabited

structure Key where
  arn : Str
  policy : ResPolicy
  tags : List (Str × Str)
  deriving Repr, Inhabited

structure Secret where
  arn : Str
  /-- KMS key number, when a customer managed key encrypts it. -/
  key : Option Nat
  datum : Nat
  tags : List (Str × Str)
  deriving Repr, Inhabited

structure Bucket where
  /-- `arn:aws:s3:::<name>` -/
  arn : Str
  policy : ResPolicy
  /-- KMS key number, when SSE-KMS with a key in the model is the default encryption. -/
  key : Option Nat
  /-- Datum number of the objects. -/
  datum : Nat
  tags : List (Str × Str)
  deriving Repr, Inhabited

structure Project where
  arn : Str
  /-- Principal number of the service role. -/
  role : Nat
  deriving Repr, Inhabited

structure Stack where
  arn : Str
  /-- Principal number of the stack's service role. -/
  role : Nat
  deriving Repr, Inhabited

/-- A customer managed policy and the principals it is attached to. -/
structure CPolicy where
  arn : Str
  attached : List Nat
  deriving Repr, Inhabited

structure TaskDef where
  arn : Str
  /-- Datum number of the containers' environment variables, if any. -/
  env : Option Nat
  deriving Repr, Inhabited

/-- An IAM group: its member users, and the made-up principal "a user who joined it"
    (with the group's policies). -/
structure Group where
  arn : Str
  members : List Nat
  member : Nat
  deriving Repr, Inhabited

structure Model where
  principals : List Principal
  fns : List Fn
  secrets : List Secret
  buckets : List Bucket
  keys : List Key
  projects : List Project
  stacks : List Stack
  policies : List CPolicy
  taskDefs : List TaskDef
  /-- The role the attacker can create (`iam:CreateRole`), if modelled. -/
  newRole : Option Nat
  /-- `arn:aws:iam::<account>:role/` -/
  rolePrefix : Str
  groups : List Group
  /-- `arn:aws:cloudformation:<region>:<account>:stack/` -/
  stackPrefix : Str
  /-- `arn:aws:codebuild:<region>:<account>:project/` -/
  projectPrefix : Str
  /-- `arn:aws:ec2:<region>:<account>:instance/` -/
  instancePrefix : Str
  /-- SCPs, one policy per level (root, OUs, account); every level must allow. -/
  scps : List Policy
  /-- `arn:aws:lambda:<region>:<account>:function:` -/
  fnPrefix : Str
  account : Str
  /-- When the check is made (ISO 8601, UTC): the attack is taken to happen then or later. -/
  now : Str
  /-- Protected data and the principals that may start with it. -/
  protectData : List (Nat × List Nat)
  /-- Principals that may become administrator-equivalent. -/
  adminAllowed : List Nat
  deriving Repr, Inhabited

def Model.pr (M : Model) (i : Nat) : Principal := (nth M.principals i).getD default

/-- Condition keys of the caller. `aws:TokenIssueTime` exists for role sessions only. -/
def Model.callerCtx (M : Model) (p : Principal) : List (Str × Str) :=
  [(cs!"aws:principalarn", p.arn), (cs!"aws:principalaccount", M.account), (cs!"aws:resourceaccount", M.account),
   (cs!"aws:currenttime", M.now)] ++
  (if p.isRole then [(cs!"aws:tokenissuetime", M.now)] else []) ++
  p.tags.map (fun (k, v) => (cs!"aws:principaltag/" ++ k, v)) ++ p.web

/-- Policy evaluation within one account: explicit Deny anywhere wins; every SCP level and
    the permissions boundary must allow; then the caller's own policies or the resource
    policy grant, as `r.mode` says. A resource policy that names the caller is not limited
    by the boundary (conservative). -/
def Model.permits (M : Model) (p : Principal) (r0 : Req) : Bool :=
  let r : Req := { r0 with ctx := M.callerCtx p ++ r0.ctx }
  let scpOk := !p.scp || M.scps.all (·.permits r)
  let inBoundary := match p.boundary with | some b => b.allows r | none => true
  let bDenies := match p.boundary with | some b => b.denies r | none => false
  let mine := p.policy.allows r && inBoundary
  let grant := match r.mode with
    | .identity => mine
    | .additive => mine || r.rp.allowsWho p.arn r
    | .required => r.rp.allowsWho p.arn r || (r.rp.allowsAccount r && mine)
  scpOk && grant && !p.policy.denies r && !bDenies && !r.rp.deniesWho p.arn r

end Iamreach
