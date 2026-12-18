import Iamreach.Str

/-!
# Policy evaluation

`glob` is the IAM wildcard match (`*` = any run of characters, `?` = one character).
A request is permitted when some Allow statement matches it and no Deny statement does.

The Ruby side has already rewritten statements that use `NotAction`, `NotResource` or
`Condition` (an Allow is kept as if it always matched, a Deny is dropped), so the statements
seen here only have `Action` and `Resource` lists.
-/

namespace Iamreach

/-- Where a piece of AWS knowledge comes from. Every API call of a move must carry one
    (the fields below have no default value, so leaving it out is a type error). -/
inductive Source
  /-- Read in the AWS documentation (URL and what it says). -/
  | doc (url : String) (what : String)
  /-- Not checked, but set on the side that helps the attacker. If it is wrong, a
      "not reachable" result is still sound. -/
  | conservative (what : String)
  /-- Not checked. A "not reachable" result may depend on it. -/
  | unverified (what : String)
  deriving Repr

/-! ## Wildcard match

The matcher runs the pattern as an automaton. A state is the rest of the pattern; states are
de-duplicated by length (all states are suffixes of the same pattern). -/

def closure : Str → List Str
  | [] => [[]]
  | c :: p => if Nat.beq c 42 then (c :: p) :: closure p else [c :: p]

def stepP (ch : Nat) : Str → List Str
  | [] => []
  | c :: p =>
    if Nat.beq c 42 then closure (c :: p)
    else if Nat.beq c 63 || Nat.beq c ch then closure p
    else []

def addState (acc : List Str) (s : Str) : List Str :=
  if acc.any (fun t => Nat.beq t.length s.length) then acc else s :: acc

def run : List Str → Str → List Str
  | st, [] => st
  | [], _ :: _ => []
  | st, ch :: t => run ((st.flatMap (stepP ch)).foldl addState []) t

/-- `pat` matches all of `s`. -/
def glob (pat s : Str) : Bool := (run (closure pat) s).any (·.isEmpty)

/-- `pat` matches `pre ++ x` for some `x` (the caller picks the rest of the name). -/
def globSome (pat pre : Str) : Bool := !(run (closure pat) pre).isEmpty

/-- `pat` matches `pre ++ x` for every `x`. -/
def globAll (pat pre : Str) : Bool := (run (closure pat) pre).any (·.all (Nat.beq · 42))

example : glob cs!"s3:Get*" cs!"s3:GetObject" = true := by decide
example : glob cs!"arn:aws:iam::*:role/app-*" cs!"arn:aws:iam::111122223333:role/app-prod-task" = true := by decide
example : glob cs!"arn:aws:iam::*:role/app-?" cs!"arn:aws:iam::111122223333:role/app-xy" = false := by decide
example : globSome cs!"arn:fn:app-*" cs!"arn:fn:" = true := by decide
example : globAll cs!"arn:fn:app-*" cs!"arn:fn:" = false := by decide
example : globAll cs!"arn:*" cs!"arn:fn:" = true := by decide

/-! ## Conditions

Only conditions whose key iamreach can evaluate reach Lean; the Ruby side reads the others
on the attacker's side first (an Allow's condition as met, a Deny with one left out). -/

def strEq : Str → Str → Bool
  | [], [] => true
  | a :: as, b :: bs => Nat.beq a b && strEq as bs
  | _, _ => false

/-- Lexicographic `<` (dates are ISO 8601 strings in UTC, compared as text). -/
def strLt : Str → Str → Bool
  | [], _ :: _ => true
  | a :: as, b :: bs => Nat.blt a b || (Nat.beq a b && strLt as bs)
  | _, _ => false

inductive COp
  | eq | neq | like | nlike | lt | le | gt | ge
  /-- `Null`: the value `"true"` means the key is absent. -/
  | null
  deriving Repr, Inhabited, DecidableEq

structure Cond where
  op : COp
  /-- Lower-cased key name. -/
  key : Str
  values : List Str
  ifExists : Bool
  deriving Repr, Inhabited

def lookup (ctx : List (Str × Str)) (k : Str) : Option Str :=
  match ctx.find? (fun e => strEq e.1 k) with
  | some e => some e.2
  | none => none

/-- A context value that ends with this mark (above every Unicode code point) is "any value
    that starts with the rest": the attacker picks it (e.g. the `sub` of an outside start
    declared as `repo:example-org/example-app:*`). -/
def anyMark : Nat := 1114112

/-- The prefix of a value marked as "any value under this prefix". -/
def anyPre : Str → Option Str
  | [] => none
  | [c] => if Nat.beq c anyMark then some [] else none
  | c :: t => (anyPre t).map (c :: ·)

/-- `pre` is a prefix of `s`. -/
def isPrefix : Str → Str → Bool
  | [], _ => true
  | a :: as, b :: bs => Nat.beq a b && isPrefix as bs
  | _ :: _, [] => false

/-- A condition on a marked value. `deny = false` (an Allow): some value under `pre` meets it.
    `deny = true` (a Deny): every value under `pre` meets it. Both are on the attacker's side. -/
def Cond.holdsAny (c : Cond) (pre : Str) (deny : Bool) : Bool :=
  if deny then
    match c.op with
    | .like => c.values.any (globAll · pre)
    | .neq => !c.values.any (isPrefix pre)
    | .nlike => !c.values.any (globSome · pre)
    | .null => c.values.any (strEq · cs!"false")
    | _ => false
  else
    match c.op with
    | .eq => c.values.any (isPrefix pre)
    | .like => c.values.any (globSome · pre)
    | .null => c.values.any (strEq · cs!"false")
    | _ => true

/-- IAM condition evaluation: any value matches (for negated operators: none matches);
    a key missing from the request makes the condition false, except for negated
    operators (true), `...IfExists` (true) and `Null`. `deny` says whether the statement is a
    Deny (it matters only for marked values, see `Cond.holdsAny`). -/
def Cond.holds (c : Cond) (ctx : List (Str × Str)) (deny : Bool := false) : Bool :=
  match lookup ctx c.key with
  | none =>
    match c.op with
    | .null => c.values.any (strEq · cs!"true")
    | .neq | .nlike => true
    | _ => c.ifExists
  | some v =>
    match anyPre v with
    | some pre => c.holdsAny pre deny
    | none =>
    match c.op with
    | .eq => c.values.any (strEq v)
    | .neq => !c.values.any (strEq v)
    | .like => c.values.any (glob · v)
    | .nlike => !c.values.any (glob · v)
    | .lt => c.values.any (strLt v ·)
    | .le => c.values.any (fun x => !strLt x v)
    | .gt => c.values.any (strLt · v)
    | .ge => c.values.any (fun x => !strLt v x)
    | .null => c.values.any (strEq · cs!"false")

example : (Cond.mk .eq cs!"k" [cs!"repo:o/a:ref:refs/heads/main"] false).holds
    [(cs!"k", cs!"repo:o/a:ref:refs/heads/" ++ [anyMark])] = true := by decide
example : (Cond.mk .eq cs!"k" [cs!"repo:o/a:ref:refs/heads/main"] false).holds
    [(cs!"k", cs!"repo:o/a:ref:refs/heads/" ++ [anyMark])] true = false := by decide

example : (Cond.mk .lt cs!"aws:tokenissuetime" [cs!"2020-01-01T00:00:01Z"] false).holds
    [(cs!"aws:tokenissuetime", cs!"2026-12-13T00:00:00Z")] = false := by decide

/-! ## Statements and requests -/

structure Stmt where
  actions : List Str
  resources : List Str
  conds : List Cond
  deriving Repr, Inhabited

/-- The resource of a request: a known ARN, or "any name under this prefix" (the attacker
    chooses the name, e.g. of a new function). -/
inductive Res
  | exact (arn : Str)
  | anyName (pre : Str)
  deriving Repr, Inhabited

/-- An Allow pattern helps if it matches the ARN (or some name under the prefix). -/
def Res.allowedBy (pat : Str) : Res → Bool
  | .exact a => glob pat a
  | .anyName pre => globSome pat pre

/-- A Deny pattern counts only if it matches the ARN (or every name under the prefix). -/
def Res.deniedBy (pat : Str) : Res → Bool
  | .exact a => glob pat a
  | .anyName pre => globAll pat pre

/-! ## Resource policies (trust policies, bucket policies, key policies) -/

/-- A statement of a resource policy, with the principals it names. -/
structure RStmt where
  /-- Principal ARNs (`"*"` = anyone). -/
  principals : List Str
  actions : List Str
  resources : List Str
  conds : List Cond
  deriving Repr, Inhabited

structure ResPolicy where
  /-- Allow statements that name principals directly. -/
  allow : List RStmt
  /-- Allow statements that name the account: the caller's own policies must also allow. -/
  viaAccount : List Stmt
  deny : List RStmt
  deriving Repr, Inhabited

def ResPolicy.empty : ResPolicy := ⟨[], [], []⟩

/-- How the resource policy combines with the caller's own policies. -/
inductive Mode
  /-- Only the caller's policies count (no resource policy). -/
  | identity
  /-- The caller's policies, or a resource policy naming the caller (S3 in the same account). -/
  | additive
  /-- A resource policy naming the caller, or naming the account when the caller's policies
      also allow (role trust policies, KMS key policies). -/
  | required
  deriving Repr, Inhabited, DecidableEq

structure Req where
  action : Str
  res : Res
  mode : Mode
  rp : ResPolicy
  /-- Condition keys of the request (`aws:ResourceTag/...`, `iam:PassedToService`, and the
      caller's keys added by `Model.permits`). -/
  ctx : List (Str × Str)
  src : Source

def Stmt.allows (st : Stmt) (r : Req) : Bool :=
  st.actions.any (glob · r.action) && st.resources.any (r.res.allowedBy ·) && st.conds.all (·.holds r.ctx)

def Stmt.denies (st : Stmt) (r : Req) : Bool :=
  st.actions.any (glob · r.action) && st.resources.any (r.res.deniedBy ·) && st.conds.all (·.holds r.ctx true)

structure Policy where
  allow : List Stmt
  deny : List Stmt
  deriving Repr, Inhabited

def Policy.allows (p : Policy) (r : Req) : Bool := p.allow.any (·.allows r)
def Policy.denies (p : Policy) (r : Req) : Bool := p.deny.any (·.denies r)

/-- An explicit Deny wins; otherwise some Allow is needed. -/
def Policy.permits (p : Policy) (r : Req) : Bool := p.allows r && !p.denies r

def RStmt.stmt (s : RStmt) : Stmt := ⟨s.actions, s.resources, s.conds⟩

def ResPolicy.allowsWho (rp : ResPolicy) (who : Str) (r : Req) : Bool :=
  rp.allow.any fun s => s.principals.any (glob · who) && s.stmt.allows r

def ResPolicy.allowsAccount (rp : ResPolicy) (r : Req) : Bool := rp.viaAccount.any (·.allows r)

def ResPolicy.deniesWho (rp : ResPolicy) (who : Str) (r : Req) : Bool :=
  rp.deny.any fun s => s.principals.any (glob · who) && s.stmt.denies r

/-- The evaluation rules this file relies on. -/
def evalRules : List (String × Source) := [
  ("an explicit Deny overrides any Allow; without an Allow the request is denied",
    .doc "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html"
      "policy evaluation logic"),
  ("`*` in an ARN matches across `:` and `/`",
    .conservative "the docs say a `*` inside an ARN segment does not cross `:`; matching more widens Allow, and Deny patterns with a `*` before a `:` may be counted where AWS would not"),
  ("action names are compared case-insensitively",
    .doc "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html"
      "action names are case-insensitive")]

end Iamreach
