import Lean

/-!
# Strings as lists of code points

The kernel is slow on `String` (in Lean 4.36 it is backed by a `ByteArray`), so every string
that `decide +kernel` has to look at is a `List Nat` of Unicode code points.
`cs!"..."` builds such a list from a literal while elaborating (directly as an expression of
raw literals, which is much faster than elaborating a list of numerals); `act!"..."` does the
same after lower-casing (IAM action names are case-insensitive).
-/

namespace Iamreach

abbrev Str := List Nat

open Lean in
def codePoints (s : String) : Expr :=
  s.toList.foldr (fun c e => mkApp3 (mkConst ``List.cons [Level.zero]) (mkConst ``Nat) (mkRawNatLit c.toNat) e)
    (mkApp (mkConst ``List.nil [Level.zero]) (mkConst ``Nat))

syntax:max "cs!" str : term
syntax:max "act!" str : term

elab_rules : term
  | `(cs! $s:str) => return codePoints s.getString
  | `(act! $s:str) => return codePoints s.getString.toLower

example : cs!"aB" = [97, 66] := rfl
example : act!"aB" = [97, 98] := rfl

/-- Structural `List` lookup (reduces well in the kernel). -/
def nth {α : Type} : List α → Nat → Option α
  | [], _ => none
  | a :: _, 0 => some a
  | _ :: as, n + 1 => nth as n

end Iamreach
