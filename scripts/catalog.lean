import Iamreach
open Iamreach

/-! Prints the move catalog of the Lean side, one API call or effect per line:
    `kind<TAB>api-or-effect<TAB>action as the kernel sees it<TAB>source kind<TAB>url`. test/catalog_test.rb compares it with
    lib/iamreach/catalog.rb. -/

def Source.cells : Source → String × String
  | .doc url _ => ("doc", url)
  | .conservative _ => ("conservative", "")
  | .unverified _ => ("unverified", "")

def printCatalog : IO Unit := do
  for k in MoveKind.all do
    for a in k.apis do
      let (s, u) := Source.cells a.src
      IO.println s!"{repr k}\t{a.name}\t{String.ofList (a.action.map Char.ofNat)}\t{s}\t{u}"
    let (s, u) := Source.cells k.effectSrc
    IO.println s!"{repr k}\teffect\t\t{s}\t{u}"

#eval printCatalog
