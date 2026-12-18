import Iamreach.Moves

/-!
# Reachability and the closed-set check

`Reachable M start ps ds`: starting from control of principal `start`, some sequence of moves
gives control of the principals `ps` and the data `ds`.

`closedOK M start cp cd`: a finite check that the sets `cp` (principals) and `cd` (data) contain
the start, are closed under every enabled move, and contain nothing protected from `start`.
`sound` turns a successful check into `¬ Unsafe M start`.
-/

namespace Iamreach

inductive Reachable (M : Model) (start : Nat) : List Nat → List Nat → Prop
  | init : Reachable M start [start] []
  | step {ps ds : List Nat} (p : Nat) (m : Move) :
      Reachable M start ps ds → p ∈ ps → m ∈ allMoves M → enabled M p ds m = true →
      Reachable M start (m.gains M ++ ps) (m.datas M ++ ds)

def dataBad (M : Model) (start d : Nat) : Bool :=
  M.protectData.any fun e => Nat.beq e.1 d && !e.2.contains start

def adminBad (M : Model) (start q : Nat) : Bool :=
  (M.pr q).admin && !M.adminAllowed.contains start

/-- Taking over `start` leads to protected data or to an administrator it may not become. -/
def Unsafe (M : Model) (start : Nat) : Prop :=
  ∃ ps ds, Reachable M start ps ds ∧
    ((∃ d ∈ ds, dataBad M start d = true) ∨ (∃ q ∈ ps, adminBad M start q = true))

/-- For each move: either its results are already inside the sets (cheap, no policy is
    evaluated), or no principal of `cp` can make it. -/
def closedOK (M : Model) (start : Nat) (cp cd : List Nat) : Bool :=
  cp.contains start &&
  (allMoves M).all (fun m =>
    ((m.gains M).all cp.contains && (m.datas M).all cd.contains) || cp.all (fun p => !enabled M p cd m)) &&
  cd.all (fun d => !dataBad M start d) &&
  cp.all (fun q => !adminBad M start q)

theorem reach_within {M : Model} {start : Nat} {cp cd : List Nat}
    (hs : start ∈ cp)
    (hc : ∀ p ∈ cp, ∀ m ∈ allMoves M, enabled M p cd m = true →
      (∀ x ∈ m.gains M, x ∈ cp) ∧ (∀ d ∈ m.datas M, d ∈ cd))
    {ps ds : List Nat} (h : Reachable M start ps ds) :
    (∀ x ∈ ps, x ∈ cp) ∧ (∀ d ∈ ds, d ∈ cd) := by
  induction h with
  | init => exact ⟨fun x hx => by simp at hx; subst hx; exact hs, fun d hd => by simp at hd⟩
  | step p m _ hp hm he ih =>
    have ⟨hg, hd⟩ := hc p (ih.1 p hp) m hm (enabled_mono he ih.2)
    refine ⟨fun x hx => ?_, fun d hx => ?_⟩
    · rcases List.mem_append.mp hx with h | h
      · exact hg x h
      · exact ih.1 x h
    · rcases List.mem_append.mp hx with h | h
      · exact hd d h
      · exact ih.2 d h

theorem sound {M : Model} {start : Nat} {cp cd : List Nat}
    (h : closedOK M start cp cd = true) : ¬ Unsafe M start := by
  simp only [closedOK, Bool.and_eq_true, List.all_eq_true, List.contains_iff_mem,
    Bool.or_eq_true, Bool.not_eq_true'] at h
  obtain ⟨⟨⟨hs, hc⟩, hd⟩, ha⟩ := h
  have hc' : ∀ p ∈ cp, ∀ m ∈ allMoves M, enabled M p cd m = true →
      (∀ x ∈ m.gains M, x ∈ cp) ∧ (∀ d ∈ m.datas M, d ∈ cd) := by
    intro p hp m hm he
    rcases hc m hm with h | h
    · simpa [List.all_eq_true, List.contains_iff_mem] using h
    · have := h p hp; simp [he] at this
  rintro ⟨ps, ds, hr, hbad⟩
  have ⟨hps, hds⟩ := reach_within hs hc' hr
  rcases hbad with ⟨d, hdm, hb⟩ | ⟨q, hqm, hb⟩
  · have := hd d (hds d hdm); simp [hb] at this
  · have := ha q (hps q hqm); simp [hb] at this

/-! ## Many starts in one check

`closedAll M cs` makes the same tests as `closedOK` for every `(start, cp, cd)` in `cs`, with
the moves in the outer loop: the kernel builds `allMoves M` and each move's results and requests
once, not once per start. -/

/-- A start and its closed sets of principals and data. -/
abbrev Cert := Nat × List Nat × List Nat

def moveOK (M : Model) (cp cd : List Nat) (m : Move) : Bool :=
  ((m.gains M).all cp.contains && (m.datas M).all cd.contains) || cp.all (fun p => !enabled M p cd m)

def baseOK (M : Model) (c : Cert) : Bool :=
  c.2.1.contains c.1 && c.2.2.all (fun d => !dataBad M c.1 d) && c.2.1.all (fun q => !adminBad M c.1 q)

def closedAll (M : Model) (cs : List Cert) : Bool :=
  cs.all (baseOK M) && (allMoves M).all (fun m => cs.all fun c => moveOK M c.2.1 c.2.2 m)

theorem closedAll_closedOK {M : Model} {cs : List Cert} {c : Cert}
    (h : closedAll M cs = true) (hc : c ∈ cs) : closedOK M c.1 c.2.1 c.2.2 = true := by
  simp only [closedAll, Bool.and_eq_true, List.all_eq_true] at h
  obtain ⟨hb, hm⟩ := h
  have hb := hb c hc
  simp only [baseOK, Bool.and_eq_true] at hb
  simp only [closedOK, Bool.and_eq_true, List.all_eq_true]
  exact ⟨⟨⟨hb.1.1, fun m hmem => hm m hmem c hc⟩, fun d hd => List.all_eq_true.mp hb.1.2 d hd⟩,
    fun q hq => List.all_eq_true.mp hb.2 q hq⟩

theorem nth_mem {α : Type} : ∀ {l : List α} {i : Nat} {a : α}, nth l i = some a → a ∈ l
  | _ :: _, 0, _, h => by simp [nth] at h; simp [h]
  | _ :: as, _ + 1, _, h => List.mem_cons_of_mem _ (nth_mem (l := as) h)

/-- The `i`-th start of `cs` is safe. -/
theorem sound_all {M : Model} {cs : List Cert} (h : closedAll M cs = true) (i : Nat) (c : Cert)
    (hi : nth cs i = some c) : ¬ Unsafe M c.1 :=
  sound (closedAll_closedOK h (nth_mem hi))

end Iamreach
