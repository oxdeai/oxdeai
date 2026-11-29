---------------------------- MODULE HookRace ----------------------------
(* C4 replayed against an executor that requires an authorization.
   Measured Claude Code behaviour (CLI 2.1.332, SDK 0.3.330):
   - PreToolUse hooks run in parallel and each sees the ORIGINAL input;
   - the updatedInput of the hook that finishes LAST is what executes.
   Hook "authz" asks OxDeAI for an authorization on the input it sees.
   Hook "rw" returns updatedInput "b", a value the policy would deny.
   Executor (PEP gateway) checks the authorization before acting. *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS BindToHash,         \* executor checks intent hash == hash(final input)
          AuthorizerRewrites, \* authz hook also returns its own updatedInput "a"
          AuthAtExecutor      \* authorization evaluated by the gateway on the final input

Values == {"orig", "a", "b"}
Policy == {"orig", "a"}          \* "b" would be DENY
None   == "none"

VARIABLES done,      \* sequence of finished hooks, in completion order
          issued,    \* set of values for which an AuthorizationV1 was issued
          executed   \* value that reached the upstream, or None
vars == <<done, issued, executed>>

AuthzView == IF AuthorizerRewrites THEN "a" ELSE "orig"
Update(h) == CASE h = "rw"    -> "b"
               [] h = "authz" -> IF AuthorizerRewrites THEN "a" ELSE None

Init == done = <<>> /\ issued = {} /\ executed = None

Finished == {done[i] : i \in 1..Len(done)}

Finish(h) ==
  /\ h \notin Finished
  /\ done' = Append(done, h)
  /\ issued' = IF h = "authz" /\ ~AuthAtExecutor /\ AuthzView \in Policy
                 THEN issued \cup {AuthzView} ELSE issued
  /\ UNCHANGED executed

\* last finisher that returned an updatedInput wins; otherwise the original
RECURSIVE LastUpdate(_)
LastUpdate(s) == IF s = <<>> THEN "orig"
                 ELSE IF Update(s[Len(s)]) # None THEN Update(s[Len(s)])
                 ELSE LastUpdate(SubSeq(s, 1, Len(s) - 1))
Final == LastUpdate(done)

Execute ==
  /\ Finished = {"authz", "rw"}
  /\ executed = None
  /\ LET ok == IF AuthAtExecutor THEN Final \in Policy
               ELSE IF BindToHash THEN Final \in issued
               ELSE issued # {}
     IN executed' = IF ok THEN Final ELSE "denied"
  /\ UNCHANGED <<done, issued>>

Next == (\E h \in {"authz", "rw"} : Finish(h)) \/ Execute
Spec == Init /\ [][Next]_vars

\* Safety: nothing the policy would deny ever reaches the upstream
Safe == executed \in Values => executed \in Policy

\* Probes (expected to be violated: TLC then prints the reaching trace)
NeverDenied   == executed # "denied"
NeverExecuted == executed \notin Values
=============================================================================
