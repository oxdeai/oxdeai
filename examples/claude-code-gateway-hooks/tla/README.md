# HookRace: C4 replayed against an authorizing executor (TLC, tla2tools 1.8.0)

Model: two PreToolUse hooks run in parallel on the original input; the updatedInput of the last finisher executes (measured, Claude Code 2.1.332 / SDK 0.3.330). Hook `authz` obtains an AuthorizationV1 for the input it sees; hook `rw` rewrites to `b`, a value the policy denies. All completion orders explored.

| Config | Executor check | Safe (no denied value executes) | Outcome over all orders |
|---|---|---|---|
| S1 | intent hash bound to final input; authz does not rewrite | holds | always DENY (final input is always `b`) |
| S2 | bound; authz also rewrites to `a` | holds | `a` executes if authz finishes last, DENY if rw finishes last |
| S3 | any valid authorization accepted (not bound to input) | **violated**: `b` executes | |
| S4 | authorization evaluated by the gateway on the final input | holds | always DENY |

Reading: binding the authorization to the exact executed input is what keeps the race safe (S1, S2 vs S3). The race still decides availability: a legitimate call can be denied. Assumptions: hooks see the original input, not each other's rewrites; one authorization; the policy denies `b`.

Run: `java -jar tla2tools.jar -config S1.cfg -deadlock HookRace.tla` (configs and full output in this folder, results.txt).
